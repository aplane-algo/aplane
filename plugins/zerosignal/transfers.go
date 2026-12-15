// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Payer transfer kinds, as the host's confirm contract names them.
const (
	transferWithdraw = "withdraw"
	transferRefund   = "refund"
	transferDeposit  = "deposit"
)

// maxCallFee bounds the fee of the deposit call that follows a funding,
// which pays for its grouped payment too. The funding's review shows the
// deposit's amount but not its fee; the payer's other calls outside a turn
// are bound by the fee the person confirmed.
const maxCallFee = 10_000

// transferOperation is a transfer from the payer that the host showed the
// person, waiting for the follow-up that makes it. It holds only in memory,
// so a restart forgets it and the host asks again.
type transferOperation struct {
	// args are the command's arguments, which the follow-up repeats.
	args []string
	kind string
	// shown is the transfer as the person saw it. The follow-up makes it
	// only if the transfer it would show now is the same; otherwise it
	// shows that one.
	shown payerTransfer
	// fee is the network's minimum fee when the transfer was shown, which
	// its fees were counted at: no transaction it signs pays more than fee,
	// or twice fee for an escrow call, which pays for its inner transfer.
	fee uint64
	// tickets are a refund's tickets, by ledger ID.
	tickets []string
	// amount is the most ALGO a deposit adds.
	amount  uint64
	expires time.Time
}

// matches says whether the follow-up's transfer is the one op showed.
func (op *transferOperation) matches(kind string, transfer payerTransfer, tickets []string) bool {
	return op != nil && op.kind == kind && op.shown == transfer && slices.Equal(op.tickets, tickets)
}

// proposeTransfer asks the host to confirm transfer, under a new operation
// that op describes, with shown above apshell's own text.
func (s *server) proposeTransfer(params executeParams, op transferOperation, transfer payerTransfer, shown *presentation) executeResult {
	now := time.Now()
	for id, other := range s.transfers {
		if !now.Before(other.expires) {
			delete(s.transfers, id)
		}
	}
	id, err := newOperationID()
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	if s.transfers == nil {
		s.transfers = map[string]*transferOperation{}
	}
	op.args, op.shown, op.expires = slices.Clone(params.Args), transfer, now.Add(operationTTL)
	s.transfers[id] = &op
	return executeResult{Success: true, Confirm: &confirmRequest{OperationID: id, Transfer: &transfer}, Presentation: shown}
}

// confirmedTransfer takes the operation the host's follow-up names, used
// once: one that is known, unexpired, and for the same arguments. Anything
// else is nil, and the command proposes again.
func (s *server) confirmedTransfer(params executeParams) *transferOperation {
	confirmed := params.Context.Confirmed
	if confirmed == nil {
		return nil
	}
	op, ok := s.transfers[confirmed.OperationID]
	delete(s.transfers, confirmed.OperationID)
	if !ok || !time.Now().Before(op.expires) || !slices.Equal(op.args, params.Args) {
		return nil
	}
	return op
}

// transferCheck refuses a payer transfer while a turn runs or off mainnet.
func (s *server) transferCheck(params executeParams) error {
	switch {
	case s.turnRunning():
		return errors.New("a model turn is running; try again after it")
	case params.Context.Network != "mainnet":
		return errors.New("the payer is on Algorand mainnet; switch the shell to mainnet")
	}
	return nil
}

func baseUnitsText(n uint64) string {
	return strconv.FormatUint(n, 10)
}

// escrowCallSigner signs one escrow call the payer makes outside a turn:
// refundInactive of one ticket, or closeDeposit. It checks the call as the
// SDK composes it, a lone transaction, and signs once.
type escrowCallSigner struct {
	payer      types.Address
	method     string
	onComplete types.OnCompletion
	// args are the call's arguments after its selector, ABI-encoded.
	args [][]byte
	// maxFee is the most fee the person confirmed for the call.
	maxFee uint64
	// receives, for a refund, checks just before signing that the payer
	// can receive it (payerReceivesRefund).
	receives func() error
	sign     func(types.Transaction) (string, []byte, error)
	used     bool
	// fee is the fee of the call it signed.
	fee uint64
}

var _ transaction.TransactionSigner = (*escrowCallSigner)(nil)

// refundSigner signs refundInactive of the ticket idRaw, at a fee of at
// most maxFee, once receives finds the payer can receive the refund.
func refundSigner(payer types.Address, idRaw []byte, maxFee uint64, receives func() error, sign func(types.Transaction) (string, []byte, error)) *escrowCallSigner {
	arg := binary.BigEndian.AppendUint16(nil, uint16(len(idRaw)))
	return &escrowCallSigner{payer: payer, method: "refundInactive", onComplete: types.NoOpOC, args: [][]byte{append(arg, idRaw...)}, maxFee: maxFee, receives: receives, sign: sign}
}

// closeSigner signs closeDeposit, which closes the payer's ticket pool, at
// a fee of at most maxFee.
func closeSigner(payer types.Address, maxFee uint64, sign func(types.Transaction) (string, []byte, error)) *escrowCallSigner {
	return &escrowCallSigner{payer: payer, method: "closeDeposit", onComplete: types.CloseOutOC, maxFee: maxFee, sign: sign}
}

func (c *escrowCallSigner) SignTransactions(group []types.Transaction, indexes []int) ([][]byte, error) {
	if c.used {
		return nil, fmt.Errorf("%w a second %s", errRefusedSignature, c.method)
	}
	c.used = true
	if len(group) != 1 || len(indexes) != 1 || indexes[0] != 0 {
		return nil, fmt.Errorf("%w %s as %d transactions", errRefusedSignature, c.method, len(group))
	}
	if err := c.check(group[0]); err != nil {
		return nil, fmt.Errorf("%w: %w", errRefusedSignature, err)
	}
	if c.receives != nil {
		if err := c.receives(); err != nil {
			return nil, fmt.Errorf("%w: %w", errRefusedSignature, err)
		}
	}
	_, signed, err := c.sign(group[0])
	if err != nil {
		return nil, err
	}
	c.fee = uint64(group[0].Fee)
	return [][]byte{signed}, nil
}

func (c *escrowCallSigner) Equals(other transaction.TransactionSigner) bool {
	o, ok := other.(*escrowCallSigner)
	return ok && o == c
}

func (c *escrowCallSigner) check(txn types.Transaction) error {
	method, err := escrow.MethodByName(c.method)
	if err != nil {
		return err
	}
	want := append([][]byte{method.GetSelector()}, c.args...)
	switch {
	case txn.Sender != c.payer:
		return fmt.Errorf("a transaction from %s, not the payer", txn.Sender)
	case txn.GenesisHash != mainnetDeployment.GenesisHash:
		return errors.New("a transaction for another network")
	case txn.Group != types.Digest{}:
		return errors.New("a call grouped with others")
	case !txn.RekeyTo.IsZero():
		return errors.New("a rekey")
	case !txn.CloseRemainderTo.IsZero() || !txn.AssetCloseTo.IsZero():
		return errors.New("a close-out")
	case txn.Type != types.ApplicationCallTx || uint64(txn.ApplicationID) != mainnetDeployment.EscrowAppID || txn.OnCompletion != c.onComplete:
		return fmt.Errorf("not the escrow's %s call", c.method)
	case !slices.EqualFunc(txn.ApplicationArgs, want, bytes.Equal):
		return fmt.Errorf("an escrow call other than this %s", c.method)
	case uint64(txn.Fee) > c.maxFee:
		return fmt.Errorf("a fee of %d microAlgos on %s, above the %d confirmed", txn.Fee, c.method, c.maxFee)
	}
	return nil
}

// payerPayment builds a transaction from the payer at the minimum fee.
func payerPayment(sp types.SuggestedParams, build func(types.SuggestedParams) (types.Transaction, error)) (types.Transaction, error) {
	sp.FlatFee = true
	sp.Fee = types.MicroAlgos(minFee(sp))
	return build(sp)
}

// minFee is the network's minimum fee.
func minFee(sp types.SuggestedParams) uint64 {
	return max(sp.MinFee, transaction.MinTxnFee)
}
