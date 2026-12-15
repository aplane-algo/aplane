// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	// fundTTL is how long a funding operation waits for its payer slot to
	// be signed and for its deposit: the person reviews the group between
	// the two.
	fundTTL = 15 * time.Minute
	// depositWait bounds the deposit's reads, submission and confirmation.
	depositWait = 45 * time.Second
)

// fundOperation is a funding group handed to the host, waiting for the
// payer's slot to be signed and for the deposit that follows the group. It
// holds only in memory.
type fundOperation struct {
	// optIn is the payer's USDC opt-in without its group ID, nil when the
	// payer is opted in already. It is signed once.
	optIn       *types.Transaction
	optInSigned bool
	// deposit is what the pool lacked of its target: the most the deposit
	// adds.
	deposit uint64
	expires time.Time
}

// fundingPlan is the group zs fund hands to the host, and the operation
// that follows it.
type fundingPlan struct {
	txns  []types.Transaction
	algo  uint64
	usdc  uint64
	op    fundOperation
	payer types.Address
}

// planFunding builds the group that funds the payer from source: the ALGO
// the payer lacks for one ticket slot, its USDC opt-in when it has none,
// and usdc microUSDC. The payer pays no fee in a group, so the source's
// first transaction pays the opt-in's. The deposit that follows the group
// adds what the pool lacks.
func planFunding(payer, source types.Address, usdc uint64, view payerView, sp types.SuggestedParams) (fundingPlan, error) {
	shortfall, err := view.algoShortfall()
	if err != nil {
		return fundingPlan{}, err
	}
	poolNeed, err := view.poolNeed()
	if err != nil {
		return fundingPlan{}, err
	}
	if shortfall == 0 && usdc == 0 {
		return fundingPlan{}, errors.New("the payer lacks no ALGO; name the USDC to send it")
	}
	sp.FlatFee = true
	fee := types.MicroAlgos(max(sp.MinFee, transaction.MinTxnFee))
	plan := fundingPlan{algo: shortfall, usdc: usdc, payer: payer, op: fundOperation{deposit: poolNeed}}
	var pay, xfer *types.Transaction
	if shortfall > 0 {
		txn, err := transaction.MakePaymentTxn(source.String(), payer.String(), shortfall, nil, "", sp)
		if err != nil {
			return fundingPlan{}, err
		}
		txn.Fee = fee
		pay = &txn
	}
	if view.Account.USDC == nil {
		txn, err := transaction.MakeAssetAcceptanceTxn(payer.String(), nil, sp, mainnetDeployment.USDCAssetID)
		if err != nil {
			return fundingPlan{}, err
		}
		txn.Fee = 0
		plan.op.optIn = &txn
	}
	if usdc > 0 {
		txn, err := transaction.MakeAssetTransferTxn(source.String(), payer.String(), usdc, nil, sp, "", mainnetDeployment.USDCAssetID)
		if err != nil {
			return fundingPlan{}, err
		}
		txn.Fee = fee
		xfer = &txn
	}
	if plan.op.optIn != nil {
		// One of the two exists: a payer with no ALGO to spare lacks some,
		// and one with enough was given USDC to send.
		carrier := pay
		if carrier == nil {
			carrier = xfer
		}
		carrier.Fee += fee
	}
	for _, txn := range []*types.Transaction{pay, plan.op.optIn, xfer} {
		if txn != nil {
			plan.txns = append(plan.txns, *txn)
		}
	}
	return plan, nil
}

// text says what the group and its follow-up do; its first line says what
// the group moves.
func (p fundingPlan) text() string {
	var moves []string
	if p.algo > 0 {
		moves = append(moves, formatMicro(p.algo, 1)+" ALGO")
	}
	if p.usdc > 0 {
		moves = append(moves, formatUSDC(p.usdc)+" USDC")
	}
	lines := []string{"Funds the payer " + p.payer.String() + " with " + strings.Join(moves, " and ") + "."}
	if p.op.optIn != nil {
		lines = append(lines, "The payer opts in to USDC in the same group.")
	}
	if p.op.deposit > 0 {
		lines = append(lines, "Once the group is confirmed, the payer deposits up to "+formatMicro(p.op.deposit, 1)+" ALGO into its ticket pool, which it can withdraw.")
	}
	return strings.Join(lines, "\n")
}

// fund answers zs fund <amount> usdc from <account>: a group for the host
// to review and submit, and the deposit that follows it.
func (s *server) fund(params executeParams, amountText, source string) executeResult {
	if s.turnRunning() {
		return executeResult{Message: "a model turn is running; fund the payer after it"}
	}
	if params.Context.Network != "mainnet" {
		return executeResult{Message: "the payer is on Algorand mainnet; switch the shell to mainnet to fund it"}
	}
	usdc, err := parseUSDC(amountText)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	from, err := types.DecodeAddress(source)
	if err != nil {
		return executeResult{Message: fmt.Sprintf("%q is not an address", source)}
	}
	payer, err := types.DecodeAddress(s.state.settings.Payer)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	if from == payer {
		return executeResult{Message: "the payer cannot fund itself"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), chainReadWait)
	defer cancel()
	chain, err := s.openChain(ctx, payer.String())
	if err != nil {
		return executeResult{Message: "could not reach mainnet: " + err.Error()}
	}
	sp, err := chain.params(ctx)
	if err != nil {
		return executeResult{Message: "could not read the network's parameters: " + err.Error()}
	}
	plan, err := planFunding(payer, from, usdc, readPayer(ctx, chain), sp)
	if err != nil {
		return executeResult{Message: "cannot plan the funding: " + err.Error()}
	}
	return s.handOver(plan)
}

// handOver gives the host the funding group, and records the operation
// that signs its payer slot and makes its deposit, when it needs one.
func (s *server) handOver(plan fundingPlan) executeResult {
	text := plan.text()
	result := executeResult{
		Success:          true,
		RequiresApproval: true,
		Message:          strings.SplitN(text, "\n", 2)[0],
		Presentation:     &presentation{Title: "Fund the ZeroSignal payer", Summary: text},
	}
	for _, txn := range plan.txns {
		result.Transactions = append(result.Transactions, transactionIntent{
			Type:    intentRaw,
			Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(txn)),
		})
	}
	if plan.op.optIn == nil && plan.op.deposit == 0 {
		return result
	}
	id, err := newOperationID()
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	now := time.Now()
	for other, op := range s.funds {
		if !now.Before(op.expires) {
			delete(s.funds, other)
		}
	}
	if s.funds == nil {
		s.funds = map[string]*fundOperation{}
	}
	op := plan.op
	op.expires = now.Add(fundTTL)
	s.funds[id] = &op
	if op.optIn != nil {
		result.GroupMode = groupModePresignPlan
		result.PluginSigners = []pluginSigner{{Address: plan.payer.String(), Kind: signerKindCallback, SignerRef: id}}
	}
	if op.deposit > 0 {
		result.Continuation = &continuation{Command: "zs", Args: []string{"deposit"}, Context: map[string]any{"operation": id}}
	}
	return result
}

// signTransactions signs the payer's USDC opt-in in a planned funding
// group: only the slot its operation built, changed by nothing but its
// group ID, and only once.
func (s *server) signTransactions(params signTransactionsParams) (signTransactionsResult, error) {
	if s.state == nil {
		return signTransactionsResult{}, errNotInitialized
	}
	if len(params.Requests) != 1 {
		return signTransactionsResult{}, fmt.Errorf("%w %d slots: a funding group has one payer slot", errRefusedSignature, len(params.Requests))
	}
	req := params.Requests[0]
	op, ok := s.funds[req.SignerRef]
	switch {
	case !ok || op.optIn == nil:
		return signTransactionsResult{}, fmt.Errorf("%w: no funding operation %q asks for the payer's opt-in", errRefusedSignature, req.SignerRef)
	case !time.Now().Before(op.expires):
		return signTransactionsResult{}, fmt.Errorf("%w: the funding operation expired; run zs fund again", errRefusedSignature)
	case op.optInSigned:
		return signTransactionsResult{}, fmt.Errorf("%w: the payer signed this funding's opt-in already", errRefusedSignature)
	case req.Address != s.state.settings.Payer:
		return signTransactionsResult{}, fmt.Errorf("%w for %s", errRefusedSignature, req.Address)
	}
	raw, err := base64.StdEncoding.DecodeString(req.Encoded)
	if err != nil {
		return signTransactionsResult{}, fmt.Errorf("slot %d: %w", req.Index, err)
	}
	var txn types.Transaction
	if err := msgpack.Decode(raw, &txn); err != nil {
		return signTransactionsResult{}, fmt.Errorf("slot %d: %w", req.Index, err)
	}
	bare := txn
	bare.Group = types.Digest{}
	switch {
	case txn.Group == types.Digest{}:
		return signTransactionsResult{}, fmt.Errorf("%w the opt-in outside its group", errRefusedSignature)
	case !bytes.Equal(msgpack.Encode(bare), msgpack.Encode(*op.optIn)):
		return signTransactionsResult{}, fmt.Errorf("%w slot %d: it is not the opt-in this funding built", errRefusedSignature, req.Index)
	}
	op.optInSigned = true
	_, signed, err := s.state.payerSigner().sign(txn)
	if err != nil {
		return signTransactionsResult{}, err
	}
	return signTransactionsResult{Signed: []signedTransaction{{Index: req.Index, Encoded: base64.StdEncoding.EncodeToString(signed)}}}, nil
}

// deposit is zs fund's follow-up: once the funding group is confirmed, it
// adds what the pool still lacks, at most what the funding planned. The
// host runs it only after the group was confirmed; its operation makes
// sure it follows this plugin's funding, once.
func (s *server) deposit(params executeParams) executeResult {
	id, _ := params.Context.Continuation["operation"].(string)
	op, ok := s.funds[id]
	delete(s.funds, id)
	switch {
	case !ok:
		return executeResult{Message: "zs deposit runs only as the follow-up of zs fund"}
	case !time.Now().Before(op.expires):
		return executeResult{Message: "the funding operation expired before its deposit; the payer keeps the ALGO, and nothing was deposited"}
	case op.optIn != nil && !op.optInSigned:
		return executeResult{Message: "the payer never signed its opt-in, so no funding group ran; nothing was deposited"}
	case s.turnRunning():
		return executeResult{Message: "a model turn is running; nothing was deposited"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), depositWait)
	defer cancel()
	chain, err := s.openChain(ctx, s.state.settings.Payer)
	if err != nil {
		return executeResult{Message: "could not reach mainnet; nothing was deposited: " + err.Error()}
	}
	return s.depositUpTo(ctx, chain, readPayer(ctx, chain), op.deposit, maxCallFee)
}

// depositUpTo adds to the payer's pool what it lacks now, from the payer's
// own ALGO, at most most, at a fee of at most maxFee.
func (s *server) depositUpTo(ctx context.Context, chain payerChain, view payerView, most, maxFee uint64) executeResult {
	need, err := view.poolNeed()
	if err == nil {
		err = view.AccountErr
	}
	if err != nil {
		return executeResult{Message: "could not read the payer's pool; nothing was deposited: " + err.Error()}
	}
	amount := min(most, need)
	if amount == 0 {
		return executeResult{Success: true, Message: "The ticket pool lacks nothing now, so nothing was deposited."}
	}
	payer, err := types.DecodeAddress(s.state.settings.Payer)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	signer := &depositSigner{payer: payer, amount: amount, optIn: !view.Account.EscrowOptedIn, maxFee: maxFee, sign: s.state.payerSigner().sign}
	txid, err := chain.deposit(ctx, amount, signer.optIn, signer)
	if err != nil {
		return executeResult{Message: "the deposit failed: " + err.Error()}
	}
	return executeResult{Success: true, Message: fmt.Sprintf("Deposited %s ALGO into the payer's ticket pool (%s).", formatMicro(amount, 1), txid)}
}

// depositSelector is the escrow's depositMbr method.
var depositSelector = func() []byte {
	method, err := escrow.MethodByName("depositMbr")
	if err != nil {
		panic(err)
	}
	return method.GetSelector()
}()

// depositSigner signs one deposit group, the SDK's: a payment of amount
// from the payer to the escrow, fee 0, and the depositMbr call that pays
// both fees, opting the payer in when optIn.
type depositSigner struct {
	payer  types.Address
	amount uint64
	optIn  bool
	// maxFee is the most the call may pay, for both transactions.
	maxFee uint64
	sign   func(types.Transaction) (string, []byte, error)
	used   bool
}

var _ transaction.TransactionSigner = (*depositSigner)(nil)

func (d *depositSigner) SignTransactions(group []types.Transaction, indexes []int) ([][]byte, error) {
	if d.used {
		return nil, fmt.Errorf("%w a second deposit group", errRefusedSignature)
	}
	d.used = true
	if err := d.check(group); err != nil {
		return nil, fmt.Errorf("%w: %w", errRefusedSignature, err)
	}
	signed := make([][]byte, len(indexes))
	for i, at := range indexes {
		if at < 0 || at >= len(group) {
			return nil, fmt.Errorf("%w index %d of a %d-transaction group", errRefusedSignature, at, len(group))
		}
		_, stx, err := d.sign(group[at])
		if err != nil {
			return nil, err
		}
		signed[i] = stx
	}
	return signed, nil
}

func (d *depositSigner) Equals(other transaction.TransactionSigner) bool {
	o, ok := other.(*depositSigner)
	return ok && o == d
}

func (d *depositSigner) check(group []types.Transaction) error {
	if len(group) != 2 {
		return fmt.Errorf("a deposit group of %d transactions", len(group))
	}
	bare := make([]types.Transaction, len(group))
	for i, txn := range group {
		txn.Group = types.Digest{}
		bare[i] = txn
	}
	groupID, err := crypto.ComputeGroupID(bare)
	if err != nil {
		return err
	}
	var zero types.Address
	for _, txn := range group {
		switch {
		case txn.Sender != d.payer:
			return fmt.Errorf("a transaction from %s, not the payer", txn.Sender)
		case txn.GenesisHash != mainnetDeployment.GenesisHash:
			return errors.New("a transaction for another network")
		case txn.Group != groupID:
			return errors.New("a transaction grouped with others")
		case txn.RekeyTo != zero:
			return errors.New("a rekey")
		}
	}
	pay, call := group[0], group[1]
	onComplete := types.NoOpOC
	if d.optIn {
		onComplete = types.OptInOC
	}
	switch {
	case pay.Type != types.PaymentTx || pay.Receiver != crypto.GetApplicationAddress(mainnetDeployment.EscrowAppID) || uint64(pay.Amount) != d.amount:
		return fmt.Errorf("not a payment of %d microAlgos to the escrow", d.amount)
	case pay.CloseRemainderTo != zero:
		return errors.New("a close-out")
	case pay.Fee != 0:
		return fmt.Errorf("a fee of %d microAlgos on the deposit payment", pay.Fee)
	case call.Type != types.ApplicationCallTx || uint64(call.ApplicationID) != mainnetDeployment.EscrowAppID || call.OnCompletion != onComplete:
		return errors.New("not the escrow's deposit call")
	case len(call.ApplicationArgs) != 1 || !bytes.Equal(call.ApplicationArgs[0], depositSelector):
		return errors.New("an escrow call other than depositMbr")
	case uint64(call.Fee) > d.maxFee:
		return fmt.Errorf("a fee of %d microAlgos on the deposit call, above %d", call.Fee, d.maxFee)
	}
	return nil
}
