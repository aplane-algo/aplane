// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

var (
	mainnetParams = types.SuggestedParams{
		FirstRoundValid: 1000,
		LastRoundValid:  2000,
		GenesisID:       "mainnet-v1.0",
		GenesisHash:     mainnetDeployment.GenesisHash[:],
		MinFee:          1000,
	}
	funder = mustAddress("2QRLOWO5DOZQ7P7WI7W6JIKRXAZSVHVFM37B73FZQFSGQX3WBBVV3EYRYI")
)

func mustAddress(text string) types.Address {
	a, err := types.DecodeAddress(text)
	if err != nil {
		panic(err)
	}
	return a
}

// stubChain is the payer's state on a chain, and what the payer sends:
// escrow calls through the signer as the SDK composes them, and signed
// transactions, which change the payer's account as the ledger would.
type stubChain struct {
	payer      string
	view       payerView
	depositErr error
	deposits   []stubDeposit

	// boxes are the ticket boxes by ledger ID; a missing one is absent.
	boxes   map[string]*escrow.TicketRecord
	boxErrs map[string]error
	// live is what liveTickets finds, with unreadable boxes.
	live       []escrow.TicketBox
	unreadable int
	liveErr    error
	// poolAfter, when set, is the pool read after liveTickets.
	poolAfter *escrow.PayerDeposit
	// holders are the accounts that can receive USDC.
	holders map[string]bool
	holdErr error

	refunds   []stubCall
	refundErr error
	// refundPaid is what a refund pays the payer; nil pays its MaxPrice.
	refundPaid *uint64
	closes     []stubCall
	closeErr   error
	sent       []types.SignedTxn
	// sendErrs fail sends in turn; a nil entry lets one through.
	sendErrs []error
	// minFee, when set, is the network's minimum fee in place of
	// mainnetParams'. callFee, when set, is the fee the SDK composes an
	// escrow call at, in place of twice the minimum.
	minFee, callFee uint64
	// afterClose, when set, changes the payer once its pool closes,
	// afterRefund once a refund is made, and afterSend once a payer
	// transaction is sent.
	afterClose, afterRefund, afterSend func(*payerView)
	// afterPool, when set, runs after each read of the pool.
	afterPool func(*stubChain)
	// poolReads counts the reads of the pool.
	poolReads int
}

func (c *stubChain) composedCallFee() uint64 {
	if c.callFee != 0 {
		return c.callFee
	}
	sp, _ := c.params(context.Background())
	return 2 * sp.MinFee
}

// stubCall is an escrow call the signer signed.
type stubCall struct {
	txn    types.Transaction
	signed []byte
}

type stubDeposit struct {
	amount uint64
	optIn  bool
	signed [][]byte
}

func (c *stubChain) account(context.Context) (payerAccount, error) {
	return c.view.Account, c.view.AccountErr
}
func (c *stubChain) pool(context.Context) (escrow.PayerDeposit, error) {
	c.poolReads++
	pool, err := c.view.Pool, c.view.PoolErr
	if c.afterPool != nil {
		c.afterPool(c)
	}
	return pool, err
}
func (c *stubChain) terms(context.Context) (escrowTerms, error) {
	return c.view.Terms, c.view.TermsErr
}
func (c *stubChain) params(context.Context) (types.SuggestedParams, error) {
	sp := mainnetParams
	if c.minFee != 0 {
		sp.MinFee = c.minFee
	}
	return sp, nil
}

// deposit signs the deposit group as the SDK composes it.
func (c *stubChain) deposit(_ context.Context, amount uint64, optIn bool, signer transaction.TransactionSigner) (string, error) {
	if c.depositErr != nil {
		return "", c.depositErr
	}
	atc := depositComposer(c.payer, amount, optIn, c.composedCallFee(), signer)
	signed, err := atc.GatherSignatures()
	if err != nil {
		return "", err
	}
	c.deposits = append(c.deposits, stubDeposit{amount: amount, optIn: optIn, signed: signed})
	return "DEPOSITTXID", nil
}

func (c *stubChain) ticket(_ context.Context, id string) (*escrow.TicketRecord, error) {
	if err := c.boxErrs[id]; err != nil {
		return nil, err
	}
	return c.boxes[id], nil
}

func (c *stubChain) liveTickets(context.Context) ([]escrow.TicketBox, int, error) {
	if c.poolAfter != nil {
		c.view.Pool = *c.poolAfter
	}
	return c.live, c.unreadable, c.liveErr
}

func (c *stubChain) holdsUSDC(_ context.Context, address string) (bool, error) {
	if address == c.payer {
		acct := c.view.Account
		return c.view.AccountErr == nil && acct.USDC != nil && !acct.USDCFrozen, c.holdErr
	}
	return c.holders[address], c.holdErr
}

// refund signs refundInactive as the SDK composes it, and pays the payer.
func (c *stubChain) refund(_ context.Context, idRaw []byte, box escrow.TicketRecord, signer transaction.TransactionSigner) (string, uint64, error) {
	if c.refundErr != nil {
		return "", 0, c.refundErr
	}
	call, err := signCall(c.payer, "refundInactive", []any{idRaw}, types.NoOpOC, c.composedCallFee(), signer)
	if err != nil {
		return "", 0, err
	}
	c.refunds = append(c.refunds, call)
	if c.afterRefund != nil {
		c.afterRefund(&c.view)
	}
	delete(c.boxes, base64.StdEncoding.EncodeToString(idRaw))
	paid := box.MaxPrice
	if c.refundPaid != nil {
		paid = *c.refundPaid
	}
	return crypto.GetTxID(call.txn), paid, nil
}

// settled is a turn's, which the stub never runs.
func (c *stubChain) settled(context.Context, string) (uint64, uint64, error) {
	return 0, 0, errors.New("no settles in the stub chain")
}

// closeDeposit signs closeDeposit as the SDK composes it, and returns the
// pool's ALGO to the payer.
func (c *stubChain) closeDeposit(_ context.Context, signer transaction.TransactionSigner) (string, error) {
	if c.closeErr != nil {
		return "", c.closeErr
	}
	call, err := signCall(c.payer, "closeDeposit", nil, types.CloseOutOC, c.composedCallFee(), signer)
	if err != nil {
		return "", err
	}
	c.closes = append(c.closes, call)
	acct := &c.view.Account
	acct.MicroAlgos += c.view.Pool.AlgoBalance - min(c.view.Pool.AlgoBalance+acct.MicroAlgos, uint64(call.txn.Fee))
	acct.MinBalance -= escrowOptInBalance
	acct.EscrowOptedIn = false
	c.view.Pool = escrow.PayerDeposit{}
	if c.afterClose != nil {
		c.afterClose(&c.view)
	}
	return crypto.GetTxID(call.txn), nil
}

// send takes a signed payer transaction and closes what it closes.
func (c *stubChain) send(_ context.Context, signed []byte) (string, error) {
	if len(c.sendErrs) > 0 {
		err := c.sendErrs[0]
		c.sendErrs = c.sendErrs[1:]
		if err != nil {
			return "", err
		}
	}
	var stx types.SignedTxn
	if err := msgpack.Decode(signed, &stx); err != nil {
		return "", err
	}
	c.sent = append(c.sent, stx)
	acct, txn := &c.view.Account, stx.Txn
	acct.MicroAlgos -= min(acct.MicroAlgos, uint64(txn.Fee))
	switch {
	case !txn.AssetCloseTo.IsZero():
		acct.USDC, acct.MinBalance = nil, acct.MinBalance-assetMinBalance
	case txn.Type == types.AssetTransferTx:
		*acct.USDC -= txn.AssetAmount
	case !txn.CloseRemainderTo.IsZero():
		acct.MicroAlgos, acct.MinBalance = 0, 0
	}
	if c.afterSend != nil {
		c.afterSend(&c.view)
	}
	return crypto.GetTxID(txn), nil
}

// signCall composes an escrow call as the SDK's single-call path does, up
// to its submission, at fee, and signs it with signer.
func signCall(payer, name string, args []any, onComplete types.OnCompletion, fee uint64, signer transaction.TransactionSigner) (stubCall, error) {
	method, err := escrow.MethodByName(name)
	if err != nil {
		return stubCall{}, err
	}
	sp := mainnetParams
	sp.FlatFee = true
	sp.Fee = types.MicroAlgos(fee)
	atc := transaction.AtomicTransactionComposer{}
	if err := atc.AddMethodCall(transaction.AddMethodCallParams{
		AppID:           mainnetDeployment.EscrowAppID,
		Method:          method,
		Sender:          mustAddress(payer),
		SuggestedParams: sp,
		OnComplete:      onComplete,
		Signer:          signer,
		MethodArgs:      args,
		BoxReferences:   escrow.WithReadBudget(nil),
	}); err != nil {
		return stubCall{}, err
	}
	built, err := atc.BuildGroup()
	if err != nil {
		return stubCall{}, err
	}
	signed, err := atc.GatherSignatures()
	if err != nil {
		return stubCall{}, err
	}
	if len(signed) != 1 {
		return stubCall{}, errors.New("not one call")
	}
	return stubCall{txn: built[0].Txn, signed: signed[0]}, nil
}

// depositComposer composes the deposit as escrow.Client.ComposeDepositMbr
// does, up to its submission.
func depositComposer(payer string, amount uint64, optIn bool, callFee uint64, signer transaction.TransactionSigner) *transaction.AtomicTransactionComposer {
	sp := mainnetParams
	pay, err := transaction.MakePaymentTxn(payer, crypto.GetApplicationAddress(mainnetDeployment.EscrowAppID).String(), amount, nil, "", sp)
	if err != nil {
		panic(err)
	}
	pay.Fee = 0
	method, err := escrow.MethodByName("depositMbr")
	if err != nil {
		panic(err)
	}
	onComplete := types.NoOpOC
	if optIn {
		onComplete = types.OptInOC
	}
	sp.FlatFee = true
	sp.Fee = types.MicroAlgos(callFee)
	atc := &transaction.AtomicTransactionComposer{}
	if err := atc.AddMethodCall(transaction.AddMethodCallParams{
		AppID:           mainnetDeployment.EscrowAppID,
		Method:          method,
		Sender:          mustAddress(payer),
		SuggestedParams: sp,
		OnComplete:      onComplete,
		Signer:          signer,
		MethodArgs:      []any{transaction.TransactionWithSigner{Txn: pay, Signer: signer}},
		BoxReferences:   escrow.WithReadBudget(nil),
	}); err != nil {
		panic(err)
	}
	if _, err := atc.BuildGroup(); err != nil {
		panic(err)
	}
	return atc
}

// fundServer is an initialized server over chain.
// quietChain reaches a chain where the payer is ready and has no open
// ticket, so the check before a turn's first admission passes.
func quietChain(_ context.Context, payer string) (payerChain, error) {
	return &stubChain{payer: payer, view: readyPayer()}, nil
}

func fundServer(t *testing.T, view payerView) (*server, *stubChain) {
	t.Helper()
	srv := settingsServer(t)
	chain := &stubChain{payer: srv.state.settings.Payer, view: view}
	srv.openChain = func(context.Context, string) (payerChain, error) { return chain, nil }
	return srv, chain
}
