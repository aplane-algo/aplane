// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// What a payer's account holds locked beyond its base minimum balance, from
// the ledger's rules (base 0.1 ALGO, 0.1 per asset) and the escrow's local
// schema of six uints: what opting in to USDC and to the escrow app adds to
// the minimum balance. The escrow figure is the SDK's depositOptInMBR.
const (
	baseMinBalance     = 100_000
	assetMinBalance    = 100_000
	escrowOptInBalance = 100_000 + 6*28_500
	// feeReserve is the ALGO the payer keeps for the fees it pays itself:
	// the deposit, standalone settles, protests and refunds.
	feeReserve = 100_000
	// chainReadWait bounds a command's chain reads.
	chainReadWait = 15 * time.Second
	// depositRounds is how many rounds the deposit waits to be confirmed.
	depositRounds = 10
)

// payerAccount is the payer's account as algod reports it.
type payerAccount struct {
	MicroAlgos uint64
	MinBalance uint64
	// USDC is nil when the payer has not opted in to USDC.
	USDC *uint64
	// EscrowOptedIn says whether the payer has the escrow app's local
	// state, its ticket pool.
	EscrowOptedIn bool
}

// escrowTerms are the escrow's figures for a ticket pool: what one ticket
// box locks, and the one-time quota term the pool must still cover (the
// SDK sizes a pool to both, and tops one up during turns when it falls
// short, which the payer signer refuses).
type escrowTerms struct {
	TicketMBR uint64
	QuotaDue  uint64
}

// payerChain reads the payer's state on mainnet, and makes its deposits:
// chainClient, or a test's.
type payerChain interface {
	account(ctx context.Context) (payerAccount, error)
	pool(ctx context.Context) (escrow.PayerDeposit, error)
	terms(ctx context.Context) (escrowTerms, error)
	params(ctx context.Context) (types.SuggestedParams, error)
	// deposit adds amount to the payer's pool, opting it in to the escrow
	// with it when optIn, through the SDK's group signed by signer, and
	// waits for the group to be confirmed. It returns the call's ID.
	deposit(ctx context.Context, amount uint64, optIn bool, signer transaction.TransactionSigner) (string, error)
}

// chainClient reads mainnet through the SDK's algod default endpoint,
// having checked that it is mainnet.
type chainClient struct {
	payer  string
	algod  algod.Client
	escrow *escrow.Client
}

var errNotMainnet = errors.New("the algod endpoint is not on Algorand mainnet")

func openChain(ctx context.Context, payer string) (payerChain, error) {
	cfg := algod.Config{Network: string(algod.NetworkMainnet)}
	if err := cfg.Resolve(); err != nil {
		return nil, err
	}
	ac, err := algod.NewClient(cfg.ResolvedEndpoint, cfg.ResolvedToken)
	if err != nil {
		return nil, err
	}
	params, err := ac.SuggestedParams(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the network: %w", err)
	}
	if string(params.GenesisHash) != string(mainnetDeployment.GenesisHash[:]) {
		return nil, errNotMainnet
	}
	ec, err := escrow.NewClient(mainnetDeployment.EscrowAppID, ac)
	if err != nil {
		return nil, err
	}
	return &chainClient{payer: payer, algod: ac, escrow: ec}, nil
}

func (c *chainClient) account(ctx context.Context) (payerAccount, error) {
	info, err := c.algod.SDKClient().AccountInformation(c.payer).Do(ctx)
	if err != nil {
		return payerAccount{}, err
	}
	acct := payerAccount{MicroAlgos: info.Amount, MinBalance: info.MinBalance}
	for _, h := range info.Assets {
		if h.AssetId == mainnetDeployment.USDCAssetID {
			amount := h.Amount
			acct.USDC = &amount
		}
	}
	for _, ls := range info.AppsLocalState {
		if ls.Id == mainnetDeployment.EscrowAppID {
			acct.EscrowOptedIn = true
		}
	}
	return acct, nil
}

func (c *chainClient) pool(ctx context.Context) (escrow.PayerDeposit, error) {
	return c.escrow.ReadPayerDeposit(ctx, c.payer)
}

func (c *chainClient) terms(ctx context.Context) (escrowTerms, error) {
	if err := c.escrow.RefreshConfig(ctx, c.escrow.AppAddr.String()); err != nil {
		return escrowTerms{}, err
	}
	if c.escrow.TicketMbr == 0 {
		return escrowTerms{}, errors.New("the escrow reports no ticket MBR")
	}
	return escrowTerms{TicketMBR: c.escrow.TicketMbr, QuotaDue: c.escrow.FreeQuotaMbrDueFor(ctx, c.payer)}, nil
}

func (c *chainClient) params(ctx context.Context) (types.SuggestedParams, error) {
	return c.algod.SuggestedParams(ctx)
}

func (c *chainClient) deposit(ctx context.Context, amount uint64, optIn bool, signer transaction.TransactionSigner) (string, error) {
	sent, err := c.escrow.ComposeDepositMbr(ctx, amount, optIn, signer, c.payer)
	if err != nil {
		return "", err
	}
	if _, err := transaction.WaitForConfirmation(c.algod.SDKClient(), sent.TxID, depositRounds, ctx); err != nil {
		return sent.TxID, fmt.Errorf("the deposit %s was sent but not seen confirmed: %w", sent.TxID, err)
	}
	return sent.TxID, nil
}

// payerView is one read of the payer's state; a part that could not be read
// keeps its error, so unknown is never shown as zero.
type payerView struct {
	Account    payerAccount
	AccountErr error
	Pool       escrow.PayerDeposit
	PoolErr    error
	Terms      escrowTerms
	TermsErr   error
}

func readPayer(ctx context.Context, chain payerChain) payerView {
	var v payerView
	v.Account, v.AccountErr = chain.account(ctx)
	v.Pool, v.PoolErr = chain.pool(ctx)
	v.Terms, v.TermsErr = chain.terms(ctx)
	return v
}

// poolTarget is what the payer's pool must hold so the SDK has one ticket
// slot and never tops it up: one ticket box and the quota term.
func (t escrowTerms) poolTarget() (uint64, error) {
	return addAll(t.TicketMBR, t.QuotaDue)
}

// algoShortfall is the ALGO the payer lacks for one ticket slot: its
// minimum balance with the USDC and escrow opt-ins, what the pool lacks of
// its target, and the fee reserve, against what it holds. It needs every
// part of the view.
func (v payerView) algoShortfall() (uint64, error) {
	if err := errors.Join(v.AccountErr, v.PoolErr, v.TermsErr); err != nil {
		return 0, err
	}
	minBalance := max(v.Account.MinBalance, baseMinBalance)
	var optIns uint64
	if v.Account.USDC == nil {
		optIns += assetMinBalance
	}
	if !v.Account.EscrowOptedIn {
		optIns += escrowOptInBalance
	}
	poolNeed, err := v.poolNeed()
	if err != nil {
		return 0, err
	}
	need, err := addAll(minBalance, optIns, poolNeed, feeReserve)
	if err != nil {
		return 0, err
	}
	if v.Account.MicroAlgos >= need {
		return 0, nil
	}
	return need - v.Account.MicroAlgos, nil
}

// poolNeed is what the payer's pool lacks of its target.
func (v payerView) poolNeed() (uint64, error) {
	if err := errors.Join(v.PoolErr, v.TermsErr); err != nil {
		return 0, err
	}
	target, err := v.Terms.poolTarget()
	if err != nil || v.Pool.AlgoBalance >= target {
		return 0, err
	}
	return target - v.Pool.AlgoBalance, nil
}

var errOverflow = errors.New("the amounts overflow")

func addAll(values ...uint64) (uint64, error) {
	var sum uint64
	for _, v := range values {
		next := sum + v
		if next < sum {
			return 0, errOverflow
		}
		sum = next
	}
	return sum, nil
}
