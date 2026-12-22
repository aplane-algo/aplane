// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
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
	// standalone settles, protests and refunds.
	feeReserve = 100_000
	// depositFees is what the deposit into the pool costs the payer: the
	// SDK's depositMbr group, two transactions at the minimum fee. Funding
	// sends it beside the deposit so the deposit leaves the reserve whole.
	depositFees = 2 * transaction.MinTxnFee
	// chainReadWait bounds a command's chain reads.
	chainReadWait = 15 * time.Second
	// confirmRounds is how many rounds a payer transaction is waited on to
	// be confirmed.
	confirmRounds = 10
)

// payerAccount is the payer's account as algod reports it.
type payerAccount struct {
	MicroAlgos uint64
	MinBalance uint64
	// USDC is nil when the payer has not opted in to USDC.
	USDC *uint64
	// USDCFrozen says the payer's USDC holding is frozen: it can neither
	// send nor receive.
	USDCFrozen bool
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
	// ticket reads the box of a ticket the ledger names; nil when there is
	// none.
	ticket(ctx context.Context, id string) (*escrow.TicketRecord, error)
	// liveTickets reads every ticket box of the escrow and returns the
	// payer's, with how many boxes could not be read, whose payer is
	// unknown.
	liveTickets(ctx context.Context) ([]escrow.TicketBox, int, error)
	// holdsUSDC reports whether an account can receive USDC: it holds the
	// asset, unfrozen.
	holdsUSDC(ctx context.Context, address string) (bool, error)
	// refund sends refundInactive for a ticket through signer and waits for
	// it to be confirmed. It returns the call's ID and the USDC its inner
	// transfers paid the payer.
	refund(ctx context.Context, idRaw []byte, box escrow.TicketRecord, signer transaction.TransactionSigner) (string, uint64, error)
	// settled waits for the settle txID to be confirmed and returns the
	// USDC its escrow inner transfers paid the payer, and paid in all.
	settled(ctx context.Context, txID string) (toPayer, total uint64, err error)
	// closeDeposit closes the payer's ticket pool through signer and waits
	// for it to be confirmed.
	closeDeposit(ctx context.Context, signer transaction.TransactionSigner) (string, error)
	// send submits a signed transaction and waits for it to be confirmed.
	send(ctx context.Context, signed []byte) (string, error)
}

// chainClient reads mainnet through the SDK's algod default endpoint,
// having checked that it is mainnet.
type chainClient struct {
	payer  string
	algod  algod.Client
	escrow *escrow.Client
}

var errNotMainnet = errors.New("the algod endpoint is not on Algorand mainnet")

// mainnetAlgod is the SDK's default mainnet algod endpoint, checked by its
// genesis hash to be mainnet.
func mainnetAlgod(ctx context.Context) (algod.Client, error) {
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
	return ac, nil
}

func openChain(ctx context.Context, payer string) (payerChain, error) {
	ac, err := mainnetAlgod(ctx)
	if err != nil {
		return nil, err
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
			acct.USDC, acct.USDCFrozen = &amount, h.IsFrozen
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
	_, err = c.confirm(ctx, sent.TxID)
	return sent.TxID, err
}

func (c *chainClient) ticket(ctx context.Context, id string) (*escrow.TicketRecord, error) {
	raw, err := base64.StdEncoding.DecodeString(id)
	if err != nil {
		return nil, fmt.Errorf("ticket ID %q: %w", id, err)
	}
	return c.escrow.ReadTicketBox(ctx, raw)
}

func (c *chainClient) liveTickets(ctx context.Context) ([]escrow.TicketBox, int, error) {
	fetch, err := c.escrow.FetchAllTickets(ctx)
	if err != nil {
		return nil, 0, err
	}
	var mine []escrow.TicketBox
	for _, t := range fetch.Tickets {
		if t.Record.PayerAddr == c.payer {
			mine = append(mine, t)
		}
	}
	return mine, len(fetch.Unreadable), nil
}

func (c *chainClient) holdsUSDC(ctx context.Context, address string) (bool, error) {
	info, err := c.algod.SDKClient().AccountAssetInformation(address, mainnetDeployment.USDCAssetID).Do(ctx)
	var notFound common.NotFound
	if errors.As(err, &notFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !info.AssetHolding.IsFrozen, nil
}

func (c *chainClient) refund(ctx context.Context, idRaw []byte, box escrow.TicketRecord, signer transaction.TransactionSigner) (string, uint64, error) {
	sent, err := c.escrow.ComposeRefundInactive(ctx, escrow.RefundInactiveArgs{
		TicketIDRaw: idRaw, OperatorID: box.OperatorID, NodeID: box.NodeID, PayerAddr: c.payer,
	}, signer, c.payer)
	if err != nil {
		return "", 0, err
	}
	info, err := c.confirm(ctx, sent.TxID)
	if err != nil {
		return sent.TxID, 0, err
	}
	paid, _ := usdcPaid(info.InnerTxns, c.payer)
	return sent.TxID, paid, nil
}

func (c *chainClient) settled(ctx context.Context, txID string) (uint64, uint64, error) {
	info, err := c.confirm(ctx, txID)
	if err != nil {
		return 0, 0, err
	}
	toPayer, total := usdcPaid(info.InnerTxns, c.payer)
	return toPayer, total, nil
}

// usdcPaid is the USDC the escrow's inner transfers paid to address, and
// paid in all.
func usdcPaid(inner []models.PendingTransactionResponse, address string) (toAddress, total uint64) {
	escrowAddress := crypto.GetApplicationAddress(mainnetDeployment.EscrowAppID)
	for _, t := range inner {
		txn := t.Transaction.Txn
		if txn.Type != types.AssetTransferTx || txn.Sender != escrowAddress || !txn.AssetSender.IsZero() ||
			uint64(txn.XferAsset) != mainnetDeployment.USDCAssetID {
			continue
		}
		total = saturatingAdd(total, txn.AssetAmount)
		if txn.AssetReceiver.String() == address {
			toAddress = saturatingAdd(toAddress, txn.AssetAmount)
		}
	}
	return toAddress, total
}

func (c *chainClient) closeDeposit(ctx context.Context, signer transaction.TransactionSigner) (string, error) {
	sent, err := c.escrow.ComposeCloseDeposit(ctx, signer, c.payer)
	if err != nil {
		return "", err
	}
	_, err = c.confirm(ctx, sent.TxID)
	return sent.TxID, err
}

func (c *chainClient) send(ctx context.Context, signed []byte) (string, error) {
	txid, err := c.algod.SDKClient().SendRawTransaction(signed).Do(ctx)
	if err != nil {
		return "", err
	}
	_, err = c.confirm(ctx, txid)
	return txid, err
}

// confirm waits for a sent transaction to be confirmed.
func (c *chainClient) confirm(ctx context.Context, txid string) (models.PendingTransactionInfoResponse, error) {
	info, err := transaction.WaitForConfirmation(c.algod.SDKClient(), txid, confirmRounds, ctx)
	if err != nil {
		return info, fmt.Errorf("%s was sent but not seen confirmed: %w", txid, err)
	}
	return info, nil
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

// closed reports a payer whose account was read and holds nothing and no
// escrow opt-in: one zs withdraw all closed, or never funded.
func (v payerView) closed() bool {
	return v.AccountErr == nil && v.Account.MicroAlgos == 0 && !v.Account.EscrowOptedIn
}

// poolTarget is what the payer's pool must hold so the SDK has one ticket
// slot and never tops it up: one ticket box and the quota term.
func (t escrowTerms) poolTarget() (uint64, error) {
	return addAll(t.TicketMBR, t.QuotaDue)
}

// algoShortfall is the ALGO the payer lacks for one ticket slot: its
// minimum balance with the USDC and escrow opt-ins, what the pool lacks of
// its target with the deposit's fees, and the fee reserve, against what it
// holds. It needs every part of the view.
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
	var fees uint64
	if poolNeed > 0 {
		fees = depositFees
	}
	need, err := addAll(minBalance, optIns, poolNeed, fees, feeReserve)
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
