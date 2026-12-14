// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// withdrawWait bounds a withdrawal's reads and the transactions it sends
// and waits on; the host waits 60 seconds for an answer.
const withdrawWait = 50 * time.Second

// withdrawal is what both withdrawals read: the payer, its destination,
// which the host resolved to an account the signer signs for, the chain,
// its parameters and the payer's state.
type withdrawal struct {
	payer types.Address
	to    string
	chain payerChain
	sp    types.SuggestedParams
	view  payerView
}

// openWithdrawal reads what a withdrawal to to needs.
func (s *server) openWithdrawal(ctx context.Context, params executeParams, to string) (*withdrawal, error) {
	if err := s.transferCheck(params); err != nil {
		return nil, err
	}
	dest, err := types.DecodeAddress(to)
	if err != nil {
		return nil, fmt.Errorf("%q is not an address", to)
	}
	payer, err := types.DecodeAddress(s.state.settings.Payer)
	if err != nil {
		return nil, err
	}
	if dest == payer {
		return nil, errors.New("the payer cannot withdraw to itself")
	}
	chain, err := s.openChain(ctx, payer.String())
	if err != nil {
		return nil, fmt.Errorf("could not reach mainnet: %w", err)
	}
	sp, err := chain.params(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read the network's parameters: %w", err)
	}
	view := readPayer(ctx, chain)
	if view.AccountErr != nil {
		return nil, fmt.Errorf("could not read the payer: %w", view.AccountErr)
	}
	return &withdrawal{payer: payer, to: to, chain: chain, sp: sp, view: view}, nil
}

// receivesUSDC refuses a destination that cannot take USDC.
func (w *withdrawal) receivesUSDC(ctx context.Context) error {
	ok, err := w.chain.holdsUSDC(ctx, w.to)
	switch {
	case err != nil:
		return fmt.Errorf("could not read %s: %w", w.to, err)
	case !ok:
		return fmt.Errorf("%s cannot receive USDC: it has not opted in to USDC, or its USDC is frozen", w.to)
	}
	return nil
}

// send signs a transaction the withdrawal built and sends it, waiting for
// it to be confirmed.
func (s *server) send(ctx context.Context, w *withdrawal, build func(types.SuggestedParams) (types.Transaction, error)) (string, error) {
	txn, err := payerPayment(w.sp, build)
	if err != nil {
		return "", err
	}
	_, signed, err := s.state.payerSigner().sign(txn)
	if err != nil {
		return "", err
	}
	return w.chain.send(ctx, signed)
}

// withdraw answers zs withdraw <amount> usdc to <account>: once the person
// confirms it, the payer sends that USDC, if it still holds it and the
// ALGO for the fee.
func (s *server) withdraw(params executeParams, amountText, to string) executeResult {
	usdc, err := parseUSDC(amountText)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	if usdc == 0 {
		return executeResult{Message: "name an amount of USDC above zero"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), withdrawWait)
	defer cancel()
	w, err := s.openWithdrawal(ctx, params, to)
	if err == nil {
		err = w.checkUSDC(usdc)
	}
	if err == nil {
		err = w.receivesUSDC(ctx)
	}
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	fee := minFee(w.sp)
	if s.confirmedTransfer(params) == nil {
		return s.proposeTransfer(params, transferOperation{kind: transferWithdraw},
			payerTransfer{Kind: transferWithdraw, To: to, Asset: baseUnitsText(usdc), Fees: baseUnitsText(fee)}, nil)
	}
	txid, err := s.send(ctx, w, func(sp types.SuggestedParams) (types.Transaction, error) {
		return transaction.MakeAssetTransferTxn(w.payer.String(), to, usdc, nil, sp, "", mainnetDeployment.USDCAssetID)
	})
	if err != nil {
		return executeResult{Message: "the withdrawal failed: " + err.Error()}
	}
	return executeResult{Success: true, Message: fmt.Sprintf("Withdrew %s USDC from the payer to %s (%s).", formatUSDC(usdc), to, txid)}
}

// checkUSDC refuses a USDC withdrawal the payer cannot make.
func (w *withdrawal) checkUSDC(usdc uint64) error {
	acct := w.view.Account
	switch {
	case acct.USDC == nil:
		return errors.New("the payer holds no USDC")
	case *acct.USDC < usdc:
		return fmt.Errorf("the payer holds %s USDC", formatUSDC(*acct.USDC))
	case acct.USDCFrozen:
		return errors.New("the payer's USDC is frozen")
	case acct.MicroAlgos < saturatingAdd(max(acct.MinBalance, baseMinBalance), minFee(w.sp)):
		return errors.New("the payer lacks the ALGO for the fee")
	}
	return nil
}

// drainTerms are what zs withdraw all moves and pays: the ALGO in the
// payer's account and pool, its USDC, and the fees of closing its pool, its
// USDC holding and its account.
type drainTerms struct {
	algo, usdc, fees uint64
	// pool and holding say whether the payer has a pool and a USDC holding
	// to close.
	pool, holding bool
}

// drainTerms refuses a payer that cannot be closed yet: one with tickets
// still open, which keep its pool open, or with frozen USDC.
func (w *withdrawal) drainTerms() (drainTerms, error) {
	acct, fee := w.view.Account, minFee(w.sp)
	t := drainTerms{algo: acct.MicroAlgos, fees: fee, pool: acct.EscrowOptedIn, holding: acct.USDC != nil}
	if t.pool {
		switch {
		case w.view.PoolErr != nil:
			return t, fmt.Errorf("could not read the payer's ticket pool: %w", w.view.PoolErr)
		case w.view.Pool.OpenTickets > 0:
			return t, fmt.Errorf("%d tickets are still open, and the ticket pool closes only once they settle or are refunded: see zs recover", w.view.Pool.OpenTickets)
		}
		t.algo = saturatingAdd(t.algo, w.view.Pool.AlgoBalance)
		t.fees += 2 * fee
	}
	if t.holding {
		if acct.USDCFrozen {
			return t, errors.New("the payer's USDC is frozen")
		}
		t.usdc = *acct.USDC
		t.fees += fee
	}
	return t, nil
}

// withdrawAll answers zs withdraw all to <account>: once the person
// confirms it, the payer closes its ticket pool, sends all its USDC and
// closes its holding, then sends all its ALGO and closes its account, all
// to the account named. The payer's key stays.
func (s *server) withdrawAll(params executeParams, to string) executeResult {
	ctx, cancel := context.WithTimeout(context.Background(), withdrawWait)
	defer cancel()
	w, err := s.openWithdrawal(ctx, params, to)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	terms, err := w.drainTerms()
	if err == nil && terms.holding {
		err = w.receivesUSDC(ctx)
	}
	if err != nil {
		return executeResult{Message: "cannot withdraw everything: " + err.Error()}
	}
	if terms.algo == 0 {
		return executeResult{Success: true, Message: "The payer's account is empty; there is nothing to withdraw."}
	}
	if s.confirmedTransfer(params) == nil {
		transfer := payerTransfer{Kind: transferWithdraw, To: to, Algo: baseUnitsText(terms.algo), Fees: baseUnitsText(terms.fees), CloseAll: true}
		if terms.holding {
			transfer.Asset = baseUnitsText(terms.usdc)
		}
		return s.proposeTransfer(params, transferOperation{kind: transferWithdraw}, transfer,
			&presentation{Title: "Close the ZeroSignal payer", Summary: "Each step is confirmed on chain before the next. The payer's key stays in " + s.state.payerPath() + ", and zs fund funds it again."})
	}
	return s.drain(ctx, w, terms)
}

// drain closes the payer step by step, each confirmed before the next. A
// failed step stops it; what is done stays done, and running it again
// finishes.
func (s *server) drain(ctx context.Context, w *withdrawal, terms drainTerms) executeResult {
	var done []string
	stop := func(step string, err error) executeResult {
		return executeResult{Message: strings.Join(append(done, step+" failed: "+err.Error(), "Run zs withdraw all to "+w.to+" again to finish."), "\n")}
	}
	if terms.pool {
		txid, err := w.chain.closeDeposit(ctx, closeSigner(w.payer, s.state.payerSigner().sign))
		if err != nil {
			return stop("Closing the ticket pool", err)
		}
		done = append(done, "Closed the ticket pool, which returned its ALGO to the payer ("+txid+").")
	}
	acct, err := w.chain.account(ctx)
	if err != nil {
		return stop("Reading the payer", err)
	}
	if acct.USDC != nil {
		usdc := *acct.USDC
		txid, err := s.send(ctx, w, func(sp types.SuggestedParams) (types.Transaction, error) {
			return transaction.MakeAssetTransferTxn(w.payer.String(), w.to, usdc, nil, sp, w.to, mainnetDeployment.USDCAssetID)
		})
		if err != nil {
			return stop("Sending the USDC", err)
		}
		done = append(done, fmt.Sprintf("Sent all %s USDC to %s and closed the payer's USDC holding (%s).", formatUSDC(usdc), w.to, txid))
		if acct, err = w.chain.account(ctx); err != nil {
			return stop("Reading the payer", err)
		}
	}
	if acct.EscrowOptedIn || acct.USDC != nil || acct.MinBalance > baseMinBalance {
		return stop("Closing the account", errors.New("the payer still holds more than ALGO"))
	}
	txid, err := s.send(ctx, w, func(sp types.SuggestedParams) (types.Transaction, error) {
		return transaction.MakePaymentTxn(w.payer.String(), w.to, 0, nil, w.to, sp)
	})
	if err != nil {
		return stop("Sending the ALGO", err)
	}
	done = append(done, fmt.Sprintf("Sent all the payer's ALGO to %s and closed its account (%s).", w.to, txid),
		"The payer's key stays in "+s.state.payerPath()+", and zs fund funds it again.")
	return executeResult{Success: true, Message: strings.Join(done, "\n")}
}
