// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// A payer that has done nothing: an empty account, no pool.
func emptyPayer() payerView {
	return payerView{Terms: escrowTerms{TicketMBR: 115_300}}
}

// A payer set up for one slot with what it needs and no more.
func readyPayer() payerView {
	usdc := uint64(2_500_000)
	return payerView{
		Account: payerAccount{MicroAlgos: 100_000 + 100_000 + 271_000 + feeReserve, MinBalance: 100_000 + 100_000 + 271_000, USDC: &usdc, EscrowOptedIn: true},
		Pool:    escrow.PayerDeposit{AlgoBalance: 115_300},
		Terms:   escrowTerms{TicketMBR: 115_300},
	}
}

func TestTheShortfallCoversOneSlotFromNothing(t *testing.T) {
	cases := map[string]struct {
		view payerView
		want uint64
	}{
		"an empty payer": {emptyPayer(), 100_000 + 100_000 + 271_000 + 115_300 + depositFees + feeReserve},
		"a ready payer":  {readyPayer(), 0},
		"the quota term still due": {func() payerView {
			v := readyPayer()
			v.Terms.QuotaDue = 20_000
			return v
		}(), 20_000 + depositFees},
		"opted in to USDC only": {func() payerView {
			v := emptyPayer()
			usdc := uint64(0)
			v.Account = payerAccount{MicroAlgos: 150_000, MinBalance: 200_000, USDC: &usdc}
			return v
		}(), 200_000 + 271_000 + 115_300 + depositFees + feeReserve - 150_000},
		"a pool above its target": {func() payerView {
			v := readyPayer()
			v.Pool.AlgoBalance = 1_000_000
			v.Account.MicroAlgos -= 1
			return v
		}(), 1},
		"more than enough": {func() payerView {
			v := emptyPayer()
			v.Account.MicroAlgos = 10_000_000
			return v
		}(), 0},
	}
	for name, c := range cases {
		got, err := c.view.algoShortfall()
		if err != nil || got != c.want {
			t.Errorf("%s: %d, %v; want %d", name, got, err, c.want)
		}
	}
}

func TestTheShortfallNeedsEveryRead(t *testing.T) {
	for name, edit := range map[string]func(*payerView){
		"the account": func(v *payerView) { v.AccountErr = errors.New("down") },
		"the pool":    func(v *payerView) { v.PoolErr = errors.New("down") },
		"the terms":   func(v *payerView) { v.TermsErr = errors.New("down") },
		"an overflow": func(v *payerView) { v.Terms.QuotaDue = ^uint64(0) },
	} {
		v := readyPayer()
		edit(&v)
		if _, err := v.algoShortfall(); err == nil {
			t.Errorf("%s: a shortfall without it", name)
		}
	}
}

func TestStatusSaysWhatIsUnknown(t *testing.T) {
	cases := map[string]struct {
		view payerView
		want []string
	}{
		"ready": {readyPayer(), []string{
			"ALGO:        0.571, 0.471 of it held as minimum balance",
			"USDC:        2.50",
			"Ticket pool: 0.1153 ALGO, 0 tickets open",
			"Funding:     ALGO enough for one ticket slot",
		}},
		"closed": {emptyPayer(), []string{
			"Account:     closed, as zs withdraw all leaves it, or never funded: it holds nothing\n",
			"Ticket pool: not set up",
			"Funding:     0.6883 ALGO short of one ticket slot",
		}},
		"the pool unread": {func() payerView {
			v := readyPayer()
			v.PoolErr = errors.New("simulate failed")
			return v
		}(), []string{"USDC:        2.50", "Ticket pool: unknown: simulate failed", "Funding:     unknown"}},
		"the account unread": {func() payerView {
			v := readyPayer()
			v.AccountErr = errors.New("timeout")
			return v
		}(), []string{"ALGO:        unknown: timeout", "USDC:        unknown", "Ticket pool: 0.1153 ALGO", "Funding:     unknown"}},
	}
	for name, c := range cases {
		text := c.view.text()
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: lacks %q:\n%s", name, want, text)
			}
		}
	}
}

// zs status on a payer zs withdraw all closed says it is closed, not what
// minimum balance an account it no longer has would hold.
func TestStatusSaysAClosedPayerIsClosed(t *testing.T) {
	closed := emptyPayer()
	if text := closed.text(); strings.Contains(text, "ALGO:") || strings.Contains(text, "USDC:") || !strings.HasPrefix(text, "Account:     closed") {
		t.Fatalf("a closed payer:\n%s", text)
	}
	if text := readyPayer().text(); strings.Contains(text, "closed") {
		t.Fatalf("an open payer:\n%s", text)
	}
}

// A refund's or settle's evidence is only the escrow's USDC transfers: to
// the payer, and to anyone.
func TestUSDCPaidCountsTheEscrowsUSDCToThePayer(t *testing.T) {
	payer := mustAddress(testPayer)
	app := crypto.GetApplicationAddress(mainnetDeployment.EscrowAppID)
	usdc := types.AssetIndex(mainnetDeployment.USDCAssetID)
	inner := func(edit func(*types.Transaction)) models.PendingTransactionResponse {
		txn := types.Transaction{Type: types.AssetTransferTx, Header: types.Header{Sender: app},
			AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: usdc, AssetAmount: 100, AssetReceiver: payer}}
		edit(&txn)
		return models.PendingTransactionResponse{Transaction: types.SignedTxn{Txn: txn}}
	}
	toPayer, total := usdcPaid([]models.PendingTransactionResponse{
		inner(func(*types.Transaction) {}),
		inner(func(t *types.Transaction) { t.AssetAmount = 50 }),
		inner(func(t *types.Transaction) { t.AssetReceiver = funder }),
		inner(func(t *types.Transaction) { t.XferAsset++ }),
		inner(func(t *types.Transaction) { t.Sender = funder }),
		inner(func(t *types.Transaction) { t.AssetSender = funder }),
		inner(func(t *types.Transaction) { t.Type = types.PaymentTx }),
	}, testPayer)
	if toPayer != 150 || total != 250 {
		t.Fatalf("usdcPaid = %d to the payer, %d in all; want 150 and 250", toPayer, total)
	}
}

// Funding sends the deposit's fees with the pool's need, so the deposit
// leaves the payer its whole fee reserve: it lacks nothing after it.
func TestAFundedPayerLacksNothingAfterItsDeposit(t *testing.T) {
	v := funded()
	if short, err := v.algoShortfall(); err != nil || short != 0 {
		t.Fatalf("before the deposit: %d, %v", short, err)
	}
	need, err := v.poolNeed()
	if err != nil || need == 0 {
		t.Fatalf("pool need %d, %v", need, err)
	}
	v.Account.MicroAlgos -= need + depositFees
	v.Account.MinBalance = 100_000 + 100_000 + 271_000
	v.Account.EscrowOptedIn = true
	v.Pool.AlgoBalance += need
	if short, err := v.algoShortfall(); err != nil || short != 0 {
		t.Fatalf("after the deposit: %d, %v", short, err)
	}
}
