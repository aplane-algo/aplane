// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// withdrawServer is a set-up payer whose destination, funder, takes USDC.
func withdrawServer(t *testing.T, view payerView) (*server, *stubChain) {
	t.Helper()
	srv, chain := recoverServer(t, view)
	chain.holders[funder.String()] = true
	return srv, chain
}

func withdrawCmd(amount string) []string {
	return []string{"withdraw", amount, "usdc", "to", funder.String()}
}

func withdrawAllCmd() []string {
	return []string{"withdraw", "all", "to", funder.String()}
}

func TestWithdrawSendsUSDCOnConfirmation(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawCmd("1.5")...))
	want := payerTransfer{Kind: transferWithdraw, To: funder.String(), Asset: "1500000", Fees: "1000"}
	if !first.Success || first.Confirm == nil || *first.Confirm.Transfer != want {
		t.Fatalf("withdraw = %+v", first)
	}
	if len(chain.sent) != 0 {
		t.Fatal("sent before the confirmation")
	}
	done := srv.execute(confirmed(t, first, withdrawCmd("1.5")...))
	if !done.Success || !strings.Contains(done.Message, "Withdrew 1.50 USDC from the payer to "+funder.String()) || len(chain.sent) != 1 {
		t.Fatalf("confirmed = %+v, %d sent", done, len(chain.sent))
	}
	txn := chain.sent[0].Txn
	payer := mustAddress(srv.state.settings.Payer)
	switch {
	case txn.Type != types.AssetTransferTx || txn.Sender != payer || txn.AssetReceiver != funder:
		t.Fatalf("sent %+v", txn)
	case uint64(txn.XferAsset) != mainnetDeployment.USDCAssetID || txn.AssetAmount != 1_500_000 || txn.Fee != 1000:
		t.Fatalf("sent %d of asset %d at fee %d", txn.AssetAmount, txn.XferAsset, txn.Fee)
	case !txn.AssetCloseTo.IsZero() || !txn.CloseRemainderTo.IsZero() || !txn.RekeyTo.IsZero() || txn.GenesisHash != mainnetDeployment.GenesisHash:
		t.Fatalf("sent %+v", txn)
	}
	wantSignedByPayer(t, srv, msgpack.Encode(chain.sent[0]))
	*chain.view.Account.USDC = 2_500_000
	if again := srv.execute(confirmed(t, first, withdrawCmd("1.5")...)); again.Confirm == nil || len(chain.sent) != 1 {
		t.Fatalf("the operation used again = %+v", again)
	}
}

// A confirmation covers the withdrawal it showed: another amount is
// offered again, and one the payer no longer holds is refused.
func TestAConfirmedWithdrawalHoldsOnlyForItsTerms(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawCmd("1")...))
	if other := srv.execute(confirmed(t, first, withdrawCmd("2")...)); other.Confirm == nil || len(chain.sent) != 0 {
		t.Fatalf("another amount = %+v", other)
	}
	second := srv.execute(mainnetCmd(withdrawCmd("1")...))
	*chain.view.Account.USDC = 999_999
	if late := srv.execute(confirmed(t, second, withdrawCmd("1")...)); late.Success || len(chain.sent) != 0 {
		t.Fatalf("after the USDC went = %+v", late)
	}
}

func TestWithdrawRefusals(t *testing.T) {
	cases := map[string]struct {
		args []string
		edit func(*stubChain)
		want string
	}{
		"no amount":       {args: withdrawCmd("0"), want: "above zero"},
		"a bad amount":    {args: withdrawCmd("1.0000001"), want: "not a USDC amount"},
		"more than held":  {args: withdrawCmd("2.6"), want: "the payer holds 2.50 USDC"},
		"no USDC holding": {args: withdrawCmd("1"), edit: func(c *stubChain) { c.view.Account.USDC = nil }, want: "the payer holds no USDC"},
		"frozen USDC":     {args: withdrawCmd("1"), edit: func(c *stubChain) { c.view.Account.USDCFrozen = true }, want: "frozen"},
		"no ALGO for the fee": {args: withdrawCmd("1"), edit: func(c *stubChain) {
			c.view.Account.MicroAlgos = c.view.Account.MinBalance + 999
		}, want: "lacks the ALGO for the fee"},
		"an unread payer":            {args: withdrawCmd("1"), edit: func(c *stubChain) { c.view.AccountErr = errors.New("algod down") }, want: "could not read the payer"},
		"a destination without USDC": {args: withdrawCmd("1"), edit: func(c *stubChain) { c.holders = map[string]bool{} }, want: "cannot receive USDC"},
		"an unread destination":      {args: withdrawCmd("1"), edit: func(c *stubChain) { c.holdErr = errors.New("algod down") }, want: "could not read " + funder.String()},
		"to the payer":               {args: []string{"withdraw", "1", "usdc", "to", ""}, want: "itself"},
		"not an address":             {args: []string{"withdraw", "1", "usdc", "to", "alice"}, want: "not an address"},
	}
	for name, c := range cases {
		srv, chain := withdrawServer(t, readyPayer())
		if c.edit != nil {
			c.edit(chain)
		}
		if c.args[4] == "" {
			c.args[4] = srv.state.settings.Payer
		}
		result := srv.execute(mainnetCmd(c.args...))
		if result.Success || result.Confirm != nil || !strings.Contains(result.Message, c.want) {
			t.Errorf("%s: %+v, want %q", name, result, c.want)
		}
	}
	srv, _ := withdrawServer(t, readyPayer())
	if result := srv.execute(zsCmd(withdrawCmd("1")...)); result.Success || !strings.Contains(result.Message, "mainnet") {
		t.Errorf("off mainnet: %+v", result)
	}
	srv.running = &runningTurn{}
	if result := srv.execute(mainnetCmd(withdrawAllCmd()...)); result.Success || !strings.Contains(result.Message, "a model turn is running") {
		t.Errorf("in a turn: %+v", result)
	}
}

func TestWithdrawAllClosesThePayerOnConfirmation(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawAllCmd()...))
	want := payerTransfer{Kind: transferWithdraw, To: funder.String(), Algo: "686300", Asset: "2500000", Fees: "4000", CloseAll: true}
	if !first.Success || first.Confirm == nil || *first.Confirm.Transfer != want {
		t.Fatalf("withdraw all = %+v", first.Confirm)
	}
	if first.Presentation == nil || !strings.Contains(first.Presentation.Summary, "The payer's key stays in "+srv.state.payerPath()) ||
		!strings.Contains(first.Presentation.Summary, "also sends any ALGO that reaches it after that check") {
		t.Fatalf("presentation = %+v", first.Presentation)
	}
	if len(chain.closes)+len(chain.sent) != 0 {
		t.Fatal("sent before the confirmation")
	}
	done := srv.execute(confirmed(t, first, withdrawAllCmd()...))
	if !done.Success || len(chain.closes) != 1 || len(chain.sent) != 2 {
		t.Fatalf("confirmed = %+v, %d closes, %d sent", done, len(chain.closes), len(chain.sent))
	}
	for _, want := range []string{
		"Closed the ticket pool",
		"Sent all 2.50 USDC to " + funder.String() + " and closed the payer's USDC holding",
		"Sent the rest of the payer's ALGO to " + funder.String() + " and closed its account",
		"The payer's key stays in " + srv.state.payerPath(),
	} {
		if !strings.Contains(done.Message, want) {
			t.Errorf("lacks %q:\n%s", want, done.Message)
		}
	}
	method := wantSignedByPayer(t, srv, chain.closes[0].signed)
	if method.OnCompletion != types.CloseOutOC {
		t.Fatalf("the pool's closing has on-completion %d", method.OnCompletion)
	}
	usdc, algo := chain.sent[0].Txn, chain.sent[1].Txn
	switch {
	case usdc.Type != types.AssetTransferTx || usdc.AssetAmount != 2_500_000 || usdc.AssetReceiver != funder || usdc.AssetCloseTo != funder:
		t.Fatalf("the USDC step %+v", usdc)
	case algo.Type != types.PaymentTx || algo.Amount != 0 || algo.Receiver != funder || algo.CloseRemainderTo != funder:
		t.Fatalf("the ALGO step %+v", algo)
	case usdc.Fee != 1000 || algo.Fee != 1000:
		t.Fatalf("fees %d and %d", usdc.Fee, algo.Fee)
	}
	seed, err := readSeed(srv.state.payerPath())
	if err != nil {
		t.Fatalf("the payer's key after closing: %v", err)
	}
	ZeroBytes(seed)
}

func TestWithdrawAllOfAPayerWithOnlyALGO(t *testing.T) {
	srv, chain := withdrawServer(t, payerView{Account: payerAccount{MicroAlgos: 500_000, MinBalance: 100_000}, Terms: escrowTerms{TicketMBR: 115_300}})
	chain.holders = map[string]bool{}
	first := srv.execute(mainnetCmd(withdrawAllCmd()...))
	want := payerTransfer{Kind: transferWithdraw, To: funder.String(), Algo: "500000", Fees: "1000", CloseAll: true}
	if first.Confirm == nil || *first.Confirm.Transfer != want {
		t.Fatalf("withdraw all = %+v", first)
	}
	done := srv.execute(confirmed(t, first, withdrawAllCmd()...))
	if !done.Success || len(chain.closes) != 0 || len(chain.sent) != 1 || chain.sent[0].Txn.CloseRemainderTo != funder {
		t.Fatalf("confirmed = %+v, %d closes, %d sent", done, len(chain.closes), len(chain.sent))
	}
}

func TestWithdrawAllRefusals(t *testing.T) {
	cases := map[string]struct {
		edit func(*stubChain)
		want string
	}{
		"open tickets":               {edit: func(c *stubChain) { c.view.Pool.OpenTickets = 1 }, want: "the ticket pool has 1 ticket open"},
		"an unread pool":             {edit: func(c *stubChain) { c.view.PoolErr = errors.New("algod down") }, want: "could not read the payer's ticket pool"},
		"frozen USDC":                {edit: func(c *stubChain) { c.view.Account.USDCFrozen = true }, want: "frozen"},
		"a destination without USDC": {edit: func(c *stubChain) { c.holders = map[string]bool{} }, want: "cannot receive USDC"},
	}
	for name, c := range cases {
		srv, chain := withdrawServer(t, readyPayer())
		c.edit(chain)
		result := srv.execute(mainnetCmd(withdrawAllCmd()...))
		if result.Success || result.Confirm != nil || !strings.Contains(result.Message, c.want) {
			t.Errorf("%s: %+v", name, result)
		}
	}
	srv, chain := withdrawServer(t, payerView{Terms: escrowTerms{TicketMBR: 115_300}})
	if result := srv.execute(mainnetCmd(withdrawAllCmd()...)); !result.Success || result.Confirm != nil || len(chain.sent) != 0 {
		t.Errorf("an empty payer: %+v", result)
	}
}

// A failed step stops the closing; what is done stays done, and running it
// again finishes.
func TestWithdrawAllStopsAtAFailedStep(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	chain.closeErr = errors.New("algod down")
	result := srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.sent) != 0 || !strings.Contains(result.Message, "Closing the ticket pool failed: algod down\nRun zs withdraw all to "+funder.String()+" again to finish.") {
		t.Fatalf("a failed pool closing = %+v", result)
	}

	chain.closeErr, chain.sendErrs = nil, []error{errors.New("algod down")}
	result = srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.sent) != 0 || !strings.Contains(result.Message, "Closed the ticket pool") ||
		!strings.HasSuffix(result.Message, "Sending the USDC failed: algod down\nRun zs withdraw all to "+funder.String()+" again to finish.") {
		t.Fatalf("a failed USDC step = %+v", result)
	}

	chain.sendErrs = []error{nil, errors.New("algod down")}
	result = srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.sent) != 1 || !strings.HasPrefix(result.Message, "Sent all 2.50 USDC") || !strings.Contains(result.Message, "Sending the ALGO failed: algod down") {
		t.Fatalf("a failed account closing = %+v", result)
	}

	result = srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if !result.Success || len(chain.closes) != 1 || len(chain.sent) != 2 || chain.sent[1].Txn.CloseRemainderTo != funder {
		t.Fatalf("running it again = %+v", result)
	}
}

func TestWithdrawAllLeavesAnAccountThatHoldsMore(t *testing.T) {
	view := readyPayer()
	view.Account.MinBalance += 100_000
	srv, chain := withdrawServer(t, view)
	result := srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.sent) != 1 || !strings.Contains(result.Message, "Closing the account failed: the payer still holds more than ALGO") {
		t.Fatalf("withdraw all = %+v, %d sent", result, len(chain.sent))
	}
}

// The confirm carries the transfer under the host's field names, and no
// settings beside it.
func TestATransferConfirmSpeaksTheProtocol(t *testing.T) {
	srv, _ := withdrawServer(t, readyPayer())
	raw, err := json.Marshal(srv.execute(mainnetCmd(withdrawAllCmd()...)))
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Confirm map[string]json.RawMessage `json:"confirm"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire.Confirm["settings"]; ok || wire.Confirm["operationId"] == nil {
		t.Fatalf("confirm %s", raw)
	}
	var transfer map[string]any
	if err := json.Unmarshal(wire.Confirm["transfer"], &transfer); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"kind": "withdraw", "to": funder.String(), "algo": "686300", "asset": "2500000", "fees": "4000", "closeAll": true}
	if !reflect.DeepEqual(transfer, want) {
		t.Fatalf("transfer %v, want %v", transfer, want)
	}
}

// A withdrawal whose fee rose by the confirmation is shown again, and sent
// only once the new fee is confirmed.
func TestAWithdrawalWhoseFeeRoseIsOfferedAgain(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawCmd("1")...))
	chain.minFee = 2000
	again := srv.execute(confirmed(t, first, withdrawCmd("1")...))
	want := payerTransfer{Kind: transferWithdraw, To: funder.String(), Asset: "1000000", Fees: "2000"}
	if again.Confirm == nil || *again.Confirm.Transfer != want || len(chain.sent) != 0 {
		t.Fatalf("confirmed after the fee rose = %+v, %d sent, want %+v offered", again, len(chain.sent), want)
	}
	if done := srv.execute(confirmed(t, again, withdrawCmd("1")...)); !done.Success || len(chain.sent) != 1 || chain.sent[0].Txn.Fee != 2000 {
		t.Fatalf("confirmed = %+v, sent %+v", done, chain.sent)
	}
}

// A full withdrawal whose amounts changed by the confirmation is shown
// again; nothing moves until the new amounts are confirmed.
func TestAFullWithdrawalWhoseAmountsChangedIsOfferedAgain(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawAllCmd()...))
	*chain.view.Account.USDC = 4_000_000
	again := srv.execute(confirmed(t, first, withdrawAllCmd()...))
	if again.Confirm == nil || again.Confirm.Transfer.Asset != "4000000" || len(chain.closes)+len(chain.sent) != 0 {
		t.Fatalf("confirmed after a change = %+v, %d closes, %d sent", again.Confirm, len(chain.closes), len(chain.sent))
	}
	chain.minFee = 2000
	third := srv.execute(confirmed(t, again, withdrawAllCmd()...))
	if third.Confirm == nil || third.Confirm.Transfer.Fees != "8000" || len(chain.closes)+len(chain.sent) != 0 {
		t.Fatalf("confirmed after the fee rose = %+v, %d closes, %d sent", third.Confirm, len(chain.closes), len(chain.sent))
	}
}

// A full withdrawal stops at a step its terms did not show: USDC that
// changed after the pool closed, or a pool closing the SDK composed at a
// fee above the one confirmed.
func TestAFullWithdrawalStopsAtAStepItDidNotShow(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	chain.afterClose = func(v *payerView) { *v.Account.USDC = 3_000_000 }
	result := srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.sent) != 0 || !strings.Contains(result.Message, "Sending the USDC failed: the payer's USDC changed since you confirmed 2.50 USDC") {
		t.Fatalf("a USDC change mid-way = %+v, %d sent", result, len(chain.sent))
	}

	srv, chain = withdrawServer(t, readyPayer())
	chain.callFee = 2001
	result = srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	if result.Success || len(chain.closes)+len(chain.sent) != 0 || !strings.Contains(result.Message, "above the 2000 confirmed") {
		t.Fatalf("a closing above the confirmed fee = %+v", result)
	}
}

// send signs nothing above the fee confirmed.
func TestSendSignsNothingAboveTheConfirmedFee(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	w := &withdrawal{payer: mustAddress(srv.state.settings.Payer), to: funder.String(), chain: chain, sp: mainnetParams}
	_, err := srv.send(context.Background(), w, 999, func(sp types.SuggestedParams) (types.Transaction, error) {
		return transaction.MakePaymentTxn(w.payer.String(), w.to, 1, nil, "", sp)
	})
	if err == nil || !strings.Contains(err.Error(), "above the 999 confirmed") || len(chain.sent) != 0 {
		t.Fatalf("send = %v, %d sent", err, len(chain.sent))
	}
}

// A full withdrawal checks the payer's ALGO after each step against what
// the confirmed terms and the fees paid leave it: ALGO paid in after the
// pool closed, or out after the USDC went, stops it before anything more
// is sent, keeping the steps done. A pool closing composed below the
// confirmed fee is no change.
func TestAFullWithdrawalStopsWhenTheALGOChanges(t *testing.T) {
	run := func(edit func(*stubChain)) (*stubChain, executeResult) {
		srv, chain := withdrawServer(t, readyPayer())
		edit(chain)
		return chain, srv.execute(confirmed(t, srv.execute(mainnetCmd(withdrawAllCmd()...)), withdrawAllCmd()...))
	}
	chain, result := run(func(c *stubChain) { c.afterClose = func(v *payerView) { v.Account.MicroAlgos += 1_000_000 } })
	switch {
	case result.Success || len(chain.closes) != 1 || len(chain.sent) != 0:
		t.Fatalf("ALGO paid in after the pool closed = %+v, %d sent", result, len(chain.sent))
	case !strings.Contains(result.Message, "Closed the ticket pool") ||
		!strings.Contains(result.Message, "Checking the payer's ALGO failed: the payer holds 1.6843 ALGO, not the 0.6843 ALGO") ||
		!strings.Contains(result.Message, "Run zs withdraw all to "+funder.String()+" again"):
		t.Fatalf("message:\n%s", result.Message)
	}

	chain, result = run(func(c *stubChain) {
		c.afterSend = func(v *payerView) { v.Account.MicroAlgos -= 1 }
	})
	switch {
	case result.Success || len(chain.sent) != 1:
		t.Fatalf("ALGO paid out after the USDC went = %+v, %d sent", result, len(chain.sent))
	case !strings.Contains(result.Message, "Sent all 2.50 USDC") || !strings.Contains(result.Message, "the payer holds 0.683299 ALGO, not the 0.6833 ALGO"):
		t.Fatalf("message:\n%s", result.Message)
	}

	chain, result = run(func(c *stubChain) { c.callFee = 1500 })
	if !result.Success || len(chain.sent) != 2 || !strings.Contains(result.Message, "Sent the rest of the payer's ALGO") {
		t.Fatalf("a pool closing below the confirmed fee = %+v", result)
	}
}
