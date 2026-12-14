// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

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

// stubChain is the payer's state on a chain, and its deposits.
type stubChain struct {
	payer      string
	view       payerView
	depositErr error
	deposits   []stubDeposit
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
	return c.view.Pool, c.view.PoolErr
}
func (c *stubChain) terms(context.Context) (escrowTerms, error) {
	return c.view.Terms, c.view.TermsErr
}
func (c *stubChain) params(context.Context) (types.SuggestedParams, error) {
	return mainnetParams, nil
}

// deposit signs the deposit group as the SDK composes it.
func (c *stubChain) deposit(_ context.Context, amount uint64, optIn bool, signer transaction.TransactionSigner) (string, error) {
	if c.depositErr != nil {
		return "", c.depositErr
	}
	atc := depositComposer(c.payer, amount, optIn, signer)
	signed, err := atc.GatherSignatures()
	if err != nil {
		return "", err
	}
	c.deposits = append(c.deposits, stubDeposit{amount: amount, optIn: optIn, signed: signed})
	return "DEPOSITTXID", nil
}

// depositComposer composes the deposit as escrow.Client.ComposeDepositMbr
// does, up to its submission.
func depositComposer(payer string, amount uint64, optIn bool, signer transaction.TransactionSigner) *transaction.AtomicTransactionComposer {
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
	sp.Fee = types.MicroAlgos(sp.MinFee * 2)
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
func fundServer(t *testing.T, view payerView) (*server, *stubChain) {
	t.Helper()
	srv := settingsServer(t)
	chain := &stubChain{payer: srv.state.settings.Payer, view: view}
	srv.openChain = func(context.Context, string) (payerChain, error) { return chain, nil }
	return srv, chain
}

func fundCmd(usdc string) executeParams {
	params := zsCmd("fund", usdc, "usdc", "from", funder.String())
	params.Context.Network = "mainnet"
	return params
}

func depositCmd(op string) executeParams {
	params := zsCmd("deposit")
	params.Context.Network = "mainnet"
	if op != "" {
		params.Context.Continuation = map[string]any{"operation": op}
	}
	return params
}

func decodeIntents(t *testing.T, result executeResult) []types.Transaction {
	t.Helper()
	txns := make([]types.Transaction, len(result.Transactions))
	for i, intent := range result.Transactions {
		raw, err := base64.StdEncoding.DecodeString(intent.Encoded)
		if err != nil || intent.Type != intentRaw {
			t.Fatalf("intent %d = %+v, %v", i, intent, err)
		}
		if err := msgpack.Decode(raw, &txns[i]); err != nil {
			t.Fatal(err)
		}
	}
	return txns
}

func TestFundingAnEmptyPayer(t *testing.T) {
	srv, _ := fundServer(t, emptyPayer())
	payer := mustAddress(srv.state.settings.Payer)
	result := srv.execute(fundCmd("5"))
	if !result.Success || !result.RequiresApproval || result.GroupMode != groupModePresignPlan {
		t.Fatalf("result = %+v", result)
	}
	if len(result.PluginSigners) != 1 {
		t.Fatalf("plugin signers = %+v", result.PluginSigners)
	}
	ps := result.PluginSigners[0]
	op := srv.funds[ps.SignerRef]
	if ps.Address != payer.String() || ps.Kind != signerKindCallback || op == nil {
		t.Fatalf("plugin signer = %+v, operation %+v", ps, op)
	}
	cont := result.Continuation
	if cont == nil || cont.Command != "zs" || strings.Join(cont.Args, " ") != "deposit" || cont.Context["operation"] != ps.SignerRef {
		t.Fatalf("continuation = %+v", cont)
	}
	if op.deposit != 115_300 {
		t.Fatalf("deposit = %d, want the ticket MBR", op.deposit)
	}
	// The person reads of the deposit above the review prompt.
	if p := result.Presentation; p == nil || !strings.Contains(p.Summary, "deposits up to 0.1153 ALGO into its ticket pool") ||
		!strings.Contains(p.Summary, "with 0.6863 ALGO and 5.00 USDC") || !strings.Contains(p.Summary, "opts in to USDC") {
		t.Fatalf("presentation = %+v", result.Presentation)
	}

	txns := decodeIntents(t, result)
	if len(txns) != 3 {
		t.Fatalf("%d transactions, want 3", len(txns))
	}
	pay, optIn, usdc := txns[0], txns[1], txns[2]
	shortfall := uint64(100_000 + 100_000 + 271_000 + 115_300 + feeReserve)
	usdcID := types.AssetIndex(mainnetDeployment.USDCAssetID)
	switch {
	case pay.Type != types.PaymentTx || pay.Sender != funder || pay.Receiver != payer || uint64(pay.Amount) != shortfall || pay.Fee != 2000:
		t.Errorf("payment = %+v", pay.PaymentTxnFields)
	case optIn.Type != types.AssetTransferTx || optIn.Sender != payer || optIn.AssetReceiver != payer || optIn.AssetAmount != 0 || optIn.XferAsset != usdcID || optIn.Fee != 0:
		t.Errorf("opt-in = %+v fee %d", optIn.AssetTransferTxnFields, optIn.Fee)
	case usdc.Type != types.AssetTransferTx || usdc.Sender != funder || usdc.AssetReceiver != payer || usdc.AssetAmount != 5_000_000 || usdc.XferAsset != usdcID || usdc.Fee != 1000:
		t.Errorf("USDC transfer = %+v fee %d", usdc.AssetTransferTxnFields, usdc.Fee)
	}
	for i, txn := range txns {
		if txn.GenesisHash != mainnetDeployment.GenesisHash || txn.Group != (types.Digest{}) {
			t.Errorf("transaction %d: genesis %x, group %x", i, txn.GenesisHash, txn.Group)
		}
	}
}

// The host decodes the result into its own types: the JSON names must be
// the protocol's.
func TestAFundingResultSpeaksTheProtocol(t *testing.T) {
	srv, _ := fundServer(t, emptyPayer())
	raw, err := json.Marshal(srv.execute(fundCmd("5")))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"success", "message", "transactions", "groupMode", "pluginSigners", "requiresApproval", "continuation", "presentation"} {
		if _, ok := wire[key]; !ok {
			t.Errorf("no %q in %s", key, raw)
		}
	}
	signer := wire["pluginSigners"].([]any)[0].(map[string]any)
	cont := wire["continuation"].(map[string]any)
	if signer["kind"] != "plugin-callback" || signer["signerRef"] == nil || cont["command"] != "zs" || cont["context"] == nil {
		t.Errorf("signer %v, continuation %v", signer, cont)
	}
}

func TestFundingPlans(t *testing.T) {
	quotaDue := readyPayer()
	quotaDue.Terms.QuotaDue = 20_000
	rich := readyPayer()
	rich.Account.USDC = nil
	rich.Account.MicroAlgos = 5_000_000
	cases := map[string]struct {
		view          payerView
		usdc          string
		wantTypes     []types.TxType
		wantFees      []types.MicroAlgos
		wantMode      string
		wantDeposit   bool
		wantOperation bool
	}{
		"USDC for a ready payer": {view: readyPayer(), usdc: "1", wantTypes: []types.TxType{types.AssetTransferTx}, wantFees: []types.MicroAlgos{1000}},
		"the quota term for a ready payer": {view: quotaDue, usdc: "0",
			wantTypes: []types.TxType{types.PaymentTx}, wantFees: []types.MicroAlgos{1000}, wantDeposit: true, wantOperation: true},
		"a payer with ALGO but no USDC opt-in": {view: rich, usdc: "1",
			wantTypes: []types.TxType{types.AssetTransferTx, types.AssetTransferTx}, wantFees: []types.MicroAlgos{0, 2000},
			wantMode: groupModePresignPlan, wantOperation: true},
	}
	for name, c := range cases {
		srv, _ := fundServer(t, c.view)
		result := srv.execute(fundCmd(c.usdc))
		if !result.Success {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		txns := decodeIntents(t, result)
		if len(txns) != len(c.wantTypes) {
			t.Errorf("%s: %d transactions, want %d", name, len(txns), len(c.wantTypes))
			continue
		}
		for i, txn := range txns {
			if txn.Type != c.wantTypes[i] || txn.Fee != c.wantFees[i] {
				t.Errorf("%s: transaction %d is a %s with fee %d", name, i, txn.Type, txn.Fee)
			}
		}
		if result.GroupMode != c.wantMode || (result.Continuation != nil) != c.wantDeposit || (len(srv.funds) == 1) != c.wantOperation {
			t.Errorf("%s: mode %q, continuation %+v, %d operations", name, result.GroupMode, result.Continuation, len(srv.funds))
		}
		if (len(result.PluginSigners) == 1) != (c.wantMode == groupModePresignPlan) {
			t.Errorf("%s: plugin signers %+v", name, result.PluginSigners)
		}
	}
}

func TestFundRefusals(t *testing.T) {
	unreadable := emptyPayer()
	unreadable.AccountErr = errors.New("algod down")
	cases := map[string]struct {
		view   payerView
		params func(*server) executeParams
		setup  func(*server)
		want   string
	}{
		"another network": {view: emptyPayer(), params: func(*server) executeParams {
			p := fundCmd("1")
			p.Context.Network = "testnet"
			return p
		}, want: "switch the shell to mainnet"},
		"too many decimals":   {view: emptyPayer(), params: func(*server) executeParams { return fundCmd("1.0000001") }, want: "at most six decimals"},
		"nothing to send":     {view: readyPayer(), params: func(*server) executeParams { return fundCmd("0") }, want: "lacks no ALGO"},
		"an unreadable payer": {view: unreadable, params: func(*server) executeParams { return fundCmd("1") }, want: "algod down"},
		"not an address": {view: emptyPayer(), params: func(*server) executeParams {
			return executeParams{Command: "zs", Args: []string{"fund", "1", "usdc", "from", "alice"}, Context: fundCmd("1").Context}
		}, want: "is not an address"},
		"the payer itself": {view: emptyPayer(), params: func(s *server) executeParams {
			p := fundCmd("1")
			p.Args[4] = s.state.settings.Payer
			return p
		}, want: "cannot fund itself"},
		"a running turn": {view: emptyPayer(), params: func(*server) executeParams { return fundCmd("1") },
			setup: func(s *server) { s.running = &runningTurn{} }, want: "a model turn is running"},
	}
	for name, c := range cases {
		srv, _ := fundServer(t, c.view)
		if c.setup != nil {
			c.setup(srv)
		}
		result := srv.execute(c.params(srv))
		if result.Success || !strings.Contains(result.Message, c.want) || len(result.Transactions) != 0 || len(srv.funds) != 0 {
			t.Errorf("%s: %+v, want a refusal with %q", name, result, c.want)
		}
	}
}

// fundedOptIn runs zs fund for an empty payer and returns its operation and
// the payer's opt-in as the host would send it, grouped.
func fundedOptIn(t *testing.T, srv *server) (string, types.Transaction) {
	t.Helper()
	result := srv.execute(fundCmd("5"))
	if !result.Success || len(result.PluginSigners) != 1 {
		t.Fatalf("fund = %+v", result)
	}
	txns := decodeIntents(t, result)
	gid, err := crypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatal(err)
	}
	optIn := txns[1]
	optIn.Group = gid
	return result.PluginSigners[0].SignerRef, optIn
}

func slotRequest(op, address string, txn types.Transaction) signTransactionsParams {
	return signTransactionsParams{Requests: []signTransactionRequest{{
		Index: 1, Address: address, SignerRef: op, Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(txn)),
	}}}
}

func TestThePayerSignsItsFundingOptInOnce(t *testing.T) {
	srv, _ := fundServer(t, emptyPayer())
	op, optIn := fundedOptIn(t, srv)
	payer := srv.state.settings.Payer
	result, err := srv.signTransactions(slotRequest(op, payer, optIn))
	if err != nil || len(result.Signed) != 1 || result.Signed[0].Index != 1 {
		t.Fatalf("sign = %+v, %v", result, err)
	}
	raw, err := base64.StdEncoding.DecodeString(result.Signed[0].Encoded)
	if err != nil {
		t.Fatal(err)
	}
	var stx types.SignedTxn
	if err := msgpack.Decode(raw, &stx); err != nil {
		t.Fatal(err)
	}
	address := mustAddress(payer)
	message := append([]byte("TX"), msgpack.Encode(optIn)...)
	if string(msgpack.Encode(stx.Txn)) != string(msgpack.Encode(optIn)) || !ed25519.Verify(address[:], message, stx.Sig[:]) {
		t.Fatal("the signature is not the payer's over the opt-in")
	}
	if _, err := srv.signTransactions(slotRequest(op, payer, optIn)); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("second signature = %v, want refused", err)
	}
}

func TestThePayerSignsNothingElseForAFunding(t *testing.T) {
	cases := map[string]func(srv *server, op *string, address *string, txn *types.Transaction){
		"an unknown operation": func(_ *server, op *string, _ *string, _ *types.Transaction) { *op = "op-other" },
		"an expired operation": func(srv *server, op *string, _ *string, _ *types.Transaction) {
			srv.funds[*op].expires = time.Now().Add(-time.Second)
		},
		"another account":       func(_ *server, _ *string, address *string, _ *types.Transaction) { *address = funder.String() },
		"no group":              func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.Group = types.Digest{} },
		"an amount":             func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.AssetAmount = 1 },
		"another asset":         func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.XferAsset = 1 },
		"a fee":                 func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.Fee = 1000 },
		"a close-out":           func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.AssetCloseTo = funder },
		"a rekey":               func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.RekeyTo = funder },
		"other rounds":          func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.LastValid += 1000 },
		"a transfer to another": func(_ *server, _ *string, _ *string, txn *types.Transaction) { txn.AssetReceiver = funder },
	}
	for name, change := range cases {
		srv, _ := fundServer(t, emptyPayer())
		op, optIn := fundedOptIn(t, srv)
		address := srv.state.settings.Payer
		change(srv, &op, &address, &optIn)
		if result, err := srv.signTransactions(slotRequest(op, address, optIn)); err == nil {
			t.Errorf("%s: signed %+v", name, result)
		}
	}

	srv, _ := fundServer(t, emptyPayer())
	op, optIn := fundedOptIn(t, srv)
	two := slotRequest(op, srv.state.settings.Payer, optIn)
	two.Requests = append(two.Requests, two.Requests[0])
	if _, err := srv.signTransactions(two); err == nil {
		t.Error("signed two slots for one funding")
	}
}

// funded is the payer's state once an empty payer's funding group ran.
func funded() payerView {
	usdc := uint64(5_000_000)
	return payerView{
		Account: payerAccount{MicroAlgos: 100_000 + 100_000 + 271_000 + 115_300 + feeReserve, MinBalance: 200_000, USDC: &usdc},
		Terms:   escrowTerms{TicketMBR: 115_300},
	}
}

func TestTheDepositFollowsTheFunding(t *testing.T) {
	srv, chain := fundServer(t, emptyPayer())
	op, optIn := fundedOptIn(t, srv)
	if _, err := srv.signTransactions(slotRequest(op, srv.state.settings.Payer, optIn)); err != nil {
		t.Fatal(err)
	}
	chain.view = funded()
	result := srv.execute(depositCmd(op))
	if !result.Success || !strings.Contains(result.Message, "Deposited 0.1153 ALGO") {
		t.Fatalf("deposit = %+v", result)
	}
	if len(chain.deposits) != 1 || chain.deposits[0].amount != 115_300 || !chain.deposits[0].optIn || len(chain.deposits[0].signed) != 2 {
		t.Fatalf("deposits = %+v", chain.deposits)
	}
	if again := srv.execute(depositCmd(op)); again.Success || len(chain.deposits) != 1 {
		t.Fatalf("a second deposit = %+v", again)
	}
}

func TestTheDepositAddsWhatThePoolLacksAtMostThePlan(t *testing.T) {
	cases := map[string]struct {
		pool    uint64
		quota   uint64
		want    uint64
		message string
	}{
		"partly filled since": {pool: 100_000, want: 15_300, message: "Deposited"},
		"filled since":        {pool: 115_300, message: "lacks nothing now"},
		"a larger need since": {quota: 22_500, want: 115_300, message: "Deposited"},
	}
	for name, c := range cases {
		srv, chain := fundServer(t, emptyPayer())
		op, optIn := fundedOptIn(t, srv)
		if _, err := srv.signTransactions(slotRequest(op, srv.state.settings.Payer, optIn)); err != nil {
			t.Fatal(err)
		}
		chain.view = funded()
		chain.view.Pool.AlgoBalance = c.pool
		chain.view.Terms.QuotaDue = c.quota
		result := srv.execute(depositCmd(op))
		var got uint64
		if len(chain.deposits) == 1 {
			got = chain.deposits[0].amount
		}
		if !result.Success || got != c.want || !strings.Contains(result.Message, c.message) {
			t.Errorf("%s: deposited %d (%+v), want %d", name, got, result, c.want)
		}
	}
}

func TestTheDepositRefusals(t *testing.T) {
	cases := map[string]struct {
		sign  bool
		op    func(string) string
		setup func(*server, *stubChain, string)
		want  string
	}{
		"no operation":       {sign: true, op: func(string) string { return "" }, want: "only as the follow-up of zs fund"},
		"another operation":  {sign: true, op: func(string) string { return "op-other" }, want: "only as the follow-up of zs fund"},
		"an unsigned opt-in": {want: "never signed its opt-in"},
		"an expired operation": {sign: true, setup: func(s *server, _ *stubChain, op string) {
			s.funds[op].expires = time.Now().Add(-time.Second)
		}, want: "expired"},
		"a running turn":     {sign: true, setup: func(s *server, _ *stubChain, _ string) { s.running = &runningTurn{} }, want: "a model turn is running"},
		"an unreadable pool": {sign: true, setup: func(_ *server, c *stubChain, _ string) { c.view.PoolErr = errors.New("algod down") }, want: "algod down"},
		"a failed deposit":   {sign: true, setup: func(_ *server, c *stubChain, _ string) { c.depositErr = errors.New("overspend") }, want: "the deposit failed: overspend"},
	}
	for name, c := range cases {
		srv, chain := fundServer(t, emptyPayer())
		op, optIn := fundedOptIn(t, srv)
		if c.sign {
			if _, err := srv.signTransactions(slotRequest(op, srv.state.settings.Payer, optIn)); err != nil {
				t.Fatal(err)
			}
		}
		chain.view = funded()
		if c.setup != nil {
			c.setup(srv, chain, op)
		}
		sent := op
		if c.op != nil {
			sent = c.op(op)
		}
		result := srv.execute(depositCmd(sent))
		if result.Success || !strings.Contains(result.Message, c.want) || len(chain.deposits) != 0 {
			t.Errorf("%s: %+v, want a refusal with %q", name, result, c.want)
		}
	}
}

// signedBy counts what a deposit signer signs, without a key.
func countingSigner(payer types.Address, amount uint64, optIn bool) (*depositSigner, *int) {
	n := new(int)
	return &depositSigner{payer: payer, amount: amount, optIn: optIn, sign: func(types.Transaction) (string, []byte, error) {
		*n++
		return "", []byte("signed"), nil
	}}, n
}

// sdkDepositGroup is the deposit group the SDK builds, grouped.
func sdkDepositGroup(payer types.Address, amount uint64, optIn bool) []types.Transaction {
	signer, _ := countingSigner(payer, amount, optIn)
	built, err := depositComposer(payer.String(), amount, optIn, signer).BuildGroup()
	if err != nil {
		panic(err)
	}
	txns := make([]types.Transaction, len(built))
	for i, b := range built {
		txns[i] = b.Txn
	}
	return txns
}

func regroup(txns []types.Transaction) []types.Transaction {
	for i := range txns {
		txns[i].Group = types.Digest{}
	}
	gid, err := crypto.ComputeGroupID(txns)
	if err != nil {
		panic(err)
	}
	for i := range txns {
		txns[i].Group = gid
	}
	return txns
}

func TestTheDepositSignerSignsOnlyItsGroup(t *testing.T) {
	payer := mustAddress("J2PCBDLXMMPKBWJICIMOZ5X5JUWXRYKCCS2BQAEITHROBOFNT4SW4SOFBA")
	for _, optIn := range []bool{true, false} {
		signer, n := countingSigner(payer, 115_300, optIn)
		if _, err := signer.SignTransactions(sdkDepositGroup(payer, 115_300, optIn), []int{0, 1}); err != nil || *n != 2 {
			t.Fatalf("opt-in %v: %v, %d signed", optIn, err, *n)
		}
		if _, err := signer.SignTransactions(sdkDepositGroup(payer, 115_300, optIn), []int{0, 1}); !errors.Is(err, errRefusedSignature) {
			t.Fatalf("opt-in %v: a second group = %v", optIn, err)
		}
	}

	cases := map[string]func([]types.Transaction) []types.Transaction{
		"another amount":   func(g []types.Transaction) []types.Transaction { g[0].Amount++; return regroup(g) },
		"another receiver": func(g []types.Transaction) []types.Transaction { g[0].Receiver = funder; return regroup(g) },
		"a close-out":      func(g []types.Transaction) []types.Transaction { g[0].CloseRemainderTo = funder; return regroup(g) },
		"a payment fee":    func(g []types.Transaction) []types.Transaction { g[0].Fee = 1000; return regroup(g) },
		"a rekey":          func(g []types.Transaction) []types.Transaction { g[1].RekeyTo = funder; return regroup(g) },
		"another sender":   func(g []types.Transaction) []types.Transaction { g[0].Sender = funder; return regroup(g) },
		"another network":  func(g []types.Transaction) []types.Transaction { g[1].GenesisHash = testnetHash; return regroup(g) },
		"another app":      func(g []types.Transaction) []types.Transaction { g[1].ApplicationID++; return regroup(g) },
		"no opt-in":        func(g []types.Transaction) []types.Transaction { g[1].OnCompletion = types.NoOpOC; return regroup(g) },
		"another method": func(g []types.Transaction) []types.Transaction {
			g[1].ApplicationArgs[0] = []byte{1, 2, 3, 4}
			return regroup(g)
		},
		"an extra argument": func(g []types.Transaction) []types.Transaction {
			g[1].ApplicationArgs = append(g[1].ApplicationArgs, []byte{1})
			return regroup(g)
		},
		"a high call fee":           func(g []types.Transaction) []types.Transaction { g[1].Fee = maxDepositCallFee + 1; return regroup(g) },
		"a third transaction":       func(g []types.Transaction) []types.Transaction { return regroup(append(g, g[0])) },
		"a group with another":      func(g []types.Transaction) []types.Transaction { g[0].Group = types.Digest{9}; return g },
		"a payment that is not one": func(g []types.Transaction) []types.Transaction { g[0].Type = types.AssetTransferTx; return regroup(g) },
		"a call that is not one":    func(g []types.Transaction) []types.Transaction { g[1].Type = types.PaymentTx; return regroup(g) },
		"the halves swapped":        func(g []types.Transaction) []types.Transaction { return regroup([]types.Transaction{g[1], g[0]}) },
	}
	for name, change := range cases {
		signer, n := countingSigner(payer, 115_300, true)
		group := change(sdkDepositGroup(payer, 115_300, true))
		if _, err := signer.SignTransactions(group, []int{0, 1}); !errors.Is(err, errRefusedSignature) || *n != 0 {
			t.Errorf("%s: %v, %d signed", name, err, *n)
		}
	}
}

func TestSignTransactionsAnswersOverTheProtocol(t *testing.T) {
	dir := newStateDir(t)
	responses := session(t, dir,
		call(1, methodInitialize, `{"network":"mainnet"}`),
		call(2, methodSignTransactions, `{"requests":[{"index":0,"address":"x","signerRef":"op-none","encoded":""}]}`),
	)
	resp := responses["2"]
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "no funding operation") {
		t.Fatalf("response = %+v", resp)
	}
}
