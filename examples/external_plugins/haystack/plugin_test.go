package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

type fakeChain struct {
	round   uint64
	opted   bool
	logs    map[string][][]byte
	queried []string
}

func (c *fakeChain) lastRound(context.Context) (uint64, error) { return c.round, nil }

func (c *fakeChain) optedIn(_ context.Context, a types.Address, asset uint64) (bool, error) {
	c.queried = append(c.queried, a.String())
	return c.opted, nil
}

func (c *fakeChain) asset(_ context.Context, id uint64) (assetInfo, error) {
	return assetInfo{id: id, decimals: 0, unit: "X"}, nil
}

func (c *fakeChain) confirmedLogs(_ context.Context, txid string) ([][]byte, uint64, bool, error) {
	logs, ok := c.logs[txid]
	return logs, c.round + 5, ok, nil
}

// fakeHaystack serves one fixture and records the requests it was sent.
type fakeHaystack struct {
	fixture string
	quotes  []string
	bodies  []map[string]any
	keys    []string
}

func (h *fakeHaystack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.keys = append(h.keys, r.Header.Get("X-API-Key"))
	var name string
	switch r.URL.Path {
	case "/api/fetchQuote":
		h.quotes = append(h.quotes, r.URL.RawQuery)
		name = h.fixture + ".quote.json"
	case "/api/fetchExecuteSwapTxns":
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		h.bodies = append(h.bodies, body)
		name = h.fixture + ".execute.json"
	default:
		http.NotFound(w, r)
		return
	}
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(b)
}

type harness struct {
	t      *testing.T
	p      *plugin
	chain  *fakeChain
	hs     *fakeHaystack
	stdin  *io.PipeWriter
	stdout *bufio.Reader
	next   int
}

func newHarness(t *testing.T, fixtureName string) *harness {
	t.Helper()
	t.Setenv("APSHELL_PLUGIN_STATE_DIR", t.TempDir())
	hs := &fakeHaystack{fixture: fixtureName}
	srv := httptest.NewServer(hs)
	t.Cleanup(srv.Close)
	api := newHaystackClient(srv.Client())
	api.baseURL = srv.URL

	_, e := fixtureByName(t, fixtureName).load(t)
	h := &harness{t: t, hs: hs, chain: &fakeChain{round: firstValid(t, e), logs: map[string][][]byte{}}}
	h.p = newPlugin(api)
	h.p.connect = func(url, token string) (chain, error) { return h.chain, nil }

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h.stdin, h.stdout = inW, bufio.NewReader(outR)
	done := make(chan error, 1)
	go func() {
		done <- serve(context.Background(), h.p, inR, outW)
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	var init initializeResult
	h.call("initialize", initializeParams{Network: "mainnet", AlgodURL: "http://algod", AlgodToken: "tok"}, &init)
	if !init.Success || init.Protocol != pluginProtocol {
		t.Fatalf("initialize: %+v", init)
	}
	return h
}

// call sends one JSON-RPC request to the running plugin and reads its reply.
func (h *harness) call(method string, params, out any) *rpcError {
	h.t.Helper()
	h.next++
	p, err := json.Marshal(params)
	if err != nil {
		h.t.Fatal(err)
	}
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.next, "method": method, "params": json.RawMessage(p)})
	if _, err := h.stdin.Write(append(line, '\n')); err != nil {
		h.t.Fatal(err)
	}
	reply, err := h.stdout.ReadBytes('\n')
	if err != nil {
		h.t.Fatal(err)
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(reply, &resp); err != nil {
		h.t.Fatalf("%s: %v: %s", method, err, reply)
	}
	if resp.Error != nil {
		return resp.Error
	}
	if err := json.Unmarshal(resp.Result, out); err != nil {
		h.t.Fatal(err)
	}
	return nil
}

func (h *harness) execute(args ...string) executeResult {
	h.t.Helper()
	var res executeResult
	ctx := execContext{
		Accounts:   []string{fixtureSwapper},
		Assets:     []contextAsset{{AssetID: usdc.id, Name: "USDC", UnitName: "USDC", Decimals: 6}},
		AddressMap: map[string]string{"sink": fixtureSwapper},
		Network:    "mainnet",
	}
	if err := h.call("execute", executeParams{Command: commandName, Args: args, Context: ctx}, &res); err != nil {
		h.t.Fatalf("execute: %v", err)
	}
	return res
}

// regroup does what apsigner does under presign-plan with nothing to add:
// computes the group ID over the intents and returns the router's sign requests.
func regroup(t *testing.T, res executeResult) ([]types.Transaction, []signRequest) {
	t.Helper()
	txns := make([]types.Transaction, len(res.Transactions))
	for i, in := range res.Transactions {
		raw, err := base64.StdEncoding.DecodeString(in.Encoded)
		if err != nil {
			t.Fatal(err)
		}
		if err := msgpack.Decode(raw, &txns[i]); err != nil {
			t.Fatal(err)
		}
	}
	gid, err := crypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatal(err)
	}
	signer := res.PluginSigners[0]
	var reqs []signRequest
	for i := range txns {
		txns[i].Group = gid
		if txns[i].Sender.String() == signer.Address {
			reqs = append(reqs, signRequest{
				Index: i, Address: signer.Address, SignerRef: signer.SignerRef,
				Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(txns[i])),
			})
		}
	}
	return txns, reqs
}

func TestSwapRoundTrip(t *testing.T) {
	h := newHarness(t, "algo-usdc")
	res := h.execute("swap", "10", "algo", "to", "usdc", "for", "sink")
	if !res.Success {
		t.Fatalf("swap: %s", res.Message)
	}
	if res.GroupMode != groupMode || !res.RequiresApproval || len(res.Transactions) != 3 || len(res.PluginSigners) != 1 {
		t.Fatalf("swap result: mode %q approval %v txns %d signers %d", res.GroupMode, res.RequiresApproval, len(res.Transactions), len(res.PluginSigners))
	}
	if q := h.hs.quotes[0]; !strings.Contains(q, "optIn=true") || !strings.Contains(q, "amount=10000000") ||
		!strings.Contains(q, "address="+fixtureSwapper) || !strings.Contains(q, "maxGroupSize=12") {
		t.Fatalf("quote query %q", q)
	}
	if b := h.hs.bodies[0]; b["address"] != fixtureSwapper || b["slippage"] != 0.5 {
		t.Fatalf("execute body %v", b)
	}
	for _, k := range h.hs.keys {
		if k != freeAPIKey {
			t.Fatalf("sent API key %q", k)
		}
	}

	txns, reqs := regroup(t, res)
	var signed signTransactionsResult
	if err := h.call("signTransactions", signTransactionsParams{Requests: reqs}, &signed); err != nil {
		t.Fatalf("signTransactions: %v", err)
	}
	if len(signed.Signed) != len(reqs) {
		t.Fatalf("signed %d of %d", len(signed.Signed), len(reqs))
	}
	router := mustAddress(res.PluginSigners[0].Address)
	var routeTxID string
	for _, s := range signed.Signed {
		raw, _ := base64.StdEncoding.DecodeString(s.Encoded)
		var stx types.SignedTxn
		if err := msgpack.Decode(raw, &stx); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(msgpack.Encode(stx.Txn), msgpack.Encode(txns[s.Index])) {
			t.Fatalf("slot %d: signed a different transaction", s.Index)
		}
		msg := append([]byte("TX"), msgpack.Encode(stx.Txn)...)
		if !ed25519.Verify(router[:], msg, stx.Sig[:]) {
			t.Fatalf("slot %d: signature does not verify", s.Index)
		}
		routeTxID = crypto.TransactionIDString(stx.Txn)
	}
	if h.p.pending != nil {
		t.Fatal("the pending swap outlived signTransactions")
	}

	h.chain.logs[routeTxID] = [][]byte{[]byte("noise"), swapEventLog(t, router)}
	cont := res.Continuation
	var final executeResult
	if err := h.call("execute", executeParams{Command: cont.Command, Args: cont.Args,
		Context: execContext{Network: "mainnet", Continuation: cont.Context}}, &final); err != nil {
		t.Fatal(err)
	}
	if !final.Success || final.Message != "Swapped 10.000000 ALGO for 1.192500 USDC" {
		t.Fatalf("result: %+v", final)
	}
}

func swapEventLog(t *testing.T, router types.Address) []byte {
	t.Helper()
	swapper := mustAddress(fixtureSwapper)
	enc, err := swapEventABI.Encode([]interface{}{
		uint64(0), usdc.id, uint8(0), uint64(10_000_000), uint64(10_000_000), uint64(1_193_700),
		uint64(1_192_500), uint64(0), uint64(0), uint64(0), uint64(900), uint64(300),
		swapper[:], swapper[:], protocolEscrow[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{}, swapEventSelector...), enc...)
}

func TestSignTransactionsRefusesChangedSlot(t *testing.T) {
	h := newHarness(t, "usdc-gobtc")
	res := h.execute("swap", "50", "usdc", "to", "386192725", "for", fixtureSwapper)
	if !res.Success {
		t.Fatalf("swap: %s", res.Message)
	}
	key := h.p.pending.draft.routerKey
	_, reqs := regroup(t, res)
	raw, _ := base64.StdEncoding.DecodeString(reqs[0].Encoded)
	var tx types.Transaction
	_ = msgpack.Decode(raw, &tx)
	tx.Fee = 5000
	reqs[0].Encoded = base64.StdEncoding.EncodeToString(msgpack.Encode(tx))

	var signed signTransactionsResult
	rerr := h.call("signTransactions", signTransactionsParams{Requests: reqs}, &signed)
	if rerr == nil || !strings.Contains(rerr.Message, "differs from the verified") {
		t.Fatalf("got %v, want a refusal", rerr)
	}
	if h.p.pending != nil || !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("a refused signing left the router key in memory")
	}
	if err := h.call("signTransactions", signTransactionsParams{Requests: reqs}, &signed); err == nil {
		t.Fatal("signed with no pending swap")
	}
}

func TestSignTransactionsRefusesForeignRequest(t *testing.T) {
	h := newHarness(t, "algo-usdc")
	res := h.execute("swap", "10", "algo", "to", "usdc", "for", "sink")
	_, reqs := regroup(t, res)
	reqs[0].SignerRef = "other"
	var signed signTransactionsResult
	if err := h.call("signTransactions", signTransactionsParams{Requests: reqs}, &signed); err == nil {
		t.Fatal("signed for another signer reference")
	}
}

func TestQuote(t *testing.T) {
	h := newHarness(t, "algo-usdc-exactout")
	res := h.execute("quote", "1", "algo", "to", "USDC", "exact-out")
	if !res.Success || res.Message != "Quote: about 8.344833 ALGO → 1.000000 USDC" {
		t.Fatalf("quote: %+v", res)
	}
	if len(h.chain.queried) != 0 {
		t.Fatal("a quote without an account looked up an opt-in")
	}
	if q := h.hs.quotes[0]; strings.Contains(q, "address=") || !strings.Contains(q, "type=fixed-output") {
		t.Fatalf("quote query %q", q)
	}
}

func TestExecuteRefusals(t *testing.T) {
	h := newHarness(t, "algo-usdc")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"swap", "10", "algo", "to", "usdc"}, "for <account>"},
		{[]string{"swap", "10", "algo", "to", "usdc", "for", "3IMNKFHT7BIUBIV57Y4VYQJM4BLXXWPKWY3CUN4QOIQ33CYJAVWKUDQF3Q"}, "holds no key"},
		{[]string{"swap", "10", "algo", "to", "usdc", "for", "sink", "slippage", "6"}, "high-slippage"},
		{[]string{"swap", "10", "algo", "to", "algo", "for", "sink"}, "for itself"},
		{[]string{"swap", "1.0000001", "algo", "to", "usdc", "for", "sink"}, "decimal places"},
		{[]string{"quote", "10", "nope", "to", "usdc"}, "unknown asset"},
		{[]string{"trade"}, "unknown subcommand"},
	} {
		res := h.execute(c.args...)
		if res.Success || !strings.Contains(res.Message, c.want) {
			t.Errorf("%v: %+v, want %q", c.args, res, c.want)
		}
	}
	if len(h.hs.quotes) != 0 {
		t.Fatalf("refused commands reached Haystack: %v", h.hs.quotes)
	}

	var res executeResult
	h.call("execute", executeParams{Command: commandName, Args: []string{"quote", "1", "algo", "to", "usdc"},
		Context: execContext{Network: "testnet"}}, &res)
	if res.Success || !strings.Contains(res.Message, "mainnet only") {
		t.Fatalf("testnet: %+v", res)
	}
}

func TestAPIKeyFileOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APSHELL_PLUGIN_STATE_DIR", dir)
	if k, _ := loadAPIKey(); k != freeAPIKey {
		t.Fatalf("no file: %q", k)
	}
	if err := os.WriteFile(filepath.Join(dir, apiKeyFile), []byte("hay_sk_mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, _ := loadAPIKey(); k != "hay_sk_mine" {
		t.Fatalf("file: %q", k)
	}
}

func TestRetryOn503(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"quote":"","fromASAID":0,"toASAID":1,"type":"fixed-input"}`))
	}))
	defer srv.Close()
	c := newHaystackClient(srv.Client())
	c.baseURL = srv.URL
	q, err := c.fetchQuote(context.Background(), freeAPIKey, quoteParams{to: 1, amount: 1, maxGroupSize: 12})
	if err != nil || calls != 2 || q.amount != 0 {
		t.Fatalf("calls %d, quote %+v, err %v", calls, q, err)
	}
}

func TestSignTransactionsRefusesAnIncompleteOrMixedSet(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, reqs []signRequest) []signRequest
		want   string
	}{
		{"a slot missing", func(t *testing.T, reqs []signRequest) []signRequest { return reqs[1:] }, "requests for the"},
		{"a slot twice", func(t *testing.T, reqs []signRequest) []signRequest {
			return append([]signRequest{reqs[0]}, append([]signRequest{reqs[0]}, reqs[2:]...)...)
		}, "requested twice"},
		{"two group IDs", func(t *testing.T, reqs []signRequest) []signRequest {
			raw, _ := base64.StdEncoding.DecodeString(reqs[1].Encoded)
			var tx types.Transaction
			_ = msgpack.Decode(raw, &tx)
			tx.Group[0] ^= 1
			reqs[1].Encoded = base64.StdEncoding.EncodeToString(msgpack.Encode(tx))
			return reqs
		}, "different group ID"},
		{"a swapper slot", func(t *testing.T, reqs []signRequest) []signRequest {
			reqs[0].Index = 0
			return reqs
		}, "not a router slot"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, "usdc-gobtc")
			res := h.execute("swap", "50", "usdc", "to", "386192725", "for", fixtureSwapper)
			if !res.Success {
				t.Fatalf("swap: %s", res.Message)
			}
			key := h.p.pending.draft.routerKey
			_, reqs := regroup(t, res)
			var signed signTransactionsResult
			rerr := h.call("signTransactions", signTransactionsParams{Requests: c.mutate(t, reqs)}, &signed)
			if rerr == nil || !strings.Contains(rerr.Message, c.want) {
				t.Fatalf("got %v, want %q", rerr, c.want)
			}
			if !bytes.Equal(key, make([]byte, len(key))) {
				t.Fatal("a refused request left the router key in memory")
			}
		})
	}
}

// The callback comes within the command that offered the swap, so the next
// command drops a swap the operator cancelled, and zeroes its key.
func TestNextCommandDropsAnUnsignedSwap(t *testing.T) {
	h := newHarness(t, "algo-usdc")
	res := h.execute("swap", "10", "algo", "to", "usdc", "for", "sink")
	if !res.Success {
		t.Fatalf("swap: %s", res.Message)
	}
	key := h.p.pending.draft.routerKey
	h.execute("quote", "10", "algo", "to", "usdc")
	if h.p.pending != nil || !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("the cancelled swap's key outlived the next command")
	}
}

func TestSwapViewNamesAssetsAndSeparatesQuote(t *testing.T) {
	h := newHarness(t, "usdc-gobtc")
	res := h.execute("swap", "50", "usdc", "to", "386192725", "for", fixtureSwapper)
	if !res.Success {
		t.Fatalf("swap: %s", res.Message)
	}
	b, _ := json.Marshal(res.Presentation)
	view := string(b)
	for _, want := range []string{
		"USDC, ASA 31566704 (in the node's ASA set)",
		"ASA 386192725 (not in the node's ASA set: its creator chose this name)",
		"Checked in the group by this plugin", "From Haystack's quote, not checked",
		"You receive at most", "keeps any output above the quote",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("the swap view lacks %q:\n%s", want, view)
		}
	}
}

func TestResolveAssetRefusesAnAmbiguousName(t *testing.T) {
	p := &plugin{chain: &fakeChain{}}
	assets := []contextAsset{{AssetID: 1, UnitName: "USD"}, {AssetID: 2, Name: "usd"}}
	if _, err := p.resolveAsset(context.Background(), "usd", assets); err == nil || !strings.Contains(err.Error(), "use the asset ID") {
		t.Fatalf("got %v, want an ambiguity refusal", err)
	}
	a, err := p.resolveAsset(context.Background(), "2", assets)
	if err != nil || a.id != 2 || !a.inSet {
		t.Fatalf("by ID: %+v, %v", a, err)
	}
	if a, _ := p.resolveAsset(context.Background(), "3", assets); a.inSet {
		t.Fatal("an ID outside the set was marked as in it")
	}
}

func TestParseSlippageTakesPlainDecimalsOnly(t *testing.T) {
	for _, s := range []string{"0x4", "0b11", "0o7", "1_0", "+3", "0x1p2", "1e1", "100", "4.999", "-1", "1/2", ""} {
		if _, err := parseSlippage(s, true); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
	for _, s := range []string{"0", "0.5", "5", "99.99"} {
		if _, err := parseSlippage(s, true); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := parseSlippage("5.01", false); err == nil {
		t.Error("5.01 without high-slippage was accepted")
	}
}

func TestParseUnitsRefusesImpossibleDecimals(t *testing.T) {
	if _, err := parseUnits("1", 1<<63); err == nil {
		t.Fatal("accepted 2^63 decimals")
	}
	if n, err := parseUnits("1.5", 19); err != nil || n != 15_000_000_000_000_000_000 {
		t.Fatalf("19 decimals: %d, %v", n, err)
	}
}

func TestHaystackClientRefusesRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/steal", http.StatusFound)
	}))
	defer srv.Close()
	c := newHaystackClient(nil)
	c.baseURL = srv.URL
	if _, err := c.fetchQuote(context.Background(), freeAPIKey, quoteParams{to: 1, amount: 1, maxGroupSize: 12}); err == nil ||
		!strings.Contains(err.Error(), "redirected") {
		t.Fatalf("got %v, want a redirect refusal", err)
	}
}

func TestInitializeRefusesAnotherNetwork(t *testing.T) {
	p := newPlugin(newHaystackClient(nil))
	p.connect = func(string, string) (chain, error) { return &fakeChain{}, nil }
	if res := p.initialize(initializeParams{Network: "testnet"}); res.Success {
		t.Fatal("initialized on testnet")
	}
}
