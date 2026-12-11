package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const testAccount = "GD64YIY3TWGDMCNPP553DZPPR6LDUSFQOIJVFDPPXWEG3FVOJCCDBBHU5A"

var (
	goBTC = assetInfo{id: 386192725, decimals: 8, unit: "goBTC"}
	xALGO = assetInfo{id: 1134696561, decimals: 6, unit: "xALGO"}
	usdc  = assetInfo{id: 31566704, decimals: 6, unit: "USDC"}
)

// Two answers recorded from Tinyman's router API on mainnet: ALGO to USDC
// through the older router, one swap call over three hops; and goBTC to xALGO
// through the newer one, split over two paths in a swap group.
func loadQuote(t *testing.T, name string) routerQuote {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".quote.json")
	if err != nil {
		t.Fatal(err)
	}
	var q routerQuote
	if err := json.Unmarshal(data, &q); err != nil {
		t.Fatal(err)
	}
	return q
}

func testResolved(from, to assetInfo, amount uint64) resolved {
	account, _ := types.DecodeAddress(testAccount)
	return resolved{network: "mainnet", account: account, from: from, to: to, amount: amount, slippageBps: 50, router: true}
}

func TestCheckRouteRecorded(t *testing.T) {
	q := loadQuote(t, "algo-usdc")
	c, err := checkRoute(q, testResolved(algoAsset, usdc, 10000000), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if c.app != 2614712672 || c.minOutput != 993551 || c.expectedOutput != 998544 || c.fee != 15000 {
		t.Errorf("older router: app %d min %d expected %d fee %d", c.app, c.minOutput, c.expectedOutput, c.fee)
	}
	if len(c.legs) != 1 || c.legs[0].amount != 10000000 || len(c.legs[0].path) != 4 {
		t.Errorf("older router legs = %+v", c.legs)
	}

	q = loadQuote(t, "gobtc-xalgo-split")
	c, err = checkRoute(q, testResolved(goBTC, xALGO, 100000), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if c.app != 3422861405 || c.minOutput != 365968109 || len(c.legs) != 2 ||
		c.legs[0].amount+c.legs[1].amount != 100000 {
		t.Errorf("newer router: app %d min %d legs %+v", c.app, c.minOutput, c.legs)
	}
}

// Each change to a recorded answer must be refused.
func TestCheckRouteRefuses(t *testing.T) {
	arg := func(v uint64) string { return base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint64(nil, v)) }
	calls := func(q *routerQuote, name string) []*routeRecipe {
		var out []*routeRecipe
		for i := range q.Transactions {
			r := &q.Transactions[i]
			if r.Type == "appl" && len(r.Args) > 0 && r.Args[0] == base64.StdEncoding.EncodeToString([]byte(name)) {
				out = append(out, r)
			}
		}
		return out
	}
	transfer := func(q *routerQuote) *routeRecipe {
		for i := range q.Transactions {
			if q.Transactions[i].Type != "appl" {
				return &q.Transactions[i]
			}
		}
		return nil
	}
	cases := []struct {
		name   string
		quote  string
		mutate func(q *routerQuote)
		want   string
	}{
		{"other input amount quoted", "algo-usdc", func(q *routerQuote) { q.InputAmount = "10000001" }, "another swap"},
		{"other output asset quoted", "algo-usdc", func(q *routerQuote) { q.OutputAsset.ID = "1" }, "another swap"},
		{"fixed-output quote", "algo-usdc", func(q *routerQuote) { q.SwapType = "fixed-output" }, "another swap"},
		{"no transactions", "algo-usdc", func(q *routerQuote) { q.Transactions = nil }, "no route"},
		{"fee over the bound", "algo-usdc", func(q *routerQuote) { q.TransactionFee = "64001" }, "over the"},
		{"unknown router app", "algo-usdc", func(q *routerQuote) {
			for i := range q.Transactions {
				if q.Transactions[i].Type == "appl" {
					q.Transactions[i].AppID = 1002541853
				}
			}
		}, "not a Tinyman router"},
		{"second app", "algo-usdc", func(q *routerQuote) { calls(q, "noop")[0].AppID = 3119560942 }, "as well as router"},
		{"transfer elsewhere", "algo-usdc", func(q *routerQuote) { transfer(q).Receiver = testAccount }, "does not send"},
		{"transfer more", "algo-usdc", func(q *routerQuote) { transfer(q).Amount = 10000001 }, "does not send"},
		{"ASA instead of ALGO", "algo-usdc", func(q *routerQuote) { transfer(q).Type = "axfer" }, "does not send"},
		{"other ASA", "gobtc-xalgo-split", func(q *routerQuote) { transfer(q).AssetID = 31566704 }, "does not send"},
		{"second transfer", "algo-usdc", func(q *routerQuote) {
			q.Transactions = append(q.Transactions, *transfer(q))
		}, "2 transfers"},
		{"unknown transaction type", "algo-usdc", func(q *routerQuote) { q.Transactions[0].Type = "keyreg" }, "of type"},
		{"swap of another amount", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[1] = arg(9000000) }, "another amount"},
		{"minimum output too low", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[2] = arg(993550) }, "slippage allows"},
		{"path to another asset", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[5] = arg(2) }, "does not go from"},
		{"path past its end", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[5] = arg(9) }, "does not go from"},
		{"two swap calls without a group", "algo-usdc", func(q *routerQuote) {
			q.Transactions = append(q.Transactions, *calls(q, "swap")[0])
		}, "not one swap call"},
		{"split short of the input", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "swap")[0].Args[1] = arg(11351) }, "do not add up"},
		{"split overflowing", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "swap")[0].Args[1] = arg(^uint64(0) - 10) }, "overflow"},
		{"group of another amount", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "end_swap_group")[0].Args[3] = arg(99999) }, "another amount"},
		{"group of another output", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "start_swap_group")[0].Args[2] = arg(31566704) }, "other assets"},
		{"group minimum too low", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "end_swap_group")[0].Args[4] = arg(365968108) }, "slippage allows"},
		{"two group starts", "gobtc-xalgo-split", func(q *routerQuote) {
			q.Transactions = append(q.Transactions, *calls(q, "start_swap_group")[0])
		}, "one swap group"},
		{"swap leg with an old layout", "gobtc-xalgo-split", func(q *routerQuote) {
			s := calls(q, "swap")[0]
			s.Args = append(s.Args, arg(0))
		}, "unexpected layout"},
		{"missing output", "algo-usdc", func(q *routerQuote) { q.OutputAmount = "" }, "unreadable output amount"},
		{"empty fee", "algo-usdc", func(q *routerQuote) { q.TransactionFee = "" }, "unreadable fee"},
		{"missing price impact", "algo-usdc", func(q *routerQuote) { q.PriceImpact = "" }, "unreadable price impact"},
		{"NaN price impact", "algo-usdc", func(q *routerQuote) { q.PriceImpact = "NaN" }, "unreadable price impact"},
		{"unreadable argument", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[1] = "!" }, "unreadable app argument"},
		{"unknown router method", "algo-usdc", func(q *routerQuote) {
			extra := *calls(q, "noop")[0]
			extra.Args = []string{base64.StdEncoding.EncodeToString([]byte("claim_extra"))}
			q.Transactions = append(q.Transactions, extra)
		}, "does not take"},
		{"call without a method", "algo-usdc", func(q *routerQuote) { calls(q, "noop")[0].Args = nil }, "no method"},
		// The router programs read these arguments with btoi, which reads an
		// empty one as 0: a minimum the plugin could not read is no minimum.
		{"empty minimum", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[2] = "" }, "no eight-byte argument 2"},
		{"short minimum", "algo-usdc", func(q *routerQuote) {
			calls(q, "swap")[0].Args[2] = base64.StdEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff})
		}, "no eight-byte argument 2"},
		{"empty hop count", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[5] = "" }, "no eight-byte argument 5"},
		{"empty group minimum", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "end_swap_group")[0].Args[4] = "" }, "no eight-byte argument 4"},
		{"no group minimum", "gobtc-xalgo-split", func(q *routerQuote) {
			e := calls(q, "end_swap_group")[0]
			e.Args = e.Args[:4]
		}, "no eight-byte argument 4"},
		{"empty share", "gobtc-xalgo-split", func(q *routerQuote) { calls(q, "swap")[0].Args[1] = "" }, "no eight-byte argument 1"},
		{"minimum above the quote", "algo-usdc", func(q *routerQuote) { calls(q, "swap")[0].Args[2] = arg(998545) }, "above its quoted output"},
		// Each router app is read in its own program's layout. The newer
		// program's swap call reads the path elsewhere and pays nothing out,
		// so a single swap call to it would keep the input.
		{"single swap to a swap-group router", "algo-usdc", func(q *routerQuote) {
			for i := range q.Transactions {
				q.Transactions[i].AppID = 3119560942
			}
			transfer(q).AppID = 0
			transfer(q).Receiver = crypto.GetApplicationAddress(3119560942).String()
		}, "one swap group"},
		{"swap group to a single-swap router", "gobtc-xalgo-split", func(q *routerQuote) {
			for i := range q.Transactions {
				if q.Transactions[i].Type == "appl" {
					q.Transactions[i].AppID = 2614712672
				}
			}
			transfer(q).Receiver = crypto.GetApplicationAddress(2614712672).String()
		}, "single swap layout"},
	}
	for _, c := range cases {
		q := loadQuote(t, c.quote)
		r := testResolved(algoAsset, usdc, 10000000)
		if c.quote == "gobtc-xalgo-split" {
			r = testResolved(goBTC, xALGO, 100000)
		}
		c.mutate(&q)
		if _, err := checkRoute(q, r, 1000); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

func TestRouteTxns(t *testing.T) {
	q := loadQuote(t, "gobtc-xalgo-split")
	r := testResolved(goBTC, xALGO, 100000)
	c, err := checkRoute(q, r, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sp := types.SuggestedParams{FirstRoundValid: 10, LastRoundValid: 1010, GenesisID: "mainnet-v1.0", GenesisHash: make([]byte, 32), MinFee: 1000}
	txns, err := routeTxns(c, r.account, sp)
	if err != nil {
		t.Fatal(err)
	}
	if len(txns) != len(q.Transactions) {
		t.Fatalf("%d transactions, want %d", len(txns), len(q.Transactions))
	}
	router := crypto.GetApplicationAddress(3422861405)
	for i, txn := range txns {
		wantFee := uint64(0)
		if i == 0 {
			wantFee = 21000
		}
		if txn.Sender != r.account || uint64(txn.Fee) != wantFee {
			t.Errorf("txn %d: sender %s fee %d", i, txn.Sender, txn.Fee)
		}
		checkNoAuthority(t, i, txn)
		switch txn.Type {
		case types.AssetTransferTx:
			if txn.AssetReceiver != router || txn.AssetAmount != 100000 || uint64(txn.XferAsset) != goBTC.id || !txn.AssetCloseTo.IsZero() {
				t.Errorf("txn %d: transfer %+v", i, txn.AssetTransferTxnFields)
			}
		case types.ApplicationCallTx:
			isSwap := string(txn.ApplicationArgs[0]) == "swap"
			if uint64(txn.ApplicationID) != 3422861405 || txn.OnCompletion != types.NoOpOC || isSwap != (len(txn.Note) > 0) {
				t.Errorf("txn %d: call to %d, on completion %d, note %q", i, txn.ApplicationID, txn.OnCompletion, txn.Note)
			}
		default:
			t.Errorf("txn %d: type %s", i, txn.Type)
		}
	}
}

func TestRouterClientQuote(t *testing.T) {
	var got map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(body, &got)
		switch got["input_amount"] {
		case "1":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"SwapRouterNoRouteError","fallback_message":"no route"}`))
		case "2":
			_, _ = w.Write([]byte(strings.Repeat(" ", maxQuoteBytes+1)))
		default:
			data, _ := os.ReadFile("testdata/algo-usdc.quote.json")
			_, _ = w.Write(data)
		}
	}))
	defer server.Close()
	c := &routerClient{url: server.URL, http: server.Client()}

	q, err := c.quote(context.Background(), 0, 31566704, 10000000, 50)
	if err != nil || q.OutputAmount != "998544" {
		t.Fatalf("quote = %+v, %v", q, err)
	}
	want := map[string]string{"input_asset_id": "0", "output_asset_id": "31566704", "swap_type": "fixed-input", "input_amount": "10000000", "slippage": "0.005"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("request %s = %q, want %q", k, got[k], v)
		}
	}
	if _, err := c.quote(context.Background(), 0, 31566704, 1, 50); err == nil || !strings.Contains(err.Error(), "no route") {
		t.Errorf("API error: %v", err)
	}
	if _, err := c.quote(context.Background(), 0, 31566704, 2, 50); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("oversized answer: %v", err)
	}
}

// checkNoAuthority fails when a transaction rekeys, closes out or leases:
// the plugin sets none of these.
func checkNoAuthority(t *testing.T, i int, txn types.Transaction) {
	t.Helper()
	if !txn.RekeyTo.IsZero() || !txn.CloseRemainderTo.IsZero() || !txn.AssetCloseTo.IsZero() || txn.Lease != ([32]byte{}) {
		t.Errorf("txn %d: rekey %s, close %s, asset close %s, lease %x", i, txn.RekeyTo, txn.CloseRemainderTo, txn.AssetCloseTo, txn.Lease)
	}
}
