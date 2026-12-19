// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chainread

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apconfig "github.com/aplane-algo/aplane/internal/config"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// testnetGenesis is TestNet's genesis hash, which the default resolver maps
// to the "testnet" token.
var testnetGenesis = mustDecode("SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=")

func mustDecode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type fakeNode struct {
	genesis  []byte
	authAddr string
	round    uint64
	failAcct bool
	// asset is served at /v2/assets/<assetIndex>; assetIndex 0 serves none.
	assetIndex uint64
	asset      map[string]any
	// amounts are balances by address; failFor fails those accounts' reads.
	amounts map[string]uint64
	failFor map[string]bool
	// rounds are rounds by address, round the rest's; delay holds those
	// accounts' answers back; answerAs answers for those accounts under
	// another address.
	rounds   map[string]uint64
	delay    map[string]time.Duration
	answerAs map[string]string
	// versionCalls counts the genesis checks.
	versionCalls int32
}

func (f *fakeNode) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/versions":
			atomic.AddInt32(&f.versionCalls, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"genesis_hash_b64": base64.StdEncoding.EncodeToString(f.genesis),
				"genesis_id":       "test",
				"versions":         []string{"v2"},
				"build":            map[string]any{},
			})
		case strings.HasPrefix(r.URL.Path, "/v2/accounts/"):
			address := strings.TrimPrefix(r.URL.Path, "/v2/accounts/")
			if f.failAcct || f.failFor[address] {
				http.Error(w, `{"message":"boom"}`, http.StatusInternalServerError)
				return
			}
			if r.URL.Query().Get("exclude") != "all" {
				t.Errorf("account read did not exclude holdings: %s", r.URL.RawQuery)
			}
			time.Sleep(f.delay[address])
			round, ok := f.rounds[address]
			if !ok {
				round = f.round
			}
			answered := address
			if other, ok := f.answerAs[address]; ok {
				answered = other
			}
			body := map[string]any{"address": answered, "round": round, "amount": f.amounts[address]}
			if f.authAddr != "" {
				body["auth-addr"] = f.authAddr
			}
			_ = json.NewEncoder(w).Encode(body)
		case strings.HasPrefix(r.URL.Path, "/v2/assets/"):
			if f.assetIndex == 0 || r.URL.Path != fmt.Sprintf("/v2/assets/%d", f.assetIndex) {
				http.Error(w, `{"message":"asset does not exist"}`, http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"index": f.assetIndex, "params": f.asset})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readerFor(srv *httptest.Server) Reader {
	return Reader{
		Resolver: apconfig.DefaultGenesisHashNetworkResolver,
		AlgodConfig: func(network string) (*apconfig.AlgodNetworkConfig, error) {
			if network != "testnet" {
				return nil, errors.New("not configured")
			}
			return &apconfig.AlgodNetworkConfig{Server: srv.URL}, nil
		},
		MakeClient: func(server, token string) (*algod.Client, error) { return algod.MakeClient(server, token) },
	}
}

var account = types.Address{7}

func TestReadAccountWithoutAuthAddressIsSelfAuthorized(t *testing.T) {
	for name, authAddr := range map[string]string{
		"omitted":      "",
		"zero address": types.ZeroAddress.String(),
	} {
		t.Run(name, func(t *testing.T) {
			node := &fakeNode{genesis: testnetGenesis, round: 1234, authAddr: authAddr}
			view, err := readerFor(node.serve(t)).ReadAccount(context.Background(), testnetGenesis, account)
			if err != nil {
				t.Fatal(err)
			}
			if view.Authorizer != account || view.Round != 1234 {
				t.Fatalf("view = %+v", view)
			}
		})
	}
}

// ReadAccounts checks the node once, reads each account once, and keeps the
// accounts it could read when another's read fails.
func TestReadAccountsReadsEachAccountFromOneCheckedNode(t *testing.T) {
	funded, empty, broken := types.Address{1}, types.Address{2}, types.Address{3}
	node := &fakeNode{genesis: testnetGenesis, round: 77,
		amounts: map[string]uint64{funded.String(): 1_234_567_890},
		failFor: map[string]bool{broken.String(): true}}
	view, err := readerFor(node.serve(t)).ReadAccounts(context.Background(), testnetGenesis, []types.Address{funded, empty, broken, funded})
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&node.versionCalls); got != 1 {
		t.Errorf("the node's genesis was checked %d times, want once", got)
	}
	if got := view.Accounts[funded]; got.MicroAlgos != 1_234_567_890 || got.Authorizer != funded || got.Round != 77 {
		t.Errorf("funded = %+v", got)
	}
	if got, ok := view.Accounts[empty]; !ok || got.MicroAlgos != 0 {
		t.Errorf("empty = %+v, read %v", got, ok)
	}
	if _, ok := view.Accounts[broken]; ok || !errors.Is(view.Failed[broken], ErrUnavailable) {
		t.Errorf("broken: read %v, failure %v", ok, view.Failed[broken])
	}
	if len(view.Accounts) != 2 || len(view.Failed) != 1 || view.Round != 77 {
		t.Errorf("view = %+v", view)
	}
}

// ReadAccounts reports the earliest round among its reads, whatever order
// the reads end in: the earliest here is the middle account's, answered
// last.
func TestReadAccountsReportsTheEarliestRound(t *testing.T) {
	first, earliest, last := types.Address{1}, types.Address{2}, types.Address{3}
	node := &fakeNode{genesis: testnetGenesis,
		rounds: map[string]uint64{first.String(): 303, earliest.String(): 301, last.String(): 302},
		delay:  map[string]time.Duration{earliest.String(): 100 * time.Millisecond}}
	view, err := readerFor(node.serve(t)).ReadAccounts(context.Background(), testnetGenesis, []types.Address{first, earliest, last})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Accounts) != 3 || view.Round != 301 {
		t.Fatalf("view = %+v, want 3 accounts at round 301", view)
	}
}

// An answer for another account than the one asked is no read of it: the
// account is unavailable, alone, and the rest are read.
func TestReadAccountRefusesAnAnswerForAnotherAccount(t *testing.T) {
	other := types.Address{8}
	node := &fakeNode{genesis: testnetGenesis, round: 5, authAddr: types.Address{9}.String(),
		answerAs: map[string]string{account.String(): other.String()}}
	reader := readerFor(node.serve(t))
	if view, err := reader.ReadAccount(context.Background(), testnetGenesis, account); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ReadAccount = %+v, %v, want ErrUnavailable", view, err)
	}
	view, err := reader.ReadAccounts(context.Background(), testnetGenesis, []types.Address{account, other})
	if err != nil {
		t.Fatal(err)
	}
	if _, read := view.Accounts[account]; read || !errors.Is(view.Failed[account], ErrUnavailable) {
		t.Errorf("the account answered for another: read %v, failure %v", read, view.Failed[account])
	}
	if _, read := view.Accounts[other]; !read || len(view.Accounts) != 1 {
		t.Errorf("view = %+v, want only %s read", view, other)
	}
}

// ReadAccounts fails as a whole only where the node can't be used: the same
// checks ReadAccount makes before any account is read.
func TestReadAccountsFailsClosedOnTheNode(t *testing.T) {
	node := &fakeNode{genesis: make([]byte, 32), round: 5}
	if _, err := readerFor(node.serve(t)).ReadAccounts(context.Background(), testnetGenesis, []types.Address{account}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestReadAccountReturnsAuthAddress(t *testing.T) {
	stage := types.Address{9}
	node := &fakeNode{genesis: testnetGenesis, round: 99, authAddr: stage.String()}
	view, err := readerFor(node.serve(t)).ReadAccount(context.Background(), testnetGenesis, account)
	if err != nil {
		t.Fatal(err)
	}
	if view.Authorizer != stage {
		t.Fatalf("authorizer = %s, want %s", view.Authorizer, stage)
	}
}

func TestReadAccountFailsClosed(t *testing.T) {
	otherGenesis := make([]byte, 32)
	tests := []struct {
		name    string
		node    fakeNode
		genesis []byte
		mutate  func(*Reader)
	}{
		{name: "node on another network", node: fakeNode{genesis: otherGenesis, round: 5}, genesis: testnetGenesis},
		{name: "unmapped genesis hash", node: fakeNode{genesis: otherGenesis, round: 5}, genesis: otherGenesis},
		{name: "no algod for network", node: fakeNode{genesis: testnetGenesis, round: 5}, genesis: testnetGenesis, mutate: func(r *Reader) {
			r.AlgodConfig = func(string) (*apconfig.AlgodNetworkConfig, error) { return nil, errors.New("not configured") }
		}},
		{name: "account read error", node: fakeNode{genesis: testnetGenesis, failAcct: true}, genesis: testnetGenesis},
		{name: "zero round", node: fakeNode{genesis: testnetGenesis}, genesis: testnetGenesis},
		{name: "invalid auth address", node: fakeNode{genesis: testnetGenesis, round: 5, authAddr: "NOTANADDRESS"}, genesis: testnetGenesis},
		{name: "unconfigured reader", node: fakeNode{genesis: testnetGenesis, round: 5}, genesis: testnetGenesis, mutate: func(r *Reader) { r.MakeClient = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := tt.node
			r := readerFor(node.serve(t))
			if tt.mutate != nil {
				tt.mutate(&r)
			}
			if _, err := r.ReadAccount(context.Background(), tt.genesis, account); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
		})
	}
}

// A read cut short by its context still reports ErrUnavailable, with the
// context's error in the chain, so a caller can tell a cancelled read (a
// rotating sign answers a lock with the locked error) from the node's own
// failure. The genesis check, the account read and the asset read are
// covered. The context's error was once formatted into the text and lost.
func TestReadAccountCutByItsContextKeepsTheContextError(t *testing.T) {
	for _, at := range []string{"/versions", "/v2/accounts/", "/v2/assets/"} {
		t.Run(at, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			node := &fakeNode{genesis: testnetGenesis, round: 5}
			served := node.serve(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, at) {
					cancel()
					<-r.Context().Done()
					return
				}
				served.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			var err error
			if at == "/v2/assets/" {
				_, err = readerFor(srv).ReadAsset(ctx, testnetGenesis, 42)
			} else {
				_, err = readerFor(srv).ReadAccount(ctx, testnetGenesis, account)
			}
			if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want ErrUnavailable wrapping context.Canceled", err)
			}
		})
	}
}

func TestReadAssetFromTheVerifiedNode(t *testing.T) {
	creator := types.Address{3}.String()
	node := &fakeNode{genesis: testnetGenesis, assetIndex: 42, asset: map[string]any{
		"creator": creator, "decimals": 6, "total": 1000, "unit-name": "XYZ", "name": "Example", "clawback": creator,
	}}
	params, err := readerFor(node.serve(t)).ReadAsset(context.Background(), testnetGenesis, 42)
	if err != nil {
		t.Fatal(err)
	}
	if params.UnitName != "XYZ" || params.Decimals != 6 || params.Creator != creator || params.Clawback != creator {
		t.Fatalf("params = %+v", params)
	}
}

// A read fails closed, and an asset the checked node does not have is told
// apart from a node that could not answer.
func TestReadAssetFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		node fakeNode
		want error
	}{
		"node on another network": {fakeNode{genesis: make([]byte, 32), assetIndex: 42, asset: map[string]any{"creator": types.Address{3}.String()}}, ErrUnavailable},
		"no such asset":           {fakeNode{genesis: testnetGenesis}, ErrAssetNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			node := tc.node
			_, err := readerFor(node.serve(t)).ReadAsset(context.Background(), testnetGenesis, 42)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ReadAsset() error = %v, want %v", err, tc.want)
			}
			if tc.want == ErrAssetNotFound && errors.Is(err, ErrUnavailable) {
				t.Fatalf("ReadAsset() error = %v, also ErrUnavailable", err)
			}
		})
	}
}
