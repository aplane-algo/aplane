// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// algodAccounts is algodAssets' testnet algod answering account reads too,
// and counting them: an account's authorizer is its entry in authAddrs, or
// none; its round is its entry in rounds, or 1000; an account in failing
// fails with an error naming the node's secrets, and one in answerAs is
// answered under another address; otherChain makes the node answer
// mainnet's genesis hash, and versionsDown fails its genesis check in
// transport. onRead, if set, runs first on each account read, outside the
// fake's lock, and an error from it is the read's.
type algodAccounts struct {
	assets       algodAssets
	mu           sync.Mutex
	reads        int
	tokens       map[string]bool
	authAddrs    map[string]string
	rounds       map[string]uint64
	failing      map[string]bool
	answerAs     map[string]string
	otherChain   bool
	versionsDown bool
	onRead       func(req *http.Request) error
}

func (a *algodAccounts) RoundTrip(req *http.Request) (*http.Response, error) {
	path := strings.TrimPrefix(req.URL.Path, "/SECRET-PATH")
	address, isAccount := strings.CutPrefix(path, "/v2/accounts/")
	a.mu.Lock()
	onRead := a.onRead
	a.mu.Unlock()
	if isAccount && onRead != nil {
		if err := onRead(req); err != nil {
			return nil, err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokens == nil {
		a.tokens = map[string]bool{}
	}
	a.tokens[req.Header.Get("X-Algo-API-Token")] = true
	switch {
	case path == "/versions" && a.versionsDown:
		return nil, errors.New("connection refused")
	case path == "/versions" && a.otherChain:
		return algodReply(http.StatusOK, map[string]any{"genesis_hash_b64": config.AlgorandMainnetGenesisHash, "genesis_id": "mainnet-v1.0", "versions": []string{"v2"}, "build": map[string]any{}}), nil
	case !isAccount:
		return a.assets.RoundTrip(req)
	}
	a.reads++
	if a.failing[address] {
		return algodReply(http.StatusInternalServerError, map[string]any{"message": "SECRET-ALGOD-DETAIL"}), nil
	}
	round, ok := a.rounds[address]
	if !ok {
		round = 1000
	}
	answered := address
	if other, ok := a.answerAs[address]; ok {
		answered = other
	}
	account := map[string]any{"address": answered, "amount": 5_000_000, "round": round}
	if auth := a.authAddrs[address]; auth != "" {
		account["auth-addr"] = auth
	}
	return algodReply(http.StatusOK, account), nil
}

func algodReply(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{"Content-Type": {"application/json"}}}
}

// readCount is the account reads so far.
func (a *algodAccounts) readCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reads
}

// set changes the chain under the fake's lock.
func (a *algodAccounts) set(change func(*algodAccounts)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

// testAccounts returns n distinct addresses.
func testAccounts(n int) []string {
	accounts := make([]string, n)
	for i := range accounts {
		accounts[i] = types.Address{byte(i + 1)}.String()
	}
	return accounts
}

func readAuthorizers(server *Signer, fingerprint string, role auth.Role, req signerapi.AccountAuthorizersRequest) *httptest.ResponseRecorder {
	return serveAs(server, fingerprint, role, http.MethodPost, "/accounts/authorizers", req)
}

// readAuthorizersWithin is readAuthorizers by an agent, in a request whose
// context is ctx.
func readAuthorizersWithin(ctx context.Context, server *Signer, fingerprint string, req signerapi.AccountAuthorizersRequest) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(req)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/accounts/authorizers", bytes.NewReader(raw))
	r = r.WithContext(auth.ContextWithConnIdentity(r.Context(), auth.ConnIdentity{
		KeyFingerprint: fingerprint, Role: auth.RoleAgent, Revocation: &auth.Revocation{},
	}))
	w := httptest.NewRecorder()
	buildHTTPServer(server, 0).Handler.ServeHTTP(w, r)
	return w
}

// nonCanonical spells address with the unused low bits of its last
// character set: the same bytes and checksum, in a form Algorand refuses.
func nonCanonical(address string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	last := strings.IndexByte(alphabet, address[len(address)-1])
	return address[:len(address)-1] + string(alphabet[last|1])
}

// An agent reads, naming a key it generated, who authorizes each account:
// the auth address, or the account itself without one, at the earliest
// round read, here the middle account's, answered last. A client is
// refused, as is an agent naming a key it did not generate or one the node
// does not hold, a request whose accounts are not 1 to 16 distinct
// canonical addresses, and a network the node does not know, none of them
// reading the chain; a locked signer reads nothing.
func TestAccountAuthorizersForAnAgent(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	node := &algodAccounts{}
	serveAlgod(server, node)
	mine := generateAs(t, server, agent, auth.RoleAgent, "guard")
	accounts := testAccounts(3)
	node.set(func(n *algodAccounts) {
		n.authAddrs = map[string]string{accounts[0]: mine}
		n.rounds = map[string]uint64{accounts[0]: 1003, accounts[1]: 1001, accounts[2]: 1002}
		n.onRead = func(req *http.Request) error {
			if strings.HasSuffix(req.URL.Path, accounts[1]) {
				time.Sleep(100 * time.Millisecond)
			}
			return nil
		}
	})
	request := signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: accounts}

	routeError(t, "client read", readAuthorizers(server, client, auth.RoleClient, request), http.StatusForbidden, signerapi.ErrCodeForbidden)
	w := readAuthorizers(server, agent, auth.RoleAgent, request)
	if w.Code != http.StatusOK {
		t.Fatalf("read = %d %s", w.Code, w.Body.String())
	}
	want := signerapi.AccountAuthorizersResponse{
		Network: "testnet", GenesisHash: testnetGenesisB64, Round: 1001,
		Accounts: []signerapi.AccountAuthorizer{
			{Address: accounts[0], Authorizer: mine}, {Address: accounts[1], Authorizer: accounts[1]}, {Address: accounts[2], Authorizer: accounts[2]},
		},
		Unread: []string{},
	}
	if got := decodeRouteReply[signerapi.AccountAuthorizersResponse](t, w); !reflect.DeepEqual(got, want) {
		t.Fatalf("read = %+v, want %+v", got, want)
	}
	if strings.Contains(w.Body.String(), "5000000") {
		t.Fatalf("the read answered a balance: %s", w.Body.String())
	}

	reads := node.readCount()
	other := enrollTestAgent(t, server, "other")
	refusals := []struct {
		name   string
		req    signerapi.AccountAuthorizersRequest
		status int
		code   string
	}{
		{"a client's key", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: generateAs(t, server, client, auth.RoleClient, ""), Accounts: accounts},
			http.StatusForbidden, signerapi.ErrCodeForbidden},
		{"another agent's key", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: generateAs(t, server, other, auth.RoleAgent, "other-1"), Accounts: accounts},
			http.StatusForbidden, signerapi.ErrCodeForbidden},
		{"a key the node does not hold", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: accounts[1], Accounts: accounts},
			http.StatusNotFound, signerapi.ErrCodeNotFound},
		{"no key", signerapi.AccountAuthorizersRequest{Network: "testnet", Accounts: accounts}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"no network", signerapi.AccountAuthorizersRequest{Key: mine, Accounts: accounts}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"no accounts", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"17 accounts", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: testAccounts(17)}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"an account twice", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: []string{accounts[0], accounts[1], accounts[0]}},
			http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"an invalid address", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: []string{accounts[0], "NOT-AN-ADDRESS"}},
			http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"a non-canonical address", signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: []string{accounts[0], nonCanonical(accounts[1])}},
			http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		{"an unmapped network", signerapi.AccountAuthorizersRequest{Network: "nowhere", Key: mine, Accounts: accounts}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
	}
	for _, tc := range refusals {
		routeError(t, tc.name, readAuthorizers(server, agent, auth.RoleAgent, tc.req), tc.status, tc.code)
	}
	if w := readAuthorizers(server, agent, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: testAccounts(16)}); w.Code != http.StatusOK {
		t.Fatalf("16 accounts = %d %s", w.Code, w.Body.String())
	}
	if got := node.readCount() - reads; got != 16 {
		t.Fatalf("the refusals and 16 accounts made %d account reads, want 16", got)
	}

	server.productRuntime().Lock()
	routeError(t, "a locked signer's read", readAuthorizers(server, agent, auth.RoleAgent, request), http.StatusForbidden, signerapi.ErrCodeLocked)
	if got := node.readCount() - reads; got != 16 {
		t.Fatal("a locked signer read the chain")
	}
}

// An account whose own read fails is listed unread, the rest answered;
// when no account can be read, the node answers 503 unavailable with a
// message that names nothing of its algod.
func TestAccountAuthorizersReadFailures(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	node := &algodAccounts{}
	serveAlgod(server, node)
	mine := generateAs(t, server, agent, auth.RoleAgent, "guard")
	accounts := testAccounts(3)
	request := signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: accounts}

	node.set(func(n *algodAccounts) { n.failing = map[string]bool{accounts[1]: true} })
	w := readAuthorizers(server, agent, auth.RoleAgent, request)
	if w.Code != http.StatusOK {
		t.Fatalf("a partial read = %d %s", w.Code, w.Body.String())
	}
	got := decodeRouteReply[signerapi.AccountAuthorizersResponse](t, w)
	wantRead := []signerapi.AccountAuthorizer{{Address: accounts[0], Authorizer: accounts[0]}, {Address: accounts[2], Authorizer: accounts[2]}}
	if !reflect.DeepEqual(got.Accounts, wantRead) || !reflect.DeepEqual(got.Unread, []string{accounts[1]}) {
		t.Fatalf("a partial read = %+v, want %+v and %s unread", got, wantRead, accounts[1])
	}

	unavailable := map[string]func(){
		"every account's read failing": func() {
			node.set(func(n *algodAccounts) {
				n.failing = map[string]bool{accounts[0]: true, accounts[1]: true, accounts[2]: true}
			})
		},
		"a node on another chain": func() {
			node.set(func(n *algodAccounts) { n.failing, n.otherChain = nil, true })
		},
	}
	for name, arrange := range unavailable {
		arrange()
		w := readAuthorizers(server, agent, auth.RoleAgent, request)
		routeError(t, name, w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
		if body := w.Body.String(); strings.Contains(body, "SECRET") || strings.Contains(body, "mock-algod") || strings.Contains(body, "mainnet") {
			t.Fatalf("%s told the agent about the node's algod: %s", name, body)
		}
	}
	// mainnet is mapped, and the node has no algod for it.
	request.Network = "mainnet"
	routeError(t, "a network with no algod", readAuthorizers(server, agent, auth.RoleAgent, request), http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
}

// The read is bounded at 15 seconds and ends when the request does: an
// agent that goes away stops the node's read of the accounts.
func TestAccountAuthorizersReadIsBoundedAndEndsWithTheRequest(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	node := &algodAccounts{}
	serveAlgod(server, node)
	mine := generateAs(t, server, agent, auth.RoleAgent, "guard")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		bounded bool
		left    time.Duration
		ended   bool
	)
	node.set(func(n *algodAccounts) {
		n.onRead = func(req *http.Request) error {
			var deadline time.Time
			deadline, bounded = req.Context().Deadline()
			left = time.Until(deadline)
			cancel()
			select {
			case <-req.Context().Done():
				ended = true
				return req.Context().Err()
			case <-time.After(2 * time.Second):
				return nil
			}
		}
	})
	w := readAuthorizersWithin(ctx, server, agent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: testAccounts(1)})
	if !bounded || left <= 0 || left > 15*time.Second {
		t.Errorf("the read's deadline: set %v, %s away, want at most 15 s", bounded, left)
	}
	if !ended {
		t.Error("the read went on after the request ended")
	}
	routeError(t, "a read the request ended", w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
}

// The operator's log says why a read failed, the node as a whole or each
// account, naming the algod's URL but never its token; the agent's answer
// names neither. An account the algod answers for under another address
// is unread.
func TestAccountAuthorizersLogsWhyAReadFailed(t *testing.T) {
	logs := &syncBuffer{}
	appLogger.SetOutput(logs)
	t.Cleanup(func() { appLogger.SetOutput(os.Stderr) })
	server, _, agent := routeTestSigner(t)
	node := &algodAccounts{}
	serveAlgod(server, node)
	server.config.Algod["testnet"].Token = "SECRET-ALGOD-TOKEN"
	mine := generateAs(t, server, agent, auth.RoleAgent, "guard")
	accounts := testAccounts(3)
	request := signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: accounts}

	node.set(func(n *algodAccounts) { n.versionsDown = true })
	w := readAuthorizers(server, agent, auth.RoleAgent, request)
	routeError(t, "a node that does not answer", w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	if body := w.Body.String(); strings.Contains(body, "SECRET") || strings.Contains(body, "mock-algod") || strings.Contains(body, "refused") {
		t.Fatalf("the answer names the node's algod: %s", body)
	}
	if got := logs.String(); !strings.Contains(got, "authorizer read on testnet failed") || !strings.Contains(got, "SECRET-PATH/versions") {
		t.Fatalf("the log does not say why the node failed: %q", got)
	}

	node.set(func(n *algodAccounts) {
		n.versionsDown = false
		n.failing = map[string]bool{accounts[1]: true}
		n.answerAs = map[string]string{accounts[2]: accounts[0]}
	})
	w = readAuthorizers(server, agent, auth.RoleAgent, request)
	if w.Code != http.StatusOK {
		t.Fatalf("a partial read = %d %s", w.Code, w.Body.String())
	}
	got := decodeRouteReply[signerapi.AccountAuthorizersResponse](t, w)
	if want := []signerapi.AccountAuthorizer{{Address: accounts[0], Authorizer: accounts[0]}}; !reflect.DeepEqual(got.Accounts, want) || !reflect.DeepEqual(got.Unread, accounts[1:]) {
		t.Fatalf("a partial read = %+v, want %+v and the rest unread", got, want)
	}
	for _, account := range accounts[1:] {
		if line := "authorizer read of " + account + " on testnet failed"; !strings.Contains(logs.String(), line) {
			t.Errorf("the log does not say why %s was not read: %q", account, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "SECRET-ALGOD-DETAIL") {
		t.Errorf("the log does not carry the algod's answer: %q", logs.String())
	}
	node.mu.Lock()
	sent := node.tokens["SECRET-ALGOD-TOKEN"]
	node.mu.Unlock()
	if !sent || strings.Contains(logs.String(), "SECRET-ALGOD-TOKEN") {
		t.Fatalf("token sent %v; the log names it: %q", sent, logs.String())
	}
}

// Each account read counts one against the principal's chain-read budget,
// the 20 a minute asset lookups count against, from the request checks
// on: a refusal before them, an unmapped network included, counts
// nothing, and a request past the budget is refused whole, reading nothing
// and counting nothing. A mapped network with no algod is counted, as a
// failed read is.
func TestChainReadBudgetCountsAccountsAndAssetLookups(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	node := &algodAccounts{}
	serveAlgod(server, node)
	mine := generateAs(t, server, agent, auth.RoleAgent, "guard")
	read := func(n int) *httptest.ResponseRecorder {
		return readAuthorizers(server, agent, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: testAccounts(n)})
	}
	lookup := func() *httptest.ResponseRecorder {
		return serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/assets/lookup", signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345})
	}

	invalid := append(testAccounts(3), "NOT-AN-ADDRESS")
	routeError(t, "an invalid address", readAuthorizers(server, agent, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: mine, Accounts: invalid}),
		http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	routeError(t, "a key the node does not hold", readAuthorizers(server, agent, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: testAccounts(1)[0], Accounts: testAccounts(4)}),
		http.StatusNotFound, signerapi.ErrCodeNotFound)
	routeError(t, "an unmapped network", readAuthorizers(server, agent, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "nowhere", Key: mine, Accounts: testAccounts(16)}),
		http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	if w := read(16); w.Code != http.StatusOK {
		t.Fatalf("16 accounts after the refusals = %d %s", w.Code, w.Body.String())
	}
	reads := node.readCount()
	routeError(t, "5 accounts past the budget", read(5), http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	if node.readCount() != reads {
		t.Fatal("a read past the budget read the chain")
	}
	if w := lookup(); w.Code != http.StatusOK {
		t.Fatalf("an asset lookup within the budget = %d %s", w.Code, w.Body.String())
	}
	if w := read(3); w.Code != http.StatusOK {
		t.Fatalf("3 accounts within the budget = %d %s", w.Code, w.Body.String())
	}
	routeError(t, "an asset lookup past the budget", lookup(), http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	routeError(t, "an account past the budget", read(1), http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)

	other := enrollTestAgent(t, server, "other")
	theirs := generateAs(t, server, other, auth.RoleAgent, "other-1")
	routeError(t, "a network with no algod", readAuthorizers(server, other, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "mainnet", Key: theirs, Accounts: testAccounts(16)}),
		http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	routeError(t, "5 accounts after a counted failure", readAuthorizers(server, other, auth.RoleAgent, signerapi.AccountAuthorizersRequest{Network: "testnet", Key: theirs, Accounts: testAccounts(5)}),
		http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
}
