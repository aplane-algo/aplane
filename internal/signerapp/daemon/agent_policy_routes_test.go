// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/adminproto"
	asaregistry "github.com/aplane-algo/aplane/internal/asa/registry"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// routeError decodes an error reply and checks its status and code.
func routeError(t *testing.T, what string, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	response := w.Result()
	body, _ := io.ReadAll(response.Body)
	var reply signerapi.ErrorResponse
	_ = json.Unmarshal(body, &reply)
	if response.StatusCode != status || reply.Code != code {
		t.Fatalf("%s = %d %s, want %d %s", what, response.StatusCode, body, status, code)
	}
}

// generateAs generates a native ed25519 key with label through the HTTP
// route, as the caller of role, and returns its address.
func generateAs(t *testing.T, server *Signer, fingerprint string, role auth.Role, label string) string {
	t.Helper()
	w := serveAs(server, fingerprint, role, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: label})
	if w.Code != http.StatusOK {
		t.Fatalf("%s generate = %d %s", role, w.Code, w.Body.String())
	}
	return decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
}

// An agent reads the node's policy context, the default, and the governing
// document of each key it generated, optionally pinned to a snapshot; it
// can't read the policy of a key it did not generate, a client's or another
// agent's, a client reads none of it, and a locked signer answers none.
func TestPolicyReadsForAnAgent(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	get := func(fingerprint string, role auth.Role, path string) *httptest.ResponseRecorder {
		return serveAs(server, fingerprint, role, http.MethodGet, path, nil)
	}

	for _, path := range []string{"/policy/context", "/policy/default"} {
		routeError(t, "client "+path, serveAs(server, client, auth.RoleClient, http.MethodGet, path, nil), http.StatusForbidden, signerapi.ErrCodeForbidden)
	}
	w := get(agent, auth.RoleAgent, "/policy/context")
	if w.Code != http.StatusOK {
		t.Fatalf("/policy/context = %d %s", w.Code, w.Body.String())
	}
	context := decodeRouteReply[signerapi.PolicyContextResponse](t, w)
	if context.NodeRole != string(noderole.RoleSigner) || context.SnapshotSHA256 == "" || context.PolicySetSHA256 == "" || len(context.Networks) == 0 || len(context.Assets) == 0 {
		t.Fatalf("/policy/context = %+v", context)
	}

	w = get(agent, auth.RoleAgent, "/policy/default?snapshot="+context.SnapshotSHA256)
	if w.Code != http.StatusOK {
		t.Fatalf("/policy/default = %d %s", w.Code, w.Body.String())
	}
	nodeDefault := decodeRouteReply[signerapi.PolicyDocumentResponse](t, w)
	if nodeDefault.Selector != policy.DefaultKey || nodeDefault.Source != signerapi.PolicySourceDefault ||
		nodeDefault.SnapshotSHA256 != context.SnapshotSHA256 || nodeDefault.Document != testSignerPolicy || nodeDefault.SHA256 == "" {
		t.Fatalf("/policy/default = %+v", nodeDefault)
	}

	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	routeError(t, "client /policy/keys", get(client, auth.RoleClient, "/policy/keys/"+mine), http.StatusForbidden, signerapi.ErrCodeForbidden)
	w = get(agent, auth.RoleAgent, "/policy/keys/"+mine)
	if w.Code != http.StatusOK {
		t.Fatalf("own key, following the default = %d %s", w.Code, w.Body.String())
	}
	if got := decodeRouteReply[signerapi.PolicyDocumentResponse](t, w); got.Selector != mine ||
		got.Source != signerapi.PolicySourceDefault || got.Document != nodeDefault.Document || got.SHA256 != nodeDefault.SHA256 {
		t.Fatalf("own key, following the default = %+v", got)
	}

	app := server.adminServices().adminApp()
	ownDocument := policytest.MustDocument(noderole.RoleSigner, mine, `{"max_fee_microalgos":"5000"}`)
	if applied := app.ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: mine, Document: ownDocument}},
		ExpectedPolicySetSHA256: context.PolicySetSHA256,
		ExpectedSnapshotSHA256:  context.SnapshotSHA256,
	}); !applied.Success {
		t.Fatalf("apply the key's own policy: %s %s", applied.Code, applied.Error)
	}
	w = get(agent, auth.RoleAgent, "/policy/keys/"+mine)
	own := decodeRouteReply[signerapi.PolicyDocumentResponse](t, w)
	if w.Code != http.StatusOK || own.Source != signerapi.PolicySourceOwn || own.Document != ownDocument || own.SnapshotSHA256 == context.SnapshotSHA256 {
		t.Fatalf("own key, with its own policy = %d %+v", w.Code, own)
	}
	routeError(t, "a read pinned to a snapshot the node moved on from",
		get(agent, auth.RoleAgent, "/policy/keys/"+mine+"?snapshot="+context.SnapshotSHA256), http.StatusConflict, signerapi.ErrCodePolicySnapshotChanged)
	if w := get(agent, auth.RoleAgent, "/policy/keys/"+mine+"?snapshot="+strings.ToUpper(own.SnapshotSHA256)); w.Code != http.StatusOK {
		t.Fatalf("a read pinned to the current snapshot in upper case = %d %s", w.Code, w.Body.String())
	}
	for _, malformed := range []string{"zzz", own.SnapshotSHA256[:62]} {
		routeError(t, "a malformed snapshot "+malformed, get(agent, auth.RoleAgent, "/policy/default?snapshot="+malformed), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	}

	other := enrollTestAgent(t, server, "other")
	for name, theirs := range map[string]string{
		"a client's key":      generateAs(t, server, client, auth.RoleClient, ""),
		"another agent's key": generateAs(t, server, other, auth.RoleAgent, "other-1"),
	} {
		routeError(t, name, get(agent, auth.RoleAgent, "/policy/keys/"+theirs), http.StatusForbidden, signerapi.ErrCodeForbidden)
	}
	for _, selector := range []string{"AAAA", policy.DefaultKey} {
		routeError(t, "a key the node does not hold: "+selector, get(agent, auth.RoleAgent, "/policy/keys/"+selector), http.StatusNotFound, signerapi.ErrCodeNotFound)
	}

	server.productRuntime().Lock()
	for _, path := range []string{"/policy/context", "/policy/default", "/policy/keys/" + mine} {
		routeError(t, "a locked signer's "+path, get(agent, auth.RoleAgent, path), http.StatusForbidden, signerapi.ErrCodeLocked)
	}
	// The mode is a setting, not policy: /status reports it while locked.
	w = get(agent, auth.RoleAgent, "/status")
	if status := decodeRouteReply[signerapi.StatusResponse](t, w); w.Code != http.StatusOK || status.State != "locked" || status.AgentChanges != "review" {
		t.Fatalf("a locked signer's /status = %d %+v", w.Code, status)
	}
}

// testAssetCreator is every test asset's creator.
const testAssetCreator = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"

// algodAssets serves the testnet genesis hash on the path the node's algod
// URL names, and counts the asset reads: every asset is a widget whose
// total no JSON number keeps exactly, the node has no asset 404, and asset
// 500 fails with an error naming the node's secrets. A test changes the
// chain between reads through its fields.
type algodAssets struct {
	mu    sync.Mutex
	reads int
	// manager is every asset's manager; gone makes every asset read find
	// nothing, and failing makes every one fail.
	manager       string
	gone, failing bool
	// units gives the assets it names a unit other than WDG.
	units map[uint64]string
	// gate, when set, holds each asset read until it is closed, after
	// telling reading the read started.
	gate, reading chan struct{}
}

func (a *algodAssets) RoundTrip(req *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, any(nil)
	path := strings.TrimPrefix(req.URL.Path, "/SECRET-PATH")
	id, isAsset := strings.CutPrefix(path, "/v2/assets/")
	switch {
	case path == "/versions":
		body = map[string]any{"genesis_hash_b64": testnetGenesisB64, "genesis_id": "testnet-v1.0", "versions": []string{"v2"}, "build": map[string]any{}}
	case isAsset:
		status, body = a.readAsset(id)
	default:
		status, body = http.StatusNotFound, map[string]any{}
	}
	raw, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
}

func (a *algodAssets) readAsset(id string) (int, any) {
	a.mu.Lock()
	a.reads++
	manager, gone, failing, gate, reading := a.manager, a.gone, a.failing, a.gate, a.reading
	unit, ok := a.units[parseAssetID(id)]
	a.mu.Unlock()
	if gate != nil {
		reading <- struct{}{}
		<-gate
	}
	if !ok {
		unit = "WDG"
	}
	switch {
	case id == "404" || gone:
		return http.StatusNotFound, map[string]any{"message": "asset does not exist"}
	case id == "500" || failing:
		return http.StatusInternalServerError, map[string]any{"message": "SECRET-ALGOD-DETAIL"}
	}
	return http.StatusOK, map[string]any{"index": parseAssetID(id), "params": map[string]any{
		"creator": testAssetCreator, "decimals": 2, "name": "Widget", "unit-name": unit, "total": uint64(math.MaxUint64),
		"url": "https://example.com", "manager": manager,
	}}
}

func parseAssetID(id string) uint64 {
	n, _ := strconv.ParseUint(id, 10, 64)
	return n
}

// readCount is the asset reads so far.
func (a *algodAssets) readCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reads
}

// set changes the chain under the fake's lock.
func (a *algodAssets) set(change func(*algodAssets)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

// serveAlgod makes node the algod the server reads testnet from.
func serveAlgod(server *Signer, node http.RoundTripper) {
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod/SECRET-PATH"}}
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node)
	}
}

// An agent looks up an asset the node could add, through the node's own
// algod: an asset the set already has, or an unknown network, is refused
// without a read, a failed read names nothing of the node's algod, each
// agent's lookups are bounded, and a locked signer reads nothing.
func TestAssetLookupForAnAgent(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	node := &algodAssets{}
	serveAlgod(server, node)
	lookup := func(fingerprint string, role auth.Role, req signerapi.AssetLookupRequest) *httptest.ResponseRecorder {
		return serveAs(server, fingerprint, role, http.MethodPost, "/assets/lookup", req)
	}

	routeError(t, "client lookup", lookup(client, auth.RoleClient, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345}),
		http.StatusForbidden, signerapi.ErrCodeForbidden)
	w := lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345})
	if w.Code != http.StatusOK {
		t.Fatalf("lookup = %d %s", w.Code, w.Body.String())
	}
	if got := decodeRouteReply[signerapi.AssetLookupResponse](t, w).Asset; got.AssetID != 12345 || got.Name != "Widget" ||
		got.UnitName != "WDG" || got.Decimals != 2 || got.Total != "18446744073709551615" || got.Network != "testnet" || got.GenesisHash == "" {
		t.Fatalf("lookup = %+v", got)
	}

	var builtin uint64
	for id := range asaregistry.AllBuiltinMetadata("testnet") {
		builtin = id
		break
	}
	routeError(t, "a built-in asset", lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: builtin}),
		http.StatusConflict, signerapi.ErrCodeAssetInSet)
	routeError(t, "an unknown network", lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "nowhere", AssetID: 12345}),
		http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	if node.reads != 1 {
		t.Fatalf("algod asset reads = %d, want only the first lookup's", node.reads)
	}
	routeError(t, "an asset the node's algod does not have", lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 404}),
		http.StatusNotFound, signerapi.ErrCodeNotFound)
	w = lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 500})
	routeError(t, "a failed read", w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	if body := w.Body.String(); strings.Contains(body, "SECRET") || strings.Contains(body, "mock-algod") {
		t.Fatalf("a failed read told the agent about the node's algod: %s", body)
	}

	// Five lookups so far count against the budget, refusals included; it
	// allows twenty in a minute, and the twenty-first is refused without a
	// read.
	for i := 5; i < 20; i++ {
		if w := lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345}); w.Code != http.StatusOK {
			t.Fatalf("lookup %d = %d %s", i+1, w.Code, w.Body.String())
		}
	}
	reads := node.reads
	routeError(t, "the twenty-first lookup", lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345}),
		http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	if node.reads != reads {
		t.Fatal("a refused lookup read the asset")
	}

	server.productRuntime().Lock()
	routeError(t, "a locked signer's lookup", lookup(agent, auth.RoleAgent, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 12345}),
		http.StatusForbidden, signerapi.ErrCodeLocked)
	if node.reads != reads {
		t.Fatal("a locked signer read the asset")
	}
}
