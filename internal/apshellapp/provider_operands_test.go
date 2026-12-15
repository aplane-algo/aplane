// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// liveAccounts is a signer holding keys and a node reporting auth
// addresses, both answering as they stand when asked.
type liveAccounts struct {
	mu   sync.Mutex
	keys []string
	// rotating are the keys served through the rotating flow, and status
	// the signer's last view of each.
	rotating map[string]bool
	status   []signerapi.RotatingAccountStatus
	auth     map[string]string
	locked   bool
	nodeDown bool
	signer   *httptest.Server
	node     *httptest.Server
}

func newLiveAccounts(t *testing.T, keys ...string) *liveAccounts {
	t.Helper()
	l := &liveAccounts{keys: keys, auth: make(map[string]string), rotating: make(map[string]bool)}
	l.signer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/status" {
			_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{State: "unlocked", Rotating: l.status})
			return
		}
		if r.URL.Path != "/keys" {
			http.NotFound(w, r)
			return
		}
		if l.locked {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"signer is locked","code":"locked"}`))
			return
		}
		var response signerapi.KeysResponse
		for _, address := range l.keys {
			key := signerapi.KeyInfo{Address: address, KeyType: "native.ed25519", AuthorizationKind: "ed25519"}
			if l.rotating[address] {
				key = signerapi.KeyInfo{Address: address, KeyType: "aplane.rotating-triple-xmss.v1", AuthorizationKind: "logic_sig", SigningFlow: signerapi.SigningFlowRotating1}
			}
			response.Keys = append(response.Keys, key)
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(l.signer.Close)
	l.node = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address, ok := strings.CutPrefix(r.URL.Path, "/v2/accounts/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.nodeDown {
			http.Error(w, `{"message":"node unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(models.Account{Address: address, AuthAddr: l.auth[address], Status: "Offline"})
	}))
	t.Cleanup(l.node.Close)
	return l
}

func (l *liveAccounts) setAuth(address, authAddr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.auth[address] = authAddr
}

func (l *liveAccounts) set(edit func(*liveAccounts)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	edit(l)
}

// app is an App on testnet connected to l's signer and node.
func (l *liveAccounts) app(t *testing.T) *App {
	t.Helper()
	client, err := algod.MakeClient(l.node.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.NewEngine("testnet", engine.WithAlgodClient(client))
	eng.Connection.SignerClient = signerclient.NewSignerClient(l.signer.URL)
	return New(eng, config.DefaultConfig(), t.TempDir())
}

func withdrawProvider() *discovery.Plugin {
	specs := []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeKeyword}, {Type: cmdspec.ArgTypeNumber}, {Type: cmdspec.ArgTypeAddress}}
	return &discovery.Plugin{Manifest: &manifest.Manifest{
		Name: "zs", ModelProvider: true, Networks: []string{"testnet"},
		Commands: []manifest.Command{{Name: "zs", ArgSpecs: specs}},
	}}
}

// An address operand is checked live, never from the caches: an account the
// caches still call signable, but rekeyed since to a key the signer does not
// hold, is refused, as is one whose key the signer no longer lists. A check
// that cannot be made refuses the command. Nothing refused reaches the
// provider.
func TestProviderOperandsAreCheckedLive(t *testing.T) {
	held, vault, other := types.Address{1}.String(), types.Address{4}.String(), types.Address{9}.String()
	live := newLiveAccounts(t, held)
	app := live.app(t)
	provider := withdrawProvider()
	plugins := &recordingPluginRuntime{plugin: provider}
	app.Plugins = plugins
	// The caches say vault is rekeyed to held, which the signer holds.
	if err := app.eng.PopulateSignerCache([]signerapi.KeyInfo{{Address: held, KeyType: "native.ed25519", AuthorizationKind: "ed25519"}}); err != nil {
		t.Fatal(err)
	}
	app.eng.AuthCache.AuthAddresses = map[string]string{vault: held}
	if !app.eng.IsAccountSignable(vault) {
		t.Fatal("the caches do not call vault signable")
	}
	withdraw := func(to string) error {
		_, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"withdraw", "5", to}, true)
		return err
	}

	// Live, vault is rekeyed to a key the signer does not hold.
	live.setAuth(vault, other)
	var operandErr *ProviderOperandError
	if err := withdraw(vault); !errors.As(err, &operandErr) || operandErr.Address != vault {
		t.Fatalf("withdraw to vault = %v, want a ProviderOperandError", err)
	}
	// Live, the signer no longer holds held's key.
	live.set(func(l *liveAccounts) { l.keys = nil })
	if err := withdraw(held); !errors.As(err, &operandErr) || operandErr.Address != held {
		t.Fatalf("withdraw to held = %v, want a ProviderOperandError", err)
	}
	live.set(func(l *liveAccounts) { l.keys = []string{held} })
	for name, edit := range map[string]func(*liveAccounts){
		"locked signer": func(l *liveAccounts) { l.locked = true },
		"node down":     func(l *liveAccounts) { l.nodeDown = true },
	} {
		live.set(edit)
		if err := withdraw(held); err == nil || errors.As(err, &operandErr) || !strings.Contains(err.Error(), "could not check") {
			t.Fatalf("%s: withdraw = %v, want the command refused as unchecked", name, err)
		}
		live.set(func(l *liveAccounts) { l.locked, l.nodeDown = false, false })
	}
	if len(plugins.ran) != 0 {
		t.Fatalf("plugin ran %q, want nothing sent", plugins.ran)
	}
	if err := withdraw(held); err != nil || len(plugins.ran) != 1 {
		t.Fatalf("withdraw to held = %v, ran %q, want it sent", err, plugins.ran)
	}
}

// A rotating account's stages are in no cache, so the ordinary rule calls
// it signable whatever its authorizer. As a destination it is signable only
// when the signer's status classifies the authorizer the node reports now
// as one of its stages: one it calls unknown is refused, and one its status
// has not seen refuses the command as unchecked, before and after the
// confirmation.
func TestARotatingDestinationNeedsAKnownLiveStage(t *testing.T) {
	rotating, stage, other := types.Address{5}.String(), types.Address{6}.String(), types.Address{9}.String()
	live := newLiveAccounts(t, rotating)
	live.set(func(l *liveAccounts) {
		l.rotating[rotating] = true
		l.auth[rotating] = stage
		l.status = []signerapi.RotatingAccountStatus{{Account: rotating, Authorizer: stage, Classification: signerapi.RotatingClassStage}}
	})
	app := live.app(t)
	plugins := &recordingPluginRuntime{plugin: withdrawProvider()}
	app.Plugins = plugins
	execution, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"withdraw", "5", rotating}, true)
	if err != nil || len(plugins.ran) != 1 {
		t.Fatalf("withdraw to a known stage = %v, ran %q", err, plugins.ran)
	}
	execution.Result = &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: "op-1"}}
	// At stage 0 the node reports no auth address, and the status names the
	// account itself.
	live.set(func(l *liveAccounts) {
		l.auth[rotating] = ""
		l.status = []signerapi.RotatingAccountStatus{{Account: rotating, Authorizer: rotating, Classification: signerapi.RotatingClassStage}}
	})
	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"withdraw", "5", rotating}, true); err != nil || len(plugins.ran) != 2 {
		t.Fatalf("withdraw at stage 0 = %v, ran %q", err, plugins.ran)
	}

	var operandErr *ProviderOperandError
	for name, c := range map[string]struct {
		auth      string
		status    signerapi.RotatingAccountStatus
		unchecked bool
	}{
		"an unknown authorizer": {auth: other, status: signerapi.RotatingAccountStatus{Account: rotating, Authorizer: other, Classification: signerapi.RotatingClassUnknown}},
		"a held key":            {auth: other, status: signerapi.RotatingAccountStatus{Account: rotating, Authorizer: other, Classification: signerapi.RotatingClassHeldKey}},
		"a switch not yet seen": {auth: other, unchecked: true, status: signerapi.RotatingAccountStatus{Account: rotating, Authorizer: stage, Classification: signerapi.RotatingClassStage}},
		"an unobserved account": {auth: stage, unchecked: true, status: signerapi.RotatingAccountStatus{Account: rotating, Authorizer: stage, Classification: signerapi.RotatingClassUnobserved}},
		"no status for it":      {auth: stage, unchecked: true, status: signerapi.RotatingAccountStatus{Account: other, Authorizer: stage, Classification: signerapi.RotatingClassStage}},
	} {
		live.set(func(l *liveAccounts) {
			l.auth[rotating] = c.auth
			l.status = []signerapi.RotatingAccountStatus{c.status}
		})
		_, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"withdraw", "5", rotating}, true)
		_, confirmErr := app.ConfirmPluginCommand(context.Background(), execution)
		for _, err := range []error{err, confirmErr} {
			switch {
			case c.unchecked && (err == nil || errors.As(err, &operandErr) || !strings.Contains(err.Error(), "could not check")):
				t.Errorf("%s: %v, want the command refused as unchecked", name, err)
			case !c.unchecked && (!errors.As(err, &operandErr) || operandErr.Address != rotating):
				t.Errorf("%s: %v, want a ProviderOperandError", name, err)
			}
		}
	}
	if len(plugins.ran) != 2 {
		t.Fatalf("plugin ran %q, want nothing more sent", plugins.ran)
	}
}

// A confirmed command is checked again before it is sent: a destination
// rekeyed away while the person read the confirmation is refused, and the
// provider gets nothing.
func TestAConfirmedProviderCommandIsCheckedAgain(t *testing.T) {
	held, vault, other := types.Address{1}.String(), types.Address{4}.String(), types.Address{9}.String()
	live := newLiveAccounts(t, held)
	live.setAuth(vault, held)
	app := live.app(t)
	provider := withdrawProvider()
	plugins := &recordingPluginRuntime{plugin: provider}
	app.Plugins = plugins
	execution, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"withdraw", "5", vault}, true)
	if err != nil {
		t.Fatalf("withdraw to vault = %v", err)
	}
	execution.Result = &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: "op-1"}}

	live.setAuth(vault, other)
	var operandErr *ProviderOperandError
	if _, err := app.ConfirmPluginCommand(context.Background(), execution); !errors.As(err, &operandErr) || operandErr.Address != vault {
		t.Fatalf("ConfirmPluginCommand() = %v, want a ProviderOperandError", err)
	}
	if len(plugins.ran) != 1 {
		t.Fatalf("plugin ran %q, want the confirmation not sent", plugins.ran)
	}
	live.setAuth(vault, held)
	if _, err := app.ConfirmPluginCommand(context.Background(), execution); err != nil || len(plugins.ran) != 2 {
		t.Fatalf("ConfirmPluginCommand() = %v, ran %q, want it sent", err, plugins.ran)
	}
}
