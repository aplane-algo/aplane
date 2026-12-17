// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/rotatinghybrid"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/lsig/rotatingtriplewotsc/signerops"
	rotatingsignerreg "github.com/aplane-algo/aplane/lsig/rotatingtriplewotsc/signerreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// testnetGenesisB64 maps to the built-in "testnet" token.
const testnetGenesisB64 = "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="

// mockAccountNode answers the two algod calls the chain reader makes.
type mockAccountNode struct {
	mu       sync.Mutex
	authAddr string
	round    uint64
}

func (n *mockAccountNode) set(authAddr string, round uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.authAddr, n.round = authAddr, round
}

func (n *mockAccountNode) transport() http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		var body any
		switch {
		case req.URL.Path == "/versions":
			body = map[string]any{"genesis_hash_b64": testnetGenesisB64, "genesis_id": "testnet-v1.0", "versions": []string{"v2"}, "build": map[string]any{}}
		case strings.HasPrefix(req.URL.Path, "/v2/accounts/"):
			account := map[string]any{"address": strings.TrimPrefix(req.URL.Path, "/v2/accounts/"), "round": n.round}
			if n.authAddr != "" {
				account["auth-addr"] = n.authAddr
			}
			body = account
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
		}
		raw, _ := json.Marshal(body)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(string(raw))),
			Request:    req,
		}, nil
	})
}

// installRotatingKey saves a fresh rotating key into the signer's store and
// returns its account and a copy of its seed for deriving stage addresses.
func installRotatingKey(t *testing.T, server *Signer) (types.Address, *coresigning.RotatingKeyMaterial) {
	t.Helper()
	rotatingsignerreg.Register()
	ir := server.productRuntime()
	var seed rotatinghybrid.Seed
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	defer seed.Zero()
	var genesis [rotatinghybrid.GenesisHashSize]byte
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)
	copy(genesis[:], gh)
	payload, address, err := rotatingsignerreg.NewKeyPayload(&seed, genesis)
	if err != nil {
		t.Fatal(err)
	}
	defer payload.ZeroSecrets()
	active, err := ir.ActiveKeyPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		_, err := keys.SaveNewPayload(active, payload, false, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, kr)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.Reload(); err != nil {
		t.Fatal(err)
	}
	account, _ := types.DecodeAddress(address)
	secret := &coresigning.RotatingKeyMaterial{Seed: append([]byte(nil), seed[:]...), GenesisHash: genesis[:]}
	t.Cleanup(secret.Zero)
	return account, secret
}

func TestStageTableWorkerFillsResolvedAndUnresolvedAccounts(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.stageFillBatch, server.stageFillMaxDeriv = 2, 4
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, secret := installRotatingKey(t, server)
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)

	// Fresh account: no auth address, so stage 0; the table covers 0 … 2 and
	// the worker goes idle.
	node.set("", 100)
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval {
		t.Fatalf("wait after resolved pass = %v, want idle interval", wait)
	}
	table, err := ir.StageTables().Table(account, gh, nil, "aplane.rotating-triple-wotsc.v1")
	if err != nil {
		t.Fatal(err)
	}
	if table.Len() != 3 {
		t.Fatalf("table len = %d, want 3 (stage 0 plus horizon 2)", table.Len())
	}
	if _, statErr := os.Stat(ir.KeyPaths().StageTablePath(account.String())); statErr != nil {
		t.Fatalf("table file not written beside the key store: %v", statErr)
	}
	for i := uint64(0); i < 3; i++ {
		want, err := signerops.StageOps{}.StageAddress(secret, i)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := table.Address(i); got != want {
			t.Fatalf("stage %d in table does not match derivation", i)
		}
	}

	// The account is ahead of the table: with four derivations per pass the
	// worker reports it as not yet found and asks to be called back soon,
	// instead of stopping at the horizon (2) or calling it foreign.
	stage9, _ := signerops.StageOps{}.StageAddress(secret, 9)
	node.set(stage9.String(), 200)
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableBusyInterval {
		t.Fatalf("wait after unresolved pass = %v, want busy interval", wait)
	}
	if table.Len() != 7 {
		t.Fatalf("unresolved pass len = %d, want 7 (stages 3 … 6 derived)", table.Len())
	}
	// The next pass reaches stage 9 after three derivations, spends its last
	// one on lookahead, and asks to continue; the pass after finishes the
	// lookahead through 11 and goes idle.
	wait := server.fillStageTables(context.Background(), ir)
	if stage, ok := table.Lookup(stage9); !ok || stage != 9 {
		t.Fatalf("stage 9 not resolved after two passes: %d, %v (len %d)", stage, ok, table.Len())
	}
	if wait != stageTableBusyInterval || table.Len() != 11 {
		t.Fatalf("after resolving: wait %v, len %d; want busy and 11", wait, table.Len())
	}
	if wait = server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval || table.Len() != 12 {
		t.Fatalf("after lookahead: wait %v, len %d; want idle and 12", wait, table.Len())
	}

	// A locked signer cannot reach the seed: the pass changes nothing and
	// falls back to the idle interval.
	ir.Lock()
	before := table.Len()
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval {
		t.Fatalf("wait while locked = %v, want idle interval", wait)
	}
	if table.Len() != before {
		t.Fatalf("locked pass changed the table: %d -> %d", before, table.Len())
	}
}

func TestLockingTheSignerStopsAndDrainsTheStageTableWorker(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	// A long pass: plenty of lookahead and budget, so only the lock can end it.
	server.config.Rotating.StageHorizon = 200
	server.stageFillBatch, server.stageFillMaxDeriv = 4, 200
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, _ := installRotatingKey(t, server)
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)
	node.set("", 100)

	done := make(chan struct{})
	go func() {
		defer close(done)
		server.fillStageTables(context.Background(), ir)
	}()
	table, err := ir.StageTables().Table(account, gh, nil, "aplane.rotating-triple-wotsc.v1")
	if err != nil {
		t.Fatal(err)
	}
	// Wait until the pass has derived something, then lock, so the lock lands
	// mid-pass however fast the machine is. Lock drains every window in which
	// the seed is held, so when it returns no copy of the seed exists; the
	// pass may still write the prefix it had already derived and finish its
	// pacing sleep, holding nothing sensitive.
	for deadline := time.Now().Add(10 * time.Second); table.Len() == 0; {
		if time.Now().After(deadline) {
			ir.Lock()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			t.Fatal("stage table pass derived nothing before the deadline")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ir.Lock()
	atLock := table.Len()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stage table pass did not end after the signer locked")
	}
	n := table.Len()
	if n == 0 || n > 8 {
		t.Fatalf("table len after lock = %d; want a few stages, not a whole pass", n)
	}
	if n > atLock+uint64(server.stageFillBatch) {
		t.Fatalf("table grew from %d to %d after lock; more than the already-derived batch", atLock, n)
	}
	// Nothing derives after the pass ends.
	time.Sleep(300 * time.Millisecond)
	if table.Len() != n {
		t.Fatalf("table grew after the pass ended: %d -> %d", n, table.Len())
	}
	// A pass while locked does nothing and reports idle.
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval || table.Len() != n {
		t.Fatalf("locked pass: wait %v, len %d", wait, table.Len())
	}
}

// A lock refuses key uses before it cancels the pass's context, so a pass can
// reach an account's identity read refused while its own context is still
// live. Such a pass is treated as not having happened: it publishes nothing,
// and the status and alerts from the last complete pass stand until the
// locked worker clears them. The pass once published the unobserved account,
// dropping its alerts, and then published every other account without it.
// The lock's first step is played by moving the runtime out of the unlocked
// state during the first account's chain read, before the second's identity
// read.
func TestPassCutByALockPublishesNothing(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	hub := &recordingAdminHub{}
	server.hub = hub
	ir := server.productRuntime()

	node := &mockAccountNode{}
	var armed atomic.Bool
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		base := node.transport()
		return algod.MakeClientWithTransport(serverURL, token, nil, roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.Path, "/v2/accounts/") && armed.CompareAndSwap(true, false) {
				ir.SetRecovery()
			}
			return base.RoundTrip(req)
		}))
	}
	a, _ := installRotatingKey(t, server)
	b, _ := installRotatingKey(t, server)
	// The pass visits accounts in address order; the second one is cut.
	second := b
	if b.String() < a.String() {
		second = a
	}
	// A release from the second account's stage 0 that expired unconfirmed:
	// an alert while the account is observed at its stage 0.
	server.rotatingReleases.Record(signersigning.ReleaseRecord{
		Account: second.String(), Stage: 0, StageAddr: second, TxID: "EXPIREDTX", LastValid: 120,
	})
	node.set("", 130)
	server.fillStageTables(context.Background(), ir)
	before, alerts := ir.RotatingAccountStatuses(), ir.RotatingAlerts()
	if len(before) != 2 || before[1].Account != second.String() || len(alerts) != 1 || !strings.Contains(alerts[0], "EXPIREDTX") {
		t.Fatalf("after a full pass: statuses %+v, alerts %v; want both accounts and the expired release's alert", before, alerts)
	}

	node.set("", 150)
	armed.Store(true)
	hub.statusCalled = false
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval {
		t.Fatalf("wait after the cut pass = %v, want idle", wait)
	}
	if armed.Load() {
		t.Fatal("the cut never happened")
	}
	if after := ir.RotatingAccountStatuses(); !reflect.DeepEqual(after, before) {
		t.Fatalf("statuses after the cut pass = %+v, want the last complete pass's %+v", after, before)
	}
	if after := ir.RotatingAlerts(); !reflect.DeepEqual(after, alerts) {
		t.Fatalf("alerts after the cut pass = %v, want the last complete pass's %v", after, alerts)
	}
	if hub.statusCalled {
		t.Fatal("apadmin was told a status from the cut pass")
	}
}

// A lock that refuses the key use of the last account's derivation, after
// that account's identity and chain reads, cuts the pass as one at the
// identity read does: the pass publishes nothing and the last complete pass's
// status stands. The deriver once turned the refusal into a quiet stop the
// pass did not hear of, so the half-filled report was published.
func TestPassCutAtADerivationPublishesNothing(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	node := &mockAccountNode{}
	node.set("", 130)
	var armed atomic.Bool
	a, _ := installRotatingKey(t, server)
	b, _ := installRotatingKey(t, server)
	last := b
	if b.String() < a.String() {
		last = a
	}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		base := node.transport()
		return algod.MakeClientWithTransport(serverURL, token, nil, roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/v2/accounts/"+last.String() && armed.CompareAndSwap(true, false) {
				// The lock's first step, after the last account's identity
				// read and before its derivations.
				ir.SetRecovery()
			}
			return base.RoundTrip(req)
		}))
	}
	server.fillStageTables(context.Background(), ir)
	before := ir.RotatingAccountStatuses()
	if len(before) != 2 {
		t.Fatalf("statuses after a full pass = %+v, want both accounts", before)
	}

	// A longer lookahead gives the next pass derivations to do.
	server.config.Rotating.StageHorizon = 5
	node.set("", 150)
	armed.Store(true)
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval {
		t.Fatalf("wait after the cut pass = %v, want idle", wait)
	}
	if armed.Load() {
		t.Fatal("the cut never happened")
	}
	if after := ir.RotatingAccountStatuses(); !reflect.DeepEqual(after, before) {
		t.Fatalf("statuses after the pass cut at a derivation = %+v, want the last complete pass's %+v", after, before)
	}
}

// A pass cut at an account still logs what that account's report has to
// say, here that its unreadable stage table was discarded (a one-time event),
// though the pass publishes nothing. The cut account's report was once dropped
// before the worker saw it.
func TestPassCutAtAnAccountStillLogsItsDiscardedTable(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	logs := &syncBuffer{}
	appLogger.SetOutput(logs)
	t.Cleanup(func() { appLogger.SetOutput(os.Stderr) })

	a, _ := installRotatingKey(t, server)
	b, _ := installRotatingKey(t, server)
	last := b
	if b.String() < a.String() {
		last = a
	}
	// An unreadable table file, which the pass discards when it opens it.
	tablePath := ir.KeyPaths().StageTablePath(last.String())
	if err := os.MkdirAll(filepath.Dir(tablePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tablePath, []byte("not a stage table"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := &mockAccountNode{}
	node.set("", 130)
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		base := node.transport()
		return algod.MakeClientWithTransport(serverURL, token, nil, roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/v2/accounts/"+last.String() {
				// The lock's first step, before the last account derives.
				ir.SetRecovery()
			}
			return base.RoundTrip(req)
		}))
	}

	server.fillStageTables(context.Background(), ir)
	if !strings.Contains(logs.String(), "rotating account "+last.String()+": ") || !strings.Contains(logs.String(), "rebuilding its stage table from the seed") {
		t.Fatalf("log = %q, want the cut account's discarded table", logs.String())
	}
	if got := ir.RotatingAccountStatuses(); len(got) != 0 {
		t.Fatalf("statuses after the cut pass = %+v, want nothing published", got)
	}
}

// syncBuffer is a log destination tests read while other goroutines write.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A lock that cancels a pass during an account's chain read fails that read
// with the cancellation itself, which is the lock, not the account's error:
// the worker does not log it. A real error from the same pass is still logged.
// The cancelled read was once logged as "stage table: ... context canceled".
func TestCancelledPassLogsOnlyRealAccountErrors(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	logs := &syncBuffer{}
	appLogger.SetOutput(logs)
	t.Cleanup(func() { appLogger.SetOutput(os.Stderr) })

	a, _ := installRotatingKey(t, server)
	b, _ := installRotatingKey(t, server)
	// The pass visits accounts in address order: the first one's read fails
	// at the node, and the lock lands during the second one's.
	first, second := a, b
	if b.String() < a.String() {
		first, second = b, a
	}
	node := &mockAccountNode{}
	node.set("", 100)
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		base := node.transport()
		return algod.MakeClientWithTransport(serverURL, token, nil, roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/v2/accounts/" + first.String():
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(`{"message":"node is down"}`)), Request: req}, nil
			case "/v2/accounts/" + second.String():
				ir.Lock()
				// The lock's cancellation reaches the read's context through
				// a derived context, so wait for it as a real transport does.
				select {
				case <-req.Context().Done():
				case <-time.After(10 * time.Second):
					return nil, errors.New("the lock did not cancel the chain read")
				}
				return nil, req.Context().Err()
			}
			return base.RoundTrip(req)
		}))
	}

	server.fillStageTables(context.Background(), ir)
	out := logs.String()
	if !strings.Contains(out, "rotating account "+first.String()+": stage table:") || !strings.Contains(out, "node is down") {
		t.Fatalf("log = %q, want the first account's real error", out)
	}
	if strings.Contains(out, "rotating account "+second.String()+": stage table:") {
		t.Fatalf("log = %q, want nothing for the read the lock cancelled", out)
	}
}

// TestLockCompletesWhileATableWriteIsStalled pins that the seed is released
// before table I/O: a stalled fsync must not keep the lock from completing,
// because nothing sensitive is in memory during the write.
func TestLockCompletesWhileATableWriteIsStalled(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 50
	server.stageFillBatch, server.stageFillMaxDeriv = 2, 50
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, _ := installRotatingKey(t, server)
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)
	node.set("", 100)

	stalled := make(chan struct{})
	proceed := make(chan struct{})
	var once sync.Once
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync && strings.Contains(path, "stages") {
			once.Do(func() { close(stalled) })
			<-proceed
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		server.fillStageTables(context.Background(), ir)
	}()
	select {
	case <-stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("table write never started")
	}

	// The write is blocked. Lock must still complete promptly, because the
	// seed was released before the write began.
	locked := make(chan struct{})
	go func() {
		ir.Lock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		close(proceed)
		t.Fatal("Lock waited on a stalled table write")
	}
	close(proceed)
	<-done

	table, err := ir.StageTables().Table(account, gh, nil, "aplane.rotating-triple-wotsc.v1")
	if err != nil {
		t.Fatal(err)
	}
	n := table.Len()
	time.Sleep(200 * time.Millisecond)
	if table.Len() != n || n > 4 {
		t.Fatalf("table len %d -> %d after lock; want a short, stable prefix", n, table.Len())
	}
}

// stallingBody sends no bytes until released, the way a node that returned
// headers and then hung would. Like the real transport, it gives up when
// the request's context ends.
type stallingBody struct {
	ctx     context.Context
	release <-chan struct{}
	entered chan<- struct{}
	once    sync.Once
}

func (b *stallingBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-b.release:
		return 0, io.EOF
	}
}

func (b *stallingBody) Close() error { return nil }

func TestLockingCancelsAStalledChainRead(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/versions" {
				raw, _ := json.Marshal(map[string]any{"genesis_hash_b64": testnetGenesisB64, "genesis_id": "testnet-v1.0", "versions": []string{"v2"}, "build": map[string]any{}})
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
			}
			// Headers arrive; the body never does.
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       &stallingBody{ctx: req.Context(), release: release, entered: entered},
				Request:    req,
			}, nil
		})
		return algod.MakeClientWithTransport(serverURL, token, nil, rt)
	}
	installRotatingKey(t, server)

	done := make(chan struct{})
	go func() {
		defer close(done)
		server.fillStageTables(context.Background(), ir)
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("chain read never started")
	}

	// The worker is blocked inside the node's response. Locking must free it
	// without waiting on the node, so the next unlock gets a working worker.
	ir.Lock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stage table pass stayed blocked on a stalled chain read after lock")
	}
}

// TestWorkerPublishesRotatingStatus drives a release through the real signer
// service and checks that the worker's pass turns the release memory into
// status: a note while in flight, a warning once expired, nothing once landed,
// each reaching /status and apadmin.
func TestWorkerPublishesRotatingStatus(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	hub := &recordingAdminHub{}
	server.hub = hub
	ir := server.productRuntime()

	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, secret := installRotatingKey(t, server)
	node.set("", 100)

	// Release a rotation from stage 0 through the audited signing service, as
	// the HTTP endpoint would. Approval is auto.
	ir.Config().SetUserAutoApprove(true)
	svc := server.newSigningServiceWithAudit(ir, &signingAuditLogger{log: server.auditLog})
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)
	var genesis [32]byte
	copy(genesis[:], gh)
	txn := types.Transaction{
		Type:             types.PaymentTx,
		Header:           types.Header{Sender: account, Fee: 1000, FirstValid: 100, LastValid: 200, GenesisHash: genesis},
		PaymentTxnFields: types.PaymentTxnFields{Receiver: account},
	}
	prep, svcErr := svc.PrepareRotatingWithContext(context.Background(), signerapi.RotatingPrepareRequest{
		Account: account.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(txn),
	}, ir.SnapshotKeySession())
	if svcErr != nil {
		t.Fatalf("prepare: %v", svcErr)
	}
	resp, svcErr := svc.SignRotatingWithContext(context.Background(), signerapi.RotatingSignRequest{
		Account: account.String(), Transactions: prep.Transactions,
	}, ir.SnapshotKeySession())
	if svcErr != nil {
		t.Fatalf("sign: %v", svcErr)
	}

	// In flight: a note, no warning, apadmin told nothing new.
	node.set("", 150)
	server.fillStageTables(context.Background(), ir)
	if w := ir.RotatingAlerts(); len(w) != 0 {
		t.Fatalf("warnings while in flight: %v", w)
	}
	if n := ir.RotatingNotes(); len(n) != 1 || !strings.Contains(n[0], "in flight") {
		t.Fatalf("notes while in flight: %v", n)
	}

	// Expired without landing: a warning, pushed to apadmin and /status.
	node.set("", 201)
	hub.statusCalled = false
	server.fillStageTables(context.Background(), ir)
	warnings := ir.RotatingAlerts()
	if len(warnings) != 1 || !strings.Contains(warnings[0], account.String()) || !strings.Contains(warnings[0], resp.TxID) {
		t.Fatalf("warnings after expiry: %v", warnings)
	}
	if !hub.statusCalled || len(hub.statusWarnings) != 1 {
		t.Fatalf("apadmin not told: called %v, warnings %v", hub.statusCalled, hub.statusWarnings)
	}
	status := server.restServiceWithSigningAudit(nil).Status(ir)
	if len(status.Warnings) == 0 || status.Warnings[len(status.Warnings)-1] != warnings[0] {
		t.Fatalf("/status warnings = %v", status.Warnings)
	}
	// Unchanged on the next pass: not re-notified.
	hub.statusCalled = false
	node.set("", 230)
	server.fillStageTables(context.Background(), ir)
	if hub.statusCalled {
		t.Fatal("an unchanged warning was published again")
	}

	// The rotation lands late: everything clears.
	stage1, _ := signerops.StageOps{}.StageAddress(secret, 1)
	node.set(stage1.String(), 260)
	server.fillStageTables(context.Background(), ir)
	if w, n := ir.RotatingAlerts(), ir.RotatingNotes(); len(w) != 0 || len(n) != 0 {
		t.Fatalf("after landing: warnings %v, notes %v", w, n)
	}
	if !hub.statusCalled {
		t.Fatal("apadmin not told the warning cleared")
	}

	// After a restart the memory is empty; the unlock path rebuilds it from
	// the audit log with verified addresses.
	server.rotatingReleases.Reset()
	server.rebuildReleaseMemory(context.Background(), ir, ir.LockGeneration())
	rec, ok := server.rotatingReleases.Get(account.String())
	if !ok || rec.Stage != 0 || rec.TxID != resp.TxID || rec.StageAddr != account || rec.NextAddr != stage1 {
		t.Fatalf("rebuilt release memory = %+v, %v", rec, ok)
	}
}

// TestRestoreAfterLossesKeepsEveryLoggedLeaf runs the two-loss case from
// the audit log through the restore to the status pass and the leaf choice.
// B signed on leaf L1, and A, whose pick was also L1, on L2. A loss emptied
// the memory and A's retry picked L1 again, a second message on B's leaf.
// A clean restore of that log must raise the reuse warning. Once B's entry is
// lost as well, the log still shows A on L1, so a transaction D whose pick is
// L1 must not sign on it a third time. Rotations of the log lose neither: D
// does not take L1 from B either.
func TestRestoreAfterLossesKeepsEveryLoggedLeaf(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, _ := installRotatingKey(t, server)
	node.set("", 100)
	ir.Config().SetUserAutoApprove(true)
	profile, ok := rotatingkey.Lookup(rotatingkey.RotatingTripleWotscV1)
	if !ok || profile.StatelessHash {
		t.Fatal("the test key type is not a leaf family")
	}

	// D is prepared first: L1 is the leaf its TxID picks.
	gh, _ := base64.StdEncoding.DecodeString(testnetGenesisB64)
	var genesis [32]byte
	copy(genesis[:], gh)
	spend := types.Transaction{
		Type:             types.PaymentTx,
		Header:           types.Header{Sender: account, Fee: 1000, FirstValid: 100, LastValid: 200, GenesisHash: genesis},
		PaymentTxnFields: types.PaymentTxnFields{Receiver: account},
	}
	prep, svcErr := server.newSigningServiceWithAudit(ir, &signingAuditLogger{log: server.auditLog}).PrepareRotatingWithContext(context.Background(), signerapi.RotatingPrepareRequest{
		Account: account.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(spend),
	}, ir.SnapshotKeySession())
	if svcErr != nil {
		t.Fatalf("prepare: %v", svcErr)
	}
	prepared, err := txnutil.DecodePrefixedHex(prep.Transactions[0])
	if err != nil {
		t.Fatal(err)
	}
	txID := algocrypto.TransactionID(prepared)
	lo, _ := profile.LeafRange(0)
	n := uint64(profile.LeavesPerStage)
	tree := profile.TreeOf(0)
	l1 := uint32(lo + uint64(txID[0])%n)
	l2 := uint32(lo + (uint64(l1)-lo+1)%n)

	type release struct {
		txid  string
		index uint32
	}
	// restoreLog makes a log holding releases, then rotated as often as
	// rotations says, the signer's audit log, and restores the memory from it
	// after an unlock.
	restoreLog := func(t *testing.T, rotations int, releases ...release) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "audit.log")
		auditLog, err := NewAuditLogger(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range releases {
			if err := (&signingAuditLogger{log: auditLog}).LogRotatingRelease(account.String(), r.txid, 0, 1000, tree, r.index); err != nil {
				t.Fatal(err)
			}
		}
		// A log opened at its size limit rotates on its next entry.
		filler := []byte(strings.Repeat(`{"event":"SIGN_REQUEST","reason":"filler"}`+"\n", 250_000))
		for range rotations {
			_ = auditLog.Close()
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write(filler); err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			if auditLog, err = NewAuditLogger(path); err != nil {
				t.Fatal(err)
			}
			auditLog.LogServerStart(0)
		}
		t.Cleanup(func() { _ = auditLog.Close() })
		server.auditLog = auditLog
		server.rotatingReleases.Reset()
		if !server.rebuildReleaseMemory(context.Background(), ir, ir.LockGeneration()) {
			t.Fatal("the restore did not finish")
		}
	}

	// One loss: the retained log proves the reuse.
	restoreLog(t, 0, release{"B", l1}, release{"A", l2}, release{"A", l1})
	if rec, _ := server.rotatingReleases.Get(account.String()); !rec.Reused || len(rec.Leaves) != 3 {
		t.Fatalf("restored memory = %+v, want three releases and reused", rec)
	}
	node.set("", 150)
	server.fillStageTables(context.Background(), ir)
	if w := ir.RotatingAlerts(); len(w) != 1 || !strings.Contains(w[0], "has signed more than one transaction") {
		t.Fatalf("warnings after restoring a log that shows reuse = %v (notes %v)", w, ir.RotatingNotes())
	}

	// signD signs D and returns its leaf.
	signD := func(t *testing.T) uint32 {
		t.Helper()
		resp, svcErr := server.newSigningServiceWithAudit(ir, &signingAuditLogger{log: server.auditLog}).SignRotatingWithContext(context.Background(), signerapi.RotatingSignRequest{
			Account: account.String(), Transactions: prep.Transactions,
		}, ir.SnapshotKeySession())
		if svcErr != nil {
			t.Fatalf("sign: %v", svcErr)
		}
		rec, _ := server.rotatingReleases.Get(account.String())
		signed, ok := rec.LeafFor(resp.TxID)
		if !ok {
			t.Fatalf("D's release not remembered: %+v", rec)
		}
		if rec.Reused {
			t.Fatalf("D's release on a free leaf marked as reuse: %+v", rec)
		}
		return signed.Index
	}

	// A second loss: B's entry is gone, A's two remain.
	restoreLog(t, 0, release{"A", l2}, release{"A", l1})
	if leaf := signD(t); leaf == l1 || leaf == l2 {
		t.Fatalf("D signed on leaf %d; the log shows A on %d and %d", leaf, l2, l1)
	}

	// Four rotations, which drop the file B's entry was written to.
	restoreLog(t, 4, release{"B", l1})
	if leaf := signD(t); leaf == l1 {
		t.Fatalf("D signed on leaf %d, which B signed before the log rotated", leaf)
	}
}

func releaseMemoryHeld(server *Signer, account string) bool {
	_, restored := server.rotatingReleases.ForLeafChoice(account, server.productRuntime().LockGeneration())
	return !restored
}

// A restore a lock cut short may be missing releases. The wait has to stay closed
// whichever generation the restore was given: one read just after the lock
// matches the current one, so the generation can't be the only thing consulted.
func TestRestoreEndedByALockStaysHeld(t *testing.T) {
	for _, mode := range []string{"generation from before the lock", "generation from after the lock", "generation from before the recovery", "generation read in recovery"} {
		t.Run(mode, func(t *testing.T) {
			server, cleanup := setupTestSigner(t)
			defer cleanup()
			ir := server.productRuntime()
			account, _ := installRotatingKey(t, server)
			auditPath := filepath.Join(t.TempDir(), "audit.log")
			auditLog, err := NewAuditLogger(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = auditLog.Close() }()
			server.auditLog = auditLog
			if err := (&signingAuditLogger{log: auditLog}).LogRotatingRelease(account.String(), "TXID", 0, 1000, 0, 0); err != nil {
				t.Fatal(err)
			}

			server.rotatingReleases.Reset()
			generation := ir.LockGeneration()
			// Read during recovery the generation is the current one, so only
			// the signer's state says the restore cannot finish.
			if strings.Contains(mode, "recovery") {
				ir.EnterRecovery(nil)
			} else {
				ir.Lock()
			}
			if mode == "generation from after the lock" || mode == "generation read in recovery" {
				generation = ir.LockGeneration()
			}
			if server.rebuildReleaseMemory(context.Background(), ir, generation) {
				t.Fatal("a restore on a signer that can't sign reported that it finished")
			}
			if !releaseMemoryHeld(server, account.String()) {
				t.Fatal("a restore ended by a lock opened the wait")
			}
		})
	}
}

// A restore with nothing to do can't be interrupted, so only the generation shows
// that it served an earlier session.
func TestRestoreFromAnEarlierSessionStaysHeld(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	const account = "ACCOUNT"
	server.rotatingReleases.Reset()
	generation := ir.LockGeneration()
	ir.Lock()
	ir.SetUnlocked()
	if server.rebuildReleaseMemory(context.Background(), ir, generation) {
		t.Fatal("a restore for an earlier session reported that it finished")
	}
	if !releaseMemoryHeld(server, account) {
		t.Fatal("a restore for an earlier session opened the wait")
	}
}

// Recovery can start after the restore's context exists. It ends the session:
// the generation moves and the context is cancelled, as at a lock, and the
// restore stops with its accounts held.
func TestRecoveryDuringARestoreKeepsTheAccountHeld(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	account, _ := installRotatingKey(t, server)
	generation := ir.LockGeneration()
	ctx, cancel := ir.LockCancelContext(context.Background())
	defer cancel()
	session := ir.SnapshotKeySession()
	server.rotatingReleases.Reset()
	svc := &signersigning.Service{Planner: server.newPlannerWithAudit(nil), Rotating: server.rotatingDeps(ir)}

	ir.EnterRecovery(nil)
	// The cancellation reaches the context a moment after the transition.
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("recovery did not cancel a context from the session it ended")
	}
	if ir.LockGeneration() == generation {
		t.Fatal("recovery left the unlocked session's generation in place")
	}
	n, err := svc.RebuildReleaseMemory(ctx, session, generation, []signersigning.AuditedRelease{{
		Account: account.String(), Stage: 0, TxID: "OLD", LastValid: 1000,
		Leaves: []signersigning.LeafRelease{{Tree: 0, Index: 0, TxID: "OLD", LastValid: 1000}},
	}})
	if n != 0 || !errors.Is(err, signersigning.ErrRestoreInterrupted) {
		t.Fatalf("restore: rebuilt %d, err %v", n, err)
	}
	if !releaseMemoryHeld(server, account.String()) {
		t.Fatal("recovery during a restore opened the wait")
	}
}

func TestFinishedRestoreOpensTheWait(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	const account = "ACCOUNT"
	server.rotatingReleases.Reset()
	if !server.rebuildReleaseMemory(context.Background(), ir, ir.LockGeneration()) {
		t.Fatal("a restore with nothing to do didn't finish")
	}
	if releaseMemoryHeld(server, account) {
		t.Fatal("a finished restore left the account held")
	}
}

// A recovery and a reconcile leave the signer unlocked with its keyring, but
// in a new session: the memory restored for the old one holds every account
// until it is restored again, because the reconcile may have brought back an
// account the first restore skipped.
func TestRecoveryRoundTripHoldsTheMemoryForANewRestore(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	const account = "ACCOUNT"
	server.rotatingReleases.Reset()
	before := ir.LockGeneration()
	if !server.rebuildReleaseMemory(context.Background(), ir, before) || releaseMemoryHeld(server, account) {
		t.Fatal("the first restore did not open the wait")
	}
	ir.EnterRecovery(nil)
	if !ir.PromoteRecoveryToUnlocked() {
		t.Fatal("recovery did not promote")
	}
	if ir.LockGeneration() == before {
		t.Fatal("the recovery round trip left the session's generation in place")
	}
	if !releaseMemoryHeld(server, account) {
		t.Fatal("the memory restored before the recovery is open in the session after it")
	}
	// The worker's restore for the earlier session cannot open the new one.
	if server.rebuildReleaseMemory(context.Background(), ir, before) {
		t.Fatal("a restore for the session before the recovery reported that it finished")
	}
	if !releaseMemoryHeld(server, account) {
		t.Fatal("a restore for the earlier session opened the wait")
	}
	if !server.rebuildReleaseMemory(context.Background(), ir, ir.LockGeneration()) || releaseMemoryHeld(server, account) {
		t.Fatal("the restore for the new session did not open the wait")
	}
}

// A lock and unlock between two worker passes leave the state looking unchanged.
// The generation has to show the worker that the memory needs restoring.
func TestWorkerRestoresAfterALockItNeverSaw(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	const account = "ACCOUNT"
	// Held from the start, as the worker's service leaves it, so the wait below
	// can only end with the worker's own restore.
	server.rotatingReleases.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.runStageTableWorker(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting: %s", what)
			}
			ir.WakeStageWork()
			time.Sleep(5 * time.Millisecond)
		}
	}
	eventually("the first restore", func() bool { return !releaseMemoryHeld(server, account) })

	server.rotatingReleases.Record(signersigning.ReleaseRecord{Account: account, Stage: 3, TxID: "PLANTED"})
	ir.Lock()
	ir.SetUnlocked()
	eventually("the restore after the unseen lock", func() bool {
		rec, _ := server.rotatingReleases.ForLeafChoice(account, server.productRuntime().LockGeneration())
		return rec.TxID != "PLANTED" && !releaseMemoryHeld(server, account)
	})
}

// stopAuditRecorder records the lifecycle's audit shutdown calls.
type stopAuditRecorder struct {
	mu         sync.Mutex
	stopped    bool
	incomplete string
	closed     bool
}

func (r *stopAuditRecorder) LogServerStop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

func (r *stopAuditRecorder) LogServerStopIncomplete(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.incomplete = reason
}

func (r *stopAuditRecorder) FlushSummaries() {}

func (r *stopAuditRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return nil
}

// A worker stalled in a stage table write past the shutdown deadline, which
// no cancellation reaches and during which it holds no key material, does not
// keep the keyring in memory: shutdown zeroes it and closes the audit log,
// and records SERVER_STOP_INCOMPLETE naming the worker. Its stop once
// reported the deadline error here, so shutdown skipped the zeroing, and
// then returned nil, so shutdown recorded a clean SERVER_STOP under a live
// worker.
func TestShutdownPastAStalledTableWriteZeroesTheKeyringAndRecordsTheWorker(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 50
	server.stageFillBatch, server.stageFillMaxDeriv = 2, 50
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	installRotatingKey(t, server)
	node.set("", 100)
	if err := ir.WithKeyring(func(*crypto.Keyring) error { return nil }); err != nil {
		t.Fatalf("keyring before shutdown: %v", err)
	}

	stalled := make(chan struct{})
	proceed := make(chan struct{})
	var stallOnce, proceedOnce sync.Once
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync && strings.Contains(path, "stages") {
			stallOnce.Do(func() { close(stalled) })
			<-proceed
		}
		return nil
	}
	worker := stageTableWorkerService(server)
	// The worker reads the hook until it exits, so the hook is cleared only
	// once the worker is released and gone.
	defer func() {
		proceedOnce.Do(func() { close(proceed) })
		_ = worker.Stop(context.Background())
		fsutil.TestHook = nil
	}()

	audit := &stopAuditRecorder{}
	runCtx, signal := context.WithCancel(context.Background())
	defer signal()
	err := signerstartup.RunLifecycle(runCtx, signerstartup.LifecyclePlan{
		ProductRuntime:  ir,
		ShutdownTimeout: 200 * time.Millisecond,
		AuditLog:        audit,
		Services: []signerstartup.LifecycleService{
			worker,
			{
				Name: "stall trigger",
				Start: func(context.Context, chan<- error) error {
					ir.WakeStageWork()
					select {
					case <-stalled:
					case <-time.After(10 * time.Second):
						return errors.New("the worker's table write never started")
					}
					signal()
					return nil
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RunLifecycle = %v, want nil for a run ended by a signal", err)
	}
	// The write is still stalled: proceed is closed only by the deferred call.
	audit.mu.Lock()
	stopped, incomplete, closed := audit.stopped, audit.incomplete, audit.closed
	audit.mu.Unlock()
	if stopped || incomplete != "rotating stage table worker: still running at the shutdown deadline" || !closed {
		t.Fatalf("audit shutdown = stopped %v incomplete %q closed %v; want SERVER_STOP_INCOMPLETE naming the worker and the log closed", stopped, incomplete, closed)
	}
	if err := ir.WithKeyring(func(*crypto.Keyring) error { return nil }); !errors.Is(err, keystore.ErrStoreLocked) {
		t.Fatalf("keyring after shutdown: %v; want it zeroed", err)
	}
	if _, err := ir.SnapshotKeySession().GetKeyWithContext(context.Background(), "missing"); !errors.Is(err, keystore.ErrStoreLocked) {
		t.Fatalf("key session after shutdown: %v; want it cleared", err)
	}
}

// A worker that exits in time is a clean stop even when the services
// stopped before it used the whole shared deadline: it stopped when shutdown
// began, so its stop finds it gone and reports nothing.
func TestShutdownAfterOtherServicesUsedTheDeadlineIsCompleteForAHealthyWorker(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	if err := ir.WithKeyring(func(*crypto.Keyring) error { return nil }); err != nil {
		t.Fatalf("keyring before shutdown: %v", err)
	}
	worker := stageTableWorkerService(server)
	defer func() { _ = worker.Stop(context.Background()) }()

	audit := &stopAuditRecorder{}
	runCtx, signal := context.WithCancel(context.Background())
	defer signal()
	err := signerstartup.RunLifecycle(runCtx, signerstartup.LifecyclePlan{
		ProductRuntime:  ir,
		ShutdownTimeout: 200 * time.Millisecond,
		AuditLog:        audit,
		Services: []signerstartup.LifecycleService{
			worker,
			{
				Name:  "HTTP server",
				Start: func(context.Context, chan<- error) error { signal(); return nil },
				// A slow drain that ends just as the deadline does.
				Stop: func(ctx context.Context) error { <-ctx.Done(); return nil },
			},
		},
	})
	if err != nil {
		t.Fatalf("RunLifecycle = %v, want nil for a run ended by a signal", err)
	}
	audit.mu.Lock()
	stopped, incomplete, closed := audit.stopped, audit.incomplete, audit.closed
	audit.mu.Unlock()
	if !stopped || incomplete != "" || !closed {
		t.Fatalf("audit shutdown = stopped %v incomplete %q closed %v; want SERVER_STOP and the log closed", stopped, incomplete, closed)
	}
	if err := ir.WithKeyring(func(*crypto.Keyring) error { return nil }); !errors.Is(err, keystore.ErrStoreLocked) {
		t.Fatalf("keyring after shutdown: %v; want it zeroed", err)
	}
}

// The worker stops when shutdown begins, not at its turn in the stop order,
// where it comes last. Here a serve failure ends the run while the worker is
// in a chain read, and the read is cancelled while the service started after
// the worker is still stopping. The worker once ran on a context of its own
// until its own stop, so its passes went on through every other service's
// drain and it met its stop with whatever was left of the deadline.
func TestShutdownStopsTheWorkerFirst(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	entered := make(chan struct{})
	readCancelled := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce, cancelledOnce sync.Once
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/versions" {
				raw, _ := json.Marshal(map[string]any{"genesis_hash_b64": testnetGenesisB64, "genesis_id": "testnet-v1.0", "versions": []string{"v2"}, "build": map[string]any{}})
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
			}
			enteredOnce.Do(func() { close(entered) })
			go func() {
				select {
				case <-req.Context().Done():
					cancelledOnce.Do(func() { close(readCancelled) })
				case <-release:
				}
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       &stallingBody{ctx: req.Context(), release: release, entered: make(chan struct{})},
				Request:    req,
			}, nil
		})
		return algod.MakeClientWithTransport(serverURL, token, nil, rt)
	}
	installRotatingKey(t, server)

	worker := stageTableWorkerService(server)
	defer func() {
		close(release)
		_ = worker.Stop(context.Background())
	}()

	serveErr := errors.New("accept failed")
	cancelledFirst := false
	err := signerstartup.RunLifecycle(context.Background(), signerstartup.LifecyclePlan{
		ProductRuntime:  ir,
		ShutdownTimeout: 10 * time.Second,
		Services: []signerstartup.LifecycleService{
			worker,
			{
				Name: "HTTP server",
				Start: func(_ context.Context, errs chan<- error) error {
					ir.WakeStageWork()
					select {
					case <-entered:
					case <-time.After(10 * time.Second):
						return errors.New("the worker's chain read never started")
					}
					errs <- serveErr
					return nil
				},
				Stop: func(context.Context) error {
					select {
					case <-readCancelled:
						cancelledFirst = true
					case <-time.After(5 * time.Second):
					}
					return nil
				},
			},
		},
	})
	if !errors.Is(err, serveErr) {
		t.Fatalf("RunLifecycle = %v, want the serve failure", err)
	}
	if !cancelledFirst {
		t.Fatal("the worker's chain read was still running while the HTTP server stopped")
	}
}

// The memory has to be held by the time the worker's service has started, not
// from the worker's first step: a signer with a passphrase helper is already
// unlocked, and a sign arriving before the worker runs would find a memory
// nobody had restored open.
func TestStageTableWorkerServiceHoldsTheMemoryBeforeTheWorkerRuns(t *testing.T) {
	// One processor, and nothing below yields before the check, so the worker
	// started by Start has not run when the memory is read.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	server := &Signer{}
	worker := stageTableWorkerService(server)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := worker.Start(ctx, nil); err != nil {
		t.Fatal(err)
	}
	_, restored := server.rotatingReleases.ForLeafChoice("ACCOUNT", 0)
	if err := worker.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restored {
		t.Fatal("the release memory was open after the worker's service started")
	}
}
