// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/config"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// TestStageTableWorkerBoundsAnUnknownAuthorizer pins the worker-level
// contract: an authorizer the signer cannot place is searched for at most
// recovery_max_stages past the table per unlock, then left unresolved with
// a note, and a lock followed by an unlock grants a fresh allowance.
func TestStageTableWorkerBoundsAnUnknownAuthorizer(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.config.Rotating.RecoveryMaxStages = 3
	server.stageFillBatch, server.stageFillMaxDeriv = 2, 2
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	account, _ := installRotatingKey(t, server)
	foreign := types.Address{0xde, 0xad, 31: 1}
	node.set(foreign.String(), 100)

	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableBusyInterval {
		t.Fatalf("first pass wait = %v, want busy", wait)
	}
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableIdleInterval {
		t.Fatalf("exhausting pass wait = %v, want idle", wait)
	}
	status := server.restService().Status(ir)
	if len(status.Rotating) != 1 || status.Rotating[0].Classification != signerapi.RotatingClassUnknown || status.Rotating[0].CachedEntries != 3 {
		t.Fatalf("/status rotating = %+v", status.Rotating)
	}
	if rec := status.Rotating[0].Recovery; rec == nil || rec.Active || rec.Stopped != "allowance exhausted" || rec.AllowanceSpent != 3 || rec.SuppressedAuthorizer != foreign.String() {
		t.Fatalf("/status recovery = %+v", status.Rotating[0].Recovery)
	}
	if notes := ir.RotatingNotes(); len(notes) != 1 || !strings.Contains(notes[0], "an operator can run `apadmin rotate recover`") || !strings.Contains(notes[0], account.String()) {
		t.Fatalf("notes = %v", notes)
	}
	if alerts := ir.RotatingAlerts(); len(alerts) != 0 {
		t.Fatalf("an unresolved authorizer raised an alert: %v", alerts)
	}
	// Idle from here: the table does not move.
	server.fillStageTables(context.Background(), ir)
	if got := server.restService().Status(ir).Rotating[0].CachedEntries; got != 3 {
		t.Fatalf("cached stages after suppression = %d, want 3", got)
	}

	// Lock, then unlock between two worker ticks: the allowance is keyed
	// by the lock generation, so the worker never has to notice the lock
	// for the allowance to be renewed.
	server.lock()
	if _, err := unlockForTest(server, testPassphrase); err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	if wait := server.fillStageTables(context.Background(), ir); wait != stageTableBusyInterval {
		t.Fatalf("pass after unlock wait = %v, want busy", wait)
	}
	if got := server.restService().Status(ir).Rotating[0].CachedEntries; got != 5 {
		t.Fatalf("cached stages after unlock = %d, want 5", got)
	}
}

// TestPassSessionPairsTheSessionWithItsContext pins the capture rule: a
// lock in force leaves the context born cancelled and the pass refused; a
// lock and unlock between reading the session and creating the context
// leave a live context whose session the recovery memory then refuses,
// because it validates every entry against the runtime's live generation.
func TestPassSessionPairsTheSessionWithItsContext(t *testing.T) {
	gen := uint64(4)
	generation := func() uint64 { return gen }
	liveContext := func(parent context.Context) (context.Context, context.CancelFunc) {
		return context.WithCancel(parent)
	}
	rec := &signersigning.RotatingRecovery{MaxStages: 10}
	rec.SetGenerationSource(generation)

	session, _, cancel, ok := passSession(context.Background(), generation, liveContext)
	cancel()
	if !ok || session != 4 || !rec.Admit(session) {
		t.Fatalf("steady session: ok %v, session %d", ok, session)
	}

	lockedBetween := func(parent context.Context) (context.Context, context.CancelFunc) {
		gen++
		return context.WithCancel(parent)
	}
	session, _, cancel, ok = passSession(context.Background(), generation, lockedBetween)
	cancel()
	if !ok || session != 4 {
		t.Fatalf("lock between: ok %v, session %d", ok, session)
	}
	if rec.Admit(session) {
		t.Fatal("memory admitted a session a lock has ended")
	}
	if !rec.Admit(5) {
		t.Fatal("memory refused the live session")
	}

	cancelledContext := func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		return ctx, cancel
	}
	_, _, cancel, ok = passSession(context.Background(), generation, cancelledContext)
	cancel()
	if ok {
		t.Fatal("pass accepted a cancelled context")
	}
}
