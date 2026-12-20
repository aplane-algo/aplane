// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
)

// enrollmentWire drives a signer's enrollment through the admin protocol, as
// apadmin does.
type enrollmentWire struct {
	t      *testing.T
	server *Signer
	ipc    *IPCServer
}

func newEnrollmentWire(t *testing.T, server *Signer) enrollmentWire {
	return enrollmentWire{t: t, server: server, ipc: &IPCServer{signer: server}}
}

func (w enrollmentWire) send(msg any) map[string]any {
	w.t.Helper()
	recorder := &ipcJSONRecorderConn{}
	dispatchIPCMessage(w.t, newBoundTestSession(w.ipc, recorder, w.server.productRuntime()), msg)
	messages := recorder.messages(w.t)
	if len(messages) != 1 {
		w.t.Fatalf("got %d replies, want one: %v", len(messages), messages)
	}
	return messages[0]
}

// pending is the listing of fingerprint's waiting request.
func (w enrollmentWire) pending(fingerprint string) map[string]any {
	w.t.Helper()
	reply := w.send(protocol.ListPendingEnrollmentsMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListPendingEnrollments, ID: "list"}})
	requests, _ := reply["requests"].([]any)
	for _, request := range requests {
		if entry, _ := request.(map[string]any); entry["fingerprint"] == fingerprint {
			return entry
		}
	}
	w.t.Fatalf("no request of %s is listed: %v", fingerprint, reply)
	return nil
}

// approve approves fingerprint's request under the label it waits with.
func (w enrollmentWire) approve(fingerprint string, role auth.Role, digest string) map[string]any {
	w.t.Helper()
	label := ""
	for _, entry := range w.server.productRuntime().PendingEnrollments() {
		if entry.Fingerprint == fingerprint {
			label = entry.Label
		}
	}
	return w.approveShown(fingerprint, role, label, digest)
}

// approveShown approves fingerprint's request as shown under label.
func (w enrollmentWire) approveShown(fingerprint string, role auth.Role, label, digest string) map[string]any {
	w.t.Helper()
	return w.send(protocol.ApproveEnrollmentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeApproveEnrollment, ID: "approve"},
		Fingerprint: fingerprint, Role: string(role), ShownLabel: label, DelegationDigest: digest,
	})
}

// listedSelectors returns the selectors a listing or a result names.
func listedSelectors(entry map[string]any) []string {
	var out []string
	delegated, _ := entry["delegated"].([]any)
	for _, key := range delegated {
		if fields, _ := key.(map[string]any); fields != nil {
			out = append(out, fields["selector"].(string))
		}
	}
	return out
}

// agentDigest is the digest that confirms an agent's approval giving it the
// keys selected, none included, under mode.
func agentDigest(mode, fingerprint string, selectors ...string) string {
	sorted := slices.Sorted(slices.Values(selectors))
	delegations := make([]adminproto.Delegation, len(sorted))
	for i, selector := range sorted {
		delegations[i] = adminproto.Delegation{Selector: selector, Fingerprint: fingerprint}
	}
	return adminproto.ModeAndKeysDigest(mode, delegations)
}

func generateKeyFor(t *testing.T, server *Signer, principal, label string) string {
	t.Helper()
	result := server.adminServices().keyApp().GenerateKey(context.Background(), adminproto.GenerateKeyRequest{KeyType: "native.ed25519", Label: label, Principal: principal})
	if !result.Success {
		t.Fatalf("GenerateKey(%s) = %+v", label, result)
	}
	return result.Address
}

// requireMismatch checks that an approval was refused for what it gives,
// left the key unenrolled, and reported keys, mode and the digest that
// confirms them.
func requireMismatch(t *testing.T, ir *productruntime.Runtime, key ssh.PublicKey, reply map[string]any, mode string, selectors ...string) string {
	t.Helper()
	fingerprint := ssh.FingerprintSHA256(key)
	want := agentDigest(mode, fingerprint, selectors...)
	if reply["success"] != false || reply["code"] != protocol.ResultCodeEnrollmentDelegationMismatch || reply["agent_changes"] != mode ||
		reply["delegation_digest"] != want || !slices.Equal(listedSelectors(reply), slices.Sorted(slices.Values(selectors))) {
		t.Fatalf("approval = %v, want enrollment_delegation_mismatch giving %v under %s with digest %s", reply, selectors, mode, want)
	}
	if _, enrolled := ir.EnrolledRole(key); enrolled {
		t.Fatal("a refused approval enrolled the key")
	}
	return want
}

// An agent that no key records is listed with the agent_changes mode and
// the digest of it and no key, and its approval is bound to that mode: a
// switch to direct after the listing refuses the approval, reporting
// direct and its digest, and a switch back to review refuses the approval
// sent with direct's. Each switch goes through the admin setting update,
// under the store mutation lock. With the digest of the mode in force, the
// agent is enrolled. A client's request beside it is listed and approved
// as before, with no mode and no digest.
func TestAnAgentGivenNoKeyIsBoundToTheModeItWasListedUnder(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	svc := server.enrollmentService()
	agentKey, clientKey := testClientKey(t), testClientKey(t)
	agent, client := ssh.FingerprintSHA256(agentKey), ssh.FingerprintSHA256(clientKey)
	if _, err := svc.Request(agentKey, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Request(clientKey, auth.RoleClient, "laptop", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	setMode := func(mode string) {
		t.Helper()
		if err := server.adminServices().adminApp().UpdateAdminSetting(context.Background(), adminproto.UpdateAdminSettingRequest{
			OperationID: "agent-changes-" + mode, Key: adminproto.AdminSettingAgentChanges, Value: mode,
		}); err != nil {
			t.Fatalf("UpdateAdminSetting(agent_changes %s) = %v", mode, err)
		}
	}

	listed := wire.pending(agent)
	review := agentDigest("review", agent)
	if listed["generated_keys"] != float64(0) || listed["agent_changes"] != "review" || listed["delegation_digest"] != review || listed["delegated"] != nil {
		t.Fatalf("listing = %v, want no key under review and their digest", listed)
	}
	if listed := wire.pending(client); listed["agent_changes"] != nil || listed["delegation_digest"] != nil {
		t.Fatalf("a client's listing = %v, want no mode and no digest", listed)
	}

	setMode("direct")
	direct := requireMismatch(t, ir, agentKey, wire.approve(agent, auth.RoleAgent, review), "direct")
	if relisted := wire.pending(agent); relisted["delegation_digest"] != direct {
		t.Fatalf("listing under direct = %v, want the digest %s", relisted, direct)
	}
	setMode("review")
	if again := requireMismatch(t, ir, agentKey, wire.approve(agent, auth.RoleAgent, direct), "review"); again != review {
		t.Fatalf("the refusal under review reports %s, want the listing's %s", again, review)
	}

	approved := wire.approve(agent, auth.RoleAgent, review)
	if approved["success"] != true || approved["agent_changes"] != "review" || approved["delegation_digest"] != review || approved["delegated"] != nil {
		t.Fatalf("approval with the digest under review = %v", approved)
	}
	if role, enrolled := ir.EnrolledRole(agentKey); !enrolled || role != auth.RoleAgent {
		t.Fatal("the confirmed approval did not enroll the agent")
	}
	if reply := wire.approve(client, auth.RoleClient, ""); reply["success"] != true || reply["agent_changes"] != nil || reply["delegation_digest"] != nil {
		t.Fatalf("client approval = %v, want it enrolled with no mode and no digest", reply)
	}
}

// An agent's approval runs under the daemon's store mutation lock, the one
// every agent_changes update and key write publishes under, so neither lands
// between the approval's check and its publish: while that lock is held
// elsewhere the approval does not answer, and once it is released the
// approval enrolls the agent with the listing's digest.
func TestAgentApprovalWaitsForTheStoreMutationLock(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	useTestAuditLog(t, server)
	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if _, err := server.enrollmentService().Request(key, auth.RoleAgent, "", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	digest, _ := newEnrollmentWire(t, server).pending(fingerprint)["delegation_digest"].(string)

	type answer struct {
		result adminproto.ApproveEnrollmentResult
		err    error
	}
	server.storeMutationLock.Lock()
	done := make(chan answer, 1)
	go func() {
		result, err := server.adminServices().ApproveEnrollment(adminserver.SessionContext{},
			adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleAgent, DelegationDigest: digest})
		done <- answer{result, err}
	}()
	select {
	case got := <-done:
		server.storeMutationLock.Unlock()
		t.Fatalf("the approval answered %+v, %v while the store mutation lock was held", got.result, got.err)
	case <-time.After(500 * time.Millisecond):
	}
	server.storeMutationLock.Unlock()
	if got := <-done; got.err != nil || got.result.DelegationDigest != digest {
		t.Fatalf("approval once the lock was released = %+v, %v", got.result, got.err)
	}
}

// A revoked agent that asks to be enrolled again is listed with the keys it
// generated before, and the approval gives it what the operator confirmed:
// a key restored, a key written for it and a change of agent_changes after
// the listing each refuse the digest the operator had, the refusal reporting
// the digest of what the approval gives then, and with that digest the agent
// is enrolled, given every key, and audited with them.
func TestAgentApprovalGivesWhatTheOperatorConfirmed(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	auditPath := useTestAuditLog(t, server)
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	svc := server.enrollmentService()

	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	principal := auth.RoleAgent.PrincipalID(fingerprint)
	if _, err := svc.Request(key, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	noKey := requireMismatch(t, ir, key, wire.approve(fingerprint, auth.RoleAgent, ""), "review")
	if reply := wire.approve(fingerprint, auth.RoleAgent, noKey); reply["success"] != true || reply["delegation_digest"] != noKey {
		t.Fatalf("first approval of an agent with no keys = %v", reply)
	}
	kept := generateKeyFor(t, server, principal, "builder-1")
	restored := generateKeyFor(t, server, principal, "builder-2")
	archive := backupForTokenTest(t, server)
	if result := server.adminServices().keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: restored}); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	if _, err := svc.Revoke(adminserver.SessionContext{}, fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Request(key, auth.RoleAgent, "builder", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}

	listed := wire.pending(fingerprint)
	reviewed := agentDigest("review", fingerprint, kept)
	if listed["generated_keys"] != float64(1) || listed["agent_changes"] != "review" || listed["delegation_digest"] != reviewed ||
		!slices.Equal(listedSelectors(listed), []string{kept}) {
		t.Fatalf("listing = %v, want the agent's earlier key under review", listed)
	}
	if fields := listed["delegated"].([]any)[0].(map[string]any); fields["key_type"] != "native.ed25519" || fields["label"] != "builder-1" {
		t.Fatalf("listed key = %v, want its key type and label", fields)
	}

	// The agent is not enrolled, so the restore gives it nothing and asks
	// for no digest; its approval would.
	result := server.adminServices().backupServices().RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-agent-key", ArchivePath: archive, Addresses: []string{restored},
		ExportPassphrase: []byte("export-passphrase"),
	})
	if !result.Success || len(result.Delegated) != 0 {
		t.Fatalf("RestoreBackup() = %+v, want the key restored, given to no enrolled agent", result)
	}
	digest := requireMismatch(t, ir, key, wire.approve(fingerprint, auth.RoleAgent, reviewed), "review", kept, restored)

	written := generateKeyFor(t, server, principal, "builder-3")
	digest = requireMismatch(t, ir, key, wire.approve(fingerprint, auth.RoleAgent, digest), "review", kept, restored, written)

	ir.Config().SetAgentChanges(productruntime.AgentChangesDirect)
	digest = requireMismatch(t, ir, key, wire.approve(fingerprint, auth.RoleAgent, digest), "direct", kept, restored, written)
	if relisted := wire.pending(fingerprint); relisted["delegation_digest"] != digest {
		t.Fatalf("listing after the refusals = %v, want the refusal's digest %s", relisted, digest)
	}

	approved := wire.approve(fingerprint, auth.RoleAgent, digest)
	if approved["success"] != true || approved["delegation_digest"] != digest || len(listedSelectors(approved)) != 3 {
		t.Fatalf("approval with the refusal's digest = %v", approved)
	}
	if role, enrolled := ir.EnrolledRole(key); !enrolled || role != auth.RoleAgent {
		t.Fatal("the confirmed approval did not enroll the agent")
	}
	entries := auditEntries(t, auditPath, "CLIENT_ENROLLED")
	last := entries[len(entries)-1]
	given, _ := last["delegated_keys"].([]any)
	if len(given) != 3 || given[0] != slices.Sorted(slices.Values([]string{kept, restored, written}))[0]+" "+principal {
		t.Fatalf("CLIENT_ENROLLED = %v, want the three keys given", last)
	}
}

// The agent's management of the keys is read from the served key index once
// it is enrolled, so its approval needs that index to be the store's: a key
// written for the agent whose reload failed, served by nobody, or a key
// deleted whose reload failed, still served, refuses every approval as a
// reload to wait for, with or without the listing's digest, and enrolls
// nothing. Once a reload succeeds, the listing is the store's and its
// digest enrolls the agent with what it confirmed.
func TestAgentApprovalWaitsForTheServedKeysToBeTheStores(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	principal := auth.RoleAgent.PrincipalID(fingerprint)
	deleted := generateKeyFor(t, server, principal, "deleted")
	if _, err := server.enrollmentService().Request(key, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}

	failBuildKeepingTheView(server, errors.New("forced build failure"))
	written := server.adminServices().keyApp().GenerateKey(context.Background(), adminproto.GenerateKeyRequest{
		KeyType: "native.ed25519", Label: "unpublished", Principal: principal,
	})
	if written.Success || written.Address == "" || !ir.IsUnlocked() {
		t.Fatalf("GenerateKey() = %+v (unlocked %v), want the key written and its reload failed with the view kept", written, ir.IsUnlocked())
	}
	refusedAsUnsettled := func(what string, digests ...string) {
		t.Helper()
		for _, digest := range digests {
			reply := wire.approve(fingerprint, auth.RoleAgent, digest)
			if reply["success"] != false || reply["code"] != protocol.ResultCodeKeyIndexStale || reply["delegation_digest"] != nil {
				t.Fatalf("%s: approval with digest %q = %v, want key_index_stale giving nothing", what, digest, reply)
			}
		}
		if _, enrolled := ir.EnrolledRole(key); enrolled {
			t.Fatalf("%s: a refused approval enrolled the key", what)
		}
	}
	listed, _ := wire.pending(fingerprint)["delegation_digest"].(string)
	refusedAsUnsettled("a key not served yet", "", listed, agentDigest("review", fingerprint, deleted, written.Address))

	if result := server.adminServices().keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: deleted}); result.Success {
		t.Fatalf("DeleteKey() = %+v, want its reload failed", result)
	}
	if _, still := ir.KeyIndexSnapshot().KeyMetadata[deleted]; !still {
		t.Fatal("the failed reload dropped the deleted key from the view")
	}
	listed, _ = wire.pending(fingerprint)["delegation_digest"].(string)
	refusedAsUnsettled("a deleted key still served", "", listed, agentDigest("review", fingerprint, written.Address))

	signerstartup.WireReloadFunc(ir, testProductBuildOptions(server), server.productBuildHooks())
	if _, err := ir.Reload(); err != nil {
		t.Fatal(err)
	}
	listing := wire.pending(fingerprint)
	if !slices.Equal(listedSelectors(listing), []string{written.Address}) {
		t.Fatalf("listing after the reload = %v, want the written key only", listing)
	}
	reply := wire.approve(fingerprint, auth.RoleAgent, listing["delegation_digest"].(string))
	if reply["success"] != true || !slices.Equal(listedSelectors(reply), []string{written.Address}) {
		t.Fatalf("approval with the reloaded listing's digest = %v", reply)
	}
	agent := &auth.Identity{Role: auth.RoleAgent, ID: principal}
	if _, owned := signeradmin.KeyOwnership(ir, agent, written.Address); !owned {
		t.Fatal("the enrolled agent does not own the key it was given")
	}
	if held, _ := signeradmin.KeyOwnership(ir, agent, deleted); held {
		t.Fatal("the enrolled agent is served the deleted key")
	}
}

// A queue write that fails and leaves the file unreadable holds an empty
// placeholder until the file reads again. The approval looks the request up
// in the queue the runtime stands committed to, so it is refused while the
// file is unreadable, by the queue's repair, and once the operator has
// repaired the file it republishes the queue and enrolls the key.
func TestApprovalAfterTheQueueIsRepairedEnrolls(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	first, second := testClientKey(t), testClientKey(t)
	if _, _, err := ir.QueueEnrollment(first, auth.RoleClient, "first", ""); err != nil {
		t.Fatal(err)
	}
	path := ir.PendingEnrollmentsPath()
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op != fsutil.OpDirSync {
			return nil
		}
		fsutil.TestHook = nil
		if err := os.WriteFile(path, []byte("not a queue line\n"), 0o600); err != nil {
			t.Error(err)
		}
		return errors.New("injected dir sync failure")
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if _, _, err := ir.QueueEnrollment(second, auth.RoleClient, "second", ""); err == nil {
		t.Fatal("QueueEnrollment() with a failed sync succeeded")
	}

	fingerprint := ssh.FingerprintSHA256(first)
	approve := func() error {
		_, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "first"})
		return err
	}
	if err := approve(); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("Approve() while the queue is unreadable = %v, want the repair asked for", err)
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := approve(); err != nil {
		t.Fatalf("Approve() after the repair = %v", err)
	}
	if _, enrolled := ir.EnrolledRole(first); !enrolled {
		t.Fatal("the approval after the repair did not enroll the key")
	}
	if pending := ir.PendingEnrollments(); len(pending) != 1 || pending[0].Fingerprint != ssh.FingerprintSHA256(second) {
		t.Fatalf("waiting after the approval = %+v, want the second request", pending)
	}
}

// An approval of a key with no waiting request, or of another role than its
// request's, says so, whatever digest it sends and whatever the key's
// aplane keys: the request is looked up before what the approval gives.
func TestApprovalRefusesTheRequestBeforeWhatItGives(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	selector := generateKeyFor(t, server, auth.RoleAgent.PrincipalID(fingerprint), "builder-1")
	digest := agentDigest("review", fingerprint, selector)
	refused := func(what, role, digest, says string) {
		t.Helper()
		reply := wire.approve(fingerprint, auth.Role(role), digest)
		message, _ := reply["error"].(string)
		if reply["success"] != false || reply["code"] != protocol.ErrCodeInvalidRequest || !strings.Contains(message, says) || reply["delegation_digest"] != nil {
			t.Fatalf("%s: approval = %v, want invalid_request saying %q", what, reply, says)
		}
	}
	refused("no request, no digest", "agent", "", "no enrollment request is waiting")
	refused("no request, its keys' digest", "agent", digest, "no enrollment request is waiting")

	if _, err := server.enrollmentService().Request(key, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	refused("an agent's request approved as a client with its digest", "client", digest, "as agent, not client")
	refused("an agent's request approved as a client", "client", "", "as agent, not client")
	if _, enrolled := ir.EnrolledRole(key); enrolled {
		t.Fatal("a refused approval enrolled the key")
	}
}

// An agent's approval needs the signer unlocked and out of recovery; its
// listing then shows neither a count nor keys. A client's approval goes on
// as before.
func TestAgentApprovalNeedsTheSignerUnlockedAndOutOfRecovery(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	svc := server.enrollmentService()
	agentKey, clientKey := testClientKey(t), testClientKey(t)
	agent, client := ssh.FingerprintSHA256(agentKey), ssh.FingerprintSHA256(clientKey)
	generateKeyFor(t, server, auth.RoleAgent.PrincipalID(agent), "builder-1")
	if _, err := svc.Request(agentKey, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Request(clientKey, auth.RoleClient, "laptop", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}

	ir.EnterRecovery(errors.New("simulated recovery"))
	if reply := wire.approve(agent, auth.RoleAgent, ""); reply["success"] != false || reply["code"] != protocol.ResultCodeRecoveryBlocked {
		t.Fatalf("agent approval in recovery = %v, want recovery_blocked", reply)
	}
	if !ir.Lock() {
		t.Fatal("Lock() from recovery = false")
	}
	if listed := wire.pending(agent); listed["generated_keys"] != nil || listed["delegation_digest"] != nil || listed["delegated"] != nil {
		t.Fatalf("listing while locked = %v, want no count and no keys", listed)
	}
	if reply := wire.approve(agent, auth.RoleAgent, ""); reply["success"] != false || reply["code"] != protocol.ErrCodeSignerLocked {
		t.Fatalf("agent approval while locked = %v, want signer_locked", reply)
	}
	if reply := wire.approve(client, auth.RoleClient, ""); reply["success"] != true || reply["delegation_digest"] != nil {
		t.Fatalf("client approval while locked = %v, want it enrolled as before", reply)
	}
}

// The announcement of an agent's request carries what approving it gives,
// as its listing does, an agent given no key included.
func TestAgentRequestAnnouncementCarriesWhatItsApprovalGives(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ipcServer := &IPCServer{manager: adminserver.NewSessionManager()}
	server.ipcServer = ipcServer
	server.hub = server.ipcServer
	adminConn := addActiveProductSession(t, ipcServer)
	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	selector := generateKeyFor(t, server, auth.RoleAgent.PrincipalID(fingerprint), "builder-1")

	if _, err := server.enrollmentService().Request(key, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	var announced map[string]any
	for _, message := range adminConn.messages(t) {
		if message["type"] == protocol.MsgTypeClientEnrollmentRequest {
			announced = message
		}
	}
	if announced["generated_keys"] != float64(1) || announced["agent_changes"] != "review" ||
		announced["delegation_digest"] != agentDigest("review", fingerprint, selector) || !slices.Equal(listedSelectors(announced), []string{selector}) {
		t.Fatalf("announcement = %v, want the agent's key, mode and digest", announced)
	}

	// An agent no key records is announced with the mode and its digest.
	other := testClientKey(t)
	if _, err := server.enrollmentService().Request(other, auth.RoleAgent, "", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	announced = nil
	for _, message := range adminConn.messages(t) {
		if message["type"] == protocol.MsgTypeClientEnrollmentRequest && message["ssh_fingerprint"] == ssh.FingerprintSHA256(other) {
			announced = message
		}
	}
	if announced["generated_keys"] != float64(0) || announced["agent_changes"] != "review" ||
		announced["delegation_digest"] != agentDigest("review", ssh.FingerprintSHA256(other)) || announced["delegated"] != nil {
		t.Fatalf("announcement of an agent given no key = %v, want the mode and its digest", announced)
	}
}
