// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func generateOn(t *testing.T, server *Signer, conn auth.ConnIdentity) string {
	t.Helper()
	w := serveOn(server, conn, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "native.ed25519"})
	if w.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", w.Code, w.Body.String())
	}
	return decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
}

func deleteOn(server *Signer, conn auth.ConnIdentity, address string) *httptest.ResponseRecorder {
	return serveOn(server, conn, http.MethodDelete, "/admin/keys?address="+address, nil)
}

func requireDeleted(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("%s = %d %s, want 200", what, w.Code, w.Body.String())
	}
}

// requireDeleteRefused checks a 403 key_delete_refused whose message says why.
func requireDeleteRefused(t *testing.T, what string, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	body := w.Body.String()
	routeError(t, what, w, http.StatusForbidden, signerapi.ErrCodeKeyDeleteRefused)
	if !strings.Contains(body, why) || !strings.Contains(body, "apadmin key delete") {
		t.Fatalf("%s = %s, want %q and the operator's command", what, body, why)
	}
}

func adminDelete(server *Signer, address string) adminproto.DeleteKeyResult {
	return server.adminServices().keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: address})
}

// changeOwnPolicy gives the key at address a policy of its own, or takes it
// away, as the operator.
func changeOwnPolicy(server *Signer, address string, remove bool) adminproto.ApplyPolicyResult {
	app := server.adminServices().adminApp()
	req := adminproto.ApplyPolicyRequest{
		ExpectedPolicySetSHA256: app.GetPolicy().PolicySetSHA256,
		ExpectedSnapshotSHA256:  app.GetPolicyContext().SnapshotSHA256,
	}
	if remove {
		req.Remove = []string{address}
	} else {
		req.Documents = []adminproto.PolicyDocument{{Key: address, Document: policytest.MustDocument(noderole.RoleSigner, address, `{"max_fee_microalgos":"5000"}`)}}
	}
	return app.ApplyPolicy(req)
}

// A client deletes a key only over the connection it generated it on, from
// any channel of it. Another connection, of the same SSH key or another's, is
// refused, an agent has no deletion at all, and the operator over IPC deletes
// any key.
func TestAClientDeletesOnlyOnTheConnectionThatCreatedTheKey(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	other := enrollTestClient(t, server, "desktop")
	first, second := newRouteConnection(client, auth.RoleClient), newRouteConnection(client, auth.RoleClient)
	mine, theirs, abandoned := generateOn(t, server, first), generateOn(t, server, second), generateOn(t, server, first)

	for what, conn := range map[string]auth.ConnIdentity{
		"another connection of the same SSH key": second,
		"a reconnection":                         newRouteConnection(client, auth.RoleClient),
		"another client":                         newRouteConnection(other, auth.RoleClient),
	} {
		requireDeleteRefused(t, what, deleteOn(server, conn, mine), "not created on this connection")
	}
	requireDeleteRefused(t, "the first connection, the second's key", deleteOn(server, first, theirs), "not created on this connection")
	routeError(t, "an agent", deleteOn(server, newRouteConnection(agent, auth.RoleAgent), mine), http.StatusForbidden, signerapi.ErrCodeForbidden)
	routeError(t, "no identity", deleteOn(server, auth.ConnIdentity{}, mine), http.StatusUnauthorized, signerapi.ErrCodeUnauthorized)

	requireDeleted(t, "the connection that created it", deleteOn(server, first, mine))
	routeError(t, "a second deletion", deleteOn(server, first, mine), http.StatusNotFound, signerapi.ErrCodeNotFound)
	requireDeleted(t, "the other connection's own key", deleteOn(server, second, theirs))
	if result := adminDelete(server, abandoned); !result.Success {
		t.Fatalf("the operator's deletion of a client's key = %+v", result)
	}
	routeError(t, "a key the operator deleted", deleteOn(server, first, abandoned), http.StatusNotFound, signerapi.ErrCodeNotFound)
}

// Once a key has a policy of its own it is the operator's to delete, even for
// the connection that created it, until that policy is removed.
func TestAKeyWithItsOwnPolicyIsNotTheSessionsToDelete(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	conn := newRouteConnection(client, auth.RoleClient)
	address := generateOn(t, server, conn)
	if result := changeOwnPolicy(server, address, false); !result.Success {
		t.Fatalf("ApplyPolicy() = %+v", result)
	}
	requireDeleteRefused(t, "a key with its own policy", deleteOn(server, conn, address), "a policy of its own")
	if result := changeOwnPolicy(server, address, true); !result.Success {
		t.Fatalf("ApplyPolicy(remove) = %+v", result)
	}
	requireDeleted(t, "the key once its policy is gone", deleteOn(server, conn, address))
}

// A connection keeps its keys through a lock and through a recovery that ends
// without a restart, which refuse a deletion as locked, and none of them once
// it is closed or its SSH key is revoked.
func TestSessionKeysLastAsLongAsTheConnection(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	ir := server.productRuntime()
	conn := newRouteConnection(client, auth.RoleClient)
	afterLock, afterRecovery, kept := generateOn(t, server, conn), generateOn(t, server, conn), generateOn(t, server, conn)

	ir.Lock()
	routeError(t, "locked", deleteOn(server, conn, afterLock), http.StatusForbidden, signerapi.ErrCodeLocked)
	if success, _, message, _ := server.adminServices().UnlockIdentity(context.Background(), testPassphrase); !success {
		t.Fatalf("unlock: %s", message)
	}
	requireDeleted(t, "after the unlock", deleteOn(server, conn, afterLock))

	ir.EnterRecovery(nil)
	routeError(t, "in recovery", deleteOn(server, conn, afterRecovery), http.StatusForbidden, signerapi.ErrCodeLocked)
	if reconciled := server.adminServices().backupServices().ReconcileStore(); !reconciled.Success {
		t.Fatalf("ReconcileStore() = %+v", reconciled)
	}
	requireDeleted(t, "after the recovery", deleteOn(server, conn, afterRecovery))

	// Closing a connection sets its flag, as revoking its key does.
	conn.Revocation.Revoke()
	routeError(t, "a request in flight on a closed connection", deleteOn(server, conn, kept), http.StatusUnauthorized, signerapi.ErrCodeUnauthorized)
	live := newRouteConnection(client, auth.RoleClient)
	onLive := generateOn(t, server, live)
	if _, _, err := ir.RevokeAuthorizedKey(client); err != nil {
		t.Fatal(err)
	}
	routeError(t, "a revoked key", deleteOn(server, live, onLive), http.StatusUnauthorized, signerapi.ErrCodeUnauthorized)
	for _, address := range []string{kept, onLive} {
		if _, err := ir.FindKeyFile(address); err != nil {
			t.Fatalf("a refused deletion removed %s: %v", address, err)
		}
	}
}

// A restore brings back the same key, made by the same client, so the
// connection that made it, still open, may delete it.
func TestARestoredKeyIsStillItsConnectionsToDelete(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	conn := newRouteConnection(client, auth.RoleClient)
	address := generateOn(t, server, conn)
	archive := backupForTokenTest(t, server)
	if result := adminDelete(server, address); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	if result := restoreForTokenTest(server, archive, "restore-session-key", false); !result.Success {
		t.Fatalf("RestoreBackup() = %+v", result)
	}
	requireDeleteRefused(t, "a later connection", deleteOn(server, newRouteConnection(client, auth.RoleClient), address), "not created on this connection")
	requireDeleted(t, "the connection that created it", deleteOn(server, conn, address))
}

// setUpHTLC serves the bundled HTLC key type, and returns a generation of one
// HTLC, whose address follows from its parameters.
func setUpHTLC(t *testing.T, server *Signer) func(conn auth.ConnIdentity) string {
	t.Helper()
	installLibraryGenericTemplateForTest(t, server, "aplane.htlc.v1.yaml")
	t.Cleanup(configureMockAlgod(t, server))
	const party = "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI"
	return func(conn auth.ConnIdentity) string {
		t.Helper()
		w := serveOn(server, conn, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "aplane.htlc.v1", Parameters: map[string]string{
			"hash":      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"recipient": party, "refund_address": party, "timeout_round": "1000000",
		}})
		if w.Code != http.StatusOK {
			t.Fatalf("generate = %d %s", w.Code, w.Body.String())
		}
		return decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
	}
}

// Two connections of one client make the same HTLC, one after the operator
// deleted the other's. Only the second may delete it. After a restore neither
// may: the file is a new one, and nothing says whose key it holds.
func TestAnHTLCMadeAgainIsItsLastConnectionsToDelete(t *testing.T) {
	registerLibraryGenericTemplateForTest(t, "aplane.htlc.v1.yaml")
	server, client, _ := routeTestSigner(t)
	generate := setUpHTLC(t, server)
	first, second := newRouteConnection(client, auth.RoleClient), newRouteConnection(client, auth.RoleClient)
	address := generate(first)
	if result := adminDelete(server, address); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	if again := generate(second); again != address {
		t.Fatalf("the second connection's HTLC is %s, want %s", again, address)
	}
	requireDeleteRefused(t, "the first connection", deleteOn(server, first, address), "written again")

	archive := backupForTokenTest(t, server)
	if result := adminDelete(server, address); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	if result := restoreForTokenTest(server, archive, "restore-htlc", false); !result.Success {
		t.Fatalf("RestoreBackup() = %+v", result)
	}
	for what, conn := range map[string]auth.ConnIdentity{"the first, restored": first, "the second, restored": second} {
		requireDeleteRefused(t, what, deleteOn(server, conn, address), "written again")
	}
	if result := adminDelete(server, address); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	generate(second)
	requireDeleted(t, "the connection that made it last", deleteOn(server, second, address))
}

// A new generation copies the key files, so a policy apply leaves an HTLC its
// connection's to delete. A passphrase change encrypts them again, which an
// HTLC can't be told apart through, unlike a key with random material.
func TestSessionKeysAcrossAMintAndAPassphraseChange(t *testing.T) {
	registerLibraryGenericTemplateForTest(t, "aplane.htlc.v1.yaml")
	server, client, _ := routeTestSigner(t)
	generate := setUpHTLC(t, server)
	conn := newRouteConnection(client, auth.RoleClient)
	htlc, random := generate(conn), generateOn(t, server, conn)
	before, err := server.productRuntime().ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if result := changeOwnPolicy(server, random, false); !result.Success {
		t.Fatalf("ApplyPolicy() = %+v", result)
	}
	if after, err := server.productRuntime().ActivePaths(); err != nil || after.GenerationID() == before.GenerationID() {
		t.Fatalf("the policy apply minted no generation: %v", err)
	}
	if result := changeOwnPolicy(server, random, true); !result.Success {
		t.Fatalf("ApplyPolicy(remove) = %+v", result)
	}
	requireDeleted(t, "an HTLC in a new generation", deleteOn(server, conn, htlc))

	generate(conn)
	if result := server.adminServices().ChangeStorePassphrase(context.Background(), adminproto.ChangeStorePassphraseRequest{
		CurrentPassphrase: append([]byte(nil), testPassphrase...), NewPassphrase: []byte("another-passphrase"),
	}); !result.Success {
		t.Fatalf("ChangeStorePassphrase() = %+v", result)
	}
	requireDeleteRefused(t, "an HTLC encrypted again", deleteOn(server, conn, htlc), "written again")
	requireDeleted(t, "a random key encrypted again", deleteOn(server, conn, random))
}

// Policy applies and deletions racing on a connection's keys take turns: a key
// is deleted or has a policy of its own, and a client's deletion never archives
// one that had.
func TestPolicyAppliesRacingSessionDeletions(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	conn := newRouteConnection(client, auth.RoleClient)
	for round := range 6 {
		address := generateOn(t, server, conn)
		var deleted *httptest.ResponseRecorder
		var applied adminproto.ApplyPolicyResult
		var racing sync.WaitGroup
		racing.Go(func() { deleted = deleteOn(server, conn, address) })
		racing.Go(func() { applied = changeOwnPolicy(server, address, false) })
		racing.Go(func() {
			serveOn(server, conn, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "native.ed25519"})
		})
		racing.Wait()
		active, err := server.productRuntime().ActivePaths()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(active.DeletedPoliciesDir(), address+".json")); !os.IsNotExist(err) {
			t.Fatalf("round %d: the client's deletion archived the key's own policy: %v", round, err)
		}
		if deleted.Code != http.StatusOK {
			requireDeleteRefused(t, fmt.Sprintf("round %d", round), deleted, "a policy of its own")
			if !applied.Success {
				t.Fatalf("round %d: the deletion was refused for a policy that was not applied: %+v", round, applied)
			}
		}
	}
}

// Clients can't use the last part of the deleted archive, so they can't stop
// the operator from deleting a key. They are told with a code of their own,
// never a 500, and /status warns once only that part is left.
func TestAFullDeletedArchiveRefusesClientsFirst(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	conn := newRouteConnection(client, auth.RoleClient)
	last, refused := generateOn(t, server, conn), generateOn(t, server, conn)
	active, err := server.productRuntime().ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	fill := func(prefix string, count int) {
		t.Helper()
		for i := range count {
			if err := os.WriteFile(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("%s%d.key", prefix, i)), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const operators = 64
	fill("K", genstore.DeletedArchiveMaxEntries-operators-1)
	if listed := server.adminServices().ListDeletedArchive(); listed.EntryCount != 4_031 || listed.Warning {
		t.Fatalf("archive list with room for one more = %d entries, warning %v", listed.EntryCount, listed.Warning)
	}
	requireDeleted(t, "the last deletion clients have room for", deleteOn(server, conn, last))
	routeError(t, "a deletion into the operator's part", deleteOn(server, conn, refused), http.StatusConflict, signerapi.ErrCodeDeletedArchiveFull)
	status := decodeRouteReply[signerapi.StatusResponse](t, serveOn(server, conn, http.MethodGet, "/status", nil))
	if len(status.Warnings) != 1 || !strings.Contains(status.Warnings[0], "down to the operator's reserve") {
		t.Fatalf("/status warnings = %q", status.Warnings)
	}
	if listed := server.adminServices().ListDeletedArchive(); listed.EntryCount != 4_032 || !listed.Warning {
		t.Fatalf("archive list down to the reserve = %d entries, warning %v", listed.EntryCount, listed.Warning)
	}

	fill("FULL", operators)
	routeError(t, "a deletion into a full archive", deleteOn(server, conn, refused), http.StatusConflict, signerapi.ErrCodeDeletedArchiveFull)
	if result := adminDelete(server, refused); result.Success || result.Code != protocol.ErrCodeInternal || !strings.Contains(result.Error, "archive prune") {
		t.Fatalf("the operator's deletion into a full archive = %+v", result)
	}
	if err := os.Remove(filepath.Join(active.DeletedKeysDir(), "FULL0.key")); err != nil {
		t.Fatal(err)
	}
	if result := adminDelete(server, refused); !result.Success {
		t.Fatalf("the operator's deletion into the last entry = %+v", result)
	}
}
