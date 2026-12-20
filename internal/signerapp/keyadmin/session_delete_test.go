// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
)

// clientConnection is the context of a request from one enrolled client over
// the connection whose generated keys are set.
func clientConnection(set *auth.SessionKeys) context.Context {
	identity := auth.NewEnrolledKeyIdentity(auth.RoleClient, "SHA256:"+strings.Repeat("C", 42)+"A", "", &auth.Revocation{})
	identity.SessionKeys = set
	return auth.ContextWithIdentity(context.Background(), identity)
}

func holds(set *auth.SessionKeys, selector string) bool {
	_, ok := set.Written(selector)
	return ok
}

func adminContext() context.Context {
	return auth.ContextWithIdentity(context.Background(), auth.NewProductIdentity("ipc-passphrase"))
}

func requireRefused(t *testing.T, name string, err *Error, kind ErrorKind, message string) {
	t.Helper()
	if err == nil || err.Kind != kind || !strings.Contains(err.Message, message) {
		t.Fatalf("%s: error = %#v, want %s %q", name, err, kind, message)
	}
}

func activeGeneration(t *testing.T, ir *productruntime.Runtime) storepaths.GenPaths {
	t.Helper()
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	return active
}

func writeOwnPolicy(t *testing.T, ir *productruntime.Runtime, selector string) {
	t.Helper()
	doc := []byte(policytest.MustDocument(ir.NodeRole(), selector, ""))
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		return policy.WriteKeyPolicy(activeGeneration(t, ir), ir.NodeRole(), selector, doc, kr, time.Unix(1_700_000_000, 0))
	}); err != nil {
		t.Fatal(err)
	}
}

// fillArchive puts count files of size bytes each in the deleted archive.
func fillArchive(t *testing.T, active storepaths.GenPaths, prefix string, count int, size int64) {
	t.Helper()
	for i := range count {
		f, err := os.Create(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("%s%d.key", prefix, i)))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A client's deletion answers with the first of its checks that fails: the
// signer unlocked, the key held, created on this connection, governed by the
// default policy, and room in the archive. A refusal moves nothing.
func TestDeleteSessionKeyChecksInOrder(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir, MutationLock: &recordingLock{}}
	set := &auth.SessionKeys{}
	connection := clientConnection(set)
	mine := generateAs(t, service, connection, "native.ed25519", nil, "mine")
	theirs := generateAs(t, service, adminContext(), "native.ed25519", nil, "theirs")
	writeOwnPolicy(t, ir, mine)
	writeOwnPolicy(t, ir, theirs)
	active := activeGeneration(t, ir)
	fillArchive(t, active, "K", genstore.DeletedArchiveMaxEntries, 1)
	refused := func(name, address string, kind ErrorKind, message string) {
		t.Helper()
		result, err := service.DeleteSessionKey(connection, address)
		requireRefused(t, name, err, kind, message)
		if result != nil {
			t.Fatalf("%s answered a result", name)
		}
	}

	refused("a missing key", compareAddress(9), ErrorNotFound, "key not found")
	refused("another's key with a policy", theirs, ErrorKeyDeleteRefused, "not created on this connection")
	refused("its own key with a policy", mine, ErrorKeyDeleteRefused, "a policy of its own")
	if err := policy.RemoveKeyPolicy(active, mine); err != nil {
		t.Fatal(err)
	}
	refused("its own key, the archive full", mine, ErrorDeletedArchiveFull, "apadmin archive prune")
	for _, address := range []string{mine, theirs} {
		if _, err := os.Stat(keyFileOf(t, ir, address)); err != nil {
			t.Fatalf("a refused deletion moved the key: %v", err)
		}
	}
	for i := range genstore.DeletedArchiveReserveEntries + 1 {
		if err := os.Remove(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("K%d.key", i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.DeleteSessionKey(connection, mine); err != nil {
		t.Fatalf("DeleteSessionKey() with room = %#v", err)
	}
	if holds(set, mine) {
		t.Fatal("the deleted key is still in the connection's set")
	}
	refused("the key it deleted", mine, ErrorNotFound, "key not found")
	ir.Lock()
	refused("a missing key, locked", mine, ErrorLocked, "not unlocked")
}

// A request with no identity or no set is refused. It is never taken for the
// administrator's, whose own deletion needs neither.
func TestDeleteSessionKeyWithoutASetIsRefused(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	address := generateAs(t, service, clientConnection(&auth.SessionKeys{}), "native.ed25519", nil, "mine")
	for name, ctx := range map[string]context.Context{
		"no identity":         context.Background(),
		"no set":              clientConnection(nil),
		"the admin, no set":   adminContext(),
		"another's empty set": clientConnection(&auth.SessionKeys{}),
	} {
		_, err := service.DeleteSessionKey(ctx, address)
		requireRefused(t, name, err, ErrorKeyDeleteRefused, "not created on this connection")
	}
	if _, err := service.DeleteKey(context.Background(), address); err != nil {
		t.Fatalf("the administrator's DeleteKey() = %#v", err)
	}
}

// The key is recorded as soon as it is written, so one whose reload failed can
// be deleted once the signer serves it. A deletion whose reload failed is
// answered beside its result, and the key is forgotten: it is archived.
func TestSessionKeysFollowTheStoreThroughAFailedReload(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	generic := installGenericTemplate(t, ir, "session-reload")
	for keyType, params := range map[string]map[string]string{"native.ed25519": nil, generic: {"owner": compareAddress(1)}} {
		t.Run(keyType, func(t *testing.T) {
			set := &auth.SessionKeys{}
			connection := clientConnection(set)
			reloadsFail(ir, true)
			result, err := service.GenerateKey(connection, keyType, params, keys.Provenance{GeneratedBy: auth.IdentityFromContext(connection).ID})
			if result == nil || err == nil || err.Kind != ErrorCacheRefresh {
				t.Fatalf("GenerateKey() = %+v, %#v, want the key written and its reload failed", result, err)
			}
			if !holds(set, result.Address) {
				t.Fatal("the written key is not in the connection's set")
			}
			_, err = service.DeleteSessionKey(connection, result.Address)
			requireRefused(t, "a key the signer does not serve yet", err, ErrorNotFound, "key not found")

			reloadsFail(ir, false)
			if err := reloadKeysForTest(ir, storepaths.Paths{}); err != nil {
				t.Fatal(err)
			}
			reloadsFail(ir, true)
			deleted, err := service.DeleteSessionKey(connection, result.Address)
			if deleted == nil || err == nil || err.Kind != ErrorCacheRefresh {
				t.Fatalf("DeleteSessionKey() = %+v, %#v, want the key archived and its reload failed", deleted, err)
			}
			if holds(set, result.Address) {
				t.Fatal("the archived key is still in the connection's set")
			}
			_, err = service.DeleteSessionKey(connection, result.Address)
			requireRefused(t, "a retry, the key still in the index", err, ErrorNotFound, "key not found")
			_, err = service.DeleteKey(adminContext(), result.Address)
			requireRefused(t, "the operator's retry", err, ErrorNotFound, "key not found")
			reloadsFail(ir, false)
			if err := reloadKeysForTest(ir, storepaths.Paths{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A connection's set says a key was generated on it, not that the key held now
// is that one: the operator may have deleted it and made or imported the same
// address again. Whose the key is comes from the store, not from the published
// index, which a failed reload leaves behind it.
func TestAKeyRemadeByTheOperatorIsNotTheClients(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	keyType := installGenericTemplate(t, ir, "session-remade")
	params := map[string]string{"owner": compareAddress(1)}
	connection, admin := clientConnection(&auth.SessionKeys{}), adminContext()
	refused := func(name, address, message string) {
		t.Helper()
		_, err := service.DeleteSessionKey(connection, address)
		requireRefused(t, name, err, ErrorKeyDeleteRefused, message)
	}

	address := generateAs(t, service, connection, keyType, params, "mine")
	reloadsFail(ir, true)
	if _, err := service.DeleteKey(admin, address); err == nil || err.Kind != ErrorCacheRefresh {
		t.Fatalf("the administrator's DeleteKey() = %#v, want a failed reload", err)
	}
	if again, err := service.GenerateKey(admin, keyType, params, adminProvenance("theirs")); again == nil || again.Address != address || err == nil || err.Kind != ErrorCacheRefresh {
		t.Fatalf("the administrator's GenerateKey() = %+v, %#v, want %s and a failed reload", again, err, address)
	}
	if served := ir.KeyIndexSnapshot().KeyMetadata[address]; served.GeneratedBy != auth.IdentityFromContext(connection).ID {
		t.Fatalf("the index serves the key as generated by %q; the reload did not fail", served.GeneratedBy)
	}
	refused("a remade key behind a stale index", address, "written again")
	reloadsFail(ir, false)
	if err := reloadKeysForTest(ir, storepaths.Paths{}); err != nil {
		t.Fatal(err)
	}
	refused("a remade key", address, "written again")

	imported := generateAs(t, service, connection, "native.ed25519", nil, "imported")
	exported, capture := exportWith(service, admin, imported, append([]byte(nil), testPassphrase...))
	if !exported.Success {
		t.Fatalf("ExportKey() = %+v", exported)
	}
	if _, err := service.DeleteKey(admin, imported); err != nil {
		t.Fatal(err)
	}
	if again, err := service.ImportKey(admin, "native.ed25519", capture.mnemonic, nil, adminProvenance("back")); err != nil || again.Address != imported {
		t.Fatalf("ImportKey() = %+v, %#v, want %s", again, err, imported)
	}
	refused("an imported key", imported, "not created on this connection")
}

// A request for a key the node already holds creates nothing, so it gives the
// connection no say over the key.
func TestAnExistingKeyIsNotRecorded(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	keyType := installGenericTemplate(t, ir, "session-existing")
	params := map[string]string{"owner": compareAddress(1)}
	address := generateAs(t, service, clientConnection(nil), keyType, params, "first")
	set := &auth.SessionKeys{}
	connection := clientConnection(set)
	_, err := service.GenerateKey(connection, keyType, params, keys.Provenance{GeneratedBy: auth.IdentityFromContext(connection).ID})
	requireRefused(t, "the same request again", err, ErrorInvalidInput, "already holds")
	if holds(set, address) {
		t.Fatal("a key that already existed was recorded")
	}
	_, err = service.DeleteSessionKey(connection, address)
	requireRefused(t, "an existing key", err, ErrorKeyDeleteRefused, "not created on this connection")
}

// Nothing is recorded for an agent, which deletes no key.
func TestAnAgentsKeyIsNotRecorded(t *testing.T) {
	service := Service{Runtime: setupProductRuntime(t)}
	agent := agentContext()
	set := &auth.SessionKeys{}
	auth.IdentityFromContext(agent).SessionKeys = set
	if address := generateAs(t, service, agent, "native.ed25519", nil, "agents"); holds(set, address) {
		t.Fatal("an agent's key was recorded")
	}
}

// contendedLock runs first what another holder of the lock did while its
// taker waited.
type contendedLock struct {
	recordingLock
	before func()
}

func (l *contendedLock) Lock() {
	if l.before != nil {
		l.before()
	}
	l.recordingLock.Lock()
}

// A policy applied while a deletion waits for the store is one the deletion
// sees: the key's files are read under the lock it was waiting for.
func TestAPolicyAppliedWhileADeletionWaitsRefusesIt(t *testing.T) {
	ir := setupProductRuntime(t)
	lock := &contendedLock{}
	service := Service{Runtime: ir, MutationLock: lock}
	connection := clientConnection(&auth.SessionKeys{})
	address := generateAs(t, service, connection, "native.ed25519", nil, "mine")
	lock.before = func() { writeOwnPolicy(t, ir, address) }
	_, err := service.DeleteSessionKey(connection, address)
	requireRefused(t, "a policy applied first", err, ErrorKeyDeleteRefused, "a policy of its own")
	lock.before = nil
	if lock.held || lock.locks != lock.unlocks {
		t.Fatalf("mutation lock left held: locks %d unlocks %d", lock.locks, lock.unlocks)
	}
	if err := policy.RemoveKeyPolicy(activeGeneration(t, ir), address); err != nil {
		t.Fatal(err)
	}
	if _, err := service.DeleteSessionKey(connection, address); err != nil {
		t.Fatalf("DeleteSessionKey() once the policy is gone = %#v", err)
	}
}

// A witness key with a source token file of its own is the operator's to
// delete, as one with a policy is.
func TestAWitnessKeyWithItsOwnTokensIsRefused(t *testing.T) {
	ir := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	service := Service{Runtime: ir, MutationLock: &recordingLock{}}
	connection := clientConnection(&auth.SessionKeys{})
	keyID := generateAs(t, service, connection, witness.Falcon1024V1, nil, "")
	if _, err := setToken(t, service, keyID, "screening", "a-token"); err != nil {
		t.Fatal(err)
	}
	_, err := service.DeleteSessionKey(connection, keyID)
	requireRefused(t, "a key with a token", err, ErrorKeyDeleteRefused, "source tokens of its own")
	if _, err := service.RemoveSourceToken(keyID, "screening"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.DeleteSessionKey(connection, keyID); err != nil {
		t.Fatalf("DeleteSessionKey() once the token is gone = %#v", err)
	}
}

// Clients may use the archive up to its last 64 entries, or 16 MiB, which are
// the operator's, and the operator may use those too.
func TestClientsLeaveTheOperatorsArchiveReserve(t *testing.T) {
	for _, limit := range []struct {
		name string
		// fill leaves room for exactly one deletion of keyBytes before the
		// reserve.
		fill func(t *testing.T, active storepaths.GenPaths, keyBytes int64)
	}{
		{"entries", func(t *testing.T, active storepaths.GenPaths, _ int64) {
			fillArchive(t, active, "K", 4_096-64-1, 1)
		}},
		{"bytes", func(t *testing.T, active storepaths.GenPaths, keyBytes int64) {
			fillArchive(t, active, "K", 239, 1<<20)
			fillArchive(t, active, "LAST", 1, 1<<20-keyBytes)
		}},
	} {
		t.Run(limit.name, func(t *testing.T) {
			ir := setupProductRuntime(t)
			service := Service{Runtime: ir}
			connection := clientConnection(&auth.SessionKeys{})
			first := generateAs(t, service, connection, "native.ed25519", nil, "first")
			second := generateAs(t, service, connection, "native.ed25519", nil, "second")
			info, statErr := os.Stat(keyFileOf(t, ir, first))
			if statErr != nil {
				t.Fatal(statErr)
			}
			limit.fill(t, activeGeneration(t, ir), info.Size())
			if _, err := service.DeleteSessionKey(connection, first); err != nil {
				t.Fatalf("the last deletion before the reserve = %#v", err)
			}
			_, err := service.DeleteSessionKey(connection, second)
			requireRefused(t, "a deletion into the reserve", err, ErrorDeletedArchiveFull, "apadmin archive prune")
			if _, err := service.DeleteKey(adminContext(), second); err != nil {
				t.Fatalf("the operator's deletion into the reserve = %#v", err)
			}
		})
	}
}

// An address that follows from its parameters can be made again by another
// connection of the same client, once the operator has deleted the first key.
// The first connection's set still has the address, but not that key.
func TestAKeyAnotherConnectionMadeAgainIsNotTheFirsts(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	keyType := installGenericTemplate(t, ir, "session-again")
	params := map[string]string{"owner": compareAddress(1)}
	first, second := clientConnection(&auth.SessionKeys{}), clientConnection(&auth.SessionKeys{})

	address := generateAs(t, service, first, keyType, params, "")
	if _, err := service.DeleteKey(adminContext(), address); err != nil {
		t.Fatal(err)
	}
	if again := generateAs(t, service, second, keyType, params, ""); again != address {
		t.Fatalf("the second connection made %s, want %s", again, address)
	}
	_, err := service.DeleteSessionKey(first, address)
	requireRefused(t, "the first connection", err, ErrorKeyDeleteRefused, "written again")
	if _, err := service.DeleteSessionKey(second, address); err != nil {
		t.Fatalf("the connection that made the held key = %#v", err)
	}
	if generateAs(t, service, first, keyType, params, "") != address {
		t.Fatal("the first connection made another address")
	}
	if _, err := service.DeleteSessionKey(first, address); err != nil {
		t.Fatalf("the first connection, having made it again = %#v", err)
	}
}

// The store's generated_by is checked whatever the set holds.
func TestAnothersKeyInTheSetIsStillRefused(t *testing.T) {
	service := Service{Runtime: setupProductRuntime(t)}
	set := &auth.SessionKeys{}
	theirs := generateAs(t, service, adminContext(), "native.ed25519", nil, "theirs")
	set.Add(theirs, "")
	_, err := service.DeleteSessionKey(clientConnection(set), theirs)
	requireRefused(t, "the operator's key", err, ErrorKeyDeleteRefused, "not created on this connection")
}

// lockedAudit checks, as a deletion is audited, that the key has been archived
// and that the one hold of the mutation lock that began the deletion goes on.
type lockedAudit struct {
	*auditRecorder
	t    *testing.T
	lock *recordingLock
}

func (a lockedAudit) LogKeyDeleted(ctx context.Context, address, deletedPath string) {
	a.t.Helper()
	if a.lock.locks != 1 || a.lock.unlocks != 0 || !a.lock.held {
		a.t.Errorf("deletion audited outside its hold of the lock: %+v", a.lock)
	}
	if _, err := os.Stat(deletedPath); err != nil {
		a.t.Errorf("deletion audited before the key was archived: %v", err)
	}
	a.auditRecorder.LogKeyDeleted(ctx, address, deletedPath)
}

// Either deletion holds the mutation lock once, from its checks until the key
// is archived and the deletion audited.
func TestADeletionIsOneHoldOfTheLock(t *testing.T) {
	ir := setupProductRuntime(t)
	client := clientConnection(&auth.SessionKeys{})
	for name, deletion := range map[string]struct {
		ctx    context.Context
		delete func(Service, context.Context, string) (*DeleteResult, *Error)
	}{
		"client": {client, Service.DeleteSessionKey},
		"admin":  {adminContext(), Service.DeleteKey},
	} {
		t.Run(name, func(t *testing.T) {
			address := generateAs(t, Service{Runtime: ir}, client, "native.ed25519", nil, "")
			lock := &recordingLock{}
			audit := lockedAudit{auditRecorder: &auditRecorder{}, t: t, lock: lock}
			service := Service{Runtime: ir, MutationLock: lock, AuditLog: audit}
			if _, err := deletion.delete(service, deletion.ctx, address); err != nil {
				t.Fatalf("deletion = %#v", err)
			}
			if len(audit.deleted) != 1 || lock.locks != 1 || lock.unlocks != 1 {
				t.Fatalf("audited %d deletions over %+v, want one of each", len(audit.deleted), lock)
			}
		})
	}
}

// The warning has started before a client's deletion can be refused, by bytes
// as by entries.
func TestTheArchiveWarnsBeforeAClientIsRefused(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir}
	connection := clientConnection(&auth.SessionKeys{})
	address := generateAs(t, service, connection, "native.ed25519", nil, "")
	active := activeGeneration(t, ir)
	fillArchive(t, active, "K", 239, 1<<20)
	fillArchive(t, active, "LAST", 1, 1<<20-10)
	_, err := service.DeleteSessionKey(connection, address)
	requireRefused(t, "a deletion ten bytes short of the reserve", err, ErrorDeletedArchiveFull, "apadmin archive prune")
	usage, inspectErr := genstore.InspectDeletedArchive(active)
	if inspectErr != nil || !usage.Warning() {
		t.Fatalf("usage %+v warns %v, %v; want the warning", usage, usage.Warning(), inspectErr)
	}
}

// A generic LogicSig whose written file can't be read back is left to the
// operator: its address alone would not tell it from one made again.
func TestAKeyWhoseFileCannotBeReadBackIsNotRecorded(t *testing.T) {
	ir := setupProductRuntime(t)
	service := Service{Runtime: ir, GenerateGenericLSig: func(context.Context, string, map[string]string, keys.Provenance) (string, error) {
		return compareAddress(9), nil // no file
	}}
	keyType := installGenericTemplate(t, ir, "session-unread")
	set := &auth.SessionKeys{}
	if address := generateAs(t, service, clientConnection(set), keyType, map[string]string{"owner": compareAddress(1)}, ""); holds(set, address) {
		t.Fatal("a key with no readable file was recorded")
	}
}
