// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package enrollment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdktypes "github.com/algorand/go-algorand-sdk/v2/types"
	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollqueue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// fakeKeyStore is a product runtime over a real store: its keyring, the
// root it authenticates, and the generation the root selects, with the
// signer's state and agent_changes mode set by the test. The key index it
// serves is the store's, as after a reload that succeeded, unless the test
// sets one behind it. Each read of the store records whether the mutation
// lock was held, when the test gives it the lock.
type fakeKeyStore struct {
	paths    storepaths.Paths
	active   storepaths.GenPaths
	kr       *crypto.Keyring
	cfg      *productruntime.RuntimeConfig
	locked   bool
	recovery bool
	// served, when set, is the key index served in place of the store's.
	served *productruntime.KeyIndexSnapshot
	// lockWhileRead locks the signer as the store is read.
	lockWhileRead bool
	lock          *recordingLock
	events        *[]string
}

func newKeyStore(t *testing.T) *fakeKeyStore {
	t.Helper()
	paths := storepaths.NewPaths(t.TempDir())
	kr, active := genstoretest.MintFirstAtomic(t, paths, []byte("enrollment-test-passphrase"))
	t.Cleanup(kr.Zero)
	return &fakeKeyStore{paths: paths, active: active, kr: kr, cfg: productruntime.NewRuntimeConfig(false, false, 0, 0)}
}

func (k *fakeKeyStore) IsRecovery() bool { return k.recovery }
func (k *fakeKeyStore) UnlockedGeneration() (uint64, bool) {
	return 1, !k.locked && !k.recovery
}
func (k *fakeKeyStore) IsUnlockedIn(generation uint64) bool {
	current, unlocked := k.UnlockedGeneration()
	return unlocked && generation == current
}
func (k *fakeKeyStore) KeyIndexSnapshot() productruntime.KeyIndexSnapshot {
	if k.served != nil {
		return *k.served
	}
	return k.storeIndex()
}
func (k *fakeKeyStore) WithKeyring(fn func(*crypto.Keyring) error) error {
	if k.events != nil {
		*k.events = append(*k.events, fmt.Sprintf("read locked=%v", k.lock.held))
	}
	if k.lockWhileRead {
		k.locked = true
	}
	return fn(k.kr)
}
func (k *fakeKeyStore) KeyPaths() storepaths.Paths            { return k.paths }
func (k *fakeKeyStore) Config() *productruntime.RuntimeConfig { return k.cfg }

// storeIndex is the key index a reload of the selected generation
// publishes.
func (k *fakeKeyStore) storeIndex() productruntime.KeyIndexSnapshot {
	index := productruntime.KeyIndexSnapshot{KeyMetadata: map[string]productruntime.KeyPublicMetadata{}, KeyTypes: map[string]string{}}
	report, err := keys.ScanKeysDirectory(k.active, k.kr, nil)
	if err != nil {
		panic(err)
	}
	for selector, info := range report.Keys {
		index.KeyMetadata[selector] = productruntime.KeyPublicMetadata{GeneratedBy: info.GeneratedBy, Label: info.Label}
		index.KeyTypes[selector] = info.KeyType
	}
	return index
}

// save writes a new Ed25519 aplane key that records generatedBy and label
// into the selected generation, in place, as key generation does, and
// returns its selector.
func (k *fakeKeyStore) save(t *testing.T, generatedBy, label string) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := keys.NewEd25519Payload(public, private)
	defer payload.ZeroSecrets()
	saved, err := keys.SaveNewPayloadActive(k.active, payload, false, keys.Provenance{Label: label, GeneratedBy: generatedBy}, k.kr)
	if err != nil {
		t.Fatal(err)
	}
	return saved.Address
}

// fakeRetirer records each retirement and whether the lock was held.
type fakeRetirer struct {
	lock   *recordingLock
	events *[]string
}

func (r fakeRetirer) RetireUnenrolledChangesLocked(_ context.Context, principal string) error {
	*r.events = append(*r.events, fmt.Sprintf("retire %s locked=%v", principal, r.lock.held))
	return nil
}

// approvalWorld is an approval service over a real store, with an agent's
// request waiting: the registry enrolls it and records the order of what
// the approval did.
type approvalWorld struct {
	svc      Service
	store    *fakeKeyStore
	audit    *auditRecorder
	registry *fakeRegistry
	events   []string
	agent    string
}

func newApprovalWorld(t *testing.T) *approvalWorld {
	t.Helper()
	w := &approvalWorld{store: newKeyStore(t), audit: &auditRecorder{}, agent: ssh.FingerprintSHA256(testKey(t))}
	lock := &recordingLock{}
	w.store.lock, w.store.events = lock, &w.events
	w.registry = &fakeRegistry{
		pending: []enrollqueue.Entry{{Fingerprint: w.agent, Role: auth.RoleAgent, Label: "builder"}},
		approve: func(fp string, role auth.Role, _, _ string) (enrollqueue.Entry, bool, bool, error) {
			w.events = append(w.events, fmt.Sprintf("publish locked=%v", lock.held))
			return enrollqueue.Entry{Fingerprint: fp, Role: role, Label: "builder"}, true, true, nil
		},
	}
	w.svc = Service{
		Registry: w.registry, Keys: w.store, MutationLock: lock, AuditLog: w.audit,
		Changes: fakeRetirer{lock: lock, events: &w.events},
	}
	return w
}

// approve approves the waiting request under the label it carries.
func (w *approvalWorld) approve(role auth.Role, digest string) (adminproto.ApproveEnrollmentResult, error) {
	shown := ""
	for _, entry := range w.registry.pending {
		shown = entry.Label
	}
	return w.svc.Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: w.agent, Role: role, ShownLabel: shown, DelegationDigest: digest})
}

// refused checks that an approval was refused with code and changed
// nothing: no retirement, no publish, no audit.
func (w *approvalWorld) refused(t *testing.T, what string, err error, code string) {
	t.Helper()
	if protocol.CodeForError(err) != code {
		t.Fatalf("%s: error = %v (%s), want %s", what, err, protocol.CodeForError(err), code)
	}
	for _, event := range w.events {
		if !strings.HasPrefix(event, "read ") {
			t.Fatalf("%s: the refused approval went on to %q", what, event)
		}
	}
	if w.registry.approved != 0 || len(w.audit.events) != 0 {
		t.Fatalf("%s: refused approval reached the registry (%d) or the audit (%v)", what, w.registry.approved, w.audit.events)
	}
}

// digestOf is the digest that confirms an agent's approval giving it the
// keys selected, none included, under mode.
func digestOf(mode, fingerprint string, selectors ...string) string {
	var delegations []adminproto.Delegation
	for _, selector := range selectors {
		delegations = append(delegations, adminproto.Delegation{Selector: selector, Fingerprint: fingerprint})
	}
	return adminproto.ModeAndKeysDigest(mode, delegations)
}

// An agent's approval gives it every aplane key that records it, and only
// with their digest and the mode's: none, or the digest of another mode,
// is refused with what the approval gives and the digest that confirms it,
// before anything is retired or published. Keys that record the same SSH
// key as a client, or another agent, are not given. The approval that
// confirms them reads the store under the lock, retires, publishes, and
// audits the keys given.
func TestAgentApprovalConfirmsTheKeysItGives(t *testing.T) {
	w := newApprovalWorld(t)
	other := ssh.FingerprintSHA256(testKey(t))
	labeled := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "builder-1")
	mine := []string{labeled, w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "")}
	slices.Sort(mine)
	w.store.save(t, auth.RoleClient.PrincipalID(w.agent), "as-client")
	w.store.save(t, auth.RoleAgent.PrincipalID(other), "another-agent")
	w.store.save(t, auth.SystemProductAdminPrincipalID, "operator")
	want := digestOf("review", w.agent, mine...)

	for name, digest := range map[string]string{"no digest": "", "another mode's digest": digestOf("direct", w.agent, mine...)} {
		result, err := w.approve(auth.RoleAgent, digest)
		w.refused(t, name, err, protocol.ResultCodeEnrollmentDelegationMismatch)
		if result.DelegationDigest != want || result.AgentChanges != "review" || result.DelegatedOmitted != 0 || len(result.Delegated) != 2 ||
			result.Delegated[0].Selector != mine[0] || result.Delegated[1].Selector != mine[1] || result.Delegated[0].KeyType == "" {
			t.Fatalf("%s: refusal reports %+v, want the agent's two keys under review and their digest", name, result)
		}
		for _, key := range result.Delegated {
			if want := map[bool]string{true: "builder-1"}[key.Selector == labeled]; key.Label != want {
				t.Fatalf("%s: refusal labels %s %q, want %q", name, key.Selector, key.Label, want)
			}
		}
	}

	w.events = nil
	result, err := w.approve(auth.RoleAgent, want)
	if err != nil || result.DelegationDigest != want || len(result.Delegated) != 2 {
		t.Fatalf("Approve(confirmed) = %+v, %v", result, err)
	}
	wantEvents := []string{"read locked=true", "retire " + auth.RoleAgent.PrincipalID(w.agent) + " locked=true", "publish locked=true"}
	if !slices.Equal(w.events, wantEvents) {
		t.Fatalf("approval did %v, want %v", w.events, wantEvents)
	}
	if len(w.audit.events) != 1 || len(w.audit.delegated) != 2 || w.audit.delegated[0] != (adminproto.Delegation{Selector: mine[0], Fingerprint: w.agent}) || w.audit.agentChanges != "review" {
		t.Fatalf("audit = %v, delegated %+v, mode %q", w.audit.events, w.audit.delegated, w.audit.agentChanges)
	}
}

// What an approval confirmed is what it gives when it publishes: a key the
// agent generated or was given since the digest was read, a key removed, or
// the mode changed, each refuses it, and the refusal's digest confirms what
// it gives then.
func TestAgentApprovalIsRefusedForWhatChangedSinceItWasRead(t *testing.T) {
	w := newApprovalWorld(t)
	first := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "first")
	read := digestOf("review", w.agent, first)

	// A key the agent generated, or a restore wrote, that records it.
	second := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "second")
	result, err := w.approve(auth.RoleAgent, read)
	w.refused(t, "a key added since", err, protocol.ResultCodeEnrollmentDelegationMismatch)
	both := digestOf("review", w.agent, first, second)
	if result.DelegationDigest != both || len(result.Delegated) != 2 {
		t.Fatalf("refusal reports %+v, want both keys", result)
	}

	w.store.cfg.SetAgentChanges(productruntime.AgentChangesDirect)
	result, err = w.approve(auth.RoleAgent, both)
	w.refused(t, "the mode changed since", err, protocol.ResultCodeEnrollmentDelegationMismatch)
	if result.AgentChanges != "direct" || result.DelegationDigest != digestOf("direct", w.agent, first, second) {
		t.Fatalf("refusal reports %+v, want the keys under direct", result)
	}

	if err := os.Remove(filepath.Join(w.store.active.KeysDir(), second+".key")); err != nil {
		t.Fatal(err)
	}
	result, err = w.approve(auth.RoleAgent, digestOf("direct", w.agent, first, second))
	w.refused(t, "a key removed since", err, protocol.ResultCodeEnrollmentDelegationMismatch)
	if result.DelegationDigest != digestOf("direct", w.agent, first) {
		t.Fatalf("refusal reports %+v, want the one key left", result)
	}
	if _, err := w.approve(auth.RoleAgent, result.DelegationDigest); err != nil {
		t.Fatalf("Approve(the refusal's digest) = %v", err)
	}
}

// An agent that no key records is still enrolled under the agent_changes
// mode, so its approval is bound to the mode: none, or a digest that
// confirmed keys it is not given, is refused with the mode and the digest of
// it and an empty list. An approval bound to review is refused once the
// mode is direct, and one bound to direct once it is review, each before
// anything is retired or published; the refusal's digest then confirms the
// mode in force.
func TestAnAgentGivenNoKeyIsBoundToTheMode(t *testing.T) {
	w := newApprovalWorld(t)
	review, direct := digestOf("review", w.agent), digestOf("direct", w.agent)
	for name, digest := range map[string]string{"no digest": "", "a digest of keys it is not given": digestOf("review", w.agent, "GONE")} {
		result, err := w.approve(auth.RoleAgent, digest)
		w.refused(t, name, err, protocol.ResultCodeEnrollmentDelegationMismatch)
		if result.AgentChanges != "review" || result.DelegationDigest != review || len(result.Delegated) != 0 || result.DelegatedOmitted != 0 {
			t.Fatalf("%s: refusal reports %+v, want no key under review and their digest", name, result)
		}
		if !strings.Contains(err.Error(), "no aplane key") || !strings.Contains(err.Error(), "agent_changes review") {
			t.Fatalf("%s: refusal = %v, want it to name no key and the mode", name, err)
		}
	}

	for _, switched := range []struct {
		from, to       productruntime.AgentChanges
		confirmed, now string
	}{
		{productruntime.AgentChangesReview, productruntime.AgentChangesDirect, review, direct},
		{productruntime.AgentChangesDirect, productruntime.AgentChangesReview, direct, review},
	} {
		w = newApprovalWorld(t)
		w.store.cfg.SetAgentChanges(switched.from)
		if listed := GivenFromSnapshot(w.store.KeyIndexSnapshot(), auth.RoleAgent, w.agent, string(switched.from), false); listed.DelegationDigest != switched.confirmed {
			t.Fatalf("the listing under %s reports %+v, want its digest", switched.from, listed)
		}
		w.store.cfg.SetAgentChanges(switched.to)
		result, err := w.approve(auth.RoleAgent, switched.confirmed)
		w.refused(t, fmt.Sprintf("bound to %s, now %s", switched.from, switched.to), err, protocol.ResultCodeEnrollmentDelegationMismatch)
		if result.AgentChanges != string(switched.to) || result.DelegationDigest != switched.now {
			t.Fatalf("bound to %s: refusal reports %+v, want the mode now, %s", switched.from, result, switched.to)
		}

		w.events = nil
		result, err = w.approve(auth.RoleAgent, result.DelegationDigest)
		if err != nil || result.AgentChanges != string(switched.to) || result.DelegationDigest != switched.now || len(result.Delegated) != 0 {
			t.Fatalf("Approve(the refusal's digest under %s) = %+v, %v", switched.to, result, err)
		}
		wantEvents := []string{"read locked=true", "retire " + auth.RoleAgent.PrincipalID(w.agent) + " locked=true", "publish locked=true"}
		if !slices.Equal(w.events, wantEvents) {
			t.Fatalf("approval under %s did %v, want %v", switched.to, w.events, wantEvents)
		}
		if len(w.audit.events) != 1 || len(w.audit.delegated) != 0 || w.audit.agentChanges != string(switched.to) {
			t.Fatalf("audit = %v, delegated %+v, mode %q, want the enrollment with no key under %s", w.audit.events, w.audit.delegated, w.audit.agentChanges, switched.to)
		}
	}
}

// switchingLock is the store mutation lock as an approval finds it when an
// agent_changes update holds it first: by the time Lock returns, the update
// has published direct.
type switchingLock struct {
	*recordingLock
	cfg *productruntime.RuntimeConfig
}

func (l switchingLock) Lock() {
	l.cfg.SetAgentChanges(productruntime.AgentChangesDirect)
	l.recordingLock.Lock()
}

// The mode an approval checks is the one in force once it holds the store
// mutation lock, under which an agent_changes update publishes: an approval
// that waited for the lock behind a switch to direct, sent with review's
// digest, is refused, reporting direct, and enrolls nothing.
func TestTheModeIsReadUnderTheLock(t *testing.T) {
	w := newApprovalWorld(t)
	w.svc.MutationLock = switchingLock{recordingLock: w.store.lock, cfg: w.store.cfg}
	result, err := w.approve(auth.RoleAgent, digestOf("review", w.agent))
	w.refused(t, "review's digest behind a switch to direct", err, protocol.ResultCodeEnrollmentDelegationMismatch)
	if result.AgentChanges != "direct" || result.DelegationDigest != digestOf("direct", w.agent) {
		t.Fatalf("refusal reports %+v, want direct and its digest", result)
	}
}

// A client is given nothing, whatever its keys record, so it takes no
// digest, not even an agent's for no key: its approval reads no key and
// works while the signer is locked.
func TestAClientsApprovalTakesNoDigest(t *testing.T) {
	w := newApprovalWorld(t)
	w.registry.pending[0].Role = auth.RoleClient
	w.store.save(t, auth.RoleClient.PrincipalID(w.agent), "as-client")
	w.store.locked = true
	for name, digest := range map[string]string{"keys": digestOf("review", w.agent, "ANY"), "an agent's for no key": digestOf("review", w.agent)} {
		_, err := w.approve(auth.RoleClient, digest)
		w.refused(t, "a client sent a digest of "+name, err, protocol.ResultCodeEnrollmentDelegationMismatch)
		if !strings.Contains(err.Error(), "approve it without one") {
			t.Fatalf("refusal = %v, want it to say to approve without a digest", err)
		}
	}
	if result, err := w.approve(auth.RoleClient, ""); err != nil || !isZero(result.EnrollmentDelegation) {
		t.Fatalf("Approve(client, locked) = %+v, %v", result, err)
	}
	if len(w.audit.events) != 1 || w.audit.agentChanges != "" || len(w.audit.delegated) != 0 {
		t.Fatalf("audit = %v, mode %q, delegated %+v, want the client with neither", w.audit.events, w.audit.agentChanges, w.audit.delegated)
	}
	for _, event := range w.events {
		if strings.HasPrefix(event, "read ") {
			t.Fatalf("a client's approval read the keys: %v", w.events)
		}
	}
}

// An agent's approval needs the signer unlocked and out of recovery, where
// the keys it gives can be read; it reads nothing otherwise.
func TestAgentApprovalNeedsAnUnlockedSignerOutOfRecovery(t *testing.T) {
	for name, tc := range map[string]struct {
		locked, recovery bool
		code             string
	}{
		"locked":   {locked: true, code: protocol.ErrCodeSignerLocked},
		"recovery": {recovery: true, code: protocol.ResultCodeRecoveryBlocked},
	} {
		w := newApprovalWorld(t)
		w.store.locked, w.store.recovery = tc.locked, tc.recovery
		_, err := w.approve(auth.RoleAgent, "")
		w.refused(t, name, err, tc.code)
		if len(w.events) != 0 {
			t.Fatalf("%s: the approval read the keys: %v", name, w.events)
		}
	}
}

// An agent's approval is refused while agent_changes is in effect but not
// saved, under either mode and with the mode's own digest, since a restart
// would enroll the agent under the saved one: it reads no key and changes
// nothing. A client's approval, which gives nothing, is not.
func TestAgentApprovalIsRefusedWhileAgentChangesIsUnsaved(t *testing.T) {
	for _, mode := range []productruntime.AgentChanges{productruntime.AgentChangesReview, productruntime.AgentChangesDirect} {
		w := newApprovalWorld(t)
		w.store.cfg.SetAgentChanges(mode)
		w.store.cfg.SetUnsaved(adminproto.AdminSettingAgentChanges, true)
		_, err := w.approve(auth.RoleAgent, digestOf(string(mode), w.agent))
		w.refused(t, string(mode)+" not saved", err, protocol.ResultCodeAgentChangesUnsaved)
		if len(w.events) != 0 {
			t.Fatalf("%s not saved: the approval read the keys: %v", mode, w.events)
		}
		if !strings.Contains(err.Error(), "("+string(mode)+") is in effect but not saved") {
			t.Fatalf("%s not saved: refusal = %v, want it to name the mode", mode, err)
		}
		w.store.cfg.SetUnsaved(adminproto.AdminSettingAgentChanges, false)
		if _, err := w.approve(auth.RoleAgent, digestOf(string(mode), w.agent)); err != nil {
			t.Fatalf("%s once saved: %v", mode, err)
		}
	}
	w := newApprovalWorld(t)
	w.store.cfg.SetUnsaved(adminproto.AdminSettingAgentChanges, true)
	w.registry.pending = []enrollqueue.Entry{{Fingerprint: w.agent, Role: auth.RoleClient, Label: "laptop"}}
	if _, err := w.approve(auth.RoleClient, ""); err != nil {
		t.Fatalf("a client's approval while not saved: %v", err)
	}
}

// A key file the approval cannot read leaves what the agent would manage
// unknown, so the approval is refused.
func TestAgentApprovalRefusesAKeyFileThatDoesNotRead(t *testing.T) {
	w := newApprovalWorld(t)
	var address sdktypes.Address
	if _, err := rand.Read(address[:]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.store.active.KeysDir(), address.String()+".key"), []byte("not a credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := w.approve(auth.RoleAgent, "")
	w.refused(t, "a key file that does not read", err, protocol.ErrCodeInternal)
	if err == nil || !strings.Contains(err.Error(), "do not read") {
		t.Fatalf("refusal = %v, want it to name the unreadable key file", err)
	}
}

// A listing names at most 64 keys and counts the rest, in selector order,
// with the digest of all of them; it is what an approval reading the same
// keys reports.
func TestGivenFromSnapshotListsAtMost64Keys(t *testing.T) {
	fingerprint := ssh.FingerprintSHA256(testKey(t))
	snapshot := productruntime.KeyIndexSnapshot{KeyMetadata: map[string]productruntime.KeyPublicMetadata{}, KeyTypes: map[string]string{}}
	var selectors []string
	for i := range 70 {
		selector := fmt.Sprintf("KEY%03d", 69-i)
		selectors = append(selectors, selector)
		snapshot.KeyMetadata[selector] = productruntime.KeyPublicMetadata{GeneratedBy: auth.RoleAgent.PrincipalID(fingerprint), Label: "l"}
		snapshot.KeyTypes[selector] = "native.ed25519"
	}
	snapshot.KeyMetadata["CLIENT"] = productruntime.KeyPublicMetadata{GeneratedBy: auth.RoleClient.PrincipalID(fingerprint)}

	listed := GivenFromSnapshot(snapshot, auth.RoleAgent, fingerprint, "direct", false)
	if len(listed.Delegated) != 64 || listed.DelegatedOmitted != 6 || listed.Delegated[0].Selector != "KEY000" ||
		listed.Delegated[63].Selector != "KEY063" || listed.Delegated[0].KeyType != "native.ed25519" || listed.AgentChanges != "direct" {
		t.Fatalf("listing = %d keys from %s, %d omitted, mode %q", len(listed.Delegated), listed.Delegated[0].Selector, listed.DelegatedOmitted, listed.AgentChanges)
	}
	if listed.DelegationDigest != digestOf("direct", fingerprint, selectors...) {
		t.Fatal("the listing's digest is not the digest of every key it gives")
	}
	if client := GivenFromSnapshot(snapshot, auth.RoleClient, fingerprint, "direct", false); !isZero(client) {
		t.Fatalf("a client's listing = %+v, want nothing", client)
	}
}

func isZero(d adminproto.EnrollmentDelegation) bool {
	return len(d.Delegated) == 0 && d.DelegatedOmitted == 0 && d.AgentChanges == "" && d.DelegationDigest == ""
}

// A retirement that fails refuses the approval after its check, as before.
func TestAgentApprovalRetiresAfterItsCheck(t *testing.T) {
	w := newApprovalWorld(t)
	w.svc.Changes = failingRetirer{}
	if _, err := w.approve(auth.RoleAgent, digestOf("review", w.agent)); err == nil || !errors.Is(err, errRetire) {
		t.Fatalf("Approve() = %v, want the retirement's failure", err)
	}
	if !slices.Equal(w.events, []string{"read locked=true"}) || w.registry.approved != 0 {
		t.Fatalf("approval did %v and published %d", w.events, w.registry.approved)
	}
}

var errRetire = errors.New("queue not durable")

type failingRetirer struct{}

func (failingRetirer) RetireUnenrolledChangesLocked(context.Context, string) error { return errRetire }

// An approval of a key with no waiting request, or of another role than its
// request's, is refused for that before what it gives is read: the refusal
// names what is wrong with the approval, not with the keys or the signer's
// state.
func TestApprovalLooksUpTheRequestBeforeWhatItGives(t *testing.T) {
	w := newApprovalWorld(t)
	w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "builder-1")
	w.store.locked = true

	_, err := w.approve(auth.RoleClient, "")
	w.refused(t, "another role than the request's", err, protocol.ErrCodeInvalidRequest)
	if !strings.Contains(err.Error(), "as agent, not client") {
		t.Fatalf("refusal = %v, want it to name both roles", err)
	}
	w.registry.pending = nil
	_, err = w.approve(auth.RoleAgent, "")
	w.refused(t, "no waiting request", err, protocol.ErrCodeInvalidRequest)
	if !strings.Contains(err.Error(), "no enrollment request is waiting") {
		t.Fatalf("refusal = %v, want it to say no request waits", err)
	}
	if len(w.events) != 0 {
		t.Fatalf("a refused lookup read the keys: %v", w.events)
	}
}

// What an approval gives must be what the signer serves, since the agent's
// management of the keys is read from the served index once it is enrolled.
// A key the store no longer holds but the index still serves, after a reload
// that failed, or a key the store holds that the index does not serve yet,
// refuses the approval as a reload to wait for, whatever digest is sent,
// and the approval gives neither set. Once the index is the store's again,
// the store's digest confirms it.
func TestAgentApprovalNeedsTheServedKeysToBeTheStores(t *testing.T) {
	w := newApprovalWorld(t)
	kept := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "kept")
	deleted := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "deleted")
	before := w.store.storeIndex()
	if err := os.Remove(filepath.Join(w.store.active.KeysDir(), deleted+".key")); err != nil {
		t.Fatal(err)
	}
	w.store.served = &before
	for name, digest := range map[string]string{
		"no digest":             "",
		"the served keys":       digestOf("review", w.agent, kept, deleted),
		"the stored keys":       digestOf("review", w.agent, kept),
		"another mode's digest": digestOf("direct", w.agent, kept),
	} {
		result, err := w.approve(auth.RoleAgent, digest)
		w.refused(t, "a deleted key still served, "+name, err, protocol.ResultCodeKeyIndexStale)
		if !isZero(result.EnrollmentDelegation) {
			t.Fatalf("%s: the refusal gives %+v", name, result.EnrollmentDelegation)
		}
	}

	// The reverse: a key in the store that the index does not serve.
	w.events = nil
	after := w.store.storeIndex()
	added := w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "added")
	w.store.served = &after
	_, err := w.approve(auth.RoleAgent, digestOf("review", w.agent, kept, added))
	w.refused(t, "a stored key not served yet", err, protocol.ResultCodeKeyIndexStale)

	w.events, w.store.served = nil, nil
	if _, err := w.approve(auth.RoleAgent, digestOf("review", w.agent, kept, added)); err != nil {
		t.Fatalf("Approve() once the index is the store's = %v", err)
	}
}

// A lock does not wait for the store mutation lock, so one can land while
// an approval reads the keys: the approval is refused as locked rather than
// for a difference the lock made.
func TestALockDuringTheReadRefusesTheApproval(t *testing.T) {
	w := newApprovalWorld(t)
	w.store.save(t, auth.RoleAgent.PrincipalID(w.agent), "builder-1")
	w.store.lockWhileRead = true
	_, err := w.approve(auth.RoleAgent, "")
	w.refused(t, "locked during the read", err, protocol.ErrCodeSignerLocked)
}
