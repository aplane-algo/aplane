// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package enrollment

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// KeyStore is the product runtime as an agent's approval reads it, under
// the store mutation lock: its state, its agent_changes mode, the key
// index it serves, and the generation the store root selects, read with
// its keyring.
type KeyStore interface {
	IsRecovery() bool
	UnlockedGeneration() (uint64, bool)
	IsUnlockedIn(generation uint64) bool
	KeyIndexSnapshot() productruntime.KeyIndexSnapshot
	WithKeyring(fn func(*crypto.Keyring) error) error
	KeyPaths() storepaths.Paths
	Config() *productruntime.RuntimeConfig
}

// delegates is the one decision on whether approving a key in role gives
// it anything: the agent role is enrolled under the agent_changes mode and
// given the aplane keys that record it, which may be none, and the operator
// confirms both with a digest; a client is given nothing, reads nothing
// and takes no digest. What the approval gives, what it reads and whether
// it needs a digest all follow from it, so no role is given keys, or a
// mode, that no digest confirms.
func delegates(role auth.Role) bool {
	return role == auth.RoleAgent
}

// givenTo is the one rule for what an enrollment gives: approving
// fingerprint as role gives it the aplane key that records generatedBy when
// role delegates and generatedBy is the key's own principal in that role. A
// client acts on every key, so a key that records one gives it nothing.
func givenTo(role auth.Role, fingerprint, generatedBy string) bool {
	recorded, recordedFingerprint, ok := auth.EnrolledKeyPrincipal(generatedBy)
	return ok && delegates(role) && recorded == role && recordedFingerprint == fingerprint
}

// gives is what approving fingerprint's request gives it. An agent is
// enrolled under the agent_changes mode, which decides whether its changes
// wait for the operator's review, and given every key, in selector order,
// that records it, which may be none. A client is given nothing. unsaved
// says, in a listing, that the mode is in effect but not saved, which an
// approval refuses.
type gives struct {
	fingerprint string
	delegating  bool
	keys        []adminproto.EnrollmentKey
	mode        string
	unsaved     bool
}

func newGives(role auth.Role, fingerprint, mode string, keys []adminproto.EnrollmentKey) gives {
	slices.SortFunc(keys, func(a, b adminproto.EnrollmentKey) int { return cmp.Compare(a.Selector, b.Selector) })
	return gives{fingerprint: fingerprint, delegating: delegates(role), keys: keys, mode: mode}
}

func (g gives) delegations() []adminproto.Delegation {
	out := make([]adminproto.Delegation, len(g.keys))
	for i, key := range g.keys {
		out[i] = adminproto.Delegation{Selector: key.Selector, Fingerprint: g.fingerprint}
	}
	return out
}

// digest is the delegation digest that confirms an agent's keys, none
// included, with the mode; a client's approval has none.
func (g gives) digest() string {
	if !g.delegating {
		return ""
	}
	return adminproto.ModeAndKeysDigest(g.mode, g.delegations())
}

// delegation is what an operator is shown: the keys a result may list with
// the rest counted, the mode and the digest, for every agent; nothing for a
// client.
func (g gives) delegation() adminproto.EnrollmentDelegation {
	if !g.delegating {
		return adminproto.EnrollmentDelegation{}
	}
	listed, omitted := adminproto.Reported(g.keys)
	return adminproto.EnrollmentDelegation{
		Delegated:           slices.Clone(listed),
		DelegatedOmitted:    omitted,
		AgentChanges:        g.mode,
		AgentChangesUnsaved: g.unsaved,
		DelegationDigest:    g.digest(),
	}
}

// keysText says which keys an agent is given, for a refusal.
func (g gives) keysText() string {
	if len(g.keys) == 0 {
		return "no aplane key"
	}
	return fmt.Sprintf("%d aplane key(s) it is recorded as generating, %s first", len(g.keys), g.keys[0].Selector)
}

// GivenFromSnapshot is what approving fingerprint's request as role gives
// it, read from a published key index under the agent_changes mode, for an
// operator to confirm, with unsaved saying the mode is in effect but not
// saved. It reads no store, so a listing refetched on every enrollment
// change stays cheap; the approval reads the store again under the store
// mutation lock, and refuses a digest this listing reported if the two
// differ, or any approval while the mode is not saved.
func GivenFromSnapshot(snapshot productruntime.KeyIndexSnapshot, role auth.Role, fingerprint, agentChanges string, unsaved bool) adminproto.EnrollmentDelegation {
	given := newGives(role, fingerprint, agentChanges, servedTo(snapshot, role, fingerprint))
	given.unsaved = unsaved
	return given.delegation()
}

// servedTo is what the key index the signer serves gives fingerprint as
// role.
func servedTo(snapshot productruntime.KeyIndexSnapshot, role auth.Role, fingerprint string) []adminproto.EnrollmentKey {
	var given []adminproto.EnrollmentKey
	for selector, metadata := range snapshot.KeyMetadata {
		if givenTo(role, fingerprint, metadata.GeneratedBy) {
			given = append(given, adminproto.EnrollmentKey{Selector: selector, KeyType: snapshot.KeyTypes[selector], Label: metadata.Label})
		}
	}
	return given
}

// givesLocked reads what approving fingerprint as role gives it, with the
// store mutation lock held, under which every key write and every
// agent_changes update publishes, so neither changes before the approval
// publishes. A client's approval gives nothing and reads nothing. An
// agent's reads the generation the store root selects, and the key index
// the signer serves, from which the agent's management of the keys is
// read once it is enrolled: the two must agree, or what the agent would
// manage is not what the operator can confirm. A reload that failed after
// an in-place write can leave the index behind the store, and the
// approval waits for it to catch up (key_index_stale). It reads the
// agent_changes mode too, which the agent is enrolled under whether or not
// any key records it, and refuses while that mode is in effect but not
// saved (agent_changes_unsaved): the node acts only on the mode a restart
// keeps, and a restart would load the saved one, not the mode the operator
// confirms. It needs the signer unlocked and out of recovery, and a key
// file that does not read refuses it, since what that key records is not
// known.
func (s Service) givesLocked(role auth.Role, fingerprint string) (gives, error) {
	if !delegates(role) {
		return newGives(role, fingerprint, "", nil), nil
	}
	if s.Keys.IsRecovery() {
		return gives{}, protocol.WithCode(protocol.ResultCodeRecoveryBlocked,
			errors.New("the store is in recovery mode; resolve it before approving an agent's enrollment"))
	}
	generation, unlocked := s.Keys.UnlockedGeneration()
	if !unlocked {
		return gives{}, signerLocked()
	}
	cfg := s.Keys.Config()
	mode := string(cfg.AgentChanges())
	if cfg.IsUnsaved(adminproto.AdminSettingAgentChanges) {
		return gives{}, protocol.WithCode(protocol.ResultCodeAgentChangesUnsaved,
			fmt.Errorf("the node's agent_changes mode (%s) is in effect but not saved, so a restart would enroll the agent under the saved mode instead; save it by setting agent_changes again in Settings, then approve", mode))
	}
	served := servedTo(s.Keys.KeyIndexSnapshot(), role, fingerprint)
	stored, err := s.storedTo(role, fingerprint)
	// A lock does not take the store mutation lock. One that lands while
	// the keys are read clears the index and the keyring, so what was read
	// is not whole.
	if !s.Keys.IsUnlockedIn(generation) {
		return gives{}, signerLocked()
	}
	if err != nil {
		return gives{}, err
	}
	if !sameKeys(stored, served) {
		return gives{}, protocol.WithCode(protocol.ResultCodeKeyIndexStale,
			fmt.Errorf("the keys the signer serves are not yet its store's, so the aplane keys approving agent key %s gives it are not settled: a reload of the keys failed or has not run; approve again once the signer has reloaded them (locking and unlocking it reloads them)", fingerprint))
	}
	return newGives(role, fingerprint, mode, stored), nil
}

func signerLocked() error {
	return protocol.WithCode(protocol.ErrCodeSignerLocked,
		errors.New("the signer is locked; unlock it to approve an agent's enrollment"))
}

// storedTo is what the generation the store root selects gives
// fingerprint as role.
func (s Service) storedTo(role auth.Role, fingerprint string) ([]adminproto.EnrollmentKey, error) {
	var given []adminproto.EnrollmentKey
	err := s.Keys.WithKeyring(func(kr *crypto.Keyring) error {
		selected, err := genstore.ResolveStoreRootWithKeyring(s.Keys.KeyPaths(), kr)
		if err != nil {
			return fmt.Errorf("read the generation the store root selects: %w", err)
		}
		report, err := keys.ScanKeysDirectory(selected, kr, nil)
		if err != nil {
			return fmt.Errorf("read the keys the node holds: %w", err)
		}
		if len(report.Warnings) > 0 {
			return fmt.Errorf("%d key file(s) in the selected generation do not read, so the keys the agent would manage are not known: %s",
				len(report.Warnings), report.Warnings[0].Message())
		}
		for selector, info := range report.Keys {
			if givenTo(role, fingerprint, info.GeneratedBy) {
				given = append(given, adminproto.EnrollmentKey{Selector: selector, KeyType: info.KeyType, Label: info.Label})
			}
		}
		return nil
	})
	return given, err
}

// sameKeys reports whether two reads name the same keys, in any order.
func sameKeys(a, b []adminproto.EnrollmentKey) bool {
	if len(a) != len(b) {
		return false
	}
	selectors := make(map[string]bool, len(a))
	for _, key := range a {
		selectors[key.Selector] = true
	}
	for _, key := range b {
		if !selectors[key.Selector] {
			return false
		}
	}
	return true
}

// delegationRefusal refuses an approval whose digest does not confirm what
// it gives; the result carries what it gives and the digest that does.
func delegationRefusal(role auth.Role, fingerprint string, given gives, confirmed string) error {
	var err error
	switch {
	case !given.delegating:
		err = fmt.Errorf("approving %s key %s gives it no aplane key, unlike what its delegation digest confirmed; approve it without one", role, fingerprint)
	case confirmed == "":
		err = fmt.Errorf("approving agent key %s gives it %s, under agent_changes %s; confirm that with the delegation digest this refusal reports",
			fingerprint, given.keysText(), given.mode)
	default:
		err = fmt.Errorf("what approving agent key %s gives it, %s under agent_changes %s, differs from what its delegation digest confirmed; confirm it with the digest this refusal reports",
			fingerprint, given.keysText(), given.mode)
	}
	return protocol.WithCode(protocol.ResultCodeEnrollmentDelegationMismatch, err)
}
