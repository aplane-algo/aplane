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

// givenTo is the one rule for what an enrollment gives: approving
// fingerprint as role gives it the aplane key that records generatedBy when
// role is the agent role and generatedBy is the agent's own principal. A
// client acts on every key, so a key that records one gives it nothing.
func givenTo(role auth.Role, fingerprint, generatedBy string) bool {
	recorded, recordedFingerprint, ok := auth.EnrolledKeyPrincipal(generatedBy)
	return ok && role == auth.RoleAgent && recorded == auth.RoleAgent && recordedFingerprint == fingerprint
}

// gives is what approving fingerprint's request gives it: every key, in
// selector order, under the agent_changes mode.
type gives struct {
	fingerprint string
	keys        []adminproto.EnrollmentKey
	mode        string
}

func newGives(fingerprint, mode string, keys []adminproto.EnrollmentKey) gives {
	slices.SortFunc(keys, func(a, b adminproto.EnrollmentKey) int { return cmp.Compare(a.Selector, b.Selector) })
	return gives{fingerprint: fingerprint, keys: keys, mode: mode}
}

func (g gives) delegations() []adminproto.Delegation {
	out := make([]adminproto.Delegation, len(g.keys))
	for i, key := range g.keys {
		out[i] = adminproto.Delegation{Selector: key.Selector, Fingerprint: g.fingerprint}
	}
	return out
}

// digest is the delegation digest that confirms the keys with the mode,
// empty when the approval gives no key.
func (g gives) digest() string {
	return adminproto.DelegationDigest(g.mode, g.delegations())
}

// delegation is what an operator is shown: the keys a result may list with
// the rest counted, the mode and the digest; nothing when no key is given.
func (g gives) delegation() adminproto.EnrollmentDelegation {
	if len(g.keys) == 0 {
		return adminproto.EnrollmentDelegation{}
	}
	listed, omitted := adminproto.Reported(g.keys)
	return adminproto.EnrollmentDelegation{
		Delegated:        slices.Clone(listed),
		DelegatedOmitted: omitted,
		AgentChanges:     g.mode,
		DelegationDigest: g.digest(),
	}
}

// GivenFromSnapshot is what approving fingerprint's request as role gives
// it, read from a published key index under the agent_changes mode, for an
// operator to confirm. It reads no store, so a listing refetched on every
// enrollment change stays cheap; the approval reads the store again under
// the store mutation lock, and refuses a digest this listing reported if
// the two differ.
func GivenFromSnapshot(snapshot productruntime.KeyIndexSnapshot, role auth.Role, fingerprint, agentChanges string) adminproto.EnrollmentDelegation {
	return newGives(fingerprint, agentChanges, servedTo(snapshot, role, fingerprint)).delegation()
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
// approval waits for it to catch up (key_index_stale). It needs the signer
// unlocked and out of recovery, and a key file that does not read refuses
// it, since what that key records is not known.
func (s Service) givesLocked(role auth.Role, fingerprint string) (gives, error) {
	if role != auth.RoleAgent {
		return gives{fingerprint: fingerprint}, nil
	}
	if s.Keys.IsRecovery() {
		return gives{}, protocol.WithCode(protocol.ResultCodeRecoveryBlocked,
			errors.New("the store is in recovery mode; resolve it before approving an agent's enrollment"))
	}
	generation, unlocked := s.Keys.UnlockedGeneration()
	if !unlocked {
		return gives{}, signerLocked()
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
	return newGives(fingerprint, string(s.Keys.Config().AgentChanges()), stored), nil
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
	case len(given.keys) == 0:
		err = fmt.Errorf("approving %s key %s gives it no aplane key, unlike what its delegation digest confirmed; approve it without one", role, fingerprint)
	case confirmed == "":
		err = fmt.Errorf("approving agent key %s gives it %d aplane key(s) it is recorded as generating, %s first, under agent_changes %s; confirm them with the delegation digest this refusal reports",
			fingerprint, len(given.keys), given.keys[0].Selector, given.mode)
	default:
		err = fmt.Errorf("the %d aplane key(s) approving agent key %s gives it, or agent_changes (now %s), differ from what its delegation digest confirmed; confirm them with the digest this refusal reports",
			len(given.keys), fingerprint, given.mode)
	}
	return protocol.WithCode(protocol.ResultCodeEnrollmentDelegationMismatch, err)
}
