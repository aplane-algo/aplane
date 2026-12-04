// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keytypecatalog_test

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	nativefalconsignerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
)

// declaredValidRekeyTarget is every compiled key type's valid_rekey_target.
// A compiled key type added without a decision here fails the test.
var declaredValidRekeyTarget = map[string]bool{
	// An aplane key of each of these may be the signing authority an account
	// is rekeyed to, its own account included, subject to its own
	// restrictions.
	"ed25519":                    true,
	"falcon1024":                 true,
	"aplane.falcon1024.v1":       true,
	"aplane.ed25519.v1":          true,
	"aplane.slhdsa128s.v1":       true,
	"aplane.leansphincs-beta.v1": true,
	// The group-signing programs bind the sender into their message.
	"aplane.slhdsa128s.v2":       true,
	"aplane.leansphincs-beta.v2": true,
	// A rotating account's address is its one-time stage 0 program, for
	// another account and for its own.
	"aplane.rotating-triple-xmss.v1":   false,
	"aplane.rotating-triple-slhdsa.v1": false,
	"aplane.rotating-triple-wotsc.v1":  false,
	// A witness key is a cosigner's component key, not an account.
	"aplane.witness-falcon1024.v1": false,
	"aplane.witness-ed25519.v1":    false,
}

// Every catalog entry, whatever its availability (default-enabled or
// library), has a decision here. The catalog is a compiled
// key type's only source: it resolves from there, and its registered provider
// does not declare the attribute itself, so nothing can disagree with it.
func TestEveryCompiledKeyTypeDeclaresValidRekeyTarget(t *testing.T) {
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
	nativefalconsignerreg.RegisterSigner()

	seen := map[string]bool{}
	for _, entry := range keytypecatalog.EntriesForTest() {
		want, ok := declaredValidRekeyTarget[entry.KeyType]
		if !ok {
			t.Errorf("compiled key type %s (%s) has no valid_rekey_target decision in this test", entry.KeyType, entry.Availability)
			continue
		}
		seen[entry.KeyType] = true
		if entry.ValidRekeyTarget != want {
			t.Errorf("%s: catalog ValidRekeyTarget = %v, want %v", entry.KeyType, entry.ValidRekeyTarget, want)
		}
		if got, resolved := lsigprovider.ResolveValidRekeyTarget(entry.KeyType); got != want || !resolved {
			t.Errorf("lsigprovider.ResolveValidRekeyTarget(%s) = %v, %v; want %v, true", entry.KeyType, got, resolved, want)
		}
		if _, declares := lsigprovider.Get(entry.KeyType).(lsigprovider.RekeyTargetDeclarer); declares {
			t.Errorf("%s: the registered provider declares valid_rekey_target; a compiled key type declares it in its catalog entry only", entry.KeyType)
		}
	}
	for keyType := range declaredValidRekeyTarget {
		if !seen[keyType] {
			t.Errorf("%s is decided here but not registered", keyType)
		}
	}
}

// The v1 hash plain hosts are deprecated for new accounts in favour of v2,
// which does everything they do and signs once per group. Nothing else is.
func TestDeprecatedKeyTypesNameTheirSuccessors(t *testing.T) {
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
	nativefalconsignerreg.RegisterSigner()

	want := map[string]string{
		"aplane.slhdsa128s.v1":       "aplane.slhdsa128s.v2",
		"aplane.leansphincs-beta.v1": "aplane.leansphincs-beta.v2",
	}
	for _, entry := range keytypecatalog.EntriesForTest() {
		if entry.DeprecatedBy != want[entry.KeyType] {
			t.Errorf("%s: deprecated by %q, want %q", entry.KeyType, entry.DeprecatedBy, want[entry.KeyType])
		}
		if keytypecatalog.DeprecatedBy(entry.KeyType) != entry.DeprecatedBy {
			t.Errorf("%s: DeprecatedBy() disagrees with its entry", entry.KeyType)
		}
		if successor, ok := keytypecatalog.Get(entry.DeprecatedBy); entry.DeprecatedBy != "" && (!ok || successor.DeprecatedBy != "") {
			t.Errorf("%s: successor %s is not a current catalog entry", entry.KeyType, entry.DeprecatedBy)
		}
	}
}
