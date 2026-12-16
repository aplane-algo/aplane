// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package dsafamily_test

import (
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/lsig/dsafamily"
)

// stubDSA answers only what registration checks.
type stubDSA struct {
	logicsigdsa.LogicSigDSA
	keyType, family string
	version         int
}

func (d stubDSA) KeyType() string       { return d.keyType }
func (d stubDSA) RoutingFamily() string { return d.family }
func (d stubDSA) Version() int          { return d.version }

// stubMetadata answers only what registration checks.
type stubMetadata struct {
	algorithm.SignatureMetadata
	family    string
	current   int
	supported []int
}

func (m stubMetadata) RoutingFamily() string        { return m.family }
func (m stubMetadata) CurrentLsigVersion() int      { return m.current }
func (m stubMetadata) SupportedLsigVersions() []int { return m.supported }

// A family's metadata repeats what its providers answer for themselves: the
// family, and the LogicSig versions of its key types. Registration refuses
// metadata that disagrees, before anything registers.
func TestRegisterClientRefusesMetadataThatDisagreesWithItsProviders(t *testing.T) {
	const family = "test.disagreeing"
	v1 := stubDSA{keyType: family + ".v1", family: family, version: 1}
	v2 := stubDSA{keyType: family + ".v2", family: family, version: 2}
	for _, c := range []struct {
		name     string
		metadata stubMetadata
		dsas     []logicsigdsa.LogicSigDSA
		want     string
	}{
		{"a provider in another family", stubMetadata{family: family, current: 1, supported: []int{1}},
			[]logicsigdsa.LogicSigDSA{stubDSA{keyType: family + ".v1", family: "test.other", version: 1}},
			`test.disagreeing.v1 is in family "test.other"`},
		{"a version no key type has", stubMetadata{family: family, current: 1, supported: []int{1, 2}},
			[]logicsigdsa.LogicSigDSA{v1}, "supports LogicSig versions [1 2], but its key types are versions [1]"},
		{"a key type's version missing", stubMetadata{family: family, current: 1, supported: []int{1}},
			[]logicsigdsa.LogicSigDSA{v1, v2}, "supports LogicSig versions [1], but its key types are versions [1 2]"},
		{"a current version no key type has", stubMetadata{family: family, current: 3, supported: []int{1, 2}},
			[]logicsigdsa.LogicSigDSA{v2, v1}, "current LogicSig version 3 is none of its key types'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			func() {
				defer func() {
					err, _ := recover().(error)
					if err == nil || !strings.Contains(err.Error(), c.want) {
						t.Fatalf("RegisterClient() panic = %v, want %q", err, c.want)
					}
				}()
				dsafamily.RegisterClient(dsafamily.ClientRegistration{
					Metadata: c.metadata,
					DSAs:     c.dsas,
					Extra:    []func(){func() { t.Error("a refused registration ran its extra registrations") }},
				})
			}()
			for _, dsa := range c.dsas {
				if logicsigdsa.Get(dsa.KeyType()) != nil {
					t.Fatalf("a refused registration registered %s", dsa.KeyType())
				}
			}
			if _, err := algorithm.GetMetadata(family); err == nil {
				t.Fatal("a refused registration registered its metadata")
			}
		})
	}
}
