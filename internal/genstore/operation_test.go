// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package genstore

import (
	"os"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/storepaths"
)

func mintChild(t *testing.T, paths storepaths.Paths, parent, id, operationID string) {
	t.Helper()
	if _, err := Mint(paths, MintRequest{
		SkipCandidateValidation: true,
		GenerationID:            id, Parent: parent, Integrity: testKeyring(t),
		Operation: "test", OperationID: operationID, CreatedAt: time.Unix(1_753_500_100, 0),
		Apply: func(storepaths.GenPaths) error { return nil },
	}); err != nil {
		t.Fatalf("Mint(%s): %v", id, err)
	}
}

// lineage mints A (op-init), B (op-b) and C (op-c), each the child of the
// one before.
func lineage(t *testing.T) storepaths.Paths {
	t.Helper()
	paths := storepaths.NewPaths(t.TempDir())
	mintFirst(t, paths, nil)
	mintChild(t, paths, testGenA, testGenB, "op-b")
	mintChild(t, paths, testGenB, testGenC, "op-c")
	return paths
}

func TestFindOperationWalksTheVerifiedLineage(t *testing.T) {
	paths := lineage(t)
	kr := testKeyring(t)
	for _, tc := range []struct {
		name, operation, operationID, base string
		want                               OperationSearch
	}{
		{"current", "test", "op-c", testGenB, OperationSearch{GenerationID: testGenC}},
		{"sealed prior", "test", "op-b", testGenA, OperationSearch{GenerationID: testGenB}},
		{"first generation", "test-init", "op-init", testGenA, OperationSearch{GenerationID: testGenA}},
		{"absent, base is current", "test", "op-x", testGenC, OperationSearch{ReachedBase: true}},
		{"absent, base is a prior", "test", "op-x", testGenA, OperationSearch{ReachedBase: true}},
		// Another operation that took the same ID is not the one sought.
		{"same ID, another operation", "policy-apply", "op-b", testGenA, OperationSearch{ReachedBase: true}},
		// A generation the base precedes is not looked at.
		{"found only past the base", "test-init", "op-init", testGenB, OperationSearch{ReachedBase: true}},
		{"base outside the lineage", "test", "op-x", testGenD, OperationSearch{}},
	} {
		got, err := FindOperation(paths, kr, tc.operation, tc.operationID, tc.base)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %+v err=%v, want %+v", tc.name, got, err, tc.want)
		}
	}
	if _, err := FindOperation(paths, kr, "test", "", testGenA); err == nil {
		t.Error("an empty operation ID was searched for")
	}
	if _, err := FindOperation(paths, kr, "", "op-b", testGenA); err == nil {
		t.Error("an empty operation was searched for")
	}
}

func TestFindOperationStopsAtAPriorThatDoesNotVerify(t *testing.T) {
	for name, damage := range map[string]func(storepaths.GenPaths) error{
		"missing seal": func(gen storepaths.GenPaths) error { return os.Remove(gen.SealPath()) },
		"edited manifest": func(gen storepaths.GenPaths) error {
			data, err := os.ReadFile(gen.ManifestPath())
			if err != nil {
				return err
			}
			return os.WriteFile(gen.ManifestPath(), append(data, ' '), 0o600)
		},
		"missing generation": func(gen storepaths.GenPaths) error { return os.RemoveAll(gen.Dir()) },
	} {
		paths := lineage(t)
		if err := damage(paths.GenerationPaths(testGenB)); err != nil {
			t.Fatal(err)
		}
		got, err := FindOperation(paths, testKeyring(t), "test", "op-b", testGenA)
		if err != nil || got != (OperationSearch{}) {
			t.Errorf("%s: got %+v err=%v, want neither result", name, got, err)
		}
		// The current generation still answers on its own.
		if got, err := FindOperation(paths, testKeyring(t), "test", "op-c", testGenA); err != nil || got.GenerationID != testGenC {
			t.Errorf("%s: current: got %+v err=%v", name, got, err)
		}
	}
}
