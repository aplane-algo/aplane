// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package genstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/storepaths"
)

// The last 64 entries, or 16 MiB, are the operator's: a client may use the
// archive up to them. The warning starts as soon as one more key file, of the
// largest size there is, would use them.
func TestDeletedArchiveKeepsAReserveForTheOperator(t *testing.T) {
	const entries, encodedBytes, largest = 4_096 - 64, 240 << 20, 1 << 20
	for _, tc := range []struct {
		usage                  DeletedArchiveUsage
		leavesReserve, warning bool
	}{
		{DeletedArchiveUsage{}, true, false},
		{DeletedArchiveUsage{Entries: entries - 1, EncodedBytes: encodedBytes - largest}, true, false},
		{DeletedArchiveUsage{EncodedBytes: encodedBytes - largest + 1}, true, true},
		{DeletedArchiveUsage{Entries: entries}, true, true},
		{DeletedArchiveUsage{EncodedBytes: encodedBytes}, true, true},
		{DeletedArchiveUsage{Entries: entries + 1}, false, true},
		{DeletedArchiveUsage{EncodedBytes: encodedBytes + 1}, false, true},
	} {
		if got := tc.usage.LeavesReserve(); got != tc.leavesReserve {
			t.Errorf("%+v.LeavesReserve() = %v", tc.usage, got)
		}
		if got := tc.usage.Warning(); got != tc.warning {
			t.Errorf("%+v.Warning() = %v", tc.usage, got)
		}
	}
}

func TestInspectDeletedArchiveAndAppendPreflight(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	active := mintTestGeneration(t, paths, testGenA, nil)
	credential := filepath.Join(active.KeysDir(), "TEST.key")
	if err := os.WriteFile(credential, []byte("credential-envelope"), 0o600); err != nil {
		t.Fatal(err)
	}
	usage, err := PreflightDeletedArchiveAppend(active, credential)
	if err != nil {
		t.Fatalf("PreflightDeletedArchiveAppend() error = %v", err)
	}
	if usage.Entries != 1 || usage.EncodedBytes != int64(len("credential-envelope")) {
		t.Fatalf("prospective usage = %+v", usage)
	}
	actual, err := InspectDeletedArchive(active)
	if err != nil {
		t.Fatal(err)
	}
	if actual.Entries != 0 || actual.EncodedBytes != 0 {
		t.Fatalf("preflight mutated archive: %+v", actual)
	}
}

func TestDeletedArchiveHardLimitErrorNamesPrune(t *testing.T) {
	err := validateDeletedArchiveUsage(DeletedArchiveUsage{Entries: DeletedArchiveMaxEntries + 1})
	if err == nil || !strings.Contains(err.Error(), "authenticated prune") {
		t.Fatalf("limit error = %v", err)
	}
}

func TestAppendPreflightCountsEveryCandidate(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	active := mintTestGeneration(t, paths, testGenA, nil)
	for i := range DeletedArchiveMaxEntries - 2 {
		if err := os.WriteFile(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("K%d.key", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var candidates []string
	for _, name := range []string{"KEY.cos", "KEY.json", "KEY.json.hmac"} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, path)
	}
	if _, err := PreflightDeletedArchiveAppend(active, candidates[:2]...); err != nil {
		t.Fatalf("preflight of two candidates at the limit error = %v", err)
	}
	if _, err := PreflightDeletedArchiveAppend(active, candidates...); !errors.Is(err, ErrDeletedArchiveFull) || !strings.Contains(err.Error(), "entry deficit 1") {
		t.Fatalf("preflight of three candidates past the limit error = %v", err)
	}
}
