// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"os"
	"testing"
)

// Discard deletes a queue the daemon cannot read, without reading it, and
// says so when there is none.
func TestCmdChangesDiscard(t *testing.T) {
	oldDataDirectory := dataDirectory
	dataDirectory = t.TempDir()
	defer func() { dataDirectory = oldDataDirectory }()
	productDir := keystorePaths().ProductDir()
	if err := os.MkdirAll(productDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := keystorePaths().ChangeQueuePath()
	if err := os.WriteFile(path, []byte("{not a queue"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdChanges([]string{"discard", "--yes"}); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the queue is still there: %v", err)
	}
	if err := cmdChanges([]string{"discard", "--yes"}); err != nil {
		t.Fatalf("discard of no queue: %v", err)
	}
}

// A malformed discard is a usage error, and discard takes the store's
// exclusive lock, so it never runs beside the daemon.
func TestCmdChangesDiscardUsageAndLock(t *testing.T) {
	for _, args := range [][]string{nil, {"list"}, {"discard", "--force"}, {"discard", "--yes", "--yes"}} {
		if err := cmdChanges(args); err == nil || exitCodeForError(err) != apstoreExitUsage {
			t.Fatalf("cmdChanges(%q) error = %v, want a usage error", args, err)
		}
	}
	if !isOfflineMutatingCommand("changes") {
		t.Fatal("changes discard does not take the exclusive store lock")
	}
}
