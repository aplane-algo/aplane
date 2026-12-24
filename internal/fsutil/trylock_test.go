// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fsutil

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(path); !errors.Is(err, ErrLocked) {
		t.Fatalf("a second lock: %v", err)
	}
	unlock()
	unlock()
	again, err := TryLock(path)
	if err != nil {
		t.Fatalf("after its release: %v", err)
	}
	again()
	if _, err := TryLock(filepath.Join(path, "under-a-file")); err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("a lock file that cannot be made: %v", err)
	}
}
