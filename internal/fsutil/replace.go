// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReplaceFile writes data to path through a temp file in the same directory,
// renamed over path, then syncs the directory, so a reader sees the old file
// or the new one and never a partial write. An existing file keeps its
// permissions, narrowed to mode, and keeps its owner when root replaces
// another user's file. A symlink or other non-regular file at path is refused.
func ReplaceFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	targetMode := mode
	var targetUID, targetGID int
	hasOwnership := false
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace non-regular file: %s", path)
		}
		targetMode = info.Mode().Perm() & mode
		targetUID, targetGID, hasOwnership = FileOwnership(info)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(targetMode); err != nil {
		return err
	}
	// Only root can preserve ownership across a uid boundary.
	if hasOwnership && os.Getuid() == 0 && (os.Getuid() != targetUID || os.Getgid() != targetGID) {
		if err := tmp.Chown(targetUID, targetGID); err != nil {
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(dir)
}
