// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package changequeue

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aplane-algo/aplane/internal/fsutil"
)

// Load reads and validates the queue at path. A missing file is an empty
// queue; a file the daemon cannot read completely is an error.
func Load(path string) (*Queue, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Queue{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	q, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return q, nil
}

// Publish writes the queue to path atomically and durably with owner-only
// permissions. A failure after the rename (the directory fsync) leaves the
// new file in place but possibly not durable, so callers treat the on-disk
// state as unknown and reload.
func Publish(path string, q *Queue) error {
	dir := filepath.Dir(path)
	if err := fsutil.MkdirAllPrivate(dir); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := fsutil.WriteFileDurable(path, q.Marshal()); err != nil {
		return fmt.Errorf("publish change queue: %w", err)
	}
	return nil
}
