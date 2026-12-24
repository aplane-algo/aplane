// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

// ErrLocked means that another holder has the lock TryLock asked for.
var ErrLocked = errors.New("the lock is held")

// TryLock takes an exclusive advisory lock on the file at path, which it makes
// if there is none, without waiting: a lock that is held, in this process or
// another, is ErrLocked. The function it returns releases the lock, once, and
// so does the end of the process.
func TryLock(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	unlock, err := tryLock(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return sync.OnceFunc(func() {
		unlock()
		_ = file.Close()
	}), nil
}
