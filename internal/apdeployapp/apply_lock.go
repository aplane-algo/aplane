// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrApplyRunning refuses an apply, a node add or remove, and an assistant's
// generate_key, file_change and write_files, while another of them runs with
// the same credentials: two that write to a node would each generate and file
// what the other is about to, and the rest write the node list, the host keys
// and the files an apply reads.
var ErrApplyRunning = errors.New("an apply, a node add or remove, or another write is running with these credentials")

// lockApply takes the credential directory's apply lock without waiting, and
// returns the function that releases it. The lock ends with the process that
// holds it. apdeploy is not built for Windows, which has no flock.
func (a *Agent) lockApply() (func(), error) {
	file, err := os.OpenFile(a.path(applyLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the apply lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrApplyRunning, a.dir)
		}
		return nil, fmt.Errorf("take the apply lock: %w", err)
	}
	return func() { _ = file.Close() }, nil
}
