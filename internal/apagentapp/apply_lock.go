// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrApplyRunning refuses an apply, and a node add or remove, while another of
// them runs with the same credentials: two applies would each generate and
// file what the other is about to, and the others write the node list and the
// host keys an apply reads.
var ErrApplyRunning = errors.New("an apply, or a node add or remove, is running with these credentials")

// lockApply takes the credential directory's apply lock without waiting, and
// returns the function that releases it. The lock ends with the process that
// holds it. apagent is not built for Windows, which has no flock.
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
