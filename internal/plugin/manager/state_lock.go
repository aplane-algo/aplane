// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/aplane-algo/aplane/internal/fsutil"
)

const pluginStateLockFileName = ".aplane-plugin-state.lock"

// lockPluginStateDir takes stateDir for one plugin instance, against every
// other in this process or another, and returns what releases it, once. A
// plugin with no state directory has nothing to lock.
func lockPluginStateDir(stateDir string) (func(), error) {
	if stateDir == "" {
		return func() {}, nil
	}
	release, err := fsutil.TryLock(filepath.Join(stateDir, pluginStateLockFileName))
	if errors.Is(err, fsutil.ErrLocked) {
		return nil, fmt.Errorf("%w by another apshell: %s", ErrPluginStateInUse, stateDir)
	}
	if err != nil {
		return nil, fmt.Errorf("lock the plugin state directory: %w", err)
	}
	return release, nil
}
