// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/aplane-algo/aplane/internal/fsutil"
)

const changesDiscardUsage = "usage: apstore changes discard [--yes]"

// cmdChanges discards the change queue while the daemon is stopped:
//
//	apstore changes discard [--yes]
//
// A queue the daemon cannot read refuses every client's proposal, and every
// review, until it is discarded: the daemon never writes over a file it
// could not read. Discard deletes it without reading it, and archives
// nothing. An approval whose commit landed stands, recorded in the
// generation it minted under the change's operation ID.
func cmdChanges(args []string) error {
	if len(args) < 1 || args[0] != "discard" || len(args) > 2 {
		return usageErrorf("%s", changesDiscardUsage)
	}
	assumeYes := false
	if len(args) == 2 {
		if args[1] != "--yes" {
			return usageErrorf("%s", changesDiscardUsage)
		}
		assumeYes = true
	}
	consequence := "Discard deletes the change queue without reading it, and archives nothing. " +
		"Every change waiting for review, and every receipt clients read, is lost; clients file their changes again. " +
		"An approval whose commit landed stands: the generation it minted records the change's operation ID."
	if assumeYes {
		logInfof("%s Confirmed by --yes.", consequence)
	} else if !confirmYesNo(consequence + " Proceed? [y/N]: ") {
		return fmt.Errorf("discard cancelled")
	}
	logWarnf("discard has no durable audit log; capture terminal output externally if needed")
	path := keystorePaths().ChangeQueuePath()
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		logInfof("there is no change queue; nothing to discard")
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if err := fsutil.RemoveDurable(path); err != nil {
		return fmt.Errorf("discard %s: %w", path, err)
	}
	logInfof("discarded the change queue; the daemon starts with an empty one")
	return nil
}
