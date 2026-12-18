// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"

	"github.com/aplane-algo/aplane/internal/signerapp/policycmd"
)

// runChangesCommand runs the operator's review of the changes agents filed.
// It lives with the policy commands: a change is reviewed as a policy file
// is before an apply, and approving it applies it.
func runChangesCommand(ctx context.Context, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	command, err := policycmd.ParseChangesCommand(args)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 2
	}
	session, err := selectAdminTransport(globals)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	ioStreams := policycmd.Streams{Stdin: streams.stdin, Stdout: streams.stdout, Stderr: streams.stderr}
	if err := (policycmd.OnlineRunner{Session: session}).RunChanges(ctx, command, ioStreams); err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	return 0
}
