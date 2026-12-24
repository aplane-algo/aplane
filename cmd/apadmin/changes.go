// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"

	"github.com/aplane-algo/aplane/internal/signerapp/policycmd"
)

// runChangesCommand runs the operator's review of the changes clients filed.
// It lives with the policy commands: a change is reviewed as a policy file
// is before an apply, and approving it applies it.
func runChangesCommand(ctx context.Context, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	return runSessionCommand(ctx, args, globals, streams, policycmd.ParseChangesCommand, policycmd.OnlineRunner.RunChanges)
}

// runSessionCommand parses args and runs the command they give in a session
// with the signer: 2 for arguments that are no command, and 1 for one that
// failed.
func runSessionCommand[C any](ctx context.Context, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams,
	parse func([]string) (C, error), run func(policycmd.OnlineRunner, context.Context, C, policycmd.Streams) error) int {
	command, err := parse(args)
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
	if err := run(policycmd.OnlineRunner{Session: session}, ctx, command, ioStreams); err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	return 0
}
