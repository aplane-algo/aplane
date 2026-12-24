// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"

	"github.com/aplane-algo/aplane/internal/signerapp/policycmd"
)

// runInspectCommand prints what the node serves and enforces for a client's
// keys or for keys named by selector.
func runInspectCommand(ctx context.Context, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	return runSessionCommand(ctx, args, globals, streams, policycmd.ParseInspectCommand, policycmd.OnlineRunner.RunInspect)
}
