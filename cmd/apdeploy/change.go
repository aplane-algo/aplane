// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"io"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// runChangeWithdraw withdraws one of the agent's pending changes and shows
// what it was.
func runChangeWithdraw(ctx context.Context, dir, node, id string, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	result, err := agent.WithdrawChange(ctx, apdeployapp.WithdrawChangeRequest{Node: node, ID: id})
	if err != nil {
		return fail(stderr, err)
	}
	change := result.Change
	writef(stdout, "%s on %s is %s: %s\n", termsafe.Line(change.ID), result.Node, termsafe.Line(change.State), termsafe.Line(result.Subject))
	writef(stdout, "Filed        %s\n", change.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	writef(stdout, "Content      sha256 %s\n", termsafe.Line(change.ContentSHA256))
	return exitOK
}
