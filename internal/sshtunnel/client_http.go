// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// httpIdleTimeout closes an idle connection before the node's HTTP server
// does (its IdleTimeout is 120 seconds), as http.DefaultTransport's 90 seconds
// did. A request sent on a connection the server is closing fails, and a POST
// is not retried.
const httpIdleTimeout = 90 * time.Second

// apiDialer opens a channel to a node's REST API over an SSH connection, as
// Client.DialSignerAPI does.
type apiDialer interface {
	DialSignerAPI(context.Context) (net.Conn, error)
}

// NewHTTPTransport carries every HTTP connection to authority over an SSH
// channel to the node's REST API, and refuses to dial anything else.
func NewHTTPTransport(dialer apiDialer, authority string) *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2: false,
		IdleConnTimeout:   httpIdleTimeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != authority {
				return nil, fmt.Errorf("unexpected node HTTP dial target %s %s", network, addr)
			}
			return dialer.DialSignerAPI(ctx)
		},
	}
}

// NewConnectionLifetime returns the lifetime of an SSH connection set up under
// setupCtx: it ends with setupCtx until detach is called, and after that
// only with cancel. detach reports setupCtx's error if it ended first.
func NewConnectionLifetime(setupCtx context.Context) (context.Context, context.CancelFunc, func() error) {
	lifetimeCtx, cancel := context.WithCancel(context.Background())
	stopSetupCancellation := context.AfterFunc(setupCtx, cancel)
	detach := func() error {
		if stopSetupCancellation() {
			if err := setupCtx.Err(); err != nil {
				cancel()
				return err
			}
			return nil
		}
		if err := setupCtx.Err(); err != nil {
			return err
		}
		return context.Canceled
	}
	return lifetimeCtx, cancel, detach
}
