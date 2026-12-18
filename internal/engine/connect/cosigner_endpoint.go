// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package connect

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// SSH trust errors are re-exported at the engine transport boundary so
// cosigned orchestration can classify tunnel failures without depending on the
// SSH implementation package directly.
var (
	ErrSSHHostKeyMismatch = sshtunnel.ErrHostKeyMismatch
	ErrSSHUnknownHostKey  = sshtunnel.ErrUnknownHostKey
	ErrSSHKnownHostsFile  = sshtunnel.ErrKnownHostsFile
	ErrSSHKeyNotEnrolled  = sshtunnel.ErrKeyNotEnrolled
)

// HostKeyApproval is the interactive trust callback accepted by explicit SSH
// setup operations. The alias keeps higher client layers on the connect
// boundary rather than the SSH implementation package.
type HostKeyApproval = sshtunnel.HostKeyApprovalHandler

// IdentityCreatedHandler is told when connecting generates a new SSH identity key.
// The alias keeps higher client layers on the connect boundary, as above.
type IdentityCreatedHandler = func(sshtunnel.IdentityCreated)

// CosignerSSHConfig describes a one-shot SSH connection used for cosigner
// component signing. It does not mutate the primary signer connection.
type CosignerSSHConfig struct {
	Host            string
	SSHPort         int
	IdentityFile    string
	KnownHostsPath  string
	HostKeyApproval sshtunnel.HostKeyApprovalHandler
	IdentityCreated IdentityCreatedHandler
}

const cosignerSSHHTTPAuthority = "cosigner.aplane.invalid:80"

// ConnectCosignerWithSSH opens an authenticated SSH connection to a remote
// cosigner and returns an HTTP client that opens direct SSH channels to its REST
// API, plus a cleanup callback.
func ConnectCosignerWithSSH(ctx context.Context, cfg CosignerSSHConfig) (*signerclient.Client, func(), error) {
	// The caller's context bounds connection setup, but a successful SSH link is
	// owned by the returned cleanup callback. Discovery callers intentionally
	// cancel their short per-endpoint probe context after /keys; binding the
	// retained connection to that context would make the subsequent component call
	// fail on an already-canceled connection.
	sshCtx, cancelSSH, detachSetup := sshtunnel.NewConnectionLifetime(ctx)
	sshConnection := sshtunnel.NewClient(cfg.Host, cfg.SSHPort, cfg.IdentityFile, cfg.KnownHostsPath)
	sshConnection.SetHostKeyApprovalHandler(cfg.HostKeyApproval)
	sshConnection.SetIdentityCreatedCallback(cfg.IdentityCreated)
	if err := sshConnection.ConnectWithKey(sshCtx); err != nil {
		_ = detachSetup()
		cancelSSH()
		return nil, nil, fmt.Errorf("SSH auth failed: %w", err)
	}
	if err := detachSetup(); err != nil {
		cancelSSH()
		_ = sshConnection.Close()
		return nil, nil, fmt.Errorf("SSH setup canceled: %w", err)
	}

	transport := sshtunnel.NewHTTPTransport(sshConnection, cosignerSSHHTTPAuthority)
	client := signerclient.NewSignerClient("http://" + cosignerSSHHTTPAuthority)
	client.Client = &http.Client{Transport: transport}
	var closeOnce sync.Once
	return client, func() {
		closeOnce.Do(func() {
			transport.CloseIdleConnections()
			_ = sshConnection.Close()
			cancelSSH()
		})
	}, nil
}
