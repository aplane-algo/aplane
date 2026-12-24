// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// NodeStatusCode is how reading a node ended.
type NodeStatusCode string

const (
	// NodeOK: the node was read.
	NodeOK NodeStatusCode = "ok"
	// NodeNotEnrolled: the node refused this client's key, or there is no key
	// yet. An enrollment may be pending, rejected or revoked; the node does not
	// say which.
	NodeNotEnrolled NodeStatusCode = "not_enrolled"
	// NodeDeployNotAllowed: the node enrolls this client's key, and its
	// operator has not turned "may deploy" on for it.
	NodeDeployNotAllowed NodeStatusCode = "deploy_not_allowed"
	// NodeHostKeyUnknown: known_hosts pins no host key for the node.
	NodeHostKeyUnknown NodeStatusCode = "host_key_unknown"
	// NodeHostKeyMismatch: the node's host key is not the one pinned, which
	// may be an interception.
	NodeHostKeyMismatch NodeStatusCode = "host_key_mismatch"
	// NodeUnavailable: the node could not be reached or did not answer.
	NodeUnavailable NodeStatusCode = "unavailable"
	// NodeUnsettled: the node's keys kept changing while it was read.
	NodeUnsettled NodeStatusCode = "unsettled"
	// NodeLocked: the node is locked, or in recovery.
	NodeLocked NodeStatusCode = "locked"
)

func nodeErrorCode(err error) NodeStatusCode {
	var status *signerclient.HTTPStatusError
	switch {
	case errors.Is(err, sshtunnel.ErrKeyNotEnrolled), errors.Is(err, sshtunnel.ErrNoIdentityKey):
		return NodeNotEnrolled
	case errors.Is(err, sshtunnel.ErrHostKeyMismatch):
		return NodeHostKeyMismatch
	case errors.Is(err, sshtunnel.ErrUnknownHostKey):
		return NodeHostKeyUnknown
	case errors.As(err, &status) && status.Code == signerapi.ErrCodeDeployNotAllowed:
		return NodeDeployNotAllowed
	}
	return NodeUnavailable
}

// allowDeployAdvice says how the operator of the node called name lets the
// client key fingerprint deploy there.
func allowDeployAdvice(name, fingerprint string) string {
	return fmt.Sprintf("%s's operator turns on \"may deploy\" for this client's key %s in apadmin (or: apadmin clients deploy on %s)", name, fingerprint, fingerprint)
}

// connectError is err, which ended connecting to node, with what to type in
// apshell about it.
func connectError(node Node, err error) error {
	enroll := node.enrollCommand()
	switch {
	case errors.Is(err, sshtunnel.ErrNoIdentityKey):
		return fmt.Errorf("this client has no key enrolled there: run %q, and have the node's operator approve it: %w", enroll, err)
	case errors.Is(err, sshtunnel.ErrKeyNotEnrolled):
		return fmt.Errorf("this client's key is not enrolled there: run %q, and have the node's operator approve it: %w", enroll, err)
	case errors.Is(err, sshtunnel.ErrUnknownHostKey):
		first := fmt.Sprintf("%q", enroll)
		if node.role != config.ClientEndpointRoleCosigner {
			first = fmt.Sprintf("%q or %q", connectCommand(node.Name, node.role), enroll)
		}
		return fmt.Errorf("no host key is pinned for %s: run %s first, which shows the key to compare with the node's operator: %w", node.URL, first, err)
	case errors.Is(err, sshtunnel.ErrHostKeyMismatch):
		return fmt.Errorf("the host key of %s is not the one pinned: check the new key with the node's operator, and only then remove the old one from %s and run %q: %w",
			node.URL, node.ssh.KnownHostsPath, enroll, err)
	}
	return err
}

// nodeAPIAuthority is the host a node client's requests name. They never
// leave the process: the transport carries each connection over an SSH
// channel to the node's API and dials nothing else.
const nodeAPIAuthority = "node.aplane.invalid:80"

// connect opens an SSH connection to node under its endpoint's own settings,
// and returns a client for its API over it, and the function that closes both.
// It creates no key and pins no host key: enrolling and connecting do.
func connect(ctx context.Context, node Node) (*signerclient.Client, func(), error) {
	// The tunnel makes a missing identity file, which no node can enroll yet.
	if _, err := sshtunnel.ReadIdentityPublicKey(node.ssh.IdentityFile); err != nil {
		return nil, nil, err
	}
	tunnel := sshtunnel.NewClient(node.ssh.Host, node.ssh.Port, node.ssh.IdentityFile, node.ssh.KnownHostsPath)
	if err := tunnel.ConnectWithKey(ctx); err != nil {
		return nil, nil, err
	}
	transport := sshtunnel.NewHTTPTransport(tunnel, nodeAPIAuthority)
	client := signerclient.NewSignerClient("http://" + nodeAPIAuthority)
	client.Client = &http.Client{Transport: boundedAnswers{transport}}
	return client, func() {
		transport.CloseIdleConnections()
		_ = tunnel.Close()
	}, nil
}

// The most of one answer that is read from a node. A refusal's text is shown
// to people, so it is cut much shorter.
const (
	maxNodeAnswer  = 8 << 20
	maxNodeRefusal = 32 << 10
)

// boundedAnswers reads no more of a node's answer than the bounds: what is
// over them is not read, so a longer answer does not decode.
type boundedAnswers struct {
	next http.RoundTripper
}

func (b boundedAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := b.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	limit := int64(maxNodeAnswer)
	if resp.StatusCode >= http.StatusBadRequest {
		limit = maxNodeRefusal
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}
	return resp, nil
}
