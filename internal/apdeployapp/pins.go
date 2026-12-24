// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"net"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// pinnedFingerprints are the host keys pinned for node in its endpoint's
// known_hosts file, as ssh-keygen and apadmin show them.
func pinnedFingerprints(node Node) ([]string, error) {
	check, err := knownhosts.New(node.ssh.KnownHostsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s's known_hosts: %w", node.Name, err)
	}
	// The package tells the keys it wants for a host when it is shown
	// another: here the zero key, which no host has.
	zero, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		return nil, err
	}
	err = check(node.address(), &net.TCPAddr{}, zero)
	var mismatch *knownhosts.KeyError
	if !errors.As(err, &mismatch) {
		return nil, fmt.Errorf("read %s's pins in known_hosts: %v", node.Name, err)
	}
	prints := make([]string, len(mismatch.Want))
	for i, pin := range mismatch.Want {
		prints[i] = ssh.FingerprintSHA256(pin.Key)
	}
	return prints, nil
}

// pinHostKey connects to node, which has no pinned host key, once: approve is
// shown the key it presents, and an approved one is pinned for apshell too. It
// returns the key's fingerprint. The agent's key need not be enrolled yet: the
// host key is checked before the node refuses it.
func (a *Agent) pinHostKey(ctx context.Context, node Node, approve sshtunnel.HostKeyApprovalHandler) (string, error) {
	tunnel := a.tunnel(node)
	tunnel.SetHostKeyApprovalHandler(approve)
	switch err := tunnel.ConnectWithKey(ctx); {
	case err == nil:
		_ = tunnel.Close()
	case !errors.Is(err, sshtunnel.ErrKeyNotEnrolled):
		return "", err
	}
	return tunnel.HostKeyFingerprint(), nil
}
