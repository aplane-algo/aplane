// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/fsutil"
)

// pins returns the entries of the known_hosts file at path that pin a host key
// for node.
func pins(path string, node Node) ([]knownhosts.KnownKey, error) {
	check, err := knownhosts.New(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", knownHostsFile, err)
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
		return nil, fmt.Errorf("read %s's pins in %s: %v", node.Name, knownHostsFile, err)
	}
	return mismatch.Want, nil
}

// pinnedFingerprints are the host keys pinned for node, as ssh-keygen and
// apadmin show them.
func (a *Agent) pinnedFingerprints(node Node) ([]string, error) {
	pinned, err := pins(a.path(knownHostsFile), node)
	return fingerprints(pinned), err
}

func fingerprints(pinned []knownhosts.KnownKey) []string {
	prints := make([]string, len(pinned))
	for i, pin := range pinned {
		prints[i] = ssh.FingerprintSHA256(pin.Key)
	}
	return prints
}

// unpin removes the known_hosts entries that pin a host key for node, whose
// fingerprints it returns, and leaves every other line as it is. apdeploy
// writes an entry for each host and port, so one that pins this node's with
// others was written by hand: it is refused, for a person to edit.
func (a *Agent) unpin(node Node) ([]string, error) {
	data, err := os.ReadFile(a.path(knownHostsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", knownHostsFile, err)
	}
	// The package reads files alone, so it is given what was read here: the
	// lines it names are then those of data, whoever edits the file meanwhile.
	snapshot, err := os.CreateTemp(a.dir, knownHostsFile+".*")
	if err != nil {
		return nil, fmt.Errorf("copy %s: %w", knownHostsFile, err)
	}
	defer func() { _ = os.Remove(snapshot.Name()) }()
	_, err = snapshot.Write(data)
	if err = errors.Join(err, snapshot.Close()); err != nil {
		return nil, fmt.Errorf("copy %s: %w", knownHostsFile, err)
	}
	pinned, err := pins(snapshot.Name(), node)
	if err != nil {
		return nil, errors.New(strings.ReplaceAll(err.Error(), snapshot.Name(), a.path(knownHostsFile)))
	}
	if len(pinned) == 0 {
		return nil, nil
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	var drop []int
	for _, pin := range pinned {
		if !pinsOnly(string(lines[pin.Line-1]), node) {
			return nil, fmt.Errorf("line %d of %s, which apdeploy did not write, pins %s's host key with others: edit that line by hand first",
				pin.Line, a.path(knownHostsFile), node.Name)
		}
		drop = append(drop, pin.Line-1)
	}
	var kept []byte
	for i, line := range lines {
		if !slices.Contains(drop, i) {
			kept = append(kept, line...)
		}
	}
	if err := fsutil.WriteFileDurable(a.path(knownHostsFile), kept); err != nil {
		return nil, fmt.Errorf("write %s: %w", knownHostsFile, err)
	}
	return fingerprints(pinned), nil
}

// pinsOnly reports whether a known_hosts line is an entry for node's host
// and port alone: named as apdeploy names them, or hashed, which holds one.
func pinsOnly(line string, node Node) bool {
	fields := strings.Fields(line)
	return len(fields) > 0 && (fields[0] == knownhosts.Normalize(node.address()) || strings.HasPrefix(fields[0], "|"))
}

// address is the host and port node's SSH server is dialed and pinned at.
func (n Node) address() string { return net.JoinHostPort(n.host, strconv.Itoa(n.port)) }
