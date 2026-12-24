// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package apdeployapp holds apdeploy's workflows: the agent's credential
// directory, the nodes it shares with apshell, its enrollment at a node, a node's status,
// and a deployment's plan, apply and status. apdeploy reaches a node only over
// SSH, with the agent key it enrolled there: it is never an admin, so nothing
// here speaks IPC or the admin protocol. The command line calls these
// functions, and so do the tools an assistant is given over MCP (Toolset).
package apdeployapp

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// The credential directory's files.
const (
	identityFile  = "id_ed25519"
	publicKeyFile = "id_ed25519.pub"
	// applyLockFile is empty: what ErrApplyRunning names holds a lock on it.
	applyLockFile = "apply.lock"
)

// credentialDirMode is the credential directory's mode. A group or other
// bit (groupOtherBits) on the directory or a file in it refuses every
// command but init, since another user could then read or replace the key.
const (
	credentialDirMode os.FileMode = 0o700
	groupOtherBits    os.FileMode = 0o077
	// publicKeyMode is id_ed25519.pub's: it is for anyone to read.
	publicKeyMode os.FileMode = 0o644
)

var (
	// ErrNoCredentials means the credential directory or its identity key
	// does not exist yet: init makes them.
	ErrNoCredentials = errors.New("no agent credentials")
	// ErrUnsafeCredentials means the credential directory, or a file in it,
	// is a symlink, is not what it should be, or grants group or other
	// users access.
	ErrUnsafeCredentials = errors.New("unsafe agent credentials")
)

// InitResult is what init found or made.
type InitResult struct {
	// Fingerprint and PublicKey (an authorized_keys line) are the agent
	// identity's public half, the fingerprint an operator compares.
	Fingerprint string
	PublicKey   string
	// Created reports that init generated the identity now; otherwise it
	// was there already and init left it as it was.
	Created bool
	// Narrowed reports that the directory existed with group or other bits,
	// PreviousMode, and init narrowed it to 0700. It is set even when init
	// then fails, since the narrowing is done.
	Narrowed     bool
	PreviousMode os.FileMode
	// PublicKeyReplaced reports that id_ed25519.pub held something other
	// than the identity's public key, which init wrote over it.
	PublicKeyReplaced bool
}

// CredentialDir is the agent's credential directory in a client data
// directory, which apshell and apdeploy share.
func CredentialDir(clientData string) string { return filepath.Join(clientData, "apdeploy") }

// Init makes clientData's credential directory and the agent's Ed25519
// identity, or reports the identity already there, and writes the identity's public key
// to id_ed25519.pub. It is the one command that accepts a directory open to
// group or other users, and narrows it to 0700. It never replaces a key: one
// at the path may be enrolled at a node.
func Init(clientData string) (InitResult, error) {
	dir := CredentialDir(clientData)
	var result InitResult
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The umask can only narrow 0700, never open it to others.
		if err := os.MkdirAll(dir, credentialDirMode); err != nil {
			return result, fmt.Errorf("create the credential directory: %w", err)
		}
	case err != nil:
		return result, fmt.Errorf("read the credential directory: %w", err)
	case !info.IsDir():
		return result, fmt.Errorf("%w: %s is a symlink or not a directory", ErrUnsafeCredentials, dir)
	case info.Mode().Perm()&groupOtherBits != 0:
		if err := os.Chmod(dir, credentialDirMode); err != nil {
			return result, fmt.Errorf("narrow the credential directory to %04o: %w", credentialDirMode, err)
		}
		result.Narrowed, result.PreviousMode = true, info.Mode().Perm()
	}

	identityPath := filepath.Join(dir, identityFile)
	if err := checkPrivateFile(identityPath, false); err != nil {
		return result, err
	}
	switch _, err := sshtunnel.CreateIdentityKey(identityPath); {
	case err == nil:
		result.Created = true
	case !errors.Is(err, fs.ErrExist):
		return result, fmt.Errorf("create the agent identity: %w", err)
	}
	public, err := sshtunnel.ReadIdentityPublicKey(identityPath)
	if err != nil {
		return result, err
	}
	result.Fingerprint, result.PublicKey = public.Fingerprint, public.AuthorizedKey
	result.PublicKeyReplaced, err = writePublicKey(filepath.Join(dir, publicKeyFile), public.AuthorizedKey)
	return result, err
}

// writePublicKey writes the identity's public key beside it for the
// operator, who is told to give that file to a node's operator, so it is
// written from the key each time: one left by an earlier key, or put there
// while the directory was open to others, would name another key. apdeploy
// never reads it. It reports whether the file held something else.
func writePublicKey(path, authorizedKey string) (bool, error) {
	want := []byte(authorizedKey + "\n")
	old, _, err := fsutil.ReadRegularFileLimited(path, int64(len(want)))
	if errors.Is(err, fsutil.ErrNotRegularFile) {
		return false, fmt.Errorf("%w: %s is a symlink or not a regular file", ErrUnsafeCredentials, path)
	}
	// An unreadable or oversized file is replaced like one that differs.
	replaced := !errors.Is(err, fs.ErrNotExist) && (err != nil || !bytes.Equal(old, want))
	if err := fsutil.ReplaceFile(path, want, publicKeyMode); err != nil {
		return false, fmt.Errorf("write %s: %w", publicKeyFile, err)
	}
	// ReplaceFile keeps a narrower mode the old file had.
	if err := os.Chmod(path, publicKeyMode); err != nil {
		return false, fmt.Errorf("set the mode of %s: %w", publicKeyFile, err)
	}
	return replaced, nil
}

// Agent is the agent's identity, in its credential directory dir, and the
// nodes it reaches, which are clientData's endpoints.
type Agent struct {
	dir, clientData string
}

// Open opens clientData's credential directory for every command but init. It
// refuses one that is missing, a symlink, or open to group or other users, and
// a symlinked or open file in it.
func Open(clientData string) (*Agent, error) {
	// Absolute, so that an error that names the directory is recognized.
	clientData, err := filepath.Abs(clientData)
	if err != nil {
		return nil, err
	}
	dir := CredentialDir(clientData)
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %s does not exist; run apdeploy init", ErrNoCredentials, dir)
	case err != nil:
		return nil, fmt.Errorf("read the credential directory: %w", err)
	case !info.IsDir():
		return nil, fmt.Errorf("%w: %s is a symlink or not a directory", ErrUnsafeCredentials, dir)
	case info.Mode().Perm()&groupOtherBits != 0:
		return nil, fmt.Errorf("%w: %s has mode %04o, open to group or other users; apdeploy init narrows it to %04o",
			ErrUnsafeCredentials, dir, info.Mode().Perm(), credentialDirMode)
	}
	if err := checkPrivateFile(filepath.Join(dir, identityFile), true); err != nil {
		return nil, err
	}
	if err := checkPrivateFile(filepath.Join(dir, applyLockFile), false); err != nil {
		return nil, err
	}
	return &Agent{dir: dir, clientData: clientData}, nil
}

// checkPrivateFile refuses a file in the credential directory that is a
// symlink, not a regular file, or open to group or other users. A missing
// file is refused only when required.
func checkPrivateFile(path string, required bool) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if required {
			return fmt.Errorf("%w: %s does not exist; run apdeploy init", ErrNoCredentials, path)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read %s: %w", path, err)
	case !info.Mode().IsRegular():
		return fmt.Errorf("%w: %s is a symlink or not a regular file", ErrUnsafeCredentials, path)
	case info.Mode().Perm()&groupOtherBits != 0:
		return fmt.Errorf("%w: %s has mode %04o, open to group or other users; it must be 0600",
			ErrUnsafeCredentials, path, info.Mode().Perm())
	}
	return nil
}

func (a *Agent) path(name string) string {
	return filepath.Join(a.dir, name)
}

// tunnel is an SSH client for node under the agent's identity alone: it
// never creates a key, never offers the SSH agent's keys, and accepts only
// a host key pinned in the endpoint's known_hosts unless the caller sets an
// approval handler.
func (a *Agent) tunnel(node Node) *sshtunnel.Client {
	client := sshtunnel.NewClient(node.ssh.Host, node.ssh.Port, a.path(identityFile), node.ssh.KnownHostsPath)
	client.RequireIdentityFile()
	return client
}
