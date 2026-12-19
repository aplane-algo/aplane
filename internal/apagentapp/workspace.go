// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The bounds of one run's reads from a workspace.
const (
	maxWorkspaceFiles = 64
	maxWorkspaceBytes = 8 << 20
)

// ErrWorkspace refuses a workspace, or a path in one: a path that is not
// relative and inside it, a component that is a symlink or not a directory,
// a file that is not regular or is too large, or a workspace nested with
// the credential directory.
var ErrWorkspace = errors.New("workspace refused")

// workspace is the directory a deployment's files are read from. Every read
// goes through it: a path is relative and stays inside it, no component is
// followed through a symlink, and only a regular file is read, each once a
// run, within the run's bounds.
type workspace struct {
	root  *os.Root
	read  map[string][]byte
	bytes int
}

// openWorkspace opens dir as a workspace for an agent whose credential
// directory is credentialDir. Neither may be inside the other: the agent's
// key and host pins are never a workspace file, and a workspace file never
// lands among them.
func openWorkspace(dir, credentialDir string) (*workspace, error) {
	// Absolute, so that both have every ancestor within walks.
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if credentialDir, err = filepath.Abs(credentialDir); err != nil {
		return nil, err
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWorkspace, err)
	}
	credentialInfo, err := os.Stat(credentialDir)
	if err != nil {
		return nil, fmt.Errorf("read the credential directory: %w", err)
	}
	if within(dir, credentialInfo) {
		return nil, fmt.Errorf("%w: %s is inside the credential directory %s, or is it", ErrWorkspace, dir, credentialDir)
	}
	if within(credentialDir, dirInfo) {
		return nil, fmt.Errorf("%w: the credential directory %s is inside the workspace %s", ErrWorkspace, credentialDir, dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWorkspace, err)
	}
	return &workspace{root: root, read: map[string][]byte{}}, nil
}

// within reports whether path, or one of its ancestors, is the directory
// info describes. Directories are compared as files, so a second name for
// one, a bind mount or a symlinked ancestor, is still found.
func within(path string, info os.FileInfo) bool {
	for {
		if candidate, err := os.Stat(path); err == nil && os.SameFile(candidate, info) {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

func (w *workspace) close() { _ = w.root.Close() }

// readFile reads the workspace file at rel, a slash-separated relative
// path, at most limit bytes. A file read before in this run is returned as
// read then, so every use in a run sees one snapshot.
func (w *workspace) readFile(rel string, limit int) ([]byte, error) {
	if data, ok := w.read[rel]; ok {
		return data, nil
	}
	name, err := workspacePath(rel)
	if err != nil {
		return nil, err
	}
	if len(w.read) >= maxWorkspaceFiles {
		return nil, fmt.Errorf("%w: a run reads at most %d files", ErrWorkspace, maxWorkspaceFiles)
	}
	info, err := w.lstatComponents(rel, name)
	if err != nil {
		return nil, err
	}
	file, err := w.openChecked(rel, name, info)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrWorkspace, rel, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%w: %s is more than %d bytes", ErrWorkspace, rel, limit)
	}
	if w.bytes+len(data) > maxWorkspaceBytes {
		return nil, fmt.Errorf("%w: a run reads at most %d bytes", ErrWorkspace, maxWorkspaceBytes)
	}
	w.bytes += len(data)
	w.read[rel] = data
	return data, nil
}

// openChecked opens name, which must still be the file checked describes: a
// swap after the check is refused. The open does not block, or a FIFO
// swapped in would hold the run until something wrote to it.
func (w *workspace) openChecked(rel, name string, checked os.FileInfo) (*os.File, error) {
	file, err := w.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrWorkspace, rel, err)
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(opened, checked) {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %s changed while it was opened", ErrWorkspace, rel)
	}
	return file, nil
}

// workspacePath checks a workspace path and returns it in the platform's
// form: slash-separated, with no "..", "." or empty component, so it is
// relative, stays inside, and is the file's one name. os.Root refuses what
// is left that the platform gives another meaning.
func workspacePath(rel string) (string, error) {
	if strings.Contains(rel, `\`) {
		return "", fmt.Errorf("%w: %q is not a slash-separated path", ErrWorkspace, rel)
	}
	for _, component := range strings.Split(rel, "/") {
		if component == "" || component == "." || component == ".." {
			return "", fmt.Errorf("%w: %q is not a relative path inside the workspace", ErrWorkspace, rel)
		}
	}
	return filepath.FromSlash(rel), nil
}

// lstatComponents checks each component of name without following a
// symlink: every directory a plain directory, and the file itself a regular
// file, which it returns. os.Root alone would follow a symlink that stays
// inside the workspace.
func (w *workspace) lstatComponents(rel, name string) (os.FileInfo, error) {
	components := strings.Split(name, string(filepath.Separator))
	last := len(components) - 1
	for i := range components[:last] {
		prefix := filepath.Join(components[:i+1]...)
		info, err := w.root.Lstat(prefix)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrWorkspace, rel, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: %s: %s is a symlink or not a directory", ErrWorkspace, rel, filepath.ToSlash(prefix))
		}
	}
	info, err := w.root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrWorkspace, rel, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is a symlink or not a regular file", ErrWorkspace, rel)
	}
	return info, nil
}
