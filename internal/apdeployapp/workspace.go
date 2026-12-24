// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
// the credential directory or, for an assistant, with a data directory.
var ErrWorkspace = errors.New("workspace refused")

// errReadsTooLarge is why a run that asks for more than it may read is refused.
var errReadsTooLarge = errors.New("too much to read at once")

// workspace is the directory a deployment's files are read from, and its
// resolved manifest written to. Every read goes through it: a path is relative
// and stays inside it, no component is followed through a symlink, and only a
// regular file is read, each once a run, within the run's bounds.
type workspace struct {
	root *os.Root
	// drafts is set for an assistant's tools, whose caller may be following
	// somebody else's text: every path is then a draftPath, in no APlane data
	// directory, and its file has no other name.
	drafts bool
	read   map[string][]byte
	bytes  int
}

// forTool is the workspace for one call of an assistant's tool, with nothing
// read yet.
func (w *workspace) forTool() *workspace {
	return &workspace{root: w.root, drafts: true, read: map[string][]byte{}}
}

// readAgain is the workspace with nothing read yet.
func (w *workspace) readAgain() *workspace {
	return &workspace{root: w.root, drafts: w.drafts, read: map[string][]byte{}}
}

// openWorkspace opens dir as a workspace for an agent whose credentials are in
// credentialDir. Neither may be inside the other: the agent's key is never a
// workspace file, and a workspace file never lands beside it.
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
		return nil, fmt.Errorf("read the directory a workspace is kept apart from: %w", err)
	}
	if within(dir, credentialInfo) {
		return nil, fmt.Errorf("%w: %s is inside %s, or is it, which holds apdeploy's own files", ErrWorkspace, dir, credentialDir)
	}
	if within(credentialDir, dirInfo) {
		return nil, fmt.Errorf("%w: %s, which holds apdeploy's own files, is inside the workspace %s", ErrWorkspace, credentialDir, dir)
	}
	return openDirectory(dir)
}

// openDirectory opens dir as a workspace, with no credential directory to
// keep apart from it: for a person's offline command, which reads no other.
func openDirectory(dir string) (*workspace, error) {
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

// digests lists the files read so far and their SHA-256, by path.
func (w *workspace) digests() []FileDigest {
	digests := make([]FileDigest, 0, len(w.read))
	for path, data := range w.read {
		digests = append(digests, FileDigest{Path: path, SHA256: sha256Hex(data)})
	}
	slices.SortFunc(digests, func(x, y FileDigest) int { return strings.Compare(x.Path, y.Path) })
	return digests
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// createFile writes a new file name in the workspace's own directory, whole
// or not at all: it is written under another name and then linked to its own,
// which fails with fs.ErrExist when anything has that name already. Nothing is
// ever replaced. The first name does not hold the second, which may be as long
// as a name can be.
func (w *workspace) createFile(name string, data []byte) error {
	temp, err := w.writeTemp(".", data)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	defer func() { _ = w.root.Remove(temp) }()
	if err := w.root.Link(temp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("write %s: %w, and apdeploy replaces no file", name, fs.ErrExist)
		}
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := w.syncDir("."); err != nil {
		return fmt.Errorf("%s is written, but syncing its directory failed, so a crash could lose it: %w", name, err)
	}
	return nil
}

// writeTemp writes data, synced, to a new file of its own name in dir, and
// returns its path.
func (w *workspace) writeTemp(dir string, data []byte) (string, error) {
	temp := filepath.Join(dir, ".apdeploy-"+rand.Text())
	file, err := w.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		_ = w.root.Remove(temp)
		return "", err
	}
	return temp, nil
}

func (w *workspace) syncDir(name string) error {
	dir, err := w.root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// readFile reads the workspace file at rel, a slash-separated relative
// path, at most limit bytes. A file read before in this run is returned as
// read then, so every use in a run sees one snapshot.
func (w *workspace) readFile(rel string, limit int) ([]byte, error) {
	if data, ok := w.read[rel]; ok {
		return data, nil
	}
	check := workspacePath
	if w.drafts {
		check = draftPath
	}
	name, err := check(rel)
	if err != nil {
		return nil, err
	}
	if len(w.read) >= maxWorkspaceFiles {
		return nil, fmt.Errorf("%w: %w: a run reads at most %d files", ErrWorkspace, errReadsTooLarge, maxWorkspaceFiles)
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
		return nil, fmt.Errorf("%w: %w: a run reads at most %d bytes", ErrWorkspace, errReadsTooLarge, maxWorkspaceBytes)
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
// inside the workspace. An error wraps fs.ErrNotExist when a component is not
// there.
func (w *workspace) lstatComponents(rel, name string) (os.FileInfo, error) {
	if err := w.refuseDataDirectory("."); err != nil {
		return nil, err
	}
	components := strings.Split(name, string(filepath.Separator))
	last := len(components) - 1
	for i := range components[:last] {
		prefix := filepath.Join(components[:i+1]...)
		info, err := w.root.Lstat(prefix)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrWorkspace, rel, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: %s: %s is a symlink or not a directory", ErrWorkspace, rel, filepath.ToSlash(prefix))
		}
		if err := w.refuseDataDirectory(prefix); err != nil {
			return nil, err
		}
	}
	info, err := w.root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrWorkspace, rel, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is a symlink or not a regular file", ErrWorkspace, rel)
	}
	if w.drafts && linked(info) {
		return nil, fmt.Errorf("%w: %s has another name elsewhere, as a hard link", ErrWorkspace, rel)
	}
	return info, nil
}

// linked reports that the file info describes has more names than one, so
// that it may be a file from outside the workspace.
func linked(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return !ok || stat.Nlink > 1
}
