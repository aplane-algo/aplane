// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/netlang"
)

// ErrFileChanged refuses, once, to replace what another program wrote to a
// network file since it was read.
var ErrFileChanged = errors.New("another program changed the file since: saving again replaces that")

// NetworkFile is a network file that a person edits as text.
type NetworkFile struct {
	path  string
	names *clientNames
	// text is what the file held when it was last read or written.
	text  string
	saved bool
}

// OpenNetwork opens the network file at path, which the first save makes if
// there is none.
func (d *Deployer) OpenNetwork(path string) (*NetworkFile, error) {
	text, _, err := readNetworkFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	names, err := d.clientNames()
	if err != nil {
		return nil, err
	}
	return &NetworkFile{path: path, names: names, text: string(text)}, nil
}

// Name is the file's name, without its directory.
func (f *NetworkFile) Name() string { return filepath.Base(f.path) }

// Text is what the file holds, as far as is known, or empty if there is none.
func (f *NetworkFile) Text() string { return f.text }

// Saved reports whether Save has written the file.
func (f *NetworkFile) Saved() bool { return f.saved }

// Check returns all that is wrong with text as a network file, and all it lacks.
func (f *NetworkFile) Check(text string) netlang.Problems {
	_, problems := netlang.Check([]byte(text), f.names)
	return problems
}

// Save replaces the file whole, keeping its permissions. The text may be
// unfinished or wrong. A read-only file is left alone.
func (f *NetworkFile) Save(text string) error {
	if len(text) > netlang.MaxFileBytes {
		return fmt.Errorf("it is %d bytes, more than the %d a network file may have", len(text), netlang.MaxFileBytes)
	}
	data, mode, err := readNetworkFile(f.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		mode = 0o600
	case err != nil:
		return err
	case mode&0o200 == 0:
		return fmt.Errorf("write %s: %w: it is read-only", f.path, fs.ErrPermission)
	case string(data) != f.text:
		f.text = string(data)
		return ErrFileChanged
	}
	if err := fsutil.ReplaceFile(f.path, []byte(text), mode); err != nil {
		return err
	}
	f.text, f.saved = text, true
	return nil
}
