// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// maxSearchedDirectories bounds the search for a data directory in a
// workspace when it is opened. What lies beyond is still refused when a path
// leads there (refuseDataDirectory).
const maxSearchedDirectories = 4096

// storeDirectory is where a signer's data directory has its store.
var storeDirectory = filepath.ToSlash(storepaths.NewPaths("").ProductDir())

// dataDirectoryFiles are what a signer's and a client's data directory is
// known by beside that: the node's role, the client's endpoints, and the
// configuration of either. The name alone is not enough, since other programs have a
// config.yaml too: the file must be what its owner reads.
var dataDirectoryFiles = map[string]func(data []byte) error{
	filepath.Base(storepaths.NewPaths("").NodeRolePath()): func(data []byte) error {
		_, err := noderole.ParseDocument(data)
		return err
	},
	config.ClientEndpointsFile: func(data []byte) error {
		return config.UnmarshalKnownFields(data, &config.ClientEndpointRegistry{})
	},
	filepath.Base(config.GetConfigPath(".")): func(data []byte) error {
		signerErr := config.UnmarshalKnownFields(data, &serverconfig.ServerConfig{})
		clientErr := config.UnmarshalKnownFields(data, &config.Config{})
		if signerErr != nil && clientErr != nil {
			return errors.Join(signerErr, clientErr)
		}
		return nil
	},
}

// dataDirectoryFile is the file, or the store, that shows dir, in fsys, to be
// a signer's or a client's data directory, or "" when it is neither.
func dataDirectoryFile(fsys fs.FS, dir string) string {
	if info, err := fs.Stat(fsys, path.Join(dir, storeDirectory)); err == nil && info.IsDir() {
		return storeDirectory
	}
	for name, decode := range dataDirectoryFiles {
		file := path.Join(dir, name)
		info, err := fs.Stat(fsys, file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxDraftBytes {
			continue
		}
		if data, err := fs.ReadFile(fsys, file); err == nil && decode(data) == nil {
			return name
		}
	}
	return ""
}

// refuseDataDirectory refuses dir, in the workspace, to an assistant when it
// is a data directory: there, a file it wrote could be a node's configuration,
// and take the operator's review away.
func (w *workspace) refuseDataDirectory(dir string) error {
	if !w.drafts {
		return nil
	}
	if file := dataDirectoryFile(w.root.FS(), filepath.ToSlash(dir)); file != "" {
		return fmt.Errorf("%w: %s is a signer's or a client's data directory: it holds its %s", ErrWorkspace, filepath.ToSlash(dir), file)
	}
	return nil
}

// makesStore reports whether a file written at rel would make a directory that
// shows the workspace, one in it or one it is in to be a signer's data
// directory: every later call would then be refused. The other marks of one
// are files, which no draft can be. Names that differ in case alone are one
// directory on some file systems.
func (w *workspace) makesStore(rel string) bool {
	for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
		made := strings.ToLower(filepath.ToSlash(w.root.Name()) + "/" + dir)
		if strings.HasSuffix(made, "/"+strings.ToLower(storeDirectory)) {
			return true
		}
	}
	return false
}

// refuseNearDataDirectory refuses a workspace that is a data directory, lies in
// one or holds one.
func (w *workspace) refuseNearDataDirectory() error {
	dir := w.root.Name()
	for at := dir; ; at = filepath.Dir(at) {
		if file := dataDirectoryFile(os.DirFS(at), "."); file != "" {
			return fmt.Errorf("%w: %s is a signer's or a client's data directory, which holds its %s, or is inside one, %s: use a directory of its own", ErrWorkspace, dir, file, at)
		}
		if at == filepath.Dir(at) {
			break
		}
	}
	searched := 0
	for found := range w.directories(func(string) bool { return true }) {
		if file := dataDirectoryFile(w.root.FS(), found); file != "" {
			return fmt.Errorf("%w: %s holds a signer's or a client's data directory, %s, which holds its %s: use a directory of its own", ErrWorkspace, dir, found, file)
		}
		if searched++; searched == maxSearchedDirectories {
			break
		}
	}
	return nil
}

// directories gives the workspace's own directory and the directories below
// it, the shallowest first, each with what is in it, if enter takes its path;
// what is below one that it does not take is left out too. It follows no
// symlink, and a directory that cannot be read is given as empty.
func (w *workspace) directories(enter func(dir string) bool) iter.Seq2[string, []fs.DirEntry] {
	return func(yield func(string, []fs.DirEntry) bool) {
		for queue := []string{"."}; len(queue) > 0; queue = queue[1:] {
			dir := queue[0]
			if !enter(dir) {
				continue
			}
			entries, _ := fs.ReadDir(w.root.FS(), dir)
			if !yield(dir, entries) {
				return
			}
			for _, entry := range entries {
				if entry.IsDir() {
					queue = append(queue, path.Join(dir, entry.Name()))
				}
			}
		}
	}
}
