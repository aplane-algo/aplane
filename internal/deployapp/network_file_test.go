// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/netlang"
)

func requireHolds(t *testing.T, file, want string, mode fs.FileMode) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil || string(data) != want {
		t.Fatalf("the file holds %.200q, %v, want %.200q", data, err, want)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != mode {
		t.Fatalf("the file's mode is %v, %v, want %v", info.Mode(), err, mode)
	}
	if entries, err := os.ReadDir(filepath.Dir(file)); err != nil || len(entries) != 1 {
		t.Fatalf("the directory holds %v, %v", entries, err)
	}
}

// Opening writes nothing. A save writes the text as it is, finished or not, and
// keeps the permissions the file has.
func TestNetworkFileSaves(t *testing.T) {
	d, path := networkFile(t, "")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	file, err := d.OpenNetwork(path)
	if err != nil || file.Text() != "" || file.Name() != filepath.Base(path) {
		t.Fatalf("OpenNetwork() of no file = %+v, %v", file, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("opening a file that is not there made it: %v", err)
	}
	unfinished := netlang.Header + "\noops\n"
	if err := file.Save(unfinished); err != nil || !file.Saved() || file.Text() != unfinished {
		t.Fatalf("Save() = %v, and the file is taken to hold %q", err, file.Text())
	}
	requireHolds(t, path, unfinished, 0o600)

	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := file.Save(meshNetwork); err != nil {
		t.Fatal(err)
	}
	requireHolds(t, path, meshNetwork, 0o640)
	if err := file.Save(strings.Repeat("#", netlang.MaxFileBytes+1)); err == nil {
		t.Error("a file too long to be read again was saved")
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := file.Save(unfinished); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Save() over a read-only file: %v", err)
	}
	requireHolds(t, path, meshNetwork, 0o440)
}

// What another program wrote meanwhile is replaced only by a second save.
func TestNetworkFileChangedMeanwhile(t *testing.T) {
	d, path := networkFile(t, meshNetwork)
	file, err := d.OpenNetwork(path)
	if err != nil {
		t.Fatal(err)
	}
	theirs := meshNetwork + "# theirs\n"
	if err := os.WriteFile(path, []byte(theirs), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := file.Save("mine\n"); !errors.Is(err, ErrFileChanged) || file.Saved() || file.Text() != theirs {
		t.Fatalf("Save() = %v, and the file is taken to hold %q", err, file.Text())
	}
	requireHolds(t, path, theirs, 0o600)
	if err := file.Save("mine\n"); err != nil {
		t.Fatal(err)
	}
	requireHolds(t, path, "mine\n", 0o600)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := file.Save("mine\n"); err != nil {
		t.Fatalf("Save() of a file that was deleted: %v", err)
	}
	requireHolds(t, path, "mine\n", 0o600)
}

// Check knows the client's names, and says all that is wrong by line.
func TestNetworkFileCheck(t *testing.T) {
	d, path := networkFile(t, meshNetwork)
	file, err := d.OpenNetwork(path)
	if err != nil {
		t.Fatal(err)
	}
	if problems := file.Check(file.Text()); len(problems) != 0 {
		t.Fatalf("Check() of a complete file = %+v", problems)
	}
	// What may be sent is checked before fees, and the lines come in order all the
	// same.
	problems := file.Check(meshNetwork + "x fee at most 1 algo\ny may send algo to cold\n")
	if len(problems) != 2 || !strings.HasPrefix(problems[0].Detail, "x ") || !strings.HasPrefix(problems[1].Detail, "y ") || problems[0].Line+1 != problems[1].Line {
		t.Fatalf("Check() = %+v", problems)
	}
	if problems := file.Check(netlang.Header + "\n"); len(problems) == 0 || problems[0].Lacks == "" {
		t.Fatalf("Check() of an empty network = %+v", problems)
	}
}

func TestOpenNetworkRefuses(t *testing.T) {
	d, path := networkFile(t, meshNetwork)
	if _, err := d.OpenNetwork(filepath.Join(filepath.Dir(path), "mesh.yaml")); !errors.Is(err, ErrNotNetworkFile) {
		t.Errorf("a file of another kind: %v", err)
	}
	link := filepath.Join(filepath.Dir(path), "link.net")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenNetwork(link); err == nil {
		t.Error("a symbolic link was opened")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("#", netlang.MaxFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenNetwork(path); err == nil {
		t.Error("a file of more than the most bytes was opened")
	}
}
