// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package apdeployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func drafts(files ...string) []DraftFile {
	var out []DraftFile
	for i := 0; i < len(files); i += 2 {
		out = append(out, DraftFile{Path: files[i], Content: &files[i+1]})
	}
	return out
}

// A file of each kind that write_files takes, with what makes it one and
// little else: each is a draft that a check would still refuse.
const (
	draftDeployment = "schema: aplane.deployment.v1\n"
	draftBoundary   = "schema: aplane.boundary.v1\n"
	draftPolicy     = `{"format": "aplane.policy.v1"}`
)

// newToolWorkspace is newWorkspace as the tools of an assistant have it.
func newToolWorkspace(t *testing.T) (*workspace, string) {
	t.Helper()
	ws, dir := newWorkspace(t)
	return ws.forTool(), dir
}

// tree lists everything below dir, with the content of its regular files.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if entry.Type().IsRegular() {
			rel += "=" + string(readFile(t, path))
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A bundle is written whole: new files and directories for the owner alone,
// and drafts replaced.
func TestWriteFilesWritesABundle(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	writeFile(t, filepath.Join(dir, "deployment.yaml"), "# old\n"+draftDeployment)
	result, err := ws.writeFiles(drafts("policies/a/b.json", draftPolicy, "deployment.yaml", draftDeployment, "guard.yml", draftBoundary))
	if err != nil || len(result.Written) != 3 || result.Written[0].Replaced || !result.Written[1].Replaced || result.Written[1].SHA256 != sha256Hex([]byte(draftDeployment)) {
		t.Fatalf("writeFiles = %+v, %v", result, err)
	}
	if got, want := tree(t, dir), []string{"deployment.yaml=" + draftDeployment, "guard.yml=" + draftBoundary, "policies", "policies/a", "policies/a/b.json=" + draftPolicy}; !slices.Equal(got, want) {
		t.Fatalf("the workspace holds %q, want %q", got, want)
	}
	requireMode(t, filepath.Join(dir, "policies"), 0o700)
	requireMode(t, filepath.Join(dir, "deployment.yaml"), 0o600)
}

// A path the file tools do not take, for either of them.
func TestFileToolsRefuseAPath(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	writeFile(t, filepath.Join(dir, "a.json"), draftPolicy)
	for _, path := range []string{
		"", ".", "..", "/etc/passwd.json", "../a.json", "a/../../a.json", "a/../a.json", "./a.json", "a//b.json", "a.json/", `..\a.json`, `a\b.json`,
		".hidden.json", ".claude/settings.json", "a/.git/b.json", "-rf.json", "a b.json", "a\nb.json", "a\x00.json", "ä.json", "a\u202e.json", "~/a.json", "C:a.json",
		"CLAUDE.md", "run.sh", "Makefile", "a", "json", "a.json.sh", "a.jsonx", "id_ed25519", "nodes.toml",
		strings.Repeat("a/", 130) + "a.json",
	} {
		_, err := ws.writeFiles(drafts("good.json", draftPolicy, path, draftPolicy))
		requireWorkspaceRefusal(t, err)
		_, err = ws.readFiles([]string{"a.json", path})
		requireWorkspaceRefusal(t, err)
	}
	if got := tree(t, dir); !slices.Equal(got, []string{"a.json=" + draftPolicy}) {
		t.Fatalf("the workspace holds %q", got)
	}
}

// Nothing is read or written through a symlink at any component, or at a
// name that holds no regular file.
func TestFileToolsFollowNoLink(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	outside := filepath.Join(filepath.Dir(dir), "outside")
	writeFile(t, filepath.Join(outside, "x.json"), "theirs")
	writeFile(t, filepath.Join(dir, "in", "x.json"), "mine")
	for link, target := range map[string]string{
		"out": outside, "inner": "in", "file.json": filepath.Join(outside, "x.json"), "near.json": "in/x.json",
		"dangling.json": filepath.Join(outside, "new.json"), "in/up": "..",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := tree(t, dir)
	for _, path := range []string{"out/x.json", "out/new.json", "inner/x.json", "inner/new.json", "in/up/in/x.json", "file.json", "near.json", "dangling.json", "fifo.json", "dir.json", "in/x.json/y.json"} {
		_, err := ws.writeFiles(drafts("first.json", draftPolicy, path, draftPolicy))
		requireWorkspaceRefusal(t, err)
		_, err = ws.readFiles([]string{path})
		requireWorkspaceRefusal(t, err)
	}
	if after := tree(t, dir); !slices.Equal(after, before) {
		t.Fatalf("the workspace holds %q, then %q", before, after)
	}
	if got := tree(t, outside); !slices.Equal(got, []string{"x.json=theirs"}) {
		t.Fatalf("outside holds %q", got)
	}

	// The listing follows none either, and names what can be read alone.
	writeFile(t, filepath.Join(dir, "notes.md"), "no")
	writeFile(t, filepath.Join(dir, ".git", "a.json"), "no")
	listed, err := ws.list()
	if err != nil || listed.Truncated || len(listed.Files) != 1 || listed.Files[0] != (WorkspaceFile{Path: "in/x.json", Size: 4}) {
		t.Fatalf("list = %+v", listed)
	}
}

// A bundle over the bounds, or with two files for one place, writes nothing.
func TestWriteFilesChecksTheWholeBundle(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	var many, big []DraftFile
	most := draftPolicy + strings.Repeat(" ", maxDraftBytes-len(draftPolicy))
	for i := range maxWorkspaceFiles + 1 {
		many = append(many, drafts(fmt.Sprintf("f%d.json", i), draftPolicy)...)
	}
	for i := range maxWorkspaceBytes/maxDraftBytes + 1 {
		big = append(big, drafts(fmt.Sprintf("f%d.json", i), most)...)
	}
	for name, files := range map[string][]DraftFile{
		"too many files":       many,
		"too many bytes":       big,
		"a file too large":     drafts("a.json", draftPolicy, "b.json", most+" "),
		"a name twice":         drafts("a.json", draftPolicy, "a.json", draftPolicy),
		"a name in two cases":  drafts("dir/a.json", draftPolicy, "Dir/A.JSON", draftPolicy),
		"a file and directory": drafts("a.json/b.json", draftPolicy, "A.json", draftPolicy),
		"under a manifest's":   drafts("a.json", draftPolicy, "new.resolved.yaml/b.yaml", draftDeployment),
		"a resolved manifest":  drafts("a.json", draftPolicy, "new.RESOLVED.yaml", draftDeployment),
	} {
		if result, err := ws.writeFiles(files); !errors.Is(err, ErrWorkspace) || len(result.Written) != 0 {
			t.Errorf("%s: %+v, %v", name, result, err)
		}
	}
	if got := tree(t, dir); len(got) != 0 {
		t.Fatalf("the workspace holds %q", got)
	}
	if result, err := ws.writeFiles(many[1:]); err != nil || len(result.Written) != maxWorkspaceFiles {
		t.Fatalf("the most files: %v", err)
	}
	if listed, err := ws.list(); err != nil || len(listed.Files) != maxWorkspaceFiles || listed.Truncated {
		t.Fatalf("list = %d files", len(listed.Files))
	}
}

// A bundle that cannot be prepared changes no file, though the directories
// made for it stay, and leaves no temporary file.
func TestWriteFilesFailsBeforeItReplaces(t *testing.T) {
	requireNotRoot(t)
	ws, dir := newToolWorkspace(t)
	writeFile(t, filepath.Join(dir, "a.json"), draftBoundary)
	if err := os.Mkdir(filepath.Join(dir, "shut"), 0o500); err != nil {
		t.Fatal(err)
	}
	result, err := ws.writeFiles(drafts("a.json", draftPolicy, "made/b.json", draftPolicy, "shut/c.json", draftPolicy))
	if !errors.Is(err, ErrWorkspace) || len(result.Written) != 0 {
		t.Fatalf("writeFiles = %+v, %v", result, err)
	}
	if got := tree(t, dir); !slices.Equal(got, []string{"a.json=" + draftBoundary, "made", "shut"}) {
		t.Fatalf("the workspace holds %q", got)
	}
}

// A bundle that fails while it is put in place leaves the files it lists, in
// order, the others as they were, and no temporary file where it can delete
// one. A directory is shut here while the files before its own are renamed.
func TestWriteFilesFailsHalfWay(t *testing.T) {
	requireNotRoot(t)
	for range 50 {
		ws, dir := newToolWorkspace(t)
		shut := filepath.Join(dir, "shut")
		writeFile(t, filepath.Join(shut, "old.json"), draftBoundary)
		var files []DraftFile
		for i := range maxWorkspaceFiles - 1 {
			files = append(files, drafts(fmt.Sprintf("f%02d.json", i), draftPolicy)...)
		}
		files = append(files, drafts("shut/old.json", draftPolicy)...)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, err := os.Lstat(filepath.Join(dir, "f00.json")); err == nil {
					_ = os.Chmod(shut, 0o500)
					return
				}
			}
		}()
		result, err := ws.writeFiles(files)
		<-done
		if chmodErr := os.Chmod(shut, 0o700); chmodErr != nil {
			t.Fatal(chmodErr)
		}
		if err == nil {
			// Every file was in place before the directory was shut.
			continue
		}
		if !errors.Is(err, ErrWorkspace) || len(result.Written) != len(files)-1 || result.Written[0].Path != "f00.json" {
			t.Fatalf("writeFiles wrote %d files, %v", len(result.Written), err)
		}
		if got := string(readFile(t, filepath.Join(shut, "old.json"))); got != draftBoundary {
			t.Fatalf("the file that was not replaced holds %q", got)
		}
		return
	}
	t.Fatal("no bundle failed half way in 50")
}

func requireNotRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a directory's mode does not stop root")
	}
}

// What is read is whole UTF-8 text within the bounds, and a listing stops at
// its own.
func TestReadFilesBounds(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	writeFile(t, filepath.Join(dir, "a.yaml"), "é: 1\n")
	writeFile(t, filepath.Join(dir, "latin.json"), "\xe9")
	writeFile(t, filepath.Join(dir, "big.json"), strings.Repeat("x", maxDraftBytes+1))
	result, err := ws.readFiles([]string{"a.yaml"})
	if err != nil || *result.Files[0].Content != "é: 1\n" || result.Files[0].SHA256 != sha256Hex([]byte("é: 1\n")) || result.Files[0].Size != 6 {
		t.Fatalf("readFiles = %+v, %v", result, err)
	}
	for _, path := range []string{"latin.json", "big.json", "missing.json"} {
		if result, err := ws.readFiles([]string{"a.yaml", path}); !errors.Is(err, ErrWorkspace) || result.Files != nil {
			t.Errorf("%s: %+v, %v", path, result, err)
		}
	}
	for i := range maxListedFiles {
		writeFile(t, filepath.Join(dir, "many", fmt.Sprintf("%d.json", i)), "")
	}
	if listed, err := ws.list(); err != nil || len(listed.Files) != maxListedFiles || !listed.Truncated {
		t.Fatalf("list = %d files, truncated %v", len(listed.Files), listed.Truncated)
	}
}

// The workspace is refused when it and the client data directory, where the
// credentials, the endpoints and the pins are, hold one another, however either
// is named, and though no file shows yet what the directory is.
func TestToolsetRefusesTheCredentialDirectory(t *testing.T) {
	agent, _ := initAgent(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(agent.dir, link); err != nil {
		t.Fatal(err)
	}
	inner, beside := filepath.Join(agent.dir, "ws"), filepath.Join(agent.clientData, ".ssh")
	for _, dir := range []string{inner, beside} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{agent.dir, inner, beside, agent.clientData, filepath.Dir(agent.clientData), link, filepath.Join(agent.dir, "missing"), agent.path(identityFile)} {
		if set, err := NewToolset(agent, dir); err == nil {
			t.Errorf("NewToolset(%s) = %+v", dir, set)
		}
	}
	if _, err := NewToolset(agent, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

// A listing is bounded by the directories it looks in and the files it names,
// not by files it does not name; the files nearest the top come first.
func TestListIsNotUsedUpByOtherFiles(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	for i := range 5000 {
		writeFile(t, filepath.Join(dir, "aaa", fmt.Sprintf("%d.txt", i)), "")
	}
	writeFile(t, filepath.Join(dir, "aaa", "deep", "b.json"), "")
	writeFile(t, filepath.Join(dir, "z.yaml"), "")
	if listed, err := ws.list(); err != nil || listed.Truncated || len(listed.Files) != 2 || listed.Files[0].Path != "z.yaml" || listed.Files[1].Path != "aaa/deep/b.json" {
		t.Fatalf("list = %+v", listed)
	}
	ws, dir = newToolWorkspace(t)
	for i := range maxSearchedDirectories {
		if err := os.MkdirAll(filepath.Join(dir, ".git", fmt.Sprintf("%d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if listed, err := ws.list(); err != nil || listed.Truncated {
		t.Fatal("a directory it has nothing to list in uses a listing up")
	}
	if err := os.Rename(filepath.Join(dir, ".git"), filepath.Join(dir, "git")); err != nil {
		t.Fatal(err)
	}
	if listed, err := ws.list(); err != nil || !listed.Truncated {
		t.Fatal("a listing that did not look everywhere does not say so")
	}
}

// What a killed run left is removed by the next write where it writes: only
// files of exactly that name, and only old ones, which no run still writes.
func TestWriteFilesRemovesWhatAKilledRunLeft(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	const name = ".apdeploy-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	stale := []string{name, "sub/" + name}
	kept := []string{"other/" + name, ".apdeploy-ABC", name + "A", ".apdeploy-abcdefghijklmnopqrstuvwxyz", "x" + name, ".apdeploy-ZZZZZZZZZZZZZZZZZZZZZZZZZZ"}
	old := time.Now().Add(-2 * staleTempAge)
	for _, path := range append(slices.Clone(stale), kept...) {
		file := filepath.Join(dir, path)
		writeFile(t, file, "left")
		if path != kept[len(kept)-1] {
			if err := os.Chtimes(file, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := ws.writeFiles(drafts("a.yaml", draftDeployment, "sub/b.yaml", draftDeployment)); err != nil {
		t.Fatal(err)
	}
	for _, path := range stale {
		if _, err := os.Lstat(filepath.Join(dir, path)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", path)
		}
	}
	for _, path := range kept {
		if _, err := os.Lstat(filepath.Join(dir, path)); err != nil {
			t.Errorf("%s was removed: %v", path, err)
		}
	}
	// It is what writeTemp names a file.
	temp, err := ws.writeTemp(".", nil)
	if err != nil || !tempName.MatchString(temp) {
		t.Fatalf("writeTemp = %s, %v", temp, err)
	}
}

// More than one call may read is told as that, for the assistant to read less
// at once.
func TestReadFilesOverItsBoundsSaysSo(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	var many, big []string
	for i := range maxWorkspaceFiles + 1 {
		many = append(many, fmt.Sprintf("f%d.json", i))
		writeFile(t, filepath.Join(dir, many[i]), "")
	}
	for i := range maxWorkspaceBytes/maxDraftBytes + 1 {
		big = append(big, fmt.Sprintf("b%d.json", i))
		writeFile(t, filepath.Join(dir, big[i]), strings.Repeat("x", maxDraftBytes))
	}
	for _, paths := range [][]string{many, big} {
		if result, err := ws.forTool().readFiles(paths); result.Files != nil || err == nil || toolError(err).Code != ToolAnswerTooLarge {
			t.Errorf("readFiles of %d = %v", len(paths), err)
		}
		if _, err := ws.forTool().readFiles(paths[1:]); err != nil {
			t.Error(err)
		}
	}
}
