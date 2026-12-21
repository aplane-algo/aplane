// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
)

// newWorkspace makes a workspace directory beside a credential directory
// and opens it.
func newWorkspace(t *testing.T) (*workspace, string) {
	t.Helper()
	base := t.TempDir()
	dir, credentials := filepath.Join(base, "ws"), filepath.Join(base, "agent")
	for _, d := range []string{dir, credentials} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ws, err := openWorkspace(dir, credentials)
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	t.Cleanup(ws.close)
	return ws, dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func requireWorkspaceRefusal(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrWorkspace) {
		t.Fatalf("err = %v, want ErrWorkspace", err)
	}
}

func TestWorkspaceReadsARegularFileOncePerRun(t *testing.T) {
	ws, dir := newWorkspace(t)
	writeFile(t, filepath.Join(dir, "policies", "a.json"), "first")
	data, err := ws.readFile("policies/a.json", 100)
	if err != nil || string(data) != "first" {
		t.Fatalf("readFile = %q, %v", data, err)
	}
	// A change during the run is not seen: every use sees one snapshot.
	writeFile(t, filepath.Join(dir, "policies", "a.json"), "second")
	if data, _ := ws.readFile("policies/a.json", 100); string(data) != "first" {
		t.Fatalf("second read = %q", data)
	}
}

func TestWorkspaceRefusesPathsOutsideIt(t *testing.T) {
	ws, dir := newWorkspace(t)
	writeFile(t, filepath.Join(dir, "a.json"), "{}")
	writeFile(t, filepath.Join(dir, "sub", "a.json"), "{}")
	writeFile(t, filepath.Join(dir, `sub\a.json`), "{}") // a name of its own on unix
	writeFile(t, filepath.Join(filepath.Dir(dir), "outside.json"), "{}")
	for _, rel := range []string{
		"", "../outside.json", "a/../a.json", "./a.json", "/etc/passwd", filepath.Join(dir, "a.json"),
		"a.json/", "sub//a.json", `sub\a.json`, "a.json\x00", "missing.json",
	} {
		t.Run(rel, func(t *testing.T) {
			_, err := ws.readFile(rel, 100)
			requireWorkspaceRefusal(t, err)
		})
	}
}

// No component is followed through a symlink, even one that stays inside
// the workspace, and only a regular file is read.
func TestWorkspaceRefusesSymlinksAndSpecialFiles(t *testing.T) {
	ws, dir := newWorkspace(t)
	writeFile(t, filepath.Join(dir, "real", "a.json"), "{}")
	if err := os.Symlink("real", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real/a.json", filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(dir), filepath.Join(dir, "up")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"linkdir/a.json", "link.json", "up/ws/real/a.json", "real"} {
		t.Run(rel, func(t *testing.T) {
			_, err := ws.readFile(rel, 100)
			requireWorkspaceRefusal(t, err)
		})
	}
	if _, err := ws.readFile("real/a.json", 100); err != nil {
		t.Fatalf("the real file: %v", err)
	}
}

func TestWorkspaceBoundsEachFileAndTheRun(t *testing.T) {
	ws, dir := newWorkspace(t)
	writeFile(t, filepath.Join(dir, "big.json"), strings.Repeat("x", 101))
	_, err := ws.readFile("big.json", 100)
	requireWorkspaceRefusal(t, err)

	ws, dir = newWorkspace(t)
	for i := range maxWorkspaceFiles + 1 {
		writeFile(t, filepath.Join(dir, "f", string(rune('a'+i/26))+string(rune('a'+i%26))), "x")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "f"))
	for i, entry := range entries {
		_, err := ws.readFile("f/"+entry.Name(), 10)
		if i < maxWorkspaceFiles && err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
		if i == maxWorkspaceFiles {
			requireWorkspaceRefusal(t, err)
		}
	}

	ws, dir = newWorkspace(t)
	chunk := maxWorkspaceBytes / 4
	for i := range 5 {
		writeFile(t, filepath.Join(dir, string(rune('a'+i))), strings.Repeat("x", chunk))
	}
	for i := range 5 {
		_, err := ws.readFile(string(rune('a'+i)), chunk)
		if i < 4 && err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		if i == 4 {
			requireWorkspaceRefusal(t, err)
		}
	}
}

// A workspace is never the credential directory, inside it, or around it,
// under any name.
func TestWorkspaceIsNotNestedWithTheCredentialDirectory(t *testing.T) {
	base := t.TempDir()
	credentials := filepath.Join(base, "agent")
	for _, d := range []string{filepath.Join(credentials, "ws"), filepath.Join(base, "other")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(credentials, filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"the credential directory": credentials,
		"inside it":                filepath.Join(credentials, "ws"),
		"inside it by an alias":    filepath.Join(base, "alias", "ws"),
		"around it":                base,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := openWorkspace(dir, credentials)
			requireWorkspaceRefusal(t, err)
		})
	}
	ws, err := openWorkspace(filepath.Join(base, "other"), credentials)
	if err != nil {
		t.Fatalf("a sibling: %v", err)
	}
	ws.close()

	// A relative credential directory is the same directory.
	t.Chdir(base)
	_, err = openWorkspace(base, "agent")
	requireWorkspaceRefusal(t, err)
	t.Chdir(filepath.Join(base, "other"))
	if err := os.Mkdir("agent", 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = openWorkspace(base, "agent")
	requireWorkspaceRefusal(t, err)
}

// Each file a deployment names is read within the limit of its kind.
func TestLoadDeploymentBoundsItsFiles(t *testing.T) {
	const text = `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer, default: default.json}}
keys:
  vault.a: {key_type: aplane.falcon1024.v1, boundary: a.yaml, policy: inherit}
`
	load := func(edit func(dir string)) error {
		ws, dir := newWorkspace(t)
		writeFile(t, filepath.Join(dir, "deployment.yaml"), text)
		writeFile(t, filepath.Join(dir, "default.json"), policytest.Signer(t, "default", ""))
		writeFile(t, filepath.Join(dir, "a.yaml"), "schema: aplane.boundary.v1\nrekey: {authority: refused}\n")
		edit(dir)
		_, err := loadDeployment(ws, "deployment.yaml")
		return err
	}
	if err := load(func(string) {}); err != nil {
		t.Fatalf("loadDeployment: %v", err)
	}
	for name, size := range map[string]int{"deployment.yaml": deployment.MaxFileBytes, "default.json": policy.MaxDocumentBytes} {
		t.Run(name, func(t *testing.T) {
			err := load(func(dir string) { writeFile(t, filepath.Join(dir, name), strings.Repeat(" ", size+1)) })
			if requireWorkspaceRefusal(t, err); !strings.Contains(err.Error(), name) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
