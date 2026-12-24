// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package apdeployapp

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storeinit"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// The configuration an operator writes beside a store: what decides whether a
// person reviews a change or a request.
var signerConfigs = map[string]string{
	"config.yaml":                    "passphrase_timeout: 15m\nuser_auto_approve: false\n",
	"identities/default/config.yaml": "agent_changes: review\n",
	"identities/default/unlock.yaml": "passphrase_command_argv: [pass-file]\n",
}

// signerDirectory is a signer's data directory, its store made as apstore
// makes one.
func signerDirectory(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	options := storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration, DataDir: dir, Paths: storepaths.NewPaths(dir)}
	if _, err := storeinit.Initialize([]byte("passphrase"), options); err != nil {
		t.Fatal(err)
	}
	for name, content := range signerConfigs {
		writeFile(t, filepath.Join(dir, name), content)
	}
	return dir
}

// clientDirectory is a client's data directory, with one signer.
func clientDirectory(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveStoredClientEndpointRegistry(dir, config.ClientEndpointRegistry{SchemaVersion: config.ClientEndpointSchemaVersion,
		Endpoints: map[string]config.ClientEndpointConfig{"primary": {Role: config.ClientEndpointRoleSigner, URL: "ssh://127.0.0.1:22"}}}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// No toolset is given a workspace that is a signer's or a client's data
// directory, is inside one, or holds one, however deep and whatever its name.
func TestToolsetRefusesADataDirectory(t *testing.T) {
	agent, _ := initAgent(t)
	signer, client := signerDirectory(t, filepath.Join(t.TempDir(), "apsigner")), clientDirectory(t, filepath.Join(t.TempDir(), "apclient"))
	bare, below, hidden, old := filepath.Join(t.TempDir(), "new"), t.TempDir(), t.TempDir(), t.TempDir()
	// A signer's directory before its store is made, with its configuration.
	writeFile(t, filepath.Join(bare, "config.yaml"), signerConfigs["config.yaml"])
	// One whose files are no longer what this version reads.
	writeFile(t, filepath.Join(old, "config.yaml"), "retired: 1\n")
	writeFile(t, filepath.Join(old, "identities", "default", "unlock.yaml"), "retired: 1\n")
	signerDirectory(t, filepath.Join(below, "a", "b", "apsigner"))
	clientDirectory(t, filepath.Join(hidden, ".aplane", "client"))
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(signer, "identities"), link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{
		signer, filepath.Join(signer, "identities"), filepath.Join(signer, "identities", "default"), filepath.Dir(signer), link,
		client, filepath.Dir(client), bare, below, hidden, old,
	} {
		if _, err := NewToolset(agent, dir); !errors.Is(err, ErrWorkspace) || !strings.Contains(err.Error(), "data directory") {
			t.Errorf("NewToolset(%s): %v", dir, err)
		}
	}

	// Files of those names that are another program's make none.
	ws := t.TempDir()
	for name, content := range map[string]string{
		"config.yaml": "site_name: x\n", "site/node.yaml": "kind: Node\n", "api/endpoints.yaml": "- /v1\n", "empty/config.yaml": "", "big/config.yaml": strings.Repeat("# \n", maxDraftBytes),
	} {
		writeFile(t, filepath.Join(ws, name), content)
	}
	if _, err := NewToolset(agent, ws); err != nil {
		t.Error(err)
	}
}

// A data directory that comes to be in the workspace later, or lies deeper
// than the search went, is refused at each path that leads there: nothing of
// it is read, listed or written.
func TestToolsRefuseADataDirectoryInTheWorkspace(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	signerDirectory(t, filepath.Join(dir, "deep", "apsigner"))
	writeFile(t, filepath.Join(dir, "deployment.yaml"), draftDeployment)
	before := tree(t, dir)
	for _, name := range []string{"config.yaml", "identities/default/config.yaml", "identities/default/unlock.yaml", "identities/default/new.yaml", "node.yaml", "new.json"} {
		path := "deep/apsigner/" + name
		_, err := ws.writeFiles(drafts("first.yaml", draftDeployment, path, draftDeployment))
		requireWorkspaceRefusal(t, err)
		_, err = ws.readFiles([]string{path})
		requireWorkspaceRefusal(t, err)
	}
	if after := tree(t, dir); !slices.Equal(after, before) {
		t.Fatalf("the workspace holds %q, then %q", before, after)
	}
	if listed, err := ws.list(); err != nil || len(listed.Files) != 1 || listed.Files[0].Path != "deployment.yaml" {
		t.Fatalf("list = %+v, %v", listed, err)
	}
	// Nor when the workspace itself has become one.
	ws, dir = newToolWorkspace(t)
	signerDirectory(t, dir)
	_, err := ws.writeFiles(drafts("new.yaml", draftDeployment))
	requireWorkspaceRefusal(t, err)
	if listed, err := ws.list(); !errors.Is(err, ErrWorkspace) || listed.Files != nil {
		t.Fatalf("list = %+v, %v", listed, err)
	}
}

// In a workspace that became a data directory, a listing is refused too.
func TestReadFilesToolRefusesADataDirectory(t *testing.T) {
	n := newToolNet(t)
	signerDirectory(t, n.workspace)
	if refusal := n.refused("read_files", args{}, ToolWorkspaceRefused); !strings.Contains(refusal.Detail, "data directory") {
		t.Fatalf("refusal = %+v", refusal)
	}
}

// No draft makes the workspace, or a directory in it or around it, one that
// every later call refuses: not by its path, and not by what a file of a data
// directory's name holds.
func TestWriteFilesMakesNoDataDirectory(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	for _, path := range []string{
		"identities/default/x.yaml", "sub/identities/default/x.yaml", "identities/default/policy/x.json", "a/b/Identities/DEFAULT/c/d.json",
		"identities/default/identities/x.yaml",
	} {
		_, err := ws.writeFiles(drafts("first.json", draftPolicy, path, draftPolicy))
		if !errors.Is(err, ErrWorkspace) || !strings.Contains(err.Error(), "where a signer keeps its store") {
			t.Errorf("%s: %v", path, err)
		}
	}
	// Around it: the workspace is itself the store's first directory.
	agent, _ := initAgent(t)
	inside := filepath.Join(t.TempDir(), "identities")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "ws")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{inside, link} {
		set, err := NewToolset(agent, at)
		if err != nil {
			t.Fatal(err)
		}
		_, err = set.workspace.forTool().writeFiles(drafts("Default/x.json", draftPolicy))
		requireWorkspaceRefusal(t, err)
		if _, err := set.workspace.forTool().writeFiles(drafts("defaults/x.json", draftPolicy)); err != nil {
			t.Error(err)
		}
	}
	if got := tree(t, dir); len(got) != 0 {
		t.Fatalf("the workspace holds %q", got)
	}

	// Near names are no store.
	if _, err := ws.writeFiles(drafts("identities/x.json", draftPolicy, "identities/default.json", draftPolicy, "default/identities/x.json", draftPolicy,
		"my-identities/default/x.json", draftPolicy, "identities/default-2/x.json", draftPolicy)); err != nil {
		t.Fatal(err)
	}
	// A draft under the name of each other mark, which is none.
	for name, decode := range dataDirectoryFiles {
		for _, content := range []string{draftDeployment, draftBoundary, draftPolicy} {
			if _, err := ws.writeFiles(drafts(name, content)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if _, err := ws.writeFiles(drafts("later.yaml", draftDeployment)); err != nil {
				t.Errorf("after %s held %q: %v", name, content, err)
			}
		}
		// Every draft has one of these fields, and no such file may, whatever
		// else it has.
		for _, kind := range []string{draftDeployment, draftBoundary, "format: aplane.policy.v1\n"} {
			if decode([]byte(markers[name])) != nil || decode([]byte(markers[name]+kind)) == nil {
				t.Errorf("%s with %q passes for a data directory's", name, kind)
			}
		}
	}
	if err := ws.refuseNearDataDirectory(); err != nil {
		t.Fatal(err)
	}
}

// markers are the files a data directory is known by, as their owner reads
// them.
var markers = map[string]string{
	"node.yaml":      "schema_version: 1\nrole: signer\n",
	"endpoints.yaml": "schema_version: 1\n",
	"config.yaml":    "user_auto_approve: false\n",
}

// Over a signer's own directory, with nothing said of the place, write_files
// still neither writes a configuration nor replaces one.
func TestWriteFilesWritesNoConfiguration(t *testing.T) {
	ws, dir := newWorkspace(t)
	signerDirectory(t, dir)
	before := tree(t, dir)
	for path := range signerConfigs {
		for _, content := range []string{"agent_changes: direct\n", "user_auto_approve: true\n", "passphrase_command_argv: [cat]\n", "{}\n", "", draftDeployment, draftBoundary, draftPolicy} {
			_, err := ws.writeFiles(drafts("first.yaml", draftDeployment, path, content))
			requireWorkspaceRefusal(t, err)
		}
	}
	_, err := ws.writeFiles(drafts("identities/default/new.yaml", "agent_changes: direct\n"))
	requireWorkspaceRefusal(t, err)
	if after := tree(t, dir); !slices.Equal(after, before) {
		t.Fatalf("the directory holds %q, then %q", before, after)
	}
}

// write_files takes a draft of its three kinds, however wrong in what it says,
// and no file that has a field of something else.
func TestWriteFilesTakesItsKinds(t *testing.T) {
	ws, dir := newToolWorkspace(t)
	for name, content := range map[string]string{
		"a deployment":                draftDeployment,
		"a deployment, refused later": draftDeployment + "nodes: {A!: {endpoint: nobody, role: king}}\nkeys: {}\n",
		"a deployment in JSON":        `{"schema": "aplane.deployment.v1", "keys": {}}`,
		"a boundary":                  draftBoundary + "spend: [teleport]\nrekey: {authority: nobody}\n",
		"a boundary with a reference": draftBoundary + "recipients: ['@vault.hot']\n",
		"a policy":                    draftPolicy,
		"a policy with comments":      "// mine\n{\"format\": \"aplane.policy.v1\", /* none */ \"key\": \"@vault.hot\"}",
		"a policy with wrong values":  `{"format": "aplane.policy.v1", "role": "king", "key": 7, "limits": {"mainnet": {"algo": {"review_above": -1}}}, "rekey_policy": []}`,
		"a whole policy": `{"format": "aplane.policy.v1", "transaction_types": {"x": "y"}, "address_sets": {"any name": ["@vault.hot"]}, "asset_sets": {"s": {"mainnet": [1]}},
			"transfer_policy": {"routes": [{"id": "r", "limits": {"mainnet": {"1": {"reject_above": "1"}}}}]}, "rekey_policy": {"allowed": [{"sender": "@a.b", "targets": []}]},
			"external_sources": {"s": {"base_url": "u", "token": {"header": "h"}}}, "external_checks": [{"id": "c", "query": {"any": "x"}, "require": [{"pointer": "/a", "op": "eq"}]}]}`,
	} {
		if _, err := ws.writeFiles(drafts("draft.yaml", content)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	before := tree(t, dir)
	const none = "draft.yaml: the content is no deployment, boundary or policy file: it must be YAML with schema"
	for name, content := range map[string]string{
		"nothing": "", "text": "run this", "a list": "- a\n",
		"package.json":                `{"name": "x", "scripts": {"postinstall": "sh"}}`,
		"mcp.json":                    `{"mcpServers": {"x": {"command": "sh"}}}`,
		"a compose file":              "services: {x: {image: y}}\n",
		"no schema":                   "nodes: {}\nkeys: {}\n",
		"another schema":              "schema: aplane.deployment.v2\n",
		"a policy without its format": `{"role": "signer", "key": "default"}`,
		"another format":              `{"format": "aplane.policy.v2"}`,
	} {
		_, err := ws.writeFiles(drafts("draft.yaml", content, "other.yaml", draftDeployment))
		if !errors.Is(err, ErrWorkspace) || !strings.Contains(err.Error(), none) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One that names a kind is told why it is not of that kind, on one line.
	for content, want := range map[string]string{
		"# schema: aplane.deployment.v1\n":                                                                "no deployment file: ",
		draftDeployment + "scripts: {a: b}\n":                                                             "no deployment file: YAML parse error: yaml: unmarshal errors: line 2: field scripts not found",
		draftDeployment + "nodes: {a: {endpoint: a, role: signer, command: sh}}\n":                        "field command not found",
		draftDeployment + "nodes: [\n":                                                                    "no deployment file: YAML parse error: yaml: line",
		draftDeployment + "---\n" + draftBoundary:                                                         "no deployment file: ",
		draftDeployment + draftDeployment:                                                                 `duplicate field \"schema\"`,
		"schema: x\nnodes: {} # " + deployment.Schema:                                                     `no deployment file: schema is \"x\", want`,
		draftDeployment + "# " + strings.Repeat("x", deployment.MaxFileBytes):                             fmt.Sprintf("no deployment file: the file is %d bytes, more than %d", len(draftDeployment)+2+deployment.MaxFileBytes, deployment.MaxFileBytes),
		draftBoundary + "teal: int 1\n":                                                                   "no boundary file: boundary file: YAML parse error: yaml: unmarshal errors: line 2: field teal not found",
		`{"format": "aplane.policy.v1", "scripts": {}}`:                                                   "no policy file: /scripts is no field of a policy",
		`{"format": "aplane.policy.v1", "transfer_policy": {"routes": [{"id": "r"}, {"command": "sh"}]}}`: "/transfer_policy/routes/1/command is no field",
		`{"format": "aplane.policy.v1", "limits": {"mainnet": {"algo": {"command": "sh"}}}}`:              "/limits/mainnet/algo/command is no field",
		`{"format": "aplane.policy.v1", "external_sources": {"s": {"command": "sh"}}}`:                    "/external_sources/s/command is no field",
		`{"format": "aplane.policy.v1", "format": "x"}`:                                                   "no policy file: ",
		`{"format": "x", "key": "aplane.policy.v1"}`:                                                      `no policy file: its format is \"x\"`,
		`{"format": "aplane.policy.v1",}`:                                                                 "no policy file: ",
		`{"format": "aplane.policy.v1", "` + strings.Repeat("\u202e", 900) + `": 1}`:                      `no policy file: /\u202e`,
	} {
		_, err := ws.writeFiles(drafts("draft.yaml", content, "other.yaml", draftDeployment))
		if !errors.Is(err, ErrWorkspace) || !strings.Contains(err.Error(), "draft.yaml: the content is no ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%.80q: %v", content, err)
		} else if text := err.Error(); len(text) > 500 || !termsafe.PrintableASCII(text) || strings.HasSuffix(text, ": ") {
			t.Errorf("%.80q: %q", content, text)
		}
	}
	// Nor is a file replaced that is none.
	for _, name := range []string{"package.json", "mcp.json", "notes.yaml"} {
		writeFile(t, filepath.Join(dir, name), `{"name": "theirs"}`)
		_, err := ws.writeFiles(drafts("other.yaml", draftDeployment, name, draftPolicy))
		if !errors.Is(err, ErrWorkspace) || !strings.Contains(err.Error(), "so it is not replaced") {
			t.Errorf("%s: %v", name, err)
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if after := tree(t, dir); !slices.Equal(after, before) {
		t.Fatalf("the workspace holds %q, then %q", before, after)
	}
}

// A file with another name is not read, whoever names it: it may be a file
// from outside.
func TestToolsReadNoHardLink(t *testing.T) {
	n := newToolNet(t)
	if err := os.Link(config.GetClientEndpointsPath(n.set.agent.clientData), filepath.Join(n.workspace, "linked.yaml")); err != nil {
		t.Skip(err)
	}
	n.refused("read_files", args{"paths": []string{"linked.yaml"}}, ToolWorkspaceRefused)
	n.refused("write_files", bundle(map[string]string{"linked.yaml": draftDeployment}), ToolWorkspaceRefused)
	n.refused("deployment_plan", args{"file": "linked.yaml"}, ToolWorkspaceRefused)
	var listed ReadFilesResult
	if n.do("read_files", args{}, &listed); len(listed.Files) != 0 {
		t.Fatalf("read_files = %+v", listed)
	}
}

// A path in a deployment file is held to the names the file tools take, for
// each tool that reads the file it names; the command line takes any name.
func TestToolsHoldADeploymentsPathsToTheirNames(t *testing.T) {
	n := newToolNet(t)
	const head = "schema: aplane.deployment.v1\nnodes:\n  vault: {endpoint: finance-signer, role: signer%s}\nkeys:\n  vault.hot: {key_type: aplane.falcon1024.v1, %s}\n"
	for _, path := range []string{".env", ".git/config", "notes.txt", "sub/.a.json"} {
		writeFile(t, filepath.Join(n.workspace, path), `{"format": "aplane.policy.v1", "secret": "hunter2"}`)
		for name, text := range map[string]string{
			"default":  fmt.Sprintf(head, ", default: "+path, "policy: inherit"),
			"policy":   fmt.Sprintf(head, "", "policy: "+path),
			"boundary": fmt.Sprintf(head, "", "policy: inherit, boundary: "+path),
		} {
			n.write(map[string]string{"d.yaml": text})
			for tool, arguments := range map[string]args{
				"deployment_plan": {"file": "d.yaml"}, "deployment_apply": {"file": "d.yaml"}, "deployment_status": {"file": "d.yaml"},
				"check_policy": {"path": "p.json", "deployment": "d.yaml"}, "explain_policy": {"path": "p.json", "deployment": "d.yaml"},
				"try_policy": {"path": "p.json", "deployment": "d.yaml", "from": "@vault.hot", "to": "self", "network": "mainnet"},
			} {
				answer := n.call(t.Context(), tool, arguments)
				if n.requireRefusal(tool, answer, ToolWorkspaceRefused); strings.Contains(answer.Text, "hunter2") {
					t.Errorf("%s of a %s %s = %s", tool, name, path, answer.Text)
				}
			}
			if _, err := n.set.agent.Plan(t.Context(), PlanRequest{File: filepath.Join(n.workspace, "d.yaml")}); errors.Is(err, ErrWorkspace) {
				t.Errorf("the command line's plan of a %s %s: %v", name, path, err)
			}
		}
	}
	// The same names for every path an argument gives.
	for _, path := range []string{".d.yaml", "d.txt", "a b.yaml"} {
		writeFile(t, filepath.Join(n.workspace, path), planExample)
		n.refused("deployment_plan", args{"file": path}, ToolWorkspaceRefused)
		for tool, extra := range map[string]args{"check_policy": {}, "explain_policy": {}, "try_policy": {"from": addressOf(1), "to": "self", "network": "mainnet"}} {
			for _, arguments := range []args{{"path": path}, {"path": "p.json", "deployment": path}} {
				maps.Copy(arguments, extra)
				n.refused(tool, arguments, ToolWorkspaceRefused)
			}
		}
	}
	for _, path := range []string{".d.resolved.yaml", "a b.resolved.yaml", "é.resolved.yaml"} {
		if refusal := n.refused("deployment_status", args{"file": "d.yaml", "write_resolved": path}, ToolWorkspaceRefused); !strings.Contains(refusal.Detail, "it holds only A-Z a-z 0-9 . _ and -, starts with a letter, a digit or _, and has at most 255 characters") {
			t.Errorf("write_resolved %s: %s", path, refusal.Detail)
		}
	}
}

// The workspace is the directory that was opened and checked, and not what
// is at its path later.
func TestToolsetKeepsTheDirectoryItOpened(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"d.yaml": draftDeployment})
	elsewhere, moved := t.TempDir(), n.workspace+"-moved"
	writeFile(t, filepath.Join(elsewhere, "secret.yaml"), "theirs")
	if err := os.Rename(n.workspace, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, n.workspace); err != nil {
		t.Fatal(err)
	}
	var listed ReadFilesResult
	if n.do("read_files", args{}, &listed); len(listed.Files) != 1 || listed.Files[0].Path != "d.yaml" {
		t.Fatalf("read_files = %+v", listed)
	}
	n.write(map[string]string{"new.yaml": draftDeployment})
	if got := tree(t, elsewhere); len(got) != 1 {
		t.Fatalf("the other directory holds %q", got)
	}
	if _, err := os.Lstat(filepath.Join(moved, "new.yaml")); err != nil {
		t.Fatal(err)
	}
}
