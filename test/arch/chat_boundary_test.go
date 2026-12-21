// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// productionFiles parses every non-test Go file under the repository
// directories dirs.
func productionFiles(t *testing.T, dirs ...string) map[string]*ast.File {
	t.Helper()
	files := map[string]*ast.File{}
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(repositoryRoot(t), dir), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			files[path] = parsed
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// TestApdeployRunsModelProvidersOnly keeps apdeploy a host of model
// providers and nothing more: its chat asks a provider for its status and
// for model turns, and it never runs a plugin's commands, asks one to sign,
// starts a plugin by itself or offers plugin commands to the model. No
// function or method of those names is called anywhere in it.
func TestApdeployRunsModelProvidersOnly(t *testing.T) {
	// The plugin manager's ways to run a plugin other than as a model
	// provider, and apshell's list of the plugins whose commands its model
	// may run.
	forbidden := []string{"ExecuteCommand", "SignTransactions", "StartPlugin", "FindByCommand", "FindByName", "AgentPlugins"}
	files := productionFiles(t, "cmd/apdeploy", "internal/apdeployapp", "internal/chatui")
	if len(files) == 0 {
		t.Fatal("no apdeploy file was read")
	}
	for path, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			var name string
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			case *ast.Ident:
				name = fun.Name
			}
			if slices.Contains(forbidden, name) {
				t.Errorf("%s calls %s: apdeploy runs model providers only, for their status and model turns", path, name)
			}
			return true
		})
	}
}

// TestChatUIKnowsNoHost keeps the chat window neutral: the host gives it
// what to show, so it imports no host's workflows and no plugin package but
// the JSON-RPC types.
func TestChatUIKnowsNoHost(t *testing.T) {
	for path, file := range productionFiles(t, "internal/chatui") {
		for _, imp := range file.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			rel := strings.TrimPrefix(name, modulePrefix+"/")
			switch {
			case rel == "internal/plugin/jsonrpc":
			case strings.HasPrefix(rel, "internal/plugin"), strings.HasPrefix(rel, "plugins/"),
				strings.HasPrefix(rel, "internal/apdeployapp"), strings.HasPrefix(rel, "internal/apshellapp"),
				strings.HasPrefix(rel, "internal/apshellcli"), strings.HasPrefix(rel, "internal/engine"), strings.HasPrefix(rel, "cmd/"):
				t.Errorf("%s imports %s: chatui knows no host and no plugin", path, name)
			}
		}
	}
}
