// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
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
				strings.HasPrefix(rel, "internal/apshellapp"),
				strings.HasPrefix(rel, "internal/apshellcli"), strings.HasPrefix(rel, "internal/engine"), strings.HasPrefix(rel, "cmd/"):
				t.Errorf("%s imports %s: chatui knows no host and no plugin", path, name)
			}
		}
	}
}
