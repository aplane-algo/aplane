// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"go/ast"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// stdinReaders are the functions of apshell that may use its standard
// input, by file: the REPL's and the line readers, which a chat refuses,
// the modes that read a script or MCP from it, and the shell escape a
// person types at the prompt.
var stdinReaders = map[string][]string{
	"internal/apshellcli/repl.go":            {"startBasicREPL", "StartREPL"},
	"internal/apshellcli/input.go":           {"readInteractiveLine"},
	"internal/apshellcli/commands_script.go": {"readLinesUntil", "runShellCommand"},
	"internal/apshellcli/jsrunner.go":        {"RunJSScriptMode"},
	"internal/apshellcli/mcp.go":             {"RunMCPMode"},
}

// TestShellReadsNoSecretFromTheTerminal keeps apshell from reading a
// secret at the terminal: no package it links reads a hidden line, masks
// one or puts the terminal in raw mode, and only the functions in
// stdinReaders use standard input. A chat asks the shell's [y/N]
// questions in its window and refuses every other read; with no such read,
// none of its answers is a secret. A new one belongs outside a chat, and
// this test is where to say so.
func TestShellReadsNoSecretFromTheTerminal(t *testing.T) {
	forbidden := []string{"ReadPassword", "EnableMask", "MaskRune", "SetMaskRune", "MakeRaw"}
	imports := moduleImportsFor(t, runtime.GOOS)
	var dirs []string
	for pkg := range reachable(imports, modulePrefix+"/cmd/apshell") {
		dirs = append(dirs, strings.TrimPrefix(pkg, modulePrefix+"/"))
	}
	if !slices.Contains(dirs, "internal/apshellcli") {
		t.Fatalf("apshell does not reach internal/apshellcli: %v", dirs)
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		for path, file := range productionFiles(t, dir) {
			// productionFiles walks below dir: a package not linked is
			// another's business.
			rel := strings.TrimPrefix(path, repositoryRoot(t)+"/")
			if !strings.HasPrefix(rel, dir+"/") || strings.Contains(strings.TrimPrefix(rel, dir+"/"), "/") {
				continue
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if ident, ok := node.(*ast.Ident); ok && slices.Contains(forbidden, ident.Name) {
					t.Errorf("%s names %s: apshell reads no secret at the terminal", rel, ident.Name)
				}
				return true
			})
			for _, decl := range file.Decls {
				// A declaration outside any function, a variable's, is
				// named by no reader.
				name := ""
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
				}
				ast.Inspect(decl, func(node ast.Node) bool {
					sel, ok := node.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Stdin" {
						return true
					}
					if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "os" {
						return true
					}
					if name == "" || !slices.Contains(stdinReaders[rel], name) {
						t.Errorf("%s: %q uses os.Stdin: only the functions in stdinReaders read apshell's input", rel, name)
					}
					seen[rel+"."+name] = true
					return true
				})
			}
		}
	}
	// Every reader listed is found, so the scan saw them, and the list
	// shrinks with the code.
	for rel, funcs := range stdinReaders {
		for _, name := range funcs {
			if !seen[rel+"."+name] {
				t.Errorf("%s.%s is listed in stdinReaders but uses no os.Stdin", rel, name)
			}
		}
	}
}
