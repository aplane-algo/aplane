// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"go/ast"
	"go/token"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// stdinReaders are the functions of apshell that may use its standard
// input or open the terminal, by file: the REPL's and the line readers,
// which a chat refuses, the modes that read a script or MCP from it, and
// the shell escape a person types at the prompt.
var stdinReaders = map[string][]string{
	"internal/apshellcli/repl.go":            {"startBasicREPL", "StartREPL"},
	"internal/apshellcli/input.go":           {"readInteractiveLine"},
	"internal/apshellcli/commands_script.go": {"readLinesUntil", "runShellCommand"},
	"internal/apshellcli/jsrunner.go":        {"RunJSScriptMode"},
	"internal/apshellcli/mcp.go":             {"RunMCPMode"},
}

// stdinPackages are the packages whose Stdin is the process's standard
// input, and terminalPaths the paths that open it or the terminal.
var (
	stdinPackages = []string{"os", "syscall", "golang.org/x/sys/unix"}
	terminalPaths = []string{"/dev/tty", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
)

// TestShellReadsNoSecretFromTheTerminal keeps apshell from reading a
// secret at the terminal: no package it links reads a hidden line, masks
// one or puts the terminal in raw mode, and only the functions in
// stdinReaders use standard input or name a path that opens it or the
// terminal. A chat asks the shell's [y/N] questions in its window and
// refuses every other read; with no such read, none of its answers is a
// secret. A new one belongs outside a chat, and this test is where to say
// so.
//
// The scan reads syntax only: a reader handed on, as the REPL hands its
// input to the line readers, is followed by its type, which the scan does
// not know, so a read through one is not seen.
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
			stdin := stdinNames(t, rel, file)
			for _, decl := range file.Decls {
				// A declaration outside any function, a variable's, is
				// named by no reader.
				name := ""
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
				}
				ast.Inspect(decl, func(node ast.Node) bool {
					what := readsInput(node, stdin)
					if what == "" {
						return true
					}
					if name == "" || !slices.Contains(stdinReaders[rel], name) {
						t.Errorf("%s: %q uses %s: only the functions in stdinReaders read apshell's input", rel, name, what)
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
				t.Errorf("%s.%s is listed in stdinReaders but reads no input", rel, name)
			}
		}
	}
}

// stdinNames are the names file gives the packages in stdinPackages. A dot
// import of one would hide its Stdin from the scan, so it fails the test.
func stdinNames(t *testing.T, rel string, file *ast.File) []string {
	t.Helper()
	var names []string
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("%s: import %s: %v", rel, spec.Path.Value, err)
		}
		if !slices.Contains(stdinPackages, imported) {
			continue
		}
		name := path.Base(imported)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." {
			t.Errorf("%s dot-imports %s: name its Stdin", rel, imported)
		}
		names = append(names, name)
	}
	return names
}

// readsInput is what node uses of the process's input: a package's Stdin,
// named through one of stdin, or a path that opens it or the terminal.
// It is empty for any other node.
func readsInput(node ast.Node, stdin []string) string {
	switch node := node.(type) {
	case *ast.SelectorExpr:
		if pkg, ok := node.X.(*ast.Ident); ok && node.Sel.Name == "Stdin" && slices.Contains(stdin, pkg.Name) {
			return pkg.Name + ".Stdin"
		}
	case *ast.BasicLit:
		if node.Kind != token.STRING {
			return ""
		}
		if value, err := strconv.Unquote(node.Value); err == nil && slices.Contains(terminalPaths, value) {
			return value
		}
	}
	return ""
}
