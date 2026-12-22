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

// TestShellReadsNoSecretFromTheTerminal keeps apshell from reading a
// secret at the terminal: no package it links reads a hidden line or masks
// one. A chat asks the shell's every prompt in its window and files their
// answers with the call's output, which reaches the model; with no such
// read, no prompt there is a secret's. A new one belongs outside a chat,
// and this test is where to say so.
func TestShellReadsNoSecretFromTheTerminal(t *testing.T) {
	forbidden := []string{"ReadPassword", "EnableMask", "MaskRune", "SetMaskRune"}
	imports := moduleImportsFor(t, runtime.GOOS)
	var dirs []string
	for pkg := range reachable(imports, modulePrefix+"/cmd/apshell") {
		dirs = append(dirs, strings.TrimPrefix(pkg, modulePrefix+"/"))
	}
	if !slices.Contains(dirs, "internal/apshellcli") {
		t.Fatalf("apshell does not reach internal/apshellcli: %v", dirs)
	}
	for _, dir := range dirs {
		for path, file := range productionFiles(t, dir) {
			// productionFiles walks below dir: a package not linked is
			// another's business.
			if !strings.HasPrefix(path, repositoryRoot(t)+"/"+dir+"/") || strings.Contains(strings.TrimPrefix(path, repositoryRoot(t)+"/"+dir+"/"), "/") {
				continue
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if ident, ok := node.(*ast.Ident); ok && slices.Contains(forbidden, ident.Name) {
					t.Errorf("%s names %s: apshell reads no secret at the terminal", path, ident.Name)
				}
				return true
			})
		}
	}
}
