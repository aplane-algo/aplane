// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"flag"
	"go/ast"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

var updateCodesGolden = flag.Bool("update-apdeploy-codes", false, "rewrite testdata/apdeploy_codes.golden")

// TestDeploymentCodesAreGolden pins every value an assistant branches on in
// a deployment plan, apply or status, a deployment's problems, or a tool's
// error: each typed string constant internal/deployment and
// internal/apdeployapp export. A constant declared
// with no type beside typed ones is not listed, so each names its type.
func TestDeploymentCodesAreGolden(t *testing.T) {
	const golden = "testdata/apdeploy_codes.golden"
	types := map[string]bool{
		"internal/deployment.Code": true, "internal/deployment.WarningCode": true,
		"internal/apdeployapp.OpKind": true, "internal/apdeployapp.OpStatus": true, "internal/apdeployapp.OpCode": true,
		"internal/apdeployapp.UnresolvedCode": true, "internal/apdeployapp.WarningCode": true, "internal/apdeployapp.NodeStatusCode": true,
		"internal/apdeployapp.WriteKind": true, "internal/apdeployapp.WriteResult": true, "internal/apdeployapp.NextCode": true,
		"internal/apdeployapp.DeploymentState": true, "internal/apdeployapp.HumanStepCode": true,
		"internal/apdeployapp.ToolErrorCode": true,
	}
	var lines []string
	seen := map[string]string{}
	forEachProductionFile(t, func(rel string, parsed *ast.File) {
		dir := rel[:strings.LastIndex(rel, "/")+1]
		if dir != "internal/deployment/" && dir != "internal/apdeployapp/" {
			return
		}
		for _, decl := range parsed.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				ident, ok := value.Type.(*ast.Ident)
				if !ok || !types[strings.TrimSuffix(dir, "/")+"."+ident.Name] {
					continue
				}
				typed := strings.TrimSuffix(dir, "/") + "." + ident.Name
				code, ok := stringLiteral(value.Values[0])
				if !ok {
					// A conversion of the other package's constant.
					code = "(" + value.Names[0].Name + ")"
				}
				if other := seen[typed+code]; other != "" {
					t.Errorf("%s and %s are both %s %q", other, value.Names[0].Name, typed, code)
				}
				seen[typed+code] = value.Names[0].Name
				lines = append(lines, typed+" "+code)
			}
		}
	})
	slices.Sort(lines)
	got := strings.Join(lines, "\n") + "\n"
	if *updateCodesGolden {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update-apdeploy-codes)", err)
	}
	if got != string(want) {
		t.Fatalf("the codes differ from %s (run with -update-apdeploy-codes):\n%s", golden, got)
	}
}
