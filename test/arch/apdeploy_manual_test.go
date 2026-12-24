// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/pkg/policyschema"
)

var quotedWord = regexp.MustCompile("`([a-z][a-z0-9_]*)`")

// manualTables are the manual's tables by their header, with " #2" and so on
// for a header used again, each as the words its rows' first cells quote.
func manualTables(manual string) map[string][]string {
	tables := map[string][]string{}
	lines := strings.Split(manual, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "|---") {
			continue
		}
		name := lines[i-1]
		for n := 2; tables[name] != nil; n++ {
			name = fmt.Sprintf("%s #%d", lines[i-1], n)
		}
		for _, row := range lines[i+1:] {
			if !strings.HasPrefix(row, "|") {
				break
			}
			first, _, _ := strings.Cut(row[1:], " | ")
			for _, word := range quotedWord.FindAllStringSubmatch(first, -1) {
				tables[name] = append(tables[name], word[1])
			}
		}
	}
	return tables
}

// agentCodes are the codes of testdata/apdeploy_codes.golden by type.
func agentCodes(t *testing.T) map[string][]string {
	t.Helper()
	golden, err := os.ReadFile("testdata/apdeploy_codes.golden")
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]string{}
	for line := range strings.Lines(string(golden)) {
		kind, code, _ := strings.Cut(strings.TrimSpace(line), " ")
		if code == "(WarningNamesAuthorizer)" {
			code = string(deployment.WarningNamesAuthorizer)
		}
		codes[kind[strings.LastIndex(kind, "/")+1:]] = append(codes[kind[strings.LastIndex(kind, "/")+1:]], code)
	}
	return codes
}

// changeStates are the states a node gives a change.
func changeStates(t *testing.T) []string {
	t.Helper()
	var states []string
	forEachProductionFile(t, func(rel string, parsed *ast.File) {
		if rel != "pkg/signerapi/changes.go" {
			return
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if value, ok := node.(*ast.ValueSpec); ok && strings.HasPrefix(value.Names[0].Name, "ChangeState") {
				state, _ := stringLiteral(value.Values[0])
				states = append(states, state)
			}
			return true
		})
	})
	slices.Sort(states)
	return states
}

// Each tool, and each code an assistant reads, has its row in the manual, and
// the manual has no row for anything else.
func TestApdeployMCPManualListsEveryToolAndCode(t *testing.T) {
	manual := readManual(t)
	tables := manualTables(manual)
	codes := agentCodes(t)
	join := func(kinds ...string) (all []string) {
		for _, kind := range kinds {
			if codes[kind] == nil {
				t.Fatalf("no codes of %s", kind)
			}
			all = append(all, codes[kind]...)
		}
		slices.Sort(all)
		return slices.Compact(all)
	}
	var tools []string
	for _, tool := range new(apdeployapp.Toolset).Tools() {
		tools = append(tools, tool.Name)
		marked := strings.Contains(manual, "| `"+tool.Name+"` * |")
		if marked == tool.ReadOnly {
			t.Errorf("%s: marked as a tool that writes = %v", tool.Name, marked)
		}
	}
	slices.Sort(tools)
	const codeMeaning = "| Code | Meaning |"
	for table, want := range map[string][]string{
		"| Tool | Use |":             tools,
		"| Code | Meaning | Do |":    slices.DeleteFunc(join("apdeployapp.ToolErrorCode", "apdeployapp.NodeStatusCode"), func(code string) bool { return code == "ok" }),
		"| Code | Refused |":         join("deployment.Code"),
		"| Kind | Brings about |":    join("apdeployapp.OpKind"),
		"| Status | Meaning |":       join("apdeployapp.OpStatus"),
		"| State | Meaning |":        join("apdeployapp.DeploymentState"),
		"| Code | Who | Does what |": join("apdeployapp.NextCode"),
		codeMeaning:                  join("apdeployapp.OpCode"),
		"| Result | Meaning |":       join("apdeployapp.WriteResult"),
		"| Change | Meaning |":       changeStates(t),
		codeMeaning + " #2":          join("apdeployapp.UnresolvedCode"),
		codeMeaning + " #3":          join("apdeployapp.WarningCode", "deployment.WarningCode"),
		"| Code | Step |":            join("apdeployapp.HumanStepCode"),
	} {
		got := slices.Clone(tables[table])
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s\n lists %q\n want  %q", table, got, want)
		}
	}
}

func readManual(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "USER_APDEPLOY_MCP_MANUAL.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// deploymentFields are the fields of a deployment file, whose shape
// internal/deployment keeps to itself.
func deploymentFields(t *testing.T) map[string]bool {
	t.Helper()
	fields := map[string]bool{}
	forEachProductionFile(t, func(rel string, parsed *ast.File) {
		if !strings.HasPrefix(rel, "internal/deployment/") {
			return
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if field, ok := node.(*ast.Field); ok && field.Tag != nil {
				if name, _, _ := strings.Cut(reflect.StructTag(strings.Trim(field.Tag.Value, "`")).Get("yaml"), ","); name != "" {
					fields[name] = true
				}
			}
			return true
		})
	})
	if !fields["expected_selector"] {
		t.Fatalf("no deployment fields found: %v", fields)
	}
	return fields
}

// yamlFields are the fields of t's YAML form, and of the structs in it.
func yamlFields(t reflect.Type, fields map[string]bool) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		yamlFields(t.Elem(), fields)
	case reflect.Struct:
		for field := range t.Fields() {
			if name, _, _ := strings.Cut(field.Tag.Get("yaml"), ","); name != "" {
				fields[name] = true
				yamlFields(field.Type, fields)
			}
		}
	}
}

// jsonFields are the fields of t's JSON form, and of the structs in it.
func jsonFields(t reflect.Type, fields map[string]bool) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		jsonFields(t.Elem(), fields)
	case reflect.Struct:
		for field := range t.Fields() {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name != "" {
				fields[name] = true
			}
			if name != "" || field.Anonymous {
				jsonFields(field.Type, fields)
			}
		}
	}
}

// schemaWords are the fields a JSON Schema names, and with values, the strings
// it takes.
func schemaWords(schema any, fields, values map[string]bool) {
	switch s := schema.(type) {
	case map[string]any:
		properties, _ := s["properties"].(map[string]any)
		for name := range properties {
			fields[name] = true
		}
		for _, value := range append(asList(s["enum"]), s["const"]) {
			if text, ok := value.(string); ok {
				values[text] = true
			}
		}
		for _, part := range s {
			schemaWords(part, fields, values)
		}
	case []any:
		for _, part := range s {
			schemaWords(part, fields, values)
		}
	}
}

func asList(v any) []any {
	list, _ := v.([]any)
	return list
}

// fileFields are the fields of the files an assistant writes: a deployment, a
// boundary file and a policy document.
func fileFields(t *testing.T) (fields, values map[string]bool) {
	t.Helper()
	fields, values = deploymentFields(t), map[string]bool{}
	yamlFields(reflect.TypeFor[boundary.File](), fields)
	var schema any
	if err := json.Unmarshal(policyschema.SchemaV1, &schema); err != nil {
		t.Fatal(err)
	}
	schemaWords(schema, fields, values)
	return fields, values
}

// Every field of the files an assistant writes is named in the manual, and
// every word the manual quotes in lower case is one the code has: a tool or a
// parameter of one, a code, a field of a file or a result, or a value a field
// takes.
func TestApdeployMCPManualNamesEveryFieldAndNoOther(t *testing.T) {
	manual := readManual(t)
	fields, known := fileFields(t)
	for name := range fields {
		if !strings.Contains(manual, "`"+name+"`") {
			t.Errorf("the manual does not name the field %s", name)
		}
	}
	maps.Copy(known, fields)
	for _, list := range agentCodes(t) {
		for _, code := range list {
			known[code] = true
		}
	}
	for _, state := range changeStates(t) {
		known[state] = true
	}
	for _, tool := range new(apdeployapp.Toolset).Tools() {
		known[tool.Name] = true
		var schema any
		if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
			t.Fatal(err)
		}
		schemaWords(schema, known, known)
	}
	for _, result := range []reflect.Type{
		reflect.TypeFor[apdeployapp.ToolError](), reflect.TypeFor[apdeployapp.StatusResult](), reflect.TypeFor[apdeployapp.DeploymentStatus](),
		reflect.TypeFor[apdeployapp.ApplyResult](), reflect.TypeFor[policyauthor.CheckReport](),
		reflect.TypeFor[apdeployapp.NamesResult](), reflect.TypeFor[netlang.Description](),
	} {
		jsonFields(result, known)
	}
	for _, fact := range policy.ExternalFacts {
		known[fact.Name] = true
	}
	for _, word := range []string{
		// What a node calls an agent's changes, and a try's outcomes.
		"review", "direct", "approve", "default", "conditional_approve", string(policyauthor.SeverityError), string(policyauthor.SeverityWarning),
		// Boundary values.
		boundary.RecipientScopeAny, boundary.EncodingAuto, boundary.EncodingInline, boundary.EncodingMerkle,
		boundary.RekeyRefused, boundary.RekeySpendingKey, boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned,
		boundary.CosignerScopeAll, boundary.CosignerScopeRekeyOnly, boundary.ParameterRecipientScope, "asset_opt_in",
		// Programs, and words of a file's own.
		"apdeploy", "apadmin", "apshell", "inherit", "anyone", "vault", "control", "algo", "true",
	} {
		known[word] = true
	}
	for _, word := range quotedWord.FindAllStringSubmatch(manual, -1) {
		if !known[word[1]] {
			t.Errorf("the manual quotes %q, which is no tool, code, field or value", word[1])
		}
	}
}
