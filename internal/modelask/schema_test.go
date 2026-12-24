// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

func parseOne(t *testing.T, parameters string) (toolSchema, error) {
	t.Helper()
	schemas, err := parseToolSchemas([]jsonrpc.ChatTool{{Type: "function", Function: jsonrpc.ChatFunction{Name: "t", Parameters: json.RawMessage(parameters)}}})
	return schemas["t"], err
}

func TestSchemaChecksArguments(t *testing.T) {
	schema, err := parseOne(t, `{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"a file"},"last":{"type":"boolean"}}}`)
	if err != nil {
		t.Fatalf("parse = %v", err)
	}
	for _, tc := range []struct{ args, want string }{
		{`{"path":"a","last":true}`, ""},
		{`{"path":"a"}`, ""},
		{`{}`, `missing argument "path"`},
		{`{"path":1}`, `"path" is not a string`},
		{`{"path":null}`, `"path" is not a string`},
		{`{"path":"a","last":"yes"}`, `"last" is not a boolean`},
		{`{"path":"a","other":true}`, `unknown argument "other"`},
		{`{"path":"a"} {}`, `not a JSON object`},
		{`[]`, `not a JSON object`},
		{`null`, `not a JSON object`},
	} {
		args, err := objectArguments(tc.args)
		if err == nil {
			err = schema.check(args)
		}
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s = %v, want %q", tc.args, err, tc.want)
		}
	}
}

// A schema the loop cannot hold a model to is refused before any ask.
func TestSchemaRefusesWhatItCannotCheck(t *testing.T) {
	for _, parameters := range []string{
		`{"type":"object","properties":{"n":{"type":"number"}}}`,
		`{"type":"object","properties":{"n":{"type":"array"}}}`,
		`{"type":"object","properties":{"n":{"type":"string","enum":["a"]}}}`,
		`{"type":"object","properties":{"n":null}}`,
		`{"type":"object","properties":{},"required":["m"]}`,
		`{"type":"object","additionalProperties":true}`,
		`{"type":"array"}`,
	} {
		if _, err := parseOne(t, parameters); err == nil {
			t.Errorf("parse(%s) = nil, want it refused", parameters)
		}
	}
}

func TestAmountsInUnits(t *testing.T) {
	for amount, want := range map[string]string{"1500000": "1.5", "0": "0", "5": "0.000005", "1000000": "1", "012": "0.000012"} {
		if got := AmountText(amount, 6); got != want {
			t.Errorf("AmountText(%s, 6) = %s, want %s", amount, got, want)
		}
	}
	if got := AmountText("42", 0); got != "42" {
		t.Errorf("AmountText(42, 0) = %s", got)
	}
}
