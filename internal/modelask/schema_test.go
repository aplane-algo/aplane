// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// deploySchema has every kind of property apdeploy's tools take: an array
// of objects, an object, a map, an integer with a least value, an array
// of strings and a boolean.
const deploySchema = `{"type":"object","additionalProperties":false,"required":["files"],"properties":{
 "files":{"type":"array","description":"files","items":{"type":"object","additionalProperties":false,"required":["path","content"],
   "properties":{"path":{"type":"string"},"content":{"type":"string"}}}},
 "asset":{"type":"object","additionalProperties":false,"required":["network","asset_id"],
   "properties":{"network":{"type":"string"},"asset_id":{"type":"integer","minimum":0}}},
 "parameters":{"type":"object","additionalProperties":{"type":"string"}},
 "paths":{"type":"array","items":{"type":"string"}},
 "held":{"type":"boolean"}}}`

func parseOne(t *testing.T, parameters string) (*toolSchema, error) {
	t.Helper()
	schemas, err := parseToolSchemas([]jsonrpc.ChatTool{{Type: "function", Function: jsonrpc.ChatFunction{Name: "t", Parameters: json.RawMessage(parameters)}}})
	if err != nil {
		return nil, err
	}
	return schemas["t"], nil
}

// checkArgs is a call's arguments checked as the loop checks them.
func checkArgs(schema *toolSchema, arguments string) (map[string]any, error) {
	args, err := objectArguments(arguments)
	if err != nil {
		return nil, err
	}
	return args, schema.checkValue("", args)
}

func TestSchemaChecksArgumentsOfEveryKind(t *testing.T) {
	schema, err := parseOne(t, deploySchema)
	if err != nil {
		t.Fatalf("parse = %v", err)
	}
	good := `{"files":[{"path":"a.yaml","content":"x"}],"asset":{"network":"localnet","asset_id":12},` +
		`"parameters":{"spend_effects":"pay"},"paths":["a.yaml"],"held":true}`
	args, err := checkArgs(schema, good)
	if err != nil {
		t.Fatalf("checkArgs(good) = %v", err)
	}
	if id := args["asset"].(map[string]any)["asset_id"]; id != json.Number("12") {
		t.Fatalf("asset_id = %#v, want the number as written", id)
	}
	if _, err := checkArgs(schema, `{"files":[],"asset":{"network":"n","asset_id":0}}`); err != nil {
		t.Fatalf("the least value is refused: %v", err)
	}
	for _, tc := range []struct{ args, want string }{
		{`{}`, `missing argument "files"`},
		{`{"files":{}}`, `"files" is not an array`},
		{`{"files":[1]}`, `"files[0]" is not an object`},
		{`{"files":[{"path":"a"}]}`, `missing argument "files[0].content"`},
		{`{"files":[{"path":"a","content":"x","mode":"0600"}]}`, `unknown argument "files[0].mode"`},
		{`{"files":[{"path":1,"content":"x"}]}`, `"files[0].path" is not a string`},
		{`{"files":[],"asset":{"network":"n"}}`, `missing argument "asset.asset_id"`},
		{`{"files":[],"asset":{"network":"n","asset_id":"12"}}`, `"asset.asset_id" is not an integer`},
		{`{"files":[],"asset":{"network":"n","asset_id":1.5}}`, `"asset.asset_id" is not an integer`},
		{`{"files":[],"asset":{"network":"n","asset_id":1e3}}`, `"asset.asset_id" is not an integer`},
		{`{"files":[],"asset":{"network":"n","asset_id":-1}}`, `"asset.asset_id" is less than 0`},
		{`{"files":[],"parameters":{"x":1}}`, `"parameters.x" is not a string`},
		{`{"files":[],"parameters":[]}`, `"parameters" is not an object`},
		{`{"files":[],"paths":["a",null]}`, `"paths[1]" is not a string`},
		{`{"files":[],"held":"yes"}`, `"held" is not a boolean`},
		{`{"files":[],"other":true}`, `unknown argument "other"`},
		{`{"files":[]} {}`, `not a JSON object`},
		{`[]`, `not a JSON object`},
		{`null`, `not a JSON object`},
	} {
		if _, err := checkArgs(schema, tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("checkArgs(%s) = %v, want %q", tc.args, err, tc.want)
		}
	}
}

// A schema the loop cannot hold a model to is refused before any ask.
func TestSchemaRefusesWhatItCannotCheck(t *testing.T) {
	for _, parameters := range []string{
		`{"type":"object","properties":{"n":{"type":"number"}}}`,
		`{"type":"object","properties":{"n":{"type":"string","minimum":0}}}`,
		`{"type":"object","properties":{"n":{"type":"string","items":{"type":"string"}}}}`,
		`{"type":"object","properties":{"n":{"type":"array","properties":{}}}}`,
		`{"type":"object","properties":{"n":{"type":"array"}}}`,
		`{"type":"object","properties":{"n":{"type":"array","items":{"type":"number"}}}}`,
		`{"type":"object","properties":{"n":{"type":"integer","minimum":0.5}}}`,
		`{"type":"object","properties":{"n":{"type":"integer","maximum":5}}}`,
		`{"type":"object","properties":{"n":{"type":"string","enum":["a"]}}}`,
		`{"type":"object","properties":{"n":null}}`,
		`{"type":"object","properties":{"n":{"type":"object","properties":{},"required":["m"]}}}`,
		`{"type":"object","properties":{"n":{"type":"object","additionalProperties":true}}}`,
		`{"type":"object","properties":{"n":{"type":"object","additionalProperties":null}}}`,
		`{"type":"object","properties":{"n":{"type":"object","additionalProperties":{"type":"number"}}}}`,
		`{"type":"object","properties":{"n":{"type":"object","additionalProperties":{"type":"string","x":1}}}}`,
		`{"type":"object","properties":{"n":{"type":"object","properties":{"m":{"type":"string"}},"additionalProperties":{"type":"string"}}}}`,
		`{"type":"object","properties":{"n":{"type":"object","required":["m"],"additionalProperties":{"type":"string"}}}}`,
		`{"type":"object","additionalProperties":true}`,
		`{"type":"array","items":{"type":"string"}}`,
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
	for text, want := range map[string]uint64{"1": 1000000, "0.25": 250000, ".5": 500000, "2.": 2000000, "0.000001": 1, "0": 0} {
		if got, err := ParseAmount(text, 6); err != nil || got != want {
			t.Errorf("ParseAmount(%s, 6) = %d, %v, want %d", text, got, err, want)
		}
	}
	for _, text := range []string{"", ".", "-1", "1e3", "0.0000001", "1,5", "18446744073709551616", "99999999999999.5"} {
		if _, err := ParseAmount(text, 6); err == nil {
			t.Errorf("ParseAmount(%q, 6) = nil error", text)
		}
	}
}
