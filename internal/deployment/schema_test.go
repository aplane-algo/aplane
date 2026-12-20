// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployment

import (
	"reflect"
	"strings"
	"testing"
)

// The fields of aplane.deployment.v1. The file is strict YAML, so a field
// removed or renamed refuses files that have it: that takes a new schema.
const schemaFields = `
assets[].asset_id plain decimal integer
assets[].network string
assets[].node string
keys.*.boundary string
keys.*.expected_selector string
keys.*.key_type string
keys.*.parameters.* string or list of strings
keys.*.policy string
nodes.*.default string
nodes.*.endpoint string
nodes.*.role string
references[].name string
references[].node string
references[].witness string
rekeys[].account string
rekeys[].network string
rekeys[].to string
schema string
`

func TestSchemaFieldsAreGolden(t *testing.T) {
	fields := map[string]string{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		switch {
		case typ == reflect.TypeFor[Value]():
			fields[path] = "string or list of strings"
		case typ == reflect.TypeFor[assetNumber]():
			fields[path] = "plain decimal integer"
		case typ.Kind() == reflect.Struct:
			for i := range typ.NumField() {
				field := typ.Field(i)
				name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
				walk(strings.TrimPrefix(path+"."+name, "."), field.Type)
			}
		case typ.Kind() == reflect.Map:
			walk(path+".*", typ.Elem())
		case typ.Kind() == reflect.Slice:
			walk(path+"[]", typ.Elem())
		default:
			fields[path] = typ.String()
		}
	}
	walk("", reflect.TypeFor[fileDocument]())
	var got strings.Builder
	got.WriteString("\n")
	for _, path := range sortedNames(fields) {
		got.WriteString(path + " " + fields[path] + "\n")
	}
	if got.String() != schemaFields {
		t.Fatalf("schema fields:\n%s\nwant:\n%s", got.String(), schemaFields)
	}
}
