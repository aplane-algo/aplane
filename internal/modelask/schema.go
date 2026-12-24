// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// toolSchema is the part of JSON Schema the tools use: an object of named
// strings and booleans, some required. A keyword the loop does not check is
// refused, so a schema never promises the model a constraint nobody enforces.
type toolSchema struct {
	Type       string                    `json:"type"`
	Properties map[string]toolSchemaProp `json:"properties"`
	Required   []string                  `json:"required"`
}

type toolSchemaProp struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

func parseToolSchemas(tools []jsonrpc.ChatTool) (map[string]toolSchema, error) {
	schemas := make(map[string]toolSchema, len(tools))
	for _, tool := range tools {
		decoder := json.NewDecoder(bytes.NewReader(tool.Function.Parameters))
		decoder.DisallowUnknownFields()
		var schema toolSchema
		if err := decoder.Decode(&schema); err != nil {
			return nil, fmt.Errorf("tool %s: schema: %w", tool.Function.Name, err)
		}
		if schema.Type != "object" {
			return nil, fmt.Errorf("tool %s: schema type %q, not object", tool.Function.Name, schema.Type)
		}
		for name, prop := range schema.Properties {
			if prop.Type != "string" && prop.Type != "boolean" {
				return nil, fmt.Errorf("tool %s: property %s has type %q", tool.Function.Name, name, prop.Type)
			}
		}
		for _, name := range schema.Required {
			if _, ok := schema.Properties[name]; !ok {
				return nil, fmt.Errorf("tool %s: required property %s is not defined", tool.Function.Name, name)
			}
		}
		if _, dup := schemas[tool.Function.Name]; dup {
			return nil, fmt.Errorf("tool %s is defined twice", tool.Function.Name)
		}
		schemas[tool.Function.Name] = schema
	}
	return schemas, nil
}

// check holds a call's arguments to the schema: none unknown or missing, and
// each of its type.
func (s toolSchema) check(args map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(args)) {
		prop, ok := s.Properties[name]
		if !ok {
			return fmt.Errorf("unknown argument %q", name)
		}
		switch prop.Type {
		case "string":
			if _, ok := args[name].(string); !ok {
				return fmt.Errorf("argument %q is not a string", name)
			}
		case "boolean":
			if _, ok := args[name].(bool); !ok {
				return fmt.Errorf("argument %q is not a boolean", name)
			}
		}
	}
	for _, name := range s.Required {
		if _, ok := args[name]; !ok {
			return fmt.Errorf("missing argument %q", name)
		}
	}
	return nil
}
