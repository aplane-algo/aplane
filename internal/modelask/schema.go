// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// toolSchema is the part of JSON Schema the hosts' tools use: an object of
// named properties, some required, or a map whose values share one schema;
// an array whose items share one; a string; a boolean; and an integer with
// a least value. A keyword the loop does not check is refused, so a schema
// never promises the model a constraint nobody enforces.
type toolSchema struct {
	Type        string                 `json:"type"`
	Description string                 `json:"description"`
	Properties  map[string]*toolSchema `json:"properties"`
	Required    []string               `json:"required"`
	// AdditionalProperties is false, or absent, for an object of its
	// properties alone, or the schema of every value of a map.
	AdditionalProperties json.RawMessage `json:"additionalProperties"`
	Items                *toolSchema     `json:"items"`
	Minimum              *json.Number    `json:"minimum"`

	// values is AdditionalProperties parsed, for a map.
	values *toolSchema
}

func parseToolSchemas(tools []jsonrpc.ChatTool) (map[string]*toolSchema, error) {
	schemas := make(map[string]*toolSchema, len(tools))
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
		if err := schema.parse(""); err != nil {
			return nil, fmt.Errorf("tool %s: %w", tool.Function.Name, err)
		}
		if _, dup := schemas[tool.Function.Name]; dup {
			return nil, fmt.Errorf("tool %s is defined twice", tool.Function.Name)
		}
		schemas[tool.Function.Name] = &schema
	}
	return schemas, nil
}

// parse checks the schema at, a property's path, and its parts: each
// keyword belongs to its type.
func (s *toolSchema) parse(at string) error {
	where := "the schema"
	if at != "" {
		where = "property " + at
	}
	object := s.Properties != nil || s.Required != nil || s.AdditionalProperties != nil
	switch {
	case s.Type != "object" && object, s.Type != "array" && s.Items != nil, s.Type != "integer" && s.Minimum != nil:
		return fmt.Errorf("%s of type %q has a keyword of another type", where, s.Type)
	}
	switch s.Type {
	case "string", "boolean":
		return nil
	case "integer":
		if s.Minimum != nil {
			if _, ok := integer(*s.Minimum); !ok {
				return fmt.Errorf("%s has minimum %s, not an integer", where, *s.Minimum)
			}
		}
		return nil
	case "array":
		if s.Items == nil {
			return fmt.Errorf("%s is an array without items", where)
		}
		return s.Items.parse(at + "[]")
	case "object":
		return s.parseObject(at, where)
	}
	return fmt.Errorf("%s has type %q", where, s.Type)
}

func (s *toolSchema) parseObject(at, where string) error {
	if values := s.AdditionalProperties; len(values) > 0 && string(values) != "false" {
		decoder := json.NewDecoder(bytes.NewReader(values))
		decoder.DisallowUnknownFields()
		var schema toolSchema
		if err := decoder.Decode(&schema); err != nil {
			return fmt.Errorf("%s: additionalProperties is false or a schema: %w", where, err)
		}
		if len(s.Properties) > 0 || len(s.Required) > 0 {
			return fmt.Errorf("%s is a map with named properties", where)
		}
		s.values = &schema
		return schema.parse(at + ".*")
	}
	for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
		if s.Properties[name] == nil {
			return fmt.Errorf("%s: property %s has no schema", where, name)
		}
		if err := s.Properties[name].parse(join(at, name)); err != nil {
			return err
		}
	}
	for _, name := range s.Required {
		if _, ok := s.Properties[name]; !ok {
			return fmt.Errorf("required property %s is not defined", join(at, name))
		}
	}
	return nil
}

func join(at, name string) string {
	if at == "" {
		return name
	}
	return at + "." + name
}

// integer is n's value when n is written as an integer.
func integer(n json.Number) (*big.Int, bool) {
	return new(big.Int).SetString(string(n), 10)
}

// check decodes a call's arguments, a JSON object, and checks them against
// the schema: no unknown or missing properties, and each of its type.
// Numbers are kept as they were written, as json.Number.
func (s *toolSchema) check(arguments string) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(arguments))
	decoder.UseNumber()
	var args map[string]any
	if err := decoder.Decode(&args); err != nil || args == nil {
		return nil, errors.New("arguments are not a JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("arguments are not a JSON object")
	}
	if err := s.checkValue("", args); err != nil {
		return nil, err
	}
	return args, nil
}

func (s *toolSchema) checkValue(at string, value any) error {
	switch s.Type {
	case "string":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("argument %q is not a string", at)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("argument %q is not a boolean", at)
		}
	case "integer":
		return s.checkInteger(at, value)
	case "array":
		items, ok := value.([]any)
		if !ok {
			return fmt.Errorf("argument %q is not an array", at)
		}
		for i, item := range items {
			if err := s.Items.checkValue(fmt.Sprintf("%s[%d]", at, i), item); err != nil {
				return err
			}
		}
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("argument %q is not an object", at)
		}
		return s.checkObject(at, object)
	}
	return nil
}

func (s *toolSchema) checkInteger(at string, value any) error {
	number, ok := value.(json.Number)
	if !ok {
		return fmt.Errorf("argument %q is not an integer", at)
	}
	n, ok := integer(number)
	if !ok {
		return fmt.Errorf("argument %q is not an integer", at)
	}
	if s.Minimum != nil {
		// parse checked the minimum.
		least, _ := integer(*s.Minimum)
		if n.Cmp(least) < 0 {
			return fmt.Errorf("argument %q is less than %s", at, least)
		}
	}
	return nil
}

func (s *toolSchema) checkObject(at string, object map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(object)) {
		value := object[name]
		if s.values != nil {
			if err := s.values.checkValue(join(at, name), value); err != nil {
				return err
			}
			continue
		}
		prop, ok := s.Properties[name]
		if !ok {
			return fmt.Errorf("unknown argument %q", join(at, name))
		}
		if err := prop.checkValue(join(at, name), value); err != nil {
			return err
		}
	}
	for _, name := range s.Required {
		if _, ok := object[name]; !ok {
			return fmt.Errorf("missing argument %q", join(at, name))
		}
	}
	return nil
}
