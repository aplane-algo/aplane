// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package yamledit changes a YAML file in place through its node tree, so the
// comments, order and entries a person wrote survive an edit.
package yamledit

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"gopkg.in/yaml.v3"
)

// LoadDocument reads the YAML document at path. A missing or blank file is an
// empty mapping.
func LoadDocument(path string) (*yaml.Node, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyDocument(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read YAML file %s: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return emptyDocument(), nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse YAML file %s: %w", path, err)
	}
	return &doc, nil
}

func emptyDocument() *yaml.Node {
	return &yaml.Node{
		Kind: yaml.DocumentNode,
		Content: []*yaml.Node{{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
		}},
	}
}

// DocumentMapping is the top-level mapping of doc, which must be one.
func DocumentMapping(doc *yaml.Node) (*yaml.Node, error) {
	if doc.Kind == 0 {
		*doc = *emptyDocument()
	}
	if doc.Kind != yaml.DocumentNode {
		return nil, fmt.Errorf("YAML root must be a document")
	}
	if len(doc.Content) == 0 {
		doc.Content = append(doc.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML root must be a mapping")
	}
	return root, nil
}

// EnsureMapping is parent's mapping under key, added when absent. It reports
// whether it added one.
func EnsureMapping(parent *yaml.Node, key string) (*yaml.Node, bool, error) {
	value := MappingValue(parent, key)
	if value == nil {
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		parent.Content = append(parent.Content, StringNode(key, 0), node)
		return node, true, nil
	}
	if value.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("%s must be a mapping", key)
	}
	return value, false, nil
}

// EnsureSequence is parent's sequence under key, added when absent. A null
// value, which a decoder reads as an empty list, becomes an empty sequence.
// It reports whether it added or replaced the value.
func EnsureSequence(parent *yaml.Node, key string) (*yaml.Node, bool, error) {
	value := MappingValue(parent, key)
	if value == nil {
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		parent.Content = append(parent.Content, StringNode(key, 0), node)
		return node, true, nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
		*value = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", LineComment: value.LineComment}
		return value, true, nil
	}
	if value.Kind != yaml.SequenceNode {
		return nil, false, fmt.Errorf("%s must be a sequence", key)
	}
	return value, false, nil
}

// MappingValue is parent's value under key, or nil.
func MappingValue(parent *yaml.Node, key string) *yaml.Node {
	if parent == nil || parent.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			return parent.Content[i+1]
		}
	}
	return nil
}

// SetScalar sets parent's value under key to the string value in style. It
// reports whether anything changed.
func SetScalar(parent *yaml.Node, key, value string, style yaml.Style) bool {
	existing := MappingValue(parent, key)
	if existing == nil {
		parent.Content = append(parent.Content, StringNode(key, 0), StringNode(value, style))
		return true
	}
	if existing.Kind != yaml.ScalarNode || existing.Value != value || existing.Tag != "!!str" {
		*existing = *StringNode(value, style)
		return true
	}
	if style != 0 && existing.Style != style {
		existing.Style = style
		return true
	}
	return false
}

// StringNode is a string scalar.
func StringNode(value string, style yaml.Style) *yaml.Node {
	return &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: value,
		Style: style,
	}
}

// SequenceContains reports whether seq has a scalar item equal to value.
func SequenceContains(seq *yaml.Node, value string) bool {
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && item.Value == value {
			return true
		}
	}
	return false
}

// WriteDocument encodes doc with two-space indents and replaces path with it
// (fsutil.ReplaceFile).
func WriteDocument(path string, doc *yaml.Node, mode os.FileMode) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return fmt.Errorf("marshal YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("marshal YAML: %w", err)
	}
	return fsutil.ReplaceFile(path, buf.Bytes(), mode)
}
