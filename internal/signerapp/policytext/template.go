// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policytext

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
)

// A template is the document a key's own policy starts from: the node's
// default policy with the key filled in, so a key that gets a policy of its
// own starts from exactly what it was already doing. The template carries a
// comment saying so; apadmin removes comments before the document reaches
// the node, so a template applied unchanged is the default under the key's
// name. The shipped default stands in when no node is reachable, on an
// explicit request only.

// Template renders defaultDocument, a node default for role, as the starting
// document for key. key may be policy.DefaultKey to annotate the default
// itself. The default must decode for role.
func Template(role noderole.Role, key string, defaultDocument []byte) (string, error) {
	return keyedTemplate(role, key, string(defaultDocument), "default policy",
		fmt.Sprintf("// This node's default policy: the rulebook for every %s key without a\n// policy of its own. Every field is required. Comments are removed on apply.\n", role),
		fmt.Sprintf("// Policy for key %s, started from this node's default policy.\n// This file replaces the default for that key: every field is required,\n// nothing is inherited. Comments are removed on apply.\n", key))
}

// keyedTemplate renders body, which must decode as a node default for role,
// under defaultHeader as the default, or under keyHeader as key's policy
// with the key filled in. what names body in errors.
func keyedTemplate(role noderole.Role, key, body, what, defaultHeader, keyHeader string) (string, error) {
	if _, err := policy.DecodePolicyV1([]byte(body), policy.DefaultKey, role); err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	if key == policy.DefaultKey {
		return defaultHeader + body, nil
	}
	body, err := renameDocumentKey(body, policy.DefaultKey, key)
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return keyHeader + body, nil
}

// renameDocumentKey replaces the value from of body's one top-level "key"
// member with to, leaving every other byte as it was. A quote inside a JSON
// string is escaped, so the unescaped quote the pattern requires before
// "key" cannot occur inside a string value.
func renameDocumentKey(body, from, to string) (string, error) {
	pattern := regexp.MustCompile(`(^|[^\\])"key"\s*:\s*"` + regexp.QuoteMeta(from) + `"`)
	matches := pattern.FindAllStringIndex(body, -1)
	if len(matches) != 1 {
		return "", fmt.Errorf("document does not carry exactly one top-level \"key\" member %q", from)
	}
	match := matches[0]
	matched := body[match[0]:match[1]]
	// The match ends with the value; the character before "key" (or nothing
	// at the start of the text) and the member name stay as they were.
	value := strings.LastIndex(matched, `"`+from+`"`)
	return body[:match[0]] + matched[:value] + fmt.Sprintf("%q", to) + body[match[1]:], nil
}

// EmbeddedTemplate renders the shipped default for role as the starting
// document for key, for producers working with no node or store.
func EmbeddedTemplate(role noderole.Role, key string) (string, error) {
	def, err := policy.EmbeddedDefault(role)
	if err != nil {
		return "", err
	}
	return Template(role, key, def)
}
