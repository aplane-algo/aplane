// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policytext

import (
	"fmt"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
)

// A node preset is starting text an operator saved on the node, stored as a
// node default. A policy started from one gets a full copy, so changing or
// deleting the preset later changes no policy. The texts here carry a
// comment saying where they came from; comments are removed before a
// document reaches the node.

// NodePresetTemplate renders node preset name, whose document is body, as
// the starting document for key, or for the node default when key is
// policy.DefaultKey. The document must decode as a node default for role.
func NodePresetTemplate(role noderole.Role, name, body, key string) (string, error) {
	return keyedTemplate(role, key, body, "node preset "+name,
		fmt.Sprintf("// This node's default policy, from the node's %q preset.\n// It governs every %s key without a policy of its own. Every field is\n// required. Comments are removed on apply.\n", name, role),
		fmt.Sprintf("// Policy for key %s, from the node's %q preset.\n// This file replaces the default for that key: every field is required,\n// nothing is inherited. Comments are removed on apply.\n", key, name))
}

// NodePresetDraft renders body, the document of key (policy.DefaultKey for
// the node default or a preset) that from describes, as the starting text of
// a new node preset. A preset is stored as a node default, so a key's policy
// takes the key "default".
func NodePresetDraft(from, body, key string) (string, error) {
	if key != policy.DefaultKey {
		var err error
		if body, err = renameDocumentKey(body, key, policy.DefaultKey); err != nil {
			return "", fmt.Errorf("%s: %w", from, err)
		}
	}
	header := fmt.Sprintf("// A node preset, started from %s.\n// Comments are removed on save.\n", from)
	return header + body, nil
}
