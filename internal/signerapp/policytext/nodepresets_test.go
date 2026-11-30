// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policytext

import (
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
)

// nodePresetTestKey is a signer key's selector: an Algorand address.
var nodePresetTestKey = types.Address{1, 2, 3}.String()

func embeddedDefaultBody(t *testing.T) string {
	t.Helper()
	data, err := policy.EmbeddedDefault(noderole.RoleSigner)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A node preset starts the default as itself and a key under the key's
// name, each saying which preset it came from.
func TestNodePresetTemplate(t *testing.T) {
	body := embeddedDefaultBody(t)
	def, err := NodePresetTemplate(noderole.RoleSigner, "ops", body, policy.DefaultKey)
	if err != nil || !strings.HasSuffix(def, body) || !strings.Contains(def, `node's "ops" preset`) {
		t.Fatalf("default from a node preset = %v\n%s", err, def)
	}
	key, err := NodePresetTemplate(noderole.RoleSigner, "ops", body, nodePresetTestKey)
	if err != nil {
		t.Fatal(err)
	}
	stripped, err := StripComments([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.DecodePolicyV1(stripped, nodePresetTestKey, noderole.RoleSigner); err != nil {
		t.Fatalf("a key's policy from a node preset does not decode for the key: %v\n%s", err, key)
	}
	if _, err := NodePresetTemplate(noderole.RoleSigner, "broken", `{"format": "nothing"}`, nodePresetTestKey); err == nil || !strings.Contains(err.Error(), "node preset broken") {
		t.Fatalf("a preset that does not decode = %v, want refused", err)
	}
}

// A new node preset started from a key's policy is stored as a default: the
// key member, and only it, takes "default".
func TestNodePresetDraftStoresAKeysPolicyAsADefault(t *testing.T) {
	keyDoc := strings.Replace(embeddedDefaultBody(t), `"key": "default"`, `"key": "`+nodePresetTestKey+`"`, 1)
	keyDoc = strings.Replace(keyDoc, `"description": "`, `"description": "\"key\": \"`+nodePresetTestKey+`\" `, 1)
	draft, err := NodePresetDraft("key "+nodePresetTestKey+"'s policy", keyDoc, nodePresetTestKey)
	if err != nil {
		t.Fatal(err)
	}
	stripped, err := StripComments([]byte(draft))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.DecodePolicyV1(stripped, policy.DefaultKey, noderole.RoleSigner); err != nil {
		t.Fatalf("the draft does not decode as a default: %v\n%s", err, draft)
	}
	if !strings.Contains(draft, `\"key\": \"`+nodePresetTestKey) || !strings.Contains(draft, "started from key "+nodePresetTestKey) {
		t.Fatalf("the draft changed the description or lost where it came from:\n%s", draft)
	}
	body := embeddedDefaultBody(t)
	if draft, err := NodePresetDraft("the node default", body, policy.DefaultKey); err != nil || !strings.HasSuffix(draft, body) {
		t.Fatalf("a draft from a default = %v\n%s", err, draft)
	}
	if _, err := NodePresetDraft("a document", `{"key": "other"}`, nodePresetTestKey); err == nil {
		t.Fatal("a draft from a document without the key's member was accepted")
	}
}
