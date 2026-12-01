// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policytext

import (
	"embed"
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
)

// A preset is a named starting document for one common intent, so an
// operator picks what a key should do instead of writing routes from
// nothing. Presets are starting text only: they change no policy semantics,
// and a preset goes through the same check, diff, and apply as any other
// document. Cosigner presets exist because the shipped cosigner default
// cosigns nothing, leaving every new key unusable until it gets routes.
// Signer presets give a stricter start than the shipped signer default,
// which allows every transaction type and leaves routing misses to the
// operator default. The two roles' presets share names but not meaning: a
// cosigner preset refuses every rekey it is asked to sign except rekey-guard's
// listed targets (a rekey to an account's listed address never asks it), a
// signer only rekeys to addresses it does not hold, and a signer's permitted
// transactions still follow User Auto-Approve.
//
// A preset may carry comments, removed on apply. Every preset applies as
// shipped: a value only the operator knows starts safe, as an empty address
// set that matches nothing or a cap the operator may change.

//go:embed presets/cosigner/*.jsonc presets/signer/*.jsonc
var presetFiles embed.FS

// Preset names one starting document and the intent it serves.
type Preset struct {
	Name    string
	Summary string
}

var cosignerPresets = []Preset{
	{Name: "deny-all", Summary: "Cosign nothing"},
	{Name: "rekey-guard", Summary: "Rekeys to the addresses you list, and no spend (for rekey-only cosigned accounts)"},
	{Name: "self-only", Summary: "Self-transfers only: opt-ins and self-payments; nothing leaves an account"},
	{Name: "listed-destinations", Summary: "Transfers to the addresses you list, and nowhere else"},
	{Name: "capped-any", Summary: "Transfers anywhere, refusing any ALGO transfer above the per-network cap (100 ALGO on mainnet)"},
	{Name: "any-transfer", Summary: "Transfers anywhere; no spend protection (testing)"},
}

var signerPresets = []Preset{
	{Name: "deny-all", Summary: "Sign nothing: every transaction is rejected"},
	{Name: "self-only", Summary: "Self-transfers only: opt-ins and self-payments; no other transaction type"},
	{Name: "listed-destinations", Summary: "Payments and asset transfers to the addresses you list; opt-ins need the sender listed"},
	{Name: "transfers-only", Summary: "Payments and asset transfers anywhere; every other transaction type is rejected"},
}

// SignerPresetNote is what every signer preset leaves as it was, for the
// preset listing and each signer preset's header: permitted transactions are
// not approved by the preset, a rekey to another key this signer holds can
// still be allowed, and only the fee is capped.
const SignerPresetNote = "Permitted transactions follow User Auto-Approve. Rekeying to another key held by this signer can still be allowed. These presets cap each transaction fee at 0.08 ALGO; transfer amounts are not capped."

// PresetNote is what a listing of role's presets says about every one of
// them, or "" when there is nothing to add.
func PresetNote(role noderole.Role) string {
	if role == noderole.RoleSigner {
		return SignerPresetNote
	}
	return ""
}

// Presets lists the presets for role, in the order to offer them. A role
// with no presets returns nil.
func Presets(role noderole.Role) []Preset {
	switch role {
	case noderole.RoleCosigner:
		return append([]Preset(nil), cosignerPresets...)
	case noderole.RoleSigner:
		return append([]Preset(nil), signerPresets...)
	}
	return nil
}

// PresetTemplate renders preset name for role as the starting document for
// key, or for the node default when key is policy.DefaultKey.
func PresetTemplate(role noderole.Role, name, key string) (string, error) {
	preset, data, err := PresetDocument(role, name)
	if err != nil {
		return "", err
	}
	body := string(data)
	var header string
	if key == policy.DefaultKey {
		header = fmt.Sprintf("// This node's default policy, from the %q preset:\n// %s.\n// It governs every %s key without a policy of its own. Every field is\n// required. Comments are removed on apply.\n", preset.Name, preset.Summary, role)
	} else {
		if body, err = renameDocumentKey(body, policy.DefaultKey, key); err != nil {
			return "", fmt.Errorf("preset %s: %w", preset.Name, err)
		}
		header = fmt.Sprintf("// Policy for key %s, from the %q preset:\n// %s.\n// This file replaces the default for that key: every field is required,\n// nothing is inherited. Comments are removed on apply.\n", key, preset.Name, preset.Summary)
	}
	if role == noderole.RoleSigner {
		header += "// " + strings.Join(wrapWords(SignerPresetNote, 74), "\n// ") + "\n"
	}
	return header + body, nil
}

// PresetDocument is preset name for role and its document as it ships, a
// node default with comments, without the header a template adds.
func PresetDocument(role noderole.Role, name string) (Preset, []byte, error) {
	preset, ok := findPreset(role, name)
	if !ok {
		var names []string
		for _, p := range Presets(role) {
			names = append(names, p.Name)
		}
		if len(names) == 0 {
			return Preset{}, nil, fmt.Errorf("there are no %s policy presets", role)
		}
		return Preset{}, nil, fmt.Errorf("unknown %s policy preset %q; expected one of %s", role, name, strings.Join(names, ", "))
	}
	data, err := presetFiles.ReadFile("presets/" + string(role) + "/" + preset.Name + ".jsonc")
	if err != nil {
		return Preset{}, nil, fmt.Errorf("read preset %s: %w", preset.Name, err)
	}
	return preset, data, nil
}

// IsBuiltInPresetName reports whether name is a built-in preset's on either
// role, which no node preset may take.
func IsBuiltInPresetName(name string) bool {
	for _, role := range []noderole.Role{noderole.RoleSigner, noderole.RoleCosigner} {
		if _, ok := findPreset(role, name); ok {
			return true
		}
	}
	return false
}

func findPreset(role noderole.Role, name string) (Preset, bool) {
	for _, p := range Presets(role) {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

// wrapWords breaks text into lines of at most width bytes at spaces.
func wrapWords(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
