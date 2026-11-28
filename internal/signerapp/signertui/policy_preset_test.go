// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
)

// On a cosigner node, e on a key that follows the default offers the
// presets; choosing one opens the editor on the preset under the key's name
// without asking the daemon for anything, and the edit is new for the key.
func TestPolicyPresetPickOpensPresetForKeyOnTheDefault(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m.width, m.height = 120, 40
	m = selectKeyA(t, m)
	m, cmd := pressPolicyKey(t, m, "e")
	if m.viewState != ViewPolicyPresetPick || cmd != nil {
		t.Fatalf("e on a cosigner key on the default: view %v cmd %v, want the picker", m.viewState, cmd)
	}
	rendered := stripANSI(m.renderPolicyPresetPick())
	presets := policytext.Presets(noderole.RoleCosigner)
	if m.policies.presetPick.row.key != policyViewKeyA {
		t.Fatalf("picker for %q, want key A", m.policies.presetPick.row.key)
	}
	for _, want := range []string{"Start from the node default", presets[0].Name, presets[len(presets)-1].Name} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("picker missing %q:\n%s", want, rendered)
		}
	}
	index := -1
	for i, p := range presets {
		if p.Name == "self-only" {
			index = i
		}
	}
	if index < 0 {
		t.Fatal("no self-only preset")
	}
	for i := 0; i <= index; i++ {
		m, _ = pressPolicyKey(t, m, "down")
	}
	m, cmd = pressPolicyKey(t, m, "enter")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || edit.loading || cmd != nil || edit.key != policyViewKeyA || !edit.isNew {
		t.Fatalf("enter on self-only: view %v edit key %q loading %v isNew %v cmd %v", m.viewState, edit.key, edit.loading, edit.isNew, cmd)
	}
	want, err := policytext.PresetTemplate(noderole.RoleCosigner, "self-only", policyViewKeyA)
	if err != nil {
		t.Fatal(err)
	}
	// The form holds the preset's document; its comments are removed.
	if !sameJSON(t, string(policyJSONBytes(want)), policyEditText(m)) {
		t.Fatalf("editor text is not the self-only preset under key A:\n%s", policyEditText(m))
	}
	// The hint names the preset; it must not claim the text is the node default.
	rendered = stripANSI(m.renderPolicyEdit())
	if edit.preset != "self-only" || !strings.Contains(rendered, `Started from the "self-only" preset`) || strings.Contains(rendered, "node default") {
		t.Fatalf("editor hint for a preset (preset %q):\n%s", edit.preset, rendered)
	}
}

// The first choice is what e opened before presets existed: for a key on the
// default, the node default with the key filled in, fetched from the daemon.
func TestPolicyPresetPickFirstChoiceKeepsTheOldPath(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m = selectKeyA(t, m)
	m, _ = pressPolicyKey(t, m, "e")
	m, _ = pressPolicyKey(t, m, "up")
	m, cmd := pressPolicyKey(t, m, "enter")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || !edit.loading || edit.templateFor != policyViewKeyA || cmd == nil {
		t.Fatalf("first choice: view %v edit %+v cmd %v, want the default requested", m.viewState, edit, cmd)
	}
}

// The node default also offers the presets, with "Edit the current policy"
// first; esc goes back to the list with nothing changed.
func TestPolicyPresetPickForTheDefaultAndEsc(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m, _ = pressPolicyKey(t, m, "e")
	if m.viewState != ViewPolicyPresetPick || m.policies.presetPick.row.key != policy.DefaultKey {
		t.Fatalf("e on the default: view %v pick %+v", m.viewState, m.policies.presetPick)
	}
	if rendered := stripANSI(m.renderPolicyPresetPick()); !strings.Contains(rendered, "Edit the current policy") {
		t.Fatalf("picker for the default:\n%s", rendered)
	}
	m, _ = pressPolicyKey(t, m, "esc")
	if m.viewState != ViewPolicies || m.policies.apply.edit.active {
		t.Fatalf("esc: view %v edit %+v", m.viewState, m.policies.apply.edit)
	}
}

// A key with a policy of its own can be reset to a preset: the picker's first
// choice edits the key's own document, and a preset opens the editor on that
// preset under the key, which applying puts in place of the document.
func TestPolicyPresetPickResetsAKeysOwnPolicy(t *testing.T) {
	own := cosignerPoliciesModel("own", protocol.PolicyDocumentInfoWire{Key: policyViewKeyA, SHA256: "abc", Size: 10})
	own.width, own.height = 120, 40
	own = selectKeyA(t, own)
	m, _ := pressPolicyKey(t, own, "e")
	if m.viewState != ViewPolicyPresetPick {
		t.Fatalf("e on a key with its own policy: view %v, want the picker", m.viewState)
	}
	if rendered := stripANSI(m.renderPolicyPresetPick()); !strings.Contains(rendered, "> Edit the current policy") {
		t.Fatalf("picker for a key with its own policy:\n%s", rendered)
	}

	// The first choice edits the key's own document, fetched from the node.
	first, cmd := pressPolicyKey(t, m, "enter")
	if edit := first.policies.apply.edit; first.viewState != ViewPolicyEdit || !edit.loading || edit.templateFor != "" || edit.key != policyViewKeyA || cmd == nil {
		t.Fatalf("first choice: view %v edit %+v cmd %v, want the key's own document requested", first.viewState, edit, cmd)
	}

	// A preset resets it: the editor opens on the preset under the key, and
	// the review diffs it against the key's own document.
	index := -1
	for i, p := range policytext.Presets(noderole.RoleCosigner) {
		if p.Name == "deny-all" {
			index = i
		}
	}
	for i := 0; i <= index; i++ {
		m, _ = pressPolicyKey(t, m, "down")
	}
	m, cmd = pressPolicyKey(t, m, "enter")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || edit.loading || cmd != nil || edit.isNew || edit.preset != "deny-all" || edit.key != policyViewKeyA {
		t.Fatalf("preset: view %v edit key %q loading %v isNew %v preset %q cmd %v", m.viewState, edit.key, edit.loading, edit.isNew, edit.preset, cmd)
	}
	if rendered := stripANSI(m.renderPolicyEdit()); !strings.Contains(rendered, "replaces the current document") {
		t.Fatalf("the hint does not say the preset replaces the key's policy:\n%s", rendered)
	}
	stored := policyApplyCosignerDoc(policyViewKeyA, `{"reject_clawback":true}`)
	m, _ = pressPolicyKey(t, m, "s")
	m = deliverPolicyCheck(m, protocol.CheckPolicyResultMessage{Success: true, Valid: true})
	if !m.policies.apply.ownCurrent {
		t.Fatal("the review is not against the key's own document")
	}
	m = deliverApplyDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Key: policyViewKeyA, Document: stored})
	if m.viewState != ViewPolicyApplyReview || !strings.Contains(stripANSI(m.renderPolicyApplyReview()), "/description") {
		t.Fatalf("review: view %v err %q\n%s", m.viewState, m.policies.apply.err, stripANSI(m.renderPolicyApplyReview()))
	}
}

// A signer node offers its own presets on the default, after the choice to
// edit the current policy, and esc changes nothing.
func TestPolicyPresetPickOffersSignerPresets(t *testing.T) {
	signer := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"})
	signer, _ = pressPolicyKey(t, signer, "e")
	if signer.viewState != ViewPolicyPresetPick {
		t.Fatalf("e on a signer default: view %v, want the preset picker", signer.viewState)
	}
	signer.width = 100
	rendered := stripANSI(signer.renderPolicyPresetPick())
	for _, want := range []string{"> Edit the current policy", "Preset transfers-only", "(fill in placeholders)"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("signer picker lacks %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "capped-any") {
		t.Fatalf("a signer picker offers a cosigner preset:\n%s", rendered)
	}
	signer, _ = pressPolicyKey(t, signer, "esc")
	if signer.viewState != ViewPolicies || signer.policies.apply.edit.active {
		t.Fatalf("esc: view %v edit %+v", signer.viewState, signer.policies.apply.edit)
	}
}

// In a short terminal the picker scrolls: whichever choice is selected is
// in the full View, so Enter never opens one the operator cannot see.
func TestPolicyPresetPickKeepsTheSelectionInView(t *testing.T) {
	for _, height := range []int{MinHeight, MinHeight + 2} {
		m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
			Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"})
		m.width, m.height = 80, height
		m, _ = pressPolicyKey(t, m, "e")
		if m.viewState != ViewPolicyPresetPick {
			t.Fatalf("height %d: view %v", height, m.viewState)
		}
		choices := append([]string{"Edit the current policy"}, presetNamesForTest(m.policies.presetPick.presets)...)
		for i, want := range choices {
			if i > 0 {
				m, _ = pressPolicyKey(t, m, "down")
			}
			view := stripANSI(m.View())
			if lines := strings.Split(view, "\n"); len(lines) > height {
				t.Fatalf("height %d: the view is %d lines", height, len(lines))
			}
			if !strings.Contains(view, "> "+want) {
				t.Fatalf("height %d: choice %d (%s) is selected but not shown:\n%s", height, i, want, view)
			}
		}
	}
}

func presetNamesForTest(presets []policytext.Preset) []string {
	out := make([]string, len(presets))
	for i, p := range presets {
		out[i] = fmt.Sprintf("Preset %-20s", p.Name)
	}
	return out
}
