// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
)

// openFormOnKeyA opens the editor on key A, which follows the cosigner
// default, in the form.
func openFormOnKeyA(t *testing.T) Model {
	t.Helper()
	m := cosignerPoliciesModel("default")
	m.width, m.height = 120, 40
	m = openEditorForKeyOnDefault(t, m)
	if m.policies.apply.edit.mode != policyEditForm {
		t.Fatalf("the editor opened in mode %v, want the form", m.policies.apply.edit.mode)
	}
	return m
}

// toggleFirstGuard turns the document's first guard, reject_close_remainder,
// on through the form: down to Guards, into its form, and space.
func toggleFirstGuard(t *testing.T, m Model) Model {
	t.Helper()
	for _, key := range []string{"down", "tab", "space"} {
		m, _ = pressPolicyKey(t, m, key)
	}
	if !strings.Contains(policyEditText(m), `"reject_close_remainder": true`) {
		t.Fatalf("space did not turn the guard on:\n%s", policyEditText(m))
	}
	return m
}

// An edit in the form goes through the same check, review and apply as the
// JSON view's, and declining the review returns to the form.
func TestPolicyFormEditIsCheckedReviewedAndApplied(t *testing.T) {
	m := toggleFirstGuard(t, openFormOnKeyA(t))
	if !m.policyEditModified() || !strings.Contains(stripANSI(m.renderPolicyEdit()), "modified") {
		t.Fatal("the edited form is not marked modified")
	}
	m, cmd := pressPolicyKey(t, m, "s")
	apply := m.policies.apply
	if cmd == nil || apply.pendingCheckID == "" || apply.doc.Key != policyViewKeyA || !strings.Contains(apply.doc.Document, `"reject_close_remainder": true`) {
		t.Fatalf("s: apply %+v cmd %v, want a check of the edited document", apply, cmd)
	}
	if _, err := policy.DecodePolicyV1([]byte(apply.doc.Document), policyViewKeyA, noderole.RoleCosigner); err != nil {
		t.Fatalf("submitted document does not decode: %v", err)
	}
	m = deliverPolicyCheck(m, protocol.CheckPolicyResultMessage{Success: true, Valid: true})
	m = deliverApplyDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Key: policy.DefaultKey, Document: cosignerDefaultDoc()})
	if m.viewState != ViewPolicyApplyReview || !strings.Contains(stripANSI(m.renderPolicyApplyReview()), "reject_close_remainder") {
		t.Fatalf("check: view %v, want the review of the guard change", m.viewState)
	}
	back, _ := pressPolicyKey(t, m, "n")
	if back.viewState != ViewPolicyEdit || back.policies.apply.edit.mode != policyEditForm || !strings.Contains(policyEditText(back), `"reject_close_remainder": true`) {
		t.Fatalf("n: view %v mode %v, want the form with the edit kept", back.viewState, back.policies.apply.edit.mode)
	}
	m, cmd = pressPolicyKey(t, m, "y")
	if !m.policies.apply.applying || cmd == nil {
		t.Fatalf("y: apply state %+v cmd %v", m.policies.apply, cmd)
	}
}

// The views hold one document: the JSON view shows the form's edits, and an
// edit there comes back to the form as one step undo reverts.
func TestPolicyFormAndJSONViewsShareTheDocument(t *testing.T) {
	m := toggleFirstGuard(t, openFormOnKeyA(t))
	m = inPolicyJSONView(t, m)
	if !strings.Contains(policyEditText(m), `"reject_close_remainder": true`) || !strings.Contains(stripANSI(m.renderPolicyEdit()), "JSON view") {
		t.Fatalf("the JSON view does not show the form's edit:\n%s", policyEditText(m))
	}
	if footer := m.policyEditFooterText(); !strings.Contains(footer, "ctrl+g: Form view") {
		t.Fatalf("JSON view footer = %q", footer)
	}
	m = setPolicyEditText(m, strings.Replace(policyEditText(m), `"reject_rekey": true`, `"reject_rekey": false`, 1))
	m, _ = pressPolicyKey(t, m, "ctrl+g")
	if m.policies.apply.edit.mode != policyEditForm || !strings.Contains(policyEditText(m), `"reject_rekey": false`) || !strings.Contains(policyEditText(m), `"reject_close_remainder": true`) {
		t.Fatalf("back in the form: mode %v notice %q\n%s", m.policies.apply.edit.mode, m.policies.apply.edit.notice, policyEditText(m))
	}
	// One undo reverts the JSON edit and keeps the form's.
	m, _ = pressPolicyKey(t, m, "u")
	if text := policyEditText(m); !strings.Contains(text, `"reject_rekey": true`) || !strings.Contains(text, `"reject_close_remainder": true`) {
		t.Fatalf("undo after the JSON edit:\n%s", text)
	}
	// An unedited switch is no edit.
	m, _ = pressPolicyKey(t, m, "ctrl+g")
	m, _ = pressPolicyKey(t, m, "ctrl+g")
	m, _ = pressPolicyKey(t, m, "u")
	if strings.Contains(policyEditText(m), `"reject_close_remainder": true`) {
		t.Fatal("a switch with no edit took an undo step")
	}
}

// JSON the form cannot take stays in the JSON view, with the reason, so it
// can be fixed where it was changed; comments are removed on the way in.
func TestPolicyJSONViewRefusesWhatTheFormCannotTake(t *testing.T) {
	m := inPolicyJSONView(t, openFormOnKeyA(t))
	good := policyEditText(m)
	for _, tc := range []struct{ name, text, want string }{
		{"syntax", strings.Replace(good, `"reject_rekey": true`, `"reject_rekey": tru`, 1), "Invalid JSON at line"},
		{"key", strings.Replace(good, policyViewKeyA, policyViewKeyB, 1), `"key" field must stay ` + policyViewKeyA},
		{"role", strings.Replace(good, `"role": "cosigner"`, `"role": "signer"`, 1), `"role" field must stay cosigner`},
		{"array", "[]", "not one"},
		{"format", strings.Replace(good, `"format": "aplane.policy.v1"`, `"format": "aplane.policy.v2"`, 1), `"format" field must stay aplane.policy.v1`},
		{"duplicate member", strings.Replace(good, `"reject_rekey": true`, `"reject_rekey": true, "reject_rekey": false`, 1), "duplicate"},
	} {
		got, _ := pressPolicyKey(t, setPolicyEditText(m, tc.text), "ctrl+g")
		edit := got.policies.apply.edit
		if edit.mode != policyEditJSON || !strings.Contains(edit.notice, tc.want) || policyEditText(got) != tc.text {
			t.Errorf("%s: mode %v notice %q, want the JSON view kept with %q", tc.name, edit.mode, edit.notice, tc.want)
		}
		if !strings.Contains(stripANSI(got.renderPolicyEdit()), tc.want) {
			t.Errorf("%s: the editor does not show why", tc.name)
		}
	}
	commented := strings.Replace(good, "{\n", "{\n  // a note\n", 1)
	m, _ = pressPolicyKey(t, setPolicyEditText(m, commented), "ctrl+g")
	if m.policies.apply.edit.mode != policyEditForm || m.policies.apply.edit.notice != "Comments removed" || strings.Contains(policyEditText(m), "//") {
		t.Fatalf("commented JSON: mode %v notice %q", m.policies.apply.edit.mode, m.policies.apply.edit.notice)
	}
}

// Leaving asks first when the document changed, in either view, and across a
// switch; an unchanged document closes at once, whatever its layout.
func TestPolicyEditDiscardAcrossViews(t *testing.T) {
	closed, _ := pressPolicyKey(t, inPolicyJSONView(t, openFormOnKeyA(t)), "esc")
	if closed.viewState != ViewPolicies {
		t.Fatalf("esc on an unedited JSON view: view %v, want the list", closed.viewState)
	}
	m := toggleFirstGuard(t, openFormOnKeyA(t))
	m, _ = pressPolicyKey(t, m, "esc") // the form pane to the outline
	m, _ = pressPolicyKey(t, m, "esc")
	if m.viewState != ViewPolicyEdit || !m.policies.apply.edit.confirmDiscard {
		t.Fatalf("esc on an edited form: view %v confirm %v", m.viewState, m.policies.apply.edit.confirmDiscard)
	}
	// Another key keeps editing; the form drops it.
	kept, _ := pressPolicyKey(t, m, "d")
	if kept.viewState != ViewPolicyEdit || kept.policies.apply.edit.confirmDiscard || !strings.Contains(policyEditText(kept), `"reject_close_remainder": true`) {
		t.Fatalf("other key: view %v confirm %v", kept.viewState, kept.policies.apply.edit.confirmDiscard)
	}
	json := inPolicyJSONView(t, kept)
	json, _ = pressPolicyKey(t, json, "esc")
	if !json.policies.apply.edit.confirmDiscard {
		t.Fatal("esc in the JSON view of an edited document did not ask first")
	}
	if gone, _ := pressPolicyKey(t, json, "esc"); gone.viewState != ViewPolicies {
		t.Fatalf("second esc: view %v, want the list", gone.viewState)
	}
}

// The node's check problems stay until the next check: through moves and
// switches of view, marked in the form and listed in the JSON view.
func TestPolicyFormKeepsTheCheckProblemsUntilTheNextCheck(t *testing.T) {
	m := openFormOnKeyA(t)
	m, _ = pressPolicyKey(t, m, "s")
	m = deliverPolicyCheck(m, protocol.CheckPolicyResultMessage{Success: true, Valid: false,
		Errors: []protocol.PolicyProblemWire{{Key: policyViewKeyA, Pointer: "/max_fee_microalgos", Message: "the node refuses this fee cap"}}})
	if errs, _ := m.policies.apply.edit.form.Counts(); m.viewState != ViewPolicyEdit || errs != 1 {
		t.Fatalf("rejected: view %v errors %d, want the form with the problem", m.viewState, errs)
	}
	rendered := stripANSI(m.renderPolicyEdit())
	if !strings.Contains(rendered, "Policy is invalid") || !strings.Contains(rendered, "1 error(s)") {
		t.Fatalf("the form does not show the rejection:\n%s", rendered)
	}
	m, _ = pressPolicyKey(t, m, "down")
	m, _ = pressPolicyKey(t, m, "down")
	m, _ = pressPolicyKey(t, m, "tab")
	if !strings.Contains(stripANSI(m.renderPolicyEdit()), "the node refuses this fee cap") {
		t.Fatalf("the problem is not at the fee cap:\n%s", stripANSI(m.renderPolicyEdit()))
	}
	json := inPolicyJSONView(t, m)
	if !strings.Contains(stripANSI(json.renderPolicyEdit()), "the node refuses this fee cap") {
		t.Fatalf("the JSON view does not list the problem:\n%s", stripANSI(json.renderPolicyEdit()))
	}
	back, _ := pressPolicyKey(t, json, "ctrl+g")
	if errs, _ := back.policies.apply.edit.form.Counts(); errs != 1 {
		t.Fatalf("the problem did not survive the switches: %d errors", errs)
	}
	again, _ := pressPolicyKey(t, back, "ctrl+s")
	if errs, _ := again.policies.apply.edit.form.Counts(); errs != 0 || again.policies.apply.problems != nil {
		t.Fatalf("the next check kept the old problems: %d errors", errs)
	}
}

// A preset with placeholders opens in the form with each placeholder marked
// at its field.
func TestPolicyPresetWithPlaceholdersOpensInTheForm(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m.width, m.height = 120, 40
	m = selectKeyA(t, m)
	m, _ = pressPolicyKey(t, m, "e")
	index := -1
	for i, p := range policytext.Presets(noderole.RoleCosigner) {
		if p.Name == "listed-destinations" {
			index = i
		}
	}
	for i := 0; i <= index; i++ {
		m, _ = pressPolicyKey(t, m, "down")
	}
	m, _ = pressPolicyKey(t, m, "enter")
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.mode != policyEditForm || m.policies.apply.edit.preset != "listed-destinations" {
		t.Fatalf("preset: view %v mode %v preset %q", m.viewState, m.policies.apply.edit.mode, m.policies.apply.edit.preset)
	}
	if errs, _ := m.policies.apply.edit.form.Counts(); errs == 0 {
		t.Fatal("the placeholder is not a problem in the form")
	}
	if !strings.Contains(stripANSI(m.renderPolicyEdit()), "✗") {
		t.Fatalf("the outline does not mark the placeholder's section:\n%s", stripANSI(m.renderPolicyEdit()))
	}
}

// A document that opened in the JSON view keeps the node's check problems
// for the form it is taken into.
func TestPolicyCheckProblemsReachAFormBuiltFromTheJSONView(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m.width, m.height = 120, 40
	m = m.startPolicyEditor(policy.DefaultKey, "{", false)
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.mode != policyEditJSON || m.policies.apply.edit.hasForm {
		t.Fatalf("a document that is not JSON: view %v mode %v", m.viewState, m.policies.apply.edit.mode)
	}
	m = setPolicyEditText(m, cosignerDefaultDoc())
	m, _ = pressPolicyKey(t, m, "ctrl+s")
	m = deliverPolicyCheck(m, protocol.CheckPolicyResultMessage{Success: true, Valid: false,
		Errors: []protocol.PolicyProblemWire{{Key: policy.DefaultKey, Pointer: "/max_fee_microalgos", Message: "the node refuses this fee cap"}}})
	m, _ = pressPolicyKey(t, m, "ctrl+g")
	if errs, _ := m.policies.apply.edit.form.Counts(); m.policies.apply.edit.mode != policyEditForm || errs != 1 {
		t.Fatalf("form from the JSON view: mode %v errors %d, want the check's problem", m.policies.apply.edit.mode, errs)
	}
}

// A form opened before the node's policy context arrived is checked against
// it once it does: what was a warning against the built-in tables becomes an
// error against the node.
func TestPolicyFormTakesTheContextThatArrivesAfterIt(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m.width, m.height = 120, 40
	m.policies.loadedContext = nil
	doc := policyApplyCosignerDoc(policy.DefaultKey, `{"transaction_types":{"pay":"allow"},"transfer_policy":{"routes":[{"id":"r","networks":["nowhere"],"sources":["*"],"assets":["algo"],"destinations":["*"]}]}}`)
	m = m.startPolicyEditor(policy.DefaultKey, doc, false)
	if errs, warns := m.policies.apply.edit.form.Counts(); m.policies.apply.edit.mode != policyEditForm || errs != 0 || warns == 0 {
		t.Fatalf("before the context: mode %v errors %d warnings %d, want the unknown network as a warning", m.policies.apply.edit.mode, errs, warns)
	}
	m.policies.pendingContextID = "context-later"
	m = deliverPolicyContext(m, m.policies.policy.PolicySetSHA256)
	if errs, _ := m.policies.apply.edit.form.Counts(); errs == 0 {
		t.Fatal("the form did not take the node's context: the unknown network is still only a warning")
	}
}
