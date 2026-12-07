// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
	tea "github.com/charmbracelet/bubbletea"
)

// cosignerKeyDetails is Key Details for cosigner key A on a cosigner node.
func cosignerKeyDetails() Model {
	return Model{
		viewState: ViewKeyDetails, initialNodeRole: "cosigner", width: 120, height: 40,
		details: keyDetailsState{address: policyViewKeyA, keyType: witness.Falcon1024V1},
	}
}

// pressKeyDetailsP presses p on Key Details and checks the editor waits for
// the summary on its loading screen.
func pressKeyDetailsP(t *testing.T, m Model) Model {
	t.Helper()
	next, cmd := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("p")})
	m = next.(Model)
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || !edit.loading || m.policies.pendingPolicyID == "" || m.policies.pendingContextID == "" || cmd == nil {
		t.Fatalf("p: view %v edit %+v policies %+v cmd %v, want the summary and context requested", m.viewState, edit, m.policies, cmd)
	}
	if rendered := stripANSI(m.renderPolicyEdit()); !strings.Contains(rendered, "Loading document...") {
		t.Fatalf("p: the editor does not show its loading screen:\n%s", rendered)
	}
	return m
}

// deliverKeyPolicySummary answers the summary the editor waits for, as a
// cosigner node holding key A with status, then the context paired with it.
func deliverKeyPolicySummary(m Model, status string) Model {
	next, _ := m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents:       []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:            []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: status}},
		PolicySetSHA256: "set-digest",
	}})
	return answerNodePresets(deliverPolicyContext(next.(Model), "set-digest"))
}

// answerNodePresets answers the preset list read m waits on, if any, with no
// presets.
func answerNodePresets(m Model) Model {
	if m.policies.nodePresets.pendingListID == "" {
		return m
	}
	next, _ := m.handleNodePresetsLoaded(NodePresetsLoadedMsg{List: protocol.PolicyPresetsMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.nodePresets.pendingListID}, Success: true,
	}})
	return next.(Model)
}

// backOnKeyDetails checks the edit left for Key Details with status and left
// no workflow behind.
func backOnKeyDetails(t *testing.T, m Model, status string) {
	t.Helper()
	if m.viewState != ViewKeyDetails || m.details.address != policyViewKeyA || m.details.status != status {
		t.Fatalf("view %v key %q status %q, want Key Details for key A with status %q", m.viewState, m.details.address, m.details.status, status)
	}
	if m.policies.keyEdit != "" || m.policies.apply.edit.active || m.policies.pendingPolicyID != "" {
		t.Fatalf("the edit left state behind: %+v", m.policies)
	}
}

// p on Key Details edits the key's policy, and every way out returns to Key
// Details.
func TestKeyDetailsPEditsTheKeysPolicy(t *testing.T) {
	m := cosignerKeyDetails()
	if footer := m.viewFooterText(); !strings.Contains(footer, "p=policy") {
		t.Fatalf("footer %q does not offer p", footer)
	}

	// Esc while the summary loads.
	m = pressKeyDetailsP(t, m)
	m, _ = pressPolicyKey(t, m, "esc")
	backOnKeyDetails(t, m, "")

	// The summary opens the starting-text picker, as e on the row does; esc
	// there returns.
	m = deliverKeyPolicySummary(pressKeyDetailsP(t, m), adminproto.PolicyKeyDefault)
	if m.viewState != ViewPolicyPresetPick || m.policies.presetPick.row.key != policyViewKeyA {
		t.Fatalf("summary delivered: view %v pick %+v, want the picker for key A", m.viewState, m.policies.presetPick)
	}
	m, _ = pressPolicyKey(t, m, "esc")
	backOnKeyDetails(t, m, "")

	// The first choice opens the editor on the default with the key filled
	// in; leaving it unmodified returns.
	m = deliverKeyPolicySummary(pressKeyDetailsP(t, m), adminproto.PolicyKeyDefault)
	m, cmd := pressPolicyKey(t, m, "enter")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || !edit.loading || edit.templateFor != policyViewKeyA || cmd == nil {
		t.Fatalf("first choice: view %v edit %+v cmd %v, want the default requested for key A", m.viewState, edit, cmd)
	}
	m = updateModel(t, m, PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: protocol.BaseMessage{ID: edit.pendingDocumentID}, Success: true, Key: policy.DefaultKey, Document: cosignerDefaultDoc(),
	}})
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.loading || m.policies.apply.edit.key != policyViewKeyA {
		t.Fatalf("default delivered: view %v edit %+v", m.viewState, m.policies.apply.edit)
	}
	opened := m
	m, _ = pressPolicyKey(t, m, "esc")
	backOnKeyDetails(t, m, "")

	// An apply returns with its result and reads the key's sources again.
	m, _ = pressPolicyKey(t, opened, "ctrl+s")
	m = toReviewForKeyOnDefault(t, m)
	if m.viewState != ViewPolicyApplyReview {
		t.Fatalf("check: view %v err %q, want the review", m.viewState, m.policies.apply.err)
	}
	m, _ = pressPolicyKey(t, m, "y")
	next, cmd := m.handlePolicyApplyResult(PolicyApplyResultMsg{Result: protocol.ApplyPolicyResultMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.apply.pendingApplyID},
		Success:     true,
		Policy:      &protocol.PolicyMessage{Success: true, GenerationID: "gen-7"},
	}})
	m = next.(Model)
	backOnKeyDetails(t, m, "Applied "+policyViewKeyA+".json as generation gen-7")
	if cmd == nil || m.sourceTokens.listID == "" || m.sourceTokens.key != policyViewKeyA {
		t.Fatalf("applied: source tokens %+v cmd %v, want them read again", m.sourceTokens, cmd)
	}
	if rendered := stripANSI(m.renderKeyDetails()); !strings.Contains(rendered, "Applied "+policyViewKeyA+".json") {
		t.Fatalf("Key Details does not show the apply's result:\n%s", rendered)
	}
}

// A key the node's role gives no policy has no p.
func TestKeyDetailsPNeedsAKeyWithAPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, role, keyType string
		want                bool
	}{
		{"account key on a signer", "signer", "native.ed25519", true},
		{"cosigner key on a signer", "signer", witness.Falcon1024V1, false},
		{"account key on a cosigner", "cosigner", "native.ed25519", false},
		{"cosigner key on a cosigner", "cosigner", witness.Falcon1024V1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Model{viewState: ViewKeyDetails, initialNodeRole: tc.role, width: 120, height: 40,
				details: keyDetailsState{address: policyViewKeyA, keyType: tc.keyType}}
			if got := strings.Contains(m.viewFooterText(), "p=policy"); got != tc.want {
				t.Fatalf("footer %q offers p: %v, want %v", m.viewFooterText(), got, tc.want)
			}
			next, cmd := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("p")})
			if got := next.(Model).viewState == ViewPolicyEdit; got != tc.want || (cmd != nil) != tc.want {
				t.Fatalf("p opened the editor: %v (cmd %v), want %v", got, cmd, tc.want)
			}
		})
	}
}

// A summary that cannot be read, or that does not list the key, returns to
// Key Details with the reason; one arriving after another screen took over
// leaves that screen.
func TestKeyDetailsPReportsWhyItCannotEdit(t *testing.T) {
	m := pressKeyDetailsP(t, cosignerKeyDetails())
	m, _ = update(t, m, ErrorMsg{ID: m.policies.pendingPolicyID, Error: errors.New("not authorized")})
	backOnKeyDetails(t, m, "Could not open the policy for editing: not authorized")

	m = pressKeyDetailsP(t, m)
	next, _ := m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: false, Error: "policy is unavailable",
	}})
	backOnKeyDetails(t, next.(Model), "Could not open the policy for editing: policy is unavailable")

	m = pressKeyDetailsP(t, next.(Model))
	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest",
	}})
	m = answerNodePresets(deliverPolicyContext(next.(Model), "set-digest"))
	backOnKeyDetails(t, m, "The node's policy does not list key "+policyViewKeyA+"; its policy cannot be edited.")

	// A screen that took over without ending the workflow is not replaced.
	m = pressKeyDetailsP(t, m)
	m.viewState = ViewStoreRecovery
	m = deliverKeyPolicySummary(m, adminproto.PolicyKeyDefault)
	if m.viewState != ViewStoreRecovery {
		t.Fatalf("a late summary replaced the recovery screen with %v", m.viewState)
	}
}

// The lock ends the edit: no reply to it, at any step, opens it again over
// the unlock screen.
func TestKeyDetailsPEndsAtTheLock(t *testing.T) {
	// The summary the editor waits for.
	m := pressKeyDetailsP(t, cosignerKeyDetails())
	summaryID, contextID := m.policies.pendingPolicyID, m.policies.pendingContextID
	m.applySignerLockedState()
	next, _ := m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: summaryID}, Success: true, NodeRole: "cosigner",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:      []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyDefault}},
	}})
	next, _ = next.(Model).handlePolicyContextLoaded(PolicyContextLoadedMsg{Context: PolicyContextMessage{BaseMessage: BaseMessage{ID: contextID}, Success: true}})
	if m = next.(Model); m.viewState != ViewUnlock {
		t.Fatalf("a summary after the lock opened %v", m.viewState)
	}

	// The document the editor asked for.
	m = deliverKeyPolicySummary(pressKeyDetailsP(t, cosignerKeyDetails()), adminproto.PolicyKeyDefault)
	m, _ = pressPolicyKey(t, m, "enter")
	documentID := m.policies.apply.edit.pendingDocumentID
	m.applySignerLockedState()
	m = updateModel(t, m, PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: protocol.BaseMessage{ID: documentID}, Success: true, Key: policy.DefaultKey, Document: cosignerDefaultDoc(),
	}})
	if m.viewState != ViewUnlock {
		t.Fatalf("a document after the lock opened %v", m.viewState)
	}
}

// The edit opens only once the context confirms the summary, or cannot be
// read: a context that shows the summary stale has it read again first.
func TestKeyDetailsPWaitsForTheContextToConfirmTheSummary(t *testing.T) {
	m := pressKeyDetailsP(t, cosignerKeyDetails())
	next, _ := m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents:       []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:            []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyDefault}},
		PolicySetSHA256: "set-digest",
	}})
	m = next.(Model)
	if m.viewState != ViewPolicyEdit || !m.policies.keyEditWaiting {
		t.Fatalf("summary before the context: view %v, want the editor still waiting", m.viewState)
	}
	m = deliverPolicyContext(m, "later-set")
	if m.viewState != ViewPolicyEdit || !m.policies.keyEditWaiting || !m.policies.loading {
		t.Fatalf("stale summary: view %v loading %v, want the summary read again", m.viewState, m.policies.loading)
	}
	m = deliverKeyPolicySummary(m, adminproto.PolicyKeyDefault)
	if m.viewState != ViewPolicyPresetPick {
		t.Fatalf("summary confirmed: view %v, want the picker", m.viewState)
	}

	// A context that cannot be read does not hold the edit, as it does not
	// hold e on the list.
	m = pressKeyDetailsP(t, cosignerKeyDetails())
	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:      []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyDefault}},
	}})
	m = next.(Model)
	m, _ = update(t, m, ErrorMsg{ID: m.policies.pendingContextID, Error: errors.New("not authorized")})
	if m = answerNodePresets(m); m.viewState != ViewPolicyPresetPick {
		t.Fatalf("context unreadable: view %v, want the picker", m.viewState)
	}
}

// p on Key Details waits for the node's presets too, so Start Policy opens
// with them, or with why they are missing.
func TestKeyDetailsPWaitsForTheNodesPresets(t *testing.T) {
	m := pressKeyDetailsP(t, cosignerKeyDetails())
	next, _ := m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents:       []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:            []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyDefault}},
		PolicySetSHA256: "set-digest",
	}})
	m = deliverPolicyContext(next.(Model), "set-digest")
	if m.viewState != ViewPolicyEdit || !m.policies.keyEditWaiting {
		t.Fatalf("before the presets: view %v, want the editor still waiting", m.viewState)
	}
	m = updateModel(t, m, NodePresetsLoadedMsg{List: protocol.PolicyPresetsMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.nodePresets.pendingListID}, Success: true, Presets: []protocol.PolicyPresetInfo{opsPreset},
	}})
	if m.viewState != ViewPolicyPresetPick || !strings.Contains(stripANSI(m.renderPolicyPresetPick()), "Node preset ops") {
		t.Fatalf("with the presets: view %v\n%s", m.viewState, stripANSI(m.renderPolicyPresetPick()))
	}

	m = pressKeyDetailsP(t, backOnKeyDetailsAfterEsc(t, m))
	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "cosigner",
		Documents:       []protocol.PolicyDocumentInfoWire{defaultDocInfo},
		Keys:            []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyDefault}},
		PolicySetSHA256: "set-digest",
	}})
	m = deliverPolicyContext(next.(Model), "set-digest")
	m = updateModel(t, m, sendFailedMsg{ID: m.policies.nodePresets.pendingListID, Error: errors.New("not connected")})
	if rendered := stripANSI(m.renderPolicyPresetPick()); m.viewState != ViewPolicyPresetPick || !strings.Contains(rendered, "Node presets unavailable: not connected") {
		t.Fatalf("a failed list: view %v\n%s", m.viewState, rendered)
	}
}

// backOnKeyDetailsAfterEsc leaves the picker for Key Details.
func backOnKeyDetailsAfterEsc(t *testing.T, m Model) Model {
	t.Helper()
	m, _ = pressPolicyKey(t, m, "esc")
	if m.viewState != ViewKeyDetails {
		t.Fatalf("esc: view %v, want Key Details", m.viewState)
	}
	return m
}

// A choice made while the summary is read again waits for it rather than
// leaving a blank picker.
func TestPolicyPresetPickWaitsForASummaryReadAgain(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m, _ = editKeyA(t, m)
	if m.viewState != ViewPolicyPresetPick {
		t.Fatalf("e: view %v, want the picker", m.viewState)
	}
	next, _ := m.requestPolicy()
	m, _ = pressPolicyKey(t, next.(Model), "enter")
	if m.viewState != ViewPolicyPresetPick || m.policies.presetPick.row.key != policyViewKeyA {
		t.Fatalf("enter while the summary reloads: view %v pick %+v, want the picker kept", m.viewState, m.policies.presetPick)
	}
}

// A summary the context shows to be stale is read again before the edit
// opens, as the list waits for it.
func TestKeyDetailsPWaitsForASummaryReadAgain(t *testing.T) {
	m := pressKeyDetailsP(t, cosignerKeyDetails())
	m = deliverPolicyContext(m, "earlier-set")
	m = deliverKeyPolicySummary(m, adminproto.PolicyKeyDefault)
	if m.viewState != ViewPolicyEdit || !m.policies.apply.edit.loading || !m.policies.keyEditWaiting || !m.policies.loading {
		t.Fatalf("stale summary: view %v waiting %v loading %v, want the editor still waiting for the summary read again",
			m.viewState, m.policies.keyEditWaiting, m.policies.loading)
	}
	m = deliverKeyPolicySummary(m, adminproto.PolicyKeyDefault)
	if m.viewState != ViewPolicyPresetPick || m.policies.presetPick.row.key != policyViewKeyA {
		t.Fatalf("summary read again: view %v pick %+v, want the picker for key A", m.viewState, m.policies.presetPick)
	}
}
