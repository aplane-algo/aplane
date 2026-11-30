// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	"github.com/aplane-algo/aplane/internal/transport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// recordedStream is an admin stream that keeps what is written to it.
type recordedStream struct{ bytes.Buffer }

func (*recordedStream) Close() error { return nil }

// withRecordingClient gives m a connected admin client whose sends are kept.
func withRecordingClient(m Model) (Model, *recordedStream) {
	rec := &recordedStream{}
	c := NewAdminClient(nil)
	c.connected, c.sessionID = true, 1
	c.stream = transport.NewStreamClient(rec)
	m.adminClient = c
	return m, rec
}

// sentBy runs cmd as the program would and returns the messages it sent
// since the last call, decoded.
func sentBy(t *testing.T, rec *recordedStream, cmd tea.Cmd) []map[string]any {
	t.Helper()
	var run func(tea.Cmd)
	run = func(cmd tea.Cmd) {
		if cmd == nil {
			return
		}
		switch msg := cmd().(type) {
		case tea.BatchMsg:
			for _, c := range msg {
				run(c)
			}
		case sendFailedMsg:
			t.Fatalf("send %s failed: %v", msg.ID, msg.Error)
		}
	}
	run(cmd)
	var out []map[string]any
	reader := protocol.NewFrameReader(&rec.Buffer)
	for {
		frame, err := reader.ReadFrame()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		var msg map[string]any
		if err := json.Unmarshal(frame, &msg); err != nil {
			t.Fatal(err)
		}
		out = append(out, msg)
	}
}

// sentOne is the one message cmd sent, of type want.
func sentOne(t *testing.T, rec *recordedStream, cmd tea.Cmd, want string) map[string]any {
	t.Helper()
	msgs := sentBy(t, rec, cmd)
	if len(msgs) != 1 || msgs[0]["type"] != want {
		t.Fatalf("sent %v, want one %s", msgs, want)
	}
	return msgs[0]
}

// opsPresetDocument is the node preset ops as the node stores it: a
// cosigner default, compact.
func opsPresetDocument(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(cosignerDefaultDoc())); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var (
	opsPreset = protocol.PolicyPresetInfo{Name: "ops", Summary: "Payments to the ops wallets", SHA256: "0ps0ps0ps0ps0ps0ps0ps", Size: 900, Valid: true}
	oldPreset = protocol.PolicyPresetInfo{Name: "old", SHA256: "01d01d01d01d01d01d01d", Size: 20, Problem: "/limits: unknown field"}
)

// deliverNodePresets answers the preset list read m waits on.
func deliverNodePresets(t *testing.T, m Model, presets ...protocol.PolicyPresetInfo) Model {
	t.Helper()
	id := m.policies.nodePresets.pendingListID
	if id == "" {
		t.Fatal("no preset list read pending")
	}
	return updateModel(t, m, NodePresetsLoadedMsg{List: protocol.PolicyPresetsMessage{BaseMessage: BaseMessage{ID: id}, Success: true, Presets: presets}})
}

// selectDefaultsRow selects the Policy Defaults row match finds.
func selectDefaultsRow(t *testing.T, m Model, match func(defaultsRow) bool) Model {
	t.Helper()
	for i, row := range m.defaultsRows() {
		if match(row) {
			m.policies.selected = i
			return m
		}
	}
	t.Fatal("no such row")
	return m
}

func isNodePreset(name string) func(defaultsRow) bool {
	return func(row defaultsRow) bool { return row.nodePreset != nil && row.nodePreset.Name == name }
}

// The node's presets have a section of their own after the built-in ones,
// each with its summary, or why it no longer decodes; the selected one shows
// its size and digest, and offers edit and delete.
func TestPolicyDefaultsListsTheNodesPresets(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset, oldPreset)
	m.width, m.height = 120, 40
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	rendered := stripANSI(m.renderPolicies())
	builtins, ours := strings.Index(rendered, "\nBuilt-in presets\n"), strings.Index(rendered, "\nNode presets\n")
	if builtins < 0 || ours < builtins {
		t.Fatalf("node presets do not follow the built-in ones:\n%s", rendered)
	}
	for _, want := range []string{"> ops ", "Payments to the ops wallets", "  old ", "does not decode: /limits: unknown field", "900 bytes  sha256 0ps0ps0ps0ps0ps0…"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("Policy Defaults missing %q:\n%s", want, rendered)
		}
	}
	if footer := m.policiesFooterText(); !strings.Contains(footer, "e: Edit | d: Delete | n: New preset") {
		t.Fatalf("footer on a node preset = %q", footer)
	}

	// A list the node refuses is named; the rest of the screen stays.
	next, _ := m.requestNodePresets()
	m = updateModel(t, next, NodePresetsLoadedMsg{List: protocol.PolicyPresetsMessage{
		BaseMessage: BaseMessage{ID: next.policies.nodePresets.pendingListID}, Code: protocol.ResultCodePolicyPresetFailed,
		Error: "verify active policy presets (apadmin policy preset clear replaces them with none): the presets do not authenticate",
	}})
	rendered = stripANSI(sizedForTest(t, m, MinWidth, MinHeight).View())
	if flat := strings.Join(strings.Fields(rendered), " "); !strings.Contains(flat, "Node presets unavailable: verify active policy presets (apadmin policy preset clear replaces them with none): the presets do not authenticate (policy_preset_failed)") ||
		strings.Contains(rendered, "\nNode presets\n") || !strings.Contains(rendered, "Node default") {
		t.Fatalf("a refused list, which must be shown whole:\n%s", rendered)
	}
}

// enter shows a node preset's document, x explains it, and e edits it,
// saving over the document it read.
func TestNodePresetViewEditAndSave(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset))
	m.width, m.height = 120, 40
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	m, cmd := pressPolicyKey(t, m, "enter")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeGetPolicyPreset); got["name"] != "ops" || m.viewState != ViewPolicyDocument || !m.policies.docLoading {
		t.Fatalf("enter on a node preset: view %v, sent %v", m.viewState, got)
	}
	read := opsPreset
	read.SHA256 = "the-document-read"
	m = updateModel(t, m, NodePresetLoadedMsg{Preset: protocol.PolicyPresetMessage{
		BaseMessage: BaseMessage{ID: m.policies.pendingDocumentID}, Success: true, Preset: read, Document: opsPresetDocument(t),
	}})
	if rendered := stripANSI(m.renderPolicyDocument()); !strings.Contains(rendered, "Node preset ops") || !strings.Contains(rendered, "Payments to the ops wallets") {
		t.Fatalf("node preset document:\n%s", rendered)
	}
	if keys := m.policyDocumentKeys(); !strings.Contains(keys, "e: Edit") {
		t.Fatalf("document keys = %q", keys)
	}
	if lines := m.policyDocumentLines(); len(lines) < 10 || !strings.Contains(strings.Join(lines, "\n"), `  "key": "default"`) {
		t.Fatalf("the compact preset is not shown indented:\n%s", strings.Join(lines, "\n"))
	}
	m, _ = pressPolicyKey(t, m, "x")
	if lines := strings.Join(m.policyDocumentLines(), "\n"); strings.Contains(lines, "does not decode") || lines == "" {
		t.Fatalf("explained:\n%s", lines)
	}

	m, _ = pressPolicyKey(t, m, "e")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || edit.nodePreset == nil || edit.nodePreset.name != "ops" || edit.nodePreset.sha256 != "the-document-read" || edit.key != policy.DefaultKey {
		t.Fatalf("e on a node preset's document: view %v edit %+v", m.viewState, edit)
	}
	rendered := stripANSI(m.renderPolicyEdit())
	if !strings.Contains(rendered, "Edit Preset") || !strings.Contains(rendered, "node preset ops") || !strings.Contains(m.policyEditFooterText(), "s: Save") {
		t.Fatalf("preset editor (footer %q):\n%s", m.policyEditFooterText(), rendered)
	}
	if !sameJSON(t, opsPresetDocument(t), policyEditText(m)) {
		t.Fatalf("the editor does not hold the preset:\n%s", policyEditText(m))
	}

	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	if waited, _ := pressPolicyKey(t, m, "esc"); waited.policies.apply.busy == "" || waited.policies.nodePresets.pendingSaveID == "" || m.policyEditFooterText() != "Saving..." {
		t.Fatalf("esc stopped waiting for a save that may commit (footer %q)", m.policyEditFooterText())
	}
	save := sentOne(t, rec, cmd, protocol.MsgTypeSavePolicyPreset)
	if save["name"] != "ops" || save["expected_sha256"] != "the-document-read" || !sameJSON(t, opsPresetDocument(t), save["document"].(string)) || m.policies.apply.busy == "" {
		t.Fatalf("ctrl+s sent %v, busy %q", save, m.policies.apply.busy)
	}
	m = updateModel(t, m, NodePresetSavedMsg{Result: protocol.SavePolicyPresetResultMessage{
		BaseMessage: BaseMessage{ID: "another-save"}, Success: true, GenerationID: "gen-stale",
	}})
	if m.viewState != ViewPolicyEdit {
		t.Fatal("a reply to another save closed the editor")
	}
	next, cmd := m.Update(NodePresetSavedMsg{Result: protocol.SavePolicyPresetResultMessage{
		BaseMessage: BaseMessage{ID: m.policies.nodePresets.pendingSaveID}, Success: true, GenerationID: "gen-2",
		Warnings: []protocol.PolicyProblemWire{{Message: "a warning"}},
	}})
	m = next.(Model)
	if m.viewState != ViewPolicies || m.policies.status != "Saved preset ops as generation gen-2. It has 1 warning(s)." {
		t.Fatalf("after the save: view %v status %q", m.viewState, m.policies.status)
	}
	sentOne(t, rec, cmd, protocol.MsgTypeListPolicyPresets)
}

// n starts a new preset from the row it is pressed on; ctrl+s asks its name,
// checked here as the node checks it, and a name the node refuses asks again.
func TestNewNodePresetFromABuiltInPreset(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("own", protocol.PolicyDocumentInfoWire{Key: policyViewKeyA, SHA256: "a-doc", Size: 10}), opsPreset))
	m.width, m.height = 120, 40
	builtin := policytext.Presets(noderole.RoleCosigner)[1]
	m = selectDefaultsRow(t, m, func(row defaultsRow) bool { return row.preset != nil && row.preset.Name == builtin.Name })
	m, cmd := pressPolicyKey(t, m, "n")
	source := m.policies.nodePresets.source
	if m.viewState != ViewPolicyPresetSource || cmd != nil || source.sources[source.selected].builtin != builtin.Name {
		t.Fatalf("n on %s: view %v, chose %+v", builtin.Name, m.viewState, source)
	}
	rendered := stripANSI(m.renderNodePresetSource())
	for _, want := range []string{"Start Preset From", "Node default", "> Preset " + builtin.Name, "Node preset ops", "Key " + policyViewKeyA + "'s policy"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("source picker missing %q:\n%s", want, rendered)
		}
	}

	m, cmd = pressPolicyKey(t, m, "enter")
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || cmd != nil || edit.nodePreset == nil || edit.nodePreset.name != "" {
		t.Fatalf("enter on a built-in preset: view %v edit %+v cmd %v", m.viewState, edit, cmd)
	}
	_, shipped, err := policytext.PresetDocument(noderole.RoleCosigner, builtin.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, string(policyJSONBytes(string(shipped))), policyEditText(m)) {
		t.Fatalf("the editor does not hold the built-in preset:\n%s", policyEditText(m))
	}
	if rendered := stripANSI(m.renderPolicyEdit()); !strings.Contains(rendered, "New Preset") || !strings.Contains(rendered, `Started from the "`+builtin.Name+`" preset`) {
		t.Fatalf("new preset editor:\n%s", rendered)
	}

	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	if m.viewState != ViewPolicyPresetName || cmd != nil {
		t.Fatalf("ctrl+s on a new preset: view %v cmd %v, want the name asked", m.viewState, cmd)
	}
	for name, want := range map[string]string{
		"Bad":         "lowercase letters",
		builtin.Name:  "built-in preset's name",
		"capped-any":  "built-in preset's name",
		"ops":         `already has a preset "ops"`,
		"":            "preset name",
		"ops-weekly ": "lowercase letters",
	} {
		m.policies.nodePresets.name.name = ""
		m, _ = pressPolicyKey(t, m, name)
		m, cmd = pressPolicyKey(t, m, "enter")
		if cmd != nil || !strings.Contains(m.policies.nodePresets.name.err, want) {
			t.Fatalf("name %q: error %q, want %q", name, m.policies.nodePresets.name.err, want)
		}
	}
	m.policies.nodePresets.name.name = ""
	m, _ = pressPolicyKey(t, m, "ops-weeklyx")
	m, _ = pressPolicyKey(t, m, "backspace")
	if rendered := stripANSI(m.renderNodePresetName()); !strings.Contains(rendered, "Save preset as:") || !strings.Contains(rendered, "ops-weekly") || strings.Contains(rendered, "ops-weeklyx") {
		t.Fatalf("name prompt:\n%s", rendered)
	}
	m, cmd = pressPolicyKey(t, m, "enter")
	if save := sentOne(t, rec, cmd, protocol.MsgTypeSavePolicyPreset); save["name"] != "ops-weekly" || save["expected_sha256"] != nil {
		t.Fatalf("save sent %v", save)
	}
	// Keys wait for the save's answer.
	if waited, cmd := pressPolicyKey(t, m, "esc"); waited.viewState != ViewPolicyPresetName || cmd != nil {
		t.Fatal("esc left a save in flight")
	}
	m = updateModel(t, m, NodePresetSavedMsg{Result: protocol.SavePolicyPresetResultMessage{
		BaseMessage: BaseMessage{ID: m.policies.nodePresets.pendingSaveID}, Code: protocol.ResultCodePolicyPresetExists, Error: `preset "ops-weekly" already exists`,
	}})
	if m.viewState != ViewPolicyPresetName || !strings.Contains(m.policies.nodePresets.name.err, "already exists") || m.policies.apply.busy != "" {
		t.Fatalf("a name the node refuses: view %v error %q", m.viewState, m.policies.nodePresets.name.err)
	}
	// esc goes back to the text, which is kept.
	m, _ = pressPolicyKey(t, m, "esc")
	if m.viewState != ViewPolicyEdit || !sameJSON(t, string(policyJSONBytes(string(shipped))), policyEditText(m)) {
		t.Fatalf("esc on the name: view %v", m.viewState)
	}
}

// A new preset can start from a key's own policy, which it stores as a
// default.
func TestNewNodePresetFromAKeysPolicy(t *testing.T) {
	m, rec := withRecordingClient(cosignerPoliciesModel("own", protocol.PolicyDocumentInfoWire{Key: policyViewKeyA, SHA256: "a-doc", Size: 10}))
	m.width, m.height = 120, 40
	m, _ = pressPolicyKey(t, m, "n")
	sources := m.policies.nodePresets.source.sources
	for len(sources) > 0 && m.policies.nodePresets.source.selected < len(sources)-1 {
		m, _ = pressPolicyKey(t, m, "down")
	}
	if last := sources[len(sources)-1]; last.key != policyViewKeyA {
		t.Fatalf("the last source is %+v, want key A's policy", last)
	}
	m, cmd := pressPolicyKey(t, m, "enter")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeGetPolicyDocument); got["key"] != policyViewKeyA || !m.policies.apply.edit.loading {
		t.Fatalf("enter on key A's policy sent %v", got)
	}
	keyDoc := policytest.Cosigner(t, policyViewKeyA, "")
	m = updateModel(t, m, PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: BaseMessage{ID: m.policies.apply.edit.pendingDocumentID}, Success: true, Key: policyViewKeyA, Document: keyDoc,
	}})
	want := strings.Replace(keyDoc, `"`+policyViewKeyA+`"`, `"default"`, 1)
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.nodePreset == nil || !sameJSON(t, want, policyEditText(m)) {
		t.Fatalf("a preset from key A's policy: view %v\n%s", m.viewState, policyEditText(m))
	}
	if rendered := stripANSI(m.renderPolicyEdit()); !strings.Contains(rendered, "Started from key "+policyViewKeyA+"'s policy") {
		t.Fatalf("new preset editor:\n%s", rendered)
	}

	// A source the node will not read closes with why.
	m, _ = pressPolicyKey(t, closedEditor(m), "n")
	for m.policies.nodePresets.source.selected < len(m.policies.nodePresets.source.sources)-1 {
		m, _ = pressPolicyKey(t, m, "down")
	}
	m, _ = pressPolicyKey(t, m, "enter")
	m = updateModel(t, m, PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: BaseMessage{ID: m.policies.apply.edit.pendingDocumentID}, Code: protocol.ResultCodeNotFound, Error: "no such document",
	}})
	if m.viewState != ViewPolicies || !strings.Contains(m.policies.status, "Could not open key "+policyViewKeyA+"'s policy: no such document") {
		t.Fatalf("a refused source: view %v status %q", m.viewState, m.policies.status)
	}
}

// closedEditor leaves the editor as an unmodified esc does.
func closedEditor(m Model) Model {
	return m.closePolicyApply("")
}

// The Start Policy picker offers the node's presets that still decode after
// the built-in ones; one gives the key a copy under its own name.
func TestStartPolicyFromANodePreset(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset, oldPreset))
	m.width, m.height = 120, 40
	m, _ = editKeyA(t, m)
	if m.viewState != ViewPolicyPresetPick {
		t.Fatalf("view %v, want the picker", m.viewState)
	}
	rendered := stripANSI(m.renderPolicyPresetPick())
	if !strings.Contains(rendered, "Node preset ops") || !strings.Contains(rendered, "Payments to the ops wallets") || strings.Contains(rendered, "old") {
		t.Fatalf("picker:\n%s", rendered)
	}
	for i := 0; i <= len(policytext.Presets(noderole.RoleCosigner)); i++ {
		m, _ = pressPolicyKey(t, m, "down")
	}
	m, cmd := pressPolicyKey(t, m, "enter")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeGetPolicyPreset); got["name"] != "ops" {
		t.Fatalf("enter on the node preset sent %v", got)
	}
	m = updateModel(t, m, NodePresetLoadedMsg{Preset: protocol.PolicyPresetMessage{
		BaseMessage: BaseMessage{ID: m.policies.apply.edit.pendingDocumentID}, Success: true, Preset: opsPreset, Document: opsPresetDocument(t),
	}})
	edit := m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || edit.key != policyViewKeyA || !edit.isNew || edit.preset != "ops" || edit.nodePreset != nil {
		t.Fatalf("a key started from a node preset: view %v edit key %q new %v preset %q", m.viewState, edit.key, edit.isNew, edit.preset)
	}
	want := strings.Replace(opsPresetDocument(t), `"key":"default"`, `"key":"`+policyViewKeyA+`"`, 1)
	if !sameJSON(t, want, policyEditText(m)) {
		t.Fatalf("the key's policy is not the preset under its name:\n%s", policyEditText(m))
	}
	// It is the key's policy: ctrl+s checks it for review, as any edit.
	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	sentOne(t, rec, cmd, protocol.MsgTypeCheckPolicy)
}

// d asks before deleting; only y deletes, naming the document listed.
func TestDeleteNodePreset(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset))
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	m, _ = pressPolicyKey(t, m, "d")
	if !strings.Contains(m.policies.status, "Delete preset ops? Press y") || m.policiesFooterText() != "y: Delete | any other key: Keep" {
		t.Fatalf("d: status %q footer %q", m.policies.status, m.policiesFooterText())
	}
	m, cmd := pressPolicyKey(t, m, "e")
	if cmd != nil || m.policies.nodePresets.confirmDelete != nil || m.policies.status != "" || m.viewState != ViewPolicies {
		t.Fatalf("another key: view %v status %q", m.viewState, m.policies.status)
	}
	m, _ = pressPolicyKey(t, m, "d")
	m, cmd = pressPolicyKey(t, m, "y")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeDeletePolicyPreset); got["name"] != "ops" || got["expected_sha256"] != opsPreset.SHA256 || got["all"] != nil {
		t.Fatalf("y sent %v", got)
	}
	next, cmd := m.Update(NodePresetDeletedMsg{Result: protocol.DeletePolicyPresetResultMessage{
		BaseMessage: BaseMessage{ID: m.policies.nodePresets.pendingDeleteID}, Code: protocol.ResultCodePolicyPresetChanged, Error: "preset changed",
	}})
	m = next.(Model)
	if m.policies.status != "Could not delete preset ops: preset changed (policy_preset_changed)" {
		t.Fatalf("a refused delete: %q", m.policies.status)
	}
	sentOne(t, rec, cmd, protocol.MsgTypeListPolicyPresets)
	m = deliverNodePresets(t, m, opsPreset)
	m, _ = pressPolicyKey(t, m, "d")
	m, cmd = pressPolicyKey(t, m, "y")
	sentBy(t, rec, cmd)
	m = updateModel(t, m, NodePresetDeletedMsg{Result: protocol.DeletePolicyPresetResultMessage{
		BaseMessage: BaseMessage{ID: m.policies.nodePresets.pendingDeleteID}, Success: true, GenerationID: "gen-3",
	}})
	if m.policies.status != "Deleted preset ops as generation gen-3." {
		t.Fatalf("a delete: %q", m.policies.status)
	}
}

// openOpsInEditor opens the node preset ops in the editor, as e does.
func openOpsInEditor(t *testing.T, m Model) Model {
	t.Helper()
	m = selectDefaultsRow(t, deliverNodePresets(t, m, opsPreset), isNodePreset("ops"))
	m, _ = pressPolicyKey(t, m, "e")
	return updateModel(t, m, NodePresetLoadedMsg{Preset: protocol.PolicyPresetMessage{
		BaseMessage: BaseMessage{ID: m.policies.apply.edit.pendingDocumentID}, Success: true, Preset: opsPreset, Document: opsPresetDocument(t),
	}})
}

// A save the node refuses returns to the editor with why, its problems at
// their fields; one that may have committed closes the editor.
func TestNodePresetSaveRefusals(t *testing.T) {
	m := openOpsInEditor(t, cosignerPoliciesModel("default"))
	m.width, m.height = 120, 40
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.nodePreset == nil {
		t.Fatalf("e on ops: view %v", m.viewState)
	}
	save := func(m Model, result protocol.SavePolicyPresetResultMessage) Model {
		t.Helper()
		m, _ = pressPolicyKey(t, m, "ctrl+s")
		result.ID = m.policies.nodePresets.pendingSaveID
		if result.ID == "" {
			t.Fatal("no save sent")
		}
		return updateModel(t, m, NodePresetSavedMsg{Result: result})
	}
	m = save(m, protocol.SavePolicyPresetResultMessage{Code: protocol.ResultCodePolicyPresetInvalid, Error: "the document is not a valid default policy for this node",
		Errors: []protocol.PolicyProblemWire{{Key: policy.DefaultKey, Pointer: "/limits", Message: "bad limit"}}})
	apply := m.policies.apply
	if m.viewState != ViewPolicyEdit || !strings.Contains(apply.err, "policy_preset_invalid") || len(apply.problems) == 0 || len(apply.checkProblems) != 1 {
		t.Fatalf("an invalid preset: view %v err %q problems %v", m.viewState, apply.err, apply.problems)
	}
	if errs, _ := apply.edit.form.Counts(); errs == 0 {
		t.Fatal("the form does not mark the node's problem")
	}
	m = save(m, protocol.SavePolicyPresetResultMessage{Code: protocol.ResultCodePolicyPresetChanged, Error: `preset "ops" changed since it was read; read it again`})
	if m.viewState != ViewPolicyEdit || !strings.Contains(m.policies.apply.err, "changed since it was read") {
		t.Fatalf("a changed preset: view %v err %q", m.viewState, m.policies.apply.err)
	}
	m, _ = pressPolicyKey(t, m, "ctrl+s")
	m, _, handled := m.failPendingNodePresets(m.policies.nodePresets.pendingSaveID, errors.New("not connected"))
	if !handled || m.viewState != ViewPolicyEdit || m.policies.apply.busy != "" || m.policies.apply.err != "Saving the preset failed: not connected" {
		t.Fatalf("a failed send: view %v err %q", m.viewState, m.policies.apply.err)
	}
	// A save that may have committed opens recovery with why, whether its
	// answer comes before the daemon's pushed recovery status or, as the
	// daemon sends them, after it, which cleared the save.
	uncertain := protocol.SavePolicyPresetResultMessage{Code: protocol.ResultCodePolicyPresetCommitUncertain, CommitUncertain: true, Error: "may have committed"}
	if got := save(m, uncertain); got.viewState != ViewStoreRecovery || got.restore.recoveryError != "Preset save: may have committed (policy_preset_commit_uncertain)" {
		t.Fatalf("an uncertain save answered first: view %v cause %q", got.viewState, got.restore.recoveryError)
	}
	m, _ = pressPolicyKey(t, m, "ctrl+s")
	uncertain.ID = m.policies.nodePresets.pendingSaveID
	m.applySignerRecoveryState()
	m = updateModel(t, m, NodePresetSavedMsg{Result: uncertain})
	if m.viewState != ViewStoreRecovery || m.restore.recoveryError != "Preset save: may have committed (policy_preset_commit_uncertain)" {
		t.Fatalf("an uncertain save answered after recovery: view %v cause %q", m.viewState, m.restore.recoveryError)
	}
}

// The new views fit the smallest window, with long names and many sources.
func TestNodePresetViewsFitAtMinSize(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("own", protocol.PolicyDocumentInfoWire{Key: policyViewKeyA, SHA256: "a-doc", Size: 10}),
		opsPreset, protocol.PolicyPresetInfo{Name: strings.Repeat("n", 40), Summary: strings.Repeat("a long summary ", 10), Valid: true})
	m, _ = pressPolicyKey(t, m, "n")
	m.policies.nodePresets.source.selected = len(m.policies.nodePresets.source.sources) - 1
	views := map[string]Model{"source picker": m}
	named := m
	named.viewState = ViewPolicyPresetName
	named.policies.nodePresets.name = nodePresetNameState{name: strings.Repeat("x", 60), err: strings.Repeat("a long refusal ", 12)}
	views["name prompt"] = named
	list := m
	list.viewState = ViewPolicies
	views["list"] = selectDefaultsRow(t, list, isNodePreset(strings.Repeat("n", 40)))
	for name, view := range views {
		sized := sizedForTest(t, view, MinWidth, MinHeight)
		lines := strings.Split(stripANSI(sized.View()), "\n")
		if len(lines) > MinHeight {
			t.Errorf("%s: %d lines in a %d-line window", name, len(lines), MinHeight)
		}
		for _, line := range lines {
			if lipgloss.Width(line) > MinWidth {
				t.Errorf("%s: line wider than the window: %q", name, line)
				break
			}
		}
	}
}

// e on a row saves over the document its read returned, and a read answered
// after esc opens nothing.
func TestNodePresetRowEditNamesTheDocumentItRead(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset))
	m.width, m.height = 120, 40
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	m, cmd := pressPolicyKey(t, m, "e")
	sentOne(t, rec, cmd, protocol.MsgTypeGetPolicyPreset)
	late := m.policies.apply.edit.pendingDocumentID
	m, _ = pressPolicyKey(t, m, "esc")
	read := protocol.PolicyPresetMessage{BaseMessage: BaseMessage{ID: late}, Success: true, Preset: opsPreset, Document: opsPresetDocument(t)}
	if m = updateModel(t, m, NodePresetLoadedMsg{Preset: read}); m.viewState != ViewPolicies {
		t.Fatalf("a read answered after esc opened view %v", m.viewState)
	}

	m, cmd = pressPolicyKey(t, m, "e")
	sentBy(t, rec, cmd)
	read.ID, read.Preset.SHA256 = m.policies.apply.edit.pendingDocumentID, "the-row-read"
	m = updateModel(t, m, NodePresetLoadedMsg{Preset: read})
	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeSavePolicyPreset); got["expected_sha256"] != "the-row-read" {
		t.Fatalf("a row edit saved naming %v, want the document it read", got["expected_sha256"])
	}

	// The same for the document view.
	m = closedEditor(m)
	m, cmd = pressPolicyKey(t, m, "enter")
	sentBy(t, rec, cmd)
	read.ID = m.policies.pendingDocumentID
	m, _ = pressPolicyKey(t, m, "esc")
	if m = updateModel(t, m, NodePresetLoadedMsg{Preset: read}); m.viewState != ViewPolicies || m.policies.document.Success {
		t.Fatalf("a document read answered after esc: view %v", m.viewState)
	}
	// A preset's save does not wait on the policy summary.
	m = openOpsInEditor(t, m.requestPolicyNodePresetsForTest())
	m.policies.loading = true
	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	sentOne(t, rec, cmd, protocol.MsgTypeSavePolicyPreset)
}

// Failed sends reach the request they belong to, through the program's
// failure path.
func TestNodePresetSendFailures(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset)
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	fail := func(m Model, id string) Model {
		t.Helper()
		if id == "" {
			t.Fatal("no request pending")
		}
		return updateModel(t, m, sendFailedMsg{ID: id, Error: errors.New("not connected")})
	}
	m, _ = m.requestNodePresets()
	m = fail(m, m.policies.nodePresets.pendingListID)
	if !strings.Contains(m.policies.nodePresets.listErr, "not connected") || len(m.policies.nodePresets.list) != 0 {
		t.Fatalf("a failed list: %+v", m.policies.nodePresets)
	}
	if rows := m.defaultsRows(); m.policies.selected >= len(rows) {
		t.Fatalf("the selection %d is past the %d rows left", m.policies.selected, len(rows))
	}

	m = selectDefaultsRow(t, deliverNodePresets(t, m.requestPolicyNodePresetsForTest(), opsPreset), isNodePreset("ops"))
	m, _ = pressPolicyKey(t, m, "d")
	m, _ = pressPolicyKey(t, m, "y")
	if again, _ := pressPolicyKey(t, m, "d"); again.policies.nodePresets.confirmDelete != nil {
		t.Fatal("d asked again while a delete is in flight")
	}
	m = fail(m, m.policies.nodePresets.pendingDeleteID)
	if m.policies.status != "Could not delete preset ops: not connected" {
		t.Fatalf("a failed delete: %q", m.policies.status)
	}

	m, _ = pressPolicyKey(t, m, "e")
	if m = fail(m, m.policies.apply.edit.pendingDocumentID); m.viewState != ViewPolicies || m.policies.status != "Could not open preset ops: not connected" {
		t.Fatalf("a failed preset read: view %v status %q", m.viewState, m.policies.status)
	}
	m = openOpsInEditor(t, m.requestPolicyNodePresetsForTest())
	m, _ = pressPolicyKey(t, m, "ctrl+s")
	if m = fail(m, m.policies.nodePresets.pendingSaveID); m.viewState != ViewPolicyEdit || m.policies.apply.err != "Saving the preset failed: not connected" {
		t.Fatalf("a failed save: view %v err %q", m.viewState, m.policies.apply.err)
	}
}

// requestPolicyNodePresetsForTest reads the presets again, as a refresh does.
func (m Model) requestPolicyNodePresetsForTest() Model {
	next, _ := m.requestNodePresets()
	return next
}

// The selection follows its row when the list moves, lands on a preset just
// saved, and d waits for the summary.
func TestNodePresetSelectionFollowsItsRow(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset)
	m = selectDefaultsRow(t, m, isNodePreset("ops"))
	before := protocol.PolicyPresetInfo{Name: "aaa", Valid: true}
	m = deliverNodePresets(t, m.requestPolicyNodePresetsForTest(), before, opsPreset)
	if row, _ := m.selectedDefaultsRow(); row.nodePreset == nil || row.nodePreset.Name != "ops" {
		t.Fatalf("the selection moved to %+v", row)
	}
	m.policies.nodePresets.selectName = "aaa"
	m = deliverNodePresets(t, m.requestPolicyNodePresetsForTest(), before, opsPreset)
	if row, _ := m.selectedDefaultsRow(); row.nodePreset == nil || row.nodePreset.Name != "aaa" {
		t.Fatalf("a saved preset is not selected: %+v", row)
	}
	m.policies.loading = true
	if m, _ = pressPolicyKey(t, m, "d"); m.policies.nodePresets.confirmDelete != nil {
		t.Fatal("d asked to delete while the summary is loading")
	}
}

// n chooses the source the row stands for, whatever kind of row it is.
func TestNodePresetSourceFollowsTheRow(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("default",
		protocol.PolicyDocumentInfoWire{Key: policyViewKeyB, SHA256: "b-doc", Size: 10}), opsPreset)
	m.policies.policy.Keys = append(m.policies.policy.Keys, protocol.PolicyKeyStatusWire{Key: policyViewKeyB, Status: adminproto.PolicyKeyNotHeld})
	for _, tc := range []struct {
		row  func(defaultsRow) bool
		want func(nodePresetSource) bool
	}{
		{isNodePreset("ops"), func(s nodePresetSource) bool { return s.nodePreset == "ops" }},
		{func(r defaultsRow) bool { return r.policy != nil && r.policy.key == policyViewKeyB }, func(s nodePresetSource) bool { return s.key == policyViewKeyB }},
		{func(r defaultsRow) bool { return r.policy != nil && r.policy.key == policy.DefaultKey }, func(s nodePresetSource) bool { return s.key == policy.DefaultKey }},
	} {
		opened, _ := pressPolicyKey(t, selectDefaultsRow(t, m, tc.row), "n")
		pick := opened.policies.nodePresets.source
		if !tc.want(pick.sources[pick.selected]) {
			t.Errorf("n chose %+v", pick.sources[pick.selected])
		}
	}
}

// A node preset the list no longer has cannot be chosen from Start Policy:
// the cursor moves back onto the last choice left.
func TestStartPolicyPickerSurvivesAShorterList(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("default"), opsPreset)
	m, _ = editKeyA(t, m)
	builtins := policytext.Presets(noderole.RoleCosigner)
	m.policies.presetPick.selected = len(builtins) + 1
	m = m.requestPolicyNodePresetsForTest().settleNodePresetList(nil, "not connected")
	if m.policies.presetPick.selected != len(builtins) {
		t.Fatalf("cursor %d after the list emptied, want %d, the last built-in", m.policies.presetPick.selected, len(builtins))
	}
	m, cmd := pressPolicyKey(t, m, "enter")
	if edit := m.policies.apply.edit; m.viewState != ViewPolicyEdit || cmd != nil || edit.opening != nil || edit.preset != builtins[len(builtins)-1].Name {
		t.Fatalf("enter: view %v preset %q opening %v", m.viewState, edit.preset, edit.opening)
	}
}

// A long node preset name keeps its summary whole in both pickers.
func TestPresetPickersKeepALongNamesSummaryWhole(t *testing.T) {
	long := protocol.PolicyPresetInfo{Name: strings.Repeat("n", 40), Summary: "the first words of a summary that wraps onto a second line at this width", Valid: true}
	m := deliverNodePresets(t, cosignerPoliciesModel("default"), long)
	m.width, m.height = MinWidth, 60
	m, _ = editKeyA(t, m)
	for name, rendered := range map[string]string{"Start Policy": stripANSI(m.renderPolicyPresetPick())} {
		flat := strings.Join(strings.Fields(rendered), " ")
		if !strings.Contains(flat, "Node preset "+long.Name+" "+long.Summary) || strings.Contains(rendered, "…") {
			t.Fatalf("%s cut the summary:\n%s", name, rendered)
		}
	}
	m = deliverNodePresets(t, cosignerPoliciesModel("default"), long)
	m.width, m.height = MinWidth, 60
	m, _ = pressPolicyKey(t, m, "n")
	if rendered := stripANSI(m.renderNodePresetSource()); !strings.Contains(strings.Join(strings.Fields(rendered), " "), "Node preset "+long.Name+" "+long.Summary) {
		t.Fatalf("Start Preset From cut the summary:\n%s", rendered)
	}
}

// The new views fit the window's body at the smallest size, keeping the
// selected choice on screen.
func TestNodePresetViewsFitTheirBodyAtMinSize(t *testing.T) {
	m := deliverNodePresets(t, cosignerPoliciesModel("own", protocol.PolicyDocumentInfoWire{Key: policyViewKeyA, SHA256: "a-doc", Size: 10}),
		opsPreset, protocol.PolicyPresetInfo{Name: strings.Repeat("n", 40), Summary: strings.Repeat("a long summary ", 30), Valid: true})
	m, _ = pressPolicyKey(t, m, "n")
	m.policies.nodePresets.source.selected = len(m.policies.nodePresets.source.sources) - 1
	m = sizedForTest(t, m, MinWidth, MinHeight)
	content := strings.Split(strings.TrimRight(stripANSI(m.renderViewContent()), "\n"), "\n")
	if len(content) > m.windowBodyHeight() || !strings.Contains(strings.Join(content, "\n"), "> Key ") {
		t.Fatalf("source picker: %d lines in a %d-line body, selected shown?\n%s", len(content), m.windowBodyHeight(), strings.Join(content, "\n"))
	}
	// A summary of the most the node sends, in the standalone layout,
	// leaves the status room.
	list := m
	list.viewState, list.standalone = ViewPolicies, true
	list.policies.nodePresets.list[1].Summary = strings.Repeat("a long summary ", 35)[:512]
	list.policies.policy.PolicySetSHA256 = strings.Repeat("5e7", 22)[:64]
	list = selectDefaultsRow(t, list, isNodePreset(strings.Repeat("n", 40)))
	list.policies.status = "Could not delete preset " + strings.Repeat("n", 40) + ": the node refused the delete"
	list = sizedForTest(t, list, MinWidth, MinHeight)
	content = strings.Split(strings.TrimRight(stripANSI(list.renderViewContent()), "\n"), "\n")
	if len(content) > list.windowBodyHeight() || !strings.Contains(strings.Join(strings.Fields(strings.Join(content, " ")), " "), "the node refused the delete") {
		t.Fatalf("list: %d lines in a %d-line body:\n%s", len(content), list.windowBodyHeight(), strings.Join(content, "\n"))
	}
	// One unbroken word, cut on its third line, which the wrap fills to the
	// window's width: no line is wider than the window.
	list.policies.nodePresets.list[1].Summary = strings.Repeat("x", 300)
	for _, line := range strings.Split(stripANSI(list.renderViewContent()), "\n") {
		if lipgloss.Width(line) > MinWidth {
			t.Fatalf("a line wider than the window: %q", line)
		}
	}
}

// Start Preset From takes in a list that arrives after n, keeping its
// choice.
func TestNodePresetSourcePickerFollowsTheList(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m, _ = pressPolicyKey(t, m, "n")
	m, _ = pressPolicyKey(t, m, "down")
	chosen := m.policies.nodePresets.source.sources[1]
	m = deliverNodePresets(t, m, opsPreset)
	pick := m.policies.nodePresets.source
	if pick.sources[pick.selected] != chosen || !strings.Contains(stripANSI(m.renderNodePresetSource()), "Node preset ops") {
		t.Fatalf("after the list: chose %+v, want %+v\n%s", pick.sources[pick.selected], chosen, stripANSI(m.renderNodePresetSource()))
	}
}

// A node preset that no longer decodes can still be edited and saved over
// the document read.
func TestEditANodePresetThatNoLongerDecodes(t *testing.T) {
	m, rec := withRecordingClient(deliverNodePresets(t, cosignerPoliciesModel("default"), oldPreset))
	m.width, m.height = 120, 40
	m = selectDefaultsRow(t, m, isNodePreset("old"))
	if footer := m.policiesFooterText(); !strings.Contains(footer, "e: Edit") {
		t.Fatalf("footer on an invalid preset = %q", footer)
	}
	m, cmd := pressPolicyKey(t, m, "e")
	sentBy(t, rec, cmd)
	broken := `{"format": "aplane.policy.v1", "role": "cosigner", "key": "default", "limits": "none"}`
	read := oldPreset
	read.SHA256 = "the-old-read"
	m = updateModel(t, m, NodePresetLoadedMsg{Preset: protocol.PolicyPresetMessage{
		BaseMessage: BaseMessage{ID: m.policies.apply.edit.pendingDocumentID}, Success: true, Preset: read, Document: broken,
	}})
	if m.viewState != ViewPolicyEdit || m.policies.apply.edit.nodePreset == nil {
		t.Fatalf("e on an invalid preset: view %v", m.viewState)
	}
	m = setPolicyEditText(m, cosignerDefaultDoc())
	m, cmd = pressPolicyKey(t, m, "ctrl+s")
	if got := sentOne(t, rec, cmd, protocol.MsgTypeSavePolicyPreset); got["name"] != "old" || got["expected_sha256"] != "the-old-read" {
		t.Fatalf("saved %v", got)
	}
	// While the delete of another is in flight, d is not offered.
	m = closedEditor(m)
	m.policies.nodePresets.pendingDeleteID = "a-delete"
	if footer := m.policiesFooterText(); strings.Contains(footer, "d: Delete") {
		t.Fatalf("footer during a delete = %q", footer)
	}
}

// A late answer to a policy apply that may have committed still names the
// recovery's cause, as a preset save's does.
func TestLatePolicyApplyAnswerNamesTheRecoveryCause(t *testing.T) {
	m := cosignerPoliciesModel("default")
	m.applySignerRecoveryState()
	m = updateModel(t, m, PolicyApplyResultMsg{Result: protocol.ApplyPolicyResultMessage{
		BaseMessage: BaseMessage{ID: "policy-apply-1"}, CommitUncertain: true, Code: protocol.ResultCodePolicyCommitUncertain, Error: "durability unknown",
	}})
	if m.viewState != ViewStoreRecovery || m.restore.recoveryError != "Policy apply: durability unknown (policy_commit_uncertain)" {
		t.Fatalf("late apply answer: view %v cause %q", m.viewState, m.restore.recoveryError)
	}
}
