// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// defaultDocInfo is the node default's summary row.
var defaultDocInfo = protocol.PolicyDocumentInfoWire{Key: policy.DefaultKey, SHA256: "def0123456789abcdef0", Size: 10}

const (
	policyViewKeyA = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	policyViewKeyB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func loadedPoliciesModel(policy protocol.PolicyMessage) Model {
	m := Model{viewState: ViewKeyList}
	next, _ := m.openPolicies()
	m = next.(Model)
	policy.ID = m.policies.pendingPolicyID
	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: policy})
	return deliverPolicyContext(next.(Model), policy.PolicySetSHA256)
}

// testContext is the context of a node of role with the built-in networks
// and assets only; a signer's when role is not yet known.
func testContext(role string) *policycontext.Context {
	if role == "" {
		role = string(noderole.RoleSigner)
	}
	ctx, err := policycontext.New(noderole.Role(role), apconfig.DefaultGenesisHashNetworkResolver(), asaset.Empty())
	if err != nil {
		panic(err)
	}
	return ctx
}

// snapshotOf is the snapshot such a node reports for policy set set.
func snapshotOf(role, set string) string {
	return policycontext.SnapshotSHA256(testContext(role).SHA256(), set)
}

// deliverPolicyContext answers the context read paired with the summary,
// describing policy set set on a node with the built-in networks and assets.
func deliverPolicyContext(m Model, set string) Model {
	msg := testContextMessage(m.policies.policy.NodeRole, m.policies.pendingContextID, set)
	next, _ := m.handlePolicyContextLoaded(PolicyContextLoadedMsg{Context: msg})
	return next.(Model)
}

// testContextMessage is the reply to context read id from a node of role
// with the built-in networks and assets, describing policy set set.
func testContextMessage(role, id, set string) protocol.PolicyContextMessage {
	ctx := testContext(role)
	msg := protocol.PolicyContextMessage{
		BaseMessage: BaseMessage{ID: id}, Success: true,
		NodeRole: string(ctx.Role()), RulesVersion: ctx.RulesVersion(), ContextSHA256: ctx.SHA256(),
		PolicySetSHA256: set, SnapshotSHA256: policycontext.SnapshotSHA256(ctx.SHA256(), set),
	}
	for token, genesis := range ctx.Networks() {
		msg.Networks = append(msg.Networks, protocol.PolicyNetwork{Network: token, GenesisHash: genesis.String()})
	}
	for _, a := range ctx.Assets().Assets() {
		msg.Assets = append(msg.Assets, protocol.ASAInfo{GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin)})
	}
	return msg
}

func TestPolicySummaryAndContextPairOnOneState(t *testing.T) {
	m := Model{viewState: ViewKeyList}
	next, _ := m.openPolicies()
	m = next.(Model)
	summaryID := m.policies.pendingPolicyID

	// The context can arrive first; a context of another policy set means the
	// policy moved between the reads, so both are read again.
	m = deliverPolicyContext(m, "older-set")
	if m.policies.snapshot != "" {
		t.Fatal("a context settled a snapshot before its summary arrived")
	}
	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: BaseMessage{ID: summaryID}, Success: true, NodeRole: "signer", PolicySetSHA256: "set-digest",
	}})
	m = next.(Model)
	if m.policies.snapshot != "" || m.policies.pendingPolicyID == "" || m.policies.pendingPolicyID == summaryID || m.policies.pendingContextID == "" {
		t.Fatalf("mismatched reads: snapshot %q pending %q/%q, want both read again", m.policies.snapshot, m.policies.pendingPolicyID, m.policies.pendingContextID)
	}

	next, _ = m.handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: BaseMessage{ID: m.policies.pendingPolicyID}, Success: true, NodeRole: "signer", PolicySetSHA256: "set-digest",
	}})
	m = deliverPolicyContext(next.(Model), "set-digest")
	if m.policies.snapshot != snapshotOf("signer", "set-digest") {
		t.Fatalf("snapshot = %q, want the context's", m.policies.snapshot)
	}
}

func TestKeyListPolicyShortcutOpensPolicies(t *testing.T) {
	m := Model{viewState: ViewKeyList, keylist: keyListState{keys: []KeyInfo{{Address: "ADDR", KeyType: "native.ed25519"}}}}
	next, cmd := m.handleKeyListKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	got := next.(Model)
	if got.viewState != ViewPolicies || !got.policies.loading || got.policies.returnView != ViewKeyList || cmd == nil {
		t.Fatalf("after p: view %v loading %v return %v cmd %v", got.viewState, got.policies.loading, got.policies.returnView, cmd)
	}
	if !strings.Contains(stripANSI(m.View()), "p: Policy defaults") {
		t.Fatal("key list does not advertise the Policy Defaults shortcut")
	}
}

func TestAdminPanelPoliciesRowOpensPolicies(t *testing.T) {
	m := Model{viewState: ViewAdminPanel, admin: adminPanelState{editingRow: -1, settings: &AdminSettings{PassphraseMethod: "none", Theme: "auto"}}}
	for i, row := range m.adminRows() {
		if row.action == "open_policies" {
			m.admin.selectedRow = i
		}
	}
	next, _ := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if next.(Model).viewState != ViewPolicies {
		t.Fatalf("view = %v, want ViewPolicies", next.(Model).viewState)
	}
}

// openLoadedDocument presses enter on the selected row and delivers the
// daemon's document response.
func openLoadedDocument(t *testing.T, m Model, doc protocol.PolicyDocumentMessage) Model {
	t.Helper()
	next, cmd := m.handlePoliciesKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.viewState != ViewPolicyDocument || !m.policies.docLoading || cmd == nil {
		t.Fatalf("enter: view %v loading %v cmd %v", m.viewState, m.policies.docLoading, cmd)
	}
	if !strings.Contains(stripANSI(m.renderPolicyDocument()), "Loading document") {
		t.Fatal("document view does not show loading")
	}
	doc.ID = m.policies.pendingDocumentID
	next, _ = m.handlePolicyDocumentLoaded(PolicyDocumentLoadedMsg{Document: doc})
	return next.(Model)
}

// The Policy Defaults list shows the node default, the role's presets and the
// policies for keys the node does not hold, and none of the held keys: a held
// key's policy is reached from Key Details. enter opens a document.
func TestPolicyDefaultsListsTheDefaultPresetsAndKeysNotHeld(t *testing.T) {
	doc := policytest.Cosigner(t, policyViewKeyA, "")
	m := loadedPoliciesModel(protocol.PolicyMessage{
		Success:         true,
		NodeRole:        "cosigner",
		Documents:       []protocol.PolicyDocumentInfoWire{defaultDocInfo, {Key: policyViewKeyA, SHA256: "0123456789abcdef0123", Size: len(doc), SignedAtUnix: 1700000000}},
		Keys:            []protocol.PolicyKeyStatusWire{{Key: policyViewKeyB, Status: "own"}, {Key: policyViewKeyA, Status: adminproto.PolicyKeyNotHeld}},
		PolicySetSHA256: "set-digest",
	})
	presets := policytext.Presets(noderole.RoleCosigner)
	rendered := stripANSI(m.renderPolicies())
	want := []string{"Policy Defaults", "cosigner node", "> Node default", "governs every key without its own policy",
		"node default (governs every key without its own policy)", "\nBuilt-in presets\n", "\nPolicies for keys not held\n", "  " + policyViewKeyA, "set-digest"}
	for _, p := range presets {
		want = append(want, "  "+p.Name)
	}
	for _, w := range want {
		if !strings.Contains(rendered, w) {
			t.Fatalf("Policy Defaults missing %q:\n%s", w, rendered)
		}
	}
	if strings.Contains(rendered, policyViewKeyB) {
		t.Fatalf("a held key is listed:\n%s", rendered)
	}
	rows := m.defaultsRows()
	if len(rows) != 2+len(presets) || rows[0].policy == nil || rows[0].policy.key != policy.DefaultKey ||
		rows[1].preset == nil || rows[1].preset.Name != presets[0].Name || rows[len(rows)-1].policy == nil || rows[len(rows)-1].policy.key != policyViewKeyA {
		t.Fatalf("rows = %+v, want the default, the presets, then key A", rows)
	}

	// A key not held: its details and its document.
	m.policies.selected = len(rows) - 1
	rendered = stripANSI(m.renderPolicies())
	for _, w := range []string{"> " + policyViewKeyA, "policy, key not held", fmt.Sprintf("%d bytes", len(doc)), "applied 2023-11-14"} {
		if !strings.Contains(rendered, w) {
			t.Fatalf("selected row details missing %q:\n%s", w, rendered)
		}
	}
	m = openLoadedDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Key: policyViewKeyA, Document: doc, SHA256: "abc"})
	if !strings.Contains(stripANSI(m.renderPolicyDocument()), `"role": "cosigner"`) {
		t.Fatalf("document view:\n%s", m.renderPolicyDocument())
	}
	if footer := m.policiesFooterText(); !strings.HasPrefix(footer, "e: Edit | x: Explain | ") {
		t.Fatalf("document footer = %q", footer)
	}
	explained, _ := pressPolicyKey(t, m, "x")
	if page := stripANSI(explained.renderPolicyDocument()); !strings.Contains(page, "Cosigner key document for "+policyViewKeyA) ||
		!strings.HasPrefix(explained.policiesFooterText(), "e: Edit | x: Text | ") {
		t.Fatalf("x on a stored document:\n%s", page)
	}
	broken := m
	broken.policies.document.Document = "{"
	broken, _ = pressPolicyKey(t, broken, "x")
	if page := stripANSI(broken.renderPolicyDocument()); !strings.Contains(page, "This document does not decode, so it cannot be explained.") {
		t.Fatalf("x on a document that does not decode:\n%s", page)
	}

	next, _ := m.handlePolicyDocumentKeys(tea.KeyMsg{Type: tea.KeyEsc})
	next, _ = next.(Model).handlePoliciesKeys(tea.KeyMsg{Type: tea.KeyEsc})
	if next.(Model).viewState != ViewKeyList {
		t.Fatalf("esc returned to %v, want ViewKeyList", next.(Model).viewState)
	}
}

// Reading the summary again keeps the selected row where it can, and holds
// it on the last row when the list has shrunk below it.
func TestPolicyDefaultsSelectionSurvivesAReload(t *testing.T) {
	summary := func(keys ...string) protocol.PolicyMessage {
		msg := protocol.PolicyMessage{Success: true, NodeRole: "signer", Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"}
		for _, key := range keys {
			msg.Keys = append(msg.Keys, protocol.PolicyKeyStatusWire{Key: key, Status: adminproto.PolicyKeyNotHeld})
		}
		return msg
	}
	reload := func(m Model, msg protocol.PolicyMessage) Model {
		next, _ := m.requestPolicy()
		msg.ID = next.(Model).policies.pendingPolicyID
		next, _ = next.(Model).handlePolicyLoaded(PolicyLoadedMsg{Policy: msg})
		return next.(Model)
	}
	m := loadedPoliciesModel(summary(policyViewKeyA))
	last := len(policytext.Presets(noderole.RoleSigner))
	m.policies.selected = last
	if m = reload(m, summary(policyViewKeyA)); m.policies.selected != last {
		t.Fatalf("a reload moved the cursor off the last preset to %d", m.policies.selected)
	}
	m.policies.selected = last + 1
	if m = reload(m, summary()); m.policies.selected != last {
		t.Fatalf("the key's row went: selected %d, want the last row %d", m.policies.selected, last)
	}
}

// enter on a preset shows its text as the node default would start from it,
// and x shows it in plain language. A preset is not edited in place, so
// neither e on its row nor on its page opens the editor.
func TestPolicyDefaultsShowsAPreset(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"})
	m.width, m.height = 120, 40
	preset := policytext.Presets(noderole.RoleSigner)[0]
	m.policies.selected = 1
	if footer := m.policiesFooterText(); strings.Contains(footer, "e: Edit") {
		t.Fatalf("a preset's row offers e: %q", footer)
	}
	if rendered := stripANSI(m.renderPolicies()); !strings.Contains(rendered, preset.Summary) {
		t.Fatalf("the selected preset's summary is not shown in full:\n%s", rendered)
	}
	if edited, cmd := pressPolicyKey(t, m, "e"); edited.viewState != ViewPolicies || cmd != nil {
		t.Fatalf("e on a preset's row: view %v cmd %v", edited.viewState, cmd)
	}

	m, cmd := pressPolicyKey(t, m, "enter")
	text, err := policytext.PresetTemplate(noderole.RoleSigner, preset.Name, policy.DefaultKey)
	if err != nil {
		t.Fatal(err)
	}
	page := stripANSI(m.renderPolicyDocument())
	if m.viewState != ViewPolicyDocument || cmd != nil || m.policies.document.Document != text ||
		!strings.Contains(page, "Preset "+preset.Name) || !strings.Contains(page, `"format": "aplane.policy.v1"`) {
		t.Fatalf("enter on a preset: view %v cmd %v\n%s", m.viewState, cmd, page)
	}
	if footer := m.policiesFooterText(); !strings.HasPrefix(footer, "x: Explain | esc/q: Back") {
		t.Fatalf("preset page footer = %q", footer)
	}
	if edited, _ := pressPolicyKey(t, m, "e"); edited.viewState != ViewPolicyDocument || edited.policies.apply.edit.active {
		t.Fatalf("e on a preset's page: view %v", edited.viewState)
	}

	m, _ = pressPolicyKey(t, m, "x")
	page = stripANSI(m.renderPolicyDocument())
	if !strings.Contains(page, "Signer default document: governs every key that has no document of its own") ||
		strings.Contains(page, `"format"`) || !strings.HasPrefix(m.policiesFooterText(), "x: Text | ") {
		t.Fatalf("x on a preset's page:\n%s\nfooter %q", page, m.policiesFooterText())
	}
	m, _ = pressPolicyKey(t, m, "x")
	if !strings.Contains(stripANSI(m.renderPolicyDocument()), `"format": "aplane.policy.v1"`) {
		t.Fatal("a second x does not return to the text")
	}

	m, _ = pressPolicyKey(t, m, "x")
	m, _ = pressPolicyKey(t, m, "esc")
	if m.viewState != ViewPolicies || m.policies.selected != 1 || m.policies.documentPreset != nil || m.policies.docExplain {
		t.Fatalf("esc: view %v selected %d preset %v explain %v", m.viewState, m.policies.selected, m.policies.documentPreset, m.policies.docExplain)
	}
	// A stored document opened next is its own, as text.
	m.policies.selected = 0
	m = openLoadedDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Key: policy.DefaultKey, Document: policytest.EmbeddedDefault(t, noderole.RoleSigner), SHA256: "abc"})
	if page := stripANSI(m.renderPolicyDocument()); strings.Contains(page, "Preset ") || !strings.Contains(page, "sha256 abc") {
		t.Fatalf("the default after a preset:\n%s", page)
	}
}

// Explain keeps its indents when it wraps: a route stays nested under
// "Routes:", its wrapped lines with it.
func TestPolicyExplainKeepsIndents(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"})
	for i, preset := range policytext.Presets(noderole.RoleSigner) {
		if preset.Name == "listed-destinations" {
			m.policies.selected = 1 + i
		}
	}
	m, _ = pressPolicyKey(t, m, "enter")
	m, _ = pressPolicyKey(t, m, "x")
	m.width = 40
	lines := m.policyExplainLines()
	route := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "  listed-destinations: from any to") {
			route = i
		}
	}
	if route < 0 || !strings.HasPrefix(lines[route+1], "  ") || strings.HasPrefix(lines[route+1], "  listed") {
		t.Fatalf("the route is not nested, or its wrapped line is not:\n%s", strings.Join(lines, "\n"))
	}
}

// x explains a document only once it is shown: while it loads, or when it
// could not be read, there is nothing to explain and the footer offers no x.
func TestPolicyDocumentExplainWaitsForTheDocument(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: "set-digest"})
	m, _ = pressPolicyKey(t, m, "enter")
	if !m.policies.docLoading {
		t.Fatal("enter on the default did not request it")
	}
	for _, state := range []string{"loading", "failed"} {
		if state == "failed" {
			m.policies.docLoading = false
			m.policies.document = protocol.PolicyDocumentMessage{Error: "denied"}
		}
		if footer := m.policiesFooterText(); strings.Contains(footer, "x:") || strings.Contains(footer, "e:") {
			t.Fatalf("%s: the footer offers x or e: %q", state, footer)
		}
		if pressed, _ := pressPolicyKey(t, m, "x"); pressed.policies.docExplain {
			t.Fatalf("%s: x turned Explain on", state)
		}
	}
}

// A node with no default document lists its presets first, under their
// heading, with no blank line above it.
func TestPolicyDefaultsWithoutADefaultStartsWithThePresets(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer", PolicySetSHA256: "set"})
	lines, _ := m.defaultsLines()
	if len(lines) == 0 || lines[0] != "Built-in presets" {
		t.Fatalf("lines = %q, want the presets' heading first", lines)
	}
}

// Each view of a preset fits the smallest window apadmin runs in.
func TestPolicyDefaultsPresetFitsAtMinSize(t *testing.T) {
	for _, role := range []noderole.Role{noderole.RoleSigner, noderole.RoleCosigner} {
		for i, preset := range policytext.Presets(role) {
			m := sizedForTest(t, Model{viewState: ViewPolicies, policies: policiesState{selected: 1 + i, policy: protocol.PolicyMessage{
				Success: true, NodeRole: string(role), Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}, PolicySetSHA256: strings.Repeat("ab", 32),
			}}}, MinWidth, MinHeight)
			for _, keys := range [][]tea.KeyType{nil, {tea.KeyEnter}, {tea.KeyEnter, tea.KeyRunes}, {tea.KeyEnter, tea.KeyRunes, tea.KeyPgDown}} {
				shown := m
				for _, key := range keys {
					msg := tea.KeyMsg{Type: key}
					if key == tea.KeyRunes {
						msg.Runes = []rune("x")
					}
					shown = updateModel(t, shown, msg)
				}
				view := stripANSI(shown.View())
				if lines := strings.Count(view, "\n") + 1; lines > MinHeight {
					t.Errorf("%s %s %v: %d lines", role, preset.Name, keys, lines)
				}
				for _, line := range strings.Split(view, "\n") {
					if w := lipgloss.Width(line); w > MinWidth {
						t.Errorf("%s %s %v: a line %d wide: %q", role, preset.Name, keys, w, line)
					}
				}
			}
		}
	}
}

func TestPoliciesViewShowsSignerDefaultAndErrors(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{
		Success:   true,
		NodeRole:  "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo},
	})
	if rows := m.policyRows(); len(rows) != 1 || rows[0].key != policy.DefaultKey {
		t.Fatalf("signer rows = %+v", rows)
	}
	opened := openLoadedDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Key: policy.DefaultKey, Document: "{\n  \"key\": \"default\"\n}\n"})
	if lines := opened.policyDocumentLines(); len(lines) != 3 {
		t.Fatalf("document lines = %q", lines)
	}
	missing := openLoadedDocument(t, m, protocol.PolicyDocumentMessage{Code: "policy_document_not_found", Error: "gone"})
	if !strings.Contains(stripANSI(missing.renderPolicyDocument()), "Document unavailable: gone") {
		t.Fatalf("missing document view:\n%s", missing.renderPolicyDocument())
	}

	failed := loadedPoliciesModel(protocol.PolicyMessage{Code: "policy_unavailable", Error: "policy is not loaded"})
	if !strings.Contains(stripANSI(failed.renderPolicies()), "Policy unavailable: policy is not loaded") {
		t.Fatalf("error view:\n%s", failed.renderPolicies())
	}
}

func TestPolicyDocumentScrollIsBounded(t *testing.T) {
	lines := make([]string, 50)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i)
	}
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo}})
	m.height = 20
	m = openLoadedDocument(t, m, protocol.PolicyDocumentMessage{Success: true, Document: strings.Join(lines, "\n")})
	for range 100 {
		next, _ := m.handlePolicyDocumentKeys(tea.KeyMsg{Type: tea.KeyPgDown})
		m = next.(Model)
	}
	if want := 50 - m.policyDocumentVisibleLines(); m.policies.scrollOffset != want {
		t.Fatalf("scroll offset = %d, want %d", m.policies.scrollOffset, want)
	}
	next, _ := m.handlePolicyDocumentKeys(tea.KeyMsg{Type: tea.KeyPgUp})
	for range 100 {
		next, _ = next.(Model).handlePolicyDocumentKeys(tea.KeyMsg{Type: tea.KeyUp})
	}
	if next.(Model).policies.scrollOffset != 0 {
		t.Fatalf("scroll offset = %d, want 0", next.(Model).policies.scrollOffset)
	}
}

// TestPoliciesViewIgnoresStaleResponses opens A, backs out, opens B, and
// then delivers A's delayed response, which must not replace B.
func TestPoliciesViewIgnoresStaleResponses(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{
		Success:   true,
		NodeRole:  "cosigner",
		Documents: []protocol.PolicyDocumentInfoWire{defaultDocInfo, {Key: policyViewKeyA, SHA256: "a"}, {Key: policyViewKeyB, SHA256: "b"}},
		Keys:      []protocol.PolicyKeyStatusWire{{Key: policyViewKeyA, Status: adminproto.PolicyKeyNotHeld}, {Key: policyViewKeyB, Status: adminproto.PolicyKeyNotHeld}},
	})
	m.policies.selected = len(m.defaultsRows()) - 2
	next, _ := m.handlePoliciesKeys(tea.KeyMsg{Type: tea.KeyEnter})
	staleID := next.(Model).policies.pendingDocumentID
	next, _ = next.(Model).handlePolicyDocumentKeys(tea.KeyMsg{Type: tea.KeyEsc})
	next, _ = next.(Model).handlePoliciesKeys(tea.KeyMsg{Type: tea.KeyDown})
	next, _ = next.(Model).handlePoliciesKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if staleID == "" || m.policies.pendingDocumentID == staleID {
		t.Fatalf("request IDs: stale %q, pending %q", staleID, m.policies.pendingDocumentID)
	}

	next, _ = m.handlePolicyDocumentLoaded(PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: BaseMessage{ID: staleID}, Success: true, Key: policyViewKeyA, Document: "A",
	}})
	if got := next.(Model); !got.policies.docLoading || got.policies.document.Key != "" {
		t.Fatalf("stale response was shown: loading %v doc %+v", got.policies.docLoading, got.policies.document)
	}
	next, _ = next.(Model).handlePolicyDocumentLoaded(PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
		BaseMessage: BaseMessage{ID: m.policies.pendingDocumentID}, Success: true, Key: policyViewKeyB, Document: "B",
	}})
	if got := next.(Model); got.policies.docLoading || got.policies.document.Key != policyViewKeyB {
		t.Fatalf("current response not shown: %+v", got.policies.document)
	}

	// A summary response for an earlier request is ignored the same way.
	refreshed, _ := m.requestPolicy()
	before := refreshed.(Model).policies.policy
	next, _ = refreshed.(Model).handlePolicyLoaded(PolicyLoadedMsg{Policy: protocol.PolicyMessage{BaseMessage: BaseMessage{ID: "old"}, Success: true, NodeRole: "signer"}})
	if got := next.(Model); !got.policies.loading || got.policies.policy.NodeRole != before.NodeRole {
		t.Fatal("stale policy summary replaced the view")
	}
}
