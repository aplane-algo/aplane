// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	tea "github.com/charmbracelet/bubbletea"
)

// The Policy Defaults view lists what keys start from: the node default, the
// role's built-in presets, and any policies stored for keys the node does not
// hold. It shows a document's exact bytes or a preset's text, either in plain
// language too. A key's own policy is edited from Key Details. A document
// changes only through the workflow in policy_apply.go, which takes a policy
// file or an edit from policy_edit.go through the same check, diff, and apply
// steps as apadmin policy apply.

// policiesState is the policy list, the document viewer, and the
// load-policy-file workflow.
type policiesState struct {
	loading      bool
	err          string
	policy       protocol.PolicyMessage
	selected     int
	scrollOffset int
	returnView   ViewState
	document     protocol.PolicyDocumentMessage
	docLoading   bool
	// documentPreset is the preset the document view shows, or nil for a
	// stored document; docExplain shows the document in plain language.
	documentPreset *policytext.Preset
	docExplain     bool
	// pendingPolicyID and pendingDocumentID name the requests this view is
	// waiting for; responses to any other request are stale and ignored.
	pendingPolicyID   string
	pendingDocumentID string
	// snapshot is the composite snapshot (policy set plus context) of the
	// summary shown, set only once the context read describes the same
	// policy set; an apply names it. pendingContextID and loadedContext pair
	// the two reads, which can arrive in either order.
	snapshot         string
	pendingContextID string
	loadedContext    *PolicyContextMessage
	// contextErr is why the context read failed, which apply and export
	// report instead of waiting for it.
	contextErr string
	// status reports the last apply on the list.
	status string
	apply  policyApplyState
	export policyExportState
	// presetPick is the starting-text picker shown before the editor.
	presetPick policyPresetPickState
	// keyEdit is the key whose policy Key Details opened the editor for, or
	// "". The list is never shown then: every way out of the edit returns to
	// Key Details. keyEditWaiting holds the edit until the summary arrives.
	keyEdit        string
	keyEditWaiting bool
}

// requestSeq numbers the request IDs this process names, so two named within
// one tick of the clock still differ.
var requestSeq atomic.Uint64

// newRequestID names a request: its prefix says what it is, and the time and
// sequence number make it distinct from every other this process sends.
func newRequestID(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), requestSeq.Add(1))
}

// PolicyDocumentLoadedMsg carries the daemon's response for one document.
type PolicyDocumentLoadedMsg struct {
	Document protocol.PolicyDocumentMessage
}

// PolicyContextLoadedMsg carries the daemon's policy context response.
type PolicyContextLoadedMsg struct {
	Context PolicyContextMessage
}

// PolicyLoadedMsg carries the daemon's policy response.
type PolicyLoadedMsg struct {
	Policy protocol.PolicyMessage
}

// policyRow is one of the node's policy documents or held keys: the node
// default first, then every held key with its coverage, then documents for
// keys not held.
type policyRow struct {
	// key is the document key the row stands for: "default" or a selector.
	key    string
	status string
	doc    *protocol.PolicyDocumentInfoWire
}

// clearPolicyWorkflow ends whatever policy screen was open when the lock,
// recovery or the session's end took over: no view returns to it, and the
// replies it waits for must not open it again over the screen that took over.
//
// The key list's policy marks and its summary read go too: the next unlock
// reads them again, and a reply to a read made before cannot mark the keys.
func (m *Model) clearPolicyWorkflow() {
	m.policies = policiesState{}
	m.keylist.ownPolicy, m.keylist.pendingPolicyID = nil, ""
}

func (m Model) openPolicies() (tea.Model, tea.Cmd) {
	m.policies = policiesState{returnView: m.viewState}
	m.viewState = ViewPolicies
	return m.requestPolicy()
}

func (m Model) requestPolicy() (tea.Model, tea.Cmd) {
	m.policies.loading = true
	m.policies.pendingPolicyID = newRequestID("policy")
	m.policies.pendingContextID = newRequestID("policy-context")
	m.policies.snapshot, m.policies.loadedContext, m.policies.contextErr = "", nil, ""
	return m, tea.Batch(
		m.sendGetPolicyCmd(m.policies.pendingPolicyID),
		m.sendGetPolicyContextCmd(m.policies.pendingContextID),
	)
}

// failPendingPolicyView settles the summary, context or document read that
// id names with err, from the daemon (an authorization denial, a node with no
// runtime bound) or from a send, so the screen shows the error rather than
// staying on Loading.
func (m Model) failPendingPolicyView(id string, err error) (Model, tea.Cmd, bool) {
	if id == "" {
		return m, nil, false
	}
	switch id {
	case m.policies.pendingPolicyID:
		m.policies.pendingPolicyID = ""
		m.policies.loading = false
		m.policies.err = err.Error()
	case m.policies.pendingContextID:
		m.policies.pendingContextID = ""
		m.policies.contextErr = err.Error()
	case m.policies.pendingDocumentID:
		m.policies.pendingDocumentID = ""
		m.policies.docLoading = false
		m.policies.document = protocol.PolicyDocumentMessage{Error: err.Error()}
		return m, nil, true
	default:
		return m, nil, false
	}
	next, cmd := m.resumeKeyPolicyEdit(nil)
	return next, cmd, true
}

// policyContextProblem is why apply and export cannot use the node's policy
// context, or "" when they can.
func (m Model) policyContextProblem() string {
	switch {
	case m.policies.contextErr != "" && m.policies.keyEdit != "":
		return "The node's policy context could not be read: " + m.policies.contextErr + ". Leave the editor and press p to try again"
	case m.policies.contextErr != "":
		return "The node's policy context could not be read: " + m.policies.contextErr + ". Refresh Policy Defaults (r) and try again"
	case m.policies.snapshot == "" || m.policies.loadedContext == nil:
		return "The node's policy context is still loading; try again"
	}
	return ""
}

// handlePolicyContextLoaded receives the context read paired with the
// summary.
func (m Model) handlePolicyContextLoaded(msg PolicyContextLoadedMsg) (tea.Model, tea.Cmd) {
	if msg.Context.ID == "" || msg.Context.ID != m.policies.pendingContextID {
		return m, nil
	}
	m.policies.pendingContextID = ""
	ctx := msg.Context
	m.policies.loadedContext = &ctx
	if !ctx.Success {
		m.policies.contextErr = ctx.Error
		if m.policies.contextErr == "" {
			m.policies.contextErr = "policy context is unavailable"
		}
	}
	m = m.refreshPolicyEditContext()
	next, cmd := m.settlePolicySnapshot()
	return next.(Model).resumeKeyPolicyEdit(cmd)
}

// settlePolicySnapshot pairs the summary and the context once both arrived.
// They describe one state only when the context names the summary's policy
// set; otherwise the policy moved between the reads and both are read again.
func (m Model) settlePolicySnapshot() (tea.Model, tea.Cmd) {
	ctx := m.policies.loadedContext
	if m.policies.pendingPolicyID != "" || ctx == nil {
		return m, nil
	}
	if !ctx.Success || !m.policies.policy.Success {
		return m, nil
	}
	if ctx.PolicySetSHA256 != m.policies.policy.PolicySetSHA256 {
		return m.requestPolicy()
	}
	m.policies.snapshot = ctx.SnapshotSHA256
	return m, nil
}

func (m Model) handlePolicyLoaded(msg PolicyLoadedMsg) (tea.Model, tea.Cmd) {
	if isKeyListPolicyRead(msg.Policy.ID) {
		return m.handleKeyListPolicy(msg), nil
	}
	if msg.Policy.ID == "" || msg.Policy.ID != m.policies.pendingPolicyID {
		return m, nil
	}
	m.policies.pendingPolicyID = ""
	m.policies.loading = false
	m.policies.policy = msg.Policy
	m.policies.err = ""
	if msg.Policy.Success {
		// The newest summary marks the key list too, whichever read it.
		m.keylist.ownPolicy = ownPolicyKeys(msg.Policy)
	} else {
		m.policies.err = msg.Policy.Error
		if m.policies.err == "" {
			m.policies.err = "policy is unavailable"
		}
	}
	if rows := m.defaultsRows(); m.policies.selected >= len(rows) {
		m.policies.selected = max(0, len(rows)-1)
	}
	next, cmd := m.settlePolicySnapshot()
	return next.(Model).resumeKeyPolicyEdit(cmd)
}

// resumeKeyPolicyEdit opens the edit Key Details waits on once its reads
// have settled: a summary that failed, or one the context confirmed or
// could not be read to confirm. A summary the context showed to be stale is
// being read again, and the edit waits for that. cmd is what the read's
// handler already returns.
func (m Model) resumeKeyPolicyEdit(cmd tea.Cmd) (Model, tea.Cmd) {
	p := m.policies
	// The lock, recovery and the session's end clear the workflow; this
	// also keeps a screen that took over another way, such as a failed
	// reconcile, from being replaced.
	if !p.keyEditWaiting || p.pendingPolicyID != "" || m.viewState != ViewPolicyEdit {
		return m, cmd
	}
	if m.policySummaryReady() && (p.pendingContextID != "" || (p.snapshot == "" && p.contextErr == "")) {
		return m, cmd
	}
	next, open := m.continueKeyPolicyEdit()
	return next.(Model), tea.Batch(cmd, open)
}

func (m Model) policyRows() []policyRow {
	p := m.policies.policy
	byKey := make(map[string]*protocol.PolicyDocumentInfoWire, len(p.Documents))
	for i := range p.Documents {
		byKey[p.Documents[i].Key] = &p.Documents[i]
	}
	rows := make([]policyRow, 0, 1+len(p.Keys))
	if doc := byKey[policy.DefaultKey]; doc != nil {
		rows = append(rows, policyRow{key: policy.DefaultKey, status: policy.DefaultKey, doc: doc})
	}
	for _, key := range p.Keys {
		rows = append(rows, policyRow{key: key.Key, status: key.Status, doc: byKey[key.Key]})
	}
	return rows
}

// defaultsRow is one line of the Policy Defaults list: the node default or a
// policy for a key the node does not hold (policy), or a built-in preset.
type defaultsRow struct {
	policy *policyRow
	preset *policytext.Preset
}

// defaultsRows lists the node default, then the role's presets, then the
// policies stored for keys the node does not hold.
func (m Model) defaultsRows() []defaultsRow {
	all := m.policyRows()
	var rows []defaultsRow
	for i := range all {
		if all[i].key == policy.DefaultKey {
			rows = append(rows, defaultsRow{policy: &all[i]})
		}
	}
	if role, err := noderole.ParseRole(m.policies.policy.NodeRole); err == nil {
		presets := policytext.Presets(role)
		for i := range presets {
			rows = append(rows, defaultsRow{preset: &presets[i]})
		}
	}
	for i := range all {
		if all[i].status == adminproto.PolicyKeyNotHeld {
			rows = append(rows, defaultsRow{policy: &all[i]})
		}
	}
	return rows
}

func (m Model) selectedDefaultsRow() (defaultsRow, bool) {
	rows := m.defaultsRows()
	if m.policies.selected < 0 || m.policies.selected >= len(rows) {
		return defaultsRow{}, false
	}
	return rows[m.policies.selected], true
}

func (m Model) handlePoliciesKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows := m.defaultsRows()
	row, ok := m.selectedDefaultsRow()
	switch msg.String() {
	case "esc", "q":
		m.viewState = m.policies.returnView
		m.policies = policiesState{}
		return m, nil
	case "r":
		m.policies.status = ""
		return m.requestPolicy()
	case "a":
		return m.openPolicyApply()
	case "x":
		return m.openPolicyExport()
	case "e":
		if ok && row.policy != nil {
			return m.openPolicyPresetPick(*row.policy)
		}
	case "up", "k":
		if m.policies.selected > 0 {
			m.policies.selected--
		}
	case "down", "j":
		if m.policies.selected < len(rows)-1 {
			m.policies.selected++
		}
	case "enter":
		switch {
		case !ok:
		case row.preset != nil:
			return m.openPresetDocument(*row.preset), nil
		case row.policy.doc != nil:
			m.policies.scrollOffset = 0
			m.policies.document = protocol.PolicyDocumentMessage{}
			m.policies.documentPreset, m.policies.docExplain = nil, false
			m.policies.docLoading = true
			m.policies.pendingDocumentID = newRequestID("policy-doc")
			m.viewState = ViewPolicyDocument
			return m, m.sendGetPolicyDocumentCmd(row.policy.doc.Key, "", m.policies.pendingDocumentID)
		}
	}
	return m, nil
}

// openPresetDocument shows preset's text as the node default would start
// from it.
func (m Model) openPresetDocument(preset policytext.Preset) Model {
	role, err := noderole.ParseRole(m.policies.policy.NodeRole)
	var text string
	if err == nil {
		text, err = policytext.PresetTemplate(role, preset.Name, policy.DefaultKey)
	}
	if err != nil {
		m.policies.status = "Cannot show that preset: " + err.Error()
		return m
	}
	m.policies.scrollOffset = 0
	m.policies.document = protocol.PolicyDocumentMessage{Success: true, Key: policy.DefaultKey, Document: text}
	m.policies.documentPreset, m.policies.docExplain = &preset, false
	m.viewState = ViewPolicyDocument
	return m
}

func (m Model) handlePolicyDocumentLoaded(msg PolicyDocumentLoadedMsg) (tea.Model, tea.Cmd) {
	if msg.Document.ID != "" && msg.Document.ID == m.policies.export.pendingID {
		return m.handlePolicyExportDocumentLoaded(msg)
	}
	if msg.Document.ID != "" && msg.Document.ID == m.policies.apply.pendingDocumentID {
		return m.handlePolicyApplyDocumentLoaded(msg)
	}
	if msg.Document.ID != "" && msg.Document.ID == m.policies.apply.edit.pendingDocumentID {
		return m.handlePolicyEditDocumentLoaded(msg)
	}
	if msg.Document.ID == "" || msg.Document.ID != m.policies.pendingDocumentID {
		return m, nil
	}
	m.policies.pendingDocumentID = ""
	m.policies.docLoading = false
	m.policies.document = msg.Document
	return m, nil
}

func (m Model) policyDocumentLines() []string {
	doc := m.policies.document
	if m.policies.docLoading || !doc.Success {
		return nil
	}
	if m.policies.docExplain {
		return m.policyExplainLines()
	}
	// The node stores a file's exact bytes, so a policy written on Windows
	// has CRLF line ends, which are line ends here.
	lines := strings.Split(strings.TrimRight(doc.Document, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

// policyExplainLines is the shown document in plain language, escaped and
// then wrapped to the view with each line's indent kept, since the indent is
// what nests a route under its heading. Stored documents and presets decode,
// so one that does not is only named.
func (m Model) policyExplainLines() []string {
	f := policyauthor.ParseBytes("document", []byte(m.policies.document.Document))
	if f.Document == nil {
		return []string{"This document does not decode, so it cannot be explained."}
	}
	_, lookup, _ := m.livePolicyAuthorContext()
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(policyauthor.Explain(f.Document, lookup), "\n"), "\n") {
		lines = append(lines, wrapIndentedLine(terminalSafe(line), m.policyDocumentWidth())...)
	}
	return lines
}

// policyDocumentKeys is the document view's footer without its scroll keys.
// A preset is starting text, edited only once a document starts from it, and
// a document still loading, or that could not be read, offers neither e nor x.
func (m Model) policyDocumentKeys() string {
	if m.policies.docLoading || !m.policies.document.Success {
		return "esc/q: Back"
	}
	keys := "x: Explain | esc/q: Back"
	if m.policies.docExplain {
		keys = "x: Text | esc/q: Back"
	}
	if m.policies.documentPreset == nil {
		keys = "e: Edit | " + keys
	}
	return keys
}

func (m Model) policyDocumentVisibleLines() int {
	return m.pagerVisibleLines(m.policyDocumentHeader(m.policyDocumentWidth()), m.policyDocumentKeys()+" | "+pagerScrollKeys)
}

func (m Model) handlePolicyDocumentKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.viewState = ViewPolicies
		m.policies.scrollOffset = 0
		m.policies.pendingDocumentID = ""
		m.policies.docLoading = false
		m.policies.documentPreset, m.policies.docExplain = nil, false
		return m, nil
	case "e":
		if m.policies.documentPreset == nil {
			return m.openPolicyEditForDocument()
		}
	case "x":
		if m.policies.docLoading || !m.policies.document.Success {
			return m, nil
		}
		m.policies.docExplain = !m.policies.docExplain
		m.policies.scrollOffset = 0
		return m, nil
	}
	scrollPager(&m.policies.scrollOffset, msg.String(), len(m.policyDocumentLines()), m.policyDocumentVisibleLines())
	return m, nil
}

func (m Model) renderPolicies() string {
	var header strings.Builder
	header.WriteString(titleStyle.Render("Policy Defaults"))
	header.WriteString("\n")
	switch {
	case m.policies.loading:
		header.WriteString(subtitleStyle.Render("Loading policy..."))
		return header.String()
	case m.policies.err != "":
		header.WriteString(subtitleStyle.Render(wrapPlainText("Policy unavailable: "+terminalSafe(m.policies.err), m.tableWidth())))
		return header.String()
	}
	p := m.policies.policy
	header.WriteString(subtitleStyle.Render(fmt.Sprintf("%s node", p.NodeRole)))
	header.WriteString("\n\n")
	lines, selectedLine := m.defaultsLines()

	var footer strings.Builder
	footer.WriteString("\n")
	if row, ok := m.selectedDefaultsRow(); ok {
		if row.preset != nil {
			footer.WriteString(wrapPlainText(row.preset.Summary, m.tableWidth()) + "\n")
		} else {
			footer.WriteString(wrapPlainText(policyStatusLabel(row.policy.key), m.tableWidth()) + "\n")
			if row.policy.doc != nil {
				footer.WriteString(policyDocumentMeta(*row.policy.doc) + "\n")
			}
		}
		footer.WriteString("\n")
	}
	footer.WriteString(subtitleStyle.Render(wrapPlainText("policy_set_sha256 "+p.PolicySetSHA256, m.tableWidth())))
	footer.WriteString("\n")
	if m.policies.status != "" {
		footer.WriteString("\n")
		footer.WriteString(wrapPlainText(terminalSafeLines(m.policies.status), m.tableWidth()))
		footer.WriteString("\n")
	}
	fixed := strings.Count(header.String(), "\n") + strings.Count(footer.String(), "\n")
	return header.String() + m.listWindow(lines, selectedLine, fixed) + footer.String()
}

// defaultsLines lays the Policy Defaults rows out under their headings, one
// line each, and says which line is the selected row's. A preset's summary
// and a key are cut to the width; the selected one is shown whole below.
func (m Model) defaultsLines() ([]string, int) {
	rows := m.defaultsRows()
	if len(rows) == 0 {
		return []string{"No policy documents."}, 0
	}
	width := m.tableWidth()
	nameWidth := len("Node default")
	for _, row := range rows {
		if row.preset != nil {
			nameWidth = max(nameWidth, len(row.preset.Name))
		}
	}
	var lines []string
	selectedLine, heading := 0, ""
	for i, row := range rows {
		section, line := "", ""
		switch {
		case row.preset != nil:
			section, line = "Presets", padRight(row.preset.Name, nameWidth)+"  "+row.preset.Summary
		case row.policy.key == policy.DefaultKey:
			line = padRight("Node default", nameWidth) + "  governs every key without its own policy"
		default:
			section, line = "Policies for keys not held", ellipsizeMiddle(terminalSafe(row.policy.key), width-2)
		}
		if section != heading {
			if len(lines) > 0 {
				lines = append(lines, "")
			}
			lines = append(lines, section)
			heading = section
		}
		cursor := "  "
		if i == m.policies.selected {
			cursor, selectedLine = "> ", len(lines)
		}
		lines = append(lines, ellipsize(cursor+line, width))
	}
	return lines, selectedLine
}

// policyStatusLabel is a Policy Defaults row's status in full: the node
// default's, or a stored policy's for a key the node does not hold.
func policyStatusLabel(key string) string {
	if key == policy.DefaultKey {
		return "node default (governs every key without its own policy)"
	}
	return "policy, key not held"
}

func policyDocumentMeta(doc protocol.PolicyDocumentInfoWire) string {
	meta := fmt.Sprintf("%d bytes  sha256 %s", doc.Size, shortDigest(doc.SHA256))
	if doc.SignedAtUnix > 0 {
		meta += "  applied " + time.Unix(doc.SignedAtUnix, 0).UTC().Format("2006-01-02 15:04Z")
	}
	return meta
}

func shortDigest(digest string) string {
	if len(digest) > 16 {
		return digest[:16] + "…"
	}
	return digest
}

func (m Model) policyDocumentWidth() int {
	if m.width < 20 {
		return 80
	}
	return m.width
}

func policyDocumentTitle() string {
	return titleStyle.Render("Policy Document") + "\n"
}

// policyDocumentHeader is what the document view draws above the document.
func (m Model) policyDocumentHeader(width int) string {
	doc := m.policies.document
	if preset := m.policies.documentPreset; preset != nil {
		return titleStyle.Render("Preset "+preset.Name) + "\n" + subtitleStyle.Render(wrapPlainText(preset.Summary, width)) + "\n\n"
	}
	return policyDocumentTitle() + subtitleStyle.Render(ellipsize(terminalSafe(doc.Key+"  sha256 "+doc.SHA256), width)) + "\n\n"
}

func (m Model) renderPolicyDocument() string {
	doc := m.policies.document
	switch {
	case m.policies.docLoading:
		return policyDocumentTitle() + subtitleStyle.Render("Loading document...")
	case !doc.Success:
		msg := doc.Error
		if msg == "" {
			msg = "document is unavailable"
		}
		return policyDocumentTitle() + subtitleStyle.Render("Document unavailable: "+terminalSafe(msg))
	}
	width := m.policyDocumentWidth()
	var sb strings.Builder
	sb.WriteString(m.policyDocumentHeader(width))
	writePagerLines(&sb, m.policyDocumentLines(), m.policies.scrollOffset, m.policyDocumentVisibleLines(), func(line string) string {
		// The stored bytes can hold control and bidirectional characters in
		// a string, which show as escapes.
		return ellipsize(terminalSafeLines(line), width)
	})
	return sb.String()
}

func (m Model) policiesFooterText() string {
	if m.viewState == ViewPolicyDocument {
		footer := m.policyDocumentKeys()
		if len(m.policyDocumentLines()) > m.policyDocumentVisibleLines() {
			footer += " | " + pagerScrollKeys
		}
		return footer
	}
	if row, ok := m.selectedDefaultsRow(); ok && row.preset != nil {
		return "up/down: Select | enter: View | a: Load file | x: Export | r: Refresh | esc/q: Back"
	}
	return "up/down: Select | enter: View | e: Edit | a: Load file | x: Export | r: Refresh | esc/q: Back"
}

// sendGetPolicyCmd requests the node's policy summary under request id.
func (m Model) sendGetPolicyCmd(id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetPolicyMessage{BaseMessage: BaseMessage{Type: protocol.MsgTypeGetPolicy, ID: id}})
	})
}

// sendGetPolicyContextCmd requests the node's policy context under request id.
func (m Model) sendGetPolicyContextCmd(id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetPolicyContextMessage{BaseMessage: BaseMessage{Type: protocol.MsgTypeGetPolicyContext, ID: id}})
	})
}

// sendGetPolicyDocumentCmd requests one policy document under request id. A
// snapshot, when given, has the node refuse the read if its policy or context
// moved since then.
func (m Model) sendGetPolicyDocumentCmd(key, snapshot, id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetPolicyDocumentMessage{
			BaseMessage:            BaseMessage{Type: protocol.MsgTypeGetPolicyDocument, ID: id},
			Key:                    key,
			ExpectedSnapshotSHA256: snapshot,
		})
	})
}
