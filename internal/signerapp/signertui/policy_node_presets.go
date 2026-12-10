// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor/authortui"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	tea "github.com/charmbracelet/bubbletea"
)

// Node presets are starting text the operator saved on the node, listed on
// Policy Defaults after the built-in presets and offered after them when a
// policy is started. n starts a new one from any document the screen knows
// (the node default, a built-in or node preset, a key's own policy), in the
// editor, which names and saves it on ctrl+s. A policy started from a preset
// gets a full copy, so editing or deleting a preset changes no policy.

// nodePresetsState is the node's presets as Policy Defaults lists them, and
// the requests in flight for them.
type nodePresetsState struct {
	list    []protocol.PolicyPresetInfo
	listErr string
	// pendingListID names the list read in flight; any other is stale.
	pendingListID string
	// confirmDelete is the preset d asked to delete, until the next key.
	confirmDelete   *protocol.PolicyPresetInfo
	pendingDeleteID string
	deleting        string
	source          nodePresetSourceState
	name            nodePresetNameState
	// pendingSaveID names the save in flight and savingName its preset.
	pendingSaveID string
	savingName    string
	// selectName is the preset to select once the list next arrives: the
	// one just saved.
	selectName string
}

// nodePresetTarget is the node preset an editor saves to. Its name is empty
// for a new preset, which is named on save; sha256 is the document a save
// replaces.
type nodePresetTarget struct {
	name   string
	sha256 string
	// from says what a new preset started from.
	from string
}

// nodePresetOpenPurpose is what a preset or document read for the editor
// opens: a preset to edit, a policy started from a preset, or a new preset
// started from a document.
type nodePresetOpenPurpose int

const (
	openPresetToEdit nodePresetOpenPurpose = iota + 1
	openPresetToStartPolicy
	openSourceForPreset
)

// nodePresetOpen is the read the editor waits on, with what it is for.
type nodePresetOpen struct {
	purpose nodePresetOpenPurpose
	name    string
	// row is the policy a preset starts, for openPresetToStartPolicy.
	row policyRow
	// from and key describe a new preset's source document.
	from string
	key  string
}

// subject names what the read opens, in messages.
func (o nodePresetOpen) subject() string {
	if o.name == "" {
		return o.from
	}
	return "preset " + o.name
}

// nodePresetSource is one document a new preset can start from.
type nodePresetSource struct {
	// label is how the picker names it; a key's policy is named by its key.
	label string
	// from names the source in the new preset's header.
	from string
	// builtin is a built-in preset's name, nodePreset a node preset's, and
	// key a stored document's key: one of the three is set.
	builtin    string
	nodePreset string
	key        string
	summary    string
}

// nodePresetSourceState is the picker n opens.
type nodePresetSourceState struct {
	sources  []nodePresetSource
	selected int
}

// nodePresetNameState is the name prompt a new preset's save opens.
type nodePresetNameState struct {
	name string
	err  string
}

// NodePresetsLoadedMsg carries the daemon's list_policy_presets response.
type NodePresetsLoadedMsg struct {
	List protocol.PolicyPresetsMessage
}

// NodePresetLoadedMsg carries the daemon's get_policy_preset response.
type NodePresetLoadedMsg struct {
	Preset protocol.PolicyPresetMessage
}

// NodePresetSavedMsg carries the daemon's save_policy_preset response.
type NodePresetSavedMsg struct {
	Result protocol.SavePolicyPresetResultMessage
}

// NodePresetDeletedMsg carries the daemon's delete_policy_preset response.
type NodePresetDeletedMsg struct {
	Result protocol.DeletePolicyPresetResultMessage
}

// requestNodePresets reads the node's presets again.
func (m Model) requestNodePresets() (Model, tea.Cmd) {
	id := newRequestID("policy-presets")
	m.policies.nodePresets.pendingListID = id
	return m, operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.ListPolicyPresetsMessage{BaseMessage: BaseMessage{Type: protocol.MsgTypeListPolicyPresets, ID: id}})
	})
}

func (m Model) handleNodePresetsLoaded(msg NodePresetsLoadedMsg) (tea.Model, tea.Cmd) {
	np := &m.policies.nodePresets
	if msg.List.ID == "" || msg.List.ID != np.pendingListID {
		return m, nil
	}
	list, problem := msg.List.Presets, ""
	if !msg.List.Success {
		list, problem = nil, policyResultError(msg.List.Code, msg.List.Error, "the node's presets are unavailable")
	}
	return m.settleNodePresetList(list, problem).resumeKeyPolicyEdit(nil)
}

// settleNodePresetList installs the list read, or why it failed. The
// selection stays on the row it was on, or moves to the preset just saved;
// a row that is gone gives way to the nearest one.
func (m Model) settleNodePresetList(list []protocol.PolicyPresetInfo, problem string) Model {
	np := &m.policies.nodePresets
	keep := ""
	if row, ok := m.selectedDefaultsRow(); ok {
		keep = row.id()
	}
	if np.selectName != "" {
		keep = defaultsRow{nodePreset: &protocol.PolicyPresetInfo{Name: np.selectName}}.id()
	}
	np.pendingListID, np.selectName = "", ""
	np.list, np.listErr = list, problem
	rows := m.defaultsRows()
	m.policies.selected = min(m.policies.selected, max(0, len(rows)-1))
	for i, row := range rows {
		if row.id() == keep {
			m.policies.selected = i
		}
	}
	if pick := &m.policies.presetPick; pick.selected > len(pick.presets)+len(m.validNodePresets()) {
		pick.selected = len(pick.presets) + len(m.validNodePresets())
	}
	if source := &m.policies.nodePresets.source; m.viewState == ViewPolicyPresetSource && source.selected < len(source.sources) {
		chosen := source.sources[source.selected]
		source.sources, source.selected = m.nodePresetSources(), 0
		for i, s := range source.sources {
			if s == chosen {
				source.selected = i
			}
		}
	}
	return m
}

// validNodePresets are the node's presets that still decode, the ones a
// policy can start from.
func (m Model) validNodePresets() []protocol.PolicyPresetInfo {
	var out []protocol.PolicyPresetInfo
	for _, p := range m.policies.nodePresets.list {
		if p.Valid {
			out = append(out, p)
		}
	}
	return out
}

// openNodePresetDocument shows a node preset's document.
func (m Model) openNodePresetDocument(info protocol.PolicyPresetInfo) (tea.Model, tea.Cmd) {
	m.policies.scrollOffset = 0
	m.policies.document = protocol.PolicyDocumentMessage{}
	m.policies.documentPreset, m.policies.docExplain = nil, false
	m.policies.documentNodePreset = &info
	m.policies.docLoading = true
	m.policies.pendingDocumentID = newRequestID("policy-preset")
	m.viewState = ViewPolicyDocument
	return m, m.sendGetNodePresetCmd(info.Name, m.policies.pendingDocumentID)
}

// openForPresetEditor shows the editor's loading screen while it reads what
// open names: a node preset, or with key set a stored policy document.
func (m Model) openForPresetEditor(open nodePresetOpen) (tea.Model, tea.Cmd) {
	id := newRequestID("policy-preset-open")
	m.policies.apply = policyApplyState{edit: policyEditState{active: true, loading: true, pendingDocumentID: id, opening: &open}}
	m.policies.status = ""
	m.viewState = ViewPolicyEdit
	if open.purpose == openSourceForPreset && open.key != "" {
		return m, m.sendGetPolicyDocumentCmd(open.key, "", id)
	}
	return m, m.sendGetNodePresetCmd(open.name, id)
}

func (m Model) handleNodePresetLoaded(msg NodePresetLoadedMsg) (tea.Model, tea.Cmd) {
	p := msg.Preset
	switch {
	case p.ID == "":
		return m, nil
	case p.ID == m.policies.pendingDocumentID && m.policies.documentNodePreset != nil:
		m.policies.pendingDocumentID = ""
		m.policies.docLoading = false
		if !p.Success {
			m.policies.document = protocol.PolicyDocumentMessage{Error: policyResultError(p.Code, p.Error, "the preset is unavailable")}
			return m, nil
		}
		info := p.Preset
		m.policies.documentNodePreset = &info
		// The node holds a preset compact; it is shown, like starting text,
		// indented.
		m.policies.document = protocol.PolicyDocumentMessage{Success: true, Key: policy.DefaultKey, Document: editablePolicyText(p.Document)}
		return m, nil
	case p.ID == m.policies.apply.edit.pendingDocumentID && m.policies.apply.edit.opening != nil:
		if !p.Success {
			return m.closePolicyApply("Could not open " + m.policies.apply.edit.opening.subject() + ": " + policyResultError(p.Code, p.Error, "the preset is unavailable")), nil
		}
		return m.finishPresetEditorOpen(p.Document, p.Preset.SHA256)
	}
	return m, nil
}

// finishPresetEditorOpen opens the editor on what the read it waited on
// returned: document, and for a node preset its digest.
func (m Model) finishPresetEditorOpen(document, sha256 string) (tea.Model, tea.Cmd) {
	open := *m.policies.apply.edit.opening
	body := editablePolicyText(document) + "\n"
	switch open.purpose {
	case openPresetToEdit:
		return m.startNodePresetEditor(body, nodePresetTarget{name: open.name, sha256: sha256}), nil
	case openPresetToStartPolicy:
		role, err := noderole.ParseRole(m.policies.policy.NodeRole)
		var text string
		if err == nil {
			text, err = policytext.NodePresetTemplate(role, open.name, body, open.row.key)
		}
		if err != nil {
			return m.closePolicyApply("Cannot start from that preset: " + err.Error()), nil
		}
		m = m.startPolicyEditor(open.row.key, text, open.row.doc == nil)
		if m.viewState == ViewPolicyEdit {
			m.policies.apply.edit.preset = open.name
		}
		return m, nil
	default:
		key := open.key
		if key == "" {
			key = policy.DefaultKey
		}
		text, err := policytext.NodePresetDraft(open.from, body, key)
		if err != nil {
			return m.closePolicyApply("Cannot start a preset from that: " + err.Error()), nil
		}
		return m.startNodePresetEditor(text, nodePresetTarget{from: open.from}), nil
	}
}

// startNodePresetEditor opens the editor on text, saving to target.
func (m Model) startNodePresetEditor(text string, target nodePresetTarget) Model {
	m = m.startPolicyEditor(policy.DefaultKey, text, target.name == "")
	if m.viewState != ViewPolicyEdit {
		return m
	}
	edit := &m.policies.apply.edit
	edit.nodePreset = &target
	if edit.hasForm {
		edit.form = withPresetSubmit(edit.form)
	}
	return m
}

// withPresetSubmit has the form's s and ctrl+s say they save the preset.
func withPresetSubmit(form authortui.Model) authortui.Model {
	return form.WithSubmit("Save", "save the preset; a new one is named first")
}

// nodePresetSources lists what a new preset can start from: the node
// default, the built-in presets, the node's presets, then every key's own
// policy the node stores.
func (m Model) nodePresetSources() []nodePresetSource {
	rows := m.policyRows()
	var out []nodePresetSource
	for _, row := range rows {
		if row.key == policy.DefaultKey && row.doc != nil {
			out = append(out, nodePresetSource{label: "Node default", from: "the node default", key: policy.DefaultKey})
		}
	}
	if role, err := noderole.ParseRole(m.policies.policy.NodeRole); err == nil {
		for _, p := range policytext.Presets(role) {
			out = append(out, nodePresetSource{label: "Preset " + p.Name, from: fmt.Sprintf("the %q preset", p.Name), builtin: p.Name, summary: p.Summary})
		}
	}
	for _, p := range m.policies.nodePresets.list {
		out = append(out, nodePresetSource{label: "Node preset " + p.Name, from: fmt.Sprintf("the node's %q preset", p.Name), nodePreset: p.Name, summary: nodePresetSummary(p)})
	}
	for _, row := range rows {
		if row.key != policy.DefaultKey && row.doc != nil {
			out = append(out, nodePresetSource{from: "key " + row.key + "'s policy", key: row.key})
		}
	}
	return out
}

// sourceForRow is the source a Policy Defaults row stands for, so n starts
// from the row it is pressed on.
func sourceForRow(sources []nodePresetSource, row defaultsRow) int {
	if row.policy != nil && row.policy.doc == nil {
		return 0
	}
	for i, s := range sources {
		switch {
		case row.preset != nil && s.builtin == row.preset.Name,
			row.nodePreset != nil && s.nodePreset == row.nodePreset.Name,
			row.policy != nil && s.key == row.policy.key:
			return i
		}
	}
	return 0
}

// openNodePresetSource shows what a new preset can start from, with the
// selected row's document chosen.
func (m Model) openNodePresetSource() (tea.Model, tea.Cmd) {
	if !m.policySummaryReady() {
		return m, nil
	}
	sources := m.nodePresetSources()
	if len(sources) == 0 {
		return m, nil
	}
	selected := 0
	if row, ok := m.selectedDefaultsRow(); ok {
		selected = sourceForRow(sources, row)
	}
	m.policies.nodePresets.source = nodePresetSourceState{sources: sources, selected: selected}
	m.policies.status = ""
	m.viewState = ViewPolicyPresetSource
	return m, nil
}

func (m Model) handleNodePresetSourceKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	pick := &m.policies.nodePresets.source
	switch msg.String() {
	case "esc", "q":
		m.policies.nodePresets.source = nodePresetSourceState{}
		m.viewState = ViewPolicies
	case "up", "k":
		if pick.selected > 0 {
			pick.selected--
		}
	case "down", "j":
		if pick.selected < len(pick.sources)-1 {
			pick.selected++
		}
	case "enter":
		if pick.selected >= len(pick.sources) {
			return m, nil
		}
		source := pick.sources[pick.selected]
		m.policies.nodePresets.source = nodePresetSourceState{}
		switch {
		case source.builtin != "":
			return m.startPresetFromBuiltin(source)
		case source.nodePreset != "":
			return m.openForPresetEditor(nodePresetOpen{purpose: openSourceForPreset, name: source.nodePreset, from: source.from})
		default:
			return m.openForPresetEditor(nodePresetOpen{purpose: openSourceForPreset, from: source.from, key: source.key})
		}
	}
	return m, nil
}

// startPresetFromBuiltin opens a new preset on a built-in preset's text,
// which apadmin holds.
func (m Model) startPresetFromBuiltin(source nodePresetSource) (tea.Model, tea.Cmd) {
	role, err := noderole.ParseRole(m.policies.policy.NodeRole)
	var data []byte
	if err == nil {
		_, data, err = policytext.PresetDocument(role, source.builtin)
	}
	var text string
	if err == nil {
		text, err = policytext.NodePresetDraft(source.from, string(data), policy.DefaultKey)
	}
	if err != nil {
		m.policies.status = "Cannot start a preset from that: " + err.Error()
		m.viewState = ViewPolicies
		return m, nil
	}
	return m.startNodePresetEditor(text, nodePresetTarget{from: source.from}), nil
}

func (m Model) renderNodePresetSource() string {
	pick := m.policies.nodePresets.source
	width := m.tableWidth()
	choices := make([]presetChoice, len(pick.sources))
	for i, source := range pick.sources {
		choices[i] = presetChoice{label: terminalSafe(source.label), summary: terminalSafe(source.summary)}
		if source.key != "" && source.key != policy.DefaultKey {
			choices[i].label = "Key " + ellipsizeMiddle(terminalSafe(source.key), max(8, width-len("> Key 's policy"))) + "'s policy"
		}
	}
	lines, selectedLine := m.presetChoiceLines(choices, pick.selected)
	// The title's margin is a rendered line of its own.
	header := strings.Split(titleStyle.Render("Start Preset From"), "\n")
	return strings.Join(fitPresetPick(header, lines, selectedLine, m.windowBodyHeight()), "\n")
}

// nodePresetSummary is what a list says about p: its summary, or why it no
// longer decodes.
func nodePresetSummary(p protocol.PolicyPresetInfo) string {
	if !p.Valid {
		return "does not decode: " + p.Problem
	}
	return p.Summary
}

// submitNodePreset saves doc, the edited preset: at once when it has a name,
// or once the name prompt gives a new one its name.
func (m Model) submitNodePreset(doc adminproto.PolicyDocument) (tea.Model, tea.Cmd) {
	target := m.policies.apply.edit.nodePreset
	m.policies.apply.doc = doc
	if target.name == "" {
		m.policies.nodePresets.name.err = ""
		m.viewState = ViewPolicyPresetName
		return m, nil
	}
	return m.sendNodePresetSave(target.name, target.sha256)
}

// sendNodePresetSave saves the checked document as preset name, replacing
// the document whose digest expected names, or a new preset when it is "".
func (m Model) sendNodePresetSave(name, expected string) (tea.Model, tea.Cmd) {
	np := &m.policies.nodePresets
	np.pendingSaveID, np.savingName = newRequestID("policy-preset-save"), name
	m.policies.apply.busy = "Saving preset..."
	id, document := np.pendingSaveID, m.policies.apply.doc.Document
	return m, operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.SavePolicyPresetMessage{
			BaseMessage: BaseMessage{Type: protocol.MsgTypeSavePolicyPreset, ID: id},
			Name:        name, Document: document, ExpectedSHA256: expected,
		})
	})
}

// nodePresetNameProblem is why name cannot name a new preset, or "": the
// node refuses the same names, and says so once a save reaches it.
func (m Model) nodePresetNameProblem(name string) string {
	if err := policypresets.ValidateName(name); err != nil {
		return err.Error()
	}
	if policytext.IsBuiltInPresetName(name) {
		return fmt.Sprintf("%q is a built-in preset's name; choose another.", name)
	}
	for _, p := range m.policies.nodePresets.list {
		if p.Name == name {
			return fmt.Sprintf("This node already has a preset %q; choose another name, or edit that one.", name)
		}
	}
	return ""
}

func (m Model) handleNodePresetNameKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.policies.apply.busy != "" {
		// A save in flight may commit; its answer says what happened.
		return m, nil
	}
	prompt := &m.policies.nodePresets.name
	switch msg.String() {
	case "esc":
		m.viewState = ViewPolicyEdit
		return m, nil
	case "enter":
		if problem := m.nodePresetNameProblem(prompt.name); problem != "" {
			prompt.err = problem
			return m, nil
		}
		prompt.err = ""
		return m.sendNodePresetSave(prompt.name, "")
	case "backspace", "delete":
		prompt.name = trimLastRune(prompt.name)
		prompt.err = ""
		return m, nil
	}
	if text, ok := keyinput.Text(msg); ok {
		prompt.name += text
		prompt.err = ""
	}
	return m, nil
}

func (m Model) renderNodePresetName() string {
	prompt := m.policies.nodePresets.name
	var body strings.Builder
	body.WriteString(titleStyle.Render("Save Preset"))
	body.WriteString("\n\n")
	body.WriteString("Save preset as:\n")
	body.WriteString(inputActiveStyle.Width(m.constrainParameterFieldWidth(44)).Render(terminalSafe(prompt.name)))
	body.WriteString("\n" + helpStyle.Render(fmt.Sprintf("lowercase letters, digits, - or _; at most %d", policypresets.MaxNameLength)))
	body.WriteString("\n")
	if busy := m.policies.apply.busy; busy != "" {
		body.WriteString("\n" + subtitleStyle.Render(busy) + "\n")
	}
	if prompt.err != "" {
		body.WriteString("\n" + errorStyle.Render(wrapPlainText(terminalSafeLines(prompt.err), m.popupBodyWidth(60))) + "\n")
	}
	return m.renderPopup(60, body.String())
}

func (m Model) handleNodePresetSaved(msg NodePresetSavedMsg) (tea.Model, tea.Cmd) {
	r := msg.Result
	np := &m.policies.nodePresets
	if r.ID == "" {
		return m, nil
	}
	if r.ID != np.pendingSaveID {
		// The daemon enters recovery, and pushes the status that clears the
		// workflow and the save with it, before it answers a save that may
		// have committed.
		if r.CommitUncertain && np.pendingSaveID == "" {
			return m.showRecoveryBlockedReply("Preset save: " + policyResultError(r.Code, r.Error, "the preset may have been saved"))
		}
		return m, nil
	}
	np.pendingSaveID = ""
	name := np.savingName
	apply := &m.policies.apply
	apply.busy = ""
	if r.Success {
		status := fmt.Sprintf("Saved preset %s as generation %s.", name, r.GenerationID)
		if r.GenerationID == "" {
			status = fmt.Sprintf("Preset %s is unchanged.", name)
		}
		if n := len(r.Warnings); n > 0 {
			status += fmt.Sprintf(" It has %d warning(s).", n)
		}
		m = m.closePolicyApply(status)
		m.policies.nodePresets.selectName = name
		return m.requestNodePresets()
	}
	isNew := apply.edit.nodePreset != nil && apply.edit.nodePreset.name == ""
	switch {
	case isNew && (r.Code == protocol.ResultCodePolicyPresetNameInvalid || r.Code == protocol.ResultCodePolicyPresetExists):
		np.name.err = policyResultError(r.Code, r.Error, "the node refused that name")
		m.viewState = ViewPolicyPresetName
		return m, nil
	case r.CommitUncertain:
		return m.showRecoveryBlockedReply("Preset save: " + policyResultError(r.Code, r.Error, "the preset may have been saved"))
	}
	m.viewState = ViewPolicyEdit
	apply.err = policyResultError(r.Code, r.Error, "saving the preset failed")
	if r.Code == protocol.ResultCodePolicyPresetInvalid {
		names := map[string]string{policy.DefaultKey: apply.file}
		apply.problems = append(policyProblemLines("error", r.Errors, names), policyProblemLines("warning", r.Warnings, names)...)
		apply.checkProblems = append(policyAuthorProblems(policyauthor.SeverityError, r.Errors, apply.file),
			policyAuthorProblems(policyauthor.SeverityWarning, r.Warnings, apply.file)...)
		if apply.edit.hasForm {
			apply.edit.form = apply.edit.form.WithCheckProblems(apply.checkProblems)
		}
	}
	return m, nil
}

// askDeleteNodePreset asks before deleting p; the next key answers.
func (m Model) askDeleteNodePreset(p protocol.PolicyPresetInfo) Model {
	m.policies.nodePresets.confirmDelete = &p
	m.policies.status = fmt.Sprintf("Delete preset %s? Press y to delete it, or any other key to keep it.", p.Name)
	return m
}

// answerDeleteNodePreset deletes the preset d asked about on y; any other
// key keeps it.
func (m Model) answerDeleteNodePreset(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	p := *m.policies.nodePresets.confirmDelete
	m.policies.nodePresets.confirmDelete = nil
	m.policies.status = ""
	if msg.String() != "y" {
		return m, nil
	}
	np := &m.policies.nodePresets
	np.pendingDeleteID, np.deleting = newRequestID("policy-preset-delete"), p.Name
	m.policies.status = "Deleting preset " + p.Name + "..."
	id := np.pendingDeleteID
	return m, operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.DeletePolicyPresetMessage{
			BaseMessage: BaseMessage{Type: protocol.MsgTypeDeletePolicyPreset, ID: id},
			Name:        p.Name, ExpectedSHA256: p.SHA256,
		})
	})
}

func (m Model) handleNodePresetDeleted(msg NodePresetDeletedMsg) (tea.Model, tea.Cmd) {
	r := msg.Result
	np := &m.policies.nodePresets
	if r.ID == "" {
		return m, nil
	}
	if r.CommitUncertain && (r.ID == np.pendingDeleteID || np.pendingDeleteID == "") {
		// As for a save: the recovery's pushed status may have come first.
		return m.showRecoveryBlockedReply("Preset delete: " + policyResultError(r.Code, r.Error, "the preset may have been deleted"))
	}
	if r.ID != np.pendingDeleteID {
		return m, nil
	}
	np.pendingDeleteID = ""
	if r.Success {
		m.policies.status = fmt.Sprintf("Deleted preset %s as generation %s.", np.deleting, r.GenerationID)
	} else {
		m.policies.status = "Could not delete preset " + np.deleting + ": " + policyResultError(r.Code, r.Error, "the delete failed")
	}
	np.deleting = ""
	return m.requestNodePresets()
}

// failPendingNodePresets settles the preset request id names with err, from
// the daemon or from a send.
func (m Model) failPendingNodePresets(id string, err error) (Model, tea.Cmd, bool) {
	np := &m.policies.nodePresets
	switch id {
	case "":
		return m, nil, false
	case np.pendingListID:
		next, cmd := m.settleNodePresetList(nil, err.Error()).resumeKeyPolicyEdit(nil)
		return next, cmd, true
	case np.pendingDeleteID:
		np.pendingDeleteID = ""
		m.policies.status = "Could not delete preset " + np.deleting + ": " + err.Error()
		np.deleting = ""
	case np.pendingSaveID:
		np.pendingSaveID = ""
		m.policies.apply.busy = ""
		m.policies.apply.err = "Saving the preset failed: " + err.Error()
		m.viewState = ViewPolicyEdit
	default:
		return m, nil, false
	}
	return m, nil, true
}

func (m Model) sendGetNodePresetCmd(name, id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetPolicyPresetMessage{BaseMessage: BaseMessage{Type: protocol.MsgTypeGetPolicyPreset, ID: id}, Name: name})
	})
}
