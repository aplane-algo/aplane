// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// The deployment inspection shows what the node serves and enforces now for
// the keys a client generated, or for those the key list shows, as apadmin
// inspect prints it. It is read whole, as one state of the node, when it
// opens, on r, on every keys_changed, changes_changed and enrollment_changed
// notification, and on the way back from a screen opened from it.

// The node says its queue or its keys changed while it still holds the store
// lock that a read asks for without waiting, so the read that follows is
// often refused as busy. It is asked again after inspectBusyDelay, up to
// inspectBusyTries times in all, before the refusal is shown.
const (
	inspectBusyDelay = 100 * time.Millisecond
	inspectBusyTries = 20
)

// inspectRetryMsg asks again what the request id names was refused.
type inspectRetryMsg struct{ id string }

// inspectState is the choice of what to inspect and the inspection itself.
type inspectState struct {
	// clients is the clients offered, as last read.
	clients protocol.DeploymentClientsMessage
	// picked is the row chosen: the keys the key list shows, then each
	// client.
	picked int
	// client and selectors are what is inspected; one of them is set.
	client    string
	selectors []string
	// readID names the request in flight, the clients' or a page's. pages is
	// what the pages read before it hold, joined, and moved counts the times
	// this read began again.
	readID string
	pages  protocol.DeploymentInspectionMessage
	moved  int
	// busy counts the requests in a row the node refused as store_busy.
	busy int
	// dirty records a notification during that read, which is made again
	// once it completes.
	dirty bool
	// shown is the inspection last read whole; selected is a key of it.
	shown    protocol.DeploymentInspectionMessage
	selected int
	// factsOffset is the first of the selected key's facts drawn, where they
	// don't all fit.
	factsOffset int
	// err is why the last read failed, and status what the screen reports.
	err    string
	status string
}

// DeploymentClientsMsg carries the clients an inspection can select.
type DeploymentClientsMsg struct {
	Clients protocol.DeploymentClientsMessage
}

// DeploymentInspectionMsg carries one page of an inspection.
type DeploymentInspectionMsg struct {
	Inspection protocol.DeploymentInspectionMessage
}

func init() {
	signerMessageDecoders[protocol.MsgTypeDeploymentClients] = decodeAs(func(r protocol.DeploymentClientsMessage) tea.Msg {
		return DeploymentClientsMsg{Clients: r}
	})
	signerMessageDecoders[protocol.MsgTypeDeploymentInspection] = decodeAs(func(r protocol.DeploymentInspectionMessage) tea.Msg {
		return DeploymentInspectionMsg{Inspection: r}
	})
}

// openInspectPick offers what to inspect.
func (m Model) openInspectPick() (tea.Model, tea.Cmd) {
	m.inspect = inspectState{}
	// Key details still being read belong to the key list left here.
	m.details.requestID = ""
	m.viewState = ViewInspectPick
	return m.readInspection()
}

// readInspection reads what the screen shows from its start: the clients
// while the choice is up, and the inspection after.
func (m Model) readInspection() (Model, tea.Cmd) {
	m.inspect.pages, m.inspect.moved, m.inspect.dirty = protocol.DeploymentInspectionMessage{}, 0, false
	m.inspect.busy = 0
	return m.sendInspectRead()
}

// sendInspectRead sends the next request of the read in flight, under a new
// ID that supersedes any other.
func (m Model) sendInspectRead() (Model, tea.Cmd) {
	id := newRequestID("inspect")
	m.inspect.readID = id
	if m.inspect.client == "" && m.inspect.selectors == nil {
		return m, operationCmd(m.adminClient, id, func(c *IPCClient) error {
			return c.sendMessage(protocol.ListDeploymentClientsMessage{BaseMessage: base(protocol.MsgTypeListDeploymentClients, id)})
		})
	}
	request := protocol.InspectDeploymentMessage{
		BaseMessage: base(protocol.MsgTypeInspectDeployment, id),
		Client:      m.inspect.client, Selectors: m.inspect.selectors,
		Cursor: m.inspect.pages.NextCursor, State: m.inspect.pages.State,
	}
	return m, operationCmd(m.adminClient, id, func(c *IPCClient) error { return c.sendMessage(request) })
}

// endInspectRead ends the read in flight with err, and reads again if the
// node changed meanwhile.
func (m Model) endInspectRead(err string) (Model, tea.Cmd) {
	m.inspect.readID, m.inspect.err = "", err
	if m.inspect.dirty {
		return m.readInspection()
	}
	return m, nil
}

// refuseInspectRead settles a request the node refused: one the store was
// busy for is made again after a while, and any other refusal ends the read.
func (m Model) refuseInspectRead(code, message, fallback string) (Model, tea.Cmd) {
	m.inspect.busy++
	if code != protocol.ResultCodeStoreBusy || m.inspect.busy >= inspectBusyTries {
		return m.endInspectRead(policyResultError(code, message, fallback))
	}
	id := m.inspect.readID
	return m, tea.Tick(inspectBusyDelay, func(time.Time) tea.Msg { return inspectRetryMsg{id: id} })
}

// handleInspectRetry makes the refused request again, unless another read or
// another screen has taken its place.
func (m Model) handleInspectRetry(msg inspectRetryMsg) (tea.Model, tea.Cmd) {
	if msg.id != m.inspect.readID || (m.viewState != ViewInspectPick && m.viewState != ViewInspection) {
		return m, nil
	}
	return m.sendInspectRead()
}

func (m Model) handleDeploymentClients(msg DeploymentClientsMsg) (tea.Model, tea.Cmd) {
	clients := msg.Clients
	switch {
	case clients.ID == "" || clients.ID != m.inspect.readID:
		return m, nil
	case !clients.Success:
		return m.refuseInspectRead(clients.Code, clients.Error, "the clients could not be read")
	}
	if m.inspect.picked > 0 {
		// The choice stays on its client, or returns to the key list's keys.
		picked := m.inspect.clients.Clients[m.inspect.picked-1].Fingerprint
		m.inspect.picked = 1 + slices.IndexFunc(clients.Clients, func(a protocol.DeploymentClientWire) bool { return a.Fingerprint == picked })
	}
	m.inspect.clients = clients
	return m.endInspectRead("")
}

func (m Model) handleDeploymentInspection(msg DeploymentInspectionMsg) (tea.Model, tea.Cmd) {
	page := msg.Inspection
	switch {
	case page.ID == "" || page.ID != m.inspect.readID:
		return m, nil
	case page.Code == protocol.ResultCodeInspectionMoved:
		// The pages read so far describe a state the node has left.
		if m.inspect.moved++; m.inspect.moved >= policyreview.DeploymentAttempts {
			return m.endInspectRead(policyreview.DeploymentMoving)
		}
		m.inspect.pages = protocol.DeploymentInspectionMessage{}
		return m.sendInspectRead()
	case !page.Success:
		return m.refuseInspectRead(page.Code, page.Error, "the node could not be inspected")
	}
	page.Keys = append(m.inspect.pages.Keys, page.Keys...)
	m.inspect.pages, m.inspect.busy = page, 0
	if page.NextCursor != "" {
		return m.sendInspectRead()
	}
	m.installInspection(page)
	return m.endInspectRead("")
}

// installInspection shows an inspection read whole, keeping the selection on
// the key it was on, and says so when it is of another state than the one
// shown before.
func (m *Model) installInspection(inspection protocol.DeploymentInspectionMessage) {
	previous, had := m.inspectedKey()
	if m.inspect.shown.Success && m.inspect.shown.State != inspection.State {
		m.inspect.status = "The node changed; this is its state as of " + time.Now().Format(time.TimeOnly) + "."
	}
	m.inspect.shown = inspection
	m.inspect.selected = min(m.inspect.selected, max(len(inspection.Keys)-1, 0))
	if had {
		if i := slices.IndexFunc(inspection.Keys, func(k protocol.DeploymentKeyWire) bool { return k.Selector == previous.Selector }); i >= 0 {
			m.inspect.selected = i
		}
	}
}

func (m Model) inspectedKey() (protocol.DeploymentKeyWire, bool) {
	if m.inspect.selected >= len(m.inspect.shown.Keys) {
		return protocol.DeploymentKeyWire{}, false
	}
	return m.inspect.shown.Keys[m.inspect.selected], true
}

// inspectionChanged reads what an inspection screen shows again after a
// notification that the node's keys, its change queue or its registry of
// clients changed. A read in flight is left to finish first, so notifications
// in quick succession can't keep one of many pages from completing.
func (m Model) inspectionChanged() (Model, tea.Cmd) {
	switch {
	case m.viewState != ViewInspectPick && m.viewState != ViewInspection:
		return m, nil
	case m.inspect.readID != "":
		m.inspect.dirty = true
		return m, nil
	}
	return m.readInspection()
}

// failInspectRead settles the read id names with err, from the daemon or
// from a send.
func (m Model) failInspectRead(id string, err error) (Model, tea.Cmd, bool) {
	if id == "" || id != m.inspect.readID {
		return m, nil, false
	}
	next, cmd := m.endInspectRead(err.Error())
	return next, cmd, true
}

func (m Model) handleInspectPickKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.inspect = inspectState{}
		m.viewState = ViewKeyList
	case "up", "k":
		m.inspect.picked = max(m.inspect.picked-1, 0)
	case "down", "j":
		m.inspect.picked = min(m.inspect.picked+1, len(m.inspect.clients.Clients))
	case "r":
		return m.readInspection()
	case "enter":
		return m.openInspection()
	}
	return m, nil
}

// openInspection inspects what the choice is on.
func (m Model) openInspection() (tea.Model, tea.Cmd) {
	var listed []string
	for _, key := range m.filteredKeys() {
		listed = append(listed, key.Address)
	}
	switch {
	case m.inspect.picked > 0:
		m.inspect.client = m.inspect.clients.Clients[m.inspect.picked-1].Fingerprint
	case len(listed) == 0:
		m.inspect.status = "The key list shows no key to inspect."
		return m, nil
	case len(listed) > adminproto.MaxInspectedSelectors:
		m.inspect.status = fmt.Sprintf("At most %d keys are inspected at once. Filter the key list first.", adminproto.MaxInspectedSelectors)
		return m, nil
	default:
		m.inspect.selectors = listed
	}
	m.inspect.status, m.inspect.err = "", ""
	m.viewState = ViewInspection
	return m.readInspection()
}

func (m Model) handleInspectionKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key, selected := m.inspectedKey()
	switch msg.String() {
	case "esc", "q":
		m.inspect = inspectState{clients: m.inspect.clients, picked: m.inspect.picked}
		// Details still being read belong to the inspection left here.
		m.details.requestID = ""
		m.viewState = ViewInspectPick
		return m.readInspection()
	case "up", "k":
		m.inspect.selected, m.inspect.factsOffset = max(m.inspect.selected-1, 0), 0
	case "down", "j":
		m.inspect.selected, m.inspect.factsOffset = max(min(m.inspect.selected+1, len(m.inspect.shown.Keys)-1), 0), 0
	case "pgup", "pgdown":
		facts, visible := m.inspectedFacts()
		scrollPager(&m.inspect.factsOffset, msg.String(), len(facts), visible)
	case "r":
		m.inspect.status = ""
		return m.readInspection()
	case "enter", "p":
		switch {
		case !selected:
		case !key.Served:
			m.inspect.status = "This node does not serve that key."
		case msg.String() == "p":
			return m.openInspectedPolicy(key)
		default:
			m.details.requestID = newRequestID("details")
			return m, m.sendGetKeyDetailsCmd(key.Selector, m.details.requestID)
		}
	}
	return m, nil
}

// openInspectedPolicy shows the document governing key in the read-only
// policy view, refused by the node if its policy has moved from the one the
// inspection names. The context names the assets its explanation speaks of.
func (m Model) openInspectedPolicy(key protocol.DeploymentKeyWire) (tea.Model, tea.Cmd) {
	document := policy.DefaultKey
	if key.OwnPolicy {
		document = key.Selector
	}
	m.policies = policiesState{
		fromInspection: true, docLoading: true,
		pendingDocumentID: newRequestID("policy-doc"), pendingContextID: newRequestID("policy-context"),
	}
	m.details.requestID = ""
	m.viewState = ViewPolicyDocument
	return m, tea.Batch(
		m.sendGetPolicyDocumentCmd(document, m.inspect.shown.PolicySnapshotSHA256, m.policies.pendingDocumentID),
		m.sendGetPolicyContextCmd(m.policies.pendingContextID),
	)
}

// returnToInspection goes back to the inspection from a screen opened from
// it, and reads it again: nothing followed the node meanwhile.
func (m Model) returnToInspection() (tea.Model, tea.Cmd) {
	m.viewState = ViewInspection
	return m.readInspection()
}

func (m Model) renderInspectPick() string {
	width := m.tableWidth()
	header := titleStyle.Render("Inspect a deployment") + "\n" +
		subtitleStyle.Render("What this node serves and enforces now, read-only") + "\n\n"

	cursor := func(row int) string {
		if row == m.inspect.picked {
			return "> "
		}
		return "  "
	}
	listed := fmt.Sprintf("%sKeys the key list shows now: %d", cursor(0), len(m.filteredKeys()))
	if filter := m.keylist.filterInput; filter != "" {
		listed = termsafe.QuotedField(listed+", filter ", filter, width)
	}
	lines, selected := []string{listed, "", "  Clients"}, 0
	clients := m.inspect.clients
	for i, client := range clients.Clients {
		if i+1 == m.inspect.picked {
			selected = len(lines) + 1
		}
		lines = append(lines, termsafe.Field(cursor(i+1), client.Fingerprint, width),
			"      "+policyreview.DeploymentClientLine(client, clients.ChangesUnknown))
	}
	switch {
	case !clients.Success && m.inspect.err == "":
		lines = append(lines, "  Reading...")
	case clients.Success && len(clients.Clients) == 0:
		lines = append(lines, "  None.")
	case clients.Omitted > 0:
		lines = append(lines, fmt.Sprintf("  %d more: apadmin inspect names one by its fingerprint", clients.Omitted))
	}

	footer := "\n" + helpStyle.Render(wrapPlainText("Clients are listed while enrolled, while a key here records them, or for at most 7 days after their last change ended.", width)) + "\n" +
		m.inspectReport(width)
	fixed := strings.Count(header, "\n") + strings.Count(footer, "\n")
	return header + m.listWindow(lines, selected, fixed) + footer
}

// inspectReport is the row saying how the last read failed, or what the
// screen reports.
func (m Model) inspectReport(width int) string {
	switch {
	case m.inspect.err != "":
		return errorStyle.Render(termsafe.Field("Could not read: ", m.inspect.err, width)) + "\n"
	case m.inspect.status != "":
		return ellipsize(m.inspect.status, width) + "\n"
	}
	return ""
}

func (m Model) renderInspection() string {
	width := m.tableWidth()
	shown := m.inspect.shown
	if !shown.Success {
		if m.inspect.err == "" {
			return titleStyle.Render("Inspect a deployment") + "\n" + subtitleStyle.Render("Reading...")
		}
		return titleStyle.Render("Inspect a deployment") + "\n" + m.inspectReport(width)
	}
	header := m.inspectionHeader()
	lines := make([]string, 0, len(shown.Keys))
	for i, key := range shown.Keys {
		cursor := "  "
		if i == m.inspect.selected {
			cursor = "> "
		}
		mark := "  " + policyreview.DeploymentKeyMark(key)
		lines = append(lines, termsafe.Field(cursor, key.Selector, width-len(mark))+mark)
	}
	if len(lines) == 0 {
		lines = append(lines, "  No key.")
	}

	var footer strings.Builder
	facts, visible := m.inspectedFacts()
	if len(facts) > 0 {
		footer.WriteString("\n")
	}
	offset := pagerOffset(m.inspect.factsOffset, len(facts), visible)
	end := min(offset+visible, len(facts))
	for _, fact := range facts[offset:end] {
		footer.WriteString(fact + "\n")
	}
	if visible < len(facts) {
		footer.WriteString(subtitleStyle.Render(fmt.Sprintf("  Rows %d-%d of %d; pgup/pgdn shows the others", offset+1, end, len(facts))) + "\n")
	}
	footer.WriteString(m.inspectReport(width))
	fixed := strings.Count(header, "\n") + strings.Count(footer.String(), "\n")
	return header + m.listWindow(lines, m.inspect.selected, fixed) + footer.String()
}

// inspectionHeader is the rows above the keys of an inspection.
func (m Model) inspectionHeader() string {
	var header strings.Builder
	for i, line := range policyreview.DeploymentHeader(m.inspect.client, m.inspect.shown) {
		if i == 0 {
			// Without the title's margin, a row the smallest screen needs.
			line = titleStyle.MarginBottom(0).Render(line)
		}
		header.WriteString(line + "\n")
	}
	notices := policyreview.DeploymentNotices(m.inspect.shown)
	for _, notice := range notices {
		header.WriteString(warningStyle.Render(notice) + "\n")
	}
	if len(notices) == 0 {
		// Notices part the header from the keys themselves; the smallest
		// screen has no row for both.
		header.WriteString("\n")
	}
	return header.String()
}

// inspectedFacts is the rows describing the selected key, and how many of
// them the screen has room for at once beside the header, the row the key is
// on and the report: under a tall status bar the smallest window can't hold
// them all.
func (m Model) inspectedFacts() (facts []string, visible int) {
	key, ok := m.inspectedKey()
	if !ok {
		return nil, 0
	}
	const nameWidth = 12
	width := m.tableWidth()
	for _, row := range policyreview.DeploymentKeyRows(key, m.inspect.shown.References, width-nameWidth) {
		facts = append(facts, padRight(row.Name+":", nameWidth)+ellipsizeMiddle(row.Value, width-nameWidth))
	}
	height := m.windowBodyHeight()
	// The key's own row and the blank one under the list.
	const around = 2
	room := height - around - strings.Count(m.inspectionHeader()+m.inspectReport(width), "\n")
	if height <= 0 || room >= len(facts) {
		return facts, len(facts)
	}
	// One more row says which are shown.
	return facts, max(room-1, 1)
}
