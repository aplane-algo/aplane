// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// The Changes pane lists the policy changes enrolled clients filed, under a
// heading per client: those still open first, then the receipts of those
// that ended. A change is reviewed as apadmin changes show prints it
// (changes_review.go), approved after a confirmation that fixes what is
// approved, alone or with others marked beside it, or rejected with a
// reason its client reads (changes_decide.go). The pane reads the queue when
// it opens, on r, and on every changes_changed notification; the node ends
// a change whose time ran out when it next reads the queue, so a read is
// all it takes to see one.

// changesState is the Changes pane and the review, approval and rejection
// opened from it.
type changesState struct {
	// changes is the queue as last read, in the node's order: newest first.
	changes []protocol.ChangeSummaryWire
	loaded  bool
	// listErr is why the last read failed; the rows shown are those read
	// before it.
	listErr string
	// listID names the page read in flight, and pages holds the pages
	// read before it in the same read.
	listID string
	pages  []protocol.ChangeSummaryWire
	// dirty records a change to the queue during that read, which is read
	// again once it completes.
	dirty bool
	// selected indexes the rows in the order changeRows gives.
	selected int
	// marked holds the IDs of the pending changes marked to be approved
	// together.
	marked map[string]bool
	status string

	review  changeReviewState
	approve changeApprovalState
	reject  changeRejectState
}

func (m Model) openChanges() (tea.Model, tea.Cmd) {
	m.changes = changesState{}
	m.viewState = ViewChanges
	return m.refreshChanges()
}

// refreshChanges reads the whole queue again, page by page, under a new
// request ID: a read already in flight is superseded.
func (m Model) refreshChanges() (Model, tea.Cmd) {
	m.changes.listID = newRequestID("changes-list")
	m.changes.pages, m.changes.dirty = nil, false
	return m, m.sendListChangesCmd(m.changes.listID, "")
}

func (m Model) handleChangesList(msg ChangesListMsg) (tea.Model, tea.Cmd) {
	page := msg.List
	if page.ID == "" || page.ID != m.changes.listID {
		return m, nil
	}
	if !page.Success {
		return m.endChangesRead(policyResultError(page.Code, page.Error, "the change queue could not be read"))
	}
	m.changes.pages = append(m.changes.pages, page.Changes...)
	if page.NextCursor != "" {
		m.changes.listID = newRequestID("changes-list")
		return m, m.sendListChangesCmd(m.changes.listID, page.NextCursor)
	}
	changes := m.changes.pages
	m.changes.loaded = true
	m.installChanges(changes)
	return m.endChangesRead("")
}

// endChangesRead ends the read in flight with listErr, and reads the queue
// again if it changed meanwhile.
func (m Model) endChangesRead(listErr string) (Model, tea.Cmd) {
	m.changes.listID, m.changes.pages, m.changes.listErr = "", nil, listErr
	if m.changes.dirty {
		return m.refreshChanges()
	}
	return m, nil
}

// installChanges shows a new read of the queue, keeping the selection on
// the change it was on, and dropping the marks of changes that can no
// longer be approved.
func (m *Model) installChanges(changes []protocol.ChangeSummaryWire) {
	previous, had := m.selectedChange()
	m.changes.changes = changes
	m.changes.review.followChange(changes)
	rows := m.changeRows()
	m.changes.selected = min(m.changes.selected, max(len(rows)-1, 0))
	if had {
		if i := slices.IndexFunc(rows, func(c protocol.ChangeSummaryWire) bool { return c.ID == previous.ID }); i >= 0 {
			m.changes.selected = i
		}
	}
	for id := range m.changes.marked {
		if !slices.ContainsFunc(rows, func(c protocol.ChangeSummaryWire) bool { return c.ID == id && changeMarkable(c) }) {
			delete(m.changes.marked, id)
		}
	}
}

// handleChangesChanged re-reads the queue when the pane, or a screen opened
// from it, is up; Update shows it the screen under an approval popup. The
// node sends the notification for every change to the queue, whatever made
// it. A read in flight is left to finish, and the queue is read again after
// it, so notifications in quick succession cannot keep a read of many pages
// from completing. An inspection on screen counts the queue's open changes,
// so it is read again as well. Off them there is nothing to refresh; each
// reads afresh when opened.
func (m Model) handleChangesChanged() (tea.Model, tea.Cmd) {
	switch m.viewState {
	case ViewChanges, ViewChangeReview, ViewChangeApprove, ViewChangeReject:
		if m.changes.listID != "" {
			m.changes.dirty = true
			return m, nil
		}
		return m.refreshChanges()
	}
	return m.inspectionChanged()
}

// changeGroup is one client's changes: those still open first, then the
// receipts, each newest first.
type changeGroup struct {
	filer   string
	label   string
	changes []protocol.ChangeSummaryWire
}

// groupChanges groups changes by the client that filed them, the client
// with the newest change first.
func groupChanges(changes []protocol.ChangeSummaryWire) []changeGroup {
	index := map[string]int{}
	var groups []changeGroup
	for _, change := range changes {
		i, ok := index[change.Filer]
		if !ok {
			i = len(groups)
			index[change.Filer] = i
			groups = append(groups, changeGroup{filer: change.Filer})
		}
		if groups[i].label == "" {
			groups[i].label = change.FilerLabel
		}
		groups[i].changes = append(groups[i].changes, change)
	}
	ended := func(c protocol.ChangeSummaryWire) int {
		if changequeue.State(c.State).Open() {
			return 0
		}
		return 1
	}
	for i := range groups {
		slices.SortStableFunc(groups[i].changes, func(a, b protocol.ChangeSummaryWire) int { return ended(a) - ended(b) })
	}
	return groups
}

// changeRows is every change in the order the pane draws them.
func (m Model) changeRows() []protocol.ChangeSummaryWire {
	var rows []protocol.ChangeSummaryWire
	for _, group := range groupChanges(m.changes.changes) {
		rows = append(rows, group.changes...)
	}
	return rows
}

func (m Model) selectedChange() (protocol.ChangeSummaryWire, bool) {
	rows := m.changeRows()
	if m.changes.selected < 0 || m.changes.selected >= len(rows) {
		return protocol.ChangeSummaryWire{}, false
	}
	return rows[m.changes.selected], true
}

// changeMarkable reports whether a change may be marked for approval: it is
// pending, and its base is still the node's.
func changeMarkable(change protocol.ChangeSummaryWire) bool {
	return change.State == string(changequeue.StatePending) && !change.Stale
}

func (m Model) handleChangesKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows := m.changeRows()
	change, selected := m.selectedChange()
	switch msg.String() {
	case "esc", "q":
		m.changes = changesState{}
		m.viewState = ViewKeyList
	case "up", "k":
		m.changes.selected = max(m.changes.selected-1, 0)
	case "down", "j":
		m.changes.selected = max(min(m.changes.selected+1, len(rows)-1), 0)
	case "r":
		m.changes.status = ""
		return m.refreshChanges()
	case "enter":
		if selected {
			return m.openChangeReview(change.ID)
		}
	case " ":
		switch {
		case !selected:
		case !changeMarkable(change):
			m.changes.status = "Only a pending change that is not stale can be marked."
		case m.changes.marked[change.ID]:
			delete(m.changes.marked, change.ID)
		case len(m.changes.marked) == approvalMarks:
			m.changes.status = fmt.Sprintf("At most %d changes can be approved together.", approvalMarks)
		default:
			if m.changes.marked == nil {
				m.changes.marked = map[string]bool{}
			}
			m.changes.marked[change.ID] = true
		}
	case "a":
		return m.approveFromList()
	case "x":
		if selected && change.State == string(changequeue.StatePending) {
			return m.openChangeReject(change, ViewChanges)
		}
	}
	return m, nil
}

// approveFromList opens the approval of the marked changes, in the order
// the pane shows them, policy changes before assets (approvalRank), or of
// the selected change when none is marked.
func (m Model) approveFromList() (tea.Model, tea.Cmd) {
	var changes []protocol.ChangeSummaryWire
	for _, change := range m.changeRows() {
		if m.changes.marked[change.ID] {
			changes = append(changes, change)
		}
	}
	if len(changes) == 0 {
		change, ok := m.selectedChange()
		if !ok || !changeMarkable(change) {
			m.changes.status = "Only a pending change that is not stale can be approved."
			return m, nil
		}
		changes = append(changes, change)
	}
	return m.openChangeApprove(changes, ViewChanges)
}

// failChangesRequest settles the request id names, from the daemon (an
// authorization denial) or from a send, on the screen that waits for it.
func (m Model) failChangesRequest(id string, err error) (Model, tea.Cmd, bool) {
	if id == "" {
		return m, nil, false
	}
	if id == m.changes.listID {
		next, cmd := m.endChangesRead(err.Error())
		return next, cmd, true
	}
	if next, ok := m.failChangeReviewRead(id, err); ok {
		return next, nil, true
	}
	return m.failChangeDecision(id, err)
}

// Column widths of a change's row. The state column holds "pending
// (stale)"; the time column "expires in 6d 23h".
const (
	changeStateWidth = len("pending (stale)")
	changeWhenWidth  = len("expires in 6d 23h")
)

func (m Model) renderChanges() string {
	width := m.tableWidth()
	var header strings.Builder
	header.WriteString(titleStyle.Render("Client Changes"))
	header.WriteString("\n")
	if !m.changes.loaded && m.changes.listErr == "" {
		header.WriteString(subtitleStyle.Render("Reading the change queue..."))
		return header.String()
	}
	header.WriteString(subtitleStyle.Render(m.changesCounts()))
	header.WriteString("\n\n")

	var lines []string
	if m.changes.listErr != "" {
		for _, line := range strings.Split(wrapPlainText("The change queue could not be read: "+terminalSafe(m.changes.listErr), width-2), "\n") {
			lines = append(lines, "  "+errorStyle.Render(line))
		}
	} else if len(m.changes.changes) == 0 {
		lines = append(lines, "  No changes filed.")
	}
	now := time.Now()
	selectedLine, row := 0, 0
	for _, group := range groupChanges(m.changes.changes) {
		lines = append(lines, changeGroupHeading(group, width)...)
		for _, change := range group.changes {
			cursor := "  "
			if row == m.changes.selected {
				cursor = "> "
				selectedLine = len(lines)
			}
			line := m.changeRow(cursor, change, now, width)
			if !changequeue.State(change.State).Open() {
				line = helpStyle.Render(line)
			}
			lines = append(lines, line)
			row++
		}
	}

	var footer strings.Builder
	if details := m.selectedChangeDetails(width); len(details) > 0 {
		footer.WriteString("\n" + strings.Join(details, "\n") + "\n")
	}
	if m.changes.status != "" {
		footer.WriteString("\n")
		footer.WriteString(wrapPlainText(terminalSafeLines(m.changes.status), width))
		footer.WriteString("\n")
	}
	fixed := strings.Count(header.String(), "\n") + strings.Count(footer.String(), "\n")
	return header.String() + m.listWindow(lines, selectedLine, fixed) + footer.String()
}

// changeGroupHeading names a client by its key's whole fingerprint, which
// is compared by eye, and its enrolled label.
func changeGroupHeading(group changeGroup, width int) []string {
	const name = "Client "
	return withLabel(termsafe.Field(name, filerName(group.filer), width), strings.Repeat(" ", len(name)), group.label, width)
}

// filerName names the principal that filed a change: a client by its key's
// whole fingerprint.
func filerName(filer string) string {
	if role, fingerprint, ok := auth.EnrolledKeyPrincipal(filer); ok && role == auth.RoleClient {
		return fingerprint
	}
	return filer
}

// withLabel follows line with a label, the escaped text of a client or an
// operator, on the same row when it fits whole, else on a row of its own
// under indent. Either way line is never cut for it.
func withLabel(line, indent, label string, width int) []string {
	if label == "" {
		return []string{line}
	}
	// The line and the quoted label are ASCII once escaped.
	if quoted := termsafe.QuotedField("", label, 0); len(line)+2+len(quoted) <= width {
		return []string{line + "  " + quoted}
	}
	return []string{line, termsafe.QuotedField(indent, label, width)}
}

// changeRow is one change's row: its mark, ID, state, keys and when it
// expires or ended. A key is named by its label where it has one; the
// details under the list name each whole.
func (m Model) changeRow(cursor string, change protocol.ChangeSummaryWire, now time.Time, width int) string {
	mark := "    "
	if changeMarkable(change) {
		mark = "[ ] "
		if m.changes.marked[change.ID] {
			mark = "[x] "
		}
	}
	state := change.State
	if change.Stale {
		state += " (stale)"
	}
	head := fmt.Sprintf("%s%s%s  %s  ", cursor, mark, termsafe.ASCII(change.ID), padRight(termsafe.ASCII(state), changeStateWidth))
	keysWidth := max(width-len(head)-changeWhenWidth-2, 4)
	return head + padRight(m.changeTargetCell(change, keysWidth), keysWidth) + "  " + changeWhen(change, now)
}

// changeTargetCell names what a change proposes in a row of width columns:
// the asset, by its ID and then the unit the node observed, the reference,
// by its name, or the keys.
// The ID is whole whenever it fits and only the unit is cut, so two assets
// claiming one unit never share a row. An ID wider than the row, more
// digits than any asset a chain has made, keeps both its ends. The details
// under the list name the asset whole.
func (m Model) changeTargetCell(change protocol.ChangeSummaryWire, width int) string {
	if a := change.Asset; a != nil {
		const word = "asset "
		cell := word + ellipsizeMiddle(strconv.FormatUint(a.AssetID, 10), width-len(word))
		if a.UnitName == "" {
			return cell
		}
		// A cut unit shows at least its quote and first character.
		unit := termsafe.QuotedField("", a.UnitName, 0)
		if room := width - len(cell) - 1; len(unit) <= room || room >= len(`"U...`) {
			cell += " " + ellipsize(unit, room)
		}
		return cell
	}
	if r := change.Reference; r != nil {
		return ellipsize("reference "+termsafe.ASCII(r.Name), width)
	}
	return m.changeKeysCell(change.Keys, width)
}

// changeKeysCell names a change's keys in a row of width columns: each by
// its label where it has one, or the first and a count of the rest when
// all do not fit. The details under the list name each whole.
func (m Model) changeKeysCell(keys []string, width int) string {
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		switch label := m.keyLabel(key); {
		case key == policy.DefaultKey:
			names = append(names, "node default")
		case label != "":
			names = append(names, termsafe.QuotedField("", label, 0))
		default:
			names = append(names, ellipsizeMiddle(termsafe.ASCII(key), 13))
		}
	}
	if cell := strings.Join(names, ", "); len(cell) <= width || len(names) < 2 {
		return ellipsize(cell, width)
	}
	more := fmt.Sprintf(" +%d", len(names)-1)
	return ellipsize(names[0], width-len(more)) + more
}

// keyLabel is the label of the key the node holds at selector, or "".
func (m Model) keyLabel(selector string) string {
	for _, key := range m.keylist.keys {
		if key.Address == selector {
			return key.Label
		}
	}
	return ""
}

// changeWhen is when an open change expires, or how long ago an ended one
// ended.
func changeWhen(change protocol.ChangeSummaryWire, now time.Time) string {
	if change.State == string(changequeue.StatePending) {
		return "expires in " + compactDuration(change.ExpiresAt.Sub(now))
	}
	return compactDuration(now.Sub(change.StateChangedAt)) + " ago"
}

func compactDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
	return fmt.Sprintf("%dd %dh", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
}

// changeDetailKeys bounds the keys the details under the list name; the
// review names every one.
const changeDetailKeys = 2

// selectedChangeDetails describes the selected change under the list, each
// field one row its text cannot leave (termsafe.Field).
func (m Model) selectedChangeDetails(width int) []string {
	change, ok := m.selectedChange()
	if !ok {
		return nil
	}
	name := func(label string) string { return fmt.Sprintf("%-12s", label+":") }
	field := func(label, value string) string { return termsafe.Field(name(label), value, width) }
	indent := strings.Repeat(" ", len(name("")))
	// The client is named here too: its heading scrolls away above a long
	// list.
	lines := withLabel(field("Client", filerName(change.Filer)), indent, change.FilerLabel, width)
	lines = append(lines, field("Filed", change.CreatedAt.Local().Format("2006-01-02 15:04")))
	if change.State == string(changequeue.StatePending) {
		lines = append(lines, field("Expires", change.ExpiresAt.Local().Format("2006-01-02 15:04")))
	} else {
		// Who decided the change shares the row of when it ended: the
		// tallest receipt's details leave the smallest window no row to
		// spare for the pane's status.
		ended := change.StateChangedAt.Local().Format("2006-01-02 15:04")
		if decided := policyreview.Decided(change.DecidedBy); decided != "" {
			ended += ", " + decided
		}
		lines = append(lines, field("Ended", ended))
	}
	for _, key := range change.Keys[:min(len(change.Keys), changeDetailKeys)] {
		lines = append(lines, withLabel(field("Key", key), indent, m.keyLabel(key), width)...)
	}
	if more := len(change.Keys) - changeDetailKeys; more > 0 {
		lines = append(lines, fmt.Sprintf("%sand %d more", indent, more))
	}
	if a := change.Asset; a != nil {
		lines = append(lines, field("Asset", fmt.Sprintf("%d on %s", a.AssetID, a.Network)))
		if a.UnitName != "" {
			lines = append(lines, termsafe.QuotedField(name("Unit"), a.UnitName, width))
		}
	}
	if r := change.Reference; r != nil {
		lines = append(lines, field("Reference", r.Name), field("Witness ID", r.WitnessKeyID), field("Key type", r.KeyType))
	}
	if change.GenerationID != "" {
		lines = append(lines, field("Generation", change.GenerationID))
	}
	if change.Reason != "" {
		lines = append(lines, termsafe.QuotedField(name("Reason"), change.Reason, width))
	}
	return lines
}

// changesCounts counts the changes waiting for review, and those marked.
func (m Model) changesCounts() string {
	pending := 0
	for _, change := range m.changes.changes {
		if change.State == string(changequeue.StatePending) {
			pending++
		}
	}
	counts := fmt.Sprintf("%d pending", pending)
	if marked := len(m.changes.marked); marked > 0 {
		counts += fmt.Sprintf(", %d marked", marked)
	}
	return counts
}

func (m Model) changesFooterText() string {
	if len(m.changes.changes) == 0 {
		return "r: Refresh | esc: Back"
	}
	return "enter: Review | space: Mark | a: Approve | x: Reject | r: Refresh | esc: Back"
}
