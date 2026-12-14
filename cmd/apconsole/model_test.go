// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/protocol"
	tui "github.com/aplane-algo/aplane/internal/signerapp/signertui"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// ownedDaemon is the daemon model of an apsigner this console started, which
// has a daemon pane.
func ownedDaemon(lines int) daemonModel {
	return daemonModel{status: daemonStatusReady, events: make(chan daemonEvent), lines: make([]string, lines)}
}

func TestLayoutSplitAndZoom(t *testing.T) {
	m := model{width: splitMinWidth, height: splitMinHeight}
	if got := m.layout(); !got.split {
		t.Fatalf("layout().split = false, want true for large terminal")
	}

	m.zoomed = true
	if got := m.layout(); got.split {
		t.Fatalf("layout().split = true, want false when zoomed")
	}
}

func TestLayoutSmallTerminalFallsBackToFocusedPane(t *testing.T) {
	m := model{width: splitMinWidth - 1, height: splitMinHeight}
	if got := m.layout(); got.split {
		t.Fatalf("layout().split = true, want false below split width")
	}

	m = model{width: splitMinWidth, height: splitMinHeight - 1, daemon: ownedDaemon(0)}
	if got := m.layout(); got.split {
		t.Fatalf("layout().split = true, want false below split height")
	}
}

// An apsigner running elsewhere has no daemon pane: the signer pane takes the
// whole column, the daemon has no function key or tab, pane navigation skips
// it, and a terminal shorter by the daemon pane still splits.
func TestSplitLayoutOmitsExternallyManagedDaemon(t *testing.T) {
	for _, status := range []daemonStatus{daemonStatusAttached, daemonStatusDisabled} {
		m := model{
			focus:  paneSigner,
			shell:  newShellModel(nil, []string{"shell ready"}),
			signer: stubTeaModel{},
			daemon: newDaemonModel(daemonInfo{
				Status:  status,
				DataDir: "/tmp/apsigner",
				IPCPath: "/tmp/apsigner/apsigner.sock",
				Detail:  "attached to existing apsigner",
			}, nil),
			width:  splitMinWidth,
			height: splitMinHeight - daemonPaneMaxHeight,
		}

		l := m.layout()
		if !l.split {
			t.Fatalf("%s: no split in a terminal short only by the daemon pane", status)
		}
		if l.daemon.height != 0 || l.signer.height != l.contentHeight {
			t.Fatalf("%s: daemon height %d, signer height %d, want 0 and %d", status, l.daemon.height, l.signer.height, l.contentHeight)
		}
		if body := m.renderBody(l); strings.Contains(body, "Daemon") {
			t.Fatalf("%s: daemon pane rendered:\n%s", status, body)
		}
		if tabs := m.renderTabs(l.contentWidth); strings.Contains(tabs, "Daemon") || strings.Contains(tabs, "F3") {
			t.Fatalf("%s: daemon tab shown: %q", status, tabs)
		}
		for _, key := range []tea.KeyMsg{{Type: tea.KeyF3}, {Type: tea.KeyShiftDown}} {
			next, _ := m.Update(key)
			if got := next.(model).focus; got != paneSigner {
				t.Fatalf("%s: %s moved focus to %s", status, key, got)
			}
		}
		for range 3 {
			next, _ := m.Update(tea.KeyMsg{Type: tea.KeyShiftRight})
			m = next.(model)
			if m.focus == paneDaemon {
				t.Fatalf("%s: pane cycling reached the daemon", status)
			}
		}
	}
}

// Startup configuration notices keep the daemon pane on screen even for an
// apsigner running elsewhere, since nothing else shows them on a cosigner.
func TestSplitLayoutKeepsDaemonPaneForConfigNotices(t *testing.T) {
	daemon := newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil)
	daemon.lines = append(daemon.lines, cosignerShellDisabledLines([]string{"using signer_data from -d"})...)
	daemon.configNotices = true
	m := model{shellDisabled: true, signer: stubTeaModel{}, daemon: daemon, width: splitMinWidth, height: splitMinHeight}
	if body := m.renderBody(m.layout()); !strings.Contains(body, "using signer_data from -d") {
		t.Fatalf("config notice not shown:\n%s", body)
	}
}

// A failed start has no log stream, but its pane must still be reachable
// when the terminal shows one pane at a time: F3, its tab, and pane cycling
// all lead to it.
func TestFailedStartDaemonPaneReachableInFocusMode(t *testing.T) {
	m := model{
		focus:  paneSigner,
		shell:  newShellModel(nil, []string{"shell ready"}),
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusFailed, Detail: "apsigner exited during startup"}, nil),
		width:  120,
		height: 30,
	}
	if m.layout().split {
		t.Fatal("120x30 should show one pane at a time")
	}
	if tabs := ansi.Strip(m.renderTabs(120)); !strings.Contains(tabs, "F3 Daemon") {
		t.Fatalf("no daemon tab: %q", tabs)
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyF3})
	got := next.(model)
	if got.focus != paneDaemon {
		t.Fatalf("F3 focus = %v, want daemon", got.focus)
	}
	if body := ansi.Strip(got.renderBody(got.layout())); !strings.Contains(body, "apsigner exited during startup") {
		t.Fatalf("failure detail not shown:\n%s", body)
	}
	reached := false
	for range 3 {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyShiftRight})
		m = next.(model)
		reached = reached || m.focus == paneDaemon
	}
	if !reached {
		t.Fatal("pane cycling never reaches the failed daemon pane")
	}
}

// A failed start keeps the daemon pane, which says why apsigner is not
// running.
func TestSplitLayoutKeepsDaemonPaneForFailedStart(t *testing.T) {
	m := model{
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusFailed, Detail: "apsigner exited during startup"}, nil),
		width:  splitMinWidth,
		height: splitMinHeight,
	}
	l := m.layout()
	if l.daemon.height == 0 || !strings.Contains(m.renderBody(l), "Daemon") {
		t.Fatalf("daemon pane missing after a failed start: daemon %+v", l.daemon)
	}
}

// The daemon pane is the one the operator watches least, so an owned daemon
// keeps its compact height too and the extra rows go to the signer pane.
func TestSplitLayoutGivesOwnedDaemonCompactHeight(t *testing.T) {
	m := model{
		daemon: newDaemonModel(daemonInfo{
			Status:  daemonStatusStarting,
			Owned:   true,
			DataDir: "/tmp/apsigner",
			IPCPath: "/tmp/apsigner/apsigner.sock",
			Detail:  "started apsigner; waiting for IPC",
		}, make(chan daemonEvent)),
		width:  splitMinWidth,
		height: splitMinHeight + 4,
	}

	l := m.layout()
	if want := m.daemon.preferredCompactHeight(); l.daemon.height != want {
		t.Fatalf("daemon height = %d, want compact height %d", l.daemon.height, want)
	}
	if l.signer.height != l.contentHeight-l.daemon.height {
		t.Fatalf("signer height = %d, want the rest of the column, %d", l.signer.height, l.contentHeight-l.daemon.height)
	}
}

// The signer column is exactly apadmin's minimum width; the shell takes the
// rest of the width and the full height.
func TestSplitLayoutFixesSignerColumnWidth(t *testing.T) {
	m := model{width: 201, height: splitMinHeight, daemon: ownedDaemon(0)}

	l := m.layout()
	if !l.split {
		t.Fatal("layout().split = false, want split layout")
	}
	if l.signer.width != signerPaneWidth || l.daemon.width != signerPaneWidth {
		t.Fatalf("signer column widths = signer %d daemon %d, want %d", l.signer.width, l.daemon.width, signerPaneWidth)
	}
	if want := 201 - signerPaneWidth - topPaneGap; l.shell.width != want || l.shell.height != l.contentHeight {
		t.Fatalf("shell = %dx%d, want %dx%d", l.shell.width, l.shell.height, want, l.contentHeight)
	}
}

func TestShellDisabledSplitLayoutUsesFullWidthSignerAboveDaemon(t *testing.T) {
	m := model{
		focus:         paneSigner,
		shellDisabled: true,
		shell:         newShellModel(nil, []string{"shell ready"}),
		signer:        stubTeaModel{},
		daemon:        newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true, Detail: "starting"}, make(chan daemonEvent)),
		width:         splitMinWidth,
		height:        splitMinHeight,
	}

	l := m.layout()
	if !l.split {
		t.Fatal("layout().split = false, want split layout")
	}
	if l.signer.width != l.contentWidth {
		t.Fatalf("signer width = %d, want full content width %d", l.signer.width, l.contentWidth)
	}
	if l.shell.width != 0 || l.shell.height != 0 {
		t.Fatalf("shell rect = %+v, want zero rect", l.shell)
	}

	got := m.renderBody(l)
	if strings.Contains(got, "Shell") {
		t.Fatalf("shell pane rendered while disabled:\n%s", got)
	}
	signerPos := strings.Index(got, "Cosigner Admin")
	daemonPos := strings.Index(got, "Daemon")
	if signerPos < 0 || daemonPos < 0 {
		t.Fatalf("rendered view missing pane headers: signer=%d daemon=%d\n%s", signerPos, daemonPos, got)
	}
	if signerPos > daemonPos {
		t.Fatalf("signer pane rendered after daemon pane: signer=%d daemon=%d", signerPos, daemonPos)
	}
}

func TestPendingShellRoleFailsClosedAndEnablesOnlyForSigner(t *testing.T) {
	newPending := func() model {
		m := newModelWithShell(testConnector{}, &fakeShellExecutor{}, nil, newDaemonModel(daemonInfo{}, nil), false, "")
		m.signer = stubTeaModel{}
		return m
	}

	cosigner := newPending()
	if !cosigner.shellRolePending || cosigner.shellEnabled() {
		t.Fatal("pending cosigner role did not start with shell disabled")
	}
	updated, _ := cosigner.Update(tui.AdminSettingsMsg{Settings: tui.AdminSettings{NodeRole: "cosigner"}})
	cosigner = updated.(model)
	if cosigner.shellRolePending || cosigner.shellEnabled() {
		t.Fatal("cosigner settings enabled the shell")
	}

	signer := newPending()
	updated, cmd := signer.Update(tui.AdminSettingsMsg{Settings: tui.AdminSettings{NodeRole: "signer"}})
	signer = updated.(model)
	if signer.shellRolePending || !signer.shellEnabled() {
		t.Fatal("signer settings did not enable the pending shell")
	}
	if cmd == nil {
		t.Fatal("signer settings did not initialize the newly enabled shell")
	}
}

func TestUnavailableShellDoesNotBecomeRolePendingThroughTypedNil(t *testing.T) {
	m := newModelWithShell(
		testConnector{}, shellExecutorForSession(nil),
		[]string{"Shell disabled: missing client config"}, newDaemonModel(daemonInfo{}, nil), false, "",
	)
	m.signer = stubTeaModel{}
	if m.shellRolePending || m.shellEnabled() {
		t.Fatal("unavailable shell started pending or enabled")
	}

	updated, _ := m.Update(tui.AdminSettingsMsg{Settings: tui.AdminSettings{NodeRole: "signer"}})
	m = updated.(model)
	if m.shellRolePending || m.shellEnabled() {
		t.Fatal("signer role enabled an unavailable shell")
	}
}

func TestRenderPaneWithMetaKeepsHeaderWithinPanelWidth(t *testing.T) {
	got := renderPaneWithMeta(
		"Cosigner Admin",
		"Cosigner Port: 11270  Endpoint: ssh://very-long-cosigner-hostname.example.test:1127",
		true,
		"body",
		54,
		6,
	)
	rows := visibleRows(got)
	if len(rows) != 6 {
		t.Fatalf("pane rows = %d, want 6:\n%s", len(rows), got)
	}
	for _, row := range rows {
		if width := len([]rune(row)); width > 54 {
			t.Fatalf("pane row width = %d, want <= 54: %q\n%s", width, row, got)
		}
	}
	clean := strings.Join(rows, "\n")
	if !strings.Contains(clean, "Cosigner Admin") || !strings.Contains(clean, "Cosigner Port") {
		t.Fatalf("pane header missing title or metadata:\n%s", clean)
	}
}

func TestNewModelStartsWithSignerFocused(t *testing.T) {
	m := newModelWithShell(testConnector{}, nil, nil, newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil), true, "")
	if m.focus != paneSigner {
		t.Fatalf("focus = %v, want signer", m.focus)
	}
}

func TestTerminalSizeRejectsNilFile(t *testing.T) {
	width, height, ok := terminalSize(nil)
	if ok || width != 0 || height != 0 {
		t.Fatalf("terminalSize(nil) = (%d, %d, %v), want zero false", width, height, ok)
	}
}

func TestSplitLayoutRendersSignerBeforeShell(t *testing.T) {
	m := model{
		focus:  paneSigner,
		shell:  newShellModel(nil, []string{"shell ready"}),
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached, Detail: "attached"}, nil),
		width:  splitMinWidth,
		height: splitMinHeight,
	}

	got := m.renderBody(m.layout())
	signerPos := strings.Index(got, "Signer")
	shellPos := strings.Index(got, "Shell")
	if signerPos < 0 || shellPos < 0 {
		t.Fatalf("rendered view missing pane headers: signer=%d shell=%d\n%s", signerPos, shellPos, got)
	}
	if signerPos > shellPos {
		t.Fatalf("signer pane rendered after shell pane: signer=%d shell=%d", signerPos, shellPos)
	}
}

func TestSplitLayoutSeparatesTopPaneBorders(t *testing.T) {
	m := model{
		focus:  paneShell,
		shell:  newShellModel(nil, []string{"shell ready"}),
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached, Detail: "attached"}, nil),
		width:  splitMinWidth,
		height: splitMinHeight,
	}

	l := m.layout()
	if got := l.signer.width + topPaneGap + l.shell.width; got != l.contentWidth {
		t.Fatalf("top pane widths = %d + %d + %d = %d, want content width %d",
			l.signer.width, topPaneGap, l.shell.width, got, l.contentWidth)
	}

	got := m.renderBody(l)
	if strings.Contains(got, "││") {
		t.Fatalf("top pane seam rendered as doubled vertical border:\n%s", got)
	}
}

func TestBubbleTeaProgramSmoke(t *testing.T) {
	var input bytes.Buffer
	input.WriteByte(0x03) // Ctrl+C opens the quit-confirm overlay.
	input.WriteByte('\r') // Enter confirms.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	m := model{
		focus:  paneShell,
		shell:  newShellModel(nil, []string{"shell ready"}),
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached, Detail: "attached"}, nil),
		width:  100,
		height: 28,
	}
	p := tea.NewProgram(m,
		tea.WithInput(&input),
		tea.WithOutput(io.Discard),
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
	)
	if _, err := p.Run(); err != nil {
		t.Fatalf("program run failed: %v", err)
	}
}

func TestF3IgnoresDaemonWithoutLog(t *testing.T) {
	m := model{
		focus:  paneSigner,
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil),
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyF3})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneSigner {
		t.Fatalf("focus = %v, want signer", got.focus)
	}
}

func TestF3FocusesDaemonWithLog(t *testing.T) {
	m := model{
		focus:  paneSigner,
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent)),
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyF3})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneDaemon {
		t.Fatalf("focus = %v, want daemon", got.focus)
	}
}

func TestF1FocusesSignerAndF2FocusesShell(t *testing.T) {
	m := model{focus: paneShell}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyF1})
	if cmd != nil {
		t.Fatalf("F1 cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneSigner {
		t.Fatalf("F1 focus = %v, want signer", got.focus)
	}

	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyF2})
	if cmd != nil {
		t.Fatalf("F2 cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.focus != paneShell {
		t.Fatalf("F2 focus = %v, want shell", got.focus)
	}
}

func TestShiftTabCyclesPaneLikeShiftRight(t *testing.T) {
	m := model{
		focus:  paneSigner,
		signer: recordingTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent)),
		width:  splitMinWidth,
		height: splitMinHeight,
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if cmd != nil {
		t.Fatalf("shift+tab cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneShell {
		t.Fatalf("shift+tab focus = %v, want shell", got.focus)
	}
	if signer := got.signer.(recordingTeaModel); signer.updates != 1 {
		t.Fatalf("signer updates = %d, want 1 size resync", signer.updates)
	}
}

func TestShellDisabledNavigationKeepsDaemonOnF3(t *testing.T) {
	m := model{
		focus:         paneSigner,
		shellDisabled: true,
		signer:        recordingTeaModel{},
		daemon:        newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent)),
		width:         splitMinWidth,
		height:        splitMinHeight,
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyF2})
	if cmd != nil {
		t.Fatalf("F2 cmd = %v, want nil", cmd)
	}
	if got := next.(model); got.focus != paneSigner {
		t.Fatalf("F2 focus = %v, want signer: F2 names the shell pane, which is absent", got.focus)
	}

	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyF3})
	if cmd != nil {
		t.Fatalf("F3 cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneDaemon {
		t.Fatalf("F3 focus = %v, want daemon", got.focus)
	}

	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if cmd != nil {
		t.Fatalf("shift+tab cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.focus != paneDaemon {
		t.Fatalf("shift+tab focus = %v, want daemon", got.focus)
	}

	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyShiftDown})
	if cmd != nil {
		t.Fatalf("shift+down cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.focus != paneDaemon {
		t.Fatalf("shift+down focus = %v, want daemon", got.focus)
	}

	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyShiftUp})
	if cmd != nil {
		t.Fatalf("shift+up cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.focus != paneSigner {
		t.Fatalf("shift+up focus = %v, want signer", got.focus)
	}
}

func TestShellDisabledTabsAndTitleOmitShell(t *testing.T) {
	m := model{
		focus:         paneSigner,
		shellDisabled: true,
		daemon:        newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent)),
		width:         splitMinWidth,
		height:        splitMinHeight,
	}

	tabs := ansi.Strip(m.renderTabs(120))
	if strings.Contains(tabs, "Shell") {
		t.Fatalf("tabs include shell while disabled: %q", tabs)
	}
	if !strings.Contains(tabs, "F1 Cosigner Admin") || !strings.Contains(tabs, "F3 Daemon") {
		t.Fatalf("tabs missing signer/daemon controls: %q", tabs)
	}
	if !strings.Contains(tabs, "Shift ↑ ↓ navigate") {
		t.Fatalf("tabs missing vertical navigation hint: %q", tabs)
	}

	title := ansi.Strip(m.renderTitle(120))
	if strings.Contains(title, "shell:") {
		t.Fatalf("title includes shell status while disabled: %q", title)
	}

	help := ansi.Strip(m.renderHelpOverlay())
	if !strings.Contains(help, "Shift+↑ ↓") || strings.Contains(help, "Shift+← →") {
		t.Fatalf("help overlay has wrong navigation keys:\n%s", help)
	}
}

func TestMouseEventsDoNotChangePaneFocus(t *testing.T) {
	m := model{
		focus:  paneSigner,
		signer: recordingTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent)),
		width:  splitMinWidth,
		height: splitMinHeight,
	}
	l := m.layout()

	next, cmd := m.Update(leftMousePress(l.signer.width+topPaneGap+1, headerHeight+1))
	if cmd != nil {
		t.Fatalf("mouse cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneSigner {
		t.Fatalf("mouse focus = %v, want signer", got.focus)
	}
	if signer := got.signer.(recordingTeaModel); signer.updates != 0 {
		t.Fatalf("mouse event forwarded to signer %d times, want 0", signer.updates)
	}
}

func TestShellInputIsRoutedWhenShellFocused(t *testing.T) {
	m := model{focus: paneShell, shell: newShellModel(nil, nil)}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s', 't', 'a', 't', 'u', 's'}})
	if cmd != nil {
		t.Fatalf("Update(shell key) cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.shell.input != "status" {
		t.Fatalf("shell input = %q, want status", got.shell.input)
	}
}

func TestShellEnterAppendsTranscript(t *testing.T) {
	m := newShellModel(nil, nil)
	m.input = "status"
	var cmd tea.Cmd
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("Update(enter) cmd = %v, want nil without executor", cmd)
	}
	if m.input != "" {
		t.Fatalf("input after enter = %q, want empty", m.input)
	}
	if len(m.lines) < 2 || m.lines[len(m.lines)-2] != "> status" {
		t.Fatalf("transcript tail = %#v, want command echo", m.lines)
	}
}

func TestShellCompletionCandidatesRenderAbovePrompt(t *testing.T) {
	exec := &fakeShellExecutor{
		offset:     1,
		completion: []string{"end ", "weep "},
	}
	m := newShellModel(exec, nil)
	m.startupRunning = false
	m.input = "s"
	m.inputCursor = len(m.input)
	m.lines = []string{"old-1", "old-2"}

	var cmd tea.Cmd
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if cmd != nil {
		t.Fatalf("tab cmd = %v, want nil", cmd)
	}
	if len(m.completionLines) != 1 || m.completionLines[0] != "send  sweep" {
		t.Fatalf("completionLines = %#v, want send/sweep prompt display", m.completionLines)
	}
	if len(m.lines) != 2 {
		t.Fatalf("transcript lines = %#v, want unchanged transcript", m.lines)
	}

	rows := visibleRows(m.View(30, 6))
	if len(rows) != 6 {
		t.Fatalf("view rows = %d, want 6:\n%s", len(rows), strings.Join(rows, "\n"))
	}
	if got := strings.TrimSpace(rows[len(rows)-3]); got != "send  sweep" {
		t.Fatalf("row above prompt gutter = %q, want completion candidates\nview:\n%s", got, strings.Join(rows, "\n"))
	}
	if got := strings.TrimSpace(rows[len(rows)-2]); got != "" {
		t.Fatalf("gutter row = %q, want blank\nview:\n%s", got, strings.Join(rows, "\n"))
	}
	if got := strings.TrimSpace(rows[len(rows)-1]); got != "> s" {
		t.Fatalf("prompt row = %q, want prompt at bottom\nview:\n%s", got, strings.Join(rows, "\n"))
	}
}

func TestShellCompletionCandidatesClearOnInputEdit(t *testing.T) {
	exec := &fakeShellExecutor{
		offset:     1,
		completion: []string{"end ", "weep "},
	}
	m := newShellModel(exec, nil)
	m.startupRunning = false
	m.input = "s"
	m.inputCursor = len(m.input)

	var cmd tea.Cmd
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if cmd != nil {
		t.Fatalf("tab cmd = %v, want nil", cmd)
	}
	if len(m.completionLines) == 0 {
		t.Fatal("completionLines empty after tab, want candidates")
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if cmd != nil {
		t.Fatalf("edit cmd = %v, want nil", cmd)
	}
	if len(m.completionLines) != 0 {
		t.Fatalf("completionLines after edit = %#v, want cleared", m.completionLines)
	}
}

func TestShellViewWrapsTranscriptAtRenderTime(t *testing.T) {
	const longLine = "alpha bravo charlie delta echo foxtrot"
	m := shellModel{lines: []string{longLine}}

	view := m.View(12, 6)
	rows := visibleRows(view)
	if len(rows) != 6 {
		t.Fatalf("view rows = %d, want 6:\n%s", len(rows), view)
	}
	for _, row := range rows {
		if len(row) > 12 {
			t.Fatalf("row length = %d, want <= 12: %q\nview:\n%s", len(row), row, view)
		}
	}
	if !strings.Contains(view, "alpha bravo") || !strings.Contains(view, "charlie") {
		t.Fatalf("wrapped transcript missing expected text:\n%s", view)
	}
	if len(m.lines) != 1 || m.lines[0] != longLine {
		t.Fatalf("transcript storage changed: %#v", m.lines)
	}
}

func TestWrapShellRowsDoesNotBreakAtHyphen(t *testing.T) {
	line := "SX2EACRCOIUDIJPKZMTRGKRNPRR4C5OVJ6IMGY2V3UNDRZIIU5447XRTGY [aplane.falcon1024.v1]"
	rows := wrapShellRows([]string{line}, 70)

	if len(rows) < 2 {
		t.Fatalf("wrapShellRows() rows = %d, want wrapped output", len(rows))
	}
	for _, row := range rows {
		visible := strings.TrimRight(ansi.Strip(row), " ")
		if strings.HasSuffix(visible, "falcon1024-") {
			t.Fatalf("wrapped row breaks at hyphen: %q\nrows=%q", visible, rows)
		}
	}
	if !strings.Contains(strings.Join(rows, "\n"), "[aplane.falcon1024.v1]") {
		t.Fatalf("wrapped rows split key type label:\n%q", rows)
	}
}

func TestWrapShellRowsKeepsBracketedContentTogether(t *testing.T) {
	line := "ADDRADDRAA [falcon 1024-v1]"
	rows := wrapShellRows([]string{line}, 24)

	if len(rows) < 2 {
		t.Fatalf("wrapShellRows() rows = %d, want wrapped output", len(rows))
	}
	for _, row := range rows {
		visible := strings.TrimRight(ansi.Strip(row), " ")
		if strings.Contains(visible, "[falcon") && !strings.Contains(visible, "]") {
			t.Fatalf("wrapped row splits bracketed content: %q\nrows=%q", visible, rows)
		}
	}
	if !strings.Contains(strings.Join(rows, "\n"), "[falcon 1024-v1]") {
		t.Fatalf("wrapped rows split bracketed label:\n%q", rows)
	}
}

func TestShellViewWrapsPromptInputAtRenderTime(t *testing.T) {
	const input = "one two three four five"
	m := shellModel{input: input}

	view := m.View(12, 5)
	rows := visibleRows(view)
	if len(rows) != 5 {
		t.Fatalf("view rows = %d, want 5:\n%s", len(rows), view)
	}
	for _, row := range rows {
		if len(row) > 12 {
			t.Fatalf("row length = %d, want <= 12: %q\nview:\n%s", len(row), row, view)
		}
	}
	if !strings.Contains(view, "> one two") || !strings.Contains(view, "three four") || !strings.Contains(view, "five") {
		t.Fatalf("wrapped prompt missing expected text:\n%s", view)
	}
	if m.input != input {
		t.Fatalf("input changed after render: %q", m.input)
	}
}

func TestShellSpinnerTickAdvancesOnlyWhileBusy(t *testing.T) {
	m := shellModel{running: true}

	next, cmd := m.Update(shellSpinnerTickMsg{})
	if next.spinnerIndex != 1 {
		t.Fatalf("spinnerIndex = %d, want 1", next.spinnerIndex)
	}
	if cmd == nil {
		t.Fatal("cmd = nil, want next spinner tick while busy")
	}

	next.running = false
	next, cmd = next.Update(shellSpinnerTickMsg{})
	if next.spinnerIndex != 1 {
		t.Fatalf("idle spinnerIndex = %d, want unchanged 1", next.spinnerIndex)
	}
	if cmd != nil {
		t.Fatalf("idle cmd = %v, want nil", cmd)
	}
}

func TestShellInputCursorEditsInPlace(t *testing.T) {
	m := newShellModel(nil, nil)
	m.startupRunning = false
	for _, r := range "abc" {
		var cmd tea.Cmd
		m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		if cmd != nil {
			t.Fatalf("rune cmd = %v, want nil", cmd)
		}
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'X'}})
	if m.input != "abXc" {
		t.Fatalf("input = %q, want abXc", m.input)
	}
	if m.inputCursor != len("abX") {
		t.Fatalf("cursor = %d, want %d", m.inputCursor, len("abX"))
	}

	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	if m.input != "abc" || m.inputCursor != len("ab") {
		t.Fatalf("after backspace input/cursor = %q/%d, want abc/%d", m.input, m.inputCursor, len("ab"))
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyDelete})
	if m.input != "ab" || m.inputCursor != len("ab") {
		t.Fatalf("after delete input/cursor = %q/%d, want ab/%d", m.input, m.inputCursor, len("ab"))
	}
}

func TestShellEscClearsInputLine(t *testing.T) {
	m := newShellModel(nil, nil)
	m.startupRunning = false
	m.input = "status"
	m.inputCursor = len("sta")
	m.completionLines = []string{"status"}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil {
		t.Fatalf("esc cmd = %v, want nil", cmd)
	}
	if next.input != "" || next.inputCursor != 0 {
		t.Fatalf("after esc input/cursor = %q/%d, want empty/0", next.input, next.inputCursor)
	}
	if len(next.completionLines) != 0 {
		t.Fatalf("after esc completionLines = %#v, want cleared", next.completionLines)
	}
}

func TestPendingLinePromptCursorEditsInPlace(t *testing.T) {
	resp := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.pendingLinePrompt = &shellLinePromptMsg{prompt: "Proceed? ", response: resp}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyDelete})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	select {
	case got := <-resp:
		if got != "y" {
			t.Fatalf("prompt response = %q, want y", got)
		}
	default:
		t.Fatal("prompt response was not sent")
	}
}

func TestPendingLinePromptEscClearsInputLine(t *testing.T) {
	resp := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.pendingLinePrompt = &shellLinePromptMsg{
		prompt:   "Proceed? ",
		input:    "yes",
		cursor:   len("ye"),
		response: resp,
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil {
		t.Fatalf("esc cmd = %v, want nil", cmd)
	}
	if next.pendingLinePrompt == nil {
		t.Fatal("pendingLinePrompt cleared, want prompt still active")
	}
	if next.pendingLinePrompt.input != "" || next.pendingLinePrompt.cursor != 0 {
		t.Fatalf("after esc prompt input/cursor = %q/%d, want empty/0",
			next.pendingLinePrompt.input, next.pendingLinePrompt.cursor)
	}
	select {
	case got := <-resp:
		t.Fatalf("unexpected prompt response after esc: %q", got)
	default:
	}
}

func TestShellCommandHistoryNavigatesWithArrows(t *testing.T) {
	m := newShellModel(nil, nil)
	m.input = "status"
	var cmd tea.Cmd
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("first enter cmd = %v, want nil", cmd)
	}
	m.input = "network mainnet"
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("second enter cmd = %v, want nil", cmd)
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if cmd != nil {
		t.Fatalf("up cmd = %v, want nil", cmd)
	}
	if m.input != "network mainnet" {
		t.Fatalf("input after first up = %q, want latest command", m.input)
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if cmd != nil {
		t.Fatalf("second up cmd = %v, want nil", cmd)
	}
	if m.input != "status" {
		t.Fatalf("input after second up = %q, want previous command", m.input)
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if cmd != nil {
		t.Fatalf("down cmd = %v, want nil", cmd)
	}
	if m.input != "network mainnet" {
		t.Fatalf("input after down = %q, want newer command", m.input)
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if cmd != nil {
		t.Fatalf("second down cmd = %v, want nil", cmd)
	}
	if m.input != "" {
		t.Fatalf("input after second down = %q, want draft input", m.input)
	}
}

func visibleRows(view string) []string {
	rows := strings.Split(view, "\n")
	for i, row := range rows {
		rows[i] = ansi.Strip(row)
	}
	return rows
}

func TestShellCommandHistoryPreservesDraftAndSupportsCtrlKeys(t *testing.T) {
	m := newShellModel(nil, nil)
	m.input = "status"
	var cmd tea.Cmd
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("enter cmd = %v, want nil", cmd)
	}
	m.input = "bal"

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlP})
	if cmd != nil {
		t.Fatalf("ctrl-p cmd = %v, want nil", cmd)
	}
	if m.input != "status" {
		t.Fatalf("input after ctrl-p = %q, want history command", m.input)
	}

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlN})
	if cmd != nil {
		t.Fatalf("ctrl-n cmd = %v, want nil", cmd)
	}
	if m.input != "bal" {
		t.Fatalf("input after ctrl-n = %q, want restored draft", m.input)
	}
}

func TestShellCommandHistoryLoadsAndPersistsThroughExecutor(t *testing.T) {
	exec := &fakeShellExecutor{history: []string{"status"}}
	m := newShellModel(exec, nil)
	m.startupRunning = false
	var cmd tea.Cmd

	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if cmd != nil {
		t.Fatalf("up cmd = %v, want nil", cmd)
	}
	if m.input != "status" {
		t.Fatalf("input after up = %q, want persisted history entry", m.input)
	}

	m.input = "network testnet"
	m, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("enter cmd = nil, want shell execution command")
	}
	if len(exec.recordedHistory) != 1 || exec.recordedHistory[0] != "network testnet" {
		t.Fatalf("recordedHistory = %#v, want network testnet", exec.recordedHistory)
	}
}

// A question for a model is run but kept out of history, in the pane and
// on disk.
func TestShellCommandHistoryLeavesOutAskLines(t *testing.T) {
	exec := &fakeShellExecutor{history: []string{"status"}}
	m := newShellModel(exec, nil)
	m.startupRunning = false
	m.input = "ask what's my balance?"
	m, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("enter cmd = nil, want shell execution command")
	}
	if len(exec.recordedHistory) != 0 {
		t.Fatalf("recordedHistory = %#v, want nothing", exec.recordedHistory)
	}
	if len(m.history) != 1 || m.history[0] != "status" {
		t.Fatalf("pane history = %#v, want only the entry before the ask", m.history)
	}
}

func TestShellPageScrollsTranscript(t *testing.T) {
	m := newShellModel(nil, nil)
	m.lines = numberedLines("shell", 20)

	if view := m.View(20, 6); !strings.Contains(view, "shell-20") {
		t.Fatalf("initial view missing tail line:\n%s", view)
	}

	m.scrollPage(1, 4)
	view := m.View(20, 6)
	if !strings.Contains(view, "shell-13") || strings.Contains(view, "shell-20") {
		t.Fatalf("page-up view =\n%s\nwant older page without tail", view)
	}

	m.scrollPage(-1, 4)
	if view := m.View(20, 6); !strings.Contains(view, "shell-20") {
		t.Fatalf("page-down view missing tail line:\n%s", view)
	}
}

func TestDaemonPageScrollsLog(t *testing.T) {
	m := newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil)
	m.lines = numberedLines("daemon", 20)

	if view := m.View(20, 4); !strings.Contains(view, "daemon-20") {
		t.Fatalf("initial view missing tail line:\n%s", view)
	}

	m.scrollPage(1, 4)
	view := m.View(20, 4)
	if !strings.Contains(view, "daemon-13") || strings.Contains(view, "daemon-20") {
		t.Fatalf("page-up view =\n%s\nwant older page without tail", view)
	}

	m.scrollPage(-1, 4)
	if view := m.View(20, 4); !strings.Contains(view, "daemon-20") {
		t.Fatalf("page-down view missing tail line:\n%s", view)
	}
}

func TestFocusedDaemonReceivesPageScrollKey(t *testing.T) {
	m := model{
		focus:  paneDaemon,
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil),
		width:  100,
		height: 10,
	}
	m.daemon.lines = numberedLines("daemon", 20)

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.daemon.scrollOffset == 0 {
		t.Fatal("daemon scrollOffset = 0, want scrolled back")
	}
}

func TestShellCtrlCCancelsRunningCommand(t *testing.T) {
	exec := &fakeShellExecutor{}
	m := newShellModel(exec, nil)
	m.running = true

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	if !exec.cancelled {
		t.Fatal("executor was not cancelled")
	}
	if !next.cancelRequested {
		t.Fatal("cancelRequested = false, want true")
	}
	if got := next.lines[len(next.lines)-1]; got != "cancel requested" {
		t.Fatalf("last line = %q, want cancel requested", got)
	}
}

func TestShellCanceledExecRendersInterrupted(t *testing.T) {
	m := newShellModel(&fakeShellExecutor{}, nil)
	m.running = true
	m.cancelRequested = true

	m = m.updateExec(shellExecMsg{err: context.Canceled})
	if m.running {
		t.Fatal("running = true, want false")
	}
	if m.cancelRequested {
		t.Fatal("cancelRequested = true, want false")
	}
	if got := m.lines[len(m.lines)-1]; got != "Interrupted" {
		t.Fatalf("last line = %q, want Interrupted", got)
	}
}

func TestShellErrorExecClearsRunningAndRendersError(t *testing.T) {
	exec := &fakeShellExecutor{execErr: fmt.Errorf("approval timed out")}
	msg, ok := executeShellLine(exec, nil, "sign")().(shellExecMsg)
	if !ok {
		t.Fatalf("executeShellLine returned %T, want shellExecMsg", msg)
	}

	m := newShellModel(exec, nil)
	m.running = true
	m = m.updateExec(msg)

	if m.running {
		t.Fatal("running = true, want false")
	}
	if got := m.lines[len(m.lines)-1]; got != "Error: approval timed out" {
		t.Fatalf("last line = %q, want Error: approval timed out", got)
	}
}

func TestRootCtrlCCancelsFocusedRunningShell(t *testing.T) {
	exec := &fakeShellExecutor{}
	m := model{
		focus: paneShell,
		shell: newShellModel(exec, nil),
	}
	m.shell.running = true

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if !exec.cancelled {
		t.Fatal("executor was not cancelled")
	}
	if !got.shell.cancelRequested {
		t.Fatal("cancelRequested = false, want true")
	}
}

func TestSignerCtrlCOpensQuitConfirmation(t *testing.T) {
	m := model{focus: paneSigner}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd != nil {
		t.Fatalf("ctrl+c cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if !got.quitConfirm {
		t.Fatal("quitConfirm = false, want true")
	}

	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if cmd != nil {
		t.Fatalf("cancel cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.quitConfirm {
		t.Fatal("quitConfirm = true after cancel, want false")
	}
}

func TestSignerQuitCommandOpensQuitConfirmation(t *testing.T) {
	m := model{
		focus:  paneSigner,
		signer: quitOnKeyTeaModel{},
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("signer q cmd = nil, want wrapped quit request")
	}
	got := next.(model)
	if got.quitConfirm {
		t.Fatal("quitConfirm set before wrapped command result, want false")
	}

	msg := cmd()
	if _, ok := msg.(signerQuitRequestMsg); !ok {
		t.Fatalf("wrapped signer quit msg = %T, want signerQuitRequestMsg", msg)
	}
	next, cmd = got.Update(msg)
	if cmd != nil {
		t.Fatalf("quit request update cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if !got.quitConfirm {
		t.Fatal("quitConfirm = false, want true")
	}
	if signer := got.signer.(quitOnKeyTeaModel); signer.quitting {
		t.Fatal("signer model kept its internal quitting state after intercepted quit")
	}

	_, cmd = got.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("confirm enter cmd = nil, want tea.Quit")
	}
	quitMsg := cmd()
	if _, ok := quitMsg.(tea.QuitMsg); !ok {
		t.Fatalf("confirm enter msg = %T, want tea.QuitMsg", quitMsg)
	}
}

func TestRootRoutesPendingHostKeyPromptRegardlessOfFocus(t *testing.T) {
	resp := make(chan bool, 1)
	m := model{
		focus: paneSigner,
		shell: newShellModel(nil, nil),
	}
	m.shell.pendingHostKey = &shellHostKeyApprovalMsg{
		host:        "signer.example",
		fingerprint: "SHA256:test",
		response:    resp,
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneSigner {
		t.Fatalf("focus = %v, want signer", got.focus)
	}
	if got.shell.pendingHostKey != nil {
		t.Fatal("pendingHostKey still set after response")
	}
	select {
	case approved := <-resp:
		if !approved {
			t.Fatal("approved = false, want true")
		}
	default:
		t.Fatal("host key response was not sent")
	}
	if gotLine := got.shell.lines[len(got.shell.lines)-1]; gotLine != "y" {
		t.Fatalf("last line = %q, want y", gotLine)
	}
	for _, line := range got.shell.lines {
		if strings.Contains(line, "Waiting for operator approval") {
			t.Fatalf("unexpected operator-approval status after host-key approval: %q", line)
		}
	}
}

func TestRootRoutesPendingLinePromptRegardlessOfFocus(t *testing.T) {
	resp := make(chan string, 1)
	m := model{
		focus: paneSigner,
		shell: newShellModel(nil, nil),
	}
	m.shell.running = true
	m.shell.pendingLinePrompt = &shellLinePromptMsg{
		prompt:   "Proceed with signing and submission? [y/N]: ",
		response: resp,
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if cmd != nil {
		t.Fatalf("cmd after rune = %v, want nil", cmd)
	}
	got := next.(model)
	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("cmd after enter = %v, want nil", cmd)
	}
	got = next.(model)

	if got.focus != paneSigner {
		t.Fatalf("focus = %v, want signer", got.focus)
	}
	if got.shell.pendingLinePrompt != nil {
		t.Fatal("pendingLinePrompt still set after response")
	}
	select {
	case line := <-resp:
		if line != "y" {
			t.Fatalf("line response = %q, want y", line)
		}
	default:
		t.Fatal("line response was not sent")
	}
	if gotLine := got.shell.lines[len(got.shell.lines)-1]; gotLine != "Proceed with signing and submission? [y/N]: y" {
		t.Fatalf("last line = %q, want echoed approval", gotLine)
	}
}

func TestShellPromptCancellationDismissesOnlyMatchingPrompt(t *testing.T) {
	hostResponse := make(chan bool, 1)
	lineResponse := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.pendingHostKey = &shellHostKeyApprovalMsg{response: hostResponse}
	m.pendingLinePrompt = &shellLinePromptMsg{response: lineResponse}

	next, cmd := m.Update(shellPromptCanceledMsg{lineResponse: make(chan string, 1)})
	if cmd != nil {
		t.Fatalf("unmatched cancellation cmd = %v, want nil", cmd)
	}
	if next.pendingHostKey == nil || next.pendingLinePrompt == nil {
		t.Fatal("unmatched cancellation dismissed a prompt")
	}

	next, _ = next.Update(shellPromptCanceledMsg{lineResponse: lineResponse})
	if next.pendingLinePrompt != nil || next.pendingHostKey == nil {
		t.Fatal("line cancellation did not dismiss exactly the line prompt")
	}
	next, _ = next.Update(shellPromptCanceledMsg{hostResponse: hostResponse})
	if next.pendingHostKey != nil {
		t.Fatal("host cancellation did not dismiss the host prompt")
	}
}

// The command context can end while its prompt is still open, for instance
// when Ctrl+C races the prompt's arrival. The cancellation is a shell message
// and must reach the shell pane whichever pane has focus, or the dead prompt
// keeps taking every key and the host key overlay covers the layout.
func TestRootRoutesPromptCancellationToShellRegardlessOfFocus(t *testing.T) {
	hostResponse := make(chan bool, 1)
	lineResponse := make(chan string, 1)
	m := model{
		focus:  paneSigner,
		shell:  newShellModel(nil, nil),
		signer: recordingTeaModel{},
		width:  splitMinWidth,
		height: splitMinHeight,
	}
	m.shell.running = true
	m.shell.pendingHostKey = &shellHostKeyApprovalMsg{host: "signer.example", response: hostResponse}
	m.shell.pendingLinePrompt = &shellLinePromptMsg{prompt: "Endpoint: ", response: lineResponse}

	next, _ := m.Update(shellPromptCanceledMsg{hostResponse: hostResponse})
	got := next.(model)
	if got.shell.pendingHostKey != nil {
		t.Fatal("host key prompt still pending after its cancellation")
	}
	if strings.Contains(got.View(), "Trust this server") {
		t.Fatal("host key overlay still shown after its cancellation")
	}
	next, _ = got.Update(shellPromptCanceledMsg{lineResponse: lineResponse})
	got = next.(model)
	if got.shell.pendingLinePrompt != nil {
		t.Fatal("line prompt still pending after its cancellation")
	}
	if updates := got.signer.(recordingTeaModel).updates; updates != 0 {
		t.Fatalf("signer pane received %d shell prompt messages, want 0", updates)
	}

	_, _ = got.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	select {
	case <-hostResponse:
		t.Fatal("a key reached the cancelled host key prompt")
	case <-lineResponse:
		t.Fatal("a key reached the cancelled line prompt")
	default:
	}
}

func TestCtrlCCancelsPendingEmbeddedPromptWithoutLateResponse(t *testing.T) {
	response := make(chan string, 1)
	exec := &fakeShellExecutor{}
	m := newShellModel(exec, nil)
	m.running = true
	m.pendingLinePrompt = &shellLinePromptMsg{prompt: "Endpoint: ", response: response}

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if !exec.cancelled || next.pendingLinePrompt != nil || !next.cancelRequested {
		t.Fatalf("cancellation state = executor:%v prompt:%v requested:%v", exec.cancelled, next.pendingLinePrompt, next.cancelRequested)
	}
	select {
	case got := <-response:
		t.Fatalf("canceled prompt sent a late response %q", got)
	default:
	}
}

func TestViewRendersHostKeyOverlayWhenPending(t *testing.T) {
	m := model{
		focus:  paneSigner,
		shell:  newShellModel(nil, nil),
		signer: stubTeaModel{},
		daemon: newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil),
		width:  splitMinWidth,
		height: splitMinHeight,
	}
	m.shell.pendingHostKey = &shellHostKeyApprovalMsg{
		host:        "signer.example",
		fingerprint: "SHA256:abc123",
		response:    make(chan bool, 1),
	}

	view := m.View()
	for _, want := range []string{
		"Unknown SSH host",
		"signer.example",
		"SHA256:abc123",
		"Timeout 60 seconds",
		"Trust this server? [y/N]",
		"Trust SSH host:",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q\n%s", want, view)
		}
	}
	// Modal should suppress the normal pane layout (no pane headers visible).
	for _, paneTitle := range []string{"▸ Signer", "▸ Shell", "▸ Daemon"} {
		if strings.Contains(view, paneTitle) {
			t.Fatalf("view shows pane header %q while host-key overlay is pending\n%s", paneTitle, view)
		}
	}
}

func TestShellStartupBlocksInputUntilComplete(t *testing.T) {
	m := newShellModel(&fakeShellExecutor{}, nil)
	if !m.startupRunning {
		t.Fatal("startupRunning = false, want true")
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	if next.input != "" {
		t.Fatalf("input while startup running = %q, want empty", next.input)
	}

	next, cmd = next.Update(shellStartupConnectMsg{output: "connected"})
	if cmd != nil {
		t.Fatalf("startup complete cmd = %v, want nil", cmd)
	}
	if next.startupRunning {
		t.Fatal("startupRunning = true, want false")
	}
	if got := next.lines[len(next.lines)-1]; got != "connected" {
		t.Fatalf("last line = %q, want connected", got)
	}

	next, cmd = next.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if cmd != nil {
		t.Fatalf("post-startup key cmd = %v, want nil", cmd)
	}
	if next.input != "s" {
		t.Fatalf("input after startup = %q, want s", next.input)
	}
}

func TestHelpToggleAndDismiss(t *testing.T) {
	m := model{focus: paneShell}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if cmd != nil {
		t.Fatalf("help open cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if !got.help {
		t.Fatal("help = false, want true")
	}

	next, cmd = got.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil {
		t.Fatalf("help close cmd = %v, want nil", cmd)
	}
	got = next.(model)
	if got.help {
		t.Fatal("help = true, want false")
	}
}

func TestHelpSwallowsPaneKeys(t *testing.T) {
	m := model{focus: paneShell, help: true}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyF2})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	got := next.(model)
	if got.focus != paneShell {
		t.Fatalf("focus = %v, want shell while help is open", got.focus)
	}
	if !got.help {
		t.Fatal("help = false, want true")
	}
}

func TestShellExitClosesShellPaneOnly(t *testing.T) {
	m := newShellModel(&fakeShellExecutor{}, nil)

	m = m.updateExec(shellExecMsg{exit: true})
	if !m.exited {
		t.Fatal("exited = false, want true")
	}
	if got := m.lines[len(m.lines)-1]; got != "apshell session closed" {
		t.Fatalf("last line = %q, want apshell session closed", got)
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	if next.input != "" {
		t.Fatalf("input = %q, want empty after shell closed", next.input)
	}
}

func TestShellRestartReopensClosedShellPane(t *testing.T) {
	exec := &fakeShellExecutor{startupOutput: "connected"}
	m := newShellModel(exec, nil)
	m.exited = true
	m.startupRunning = false
	m.input = "ignored"
	m.inputCursor = len(m.input)
	m.completionLines = []string{"candidate"}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if cmd == nil {
		t.Fatal("cmd = nil, want startup reconnect command")
	}
	if next.exited {
		t.Fatal("exited = true after restart, want false")
	}
	if !next.startupRunning {
		t.Fatal("startupRunning = false after restart, want true")
	}
	if next.input != "" || next.inputCursor != 0 {
		t.Fatalf("input/cursor = %q/%d, want empty/0", next.input, next.inputCursor)
	}
	if len(next.completionLines) != 0 {
		t.Fatalf("completionLines = %#v, want cleared", next.completionLines)
	}
	if got := next.lines[len(next.lines)-1]; got != "apshell session restarted" {
		t.Fatalf("last line = %q, want restart notice", got)
	}

	msg := cmd()
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("restart cmd msg = %T, want tea.BatchMsg", msg)
	}
	if len(batch) != 2 {
		t.Fatalf("restart batch length = %d, want startup connect and spinner", len(batch))
	}
	firstMsg := batch[0]()
	startupMsg, ok := firstMsg.(shellStartupConnectMsg)
	if !ok {
		t.Fatalf("restart first batch msg = %T, want shellStartupConnectMsg", firstMsg)
	}
	if exec.startupCalls != 1 {
		t.Fatalf("StartupConnect calls = %d, want 1", exec.startupCalls)
	}
	next, cmd = next.Update(startupMsg)
	if cmd != nil {
		t.Fatalf("startup complete cmd = %v, want nil", cmd)
	}
	if next.startupRunning {
		t.Fatal("startupRunning = true after startup complete, want false")
	}
	if got := next.lines[len(next.lines)-1]; got != "connected" {
		t.Fatalf("last line after startup = %q, want connected", got)
	}

	next, cmd = next.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if cmd != nil {
		t.Fatalf("post-restart key cmd = %v, want nil", cmd)
	}
	if next.input != "s" {
		t.Fatalf("input after restart = %q, want s", next.input)
	}
}

type fakeShellExecutor struct {
	cancelled       bool
	completion      []string
	offset          int
	history         []string
	recordedHistory []string
	startupOutput   string
	startupErr      error
	startupCalls    int
	execOutput      string
	execExit        bool
	execErr         error
}

func (f *fakeShellExecutor) ExecuteLineCaptured(string) (string, bool, error) {
	return f.execOutput, f.execExit, f.execErr
}

func (f *fakeShellExecutor) Cancel() bool {
	f.cancelled = true
	return true
}

func (f *fakeShellExecutor) Complete(string, int) (int, []string) {
	return f.offset, f.completion
}

func (f *fakeShellExecutor) Prompt() string {
	return "> "
}

func (f *fakeShellExecutor) StartupConnect() (string, error) {
	f.startupCalls++
	return f.startupOutput, f.startupErr
}

func (f *fakeShellExecutor) History() []string {
	return append([]string(nil), f.history...)
}

func (f *fakeShellExecutor) RecordHistory(line string) {
	f.recordedHistory = append(f.recordedHistory, line)
}

func numberedLines(prefix string, n int) []string {
	lines := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		lines = append(lines, fmt.Sprintf("%s-%02d", prefix, i))
	}
	return lines
}

func leftMousePress(x, y int) tea.MouseMsg {
	return tea.MouseMsg{
		X:      x,
		Y:      y,
		Action: tea.MouseActionPress,
		Button: tea.MouseButtonLeft,
	}
}

type stubTeaModel struct{}

type recordingTeaModel struct {
	updates int
}

type quitOnKeyTeaModel struct {
	quitting bool
}

type testConnector struct{}

func (testConnector) Connect() (io.ReadWriteCloser, error) {
	return nil, io.EOF
}

func (testConnector) Label() string {
	return "test"
}

func (stubTeaModel) Init() tea.Cmd {
	return nil
}

func (stubTeaModel) Update(tea.Msg) (tea.Model, tea.Cmd) {
	return stubTeaModel{}, nil
}

func (stubTeaModel) View() string {
	return "signer"
}

func (m recordingTeaModel) Init() tea.Cmd {
	return nil
}

func (m recordingTeaModel) Update(tea.Msg) (tea.Model, tea.Cmd) {
	m.updates++
	return m, nil
}

func (m recordingTeaModel) View() string {
	return "signer"
}

func (quitOnKeyTeaModel) Init() tea.Cmd {
	return nil
}

func (quitOnKeyTeaModel) Update(tea.Msg) (tea.Model, tea.Cmd) {
	return quitOnKeyTeaModel{quitting: true}, tea.Quit
}

func (m quitOnKeyTeaModel) View() string {
	if m.quitting {
		return "Goodbye!"
	}
	return "signer"
}

// promptAndAnswer delivers a fresh line prompt to m and returns the response
// the pane sent for it immediately, if any.
func promptAndAnswer(t *testing.T, m shellModel) (shellModel, string, bool) {
	t.Helper()
	resp := make(chan string, 1)
	m, _ = m.Update(shellLinePromptMsg{response: resp})
	select {
	case line := <-resp:
		return m, line, true
	default:
		return m, "", false
	}
}

func TestPendingLinePromptPasteSubmitsEachLine(t *testing.T) {
	first := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.running = true
	m.pendingLinePrompt = &shellLinePromptMsg{response: first}

	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Paste: true,
		Runes: []rune("Parent address:\tABC\r\nVoting key: XYZ\rKey dilution: 10\r\r\rleft\x1b")})

	if got := <-first; got != "Parent address: ABC" {
		t.Fatalf("first response = %q, want tab replaced and CRLF split", got)
	}
	want := []string{"Voting key: XYZ", "Key dilution: 10", "", ""}
	for _, w := range want {
		var got string
		var ok bool
		m, got, ok = promptAndAnswer(t, m)
		if !ok || got != w {
			t.Fatalf("queued response = %q (sent %v), want %q", got, ok, w)
		}
	}
	m, _, ok := promptAndAnswer(t, m)
	if ok {
		t.Fatal("prompt answered after the paste was used up, want it left for editing")
	}
	if m.pendingLinePrompt == nil || m.pendingLinePrompt.input != "left" {
		t.Fatalf("pending prompt = %#v, want the unterminated tail without control chars", m.pendingLinePrompt)
	}
	for _, line := range m.lines {
		if strings.ContainsAny(line, "\r\n\t\x1b") {
			t.Fatalf("transcript line %q contains a control character", line)
		}
	}
}

func TestPendingLinePromptSingleLinePasteStaysEditable(t *testing.T) {
	resp := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.pendingLinePrompt = &shellLinePromptMsg{response: resp, input: "ab", cursor: 1}

	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("X\tY")})

	if got := m.pendingLinePrompt.input; got != "aX Yb" {
		t.Fatalf("prompt input = %q, want paste inserted at cursor", got)
	}
	select {
	case got := <-resp:
		t.Fatalf("unexpected response %q for a paste without a line break", got)
	default:
	}
}

func TestLeftoverPasteDroppedWhenCommandFinishes(t *testing.T) {
	resp := make(chan string, 1)
	m := newShellModel(nil, nil)
	m.running = true
	m.pendingLinePrompt = &shellLinePromptMsg{response: resp}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("a\rsend x\rtail")})
	<-resp

	m, _ = m.Update(shellExecMsg{})
	if len(m.pastedLines) != 0 || m.pastedTail != "" {
		t.Fatalf("leftover paste = %q/%q, want dropped", m.pastedLines, m.pastedTail)
	}
	if m.input != "" {
		t.Fatalf("command prompt input = %q, want empty", m.input)
	}
}

func TestCommandPromptPasteJoinsLines(t *testing.T) {
	m := newShellModel(nil, nil)
	m.startupRunning = false
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("balance\r\nsend")})
	if m.input != "balance send" {
		t.Fatalf("command input = %q, want the paste joined into one line", m.input)
	}
}

// The split layout never gives apadmin a pane smaller than its minimum
// window, nor the shell or daemon less than theirs, and the thresholds are no
// larger than they need to be.
func TestSplitLayoutGivesSignerPaneApadminMinimum(t *testing.T) {
	fullDaemon := ownedDaemon(compactDaemonMaxBodyRows)
	external := daemonModel{status: daemonStatusAttached}
	for _, shellDisabled := range []bool{false, true} {
		for _, daemon := range []daemonModel{ownedDaemon(0), fullDaemon, external} {
			width, height := splitMinWidth, splitMinHeight
			if shellDisabled {
				width = signerPaneWidth
			}
			want := daemon.preferredCompactHeight()
			if daemon.events == nil {
				height, want = splitMinHeight-daemonPaneMaxHeight, 0
			}
			m := model{width: width, height: height, shellDisabled: shellDisabled, daemon: daemon}
			l := m.layout()
			w, h := l.signer.width-paneBorderSize, l.signer.height-paneBorderSize-1
			if !l.split || w < tui.MinWidth || h < tui.MinHeight {
				t.Fatalf("shell disabled %v, daemon lines %d: split %v, signer pane %dx%d, want at least %dx%d",
					shellDisabled, len(daemon.lines), l.split, w, h, tui.MinWidth, tui.MinHeight)
			}
			if l.daemon.height != want {
				t.Fatalf("shell disabled %v, daemon %s: daemon height %d, want %d", shellDisabled, daemon.status, l.daemon.height, want)
			}
			if !shellDisabled && l.shell.width < shellPaneMinWidth {
				t.Fatalf("shell width %d, want at least %d", l.shell.width, shellPaneMinWidth)
			}
		}
	}
	// One column or row less falls back to one pane at a time, and would
	// have been too small for the shell or for apadmin.
	m := model{width: splitMinWidth - 1, height: splitMinHeight, daemon: fullDaemon}
	if m.layout().split {
		t.Fatal("split one column below splitMinWidth")
	}
	if l := m.splitLayout(splitMinWidth-1, splitMinHeight-headerHeight-footerHeight); l.shell.width >= shellPaneMinWidth {
		t.Fatalf("splitMinWidth %d is larger than needed: one column less leaves the shell %d wide", splitMinWidth, l.shell.width)
	}
	m = model{width: splitMinWidth, height: splitMinHeight - 1, daemon: fullDaemon}
	if m.layout().split {
		t.Fatal("split one row below splitMinHeight")
	}
	if l := m.splitLayout(splitMinWidth, splitMinHeight-1-headerHeight-footerHeight); l.signer.height-paneBorderSize-1 >= tui.MinHeight {
		t.Fatalf("splitMinHeight %d is larger than needed: one row less leaves apadmin %d rows", splitMinHeight, l.signer.height-paneBorderSize-1)
	}
}

// pipeConnector hands out one end of an in-memory connection.
type pipeConnector struct{ conn io.ReadWriteCloser }

func (c pipeConnector) Connect() (io.ReadWriteCloser, error) { return c.conn, nil }
func (c pipeConnector) Label() string                        { return "pipe" }

// The signer pane's messages reach the console wrapped by the pane's
// listener. The console still reads the node role from the settings inside,
// so a cosigner node keeps the shell pane disabled.
func TestPendingShellRoleReadsSettingsTheSignerListenerDelivered(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	client := tui.NewAdminClient(pipeConnector{conn: clientConn})
	if err := client.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Disconnect()
	raw, err := protocol.MarshalAdminMessage(protocol.AdminSettingsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeAdminSettings, ID: "admin-1"}, NodeRole: "cosigner",
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = serverConn.Write(append(raw, '\n')) }()
	delivered := make(chan tea.Msg, 1)
	go func() { delivered <- client.ListenForMessages()() }()
	var msg tea.Msg
	select {
	case msg = <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("the listener delivered nothing")
	}
	if _, raw := msg.(tui.AdminSettingsMsg); raw {
		t.Fatal("the listener delivered the settings unwrapped; this test no longer covers the wrapper")
	}

	m := newModelWithShell(testConnector{}, &fakeShellExecutor{}, nil, newDaemonModel(daemonInfo{}, nil), false, "")
	m.signer = stubTeaModel{}
	updated, _ := m.Update(msg)
	m = updated.(model)
	if m.shellRolePending || m.shellEnabled() {
		t.Fatalf("settings from the listener: pending %v enabled %v, want the cosigner role settled with the shell off", m.shellRolePending, m.shellEnabled())
	}
}

// Every combination of shell and daemon pane, with focus on each pane the
// console has: where Shift+← → moves focus around the ring (signer, shell,
// daemon), and the hint and help text, which name the panes in ring order.
func TestPaneRingHintsAndHelpText(t *testing.T) {
	withDaemon := newDaemonModel(daemonInfo{Status: daemonStatusStarting, Owned: true}, make(chan daemonEvent))
	withoutDaemon := newDaemonModel(daemonInfo{Status: daemonStatusAttached}, nil)
	tests := []struct {
		name           string
		shell, daemon  bool
		next, prev     map[pane]pane
		focusHint      string
		focusKeys      string
		focusText      string
		cycleText      string
		scrollText     string
		navigationHint string
		helpCycleKeys  string
	}{
		{
			name: "signer only", shell: false, daemon: false,
			next: map[pane]pane{paneSigner: paneSigner}, prev: map[pane]pane{paneSigner: paneSigner},
			focusHint: "F1 signer", focusKeys: "F1", focusText: "focus signer",
			cycleText: "signer pane only", scrollText: "no scrollable pane",
			navigationHint: "Shift ↑ ↓", helpCycleKeys: "Shift+↑ ↓",
		},
		{
			name: "signer and daemon", shell: false, daemon: true,
			next:      map[pane]pane{paneSigner: paneDaemon, paneDaemon: paneSigner},
			prev:      map[pane]pane{paneSigner: paneDaemon, paneDaemon: paneSigner},
			focusHint: "F1 signer · F3 daemon", focusKeys: "F1 F3", focusText: "focus signer or daemon",
			cycleText: "cycle signer and daemon panes", scrollText: "scroll daemon log when focused",
			navigationHint: "Shift ↑ ↓", helpCycleKeys: "Shift+↑ ↓",
		},
		{
			name: "signer and shell", shell: true, daemon: false,
			next:      map[pane]pane{paneSigner: paneShell, paneShell: paneSigner},
			prev:      map[pane]pane{paneSigner: paneShell, paneShell: paneSigner},
			focusHint: "F1 signer · F2 shell", focusKeys: "F1 F2", focusText: "focus signer or shell",
			cycleText: "cycle signer and shell panes", scrollText: "scroll shell transcript when focused",
			navigationHint: "Shift ← →", helpCycleKeys: "Shift+← →",
		},
		{
			name: "all three", shell: true, daemon: true,
			next:      map[pane]pane{paneSigner: paneShell, paneShell: paneDaemon, paneDaemon: paneSigner},
			prev:      map[pane]pane{paneSigner: paneDaemon, paneShell: paneSigner, paneDaemon: paneShell},
			focusHint: "F1 signer · F2 shell · F3 daemon", focusKeys: "F1 F2 F3", focusText: "focus signer, shell, or daemon",
			cycleText: "cycle signer, shell, and daemon panes", scrollText: "scroll shell transcript or daemon log when focused",
			navigationHint: "Shift ← →", helpCycleKeys: "Shift+← →",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			daemon := withoutDaemon
			if tt.daemon {
				daemon = withDaemon
			}
			m := model{shellDisabled: !tt.shell, daemon: daemon}
			for focus, want := range tt.next {
				m.focus = focus
				if got := m.nextPane(); got != want {
					t.Errorf("next from %s = %s, want %s", focus, got, want)
				}
				if got := m.prevPane(); got != tt.prev[focus] {
					t.Errorf("prev from %s = %s, want %s", focus, got, tt.prev[focus])
				}
			}
			for _, check := range []struct{ what, got, want string }{
				{"focusHint", m.focusHint(), tt.focusHint},
				{"helpFocusKeys", m.helpFocusKeys(), tt.focusKeys},
				{"helpFocusText", m.helpFocusText(), tt.focusText},
				{"helpCycleText", m.helpCycleText(), tt.cycleText},
				{"helpScrollText", m.helpScrollText(), tt.scrollText},
				{"navigationHint", m.navigationHint(), tt.navigationHint},
				{"helpCycleKeys", m.helpCycleKeys(), tt.helpCycleKeys},
			} {
				if check.got != check.want {
					t.Errorf("%s = %q, want %q", check.what, check.got, check.want)
				}
			}
		})
	}
}
