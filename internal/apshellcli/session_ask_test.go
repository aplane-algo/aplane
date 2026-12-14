// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// paneHost stands in for apconsole's shell pane: it receives progress lines
// as they come, and answers prompts, noting what it had received when each
// was asked.
type paneHost struct {
	mu       sync.Mutex
	progress []string
	// seenAtPrompt is the progress received when each prompt was asked.
	seenAtPrompt []string
	answer       string
}

func (h *paneHost) progressLine(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.progress = append(h.progress, text)
}

func (h *paneHost) prompt(_ context.Context, _ string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seenAtPrompt = append(h.seenAtPrompt, strings.Join(h.progress, "\n"))
	return h.answer, nil
}

func newPaneSession(t *testing.T, replies ...func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult) (*Session, *paneHost, *askTestPlugins) {
	t.Helper()
	state, plugins, _ := newAskTestState(t, replies...)
	session := &Session{state: state}
	host := &paneHost{answer: "y"}
	session.SetProgressLine(host.progressLine)
	session.SetInteractiveLinePromptContext(host.prompt)
	return session, host, plugins
}

// A line typed in the pane is typed, as at the REPL's prompt: it starts an
// ask, with the question taken whole. The pane sees the consent text before
// it is asked to allow the ask, and each call as the ask makes it, not only
// when the ask ends.
func TestPaneRunsAnAskLive(t *testing.T) {
	session, host, plugins := newPaneSession(t,
		// The output, hello, is not in the code the call line shows.
		askCalls(jsCall(`print("hel" + "lo")`)),
		askAnswer("done"),
	)
	output, _, err := session.ExecuteLineCaptured("ask what's 1 + 2? # sum")
	if err != nil {
		t.Fatalf("ask in the pane: %v", err)
	}
	if got := *plugins.requests[0].Request.Messages[1].Content; got != "what's 1 + 2? # sum" {
		t.Fatalf("question = %q, want it whole", got)
	}
	if len(host.seenAtPrompt) != 1 || !strings.Contains(host.seenAtPrompt[0], "ask sends your question") {
		t.Fatalf("seen at the consent prompt = %q, want the consent text", host.seenAtPrompt)
	}
	// The call is shown before it runs: it reaches the pane ahead of its
	// output, not with it.
	shownFirst := false
	for _, text := range host.progress {
		shownFirst = shownFirst || strings.Contains(text, "[ask] js:") && !strings.Contains(text, "hello")
	}
	if progress := strings.Join(host.progress, "\n"); !shownFirst || !strings.Contains(progress, "hello") {
		t.Fatalf("progress = %q, want the call before it ran, then its output", host.progress)
	}
	if strings.Contains(output, "[ask] js:") || !strings.Contains(output, "done") {
		t.Fatalf("final output = %q, want only what came after the last call", output)
	}
}

// Without a progress channel a host gets everything when the line ends.
func TestPaneWithoutProgressGetsTheWholeOutput(t *testing.T) {
	state, _, _ := newAskTestState(t, askCalls(jsCall(`print("hello")`)), askAnswer("done"))
	session := &Session{state: state}
	host := &paneHost{answer: "y"}
	session.SetInteractiveLinePromptContext(host.prompt)
	output, _, err := session.ExecuteLineCaptured("ask go")
	if err != nil {
		t.Fatalf("ask in the pane: %v", err)
	}
	for _, want := range []string{"ask sends your question", "[ask] js:", "hello", "done"} {
		if !strings.Contains(output, want) {
			t.Fatalf("output = %q, want %q", output, want)
		}
	}
}
