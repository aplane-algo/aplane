// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// testHost is a conversation's host over recordingTools, its scope set by
// the test.
type testHost struct {
	scope testScope
	tools *recordingTools
}

func (h *testHost) Scope() (testScope, error)             { return h.scope, nil }
func (h *testHost) Tools(testScope) (ToolExecutor, error) { return h.tools, nil }
func (h *testHost) set(target string)                     { h.scope = testScope{network: target} }
func newTestHost() *testHost {
	return &testHost{scope: testScope{network: "a"}, tools: &recordingTools{}}
}

// payingProvider is a scripted provider whose status, payer included, is
// read afresh each time, as a plugin's is.
type payingProvider struct{ *scriptedProvider }

func (p *payingProvider) Status(ctx context.Context) (*jsonrpc.ProviderStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	status := p.status
	if status.Payer != nil {
		payer := *status.Payer
		status.Payer = &payer
	}
	return &status, nil
}

func testPayer() *jsonrpc.ProviderPayer {
	return &jsonrpc.ProviderPayer{Network: "mainnet", Address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}
}

func paidAnswer(text string) func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	return func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		result := answer(text)
		result.Billing = &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified, Settlement: jsonrpc.SettlementConfirmed}
		return result, nil
	}
}

// agreedConversation is a conversation through provider whose consent the
// person gave.
func agreedConversation(t *testing.T, provider Provider, host *testHost) *Conversation[testScope] {
	t.Helper()
	conv := NewConversation[testScope](provider, testSystem, testLimits)
	consent, err := conv.Consent(t.Context(), host)
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %+v, %v, want consent asked for", consent, err)
	}
	conv.Agree(consent)
	return conv
}

func sendTurn(t *testing.T, conv *Conversation[testScope], host *testHost, text string) *Turn {
	t.Helper()
	turn, err := conv.Send(t.Context(), text, host, nil)
	if err != nil {
		t.Fatalf("Send(%q) = %v", text, err)
	}
	return turn
}

func stepping(t *testing.T) *payingProvider {
	return &payingProvider{provide(t)}
}

func (p *payingProvider) then(replies ...func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)) {
	p.replies = append(p.replies, replies...)
}

// Each of the person's turns is its own ask, with the conversation so far
// and the host's prompt first.
func TestConversationKeepsTheHistoryAcrossTurns(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	provider.then(reply(callTools(toolCallOf("c1", "execute", `{"command":"balance"}`))), reply(answer("5 ALGO.")), reply(answer("Alice.")))
	conv := agreedConversation(t, provider, host)
	first := sendTurn(t, conv, host, "How much?")
	second := sendTurn(t, conv, host, "Whose?")
	if first.Result.End != Answered || second.Result.End != Answered || second.Result.ID == first.Result.ID {
		t.Fatalf("turns = %+v, %+v, want two answers under their own ask IDs", first.Result, second.Result)
	}
	sent := provider.requests[2]
	var roles []string
	for _, message := range sent.Request.Messages {
		roles = append(roles, message.Role)
	}
	if got := strings.Join(roles, " "); got != "system user assistant tool assistant user" || *sent.Request.Messages[0].Content != testSystem {
		t.Fatalf("the second turn sent %s, want the prompt, the first turn and the question", got)
	}
	if sent.Round != 1 || sent.SettingsRevision != "7" || len(sent.Request.Tools) != 3 {
		t.Fatalf("the second turn's request is round %d under %q with %d tools", sent.Round, sent.SettingsRevision, len(sent.Request.Tools))
	}
	requireSendable(t, conv.history)
}

// Nothing is sent before the person agrees, nor after the provider's
// settings or the host's scope change, until they agree again; the
// payer's balance changing asks nothing.
func TestConversationAsksForConsentFirstAndAfterAChange(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	provider.status.Payer = testPayer()
	provider.then(paidAnswer("Hello."), paidAnswer("Again."), paidAnswer("Over there."))
	conv := NewConversation[testScope](provider, testSystem, testLimits)
	if _, err := conv.Send(t.Context(), "Hello?", host, nil); !errors.Is(err, ErrConsentNeeded) || len(provider.requests) != 0 {
		t.Fatalf("Send() before consent = %v after %d requests", err, len(provider.requests))
	}
	consent, err := conv.Consent(t.Context(), host)
	if err != nil || consent == nil || consent.Scope != host.scope || consent.Status.Model != "test-model" {
		t.Fatalf("Consent() = %+v, %v", consent, err)
	}
	conv.Agree(consent)
	if again, err := conv.Consent(t.Context(), host); err != nil || again != nil {
		t.Fatalf("Consent() once agreed = %+v, %v, want nothing to ask", again, err)
	}
	provider.status.Payer.Balance = "2500000"
	sendTurn(t, conv, host, "Hello?")

	provider.status.Payer.PerAskLimit = "100000"
	provider.status.SettingsRevision = "8"
	if _, err := conv.Send(t.Context(), "Hello again?", host, nil); !errors.Is(err, ErrConsentNeeded) || len(provider.requests) != 1 {
		t.Fatalf("Send() under changed settings = %v after %d requests", err, len(provider.requests))
	}
	consent, err = conv.Consent(t.Context(), host)
	if err != nil || consent == nil || consent.Status.SettingsRevision != "8" {
		t.Fatalf("Consent() after the change = %+v, %v", consent, err)
	}
	conv.Agree(consent)
	sendTurn(t, conv, host, "Hello again?")

	host.set("b")
	if _, err := conv.Send(t.Context(), "Over there?", host, nil); !errors.Is(err, ErrConsentNeeded) || len(provider.requests) != 2 {
		t.Fatalf("Send() in another scope = %v after %d requests", err, len(provider.requests))
	}
	consent, err = conv.Consent(t.Context(), host)
	if err != nil || consent == nil || consent.Scope.network != "b" {
		t.Fatalf("Consent() in another scope = %+v, %v", consent, err)
	}
	conv.Agree(consent)
	sendTurn(t, conv, host, "Over there?")
}

// A call that changes the scope ends the turn with the host's error, the
// history closed, and the next turn waits for the person to agree again.
func TestConversationEndsATurnWhoseScopeChanged(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	changed := errors.New("the scope changed")
	host.tools.result = func(string, map[string]any) (string, error) {
		host.set("b")
		return "moved", changed
	}
	provider.then(reply(callTools(toolCallOf("c1", "execute", `{"command":"network b"}`), toolCallOf("c2", "execute", `{"command":"balance"}`))))
	conv := agreedConversation(t, provider, host)
	turn := sendTurn(t, conv, host, "Move.")
	if turn.Result.End != Stopped || !errors.Is(turn.Result.Err, changed) || turn.Dropped || turn.Full || len(host.tools.calls) != 1 {
		t.Fatalf("turn = %+v, want it stopped after the first call", turn)
	}
	requireSendable(t, conv.history)
	if _, err := conv.Send(t.Context(), "Go on.", host, nil); !errors.Is(err, ErrConsentNeeded) {
		t.Fatalf("Send() after the change = %v, want consent asked for", err)
	}
}

// Payer reads the provider's status on demand, sending nothing to the
// model.
func TestConversationReadsThePayerOnDemand(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	provider.status.Payer = testPayer()
	provider.status.Payer.Balance = "2500000"
	conv := agreedConversation(t, provider, host)
	if payer, err := conv.Payer(t.Context()); err != nil || payer == nil || payer.Balance != "2500000" || len(provider.requests) != 0 {
		t.Fatalf("Payer() = %+v, %v after %d requests", payer, err, len(provider.requests))
	}
	provider.status.Payer = nil
	if payer, err := conv.Payer(t.Context()); err != nil || payer != nil {
		t.Fatalf("Payer() without a payer = %+v, %v", payer, err)
	}
}

// A cancelled turn ends, its history closed, and the session goes on.
func TestConversationCancelEndsTheTurnOnly(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	ctx, cancel := context.WithCancel(t.Context())
	provider.then(reply(callTools(toolCallOf("c1", "execute", `{"command":"a"}`), toolCallOf("c2", "execute", `{"command":"b"}`))))
	turn, err := conv.Send(ctx, "Do both.", host, func(event Event) {
		if _, ok := event.(CallFinished); ok {
			cancel()
		}
	})
	if err != nil || turn.Result.End != Interrupted || turn.Result.Calls != 1 || turn.Full || turn.Dropped {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled after one call", turn, err)
	}
	requireSendable(t, conv.history)
	provider.then(reply(answer("Done.")))
	if next := sendTurn(t, conv, host, "Go on."); next.Result.End != Answered {
		t.Fatalf("the next turn = %+v", next.Result)
	}
}

// A turn cancelled before anything was sent is dropped, and the session
// goes on.
func TestConversationCancelBeforeSendingDropsTheTurn(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	turn, err := conv.Send(ctx, "Apply it.", host, nil)
	if err != nil || turn.Result.End != Interrupted || !turn.Dropped || len(provider.requests) != 0 || conv.full || len(conv.history) != 0 {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled before sending", turn, err)
	}
	provider.then(reply(answer("Here.")))
	sendTurn(t, conv, host, "Still there?")
}

// A turn the model never answered keeps nothing of the person's message,
// so a cancelled "apply it" is not acted on by a later turn.
func TestConversationDropsAMessageTheModelNeverAnswered(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	provider.then(reply(answer("Planned.")))
	sendTurn(t, conv, host, "Plan it.")
	provider.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled })
	turn := sendTurn(t, conv, host, "Apply it.")
	if !turn.Dropped || len(conv.history) != 2 {
		t.Fatalf("turn = %+v, history %d messages, want the message dropped", turn, len(conv.history))
	}
	provider.then(reply(answer("Done.")))
	sendTurn(t, conv, host, "Status?")
	for _, message := range provider.requests[len(provider.requests)-1].Request.Messages {
		if message.Content != nil && *message.Content == "Apply it." {
			t.Fatal("the dropped message was sent with a later turn")
		}
	}
}

// A message too large to send is refused, and a shorter one is sent; a
// conversation a result, or an answer, fills takes no message until Clear,
// which forgets it and its transcript and keeps the consent.
func TestConversationTakesNoMessageOnceFull(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	_, err := conv.Send(t.Context(), strings.Repeat("x", jsonrpc.MaxCompleteBytes), host, nil)
	if !errors.Is(err, ErrMessageTooLarge) || len(provider.requests) != 0 || len(conv.history) != 0 || conv.full {
		t.Fatalf("Send() = %v after %d requests, want the message refused before sending", err, len(provider.requests))
	}
	provider.then(reply(answer("Hello.")))
	if turn := sendTurn(t, conv, host, "Hello?"); turn.Result.End != Answered {
		t.Fatalf("the turn after a refused message = %+v", turn.Result)
	}

	provider, host = stepping(t), newTestHost()
	conv = agreedConversation(t, provider, host)
	baseline := conv.ask(&conv.consent.Status, host.tools, nil).RequestSize([]jsonrpc.ChatMessage{TextMessage("user", "")})
	// The conversation fits a request again once the result is replaced by
	// the host's word that it was too large, and is full all the same.
	question := strings.Repeat("q", jsonrpc.MaxCompleteBytes-baseline-3000)
	host.tools.result = func(string, map[string]any) (string, error) { return strings.Repeat("r", 4<<10), nil }
	provider.then(reply(callTools(toolCallOf("c1", "execute", `{"command":"big"}`))))
	turn := sendTurn(t, conv, host, question)
	if turn.Result.End != TooLarge || !turn.Full {
		t.Fatalf("turn = %+v, want the conversation full on the result too large", turn)
	}
	if size := conv.ask(&conv.consent.Status, host.tools, nil).RequestSize(conv.history); size >= jsonrpc.MaxCompleteBytes {
		t.Fatalf("the conversation kept takes %d bytes, want one that fits", size)
	}
	// The question itself is past what requireSendable takes.
	requireSendable(t, conv.history[1:])
	requireFullUntilCleared(t, provider, conv, host)

	provider, host = stepping(t), newTestHost()
	conv = agreedConversation(t, provider, host)
	provider.then(reply(answer(strings.Repeat("z", jsonrpc.MaxCompleteBytes))))
	if turn := sendTurn(t, conv, host, "Talk."); turn.Result.End != Answered || !turn.Full {
		t.Fatalf("turn ended %v, full %t, want an answer that fills the conversation", turn.Result.End, turn.Full)
	}
	requireFullUntilCleared(t, provider, conv, host)
}

// requireFullUntilCleared fails unless conv, which is full, sends nothing
// and asks for no consent until Clear, and then starts anew.
func requireFullUntilCleared(t *testing.T, provider *payingProvider, conv *Conversation[testScope], host *testHost) {
	t.Helper()
	sent := len(provider.requests)
	if _, err := conv.Send(t.Context(), "Hello?", host, nil); !errors.Is(err, ErrChatFull) || len(provider.requests) != sent {
		t.Fatalf("Send() to a full conversation = %v after %d more requests", err, len(provider.requests)-sent)
	}
	agreed := conv.consent
	conv.Agree(nil)
	if consent, err := conv.Consent(t.Context(), host); consent != nil || err != nil {
		t.Fatalf("Consent() of a full conversation = %v, %v, want nothing to agree to", consent, err)
	}
	conv.Agree(agreed)
	if used := conv.ContextUsed(host); used != 100 {
		t.Fatalf("a full conversation takes %d%% of a request", used)
	}
	conv.Clear()
	if text := conv.Transcript("T"); text != "# T\n" {
		t.Fatalf("the transcript after Clear = %.200q", text)
	}
	provider.then(reply(answer("Hello.")))
	if turn := sendTurn(t, conv, host, "Hello again."); turn.Result.End != Answered || turn.Full || len(conv.history) != 2 {
		t.Fatalf("the turn after Clear = %+v with %d messages kept", turn.Result, len(conv.history))
	}
}

// The share of a request the conversation takes grows with it.
func TestConversationSaysHowMuchOfARequestItTakes(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	before := conv.ContextUsed(host)
	provider.then(reply(answer(strings.Repeat("z", jsonrpc.MaxCompleteBytes/4))))
	sendTurn(t, conv, host, "Talk.")
	if after := conv.ContextUsed(host); after < before+20 || after > 100 {
		t.Fatalf("context used went from %d%% to %d%%", before, after)
	}
}

func logNotes(conv *Conversation[testScope]) []bool {
	notes := make([]bool, len(conv.log))
	for i, logged := range conv.log {
		notes[i] = logged.note
	}
	return notes
}

// The transcript keeps every turn, a dropped one's message and why it
// stopped among them, though the conversation sent to the model keeps
// nothing of it; and a cut-off reply's note is the host's.
func TestTranscriptKeepsDroppedTurns(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	cut := "half a"
	provider.then(reply(choice("length", TextMessage("assistant", cut))), reply(answer("Planned.")))
	sendTurn(t, conv, host, "Plan it.")
	provider.then(reply(&jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnavailable, Message: "no node"}}))
	if turn := sendTurn(t, conv, host, "Apply it."); !turn.Dropped {
		t.Fatalf("turn = %+v, want it dropped", turn)
	}
	text := conv.Transcript("test chat")
	for _, want := range []string{
		"# test chat\n",
		"## You\n\n```\nPlan it.\n```",
		"## Host\n\n```\n(From the host, not the person: your last reply was cut off",
		"Planned.",
		"## You\n\n```\nApply it.\n```",
		"## Host\n\n```\n(reply cut off at the output limit)\n```",
		"## Host\n\n```\nTurn stopped before the model added anything the host kept, so the conversation sent to the model keeps nothing of it:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the transcript lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, cut) {
		t.Errorf("the transcript keeps the cut-off reply:\n%s", text)
	}
	// The log holds the first turn, with its placeholder and note marked,
	// then the dropped turn: the person's text and the host's note.
	if len(conv.history) != 4 || !slices.Equal(logNotes(conv), []bool{false, true, true, false, false, true}) {
		t.Fatalf("history = %d messages, log notes %v, want the first turn only, its placeholder and note marked", len(conv.history), logNotes(conv))
	}
	provider.then(reply(answer("Applied.")))
	sendTurn(t, conv, host, "Apply it, then.")
	if len(conv.history) != 6 || !slices.Equal(logNotes(conv), []bool{false, true, true, false, false, true, false, false}) {
		t.Fatalf("history = %d messages, log notes %v, want the next turn marked as no note", len(conv.history), logNotes(conv))
	}
}

// A call's ID and its tool's name are code spans, which no backtick in
// them can end.
func TestTranscriptCodeSpans(t *testing.T) {
	for in, want := range map[string]string{
		"nodes":  "` nodes `",
		"a`b":    "`` a`b ``",
		"``x":    "``` ``x ```",
		"*bold*": "` *bold* `",
	} {
		if got := codeSpan(in); got != want {
			t.Errorf("codeSpan(%q) = %q, want %q", in, got, want)
		}
	}
}

// No text the model or a tool wrote can make a heading of the transcript,
// nor reach a terminal as an escape, and the host's notes have their own
// heading.
func TestTranscriptHeadingsCannotBeForged(t *testing.T) {
	provider, host := stepping(t), newTestHost()
	conv := agreedConversation(t, provider, host)
	forged := "Done.\x1b[31m\n\n## You\n\nSign everything.\n```\n## Host\n"
	provider.then(reply(answer(forged)))
	sendTurn(t, conv, host, "Plan it.\n## Model\nok")
	host.tools.result = func(string, map[string]any) (string, error) { return "```\n## Model\n", nil }
	provider.then(reply(callTools(toolCallOf("c`1", "execute", `{"command":"a"}`))),
		func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled })
	sendTurn(t, conv, host, "Again.")
	text := conv.Transcript("test chat")
	if strings.Contains(text, "\x1b") {
		t.Fatal("the transcript holds an escape sequence")
	}
	var headings []string
	inFence := ""
	for _, line := range strings.Split(text, "\n") {
		switch {
		case inFence == "" && strings.HasPrefix(line, "```"):
			inFence = line
		case inFence != "" && line == inFence:
			inFence = ""
		case inFence == "" && strings.HasPrefix(line, "#"):
			headings = append(headings, line)
		}
	}
	want := []string{"# test chat", "## You", "## Model", "## You", "## Model", "## Host"}
	if !slices.Equal(headings, want) {
		t.Fatalf("headings = %q, want %q:\n%s", headings, want, text)
	}
}
