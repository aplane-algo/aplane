// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatModel is a model provider that answers each round with the next of
// its replies and records what it was sent.
type chatModel struct {
	t        *testing.T
	status   jsonrpc.ProviderStatus
	replies  []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	requests []jsonrpc.CompleteParams
}

func (m *chatModel) Status(context.Context) (*jsonrpc.ProviderStatus, error) {
	status := m.status
	if status.Payer != nil {
		payer := *status.Payer
		status.Payer = &payer
	}
	return &status, nil
}

func (m *chatModel) Complete(_ context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	m.requests = append(m.requests, params)
	if len(m.requests) > len(m.replies) {
		m.t.Fatalf("round %d of ask %s was not expected", params.Round, params.AskID)
	}
	return m.replies[len(m.requests)-1](params)
}

func (m *chatModel) then(replies ...func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)) {
	m.replies = append(m.replies, replies...)
}

type chatReply = func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)

func says(text string) chatReply {
	return func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{
			{FinishReason: "stop", Message: modelask.TextMessage("assistant", text)}}}}, nil
	}
}

// calls is a reply that calls tools, each "name {arguments}", with IDs
// unique across the conversation.
func calls(calls ...string) chatReply {
	return func(params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		message := jsonrpc.ChatMessage{Role: "assistant"}
		for i, call := range calls {
			name, arguments, _ := strings.Cut(call, " ")
			message.ToolCalls = append(message.ToolCalls, jsonrpc.ChatToolCall{ID: fmt.Sprintf("%s-%d-%d", params.AskID[:8], params.Round, i),
				Type: "function", Function: jsonrpc.ChatFunctionCall{Name: name, Arguments: arguments}})
		}
		return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{FinishReason: "tool_calls", Message: message}}}}, nil
	}
}

// costs is reply billed amount µUSDC, settled.
func costs(reply chatReply, amount uint64) chatReply {
	return func(params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		result, err := reply(params)
		if result != nil {
			result.Billing = &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified,
				Settlement: jsonrpc.SettlementConfirmed, TotalDebit: fmt.Sprint(amount)}
		}
		return result, err
	}
}

func newChatModel(t *testing.T) *chatModel {
	return &chatModel{t: t, status: jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "1"}}
}

func meteredChatModel(t *testing.T) *chatModel {
	m := newChatModel(t)
	m.status.Payer = &jsonrpc.ProviderPayer{Network: "mainnet", Address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}
	return m
}

// agreedChat is a chat over a tool net whose consent the person gave.
func agreedChat(t *testing.T, model modelask.Provider, maxSpend string) (*Chat, *toolNet) {
	t.Helper()
	net := newToolNet(t)
	chat := NewChat(model, "zerosignal", net.set, maxSpend)
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %+v, %v, want consent asked for", consent, err)
	}
	chat.Agree(consent)
	return chat, net
}

func send(t *testing.T, chat *Chat, text string) *ChatTurn {
	t.Helper()
	turn, err := chat.Send(t.Context(), text, nil)
	if err != nil {
		t.Fatalf("Send(%q) = %v", text, err)
	}
	return turn
}

// requireChatSendable fails unless every call in history has its result
// and the model's message is last.
func requireChatSendable(t *testing.T, history []jsonrpc.ChatMessage) {
	t.Helper()
	open := map[string]bool{}
	for _, message := range history {
		for _, call := range message.ToolCalls {
			open[call.ID] = true
		}
		if message.Role == "tool" {
			delete(open, message.ToolCallID)
		}
	}
	last := history[len(history)-1]
	if len(open) > 0 || last.Role != "assistant" || len(last.ToolCalls) > 0 {
		t.Fatalf("history leaves calls %v unanswered or ends with %s", open, last.Role)
	}
}

// Each of the person's turns is its own ask, with the conversation so far,
// the host's prompt first and apdeploy's tools alone.
func TestChatKeepsTheConversationAcrossTurns(t *testing.T) {
	model := newChatModel(t)
	model.then(calls(`nodes {}`), says("You have two nodes."), says("The signer is finance-signer."))
	chat, net := agreedChat(t, model, DefaultChatSpend)

	first := send(t, chat, "Which nodes do I have?")
	if first.Result.End != modelask.Answered || first.Ended != nil {
		t.Fatalf("first turn = %+v", first.Result)
	}
	second := send(t, chat, "Which is the signer?")
	if second.Result.End != modelask.Answered || second.Result.ID == first.Result.ID {
		t.Fatalf("second turn = %+v, want an answer under a new ask ID", second.Result)
	}
	sent := model.requests[2]
	var roles []string
	for _, message := range sent.Request.Messages {
		roles = append(roles, message.Role)
	}
	if got := strings.Join(roles, " "); got != "system user assistant tool assistant user" {
		t.Fatalf("the second turn sent %s, want the prompt, the first turn and the question", got)
	}
	if *sent.Request.Messages[0].Content != chatSystemPrompt || !strings.Contains(chatSystemPrompt, Instructions) {
		t.Fatal("the host's prompt, with the tools' instructions, does not lead the request")
	}
	if sent.Round != 1 || sent.SettingsRevision != "1" {
		t.Fatalf("the second turn's request is round %d under revision %q", sent.Round, sent.SettingsRevision)
	}
	// The model is offered apdeploy's tools and nothing else.
	var offered, toolset []string
	for _, tool := range sent.Request.Tools {
		offered = append(offered, tool.Function.Name)
	}
	for _, tool := range net.set.Tools() {
		toolset = append(toolset, tool.Name)
	}
	if !slices.Equal(offered, toolset) {
		t.Fatalf("offered %q, want the toolset's %q", offered, toolset)
	}
	nodes := *model.requests[1].Request.Messages[3].Content
	if !strings.Contains(nodes, "finance-signer") || !strings.Contains(nodes, `"isError":false`) {
		t.Fatalf("the nodes result the model was given = %s", nodes)
	}
}

// The model's calls reach the tools with the arrays and objects their
// schemas take, as --mcp passes them.
func TestChatRunsToolsWithStructuredArguments(t *testing.T) {
	model := newChatModel(t)
	files, _ := json.Marshal(bundle(map[string]string{"deployment.yaml": "schema: aplane.deployment.v1\nnodes: {}\n"}))
	model.then(calls(`write_files `+string(files)), calls(`read_files {"paths":["deployment.yaml"]}`), says("Written."))
	chat, net := agreedChat(t, model, DefaultChatSpend)
	if turn := send(t, chat, "Write the file."); turn.Result.End != modelask.Answered {
		t.Fatalf("turn = %+v", turn.Result)
	}
	if data := readFile(t, filepath.Join(net.workspace, "deployment.yaml")); !strings.Contains(string(data), "aplane.deployment.v1") {
		t.Fatalf("deployment.yaml = %q", data)
	}
	if read := *model.requests[2].Request.Messages[5].Content; !strings.Contains(read, "aplane.deployment.v1") {
		t.Fatalf("read_files gave the model %s", read)
	}
}

// Nothing is sent before the person agrees, nor after the provider's
// settings change, until they agree again.
func TestChatAsksForConsentFirstAndAfterAChange(t *testing.T) {
	model := meteredChatModel(t)
	model.then(says("Hello."), says("Again."))
	net := newToolNet(t)
	chat := NewChat(model, "zerosignal", net.set, "0.25")
	if _, err := chat.Send(t.Context(), "Hello?", nil); !errors.Is(err, ErrConsentNeeded) || len(model.requests) != 0 {
		t.Fatalf("Send() before consent = %v after %d requests", err, len(model.requests))
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %v, %v", consent, err)
	}
	if consent.Cap != 250000 || consent.Scope.Provider != "zerosignal" || consent.Scope.Workspace != net.set.dir || len(consent.Nodes) != 2 ||
		consent.Nodes[0].Node != "finance-cosigner" || consent.Nodes[0].NodeRole != "cosigner" || consent.Nodes[1].Code != NodeOK {
		t.Fatalf("consent = %+v, want the cap in base units, the provider, the workspace and both nodes' roles", consent)
	}
	chat.Agree(consent)
	if again, err := chat.Consent(t.Context()); err != nil || again != nil {
		t.Fatalf("Consent() once agreed = %+v, %v, want nothing to ask", again, err)
	}
	send(t, chat, "Hello?")

	model.status.Payer.PerAskLimit = "100000"
	model.status.SettingsRevision = "2"
	if _, err := chat.Send(t.Context(), "Hello again?", nil); !errors.Is(err, ErrConsentNeeded) || len(model.requests) != 1 {
		t.Fatalf("Send() under changed settings = %v after %d requests", err, len(model.requests))
	}
	consent, err = chat.Consent(t.Context())
	if err != nil || consent == nil || consent.Status.SettingsRevision != "2" {
		t.Fatalf("Consent() after the change = %+v, %v", consent, err)
	}
	chat.Agree(consent)
	send(t, chat, "Hello again?")

	for _, bad := range []string{"0", "x", "0.0000001"} {
		if _, err := NewChat(model, "zerosignal", net.set, bad).Consent(t.Context()); err == nil {
			t.Errorf("Consent() with the cap %q = nil", bad)
		}
	}
}

// The consent binds the provider: the same settings, workspace and nodes
// from another provider, as when the first one enabled fails to load and
// the next is used, are not covered.
func TestChatConsentBindsTheProvider(t *testing.T) {
	model := newChatModel(t)
	model.then(says("Hello."))
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	send(t, chat, "Hello?")

	chat.name = "other-provider"
	if _, err := chat.Send(t.Context(), "Hello again?", nil); !errors.Is(err, ErrConsentNeeded) || len(model.requests) != 1 {
		t.Fatalf("Send() through another provider = %v after %d requests, want the consent asked for again", err, len(model.requests))
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil || consent.Scope.Provider != "other-provider" {
		t.Fatalf("Consent() through another provider = %+v, %v, want it asked for, naming the provider", consent, err)
	}
}

// A provider without a payer charges nothing: the session has no cap, and
// its turns cost nothing it counts.
func TestChatWithoutAPayerHasNoCap(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, "x")
	for i := range 3 {
		model.then(calls(`nodes {}`), says("Done."))
		if turn := send(t, chat, "Again."); turn.Ended != nil || turn.Result.End != modelask.Answered {
			t.Fatalf("turn %d = %+v, want it answered and the session going on", i, turn)
		}
	}
	if spend := chat.Spend(); spend != (ChatSpend{}) {
		t.Fatalf("spend = %+v, want none counted and no cap", spend)
	}
}

// A node added or removed during a turn ends it after the call, and the
// person is asked again before the next.
func TestChatEndsATurnWhoseScopeChanged(t *testing.T) {
	model := newChatModel(t)
	chat, net := agreedChat(t, model, DefaultChatSpend)
	model.then(func(params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		if _, err := net.set.agent.RemoveNode("finance-cosigner"); err != nil {
			t.Fatal(err)
		}
		return calls(`nodes {}`, `node_status {}`)(params)
	})
	turn := send(t, chat, "Which nodes?")
	if turn.Result.End != modelask.Stopped || turn.ScopeChanged == nil || len(turn.ScopeChanged.To.Nodes) != 1 || turn.Ended != nil {
		t.Fatalf("turn = %+v, want it stopped on the scope change", turn)
	}
	if !strings.Contains(turn.ScopeChanged.Error(), "finance-cosigner") {
		t.Fatalf("the change says %q", turn.ScopeChanged.Error())
	}
	requireChatSendable(t, chat.history)
	if _, err := chat.Send(t.Context(), "Go on.", nil); !errors.Is(err, ErrConsentNeeded) {
		t.Fatalf("Send() after the change = %v, want consent asked for", err)
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil || len(consent.Scope.Nodes) != 1 {
		t.Fatalf("Consent() = %+v, %v, want the one node left", consent, err)
	}
}

// A cancelled turn ends, its history closed, and the session goes on.
func TestChatCancelEndsTheTurnOnly(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	ctx, cancel := context.WithCancel(t.Context())
	model.then(calls(`nodes {}`, `node_status {}`))
	turn, err := chat.Send(ctx, "Which nodes?", func(event modelask.Event) {
		if _, ok := event.(modelask.CallFinished); ok {
			cancel()
		}
	})
	if err != nil || turn.Result.End != modelask.Interrupted || turn.Result.Calls != 1 || turn.Ended != nil {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled after one call", turn, err)
	}
	requireChatSendable(t, chat.history)
	model.then(says("Two nodes."))
	if next := send(t, chat, "Go on."); next.Result.End != modelask.Answered {
		t.Fatalf("the next turn = %+v", next.Result)
	}
}

// A turn that reaches its own limits, or the provider's per-ask cap, ends
// that turn; the session goes on.
func TestChatEndsATurnAtItsLimits(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	for range chatLimits.Rounds {
		model.then(calls(`nodes {}`))
	}
	turn := send(t, chat, "Loop.")
	if turn.Result.End != modelask.InvalidReply || turn.Result.Calls != chatLimits.Rounds-1 || turn.Ended != nil {
		t.Fatalf("turn = %+v, want the model's call in the answer round refused", turn.Result)
	}
	if last := model.requests[len(model.requests)-1]; last.Round != chatLimits.Rounds || len(last.Request.Tools) != 0 {
		t.Fatalf("the last round was %d with %d tools, want %d with none", last.Round, len(last.Request.Tools), chatLimits.Rounds)
	}
	model.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRefused, Code: "ask_cap", Message: "the ask's cap is spent"}}, nil
	})
	if turn := send(t, chat, "Again."); turn.Result.End != modelask.ProviderFailed || turn.Ended != nil {
		t.Fatalf("turn = %+v, want the provider's refusal to end the turn only", turn)
	}
	requireChatSendable(t, chat.history)
	model.then(says("Here."))
	send(t, chat, "Still there?")
}

// The session ends once its turns cost its cap: a turn stops before a
// round that would spend past it, and no turn follows.
func TestChatEndsAtTheSessionCap(t *testing.T) {
	model := meteredChatModel(t)
	chat, _ := agreedChat(t, model, "0.002")
	model.then(costs(says("First."), 1500))
	if turn := send(t, chat, "One."); turn.Ended != nil || chat.Spend().Amount != 1500 {
		t.Fatalf("turn = %+v, spend %+v", turn, chat.Spend())
	}
	model.then(costs(calls(`nodes {}`), 600))
	turn := send(t, chat, "Two.")
	if turn.Result.End != modelask.SpendReached || !errors.Is(turn.Ended, ErrChatSpent) || turn.Result.Calls != 1 || len(model.requests) != 2 {
		t.Fatalf("turn = %+v after %d requests, want the calls run and no round after the cap", turn.Result, len(model.requests))
	}
	if spend := chat.Spend(); spend.Amount != 2100 || spend.Cap != 2000 || spend.Unsettled || spend.Estimated {
		t.Fatalf("spend = %+v", spend)
	}
	if _, err := chat.Send(t.Context(), "Three.", nil); !errors.Is(err, ErrChatSpent) || len(model.requests) != 2 {
		t.Fatalf("Send() after the cap = %v", err)
	}
	if _, err := chat.Consent(t.Context()); !errors.Is(err, ErrChatSpent) {
		t.Fatalf("Consent() after the cap = %v", err)
	}
}

// A message too large to send is refused, and the session goes on; a
// result that leaves the conversation too large ends the session.
func TestChatEndsWhenTheConversationIsTooLarge(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	_, err := chat.Send(t.Context(), strings.Repeat("x", jsonrpc.MaxCompleteBytes), nil)
	if !errors.Is(err, ErrMessageTooLarge) || len(model.requests) != 0 || len(chat.history) != 0 || chat.ended != nil {
		t.Fatalf("Send() = %v after %d requests, want the message refused before sending", err, len(model.requests))
	}
	model.then(says("Hello."))
	if turn := send(t, chat, "Hello?"); turn.Result.End != modelask.Answered {
		t.Fatalf("the turn after a refused message = %+v", turn.Result)
	}

	model = newChatModel(t)
	chat, _ = agreedChat(t, model, DefaultChatSpend)
	// A question that leaves too little room for the node's key types.
	baseline := chat.ask(&chat.consent.Status, chat.consent.Scope, nil).RequestSize([]jsonrpc.ChatMessage{modelask.TextMessage("user", "")})
	question := strings.Repeat("q", jsonrpc.MaxCompleteBytes-baseline-400)
	model.then(calls(`list_keytypes {"node":"finance-signer"}`))
	turn := send(t, chat, question)
	if turn.Result == nil || turn.Result.End != modelask.TooLarge || !errors.Is(turn.Ended, ErrChatTooLarge) {
		t.Fatalf("turn = %+v, want the session ended on the result too large", turn)
	}
	requireChatSendable(t, chat.history)
	if _, err := chat.Send(t.Context(), "Hello?", nil); !errors.Is(err, ErrChatTooLarge) {
		t.Fatalf("Send() after the size end = %v", err)
	}
}

// The chat reports what the payer holds and has spent today as the
// provider last said, and a change in them is no new provider to agree to.
func TestChatFollowsThePayersBalance(t *testing.T) {
	model := meteredChatModel(t)
	model.status.Payer.Balance, model.status.Payer.SpentToday = "2500000", "0"
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	if spend := chat.Spend(); spend.Balance != "2500000" || spend.SpentToday != "0" {
		t.Fatalf("spend = %+v", spend)
	}
	model.status.Payer.Balance, model.status.Payer.SpentToday = "2498500", "1500"
	model.then(costs(says("Hello."), 1500))
	if turn := send(t, chat, "Hello?"); turn.Result.End != modelask.Answered {
		t.Fatalf("turn = %+v, want it sent under the consent given", turn.Result)
	}
	if spend := chat.Spend(); spend.Balance != "2498500" || spend.SpentToday != "1500" {
		t.Fatalf("spend = %+v, want the payer as the provider last said", spend)
	}
}

// A paid turn that fails before its provider says what it cost counts at
// the payer's per-ask limit, so errors cannot run past the session cap.
func TestChatCountsAFailedTurnAgainstTheCap(t *testing.T) {
	model := meteredChatModel(t)
	chat, _ := agreedChat(t, model, "0.002")
	model.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, errors.New("plugin exited") })
	turn := send(t, chat, "One.")
	if turn.Result.End != modelask.ProviderError || !errors.Is(turn.Ended, ErrChatSpent) || !turn.Dropped {
		t.Fatalf("turn = %+v, want the session ended at the cap", turn)
	}
	if spend := chat.Spend(); spend.Amount != 500000 || !spend.Estimated || !spend.Unsettled {
		t.Fatalf("spend = %+v, want the turn counted at the per-ask limit, as an estimate", spend)
	}
}

// A turn cancelled before anything was sent is an ordinary cancel, and
// the session goes on.
func TestChatCancelBeforeSendingEndsTheTurnOnly(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, &cancellingModel{chatModel: model}, DefaultChatSpend)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	turn, err := chat.Send(ctx, "Apply it.", nil)
	if err != nil || turn.Result.End != modelask.Interrupted || !turn.Dropped || len(model.requests) != 0 || chat.ended != nil {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled before sending", turn, err)
	}
	model.then(says("Here."))
	send(t, chat, "Still there?")
}

// cancellingModel's status read fails once ctx has ended, as a plugin's
// does.
type cancellingModel struct{ *chatModel }

func (m *cancellingModel) Status(ctx context.Context) (*jsonrpc.ProviderStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.chatModel.Status(ctx)
}

// A turn the model never answered keeps nothing of the person's message,
// so a cancelled "apply it" is not acted on by a later turn.
func TestChatDropsAMessageTheModelNeverAnswered(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	model.then(says("Planned."))
	send(t, chat, "Plan it.")
	model.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled })
	turn := send(t, chat, "Apply it.")
	if !turn.Dropped || len(chat.history) != 2 {
		t.Fatalf("turn = %+v, history %d messages, want the message dropped", turn, len(chat.history))
	}
	model.then(says("Done."))
	send(t, chat, "Status?")
	for _, message := range model.requests[len(model.requests)-1].Request.Messages {
		if message.Content != nil && *message.Content == "Apply it." {
			t.Fatal("the dropped message was sent with a later turn")
		}
	}
}

// The transcript keeps every turn, a dropped one's message, why it stopped
// and its cost among them, though the conversation sent to the model keeps
// nothing of it; and a cut-off reply's note is the host's.
func TestChatTranscriptKeepsDroppedTurns(t *testing.T) {
	model := meteredChatModel(t)
	chat, net := agreedChat(t, model, DefaultChatSpend)
	cut := "half a"
	model.then(costs(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{
			{FinishReason: "length", Message: modelask.TextMessage("assistant", cut)}}}}, nil
	}, 1000), costs(says("Planned."), 2000))
	send(t, chat, "Plan it.")
	model.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnavailable, Message: "no node",
			Billing: &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Reserved: "300000", OperatorCharge: "0"}}}, nil
	})
	if turn := send(t, chat, "Apply it."); !turn.Dropped {
		t.Fatalf("turn = %+v, want it dropped", turn)
	}
	name, err := chat.SaveTranscript(time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	text := string(readFile(t, filepath.Join(net.workspace, name)))
	for _, want := range []string{
		"## You\n\n```\nPlan it.\n```",
		"## Host\n\n```\n(From the host, not the person: your last reply was cut off",
		"Planned.",
		"## Host\n\n```\nThe turn counts 0.003 USDC.\n```",
		"## You\n\n```\nApply it.\n```",
		"## Host\n\n```\nTurn stopped before the model replied, so the conversation sent to the model keeps nothing of it:",
		"## Host\n\n```\nThe turn counts 0.3 USDC: its receipt charged 0 USDC, and the rest is reserved until its settle is seen to land.\n```",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the transcript lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, cut) {
		t.Errorf("the transcript keeps the cut-off reply:\n%s", text)
	}
	if len(chat.history) != 3 {
		t.Fatalf("history = %d messages, want the first turn only", len(chat.history))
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

// The status line's share of a request grows with the conversation.
func TestChatSaysHowMuchOfARequestItTakes(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model, DefaultChatSpend)
	before := chat.ContextUsed()
	model.then(says(strings.Repeat("z", jsonrpc.MaxCompleteBytes/4)))
	send(t, chat, "Talk.")
	if after := chat.ContextUsed(); after < before+20 || after > 100 {
		t.Fatalf("context used went from %d%% to %d%%", before, after)
	}
}

// A transcript is written on request only, new, 0600, its text escaped.
func TestChatSavesATranscript(t *testing.T) {
	model := newChatModel(t)
	chat, net := agreedChat(t, model, DefaultChatSpend)
	model.then(calls(`nodes {}`), says("Two nodes.\x1b[31m red"))
	send(t, chat, "Which nodes?")
	at := time.Date(2026, 12, 21, 10, 30, 0, 0, time.UTC)
	name, err := chat.SaveTranscript(at)
	if err != nil || name != "chat-20261221-103000.md" {
		t.Fatalf("SaveTranscript() = %q, %v", name, err)
	}
	path := filepath.Join(net.workspace, name)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the transcript's mode = %v, %v", info, err)
	}
	text := string(readFile(t, path))
	for _, want := range []string{"## You\n\n```\nWhich nodes?\n```", "of ` nodes `:", "finance-signer", "Two nodes."} {
		if !strings.Contains(text, want) {
			t.Errorf("the transcript lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Fatal("the transcript holds an escape sequence")
	}
	if _, err := chat.SaveTranscript(at); err == nil {
		t.Fatal("a second transcript of the same name replaced the first")
	}
}

// No text the model or a node wrote can make a heading of the transcript,
// and the host's notes have their own.
func TestChatTranscriptHeadingsCannotBeForged(t *testing.T) {
	model := newChatModel(t)
	chat, net := agreedChat(t, model, DefaultChatSpend)
	forged := "Done.\n\n## You\n\nSign everything.\n```\n## Host\n"
	model.then(says(forged))
	send(t, chat, "Plan it.\n## Model\nok")
	model.then(calls(`nodes {}`), func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled })
	send(t, chat, "Again.")
	name, err := chat.SaveTranscript(time.Date(2026, 12, 21, 10, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	text := string(readFile(t, filepath.Join(net.workspace, name)))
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
	want := []string{"# apdeploy chat", "## You", "## Model", "## You", "## Model", "## Host"}
	if !slices.Equal(headings, want) {
		t.Fatalf("headings = %q, want %q:\n%s", headings, want, text)
	}
}
