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

	"github.com/aplane-algo/aplane/internal/config"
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

// paid is reply as a metered provider gives it: billed, its receipt
// verified and its settle seen to land.
func paid(reply chatReply) chatReply {
	return func(params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		result, err := reply(params)
		if result != nil {
			result.Billing = &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified,
				Settlement: jsonrpc.SettlementConfirmed}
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
func agreedChat(t *testing.T, model modelask.Provider) (*Chat, *toolNet) {
	t.Helper()
	net := newToolNet(t)
	chat := NewChat(model, "zerosignal", net.set)
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %+v, %v, want consent asked for", consent, err)
	}
	chat.Agree(consent)
	return chat, net
}

// agreeing is a person who says yes to all that is proposed.
func agreeing(context.Context, Proposal) (bool, error) { return true, nil }

func send(t *testing.T, chat *Chat, text string) *ChatTurn {
	t.Helper()
	turn, err := chat.Send(t.Context(), text, nil, agreeing)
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
	chat, net := agreedChat(t, model)

	first := send(t, chat, "Which nodes do I have?")
	if first.Result.End != modelask.Answered || first.Full {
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
	chat, net := agreedChat(t, model)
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
	model.then(paid(says("Hello.")), paid(says("Again.")))
	net := newToolNet(t)
	chat := NewChat(model, "zerosignal", net.set)
	if _, err := chat.Send(t.Context(), "Hello?", nil, agreeing); !errors.Is(err, modelask.ErrConsentNeeded) || len(model.requests) != 0 {
		t.Fatalf("Send() before consent = %v after %d requests", err, len(model.requests))
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %v, %v", consent, err)
	}
	if consent.Scope.Provider != "zerosignal" || consent.Scope.Workspace != net.set.dir || len(consent.Nodes) != 2 ||
		consent.Nodes[0].Node != "finance-cosigner" || consent.Nodes[0].NodeRole != "cosigner" || consent.Nodes[1].Code != NodeOK {
		t.Fatalf("consent = %+v, want the provider, the workspace and both nodes' roles", consent)
	}
	chat.Agree(consent)
	if again, err := chat.Consent(t.Context()); err != nil || again != nil {
		t.Fatalf("Consent() once agreed = %+v, %v, want nothing to ask", again, err)
	}
	send(t, chat, "Hello?")

	model.status.Payer.PerAskLimit = "100000"
	model.status.SettingsRevision = "2"
	if _, err := chat.Send(t.Context(), "Hello again?", nil, agreeing); !errors.Is(err, modelask.ErrConsentNeeded) || len(model.requests) != 1 {
		t.Fatalf("Send() under changed settings = %v after %d requests", err, len(model.requests))
	}
	consent, err = chat.Consent(t.Context())
	if err != nil || consent == nil || consent.Status.SettingsRevision != "2" {
		t.Fatalf("Consent() after the change = %+v, %v", consent, err)
	}
	chat.Agree(consent)
	send(t, chat, "Hello again?")
}

// The consent binds the provider: the same settings, workspace and nodes
// from another provider, as when the first one enabled fails to load and
// the next is used, are not covered.
func TestChatConsentBindsTheProvider(t *testing.T) {
	model := newChatModel(t)
	model.then(says("Hello."))
	chat, _ := agreedChat(t, model)
	send(t, chat, "Hello?")

	chat.name = "other-provider"
	if _, err := chat.Send(t.Context(), "Hello again?", nil, agreeing); !errors.Is(err, modelask.ErrConsentNeeded) || len(model.requests) != 1 {
		t.Fatalf("Send() through another provider = %v after %d requests, want the consent asked for again", err, len(model.requests))
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil || consent.Scope.Provider != "other-provider" {
		t.Fatalf("Consent() through another provider = %+v, %v, want it asked for, naming the provider", consent, err)
	}
}

// A node added or removed during a turn ends it after the call, and the
// person is asked again before the next.
func TestChatEndsATurnWhoseScopeChanged(t *testing.T) {
	model := newChatModel(t)
	chat, net := agreedChat(t, model)
	model.then(func(params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		if err := config.RemoveStoredClientEndpoint(net.set.agent.clientData, "finance-cosigner"); err != nil {
			t.Fatal(err)
		}
		return calls(`nodes {}`, `node_status {}`)(params)
	})
	turn := send(t, chat, "Which nodes?")
	if turn.Result.End != modelask.Stopped || turn.ScopeChanged == nil || len(turn.ScopeChanged.To.Nodes) != 1 || turn.Full {
		t.Fatalf("turn = %+v, want it stopped on the scope change", turn)
	}
	if !strings.Contains(turn.ScopeChanged.Error(), "finance-cosigner") {
		t.Fatalf("the change says %q", turn.ScopeChanged.Error())
	}
	requireChatSendable(t, turn.Result.History)
	if _, err := chat.Send(t.Context(), "Go on.", nil, agreeing); !errors.Is(err, modelask.ErrConsentNeeded) {
		t.Fatalf("Send() after the change = %v, want consent asked for", err)
	}
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil || len(consent.Scope.Nodes) != 1 {
		t.Fatalf("Consent() = %+v, %v, want the one node left", consent, err)
	}
}

// A turn that reaches its own limits, or the provider's per-ask cap, ends
// that turn; the session goes on.
func TestChatEndsATurnAtItsLimits(t *testing.T) {
	model := newChatModel(t)
	chat, _ := agreedChat(t, model)
	for range chatLimits.Rounds {
		model.then(calls(`nodes {}`))
	}
	turn := send(t, chat, "Loop.")
	if turn.Result.End != modelask.InvalidReply || turn.Result.Calls != chatLimits.Rounds-1 || turn.Full {
		t.Fatalf("turn = %+v, want the model's call in the answer round refused", turn.Result)
	}
	if last := model.requests[len(model.requests)-1]; last.Round != chatLimits.Rounds || len(last.Request.Tools) != 0 {
		t.Fatalf("the last round was %d with %d tools, want %d with none", last.Round, len(last.Request.Tools), chatLimits.Rounds)
	}
	model.then(func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRefused, Code: "ask_cap", Message: "the ask's cap is spent"}}, nil
	})
	turn = send(t, chat, "Again.")
	if turn.Result.End != modelask.ProviderFailed || turn.Full {
		t.Fatalf("turn = %+v, want the provider's refusal to end the turn only", turn)
	}
	requireChatSendable(t, turn.Result.History)
	model.then(says("Here."))
	send(t, chat, "Still there?")
}

// A transcript is written on request only, new, 0600, its text escaped.
func TestChatSavesATranscript(t *testing.T) {
	model := newChatModel(t)
	chat, net := agreedChat(t, model)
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
