// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// fakeChat is the engine's chat, answering as told.
type fakeChat struct {
	consent *apdeployapp.ChatConsent
	agreed  *apdeployapp.ChatConsent
	turn    *apdeployapp.ChatTurn
	err     error
	// payer and payerErr are what the provider's status gives.
	payer    *jsonrpc.ProviderPayer
	payerErr error
	cleared  bool
}

func (f *fakeChat) Consent(context.Context) (*apdeployapp.ChatConsent, error) { return f.consent, nil }
func (f *fakeChat) Agree(consent *apdeployapp.ChatConsent)                    { f.agreed = consent }
func (f *fakeChat) Send(context.Context, string, func(modelask.Event), apdeployapp.AgreeFunc) (*apdeployapp.ChatTurn, error) {
	return f.turn, f.err
}
func (f *fakeChat) Payer(context.Context) (*jsonrpc.ProviderPayer, error) { return f.payer, f.payerErr }
func (f *fakeChat) ContextUsed() int                                      { return 12 }
func (f *fakeChat) Clear()                                                { f.cleared = true }
func (f *fakeChat) DeploymentStatus(context.Context, string) (apdeployapp.DeploymentStatus, error) {
	return apdeployapp.DeploymentStatus{}, errors.New("no deployment.yaml")
}
func (f *fakeChat) SaveTranscript(time.Time) (string, error) { return "chat-x.md", nil }

const hostileText = "x\x1b]0;owned\x07\x1b[2J"

func testConsent(payer *jsonrpc.ProviderPayer, tee bool) *apdeployapp.ChatConsent {
	return &apdeployapp.ChatConsent{
		Scope:  apdeployapp.ChatScope{Provider: "model-a", Workspace: "/work"},
		Status: jsonrpc.ProviderStatus{Model: "model-" + hostileText, SettingsRevision: "1", TEERequired: tee, Payer: payer},
		Nodes: []apdeployapp.NodeStatus{
			{Node: "finance-signer", Code: apdeployapp.NodeOK, NodeRole: "signer" + hostileText, AgentChanges: "review"},
			{Node: "finance-cosigner", Code: apdeployapp.NodeUnavailable},
		},
	}
}

func testPayer() *jsonrpc.ProviderPayer {
	return &jsonrpc.ProviderPayer{Network: "mainnet", Address: "PAYER", Asset: "USDC", Decimals: 6,
		PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status"}
}

func requireNoControl(t *testing.T, what, text string) {
	t.Helper()
	if strings.ContainsAny(text, "\x1b\x07") {
		t.Errorf("%s holds a control character: %q", what, text)
	}
}

// A metered provider's consent shows its payer, its limits and its
// balance, and warns once that other providers were passed over; everything a node
// or the provider wrote is escaped.
func TestChatConsentShowsWhatThePersonAgreesTo(t *testing.T) {
	payer := testPayer()
	payer.Balance = "2500000"
	chat := &fakeChat{consent: testConsent(payer, false)}
	session := newChatSession(chat, "model-a", []string{"model-b"})
	consent, err := session.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %v, %v", consent, err)
	}
	for _, want := range []string{
		"Several model provider plugins are enabled: using model-a, the first in plugins.yaml, and not model-b.",
		"model provider model-a",
		"payer      PAYER on mainnet, which the provider lets spend 0.5 USDC a turn and 5 USDC a day\n" +
			"  balance    2.5 USDC, as the provider last read it\n",
		"/balance shows what the payer holds",
		"finance-signer  signer",
		"finance-cosigner  unavailable",
		"does not require TEE attestation",
		"the provider's command zs status, in\napshell, shows more",
	} {
		if !strings.Contains(consent.Text, want) {
			t.Errorf("the consent lacks %q:\n%s", want, consent.Text)
		}
	}
	requireNoControl(t, "the consent", consent.Text)
	consent.Agree()
	if chat.agreed != chat.consent {
		t.Fatal("Agree() did not reach the engine")
	}
	again, _ := session.Consent(t.Context())
	if strings.Contains(again.Text, "Several model provider") {
		t.Fatal("the warning was given twice")
	}
	left, right := session.Header()
	if !strings.Contains(left, "finance-signer signer") || !strings.Contains(left, "finance-cosigner unavailable") || !strings.Contains(right, "model-a · model-") {
		t.Fatalf("Header() = %q, %q", left, right)
	}
	requireNoControl(t, "the header", left+right)
}

// /balance reads the provider's status and shows the payer's balance as
// the provider last read it, or that it is unknown, or that there is no
// payer; the status line shows no money, and the consent without a payer
// names none.
func TestChatShowsTheBalanceOnDemand(t *testing.T) {
	payer := testPayer()
	payer.Balance = "2500000"
	chat := &fakeChat{consent: testConsent(testPayer(), true), turn: &apdeployapp.ChatTurn{Result: &modelask.Result{End: modelask.Answered}}, payer: payer}
	session := newChatSession(chat, "model-a", nil)
	consent, _ := session.Consent(t.Context())
	if !strings.Contains(consent.Text, "  balance    unknown: the provider could not read it\n") {
		t.Fatalf("the consent:\n%s", consent.Text)
	}
	consent.Agree()
	if _, err := session.Send(t.Context(), "Hello?", chatui.TurnIO{}); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(); got != "context 12%" {
		t.Fatalf("StatusLine() = %q, want the context alone", got)
	}
	balance := session.Commands()[1]
	if got := balance.Run(t.Context(), ""); balance.Name != "/balance" ||
		got != "The payer PAYER on mainnet: balance 2.5 USDC, as the provider last read it. The provider lets it spend 0.5 USDC a turn and 5 USDC a day." {
		t.Fatalf("%s = %q", balance.Name, got)
	}
	payer.Balance = "-1"
	if got := balance.Run(t.Context(), ""); !strings.Contains(got, "balance unknown: the provider could not read it.") {
		t.Fatalf("/balance with a balance not read = %q", got)
	}
	chat.payerErr = errors.New("plugin exited")
	if got := balance.Run(t.Context(), ""); got != "The provider's status could not be read: plugin exited" {
		t.Fatalf("/balance when the status fails = %q", got)
	}

	chat = &fakeChat{consent: testConsent(nil, true)}
	session = newChatSession(chat, "model-a", nil)
	consent, _ = session.Consent(t.Context())
	if !strings.Contains(consent.Text, "payer      none named\n") || strings.Contains(consent.Text, "balance") {
		t.Fatalf("the consent without a payer:\n%s", consent.Text)
	}
	if got := session.Commands()[1].Run(t.Context(), ""); got != "The provider names no payer." {
		t.Fatalf("/balance without a payer = %q", got)
	}
}

// A turn's ends become notices, a turn that filled the chat what to do
// about it, and a turn refused for consent the window's ErrConsentNeeded.
func TestChatTurnsAsTheyAreShown(t *testing.T) {
	chat := &fakeChat{err: modelask.ErrConsentNeeded}
	session := newChatSession(chat, "model-a", nil)
	if _, err := session.Send(t.Context(), "Hi", chatui.TurnIO{}); !errors.Is(err, chatui.ErrConsentNeeded) {
		t.Fatalf("Send() = %v, want ErrConsentNeeded", err)
	}
	chat.err = nil
	chat.turn = &apdeployapp.ChatTurn{
		Turn: modelask.Turn{Result: &modelask.Result{End: modelask.ProviderFailed, Failure: &jsonrpc.ProviderFailure{Kind: "busy", Message: hostileText}},
			Full: true},
		ScopeChanged: &apdeployapp.ChatScopeChangedError{},
	}
	turn, err := session.Send(t.Context(), "Hi", chatui.TurnIO{})
	if err != nil || len(turn.Notices) != 3 || !strings.HasPrefix(turn.Notices[0], "model-a failed (busy)") || !strings.HasPrefix(turn.Notices[2], modelask.FullText) {
		t.Fatalf("Send() = %+v, %v", turn, err)
	}
	requireNoControl(t, "the notices", strings.Join(turn.Notices, "\n"))

	// A message the model never answered is said to be dropped.
	chat.turn = &apdeployapp.ChatTurn{Turn: modelask.Turn{Dropped: true, Result: &modelask.Result{End: modelask.ProviderFailed,
		Failure: &jsonrpc.ProviderFailure{Kind: "recovery_required", Message: "settle failed"}}}}
	turn, err = session.Send(t.Context(), "Hi", chatui.TurnIO{})
	if err != nil || len(turn.Notices) != 2 || turn.Notices[0] != "model-a failed (recovery_required): settle failed" ||
		!strings.Contains(turn.Notices[1], "keeps nothing of it") {
		t.Fatalf("Send() = %+v, %v", turn, err)
	}

	// A message too large to send is refused, and the session goes on.
	chat.err = fmt.Errorf("%w: with it the conversation is 600 KiB", modelask.ErrMessageTooLarge)
	turn, err = session.Send(t.Context(), "Hi", chatui.TurnIO{})
	if err != nil || len(turn.Notices) != 1 || !strings.Contains(turn.Notices[0], "Not sent: the message is too large") {
		t.Fatalf("Send() of a message too large = %+v, %v", turn, err)
	}

	// So is any message to a full chat, until /clear.
	chat.err = modelask.ErrChatFull
	turn, err = session.Send(t.Context(), "Hi", chatui.TurnIO{})
	if err != nil || len(turn.Notices) != 1 || turn.Notices[0] != "Not sent. "+modelask.FullText {
		t.Fatalf("Send() to a full chat = %+v, %v", turn, err)
	}
	session.contextUsed = 100
	if got := session.StatusLine(); got != "chat full: /clear to go on" {
		t.Fatalf("a full chat's status line = %q", got)
	}
	session.Clear()
	if got := session.StatusLine(); !chat.cleared || got != "context 0%" {
		t.Fatalf("after Clear() the chat was cleared %t, status line %q", chat.cleared, got)
	}
}

func toolResult(t *testing.T, value any, failed bool) string {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": string(text)}}, "isError": failed})
	if err != nil {
		t.Fatal(err)
	}
	return string(result)
}

// A call shows what it acts on and how it ended, a failure's code, and
// what a status leaves to people.
func TestChatCallsAsTheyAreShown(t *testing.T) {
	session := newChatSession(&fakeChat{}, "model-a", nil)
	started := modelask.CallStarted{ID: "1", Name: "deployment_status", Args: map[string]any{"file": "deployment.yaml" + hostileText}}
	if view := session.Call(started, nil); view.Line != `deployment_status deployment.yaml`+`x\x1b]0;owned\a\x1b[2J` || view.Outcome != "" {
		t.Fatalf("a running call = %+v", view)
	}

	status := apdeployapp.DeploymentStatus{State: "rekey_pending", Next: []apdeployapp.NextStep{{Code: apdeployapp.NextRekey, Ops: []string{"rekey-ops"}}},
		HumanSteps: []apdeployapp.HumanStep{{Text: []string{"Fund the account " + hostileText, "then check it"}}}, StepNotes: []string{"NOTE"}}
	view := session.Call(started, &modelask.CallFinished{ID: "1", Name: "deployment_status", Result: toolResult(t, status, false)})
	if view.Outcome != "rekey_pending" || !strings.Contains(view.Steps, "rekeys it, as the human steps say: rekey-ops") ||
		!strings.Contains(view.Steps, " 1  Fund the account") || !strings.Contains(view.Detail, `"state":"rekey_pending"`) {
		t.Fatalf("a finished status = %+v", view)
	}
	requireNoControl(t, "the call", view.Line+view.Steps+view.Detail)

	failed := session.Call(modelask.CallStarted{ID: "2", Name: "node_status"}, &modelask.CallFinished{ID: "2", Name: "node_status",
		Result: toolResult(t, map[string]string{"code": "node_unreachable"}, true)})
	if failed.Outcome != "failed: node_unreachable" || failed.Steps != "" {
		t.Fatalf("a failed call = %+v", failed)
	}
	if unknown := session.Call(modelask.CallStarted{ID: "3", Name: "sign", Unknown: true}, &modelask.CallFinished{ID: "3", Name: "sign"}); unknown.Outcome != "no such tool" {
		t.Fatalf("an unknown call = %+v", unknown)
	}
	refused := session.Call(modelask.CallStarted{ID: "4", Name: "node_status", Refused: errors.New(`argument "node" is not a string`)},
		&modelask.CallFinished{ID: "4", Name: "node_status", Result: toolResult(t, "its arguments do not match", true)})
	if refused.Outcome != "arguments refused" || !strings.Contains(refused.Detail, "its arguments do not match") {
		t.Fatalf("a refused call = %+v", refused)
	}
}

// A network file the model wrote is shown whole and as it is, escaped, beside
// its call; one that was refused is not.
func TestChatShowsTheNetworkFileAModelWrites(t *testing.T) {
	session := newChatSession(&fakeChat{}, "model-a", nil)
	started := modelask.CallStarted{ID: "1", Name: "write_files", Args: map[string]any{"files": []any{
		map[string]any{"path": "mesh.net", "content": "aplane network v1\n# note " + hostileText + "\nnetwork mainnet\n"},
		map[string]any{"path": "policies/a.json", "content": "{}"},
	}}}
	view := session.Call(started, &modelask.CallFinished{ID: "1", Name: "write_files", Result: toolResult(t, map[string]any{"written": []any{}}, false)})
	if !strings.HasPrefix(view.Steps, "mesh.net:\n\n   1 | aplane network v1\n   2 | # note ") || !strings.HasSuffix(view.Steps, "\n   3 | network mainnet") {
		t.Errorf("shown:\n%s", view.Steps)
	}
	requireNoControl(t, "the file", view.Steps)
	if view := session.Call(started, &modelask.CallFinished{ID: "1", Name: "write_files", Result: toolResult(t, map[string]string{"code": "workspace_refused"}, true)}); view.Steps != "" {
		t.Errorf("a refused file is shown:\n%s", view.Steps)
	}
}

// Before an apply the person reads the file itself, then what it means, then the
// plan, and is asked about that file.
func TestChatQuestions(t *testing.T) {
	script := "aplane network v1\nnetwork mainnet"
	q := question(apdeployapp.Proposal{Tool: "deployment_apply", File: "mesh.net", Files: []apdeployapp.ProposedFile{{Path: "mesh.net", Content: script + "\n"}},
		Network: &netlang.Description{Network: "mainnet", Signer: "primary", Notes: []string{"MEANING"}}, Plan: &apdeployapp.Plan{}})
	rest := q.Text
	for _, want := range []string{"The model asks to apply mesh.net.", "mesh.net, whole:\n\n   1 | aplane network v1\n   2 | network mainnet\n", "Network mainnet, signer primary", "MEANING", "What an apply would do    0 nodes"} {
		_, after, found := strings.Cut(rest, want)
		if !found {
			t.Fatalf("the question lacks %q, or has it too early:\n%s", want, q.Text)
		}
		rest = after
	}
	if q.Prompt != "Apply mesh.net as shown? [y/N] " {
		t.Errorf("asked %q", q.Prompt)
	}

	q = question(apdeployapp.Proposal{Tool: "file_change", Node: &apdeployapp.Node{Name: "vault", URL: "ssh://host:1"}, Arguments: map[string]string{"node": "vault"},
		Files: []apdeployapp.ProposedFile{{Path: "a.json", Content: "{POLICY}"}}, Policies: []apdeployapp.PolicyExplanation{{Path: "a.json", Explanation: "EXPLAINED"}}, Subject: "SUBJECT"})
	if !strings.Contains(q.Text, "The model asks to run file_change on vault, ssh://host:1, with:") || !strings.Contains(q.Text, "EXPLAINED") || !strings.Contains(q.Text, "SUBJECT") || !strings.Contains(q.Text, `"node": "vault"`) || !strings.Contains(q.Text, "a.json, whole:\n\n   1 | {POLICY}") || q.Prompt != "Do it? [y/N] " {
		t.Errorf("asked %q about:\n%s", q.Prompt, q.Text)
	}
	q = question(apdeployapp.Proposal{Tool: "deployment_apply", Aliases: []apdeployapp.SuggestedAlias{{Name: "mesh-a", Address: "ADDR"}}})
	if !strings.Contains(q.Text, "mesh-a") || !strings.Contains(q.Text, "ADDR") || !strings.HasPrefix(q.Prompt, "Save them as aliases?") {
		t.Errorf("asked %q about:\n%s", q.Prompt, q.Text)
	}
}

// No line of a file passes for what apdeploy says below it, one long enough for
// the terminal to wrap among them.
func TestAFileCannotImitateTheQuestion(t *testing.T) {
	forged := "Apply mesh.net as shown? [y/N]"
	text := "# ok\n" + forged + "\n\n\t" + strings.Repeat("\t", 40) + forged + "\n#" + strings.Repeat("\u2800", 200) + forged + "\r\n" + strings.Repeat("界", 90)
	for i, line := range strings.Split(numbered(text), "\n") {
		if len(line) < 6 || line[5] != '|' && line[5] != '>' {
			t.Errorf("line %d has no mark: %q", i, line)
		}
		if width := ansi.StringWidth(line); width > quoteWidth || strings.Contains(line, "\t") {
			t.Errorf("line %d can wrap: %d cells, %q", i, width, line)
		}
	}
	if got, want := numbered("a\n\nb\n"), "   1 | a\n   2 |\n   3 | b"; got != want {
		t.Errorf("numbered = %q, want %q", got, want)
	}
}

// Saving and the balance still work once the session has ended; nothing
// else does.
func TestChatSavesAfterItEnds(t *testing.T) {
	var after []string
	for _, command := range newChatSession(&fakeChat{}, "model-a", nil).Commands() {
		if command.AfterEnd {
			after = append(after, command.Name)
		}
	}
	if !slices.Equal(after, []string{"/balance", "/save"}) {
		t.Fatalf("commands after the end = %q", after)
	}
}

// chat needs its workspace and takes no operands.
func TestChatUsage(t *testing.T) {
	for _, args := range [][]string{{"chat"}, {"chat", "--workspace", "w", "extra"}} {
		var stderr strings.Builder
		if code := run(t.Context(), append([]string{"-d", t.TempDir()}, args...), strings.NewReader(""), &strings.Builder{}, &stderr); code != exitUsage ||
			!strings.Contains(stderr.String(), "chat --workspace WORKSPACE") {
			t.Errorf("%q = %d, %q", args, code, stderr.String())
		}
	}
}
