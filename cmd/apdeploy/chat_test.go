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

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// fakeChat is the engine's chat, answering as told.
type fakeChat struct {
	consent *apdeployapp.ChatConsent
	agreed  *apdeployapp.ChatConsent
	turn    *apdeployapp.ChatTurn
	err     error
	spend   apdeployapp.ChatSpend
}

func (f *fakeChat) Consent(context.Context) (*apdeployapp.ChatConsent, error) { return f.consent, nil }
func (f *fakeChat) Agree(consent *apdeployapp.ChatConsent)                    { f.agreed = consent }
func (f *fakeChat) Send(context.Context, string, func(modelask.Event)) (*apdeployapp.ChatTurn, error) {
	return f.turn, f.err
}
func (f *fakeChat) Spend() apdeployapp.ChatSpend { return f.spend }
func (f *fakeChat) ContextUsed() int             { return 12 }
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
		Cap: 1_000_000,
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

// A metered provider's consent shows its payer, its limits and the cap,
// and warns once that other providers were passed over; everything a node
// or the provider wrote is escaped.
func TestChatConsentShowsWhatThePersonAgreesTo(t *testing.T) {
	payer := testPayer()
	payer.Balance, payer.SpentToday = "2500000", "120000"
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
			"             which holds 2.5 USDC, and today's asks count 0.12 USDC of its daily limit\n",
		"this chat  ends once its turns cost 1 USDC",
		"finance-signer  signer",
		"finance-cosigner  unavailable",
		"does not require TEE attestation",
		"The provider's command zs status, in apshell",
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

// A provider without a payer shows no spend: the consent says so, the
// status line has none, and the consent says nothing of payments.
func TestChatWithoutAPayerShowsNoSpend(t *testing.T) {
	chat := &fakeChat{consent: testConsent(nil, true), turn: &apdeployapp.ChatTurn{Result: &modelask.Result{End: modelask.Answered}}}
	session := newChatSession(chat, "model-a", nil)
	consent, err := session.Consent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(consent.Text, "payer      none named, so this chat counts no spend") ||
		strings.Contains(consent.Text, "ends once") || strings.Contains(consent.Text, "TEE attestation, so") || strings.Contains(consent.Text, "pay") && !strings.Contains(consent.Text, "payer      none") {
		t.Fatalf("the consent:\n%s", consent.Text)
	}
	consent.Agree()
	if _, err := session.Send(t.Context(), "Hello?", nil); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(5); got != "context 12%" {
		t.Fatalf("StatusLine() = %q, want the context alone", got)
	}
	if got := session.Commands()[1].Run(t.Context(), ""); !strings.Contains(got, "names no payer") {
		t.Fatalf("/cost = %q", got)
	}

	chat = &fakeChat{consent: testConsent(testPayer(), true), turn: chat.turn, spend: apdeployapp.ChatSpend{Spend: modelask.Spend{Amount: 250000, Charged: 250000}, Cap: 1_000_000}}
	session = newChatSession(chat, "model-a", nil)
	consent, _ = session.Consent(t.Context())
	consent.Agree()
	if _, err := session.Send(t.Context(), "Hello?", nil); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(1500); got != "turn 0.0015 · session 0.25 / 1 USDC · context 12%" {
		t.Fatalf("StatusLine() = %q", got)
	}

	// A turn not yet settled counts its reserve, and the status line and
	// /cost say what its receipt charged beside it.
	chat.spend.Spend = modelask.Spend{Amount: 229000, Charged: 57500, Unsettled: true}
	if _, err := session.Send(t.Context(), "Hello?", nil); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(229000); got != "turn 0.229 · session 0.229 / 1 USDC (0.0575 charged, the rest reserved until settled) · context 12%" {
		t.Fatalf("StatusLine() = %q", got)
	}
	if got := session.Commands()[1].Run(t.Context(), ""); !strings.Contains(got, "This chat counts 0.229 USDC against its cap of 1 USDC. Its turns' receipts charged 0.0575 USDC; the other 0.1715 USDC is still reserved") {
		t.Fatalf("/cost = %q", got)
	}

	// A turn that failed before its cost was known makes the spend an
	// estimate, which the status line and /cost say.
	chat.spend.Spend = modelask.Spend{Amount: 500000, Unsettled: true, Estimated: true}
	if _, err := session.Send(t.Context(), "Hello?", nil); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(500000); got != "turn 0.5 · session 0.5 / 1 USDC (an estimate: /cost says why) · context 12%" {
		t.Fatalf("StatusLine() = %q", got)
	}
	if got := session.Commands()[1].Run(t.Context(), ""); !strings.Contains(got, "counted at the payer's per-ask limit, so this is an estimate") {
		t.Fatalf("/cost = %q", got)
	}

	// What the payer holds and has spent today, once the provider says.
	chat.spend = apdeployapp.ChatSpend{Spend: modelask.Spend{Amount: 250000, Charged: 250000}, Cap: 1_000_000, Balance: "2500000", SpentToday: "120000"}
	if _, err := session.Send(t.Context(), "Hello?", nil); err != nil {
		t.Fatal(err)
	}
	if got := session.StatusLine(0); got != "turn 0 · session 0.25 / 1 USDC · payer held 2.5 at the last read · context 12%" {
		t.Fatalf("StatusLine() = %q", got)
	}
	if got := session.Commands()[1].Run(t.Context(), ""); !strings.Contains(got, "It holds 2.5 USDC, and today's asks count 0.12 USDC of its daily limit, as the provider last said.") {
		t.Fatalf("/cost = %q", got)
	}
}

// A turn's ends become notices, a session's end its reason, and a turn
// refused for consent the window's ErrConsentNeeded.
func TestChatTurnsAsTheyAreShown(t *testing.T) {
	chat := &fakeChat{err: apdeployapp.ErrConsentNeeded}
	session := newChatSession(chat, "model-a", nil)
	if _, err := session.Send(t.Context(), "Hi", nil); !errors.Is(err, chatui.ErrConsentNeeded) {
		t.Fatalf("Send() = %v, want ErrConsentNeeded", err)
	}
	chat.err = nil
	chat.turn = &apdeployapp.ChatTurn{
		Result:       &modelask.Result{End: modelask.ProviderFailed, Failure: &jsonrpc.ProviderFailure{Kind: "busy", Message: hostileText}},
		ScopeChanged: &apdeployapp.ChatScopeChangedError{},
		Ended:        apdeployapp.ErrChatSpent,
	}
	turn, err := session.Send(t.Context(), "Hi", nil)
	if err != nil || len(turn.Notices) != 2 || !strings.HasPrefix(turn.Notices[0], "model-a failed (busy)") || !strings.Contains(turn.Ended, "spent its cap") {
		t.Fatalf("Send() = %+v, %v", turn, err)
	}
	requireNoControl(t, "the notices", strings.Join(turn.Notices, "\n"))

	// A failure whose billing could not be counted is still the failure;
	// a message the model never answered is said to be dropped.
	chat.turn = &apdeployapp.ChatTurn{Dropped: true, Result: &modelask.Result{End: modelask.ProviderFailed,
		Failure:    &jsonrpc.ProviderFailure{Kind: "recovery_required", Message: "settle failed"},
		BillingErr: errors.New("the turn was billed in ALGO, not the payer's USDC")}}
	turn, err = session.Send(t.Context(), "Hi", nil)
	if err != nil || len(turn.Notices) != 2 || !strings.HasPrefix(turn.Notices[0], "model-a failed (recovery_required): settle failed Its billing could not be counted: the turn was billed in ALGO") ||
		!strings.Contains(turn.Notices[1], "keeps nothing of it") || turn.Ended != "" {
		t.Fatalf("Send() = %+v, %v", turn, err)
	}

	// A message too large to send is refused, and the session goes on.
	chat.err = fmt.Errorf("%w: with it the conversation is 600 KiB", apdeployapp.ErrMessageTooLarge)
	turn, err = session.Send(t.Context(), "Hi", nil)
	if err != nil || len(turn.Notices) != 1 || !strings.Contains(turn.Notices[0], "Not sent: the message is too large") || turn.Ended != "" {
		t.Fatalf("Send() of a message too large = %+v, %v", turn, err)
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
	over := session.Call(modelask.CallStarted{ID: "5", Name: "node_status", OverBudget: true},
		&modelask.CallFinished{ID: "5", Name: "node_status", Result: toolResult(t, "the turn's 48 tool calls are spent", true)})
	if over.Outcome != "not run: the turn's calls are spent" {
		t.Fatalf("a call over the budget = %+v", over)
	}
}

// Saving and the spend still work once the session has ended; nothing
// else does.
func TestChatSavesAfterItEnds(t *testing.T) {
	var after []string
	for _, command := range newChatSession(&fakeChat{}, "model-a", nil).Commands() {
		if command.AfterEnd {
			after = append(after, command.Name)
		}
	}
	if !slices.Equal(after, []string{"/cost", "/save"}) {
		t.Fatalf("commands after the end = %q", after)
	}
}

// chat needs its workspace and takes no operands.
func TestChatUsage(t *testing.T) {
	for _, args := range [][]string{{"chat"}, {"chat", "--workspace", "w", "extra"}} {
		var stderr strings.Builder
		if code := run(t.Context(), append([]string{"-d", t.TempDir()}, args...), strings.NewReader(""), &strings.Builder{}, &stderr); code != exitUsage ||
			!strings.Contains(stderr.String(), "chat --workspace DIR") {
			t.Errorf("%q = %d, %q", args, code, stderr.String())
		}
	}
}
