// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// chatEngine is the engine's chat, as chatSession adapts it.
type chatEngine interface {
	Consent(ctx context.Context) (*apdeployapp.ChatConsent, error)
	Agree(consent *apdeployapp.ChatConsent)
	Send(ctx context.Context, text string, observe func(modelask.Event)) (*apdeployapp.ChatTurn, error)
	Spend() apdeployapp.ChatSpend
	ContextUsed() int
	DeploymentStatus(ctx context.Context, file string) (apdeployapp.DeploymentStatus, error)
	SaveTranscript(now time.Time) (string, error)
}

var _ chatEngine = (*apdeployapp.Chat)(nil)

// chatOptions are the chat command's flags.
type chatOptions struct {
	workspace, clientData, maxSpend string
	plain                           bool
}

// runChat talks with the first model provider plugin of the client data
// root over the tools of workspace, in the chat window, or line by line
// when asked for or when stdin or stdout is no terminal.
func runChat(ctx context.Context, dir string, options chatOptions, stdin io.Reader, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	tools, err := apdeployapp.NewToolset(agent, options.workspace)
	if err != nil {
		return fail(stderr, err)
	}
	host, err := apdeployapp.OpenModelHost(options.clientData)
	if err != nil {
		return fail(stderr, err)
	}
	defer host.Close()
	session := newChatSession(apdeployapp.NewChat(host.Provider(), host.Name, tools, options.maxSpend), host.Name, host.PassedOver)
	in, inFile := stdin.(*os.File)
	out, outFile := stdout.(*os.File)
	if options.plain || !inFile || !outFile || !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		err = chatui.RunPlain(ctx, session, stdin, stdout)
	} else {
		err = chatui.RunWindow(ctx, session, in, out, stderr)
	}
	if err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// chatSession is the engine's chat as chatui shows it: everything it
// shows of the provider comes from the provider's status, and everything
// a node, a file or the model wrote is escaped.
type chatSession struct {
	chat     chatEngine
	provider string
	// passedOver is the warning that several providers are enabled, given
	// with the first consent.
	passedOver string
	now        func() time.Time

	// mu guards what the status line reads while a turn runs.
	mu          sync.Mutex
	consent     *apdeployapp.ChatConsent
	spend       apdeployapp.ChatSpend
	contextUsed int
}

var _ chatui.Session = (*chatSession)(nil)

func newChatSession(chat chatEngine, provider string, passedOver []string) *chatSession {
	s := &chatSession{chat: chat, provider: provider, now: time.Now}
	if len(passedOver) > 0 {
		s.passedOver = termsafe.Line(modelask.PassedOverText(provider, passedOver))
	}
	return s
}

func (s *chatSession) Consent(ctx context.Context) (*chatui.Consent, error) {
	consent, err := s.chat.Consent(ctx)
	if err != nil || consent == nil {
		return nil, err
	}
	text := consentText(s.provider, consent)
	if s.passedOver != "" {
		text = s.passedOver + "\n\n" + text
		s.passedOver = ""
	}
	return &chatui.Consent{Text: text, Agree: func() {
		s.chat.Agree(consent)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.consent = consent
	}}, nil
}

func (s *chatSession) Send(ctx context.Context, text string, observe func(modelask.Event)) (*chatui.Turn, error) {
	turn, err := s.chat.Send(ctx, text, observe)
	switch {
	case errors.Is(err, apdeployapp.ErrConsentNeeded):
		return nil, fmt.Errorf("%w: %w", chatui.ErrConsentNeeded, err)
	case errors.Is(err, apdeployapp.ErrMessageTooLarge):
		return &chatui.Turn{Notices: []string{"Not sent: " + termsafe.Line(err.Error()) + ". Send less at a time; the chat goes on."}}, nil
	case err != nil:
		return nil, err
	}
	spend, used := s.chat.Spend(), s.chat.ContextUsed()
	s.mu.Lock()
	s.spend, s.contextUsed = spend, used
	s.mu.Unlock()
	shown := &chatui.Turn{}
	if turn.Result != nil {
		if text := turnEndText(s.provider, turn.Result); text != "" {
			shown.Notices = append(shown.Notices, text)
		}
	}
	if turn.Dropped {
		shown.Notices = append(shown.Notices, "The model never answered this message, so the conversation keeps nothing of it: send it again to ask again.")
	}
	if turn.ScopeChanged != nil {
		shown.Notices = append(shown.Notices, termsafe.Line(turn.ScopeChanged.Error()))
	}
	if turn.Ended != nil {
		shown.Ended = endText(turn.Ended)
	}
	return shown, nil
}

// Header names each node with its role and whether it answered, then the
// provider, its model and whether it requires TEE attestation.
func (s *chatSession) Header() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	right := termsafe.Line(s.provider)
	if s.consent == nil {
		return "", right
	}
	tee := "TEE not required"
	if s.consent.Status.TEERequired {
		tee = "TEE required"
	}
	var nodes []string
	for _, node := range s.consent.Nodes {
		shown := []string{node.Node}
		if node.NodeRole != "" {
			shown = append(shown, termsafe.Line(node.NodeRole))
		}
		nodes = append(nodes, strings.Join(append(shown, string(node.Code)), " "))
	}
	return strings.Join(nodes, " · "), right + " · " + termsafe.Line(s.consent.Status.Model) + " · " + tee
}

// StatusLine is the spend, with a payer, and how much of a request the
// conversation takes.
func (s *chatSession) StatusLine(turnCost uint64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := fmt.Sprintf("context %d%%", s.contextUsed)
	if s.consent == nil {
		return used
	}
	if spend := spendText(s.spend, turnCost, s.consent.Status.Payer); spend != "" {
		return spend + " · " + used
	}
	return used
}

func (s *chatSession) Call(started modelask.CallStarted, finished *modelask.CallFinished) chatui.CallView {
	view := chatui.CallView{Line: termsafe.Line(started.Name)}
	if target := callTarget(started.Args); target != "" {
		view.Line += " " + target
	}
	switch {
	case started.Unknown:
		view.Outcome = "no such tool"
	case started.Refused != nil:
		view.Outcome = "arguments refused"
	case started.OverBudget:
		view.Outcome = "not run: the turn's calls are spent"
	case finished == nil:
		return view
	default:
		view.Outcome = callOutcome(finished.Result)
		view.Steps = callSteps(finished.Name, finished.Result)
	}
	if finished != nil {
		text, _ := toolText(finished.Result)
		view.Detail = "arguments " + argsText(started.Args) + "\n" + termsafe.Lines(text)
	}
	return view
}

// Commands are what the person may type instead of a message. None asks
// the model, and none costs anything.
func (s *chatSession) Commands() []chatui.Command {
	return []chatui.Command{
		{Name: "/status", Usage: "/status [FILE]  where the deployment of FILE (deployment.yaml) stands, as deployment status says", Run: s.status},
		{Name: "/cost", Usage: "/cost  what this chat has spent, the payer's limits and its balance", Run: s.cost, AfterEnd: true},
		{Name: "/save", Usage: "/save  write the conversation to a new chat-<time>.md in the workspace, mode 0600", Run: s.save, AfterEnd: true},
	}
}

func (s *chatSession) status(ctx context.Context, arg string) string {
	file := arg
	if file == "" {
		file = "deployment.yaml"
	}
	status, err := s.chat.DeploymentStatus(ctx, file)
	var parts []string
	if status.State != "" {
		parts = append(parts, statusText(status))
	}
	if err != nil {
		parts = append(parts, termsafe.Line(err.Error()))
	}
	return strings.Join(parts, "\n")
}

func (s *chatSession) cost(context.Context, string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.consent == nil {
		return costText(s.chat.Spend(), nil)
	}
	return costText(s.chat.Spend(), s.consent.Status.Payer)
}

func (s *chatSession) save(context.Context, string) string {
	saved, err := s.chat.SaveTranscript(s.now())
	if err != nil {
		return "Not saved: " + termsafe.Line(err.Error())
	}
	return "Saved the conversation to " + termsafe.Line(saved) + " in the workspace."
}

// consentText is what a person agrees to before a chat's first message
// leaves the machine, and again when it changes.
func consentText(provider string, consent *apdeployapp.ChatConsent) string {
	var b strings.Builder
	status := consent.Status
	fmt.Fprintf(&b, "apdeploy chat sends what you type to the model provider %s, and lets its model use apdeploy's tools:\n", termsafe.Line(provider))
	fmt.Fprintf(&b, "  model      %s\n", termsafe.Line(status.Model))
	fmt.Fprintf(&b, "  routing    relay %s, TEE attestation %s\n", required(status.RelayRequired), required(status.TEERequired))
	if p := status.Payer; p != nil {
		asset := termsafe.Line(p.Asset)
		fmt.Fprintf(&b, "  payer      %s on %s, which the provider lets spend %s %s a turn and %s %s a day\n",
			p.Address, termsafe.Line(p.Network), modelask.AmountText(p.PerAskLimit, p.Decimals), asset, modelask.AmountText(p.DailyLimit, p.Decimals), asset)
		if funds := modelask.PayerFundsText(p); funds != "" {
			fmt.Fprintf(&b, "             which %s\n", funds)
		}
		fmt.Fprintf(&b, "  this chat  ends once its turns cost %s %s\n", modelask.AmountText(strconv.FormatUint(consent.Cap, 10), p.Decimals), asset)
	} else {
		b.WriteString("  payer      none named, so this chat counts no spend\n")
	}
	fmt.Fprintf(&b, "  workspace  %s\n", termsafe.Line(consent.Scope.Workspace))
	for i, node := range consent.Nodes {
		label := "  nodes      "
		if i > 0 {
			label = "             "
		}
		fmt.Fprintf(&b, "%s%s\n", label, nodeText(node))
	}
	if len(consent.Nodes) == 0 {
		b.WriteString("  nodes      none: add one with apdeploy node add\n")
	}
	b.WriteString(`
Everything the model reads leaves this machine for the provider: what you
type, the deployment files, the policies, and each node's inventory and
status. The model acts as this agent: it reads the nodes, writes the
workspace's files, generates keys and files changes for their operators. It
never signs. Text it reads from a node or a file can steer it.
`)
	if !status.TEERequired {
		b.WriteString(`The provider does not require TEE attestation, so the machine that runs the
model could read all of it. Require it in the provider's settings, in
apshell, before you go on with anything private.
`)
	}
	if p := status.Payer; p != nil {
		fmt.Fprintf(&b, "The provider's command %s, in apshell, shows what the payer holds and\nhas spent.\n", termsafe.Line(p.StatusCommand))
	}
	return b.String()
}

func required(yes bool) string {
	if yes {
		return "required"
	}
	return "not required"
}

// nodeText is a node as the consent and the header show it.
func nodeText(node apdeployapp.NodeStatus) string {
	switch node.Code {
	case apdeployapp.NodeOK:
		return fmt.Sprintf("%s  %s, agent changes %s", node.Node, termsafe.Line(node.NodeRole), termsafe.Line(node.AgentChanges))
	case apdeployapp.NodeNotAgent:
		return fmt.Sprintf("%s  %s, holds this key as %s, not an agent's", node.Node, termsafe.Line(node.NodeRole), termsafe.Line(node.Role))
	}
	return fmt.Sprintf("%s  %s", node.Node, node.Code)
}

// spendText is what a session has spent against its cap, in the payer's
// units, or nothing for a provider without a payer.
func spendText(spend apdeployapp.ChatSpend, turn uint64, payer *jsonrpc.ProviderPayer) string {
	if payer == nil {
		return ""
	}
	units := func(n uint64) string { return modelask.AmountText(strconv.FormatUint(n, 10), payer.Decimals) }
	text := fmt.Sprintf("turn %s · session %s / %s %s", units(turn), units(spend.Amount), units(spend.Cap), termsafe.Line(payer.Asset))
	switch {
	case spend.Estimated:
		text += " (an estimate: /cost says why)"
	case spend.Reserved() > 0:
		text += fmt.Sprintf(" (%s charged, the rest reserved until settled)", units(spend.Charged))
	}
	if spend.Balance != "" {
		text += " · payer held " + modelask.AmountText(spend.Balance, payer.Decimals) + " at the last read"
	}
	return text
}

// costText is what /cost shows.
func costText(spend apdeployapp.ChatSpend, payer *jsonrpc.ProviderPayer) string {
	if payer == nil {
		return "The provider names no payer, so this chat counts no spend and has no cap."
	}
	units := func(n string) string {
		return modelask.AmountText(n, payer.Decimals) + " " + termsafe.Line(payer.Asset)
	}
	text := fmt.Sprintf("This chat counts %s against its cap of %s.", units(strconv.FormatUint(spend.Amount, 10)), units(strconv.FormatUint(spend.Cap, 10)))
	if spend.Unsettled {
		text += fmt.Sprintf(" Its turns' receipts charged %s; the other %s is still reserved in the escrow for turns whose settle has not been seen to land, and counts until it is, since until then the escrow may still pay up to the reserve.",
			units(strconv.FormatUint(spend.Charged, 10)), units(strconv.FormatUint(spend.Reserved(), 10)))
	}
	if spend.Estimated {
		text += " A turn that failed before the provider said what it cost is counted at the payer's per-ask limit, so this is an estimate."
	}
	text += fmt.Sprintf("\nThe payer %s on %s may spend %s a turn and %s a day.", payer.Address, termsafe.Line(payer.Network), units(payer.PerAskLimit), units(payer.DailyLimit))
	known := *payer
	known.Balance, known.SpentToday = spend.Balance, spend.SpentToday
	if funds := modelask.PayerFundsText(&known); funds != "" {
		text += " It " + funds + ", as the provider last said."
	}
	return text + fmt.Sprintf(" `%s` in apshell shows its balance and today's spend.", termsafe.Line(payer.StatusCommand))
}

// endText is why the session ended, for the person.
func endText(err error) string {
	switch {
	case errors.Is(err, apdeployapp.ErrChatSpent):
		return "The chat has spent its cap, so it ends here. Start a new one to go on: what was done is in the workspace and on the nodes."
	case errors.Is(err, apdeployapp.ErrChatTooLarge):
		return "The conversation is too large to send, so the chat ends here. Start a new one to go on: what was done is in the workspace and on the nodes, where deployment_status reads it again."
	}
	return termsafe.Line(err.Error())
}

// turnEndText is why a turn ended without an answer, or nothing.
func turnEndText(provider string, result *modelask.Result) string {
	switch result.End {
	case modelask.Answered:
		return ""
	case modelask.Interrupted:
		text := "Turn cancelled."
		var cancelled *manager.CompleteCancelledError
		if errors.As(result.Err, &cancelled) && cancelled.Unconfirmed() {
			text += " " + termsafe.Line(provider) + " did not confirm the model turn's cancel and was stopped: the turn may have been charged."
		}
		return text
	case modelask.ProviderFailed:
		text := fmt.Sprintf("%s failed (%s): %s", termsafe.Line(provider), termsafe.Line(result.Failure.Kind), termsafe.Line(result.Failure.Message))
		if result.BillingErr != nil {
			text += " Its billing could not be counted: " + termsafe.Line(result.BillingErr.Error())
		}
		return text
	case modelask.ProviderError:
		return fmt.Sprintf("%s failed: %s", termsafe.Line(provider), termsafe.Line(result.Err.Error()))
	case modelask.InvalidReply:
		return "Turn stopped: the model's reply was invalid: " + termsafe.Line(result.Err.Error())
	}
	return "Turn stopped: " + termsafe.Line(result.Err.Error())
}

// callTarget is what a call acts on, from its arguments, for its line.
func callTarget(args map[string]any) string {
	var parts []string
	for _, name := range []string{"node", "file", "path", "selector", "id", "key_type", "label"} {
		if value, ok := args[name].(string); ok && value != "" {
			parts = append(parts, value)
		}
	}
	if files, ok := args["files"].([]any); ok {
		for _, file := range files {
			if file, ok := file.(map[string]any); ok {
				if path, ok := file["path"].(string); ok {
					parts = append(parts, path)
				}
			}
		}
	}
	if paths, ok := args["paths"].([]any); ok {
		for _, path := range paths {
			if path, ok := path.(string); ok {
				parts = append(parts, path)
			}
		}
	}
	return termsafe.Line(strings.Join(parts, ", "))
}

// toolText is the text of a tool's MCP result, and whether it failed.
func toolText(result string) (string, bool) {
	var decoded struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if json.Unmarshal([]byte(result), &decoded) != nil || len(decoded.Content) != 1 {
		return result, false
	}
	return decoded.Content[0].Text, decoded.IsError
}

// callOutcome is a finished call's outcome in a few words: the error's
// code, a deployment's state, or the result's size.
func callOutcome(result string) string {
	text, failed := toolText(result)
	var fields struct {
		Code   string            `json:"code"`
		State  string            `json:"state"`
		Writes []json.RawMessage `json:"writes"`
	}
	_ = json.Unmarshal([]byte(text), &fields)
	switch {
	case failed && fields.Code != "":
		return "failed: " + termsafe.Line(fields.Code)
	case failed:
		return "failed"
	case fields.State != "":
		return termsafe.Line(fields.State)
	case fields.Writes != nil:
		return count(len(fields.Writes), "write")
	}
	return fmt.Sprintf("%.1f KiB", float64(len(text))/1024)
}

// callSteps is what a call's result asks of people: the next steps of an
// apply or a status, and a status's human steps, in the command line's
// words, escaped.
func callSteps(name, result string) string {
	text, failed := toolText(result)
	if failed {
		return ""
	}
	var next []apdeployapp.NextStep
	var b bytes.Buffer
	switch name {
	case "deployment_apply":
		var apply apdeployapp.ApplyResult
		if json.Unmarshal([]byte(text), &apply) == nil {
			next = apply.Next
		}
	case "deployment_status":
		var status apdeployapp.DeploymentStatus
		if json.Unmarshal([]byte(text), &status) == nil {
			next = status.Next
			renderHumanSteps(&b, status)
		}
	}
	lines := make([]string, len(next), len(next)+1)
	for i, step := range next {
		lines[i] = nextText(step)
	}
	if b.Len() > 0 {
		lines = append(lines, strings.TrimSpace(b.String()))
	}
	return termsafe.Lines(strings.Join(lines, "\n"))
}

// statusText is a deployment's status as the command line prints it.
func statusText(status apdeployapp.DeploymentStatus) string {
	var b bytes.Buffer
	renderDeploymentStatus(&b, status)
	return termsafe.Lines(strings.TrimRight(b.String(), "\n"))
}

// argsText is a call's arguments as one line, for an expanded call.
func argsText(args map[string]any) string {
	// Arguments decoded from JSON always marshal.
	data, _ := json.Marshal(args)
	return termsafe.Line(string(data))
}
