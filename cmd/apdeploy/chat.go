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
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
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
	Send(ctx context.Context, text string, observe func(modelask.Event), agree apdeployapp.AgreeFunc) (*apdeployapp.ChatTurn, error)
	Payer(ctx context.Context) (*jsonrpc.ProviderPayer, error)
	ContextUsed() int
	Clear()
	DeploymentStatus(ctx context.Context, file string) (apdeployapp.DeploymentStatus, error)
	SaveTranscript(now time.Time) (string, error)
}

var _ chatEngine = (*apdeployapp.Chat)(nil)

// chatOptions are the chat command's flags.
type chatOptions struct {
	workspace string
	plain     bool
}

// runChat talks with the first model provider plugin of the client data
// directory dir over the tools of workspace, in the chat window, or line by line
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
	host, err := apdeployapp.OpenModelHost(dir)
	if err != nil {
		return fail(stderr, err)
	}
	defer host.Close()
	session := newChatSession(apdeployapp.NewChat(host.Provider(), host.Name, tools), host.Name, host.PassedOver)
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

func (s *chatSession) Send(ctx context.Context, text string, io chatui.TurnIO) (*chatui.Turn, error) {
	turn, err := s.chat.Send(ctx, text, io.Observe, func(ctx context.Context, proposal apdeployapp.Proposal) (bool, error) {
		return io.Ask(ctx, question(proposal))
	})
	switch {
	case errors.Is(err, modelask.ErrConsentNeeded):
		return nil, fmt.Errorf("%w: %w", chatui.ErrConsentNeeded, err)
	case errors.Is(err, modelask.ErrChatFull):
		return &chatui.Turn{Notices: []string{"Not sent. " + modelask.FullText}}, nil
	case errors.Is(err, modelask.ErrMessageTooLarge):
		return &chatui.Turn{Notices: []string{"Not sent: " + termsafe.Line(err.Error()) + ". Send less at a time, or /clear the chat."}}, nil
	case err != nil:
		return nil, err
	}
	used := s.chat.ContextUsed()
	s.mu.Lock()
	s.contextUsed = used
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
	if turn.Full {
		shown.Notices = append(shown.Notices, modelask.FullText+" What was done is in the workspace and on the nodes, where the model can read it again.")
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

// StatusLine is how much of a request the conversation takes.
func (s *chatSession) StatusLine() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return modelask.ContextText(s.contextUsed)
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
	case finished == nil:
		return view
	default:
		view.Outcome = callOutcome(finished.Result)
		view.Steps = callSteps(finished.Name, started.Args, finished.Result)
	}
	if finished != nil {
		text, _ := toolText(finished.Result)
		view.Detail = "arguments " + argsText(started.Args) + "\n" + termsafe.Lines(text)
	}
	return view
}

// Clear forgets the conversation, for the next message to start anew.
func (s *chatSession) Clear() {
	s.chat.Clear()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.contextUsed = 0
}

// Commands are what the person may type instead of a message. None asks
// the model, and none costs anything.
func (s *chatSession) Commands() []chatui.Command {
	return []chatui.Command{
		{Name: "/status", Usage: "/status [FILE]  where the deployment of FILE stands, as apdeploy status says; without FILE, that of the workspace's network file, or deployment.yaml", Run: s.status},
		{Name: "/balance", Usage: "/balance  what the provider's payer holds, and its caps", Run: s.balance, AfterEnd: true},
		{Name: "/save", Usage: "/save  write the conversation to a new chat-<time>.md in the workspace, mode 0600", Run: s.save, AfterEnd: true},
	}
}

func (s *chatSession) status(ctx context.Context, arg string) string {
	status, err := s.chat.DeploymentStatus(ctx, arg)
	var parts []string
	if status.State != "" {
		parts = append(parts, statusText(status))
	}
	if err != nil {
		parts = append(parts, termsafe.Line(err.Error()))
	}
	return strings.Join(parts, "\n")
}

func (s *chatSession) balance(ctx context.Context, _ string) string {
	payer, err := s.chat.Payer(ctx)
	if err != nil {
		return "The provider's status could not be read: " + termsafe.Line(err.Error())
	}
	return modelask.PayerText(payer)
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
		fmt.Fprintf(&b, "  balance    %s\n", modelask.BalanceRead(p))
	} else {
		b.WriteString("  payer      none named\n")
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
		b.WriteString("  nodes      none: add one in apshell with endpoints create\n")
	}
	b.WriteString(`
Everything the model reads leaves this machine for the provider: what you
type, the workspace's files, apshell's aliases and sets with their
addresses, and each node's inventory, policies and status. The model acts as
this agent: it reads the nodes, writes the workspace's files and, once you
say yes, generates keys and files changes for the nodes' operators. apdeploy
shows you the file, what it means and the plan before it asks. The model
never signs. Text it reads from a node or a file can steer it.
`)
	if !status.TEERequired {
		b.WriteString(`The provider does not require TEE attestation, so the machine that runs the
model could read all of it. Require it in the provider's settings, in
apshell, before you go on with anything private.
`)
	}
	if p := status.Payer; p != nil {
		fmt.Fprintf(&b, "/balance shows what the payer holds; the provider's command %s, in\napshell, shows more.\n", termsafe.Line(p.StatusCommand))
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
		return fmt.Sprintf("%s failed (%s): %s", termsafe.Line(provider), termsafe.Line(result.Failure.Kind), termsafe.Line(result.Failure.Message))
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

// callSteps is what a person is to read of a call: each network file it wrote,
// or what its result asks of people, the next steps of an apply or a status and
// a status's human steps, in the command line's words. It is escaped.
func callSteps(name string, args map[string]any, result string) string {
	text, failed := toolText(result)
	if failed {
		return ""
	}
	var next []apdeployapp.NextStep
	var b bytes.Buffer
	switch name {
	case "write_files":
		return writtenNetworks(args)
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

// writtenNetworks are the network files a write_files call wrote, whole.
func writtenNetworks(args map[string]any) string {
	var b strings.Builder
	files, _ := args["files"].([]any)
	for _, file := range files {
		file, _ := file.(map[string]any)
		path, _ := file["path"].(string)
		content, _ := file["content"].(string)
		if apdeployapp.IsNetworkFile(path) {
			fmt.Fprintf(&b, "%s:\n\n%s\n", path, numbered(content))
		}
	}
	return termsafe.Lines(strings.TrimRight(b.String(), "\n"))
}

// quoteWidth is the most cells a numbered line takes: what the chat window's
// question box holds at its narrowest, 80 columns.
const quoteWidth = 76

// numbered is a file's text, escaped, with its number before each line, so that
// no line of it can pass for apdeploy's own words around it. A long line is
// broken here: what the terminal wrapped would go on with no mark.
func numbered(content string) string {
	var out []string
	for i, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		line = strings.ReplaceAll(termsafe.Lines(strings.TrimSuffix(line, "\r")), "\t", "    ")
		mark := fmt.Sprintf("%4d | ", i+1)
		for _, part := range strings.Split(ansi.Hardwrap(line, quoteWidth-len(mark), true), "\n") {
			out = append(out, strings.TrimRight(mark+part, " "))
			mark = strings.Repeat(" ", len(mark)-2) + "> "
		}
	}
	return strings.Join(out, "\n")
}

// question is what the person is asked before the model's call writes on a node:
// the files as they are, what a network file means, and the plan. chatui escapes
// the whole.
func question(p apdeployapp.Proposal) chatui.Question {
	var b bytes.Buffer
	if len(p.Aliases) > 0 {
		writeln(&b, "New names for apshell")
		renderAliases(&b, p.Aliases)
		return chatui.Question{Text: b.String(), Prompt: "Save them as aliases? [y/N] "}
	}
	if p.Arguments != nil {
		writef(&b, "The model asks to run %s on %s, %s, with:\n\n", p.Tool, p.Node.Name, termsafe.Line(p.Node.URL))
		writeJSON(&b, p.Arguments)
		if p.Subject != "" {
			writef(&b, "\nIt is %s.\n", termsafe.Line(p.Subject))
		}
	} else {
		writef(&b, "The model asks to apply %s.\n", p.File)
	}
	for _, file := range p.Files {
		writef(&b, "\n%s, whole:\n\n%s\n", file.Path, numbered(file.Content))
	}
	if p.Network != nil {
		writeln(&b, "\nWhat it means\n")
		renderDescription(&b, *p.Network)
	}
	if len(p.Policies) > 0 {
		writeln(&b, "\nWhat the policies mean")
	}
	for _, policy := range p.Policies {
		writef(&b, "\n%s\n%s\n", policy.Path, strings.TrimRight(termsafe.Lines(policy.Explanation), "\n"))
	}
	if p.Plan == nil {
		return chatui.Question{Text: b.String(), Prompt: "Do it? [y/N] ", FromTop: true}
	}
	writeln(&b, "")
	plan := *p.Plan
	if p.Network != nil {
		// They are in what it means.
		plan.Names = nil
	}
	renderPlanAs(&b, "What an apply would do", plan)
	return chatui.Question{Text: b.String(), Prompt: fmt.Sprintf("Apply %s as shown? [y/N] ", p.File), FromTop: true}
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
