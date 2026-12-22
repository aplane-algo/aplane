// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatLimits bound each of the person's turns: one ask of the provider's.
// Trial runs took up to about 40 calls in a turn.
var chatLimits = modelask.Limits{Rounds: 30, Calls: 48, CallsPerRound: 4}

// DefaultChatSpend is the most a session's model turns may cost, in the
// payer's units, unless the person says otherwise.
const DefaultChatSpend = "1"

// chatSystemPrompt is the host's instruction to the model: the tools'
// instructions, and what differs here from the MCP clients the manual
// describes.
const chatSystemPrompt = `You are the assistant inside apdeploy chat, talking with the person who builds and keeps these APlane nodes. You act only through the tools offered, with an agent's authority on the nodes: you read what they show, generate keys and file changes, and you never sign. A transfer, funding or a rekey is the person's to make, with the commands deployment_status gives them.

` + Instructions + `

Unlike the MCP clients the manual describes:
- The person reads each answer and replies. When something you need is missing or ambiguous, ask them; before you apply a deployment, say what it will do and wait for them to agree.
- Operators decide changes out of band, in apadmin. Tell the person what each operator must do, in the tools' words, then end your answer and wait for them to say it is done. Never call a tool again and again to see whether it is.
- The person can cancel a turn at any time, and the session ends when they leave. What you did stays in the workspace files and on the nodes, where deployment_status reads it again, so a new chat can go on from there.`

var (
	// ErrConsentNeeded is a turn that the person's consent does not cover:
	// the provider's settings or the chat's scope are not those agreed to.
	ErrConsentNeeded = errors.New("the chat's settings are not the ones agreed to")
	// ErrChatSpent ends a session whose turns cost its cap.
	ErrChatSpent = errors.New("the session has spent its cap")
	// ErrChatTooLarge ends a session whose conversation no longer fits in a
	// request.
	ErrChatTooLarge = errors.New("the conversation is too large to send")
	// ErrMessageTooLarge is a message that would make the conversation too
	// large to send: it is not sent, and the session goes on.
	ErrMessageTooLarge = errors.New("the message is too large to send")
)

// ChatScope is what a person agrees to when they allow a chat, beside the
// provider's settings: the provider, the workspace the model's files are
// in, and the nodes its tools reach.
type ChatScope struct {
	Provider  string
	Workspace string
	Nodes     []Node
}

var _ modelask.Scope[ChatScope] = ChatScope{}

// Equal reports whether s and other are the same scope.
func (s ChatScope) Equal(other ChatScope) bool {
	return s.Provider == other.Provider && s.Workspace == other.Workspace && slices.Equal(s.Nodes, other.Nodes)
}

// ChatScopeChangedError is a tool call after which the chat's scope was
// not the one agreed to: the turn ends, and the person is asked again.
type ChatScopeChangedError struct {
	From, To ChatScope
}

func (e *ChatScopeChangedError) Error() string {
	names := func(nodes []Node) string {
		var named []string
		for _, node := range nodes {
			named = append(named, node.Name+" "+node.URL)
		}
		return "[" + strings.Join(named, ", ") + "]"
	}
	return fmt.Sprintf("the nodes changed from %s to %s; agree to the new scope to go on", names(e.From.Nodes), names(e.To.Nodes))
}

// ChatConsent is what a person is shown before a chat's first message
// leaves the machine, and whenever it changes.
type ChatConsent struct {
	Scope  ChatScope
	Status jsonrpc.ProviderStatus
	// Nodes are each node's status as it answered when consent was asked.
	Nodes []NodeStatus
	// Cap is the most the session's turns may cost, in base units of the
	// payer's asset, with a payer.
	Cap uint64
}

// Chat is one conversation between a person and a model over apdeploy's
// tools. Each person's turn is one ask of the provider's, under its own
// ask ID and limits; the conversation is kept between them, and the
// session ends when its turns have cost its cap or it no longer fits in
// a request.
type Chat struct {
	provider modelask.Provider
	name     string
	tools    *Toolset
	maxSpend string

	consent *modelask.Consent[ChatScope]
	cap     uint64
	history []jsonrpc.ChatMessage
	// notes are the positions in history of the host's notes in the
	// model's place, which say how a turn ended.
	notes map[int]bool
	spent modelask.Spend
	// payer is the payer as the provider last reported it.
	payer *jsonrpc.ProviderPayer
	ended error
}

// NewChat is a chat with the model provider plugin name, through provider,
// over tools, whose turns may cost maxSpend in the payer's units.
func NewChat(provider modelask.Provider, name string, tools *Toolset, maxSpend string) *Chat {
	return &Chat{provider: provider, name: name, tools: tools, maxSpend: maxSpend}
}

// scope is the chat's scope as it is now.
func (c *Chat) scope() (ChatScope, error) {
	nodes, err := c.tools.agent.Nodes()
	if err != nil {
		return ChatScope{}, err
	}
	return ChatScope{Provider: c.name, Workspace: c.tools.dir, Nodes: nodes}, nil
}

// Consent is what the person must agree to before the next turn, or nil
// when they have. It reads the provider's settings, and when they must be
// agreed to, every node's status.
func (c *Chat) Consent(ctx context.Context) (*ChatConsent, error) {
	if c.ended != nil {
		return nil, c.ended
	}
	status, err := c.provider.Status(ctx)
	if err != nil {
		return nil, err
	}
	c.payer = status.Payer
	scope, err := c.scope()
	if err != nil {
		return nil, err
	}
	if c.consent != nil && c.consent.Covers(scope, status) {
		return nil, nil
	}
	consent := &ChatConsent{Scope: scope, Status: *status}
	if status.Payer != nil {
		if consent.Cap, err = modelask.ParseAmount(c.maxSpend, status.Payer.Decimals); err != nil {
			return nil, fmt.Errorf("the session cap: %w", err)
		}
		if consent.Cap == 0 {
			return nil, errors.New("the session cap is 0, which allows no turn")
		}
	}
	nodes, err := c.tools.agent.Status(ctx, StatusRequest{})
	if err != nil {
		return nil, err
	}
	consent.Nodes = nodes.Nodes
	return consent, nil
}

// Agree records the person's consent to what Consent showed them.
func (c *Chat) Agree(consent *ChatConsent) {
	c.consent = &modelask.Consent[ChatScope]{Scope: consent.Scope, Status: consent.Status}
	c.cap = consent.Cap
}

// ChatTurn is one of the person's turns as it ended.
type ChatTurn struct {
	Result *modelask.Result
	// Dropped reports a turn that ended before the model replied, which
	// keeps nothing of it, the person's message included.
	Dropped bool
	// Ended is why the session ended with the turn, or nil when it goes on:
	// ErrChatSpent or ErrChatTooLarge.
	Ended error
	// ScopeChanged is the change that ended the turn: the person is asked
	// to agree again before the next.
	ScopeChanged *ChatScopeChangedError
}

// Send gives the model the person's text, under the consent given, and
// runs its calls until it answers or the turn ends. observe, when set, is
// told of the turn as it goes. Send refuses, sending nothing, a turn that
// consent does not cover (ErrConsentNeeded), a message that would make the
// conversation too large to send (ErrMessageTooLarge), and any turn after
// the session ended. A turn cancelled before anything was sent ends as
// Interrupted.
func (c *Chat) Send(ctx context.Context, text string, observe func(modelask.Event)) (*ChatTurn, error) {
	if c.ended != nil {
		return nil, c.ended
	}
	status, err := c.provider.Status(ctx)
	if err != nil && ctx.Err() != nil {
		return &ChatTurn{Result: &modelask.Result{End: modelask.Interrupted, Err: err}, Dropped: true}, nil
	}
	if err != nil {
		return nil, err
	}
	c.payer = status.Payer
	scope, err := c.scope()
	if err != nil {
		return nil, err
	}
	if c.consent == nil || !c.consent.Covers(scope, status) {
		return nil, ErrConsentNeeded
	}
	ask := c.ask(status, scope, observe)
	history := append(slices.Clip(c.history), modelask.TextMessage("user", text))
	// The seam for compaction: until then a message that would make the
	// conversation too large is refused, and a turn that grows it too large
	// ends the session.
	if size := ask.RequestSize(history); size > jsonrpc.MaxCompleteBytes {
		return nil, fmt.Errorf("%w: with it the conversation is %d KiB, over the %d KiB a request may carry", ErrMessageTooLarge, size>>10, jsonrpc.MaxCompleteBytes>>10)
	}
	result, err := ask.Run(ctx, history)
	if err != nil {
		return nil, err
	}
	turn := &ChatTurn{Result: result, Dropped: len(result.History) == len(c.history)}
	if result.End != modelask.Answered && !turn.Dropped {
		if c.notes == nil {
			c.notes = make(map[int]bool)
		}
		c.notes[len(result.History)-1] = true
	}
	c.history = result.History
	c.spent = c.spent.Plus(result.Spent)
	switch {
	case result.End == modelask.TooLarge:
		c.ended = ErrChatTooLarge
	case c.cap > 0 && c.spent.Amount >= c.cap:
		c.ended = ErrChatSpent
	}
	// The consent stays: it no longer covers the scope, so the next turn
	// asks again.
	if result.End == modelask.Stopped {
		errors.As(result.Err, &turn.ScopeChanged)
	}
	turn.Ended = c.ended
	return turn, nil
}

func (c *Chat) ask(status *jsonrpc.ProviderStatus, scope ChatScope, observe func(modelask.Event)) modelask.Ask {
	limits := chatLimits
	if c.cap > 0 {
		limits.Spend = c.cap - min(c.spent.Amount, c.cap)
	}
	return modelask.Ask{Provider: c.provider, Status: status, Tools: newChatTools(c, scope), System: chatSystemPrompt, Limits: limits, Observe: observe}
}

// ChatSpend is what a session has spent, and may.
type ChatSpend struct {
	modelask.Spend
	// Cap is in base units of the payer's asset, and 0 for a provider
	// without a payer.
	Cap uint64
	// Balance and SpentToday are the payer's, as the provider last
	// reported them, and empty when it did not know.
	Balance, SpentToday string
}

// Spend is what the session has spent, and may.
func (c *Chat) Spend() ChatSpend {
	spend := ChatSpend{Spend: c.spent, Cap: c.cap}
	if c.payer != nil {
		spend.Balance, spend.SpentToday = c.payer.Balance, c.payer.SpentToday
	}
	return spend
}

// ContextUsed is how much of a request the conversation takes, in percent,
// before the model adds to it.
func (c *Chat) ContextUsed() int {
	if c.consent == nil {
		return 0
	}
	ask := c.ask(&c.consent.Status, c.consent.Scope, nil)
	return ask.RequestSize(c.history) * 100 / jsonrpc.MaxCompleteBytes
}

// DeploymentStatus is where the deployment of file, in the chat's
// workspace, stands: what deployment_status gives, for the person, at no
// cost. It writes nothing.
func (c *Chat) DeploymentStatus(ctx context.Context, file string) (DeploymentStatus, error) {
	c.tools.mu.Lock()
	defer c.tools.mu.Unlock()
	return c.tools.agent.deploymentStatus(ctx, c.tools.workspace.forTool(), file, "")
}
