// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// FullText is what a person is told of a full conversation.
const FullText = "The chat is full and takes no more messages. /save writes it to a file; /clear empties it, so you can go on."

// ContextText is what a chat's status line shows of ContextUsed.
func ContextText(used int) string {
	if used >= 100 {
		return "chat full: /clear to go on"
	}
	return fmt.Sprintf("context %d%%", used)
}

var (
	// ErrConsentNeeded is a turn that the person's consent does not cover:
	// the provider's settings or the chat's scope are not those agreed to.
	ErrConsentNeeded = errors.New("the chat's settings are not the ones agreed to")
	// ErrChatFull is a message to a conversation that has reached what a
	// request may carry: it is not sent, and none is until Clear.
	ErrChatFull = errors.New("the chat is full")
	// ErrMessageTooLarge is a message that would make the conversation too
	// large to send: it is not sent, and a shorter one may be.
	ErrMessageTooLarge = errors.New("the message is too large to send")
)

// Host is what a conversation's host gives it, read again for each turn:
// where its tools act now, and the tools a turn in that scope offers.
type Host[S Scope[S]] interface {
	Scope() (S, error)
	Tools(scope S) (ToolExecutor, error)
}

// Conversation is a chat between a person and a model over a host's
// tools. Each of the person's turns is one ask of the provider's, under its
// own ask ID and the host's prompt and limits; the conversation is kept
// between them until Clear, which it needs once it fills a request.
// What its turns spend is bounded by the provider's own caps. It is used by
// one goroutine at a time.
type Conversation[S Scope[S]] struct {
	provider Provider
	system   string
	limits   Limits

	consent *Consent[S]
	history []jsonrpc.ChatMessage
	// log is what the transcript keeps: every turn, those history keeps
	// nothing of among them, with the host's notes.
	log []loggedMessage
	// full is a conversation that has reached what a request may carry.
	full bool
}

// NewConversation is a conversation through provider, under the host's
// prompt system and limits.
func NewConversation[S Scope[S]](provider Provider, system string, limits Limits) *Conversation[S] {
	return &Conversation[S]{provider: provider, system: system, limits: limits}
}

// Consent is what the person must agree to before the next turn, the
// host's scope and the provider's settings read now, or nil when they have,
// or when the conversation is full, so that no turn can come next.
func (c *Conversation[S]) Consent(ctx context.Context, host Host[S]) (*Consent[S], error) {
	if c.full {
		return nil, nil
	}
	status, err := c.provider.Status(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := host.Scope()
	if err != nil {
		return nil, err
	}
	if c.consent != nil && c.consent.Covers(scope, status) {
		return nil, nil
	}
	return &Consent[S]{Scope: scope, Status: *status}, nil
}

// Agree records the person's consent to what Consent showed them.
func (c *Conversation[S]) Agree(consent *Consent[S]) {
	c.consent = consent
}

// Clear forgets the conversation, its transcript too, so the next message
// starts a new one. The person's consent stands.
func (c *Conversation[S]) Clear() {
	c.history, c.log, c.full = nil, nil, false
}

// Payer is the provider's payer, as its status reports it now, with the
// balance it last read, or nil for a provider that names none. It sends
// nothing to the model.
func (c *Conversation[S]) Payer(ctx context.Context) (*jsonrpc.ProviderPayer, error) {
	status, err := c.provider.Status(ctx)
	if err != nil {
		return nil, err
	}
	return status.Payer, nil
}

// Turn is one of the person's turns as it ended.
type Turn struct {
	Result *Result
	// Dropped reports a turn that ended before the model added anything
	// the host kept, which keeps nothing of it, the person's message
	// included.
	Dropped bool
	// Full reports that the turn filled the conversation, which takes no
	// message until Clear.
	Full bool
}

// Send gives the model the person's text, under the consent given, and
// runs its calls through the host's tools until it answers or the turn
// ends. observe, when set, is told of the turn as it goes. Send refuses,
// sending nothing, a turn that consent does not cover (ErrConsentNeeded),
// a message that would make the conversation too large to send
// (ErrMessageTooLarge), and any message once it is full (ErrChatFull). A turn
// cancelled before anything was sent ends as Interrupted. A turn whose
// call changed the scope ends as Stopped with the host's error: the
// consent stays, and no longer covers the scope, so the next turn is
// refused until the person agrees again.
func (c *Conversation[S]) Send(ctx context.Context, text string, host Host[S], observe func(Event)) (*Turn, error) {
	if c.full {
		return nil, ErrChatFull
	}
	status, err := c.provider.Status(ctx)
	if err != nil && ctx.Err() != nil {
		turn := &Turn{Result: &Result{End: Interrupted, Err: err}, Dropped: true}
		c.record(text, turn)
		return turn, nil
	}
	if err != nil {
		return nil, err
	}
	scope, err := host.Scope()
	if err != nil {
		return nil, err
	}
	if c.consent == nil || !c.consent.Covers(scope, status) {
		return nil, ErrConsentNeeded
	}
	tools, err := host.Tools(scope)
	if err != nil {
		return nil, err
	}
	ask := c.ask(status, tools, observe)
	history := append(slices.Clip(c.history), TextMessage("user", text))
	if size := ask.RequestSize(history); size > jsonrpc.MaxCompleteBytes {
		return nil, fmt.Errorf("%w: with it the conversation is %d KiB, over the %d KiB a request may carry", ErrMessageTooLarge, size>>10, jsonrpc.MaxCompleteBytes>>10)
	}
	result, err := ask.Run(ctx, history)
	if err != nil {
		return nil, err
	}
	turn := &Turn{Result: result, Dropped: len(result.History) == len(c.history)}
	c.record(text, turn)
	c.full = result.End == TooLarge || ask.RequestSize(c.history) >= jsonrpc.MaxCompleteBytes
	turn.Full = c.full
	return turn, nil
}

func (c *Conversation[S]) ask(status *jsonrpc.ProviderStatus, tools ToolExecutor, observe func(Event)) Ask {
	return Ask{Provider: c.provider, Status: status, Tools: tools, System: c.system, Limits: c.limits, Observe: observe}
}

// ContextUsed is how much of a request the conversation takes, in percent,
// before the model adds to it, with the tools the host offers under the
// scope agreed to: 100 for a full one.
func (c *Conversation[S]) ContextUsed(host Host[S]) int {
	if c.full {
		return 100
	}
	if c.consent == nil {
		return 0
	}
	tools, err := host.Tools(c.consent.Scope)
	if err != nil {
		return 0
	}
	return c.ask(&c.consent.Status, tools, nil).RequestSize(c.history) * 100 / jsonrpc.MaxCompleteBytes
}
