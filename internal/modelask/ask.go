// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package modelask runs a model over a host's tools. An ask answers a
// person's message: the model may call the host's tools until it answers in
// text, through a model provider plugin. The host supplies its system
// prompt, its limits and its tools; this package checks every reply before
// anything in it runs.
package modelask

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// Provider answers the model turns of an ask.
type Provider interface {
	// Status is the provider's current settings, checked.
	Status(ctx context.Context) (*jsonrpc.ProviderStatus, error)
	// Complete is one model turn. The error of a turn cancelled after the
	// provider answered it has a CancelledReply method that gives the
	// answer, which is not used but whose billing counts.
	Complete(ctx context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
}

// cancelledReply is a turn's error that carries the answer the provider
// gave before the turn's cancel.
type cancelledReply interface {
	CancelledReply() *jsonrpc.CompleteResult
}

// ToolExecutor is the tool surface an ask offers its model.
type ToolExecutor interface {
	// Tools are the functions the model may call.
	Tools() []jsonrpc.ChatTool
	// Call runs one validated call and returns the model-facing result. A
	// non-nil error ends the ask after the call.
	Call(ctx context.Context, name string, args map[string]any) (string, error)
	// Unsent is the model-facing result that replaces name's result of size
	// bytes when it does not fit in the room the conversation has left, if
	// name returns a document, which the model can ask for in smaller parts.
	// Any other result too large ends the ask.
	Unsent(name string, size, room int) (string, bool)
}

// Limits bound one ask. A call can still do several things: these bound
// the conversation, not what it does.
type Limits struct {
	// Rounds is the most model turns; the last offers no tools.
	Rounds int
	// Calls is the most tool calls; once they are spent, the next round
	// offers no tools. A reply may make any number of calls: those past
	// the budget are answered, unrun, as over it.
	Calls int
	// Spend, when set, is the most the ask's model turns may cost, in base
	// units of the payer's asset: once they have, no further round is
	// asked for. The provider's own caps apply whether or not it is set.
	Spend uint64
}

// Ask is how a host asks: through which provider, under which of its
// settings, with which tools, prompt and limits.
type Ask struct {
	Provider Provider
	// Status is the provider's settings the person agreed to. Every turn
	// carries its revision, and a payer in it makes every turn paid.
	Status *jsonrpc.ProviderStatus
	Tools  ToolExecutor
	// System is the host's instruction to the model, sent first in every
	// round and kept out of the history.
	System string
	Limits Limits
	// Observe, when set, is told of the ask's progress as it happens, on
	// the goroutine that runs the ask.
	Observe func(Event)
}

// End is how an ask ended.
type End int

const (
	// Answered is a final answer from the model.
	Answered End = iota + 1
	// Interrupted is the person cancelling the ask.
	Interrupted
	// Stopped is a tool call whose outcome ends the ask.
	Stopped
	// ProviderFailed is a provider's typed failure of a turn.
	ProviderFailed
	// ProviderError is a complete call that failed in transport.
	ProviderError
	// InvalidReply is a model reply the host does not act on.
	InvalidReply
	// TooLarge is a conversation too large to send.
	TooLarge
	// SpendReached is an ask whose turns cost what Limits.Spend allows.
	SpendReached
)

// note is what the host tells the model of a turn that ended so.
func (e End) note() string {
	switch e {
	case Interrupted:
		return "the person cancelled it"
	case Stopped:
		return "the outcome of a tool call ended it"
	case ProviderFailed, ProviderError:
		return "the model provider failed"
	case InvalidReply:
		return "the host refused a reply of yours"
	case TooLarge:
		return "the conversation grew too large"
	case SpendReached:
		return "it cost what the host allows"
	}
	return "it ended"
}

// Result is the host's record of one ask.
type Result struct {
	ID  string
	End End
	// Answer is the model's final text, for Answered.
	Answer string
	// Failure is the provider's failure, for ProviderFailed.
	Failure *jsonrpc.ProviderFailure
	// Err says why the ask ended, for the other ends.
	Err error
	// Calls is the number of tool calls answered, those to a tool the ask
	// does not offer among them.
	Calls int
	// Spent is what the ask's model turns cost.
	Spent Spend
	// Notes are the positions in History of the host's own messages to the
	// model: a note that a reply was cut off, and the note that closes a
	// turn that ended before its answer.
	Notes []int
	// BillingErr is why the billing of the turn that ended the ask could
	// not be counted, for ProviderFailed: the turn is counted as
	// Estimated.
	BillingErr error
	// History is the history the ask was given, then what the ask added:
	// each reply that called tools and the results the model was given,
	// and for Answered the answer. It can always be sent again with the
	// person's next message. An ask that ends before its answer answers
	// each call of its last reply that did not run as not run, keeps no
	// result too large to send, and ends with a note of the host's in the
	// model's place saying how the turn ended, so the person's next message
	// follows the model's, as providers expect. An ask that ended before
	// the model replied keeps no trace of the person's message either, so
	// a cancelled request is never acted on later.
	History []jsonrpc.ChatMessage
}

// Run asks the provider to answer history, the conversation so far ending
// with the person's message, running the model's tool calls until the model
// answers or the ask ends. It fails, before asking, only on a tool whose
// schema it cannot check.
func (a Ask) Run(ctx context.Context, history []jsonrpc.ChatMessage) (*Result, error) {
	offered := a.Tools.Tools()
	schemas, err := parseToolSchemas(offered)
	if err != nil {
		return nil, err
	}
	result := &Result{ID: newAskID()}
	messages := a.run(ctx, result, offered, schemas, a.messages(history))
	result.History = result.closeTurn(messages[1:], len(history))
	return result, nil
}

// messages is history after the host's prompt.
func (a Ask) messages(history []jsonrpc.ChatMessage) []jsonrpc.ChatMessage {
	messages := make([]jsonrpc.ChatMessage, 0, len(history)+1)
	messages = append(messages, TextMessage("system", a.System))
	return append(messages, history...)
}

// RequestSize is the encoded size of the first request an ask over history
// would send, which Run refuses over jsonrpc.MaxCompleteBytes: how much of
// a request the conversation takes before the model adds to it.
func (a Ask) RequestSize(history []jsonrpc.ChatMessage) int {
	return requestSize(jsonrpc.CompleteParams{AskID: strings.Repeat("0", askIDLength), Round: 1, SettingsRevision: a.Status.SettingsRevision,
		Request: jsonrpc.ChatRequest{Messages: a.messages(history), Tools: a.Tools.Tools()}})
}

// closeTurn is history, which the ask over the first given messages of it
// left, made one that can be sent again: see Result.History.
func (r *Result) closeTurn(history []jsonrpc.ChatMessage, given int) []jsonrpc.ChatMessage {
	history = slices.Clip(history)
	if r.End == Answered {
		return history
	}
	if len(history) == given && given > 0 {
		return history[:given-1]
	}
	answered := make(map[string]bool)
	for i := len(history) - 1; i >= 0 && history[i].Role != "user"; i-- {
		if history[i].Role == "tool" {
			answered[history[i].ToolCallID] = true
			continue
		}
		for _, call := range history[i].ToolCalls {
			if !answered[call.ID] {
				history = append(history, toolMessage(call.ID, toolError("This call was not run: the turn ended first.")))
			}
		}
		break
	}
	r.Notes = append(r.Notes, len(history))
	return append(history, TextMessage("assistant", "(The host ended this turn before your answer: "+r.End.note()+".)"))
}

// cutOffNote is the host's word to a model whose reply stopped at the
// output limit. It is the person's role's, as the host's instructions are:
// the cut-off reply is not kept, so the conversation goes on from here.
const cutOffNote = "(From the host, not the person: your last reply was cut off at the model provider's output limit, so nothing in it ran and it was not kept. Write less in one reply: for example, split a long file across several calls.)"

// conversationCallIDs are the IDs of the calls history's replies made: a
// call's ID names its result across the whole conversation.
func conversationCallIDs(history []jsonrpc.ChatMessage) map[string]bool {
	ids := make(map[string]bool)
	for _, message := range history {
		for _, call := range message.ToolCalls {
			ids[call.ID] = true
		}
	}
	return ids
}

// run runs the ask's rounds over messages, which start with the system
// prompt, and returns them as the ask left them.
func (a Ask) run(ctx context.Context, result *Result, offered []jsonrpc.ChatTool, schemas map[string]*toolSchema, messages []jsonrpc.ChatMessage) []jsonrpc.ChatMessage {
	limits := a.Limits
	callIDs := conversationCallIDs(messages)
	for round := 1; round <= limits.Rounds; round++ {
		if ctx.Err() != nil {
			result.end(Interrupted, ctx.Err())
			return messages
		}
		request := jsonrpc.ChatRequest{Messages: messages}
		withTools := round < limits.Rounds && result.Calls < limits.Calls
		if withTools {
			request.Tools = offered
		}
		if limits.Spend > 0 && result.Spent.Amount >= limits.Spend {
			result.end(SpendReached, errors.New("the ask's turns cost what the host allows an ask"))
			return messages
		}
		params := jsonrpc.CompleteParams{AskID: result.ID, Round: round, SettingsRevision: a.Status.SettingsRevision, Request: request}
		if size := requestSize(params); size > jsonrpc.MaxCompleteBytes {
			result.end(TooLarge, fmt.Errorf("the conversation has grown to %d KiB, over the %d KiB a request may carry", size>>10, jsonrpc.MaxCompleteBytes>>10))
			return messages
		}
		a.observe(RoundStarted{Round: round})
		message, cutOff, ok := a.turn(ctx, result, params, withTools)
		if !ok {
			return messages
		}
		if cutOff {
			a.observe(CutOff{Round: round, Calls: len(message.ToolCalls)})
			// messages[0] is the host's prompt, which History leaves out.
			result.Notes = append(result.Notes, len(messages)-1)
			messages = append(messages, TextMessage("user", cutOffNote))
			continue
		}
		messages = append(messages, message)
		if message.Content != nil && strings.TrimSpace(*message.Content) != "" {
			a.observe(Said{Text: *message.Content, Answer: len(message.ToolCalls) == 0})
		}
		if len(message.ToolCalls) == 0 {
			result.End = Answered
			result.Answer = *message.Content
			return messages
		}
		calls, err := validateToolCalls(message.ToolCalls, schemas, callIDs, limits.Calls-result.Calls)
		if err != nil {
			result.end(InvalidReply, err)
			return messages[:len(messages)-1]
		}
		var more bool
		messages, more = a.runCalls(ctx, result, round, offered, schemas, messages, calls)
		if !more {
			return messages
		}
	}
	// The last round offers no tools, so its reply answers or is invalid.
	result.end(InvalidReply, fmt.Errorf("the model gave no answer in %d rounds", limits.Rounds))
	return messages
}

// turn sends one round and returns the model's reply, accepted, and
// whether it was cut off at the output limit, or ends the ask.
func (a Ask) turn(ctx context.Context, result *Result, params jsonrpc.CompleteParams, withTools bool) (jsonrpc.ChatMessage, bool, bool) {
	reply, err := a.Provider.Complete(ctx, params)
	if err != nil {
		var cancelled cancelledReply
		var late *jsonrpc.CompleteResult
		if errors.As(err, &cancelled) {
			late = cancelled.CancelledReply()
		}
		// A turn that fails in transport may still have been charged; a
		// late answer says what it cost.
		_ = a.chargeTurn(result, params.Round, late, late == nil)
		// err says whether the provider confirmed the turn's cancel.
		if ctx.Err() != nil {
			result.end(Interrupted, err)
		} else {
			result.end(ProviderError, err)
		}
		return jsonrpc.ChatMessage{}, false, false
	}
	billingErr := a.chargeTurn(result, params.Round, reply, false)
	message, cutOff, err := acceptReply(reply, withTools)
	if err != nil {
		var failure *providerFailureError
		if errors.As(err, &failure) {
			result.Failure, result.BillingErr = failure.failure, billingErr
			result.end(ProviderFailed, err)
		} else {
			result.end(InvalidReply, err)
		}
		return jsonrpc.ChatMessage{}, false, false
	}
	if billingErr != nil {
		result.end(InvalidReply, billingErr)
		return jsonrpc.ChatMessage{}, false, false
	}
	// No tool runs, and no answer counts, from a paid turn whose receipt
	// the provider did not verify.
	if a.Status.Payer != nil {
		if err := checkPaidTurn(reply.Billing, a.Status.Payer); err != nil {
			result.end(InvalidReply, err)
			return jsonrpc.ChatMessage{}, false, false
		}
	}
	return message, cutOff, true
}

// chargeTurn counts what a paid turn cost, whatever its reply, a failure's
// included, and returns why its billing could not be counted. A turn whose
// cost is not known is counted at the payer's per-ask limit, the most a
// turn may cost: one whose reply was never read (unread), and one whose
// billing was not in the payer's asset. A reply that is read and reports
// no billing says the turn cost nothing.
func (a Ask) chargeTurn(result *Result, round int, reply *jsonrpc.CompleteResult, unread bool) error {
	payer := a.Status.Payer
	if payer == nil {
		return nil
	}
	var billing *jsonrpc.ProviderBilling
	if reply != nil {
		billing = reply.Billing
		if billing == nil && reply.Failure != nil {
			billing = reply.Failure.Billing
		}
	}
	charge, err := chargeOf(billing, payer)
	switch {
	case err != nil:
		err = fmt.Errorf("the provider's billing: %w", err)
		charge = estimate(payer)
	case billing == nil && unread:
		charge = estimate(payer)
	case billing == nil:
		return nil
	}
	result.charge(charge)
	a.observe(Charged{Round: round, Charge: charge})
	return err
}

// runCalls runs a round's validated calls one at a time, adding each
// result to messages, and reports whether the ask goes on.
func (a Ask) runCalls(ctx context.Context, result *Result, round int, offered []jsonrpc.ChatTool, schemas map[string]*toolSchema, messages []jsonrpc.ChatMessage, calls []toolCall) ([]jsonrpc.ChatMessage, bool) {
	for _, call := range calls {
		if ctx.Err() != nil {
			result.end(Interrupted, ctx.Err())
			return messages, false
		}
		var content string
		var stop error
		a.observe(CallStarted{ID: call.id, Name: call.name, Args: call.args, Unknown: call.unknown, Refused: call.refused, OverBudget: call.overBudget})
		switch {
		case call.overBudget:
			content = toolError(fmt.Sprintf("This call was not run: the turn's %d tool calls are spent. Answer with what you have.", a.Limits.Calls))
		case call.unknown:
			content = unknownToolResult(call.name, schemas)
		case call.refused != nil:
			content = toolError(fmt.Sprintf("This call was not run: its arguments do not match the schema of %s: %v. Call it again with arguments that do.", call.name, call.refused))
		default:
			content, stop = a.Tools.Call(ctx, call.name, call.args)
		}
		if !call.overBudget {
			result.Calls++
		}
		next := jsonrpc.CompleteParams{AskID: result.ID, Round: round + 1, SettingsRevision: a.Status.SettingsRevision,
			Request: jsonrpc.ChatRequest{Messages: messages, Tools: offered}}
		message, fits := fitToolResult(next, a.Tools, call, content)
		if !fits {
			// The history is kept, and must stay one that can be sent.
			message = toolMessage(call.id, toolError(fmt.Sprintf("The result of this call, %d KiB, was too large to send, so the turn ended.", len(content)>>10)))
		}
		messages = append(messages, message)
		a.observe(CallFinished{ID: call.id, Name: call.name, Result: content, Stop: stop})
		if stop != nil {
			result.end(Stopped, stop)
			return messages, false
		}
		// The ask cannot go on, so no later call runs for a turn whose
		// results the model would never see.
		if !fits {
			result.end(TooLarge, fmt.Errorf("the result of %s leaves the conversation over the %d KiB a request may carry", call.name, jsonrpc.MaxCompleteBytes>>10))
			return messages, false
		}
	}
	return messages, true
}

func (r *Result) end(end End, err error) {
	r.End = end
	r.Err = err
}

func (r *Result) charge(c Charge) {
	r.Spent = r.Spent.Plus(Spend{Amount: c.Amount, Charged: c.Charged, Unsettled: c.Amount > 0 && !c.Settled, Estimated: c.Estimated})
}

func (a Ask) observe(event Event) {
	if a.Observe != nil {
		a.Observe(event)
	}
}

// askIDLength is the length of an ask's ID: 128 bits in hex.
const askIDLength = 32

func newAskID() string {
	var id [askIDLength / 2]byte
	_, _ = rand.Read(id[:]) // crypto/rand.Read never fails.
	return hex.EncodeToString(id[:])
}

// TextMessage is a chat message of role that says text.
func TextMessage(role, text string) jsonrpc.ChatMessage {
	return jsonrpc.ChatMessage{Role: role, Content: &text}
}

// requestSize is the size of params encoded. Every field is a string, a
// number, raw JSON the host built, or a slice of them, so it always encodes.
func requestSize(params jsonrpc.CompleteParams) int {
	data, _ := json.Marshal(params)
	return len(data)
}

// fitToolResult is call's tool message for the next request, next, which
// holds the conversation before it, and whether that request fits. A
// document that does not fit is replaced by the executor's note, so the
// model can ask for less; any other result is kept whole and does not fit.
func fitToolResult(next jsonrpc.CompleteParams, tools ToolExecutor, call toolCall, content string) (jsonrpc.ChatMessage, bool) {
	message := toolMessage(call.id, content)
	before := requestSize(next)
	messages := append(slices.Clip(next.Request.Messages), message)
	next.Request.Messages = messages
	after := requestSize(next)
	if after <= jsonrpc.MaxCompleteBytes {
		return message, true
	}
	note, ok := tools.Unsent(call.name, after-before, max(jsonrpc.MaxCompleteBytes-before, 0))
	if !ok {
		return message, false
	}
	message.Content = &note
	messages[len(messages)-1] = message
	return message, requestSize(next) <= jsonrpc.MaxCompleteBytes
}

// providerFailureError is a provider's typed failure of a turn.
type providerFailureError struct {
	failure *jsonrpc.ProviderFailure
}

func (e *providerFailureError) Error() string {
	return fmt.Sprintf("%s: %s", e.failure.Kind, e.failure.Message)
}

// acceptReply is the assistant message of a provider's reply: one choice
// that either answers in text or calls tools, and calls them only when
// tools were offered.
func acceptReply(reply *jsonrpc.CompleteResult, toolsOffered bool) (jsonrpc.ChatMessage, bool, error) {
	switch {
	case reply.Failure != nil && reply.Response != nil:
		return jsonrpc.ChatMessage{}, false, errors.New("the provider returned both a response and a failure")
	case reply.Failure != nil:
		return jsonrpc.ChatMessage{}, false, &providerFailureError{failure: reply.Failure}
	case reply.Response == nil:
		return jsonrpc.ChatMessage{}, false, errors.New("the provider returned neither a response nor a failure")
	}
	if len(reply.Response.Choices) != 1 {
		return jsonrpc.ChatMessage{}, false, fmt.Errorf("the reply has %d choices, not one", len(reply.Response.Choices))
	}
	choice := reply.Response.Choices[0]
	message := choice.Message
	if message.Role != "assistant" {
		return jsonrpc.ChatMessage{}, false, fmt.Errorf("the reply's role is %q, not assistant", message.Role)
	}
	// A reply cut off at the output limit, calls or not, is incomplete:
	// nothing in it is acted on, and the model is asked again.
	if choice.FinishReason == finishLength {
		return message, true, nil
	}
	if len(message.ToolCalls) == 0 {
		if choice.FinishReason != "stop" {
			return jsonrpc.ChatMessage{}, false, fmt.Errorf("the model stopped with %q before finishing its answer", choice.FinishReason)
		}
		if message.Content == nil || strings.TrimSpace(*message.Content) == "" {
			return jsonrpc.ChatMessage{}, false, errors.New("the model's answer is empty")
		}
		return message, false, nil
	}
	if choice.FinishReason != "tool_calls" {
		return jsonrpc.ChatMessage{}, false, fmt.Errorf("the reply calls tools but stopped with %q", choice.FinishReason)
	}
	if !toolsOffered {
		return jsonrpc.ChatMessage{}, false, errors.New("the model called tools in the round reserved for its answer")
	}
	return message, false, nil
}

// finishLength is the finish reason of a reply cut off at the output limit.
const finishLength = "length"

// toolCall is a validated call of one tool.
type toolCall struct {
	id   string
	name string
	args map[string]any
	// unknown is a call to a tool the ask does not offer, and refused one
	// whose arguments its tool's schema refuses: neither runs anything.
	unknown bool
	refused error
	// overBudget is a call past what is left of the ask's calls, in the
	// reply's order: it runs nothing and counts against nothing.
	overBudget bool
}

// validateToolCalls checks a reply's whole batch before any call runs:
// its size against the round's and the ask's budgets, and each call's ID,
// function and arguments, which must be a JSON object. A call to a tool
// the ask does not offer, or whose arguments its schema refuses, is not an
// invalid batch: it is answered with an error the model can act on, since
// a name or an argument is the slip a model most often makes, and running
// nothing is safe.
func validateToolCalls(calls []jsonrpc.ChatToolCall, schemas map[string]*toolSchema, seenIDs map[string]bool, remaining int) ([]toolCall, error) {
	batch := make(map[string]bool, len(calls))
	validated := make([]toolCall, len(calls))
	for i, call := range calls {
		if call.ID == "" {
			return nil, fmt.Errorf("tool call %d has no ID", i+1)
		}
		if seenIDs[call.ID] || batch[call.ID] {
			return nil, fmt.Errorf("tool call ID %q is used twice", call.ID)
		}
		batch[call.ID] = true
		if call.Type != "function" {
			return nil, fmt.Errorf("tool call %q has type %q, not function", call.ID, call.Type)
		}
		args, err := objectArguments(call.Function.Arguments)
		if err != nil {
			return nil, fmt.Errorf("tool call %q to %s: %w", call.ID, call.Function.Name, err)
		}
		validated[i] = toolCall{id: call.ID, name: call.Function.Name, args: args, overBudget: i >= remaining}
		schema, ok := schemas[call.Function.Name]
		if !ok {
			validated[i].unknown = true
			continue
		}
		validated[i].refused = schema.checkValue("", args)
	}
	for id := range batch {
		seenIDs[id] = true
	}
	return validated, nil
}

// unknownToolResult is the answer to a call to a tool the ask does not
// offer: a tool's error result naming the tools it does.
func unknownToolResult(name string, schemas map[string]*toolSchema) string {
	return toolError(fmt.Sprintf("There is no tool named %q. The tools are: %s.", name, strings.Join(slices.Sorted(maps.Keys(schemas)), ", ")))
}

// toolError is a tool's error result that says text, as an MCP tool's.
func toolError(text string) string {
	// Strings always marshal.
	content, _ := json.Marshal(map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": true,
	})
	return string(content)
}

func toolMessage(id, content string) jsonrpc.ChatMessage {
	return jsonrpc.ChatMessage{Role: "tool", Content: &content, ToolCallID: id}
}

// objectArguments are a call's arguments, a JSON object and nothing after
// it, its numbers kept as written for the schema to check.
func objectArguments(arguments string) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(arguments))
	decoder.UseNumber()
	var args map[string]any
	if err := decoder.Decode(&args); err != nil || args == nil {
		return nil, errors.New("arguments are not a JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("arguments are not a JSON object")
	}
	return args, nil
}
