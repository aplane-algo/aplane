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
	"maps"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// Provider answers the model turns of an ask.
type Provider interface {
	// Status is the provider's current settings, checked.
	Status(ctx context.Context) (*jsonrpc.ProviderStatus, error)
	Complete(ctx context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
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
	// offers no tools.
	Calls int
	// CallsPerRound is the most calls one reply may make.
	CallsPerRound int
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
)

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
	// History is the history the ask was given, then what the ask added up
	// to where it ended: each reply that called tools and the results the
	// model was given, and for Answered the answer. A history that ends
	// otherwise can end in the middle of a turn.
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
	messages := make([]jsonrpc.ChatMessage, 0, len(history)+1)
	messages = append(messages, TextMessage("system", a.System))
	messages = append(messages, history...)
	result := &Result{ID: newAskID()}
	messages = a.run(ctx, result, offered, schemas, messages)
	result.History = messages[1:]
	return result, nil
}

// run runs the ask's rounds over messages, which start with the system
// prompt, and returns them as the ask left them.
func (a Ask) run(ctx context.Context, result *Result, offered []jsonrpc.ChatTool, schemas map[string]toolSchema, messages []jsonrpc.ChatMessage) []jsonrpc.ChatMessage {
	limits := a.Limits
	callIDs := make(map[string]bool)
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
		params := jsonrpc.CompleteParams{AskID: result.ID, Round: round, SettingsRevision: a.Status.SettingsRevision, Request: request}
		if size := requestSize(params); size > jsonrpc.MaxCompleteBytes {
			result.end(TooLarge, fmt.Errorf("the conversation has grown to %d KiB, over the %d KiB a request may carry", size>>10, jsonrpc.MaxCompleteBytes>>10))
			return messages
		}
		message, ok := a.turn(ctx, result, params, withTools)
		if !ok {
			return messages
		}
		messages = append(messages, message)
		if len(message.ToolCalls) == 0 {
			result.End = Answered
			result.Answer = *message.Content
			return messages
		}
		calls, err := validateToolCalls(message.ToolCalls, schemas, callIDs, limits.CallsPerRound, limits.Calls-result.Calls)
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

// turn sends one round and returns the model's reply, accepted, or ends
// the ask.
func (a Ask) turn(ctx context.Context, result *Result, params jsonrpc.CompleteParams, withTools bool) (jsonrpc.ChatMessage, bool) {
	reply, err := a.Provider.Complete(ctx, params)
	if err != nil {
		// err says whether the provider confirmed the turn's cancel.
		if ctx.Err() != nil {
			result.end(Interrupted, err)
		} else {
			result.end(ProviderError, err)
		}
		return jsonrpc.ChatMessage{}, false
	}
	message, err := acceptReply(reply, withTools)
	if err != nil {
		var failure *providerFailureError
		if errors.As(err, &failure) {
			result.Failure = failure.failure
			result.end(ProviderFailed, err)
		} else {
			result.end(InvalidReply, err)
		}
		return jsonrpc.ChatMessage{}, false
	}
	// No tool runs, and no answer counts, from a paid turn whose receipt
	// the provider did not verify.
	if a.Status.Payer != nil {
		if err := checkPaidTurn(reply.Billing, a.Status.Payer); err != nil {
			result.end(InvalidReply, err)
			return jsonrpc.ChatMessage{}, false
		}
	}
	return message, true
}

// runCalls runs a round's validated calls one at a time, adding each
// result to messages, and reports whether the ask goes on.
func (a Ask) runCalls(ctx context.Context, result *Result, round int, offered []jsonrpc.ChatTool, schemas map[string]toolSchema, messages []jsonrpc.ChatMessage, calls []toolCall) ([]jsonrpc.ChatMessage, bool) {
	for _, call := range calls {
		if ctx.Err() != nil {
			result.end(Interrupted, ctx.Err())
			return messages, false
		}
		var content string
		var stop error
		if call.unknown {
			content = unknownToolResult(call.name, schemas)
		} else {
			content, stop = a.Tools.Call(ctx, call.name, call.args)
		}
		result.Calls++
		next := jsonrpc.CompleteParams{AskID: result.ID, Round: round + 1, SettingsRevision: a.Status.SettingsRevision,
			Request: jsonrpc.ChatRequest{Messages: messages, Tools: offered}}
		message, fits := fitToolResult(next, a.Tools, call, content)
		messages = append(messages, message)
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

func newAskID() string {
	var id [16]byte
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
	message := jsonrpc.ChatMessage{Role: "tool", Content: &content, ToolCallID: call.id}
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
func acceptReply(reply *jsonrpc.CompleteResult, toolsOffered bool) (jsonrpc.ChatMessage, error) {
	switch {
	case reply.Failure != nil && reply.Response != nil:
		return jsonrpc.ChatMessage{}, errors.New("the provider returned both a response and a failure")
	case reply.Failure != nil:
		return jsonrpc.ChatMessage{}, &providerFailureError{failure: reply.Failure}
	case reply.Response == nil:
		return jsonrpc.ChatMessage{}, errors.New("the provider returned neither a response nor a failure")
	}
	if len(reply.Response.Choices) != 1 {
		return jsonrpc.ChatMessage{}, fmt.Errorf("the reply has %d choices, not one", len(reply.Response.Choices))
	}
	choice := reply.Response.Choices[0]
	message := choice.Message
	if message.Role != "assistant" {
		return jsonrpc.ChatMessage{}, fmt.Errorf("the reply's role is %q, not assistant", message.Role)
	}
	if len(message.ToolCalls) == 0 {
		if choice.FinishReason != "stop" {
			return jsonrpc.ChatMessage{}, fmt.Errorf("the model stopped with %q before finishing its answer", choice.FinishReason)
		}
		if message.Content == nil || strings.TrimSpace(*message.Content) == "" {
			return jsonrpc.ChatMessage{}, errors.New("the model's answer is empty")
		}
		return message, nil
	}
	if choice.FinishReason != "tool_calls" {
		return jsonrpc.ChatMessage{}, fmt.Errorf("the reply calls tools but stopped with %q", choice.FinishReason)
	}
	if !toolsOffered {
		return jsonrpc.ChatMessage{}, errors.New("the model called tools in the round reserved for its answer")
	}
	return message, nil
}

// toolCall is a validated call of one tool.
type toolCall struct {
	id   string
	name string
	args map[string]any
	// unknown is a call to a tool the ask does not offer, which runs nothing.
	unknown bool
}

// validateToolCalls checks a reply's whole batch before any call runs:
// its size against the round's and the ask's budgets, and each call's ID,
// function and arguments. A call to a tool the ask does not offer is not
// an invalid batch: it is answered with an error the model can act on,
// since a name is the slip a model most often makes and running nothing is
// safe. Its arguments must still be a JSON object, as every call's must.
func validateToolCalls(calls []jsonrpc.ChatToolCall, schemas map[string]toolSchema, seenIDs map[string]bool, perRound, remaining int) ([]toolCall, error) {
	if len(calls) > perRound {
		return nil, fmt.Errorf("the reply makes %d tool calls; a reply may make %d", len(calls), perRound)
	}
	if len(calls) > remaining {
		return nil, fmt.Errorf("the reply makes %d tool calls; the ask has %d left", len(calls), remaining)
	}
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
		schema, ok := schemas[call.Function.Name]
		if !ok {
			if _, err := objectArguments(call.Function.Arguments); err != nil {
				return nil, fmt.Errorf("tool call %q to %s: %w", call.ID, call.Function.Name, err)
			}
			validated[i] = toolCall{id: call.ID, name: call.Function.Name, unknown: true}
			continue
		}
		args, err := schema.check(call.Function.Arguments)
		if err != nil {
			return nil, fmt.Errorf("tool call %q to %s: %w", call.ID, call.Function.Name, err)
		}
		validated[i] = toolCall{id: call.ID, name: call.Function.Name, args: args}
	}
	for id := range batch {
		seenIDs[id] = true
	}
	return validated, nil
}

// unknownToolResult is the answer to a call to a tool the ask does not
// offer: a tool's error result naming the tools it does.
func unknownToolResult(name string, schemas map[string]toolSchema) string {
	text := fmt.Sprintf("There is no tool named %q. The tools are: %s.", name, strings.Join(slices.Sorted(maps.Keys(schemas)), ", "))
	// Strings always marshal.
	content, _ := json.Marshal(map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": true,
	})
	return string(content)
}

// toolSchema is the part of JSON Schema the hosts' tools use: an object
// of string and boolean properties, some required.
type toolSchema struct {
	Type       string                    `json:"type"`
	Properties map[string]toolSchemaProp `json:"properties"`
	Required   []string                  `json:"required"`
}

type toolSchemaProp struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

func parseToolSchemas(tools []jsonrpc.ChatTool) (map[string]toolSchema, error) {
	schemas := make(map[string]toolSchema, len(tools))
	for _, tool := range tools {
		decoder := json.NewDecoder(strings.NewReader(string(tool.Function.Parameters)))
		decoder.DisallowUnknownFields()
		var schema toolSchema
		if err := decoder.Decode(&schema); err != nil {
			return nil, fmt.Errorf("tool %s: schema: %w", tool.Function.Name, err)
		}
		if schema.Type != "object" {
			return nil, fmt.Errorf("tool %s: schema type %q, not object", tool.Function.Name, schema.Type)
		}
		for name, prop := range schema.Properties {
			if prop.Type != "string" && prop.Type != "boolean" {
				return nil, fmt.Errorf("tool %s: property %s has type %q", tool.Function.Name, name, prop.Type)
			}
		}
		for _, name := range schema.Required {
			if _, ok := schema.Properties[name]; !ok {
				return nil, fmt.Errorf("tool %s: required property %s is not defined", tool.Function.Name, name)
			}
		}
		if _, dup := schemas[tool.Function.Name]; dup {
			return nil, fmt.Errorf("tool %s is defined twice", tool.Function.Name)
		}
		schemas[tool.Function.Name] = schema
	}
	return schemas, nil
}

// objectArguments decodes a call's arguments, which must be a JSON object.
func objectArguments(arguments string) (map[string]any, error) {
	var args map[string]any
	if err := json.Unmarshal([]byte(arguments), &args); err != nil || args == nil {
		return nil, errors.New("arguments are not a JSON object")
	}
	return args, nil
}

// check decodes a call's arguments, a JSON object, and checks them against
// the schema: no unknown or missing properties, and each of its type.
func (s toolSchema) check(arguments string) (map[string]any, error) {
	args, err := objectArguments(arguments)
	if err != nil {
		return nil, err
	}
	for name, value := range args {
		prop, ok := s.Properties[name]
		if !ok {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
		switch prop.Type {
		case "string":
			if _, ok := value.(string); !ok {
				return nil, fmt.Errorf("argument %q is not a string", name)
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				return nil, fmt.Errorf("argument %q is not a boolean", name)
			}
		}
	}
	for _, name := range s.Required {
		if _, ok := args[name]; !ok {
			return nil, fmt.Errorf("missing argument %q", name)
		}
	}
	return args, nil
}
