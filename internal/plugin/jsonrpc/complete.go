// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package jsonrpc

import "encoding/json"

// MethodComplete is a host->plugin call to a model provider plugin (a
// manifest with model_provider set) for one model turn of an ask. The
// request and response bodies follow the OpenAI chat-completions shape.
const MethodComplete = "complete"

// CompleteParams asks a model provider for one model turn: round Round of
// the ask AskID, a 128-bit random hex string. Rounds count from one.
type CompleteParams struct {
	AskID   string      `json:"ask_id"`
	Round   int         `json:"round"`
	Request ChatRequest `json:"request"`
}

// ChatRequest is the conversation so far and the tools the model may call.
// The provider chooses the model and its routing; the host sends neither.
type ChatRequest struct {
	Messages []ChatMessage `json:"messages"`
	Tools    []ChatTool    `json:"tools,omitempty"`
}

// ChatMessage is one message of a conversation. Content is null on an
// assistant message that only calls tools.
type ChatMessage struct {
	Role       string         `json:"role"`
	Content    *string        `json:"content"`
	ToolCalls  []ChatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

// ChatTool offers the model one function.
type ChatTool struct {
	Type     string       `json:"type"`
	Function ChatFunction `json:"function"`
}

// ChatFunction is a function's name, description and JSON Schema
// parameters.
type ChatFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// ChatToolCall is the model's call of one function. Arguments is a JSON
// object encoded as a string, as the model produced it.
type ChatToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ChatFunctionCall `json:"function"`
}

// ChatFunctionCall names the function a tool call calls and its arguments.
type ChatFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// CompleteResult carries exactly one of Response or Failure. An expected
// failure is a result, not a JSON-RPC error: an error discards the plugin
// instance.
type CompleteResult struct {
	Response *ChatResponse    `json:"response,omitempty"`
	Failure  *ProviderFailure `json:"failure,omitempty"`
}

// ChatResponse is the model's turn.
type ChatResponse struct {
	Choices []ChatChoice `json:"choices"`
	Usage   *ChatUsage   `json:"usage,omitempty"`
}

// ChatChoice is one assistant message and why the model stopped.
type ChatChoice struct {
	Index        int         `json:"index"`
	FinishReason string      `json:"finish_reason"`
	Message      ChatMessage `json:"message"`
}

// ChatUsage is the turn's token counts as the provider reports them.
type ChatUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// ProviderFailure is an expected failure of a model turn: its kind, one of
// the ProviderFailure* constants, and a message for the user.
type ProviderFailure struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// The kinds of ProviderFailure.
const (
	ProviderFailureUnfunded         = "unfunded"
	ProviderFailureUnavailable      = "unavailable"
	ProviderFailureRefused          = "refused"
	ProviderFailureCancelled        = "cancelled"
	ProviderFailureUnverified       = "unverified"
	ProviderFailureRecoveryRequired = "recovery_required"
	ProviderFailureFailed           = "failed"
)
