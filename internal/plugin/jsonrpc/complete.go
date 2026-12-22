// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package jsonrpc

import "encoding/json"

// MethodComplete is a host->plugin call to a model provider plugin (a
// manifest with model_provider set) for one model turn of an ask. The
// request and response bodies follow the OpenAI chat-completions shape.
const MethodComplete = "complete"

// MaxCompleteBytes bounds the encoded params of each complete request and
// the encoded result of each response, which leaves their frames far below
// the transport's line limit.
const MaxCompleteBytes = 512 << 10

// CompleteParams asks a model provider for one model turn: round Round of
// the ask AskID, a 128-bit random hex string. Rounds count from one.
// SettingsRevision is the revision of the provider's settings the person
// agreed to; the provider refuses a turn under any other.
type CompleteParams struct {
	AskID            string      `json:"ask_id"`
	Round            int         `json:"round"`
	SettingsRevision string      `json:"settings_revision"`
	Request          ChatRequest `json:"request"`
}

// MethodCancelComplete is a host->plugin call, on the connection of a
// complete call still running, that cancels it: the person cancelled the ask
// or the turn ran past its bound. The provider answers once it has stopped
// starting new work for the turn and recorded what may still be charged; a
// turn it never started or already finished answers already_finished. The
// complete call's late answer is dropped.
const MethodCancelComplete = "cancelComplete"

// CancelCompleteParams names the turn to cancel.
type CancelCompleteParams struct {
	AskID string `json:"ask_id"`
	Round int    `json:"round"`
}

// CancelCompleteResult is the provider's answer to cancelComplete: one of
// the CancelComplete* statuses.
type CancelCompleteResult struct {
	Status string `json:"status"`
}

// The statuses of CancelCompleteResult.
const (
	CancelCompleteCancelled       = "cancelled"
	CancelCompleteAlreadyFinished = "already_finished"
)

// MethodProviderStatus is a host->plugin call, with empty params, for the
// settings a model provider would answer under. The host shows them before
// a person allows asks.
const MethodProviderStatus = "providerStatus"

// ProviderStatus is a model provider's current settings. SettingsRevision
// changes whenever any of them does.
type ProviderStatus struct {
	Model            string `json:"model"`
	SettingsRevision string `json:"settings_revision"`
	RelayRequired    bool   `json:"relay_required"`
	TEERequired      bool   `json:"tee_required"`
	// Payer is the account that pays for inference, for a metered provider.
	Payer *ProviderPayer `json:"payer,omitempty"`
}

// ProviderPayer is the account a metered provider pays from, on its own
// network, and the provider's limits on spending. Amounts are unsigned
// base-10 integer strings in base units of Asset. StatusCommand and
// RecoverCommand are the provider's commands, as a person types them, that
// show what the payer spent and recover its unfinished payments: the host
// shows them when it asks a person to allow asks. Balance, what the payer
// can still spend on asks, and SpentToday, what today's asks count against
// DailyLimit, are what the provider knows of them, and empty when it does
// not know.
type ProviderPayer struct {
	Network        string `json:"network"`
	Address        string `json:"address"`
	Asset          string `json:"asset"`
	Decimals       uint64 `json:"decimals"`
	PerAskLimit    string `json:"per_ask_limit"`
	DailyLimit     string `json:"daily_limit"`
	StatusCommand  string `json:"status_command"`
	RecoverCommand string `json:"recover_command"`
	Balance        string `json:"balance,omitempty"`
	SpentToday     string `json:"spent_today,omitempty"`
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
// instance. Billing is what a response cost; a metered provider reports it
// with every response.
type CompleteResult struct {
	Response *ChatResponse    `json:"response,omitempty"`
	Billing  *ProviderBilling `json:"billing,omitempty"`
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
// the ProviderFailure* constants, the provider's code distinguishing
// failures of a kind, such as a cap refusal from a model's, a message for
// the user and what the turn cost, as far as the provider knows. A metered
// provider's failure carries billing whenever the turn may have cost
// anything: one without it says the turn was refused before it spent.
type ProviderFailure struct {
	Kind    string           `json:"kind"`
	Code    string           `json:"code,omitempty"`
	Message string           `json:"message"`
	Billing *ProviderBilling `json:"billing,omitempty"`
}

// ProviderBilling is what a turn cost, as far as the provider knows.
// Amounts are unsigned base-10 integer strings in base units of Asset; an
// amount not yet known is omitted. TotalDebit is the whole debit, protocol
// fee included.
type ProviderBilling struct {
	Asset          string          `json:"asset"`
	Decimals       uint64          `json:"decimals"`
	Reserved       string          `json:"reserved,omitempty"`
	OperatorCharge string          `json:"operator_charge,omitempty"`
	TotalDebit     string          `json:"total_debit,omitempty"`
	Receipt        string          `json:"receipt,omitempty"`
	Settlement     string          `json:"settlement,omitempty"`
	NetworkFee     *ProviderAmount `json:"network_fee,omitempty"`
}

// ProviderAmount is an amount in base units of Asset.
type ProviderAmount struct {
	Asset    string `json:"asset"`
	Decimals uint64 `json:"decimals"`
	Amount   string `json:"amount"`
}

// ProviderBilling's receipt and settlement states that can accompany a
// usable response from a metered provider.
const (
	ReceiptVerified     = "verified"
	SettlementPending   = "pending"
	SettlementConfirmed = "confirmed"
)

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
