// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import "encoding/json"

// The plugin's side of the aplane-plugin/2 wire contract
// (docs/ARCH_PLUGINS.md): line-delimited JSON-RPC 2.0 over stdin and stdout.
// The plugin is its own module, so it declares the messages it uses.

const pluginProtocol = "aplane-plugin/2"

// The host->plugin methods the plugin answers.
const (
	methodInitialize       = "initialize"
	methodExecute          = "execute"
	methodShutdown         = "shutdown"
	methodProviderStatus   = "providerStatus"
	methodComplete         = "complete"
	methodCancelComplete   = "cancelComplete"
	methodSignTransactions = "signTransactions"
	jsonrpcVersion         = "2.0"
	errCodeParse           = -32700
	errCodeInvalidRequest  = -32600
	errCodeMethodNotFound  = -32601
	errCodeInvalidParams   = -32602
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeParams struct {
	Network string `json:"network"`
}

type initializeResult struct {
	Success  bool   `json:"success"`
	Message  string `json:"message,omitempty"`
	Protocol string `json:"protocol"`
}

type executeParams struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Context struct {
		Network string `json:"network"`
		// Confirmed is the operation the person confirmed, on the host's
		// follow-up of a confirm.
		Confirmed *confirmedOperation `json:"confirmed"`
		// Continuation is the context of the step that asked for this one,
		// on a continuation.
		Continuation map[string]any `json:"continuation"`
	} `json:"context"`
}

type confirmedOperation struct {
	OperationID string `json:"operationId"`
}

type executeResult struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
	// Confirm asks the host to show a settings change or a payer transfer
	// and, on yes, send the command again with the operation.
	Confirm *confirmRequest `json:"confirm,omitempty"`
	// Transactions are a group for the host to review and submit, in
	// GroupMode, with the slots PluginSigners names signed by the plugin.
	Transactions     []transactionIntent `json:"transactions,omitempty"`
	GroupMode        string              `json:"groupMode,omitempty"`
	PluginSigners    []pluginSigner      `json:"pluginSigners,omitempty"`
	RequiresApproval bool                `json:"requiresApproval,omitempty"`
	// Presentation is shown above the group's review, or a confirm's, as
	// the plugin's description of it.
	Presentation *presentation `json:"presentation,omitempty"`
	// Continuation is the step the host runs after the group is confirmed.
	Continuation *continuation `json:"continuation,omitempty"`
}

const (
	intentRaw            = "raw"
	groupModePresignPlan = "presign-plan"
	signerKindCallback   = "plugin-callback"
)

type presentation struct {
	Title   string `json:"title,omitempty"`
	Summary string `json:"summary,omitempty"`
}

type transactionIntent struct {
	Type    string `json:"type"`
	Encoded string `json:"encoded"`
}

type pluginSigner struct {
	Address   string `json:"address"`
	Kind      string `json:"kind"`
	SignerRef string `json:"signerRef"`
}

type continuation struct {
	Command string         `json:"command"`
	Args    []string       `json:"args"`
	Context map[string]any `json:"context"`
	Message string         `json:"message,omitempty"`
}

// signTransactionsParams asks for the plugin's slots of a planned group,
// each over its canonical bytes.
type signTransactionsParams struct {
	Requests []signTransactionRequest `json:"requests"`
}

type signTransactionRequest struct {
	Index     int    `json:"index"`
	Address   string `json:"address"`
	SignerRef string `json:"signerRef"`
	Encoded   string `json:"encoded"`
}

type signTransactionsResult struct {
	Signed []signedTransaction `json:"signed"`
}

type signedTransaction struct {
	Index   int    `json:"index"`
	Encoded string `json:"encoded"`
}

// confirmRequest is a change for the host to confirm: a settings change
// or a transfer from the payer.
type confirmRequest struct {
	OperationID string          `json:"operationId"`
	Settings    *providerStatus `json:"settings,omitempty"`
	Transfer    *payerTransfer  `json:"transfer,omitempty"`
}

// payerTransfer is a transfer from the payer, in base units: microAlgos and
// microUSDC.
type payerTransfer struct {
	Kind     string `json:"kind"`
	To       string `json:"to,omitempty"`
	Algo     string `json:"algo,omitempty"`
	Asset    string `json:"asset,omitempty"`
	Fees     string `json:"fees"`
	CloseAll bool   `json:"closeAll,omitempty"`
	Tickets  int    `json:"tickets,omitempty"`
}

type shutdownResult struct {
	Success bool `json:"success"`
}

// providerStatus is the result of providerStatus.
type providerStatus struct {
	Model            string         `json:"model"`
	SettingsRevision string         `json:"settings_revision"`
	RelayRequired    bool           `json:"relay_required"`
	TEERequired      bool           `json:"tee_required"`
	Payer            *providerPayer `json:"payer,omitempty"`
}

type providerPayer struct {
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

type completeParams struct {
	AskID            string      `json:"ask_id"`
	Round            int         `json:"round"`
	SettingsRevision string      `json:"settings_revision"`
	Request          chatRequest `json:"request"`
}

// completeResult carries exactly one of Response or Failure.
type completeResult struct {
	Response *chatResponse    `json:"response,omitempty"`
	Billing  *providerBilling `json:"billing,omitempty"`
	Failure  *providerFailure `json:"failure,omitempty"`
}

type providerFailure struct {
	Kind    string           `json:"kind"`
	Code    string           `json:"code,omitempty"`
	Message string           `json:"message"`
	Billing *providerBilling `json:"billing,omitempty"`
}

// The failure kinds the host knows.
const (
	failureUnfunded         = "unfunded"
	failureUnavailable      = "unavailable"
	failureRefused          = "refused"
	failureCancelled        = "cancelled"
	failureUnverified       = "unverified"
	failureRecoveryRequired = "recovery_required"
	failureFailed           = "failed"
)

// The receipt and settlement states of a usable response.
const (
	receiptVerified     = "verified"
	settlementPending   = "pending"
	settlementConfirmed = "confirmed"
)

// The chat completion shapes of the host's complete method
// (internal/plugin/jsonrpc/complete.go). Decoding into them, and encoding
// the body from them, forwards nothing else the host sent.
type chatRequest struct {
	Messages []chatMessage `json:"messages"`
	Tools    []chatTool    `json:"tools,omitempty"`
}

type chatMessage struct {
	Role       string         `json:"role"`
	Content    *string        `json:"content"`
	ToolCalls  []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

type chatTool struct {
	Type     string       `json:"type"`
	Function chatFunction `json:"function"`
}

type chatFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type chatToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function chatFunctionCall `json:"function"`
}

type chatFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type chatResponse struct {
	Choices []chatChoice `json:"choices"`
	Usage   *chatUsage   `json:"usage,omitempty"`
}

type chatChoice struct {
	Index        int         `json:"index"`
	FinishReason string      `json:"finish_reason"`
	Message      chatMessage `json:"message"`
}

type chatUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

type providerBilling struct {
	Asset          string          `json:"asset"`
	Decimals       uint64          `json:"decimals"`
	Reserved       string          `json:"reserved,omitempty"`
	OperatorCharge string          `json:"operator_charge,omitempty"`
	TotalDebit     string          `json:"total_debit,omitempty"`
	Receipt        string          `json:"receipt,omitempty"`
	Settlement     string          `json:"settlement,omitempty"`
	NetworkFee     *providerAmount `json:"network_fee,omitempty"`
}

type providerAmount struct {
	Asset    string `json:"asset"`
	Decimals uint64 `json:"decimals"`
	Amount   string `json:"amount"`
}

type cancelCompleteParams struct {
	AskID string `json:"ask_id"`
	Round int    `json:"round"`
}

type cancelCompleteResult struct {
	Status string `json:"status"`
}

// The statuses of cancelCompleteResult.
const (
	cancelCancelled       = "cancelled"
	cancelAlreadyFinished = "already_finished"
)
