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
	methodInitialize      = "initialize"
	methodExecute         = "execute"
	methodShutdown        = "shutdown"
	methodProviderStatus  = "providerStatus"
	methodComplete        = "complete"
	methodCancelComplete  = "cancelComplete"
	jsonrpcVersion        = "2.0"
	errCodeParse          = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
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
	} `json:"context"`
}

type executeResult struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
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
	Network     string `json:"network"`
	Address     string `json:"address"`
	Asset       string `json:"asset"`
	Decimals    uint64 `json:"decimals"`
	PerAskLimit string `json:"per_ask_limit"`
	DailyLimit  string `json:"daily_limit"`
}

type completeParams struct {
	AskID            string `json:"ask_id"`
	Round            int    `json:"round"`
	SettingsRevision string `json:"settings_revision"`
}

// completeResult carries a response or a typed failure; until the plugin
// runs model turns (ZS3), only failures.
type completeResult struct {
	Failure *providerFailure `json:"failure,omitempty"`
}

type providerFailure struct {
	Kind    string `json:"kind"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// The failure kinds the host knows.
const (
	failureUnavailable = "unavailable"
	failureRefused     = "refused"
)

type cancelCompleteParams struct {
	AskID string `json:"ask_id"`
	Round int    `json:"round"`
}

type cancelCompleteResult struct {
	Status string `json:"status"`
}

const cancelAlreadyFinished = "already_finished"
