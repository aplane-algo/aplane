// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// fakemodel is a model provider plugin whose model follows a script, so
// that a test can drive a host's chat through the real plugin manager
// without a model. It reads script.json from its directory: the model's
// turns, each what it says and the tools it calls, and the payer it names,
// if any. A turn that calls no tool is its answer. With a payer every turn
// is billed what it costs, settled, under a verified receipt, as a paid
// provider bills it; no payment is made.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// script is the model's turns, and its payer.
type script struct {
	Payer *jsonrpc.ProviderPayer `json:"payer"`
	Steps []step                 `json:"steps"`
}

// step is one model turn of the script. Cost is what it is billed, in base
// units of the payer's asset.
type step struct {
	Say   string `json:"say"`
	Calls []struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"calls"`
	Cost string `json:"cost"`
}

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonrpc.Error  `json:"error,omitempty"`
}

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "fakemodel:", err)
		os.Exit(1)
	}
}

func run() error {
	data, err := os.ReadFile("script.json")
	if err != nil {
		return err
	}
	var script script
	if err := json.Unmarshal(data, &script); err != nil {
		return fmt.Errorf("script.json: %w", err)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 64<<20)
	out := json.NewEncoder(os.Stdout)
	made := 0
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			return err
		}
		reply := response{JSONRPC: jsonrpc.Version, ID: req.ID}
		switch req.Method {
		case jsonrpc.MethodInitialize:
			reply.Result = jsonrpc.InitializeResult{Success: true, Protocol: jsonrpc.PluginProtocol}
		case jsonrpc.MethodProviderStatus:
			reply.Result = jsonrpc.ProviderStatus{Model: "scripted", SettingsRevision: "1", TEERequired: true, Payer: script.Payer}
		case jsonrpc.MethodComplete:
			if len(script.Steps) == 0 {
				reply.Result = jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureFailed, Message: "the script is at its end"}}
				break
			}
			result := turn(script.Steps[0], &made)
			if payer := script.Payer; payer != nil {
				result.Billing = &jsonrpc.ProviderBilling{Asset: payer.Asset, Decimals: payer.Decimals, Reserved: script.Steps[0].Cost,
					TotalDebit: script.Steps[0].Cost, Receipt: jsonrpc.ReceiptVerified, Settlement: jsonrpc.SettlementConfirmed}
			}
			reply.Result = result
			script.Steps = script.Steps[1:]
		case jsonrpc.MethodCancelComplete:
			reply.Result = jsonrpc.CancelCompleteResult{Status: jsonrpc.CancelCompleteAlreadyFinished}
		case jsonrpc.MethodShutdown:
			reply.Result = struct{}{}
			return out.Encode(reply)
		default:
			reply.Error = &jsonrpc.Error{Code: jsonrpc.MethodNotFound, Message: "a model provider answers no " + req.Method}
		}
		if err := out.Encode(reply); err != nil {
			return err
		}
	}
	return in.Err()
}

// turn is the model's reply for s; made counts the calls made so far, for
// their IDs.
func turn(s step, made *int) jsonrpc.CompleteResult {
	message := jsonrpc.ChatMessage{Role: "assistant"}
	if s.Say != "" {
		message.Content = &s.Say
	}
	finish := "stop"
	for _, call := range s.Calls {
		arguments := call.Arguments
		if arguments == nil {
			arguments = map[string]any{}
		}
		// Arguments decoded from JSON always marshal.
		data, _ := json.Marshal(arguments)
		*made++
		message.ToolCalls = append(message.ToolCalls, jsonrpc.ChatToolCall{ID: fmt.Sprintf("call_%d", *made), Type: "function",
			Function: jsonrpc.ChatFunctionCall{Name: call.Name, Arguments: string(data)}})
		finish = "tool_calls"
	}
	return jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{FinishReason: finish, Message: message}}}}
}
