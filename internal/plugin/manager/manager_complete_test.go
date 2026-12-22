// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// providerRequest is one request a provider received: its method and
// params.
type providerRequest struct {
	method string
	params json.RawMessage
}

// newProviderManager is a manager running the provider zs, whose manifest
// timeout is a second, over pipes: the provider answers its first request
// with answer's result, and the request is sent on received.
func newProviderManager(t *testing.T, answer func(providerRequest) any) (*Manager, <-chan providerRequest) {
	t.Helper()
	serverToClientReader, serverToClientWriter := io.Pipe()
	clientToServerReader, clientToServerWriter := io.Pipe()
	instance := &Instance{
		Plugin:  &discovery.Plugin{Manifest: &manifest.Manifest{Name: "zs", ModelProvider: true, Timeout: 1}},
		Client:  jsonrpc.NewClient(serverToClientReader, clientToServerWriter),
		Started: time.Now(),
	}
	instance.Client.Start()
	t.Cleanup(func() {
		_ = serverToClientWriter.Close()
		_ = clientToServerReader.Close()
	})

	received := make(chan providerRequest, 1)
	go func() {
		var request struct {
			jsonrpc.Request
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(clientToServerReader).Decode(&request); err != nil {
			_ = serverToClientWriter.Close()
			return
		}
		got := providerRequest{method: request.Method, params: request.Params}
		received <- got
		response := jsonrpc.Response{Jsonrpc: jsonrpc.Version, ID: request.ID}
		setResult(&response, answer(got))
		_ = json.NewEncoder(serverToClientWriter).Encode(response)
	}()

	m := NewManagerWithDataDir("")
	m.instances["zs"] = instance
	return m, received
}

// A model turn reaches the provider as sent and its reply comes back typed.
// The manifest's timeout, meant for commands, does not bound a turn: this
// provider answers after it has passed.
func TestCompleteRoundTrip(t *testing.T) {
	m, received := newProviderManager(t, func(providerRequest) any {
		time.Sleep(1500 * time.Millisecond)
		text := "Alice has 5 ALGO."
		return jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
			FinishReason: "stop",
			Message:      jsonrpc.ChatMessage{Role: "assistant", Content: &text},
		}}}, Billing: &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified}}
	})
	question := "How much ALGO does alice have?"
	result, err := m.Complete(context.Background(), "zs", jsonrpc.CompleteParams{
		AskID:            "89354d71279b469fa52e51f271df68f2",
		Round:            1,
		SettingsRevision: "4",
		Request:          jsonrpc.ChatRequest{Messages: []jsonrpc.ChatMessage{{Role: "user", Content: &question}}},
	})
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	request := <-received
	var params jsonrpc.CompleteParams
	if err := json.Unmarshal(request.params, &params); err != nil || request.method != jsonrpc.MethodComplete {
		t.Fatalf("the provider received %s %s", request.method, request.params)
	}
	if params.AskID != "89354d71279b469fa52e51f271df68f2" || params.Round != 1 || params.SettingsRevision != "4" ||
		*params.Request.Messages[0].Content != question {
		t.Fatalf("the provider received %+v", params)
	}
	if result.Response == nil || len(result.Response.Choices) != 1 || *result.Response.Choices[0].Message.Content != "Alice has 5 ALGO." {
		t.Fatalf("Complete() = %+v, want the provider's answer", result)
	}
	if result.Billing == nil || result.Billing.Receipt != jsonrpc.ReceiptVerified {
		t.Fatalf("Complete() billing = %+v, want the provider's", result.Billing)
	}
}

// A reply over the bound is not read, and the instance is kept: the call
// itself worked.
func TestCompleteRefusesALargeReply(t *testing.T) {
	m, _ := newProviderManager(t, func(providerRequest) any {
		text := strings.Repeat("x", jsonrpc.MaxCompleteBytes)
		return jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
			FinishReason: "stop",
			Message:      jsonrpc.ChatMessage{Role: "assistant", Content: &text},
		}}}}
	})
	result, err := m.Complete(context.Background(), "zs", jsonrpc.CompleteParams{AskID: "a", Round: 1})
	if !errors.Is(err, ErrCompleteTooLarge) || result != nil {
		t.Fatalf("Complete() = %v, %v, want ErrCompleteTooLarge", result, err)
	}
	if running := m.GetRunningPlugins(); len(running) != 1 {
		t.Fatalf("running plugins = %v, want zs kept", running)
	}
}

// The provider's status is asked for with empty params and comes back
// typed.
func TestProviderStatusRoundTrip(t *testing.T) {
	m, received := newProviderManager(t, func(providerRequest) any {
		return jsonrpc.ProviderStatus{Model: "qwen-tools", SettingsRevision: "4", TEERequired: true,
			Payer: &jsonrpc.ProviderPayer{Network: "mainnet", Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}}
	})
	status, err := m.ProviderStatus(context.Background(), "zs")
	if err != nil {
		t.Fatalf("ProviderStatus() error = %v", err)
	}
	request := <-received
	if request.method != jsonrpc.MethodProviderStatus || string(request.params) != "{}" {
		t.Fatalf("the provider received %s %s, want providerStatus {}", request.method, request.params)
	}
	if status.Model != "qwen-tools" || status.SettingsRevision != "4" || !status.TEERequired || status.Payer == nil || status.Payer.PerAskLimit != "500000" {
		t.Fatalf("ProviderStatus() = %+v", status)
	}
}
