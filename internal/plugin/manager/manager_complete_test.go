// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// A model turn reaches the provider as sent and its reply comes back typed.
// The manifest's timeout, meant for commands, does not bound a turn: this
// provider answers after it has passed.
func TestCompleteRoundTrip(t *testing.T) {
	serverToClientReader, serverToClientWriter := io.Pipe()
	clientToServerReader, clientToServerWriter := io.Pipe()
	instance := &Instance{
		Plugin:  &discovery.Plugin{Manifest: &manifest.Manifest{Name: "zs", ModelProvider: true, Timeout: 1}},
		Client:  jsonrpc.NewClient(serverToClientReader, clientToServerWriter),
		Started: time.Now(),
	}
	instance.Client.Start()

	received := make(chan jsonrpc.CompleteParams, 1)
	go func() {
		decoder := json.NewDecoder(clientToServerReader)
		encoder := json.NewEncoder(serverToClientWriter)
		var request struct {
			jsonrpc.Request
			Params jsonrpc.CompleteParams `json:"params"`
		}
		if err := decoder.Decode(&request); err != nil || request.Method != jsonrpc.MethodComplete {
			_ = serverToClientWriter.Close()
			return
		}
		received <- request.Params
		time.Sleep(1500 * time.Millisecond)
		text := "Alice has 5 ALGO."
		response := jsonrpc.Response{Jsonrpc: jsonrpc.Version, ID: request.ID}
		setResult(&response, jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
			FinishReason: "stop",
			Message:      jsonrpc.ChatMessage{Role: "assistant", Content: &text},
		}}}})
		_ = encoder.Encode(response)
	}()

	m := NewManagerWithDataDir("")
	m.instances["zs"] = instance
	question := "How much ALGO does alice have?"
	result, err := m.Complete(context.Background(), "zs", jsonrpc.CompleteParams{
		AskID:   "89354d71279b469fa52e51f271df68f2",
		Round:   1,
		Request: jsonrpc.ChatRequest{Messages: []jsonrpc.ChatMessage{{Role: "user", Content: &question}}},
	})
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	params := <-received
	if params.AskID != "89354d71279b469fa52e51f271df68f2" || params.Round != 1 || *params.Request.Messages[0].Content != question {
		t.Fatalf("the provider received %+v", params)
	}
	if result.Response == nil || len(result.Response.Choices) != 1 || *result.Response.Choices[0].Message.Content != "Alice has 5 ALGO." {
		t.Fatalf("Complete() = %+v, want the provider's answer", result)
	}
}
