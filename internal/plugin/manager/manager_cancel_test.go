// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// newConversingProvider is a manager running the provider zs over pipes,
// which hands every request to handle in a goroutine of its own, with a
// reply function that answers it, so a turn can wait while a cancel is
// answered. Each request is sent on the returned channel as well.
func newConversingProvider(t *testing.T, handle func(request providerRequest, reply func(any))) (*Manager, <-chan providerRequest) {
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

	received := make(chan providerRequest, 8)
	var writeMu sync.Mutex
	encoder := json.NewEncoder(serverToClientWriter)
	go func() {
		decoder := json.NewDecoder(clientToServerReader)
		for {
			var request struct {
				jsonrpc.Request
				Params json.RawMessage `json:"params"`
			}
			if err := decoder.Decode(&request); err != nil {
				return
			}
			got := providerRequest{method: request.Method, params: request.Params}
			received <- got
			id := request.ID
			go handle(got, func(result any) {
				response := jsonrpc.Response{Jsonrpc: jsonrpc.Version, ID: id}
				setResult(&response, result)
				writeMu.Lock()
				defer writeMu.Unlock()
				_ = encoder.Encode(response)
			})
		}
	}()

	m := NewManagerWithDataDir("")
	m.instances["zs"] = instance
	return m, received
}

func shortenComplete(t *testing.T, timeout, grace time.Duration) {
	t.Helper()
	savedTimeout, savedGrace := completeTimeout, cancelGrace
	completeTimeout, cancelGrace = timeout, grace
	t.Cleanup(func() { completeTimeout, cancelGrace = savedTimeout, savedGrace })
}

var testTurn = jsonrpc.CompleteParams{AskID: "89354d71279b469fa52e51f271df68f2", Round: 3, SettingsRevision: "4"}

func answerText(text string) jsonrpc.CompleteResult {
	return jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
		FinishReason: "stop", Message: jsonrpc.ChatMessage{Role: "assistant", Content: &text},
	}}}}
}

// A cancelled ask cancels its turn on the same connection, naming the ask
// and round. The provider's confirmation keeps it running, and the turn's
// late answer is dropped: the next call gets its own.
func TestCompleteCancelsTheTurnOfACancelledAsk(t *testing.T) {
	cancelled := make(chan jsonrpc.CancelCompleteParams, 1)
	answered := make(chan struct{})
	m, received := newConversingProvider(t, func(request providerRequest, reply func(any)) {
		switch request.method {
		case jsonrpc.MethodComplete:
			// Answer only after the cancel, which the host must ignore.
			<-answered
			time.Sleep(50 * time.Millisecond)
			reply(answerText("too late"))
		case jsonrpc.MethodCancelComplete:
			var params jsonrpc.CancelCompleteParams
			_ = json.Unmarshal(request.params, &params)
			reply(jsonrpc.CancelCompleteResult{Status: jsonrpc.CancelCompleteCancelled})
			cancelled <- params
			close(answered)
		case jsonrpc.MethodProviderStatus:
			reply(jsonrpc.ProviderStatus{Model: "after", SettingsRevision: "4"})
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-received
		cancel()
	}()
	result, err := m.Complete(ctx, "zs", testTurn)
	var cancelErr *CompleteCancelledError
	if result != nil || !errors.As(err, &cancelErr) || cancelErr.Unconfirmed() || cancelErr.Status != jsonrpc.CancelCompleteCancelled ||
		!errors.Is(err, context.Canceled) {
		t.Fatalf("Complete() = %+v, %v, want a confirmed cancel of a cancelled ask", result, err)
	}
	if cancelErr.Reply != nil {
		t.Fatalf("Reply = %+v, want the answer after the cancel dropped", cancelErr.Reply)
	}
	if params := <-cancelled; params.AskID != testTurn.AskID || params.Round != testTurn.Round {
		t.Fatalf("cancelComplete params = %+v, want the turn's ask and round", params)
	}
	if running := m.GetRunningPlugins(); len(running) != 1 {
		t.Fatalf("running plugins = %v, want zs kept", running)
	}
	time.Sleep(100 * time.Millisecond)
	status, err := m.ProviderStatus(context.Background(), "zs")
	if err != nil || status.Model != "after" {
		t.Fatalf("ProviderStatus() after the cancel = %+v, %v, want its own answer", status, err)
	}
}

// A provider that answers the cancelled turn before it confirms the cancel,
// as ZeroSignal does, has that answer kept, so its billing counts.
func TestCompleteKeepsTheAnswerOfACancelledTurn(t *testing.T) {
	billing := &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Reserved: "1500"}
	turn := make(chan func(any), 1)
	m, received := newConversingProvider(t, func(request providerRequest, reply func(any)) {
		switch request.method {
		case jsonrpc.MethodComplete:
			turn <- reply
		case jsonrpc.MethodCancelComplete:
			(<-turn)(jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureCancelled, Code: "settle_unseen", Billing: billing}})
			reply(jsonrpc.CancelCompleteResult{Status: jsonrpc.CancelCompleteCancelled})
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-received
		cancel()
	}()
	_, err := m.Complete(ctx, "zs", testTurn)
	var cancelErr *CompleteCancelledError
	if !errors.As(err, &cancelErr) || cancelErr.Status != jsonrpc.CancelCompleteCancelled {
		t.Fatalf("Complete() = %v, want a confirmed cancel", err)
	}
	if reply := cancelErr.CancelledReply(); reply == nil || reply.Failure == nil || *reply.Failure.Billing != *billing {
		t.Fatalf("CancelledReply() = %+v, want the turn's answer with its billing", reply)
	}
}

// A turn past its bound is cancelled the same way.
func TestCompleteCancelsATurnPastItsBound(t *testing.T) {
	shortenComplete(t, 100*time.Millisecond, time.Second)
	m, _ := newConversingProvider(t, func(request providerRequest, reply func(any)) {
		if request.method == jsonrpc.MethodCancelComplete {
			reply(jsonrpc.CancelCompleteResult{Status: jsonrpc.CancelCompleteAlreadyFinished})
		}
	})
	_, err := m.Complete(context.Background(), "zs", testTurn)
	var cancelErr *CompleteCancelledError
	if !errors.As(err, &cancelErr) || cancelErr.Status != jsonrpc.CancelCompleteAlreadyFinished || !errors.Is(err, jsonrpc.ErrRequestTimeout) {
		t.Fatalf("Complete() = %v, want a confirmed cancel after the timeout", err)
	}
	if running := m.GetRunningPlugins(); len(running) != 1 {
		t.Fatalf("running plugins = %v, want zs kept", running)
	}
}

// A provider that does not confirm the cancel within the grace, or answers
// it with a status the host does not know, is stopped, and the turn may
// have been charged.
func TestCompleteStopsAProviderThatDoesNotConfirmTheCancel(t *testing.T) {
	for name, answer := range map[string]func(reply func(any)){
		"silent":         func(func(any)) {},
		"unknown status": func(reply func(any)) { reply(jsonrpc.CancelCompleteResult{Status: "maybe"}) },
	} {
		t.Run(name, func(t *testing.T) {
			shortenComplete(t, time.Minute, 100*time.Millisecond)
			m, received := newConversingProvider(t, func(request providerRequest, reply func(any)) {
				if request.method == jsonrpc.MethodCancelComplete {
					answer(reply)
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				<-received
				cancel()
			}()
			_, err := m.Complete(ctx, "zs", testTurn)
			var cancelErr *CompleteCancelledError
			if !errors.As(err, &cancelErr) || !cancelErr.Unconfirmed() || !strings.Contains(err.Error(), "may have been charged") {
				t.Fatalf("Complete() = %v, want an unconfirmed cancel", err)
			}
			if running := m.GetRunningPlugins(); len(running) != 0 {
				t.Fatalf("running plugins = %v, want zs stopped", running)
			}
		})
	}
}

// A provider that stops reading its input cannot take the cancel either:
// it is stopped at once, not after the grace.
func TestCompleteStopsAProviderThatStoppedReading(t *testing.T) {
	shortenComplete(t, time.Minute, time.Minute)
	serverToClientReader, serverToClientWriter := io.Pipe()
	_, clientToServerWriter := io.Pipe()
	t.Cleanup(func() { _ = serverToClientWriter.Close() })
	instance := &Instance{
		Plugin:  &discovery.Plugin{Manifest: &manifest.Manifest{Name: "zs", ModelProvider: true, Timeout: 1}},
		Client:  jsonrpc.NewClient(serverToClientReader, clientToServerWriter),
		Started: time.Now(),
	}
	instance.Client.Start()
	m := NewManagerWithDataDir("")
	m.instances["zs"] = instance

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := m.Complete(ctx, "zs", testTurn)
	var cancelErr *CompleteCancelledError
	if !errors.As(err, &cancelErr) || !cancelErr.Unconfirmed() || time.Since(start) > 10*time.Second {
		t.Fatalf("Complete() = %v after %v, want an unconfirmed cancel at once", err, time.Since(start))
	}
	if running := m.GetRunningPlugins(); len(running) != 0 {
		t.Fatalf("running plugins = %v, want zs stopped", running)
	}
}

// A provider gets the network at initialize, never the shell's node.
func TestInitializeGivesAProviderTheNetworkOnly(t *testing.T) {
	for _, provider := range []bool{true, false} {
		m, received := newConversingProvider(t, func(_ providerRequest, reply func(any)) {
			reply(jsonrpc.InitializeResult{Success: true, Protocol: jsonrpc.PluginProtocol})
		})
		m.SetConfig("testnet", "http://127.0.0.1:4001", "secret-token")
		instance := m.instances["zs"]
		instance.Plugin.Manifest.ModelProvider = provider
		if err := m.initializePlugin(context.Background(), instance, m.configSnapshot()); err != nil {
			t.Fatalf("initializePlugin() = %v", err)
		}
		var params jsonrpc.InitializeParams
		if err := json.Unmarshal((<-received).params, &params); err != nil {
			t.Fatal(err)
		}
		if params.Network != "testnet" || (params.AlgodURL == "") != provider || (params.AlgodToken == "") != provider {
			t.Fatalf("provider %t initialized with %+v", provider, params)
		}
	}
}
