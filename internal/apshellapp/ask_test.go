// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
	"github.com/aplane-algo/aplane/internal/signerclient"
)

// answeringProvider answers every round in text and records the requests
// it was sent.
type answeringProvider struct {
	answer   string
	requests []jsonrpc.CompleteParams
}

func (p *answeringProvider) Status(context.Context) (*jsonrpc.ProviderStatus, error) {
	return &jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "7"}, nil
}

func (p *answeringProvider) Complete(_ context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	p.requests = append(p.requests, params)
	text := p.answer
	return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
		FinishReason: "stop", Message: jsonrpc.ChatMessage{Role: "assistant", Content: &text},
	}}}}, nil
}

// manualTools offers mcp_manual alone.
type manualTools struct{}

func (manualTools) Tools() []jsonrpc.ChatTool {
	return []jsonrpc.ChatTool{{Type: "function", Function: jsonrpc.ChatFunction{Name: "mcp_manual", Parameters: json.RawMessage(`{"type":"object","properties":{}}`)}}}
}

func (manualTools) Call(context.Context, string, map[string]any) (string, error) {
	return "the manual", nil
}

func (manualTools) Unsent(string, int, int) (string, bool) {
	return "", false
}

// An ask sends apshell's prompt, then the question alone.
func TestAskAnswersInOneRound(t *testing.T) {
	provider := &answeringProvider{answer: "Alice has 5 ALGO."}
	status, _ := provider.Status(context.Background())
	result, err := RunAsk(context.Background(), provider, status, manualTools{}, "How much ALGO does alice have?")
	if err != nil {
		t.Fatalf("RunAsk() error = %v", err)
	}
	if result.End != modelask.Answered || result.Answer != "Alice has 5 ALGO." || len(provider.requests) != 1 || result.Calls != 0 {
		t.Fatalf("result = %+v, want the answer after one round", result)
	}
	request := provider.requests[0]
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.AskID) || request.AskID != result.ID || request.Round != 1 {
		t.Fatalf("request ask_id %q round %d, want the result's 128-bit hex ID and round 1", request.AskID, request.Round)
	}
	messages := request.Request.Messages
	if len(messages) != 2 || messages[0].Role != "system" || *messages[0].Content != askSystemPrompt ||
		messages[1].Role != "user" || *messages[1].Content != "How much ALGO does alice have?" {
		t.Fatalf("messages = %+v, want the system prompt and the question", messages)
	}
	if len(request.Request.Tools) != 1 {
		t.Fatalf("tools = %d, want the executor's 1", len(request.Request.Tools))
	}
}

// The answer ends the ask and the next starts afresh, so a question in it
// can never be answered: the model is told not to ask one.
func TestAskTellsTheModelThePersonCannotReply(t *testing.T) {
	for _, want := range []string{
		"The person cannot reply to you.",
		"next ask starts without this conversation",
		"never ask them a question or for confirmation",
		"say what is missing",
	} {
		if !strings.Contains(askSystemPrompt, want) {
			t.Errorf("system prompt lacks %q", want)
		}
	}
}

func providerPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, ModelProvider: true, Commands: []manifest.Command{{Name: name}}}}
}

func ordinaryPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, Commands: []manifest.Command{{Name: name}}}}
}

func TestSelectModelProviderTakesTheFirst(t *testing.T) {
	if _, _, err := (&App{}).SelectModelProvider(); !errors.Is(err, modelask.ErrNoProvider) {
		t.Fatalf("SelectModelProvider() with no plugins = %v, want ErrNoProvider", err)
	}

	app := &App{Plugins: &fakePluginRuntime{plugins: []*discovery.Plugin{ordinaryPlugin("swap")}}}
	if _, _, err := app.SelectModelProvider(); !errors.Is(err, modelask.ErrNoProvider) {
		t.Fatalf("SelectModelProvider() with no provider = %v, want ErrNoProvider", err)
	}

	app.Plugins = &fakePluginRuntime{plugins: []*discovery.Plugin{ordinaryPlugin("swap"), providerPlugin("zs")}}
	if plugin, _, err := app.SelectModelProvider(); err != nil || plugin.Manifest.Name != "zs" {
		t.Fatalf("SelectModelProvider() = %v, %v, want zs", plugin, err)
	}

	app.Plugins = &fakePluginRuntime{plugins: []*discovery.Plugin{providerPlugin("zs"), ordinaryPlugin("swap"), providerPlugin("other")}}
	if plugin, others, err := app.SelectModelProvider(); err != nil || plugin.Manifest.Name != "zs" || len(others) != 1 || others[0] != "other" {
		t.Fatalf("SelectModelProvider() with two providers = %v, %v, %v, want zs over other", plugin, others, err)
	}

	if got := AgentPlugins([]*discovery.Plugin{providerPlugin("zs"), ordinaryPlugin("swap")}); len(got) != 1 || got[0].Manifest.Name != "swap" {
		t.Fatalf("AgentPlugins() = %v, want swap alone", got)
	}
}

func TestAskScopeChangeNamesWhatChanged(t *testing.T) {
	from := AskScope{Provider: "zs", Network: "testnet", Signer: "host:22", Connected: true, Plugins: []string{"swap"}}
	if err := from.Changed(from); err != nil {
		t.Fatalf("Changed(same) = %v, want nil", err)
	}
	to := from
	to.Network = "mainnet"
	to.Plugins = []string{"lend", "swap"}
	var changed *AskScopeChangedError
	err := from.Changed(to)
	if !errors.As(err, &changed) || !strings.Contains(err.Error(), "network testnet to mainnet") || !strings.Contains(err.Error(), "plugins [swap] to [lend, swap]") {
		t.Fatalf("Changed() = %v, want the network and plugin changes", err)
	}
}

// The scope names the signer the shell is connected to, not the one the
// configuration names, so switching signers between asks asks again.
func TestAskScopeNamesTheConnectedSigner(t *testing.T) {
	app := newEndpointTestApp(t, t.TempDir())
	app.eng.Connection.SignerClient = signerclient.NewSignerClient("http://127.0.0.1:1")
	app.eng.Connection.ConnectionTarget = "alpha (ssh:2201)"
	first := app.AskScope("zs")
	app.eng.Connection.ConnectionTarget = "beta (ssh:2202)"
	second := app.AskScope("zs")
	if first.Signer != "alpha (ssh:2201)" || second.Signer != "beta (ssh:2202)" || !first.Connected {
		t.Fatalf("scopes = %+v, %+v, want each connected target", first, second)
	}
	if first.Equal(second) {
		t.Fatal("two signers gave the same scope")
	}
	app.eng.Connection.SignerClient = nil
	app.eng.Connection.ConnectionTarget = ""
	if off := app.AskScope("zs"); off.Connected || off.Signer != "" {
		t.Fatalf("disconnected scope = %+v, want no signer", off)
	}
}

// Consent given in one scope does not cover another, whatever the
// provider's settings.
func TestAskConsentCoversItsScopeOnly(t *testing.T) {
	scope := AskScope{Provider: "zs", Network: "testnet"}
	status := jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "7"}
	consent := modelask.Consent[AskScope]{Scope: scope, Status: status}
	if !consent.Covers(scope, &status) {
		t.Fatal("consent does not cover the scope it was given for")
	}
	other := scope
	other.Network = "mainnet"
	if consent.Covers(other, &status) {
		t.Fatal("consent covers a changed network")
	}
}

// apshell's ask keeps the limits it had before the loop moved to modelask.
func TestAskLimitsAreApshells(t *testing.T) {
	if askLimits != (modelask.Limits{Rounds: 20, Calls: 32, CallsPerRound: 4}) {
		t.Fatalf("askLimits = %+v, want 20 rounds, 32 calls, 4 a round and no spend limit", askLimits)
	}
}
