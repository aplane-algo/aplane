// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestNormalizePluginAddressArgs(t *testing.T) {
	specs := []cmdspec.ArgSpec{
		{Type: cmdspec.ArgTypeAddress},
		{Type: cmdspec.ArgTypeKeyword},
		{Type: cmdspec.ArgTypeFile},
	}
	args := []string{
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaay5hfkq",
		"to",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}

	got, err := normalizePluginAddressArgs(specs, args)
	if err != nil {
		t.Fatalf("normalizePluginAddressArgs() error = %v", err)
	}

	if got[0] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ" {
		t.Fatalf("arg0 = %q, want uppercase address", got[0])
	}
	if got[1] != "to" {
		t.Fatalf("arg1 = %q, want unchanged keyword", got[1])
	}
	if got[2] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("arg2 = %q, want unchanged non-address", got[2])
	}
}

func TestValidatePluginResult(t *testing.T) {
	tests := []struct {
		name     string
		result   *jsonrpc.ExecuteResult
		provider bool
		wantErr  bool
	}{
		{name: "success with txns", result: &jsonrpc.ExecuteResult{Success: true, Transactions: []jsonrpc.TransactionIntent{{Type: "raw"}}}},
		{name: "failure without txns", result: &jsonrpc.ExecuteResult{Success: false, Message: "nope"}},
		{name: "failure with txns", result: &jsonrpc.ExecuteResult{Success: false, Transactions: []jsonrpc.TransactionIntent{{Type: "raw"}}}, wantErr: true},
		{name: "failure with continuation", result: &jsonrpc.ExecuteResult{Success: false, Continuation: &jsonrpc.Continuation{Command: "next"}}, wantErr: true},
		{name: "empty continuation command", result: &jsonrpc.ExecuteResult{Success: true, Continuation: &jsonrpc.Continuation{}}, wantErr: true},
		{name: "nil result", result: nil, wantErr: true},
		{name: "a provider's confirmation", provider: true, result: confirmResult(func(*jsonrpc.ExecuteResult) {})},
		{name: "a confirmation from another plugin", result: confirmResult(func(*jsonrpc.ExecuteResult) {}), wantErr: true},
		{name: "a failed confirmation", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) { r.Success = false }), wantErr: true},
		{name: "a confirmation with transactions", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) {
			r.Transactions = []jsonrpc.TransactionIntent{{Type: "raw"}}
		}), wantErr: true},
		{name: "a confirmation with a continuation", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) {
			r.Continuation = &jsonrpc.Continuation{Command: "next"}
		}), wantErr: true},
		{name: "a confirmation of no change", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) { r.Confirm.Settings = nil }), wantErr: true},
		{name: "a provider's transfer", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) {
			r.Confirm.Settings, r.Confirm.Transfer = nil, &jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferDeposit, Algo: "1", Fees: "2000"}
		})},
		{name: "settings and a transfer at once", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) {
			r.Confirm.Transfer = &jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferDeposit, Algo: "1", Fees: "2000"}
		}), wantErr: true},
		{name: "an empty operation ID", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) { r.Confirm.OperationID = "" }), wantErr: true},
		{name: "an operation ID with a space", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) { r.Confirm.OperationID = "op 1" }), wantErr: true},
		{name: "a long operation ID", provider: true, result: confirmResult(func(r *jsonrpc.ExecuteResult) { r.Confirm.OperationID = strings.Repeat("a", 129) }), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePluginResult(tt.result, tt.provider)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validatePluginResult() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNormalizePluginCommandArgs(t *testing.T) {
	plugin := &discovery.Plugin{
		Manifest: &manifest.Manifest{
			Commands: []manifest.Command{{
				Name: "next",
				ArgSpecs: []cmdspec.ArgSpec{
					{Type: cmdspec.ArgTypeAddress},
					{Type: cmdspec.ArgTypeKeyword},
				},
			}},
		},
	}

	got := normalizePluginCommandArgs(plugin, "next", []string{
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaay5hfkq",
		"to",
	})

	if got[0] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ" {
		t.Fatalf("arg0 = %q, want uppercase address", got[0])
	}
	if got[1] != "to" {
		t.Fatalf("arg1 = %q, want unchanged keyword", got[1])
	}
}

const lowerPluginAddress = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaay5hfkq"

// captureDebugLog sends slog's default logger to a buffer at debug level for
// the rest of the test.
func captureDebugLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	var out bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &out
}

// The manifest loader refuses these specs. Normalization only uppercases
// addresses, so for specs that did not come through the loader it leaves the
// arguments from the unreadable branch on as typed, logs why at debug level,
// and still hands the arguments over.
func TestNormalizePluginArgsPassesArgumentsAtAnUnreadableBranchAsTyped(t *testing.T) {
	upper := strings.ToUpper(lowerPluginAddress)
	addressThen := func(branches ...cmdspec.ArgBranch) []cmdspec.ArgSpec {
		return []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}, {Branches: branches}}
	}
	address := []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}}
	tests := []struct {
		name  string
		specs []cmdspec.ArgSpec
		args  []string
		want  []string
		log   string
	}{
		{
			name:  "negative index",
			specs: addressThen(cmdspec.ArgBranch{When: cmdspec.ArgCondition{Arg: -1, Matches: ""}, Specs: address}),
			args:  []string{lowerPluginAddress, lowerPluginAddress},
			want:  []string{upper, lowerPluginAddress},
			log:   "argument 1: branches[0]: when.arg is -1",
		},
		{
			name:  "matching branch without specs",
			specs: addressThen(cmdspec.ArgBranch{When: cmdspec.ArgCondition{Arg: 0, Matches: ""}}),
			args:  []string{lowerPluginAddress, lowerPluginAddress},
			want:  []string{upper, lowerPluginAddress},
			log:   "specs is empty",
		},
		{
			name:  "pattern that does not compile",
			specs: addressThen(cmdspec.ArgBranch{When: cmdspec.ArgCondition{Arg: 0, Matches: "(a"}, Specs: address}),
			args:  []string{lowerPluginAddress, lowerPluginAddress},
			want:  []string{upper, lowerPluginAddress},
			log:   "when.matches does not compile",
		},
		{
			name: "negative index in a nested branch",
			specs: []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeKeyword}, {Branches: []cmdspec.ArgBranch{{
				When: cmdspec.ArgCondition{Arg: 0, Matches: "^a$"},
				Specs: []cmdspec.ArgSpec{
					{Type: cmdspec.ArgTypeAddress},
					{Branches: []cmdspec.ArgBranch{{When: cmdspec.ArgCondition{Arg: -3, Matches: ""}, Specs: address}}},
				},
			}}}},
			args: []string{"a", lowerPluginAddress, lowerPluginAddress},
			want: []string{"a", upper, lowerPluginAddress},
			log:  "argument 2: branches[0]: when.arg is -3",
		},
		{
			name: "empty branch nested as a branch's first spec",
			specs: []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}, {Branches: []cmdspec.ArgBranch{{
				When:  cmdspec.ArgCondition{Arg: 0, Matches: ""},
				Specs: []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{{When: cmdspec.ArgCondition{Arg: 0, Matches: ""}}}}},
			}}}},
			args: []string{lowerPluginAddress, lowerPluginAddress},
			want: []string{upper, lowerPluginAddress},
			log:  "specs is empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logged := captureDebugLog(t)
			plugin := &discovery.Plugin{Manifest: &manifest.Manifest{
				Name:     "branchy",
				Commands: []manifest.Command{{Name: "go", ArgSpecs: tt.specs}},
			}}
			got := NormalizePluginCommandArgs(plugin, "go", tt.args)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("NormalizePluginCommandArgs() = %q, want %q", got, tt.want)
			}
			for _, want := range []string{"level=DEBUG", "component=plugins", "plugin=branchy", "command=go", tt.log} {
				if !strings.Contains(logged.String(), want) {
					t.Fatalf("log = %q, want it to contain %q", logged.String(), want)
				}
			}
		})
	}
}

// recordingPluginRuntime finds one plugin for every command and records the
// arguments each command is run with.
type recordingPluginRuntime struct {
	fakePluginRuntime
	plugin   *discovery.Plugin
	ran      [][]string
	contexts []jsonrpc.Context
}

func (r *recordingPluginRuntime) FindByCommand(string) (*discovery.Plugin, error) {
	return r.plugin, nil
}

func (r *recordingPluginRuntime) ExecuteCommand(_ context.Context, _, _ string, args []string, pluginContext jsonrpc.Context) (*jsonrpc.ExecuteResult, error) {
	r.ran = append(r.ran, args)
	r.contexts = append(r.contexts, pluginContext)
	return &jsonrpc.ExecuteResult{Success: true}, nil
}

// A plugin command, or a continuation step after earlier steps submitted
// transactions, is not refused for a spec normalization cannot read.
func TestPluginCommandsRunDespiteAnUnreadableBranch(t *testing.T) {
	captureDebugLog(t)
	specs := []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}, {Branches: []cmdspec.ArgBranch{
		{When: cmdspec.ArgCondition{Arg: -1, Matches: ""}, Specs: []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}}},
	}}}
	plugin := &discovery.Plugin{Manifest: &manifest.Manifest{
		Name:     "branchy",
		Commands: []manifest.Command{{Name: "go", ArgSpecs: specs}},
	}}
	plugins := &recordingPluginRuntime{plugin: plugin}
	app := newEndpointTestApp(t, t.TempDir())
	app.Plugins = plugins
	args := []string{lowerPluginAddress, lowerPluginAddress}
	want := []string{strings.ToUpper(lowerPluginAddress), lowerPluginAddress}

	if _, err := app.ExecutePluginCommand(context.Background(), "go", args, false); err != nil {
		t.Fatalf("ExecutePluginCommand() error = %v", err)
	}
	if _, err := app.ContinuePluginCommand(context.Background(), plugin, &jsonrpc.Continuation{Command: "go", Args: args}); err != nil {
		t.Fatalf("ContinuePluginCommand() error = %v", err)
	}
	if len(plugins.ran) != 2 || !slices.Equal(plugins.ran[0], want) || !slices.Equal(plugins.ran[1], want) {
		t.Fatalf("plugin ran with %q, want %q twice", plugins.ran, want)
	}
}

// A branch whose first spec branches again is followed, at any depth.
func TestNormalizePluginArgsFollowsNestedBranches(t *testing.T) {
	address := []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}}
	tests := []struct {
		name  string
		specs []cmdspec.ArgSpec
		args  []string
		at    int
	}{
		{
			name: "after a keyword",
			specs: []cmdspec.ArgSpec{
				{Type: cmdspec.ArgTypeKeyword},
				{Branches: []cmdspec.ArgBranch{{
					When: cmdspec.ArgCondition{Arg: 0, Matches: "^pay$"},
					Specs: []cmdspec.ArgSpec{
						{Type: cmdspec.ArgTypeKeyword},
						{Branches: []cmdspec.ArgBranch{{When: cmdspec.ArgCondition{Arg: 1, Matches: "^to$"}, Specs: address}}},
					},
				}}},
			},
			args: []string{"pay", "to", lowerPluginAddress},
			at:   2,
		},
		{
			name: "as the branch's first spec",
			specs: []cmdspec.ArgSpec{
				{Type: cmdspec.ArgTypeKeyword},
				{Branches: []cmdspec.ArgBranch{{
					When: cmdspec.ArgCondition{Arg: 0, Matches: "^pay$"},
					Specs: []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{
						{When: cmdspec.ArgCondition{Arg: 0, Matches: "^info$"}, Specs: []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeNumber}}},
						{When: cmdspec.ArgCondition{Arg: 0, Matches: "^pay$"}, Specs: address},
					}}},
				}}},
			},
			args: []string{"pay", lowerPluginAddress},
			at:   1,
		},
		{
			name: "three deep at one position",
			specs: []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{{
				When: cmdspec.ArgCondition{Arg: 0, Matches: ""},
				Specs: []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{{
					When:  cmdspec.ArgCondition{Arg: 0, Matches: ""},
					Specs: []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{{When: cmdspec.ArgCondition{Arg: 0, Matches: ""}, Specs: address}}}},
				}}}},
			}}}},
			args: []string{lowerPluginAddress},
			at:   0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizePluginAddressArgs(tt.specs, tt.args)
			if err != nil {
				t.Fatalf("normalizePluginAddressArgs() error = %v", err)
			}
			if got[tt.at] != strings.ToUpper(lowerPluginAddress) {
				t.Fatalf("arg%d = %q, want the nested address uppercased", tt.at, got[tt.at])
			}
		})
	}
}

// FuzzNormalizePluginAddressArgs feeds arbitrary arg_specs and arguments to
// the normalizer: it must never panic, and always hands back every argument.
func FuzzNormalizePluginAddressArgs(f *testing.F) {
	for _, seed := range []struct{ specs, args string }{
		{`[{"type":"address"}]`, "x"},
		{`[{"type":"keyword"},{"branches":[{"when":{"arg":-1,"matches":"^a$"},"specs":[{"type":"address"}]}]}]`, "a b"},
		{`[{"type":"keyword"},{"branches":[{"when":{"arg":0,"matches":"^a$"},"specs":[]}]}]`, "a b c"},
		{`[{"branches":[{"when":{"arg":0,"matches":"("},"specs":[{"type":"address"}]}]}]`, "a"},
		{`[{"branches":[{"when":{"arg":0,"matches":""},"specs":[{"branches":[{"when":{"arg":5,"matches":"."},"specs":[{"type":"address"}]}]}]}]}]`, "a b c d e f g"},
		{`[{"branches":[{"when":{"arg":9223372036854775807,"matches":""},"specs":[{"type":"address"}]}]}]`, "a"},
	} {
		f.Add(seed.specs, seed.args)
	}
	f.Fuzz(func(t *testing.T, specsJSON, argLine string) {
		var specs []cmdspec.ArgSpec
		if err := json.Unmarshal([]byte(specsJSON), &specs); err != nil {
			return
		}
		args := strings.Fields(argLine)
		if got, _ := normalizePluginAddressArgs(specs, args); len(got) != len(args) {
			t.Fatalf("normalizePluginAddressArgs() returned %d args for %d", len(got), len(args))
		}
	})
}

// A model provider's commands administer the provider: they run only from
// a line a person typed, never from a script, MCP, the agent or a
// continuation, and are refused before the plugin is sent anything.
func TestProviderCommandsRunOnlyWhenTyped(t *testing.T) {
	plugin := &discovery.Plugin{Manifest: &manifest.Manifest{
		Name:          "zs",
		ModelProvider: true,
		Networks:      []string{"testnet"},
		Commands:      []manifest.Command{{Name: "zs"}},
	}}
	plugins := &recordingPluginRuntime{plugin: plugin}
	app := newEndpointTestApp(t, t.TempDir())
	app.Plugins = plugins

	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"status"}, false); !errors.Is(err, ErrProviderCommand) {
		t.Fatalf("ExecutePluginCommand() not typed = %v, want ErrProviderCommand", err)
	}
	if _, err := app.ContinuePluginCommand(context.Background(), plugin, &jsonrpc.Continuation{Command: "zs"}); !errors.Is(err, ErrProviderCommand) {
		t.Fatalf("ContinuePluginCommand() = %v, want ErrProviderCommand", err)
	}
	if len(plugins.ran) != 0 {
		t.Fatalf("plugin ran %q, want nothing sent", plugins.ran)
	}
	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"status"}, true); err != nil {
		t.Fatalf("ExecutePluginCommand() typed = %v, want it run", err)
	}
	if len(plugins.ran) != 1 {
		t.Fatalf("plugin ran %q, want the typed command", plugins.ran)
	}
}

// A provider's command gets the network and its operands, with address
// operands resolved here to accounts the signer can sign for; no accounts,
// assets or aliases. An ordinary plugin still gets the whole context.
func TestProviderCommandsGetTheNetworkAndCheckedOperands(t *testing.T) {
	held, rekeyed, foreign := types.Address{1}.String(), types.Address{4}.String(), types.Address{9}.String()
	eng := engine.NewEngine("testnet")
	if err := eng.PopulateSignerCache([]signerapi.KeyInfo{{Address: held, KeyType: "native.ed25519", AuthorizationKind: "ed25519"}}); err != nil {
		t.Fatalf("PopulateSignerCache() error = %v", err)
	}
	eng.AliasCache.Aliases = map[string]string{"alice": held, "vault": rekeyed, "bob": foreign}
	eng.AuthCache.AuthAddresses = map[string]string{rekeyed: held}
	app := New(eng, config.DefaultConfig(), t.TempDir())
	specs := []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeKeyword}, {Type: cmdspec.ArgTypeNumber}, {Type: cmdspec.ArgTypeAddress}}
	provider := &discovery.Plugin{Manifest: &manifest.Manifest{
		Name: "zs", ModelProvider: true, Networks: []string{"testnet"},
		Commands: []manifest.Command{{Name: "zs", ArgSpecs: specs}},
	}}
	plugins := &recordingPluginRuntime{plugin: provider}
	app.Plugins = plugins

	for _, source := range []string{"alice", "vault", strings.ToLower(held)} {
		if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"fund", "5", source}, true); err != nil {
			t.Fatalf("zs fund 5 %s = %v", source, err)
		}
	}
	want := [][]string{{"fund", "5", held}, {"fund", "5", rekeyed}, {"fund", "5", held}}
	if !reflect.DeepEqual(plugins.ran, want) {
		t.Fatalf("operands = %q, want %q", plugins.ran, want)
	}
	for _, sent := range plugins.contexts {
		if !reflect.DeepEqual(sent, jsonrpc.Context{Network: "testnet"}) {
			t.Fatalf("context = %+v, want the network alone", sent)
		}
	}

	var operandErr *ProviderOperandError
	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"fund", "5", "bob"}, true); !errors.As(err, &operandErr) || operandErr.Address != foreign {
		t.Fatalf("zs fund 5 bob = %v, want a ProviderOperandError for bob", err)
	}
	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"fund", "5", "nobody"}, true); err == nil {
		t.Fatal("zs fund 5 nobody ran")
	}
	if len(plugins.ran) != len(want) {
		t.Fatalf("plugin ran %q, want the refused commands kept from it", plugins.ran)
	}

	// An unreadable spec cannot be checked, so it refuses the command.
	provider.Manifest.Commands[0].ArgSpecs = []cmdspec.ArgSpec{{Branches: []cmdspec.ArgBranch{
		{When: cmdspec.ArgCondition{Arg: 0, Matches: "("}, Specs: []cmdspec.ArgSpec{{Type: cmdspec.ArgTypeAddress}}},
	}}}
	if _, err := app.ExecutePluginCommand(context.Background(), "zs", []string{"bob"}, true); err == nil || len(plugins.ran) != len(want) {
		t.Fatalf("an unreadable spec = %v, want the command refused", err)
	}

	// An ordinary plugin keeps the whole context.
	ordinary := &recordingPluginRuntime{plugin: &discovery.Plugin{Manifest: &manifest.Manifest{
		Name: "weather", Networks: []string{"testnet"}, Commands: []manifest.Command{{Name: "weather"}},
	}}}
	app.Plugins = ordinary
	if _, err := app.ExecutePluginCommand(context.Background(), "weather", nil, false); err != nil {
		t.Fatalf("weather = %v", err)
	}
	if sent := ordinary.contexts[0]; sent.AddressMap["alice"] != held || len(sent.Accounts) == 0 {
		t.Fatalf("ordinary context = %+v, want accounts and aliases", sent)
	}
}

// confirmResult is a provider's request to confirm a settings change, as
// edit leaves it.
func confirmResult(edit func(*jsonrpc.ExecuteResult)) *jsonrpc.ExecuteResult {
	r := &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: "op-1", Settings: &jsonrpc.ProviderStatus{Model: "m", SettingsRevision: "2"}}}
	edit(r)
	return r
}
