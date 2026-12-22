// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/zs"
)

// fakeRegistry is node discovery over a fixed set of operators.
type fakeRegistry struct {
	models    []string
	operators []zs.Operator
	details   []inject.OperatorDetailsModel
}

func (r fakeRegistry) Operators(context.Context, string) ([]zs.Operator, error) { return nil, nil }
func (r fakeRegistry) Resolve(context.Context, uint64, uint64) (zs.Operator, error) {
	return zs.Operator{}, nil
}
func (r fakeRegistry) AllModels(context.Context) []string                  { return r.models }
func (r fakeRegistry) AllBuiltinTools(context.Context) []zs.BuiltinToolDef { return nil }
func (r fakeRegistry) AllModelDetails(context.Context) []inject.OperatorDetailsModel {
	return r.details
}
func (r fakeRegistry) AllNodeVersions(context.Context) []string   { return nil }
func (r fakeRegistry) AllOperators(context.Context) []zs.Operator { return r.operators }
func (r fakeRegistry) ReprobeEphemeral(_ context.Context, op zs.Operator) (zs.Operator, bool) {
	return op, true
}
func (r fakeRegistry) RecordModelDemand(string) {}

var _ zs.RegistryProvider = fakeRegistry{}

const hostileModel = "evil\x1b[2J\u202e"

func testRegistry() fakeRegistry {
	return fakeRegistry{
		models: []string{"qwen3-coder", defaultModel, hostileModel, "flux-edit"},
		operators: []zs.Operator{
			{ID: 1, NodeID: 1, Models: []string{defaultModel, "qwen3-coder", "flux-edit"}},
			{ID: 2, NodeID: 1, Models: []string{defaultModel}},
			{ID: 3, NodeID: 1, Models: []string{defaultModel}, Staging: true},
			{ID: 4, NodeID: 1, Models: []string{hostileModel}},
		},
		details: []inject.OperatorDetailsModel{
			{ID: defaultModel, ContextWindow: 131072, MaxOutputTokens: 32768, OutputModalities: []string{"text"}},
			{ID: "flux-edit", OutputModalities: []string{"image"}},
		},
	}
}

// modelServer is a settings server whose client lists the test registry's
// models.
func modelServer(t *testing.T) *server {
	t.Helper()
	srv := settingsServer(t)
	srv.provider = &provider{state: srv.state, models: func(ctx context.Context) []servedModel {
		return servedModels(ctx, testRegistry())
	}}
	return srv
}

// zs model lists the models the nodes serve now that answer in text, with
// how many serve each, staging nodes left out, the context and output
// their nodes declare, the one set marked, and every operator's name
// escaped; it counts those that answer otherwise, and lists none of them.
func TestZSModelListsTheModelsServed(t *testing.T) {
	result := modelServer(t).execute(zsCmd("model"))
	if !result.Success {
		t.Fatalf("zs model = %+v", result)
	}
	for _, want := range []string{
		"Models the ZeroSignal nodes serve now that answer in text (* is the one set):\n",
		"* gpt-oss-120b  2 nodes, context 131072 tokens, output up to 32768 tokens\n",
		"  qwen3-coder  1 node, its output not declared\n",
		`  "evil\x1b[2J\u202e" (not a name zs model takes)  1 node, its output not declared`,
		"1 more answer only in other forms, such as images, so an ask cannot use them.",
		"Each turn asks for at most 8192 tokens of output.",
	} {
		if !strings.Contains(result.Message, want) {
			t.Errorf("zs model lacks %q:\n%s", want, result.Message)
		}
	}
	if strings.ContainsAny(result.Message, "\x1b\u202e") || strings.Contains(result.Message, "flux-edit") {
		t.Fatalf("zs model printed an operator's control characters, or an image model: %q", result.Message)
	}
}

// zs model --find <text> lists the models whose names contain text, in any
// case, and the list shows at most maxListed, saying how many it leaves out.
func TestZSModelFindsAndCapsTheList(t *testing.T) {
	srv := modelServer(t)
	found := srv.execute(zsCmd("model", "--find", "QWEN"))
	if !found.Success || !strings.Contains(found.Message, `their names containing "QWEN"`) || !strings.Contains(found.Message, "qwen3-coder") ||
		strings.Contains(found.Message, "gpt-oss-120b") || strings.Contains(found.Message, "served by no node") {
		t.Fatalf("zs model --find QWEN = %+v", found)
	}
	if none := srv.execute(zsCmd("model", "--find", "zzz")); !none.Success || !strings.Contains(none.Message, ":\n  none\n") {
		t.Fatalf("zs model --find zzz = %+v", none)
	}

	var many []servedModel
	for i := range maxListed + 5 {
		many = append(many, servedModel{ID: fmt.Sprintf("m%02d", i), Nodes: 1, Outputs: []string{"text"}})
	}
	text := modelsText(many, "m00", "")
	if !strings.Contains(text, fmt.Sprintf("m%02d", maxListed-1)) || strings.Contains(text, fmt.Sprintf("m%02d", maxListed)) ||
		!strings.Contains(text, "5 more are not shown: zs model --find <text> lists those whose names contain text.") {
		t.Fatalf("a long list = %s", text)
	}
}

// zs model <name> is a settings change, confirmed and then applied under
// the next revision; a model no node serves now is refused unless --any.
func TestZSModelSetsTheModel(t *testing.T) {
	srv := modelServer(t)
	proposed := srv.execute(zsCmd("model", "qwen3-coder"))
	if proposed.Confirm == nil || proposed.Confirm.Settings.Model != "qwen3-coder" || proposed.Confirm.Settings.SettingsRevision != "2" ||
		proposed.Presentation == nil || !strings.Contains(proposed.Presentation.Summary, "qwen3-coder is served by 1 node now") {
		t.Fatalf("zs model qwen3-coder = %+v %+v", proposed, proposed.Presentation)
	}
	applied := srv.execute(confirmedZS(proposed.Confirm.OperationID, "model", "qwen3-coder"))
	if !applied.Success || srv.state.settings.Model != "qwen3-coder" || srv.state.settings.Revision != 2 {
		t.Fatalf("applied = %+v, settings %+v", applied, srv.state.settings)
	}
	if saved := savedSettings(t, srv); saved.Model != "qwen3-coder" {
		t.Fatalf("saved model = %q", saved.Model)
	}

	offline := srv.execute(zsCmd("model", "llama-9"))
	if offline.Success || offline.Confirm != nil || !strings.Contains(offline.Message, "No node serves llama-9 now as a model that answers in text") {
		t.Fatalf("zs model llama-9 = %+v", offline)
	}
	anyway := srv.execute(zsCmd("model", "llama-9", "--any"))
	if anyway.Confirm == nil || !strings.Contains(anyway.Presentation.Summary, "No node serves llama-9 now as a model that answers in text: asks fail until one does") {
		t.Fatalf("zs model llama-9 --any = %+v", anyway)
	}
	for _, args := range [][]string{{"model", hostileModel}, {"model", hostileModel, "--any"}} {
		bad := srv.execute(zsCmd(args...))
		if bad.Confirm != nil || strings.ContainsAny(bad.Message, "\x1b\u202e") || strings.Contains(bad.Message, "--any") ||
			!strings.Contains(bad.Message, "is not a model name") {
			t.Fatalf("zs %q = %+v", args, bad)
		}
	}
	if image := srv.execute(zsCmd("model", "flux-edit")); image.Confirm != nil || !strings.Contains(image.Message, "No node serves flux-edit now as a model that answers in text") {
		t.Fatalf("zs model flux-edit = %+v", image)
	}
}
