// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs"
)

const hostileModel = "evil\x1b[2J\u202e"

// testOperators are a discovery's operators: two nodes that serve the
// default model, one staging and one the probe never reached, which do not
// count, one serving an operator's hostile name, and an image model.
func testOperators() []zs.Operator {
	node := func(id uint64, models ...string) zs.Operator {
		return zs.Operator{ID: id, NodeID: 1, Models: models, Reachable: true, ProtoVersion: wire.ProtoVersion,
			ModelCapacities: map[string]zs.ModelCapacity{
				defaultModel: {ContextWindow: 131072, MaxOutputTokens: 32768, OutputModalities: []string{"text"}},
				"flux-edit":  {OutputModalities: []string{"image"}},
			}}
	}
	staging, unreached := node(3, defaultModel), node(5, defaultModel)
	staging.Staging, unreached.Reachable = true, false
	return []zs.Operator{node(1, defaultModel, "qwen3-coder", "flux-edit"), node(2, defaultModel), staging, node(4, hostileModel), unreached}
}

// modelServer is a settings server whose discovery finds testOperators,
// bounded by discoveryWait, and counts its runs, and whose client never
// opens.
func modelServer(t *testing.T) (*server, *int) {
	t.Helper()
	srv := settingsServer(t)
	discoveries := new(int)
	srv.discover = func(ctx context.Context, payer string) ([]zs.Operator, error) {
		if payer != srv.state.settings.Payer {
			t.Errorf("discovery for %q, not the payer", payer)
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > discoveryWait {
			t.Errorf("discovery unbounded, or bounded beyond %s", discoveryWait)
		}
		*discoveries++
		return testOperators(), nil
	}
	srv.openProvider = func(context.Context, *pluginState) (*provider, error) {
		t.Error("zs model opened a client")
		return nil, errors.New("no client in tests")
	}
	return srv, discoveries
}

// zs model lists the models the nodes serve now that answer in text, with
// how many serve each, staging nodes left out, the context and output
// their nodes declare, the one set marked, and every operator's name
// escaped; it counts those that answer otherwise, and lists none of them.
func TestZSModelListsTheModelsServed(t *testing.T) {
	srv, discoveries := modelServer(t)
	result := srv.execute(zsCmd("model"))
	switch {
	case !result.Success:
		t.Fatalf("zs model = %+v", result)
	case *discoveries != 1 || srv.provider != nil:
		t.Fatalf("zs model ran %d discoveries and left a client %v", *discoveries, srv.provider != nil)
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
	srv, _ := modelServer(t)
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
	srv, discoveries := modelServer(t)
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
	if srv.provider != nil || *discoveries == 0 {
		t.Fatalf("zs model <name> left a client %v after %d discoveries", srv.provider != nil, *discoveries)
	}
}

// zs model reads nothing while a turn runs, and says why when discovery
// fails, opening no client either way.
func TestZSModelWithoutDiscovery(t *testing.T) {
	srv, discoveries := modelServer(t)
	srv.running = &runningTurn{askID: "a", round: 1, done: make(chan struct{})}
	if busy := srv.execute(zsCmd("model")); busy.Success || *discoveries != 0 || !strings.Contains(busy.Message, "a model turn is running") {
		t.Fatalf("zs model during a turn = %+v, %d discoveries", busy, *discoveries)
	}
	srv.running = nil
	srv.discover = func(context.Context, string) ([]zs.Operator, error) { return nil, errors.New("algod down") }
	failed := srv.execute(zsCmd("model"))
	if failed.Success || !strings.Contains(failed.Message, "could not read the ZeroSignal nodes: algod down") || srv.provider != nil {
		t.Fatalf("zs model with discovery failing = %+v", failed)
	}
}
