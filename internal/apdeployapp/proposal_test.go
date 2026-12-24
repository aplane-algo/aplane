// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/netlang"
)

// toolNetwork is a mesh on the tool net's signer.
const toolNetwork = `aplane network v1
# who pays whom
network mainnet
signer finance-signer
account a, b : ed25519 anchor, guarded by falcon
account d : falcon, unrestricted
a, b may send algo to each other
a, b may be rekeyed only to d
a, b fee at most 0.01 algo
`

// asked makes the toolset a chat's, whose person gives answer to each proposal,
// and returns the proposals.
func (n *toolNet) asked(answer func(Proposal) (bool, error)) *[]Proposal {
	var proposals []Proposal
	n.set.setAgree(func(_ context.Context, p Proposal) (bool, error) {
		proposals = append(proposals, p)
		return answer(p)
	})
	return &proposals
}

// Every tool that writes on a node asks the person first, and writes nothing
// there without their yes.
func TestNothingIsWrittenOnANodeWithoutAYes(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"network.net": toolNetwork, "deployment.yaml": planExample, "signer-default.json": draftPolicy, "a.json": draftPolicy})
	arguments := map[string]args{
		"generate_key":     {"node": "finance-signer", "key_type": "native.ed25519", "label": "hot"},
		"file_change":      {"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 1234567}},
		"withdraw_change":  {"node": "finance-signer", "id": "c1"},
		"deployment_apply": {"file": "network.net"},
	}
	// These write in the workspace alone.
	local := []string{"write_files", "deployment_status"}
	for _, tool := range n.set.Tools() {
		if _, tried := arguments[tool.Name]; !tool.ReadOnly && !tried && !slices.Contains(local, tool.Name) {
			t.Errorf("%s writes, and is not tried here", tool.Name)
		}
	}
	for tool, arguments := range arguments {
		for _, test := range []struct {
			err  error
			code ToolErrorCode
		}{{nil, ToolDeclined}, {errors.New("closed"), ToolInterrupted}} {
			proposals := n.asked(func(Proposal) (bool, error) { return false, test.err })
			n.refused(tool, arguments, test.code)
			if len(*proposals) != 1 || (*proposals)[0].Tool != tool {
				t.Errorf("%s asked %+v", tool, *proposals)
			}
		}
	}
	if writes := n.nodeWrites(); len(writes) != 0 {
		t.Fatalf("a call that was not agreed to wrote %q", writes)
	}

	proposals := n.asked(func(Proposal) (bool, error) { return true, nil })
	n.do("generate_key", arguments["generate_key"], &GenerateKeyResult{})
	if len(*proposals) != 1 || len(n.nodeWrites()) == 0 {
		t.Fatalf("asked %+v, wrote %q", *proposals, n.nodeWrites())
	}
}

// What the person is shown of an apply is the file as it is, what it means and
// the plan, and what they agreed to is what is applied: not the file, nor an
// alias in it, changed while they read.
func TestAnApplyIsWhatThePersonWasShown(t *testing.T) {
	n := newToolNet(t)
	store := cache.NewStore(n.set.agent.clientData)
	alias := func(address string) {
		aliases := cache.LoadAliasCacheFromStore(store)
		aliases.Aliases = map[string]string{"cold": address}
		if err := aliases.SaveCacheLocked(); err != nil {
			t.Fatal(err)
		}
	}
	alias(addressOf(1))
	text := toolNetwork + "a may send algo to cold\n"
	n.write(map[string]string{"network.net": text})
	file := filepath.Join(n.workspace, "network.net")

	for name, change := range map[string]func(){
		"the file": func() {
			if err := os.WriteFile(file, []byte(strings.Replace(text, "0.01", "0.02", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an alias": func() { alias(addressOf(2)) },
	} {
		n.asked(func(Proposal) (bool, error) { change(); return true, nil })
		n.refused("deployment_apply", args{"file": "network.net"}, ToolFilesChanged)
		if writes := n.nodeWrites(); len(writes) != 0 {
			t.Fatalf("%s changed, and the apply wrote %q", name, writes)
		}
		n.write(map[string]string{"network.net": text})
		alias(addressOf(1))
	}

	proposals := n.asked(func(Proposal) (bool, error) { return true, nil })
	var result ApplyResult
	n.do("deployment_apply", args{"file": "network.net"}, &result)
	p := (*proposals)[0]
	if p.File != "network.net" || len(p.Files) != 1 || p.Files[0] != (ProposedFile{"network.net", text}) {
		t.Errorf("the files shown = %+v", p.Files)
	}
	if p.Network == nil || len(p.Network.Accounts) != 3 || p.Plan == nil || len(p.Plan.Ops) == 0 {
		t.Errorf("shown the meaning %+v and the plan %+v", p.Network, p.Plan)
	}

	// The names are the person's to save too, and no longer the model's to
	// bring up once they answered.
	if len(*proposals) != 2 || len((*proposals)[1].Aliases) != 3 || len(result.Aliases) != 0 {
		t.Fatalf("offered %+v, and left %+v", *proposals, result.Aliases)
	}
	if saved := cache.LoadAliasCacheFromStore(store).Aliases; saved["network-a"] == "" || saved["cold"] != addressOf(1) {
		t.Fatalf("aliases = %v", saved)
	}
}

// Every file of a deployment written by hand is shown, and is agreed to.
func TestAnApplyShowsEveryFileWrittenByHand(t *testing.T) {
	n := newToolNet(t)
	manual := n.manualExamples(true)
	files := map[string]string{"deployment.yaml": manual[5], "policies/a-guard.json": manual[6], "policies/b-guard.json": otherGuard(manual[6])}
	n.write(files)
	proposals := n.asked(func(Proposal) (bool, error) {
		n.set.agree = nil
		if err := os.WriteFile(filepath.Join(n.workspace, "policies/b-guard.json"), []byte(files["policies/a-guard.json"]), 0o600); err != nil {
			t.Fatal(err)
		}
		return true, nil
	})
	answer := n.call(t.Context(), "deployment_apply", args{"file": "deployment.yaml"})
	if !answer.Failed || len(n.nodeWrites()) != 0 {
		t.Fatalf("a policy changed while the person read, and the apply answered %s", answer.Text)
	}
	var shown []string
	for _, file := range (*proposals)[0].Files {
		if shown = append(shown, file.Path); file.Content != files[file.Path] {
			t.Errorf("%s is not shown as it is", file.Path)
		}
	}
	if want := []string{"deployment.yaml", "policies/a-guard.json", "policies/b-guard.json"}; !slices.Equal(shown, want) {
		t.Errorf("shown %q, want %q", shown, want)
	}
}

// The model writes a network file, has it explained or its problems listed by
// line, and reads apshell's names for it.
func TestToolsWorkOnANetworkFile(t *testing.T) {
	n := newToolNet(t)
	store := cache.NewStore(n.set.agent.clientData)
	aliases, sets := cache.LoadAliasCacheFromStore(store), cache.LoadSetCacheFromStore(store)
	aliases.Aliases, sets.Sets = map[string]string{"cold": addressOf(1)}, map[string][]string{"suppliers": {addressOf(2), addressOf(3)}}
	if err := errors.Join(aliases.SaveCacheLocked(), sets.SaveCacheLocked()); err != nil {
		t.Fatal(err)
	}
	var names NamesResult
	n.do("names", args{}, &names)
	if len(names.Names) != 2 || names.Names[0].Name != "cold" || names.Names[1].Name != "@suppliers" || len(names.Names[1].Addresses) != 2 {
		t.Errorf("names = %+v", names.Names)
	}
	mainnet := slices.IndexFunc(names.Networks, func(network NetworkNames) bool { return network.Network == "mainnet" })
	if mainnet < 0 || !slices.Contains(names.Networks[mainnet].Assets, "usdc") {
		t.Errorf("networks = %+v", names.Networks)
	}

	n.write(map[string]string{"network.net": toolNetwork})
	var meaning netlang.Description
	n.do("explain_network", args{"file": "network.net"}, &meaning)
	if len(meaning.Accounts) != 3 {
		t.Errorf("explain_network = %+v", meaning)
	}
	n.refused("explain_network", args{"file": "deployment.yaml"}, ToolInvalidArgument)
	n.refused("deployment_status", args{"file": "network.net", "write_resolved": "network.resolved.yaml"}, ToolInvalidArgument)

	n.write(map[string]string{"network.net": toolNetwork + "a likes b\n"})
	for _, tool := range []string{"explain_network", "deployment_plan", "deployment_apply"} {
		refusal := n.refused(tool, args{"file": "network.net"}, ToolNetworkInvalid)
		if len(refusal.NetworkProblems) != 1 || refusal.NetworkProblems[0].Line != 10 || !strings.Contains(refusal.Detail, "NAMES may never be rekeyed") {
			t.Errorf("%s: %+v", tool, refusal)
		}
	}

	// By its name, a file is a network file and nothing else, and the other
	// way round.
	for path, content := range map[string]string{"x.net": draftPolicy, "x.yaml": toolNetwork, "y.net": "# aplane network v1\n", "z.net": netlang.Header + strings.Repeat("\n", netlang.MaxFileBytes)} {
		n.refused("write_files", bundle(map[string]string{path: content}), ToolWorkspaceRefused)
	}
}

// Without a file, the status is that of the workspace's one network file.
func TestOnlyDeployment(t *testing.T) {
	n := newToolNet(t)
	ws := n.set.workspace
	for _, step := range []struct{ write, want string }{{"", "deployment.yaml"}, {"mesh.net", "mesh.net"}, {"b.net", ""}} {
		if step.write != "" {
			n.write(map[string]string{step.write: toolNetwork})
		}
		got, err := ws.forTool().onlyDeployment()
		if got != step.want || (err == nil) != (step.want != "") {
			t.Errorf("with %q too, onlyDeployment = %q, %v", step.write, got, err)
		}
	}
}
