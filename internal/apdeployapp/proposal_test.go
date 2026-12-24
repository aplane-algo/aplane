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
	"github.com/aplane-algo/aplane/internal/policy/policytest"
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
	n.write(map[string]string{"network.net": toolNetwork, "deployment.yaml": planExample, "signer-default.json": draftPolicy, "a.json": policytest.Signer(t, "default", "")})
	var filed FileChangeResult
	n.do("file_change", args{"node": "finance-signer", "policies": []args{{"selector": "default", "path": "a.json"}}}, &filed)
	before := len(n.nodeWrites())
	arguments := map[string]args{
		"generate_key":     {"node": "finance-signer", "key_type": "native.ed25519", "label": "hot"},
		"file_change":      {"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 1234567}},
		"withdraw_change":  {"node": "finance-signer", "id": filed.Change.ID},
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
			} else if p := (*proposals)[0]; tool != "deployment_apply" && (p.Node == nil || !strings.HasPrefix(p.Node.URL, "ssh://")) {
				t.Errorf("%s does not say where: %+v", tool, p)
			} else if tool == "withdraw_change" && p.Subject != "a policies change for default" {
				t.Errorf("withdraw_change does not say what: %+v", p)
			}
		}
	}
	if writes := n.nodeWrites(); len(writes) != before {
		t.Fatalf("a call that was not agreed to wrote %q", writes)
	}

	proposals := n.asked(func(Proposal) (bool, error) { return true, nil })
	n.do("generate_key", arguments["generate_key"], &GenerateKeyResult{})
	if len(*proposals) != 1 || len(n.nodeWrites()) == before {
		t.Fatalf("asked %+v, wrote %q", *proposals, n.nodeWrites())
	}
}

// Nothing is asked where there is nothing to decide: a call that would be
// refused anyway, or that has nothing to write.
func TestNothingIsAskedWithoutAWrite(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"network.net": toolNetwork})
	asset := args{"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 1234567}}
	n.do("file_change", asset, &FileChangeResult{})
	n.do("deployment_apply", args{"file": "network.net"}, &ApplyResult{})

	proposals := n.asked(func(Proposal) (bool, error) { return false, nil })
	n.set.offered = nil
	before := len(n.nodeWrites())
	var filed FileChangeResult
	n.do("file_change", asset, &filed)
	n.call(t.Context(), "generate_key", args{"node": "nowhere", "key_type": "native.ed25519", "label": "x"})
	n.call(t.Context(), "generate_key", args{"node": "finance-signer", "key_type": "no.such", "label": "x"})
	n.call(t.Context(), "withdraw_change", args{"node": "finance-signer", "id": "not an ID"})
	if !filed.AlreadyFiled || len(*proposals) != 0 {
		t.Fatalf("filed %+v, and asked %+v", filed, *proposals)
	}

	// The changes wait for the operator, so an apply has nothing to write.
	var result ApplyResult
	n.do("deployment_apply", args{"file": "network.net"}, &result)
	if len(result.Writes) != 0 || result.Plan == nil || len(result.Next) == 0 || result.Next[0].Code != NextReviewChanges {
		t.Errorf("the apply = %+v", result)
	}
	// It offers the names all the same, and not again after a no.
	n.do("deployment_apply", args{"file": "network.net"}, &result)
	if len(*proposals) != 1 || len((*proposals)[0].Aliases) != 3 || len(n.nodeWrites()) != before {
		t.Errorf("asked %+v, wrote %q", *proposals, n.nodeWrites()[before:])
	}
}

// A chat's own person is the one asked.
func TestAChatAsksItsPerson(t *testing.T) {
	model := newChatModel(t)
	model.then(calls(`generate_key {"node": "finance-signer", "key_type": "native.ed25519", "label": "hot"}`), says("What should I change?"))
	chat, n := agreedChat(t, model)
	asked := 0
	if _, err := chat.Send(t.Context(), "Make a key.", nil, func(context.Context, Proposal) (bool, error) { asked++; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if asked != 1 || len(n.nodeWrites()) != 0 {
		t.Fatalf("asked %d times, wrote %q", asked, n.nodeWrites())
	}
}

// A policies change is shown with its documents and what each says.
func TestAChangeShowsItsDocuments(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"a.json": policytest.Signer(t, "default", "")})
	proposals := n.asked(func(Proposal) (bool, error) { return false, nil })
	n.refused("file_change", args{"node": "finance-signer", "policies": []args{{"selector": "default", "path": "a.json"}}}, ToolDeclined)
	p := (*proposals)[0]
	if len(p.Files) != 1 || p.Files[0].Path != "a.json" || !strings.Contains(p.Files[0].Content, "\n  \"format\": \"aplane.policy.v1\"") {
		t.Errorf("files = %+v", p.Files)
	}
	if len(p.Policies) != 1 || p.Policies[0].Path != "a.json" || p.Policies[0].Explanation == "" {
		t.Errorf("policies = %+v", p.Policies)
	}
}

// What the person is shown of an apply is the file as it is, what it means and
// the plan, and what they agreed to is what is applied: not the file, nor an
// alias or the endpoint in it, changed while they read.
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

	endpoints := filepath.Join(n.set.agent.clientData, "endpoints.yaml")
	registry := string(readFile(t, endpoints))
	for name, change := range map[string]func(){
		"the file": func() {
			if err := os.WriteFile(file, []byte(strings.Replace(text, "0.01", "0.02", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an alias":    func() { alias(addressOf(2)) },
		"an endpoint": func() { writeFile(t, endpoints, strings.ReplaceAll(registry, "127.0.0.1", "localhost")) },
	} {
		n.asked(func(Proposal) (bool, error) { change(); return true, nil })
		n.refused("deployment_apply", args{"file": "network.net"}, ToolFilesChanged)
		if writes := n.nodeWrites(); len(writes) != 0 {
			t.Fatalf("%s changed, and the apply wrote %q", name, writes)
		}
		n.write(map[string]string{"network.net": text})
		alias(addressOf(1))
		writeFile(t, endpoints, registry)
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
	if p := (*proposals)[0].Policies; len(p) != 2 || !strings.Contains(p[0].Explanation, "@vault.b") {
		t.Errorf("the policies are explained as %+v", p)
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

	n.write(map[string]string{"sub/network.net": toolNetwork})
	n.refused("deployment_plan", args{"file": "sub/network.net"}, ToolWorkspaceRefused)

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
