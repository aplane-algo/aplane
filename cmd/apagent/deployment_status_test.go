// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/apagentapp/fakenode"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// statusDeployment is an account, a guard it is rekeyed to, and a treasury
// that embeds a cosigner, whose owner is told of a rekey too.
var statusDeployment = strings.Replace(strings.Replace(planDeployment, ", default: policies/signer-default.json", "", 1), "references:\n", `  vault.guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: "pay,axfer", recipients: ["@vault.treasury"], rekey_authority: only_these, rekey_to: [`+types.Address{5}.String()+`]}
    policy: inherit
rekeys:
  - {network: mainnet, account: "@vault.hot", to: "@vault.guard"}
  - {network: mainnet, account: `+types.Address{6}.String()+`, to: "@vault.guard"}
references:
`, 1)

var fingerprintPattern = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)

// stable is text with what differs each run, the nodes' ports and every
// fingerprint, replaced.
func stable(text string, urls map[string]string) string {
	for name, url := range urls {
		text = strings.ReplaceAll(text, url, "ssh://"+name+":PORT")
	}
	return fingerprintPattern.ReplaceAllString(text, "SHA256:FINGERPRINT")
}

// requireHostKeys requires each node's handoff to give the host key that is
// pinned for that node.
func requireHostKeys(t *testing.T, dir, text string, urls map[string]string) {
	t.Helper()
	pins, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	for name, url := range urls {
		_, pin, _ := strings.Cut(string(pins), knownhosts.Normalize(strings.TrimPrefix(url, "ssh://"))+" ")
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pin))
		if err != nil {
			t.Fatalf("no pin for %s in %q: %v", name, pins, err)
		}
		if want := fmt.Sprintf("\n%s  %s %s\n  host key  %s\n", name, name, url, ssh.FingerprintSHA256(key)); strings.Count(text, want) != 1 {
			t.Errorf("the handoff does not say %q:\n%s", want, text)
		}
	}
}

func addressOf(t *testing.T, node *fakenode.Node, label string) string {
	t.Helper()
	keys := node.Keys()
	i := slices.IndexFunc(keys, func(k signerapi.KeyInfo) bool { return k.Label == label })
	if i < 0 {
		t.Fatalf("no key is labelled %s", label)
	}
	return keys[i].Address
}

// A deployment's status from its first apply to its last rekey, and then its
// resolved manifest.
func TestDeploymentStatus(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, urls := fakeNodes(t, dir)
	vault.SetDirect(true)
	control.SetDirect(true)
	file := planWorkspace(t, statusDeployment)
	resolved := filepath.Join(filepath.Dir(file), "deployment.resolved.yaml")
	writes := func() int { return len(vault.Writes()) + len(control.Writes()) }
	status := func(args ...string) outcome {
		t.Helper()
		vault.PassMinute()
		before := writes()
		got := runApagent(t, "", append([]string{"-d", dir, "deployment", "status", file}, args...)...)
		if writes() != before {
			t.Fatalf("a status wrote to a node: %q %q", vault.Writes(), control.Writes())
		}
		return got
	}

	vault.OnRead(func(path string) {
		if path == "/assets/lookup" {
			t.Error("the status looked an asset up")
		}
	})
	first := status()
	vault.OnRead(nil)
	if first.code != exitOK || !strings.HasPrefix(first.stdout, "PENDING    2 nodes    4 keys    1 reference    1 asset    0 changes open    0 of 2 rekeys made\n") ||
		!strings.Contains(first.stdout, "Run apply, for gen:control.ops, gen:vault.hot, asset:vault/mainnet/1234567.") || strings.Contains(first.stdout, "Human steps") {
		t.Fatalf("status of empty nodes = %+v", first)
	}

	if got := runApagent(t, "", "-d", dir, "deployment", "apply", file); got.code != exitOK {
		t.Fatalf("apply = %+v", got)
	}
	pending := status("--write-resolved", resolved)
	if pending.code != exitFailed || pending.stderr != "apagent: "+apagentapp.ErrNotConverged.Error()+"\n" {
		t.Fatalf("status before the rekeys = %d %q", pending.code, pending.stderr)
	}
	// The golden shows no fingerprint.
	requireHostKeys(t, dir, pending.stdout, urls)
	requireGolden(t, "status_pending.golden", stable(pending.stdout, urls))
	if _, err := os.Lstat(resolved); !os.IsNotExist(err) {
		t.Fatalf("a manifest was written before the rekeys: %v", err)
	}

	guard := addressOf(t, vault, "guard")
	vault.Rekey("mainnet", addressOf(t, vault, "hot"), guard)
	vault.Rekey("mainnet", types.Address{6}.String(), guard)
	converged := status("--write-resolved", resolved)
	if converged.code != exitOK || converged.stderr != "" {
		t.Fatalf("status after the rekeys = %+v", converged)
	}
	requireGolden(t, "status_converged.golden", stable(converged.stdout, urls))
	data, err := os.ReadFile(resolved)
	if err != nil {
		t.Fatal(err)
	}
	requireGolden(t, "status_resolved.golden", string(data))
	digest := sha256.Sum256(data)
	if !strings.Contains(converged.stdout, "  sha256 "+hex.EncodeToString(digest[:])+"\n") {
		t.Fatal("the status gives another digest than the manifest's")
	}

	// Nothing is written over it, and it is a deployment of its own.
	if again := status("--write-resolved", resolved); again.code != exitFailed || !strings.Contains(again.stderr, "already exists, and apagent replaces no file") || !strings.HasPrefix(again.stdout, "CONVERGED") {
		t.Fatalf("a second manifest = %+v", again)
	}
	if now, err := os.ReadFile(resolved); err != nil || !bytes.Equal(now, data) {
		t.Fatalf("the manifest changed: %v", err)
	}
	file = resolved
	asJSON := status("--json")
	var result apagentapp.DeploymentStatus
	if asJSON.code != exitOK || json.Unmarshal([]byte(asJSON.stdout), &result) != nil || result.State != apagentapp.StateConverged || result.Next != nil || result.Resolved != nil {
		t.Fatalf("status of the manifest = %+v", asJSON)
	}
	entries, err := os.ReadDir(filepath.Dir(resolved))
	if err != nil || len(entries) != 3 {
		t.Fatalf("the workspace holds %v, %v: something was left behind", entries, err)
	}

	// Without a pin no node is read, which is the node's state to show and no
	// failure of the status.
	if err := os.Remove(filepath.Join(dir, "known_hosts")); err != nil {
		t.Fatal(err)
	}
	if got := status(); got.code != exitFailed || got.stderr != "" || !strings.HasPrefix(got.stdout, "BLOCKED ") || !strings.Contains(got.stdout, "host_key_unknown") {
		t.Fatalf("status without pins = %+v", got)
	}
}

// A path for the manifest is refused before anything is read, and files that
// change while the nodes are read keep it from being written.
func TestDeploymentStatusRefusesAResolvedPath(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, _ := fakeNodes(t, dir)
	vault.SetDirect(true)
	control.SetDirect(true)
	file := planWorkspace(t, planDeployment)
	workspace := filepath.Dir(file)
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", file); got.code != exitOK {
		t.Fatalf("apply = %+v", got)
	}
	for _, path := range []string{"elsewhere/deployment.resolved.yaml", "../deployment.resolved.yaml", "deployment.yaml", ".resolved.yaml", "deployment.resolved.yml"} {
		got := runApagent(t, "", "-d", dir, "deployment", "status", file, "--write-resolved", filepath.Join(workspace, path))
		if got.code != exitUsage || got.stdout != "" || !strings.Contains(got.stderr, "workspace refused") {
			t.Errorf("--write-resolved %s = %+v", path, got)
		}
	}

	resolved := filepath.Join(workspace, "deployment.resolved.yaml")
	control.OnRead(func(string) {
		if err := os.WriteFile(filepath.Join(workspace, "policies", "treasury.json"), []byte("{}"), 0o600); err != nil {
			t.Error(err)
		}
	})
	got := runApagent(t, "", "-d", dir, "deployment", "status", file, "--write-resolved", resolved)
	if got.code != exitFailed || !strings.HasPrefix(got.stdout, "CONVERGED") || got.stderr != "apagent: "+apagentapp.ErrFilesChanged.Error()+"\n" {
		t.Fatalf("status with a file changed under it = %+v", got)
	}
	if _, err := os.Lstat(resolved); !os.IsNotExist(err) {
		t.Fatalf("a manifest was written of files that changed: %v", err)
	}
}

// A blocked or conflicting deployment exits 1 and says who acts.
func TestDeploymentStatusExitCodes(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	file := planWorkspace(t, planDeployment)
	vault.SetLocked(true)
	if got := runApagent(t, "", "-d", dir, "deployment", "status", file); got.code != exitFailed || !strings.HasPrefix(got.stdout, "BLOCKED") || !strings.Contains(got.stdout, "vault's operator acts on") {
		t.Fatalf("a locked node = %+v", got)
	}
	vault.SetLocked(false)
	vault.AddKey("agent:SHA256:other", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "treasury"})
	if got := runApagent(t, "", "-d", dir, "deployment", "status", file); got.code != exitFailed || !strings.HasPrefix(got.stdout, "CONFLICT") || strings.Contains(got.stdout, "Run apply, for") {
		t.Fatalf("a conflict = %+v", got)
	}
	if got := runApagent(t, "", "-d", dir, "deployment", "status", planWorkspace(t, "schema: aplane.deployment.v0\n")); got.code != exitUsage || got.stdout != "" {
		t.Fatalf("an invalid file = %+v", got)
	}
}

// Text a node or a file sent is escaped wherever a status shows it, and the
// steps that no fake node leads to are written.
func TestRenderDeploymentStatus(t *testing.T) {
	account, other := types.Address{1}.String(), types.Address{2}.String()
	padding := strings.Repeat(" ", 200) + "Forged row"
	cosigners := strings.Split(strings.Repeat("c ", 12)+"c", " ")
	status := apagentapp.DeploymentStatus{
		State: apagentapp.StatePending, Agent: "agent:" + hostile, OpenChanges: 1,
		Plan: apagentapp.Plan{
			Nodes: []apagentapp.NodeSummary{{Name: "vault", Endpoint: "v", URL: "ssh://v:22", Role: "signer", Read: apagentapp.NodeOK, AgentChanges: hostile, DefaultSHA256: hostile}},
			Ops: []apagentapp.Op{
				{ID: "rekey:mainnet/@vault.a", Node: "vault", Kind: apagentapp.OpRekey, Status: apagentapp.StatusWaiting, Code: apagentapp.CodeRekeyPending, Review: "hold's policy: " + hostile,
					Authorizer: &apagentapp.RekeyAuthorizer{Address: other, Round: 7, Node: "hold", Label: hostile}},
				{ID: "rekey:mainnet/@vault.b", Node: "vault", Kind: apagentapp.OpRekey, Status: apagentapp.StatusWaiting, Code: apagentapp.CodeRekeyPending, Review: "its signer's policy was not tried",
					Authorizer: &apagentapp.RekeyAuthorizer{Address: account, Round: 8}},
				{ID: "rekey:mainnet/@vault.c", Node: "vault", Kind: apagentapp.OpRekey, Status: apagentapp.StatusWaiting, Code: apagentapp.CodeRekeyPending, Review: "its signer's policy was not tried",
					Authorizer: &apagentapp.RekeyAuthorizer{Address: other, Round: 9, Nodes: []string{"hold", "vault"}}},
			},
		},
		Handoff: []apagentapp.NodeHandoff{{Node: "vault", HostKeys: []string{"SHA256:k"}, Keys: []apagentapp.KeyHandoff{
			{Key: "vault.g", Selector: hostile, KeyType: hostile + padding, SpendEffects: []string{hostile}, Recipients: []string{hostile}, Rekey: "refused", Cosigner: hostile, PolicySource: hostile + padding, PolicySHA256: hostile + padding},
			{Key: "vault.h", Selector: "H", KeyType: "t", SpendEffects: []string{"pay"}, MaxFee: 1000, Rekey: "spending_key", RekeyTo: []string{other}, PolicySource: "own", PolicySHA256: "d"},
			{Key: "vault.i", Selector: "I", KeyType: "t", Rekey: "spending_key", Cosigner: "W", CosignerNodes: []string{"c1", "c2"}, PolicySource: "own", PolicySHA256: "d"},
			{Key: "vault.j", Selector: "J", KeyType: "t", ProgramUnlisted: true, PolicySource: "own", PolicySHA256: "d"},
			{Key: "vault.k", Selector: "K", KeyType: "t", PolicySource: "own", PolicySHA256: "d"},
		}}},
		HumanSteps: []apagentapp.HumanStep{
			{Code: apagentapp.StepSpender, Node: "vault", CosignerNodes: cosigners},
			{Code: apagentapp.StepFund, Op: "rekey:mainnet/@vault.a", Network: "mainnet", GenesisHash: hostile, Account: account, Amount: 2_500_000},
			{Code: apagentapp.StepDecideRekey, Op: "rekey:mainnet/@vault.b", Network: "mainnet", GenesisHash: "G", Account: account, Target: "vault.i", TargetAddress: other, Warning: apagentapp.WarningRekeyFromListed},
			{Code: apagentapp.StepRekey, Node: "hold", Op: "rekey:mainnet/@vault.a", Network: "mainnet", GenesisHash: hostile, Account: account, Target: "vault.g", TargetAddress: other,
				Warning: apagentapp.WarningRekeyFromOther, Commands: []string{"network mainnet", "rekey refresh A", "rekey A to G"}, Refresh: []string{"network mainnet", "rekey refresh A"}},
			{Code: apagentapp.StepRekey, Op: "rekey:mainnet/@vault.b", Network: "mainnet", GenesisHash: "G", Account: account, Target: "vault.j", TargetAddress: other, Refresh: []string{"network mainnet", "rekey refresh A"}},
			{Code: apagentapp.StepRekey, Op: "rekey:mainnet/@vault.c", Network: "mainnet", GenesisHash: "G", Account: account, Target: "vault.k", TargetAddress: other, Refresh: []string{"network mainnet", "rekey refresh A"}},
			{Code: "later"},
		},
		Resolved: &apagentapp.ResolvedManifest{FileDigest: apagentapp.FileDigest{Path: "d" + hostile, SHA256: "e"}, Files: []apagentapp.FileDigest{{Path: "p" + hostile, SHA256: "f"}}},
	}
	var out bytes.Buffer
	renderDeploymentStatus(&out, status)
	if strings.Contains(out.String(), "Forged row") {
		t.Error("padding in a node's text reads as a row")
	}
	requireGolden(t, "status_sections.golden", out.String())
}

// node remove forgets the node and its pin, so that adding it again asks
// about the host key it presents.
func TestNodeRemove(t *testing.T) {
	dir, _ := initDir(t)
	node := addedNode(t, dir, statusAs("agent"))
	hostKey := ssh.FingerprintSHA256(node.Server.HostPublicKey())
	got := runApagent(t, "", "-d", dir, "node", "remove", "vault")
	if got.code != exitOK || got.stderr != "" || got.stdout != "Removed vault  "+node.URL+"\nIts host key "+hostKey+" is no longer pinned\n"+
		"The node may still enroll this agent's key: its operator revokes it in apadmin.\n" {
		t.Fatalf("node remove = %+v", got)
	}
	if got := runApagent(t, "", "-d", dir, "node", "remove", "vault"); got.code != exitFailed || !strings.Contains(got.stderr, `no such node named "vault"`) {
		t.Fatalf("a second node remove = %+v", got)
	}
	if got := runApagent(t, "y\n", "-d", dir, "node", "add", "vault", node.URL); got.code != exitOK || !strings.Contains(got.stderr, "Trust this host key?") {
		t.Fatalf("node add again = %+v", got)
	}
}

// change withdraw shows the change it ended, and the plan names the command
// for one the file does not ask for.
func TestChangeWithdraw(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", planWorkspace(t, planDeployment)); got.code != exitOK {
		t.Fatalf("apply = %+v", got)
	}
	plan := runApagent(t, "", "-d", dir, "deployment", "plan", planWorkspace(t, strings.Replace(planDeployment, "asset_id: 1234567", "asset_id: 5", 1)))
	_, command, _ := strings.Cut(plan.stdout, "withdraw it with apagent ")
	command, _, _ = strings.Cut(command, ",")
	if !strings.HasPrefix(command, "change withdraw vault chg") {
		t.Fatalf("the plan advises %q: %s", command, plan.stdout)
	}
	withdraw := append([]string{"-d", dir}, strings.Fields(command)...)
	got := runApagent(t, "", withdraw...)
	if got.code != exitOK || got.stderr != "" {
		t.Fatalf("change withdraw = %+v", got)
	}
	if !strings.HasSuffix(strings.SplitN(got.stdout, "\n", 2)[0], " on vault is withdrawn: a change to add asset 1234567 on mainnet") {
		t.Fatalf("change withdraw printed %q", got.stdout)
	}
	if changes := vault.Changes(); changes[0].State != signerapi.ChangeStateWithdrawn {
		t.Fatalf("changes = %+v", changes)
	}
	// A run repeated for an answer it did not get succeeds.
	if again := runApagent(t, "", withdraw...); again.code != exitOK || again.stdout != got.stdout {
		t.Fatalf("a second change withdraw = %+v", again)
	}
	vault.AddChange(signerapi.Change{ID: "chg-0", Kind: signerapi.ChangeKindPolicies, State: signerapi.ChangeStatePending, Selectors: []string{"default", hostile},
		CreatedAt: time.Date(2026, 12, 20, 9, 8, 7, 0, time.FixedZone("", 3600)), ContentSHA256: "d1" + hostile})
	if got := runApagent(t, "", "-d", dir, "change", "withdraw", "vault", "chg-0"); got.code != exitOK || got.stdout != `chg-0 on vault is withdrawn: a policies change for default, \x1b[2J\u202e\r
Filed        2026-12-20 08:08:07 UTC
Content      sha256 d1\x1b[2J\u202e\r
` {
		t.Fatalf("a policies change = %+v", got)
	}
	vault.AddChange(signerapi.Change{ID: "chg-1", Kind: signerapi.ChangeKindPolicies, State: "applied" + hostile, Selectors: []string{"default"}})
	if got := runApagent(t, "", "-d", dir, "change", "withdraw", "vault", "chg-1"); got.code != exitFailed || got.stderr != `apagent: the change is not pending: chg-1 is applied\x1b[2J\u202e\r`+"\n" {
		t.Fatalf("an applied change = %+v", got)
	}
	if got := runApagent(t, "", "-d", dir, "change", "withdraw", "vault", "chg-2"); got.code != exitFailed || !strings.Contains(got.stderr, "withdraw chg-2 on vault: ") {
		t.Fatalf("an unknown change = %+v", got)
	}
	if got := runApagent(t, "", "-d", dir, "change", "withdraw", "other", "chg-2"); got.code != exitFailed || !strings.Contains(got.stderr, "no such node") {
		t.Fatalf("an unknown node = %+v", got)
	}
}
