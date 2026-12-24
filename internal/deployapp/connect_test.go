// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// cosigned is a network file with a signer, vault, and a cosigner, control.
const cosigned = `aplane network v1
network mainnet
signer vault
cosigner control
account treasury : falcon, bounded
treasury may send algo to cold
treasury needs control for payments
treasury may never be rekeyed
treasury fee at most 0.02 algo
`

// sshNet is a Deployer with cosigned as a file, and its nodes behind SSH.
type sshNet struct {
	t    *testing.T
	d    *Deployer
	file string
	// api and ssh are each node, by alias.
	api map[string]*fakenode.Node
	ssh map[string]*sshtest.Node
}

func newSSHNet(t *testing.T, opts sshtest.Options) *sshNet {
	t.Helper()
	n := &sshNet{t: t, api: map[string]*fakenode.Node{}, ssh: map[string]*sshtest.Node{}}
	n.d, n.file = networkFile(t, cosigned)
	for alias, role := range map[string]noderole.Role{"vault": noderole.RoleSigner, "control": noderole.RoleCosigner} {
		node := fakenode.New(role)
		for _, info := range testKeyTypes[role] {
			node.AddKeyType(info)
		}
		n.api[alias], n.ssh[alias] = node, sshtest.ServeWithOptions(t, node, opts)
	}
	addEndpoint(t, n.d, "vault", endpointOf(config.ClientEndpointRoleSigner, n.ssh["vault"]))
	addEndpoint(t, n.d, "control", endpointOf(config.ClientEndpointRoleCosigner, n.ssh["control"]))
	return n
}

// node is how the plan of the file read the node of alias.
func (n *sshNet) node(alias string) (Plan, NodeSummary) {
	n.t.Helper()
	plan, err := n.d.Plan(n.t.Context(), n.file)
	if err != nil {
		n.t.Fatal(err)
	}
	i := slices.IndexFunc(plan.Nodes, func(node NodeSummary) bool { return node.Name == alias })
	return plan, plan.Nodes[i]
}

// Each node is dialed with its own endpoint's key and pins, and no connection
// outlives the reading.
func TestPlanUsesEachEndpointsSSHSettings(t *testing.T) {
	n := newSSHNet(t, sshtest.Options{})
	for alias, node := range n.ssh {
		_, summary := n.node(alias)
		if summary.Read != NodeOK || summary.Key != node.Fingerprint || summary.State != "unlocked" {
			t.Errorf("%s = %+v, want it read with %s", alias, summary, node.Fingerprint)
		}
		requireConnectionsClosed(t, node)
	}
	if _, err := os.Lstat(filepath.Join(n.d.dataDir, ".ssh")); !os.IsNotExist(err) {
		t.Errorf("a default key or pin was made: %v", err)
	}
}

// A node that cannot be connected to is reported with what to type, and
// nothing is made, pinned or asked for on the way: no key, no host key, no
// enrollment. The other node is still read.
func TestPlanSaysWhatANodeNeeds(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*testing.T, *sshNet)
		read   NodeStatusCode
		detail []string
	}{
		"no key yet": {func(t *testing.T, n *sshNet) {
			if err := os.Remove(n.ssh["vault"].IdentityFile); err != nil {
				t.Fatal(err)
			}
		}, NodeNotEnrolled, []string{"has no key", `run "enroll", and have the node's operator approve it`}},
		"not enrolled": {func(t *testing.T, n *sshNet) {
			// control's key, which vault has not enrolled.
			endpoint := endpointOf(config.ClientEndpointRoleSigner, n.ssh["vault"])
			endpoint.IdentityFile = n.ssh["control"].IdentityFile
			addEndpoint(t, n.d, "vault", endpoint)
		}, NodeNotEnrolled, []string{"not enrolled there", `run "enroll", and have the node's operator approve it`}},
		"no host key pinned": {func(t *testing.T, n *sshNet) {
			if err := os.WriteFile(n.ssh["vault"].KnownHostsPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, NodeHostKeyUnknown, []string{"no host key is pinned", `run "connect" or "enroll" first`, "compare"}},
		"another host key": {func(t *testing.T, n *sshNet) {
			vault := n.ssh["vault"]
			line := knownhosts.Line([]string{strings.TrimPrefix(vault.URL, "ssh://")}, n.ssh["control"].Server.HostPublicKey()) + "\n"
			if err := os.WriteFile(vault.KnownHostsPath, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
		}, NodeHostKeyMismatch, []string{"is not the one pinned", "check the new key with the node's operator"}},
		"down": {func(t *testing.T, n *sshNet) {
			endpoint := endpointOf(config.ClientEndpointRoleSigner, n.ssh["vault"])
			endpoint.URL = closedPortURL(t)
			addEndpoint(t, n.d, "vault", endpoint)
		}, NodeUnavailable, nil},
	} {
		t.Run(name, func(t *testing.T) {
			n := newSSHNet(t, sshtest.Options{})
			tt.change(t, n)
			before := filesUnder(t, filepath.Dir(n.ssh["vault"].IdentityFile))
			plan, vault := n.node("vault")
			if vault.Read != tt.read || vault.NodeRole != "" {
				t.Fatalf("vault = %+v, want %s", vault, tt.read)
			}
			for _, want := range tt.detail {
				if !strings.Contains(vault.Detail, want) {
					t.Errorf("detail lacks %q: %s", want, vault.Detail)
				}
			}
			requireOp(t, plan, "gen:vault.treasury", StatusBlocked, CodeNodeUnreadable)
			requireOp(t, plan, "gen:control.vault--treasury", StatusCreate, "")
			if after := filesUnder(t, filepath.Dir(n.ssh["vault"].IdentityFile)); after != before {
				t.Errorf("the files were\n%s\nand are\n%s", before, after)
			}
			if asked := n.ssh["vault"].EnrollmentRequests(); len(asked) != 0 {
				t.Errorf("the plan asked to be enrolled: %+v", asked)
			}
		})
	}
}

// filesUnder is every file under dir with what it holds.
func filesUnder(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		out.WriteString(path + "\n" + string(data) + "\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// Enrolled is not enough: each node whose operator has not let this client's
// key deploy is told apart from one that never enrolled it, with that node's
// name and key, and nothing is written anywhere until all have.
func TestPlanNamesEachNodeThatDoesNotLetTheClientDeploy(t *testing.T) {
	n := newSSHNet(t, sshtest.Options{})
	for _, node := range n.api {
		node.SetMayDeploy(false)
	}
	plan, _ := n.node("vault")
	for _, node := range plan.Nodes {
		key := n.ssh[node.Name].Fingerprint
		want := node.Name + "'s operator turns on \"may deploy\" for this client's key " + key + " in apadmin (or: apadmin clients deploy on " + key + ")"
		// The node said what it is before it refused.
		if node.Read != NodeDeployNotAllowed || node.Key != key || node.Detail != want || node.State != "unlocked" || node.NodeRole == "" {
			t.Errorf("%s = %+v, want %q", node.Name, node, want)
		}
	}
	for _, op := range plan.Ops {
		if op.Node != "" && (op.Status != StatusBlocked || op.Code != CodeDeployNotAllowed) {
			t.Errorf("%s = %s %s", op.ID, op.Status, op.Code)
		}
	}
	result, err := n.d.Apply(t.Context(), n.file, func(Proposal) bool { t.Error("asked to agree to nothing"); return true })
	if err != nil || len(result.Writes) != 0 {
		t.Fatalf("Apply() = %+v, %v", result, err)
	}
	var steps []string
	for _, step := range result.Next {
		if step.Code != NextAllowDeploy || len(step.Ops) == 0 {
			t.Errorf("next = %+v", step)
		}
		steps = append(steps, step.Node)
	}
	if !slices.Equal(slices.Sorted(slices.Values(steps)), []string{"control", "vault"}) {
		t.Fatalf("next names %v, want one step for each node", steps)
	}
	status, err := n.d.Status(t.Context(), n.file)
	if err != nil || status.State != StateBlocked || len(status.Next) != 2 {
		t.Fatalf("Status() = %+v, %v", status, err)
	}

	// A locked node says so as well.
	n.api["vault"].SetLocked(true)
	if _, vault := n.node("vault"); vault.Read != NodeDeployNotAllowed || vault.State != "locked" {
		t.Fatalf("a locked vault = %+v", vault)
	}
	n.api["vault"].SetLocked(false)

	// One node's operator allows it: the other alone is named.
	n.api["vault"].SetMayDeploy(true)
	plan, vault := n.node("vault")
	if vault.Read != NodeOK {
		t.Fatalf("vault = %+v", vault)
	}
	if steps := nextSteps(plan); !slices.ContainsFunc(steps, func(s NextStep) bool { return s.Code == NextAllowDeploy && s.Node == "control" }) ||
		slices.ContainsFunc(steps, func(s NextStep) bool { return s.Code == NextAllowDeploy && s.Node == "vault" }) {
		t.Fatalf("next = %+v", steps)
	}
}

// A key let deploy when the run read the node, and no longer when it writes:
// the node takes nothing more, and the run says whom to ask.
func TestApplyWhenDeployingIsTurnedOff(t *testing.T) {
	n := newExample(t, false)
	vault := n.nodes["vault"]
	vault.OnWrite(func(route string) {
		if route == "POST /changes" {
			vault.SetMayDeploy(false)
		}
	})
	result := n.apply()
	if i := slices.IndexFunc(result.Writes, func(w Write) bool { return w.Kind == WriteFile && w.Node == "vault" }); i < 0 ||
		result.Writes[i].Result != WriteRefused || result.Writes[i].Code != signerapi.ErrCodeDeployNotAllowed || countFilings(vault) != 1 {
		t.Fatalf("sent %v", sent(result))
	}
	requireOp(t, *result.Plan, "asset:vault/mainnet/1234567", StatusBlocked, CodeDeployNotAllowed)
	if i := slices.IndexFunc(result.Next, func(s NextStep) bool { return s.Code == NextAllowDeploy }); i < 0 || result.Next[i].Node != "vault" {
		t.Fatalf("next = %+v", result.Next)
	}
}

func countFilings(node *fakenode.Node) (count int) {
	for _, write := range node.Writes() {
		if write == "POST /changes" {
			count++
		}
	}
	return count
}

// Every key pinned for the node is told, a hashed line's too, and a file that
// cannot be read is an error, never no pin.
func TestPinnedFingerprints(t *testing.T) {
	d := New(t.TempDir())
	vault, control := sshtest.Serve(t, nil), sshtest.Serve(t, nil)
	pins := filepath.Join(d.dataDir, "pins")
	addEndpoint(t, d, "vault", config.ClientEndpointConfig{Role: config.ClientEndpointRoleSigner, URL: vault.URL, KnownHostsPath: pins})
	nodes, err := d.nodes()
	if err != nil {
		t.Fatal(err)
	}
	node := nodes["vault"]
	pattern := func(node *sshtest.Node) string { return knownhosts.Normalize(strings.TrimPrefix(node.URL, "ssh://")) }
	pin := func(node *sshtest.Node) string {
		return knownhosts.Line([]string{pattern(node)}, node.Server.HostPublicKey()) + "\n"
	}
	write := func(content string) {
		if err := os.WriteFile(pins, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if prints, err := pinnedFingerprints(node); err != nil || len(prints) != 0 {
		t.Fatalf("with no known_hosts: %v, %v", prints, err)
	}
	write(pin(control))
	if prints, err := pinnedFingerprints(node); err != nil || len(prints) != 0 {
		t.Fatalf("with another node's pin: %v, %v", prints, err)
	}
	write(pin(control) + strings.Replace(pin(vault), pattern(vault), knownhosts.HashHostname(pattern(vault)), 1))
	if prints, err := pinnedFingerprints(node); err != nil || !slices.Equal(prints, []string{ssh.FingerprintSHA256(vault.Server.HostPublicKey())}) {
		t.Fatalf("with a hashed pin: %v, %v", prints, err)
	}
	write("not a pin\n")
	if prints, err := pinnedFingerprints(node); err == nil {
		t.Fatalf("with a broken known_hosts: %v", prints)
	}
}
