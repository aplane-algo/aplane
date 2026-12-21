// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
	ed25519keygen "github.com/aplane-algo/aplane/lsig/ed25519/keygen"
)

// deploymentNode is an admin service over a real store whose keys the test
// writes as generation does.
type deploymentNode struct {
	Service
	t  *testing.T
	ir *productruntime.Runtime
}

func newDeploymentNode(t *testing.T, role noderole.Role) deploymentNode {
	t.Helper()
	svc, ir := setupPolicyAdmin(t, role)
	return deploymentNode{Service: svc, t: t, ir: ir}
}

// save writes count keys that record generatedBy and label, reloads, and
// returns their selectors in order.
func (n deploymentNode) save(generatedBy, label string, count int) []string {
	n.t.Helper()
	var selectors []string
	for i := range count {
		name := label
		if i > 0 {
			name = fmt.Sprintf("%s-%d", label, i)
		}
		selectors = append(selectors, n.saveUnpublished(generatedBy, name))
	}
	n.reload()
	slices.Sort(selectors)
	return selectors
}

func (n deploymentNode) reload() {
	n.t.Helper()
	if _, err := n.ir.Reload(); err != nil {
		n.t.Fatal(err)
	}
}

// saveUnpublished writes a key, a cosigner's a witness key, that no reload
// has published yet, and returns its selector.
func (n deploymentNode) saveUnpublished(generatedBy, label string) (selector string) {
	n.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		n.t.Fatal(err)
	}
	payload := keys.NewEd25519Payload(public, private)
	if n.ir.NodeRole() == noderole.RoleCosigner {
		payload = keys.NewWitnessPayload(witness.Ed25519V1, public, private)
	}
	defer payload.ZeroSecrets()
	if err := n.ir.KeyStore().WithKeyring(func(kr *crypto.Keyring) error {
		active, err := genstore.ResolveStoreRootWithKeyring(n.ir.KeyPaths(), kr)
		if err != nil {
			return err
		}
		saved, err := keys.SaveNewPayloadActive(active, payload, false, keys.Provenance{Label: label, GeneratedBy: generatedBy}, kr)
		if err == nil {
			selector = saved.Address
		}
		return err
	}); err != nil {
		n.t.Fatal(err)
	}
	return selector
}

// enroll enrolls a new agent under label.
func (n deploymentNode) enroll(label string) string {
	n.t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		n.t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, _, err := n.ir.QueueEnrollment(key, auth.RoleAgent, label, ""); err != nil {
		n.t.Fatal(err)
	}
	if _, _, _, err := n.ir.ApproveEnrollment(ssh.FingerprintSHA256(key), auth.RoleAgent, label, ""); err != nil {
		n.t.Fatal(err)
	}
	return ssh.FingerprintSHA256(key)
}

func (n deploymentNode) inspect(req adminproto.InspectDeploymentRequest) adminproto.DeploymentInspection {
	n.t.Helper()
	result := n.InspectDeployment(req)
	if !result.Success {
		n.t.Fatalf("InspectDeployment(%+v) = %s: %s", req, result.Code, result.Error)
	}
	return result
}

func (n deploymentNode) applyPolicy(docs ...adminproto.PolicyDocument) {
	n.t.Helper()
	if applied := n.ApplyPolicy(adminproto.ApplyPolicyRequest{Documents: docs, ExpectedPolicySetSHA256: n.GetPolicy().PolicySetSHA256, ExpectedSnapshotSHA256: n.GetPolicyContext().SnapshotSHA256}); !applied.Success {
		n.t.Fatalf("ApplyPolicy() = %+v", applied)
	}
}

func keyOf(t *testing.T, inspection adminproto.DeploymentInspection, selector string) adminproto.DeploymentKey {
	t.Helper()
	i := slices.IndexFunc(inspection.Keys, func(k adminproto.DeploymentKey) bool { return k.Selector == selector })
	if i < 0 {
		t.Fatalf("the inspection has no key %s: %+v", selector, inspection.Keys)
	}
	return inspection.Keys[i]
}

func agentOf(list adminproto.ListDeploymentAgentsResult, fingerprint string) (adminproto.DeploymentAgent, bool) {
	i := slices.IndexFunc(list.Agents, func(a adminproto.DeploymentAgent) bool { return a.Fingerprint == fingerprint })
	if i < 0 {
		return adminproto.DeploymentAgent{}, false
	}
	return list.Agents[i], true
}

// A signer's inspection by agent has the keys that record it, each with the
// document governing it, and counts the rest: the operator's keys, another
// agent's, a client's with the agent's own fingerprint, and those a change
// to the node default reaches.
func TestInspectASignersAgent(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	agent, other := n.enroll("builder"), n.enroll("rival")
	mine := n.save(auth.RoleAgent.PrincipalID(agent), "treasury", 2)
	n.save(auth.RoleAgent.PrincipalID(other), "theirs", 1)
	n.save(auth.RoleClient.PrincipalID(agent), "clients", 1)
	operators := n.save(auth.SystemProductAdminPrincipalID, "", 1)[0]
	own := policytest.MustDocument(noderole.RoleSigner, mine[0], `{"max_fee_microalgos":"5000"}`)
	n.applyPolicy(adminproto.PolicyDocument{Key: mine[0], Document: own},
		adminproto.PolicyDocument{Key: operators, Document: policytest.MustDocument(noderole.RoleSigner, operators, "")})

	got := n.inspect(adminproto.InspectDeploymentRequest{Agent: agent})
	view := n.GetPolicy()
	digests := map[string]string{}
	for _, doc := range view.Documents {
		digests[doc.Key] = doc.SHA256
	}
	if got.NodeRole != "signer" || got.GenerationID != currentGeneration(t, n.Service, n.ir) || got.AgentChanges != adminproto.AgentChangesReview || got.AgentChangesUnsaved {
		t.Fatalf("node facts = %+v", got)
	}
	if got.DefaultPolicySHA256 != digests[policy.DefaultKey] || got.PolicySnapshotSHA256 != n.GetPolicyContext().SnapshotSHA256 {
		t.Fatalf("policy digests = %s, %s", got.DefaultPolicySHA256, got.PolicySnapshotSHA256)
	}
	if !got.AgentEnrolled || got.AgentLabel != "builder" || got.OpenChanges != 0 || got.ChangesUnknown {
		t.Fatalf("agent facts = %+v", got)
	}
	if got.Selected != 2 || got.OtherKeys != 3 || got.OtherKeysOnDefault != 2 || got.PoliciesNotHeld != 0 || len(got.Keys) != 2 || got.NextCursor != "" {
		t.Fatalf("counts = %+v", got)
	}
	first, second := keyOf(t, got, mine[0]), keyOf(t, got, mine[1])
	if !first.OwnPolicy || first.PolicySHA256 != digests[mine[0]] || first.PolicySHA256 == got.DefaultPolicySHA256 {
		t.Fatalf("the key with a document of its own = %+v", first)
	}
	if second.OwnPolicy || second.PolicySHA256 != got.DefaultPolicySHA256 {
		t.Fatalf("the key on the node default = %+v", second)
	}
	for _, key := range got.Keys {
		if !key.Served || key.KeyType != "native.ed25519" || key.Category != keys.CategoryEd25519 || !strings.HasPrefix(key.Label, "treasury") || key.Host != nil {
			t.Fatalf("key = %+v", key)
		}
	}
	if !slices.IsSortedFunc(got.Keys, func(a, b adminproto.DeploymentKey) int { return strings.Compare(a.Selector, b.Selector) }) {
		t.Fatal("the keys are not in selector order")
	}
	if entry, ok := agentOf(n.ListDeploymentAgents(), agent); !ok || entry.Keys != 2 {
		t.Fatalf("the agent's entry = %+v, %v, want the keys it made and none a client did", entry, ok)
	}
}

// Revoked, an agent is still inspected, and offered, by the keys that record
// it, without its label; one that left no key and no change is not offered,
// and inspecting it finds nothing rather than failing.
func TestInspectARevokedAgent(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	builder, idle := n.enroll("builder"), n.enroll("idle")
	mine := n.save(auth.RoleAgent.PrincipalID(builder), "treasury", 1)
	if got := n.inspect(adminproto.InspectDeploymentRequest{Agent: idle}); !got.AgentEnrolled || got.AgentUnknown {
		t.Fatalf("an enrolled agent with no key = %+v", got)
	}
	if entry, ok := agentOf(n.ListDeploymentAgents(), idle); !ok || !entry.Enrolled || entry.Label != "idle" || entry.Keys != 0 {
		t.Fatalf("an enrolled agent with no key = %+v, %v", entry, ok)
	}
	for _, agent := range []string{builder, idle} {
		if _, revoked, err := n.ir.RevokeAuthorizedKey(agent); err != nil || !revoked {
			t.Fatalf("revoke = %v, %v", revoked, err)
		}
	}
	list := n.ListDeploymentAgents()
	if entry, ok := agentOf(list, builder); !ok || entry.Enrolled || entry.Label != "" || entry.Keys != 1 || len(list.Agents) != 1 {
		t.Fatalf("after the revocation the list is %+v", list)
	}
	got := n.inspect(adminproto.InspectDeploymentRequest{Agent: builder})
	if got.AgentEnrolled || got.AgentLabel != "" || got.AgentUnknown || got.Selected != 1 || keyOf(t, got, mine[0]).PolicySHA256 == "" {
		t.Fatalf("the revoked agent's inspection = %+v", got)
	}
	if none := n.inspect(adminproto.InspectDeploymentRequest{Agent: idle}); none.Selected != 0 || len(none.Keys) != 0 || none.OtherKeys != 1 || !none.AgentUnknown {
		t.Fatalf("an agent nothing here names = %+v", none)
	}
}

// Named by selector, keys are each listed once whoever made them, and one
// the node does not serve is said to be unserved, with nothing else, while a
// document left for it is counted.
func TestInspectKeysNamedBySelector(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	absent := types.Address{1}.String()
	held := n.save(auth.SystemProductAdminPrincipalID, "ops", 2)
	n.applyPolicy(adminproto.PolicyDocument{Key: absent, Document: policytest.MustDocument(noderole.RoleSigner, absent, "")})
	got := n.inspect(adminproto.InspectDeploymentRequest{Selectors: []string{held[1], absent, held[1]}})
	if got.Selected != 2 || len(got.Keys) != 2 || got.OtherKeys != 1 || got.OtherKeysOnDefault != 1 || got.PoliciesNotHeld != 1 || got.AgentEnrolled || got.AgentUnknown {
		t.Fatalf("inspection = %+v", got)
	}
	if key := keyOf(t, got, absent); key.Served || key.PolicySHA256 != "" || key.OwnPolicy {
		t.Fatalf("a key not served = %+v", key)
	}
	if key := keyOf(t, got, held[1]); !key.Served || key.OwnPolicy || key.PolicySHA256 != got.DefaultPolicySHA256 {
		t.Fatalf("a key on the default = %+v", key)
	}
}

// A cosigner's inspection has its witness keys by Witness Key ID. It reads no
// reference library, which a cosigner does not keep.
func TestInspectACosigner(t *testing.T) {
	ed25519keygen.RegisterWitnessKeygen()
	n := newDeploymentNode(t, noderole.RoleCosigner)
	agent := n.enroll("builder")
	mine := n.save(auth.RoleAgent.PrincipalID(agent), "vault", 1)[0]
	n.applyPolicy(adminproto.PolicyDocument{Key: mine, Document: cosignerPolicyDoc(mine)})
	got := n.inspect(adminproto.InspectDeploymentRequest{Agent: agent, ReferencesReadable: true})
	key := keyOf(t, got, mine)
	if got.NodeRole != "cosigner" || got.References != "" || !key.OwnPolicy || key.KeyType != witness.Ed25519V1 ||
		key.Category != keys.CategoryWitness || key.Host != nil || key.Label != "vault" {
		t.Fatalf("inspection = %+v", got)
	}
}

// A locked signer, one in recovery and a busy store refuse both reads, each
// with its own code.
func TestInspectionRefusals(t *testing.T) {
	refusals := func(n deploymentNode, code string) {
		t.Helper()
		if got := n.InspectDeployment(adminproto.InspectDeploymentRequest{Selectors: []string{adminPolicyKeyA}}); got.Success || got.Code != code || got.Error == "" || got.State != "" {
			t.Errorf("InspectDeployment() = %+v, want %s", got, code)
		}
		if got := n.ListDeploymentAgents(); got.Success || got.Code != code || got.Error == "" || len(got.Agents) != 0 {
			t.Errorf("ListDeploymentAgents() = %+v, want %s", got, code)
		}
	}
	n := newDeploymentNode(t, noderole.RoleSigner)
	n.enroll("builder")
	deps := n.Deps.(*fakeDeps)
	deps.mu.Lock()
	refusals(n, protocol.ResultCodeStoreBusy)
	deps.mu.Unlock()
	n.ir.EnterRecovery(nil)
	refusals(n, protocol.ResultCodeRecoveryBlocked)

	n = newDeploymentNode(t, noderole.RoleSigner)
	n.enroll("builder")
	n.ir.Lock()
	refusals(n, protocol.ErrCodeSignerLocked)
}

// lockingDeps locks the signer as a read resolves the reference library's
// paths.
type lockingDeps struct {
	Deps
	lock func()
}

func (d *lockingDeps) KeyPaths() storepaths.Paths {
	d.lock()
	return d.Deps.KeyPaths()
}

// A lock that lands during a read refuses it: what the signer serves was
// cleared under it. So does one followed by another unlock.
func TestALockDuringAnInspectionRefusesIt(t *testing.T) {
	for _, again := range []bool{false, true} {
		n := newDeploymentNode(t, noderole.RoleSigner)
		held := n.save(auth.SystemProductAdminPrincipalID, "ops", 1)
		n.Deps = &lockingDeps{Deps: n.Deps, lock: func() {
			n.ir.Lock()
			if again {
				n.ir.SetUnlocked()
			}
		}}
		got := n.InspectDeployment(adminproto.InspectDeploymentRequest{Selectors: held, ReferencesReadable: true})
		if got.Success || got.Code != protocol.ErrCodeSignerLocked || len(got.Keys) != 0 {
			t.Fatalf("unlocked again %v: a read the lock landed in = %+v", again, got)
		}
	}
}

func TestInspectionRequestsAreValidated(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	agent := n.enroll("builder")
	many := func(count int) []string {
		var selectors []string
		for i := range count {
			selectors = append(selectors, fmt.Sprintf("KEY%d", i))
		}
		return selectors
	}
	for name, req := range map[string]adminproto.InspectDeploymentRequest{
		"neither":                {},
		"both":                   {Agent: agent, Selectors: []string{adminPolicyKeyA}},
		"an agent by label":      {Agent: "builder"},
		"an agent by principal":  {Agent: auth.RoleAgent.PrincipalID(agent)},
		"too many selectors":     {Selectors: many(adminproto.MaxInspectedSelectors + 1)},
		"an empty selector":      {Selectors: []string{adminPolicyKeyA, ""}},
		"a selector too long":    {Selectors: []string{strings.Repeat("A", maxSelectorLength+1)}},
		"a page after no answer": {Selectors: []string{adminPolicyKeyA}, Cursor: "A"},
	} {
		want := protocol.ErrCodeInvalidRequest
		if req.Cursor != "" {
			want = protocol.ResultCodeInspectionMoved
		}
		if got := n.InspectDeployment(req); got.Success || got.Code != want {
			t.Errorf("%s = %+v, want %s", name, got, want)
		}
	}
	if got := n.inspect(adminproto.InspectDeploymentRequest{Selectors: many(adminproto.MaxInspectedSelectors)}); got.Selected != adminproto.MaxInspectedSelectors {
		t.Fatalf("the most selectors = %d", got.Selected)
	}
}

// A long inspection comes in pages of one state, with every key once. A page
// asked for after the node moved, by anything the inspection shows, is
// refused, so a client never joins two states.
func TestInspectionPagesAreOfOneState(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	agent := n.enroll("builder")
	held := n.save(auth.RoleAgent.PrincipalID(agent), "many", 2)
	selectors := slices.Clone(held)
	for i := range 2 * deploymentPage {
		selectors = append(selectors, fmt.Sprintf("ABSENT%04d", i))
	}
	req := adminproto.InspectDeploymentRequest{Selectors: selectors, ReferencesReadable: true}
	var seen []string
	pages := 0
	for {
		page := n.inspect(req)
		pages++
		if len(page.Keys) > deploymentPage || page.Selected != len(selectors) {
			t.Fatalf("page %d has %d keys of %d", pages, len(page.Keys), page.Selected)
		}
		for _, key := range page.Keys {
			seen = append(seen, key.Selector)
		}
		if page.NextCursor == "" {
			break
		}
		req.Cursor, req.State = page.NextCursor, page.State
	}
	slices.Sort(selectors)
	if pages != 3 || !slices.Equal(seen, selectors) {
		t.Fatalf("%d pages with %d keys, want 3 with each of %d once, in order", pages, len(seen), len(selectors))
	}

	envelope, _ := testEnvelope(t, 0x21)
	byAgent := adminproto.InspectDeploymentRequest{Agent: agent, Cursor: held[0], ReferencesReadable: true}
	for _, move := range []struct {
		name string
		do   func()
	}{
		{"a policy", func() {
			n.applyPolicy(adminproto.PolicyDocument{Key: policy.DefaultKey, Document: signerPolicyDoc("7000")})
		}},
		{"a key", func() { n.save(auth.SystemProductAdminPrincipalID, "new", 1) }},
		{"the key set, its counts the same", n.reload},
		{"a reference", func() {
			n.ImportCosignerReference(adminproto.ImportCosignerReferenceRequest{Name: "ops", EnvelopeJSON: envelope})
		}},
		{"the mode", func() { n.ir.Config().SetAgentChanges(adminproto.AgentChangesDirect) }},
		{"its save", func() { n.ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true) }},
		{"the agent's enrollment", func() { _, _, _ = n.ir.RevokeAuthorizedKey(agent) }},
	} {
		before := n.inspect(adminproto.InspectDeploymentRequest{Agent: agent, ReferencesReadable: true})
		byAgent.State = before.State
		if same := n.inspect(byAgent); len(same.Keys) != 1 || same.State != before.State {
			t.Fatalf("before %s moved, the next page = %+v", move.name, same)
		}
		move.do()
		if moved := n.InspectDeployment(byAgent); moved.Success || moved.Code != protocol.ResultCodeInspectionMoved {
			t.Errorf("after %s moved, the next page = %+v", move.name, moved)
		}
	}
}

// A full page of the longest keys fits an admin frame, with room to spare
// for the shorter field names of the wire.
func TestTheLargestInspectionPageFitsAFrame(t *testing.T) {
	long := strings.Repeat("<", keylabel.MaxBytes)
	names := make([]string, maxReferenceNames)
	for i := range names {
		names[i] = strings.Repeat("n", 255)
	}
	recipients := make([]adminproto.DeploymentRecipient, adminproto.MaxInspectedRecipients)
	for i := range recipients {
		recipients[i] = adminproto.DeploymentRecipient{Address: strings.Repeat("A", maxSelectorLength), Label: long}
	}
	page := adminproto.DeploymentInspection{AgentLabel: long}
	for range deploymentPage {
		page.Keys = append(page.Keys, adminproto.DeploymentKey{
			Selector: strings.Repeat("A", maxSelectorLength), KeyType: strings.Repeat("t", 128), Label: long,
			Host: &adminproto.PreparedHostProfile{CosignerRequiredOn: []string{hostmeta.PathSpend, hostmeta.PathSpendingRekey}, CosignerKeyType: strings.Repeat("t", 128),
				Bounds: &adminproto.PreparedHostBounds{SpendEffects: []string{"pay", "axfer", "asset_opt_in"}, MaxFee: new(uint64(math.MaxUint64))}},
			RecipientsDigest: strings.Repeat("f", 64), RecipientList: recipients, CosignerKeyID: strings.Repeat("f", 64), ReferenceNames: names, PolicySHA256: strings.Repeat("f", 64),
		})
	}
	data, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > protocol.MaxAdminMessageBytes/2 {
		t.Fatalf("a page of %d keys takes %d bytes of a %d-byte frame", deploymentPage, len(data), protocol.MaxAdminMessageBytes)
	}
}

// An inspection is answered while the mode is not saved, the change queue is
// damaged, or the reference library has an invalid entry or can't be read,
// and says each. A session that may not view the references is told that,
// and the library is not read for it.
func TestInspectionNotices(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	agent := n.enroll("builder")
	n.save(auth.RoleAgent.PrincipalID(agent), "treasury", 1)
	req := adminproto.InspectDeploymentRequest{Agent: agent, ReferencesReadable: true}

	n.ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true)
	if got := n.inspect(req); !got.AgentChangesUnsaved {
		t.Fatalf("an unsaved mode = %+v", got)
	}
	if err := os.WriteFile(n.ir.KeyPaths().ChangeQueuePath(), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.ir.LoadChangeQueue(); err == nil {
		t.Fatal("the damaged queue loaded")
	}
	if got := n.inspect(req); !got.ChangesUnknown || got.OpenChanges != 0 || got.Selected != 1 {
		t.Fatalf("a damaged queue = %+v", got)
	}
	if list := n.ListDeploymentAgents(); !list.Success || !list.ChangesUnknown || len(list.Agents) != 1 || list.Agents[0].Keys != 1 {
		t.Fatalf("the agents with a damaged queue = %+v", list)
	}

	refs := n.ir.KeyPaths().CosignerRefsDir()
	if err := os.MkdirAll(refs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refs, "bad.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := n.inspect(req); got.References != adminproto.ReferencesRead || got.InvalidReferences != 1 {
		t.Fatalf("an invalid library entry = %+v", got)
	}
	if got := n.inspect(adminproto.InspectDeploymentRequest{Agent: agent}); got.References != adminproto.ReferencesNotShown || got.InvalidReferences != 0 {
		t.Fatalf("a session that may not view the references = %+v", got)
	}
	if err := os.RemoveAll(refs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(refs, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := n.inspect(req); got.References != adminproto.ReferencesUnknown || got.InvalidReferences != 0 {
		t.Fatalf("an unreadable library = %+v", got)
	}
}

// An agent's open changes are counted, its ended ones are not, and its filings
// offer it once it is revoked. At most maxDeploymentAgents are named, the
// enrolled first, and the rest are counted.
func TestDeploymentAgentsFromTheQueueAndTheirBound(t *testing.T) {
	n := newDeploymentNode(t, noderole.RoleSigner)
	agent := n.enroll("builder")
	const gone = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	file := func(filer, name string) {
		t.Helper()
		_, id := testEnvelope(t, 0x31)
		if _, err := n.ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
			next, _, err := q.File(changequeue.Filing{
				ID: changequeue.NewID(), Filer: auth.RoleAgent.PrincipalID(filer), Kind: changequeue.KindReference,
				Reference: &changequeue.ReferenceChange{Name: name, KeyType: witness.Ed25519V1, WitnessKeyID: id, PublicKeyHex: strings.Repeat("31", 32)},
			}, time.Now())
			return next, err
		}); err != nil {
			t.Fatal(err)
		}
	}
	file(agent, "one")
	file(agent, "three")
	file(gone, "two")
	list := n.ListDeploymentAgents()
	if len(list.Agents) != 2 || list.Agents[0].Fingerprint != agent || list.Agents[0].OpenChanges != 2 ||
		list.Agents[1].Fingerprint != gone || list.Agents[1].Enrolled || list.Agents[1].OpenChanges != 1 {
		t.Fatalf("agents = %+v", list)
	}
	if got := n.inspect(adminproto.InspectDeploymentRequest{Agent: agent}); got.OpenChanges != 2 {
		t.Fatalf("open changes = %d, want the agent's own two", got.OpenChanges)
	}
	if _, err := n.ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, _ := q.Retire(auth.RoleAgent.PrincipalID(gone), time.Now())
		return next, nil
	}); err != nil {
		t.Fatal(err)
	}
	if entry, ok := agentOf(n.ListDeploymentAgents(), gone); !ok || entry.OpenChanges != 0 {
		t.Fatalf("an agent whose change ended = %+v, %v", entry, ok)
	}
	if got := n.inspect(adminproto.InspectDeploymentRequest{Agent: gone}); got.OpenChanges != 0 || got.AgentUnknown {
		t.Fatalf("the inspection of an agent only an ended change names = %+v", got)
	}

	for i := range maxDeploymentAgents {
		n.saveUnpublished(auth.RoleAgent.PrincipalID(fingerprintOf(i)), fmt.Sprintf("key-%d", i))
	}
	n.reload()
	list = n.ListDeploymentAgents()
	if len(list.Agents) != maxDeploymentAgents || list.Omitted != 2 || list.Agents[0].Fingerprint != agent {
		t.Fatalf("%d agents and %d omitted, the first %+v", len(list.Agents), list.Omitted, list.Agents[0])
	}
	if !slices.IsSortedFunc(list.Agents[1:], func(a, b adminproto.DeploymentAgent) int { return cmp.Compare(a.Fingerprint, b.Fingerprint) }) {
		t.Fatal("the agents not enrolled are not in the order of their fingerprints")
	}
}

// fingerprintOf is the i-th of a run of distinct key fingerprints.
func fingerprintOf(i int) string {
	sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// A key's contract comes from its recorded metadata: the recipient list its
// policy enforces, not a parameter of that name the policy does not, its
// rekey-to list, its cosigner, and the names the library holds that under.
func TestDeploymentKeyContract(t *testing.T) {
	fee := uint64(2000)
	_, id := testEnvelope(t, 0x41)
	_, digest := boundary.RecipientList("ONE,TWO,THREE")
	metadata := func(layer3 string) productruntime.KeyPublicMetadata {
		return productruntime.KeyPublicMetadata{
			Category: keys.CategoryDSALsig, BaseKeyType: "test.base.v1", TemplateFingerprint: "1:unregistered",
			Parameters: map[string]string{
				"payees":                           "ONE,TWO,THREE",
				boundary.ParameterRecipients:       "SIX",
				hostmeta.RekeyListEntriesParameter: "FOUR,FIVE",
			},
			Host: &hostmeta.Metadata{
				Rekey: hostmeta.RekeyRefused, RekeyList: &hostmeta.RekeyList{},
				Bounds:   &hostmeta.Bounds{SpendEffects: []string{hostmeta.SpendEffectPay}, MaxFee: &fee, Layer3Policy: layer3},
				Cosigner: &hostmeta.CosignerAuthorization{ComponentKeyType: witness.Ed25519V1, ComponentKeyID: id, RequiredOn: []string{hostmeta.PathSpend}},
			},
		}
	}
	names := make([]string, maxReferenceNames+2)
	for i := range names {
		names[i] = fmt.Sprintf("ref%03d", i)
	}
	refs := referenceLibrary{known: true, byID: map[string][]string{id: names}}
	merkle := metadata(hostmeta.Layer3PolicyMerkleAllowlist)
	merkle.Host.DerivedArgs = []hostmeta.DerivedArg{{Kind: hostmeta.DerivedArgMerkleProof, Parameter: "payees"}}
	held := map[string]productruntime.KeyPublicMetadata{"TWO": {Label: "two"}}
	key := deploymentKey("KEY", "test.host.v1", merkle, held, refs)
	if want := []adminproto.DeploymentRecipient{{Address: "ONE"}, {Address: "TWO", Label: "two"}, {Address: "THREE"}}; !slices.Equal(key.RecipientList, want) {
		t.Fatalf("recipients %+v, want %+v", key.RecipientList, want)
	}
	if key.BaseKeyType != "test.base.v1" || key.TemplateProvenanceStatus != lsigprovider.TemplateProvenanceStatusUnavailable || key.Recipients != 3 || key.RecipientsDigest != digest || key.RekeyTargets != 2 || key.CosignerKeyID != id {
		t.Fatalf("key = %+v", key)
	}
	if h := key.Host; h == nil || h.Bounds == nil || h.Bounds.MaxFee == nil || *h.Bounds.MaxFee != fee || !h.CosignerRequired || h.CosignerKeyType != witness.Ed25519V1 || !h.RekeyList ||
		!slices.Equal(h.CosignerRequiredOn, []string{hostmeta.PathSpend}) {
		t.Fatalf("host = %+v", key.Host)
	}
	if len(key.ReferenceNames) != maxReferenceNames || key.ReferenceNamesOmitted != 2 {
		t.Fatalf("%d names and %d omitted", len(key.ReferenceNames), key.ReferenceNamesOmitted)
	}
	// A long list is listed as far as an inspection lists one; the count and
	// the digest are of the whole.
	long := metadata(hostmeta.Layer3PolicyMerkleAllowlist)
	long.Host.DerivedArgs = merkle.Host.DerivedArgs
	long.Parameters["payees"] = strings.Repeat("ADDR,", adminproto.MaxInspectedRecipients) + "LAST"
	if key := deploymentKey("KEY", "test.host.v1", long, nil, refs); key.Recipients != adminproto.MaxInspectedRecipients+1 ||
		len(key.RecipientList) != adminproto.MaxInspectedRecipients || key.RecipientList[len(key.RecipientList)-1].Address != "ADDR" {
		t.Fatalf("a long list = %d recipients, listed %+v", key.Recipients, key.RecipientList)
	}
	// An inline list's name is in the template, which is not registered here.
	if key := deploymentKey("KEY", "test.host.v1", metadata(hostmeta.Layer3PolicyFixedAllowlist), nil, refs); key.Recipients != 0 || key.RecipientsDigest != "" || key.Host.Bounds.RecipientsParameter != "" {
		t.Fatalf("an inline list of an unregistered template = %+v", key)
	}
	custom := metadata(hostmeta.Layer3PolicyCustom)
	custom.Host.RekeyList = nil
	if key := deploymentKey("KEY", "test.host.v1", custom, nil, referenceLibrary{}); key.Recipients != 0 || key.RecipientsDigest != "" || key.RekeyTargets != 0 || len(key.ReferenceNames) != 0 {
		t.Fatalf("a custom policy and no rekey-to list = %+v", key)
	}
}
