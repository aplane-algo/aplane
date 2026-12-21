// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	rotatingsignerreg "github.com/aplane-algo/aplane/lsig/rotatingtriplewotsc/signerreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// adminReply is an admin session's reply to message.
func adminReply[T any](t *testing.T, server *Signer, message any) (reply T) {
	t.Helper()
	recorder := &ipcJSONRecorderConn{}
	raw, err := protocol.MarshalAdminMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	newBoundTestSession(&IPCServer{signer: server}, recorder, server.productRuntime()).Dispatch(raw)
	if err := json.Unmarshal(recorder.buf.Bytes(), &reply); err != nil {
		t.Fatalf("reply = %s, %v", recorder.buf.String(), err)
	}
	return reply
}

// inspect asks an admin session of server for agent's inspection, and
// returns the reply with what apadmin prints of it.
func inspect(t *testing.T, server *Signer, agent string) (protocol.DeploymentInspectionMessage, string) {
	t.Helper()
	reply := adminReply[protocol.DeploymentInspectionMessage](t, server, protocol.InspectDeploymentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeInspectDeployment, ID: "inspect"}, Agent: agent})
	if !reply.Success {
		t.Fatalf("inspection = %+v", reply)
	}
	var out strings.Builder
	policyreview.PrintDeployment(&out, agent, reply)
	return reply, out.String()
}

func inspectedKey(t *testing.T, reply protocol.DeploymentInspectionMessage, selector string) protocol.DeploymentKeyWire {
	t.Helper()
	for _, key := range reply.Keys {
		if key.Selector == selector {
			return key
		}
	}
	t.Fatalf("the inspection has no key %s: %+v", selector, reply.Keys)
	return protocol.DeploymentKeyWire{}
}

// An agent builds a deployment through the signer's routes: it files a
// cosigner reference, which the operator approves, generates an account
// cosigned under it and a plain key, and files a policy for the account. The
// inspection shows the account's contract, the Witness Key ID and its name
// here, and the policy that governs each key, and follows what happens next:
// the operator's own change of that policy and the agent's revocation.
func TestInspectingWhatAnAgentBuilt(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	defer configureMockAlgod(t, server)()
	falcon1024.RegisterClient()

	filed := fileAs(t, server, agent, referenceProposal("vault", 7), http.StatusCreated)
	if pending, _ := inspect(t, server, agent); pending.OpenChanges != 1 || len(pending.Keys) != 0 || !pending.AgentEnrolled {
		t.Fatalf("before anything is built = %+v", pending)
	}
	if result := approve(server, filed); !result.Success {
		t.Fatalf("approve = %+v", result)
	}

	witnessID := witnessEnvelope(7).WitnessKeyID
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{
		KeyType: "aplane.falcon1024.v1", Label: "treasury", Parameters: map[string]string{
			boundary.ParameterSpendEffects:   "pay,axfer",
			boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
			boundary.ParameterRecipients:     types.Address{31: 7}.String(),
			cosignerrefs.ParamCosignerName:   witnessID,
		}})
	if w.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", w.Code, w.Body.String())
	}
	account := decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
	plain := generateAs(t, server, agent, auth.RoleAgent, "plain")
	operators := generateAs(t, server, enrollTestAgent(t, server, "other"), auth.RoleAgent, "another-agents")

	base := policyBase(t, server, agent)
	change := fileAs(t, server, agent, proposal(base, "p", keyDocument(account, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if result := approve(server, change); !result.Success {
		t.Fatalf("approve = %+v", result)
	}

	built, printed := inspect(t, server, agent)
	got := inspectedKey(t, built, account)
	if len(built.Keys) != 2 || built.OtherKeys != 1 || built.OtherKeysOnDefault != 1 || built.OpenChanges != 0 ||
		got.CosignerKeyID != witnessID || len(got.ReferenceNames) != 1 || got.ReferenceNames[0] != "vault" ||
		!got.OwnPolicy || got.PolicySHA256 == built.DefaultPolicySHA256 || got.Recipients != 1 || strings.Contains(printed, operators) {
		t.Fatalf("inspection = %+v", built)
	}
	if key := inspectedKey(t, built, plain); key.OwnPolicy || key.PolicySHA256 != built.DefaultPolicySHA256 {
		t.Fatalf("the plain key = %+v", key)
	}
	for _, want := range []string{"Agent " + agent + `  "builder"`, account + "\n", `"treasury" (locates only)`, "Transfers:  pay, axfer", "Witness ID: " + witnessID,
		`Library:    "vault"`, "Own policy: " + got.PolicySHA256, "Program:    none; the key alone authorizes any transaction", "Digest:     " + got.RecipientsDigest, "On default: " + built.DefaultPolicySHA256} {
		if !strings.Contains(printed, want) {
			t.Errorf("apadmin prints no %q", want)
		}
	}
	t.Logf("\n%s", printed)

	// The operator replaces the account's policy: the digest is of the
	// document in force, whoever wrote it.
	now := policyBase(t, server, agent)
	if applied := server.adminServices().adminApp().ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: account, Document: policytest.MustDocument(noderole.RoleSigner, account, `{"max_fee_microalgos":"9000"}`)}},
		ExpectedPolicySetSHA256: now.PolicySetSHA256, ExpectedSnapshotSHA256: now.SnapshotSHA256,
	}); !applied.Success {
		t.Fatalf("ApplyPolicy = %+v", applied)
	}
	changed, _ := inspect(t, server, agent)
	if key := inspectedKey(t, changed, account); key.PolicySHA256 == got.PolicySHA256 || !key.OwnPolicy || changed.State == built.State {
		t.Fatalf("after the operator's change = %+v", key)
	}
	document := server.adminServices().adminApp().GetPolicyDocumentAt(adminproto.GetPolicyDocumentRequest{Key: account, ExpectedSnapshotSHA256: changed.PolicySnapshotSHA256})
	if !document.Success || policy.PolicySHA256([]byte(document.Document)) != inspectedKey(t, changed, account).PolicySHA256 {
		t.Fatalf("the digest shown is not the document's: %+v", document)
	}

	// Its keys outlive the agent, and so does the inspection of them.
	if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, agent); err != nil {
		t.Fatal(err)
	}
	if revoked, _ := inspect(t, server, agent); revoked.AgentEnrolled || revoked.AgentLabel != "" || len(revoked.Keys) != 2 {
		t.Fatalf("after the revocation = %+v", revoked)
	}
}

// decoyListYAML's framework policy checks the list in payees, and its
// parameter called recipients is the template author's own.
const decoyListYAML = `
schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: generated
publisher: test
family: decoy-list
version: 1
display_name: "Decoy list"
description: "A list in payees, and an author parameter called recipients"
max_opcode_cost: 20000
valid_rekey_target: true

bounded:
  contract: bounded2
  spend_effects: [pay]
  max_fee: 10000
  rekey: refused
  layer3:
    policy: fixed_allowlist
    recipients_parameter: payees

parameters:
  - {name: payees, label: Payees, type: "address[]", required: true, min_items: 1, max_items: 30}
  - {name: recipients, label: Recipients, type: "address[]", required: true, min_items: 1, max_items: 30}

teal: |
  int 1
  assert
`

// The recipients shown are those of the list the program enforces, under
// whatever name its template gave it: in the inspection, in the review of a
// new account, in the key's details and on /keys. An agent that fills a
// parameter called recipients with the addresses the operator expects changes
// none of them.
func TestTheRecipientsShownAreTheEnforcedOnes(t *testing.T) {
	registerComposedFalconTemplateForTest(t, decoyListYAML)
	server, _, agent := routeTestSigner(t)
	defer configureMockAlgod(t, server)()
	falcon1024.RegisterClient()
	const keyType = "test.decoy-list.v1"
	// A key the node holds, which the inspection names by its label.
	enforced := generateAs(t, server, agent, auth.RoleAgent, "hot")
	decoy := types.Address{31: 1}.String() + "," + types.Address{31: 2}.String() + "," + types.Address{31: 3}.String()
	parameters := map[string]string{"payees": enforced, "recipients": decoy}
	_, digest := boundary.RecipientList(enforced)

	review := adminReply[protocol.PrepareGenerateResultMessage](t, server, protocol.PrepareGenerateKeyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePrepareGenerateKey, ID: "review"}, KeyType: keyType, Parameters: parameters})
	if !review.Success || review.Host.Bounds.RecipientsParameter != "payees" {
		t.Fatalf("review = %+v", review)
	}

	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: keyType, Label: "decoy", Parameters: parameters})
	if w.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", w.Code, w.Body.String())
	}
	account := decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
	reply, printed := inspect(t, server, agent)
	if key := inspectedKey(t, reply, account); key.Recipients != 1 || key.RecipientsDigest != digest ||
		!strings.Contains(printed, "Recipients: 1, inline") || !strings.Contains(printed, "\n  Recipient:  "+enforced+"\n    label:    \"hot\"\n") || !strings.Contains(printed, "Digest:     "+digest+"\n") {
		t.Fatalf("the inspection shows another list:\n%s", printed)
	}

	details := adminReply[protocol.KeyDetailsMessage](t, server, protocol.GetKeyDetailsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetKeyDetails, ID: "details"}, Address: account})
	if !details.Success || details.RecipientsParameter != "payees" || details.Parameters["payees"] != enforced || strings.Contains(details.PolicyLabel, "told") {
		t.Fatalf("details = %+v", details)
	}

	listed := decodeRouteReply[signerapi.KeysResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/keys", nil))
	for _, key := range listed.Keys {
		if _, shown := key.Parameters["recipients"]; key.Address == account && (shown || key.Parameters["payees"] != enforced) {
			t.Fatalf("/keys shows %v", key.Parameters)
		}
	}

	// Without its template the parameter's name is not known, and no list is
	// shown in its place.
	provider := lsigprovider.Get(keyType)
	lsigprovider.Unregister(keyType)
	t.Cleanup(func() { lsigprovider.RegisterIfAbsent(provider) })
	if reply, printed := inspect(t, server, agent); inspectedKey(t, reply, account).RecipientsDigest != "" || !strings.Contains(printed, "list unknown, see details") {
		t.Fatalf("without the template:\n%s", printed)
	}
	details = adminReply[protocol.KeyDetailsMessage](t, server, protocol.GetKeyDetailsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetKeyDetails, ID: "details"}, Address: account})
	if !details.Success || details.RecipientsParameter != "" || !strings.HasSuffix(details.PolicyLabel, "; which parameter holds its recipients can't be told") {
		t.Fatalf("details without the template = %+v", details)
	}
}

// A rotating account, a generic LogicSig and a plain DSA LogicSig have no host
// contract; each says what is true of it.
func TestInspectingAccountsWithoutAHostContract(t *testing.T) {
	registerLibraryGenericTemplateForTest(t, "aplane.htlc.v1.yaml")
	server, _, agent := routeTestSigner(t)
	defer configureMockAlgod(t, server)()
	falcon1024.RegisterClient()
	rotatingsignerreg.Register()
	installLibraryGenericTemplateForTest(t, server, "aplane.htlc.v1.yaml")
	enableKeyTypeForTest(t, server, rotatingkey.RotatingTripleWotscV1)
	for i, tc := range []struct {
		keyType    string
		parameters map[string]string
		program    string
	}{
		{rotatingkey.RotatingTripleWotscV1, map[string]string{rotatingkey.RotatingNetworkParameter: "testnet"}, "any transaction that rekeys to another address and closes no ALGO"},
		{"aplane.htlc.v1", map[string]string{
			"hash": strings.Repeat("ab", 32), "recipient": types.Address{31: 1}.String(), "refund_address": types.Address{31: 2}.String(), "timeout_round": "1000",
		}, "no key; its own code decides, see its key details"},
		{"aplane.falcon1024.v1", nil, "no host contract; the key alone authorizes any transaction"},
	} {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: tc.keyType, Label: fmt.Sprintf("key-%d", i), Parameters: tc.parameters})
		if w.Code != http.StatusOK {
			t.Fatalf("generate %s = %d %s", tc.keyType, w.Code, w.Body.String())
		}
		account := decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
		reply, printed := inspect(t, server, agent)
		if key := inspectedKey(t, reply, account); key.Host != nil || key.KeyType != tc.keyType || !strings.Contains(printed, "Program:    "+tc.program+"\n") {
			t.Errorf("%s:\n%s", tc.keyType, printed)
		}
	}
}

// A cosigner node's inspection has the witness key an agent made there,
// with its Witness Key ID, its own policy and no word of a library.
func TestInspectingACosignerNode(t *testing.T) {
	server, cleanup := setupTestNode(t, noderole.RoleCosigner, policytest.MustDocument(noderole.RoleCosigner, policy.DefaultKey,
		`{"transfer_policy": {"routes": [{"id": "any", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["*"]}]}}`))
	t.Cleanup(cleanup)
	server.authorizer = authz.NewProductSingleAuthorizer()
	agent := enrollTestAgent(t, server, "builder")
	for i, keyType := range []string{witness.Falcon1024V1, witness.Ed25519V1} {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: keyType, Label: fmt.Sprintf("vault-%d", i)})
		if w.Code != http.StatusOK {
			t.Fatalf("generate %s = %d %s", keyType, w.Code, w.Body.String())
		}
		id := decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address
		reply, printed := inspect(t, server, agent)
		key := inspectedKey(t, reply, id)
		if reply.NodeRole != string(noderole.RoleCosigner) || reply.References != "" || key.KeyType != keyType || key.Host != nil || key.PolicySHA256 != reply.DefaultPolicySHA256 ||
			!strings.Contains(printed, "Cosigner, ") || strings.Contains(printed, "Library") || strings.Contains(printed, "Program") {
			t.Fatalf("%s:\n%s", keyType, printed)
		}
		t.Logf("\n%s", printed)
	}
}
