// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	sigverify "github.com/aplane-algo/aplane/internal/sigconstruction/verify"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	edkeygen "github.com/aplane-algo/aplane/lsig/ed25519/keygen"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	falcon1024keygen "github.com/aplane-algo/aplane/lsig/falcon1024/keygen"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func TestPrepareComponentSigningCanonicalizesTargetsAndMessages(t *testing.T) {
	sender := types.Address{1}.String()
	receiver := types.Address{2}.String()
	txns := groupedPaymentTransactions(t, sender, receiver)

	componentKey := testFalconComponentSelector(t, 0xab)
	req := componentPlanRequest{
		RequestID:     "cli-component-1",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txns[0]), txnutil.EncodeWithPrefixHex(txns[1])}),
		TargetIndices: []int{1, 0},
	}

	plan := mustPrepareComponentSigning(t, req)
	for i, target := range plan.Targets {
		if target.Message != ([32]byte{}) {
			t.Fatalf("Targets[%d].Message is set before the gates ran", i)
		}
	}
	if _, err := signPreparedCosignerComponents(context.Background(), plan, &componentKeyTestSession{}); err == nil ||
		err.Kind != ErrorInternal || !strings.Contains(err.Message, "gates have not judged") {
		t.Fatalf("signing a plan no gate judged: error = %#v, want an internal refusal", err)
	}
	judgeComponentPlan(t, plan)
	if plan.RequestID != req.RequestID || plan.ComponentKey != componentKey {
		t.Fatalf("plan request metadata = %#v, want request_id %q component_key %q", plan, req.RequestID, componentKey)
	}
	if len(plan.Targets) != 2 {
		t.Fatalf("Targets len = %d, want 2", len(plan.Targets))
	}
	for i, target := range plan.Targets {
		if target.TargetIndex != i {
			t.Fatalf("Targets[%d].TargetIndex = %d, want %d", i, target.TargetIndex, i)
		}
		if target.Sender != sender {
			t.Fatalf("Targets[%d].Sender = %q, want %q", i, target.Sender, sender)
		}
		// Both targets are from one sender, whose first named target leads
		// with the other as its follower.
		if target.Leader != 0 {
			t.Fatalf("Targets[%d].Leader = %d, want 0", i, target.Leader)
		}
		wantMsg := message.Message(plan.Group.Entries[0].TxID, 0b10)
		if !bytes.Equal(target.Message[:], wantMsg[:]) {
			t.Fatalf("Targets[%d].Message = %x, want %x", i, target.Message, wantMsg)
		}
		if !bytes.Equal(target.TxID[:], algocrypto.TransactionID(txns[i])[:]) {
			t.Fatalf("Targets[%d].TxID = %x, want SDK transaction ID", i, target.TxID)
		}
	}
}

// The handler settles the request's ID before the service runs; the plan
// keeps it as given.
func TestPrepareComponentSigningKeepsTheRequestID(t *testing.T) {
	sender := types.Address{1}.String()
	receiver := types.Address{2}.String()
	txn := paymentTransaction(t, sender, receiver, 7)

	plan := mustPrepareComponentSigning(t, componentPlanRequest{
		RequestID:     "req-42",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	})
	if plan.RequestID != "req-42" {
		t.Fatalf("RequestID = %q, want the request's req-42", plan.RequestID)
	}
}

func TestPrepareComponentSigningUsesCosignerRoleDomain(t *testing.T) {
	sender := types.Address{3}.String()
	receiver := types.Address{4}.String()
	txn := paymentTransaction(t, sender, receiver, 7)

	req := componentPlanRequest{
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}

	plan := judgeComponentPlan(t, mustPrepareComponentSigning(t, req))
	// The cosigner signs a domain-tagged message, never the TxID the spending
	// key signs.
	txID := plan.Group.Entries[0].TxID
	if bytes.Equal(plan.Targets[0].Message[:], txID[:]) {
		t.Fatal("cosigner component message is the TxID")
	}
}

func TestSigningServiceSignComponentDispatchesAfterValidation(t *testing.T) {
	sender := types.Address{7}.String()
	receiver := types.Address{8}.String()
	txn := testnetPaymentTransaction(t, sender, receiver, 10)

	_, err := (&Service{Planner: cosignerTestPlanner, HoldsCosignerKey: holdsAllCosignerKeys}).signComponentWithContext(context.Background(), componentPlanRequest{
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, nil)
	if err == nil || err.Kind != ErrorInternal {
		t.Fatalf("SignComponentWithContext() error = %#v, want internal (policy not loaded)", err)
	}
}

func TestSignComponentCosignerFailsClosedWithoutLoadedPolicyBeforeKeyLoad(t *testing.T) {
	componentKey := testFalconComponentSelector(t, 0xab)
	txn := testnetPaymentTransaction(t, types.Address{20}.String(), types.Address{21}.String(), 1)
	store := &componentKeyStore{}

	_, err := (&Service{Planner: cosignerTestPlanner, HoldsCosignerKey: holdsAllCosignerKeys}).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-no-policy",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorInternal {
		t.Fatalf("SignComponentWithContext() error = %#v, want internal (policy not loaded)", err)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerRequiresTransferPolicyBeforeKeyLoad(t *testing.T) {
	// A compiled document always carries a transfer policy; build the
	// degenerate shape directly to exercise the defensive check, which must
	// reject rather than let routing sit out.
	cfg := cosignerPolicyConfigForSigningTest(t, "")
	cfg.TransferPolicy = nil
	componentKey := testFalconComponentSelector(t, 0xab)
	txn := testnetPaymentTransaction(t, types.Address{22}.String(), types.Address{23}.String(), 1)
	store := &componentKeyStore{}

	_, err := cosignerTestService(t, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-no-routing",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.TransferRoutingRouteMissRuleID) {
		t.Fatalf("SignComponentWithContext() error = %q, want a route miss", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerRejectsNonTransferBeforeKeyLoad(t *testing.T) {
	source := types.Address{24}
	cfg := wildcardCosignerPolicy(t)
	txn := types.Transaction{
		Type: types.ApplicationCallTx,
		Header: types.Header{
			Sender:      source,
			Fee:         types.MicroAlgos(1000),
			FirstValid:  10,
			LastValid:   20,
			GenesisHash: testDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
	}
	store := &componentKeyStore{}

	_, err := cosignerTestService(t, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-appl",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.TransactionTypeRuleID("appl")) {
		t.Fatalf("SignComponentWithContext() error = %q, want the type gate to reject the application call", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerRejectsRouteMissBeforeKeyLoad(t *testing.T) {
	source := types.Address{25}.String()
	allowed := types.Address{26}.String()
	blocked := types.Address{27}.String()
	cfg := cosignerRoutePolicy(t, source, allowed)
	txn := testnetPaymentTransaction(t, source, blocked, 1)
	store := &componentKeyStore{}

	_, err := cosignerTestService(t, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-route-miss",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.TransferRoutingRouteMissRuleID) {
		t.Fatalf("SignComponentWithContext() error = %q, want route miss", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestCosignerComponentPolicyIsSelectedByComponentKey(t *testing.T) {
	source := types.Address{25}.String()
	firstDest := types.Address{26}.String()
	secondDest := types.Address{27}.String()
	firstKey := testFalconComponentSelector(t, 0xab)
	secondKey := testFalconComponentSelector(t, 0xcd)
	svc := &Service{
		PolicyFor: keyedPolicy(map[string]*policy.Config{
			firstKey:  cosignerRoutePolicy(t, source, firstDest),
			secondKey: cosignerRoutePolicy(t, source, secondDest),
		}, nil),
		Planner:          cosignerTestPlanner,
		HoldsCosignerKey: holdsAllCosignerKeys,
	}
	txn := testnetPaymentTransaction(t, source, secondDest, 1)
	plan := mustPrepareComponentSigning(t, componentPlanRequest{
		RequestID:     "cmp-cosigner-per-key",
		ComponentKey:  secondKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	})
	if signErr := svc.runCosignerGates(context.Background(), plan); signErr != nil {
		t.Fatalf("runCosignerGates() error = %v", signErr)
	}

	plan.ComponentKey = firstKey
	signErr := svc.runCosignerGates(context.Background(), plan)
	if signErr == nil || !strings.Contains(signErr.Message, policy.TransferRoutingRouteMissRuleID) {
		t.Fatalf("runCosignerGates(first key) error = %#v, want route miss", signErr)
	}
}

func TestSignComponentCosignerRejectsKeyNotHeldBeforePolicy(t *testing.T) {
	componentKey := testFalconComponentSelector(t, 0xab)
	txn := testnetPaymentTransaction(t, types.Address{20}.String(), types.Address{21}.String(), 1)
	store := &componentKeyStore{}
	svc := &Service{
		PolicyFor:        fixedPolicy(wildcardCosignerPolicy(t)),
		Planner:          cosignerTestPlanner,
		HoldsCosignerKey: func(string) bool { return false },
	}
	_, err := svc.signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-not-held",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "not found") {
		t.Fatalf("SignComponentWithContext() error = %#v, want key not found", err)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0", store.calls)
	}
}

func TestSignComponentCosignerRejectsInheritedReviewRouteMissBeforeKeyLoad(t *testing.T) {
	// Decode refuses review on a cosigner node; a hand-built config that
	// reviews a route miss must still be rejected, never waited on.
	cfg := cosignerPolicyConfigForSigningTest(t, "")
	cfg.TransferPolicy.OnNoRoute = policy.TransferOnNoRouteReview
	txn := testnetPaymentTransaction(t, types.Address{33}.String(), types.Address{34}.String(), 1)
	store := &componentKeyStore{}

	_, err := cosignerTestService(t, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-review-route-miss",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.TransferRoutingRouteMissRuleID) {
		t.Fatalf("SignComponentWithContext() error = %q, want the review route miss rejected", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerRejectsInheritedReviewAboveBeforeKeyLoad(t *testing.T) {
	source := types.Address{35}.String()
	dest := types.Address{36}.String()
	cfg := routingPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {
    "on_no_route": "reject",
    "routes": [
      {
        "id": "inherited_review_route",
        "networks": ["testnet"],
        "sources": [%q],
        "assets": ["algo"],
        "destinations": [%q],
        "limits": {"testnet": {"algo": {"review_above": "1"}}}
      }
    ]
  }
}`, source, dest))
	txn := testnetPaymentTransaction(t, source, dest, 2)
	store := &componentKeyStore{}

	_, err := cosignerTestService(t, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-review-above",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, "transfer_policy:inherited_review_route:review_above") {
		t.Fatalf("SignComponentWithContext() error = %q, want inherited review threshold rejection", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerRejectsRekeyBeforeKeyLoad(t *testing.T) {
	source := types.Address{28}.String()
	dest := types.Address{29}.String()
	txn := testnetPaymentTransaction(t, source, dest, 1)
	txn.RekeyTo = types.Address{30}
	store := &componentKeyStore{}
	audit := &testAuditLogger{}

	_, err := (&Service{
		PolicyFor:        fixedPolicy(cosignerRoutePolicy(t, source, dest)),
		Planner:          cosignerTestPlanner,
		HoldsCosignerKey: holdsAllCosignerKeys,
		AuditLog:         audit,
	}).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-rekey",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.CosignerRekeyRuleID) {
		t.Fatalf("SignComponentWithContext() error = %q, want rekey rejection", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
	if len(audit.rejected) != 1 {
		t.Fatalf("rejected audit entries = %#v, want one", audit.rejected)
	}
	if got := audit.rejected[0].policyRule; got != policy.CosignerRekeyRuleID {
		t.Fatalf("audit policyRule = %q, want %q", got, policy.CosignerRekeyRuleID)
	}
}

// A cosigner refuses to cosign a rekey to the address of an Ed25519 witness
// key it holds, at any position, even when its policy allows the rekey: that
// key signs only component messages, so the account could never spend again.
// A rekey to any other address is the policy's question.
func TestSignComponentCosignerRefusesARekeyToItsOwnEd25519Key(t *testing.T) {
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x46}, ed25519.SeedSize))
	edPublic := edPrivate.Public().(ed25519.PublicKey)
	edID, err := witness.ID(witness.Ed25519V1, edPublic)
	if err != nil {
		t.Fatal(err)
	}
	var edAddress types.Address
	copy(edAddress[:], edPublic)
	falconKey := testFalconComponentSelector(t, 0xab)
	snapshot := PlannerRuntimeSnapshot{
		KeyFiles: map[string]string{falconKey: "falcon.cos", edID: "ed25519.cos"},
		KeyTypes: map[string]string{falconKey: witness.Falcon1024V1, edID: witness.Ed25519V1},
		KeyMetadata: map[string]PlannerKeyMetadata{
			edID: {Category: keys.CategoryWitness, PublicKeyHex: hex.EncodeToString(edPublic)},
		},
	}
	source := types.Address{68}
	other := types.Address{69}
	cfg := cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {"routes": []},
  "rekey_policy": {
    "allowed": [
      {"sender": %q, "targets": [%q, %q]}
    ]
  }
}`, source.String(), edAddress.String(), other.String()))
	for name, tc := range map[string]struct {
		target  types.Address
		refused bool
	}{
		"its own Ed25519 key": {edAddress, true},
		"another address":     {other, false},
	} {
		txn := testnetPaymentTransaction(t, source.String(), source.String(), 0)
		txn.RekeyTo = tc.target
		store := &componentKeyStore{}
		_, signErr := (&Service{
			Planner:          &Planner{Snapshot: func() PlannerRuntimeSnapshot { return snapshot }},
			PolicyFor:        fixedPolicy(cfg),
			HoldsCosignerKey: holdsAllCosignerKeys,
			AuditLog:         &testAuditLogger{},
		}).signComponentWithContext(context.Background(), componentPlanRequest{
			RequestID:     "cmp-cosigner-own-key",
			ComponentKey:  falconKey,
			Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
			TargetIndices: []int{0},
		}, newComponentKeySession(store))
		refused := signErr != nil && signErr.Kind == ErrorRekeyTargetNotValid
		if refused != tc.refused {
			t.Fatalf("%s: error = %#v, want refused %t", name, signErr, tc.refused)
		}
		if tc.refused && store.calls != 0 {
			t.Fatalf("%s: the key was loaded before the refusal", name)
		}
	}
	// A held Ed25519 key whose public key can't be read leaves the set
	// unbuildable, and the rekey is refused rather than passed.
	broken := snapshot
	broken.KeyMetadata = map[string]PlannerKeyMetadata{edID: {Category: keys.CategoryWitness, PublicKeyHex: "zz"}}
	txn := testnetPaymentTransaction(t, source.String(), source.String(), 0)
	txn.RekeyTo = other
	_, signErr := (&Service{
		Planner:          &Planner{Snapshot: func() PlannerRuntimeSnapshot { return broken }},
		PolicyFor:        fixedPolicy(cfg),
		HoldsCosignerKey: holdsAllCosignerKeys,
		AuditLog:         &testAuditLogger{},
	}).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID: "cmp-cosigner-broken-key", ComponentKey: falconKey,
		Group: componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}), TargetIndices: []int{0},
	}, newComponentKeySession(&componentKeyStore{}))
	if signErr == nil || signErr.Kind != ErrorInternal {
		t.Fatalf("unreadable key: error = %#v, want an internal refusal", signErr)
	}
}

func TestSignComponentCosignerAllowsExplicitRekeyPolicy(t *testing.T) {
	publicKey, privateKey := testFalconComponentKeypair(t, 0x62)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}

	source := types.Address{68}
	target := types.Address{69}
	cfg := cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {"routes": []},
  "rekey_policy": {
    "allowed": [
      {"sender": %q, "targets": [%q]}
    ]
  }
}`, source.String(), target.String()))
	txn := testnetPaymentTransaction(t, source.String(), source.String(), 0)
	txn.RekeyTo = target
	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Falcon1024V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	store := &componentKeyStore{key: keyMaterial}

	result, signErr := cosignerTestServiceFor(componentKey, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-rekey-allow",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if signErr != nil {
		t.Fatalf("SignComponentWithContext() error = %v", signErr)
	}
	if store.calls != 1 {
		t.Fatalf("store calls = %d, want 1 after policy approval", store.calls)
	}
	if result == nil || len(result.Signatures) != 1 {
		t.Fatalf("result = %#v, want one signature", result)
	}
}

func TestSignComponentCosignerRejectsUnlistedRekeyTargetBeforeKeyLoad(t *testing.T) {
	source := types.Address{70}
	allowedTarget := types.Address{71}
	blockedTarget := types.Address{72}
	cfg := cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {"routes": []},
  "rekey_policy": {
    "allowed": [
      {"sender": %q, "targets": [%q]}
    ]
  }
}`, source.String(), allowedTarget.String()))
	txn := testnetPaymentTransaction(t, source.String(), source.String(), 0)
	txn.RekeyTo = blockedTarget
	store := &componentKeyStore{}

	_, err := cosignerTestServiceFor(testFalconComponentSelector(t, 0xbb), cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-rekey-deny",
		ComponentKey:  testFalconComponentSelector(t, 0xbb),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if !strings.Contains(err.Message, policy.CosignerRekeyRuleID) {
		t.Fatalf("SignComponentWithContext() error = %q, want rekey rejection", err.Message)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy rejection", store.calls)
	}
}

func TestSignComponentCosignerPolicyAllowsSigning(t *testing.T) {
	publicKey, privateKey := testFalconComponentKeypair(t, 0x61)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}

	source := types.Address{31}.String()
	dest := types.Address{32}.String()
	txn := testnetPaymentTransaction(t, source, dest, 1)
	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Falcon1024V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	store := &componentKeyStore{key: keyMaterial}
	audit := &testAuditLogger{}

	result, signErr := (&Service{
		PolicyFor:        fixedPolicy(cosignerRoutePolicy(t, source, dest)),
		Planner:          cosignerTestPlanner,
		HoldsCosignerKey: holdsAllCosignerKeys,
		AuditLog:         audit,
		KeyUse:           passthroughKeyUse,
	}).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-policy-pass",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if signErr != nil {
		t.Fatalf("SignComponentWithContext() error = %v", signErr)
	}
	if store.calls != 1 || store.gotAddress != componentKey {
		t.Fatalf("store calls = %d address %q, want one call for %q", store.calls, store.gotAddress, componentKey)
	}
	if result == nil || len(result.Signatures) != 1 {
		t.Fatalf("result = %#v, want one signature", result)
	}
	sigBytes, err := hex.DecodeString(result.Signatures[0].Signature)
	if err != nil {
		t.Fatalf("DecodeString(signature) error = %v", err)
	}
	plan := judgeComponentPlan(t, mustPrepareComponentSigning(t, componentPlanRequest{
		RequestID:     "cmp-cosigner-policy-pass",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}))
	if err := sigverify.Verify(sigconstruction.Falcon1024(), publicKey, plan.Targets[0].Message[:], sigBytes); err != nil {
		t.Fatal("cosigner signature does not verify over component message")
	}
	if len(audit.approved) != 1 || audit.approved[0].authAddress != componentKey {
		t.Fatalf("approved audit entries = %#v, want one component approval", audit.approved)
	}
	// The record names the ID the component message was built from, the one
	// the cosigner signed.
	signedTxID := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(plan.Targets[0].TxID[:])
	if got := audit.approved[0].record.TxID; got != signedTxID {
		t.Fatalf("approved txid = %s, want the signed target %s", got, signedTxID)
	}
}

func TestSigningServiceAssembleCosignedDispatchesAfterValidation(t *testing.T) {
	_, err := (&Service{}).AssembleWithContext(context.Background(), signerapi.AssemblyRequest{
		RequestID:     "asm-1",
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.AssemblyTarget{{
			TargetIndex:       0,
			AuthAddress:       "ADDR",
			BaseSignatures:    []string{"aa"},
			AssemblyReceipt:   "cc",
			CosignerSignature: "bb",
		}},
	}, nil)
	if err == nil || err.Kind != ErrorBadRequest {
		t.Fatalf("AssembleCosignedWithContext() error = %#v, want bad request", err)
	}
	if !strings.Contains(err.Message, "invalid msgpack") {
		t.Fatalf("AssembleCosignedWithContext() error = %q, want invalid msgpack", err.Message)
	}

	_, err = (&Service{}).AssembleWithContext(context.Background(), signerapi.AssemblyRequest{}, nil)
	if err == nil || err.Kind != ErrorBadRequest {
		t.Fatalf("AssembleCosignedWithContext(invalid) error = %#v, want bad request", err)
	}
}

// cosignedAssemblyFixture is a cosigned plain host this signer holds, and the
// signatures that authorize its spend of txn: the spending key's base
// signature and receipt, and the cosigner's component signature.
type cosignedAssemblyFixture struct {
	account           string
	bytecode          []byte
	keyMaterial       *coresigning.KeyMaterial
	baseSignature     []byte
	cosignerSignature []byte
	target            signerapi.AssemblyTarget
}

func newCosignedAssemblyFixture(t *testing.T, fill byte, entry canonical.Txn, targetIndex int) cosignedAssemblyFixture {
	t.Helper()
	spendingPublicKey, spendingPrivateKey := testFalconComponentKeypair(t, fill)
	cosignerPublicKey, cosignerPrivateKey := testFalconComponentKeypair(t, fill+1)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x12, fill}
	account := logicSigAddressForTest(t, bytecode)
	metadata := boundedCosignerTestMetadata(t, cosignerPublicKey)
	metadata.Contract, metadata.Bounds = hostmeta.PlainContract, nil
	if err := metadata.Validate(); err != nil {
		t.Fatal(err)
	}
	baseSignature, err := signerops.New().Sign(spendingPrivateKey, entry.TxID[:])
	if err != nil {
		t.Fatal(err)
	}
	receiptMessage, err := hostAssemblyReceiptMessage(account, metadata, []receiptTarget{{index: targetIndex, txID: entry.TxID}})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := signerops.New().Sign(spendingPrivateKey, receiptMessage[:])
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's one target is its sender's first transaction, the
	// leader, and its only one: the mask is 0.
	cosignerMessage := message.Message(entry.TxID, 0)
	cosignerSignature, err := signerops.New().Sign(cosignerPrivateKey, cosignerMessage[:])
	if err != nil {
		t.Fatal(err)
	}
	return cosignedAssemblyFixture{
		account:  account,
		bytecode: bytecode,
		keyMaterial: &coresigning.KeyMaterial{
			Type: "aplane.falcon1024.v1", Category: keys.CategoryDSALsig,
			BaseKeyType: "aplane.falcon1024.v1", PublicKey: append([]byte(nil), spendingPublicKey...),
			Bytecode: append([]byte(nil), bytecode...), Host: hostmeta.Clone(metadata),
		},
		baseSignature:     baseSignature,
		cosignerSignature: cosignerSignature,
		target: signerapi.AssemblyTarget{
			TargetIndex: targetIndex, AuthAddress: account,
			BaseSignatures:  []string{hex.EncodeToString(baseSignature)},
			AssemblyReceipt: hex.EncodeToString(receipt), CosignerSignature: hex.EncodeToString(cosignerSignature),
		},
	}
}

// Assembly builds a cosigned target from its stored program and both
// signatures, binds it to the account that authorizes it (here an account
// rekeyed to the cosigned one), and preserves a matching passthrough unchanged.
func TestAssembleDecodedCosignedVerifiesAndBuildsSignedGroup(t *testing.T) {
	sender := types.Address{18}.String()
	receiver := types.Address{19}.String()
	// The passthrough is another sender's: every transaction from a cosigned
	// target's sender is assembled with it.
	txns := []types.Transaction{
		testnetPaymentTransaction(t, sender, receiver, 1),
		testnetPaymentTransaction(t, types.Address{20}.String(), receiver, 2),
	}
	groupID, groupErr := algocrypto.ComputeGroupID(txns)
	if groupErr != nil {
		t.Fatal(groupErr)
	}
	txns[0].Group, txns[1].Group = groupID, groupID
	groupBytesHex := []string{txnutil.EncodeWithPrefixHex(txns[0]), txnutil.EncodeWithPrefixHex(txns[1])}
	group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
	if decodeErr != nil {
		t.Fatalf("DecodeCanonicalGroupHex() error = %v", decodeErr)
	}
	fixture := newCosignedAssemblyFixture(t, 0x52, group.Entries[0], 0)
	passthroughBytes := msgpack.Encode(types.SignedTxn{Txn: txns[1], Sig: types.Signature{0x01}})

	// Address-keyed: the cosigned target resolves to its key, while the
	// passthrough sender is not held by this signer, so the passthrough is not
	// mistaken for a locally held cosigned account.
	session := &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{fixture.account: fixture.keyMaterial}}
	req := signerapi.AssemblyRequest{
		RequestID:     "asm-live",
		GroupBytesHex: groupBytesHex,
		Targets:       []signerapi.AssemblyTarget{fixture.target},
		Passthrough: []signerapi.AssemblyPassthroughItem{{
			TargetIndex:  1,
			SignedTxnHex: hex.EncodeToString(passthroughBytes),
		}},
	}

	result, signErr := assembleDecoded(context.Background(), req, group, session)
	if signErr != nil {
		t.Fatalf("assembleDecoded() error = %v", signErr)
	}
	if result.RequestID != req.RequestID {
		t.Fatalf("RequestID = %q, want %q", result.RequestID, req.RequestID)
	}
	if len(result.SignedGroup) != 2 {
		t.Fatalf("SignedGroup len = %d, want 2", len(result.SignedGroup))
	}
	if result.SignedGroup[1] != hex.EncodeToString(passthroughBytes) {
		t.Fatalf("passthrough signed txn = %q, want original passthrough", result.SignedGroup[1])
	}

	signedTargetBytes, err := hex.DecodeString(result.SignedGroup[0])
	if err != nil {
		t.Fatalf("DecodeString(signed target) error = %v", err)
	}
	var signedTarget types.SignedTxn
	if err := msgpack.Decode(signedTargetBytes, &signedTarget); err != nil {
		t.Fatalf("Decode(signed target) error = %v", err)
	}
	if gotTxID, wantTxID := algocrypto.TransactionID(signedTarget.Txn), algocrypto.TransactionID(txns[0]); !bytes.Equal(gotTxID, wantTxID) {
		t.Fatalf("signed target txid = %x, want %x", gotTxID, wantTxID)
	}
	if signedTarget.Txn.Sender.String() != sender {
		t.Fatalf("signed target sender = %q, want %q", signedTarget.Txn.Sender.String(), sender)
	}
	if signedTarget.AuthAddr.String() != fixture.account {
		t.Fatalf("signed target auth address = %q, want cosigned account %q", signedTarget.AuthAddr.String(), fixture.account)
	}
	if !bytes.Equal(signedTarget.Lsig.Logic, fixture.bytecode) {
		t.Fatalf("LogicSig bytecode = %x, want %x", signedTarget.Lsig.Logic, fixture.bytecode)
	}
	if len(signedTarget.Lsig.Args) != 2 || !bytes.Equal(signedTarget.Lsig.Args[0], fixture.baseSignature) ||
		!bytes.Equal(signedTarget.Lsig.Args[1], fixture.cosignerSignature) {
		t.Fatalf("LogicSig args = %x, want the base and cosigner signatures", signedTarget.Lsig.Args)
	}
	if fixture.keyMaterial.Type != "" || fixture.keyMaterial.Bytecode != nil || fixture.keyMaterial.PublicKey != nil {
		t.Fatalf("key material was not zeroed after assembly: %#v", fixture.keyMaterial)
	}
}

// A cosigned account this signer holds signs only through component signing and
// assembly. Supplied as an already-signed passthrough, as its sender or as the
// account a sender is rekeyed to, it is refused, so a passthrough can never
// carry a cosigned account's transaction past the cosigner.
func TestAssembleDecodedRejectsALocallyHeldCosignedAccountAsPassthrough(t *testing.T) {
	cosignerPub, _ := testFalconComponentKeypair(t, 0x73)
	validSpendCosigned := boundedCosignerTestMetadata(t, cosignerPub)
	cosigned := types.Address{31}.String()
	rekeyed := types.Address{32}.String()
	txn := paymentTransaction(t, cosigned, types.Address{33}.String(), 5)
	txn.Fee = 1000
	rekeyedTxn := paymentTransaction(t, rekeyed, types.Address{33}.String(), 6)
	rekeyedTxn.Fee = 1000
	// Confirm both transactions classify cleanly onto the cosigned spend path so
	// this test pins A8's cosigned-path arm rather than the fail-closed arm.
	for label, candidate := range map[string]types.Transaction{"sender": txn, "rekeyed": rekeyedTxn} {
		path, _, err := hostAccountPath(candidate, validSpendCosigned, nil)
		if err != nil || path != hostPathPureSpend {
			t.Fatalf("hostAccountPath(%s) = (%v, %v), want (%v, nil)", label, path, err, hostPathPureSpend)
		}
	}
	held := func() *componentKeyTestSession {
		return &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{
			cosigned: {Type: "aplane.falcon1024.v1", Host: validSpendCosigned},
		}}
	}
	var cosignedAddress types.Address
	copy(cosignedAddress[:], mustDecodeAddress(t, cosigned))
	for name, signed := range map[string]types.SignedTxn{
		"as the sender":        {Txn: txn, Sig: types.Signature{0x01}},
		"as the auth address":  {Txn: rekeyedTxn, AuthAddr: cosignedAddress, Sig: types.Signature{0x01}},
		"as a LogicSig sender": {Txn: txn, Lsig: types.LogicSig{Logic: []byte{0x06, 0x81, 0x01}}},
	} {
		t.Run(name, func(t *testing.T) {
			groupBytesHex := []string{txnutil.EncodeWithPrefixHex(signed.Txn)}
			group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			result, err := assembleDecoded(context.Background(), signerapi.AssemblyRequest{
				GroupBytesHex: groupBytesHex,
				Passthrough:   []signerapi.AssemblyPassthroughItem{{TargetIndex: 0, SignedTxnHex: hex.EncodeToString(msgpack.Encode(signed))}},
			}, group, held())
			if result != nil || err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "requires component assembly") {
				t.Fatalf("assembleDecoded() = %#v, %#v; want the cosigned passthrough refused", result, err)
			}
		})
	}
	// A held account without a cosigner is an ordinary passthrough.
	uncosigned := &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{
		cosigned: {Type: "aplane.falcon1024.v1", Host: &hostmeta.Metadata{Contract: hostmeta.Bounded2Contract}},
	}}
	groupBytesHex := []string{txnutil.EncodeWithPrefixHex(txn)}
	group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	signed := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn, Sig: types.Signature{0x01}}))
	if _, err := assembleDecoded(context.Background(), signerapi.AssemblyRequest{
		GroupBytesHex: groupBytesHex,
		Passthrough:   []signerapi.AssemblyPassthroughItem{{TargetIndex: 0, SignedTxnHex: signed}},
	}, group, uncosigned); err != nil {
		t.Fatalf("assembleDecoded(held account without a cosigner) error = %v", err)
	}
}

// TestRejectLocalCosignedPassthrough pins A8's path-aware passthrough guard:
// locally held cosigned accounts are refused on cosigned paths and fail closed
// on unclassifiable transactions, while uncosigned paths (rekey-only spends and
// listed rekeys signed via /sign) are admitted.
func TestRejectLocalCosignedPassthrough(t *testing.T) {
	_, spendingPriv := testFalconComponentKeypair(t, 0x74)
	cosignerPub, _ := testFalconComponentKeypair(t, 0x75)
	account := types.Address{41}.String()
	listedTarget := types.Address{42}
	otherTarget := types.Address{43}

	spendCosigned := boundedCosignerTestMetadata(t, cosignerPub)
	rekeyOnly := boundedCosignerTestMetadata(t, cosignerPub)
	rekeyOnly.Rekey = hostmeta.RekeySpendingKey
	rekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	rekeyOnly.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(rekeyOnly.Cosigner)
	if err := rekeyOnly.Validate(); err != nil {
		t.Fatal(err)
	}

	list, err := rekeylist.FromSpendingKey(spendingPriv, []types.Address{listedTarget})
	if err != nil {
		t.Fatal(err)
	}
	root := list.Root()
	list.Zero()
	corridor := boundedCosignerTestMetadata(t, cosignerPub)
	corridor.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth, RootHex: hex.EncodeToString(root[:])}
	corridor.DerivedArgs = []hostmeta.DerivedArg{{Name: "rekey_list_proof", Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter, MaxSize: rekeylist.ProofSize}}
	cosignerSlot := corridor.ArgumentLayout[1]
	cosignerSlot.Index = 2
	corridor.ArgumentLayout = []hostmeta.ArgumentSlot{corridor.ArgumentLayout[0], {
		Index: 1, Name: "rekey_list_proof", Source: hostmeta.ArgSourceDerived, MaxSize: rekeylist.ProofSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired},
	}, cosignerSlot}
	if err := corridor.Validate(); err != nil {
		t.Fatal(err)
	}

	plusRekeyOnly := hostmeta.Clone(corridor)
	plusRekeyOnly.Rekey = hostmeta.RekeySpendingKey
	plusRekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	plusRekeyOnly.ArgumentLayout[2].Paths = hostmeta.CosignerSlotPaths(plusRekeyOnly.Cosigner)
	if err := plusRekeyOnly.Validate(); err != nil {
		t.Fatal(err)
	}

	spendTxn := paymentTransaction(t, account, otherTarget.String(), 5)
	spendTxn.Fee = 1_000
	listedRekeyTxn := paymentTransaction(t, account, account, 0)
	listedRekeyTxn.Fee = 1_000
	listedRekeyTxn.RekeyTo = listedTarget
	unlistedRekeyTxn := paymentTransaction(t, account, account, 0)
	unlistedRekeyTxn.Fee = 1_000
	unlistedRekeyTxn.RekeyTo = otherTarget
	overFeeSpend := spendTxn
	overFeeSpend.Fee = 999_999

	listParams := map[string]string{hostmeta.RekeyListEntriesParameter: listedTarget.String()}
	for _, tc := range []struct {
		name     string
		metadata *hostmeta.Metadata
		params   map[string]string
		txn      types.Transaction
		wantErr  bool
	}{
		{"spend-cosigned spend refused", spendCosigned, nil, spendTxn, true},
		{"rekey-only spend admitted", rekeyOnly, nil, spendTxn, false},
		{"rekey-only spending rekey refused", rekeyOnly, nil, unlistedRekeyTxn, true},
		{"Corridor listed rekey admitted", corridor, listParams, listedRekeyTxn, false},
		{"Corridor unlisted rekey fails closed", corridor, listParams, unlistedRekeyTxn, true},
		{"Corridor spend refused", corridor, listParams, spendTxn, true},
		{"plus-cosigned rekey-only listed rekey admitted", plusRekeyOnly, listParams, listedRekeyTxn, false},
		{"plus-cosigned rekey-only unlisted rekey refused", plusRekeyOnly, listParams, unlistedRekeyTxn, true},
		{"plus-cosigned rekey-only spend admitted", plusRekeyOnly, listParams, spendTxn, false},
		{"unclassifiable over-fee txn fails closed", rekeyOnly, nil, overFeeSpend, true},
		{"missing rekey list parameter fails closed", corridor, nil, listedRekeyTxn, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := bytes.Repeat([]byte{0xAB}, 32)
			km := &coresigning.KeyMaterial{
				Type:       "aplane.falcon1024.v1",
				Value:      secret,
				Host:       hostmeta.Clone(tc.metadata),
				Parameters: tc.params,
			}
			session := &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{account: km}}
			stxn := types.SignedTxn{Txn: tc.txn, Lsig: types.LogicSig{Logic: []byte{0x06, 0x81, 0x01}}}
			err := rejectLocalCosignedPassthrough(context.Background(), stxn, 0, session)
			if tc.wantErr && (err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, "requires component assembly")) {
				t.Fatalf("rejectLocalCosignedPassthrough() = %#v, want component assembly refusal", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("rejectLocalCosignedPassthrough() = %#v, want nil", err)
			}
			for i, b := range secret {
				if b != 0 {
					t.Fatalf("key material not zeroed at byte %d: %#x", i, b)
				}
			}
		})
	}
}

// rejectLocalCosignedPassthrough treats only ErrKeyNotFound as a foreign
// passthrough; ErrStoreLocked reports locked (not HTTP 500) and any other
// lookup error fails closed as internal.
func TestAssembleDecodedPassthroughKeyLookupErrors(t *testing.T) {
	sender := types.Address{34}.String()
	auth := types.Address{35}.String()
	var authAddress types.Address
	copy(authAddress[:], mustDecodeAddress(t, auth))
	txn := paymentTransaction(t, sender, types.Address{36}.String(), 8)
	signed := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn, AuthAddr: authAddress, Sig: types.Signature{0x01}}))
	groupBytesHex := []string{txnutil.EncodeWithPrefixHex(txn)}
	group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	req := signerapi.AssemblyRequest{
		GroupBytesHex: groupBytesHex,
		Passthrough:   []signerapi.AssemblyPassthroughItem{{TargetIndex: 0, SignedTxnHex: signed}},
	}

	t.Run("not found continues as foreign passthrough", func(t *testing.T) {
		session := &componentKeyTestSession{err: keystore.ErrKeyNotFound}
		result, err := assembleDecoded(context.Background(), req, group, session)
		if err != nil || result == nil {
			t.Fatalf("assembleDecoded(not found) = %#v, %#v; want foreign passthrough accepted", result, err)
		}
		if session.calls != 2 {
			t.Fatalf("GetKeyWithContext calls = %d, want 2 (sender and auth_addr)", session.calls)
		}
	})

	t.Run("store locked returns locked error", func(t *testing.T) {
		session := &componentKeyTestSession{err: fmt.Errorf("mid-request lock: %w", keystore.ErrStoreLocked)}
		result, err := assembleDecoded(context.Background(), req, group, session)
		if result != nil || err == nil || err.Kind != ErrorLocked || err.Message != lockedMessage {
			t.Fatalf("assembleDecoded(locked) = %#v, %#v; want locked error", result, err)
		}
	})

	t.Run("store locked on auth_addr candidate returns locked error", func(t *testing.T) {
		session := &sequenceComponentKeyTestSession{
			errs: []error{keystore.ErrKeyNotFound, keystore.ErrStoreLocked},
		}
		result, err := assembleDecoded(context.Background(), req, group, session)
		if result != nil || err == nil || err.Kind != ErrorLocked || err.Message != lockedMessage {
			t.Fatalf("assembleDecoded(locked on auth_addr) = %#v, %#v; want locked error", result, err)
		}
	})

	t.Run("other lookup error fails closed as internal", func(t *testing.T) {
		session := &componentKeyTestSession{err: errors.New("corrupt key file")}
		result, err := assembleDecoded(context.Background(), req, group, session)
		if result != nil || err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, "corrupt key file") {
			t.Fatalf("assembleDecoded(other error) = %#v, %#v; want internal error", result, err)
		}
	})
}

type sequenceComponentKeyTestSession struct {
	errs  []error
	calls int
}

func (s *sequenceComponentKeyTestSession) GetKeyWithContext(_ context.Context, _ string) (*coresigning.KeyMaterial, error) {
	if s.calls >= len(s.errs) {
		return nil, keystore.ErrKeyNotFound
	}
	err := s.errs[s.calls]
	s.calls++
	return nil, err
}

func mustDecodeAddress(t *testing.T, address string) []byte {
	t.Helper()
	decoded, err := types.DecodeAddress(address)
	if err != nil {
		t.Fatal(err)
	}
	return decoded[:]
}

// The handler settles the request's ID before the service runs; assembly
// returns it as given.
func TestAssembleDecodedCosignedReturnsTheRequestID(t *testing.T) {
	txn := paymentTransaction(t, types.Address{17}.String(), types.Address{18}.String(), 7)
	groupBytesHex := []string{txnutil.EncodeWithPrefixHex(txn)}
	group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
	if decodeErr != nil {
		t.Fatalf("DecodeCanonicalGroupHex() error = %v", decodeErr)
	}
	passthroughBytes := msgpack.Encode(types.SignedTxn{Txn: txn, Sig: types.Signature{0x01}})

	result, signErr := assembleDecoded(context.Background(), signerapi.AssemblyRequest{
		RequestID:     "req-43",
		GroupBytesHex: groupBytesHex,
		Passthrough: []signerapi.AssemblyPassthroughItem{{
			TargetIndex:  0,
			SignedTxnHex: hex.EncodeToString(passthroughBytes),
		}},
	}, group, &componentKeyTestSession{})
	if signErr != nil {
		t.Fatalf("assembleDecoded() error = %v", signErr)
	}
	if result.RequestID != "req-43" {
		t.Fatalf("RequestID = %q, want the request's req-43", result.RequestID)
	}
}

func TestAssembleDecodedCosignedRejectsMismatchedPassthrough(t *testing.T) {
	sender := types.Address{21}.String()
	txn := paymentTransaction(t, sender, types.Address{22}.String(), 16)
	wrongTxn := paymentTransaction(t, sender, types.Address{23}.String(), 17)
	groupBytesHex := []string{txnutil.EncodeWithPrefixHex(txn)}
	group, decodeErr := canonical.DecodeGroupHex(groupBytesHex)
	if decodeErr != nil {
		t.Fatalf("DecodeCanonicalGroupHex() error = %v", decodeErr)
	}
	wrongSignedBytes := msgpack.Encode(types.SignedTxn{Txn: wrongTxn})

	result, signErr := assembleDecoded(context.Background(), signerapi.AssemblyRequest{
		RequestID:     "asm-bad-passthrough",
		GroupBytesHex: groupBytesHex,
		Passthrough: []signerapi.AssemblyPassthroughItem{{
			TargetIndex:  0,
			SignedTxnHex: hex.EncodeToString(wrongSignedBytes),
		}},
	}, group, &componentKeyTestSession{})
	if result != nil {
		t.Fatalf("result = %#v, want nil", result)
	}
	if signErr == nil || signErr.Kind != ErrorBadRequest {
		t.Fatalf("assembleDecoded() error = %#v, want bad request", signErr)
	}
	if !strings.Contains(signErr.Message, "signed transaction does not match group transaction") {
		t.Fatalf("assembleDecoded() error = %q, want passthrough mismatch", signErr.Message)
	}
}

func TestSignPreparedCosignerComponentsSignsFalconMessages(t *testing.T) {
	falcon1024keygen.RegisterWitnessKeygen()
	publicKey, privateKey := testFalconComponentKeypair(t, 0x42)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}

	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Falcon1024V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	session := &componentKeyTestSession{key: keyMaterial}
	plan := preparedCosignerComponentPlan(t, componentKey)

	result, signErr := signPreparedCosignerComponents(context.Background(), plan, session)
	if signErr != nil {
		t.Fatalf("signPreparedCosignerComponents() error = %v", signErr)
	}
	if session.calls != 1 || session.gotAddress != componentKey {
		t.Fatalf("session calls = %d address %q, want one call for %q", session.calls, session.gotAddress, componentKey)
	}
	if result.RequestID != plan.RequestID || result.ComponentKey != componentKey {
		t.Fatalf("result metadata = %#v, want request_id %q component_key %q", result, plan.RequestID, componentKey)
	}
	if len(result.Signatures) != len(plan.Targets) {
		t.Fatalf("Signatures len = %d, want %d", len(result.Signatures), len(plan.Targets))
	}
	for i, sig := range result.Signatures {
		if sig.TargetIndex != plan.Targets[i].TargetIndex {
			t.Fatalf("signature %d target index = %d, want %d", i, sig.TargetIndex, plan.Targets[i].TargetIndex)
		}
		if sig.SignatureScheme != witness.Falcon1024V1 {
			t.Fatalf("signature scheme = %q, want %s", sig.SignatureScheme, witness.Falcon1024V1)
		}
		sigBytes, err := hex.DecodeString(sig.Signature)
		if err != nil {
			t.Fatalf("DecodeString(signature) error = %v", err)
		}
		if err := sigverify.Verify(sigconstruction.Falcon1024(), publicKey, plan.Targets[i].Message[:], sigBytes); err != nil {
			t.Fatalf("signature %d does not verify over prepared component message", i)
		}
	}
	if keyMaterial.Type != "" || keyMaterial.Value != nil {
		t.Fatalf("key material was not zeroed after signing: %#v", keyMaterial)
	}
}

// An Ed25519 cosigner key signs each target's prepared message, the same
// message a Falcon-1024 one signs, and reports its key type as the scheme.
func TestSignPreparedCosignerComponentsSignsEd25519Messages(t *testing.T) {
	edkeygen.RegisterWitnessKeygen()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	publicKey := []byte(privateKey.Public().(ed25519.PublicKey))
	componentKey, err := witness.ID(witness.Ed25519V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Ed25519V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	session := &componentKeyTestSession{key: keyMaterial}
	plan := preparedCosignerComponentPlan(t, componentKey)

	result, signErr := signPreparedCosignerComponents(context.Background(), plan, session)
	if signErr != nil {
		t.Fatalf("signPreparedCosignerComponents() error = %v", signErr)
	}
	if len(result.Signatures) != len(plan.Targets) {
		t.Fatalf("Signatures len = %d, want %d", len(result.Signatures), len(plan.Targets))
	}
	for i, sig := range result.Signatures {
		if sig.SignatureScheme != witness.Ed25519V1 {
			t.Fatalf("signature scheme = %q, want %s", sig.SignatureScheme, witness.Ed25519V1)
		}
		sigBytes, err := hex.DecodeString(sig.Signature)
		if err != nil {
			t.Fatalf("DecodeString(signature) error = %v", err)
		}
		if len(sigBytes) != witness.Ed25519SignatureSize {
			t.Fatalf("signature %d is %d bytes, want %d", i, len(sigBytes), witness.Ed25519SignatureSize)
		}
		if err := sigverify.Verify(sigconstruction.Ed25519(), publicKey, plan.Targets[i].Message[:], sigBytes); err != nil {
			t.Fatalf("signature %d does not verify over prepared component message", i)
		}
	}
	if keyMaterial.Type != "" || keyMaterial.Value != nil {
		t.Fatalf("key material was not zeroed after signing: %#v", keyMaterial)
	}
}

func TestSignPreparedCosignerComponentsSignsFalcon1024Messages(t *testing.T) {
	falcon1024keygen.RegisterWitnessKeygen()

	publicKey, privateKey, err := signerops.New().GenerateKeypair(bytes.Repeat([]byte{0x43}, 64))
	if err != nil {
		t.Fatalf("GenerateKeypair() error = %v", err)
	}
	if len(publicKey) != falcon1024family.PublicKeySize {
		t.Fatalf("public key length = %d, want %d", len(publicKey), falcon1024family.PublicKeySize)
	}
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}

	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Falcon1024V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	session := &componentKeyTestSession{key: keyMaterial}
	plan := preparedCosignerComponentPlan(t, componentKey)

	result, signErr := signPreparedCosignerComponents(context.Background(), plan, session)
	if signErr != nil {
		t.Fatalf("signPreparedCosignerComponents() error = %v", signErr)
	}
	if session.calls != 1 || session.gotAddress != componentKey {
		t.Fatalf("session calls = %d address %q, want one call for %q", session.calls, session.gotAddress, componentKey)
	}
	if result.RequestID != plan.RequestID || result.ComponentKey != componentKey {
		t.Fatalf("result metadata = %#v, want request_id %q component_key %q", result, plan.RequestID, componentKey)
	}
	if len(result.Signatures) != len(plan.Targets) {
		t.Fatalf("Signatures len = %d, want %d", len(result.Signatures), len(plan.Targets))
	}
	for i, sig := range result.Signatures {
		if sig.TargetIndex != plan.Targets[i].TargetIndex {
			t.Fatalf("signature %d target index = %d, want %d", i, sig.TargetIndex, plan.Targets[i].TargetIndex)
		}
		if sig.SignatureScheme != witness.Falcon1024V1 {
			t.Fatalf("signature scheme = %q, want %s", sig.SignatureScheme, witness.Falcon1024V1)
		}
		sigBytes, err := hex.DecodeString(sig.Signature)
		if err != nil {
			t.Fatalf("DecodeString(signature) error = %v", err)
		}
		if err := sigverify.Verify(sigconstruction.Falcon1024(), publicKey, plan.Targets[i].Message[:], sigBytes); err != nil {
			t.Fatalf("signature %d does not verify over prepared component message: %v", i, err)
		}
	}
	if keyMaterial.Type != "" || keyMaterial.Value != nil {
		t.Fatalf("key material was not zeroed after signing: %#v", keyMaterial)
	}
}

func TestSignPreparedCosignerComponentsRejectsWrongKeyType(t *testing.T) {
	plan := preparedCosignerComponentPlan(t, testFalconComponentSelector(t, 0x11))
	session := &componentKeyTestSession{key: &coresigning.KeyMaterial{Type: "native.ed25519"}}

	_, err := signPreparedCosignerComponents(context.Background(), plan, session)
	if err == nil || err.Kind != ErrorBadRequest {
		t.Fatalf("signPreparedCosignerComponents() error = %#v, want bad request", err)
	}
}

func groupedPaymentTransactions(t *testing.T, sender, receiver string) []types.Transaction {
	t.Helper()
	txns := []types.Transaction{
		testnetPaymentTransaction(t, sender, receiver, 1),
		testnetPaymentTransaction(t, sender, receiver, 2),
	}
	groupID, err := algocrypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatalf("ComputeGroupID() error = %v", err)
	}
	txns[0].Group = groupID
	txns[1].Group = groupID
	return txns
}

func paymentTransaction(t *testing.T, sender, receiver string, amount uint64) types.Transaction {
	t.Helper()
	txn, err := transaction.MakePaymentTxn(
		sender,
		receiver,
		amount,
		nil,
		"",
		types.SuggestedParams{
			Fee:             types.MicroAlgos(1000),
			GenesisHash:     []byte("0123456789abcdef0123456789abcdef"),
			GenesisID:       "testnet-v1.0",
			FirstRoundValid: 10,
			LastRoundValid:  20,
		},
	)
	if err != nil {
		t.Fatalf("MakePaymentTxn() error = %v", err)
	}
	return txn
}

func testnetPaymentTransaction(t *testing.T, sender, receiver string, amount uint64) types.Transaction {
	t.Helper()
	txn := paymentTransaction(t, sender, receiver, amount)
	txn.GenesisHash = testDigest(t, apconfig.AlgorandTestnetGenesisHash)
	return txn
}

func holdsAllCosignerKeys(string) bool { return true }

// componentTestGroup decodes a group as SignComponentsWithContext does before
// it hands a cosigner request on.
func componentTestGroup(t *testing.T, hexes []string) *canonical.Group {
	t.Helper()
	group, err := canonical.DecodeGroupHex(hexes)
	if err != nil {
		t.Fatalf("DecodeGroupHex() error = %v", err)
	}
	return group
}

func cosignerTestService(t *testing.T, cfg *policy.Config) *Service {
	t.Helper()
	return cosignerTestServiceFor(testFalconComponentSelector(t, 0xab), cfg)
}

func cosignerTestServiceFor(componentKey string, cfg *policy.Config) *Service {
	return &Service{Planner: cosignerTestPlanner, PolicyFor: keyedPolicy(map[string]*policy.Config{componentKey: cfg}, nil), HoldsCosignerKey: holdsAllCosignerKeys, KeyUse: passthroughKeyUse}
}

func wildcardCosignerPolicy(t *testing.T) *policy.Config {
	t.Helper()
	return cosignerPolicyConfigForSigningTest(t, `{
  "transfer_policy": {
    "routes": [
      {
        "id": "allow_all_dev",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["*"]
      }
    ]
  }
}`)
}

func cosignerRoutePolicy(t *testing.T, source, destination string) *policy.Config {
	t.Helper()
	return cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {
    "routes": [
      {
        "id": "allow_test_route",
        "networks": ["testnet"],
        "sources": [%q],
        "assets": ["algo"],
        "destinations": [%q]
      }
    ]
  }
}`, source, destination))
}

func logicSigAddressForTest(t *testing.T, bytecode []byte) string {
	t.Helper()
	lsig := algocrypto.LogicSigAccount{
		Lsig: types.LogicSig{Logic: append([]byte(nil), bytecode...)},
	}
	address, err := lsig.Address()
	if err != nil {
		t.Fatalf("LogicSigAccount.Address() error = %v", err)
	}
	return address.String()
}

// mustPrepareComponentSigning is prepareComponentSigning for a request the
// test knows to be well formed.
func mustPrepareComponentSigning(t *testing.T, req componentPlanRequest) *ComponentSignPlan {
	t.Helper()
	plan, err := prepareComponentSigning(req)
	if err != nil {
		t.Fatalf("prepareComponentSigning() error = %#v", err)
	}
	return plan
}

// judgeComponentPlan sets the plan's messages as runCosignerGates does when
// every gate judged every covered position.
func judgeComponentPlan(t *testing.T, plan *ComponentSignPlan) *ComponentSignPlan {
	t.Helper()
	if err := (&Service{}).bindCosignerMessages(plan, judgedByAll(plan.Covered)); err != nil {
		t.Fatalf("bindCosignerMessages() error = %#v", err)
	}
	return plan
}

func preparedCosignerComponentPlan(t *testing.T, componentKey string) *ComponentSignPlan {
	t.Helper()
	sender := types.Address{11}.String()
	receiver := types.Address{12}.String()
	txn := paymentTransaction(t, sender, receiver, 12)
	plan := mustPrepareComponentSigning(t, componentPlanRequest{
		RequestID:     "cmp-cosigner",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	})
	return judgeComponentPlan(t, plan)
}

func testFalconComponentSelector(t *testing.T, fill byte) string {
	t.Helper()
	publicKey := bytes.Repeat([]byte{fill}, falcon1024family.PublicKeySize)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	return componentKey
}

func testFalconComponentKeypair(t *testing.T, fill byte) ([]byte, []byte) {
	t.Helper()
	falcon1024keygen.RegisterWitnessKeygen()
	publicKey, privateKey, err := signerops.New().GenerateKeypair(bytes.Repeat([]byte{fill}, 64))
	if err != nil {
		t.Fatalf("GenerateKeypair() error = %v", err)
	}
	return publicKey, privateKey
}

// cosignerTestPlanner is a cosigner's planner holding no key with an address:
// the cosigner gate builds its rekey-target set from it, and refuses a
// rekeying request when it has none.
var cosignerTestPlanner = &Planner{Snapshot: func() PlannerRuntimeSnapshot { return PlannerRuntimeSnapshot{} }}

type componentKeyTestSession struct {
	key        *coresigning.KeyMaterial
	keysByAddr map[string]*coresigning.KeyMaterial // optional per-address lookup; when set, addresses not present return not-found
	err        error
	calls      int
	gotAddress string
}

func (s *componentKeyTestSession) GetKeyWithContext(_ context.Context, address string) (*coresigning.KeyMaterial, error) {
	s.calls++
	s.gotAddress = address
	if s.err != nil {
		return nil, s.err
	}
	if s.keysByAddr != nil {
		km, ok := s.keysByAddr[address]
		if !ok {
			return nil, keystore.ErrKeyNotFound
		}
		return km, nil
	}
	return s.key, nil
}

type componentKeyStore struct {
	key        *coresigning.KeyMaterial
	err        error
	calls      int
	gotAddress string
}

func newComponentKeySession(store *componentKeyStore) *keystore.KeySession {
	session := keystore.NewKeySession(store)
	session.InitializeSession()
	return session
}

func (s *componentKeyStore) Get(_ context.Context, address string) (*coresigning.KeyMaterial, error) {
	s.calls++
	s.gotAddress = address
	if s.err != nil {
		return nil, s.err
	}
	return s.key, nil
}

func TestLoadCosignerComponentKeyMapsMissingKey(t *testing.T) {
	session := &componentKeyTestSession{err: keystore.ErrKeyNotFound}
	_, _, err := loadCosignerComponentKey(context.Background(), session, testFalconComponentSelector(t, 0x22))
	if err == nil || err.Kind != ErrorBadRequest {
		t.Fatalf("loadCosignerComponentKey() error = %#v, want bad request", err)
	}
}

func TestLoadCosignerComponentKeyRejectsMismatchedPublicPrivateKey(t *testing.T) {
	_, privateKey := testFalconComponentKeypair(t, 0x44)
	wrongPublicKey, _ := testFalconComponentKeypair(t, 0x45)
	componentKey, err := witness.ID(witness.Falcon1024V1, wrongPublicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}

	keyMaterial := &coresigning.KeyMaterial{
		Type:     witness.Falcon1024V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), wrongPublicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}
	session := &componentKeyTestSession{key: keyMaterial}

	_, _, loadErr := loadCosignerComponentKey(context.Background(), session, componentKey)
	if loadErr == nil || loadErr.Kind != ErrorInternal {
		t.Fatalf("loadCosignerComponentKey() error = %#v, want internal", loadErr)
	}
	if keyMaterial.Type != "" || keyMaterial.Value != nil {
		t.Fatalf("key material was not zeroed after mismatch: %#v", keyMaterial)
	}
}

func TestValidateCosignedPassthroughRequiresSignatureAndCanonical(t *testing.T) {
	sender := types.Address{1}.String()
	receiver := types.Address{2}.String()
	txn := paymentTransaction(t, sender, receiver, 1)

	group, decodeErr := canonical.DecodeGroupHex([]string{txnutil.EncodeWithPrefixHex(txn)})
	if decodeErr != nil {
		t.Fatalf("DecodeGroupHex() error = %v", decodeErr)
	}
	entry := group.Entries[0]
	// Sender is not a key this signer holds (the normal passthrough case).
	notHeld := &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{}}

	// Unsigned passthrough is rejected even though its TxID matches.
	unsigned := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn}))
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: unsigned}, entry, notHeld); err == nil {
		t.Fatal("unsigned passthrough: expected rejection, got nil")
	}

	// So is a multisig none of whose subsigs is signed, as /sign refuses it.
	unsignedMsig := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn, Msig: types.MultisigSig{
		Version: 1, Threshold: 1, Subsigs: []types.MultisigSubsig{{Key: make([]byte, 32)}},
	}}))
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: unsignedMsig}, entry, notHeld); err == nil || err.Message != "passthrough index 0 signed transaction carries no signature" {
		t.Fatalf("unsigned multisig passthrough: error = %v, want the no-signature refusal", err)
	}

	// A signed passthrough whose txn matches the canonical entry is accepted.
	signed := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn, Sig: types.Signature{0x01}}))
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: signed}, entry, notHeld); err != nil {
		t.Fatalf("signed passthrough: unexpected error %v", err)
	}
	// So is an escrow LogicSig, which carries a program and no signature.
	escrow := hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: txn, Lsig: types.LogicSig{Logic: []byte{0x0a, 0x81, 0x01}}}))
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: escrow}, entry, notHeld); err != nil {
		t.Fatalf("escrow LogicSig passthrough: unexpected error %v", err)
	}

	// A passthrough whose sender is a locally held cosigned account is rejected:
	// it must go through component assembly, not passthrough.
	cosignedSession := &componentKeyTestSession{keysByAddr: map[string]*coresigning.KeyMaterial{
		sender: {Type: "aplane.falcon1024.v1", Host: &hostmeta.Metadata{Cosigner: &hostmeta.CosignerAuthorization{}}},
	}}
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: signed}, entry, cosignedSession); err == nil {
		t.Fatal("cosigned-account passthrough: expected rejection, got nil")
	}

	// A non-not-found keystore error (e.g. locked session, decrypt failure) must
	// fail closed rather than be treated as a foreign passthrough.
	erroringSession := &componentKeyTestSession{err: fmt.Errorf("session locked")}
	if _, err := validateCosignedPassthrough(context.Background(), signerapi.AssemblyPassthroughItem{TargetIndex: 0, SignedTxnHex: signed}, entry, erroringSession); err == nil {
		t.Fatal("keystore error passthrough: expected fail-closed error, got nil")
	}
}

type limitedCosignerAuditLogger struct {
	testAuditLogger
	limited []testAuditEntry
}

func (l *limitedCosignerAuditLogger) LogCosignerComponentRejected(witnessKeyID, txnSender, reason, policyRuleID string) {
	l.limited = append(l.limited, testAuditEntry{authAddress: witnessKeyID, txnSender: txnSender, reason: reason, policyRule: policyRuleID})
}

// Cosigner policy rejections go through the rate-limited audit path when the
// audit log offers one, so a caller provoking rejections cannot rotate the
// cosigner's signing record out of the log.
func TestCosignerPolicyRejectionUsesLimitedAuditPath(t *testing.T) {
	source := types.Address{28}.String()
	dest := types.Address{29}.String()
	txn := testnetPaymentTransaction(t, source, dest, 1)
	txn.RekeyTo = types.Address{30}
	audit := &limitedCosignerAuditLogger{}

	_, err := (&Service{
		PolicyFor:        fixedPolicy(cosignerRoutePolicy(t, source, dest)),
		Planner:          cosignerTestPlanner,
		HoldsCosignerKey: holdsAllCosignerKeys,
		AuditLog:         audit,
	}).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-limited-audit",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(&componentKeyStore{}))
	if err == nil || err.Kind != ErrorForbidden {
		t.Fatalf("SignComponentWithContext() error = %#v, want forbidden", err)
	}
	if len(audit.rejected) != 0 {
		t.Fatalf("unlimited rejection entries = %#v, want none", audit.rejected)
	}
	if len(audit.limited) != 1 || audit.limited[0].policyRule != policy.CosignerRekeyRuleID || audit.limited[0].txnSender != source {
		t.Fatalf("limited rejection entries = %#v, want one rekey rejection for %s", audit.limited, source)
	}
}

// embeddedCosignerDefaultConfig compiles the shipped cosigner default: every
// type rejected, no routes, rekeys rejected.
func embeddedCosignerDefaultConfig(t *testing.T) *policy.Config {
	t.Helper()
	data, err := policy.EmbeddedDefault(noderole.RoleCosigner)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := policy.DecodePolicyV1(data, policy.DefaultKey, noderole.RoleCosigner)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := decoded.Compile(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A cosigner key with no document of its own follows the deny-all default:
// a payment and an application call are both rejected by the type gate,
// which runs before routing, and the key is never loaded.
func TestSignComponentCosignerKeyOnDenyAllDefaultRejectsEverything(t *testing.T) {
	source := types.Address{90}
	svc := &Service{Planner: cosignerTestPlanner, PolicyFor: keyedPolicy(nil, embeddedCosignerDefaultConfig(t)), HoldsCosignerKey: holdsAllCosignerKeys}
	header := types.Header{
		Sender:      source,
		Fee:         types.MicroAlgos(1000),
		FirstValid:  10,
		LastValid:   20,
		GenesisHash: testDigest(t, apconfig.AlgorandTestnetGenesisHash),
	}
	for name, txn := range map[string]types.Transaction{
		"pay":  {Type: types.PaymentTx, Header: header, PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{91}, Amount: 1}},
		"appl": {Type: types.ApplicationCallTx, Header: header, ApplicationFields: types.ApplicationFields{ApplicationCallTxnFields: types.ApplicationCallTxnFields{ApplicationID: 5}}},
	} {
		store := &componentKeyStore{}
		_, err := svc.signComponentWithContext(context.Background(), componentPlanRequest{
			RequestID:     "cmp-cosigner-default-" + name,
			ComponentKey:  testFalconComponentSelector(t, 0xab),
			Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
			TargetIndices: []int{0},
		}, newComponentKeySession(store))
		if err == nil || err.Kind != ErrorForbidden || !strings.Contains(err.Message, policy.TransactionTypeRuleID(name)) {
			t.Fatalf("%s: error = %#v, want %s rejected by the default", name, err, policy.TransactionTypeRuleID(name))
		}
		if store.calls != 0 {
			t.Fatalf("%s: store calls = %d, want 0 before policy rejection", name, store.calls)
		}
	}

	// A document of its own that allows pay but routes nothing rejects the
	// same payment as a route miss instead.
	own := cosignerPolicyConfigForSigningTest(t, "")
	svc = &Service{Planner: cosignerTestPlanner, PolicyFor: keyedPolicy(map[string]*policy.Config{testFalconComponentSelector(t, 0xab): own}, embeddedCosignerDefaultConfig(t)), HoldsCosignerKey: holdsAllCosignerKeys}
	pay := types.Transaction{Type: types.PaymentTx, Header: header, PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{91}, Amount: 1}}
	_, err := svc.signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-own-route-miss",
		ComponentKey:  testFalconComponentSelector(t, 0xab),
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(pay)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(&componentKeyStore{}))
	if err == nil || err.Kind != ErrorForbidden || !strings.Contains(err.Message, policy.TransferRoutingRouteMissRuleID) {
		t.Fatalf("own document without routes: error = %#v, want a route miss", err)
	}
}

// A rekey that rekey_policy allows is still refused when its genesis hash names
// no network this node recognizes: the cosigner refuses an unknown network
// before its policy runs, and never loads the key.
func TestSignComponentCosignerRefusesAllowedRekeyOnUnknownNetwork(t *testing.T) {
	publicKey, _ := testFalconComponentKeypair(t, 0x63)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	source := types.Address{78}
	target := types.Address{79}
	cfg := cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{
  "transfer_policy": {"routes": []},
  "rekey_policy": {
    "allowed": [
      {"sender": %q, "targets": [%q]}
    ]
  }
}`, source.String(), target.String()))
	txn := testnetPaymentTransaction(t, source.String(), source.String(), 0)
	txn.RekeyTo = target
	txn.GenesisHash = types.Digest{0xde, 0xad, 0xbe, 0xef}
	store := &componentKeyStore{}

	_, signErr := cosignerTestServiceFor(componentKey, cfg).signComponentWithContext(context.Background(), componentPlanRequest{
		RequestID:     "cmp-cosigner-rekey-unknown-network",
		ComponentKey:  componentKey,
		Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(txn)}),
		TargetIndices: []int{0},
	}, newComponentKeySession(store))
	if signErr == nil || signErr.Kind != ErrorBadRequest || !strings.Contains(signErr.Message, "unrecognized genesis hash") {
		t.Fatalf("SignComponentWithContext() error = %#v, want a bad request for the unknown network", signErr)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0 before policy", store.calls)
	}
}

// A cosigner component request signs each target's component message and
// audits each target, as decoded from the presented group. The test pins the
// signatures and the audit records through the public entry point.
func TestSignComponentsCosignerSignsAndAuditsEachTarget(t *testing.T) {
	edkeygen.RegisterWitnessKeygen()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x45}, ed25519.SeedSize))
	publicKey := []byte(privateKey.Public().(ed25519.PublicKey))
	componentKey, err := witness.ID(witness.Ed25519V1, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	store := &componentKeyStore{key: &coresigning.KeyMaterial{
		Type:     witness.Ed25519V1,
		Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}}
	audit := &testAuditLogger{}
	svc := cosignerTestServiceFor(componentKey, wildcardCosignerPolicy(t))
	svc.AuditLog = audit
	svc.IsUnlocked = func() bool { return true }

	txns := groupedPaymentTransactions(t, types.Address{51}.String(), types.Address{52}.String())
	hexes := []string{txnutil.EncodeWithPrefixHex(txns[0]), txnutil.EncodeWithPrefixHex(txns[1])}
	resp, signErr := svc.SignComponentsWithContext(context.Background(), signerapi.ComponentRequest{
		RequestID:     "cmp-characterize",
		GroupBytesHex: hexes,
		Targets: []signerapi.ComponentTarget{
			{TargetIndex: 1, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: componentKey},
			{TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: componentKey},
		},
	}, newComponentKeySession(store))
	if signErr != nil {
		t.Fatalf("SignComponentsWithContext() error = %v", signErr)
	}
	group, decodeErr := canonical.DecodeGroupHex(hexes)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if resp.RequestID != "cmp-characterize" || len(resp.Components) != 2 {
		t.Fatalf("response = %#v, want two components for cmp-characterize", resp)
	}
	for i, component := range resp.Components {
		// Both from one sender: the first leads, the second follows.
		msg := message.Message(group.Entries[0].TxID, 0b10)
		want := signerapi.Component{
			TargetIndex: i, Kind: signerapi.ComponentTargetKindCosigner,
			Signature:       hex.EncodeToString(ed25519.Sign(privateKey, msg[:])),
			SignatureScheme: witness.Ed25519V1,
		}
		if fmt.Sprintf("%#v", component) != fmt.Sprintf("%#v", want) {
			t.Fatalf("component %d = %#v, want %#v", i, component, want)
		}
	}
	groupID := base64.StdEncoding.EncodeToString(group.GroupID[:])
	groupTxIDs := []string{txIDString(group.Entries[0].TxID), txIDString(group.Entries[1].TxID)}
	if len(audit.approved) != 2 {
		t.Fatalf("approved = %#v, want two records", audit.approved)
	}
	for i, entry := range audit.approved {
		want := SignedRecord{
			AuthAddress: componentKey,
			TxnSender:   types.Address{51}.String(),
			Details:     fmt.Sprintf("cosigner component signature target %d signed", i),
			TxID:        groupTxIDs[i],
			Fee:         uint64(txns[i].Fee),
			GroupID:     groupID,
			GroupTxIDs:  groupTxIDs,
		}
		if fmt.Sprintf("%#v", entry.record) != fmt.Sprintf("%#v", want) {
			t.Fatalf("approved[%d] = %#v, want %#v", i, entry.record, want)
		}
	}
	if len(audit.rejected)+len(audit.rejectedRecords)+len(audit.failed) != 0 {
		t.Fatalf("unexpected refusal records: %#v %#v %#v", audit.rejected, audit.rejectedRecords, audit.failed)
	}
}

// A cosigner request that names a sender's later transaction but not its first
// is refused before any gate runs or key loads, and leaves no audit record:
// the signature over the named target's ID could not land, since the sender's
// first transaction checks it.
func TestSignComponentsRefusesALeaderLeftOut(t *testing.T) {
	edkeygen.RegisterWitnessKeygen()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x46}, ed25519.SeedSize))
	publicKey := []byte(privateKey.Public().(ed25519.PublicKey))
	componentKey, err := witness.ID(witness.Ed25519V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	store := &componentKeyStore{key: &coresigning.KeyMaterial{
		Type: witness.Ed25519V1, Category: keys.CategoryWitness,
		Value: &coresigning.WitnessKeyMaterial{
			WitnessKeyID: componentKey,
			PublicKey:    append([]byte(nil), publicKey...),
			PrivateKey:   append([]byte(nil), privateKey...),
		},
	}}
	audit := &testAuditLogger{}
	svc := cosignerTestServiceFor(componentKey, wildcardCosignerPolicy(t))
	svc.AuditLog = audit
	svc.IsUnlocked = func() bool { return true }

	txns := groupedPaymentTransactions(t, types.Address{51}.String(), types.Address{52}.String())
	_, signErr := svc.SignComponentsWithContext(context.Background(), signerapi.ComponentRequest{
		RequestID:           "cmp-leader-left-out",
		GroupBytesHex:       []string{txnutil.EncodeWithPrefixHex(txns[0]), txnutil.EncodeWithPrefixHex(txns[1])},
		Targets:             []signerapi.ComponentTarget{{TargetIndex: 1, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: componentKey}},
		ContextualPositions: []signerapi.ComponentContextPosition{{TargetIndex: 0}},
	}, newComponentKeySession(store))
	if signErr == nil || signErr.Kind != ErrorBadRequest || !strings.Contains(signErr.Message, "transaction 1 is from") || !strings.Contains(signErr.Message, "name that one") {
		t.Fatalf("SignComponentsWithContext() error = %#v, want a bad request naming transaction 1", signErr)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0", store.calls)
	}
	if n := len(audit.approved) + len(audit.rejected) + len(audit.rejectedRecords) + len(audit.failed) + len(audit.withheld); n != 0 {
		t.Fatalf("audit records = %d, want none", n)
	}
}

// Both component kinds refuse a group that does not decode, or whose dummy
// positions are mislabeled, with the same first error, before any key loads.
func TestSignComponentsRefusesUndecodableGroupsForEitherKind(t *testing.T) {
	sender, receiver := types.Address{53}.String(), types.Address{54}.String()
	divergent := groupedPaymentTransactions(t, sender, receiver)
	divergent[1].Group = types.Digest{9}
	original := testnetPaymentTransaction(t, sender, receiver, 1)
	dummies, err := coresigning.CreateDummyTransactions(1, types.SuggestedParams{
		Fee: original.Fee, FirstRoundValid: original.FirstValid, LastRoundValid: original.LastValid,
		GenesisID: original.GenesisID, GenesisHash: original.GenesisHash[:], FlatFee: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	undeclared := regroupedHex(t, []types.Transaction{original, dummies[0]})
	cases := []struct {
		name    string
		hexes   []string
		dummies []signerapi.ComponentDummyPosition
		want    string
	}{
		{name: "malformed bytes", hexes: []string{"5458aa"}, want: "invalid msgpack"},
		{name: "divergent group", hexes: []string{txnutil.EncodeWithPrefixHex(divergent[0]), txnutil.EncodeWithPrefixHex(divergent[1])}, want: "divergent group ID"},
		{name: "undeclared dummy", hexes: undeclared, want: "canonical signer-added dummy suffix beginning at position 1 must be declared as dummy_positions"},
		{
			name:    "fabricated dummy",
			hexes:   regroupedHex(t, []types.Transaction{original, testnetPaymentTransaction(t, sender, receiver, 2)}),
			dummies: []signerapi.ComponentDummyPosition{{TargetIndex: 1}},
			want:    "dummy position 1 is not the canonical signer-added dummy",
		},
	}
	targets := map[signerapi.ComponentTargetKind]signerapi.ComponentTarget{
		signerapi.ComponentTargetKindCosigner: {TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: testFalconComponentSelector(t, 0xab)},
		signerapi.ComponentTargetKindBase:     {TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: sender},
	}
	for _, tc := range cases {
		for kind, target := range targets {
			t.Run(tc.name+"/"+string(kind), func(t *testing.T) {
				store := &componentKeyStore{}
				svc := &Service{
					Planner: cosignerTestPlanner, Approval: &ApprovalService{}, Executor: &Executor{},
					PolicyFor: fixedPolicy(wildcardCosignerPolicy(t)), HoldsCosignerKey: holdsAllCosignerKeys,
					IsUnlocked: func() bool { return true },
				}
				var contextual []signerapi.ComponentContextPosition
				for i := 1; i < len(tc.hexes)-len(tc.dummies); i++ {
					contextual = append(contextual, signerapi.ComponentContextPosition{TargetIndex: i})
				}
				_, signErr := svc.SignComponentsWithContext(context.Background(), signerapi.ComponentRequest{
					RequestID: "cmp-undecodable", GroupBytesHex: tc.hexes,
					Targets: []signerapi.ComponentTarget{target}, ContextualPositions: contextual, DummyPositions: tc.dummies,
				}, newComponentKeySession(store))
				if signErr == nil || signErr.Kind != ErrorBadRequest || !strings.Contains(signErr.Message, tc.want) {
					t.Fatalf("SignComponentsWithContext() error = %#v, want bad request %q", signErr, tc.want)
				}
				if store.calls != 0 {
					t.Fatalf("store calls = %d, want none", store.calls)
				}
			})
		}
	}
}

// A cosigned bounded3 account's key registration takes the spend path, so its
// cosigner judges it: the shipped cosigner default rejects it by type, a
// per-key document that allows keyreg under a cap that covers an eligible
// registration's 2 ALGO signs it, and the same document under a transfer's
// cap rejects it by fee.
func TestSignComponentCosignerJudgesAKeyRegistration(t *testing.T) {
	publicKey, privateKey := testFalconComponentKeypair(t, 0x62)
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyreg := types.Transaction{
		Type: types.KeyRegistrationTx,
		Header: types.Header{
			Sender:      types.Address{92},
			Fee:         types.MicroAlgos(2_000_000 + 10_000),
			FirstValid:  10,
			LastValid:   20,
			GenesisHash: testDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
	}
	allowKeyreg := func(maxFee string) *policy.Config {
		return cosignerPolicyConfigForSigningTest(t, fmt.Sprintf(`{"transaction_types": {"*": "reject", "keyreg": "allow"}, "max_fee_microalgos": %q}`, maxFee))
	}
	for _, tc := range []struct {
		name   string
		own    *policy.Config
		ruleID string // "" when it signs
	}{
		{"the shipped default", nil, policy.TransactionTypeRuleID("keyreg")},
		{"a per-key document allowing keyreg", allowKeyreg("2010000"), ""},
		{"a per-key document with a transfer's cap", allowKeyreg("10000"), policy.MaxFeeExceededRuleID},
	} {
		own := map[string]*policy.Config{}
		if tc.own != nil {
			own[componentKey] = tc.own
		}
		store := &componentKeyStore{key: &coresigning.KeyMaterial{
			Type:     witness.Falcon1024V1,
			Category: keys.CategoryWitness,
			Value: &coresigning.WitnessKeyMaterial{
				WitnessKeyID: componentKey,
				PublicKey:    append([]byte(nil), publicKey...),
				PrivateKey:   append([]byte(nil), privateKey...),
			},
		}}
		svc := &Service{Planner: cosignerTestPlanner, PolicyFor: keyedPolicy(own, embeddedCosignerDefaultConfig(t)),
			HoldsCosignerKey: holdsAllCosignerKeys, AuditLog: &testAuditLogger{}, KeyUse: passthroughKeyUse}
		result, signErr := svc.signComponentWithContext(context.Background(), componentPlanRequest{
			RequestID:     "cmp-cosigner-keyreg",
			ComponentKey:  componentKey,
			Group:         componentTestGroup(t, []string{txnutil.EncodeWithPrefixHex(keyreg)}),
			TargetIndices: []int{0},
		}, newComponentKeySession(store))
		if tc.ruleID == "" {
			if signErr != nil || result == nil || len(result.Signatures) != 1 {
				t.Fatalf("%s: result %#v, error %v, want one signature", tc.name, result, signErr)
			}
			continue
		}
		if signErr == nil || signErr.Kind != ErrorForbidden || !strings.Contains(signErr.Message, tc.ruleID) {
			t.Fatalf("%s: error = %#v, want %s", tc.name, signErr, tc.ruleID)
		}
		if store.calls != 0 {
			t.Fatalf("%s: store calls = %d, want 0 before policy rejection", tc.name, store.calls)
		}
	}
}
