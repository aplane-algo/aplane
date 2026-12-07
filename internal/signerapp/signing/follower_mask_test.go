// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// A follower mask holds the positions the gates judged with the leader, under
// its key, from its sender: two accounts interleaved under one key each get
// their own.
func TestApprovedFollowerMaskKeepsSendersApart(t *testing.T) {
	a, b := types.Address{1}, types.Address{2}
	plan := &PlanResult{AllTxns: []types.Transaction{
		{Header: types.Header{Sender: a}},
		{Header: types.Header{Sender: b}},
		{Header: types.Header{Sender: a}},
		{Header: types.Header{Sender: b}},
		{Header: types.Header{Sender: types.Address{3}}},
	}}
	plan.bindApproval([32]byte{}, map[int]string{0: "KEY", 1: "KEY", 2: "KEY", 3: "KEY", 4: "OTHER"})
	for leader, want := range map[int]uint64{0: 0b100, 1: 0b1000, 4: 0} {
		authorizer := "KEY"
		if leader == 4 {
			authorizer = "OTHER"
		}
		if mask, err := plan.approvedFollowerMask(leader, authorizer); err != nil || mask != want {
			t.Errorf("leader %d: mask = %#b, %v; want %#b", leader, mask, err, want)
		}
	}
}

// The approval gates record the positions they judged, each under the key
// whose policy judged it, on every way through them: an operator's review,
// the operator default, and an auto-approval (which takes a lone self no-op
// transfer). A passthrough position, which no policy judges, is not among
// them.
func TestApprovalGatesRecordWhatTheyJudged(t *testing.T) {
	a, b := types.Address{1}, types.Address{2}
	selfPay := func(sender types.Address, note []byte) types.Transaction {
		return types.Transaction{
			Type:             types.PaymentTx,
			Header:           types.Header{Sender: sender, Fee: 1000, Note: note},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: sender},
		}
	}
	group := []types.Transaction{selfPay(a, []byte{0}), selfPay(b, []byte{1}), selfPay(a, []byte{2})}
	const operatorDefault = `"transfer_policy": {"on_no_route": "operator_default"}`
	for name, tc := range map[string]struct {
		document    string
		txns        []types.Transaction
		passthrough map[int]bool
		authKeys    []string
		source      string
		prompts     int
		want        map[int]string
	}{
		"an operator's review": {
			document: `{"transaction_types": {"*": "allow", "pay": "review"}, ` + operatorDefault + `}`,
			txns:     group, passthrough: map[int]bool{1: true}, authKeys: []string{a.String(), "", a.String()},
			source: ApprovalSourceHuman, prompts: 1, want: map[int]string{0: a.String(), 2: a.String()},
		},
		"the operator default": {
			document: `{"transaction_types": {"*": "allow"}, ` + operatorDefault + `}`,
			txns:     group, passthrough: map[int]bool{1: true}, authKeys: []string{a.String(), "", a.String()},
			source: ApprovalSourceHuman, prompts: 1, want: map[int]string{0: a.String(), 2: a.String()},
		},
		"an auto-approval": {
			document: `{"auto_approve_self_noop_transfer": true, "transaction_types": {"*": "allow"}, ` + operatorDefault + `}`,
			txns:     []types.Transaction{selfPay(a, nil)}, authKeys: []string{a.String()},
			source: ApprovalSourceAlwaysApprove, want: map[int]string{0: a.String()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			prompts := 0
			outcome, err := (&Service{PolicyFor: fixedPolicy(routingPolicyConfigForSigningTest(t, tc.document))}).runApprovalGates(context.Background(), gateInput{
				AllTxns: tc.txns, EvalCount: len(tc.txns), PassthroughIndices: tc.passthrough, AuthKeys: tc.authKeys,
				Plan: &policyeval.PlanFacts{RequestCount: len(tc.txns), AuthAddressPresent: true, HasPassthrough: len(tc.passthrough) > 0},
				RequestOperatorApproval: func(context.Context, string) *ServiceError {
					prompts++
					return nil
				},
			}, nil)
			if err != nil {
				t.Fatalf("runApprovalGates() error = %v", err)
			}
			if outcome.ApprovalSource != tc.source || prompts != tc.prompts {
				t.Fatalf("approved by %q after %d prompts, want %q after %d", outcome.ApprovalSource, prompts, tc.source, tc.prompts)
			}
			if !maps.Equal(outcome.JudgedAuth, tc.want) {
				t.Fatalf("judged = %v, want %v", outcome.JudgedAuth, tc.want)
			}
		})
	}
}

// /sign end to end: the positions the real gates judged reach the leader's
// mask, and the leader's signature verifies over its followers' positions.
func TestSignedGroupBindsWhatTheGatesJudged(t *testing.T) {
	key := groupKeyAddress.String()
	svc, gates := groupGateService(t, leanGroupProfile(1_005))
	svc.KeyUse = func(ctx context.Context) (context.Context, func()) { return ctx, func() {} }
	_, pk := groupKey(t)
	session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
		material, _ := groupKey(t)
		return material
	}})
	session.InitializeSession()
	req := signerapi.GroupSignRequest{}
	for note := range byte(3) {
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: key, TxnBytesHex: groupPaymentHex(t, groupKeyAddress, note)})
	}
	result, err := svc.SignGroupWithContext(context.Background(), req, session)
	if err != nil {
		t.Fatalf("SignGroupWithContext() error = %v", err)
	}
	if gates.policies == 0 || gates.prompts != 1 {
		t.Fatalf("policies %d, prompts %d; want the gates to have run", gates.policies, gates.prompts)
	}
	raw, decodeErr := hex.DecodeString(result.Signed[0])
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	var leader types.SignedTxn
	if err := msgpack.Decode(raw, &leader); err != nil {
		t.Fatal(err)
	}
	digest := groupauth.Message(algocryptoTxID(leader.Txn), 0b110)
	if err := leansphincs.Verify(pk, digest[:], bytes.Join(leader.Lsig.Args, nil)); err != nil {
		t.Fatalf("the leader's signature does not verify over its followers' positions: %v", err)
	}
}

// The signer's coverage faults: each leaves the gates' record short of the
// group, as a broken same-sender rule or a gate that skips a slot would.
// approvedFollowerMasks, which both signing paths call before key use opens,
// refuses with an internal error and records a coverage fault; the chain
// would refuse the mask it could build.
func TestFollowerMasksRefuseAFollowerTheGatesDidNotJudge(t *testing.T) {
	key := groupKeyAddress.String()
	for name, tc := range map[string]struct {
		// afterAnotherKey puts a payment under an ordinary key at position 0,
		// before the leader.
		afterAnotherKey bool
		judge           func(judged map[int]string)
		// unbound leaves the plan without an approval decision.
		unbound bool
		want    string
	}{
		"a follower left unjudged": {
			judge: func(judged map[int]string) { delete(judged, 2) },
			want:  "transaction 3 is from the sender of transaction 1",
		},
		"a follower left unjudged after another key's transaction": {
			afterAnotherKey: true,
			judge:           func(judged map[int]string) { delete(judged, 3) },
			want:            "transaction 4 is from the sender of transaction 2",
		},
		"a follower judged under another key's policy": {
			judge: func(judged map[int]string) { judged[1] = "OTHER" },
			want:  "transaction 2 is from the sender of transaction 1",
		},
		"the leader left unjudged": {
			judge: func(judged map[int]string) { delete(judged, 0) },
			want:  "transaction 1 was not judged under the policy of " + key,
		},
		"the leader judged under another key's policy": {
			judge: func(judged map[int]string) { judged[0] = "OTHER" },
			want:  "transaction 1 was not judged under the policy of " + key,
		},
		"no approval decision": {unbound: true, want: "transaction 1 was not judged under the policy of " + key},
	} {
		t.Run(name, func(t *testing.T) {
			req, plan := plannedGroupSpends(t, 3, tc.afterAnotherKey)
			positions := make([]int, len(req.Requests))
			judged := map[int]string{}
			for i, request := range req.Requests {
				positions[i] = i
				judged[i] = request.AuthAddress
			}
			if !tc.unbound {
				tc.judge(judged)
				plan.bindApproval(approvalDigest(req, plan), judged)
			}
			audit := &testAuditLogger{}
			masks, err := (&Service{Executor: &Executor{AuditLog: audit}}).approvedFollowerMasks(plan, positions, func(i int) string { return req.Requests[i].AuthAddress })
			if err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, tc.want) || masks != nil {
				t.Fatalf("masks %v, error = %v; want an internal refusal naming %q", masks, err, tc.want)
			}
			if len(audit.failed) != 1 || audit.failed[0].authAddress != key || audit.failed[0].txnSender != key ||
				!strings.HasPrefix(audit.failed[0].reason, auditCoverageFault) || !strings.Contains(audit.failed[0].reason, tc.want) {
				t.Fatalf("failure records = %+v, want one coverage fault naming %q", audit.failed, tc.want)
			}
		})
	}
}

// Both signing paths refuse a leader whose mask their caller left out: a plan
// whose roles disagree with the positions the masks were built for is never
// signed over an empty mask.
func TestSigningRefusesALeaderWithoutAMask(t *testing.T) {
	const want = "transaction 1 leads its sender's group signature, but the plan gives it no leader's follower mask"
	t.Run("the executor", func(t *testing.T) {
		req, plan := plannedGroupSpends(t, 3, false)
		approveAsGates(t, req, plan)
		session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
			material, _ := groupKey(t)
			return material
		}})
		session.InitializeSession()
		result, _, err := (&Executor{}).executeGroupSigning(context.Background(), plan, req, map[int]uint64{}, session)
		if err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, want) || result != nil {
			t.Fatalf("result %v, error = %v; want an internal refusal of the leader", result, err)
		}
	})
	t.Run("the base component path", func(t *testing.T) {
		a := newCosignedAccount(t, cosignedBases[1], map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey})
		req := signerapi.GroupSignRequest{}
		for note := range 2 {
			req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: a.address.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(a.pay(note, types.Address{0x41}))})
		}
		plan, planErr := a.planner.PlanGroup(req)
		if planErr != nil {
			t.Fatalf("PlanGroup() error = %v", planErr)
		}
		approveAsGates(t, req, plan)
		session := keystore.NewKeySession(freshKeyStore{a.material})
		session.InitializeSession()
		components, err := signBaseComponents(context.Background(), plan, a.address.String(), []int{0, 1}, map[int]uint64{}, session)
		if err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, want) || components != nil {
			t.Fatalf("components %v, error = %v; want an internal refusal of the leader", components, err)
		}
	})
}

// The base component path end to end through the real gates: a cosigned
// group-signing account's three spends, and the base components carry the
// leader's signature over its followers' positions.
func TestBaseComponentsBindWhatTheGatesJudged(t *testing.T) {
	a := newCosignedAccount(t, cosignedBases[1], map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey})
	svc := &Service{Planner: a.planner}
	gates := &groupGates{}
	gates.configure(t, svc)
	svc.KeyUse = func(ctx context.Context) (context.Context, func()) { return ctx, func() {} }
	audit := &testAuditLogger{}
	svc.Executor.AuditLog = audit

	req := signerapi.GroupSignRequest{}
	for note := range 3 {
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: a.address.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(a.pay(note, types.Address{0x41}))})
	}
	plan, planErr := a.planner.PlanGroup(req)
	if planErr != nil {
		t.Fatalf("PlanGroup() error = %v", planErr)
	}
	request := signerapi.ComponentRequest{}
	for i, txn := range plan.AllTxns {
		request.GroupBytesHex = append(request.GroupBytesHex, txnutil.EncodeWithPrefixHex(txn))
		if i < len(req.Requests) {
			request.Targets = append(request.Targets, signerapi.ComponentTarget{TargetIndex: i, Kind: signerapi.ComponentTargetKindBase, AuthAddress: a.address.String()})
		} else {
			request.DummyPositions = append(request.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: i})
		}
	}
	session := keystore.NewKeySession(freshKeyStore{a.material})
	session.InitializeSession()
	response, err := svc.PrepareHostComponentWithContext(context.Background(), request, session)
	if err != nil {
		t.Fatalf("PrepareHostComponentWithContext() error = %v", err)
	}
	if gates.policies == 0 || len(audit.failed) != 0 {
		t.Fatalf("policies %d, failure records %+v; want the gates run and nothing failed", gates.policies, audit.failed)
	}
	var leader *signerapi.Component
	for i := range response.Components {
		if response.Components[i].TargetIndex == 0 {
			leader = &response.Components[i]
		}
	}
	if leader == nil || len(leader.BaseSignatures) == 0 {
		t.Fatalf("components %+v, want the leader's group signature", response.Components)
	}
	// The signature spans the base's argument slots, one hex value each.
	var signature []byte
	for _, part := range leader.BaseSignatures {
		decoded, decodeErr := hex.DecodeString(part)
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		signature = append(signature, decoded...)
	}
	_, pk := groupKey(t)
	digest := groupauth.Message(algocryptoTxID(plan.AllTxns[0]), 0b110)
	if err := leansphincs.Verify(pk, digest[:], signature); err != nil {
		t.Fatalf("the leader's signature does not verify over its followers' positions: %v", err)
	}
}

// judgedAuthorizers keeps a position only when the invariants and the policy
// both report it, under the key whose policy judged it.
func TestJudgedAuthorizersKeepsWhatBothGatesJudged(t *testing.T) {
	authKeys := []string{"A", "B", "A", "C"}
	for name, tc := range map[string]struct {
		invariants, policy []int
		want               map[int]string
	}{
		"both judge every slot":            {[]int{0, 1, 2, 3}, []int{0, 1, 2, 3}, map[int]string{0: "A", 1: "B", 2: "A", 3: "C"}},
		"the invariants skip a slot":       {[]int{0, 1, 3}, []int{0, 1, 2, 3}, map[int]string{0: "A", 1: "B", 3: "C"}},
		"the policy skips a slot":          {[]int{0, 1, 2, 3}, []int{0, 2}, map[int]string{0: "A", 2: "A"}},
		"the two skip different slots":     {[]int{0, 1}, []int{1, 2}, map[int]string{1: "B"}},
		"the policy judged nothing at all": {[]int{0, 1, 2, 3}, nil, map[int]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := judgedAuthorizers(tc.invariants, tc.policy, authKeys); !maps.Equal(got, tc.want) {
				t.Fatalf("judgedAuthorizers() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The cosigner's coverage faults: a gate stage run over fewer positions than
// the policy (the named targets only, say), or one that skipped the leader,
// leaves the intersection short. bindCosignerMessages refuses before it sets
// any message, records a coverage fault, and the plan cannot sign.
func TestCosignerMessagesRefuseAPositionAGateSkipped(t *testing.T) {
	sender := types.Address{1}.String()
	other := types.Address{4}.String()
	receiver := types.Address{2}.String()
	txns := []types.Transaction{
		paymentTransaction(t, sender, receiver, 1),
		paymentTransaction(t, other, receiver, 2),
		paymentTransaction(t, sender, receiver, 3),
		paymentTransaction(t, sender, receiver, 4),
	}
	gid, err := algocrypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatal(err)
	}
	encoded := make([]string, len(txns))
	for i := range txns {
		txns[i].Group = gid
		encoded[i] = txnutil.EncodeWithPrefixHex(txns[i])
	}
	plan := func() *ComponentSignPlan {
		return mustPrepareComponentSigning(t, componentPlanRequest{
			RequestID:     "cmp-mask",
			ComponentKey:  testFalconComponentSelector(t, 0xab),
			Group:         componentTestGroup(t, encoded),
			TargetIndices: []int{0, 3},
		})
	}

	judged := judgeComponentPlan(t, plan())
	if want := message.Message(judged.Group.Entries[0].TxID, 0b1100); judged.Targets[0].Message != want || judged.Targets[1].Message != want {
		t.Fatalf("messages = %x, %x; want the leader's with mask 0b1100", judged.Targets[0].Message, judged.Targets[1].Message)
	}

	for name, tc := range map[string]struct {
		stage []int
		want  string
	}{
		"a stage that skipped the last follower": {[]int{0, 2}, "transaction 4 is from the sender of transaction 1"},
		"a stage run over the targets only":      {[]int{0, 3}, "transaction 3 is from the sender of transaction 1"},
		"a stage that skipped the leader":        {[]int{2, 3}, "transaction 1 leads its sender's transactions"},
	} {
		t.Run(name, func(t *testing.T) {
			p := plan()
			if p.Covered[0] != 0 || len(p.Covered) != 3 {
				t.Fatalf("covered = %v, want the sender's three positions", p.Covered)
			}
			audit := &testAuditLogger{}
			err := (&Service{Executor: &Executor{AuditLog: audit}}).bindCosignerMessages(p, judgedByAll(p.Covered, tc.stage))
			if err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, tc.want) {
				t.Fatalf("error = %v, want an internal refusal naming %q", err, tc.want)
			}
			if p.messagesBound {
				t.Fatal("the plan is marked judged")
			}
			for i, target := range p.Targets {
				if target.Message != ([32]byte{}) {
					t.Fatalf("target %d's message is set after the refusal", i)
				}
			}
			if len(audit.failed) != 1 || audit.failed[0].authAddress != p.ComponentKey || audit.failed[0].txnSender != sender ||
				!strings.HasPrefix(audit.failed[0].reason, auditCoverageFault) || !strings.Contains(audit.failed[0].reason, tc.want) {
				t.Fatalf("failure records = %+v, want one coverage fault naming %q", audit.failed, tc.want)
			}
			if _, signErr := signPreparedCosignerComponents(context.Background(), p, &componentKeyTestSession{}); signErr == nil || !strings.Contains(signErr.Message, "gates have not judged") {
				t.Fatalf("signing after the refusal: error = %v", signErr)
			}
		})
	}
}
