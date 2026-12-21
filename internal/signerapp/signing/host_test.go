// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

func testBoundedMetadata(t *testing.T, rekey hostmeta.RekeySetting) *hostmeta.Metadata {
	t.Helper()
	metadata := &hostmeta.Metadata{
		Contract:               hostmeta.Bounded2Contract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
		ArgumentLayout:         hostmeta.BaseArgumentLayout(hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}),
		Bounds:                 &hostmeta.Bounds{SpendEffects: []string{"pay", "axfer"}, MaxFee: new(uint64(5_000)), Layer3Policy: hostmeta.Layer3PolicyCustom},
		Rekey:                  rekey,
	}
	if err := metadata.Validate(); err != nil {
		t.Fatalf("test metadata invalid: %v", err)
	}
	return metadata
}

func testBoundedPayment() types.Transaction {
	sender := types.Address{1}
	return types.Transaction{
		Type:             types.PaymentTx,
		Header:           types.Header{Sender: sender, Fee: 1_000},
		PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{2}, Amount: 1},
	}
}

func testBoundedRekey() types.Transaction {
	txn := testBoundedPayment()
	txn.Receiver = txn.Sender
	txn.Amount = 0
	txn.RekeyTo = types.Address{9}
	return txn
}

func testBoundedAssetOptIn() types.Transaction {
	sender := types.Address{1}
	return types.Transaction{
		Type:                   types.AssetTransferTx,
		Header:                 types.Header{Sender: sender, Fee: 1_000},
		AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 7, AssetReceiver: sender},
	}
}

func TestClassifyHostPath(t *testing.T) {
	spendingRekey := testBoundedMetadata(t, hostmeta.RekeySpendingKey)
	noRekey := testBoundedMetadata(t, hostmeta.RekeyRefused)
	// A refused account must keep pay, so the single-effect profiles have a
	// spending-key rekey; the rekey setting plays no part in a spend decision.
	assetOptIn := testBoundedMetadata(t, hostmeta.RekeySpendingKey)
	assetOptIn.Bounds.SpendEffects = []string{hostmeta.SpendEffectAssetOptIn}
	assetTransferOnly := testBoundedMetadata(t, hostmeta.RekeySpendingKey)
	assetTransferOnly.Bounds.SpendEffects = []string{hostmeta.SpendEffectAxfer}

	tests := []struct {
		name     string
		txn      types.Transaction
		metadata *hostmeta.Metadata
		wantPath hostPath
		wantErr  string
	}{
		{name: "pure payment", txn: testBoundedPayment(), metadata: spendingRekey, wantPath: hostPathPureSpend},
		{name: "asset opt-in", txn: testBoundedAssetOptIn(), metadata: assetOptIn, wantPath: hostPathPureSpend},
		{name: "asset opt-in denied by transfer-only profile", txn: testBoundedAssetOptIn(), metadata: assetTransferOnly, wantErr: "bounded2 account does not allow spend effect \"asset_opt_in\""},
		{name: "spending key rekey", txn: testBoundedRekey(), metadata: spendingRekey, wantPath: hostPathSpendingKeyRekey},
		{name: "rekey disabled", txn: testBoundedRekey(), metadata: noRekey, wantErr: "bounded2 account permanently disables rekey"},
		{name: "fee over profile", txn: func() types.Transaction { txn := testBoundedPayment(); txn.Fee = 5_001; return txn }(), metadata: spendingRekey, wantErr: "bounded2 fee 5001 exceeds account maximum 5000"},
		{name: "hybrid rekey transfer", txn: func() types.Transaction { txn := testBoundedRekey(); txn.Amount = 1; return txn }(), metadata: spendingRekey, wantErr: "bounded2 rejects hybrid transaction effects: rekey"},
		{name: "close effect", txn: func() types.Transaction {
			txn := testBoundedPayment()
			txn.CloseRemainderTo = types.Address{8}
			return txn
		}(), metadata: spendingRekey, wantErr: "bounded2 rejects transaction effects: close"},
		{name: "denied type", txn: types.Transaction{Type: types.ApplicationCallTx, Header: types.Header{Fee: 1_000}}, metadata: spendingRekey, wantErr: "bounded2 rejects transaction type"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := classifyHostPath(tt.txn, tt.metadata)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Message, tt.wantErr) {
					t.Fatalf("classifyHostPath() error = %#v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.wantPath {
				t.Fatalf("classifyHostPath() = (%q, %v), want (%q, nil)", got, err, tt.wantPath)
			}
		})
	}
}

func TestRunApprovalGatesForcedBoundedReviewPrecedesAutoApproval(t *testing.T) {
	// A self no-op the policy would auto-approve still prompts under the
	// signer's forced bounded rekey review.
	selfPay := types.Transaction{Type: types.PaymentTx, Header: types.Header{Sender: types.Address{1}, Fee: 1000}, PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{1}}}
	cfg := policy.DefaultConfig()
	cfg.AutoApproveSelfNoOpTransfer = true
	svc := &Service{PolicyFor: fixedPolicy(cfg)}
	plan := &policyeval.PlanFacts{RequestCount: 1, AuthAddressPresent: true}
	if rule, approved := policyeval.ApprovalRule(policyeval.Input{
		Group: []types.Transaction{selfPay},
		Slots: []policyeval.Slot{{Index: 0, Policy: cfg}},
		Plan:  plan,
	}); !approved || rule != policy.AutoApproveSelfNoOpTransferRuleID {
		t.Fatalf("ApprovalRule() = %q, %v; want the self no-op to be auto-approvable", rule, approved)
	}

	promptCalls := 0
	forcedRule := ""
	outcome, err := svc.runApprovalGates(context.Background(), gateInput{
		AllTxns:            []types.Transaction{selfPay},
		EvalCount:          1,
		ForcedReviewRuleID: policy.HostRekeyRequiresReviewRuleID,
		Plan:               plan,
		RequestOperatorApproval: func(_ context.Context, ruleID string) *ServiceError {
			promptCalls++
			forcedRule = ruleID
			return nil
		},
	}, nil)
	if err != nil {
		t.Fatalf("runApprovalGates() error = %v", err)
	}
	if promptCalls != 1 {
		t.Fatalf("prompt calls = %d, want 1", promptCalls)
	}
	if outcome.PolicyRuleID != policy.HostRekeyRequiresReviewRuleID || outcome.ApprovalSource != ApprovalSourceHuman || forcedRule != outcome.PolicyRuleID {
		t.Fatalf("outcome = %+v prompted %q", outcome, forcedRule)
	}
}

// A cosigned account's declared rekey needs the cosigner as well, and its
// listed rekey takes the spending key alone; the approval text says which.
func TestApprovalTextNamesTheCosignerOnACosignedRekey(t *testing.T) {
	metadata := boundedCosignerTestMetadata(t, bytes.Repeat([]byte{0x41}, hostmeta.DefaultCosignerPublicKeySize))
	txn := testBoundedRekey()
	for path, want := range map[hostPath]string{
		hostPathSpendingKeyRekey: "Authorization: spending key and cosigner",
		hostPathListedRekey:      "Authorization: spending key only, to an address on the account's rekey-to list",
	} {
		description := approvalText(
			signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: txn.Sender.String()}}},
			&PlanResult{
				AllTxns: []types.Transaction{txn}, PassthroughIndices: map[int]bool{}, ForeignIndices: map[int]bool{},
				HostItems: []*hostPlanItem{{Path: path, Metadata: metadata}},
			},
			[]types.Transaction{txn},
			describeAs("transaction"),
		)
		if !strings.Contains(description, want) {
			t.Fatalf("%s approval description = %q, want containing %q", path, description, want)
		}
	}
}

// The approval text names a host account's rekey authorization, for a plain
// host as for a bounded one; only a bounded host has a fee ceiling to show.
func TestApprovalTextNamesHostRekeyAuthority(t *testing.T) {
	metadata := testBoundedMetadata(t, hostmeta.RekeySpendingKey)
	txn := testBoundedRekey()
	description := approvalText(
		signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: txn.Sender.String()}}},
		&PlanResult{
			AllTxns:            []types.Transaction{txn},
			PassthroughIndices: map[int]bool{},
			ForeignIndices:     map[int]bool{},
			HostItems: []*hostPlanItem{{
				Path:     hostPathSpendingKeyRekey,
				Metadata: metadata,
			}},
		},
		[]types.Transaction{txn},
		describeAs("transaction"),
	)
	for _, want := range []string{
		"Authorization operation: REKEY",
		"Authorization: spending key only",
		"Profile maximum fee: 5000 microAlgos",
	} {
		if !strings.Contains(description, want) {
			t.Fatalf("approval description = %q, want containing %q", description, want)
		}
	}

	plain := *metadata
	plain.Contract, plain.Bounds = hostmeta.PlainContract, nil
	description = approvalText(
		signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: txn.Sender.String()}}},
		&PlanResult{
			AllTxns:            []types.Transaction{txn},
			PassthroughIndices: map[int]bool{},
			ForeignIndices:     map[int]bool{},
			HostItems:          []*hostPlanItem{{Path: hostPathSpendingKeyRekey, Metadata: &plain}},
		},
		[]types.Transaction{txn},
		describeAs("transaction"),
	)
	if !strings.Contains(description, "Authorization operation: REKEY") || !strings.Contains(description, "Authorization: spending key only") ||
		strings.Contains(description, "Profile maximum fee") {
		t.Fatalf("plain host approval description = %q, want the rekey's authorization and no fee ceiling", description)
	}

	// A bounded3 rekey is a payment: it shows the transfer ceiling, never the
	// keyreg one, and no ceiling when the account has no transfer ceiling.
	for _, test := range []struct {
		maxFee *uint64
		want   string
	}{
		{new(uint64(10_000)), "Profile maximum fee: 10000 microAlgos"},
		{nil, ""},
	} {
		keyreg := hostmeta.Clone(metadata)
		keyreg.Contract, keyreg.Bounds.SpendEffects = hostmeta.Bounded3Contract, append(keyreg.Bounds.SpendEffects, hostmeta.SpendEffectKeyreg)
		keyreg.Bounds.MaxFee, keyreg.Bounds.KeyregMaxFee = test.maxFee, new(uint64(2_010_000))
		fields := hostRekeyFields(&hostPlanItem{Path: hostPathSpendingKeyRekey, Metadata: keyreg})
		var shown []string
		for _, field := range fields {
			if field.Label == "Profile maximum fee" {
				shown = append(shown, field.Label+": "+field.Value)
			}
		}
		if test.want == "" && len(shown) != 0 || test.want != "" && (len(shown) != 1 || shown[0] != test.want) {
			t.Fatalf("bounded3 with max_fee %v: fee fields %q, want %q", test.maxFee, shown, test.want)
		}
	}
}
