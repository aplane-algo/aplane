// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package txeffects_test

import (
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/txnreview"
)

func TestWarningAndLintConsumersObserveManifestDangerFields(t *testing.T) {
	target := types.Address{2}
	tests := []struct {
		name         string
		effect       txeffects.EffectKind
		warningField string
		txn          types.Transaction
		config       *policy.Config
	}{
		{
			name: "rekey", effect: txeffects.EffectRekey, warningField: "RekeyTo",
			txn:    types.Transaction{Header: types.Header{RekeyTo: target}},
			config: &policy.Config{TransactionTypes: policytest.AllowAllTypes(), Rekeys: policy.RekeysRejectForeign},
		},
		{
			name: "close", effect: txeffects.EffectClose, warningField: "CloseRemainderTo",
			txn:    types.Transaction{PaymentTxnFields: types.PaymentTxnFields{CloseRemainderTo: target}},
			config: &policy.Config{TransactionTypes: policytest.AllowAllTypes(), RejectCloseRemainder: true},
		},
		{
			name: "asset close", effect: txeffects.EffectAssetClose, warningField: "AssetCloseTo",
			txn:    types.Transaction{AssetTransferTxnFields: types.AssetTransferTxnFields{AssetCloseTo: target}},
			config: &policy.Config{TransactionTypes: policytest.AllowAllTypes(), RejectAssetClose: true},
		},
		{
			name: "clawback", effect: txeffects.EffectClawback, warningField: "AssetSender",
			txn:    types.Transaction{AssetTransferTxnFields: types.AssetTransferTxnFields{AssetSender: target}},
			config: &policy.Config{TransactionTypes: policytest.AllowAllTypes(), RejectClawback: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !txeffects.Inspect(tt.txn).Has(tt.effect) {
				t.Fatalf("txeffects did not observe %q", tt.effect)
			}
			warnings := txnreview.Findings(tt.txn, txnreview.FindingContext{})
			if len(warnings) != 1 || warnings[0].Field != tt.warningField {
				t.Fatalf("warnings = %#v, want one %s warning", warnings, tt.warningField)
			}
			lints := policy.CheckTxnPolicyLints(tt.txn, tt.config, nil)
			if len(lints) != 1 {
				t.Fatalf("lints = %#v, want one violation", lints)
			}
		})
	}
}

func TestPolicyClawbackExceptionCannotWeakenBoundedClassification(t *testing.T) {
	sender := types.Address{1}
	txn := types.Transaction{
		Type:                   types.AssetTransferTx,
		Header:                 types.Header{Sender: sender},
		AssetTransferTxnFields: types.AssetTransferTxnFields{AssetSender: sender},
	}

	classification := classifyBounded2(txn)
	if !classification.Facts.Has(txeffects.EffectClawback) || classification.Shape != txeffects.ShapeDeniedEffect {
		t.Fatalf("classification = %+v, want conservative clawback denial", classification)
	}
	if warnings := txnreview.Findings(txn, txnreview.FindingContext{}); len(warnings) != 0 {
		t.Fatalf("warnings = %#v, want policy-specific same-sender exception", warnings)
	}
	if lints := policy.CheckTxnPolicyLints(txn, &policy.Config{TransactionTypes: policytest.AllowAllTypes(), RejectClawback: true}, nil); len(lints) != 0 {
		t.Fatalf("lints = %#v, want policy-specific same-sender exception", lints)
	}
}

// classifyBounded2 classifies txn under bounded2's manifest.
func classifyBounded2(txn types.Transaction) txeffects.Classification {
	manifest, err := txeffects.BoundedManifest(hostmeta.Bounded2Contract)
	if err != nil {
		panic(err)
	}
	return txeffects.Classify(manifest, txn)
}
