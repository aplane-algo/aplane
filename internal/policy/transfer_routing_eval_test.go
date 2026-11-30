// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"fmt"
	"testing"

	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

func TestExtractTransferMovements(t *testing.T) {
	sender := types.Address{1}
	receiver := types.Address{2}
	closeTo := types.Address{3}
	assetCloseTo := types.Address{4}

	pay := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender: sender,
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         receiver,
			Amount:           7,
			CloseRemainderTo: closeTo,
		},
	}
	payMovements := ExtractTransferMovements(pay)
	if got := len(payMovements); got != 2 {
		t.Fatalf("payment movements = %d, want 2", got)
	}
	if payMovements[0].Kind != TransferMovementPay || payMovements[0].Amount != 7 || !payMovements[0].AmountKnown {
		t.Fatalf("normal payment movement = %+v", payMovements[0])
	}
	if payMovements[1].Kind != TransferMovementPayClose || payMovements[1].Destination != closeTo || payMovements[1].AmountKnown {
		t.Fatalf("payment close movement = %+v", payMovements[1])
	}

	optin := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender: sender,
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetReceiver: sender,
		},
	}
	optinMovements := ExtractTransferMovements(optin)
	if len(optinMovements) != 1 || optinMovements[0].Kind != TransferMovementAxferOptIn {
		t.Fatalf("opt-in movements = %+v", optinMovements)
	}

	clawback := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender: sender,
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetSender:   receiver,
			AssetReceiver: closeTo,
			AssetCloseTo:  assetCloseTo,
			AssetAmount:   9,
		},
	}
	clawbackMovements := ExtractTransferMovements(clawback)
	if len(clawbackMovements) != 2 || clawbackMovements[0].Kind != TransferMovementClawback || clawbackMovements[0].AssetSource != receiver {
		t.Fatalf("clawback movements = %+v", clawbackMovements)
	}
	if clawbackMovements[1].Kind != TransferMovementAssetClose || clawbackMovements[1].Source != receiver || clawbackMovements[1].Destination != assetCloseTo {
		t.Fatalf("clawback close movement = %+v", clawbackMovements[1])
	}
}

func TestTransferRoutingEvaluation(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	other := types.Address{3}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "payroll", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"],
     "destinations": ["`+dest.String()+`"], "limits": {"testnet": {"algo": {"review_above": "10", "reject_above": "20"}}}}
  ]}
}`)
	base := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver: dest,
		},
	}

	allowed := base
	allowed.Amount = 10
	if got := CheckTxnTransferRoutingPolicyLints(allowed, cfg); len(got) != 0 {
		t.Fatalf("deny lints below threshold = %+v", got)
	}
	if got := CheckTxnTransferRoutingReviewPolicyLints(allowed, cfg); len(got) != 0 {
		t.Fatalf("review lints below threshold = %+v", got)
	}

	review := base
	review.Amount = 11
	if got := CheckTxnTransferRoutingReviewPolicyLints(review, cfg); len(got) != 1 || got[0].RuleID != "transfer_policy:payroll:review_above" {
		t.Fatalf("review threshold lints = %+v", got)
	}

	reject := base
	reject.Amount = 21
	if got := CheckTxnTransferRoutingPolicyLints(reject, cfg); len(got) != 1 || got[0].RuleID != "transfer_policy:payroll:reject_above" {
		t.Fatalf("reject threshold lints = %+v", got)
	}

	miss := base
	miss.Receiver = other
	if got := CheckTxnTransferRoutingPolicyLints(miss, cfg); len(got) != 1 || got[0].RuleID != TransferRoutingRouteMissRuleID {
		t.Fatalf("route miss lints = %+v", got)
	}
}

func TestTransferRoutingReviewOnNoRoute(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "review", "routes": []}
}`)
	txn := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver: dest,
			Amount:   1,
		},
	}
	if got := CheckTxnTransferRoutingPolicyLints(txn, cfg); len(got) != 0 {
		t.Fatalf("deny lints = %+v", got)
	}
	if got := CheckTxnTransferRoutingReviewPolicyLints(txn, cfg); len(got) != 1 || got[0].RuleID != TransferRoutingRouteMissRuleID {
		t.Fatalf("review lints = %+v", got)
	}
}

func TestTransferRoutingUnknownGenesisHashOnNoRoute(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	tests := []struct {
		name      string
		onNoRoute string
		check     func(t *testing.T, txn types.Transaction, cfg *Config)
	}{
		{
			name:      "reject",
			onNoRoute: string(TransferOnNoRouteReject),
			check: func(t *testing.T, txn types.Transaction, cfg *Config) {
				t.Helper()
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(txn, cfg), []string{TransferRoutingUnknownGenesisRuleID})
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(txn, cfg), nil)
			},
		},
		{
			name:      "review",
			onNoRoute: string(TransferOnNoRouteReview),
			check: func(t *testing.T, txn types.Transaction, cfg *Config) {
				t.Helper()
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(txn, cfg), nil)
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(txn, cfg), []string{TransferRoutingUnknownGenesisRuleID})
			},
		},
		{
			name:      "operator default",
			onNoRoute: string(TransferOnNoRouteOperatorDefault),
			check: func(t *testing.T, txn types.Transaction, cfg *Config) {
				t.Helper()
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(txn, cfg), nil)
				assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(txn, cfg), nil)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "`+tc.onNoRoute+`", "routes": [
    {"id": "any_algo", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["*"]}
  ]}
}`)
			txn := types.Transaction{
				Type: types.PaymentTx,
				Header: types.Header{
					Sender:      source,
					GenesisHash: types.Digest{9},
				},
				PaymentTxnFields: types.PaymentTxnFields{
					Receiver: dest,
					Amount:   1,
				},
			}
			tc.check(t, txn, cfg)
		})
	}
}

func TestTransferRoutingCloseOutIsDeniedBeforeOperatorDefault(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	closeTo := types.Address{3}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "operator_default", "routes": [
    {"id": "normal_pay", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+dest.String()+`"]}
  ]}
}`)
	txn := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         dest,
			Amount:           1,
			CloseRemainderTo: closeTo,
		},
	}
	if got := CheckTxnTransferRoutingPolicyLints(txn, cfg); len(got) != 1 || got[0].RuleID != TransferRoutingCloseRejectedRuleID {
		t.Fatalf("close rejection lints = %+v", got)
	}
}

func TestTransferRoutingCloseAndClawbackOnNoRouteFallbacks(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	closeTo := types.Address{3}
	authority := types.Address{4}
	owner := types.Address{5}
	recovery := types.Address{6}
	cfg := routingConfig(t, `{
  "transfer_policy": {
    "on_no_route": "reject", "close_on_no_route": "review", "clawback_on_no_route": "operator_default",
    "routes": [
      {"id": "normal_pay", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+dest.String()+`"]},
      {"id": "close_without_allow", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+closeTo.String()+`"]},
      {"id": "clawback_without_match", "networks": ["testnet"], "sources": ["`+authority.String()+`"], "asset_sources": ["`+owner.String()+`"],
       "assets": ["asa:123"], "destinations": ["`+recovery.String()+`"], "allow_clawback": true}
    ]
  }
}`)
	noRouteClose := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         dest,
			Amount:           1,
			CloseRemainderTo: types.Address{9},
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(noRouteClose, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(noRouteClose, cfg), []string{TransferRoutingCloseRouteMissRuleID})

	matchedCloseWithoutAllow := noRouteClose
	matchedCloseWithoutAllow.CloseRemainderTo = closeTo
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(matchedCloseWithoutAllow, cfg), []string{"transfer_policy:close_without_allow:close_rejected"})

	noRouteClawback := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      authority,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetSender:   types.Address{10},
			AssetReceiver: recovery,
			AssetAmount:   1,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(noRouteClawback, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(noRouteClawback, cfg), nil)

	ordinaryMiss := noRouteClose
	ordinaryMiss.Receiver = types.Address{11}
	ordinaryMiss.CloseRemainderTo = types.Address{}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(ordinaryMiss, cfg), []string{TransferRoutingRouteMissRuleID})
}

func TestTransferRoutingAddressSetsMatchByNetwork(t *testing.T) {
	source := types.Address{1}
	authority := types.Address{2}
	owner := types.Address{3}
	dest := types.Address{4}
	mainnetOnlyDest := types.Address{5}
	cfg := routingConfig(t, `{
  "address_sets": {
    "sources": ["`+source.String()+`"],
    "receivers": {"testnet": ["`+dest.String()+`"], "mainnet": ["`+mainnetOnlyDest.String()+`"]},
    "owners": {"testnet": ["`+owner.String()+`"]}
  },
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "set_pay", "networks": ["testnet"], "sources": ["@sources"], "assets": ["algo"], "destinations": ["@receivers"]},
    {"id": "set_clawback", "networks": ["testnet"], "sources": ["`+authority.String()+`"], "asset_sources": ["@owners"],
     "assets": ["asa:123"], "destinations": ["@receivers"], "allow_clawback": true}
  ]}
}`)
	pay := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver: dest,
			Amount:   1,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(pay, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(pay, cfg), nil)

	wrongNetworkDestination := pay
	wrongNetworkDestination.Receiver = mainnetOnlyDest
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(wrongNetworkDestination, cfg), []string{TransferRoutingRouteMissRuleID})

	clawback := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      authority,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetSender:   owner,
			AssetReceiver: dest,
			AssetAmount:   1,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(clawback, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(clawback, cfg), nil)
}

// An empty address list, flat or for one network, matches no address, so a
// route that needs a member of it matches nothing. A clawback route whose
// asset_sources is an empty set stays a clawback route: it matches neither
// an ordinary transfer nor a clawback.
func TestTransferRoutingEmptyAddressSetsMatchNothing(t *testing.T) {
	cfg := routingConfig(t, `{
  "address_sets": {"flat": [], "per_network": {"testnet": []}},
  "transfer_policy": {"on_no_route": "reject", "clawback_on_no_route": "reject", "routes": [
    {"id": "to_flat", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["@flat"]},
    {"id": "from_per_network", "networks": ["*"], "sources": ["@per_network"], "assets": ["*"], "destinations": ["*"]},
    {"id": "claw_from_flat", "networks": ["*"], "sources": ["*"], "asset_sources": ["@flat"], "assets": ["*"], "destinations": ["*"], "allow_clawback": true}
  ]}
}`)
	header := types.Header{Sender: types.Address{1}, GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash)}
	pay := types.Transaction{
		Type:             types.PaymentTx,
		Header:           header,
		PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{2}, Amount: 1},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(pay, cfg), []string{TransferRoutingRouteMissRuleID})

	axfer := types.Transaction{
		Type:                   types.AssetTransferTx,
		Header:                 header,
		AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 123, AssetReceiver: types.Address{2}, AssetAmount: 1},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(axfer, cfg), []string{TransferRoutingRouteMissRuleID})

	clawback := axfer
	clawback.AssetSender = types.Address{3}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(clawback, cfg), []string{TransferRoutingClawbackRejectedRuleID})
}

func TestTransferRoutingAssetSetAndOverlappingThresholds(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	cfg := routingConfig(t, `{
  "asset_sets": {"stablecoins": {"testnet": ["asa:123"]}},
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "broad", "networks": ["testnet"], "sources": ["*"], "assets": ["@stablecoins"], "destinations": ["*"],
     "limits": {"testnet": {"asa:123": {"reject_above": "100"}}}},
    {"id": "narrow", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["asa:123"], "destinations": ["`+dest.String()+`"],
     "limits": {"testnet": {"asa:123": {"reject_above": "50"}}}}
  ]}
}`)
	txn := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetReceiver: dest,
			AssetAmount:   60,
		},
	}
	if got := CheckTxnTransferRoutingPolicyLints(txn, cfg); len(got) != 1 || got[0].RuleID != "transfer_policy:narrow:reject_above" {
		t.Fatalf("overlapping threshold lints = %+v", got)
	}
}

// Route thresholds are reported in the units document-level limits use: an
// asset the node's context knows in its display units, any other in base
// units, and always with the asset and network named.
func TestTransferRoutingThresholdMessagesShowUnits(t *testing.T) {
	cfg := routingConfig(t, `{
  "transfer_policy": {"routes": [
    {"id": "tokens", "networks": ["testnet"], "sources": ["*"], "assets": ["asa:123", "asa:456"], "destinations": ["*"],
     "limits": {"testnet": {"asa:123": {"review_above": "50", "reject_above": "100"}, "asa:456": {"reject_above": "100"}}}}
  ]}
}`)
	cfg.FormatASAAmount = func(network string, assetID, raw uint64) (string, bool) {
		if network != "testnet" || assetID != 123 {
			return "", false
		}
		return fmt.Sprintf("%s XYZ (%d base units)", asaset.FormatUnits(raw, 2), raw), true
	}
	transfer := func(assetID, amount uint64) types.Transaction {
		return types.Transaction{
			Type:   types.AssetTransferTx,
			Header: types.Header{Sender: types.Address{1}, GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash)},
			AssetTransferTxnFields: types.AssetTransferTxnFields{
				XferAsset: types.AssetIndex(assetID), AssetReceiver: types.Address{2}, AssetAmount: amount,
			},
		}
	}
	for _, tc := range []struct {
		name  string
		lints []LintViolation
		want  string
	}{
		{"known reject", CheckTxnTransferRoutingPolicyLints(transfer(123, 150), cfg),
			"transfer routing amount 1.5 XYZ (150 base units) of asset #123 exceeds reject threshold 1 XYZ (100 base units) on testnet"},
		{"known review", CheckTxnTransferRoutingReviewPolicyLints(transfer(123, 60), cfg),
			"transfer routing amount 0.6 XYZ (60 base units) of asset #123 exceeds review threshold 0.5 XYZ (50 base units) on testnet"},
		{"unknown reject", CheckTxnTransferRoutingPolicyLints(transfer(456, 150), cfg),
			"transfer routing amount 150 base units of asset #456 exceeds reject threshold 100 base units on testnet"},
	} {
		if len(tc.lints) != 1 || tc.lints[0].Message != tc.want {
			t.Fatalf("%s: lints = %+v\nwant message %q", tc.name, tc.lints, tc.want)
		}
	}
}

func TestTransferRoutingRouteLimitsArePerNetwork(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "tiered_pay", "networks": ["testnet", "mainnet"], "sources": ["`+source.String()+`"], "assets": ["algo"],
     "destinations": ["`+dest.String()+`"], "limits": {
       "testnet": {"algo": {"review_above": "10", "reject_above": "50"}},
       "mainnet": {"algo": {"review_above": "70", "reject_above": "100"}}
     }}
  ]}
}`)
	base := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver: dest,
		},
	}

	atReviewThreshold := base
	atReviewThreshold.Amount = 10
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(atReviewThreshold, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(atReviewThreshold, cfg), nil)

	aboveNetworkReview := base
	aboveNetworkReview.Amount = 11
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(aboveNetworkReview, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(aboveNetworkReview, cfg), []string{"transfer_policy:tiered_pay:review_above"})

	aboveNetworkReject := base
	aboveNetworkReject.Amount = 51
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(aboveNetworkReject, cfg), []string{"transfer_policy:tiered_pay:reject_above"})

	mainnetReview := base
	mainnetReview.GenesisHash = testGenesisDigest(t, apconfig.AlgorandMainnetGenesisHash)
	mainnetReview.Amount = 71
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(mainnetReview, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(mainnetReview, cfg), []string{"transfer_policy:tiered_pay:review_above"})

	mainnetReject := mainnetReview
	mainnetReject.Amount = 101
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(mainnetReject, cfg), []string{"transfer_policy:tiered_pay:reject_above"})
}

func TestTransferRoutingBlockedDestinations(t *testing.T) {
	source := types.Address{1}
	blocked := types.Address{2}
	other := types.Address{3}
	cfg := routingConfig(t, `{
  "transfer_policy": {
    "on_no_route": "reject", "blocked_destinations": ["`+blocked.String()+`"],
    "routes": [
      {"id": "allow_all_normal", "networks": ["testnet"], "sources": ["*"], "assets": ["*"], "destinations": ["*"]},
      {"id": "allow_blocked_pay_close", "networks": ["testnet"], "sources": ["*"], "assets": ["algo"], "destinations": ["`+blocked.String()+`"], "allow_close": true},
      {"id": "allow_blocked_asset_close", "networks": ["testnet"], "sources": ["*"], "assets": ["asa:123"], "destinations": ["`+blocked.String()+`"], "allow_close": true},
      {"id": "allow_blocked_clawback", "networks": ["testnet"], "sources": ["`+source.String()+`"], "asset_sources": ["`+other.String()+`"],
       "assets": ["asa:123"], "destinations": ["`+blocked.String()+`"], "allow_clawback": true}
    ]
  }
}`)
	header := types.Header{
		Sender:      source,
		GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
	}
	tests := []struct {
		name string
		txn  types.Transaction
	}{
		{
			name: "payment receiver",
			txn: types.Transaction{
				Type:   types.PaymentTx,
				Header: header,
				PaymentTxnFields: types.PaymentTxnFields{
					Receiver: blocked,
					Amount:   1,
				},
			},
		},
		{
			name: "payment close remainder",
			txn: types.Transaction{
				Type:   types.PaymentTx,
				Header: header,
				PaymentTxnFields: types.PaymentTxnFields{
					Receiver:         other,
					Amount:           1,
					CloseRemainderTo: blocked,
				},
			},
		},
		{
			name: "asset receiver",
			txn: types.Transaction{
				Type:   types.AssetTransferTx,
				Header: header,
				AssetTransferTxnFields: types.AssetTransferTxnFields{
					XferAsset:     123,
					AssetReceiver: blocked,
					AssetAmount:   1,
				},
			},
		},
		{
			name: "asset close",
			txn: types.Transaction{
				Type:   types.AssetTransferTx,
				Header: header,
				AssetTransferTxnFields: types.AssetTransferTxnFields{
					XferAsset:     123,
					AssetReceiver: other,
					AssetAmount:   1,
					AssetCloseTo:  blocked,
				},
			},
		},
		{
			name: "clawback receiver",
			txn: types.Transaction{
				Type:   types.AssetTransferTx,
				Header: header,
				AssetTransferTxnFields: types.AssetTransferTxnFields{
					XferAsset:     123,
					AssetSender:   other,
					AssetReceiver: blocked,
					AssetAmount:   1,
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lints := CheckTxnTransferRoutingPolicyLints(tc.txn, cfg)
			if len(lints) != 1 || lints[0].RuleID != TransferRoutingBlockedDestinationRuleID {
				t.Fatalf("blocked destination lints = %+v", lints)
			}
		})
	}
}

func TestTransferRoutingCloseAndClawbackBranches(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	closeRejected := types.Address{3}
	closeAllowed := types.Address{4}
	authority := types.Address{5}
	owner := types.Address{6}
	otherOwner := types.Address{7}
	recovery := types.Address{8}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "normal_pay", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+dest.String()+`"]},
    {"id": "close_without_allow", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+closeRejected.String()+`"]},
    {"id": "close_with_allow", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+closeAllowed.String()+`"], "allow_close": true},
    {"id": "clawback_recovery", "networks": ["testnet"], "sources": ["`+authority.String()+`"], "asset_sources": ["`+owner.String()+`"],
     "assets": ["asa:123"], "destinations": ["`+recovery.String()+`"], "allow_clawback": true}
  ]}
}`)
	closeRejectedTxn := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         dest,
			Amount:           1,
			CloseRemainderTo: closeRejected,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(closeRejectedTxn, cfg), []string{"transfer_policy:close_without_allow:close_rejected"})

	closeAllowedTxn := closeRejectedTxn
	closeAllowedTxn.CloseRemainderTo = closeAllowed
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(closeAllowedTxn, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(closeAllowedTxn, cfg), nil)

	clawbackAllowed := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      authority,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetSender:   owner,
			AssetReceiver: recovery,
			AssetAmount:   1,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(clawbackAllowed, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(clawbackAllowed, cfg), nil)

	clawbackRejected := clawbackAllowed
	clawbackRejected.AssetSender = otherOwner
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(clawbackRejected, cfg), []string{TransferRoutingClawbackRejectedRuleID})

	clawbackCloseRejected := clawbackAllowed
	clawbackCloseRejected.AssetCloseTo = closeRejected
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(clawbackCloseRejected, cfg), []string{TransferRoutingCloseRejectedRuleID})
}

func TestTransferRoutingIgnoresNonTransferTransactions(t *testing.T) {
	source := types.Address{1}
	dest := types.Address{2}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "only_pay", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+dest.String()+`"]}
  ]}
}`)
	appCall := types.Transaction{
		Type: types.ApplicationCallTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(appCall, cfg), nil)
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingReviewPolicyLints(appCall, cfg), nil)
}

func TestTransferRoutingMultipleMovementsCanEmitMultipleVerdicts(t *testing.T) {
	source := types.Address{1}
	allowed := types.Address{2}
	miss := types.Address{3}
	closeTo := types.Address{4}
	cfg := routingConfig(t, `{
  "transfer_policy": {"on_no_route": "reject", "routes": [
    {"id": "allowed_pay", "networks": ["testnet"], "sources": ["`+source.String()+`"], "assets": ["algo"], "destinations": ["`+allowed.String()+`"]}
  ]}
}`)
	txn := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         miss,
			Amount:           1,
			CloseRemainderTo: closeTo,
		},
	}
	assertRoutingRuleIDs(t, CheckTxnTransferRoutingPolicyLints(txn, cfg), []string{
		TransferRoutingRouteMissRuleID,
		TransferRoutingCloseRejectedRuleID,
	})
}

func TestTransferRoutingBlockedDestinationPrecedenceAndExemptions(t *testing.T) {
	source := types.Address{1}
	blocked := types.Address{2}
	otherBlocked := types.Address{3}
	cfg := routingConfig(t, `{
  "transfer_policy": {
    "on_no_route": "reject", "blocked_destinations": ["`+blocked.String()+`", "`+otherBlocked.String()+`"],
    "routes": [
      {"id": "allow_blocked", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["*"]},
      {"id": "allow_blocked_close", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["`+otherBlocked.String()+`"], "allow_close": true}
    ]
  }
}`)
	txn := types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      source,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver:         blocked,
			Amount:           1,
			CloseRemainderTo: otherBlocked,
		},
	}
	lints := CheckTxnTransferRoutingPolicyLints(txn, cfg)
	if len(lints) != 2 {
		t.Fatalf("blocked destination lints = %+v, want 2", lints)
	}
	for _, lint := range lints {
		if lint.RuleID != TransferRoutingBlockedDestinationRuleID {
			t.Fatalf("blocked destination lint rule ID = %q", lint.RuleID)
		}
	}

	unknownGenesis := txn
	unknownGenesis.GenesisHash = types.Digest{9}
	lints = CheckTxnTransferRoutingPolicyLints(unknownGenesis, cfg)
	if len(lints) != 2 {
		t.Fatalf("unknown-genesis blocked destination lints = %+v, want 2", lints)
	}
	for _, lint := range lints {
		if lint.RuleID != TransferRoutingBlockedDestinationRuleID {
			t.Fatalf("unknown-genesis rule ID = %q, want blocked destination", lint.RuleID)
		}
	}
}

func TestTransferRoutingBlockedDestinationsSkipOptIn(t *testing.T) {
	blocked := types.Address{1}
	cfg := routingConfig(t, `{
  "transfer_policy": {
    "on_no_route": "reject", "blocked_destinations": ["`+blocked.String()+`"],
    "routes": [
      {"id": "allow_optin", "networks": ["testnet"], "sources": ["`+blocked.String()+`"], "assets": ["asa:123"], "destinations": ["self"]}
    ]
  }
}`)
	txn := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      blocked,
			GenesisHash: testGenesisDigest(t, apconfig.AlgorandTestnetGenesisHash),
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     123,
			AssetReceiver: blocked,
		},
	}
	if got := CheckTxnTransferRoutingPolicyLints(txn, cfg); len(got) != 0 {
		t.Fatalf("opt-in blocked destination deny lints = %+v", got)
	}
	if got := CheckTxnTransferRoutingReviewPolicyLints(txn, cfg); len(got) != 0 {
		t.Fatalf("opt-in blocked destination review lints = %+v", got)
	}
}

func assertRoutingRuleIDs(t *testing.T, got []LintViolation, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("routing rule IDs = %v, want %v", lintRuleIDs(got), want)
	}
	for i, wantRuleID := range want {
		if got[i].RuleID != wantRuleID {
			t.Fatalf("routing rule IDs = %v, want %v", lintRuleIDs(got), want)
		}
	}
}

func lintRuleIDs(lints []LintViolation) []string {
	out := make([]string, 0, len(lints))
	for _, lint := range lints {
		out = append(out, lint.RuleID)
	}
	return out
}
