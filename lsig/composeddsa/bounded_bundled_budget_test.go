// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/algo/algotest"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	txsigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

func TestBoundedFixtureCompiledBudgetMatrix(t *testing.T) {
	falcon1024.RegisterClient()
	client, err := algod.MakeClient(algotest.ResolveTEALCompileAlgodURL(), "")
	if err != nil {
		t.Fatal(err)
	}
	recipients := make([]string, composeddsa.BoundedInlineListMax)
	for i := range recipients {
		address := types.Address{}
		address[0] = byte(i + 1)
		recipients[i] = address.String()
	}
	// bounded3 is a plain host's alone: its rows are the Falcon-1024 plain host's
	// fixed allowlist of eight, beside the same account without keyreg, each
	// also with a Falcon cosigner on its spends, a key registration's path.
	cosigner := strings.Repeat("33", falcon1024family.PublicKeySize)
	plain := func(spend string, fees ...string) map[string]string {
		params := map[string]string{
			"spend_effects": spend, "rekey_authority": "refused", "list_encoding": "inline",
			"recipients": strings.Join(recipients, ","),
		}
		for i := 0; i < len(fees); i += 2 {
			params[fees[i]] = fees[i+1]
		}
		return params
	}
	tests := []struct {
		name       string
		yaml       string // empty for the Falcon-1024 plain host
		publicKey  []byte
		parameters map[string]string
		bytecode   int
		spendArgs  int
		spendGroup int
		spendFee   uint64
	}{
		{name: "fixed allowlist", yaml: composeddsa.FixedAllowlistFixtureYAML, publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: map[string]string{"recipients": strings.Join(recipients, ",")}, bytecode: 3142, spendArgs: 1423, spendGroup: 2, spendFee: 2115},
		{name: "merkle allowlist", yaml: composeddsa.MerkleAllowlistFixtureYAML, publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: map[string]string{"recipients": recipients[0]}, bytecode: 2161, spendArgs: 1935, spendGroup: 2, spendFee: 2017},
		{name: "custom timelock", yaml: composeddsa.CustomTimelockFixtureYAML, publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: map[string]string{"unlock_round": "18446744073709551615"}, bytecode: 1894, spendArgs: 1423, spendGroup: 2, spendFee: 2000},
		{name: "plain host bounded2", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in"), bytecode: 3095, spendArgs: 1423, spendGroup: 2, spendFee: 2111},
		{name: "plain host bounded3, no fee limit", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg"), bytecode: 3103, spendArgs: 1423, spendGroup: 2, spendFee: 2111},
		{name: "plain host bounded3, transfer fee limit", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg", "max_fee", "10000"), bytecode: 3119, spendArgs: 1423, spendGroup: 2, spendFee: 2113},
		{name: "plain host bounded3, keyreg fee limit", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg", "keyreg_max_fee", "2010000"), bytecode: 3120, spendArgs: 1423, spendGroup: 2, spendFee: 2113},
		{name: "plain host bounded3, both fee limits", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg", "max_fee", "10000", "keyreg_max_fee", "2010000"), bytecode: 3120, spendArgs: 1423, spendGroup: 2, spendFee: 2113},
		{name: "cosigned plain host bounded2", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in", "cosigner_public_key", cosigner), bytecode: 5036, spendArgs: 2846, spendGroup: 3, spendFee: 3205},
		{name: "cosigned plain host bounded3, no fee limit", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg", "cosigner_public_key", cosigner), bytecode: 5046, spendArgs: 2846, spendGroup: 3, spendFee: 3206},
		{name: "cosigned plain host bounded3, both fee limits", publicKey: bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize), parameters: plain("pay,axfer,asset_opt_in,keyreg", "cosigner_public_key", cosigner, "max_fee", "10000", "keyreg_max_fee", "2010000"), bytecode: 5066, spendArgs: 2846, spendGroup: 3, spendFee: 3208},
	}
	profile, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var provider interface {
				GenerateTEAL(publicKey []byte, params map[string]string) (string, error)
				BuildHostMetadata(publicKey []byte, params map[string]string, bytecode []byte) (*hostmeta.Metadata, error)
			}
			if test.yaml == "" {
				provider = lsigprovider.Get("aplane.falcon1024.v1").(*plainhost.Provider)
			} else {
				spec, err := composeddsa.ParseTemplateSpec([]byte(test.yaml))
				if err != nil {
					t.Fatal(err)
				}
				if provider, err = composeddsa.NewProviderFromTemplateSpec(spec); err != nil {
					t.Fatal(err)
				}
			}
			teal, err := provider.GenerateTEAL(test.publicKey, test.parameters)
			if err != nil {
				t.Fatal(err)
			}
			compiled, err := client.TealCompile([]byte(teal)).Do(context.Background())
			if err != nil {
				algotest.SkipIfRefused(t, err)
				t.Fatal(err)
			}
			bytecode, err := base64.StdEncoding.DecodeString(compiled.Result)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := provider.BuildHostMetadata(test.publicKey, test.parameters, bytecode)
			if err != nil {
				t.Fatal(err)
			}
			spendArgs := metadata.ArgumentBytesForPath(hostmeta.PathSpend)
			spendPlan := solveV42BundledPath(t, profile, len(bytecode), spendArgs)
			spendFee := v42BundledPathFee(spendPlan)
			if len(bytecode) != test.bytecode || spendArgs != test.spendArgs ||
				int(spendPlan.GroupSize) != test.spendGroup || spendFee != test.spendFee {
				t.Errorf(
					"v42 resources = bytecode %d, spend args %d/group %d/fee %d",
					len(bytecode), spendArgs, spendPlan.GroupSize, spendFee,
				)
			}
			if ceiling := metadata.FeeCeilingFor(types.PaymentTx); ceiling != nil && spendFee > *ceiling {
				t.Fatalf("v42 path fee exceeds bounded maximum %d: spend=%d", *ceiling, spendFee)
			}
		})
	}
}

func solveV42BundledPath(t *testing.T, profile lsigresource.ConsensusProfile, programBytes, argumentBytes int) lsigresource.Plan {
	t.Helper()
	plan, err := lsigresource.Solve(profile, lsigresource.PlanInput{
		TransactionCount: 1,
		LogicSigs: []lsigresource.Usage{{
			ProgramBytes:  uint64(programBytes),
			ArgumentBytes: uint64(argumentBytes),
			MaxOpcodeCost: lsigresource.SingleTransactionOpcodeCeiling,
		}},
		Dummy: lsigresource.Usage{
			ProgramBytes:  uint64(len(txsigning.EmbeddedDummyTealTok)),
			MaxOpcodeCost: txsigning.DummyOpcodeCost,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func v42BundledPathFee(plan lsigresource.Plan) uint64 {
	if plan.GroupSize == 0 {
		return 0
	}
	const minFee = uint64(1_000)
	const factorScale = uint64(1_000_000)
	usage := plan.GroupSize*factorScale + plan.ProgramFeeFactorUsage
	return (minFee*usage + factorScale - 1) / factorScale
}
