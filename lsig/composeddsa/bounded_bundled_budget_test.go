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
	"github.com/aplane-algo/aplane/internal/lsigresource"
	txsigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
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
	tests := []struct {
		name       string
		yaml       string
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
	}
	profile, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := composeddsa.ParseTemplateSpec([]byte(test.yaml))
			if err != nil {
				t.Fatal(err)
			}
			provider, err := composeddsa.NewProviderFromTemplateSpec(spec)
			if err != nil {
				t.Fatal(err)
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
			if spendFee > *metadata.FeeCeiling() {
				t.Fatalf("v42 path fee exceeds bounded maximum %d: spend=%d", *metadata.FeeCeiling(), spendFee)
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
