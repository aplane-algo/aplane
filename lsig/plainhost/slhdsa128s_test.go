// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhsignerops "github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
)

// Every arrangement and shape over the SLH-DSA-SHA2-128s base takes ten
// transactions on every path it has, as its plain program does: the declared
// ceiling with the nine dummies' own runs fits the pool, and the largest
// arguments a path carries, the signature, a cosigner's signature and a proof,
// stay under the 10,000 bytes ten transactions give.
func TestSLHDSA128sProgramsTakeTenTransactions(t *testing.T) {
	b := bases(t)[2]
	if b.name != "slhdsa128s" {
		t.Fatalf("base %s", b.name)
	}
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	profile := b.provider.HostLogicSigOpcodeProfile()
	check := func(name string, instance *lsigprovider.Instance) {
		t.Helper()
		metadata := instance.Host
		paths := []string{hostmeta.PathSpend}
		if metadata.Rekey == hostmeta.RekeySpendingKey {
			paths = append(paths, hostmeta.PathSpendingRekey)
		}
		if metadata.RekeyList != nil {
			paths = append(paths, hostmeta.PathListedRekey)
		}
		for _, path := range paths {
			arguments := metadata.ArgumentBytesForPath(path)
			plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
				TransactionCount: 1,
				// Program bytes are priced, not pooled, so they don't size the
				// group; the largest program over this base compiles to about
				// 4,400 bytes.
				LogicSigs: []lsigresource.Usage{{ProgramBytes: 6_000, ArgumentBytes: uint64(arguments), MaxOpcodeCost: profile.Spend}},
				Dummy:     lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
			})
			if err != nil {
				t.Fatalf("%s %s: %v", name, path, err)
			}
			if plan.GroupSize != 10 || arguments > 10_000 {
				t.Fatalf("%s %s: %d argument bytes take %d transactions", name, path, arguments, plan.GroupSize)
			}
		}
	}
	if profile.Spend != profile.SpendingRekey || profile.Spend != profile.ListedRekey {
		t.Fatalf("profile = %+v", profile)
	}
	for _, arrangement := range plainhost.Arrangements() {
		instance, err := b.provider.ResolveInstance(requestFor(arrangement))
		if err != nil {
			t.Fatal(err)
		}
		check(descriptorForTest(arrangement), instance)
	}
	for _, shape := range plainhost.Shapes() {
		check(shape.Descriptor(), resolveShape(t, b.provider, shape, testRecipients(plainhost.InlineMax)))
	}
}

func descriptorForTest(arrangement plainhost.Arrangement) string {
	return "rekey=" + arrangement.Rekey + " cosigner=" + arrangement.Cosigner + " scope=" + arrangement.CosignerScope
}

// A cosigned plain1 program over the SLH-DSA-SHA2-128s base, as generation
// renders it, runs the real verifier: the core's boolean is asserted before the
// overlay prelude, and the cosigner's check follows. The interpreter takes a real
// signature in three slots; the cosigner's signature opcode is a hook. The
// agreement harness covers routing with a stand-in base, so this is the one
// place the real core runs inside an overlay program offline.
func TestSLHDSA128sOverlayProgramRunsTheRealVerifier(t *testing.T) {
	b := bases(t)[2]
	public, private, err := slhsignerops.New().GenerateKeypair(bytes.Repeat([]byte{0x5d}, 48))
	if err != nil {
		t.Fatal(err)
	}
	txid := sha256.Sum256([]byte("slhdsa128s overlay program"))
	signature, err := slhsignerops.New().Sign(private, txid[:])
	if err != nil {
		t.Fatal(err)
	}
	slots, err := sigconstruction.SLHDSASHA2128s().PackSignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	cosignerSignature := []byte("cosigner signature")
	for _, cosigner := range []string{hostmeta.DefaultCosignerComponentKeyType, witness.Ed25519V1} {
		t.Run(cosigner, func(t *testing.T) {
			params := requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused, Cosigner: cosigner})
			instance, err := b.provider.ResolveInstance(params)
			if err != nil {
				t.Fatal(err)
			}
			teal, err := b.provider.GenerateTEAL(public, withRoot(t, b.provider, params))
			if err != nil {
				t.Fatal(err)
			}
			program, err := avmsim.Assemble(teal)
			if err != nil {
				t.Fatal(err)
			}
			cosignerIndex := -1
			for _, slot := range instance.Host.ArgumentLayout {
				if slot.Source == hostmeta.ArgSourceCosigner {
					cosignerIndex = slot.Index
				}
			}
			if cosignerIndex != len(slots) {
				t.Fatalf("cosigner slot %d, want %d after the base's", cosignerIndex, len(slots))
			}
			hook := func(_, sig, _ []byte) bool { return bytes.Equal(sig, cosignerSignature) }
			run := func(id [32]byte, args [][]byte) bool {
				t.Helper()
				ok, err := program.Run(avmsim.Txn{"TxID": avmsim.B(id[:]), "RekeyTo": avmsim.B(make([]byte, 32))}, args,
					avmsim.Hooks{Falcon: hook, Ed25519: hook})
				var unsupported *avmsim.UnsupportedError
				if errors.As(err, &unsupported) {
					t.Fatalf("the program reached something the interpreter cannot run: %v", err)
				}
				return ok
			}
			valid := append(slices.Clone(slots), cosignerSignature)
			if !run(txid, valid) {
				t.Fatal("a valid spend was refused")
			}
			if run(sha256.Sum256([]byte("another transaction")), valid) {
				t.Fatal("a proof for another transaction was accepted")
			}
			tampered := slices.Clone(valid)
			tampered[1] = bytes.Clone(tampered[1])
			tampered[1][100] ^= 1
			wrongCosigner := slices.Clone(valid)
			wrongCosigner[cosignerIndex] = []byte("another signature")
			for name, args := range map[string][][]byte{
				"a tampered base slot":   tampered,
				"the cosigner's refusal": wrongCosigner,
				"no cosigner signature":  slots,
				"an empty cosigner slot": append(slices.Clone(slots), []byte{}),
				"the base in one slot":   {signature, cosignerSignature},
			} {
				if run(txid, args) {
					t.Fatalf("%s was accepted", name)
				}
			}
		})
	}
}
