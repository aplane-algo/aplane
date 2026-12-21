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
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	leansignerops "github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhsignerops "github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
)

// hashBase is a hash-based plain host base, SLH-DSA-SHA2-128s or leanSPHINCS:
// a signature of about 7,800 bytes in three argument slots, which sets the
// group of most of its paths.
type hashBase struct {
	base
	keypair      func(seed []byte) ([]byte, []byte, error)
	sign         func(privateKey, message []byte) ([]byte, error)
	seedSize     int
	construction sigconstruction.Construction
	// groups is the group each kind of path takes, as the documentation
	// states it.
	groups map[string]uint64
}

func hashBases(t *testing.T) []hashBase {
	t.Helper()
	all := bases(t)
	slh, lean := slhsignerops.New(), leansignerops.New()
	hashBases := []hashBase{{
		base: all[2], keypair: slh.GenerateKeypair, sign: slh.Sign, seedSize: 48, construction: sigconstruction.SLHDSASHA2128s(),
		groups: map[string]uint64{
			"plain1 spend, no cosigner": 8, "plain1 spend, Ed25519 cosigner": 8, "plain1 listed rekey": 9,
			"plain1 spend, Falcon cosigner": 10, "Merkle spend, Ed25519 cosigner": 9,
			"Merkle spend, Falcon cosigner (Corridor)": 10, "Corridor listed rekey": 9,
		},
	}, {
		base: all[3], keypair: lean.GenerateKeypair, sign: lean.Sign, seedSize: 32, construction: sigconstruction.LeanSPHINCSKeccakBeta1(),
		groups: map[string]uint64{
			"plain1 spend, no cosigner": 8, "plain1 spend, Ed25519 cosigner": 8, "plain1 listed rekey": 8,
			"plain1 spend, Falcon cosigner": 10, "Merkle spend, Ed25519 cosigner": 9,
			"Merkle spend, Falcon cosigner (Corridor)": 10, "Corridor listed rekey": 8,
		},
	}}
	if hashBases[0].name != "slhdsa128s" || hashBases[1].name != "leansphincs" {
		t.Fatalf("bases %s, %s", hashBases[0].name, hashBases[1].name)
	}
	return hashBases
}

// Every arrangement and shape over a hash-based base plans each path it has
// into eight transactions, as its plain program does, unless the path's
// arguments need more: the signature's 7,856 or 7,740 bytes with a cosigner's
// signature or a proof. No path needs more than ten.
func TestHashBasedProgramsPlanByTheirArguments(t *testing.T) {
	for _, b := range hashBases(t) {
		t.Run(b.name, func(t *testing.T) { checkProgramsPlanByTheirArguments(t, b.base) })
	}
}

func checkProgramsPlanByTheirArguments(t *testing.T, b base) {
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
			want := max(uint64(8), uint64((arguments+999)/1_000))
			if plan.GroupSize != want || want > 10 {
				t.Fatalf("%s %s: %d argument bytes take %d transactions, want %d", name, path, arguments, plan.GroupSize, want)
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

// The group each kind of path takes, as the documentation states it. On
// SLH-DSA-SHA2-128s the signature alone or with an Ed25519 cosigner signature
// fits eight transactions, a list proof makes nine, and a Falcon cosigner
// signature ten. leanSPHINCS's shorter signature takes a rekey list's proof in
// eight.
func TestHashBasedGroupSizesByPath(t *testing.T) {
	for _, b := range hashBases(t) {
		t.Run(b.name, func(t *testing.T) { checkGroupSizesByPath(t, b) })
	}
}

func checkGroupSizesByPath(t *testing.T, b hashBase) {
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	// Corridor v1's transfer kinds and v2's, which add key registrations, need
	// the same groups: the arguments are the same size.
	for _, spend := range [][]txeffects.SpendEffect{everyTransfer, keyregTransfers} {
		checkGroupSizesForSpend(t, b, consensus, spend)
	}
}

func checkGroupSizesForSpend(t *testing.T, b hashBase, consensus lsigresource.ConsensusProfile, spend []txeffects.SpendEffect) {
	merkle := func(cosigner string) map[string]string {
		return shapeRequest(plainhost.Shape{Spend: spend, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese, Cosigner: cosigner}, testRecipients(2))
	}
	tests := []struct {
		name   string
		params map[string]string
		path   string
	}{
		{"plain1 spend, no cosigner", requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused}), hostmeta.PathSpend},
		{"plain1 spend, Ed25519 cosigner", requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused, Cosigner: witness.Ed25519V1}), hostmeta.PathSpend},
		{"plain1 listed rekey", requestFor(plainhost.Arrangement{Rekey: boundary.RekeyOnlyThese}), hostmeta.PathListedRekey},
		{"plain1 spend, Falcon cosigner", requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused, Cosigner: falconCosigner}), hostmeta.PathSpend},
		{"Merkle spend, Ed25519 cosigner", merkle(witness.Ed25519V1), hostmeta.PathSpend},
		{"Merkle spend, Falcon cosigner (Corridor)", merkle(falconCosigner), hostmeta.PathSpend},
		{"Corridor listed rekey", merkle(falconCosigner), hostmeta.PathListedRekey},
	}
	if len(tests) != len(b.groups) {
		t.Fatalf("%d paths, %d expected groups", len(tests), len(b.groups))
	}
	for _, test := range tests {
		instance, err := b.provider.ResolveInstance(test.params)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs: []lsigresource.Usage{{
				ProgramBytes: 6_000, ArgumentBytes: uint64(instance.Host.ArgumentBytesForPath(test.path)), MaxOpcodeCost: b.provider.HostLogicSigOpcodeProfile().Spend,
			}},
			Dummy: lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatal(err)
		}
		if want, ok := b.groups[test.name]; !ok || plan.GroupSize != want {
			t.Errorf("%s, %v: %d transactions, want %d", test.name, spend, plan.GroupSize, want)
		}
	}
}

func descriptorForTest(arrangement plainhost.Arrangement) string {
	return "rekey=" + arrangement.Rekey + " cosigner=" + arrangement.Cosigner + " scope=" + arrangement.CosignerScope
}

// A cosigned plain1 program over each hash-based base, as generation
// renders it, runs the real verifier: the core's boolean is asserted before the
// overlay prelude, and the cosigner's check follows. The interpreter takes a real
// signature in three slots; the cosigner's signature opcode is a hook. The
// agreement harness covers routing with a stand-in base, so this is the one
// place the real core runs inside an overlay program offline.
func TestHashBasedOverlayProgramRunsTheRealVerifier(t *testing.T) {
	for _, b := range hashBases(t) {
		t.Run(b.name, func(t *testing.T) { checkOverlayProgramRunsTheRealVerifier(t, b) })
	}
}

func checkOverlayProgramRunsTheRealVerifier(t *testing.T, b hashBase) {
	public, private, err := b.keypair(bytes.Repeat([]byte{0x5d}, b.seedSize))
	if err != nil {
		t.Fatal(err)
	}
	txid := sha256.Sum256([]byte(b.name + " overlay program"))
	signature, err := b.sign(private, txid[:])
	if err != nil {
		t.Fatal(err)
	}
	slots, err := b.construction.PackSignature(signature)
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
				ok, err := program.Run(avmsim.Txn{"TxID": avmsim.B(id[:]), "Sender": avmsim.B(make([]byte, 32)), "RekeyTo": avmsim.B(make([]byte, 32))}, args,
					avmsim.Hooks{Falcon1024: hook, Ed25519: hook})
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
