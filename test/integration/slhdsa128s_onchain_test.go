// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	apcrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

const (
	// slhdsa128sDummies is the plain program's budget: its 7,856 argument
	// bytes need eight pooled units, and the signer's cost cap keeps its
	// opcodes within them.
	slhdsa128sDummies = 7
	// slhdsa128sUnsaltedSize is the plain program's size for every key; algod's
	// salt adds "intcblock 1 <salt>" to one whose address would be a curve point.
	slhdsa128sUnsaltedSize = 1_061
)

type slhdsa128sKey struct {
	public, private []byte
	bytecode        []byte
	address         types.Address
}

type slhdsa128sSpend struct {
	key      *slhdsa128sKey
	receiver types.Address
	amount   uint64
	closeTo  types.Address
	totalFee uint64
	signWith *slhdsa128sKey // sign with another key
	otherID  bool           // sign another transaction's ID
	damage   int            // flip one bit of the signature at this byte, when >= 0
	resize   int            // resize the signature to this many bytes, when > 0
}

func newSLHDSA128sKey(t *testing.T, testnet *harness.TestnetConfig) *slhdsa128sKey {
	t.Helper()
	seed := make([]byte, family.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	defer apcrypto.ZeroBytes(seed)
	public, private, err := signerops.New().GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apcrypto.ZeroBytes(private) })
	provider := slhv1.NewProvider()
	provider.SetAlgodClient(testnet.Client)
	derived, err := provider.DeriveLsigWithSalt(context.Background(), public, nil)
	if err != nil {
		t.Fatalf("derive plain program: %v", err)
	}
	return &slhdsa128sKey{public: public, private: private, bytecode: derived.Bytecode, address: derived.Address}
}

// newSLHDSA128sKeySalted generates keys until one's plain program has or lacks
// algod's salt, as asked.
func newSLHDSA128sKeySalted(t *testing.T, testnet *harness.TestnetConfig, salted bool) *slhdsa128sKey {
	t.Helper()
	for range 64 {
		key := newSLHDSA128sKey(t, testnet)
		if (len(key.bytecode) != slhdsa128sUnsaltedSize) == salted {
			return key
		}
	}
	t.Fatalf("no key with salted=%v in 64 tries", salted)
	return nil
}

// buildSLHDSA128s returns the encoded signed group and its decoded form: the
// spend at index 0, signed by the plain program, and the dummies that pool
// the argument and opcode budgets.
func buildSLHDSA128s(t *testing.T, testnet *harness.TestnetConfig, spend slhdsa128sSpend) ([]byte, []types.SignedTxn) {
	t.Helper()
	sp, err := testnet.GetSuggestedParams()
	if err != nil {
		t.Fatal(err)
	}
	sp.FlatFee = true
	txn, err := transaction.MakePaymentTxn(spend.key.address.String(), spend.receiver.String(), spend.amount, nil, "", sp)
	if err != nil {
		t.Fatal(err)
	}
	txn.CloseRemainderTo = spend.closeTo
	txn.Fee = types.MicroAlgos(1000 * (slhdsa128sDummies + 1))
	if spend.totalFee != 0 {
		txn.Fee = types.MicroAlgos(spend.totalFee)
	}
	dummies, err := signing.CreateDummyTransactions(slhdsa128sDummies, sp)
	if err != nil {
		t.Fatal(err)
	}
	group := append([]types.Transaction{txn}, dummies...)
	gid, err := algocrypto.ComputeGroupID(group)
	if err != nil {
		t.Fatal(err)
	}
	for i := range group {
		group[i].Group = gid
	}

	txID := algocrypto.TransactionID(group[0])
	if spend.otherID {
		txID = bytes.Repeat([]byte{0x42}, len(txID))
	}
	signer := spend.key
	if spend.signWith != nil {
		signer = spend.signWith
	}
	sig, err := signerops.New().Sign(signer.private, txID)
	if err != nil {
		t.Fatal(err)
	}
	if spend.damage >= 0 {
		sig[spend.damage] ^= 0x01
	}
	if spend.resize > len(sig) {
		sig = append(sig, make([]byte, spend.resize-len(sig))...)
	} else if spend.resize > 0 {
		sig = sig[:spend.resize]
	}
	args := splitSLHDSA128s(sig)

	stxns := []types.SignedTxn{{Txn: group[0], Lsig: types.LogicSig{Logic: spend.key.bytecode, Args: args}}}
	for _, d := range group[1:] {
		dummy, err := signing.SignDummyTransaction(d)
		if err != nil {
			t.Fatal(err)
		}
		stxns = append(stxns, dummy)
	}
	var raw bytes.Buffer
	for _, s := range stxns {
		raw.Write(msgpack.Encode(s))
	}
	return raw.Bytes(), stxns
}

// splitSLHDSA128s cuts a signature into the three arguments; a resized one
// keeps its surplus or shortfall in the last.
func splitSLHDSA128s(sig []byte) [][]byte {
	first, second := 16+slhdsa.ForsSignatureSize, 4*slhdsa.SHA2128s.XmssSignatureSize
	return [][]byte{sig[:first], sig[first : first+second], sig[first+second:]}
}

func submitSLHDSA128s(t *testing.T, testnet *harness.TestnetConfig, spend slhdsa128sSpend) {
	t.Helper()
	raw, group := buildSLHDSA128s(t, testnet, spend)
	if _, err := testnet.Client.SendRawTransaction(raw).Do(context.Background()); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(group[0].Txn), 10); err != nil {
		t.Fatalf("confirm: %v", err)
	}
}

// TestSLHDSA128sPlainProgramOnChain runs the plain program on a real network
// with a test-held key: a spend in an eight-transaction group lands, the program
// refuses a damaged, resized, misdirected or foreign signature, and the
// node's opcode cost equals the cost model.
func TestSLHDSA128sPlainProgramOnChain(t *testing.T) {
	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("funding account: %v", err)
	}
	funderAddr, err := types.DecodeAddress(funder.GetAddress())
	if err != nil {
		t.Fatal(err)
	}
	key := newSLHDSA128sKey(t, testnet)
	other := newSLHDSA128sKey(t, testnet)
	t.Logf("account %s; program %d bytes", key.address, len(key.bytecode))
	if err := funder.FundMicroAlgosAndWait(key.address.String(), 1_000_000); err != nil {
		t.Fatalf("fund: %v", err)
	}
	live := slhdsa128sSpend{key: key, receiver: funderAddr, amount: 1000, damage: -1}

	t.Run("fee below the group minimum is refused", func(t *testing.T) {
		underpaid := live
		underpaid.totalFee = 1000*(slhdsa128sDummies+1) - 1
		raw, _ := buildSLHDSA128s(t, testnet, underpaid)
		_, err := testnet.Client.SendRawTransaction(raw).Do(context.Background())
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "fee") {
			t.Fatalf("error = %v, want a fee rejection", err)
		}
	})

	t.Run("accept: spend", func(t *testing.T) {
		submitSLHDSA128s(t, testnet, live)
	})

	layer := slhdsa.SHA2128s.XmssSignatureSize
	forsEnd := 16 + slhdsa.ForsSignatureSize
	rejects := map[string]func(slhdsa128sSpend) slhdsa128sSpend{
		"another key's signature":  func(s slhdsa128sSpend) slhdsa128sSpend { s.signWith = other; return s },
		"another message":          func(s slhdsa128sSpend) slhdsa128sSpend { s.otherID = true; return s },
		"signature one byte long":  func(s slhdsa128sSpend) slhdsa128sSpend { s.resize = slhdsa.SHA2128s.SignatureSize + 1; return s },
		"signature one byte short": func(s slhdsa128sSpend) slhdsa128sSpend { s.resize = slhdsa.SHA2128s.SignatureSize - 1; return s },
	}
	for _, offset := range []int{0, 15, 16, forsEnd - 1, forsEnd, forsEnd + 560, forsEnd + 4*layer, forsEnd + 6*layer + 560, slhdsa.SHA2128s.SignatureSize - 1} {
		rejects[fmt.Sprintf("damaged byte %d", offset)] = func(s slhdsa128sSpend) slhdsa128sSpend { s.damage = offset; return s }
	}
	for name, mutate := range rejects {
		t.Run("reject: "+name, func(t *testing.T) {
			raw, _ := buildSLHDSA128s(t, testnet, mutate(live))
			_, err := testnet.Client.SendRawTransaction(raw).Do(context.Background())
			if err == nil {
				t.Fatal("submission unexpectedly succeeded")
			}
			lower := strings.ToLower(err.Error())
			if !strings.Contains(lower, "rejected by logic") && !strings.Contains(lower, "logic eval") {
				t.Fatalf("failed for a non-LogicSig reason: %v", err)
			}
		})
	}

	// The node's budget report must equal the cost model for each spend's
	// chain steps and stay under the declared ceiling.
	// A salted program runs its salt, so each kind is measured.
	t.Run("measure: opcode cost and group plan", func(t *testing.T) {
		for i, salted := range []bool{false, true, false, true} {
			key := newSLHDSA128sKeySalted(t, testnet, salted)
			if err := funder.FundMicroAlgosAndWait(key.address.String(), 200_000); err != nil {
				t.Fatalf("fund: %v", err)
			}
			pk, err := slhdsa.ParsePublicKey(key.public)
			if err != nil {
				t.Fatal(err)
			}
			_, group := buildSLHDSA128s(t, testnet, slhdsa128sSpend{key: key, receiver: funderAddr, amount: 1000, damage: -1})
			txID := algocrypto.TransactionID(group[0].Txn)
			var sig []byte
			for _, a := range group[0].Lsig.Args {
				sig = append(sig, a...)
			}
			stats, err := slhdsa.SHA2128s.VerifyStats(pk, append([]byte{0, 0}, txID...), sig)
			if err != nil {
				t.Fatal(err)
			}
			report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), testnet.Client, harness.OpcodeCeilingValidation{
				Name:          "slhdsa128s plain program",
				FinalProgram:  key.bytecode,
				Profile:       lsigresource.DefaultOpcodeProfile(slhv1.MaxOpcodeCost),
				RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathDefault},
				Vectors: []harness.OpcodeCeilingVector{{
					Name: "spend", Path: lsigresource.PathDefault, SignedTxns: group, LSigIndex: 0,
				}},
			})
			if err != nil {
				t.Fatalf("opcode ceiling: %v", err)
			}
			observed := report.Paths[lsigresource.PathDefault].MaximumObserved
			if want := slhv1.OpcodeCost(stats.Chain, salted); observed != want {
				t.Fatalf("spend %d (salted %v): observed opcode cost %d, cost model %d for %d chain steps",
					i, salted, observed, want, stats.Chain)
			}
			t.Logf("spend %d (salted %v): %d chain steps, opcode cost %d of %d declared", i, salted, stats.Chain, observed, slhv1.MaxOpcodeCost)
		}

		consensus, err := lsigresource.CurrentConsensus()
		if err != nil {
			t.Fatal(err)
		}
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs: []lsigresource.Usage{{
				ProgramBytes:  uint64(len(key.bytecode)),
				ArgumentBytes: uint64(slhdsa.SHA2128s.SignatureSize),
				MaxOpcodeCost: slhv1.MaxOpcodeCost,
			}},
			Dummy: lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatalf("solve: %v", err)
		}
		if plan.GroupSize != slhdsa128sDummies+1 || plan.ChargedProgramBytes != 0 {
			t.Fatalf("plan = %+v, want a group of %d with no program surcharge", plan, slhdsa128sDummies+1)
		}
	})

	t.Run("accept: close out", func(t *testing.T) {
		closing := live
		closing.amount = 0
		closing.closeTo = funderAddr
		submitSLHDSA128s(t, testnet, closing)
		info, err := testnet.Client.AccountInformation(key.address.String()).Do(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Amount != 0 {
			t.Fatalf("closed account holds %d", info.Amount)
		}
	})
}
