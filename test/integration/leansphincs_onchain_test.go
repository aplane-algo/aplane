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
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

const (
	// leanSPHINCSDummies is the plain program's budget: its 7,740 argument
	// bytes need eight pooled units, and its constant opcode cost fits them.
	leanSPHINCSDummies = 7
	// leanSPHINCSUnsaltedSize is the plain program's size for every key; algod's
	// salt adds "intcblock 1 <salt>" to one whose address would be a curve point.
	leanSPHINCSUnsaltedSize = 931
)

type leanSPHINCSKey struct {
	public, private []byte
	bytecode        []byte
	address         types.Address
}

type leanSPHINCSSpend struct {
	key      *leanSPHINCSKey
	receiver types.Address
	amount   uint64
	closeTo  types.Address
	totalFee uint64
	signWith *leanSPHINCSKey // sign with another key
	otherID  bool            // sign another transaction's ID
	damage   int             // flip one bit of the signature at this byte, when >= 0
	resize   int             // resize the signature to this many bytes, when > 0
}

func newLeanSPHINCSKey(t *testing.T, testnet *harness.TestnetConfig) *leanSPHINCSKey {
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
	provider := leanv1.NewProvider()
	provider.SetAlgodClient(testnet.Client)
	derived, err := provider.DeriveLsigWithSalt(context.Background(), public, nil)
	if err != nil {
		t.Fatalf("derive plain program: %v", err)
	}
	return &leanSPHINCSKey{public: public, private: private, bytecode: derived.Bytecode, address: derived.Address}
}

// newLeanSPHINCSKeySalted generates keys until one's plain program has or lacks
// algod's salt, as asked.
func newLeanSPHINCSKeySalted(t *testing.T, testnet *harness.TestnetConfig, salted bool) *leanSPHINCSKey {
	t.Helper()
	for range 64 {
		key := newLeanSPHINCSKey(t, testnet)
		if (len(key.bytecode) != leanSPHINCSUnsaltedSize) == salted {
			return key
		}
	}
	t.Fatalf("no key with salted=%v in 64 tries", salted)
	return nil
}

// buildLeanSPHINCS returns the encoded signed group and its decoded form: the
// spend at index 0, signed by the plain program, and the dummies that pool
// the argument and opcode budgets.
func buildLeanSPHINCS(t *testing.T, testnet *harness.TestnetConfig, spend leanSPHINCSSpend) ([]byte, []types.SignedTxn) {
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
	txn.Fee = types.MicroAlgos(1000 * (leanSPHINCSDummies + 1))
	if spend.totalFee != 0 {
		txn.Fee = types.MicroAlgos(spend.totalFee)
	}
	dummies, err := signing.CreateDummyTransactions(leanSPHINCSDummies, sp)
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
	args := splitLeanSPHINCS(sig)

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

// splitLeanSPHINCS cuts a signature into the three arguments; a resized one
// keeps its surplus or shortfall in the last.
func splitLeanSPHINCS(sig []byte) [][]byte {
	first, second := leansphincs.N+leansphincs.ForsSignatureSize/2, leansphincs.ForsSignatureSize/2
	return [][]byte{sig[:first], sig[first : first+second], sig[first+second:]}
}

func submitLeanSPHINCS(t *testing.T, testnet *harness.TestnetConfig, spend leanSPHINCSSpend) {
	t.Helper()
	raw, group := buildLeanSPHINCS(t, testnet, spend)
	if _, err := testnet.Client.SendRawTransaction(raw).Do(context.Background()); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(group[0].Txn), 10); err != nil {
		t.Fatalf("confirm: %v", err)
	}
}

// TestLeanSPHINCSPlainProgramOnChain runs the plain program on a real network
// with a test-held key: a spend in an eight-transaction group lands, the program
// refuses a damaged, resized, misdirected or foreign signature, and the node's
// opcode cost is the constant the cost model declares.
func TestLeanSPHINCSPlainProgramOnChain(t *testing.T) {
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
	key := newLeanSPHINCSKey(t, testnet)
	other := newLeanSPHINCSKey(t, testnet)
	t.Logf("account %s; program %d bytes", key.address, len(key.bytecode))
	if err := funder.FundMicroAlgosAndWait(key.address.String(), 1_000_000); err != nil {
		t.Fatalf("fund: %v", err)
	}
	live := leanSPHINCSSpend{key: key, receiver: funderAddr, amount: 1000, damage: -1}

	t.Run("fee below the group minimum is refused", func(t *testing.T) {
		underpaid := live
		underpaid.totalFee = 1000*(leanSPHINCSDummies+1) - 1
		raw, _ := buildLeanSPHINCS(t, testnet, underpaid)
		_, err := testnet.Client.SendRawTransaction(raw).Do(context.Background())
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "fee") {
			t.Fatalf("error = %v, want a fee rejection", err)
		}
	})

	t.Run("accept: spend", func(t *testing.T) {
		submitLeanSPHINCS(t, testnet, live)
	})

	forsEnd := leansphincs.N + leansphincs.ForsSignatureSize
	layer := leansphincs.CounterSize + leansphincs.V*leansphincs.N + 8*leansphincs.N
	rejects := map[string]func(leanSPHINCSSpend) leanSPHINCSSpend{
		"another key's signature":  func(s leanSPHINCSSpend) leanSPHINCSSpend { s.signWith = other; return s },
		"another message":          func(s leanSPHINCSSpend) leanSPHINCSSpend { s.otherID = true; return s },
		"signature one byte long":  func(s leanSPHINCSSpend) leanSPHINCSSpend { s.resize = leansphincs.SignatureSize + 1; return s },
		"signature one byte short": func(s leanSPHINCSSpend) leanSPHINCSSpend { s.resize = leansphincs.SignatureSize - 1; return s },
	}
	// The randomizer, a FORS secret and path node in each argument, each
	// layer's counter, a chain value and the top layer's last path node.
	for _, offset := range []int{0, 16, 31, forsEnd - 1, forsEnd, forsEnd + 3, forsEnd + 4, forsEnd + layer, forsEnd + 2*layer + 4, leansphincs.SignatureSize - 1} {
		rejects[fmt.Sprintf("damaged byte %d", offset)] = func(s leanSPHINCSSpend) leanSPHINCSSpend { s.damage = offset; return s }
	}
	for name, mutate := range rejects {
		t.Run("reject: "+name, func(t *testing.T) {
			raw, _ := buildLeanSPHINCS(t, testnet, mutate(live))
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

	// The node's budget report must equal the constant for every signature, the
	// salt's one opcode added where the program has one. Each kind is measured.
	t.Run("measure: opcode cost and group plan", func(t *testing.T) {
		for i, salted := range []bool{false, true, false, true} {
			key := newLeanSPHINCSKeySalted(t, testnet, salted)
			if err := funder.FundMicroAlgosAndWait(key.address.String(), 200_000); err != nil {
				t.Fatalf("fund: %v", err)
			}
			_, group := buildLeanSPHINCS(t, testnet, leanSPHINCSSpend{key: key, receiver: funderAddr, amount: 1000, damage: -1})
			report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), testnet.Client, harness.OpcodeCeilingValidation{
				Name:          "leansphincs plain program",
				FinalProgram:  key.bytecode,
				Profile:       lsigresource.DefaultOpcodeProfile(leanv1.MaxOpcodeCost),
				RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathDefault},
				Vectors: []harness.OpcodeCeilingVector{{
					Name: "spend", Path: lsigresource.PathDefault, SignedTxns: group, LSigIndex: 0,
				}},
			})
			if err != nil {
				t.Fatalf("opcode ceiling: %v", err)
			}
			observed := report.Paths[lsigresource.PathDefault].MaximumObserved
			want := uint64(leanv1.VerifierOpcodeCost)
			if salted {
				want += leanv1.SaltOpcodeCost
			}
			if observed != want {
				t.Fatalf("spend %d (salted %v): observed opcode cost %d, cost model %d", i, salted, observed, want)
			}
			t.Logf("spend %d (salted %v): opcode cost %d of %d declared", i, salted, observed, leanv1.MaxOpcodeCost)
		}

		consensus, err := lsigresource.CurrentConsensus()
		if err != nil {
			t.Fatal(err)
		}
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs: []lsigresource.Usage{{
				ProgramBytes:  uint64(len(key.bytecode)),
				ArgumentBytes: uint64(leansphincs.SignatureSize),
				MaxOpcodeCost: leanv1.MaxOpcodeCost,
			}},
			Dummy: lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatalf("solve: %v", err)
		}
		if plan.GroupSize != leanSPHINCSDummies+1 || plan.ChargedProgramBytes != 0 {
			t.Fatalf("plan = %+v, want a group of %d with no program surcharge", plan, leanSPHINCSDummies+1)
		}
	})

	// Two spends share one sixteen-transaction group: their 15,480 argument
	// bytes fit its pool, and so do their opcodes.
	t.Run("accept: two spends in one group", func(t *testing.T) {
		second := newLeanSPHINCSKey(t, testnet)
		if err := funder.FundMicroAlgosAndWait(second.address.String(), 200_000); err != nil {
			t.Fatalf("fund: %v", err)
		}
		sp, err := testnet.GetSuggestedParams()
		if err != nil {
			t.Fatal(err)
		}
		sp.FlatFee = true
		var group []types.Transaction
		for i, k := range []*leanSPHINCSKey{key, second} {
			txn, err := transaction.MakePaymentTxn(k.address.String(), funderAddr.String(), 1000, []byte(fmt.Sprintf("two-spends-%d", i)), "", sp)
			if err != nil {
				t.Fatal(err)
			}
			txn.Fee = types.MicroAlgos(1000 * 8)
			group = append(group, txn)
		}
		dummies, err := signing.CreateDummyTransactions(14, sp)
		if err != nil {
			t.Fatal(err)
		}
		group = append(group, dummies...)
		gid, err := algocrypto.ComputeGroupID(group)
		if err != nil {
			t.Fatal(err)
		}
		for i := range group {
			group[i].Group = gid
		}
		var raw bytes.Buffer
		for i, k := range []*leanSPHINCSKey{key, second} {
			sig, err := signerops.New().Sign(k.private, algocrypto.TransactionID(group[i]))
			if err != nil {
				t.Fatal(err)
			}
			raw.Write(msgpack.Encode(types.SignedTxn{Txn: group[i], Lsig: types.LogicSig{Logic: k.bytecode, Args: splitLeanSPHINCS(sig)}}))
		}
		for _, d := range group[2:] {
			dummy, err := signing.SignDummyTransaction(d)
			if err != nil {
				t.Fatal(err)
			}
			raw.Write(msgpack.Encode(dummy))
		}
		if _, err := testnet.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
			t.Fatalf("submit: %v", err)
		}
		if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(group[0]), 10); err != nil {
			t.Fatalf("confirm: %v", err)
		}
	})

	t.Run("accept: close out", func(t *testing.T) {
		closing := live
		closing.amount = 0
		closing.closeTo = funderAddr
		submitLeanSPHINCS(t, testnet, closing)
		info, err := testnet.Client.AccountInformation(key.address.String()).Do(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Amount != 0 {
			t.Fatalf("closed account holds %d", info.Amount)
		}
	})
}
