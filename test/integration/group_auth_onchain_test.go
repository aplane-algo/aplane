// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bytes"
	"context"
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	apcrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/internal/signing"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	leansignerops "github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	slhfamily "github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	slhsignerops "github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	slhv2 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v2"
	"github.com/aplane-algo/aplane/test/integration/harness"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

// groupFamily is one v2 key type, as the on-chain test drives it: key
// generation and signing through the signer's own ops, and the program
// through the provider algod compiles.
type groupFamily struct {
	name     string
	seedSize int
	ops      interface {
		GenerateKeypair(seed []byte) (publicKey, privateKey []byte, err error)
		Sign(privateKey, message []byte) ([]byte, error)
	}
	derive func(client *algod.Client, publicKey []byte) (lsigsalt.FindResult, error)
	args   func(signature []byte) ([][]byte, error)
	// unsaltedSize is the plain program's size without algod's salt.
	unsaltedSize int
	profile      lsigresource.OpcodeProfile
	// leaderCost is the leader's cost, salt excluded, with fragment the group
	// authorization's share (leaderFragment), for its signature of message.
	leaderCost func(t *testing.T, fragment uint64, publicKey, message, signature []byte) uint64
}

func groupFamilies() []groupFamily {
	lean := leansignerops.New()
	// v2's step cap, which its declared ceilings assume.
	slh := slhsignerops.NewV2()
	return []groupFamily{
		{
			name: "leanSPHINCS", seedSize: leanfamily.SeedSize, ops: lean,
			derive: func(client *algod.Client, publicKey []byte) (lsigsalt.FindResult, error) {
				provider := leanv2.NewProvider()
				provider.SetAlgodClient(client)
				return provider.DeriveLsigWithSalt(context.Background(), publicKey, nil)
			},
			args:         leanv2.NewOps().BuildSignatureArgs,
			unsaltedSize: 1_057,
			profile:      leanv2.NewProvider().LogicSigOpcodeProfile(),
			leaderCost: func(_ *testing.T, fragment uint64, _, _, _ []byte) uint64 {
				// v1's verifier less its "txn TxID", and the fragment.
				return uint64(leanv1.VerifierOpcodeCost-1) + fragment
			},
		},
		{
			name: "SLH-DSA-128s", seedSize: slhfamily.SeedSize, ops: slh,
			derive: func(client *algod.Client, publicKey []byte) (lsigsalt.FindResult, error) {
				provider := slhv2.NewProvider()
				provider.SetAlgodClient(client)
				return provider.DeriveLsigWithSalt(context.Background(), publicKey, nil)
			},
			args:         slhv2.NewOps().BuildSignatureArgs,
			unsaltedSize: 1_187,
			profile:      slhv2.NewProvider().LogicSigOpcodeProfile(),
			leaderCost: func(t *testing.T, fragment uint64, publicKey, message, signature []byte) uint64 {
				t.Helper()
				// v1's fixed cost less its "txn TxID", the fragment, and the
				// signature's chain steps, as the signer counts them.
				pk, err := slhdsa.ParsePublicKey(publicKey)
				if err != nil {
					t.Fatal(err)
				}
				stats, err := slhdsa.SHA2128s.VerifyStats(pk, append([]byte{0, 0}, message...), signature)
				if err != nil {
					t.Fatal(err)
				}
				return uint64(slhv1.BaseOpcodeCost-1) + fragment + uint64(slhv1.StepOpcodeCost*stats.Chain)
			},
		},
	}
}

// leaderFragment is the group authorization's cost on a leader with earlier
// other transactions before it, and laterOther other and laterOwn of the
// account's after it: the scan, the message with its group-size check, and its
// mask loop.
func leaderFragment(earlier, laterOther, laterOwn int) uint64 {
	scan := 2 + 12*uint64(earlier) + 4 + 2
	message := 1 + 5 + 4 + 15*uint64(laterOther) + 20*uint64(laterOwn) + 6 + 8 + 45
	return scan + message + 1
}

// groupFollowerMask is the mask the leader at index computes on chain: a bit
// for each later transaction from its sender. The test builds what the chain
// expects from the group; the signer builds it from its gates.
func groupFollowerMask(txns []types.Transaction, index int) uint64 {
	var mask uint64
	for j := index + 1; j < len(txns); j++ {
		if txns[j].Sender == txns[index].Sender {
			mask |= 1 << j
		}
	}
	return mask
}

// groupMessage is the leader at index's message with the mask the chain
// computes.
func groupMessage(txns []types.Transaction, index int) []byte {
	digest := groupauth.Message(txnIDBytes(txns[index]), groupFollowerMask(txns, index))
	return digest[:]
}

func txnIDBytes(txn types.Transaction) [32]byte {
	var id [32]byte
	copy(id[:], algocrypto.TransactionID(txn))
	return id
}

// groupKey is a test-held v2 key and its plain program's account.
type groupKey struct {
	family   groupFamily
	public   []byte
	private  []byte
	bytecode []byte
	address  types.Address
}

func newGroupKey(t *testing.T, testnet *harness.TestnetConfig, family groupFamily) *groupKey {
	t.Helper()
	seed := make([]byte, family.seedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	defer apcrypto.ZeroBytes(seed)
	public, private, err := family.ops.GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apcrypto.ZeroBytes(private) })
	derived, err := family.derive(testnet.Client, public)
	if err != nil {
		t.Fatalf("derive plain program: %v", err)
	}
	return &groupKey{family: family, public: public, private: private, bytecode: derived.Bytecode, address: derived.Address}
}

// newGroupKeySalted generates keys until one's plain program has or lacks
// algod's salt, as asked.
func newGroupKeySalted(t *testing.T, testnet *harness.TestnetConfig, family groupFamily, salted bool) *groupKey {
	t.Helper()
	for range 64 {
		key := newGroupKey(t, testnet, family)
		if (key.salt() == 1) == salted {
			return key
		}
	}
	t.Fatalf("no key with salted=%v in 64 tries", salted)
	return nil
}

// leaderCost is the cost model's figure for the leader at index in group,
// salt included.
func (k *groupKey) leaderCost(t *testing.T, group []types.SignedTxn, index int) uint64 {
	t.Helper()
	txns := make([]types.Transaction, len(group))
	for i := range group {
		txns[i] = group[i].Txn
	}
	laterOther, laterOwn := 0, 0
	for _, txn := range txns[index+1:] {
		if txn.Sender == txns[index].Sender {
			laterOwn++
		} else {
			laterOther++
		}
	}
	fragment := leaderFragment(index, laterOther, laterOwn)
	return k.family.leaderCost(t, fragment, k.public, groupMessage(txns, index), bytes.Join(group[index].Lsig.Args, nil)) + k.salt()
}

func (k *groupKey) salt() uint64 {
	if len(k.bytecode) == k.family.unsaltedSize {
		return 0
	}
	return 1
}

// member is one transaction of a group under test: a payment from sender,
// authorized by the key's program unless dummy. Exactly one member per account
// signs, the leader; the rest carry the bare program.
type member struct {
	sender  types.Address
	dummy   bool
	leader  bool
	rekeyTo types.Address
	closeTo types.Address
	// make builds the transaction when it isn't a zero payment to the
	// group's receiver; note keeps it apart from the account's others.
	make func(sp types.SuggestedParams, note []byte) (types.Transaction, error)
	// signFor overrides what the leader signs: nil signs the leader's
	// message, its domain-tagged transaction ID and follower mask.
	signFor func(txns []types.Transaction, index int) []byte
}

// groupFee is what the group owes, as the node computes it: a minimum fee per
// transaction, and a surcharge for each program byte beyond the free
// allowance of one size unit per transaction.
func groupFee(t *testing.T, key *groupKey, members []member) uint64 {
	t.Helper()
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	var programBytes uint64
	for _, m := range members {
		if m.dummy {
			programBytes += uint64(len(signing.EmbeddedDummyTealTok))
		} else {
			programBytes += uint64(len(key.bytecode))
		}
	}
	n := uint64(len(members))
	usage := n * 1_000_000
	if free := n * consensus.SizeUnit; programBytes > free {
		usage += (programBytes - free) * consensus.PerByteTxnSurcharge
	}
	return (consensus.MinTxnFee*usage + 999_999) / 1_000_000
}

// buildGroup assigns a group ID and signs the leaders. The program is the
// key's for every non-dummy member, and the first of them pays the group's
// fee.
func buildGroup(t *testing.T, testnet *harness.TestnetConfig, key *groupKey, receiver types.Address, members []member) []types.SignedTxn {
	t.Helper()
	sp, err := testnet.GetSuggestedParams()
	if err != nil {
		t.Fatal(err)
	}
	sp.FlatFee = true
	dummyCount := 0
	for _, m := range members {
		if m.dummy {
			dummyCount++
		}
	}
	// Dummies differ only by their notes, so they are made together.
	dummies, err := signing.CreateDummyTransactions(dummyCount, sp)
	if err != nil {
		t.Fatal(err)
	}
	txns := make([]types.Transaction, len(members))
	fee := groupFee(t, key, members)
	for i, m := range members {
		if m.dummy {
			txns[i], dummies = dummies[0], dummies[1:]
			continue
		}
		// The note keeps the account's transactions apart.
		note := []byte{'g', byte(i)}
		var txn types.Transaction
		if m.make != nil {
			txn, err = m.make(sp, note)
		} else {
			txn, err = transaction.MakePaymentTxn(m.sender.String(), receiver.String(), 0, note, "", sp)
		}
		if err != nil {
			t.Fatal(err)
		}
		txn.Fee = types.MicroAlgos(fee)
		fee = 0
		txn.RekeyTo = m.rekeyTo
		txn.CloseRemainderTo = m.closeTo
		txns[i] = txn
	}
	gid, err := algocrypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatal(err)
	}
	for i := range txns {
		txns[i].Group = gid
	}
	stxns := make([]types.SignedTxn, len(txns))
	for i := range txns {
		m := members[i]
		if m.dummy {
			if stxns[i], err = signing.SignDummyTransaction(txns[i]); err != nil {
				t.Fatal(err)
			}
			continue
		}
		stxn := types.SignedTxn{Txn: txns[i], Lsig: types.LogicSig{Logic: key.bytecode}}
		if m.sender != key.address {
			stxn.AuthAddr = key.address
		}
		if m.leader {
			var message []byte
			if m.signFor != nil {
				message = m.signFor(txns, i)
			} else {
				message = groupMessage(txns, i)
			}
			sig, err := key.family.ops.Sign(key.private, message)
			if err != nil {
				t.Fatal(err)
			}
			if stxn.Lsig.Args, err = key.family.args(sig); err != nil {
				t.Fatal(err)
			}
		}
		stxns[i] = stxn
	}
	return stxns
}

func encodeGroup(stxns []types.SignedTxn) []byte {
	var raw bytes.Buffer
	for _, s := range stxns {
		raw.Write(msgpack.Encode(s))
	}
	return raw.Bytes()
}

func submitGroup(t *testing.T, testnet *harness.TestnetConfig, stxns []types.SignedTxn) {
	t.Helper()
	if _, err := testnet.Client.SendRawTransaction(encodeGroup(stxns)).Do(context.Background()); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(stxns[0].Txn), 10); err != nil {
		t.Fatalf("confirm: %v", err)
	}
}

func rejectGroup(t *testing.T, testnet *harness.TestnetConfig, stxns []types.SignedTxn) {
	t.Helper()
	_, err := testnet.Client.SendRawTransaction(encodeGroup(stxns)).Do(context.Background())
	if err == nil {
		t.Fatal("submission unexpectedly succeeded")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "rejected by logic") && !strings.Contains(lower, "logic eval") {
		t.Fatalf("failed for a non-LogicSig reason: %v", err)
	}
}

// newEd25519GroupProgram compiles the group program over a fresh Ed25519 key,
// at TEAL v13 so algod salts it off the curve. It fits in one transaction.
func newEd25519GroupProgram(t *testing.T, testnet *harness.TestnetConfig) (stded25519.PrivateKey, []byte, types.Address) {
	t.Helper()
	pub, priv, err := stded25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apcrypto.ZeroBytes(priv) })
	tealBody, err := groupauth.VerifyTEAL(sigconstruction.Ed25519(), pub)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := testnet.Client.TealCompile([]byte("#pragma version 13\n" + tealBody)).Do(context.Background())
	if err != nil {
		t.Fatalf("compile Ed25519 groupauth program: %v", err)
	}
	bytecode, err := base64.StdEncoding.DecodeString(compiled.Result)
	if err != nil {
		t.Fatal(err)
	}
	account, err := types.DecodeAddress(compiled.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return priv, bytecode, account
}

// measure simulates the group and returns the opcodes the program at index
// used, checking it against the declared ceiling for path.
func measure(t *testing.T, testnet *harness.TestnetConfig, key *groupKey, stxns []types.SignedTxn, index int, path lsigresource.AuthorizationPath) uint64 {
	t.Helper()
	report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), testnet.Client, harness.OpcodeCeilingValidation{
		Name:          key.family.name + " group authorization",
		FinalProgram:  key.bytecode,
		Profile:       key.family.profile,
		RequiredPaths: []lsigresource.AuthorizationPath{path},
		Vectors:       []harness.OpcodeCeilingVector{{Name: "vector", Path: path, SignedTxns: stxns, LSigIndex: index}},
	})
	if err != nil {
		t.Fatalf("opcode ceiling: %v", err)
	}
	return report.Paths[path].MaximumObserved
}

// TestGroupAuthorizationOnChain runs both v2 plain programs on a real network
// with test-held keys. One signature covers every transaction an account sends
// in a group; a follower is refused without a leader and after the account's
// rekey or close-out; the leader's signature binds its own transaction ID under
// the group-auth domain tag, so a raw transaction ID or another transaction's
// message is refused; and the node's opcode costs meet the declared ceilings,
// which the worst positions reach. The leader's signature also binds the
// positions of the account's later transactions, so a mask that disagrees
// with the group is refused.
func TestGroupAuthorizationOnChain(t *testing.T) {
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

	for _, family := range groupFamilies() {
		t.Run(family.name, func(t *testing.T) {
			key := newGroupKey(t, testnet, family)
			t.Logf("account %s; program %d bytes", key.address, len(key.bytecode))
			if err := funder.FundMicroAlgosAndWait(key.address.String(), 2_000_000); err != nil {
				t.Fatalf("fund: %v", err)
			}
			account := key.address
			leader := member{sender: account, leader: true}
			follower := member{sender: account}
			dummies := func(n int) []member {
				out := make([]member, n)
				for i := range out {
					out[i] = member{dummy: true}
				}
				return out
			}
			lone := append([]member{leader}, dummies(7)...)
			eight := []member{leader, follower, follower, follower, follower, follower, follower, follower}

			t.Run("accept: a lone spend", func(t *testing.T) {
				submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, lone))
			})
			t.Run("accept: eight of the account's transactions, one signature", func(t *testing.T) {
				submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, eight))
			})

			// Each form of the program is measured: algod's salt adds one
			// opcode to both paths.
			for _, salted := range []bool{false, true} {
				t.Run(fmt.Sprintf("measure: leader and follower costs, salted %v", salted), func(t *testing.T) {
					key := newGroupKeySalted(t, testnet, family, salted)
					if err := funder.FundMicroAlgosAndWait(key.address.String(), 200_000); err != nil {
						t.Fatalf("fund: %v", err)
					}
					account := key.address
					follower := member{sender: account}
					eight := []member{{sender: account, leader: true}}
					for range 7 {
						eight = append(eight, follower)
					}
					group := buildGroup(t, testnet, key, funderAddr, eight)
					observed := measure(t, testnet, key, group, 0, lsigresource.PathDefault)
					if want := key.leaderCost(t, group, 0); observed != want {
						t.Fatalf("leader at index 0: observed %d, cost model %d", observed, want)
					}
					// A follower at index 7 after seven of the account's transactions.
					if observed, want := measure(t, testnet, key, group, 7, lsigresource.PathFollower), 9+26*7+key.salt(); observed != want {
						t.Fatalf("follower at index 7: observed %d, cost model %d", observed, want)
					}

					// The worst positions reach the ceilings: a follower after
					// fifteen of the account's transactions, and a leader before
					// fifteen of them, whose mask loop counts each.
					sixteen := []member{{sender: account, leader: true}}
					for range 15 {
						sixteen = append(sixteen, follower)
					}
					full := buildGroup(t, testnet, key, funderAddr, sixteen)
					if observed, want := measure(t, testnet, key, full, 15, lsigresource.PathFollower), family.profile.Follower-1+key.salt(); observed != want {
						t.Fatalf("follower at index 15: observed %d, cost model %d", observed, want)
					}
					observed = measure(t, testnet, key, full, 0, lsigresource.PathDefault)
					if want := key.leaderCost(t, full, 0); observed != want {
						t.Fatalf("leader before fifteen followers: observed %d, cost model %d", observed, want)
					}
					// The measured model at the worst position is the declared
					// fragment cost the ceilings are built from.
					if leaderFragment(0, 0, 15) != groupauth.LeaderOpcodeCost {
						t.Fatalf("leader fragment before fifteen followers costs %d, groupauth declares %d", leaderFragment(0, 0, 15), groupauth.LeaderOpcodeCost)
					}
					t.Logf("leader before fifteen followers: %d opcodes of %d declared", observed, family.profile.Default)
					// The scan's and the mask loop's other iterations: a leader
					// after fifteen others, and one before fifteen others.
					last := buildGroup(t, testnet, key, funderAddr, append(dummies(15), member{sender: account, leader: true}))
					if observed, want := measure(t, testnet, key, last, 15, lsigresource.PathDefault), key.leaderCost(t, last, 15); observed != want {
						t.Fatalf("leader at index 15: observed %d, cost model %d", observed, want)
					}
					first := buildGroup(t, testnet, key, funderAddr, append([]member{{sender: account, leader: true}}, dummies(15)...))
					if observed, want := measure(t, testnet, key, first, 0, lsigresource.PathDefault), key.leaderCost(t, first, 0); observed != want {
						t.Fatalf("leader before fifteen others: observed %d, cost model %d", observed, want)
					}
				})
			}

			t.Run("reject: a follower with no leader", func(t *testing.T) {
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{{sender: account}}, dummies(7)...)))
			})
			t.Run("reject: a follower after the account's rekey", func(t *testing.T) {
				// Rekeying the account to itself leaves its authorizer alone,
				// so only the program can refuse the follower.
				rekeyed := leader
				rekeyed.rekeyTo = account
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{rekeyed, follower}, dummies(6)...)))
			})
			t.Run("reject: a follower after the account's close-out", func(t *testing.T) {
				closing := leader
				closing.closeTo = funderAddr
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{closing, follower}, dummies(6)...)))
			})
			t.Run("reject: a signature over the transaction ID", func(t *testing.T) {
				txidSigned := leader
				txidSigned.signFor = func(txns []types.Transaction, i int) []byte { return algocrypto.TransactionID(txns[i]) }
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{txidSigned}, dummies(7)...)))
			})
			t.Run("reject: another transaction's message", func(t *testing.T) {
				misdirected := leader
				misdirected.signFor = func(txns []types.Transaction, _ int) []byte {
					digest := groupauth.Message(txnIDBytes(txns[1]), groupFollowerMask(txns, 0))
					return digest[:]
				}
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{misdirected}, dummies(7)...)))
			})
			// The signer builds the mask from the positions its gates judged;
			// a signature whose mask disagrees with the group fails here.
			withMask := func(mask uint64) member {
				m := leader
				m.signFor = func(txns []types.Transaction, i int) []byte {
					digest := groupauth.Message(txnIDBytes(txns[i]), mask)
					return digest[:]
				}
				return m
			}
			t.Run("reject: a mask that leaves out a follower", func(t *testing.T) {
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{withMask(0b10), follower, follower}, dummies(5)...)))
			})
			t.Run("reject: a mask with no followers in a group that has one", func(t *testing.T) {
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{withMask(0), follower}, dummies(6)...)))
			})
			t.Run("reject: a mask that names another sender's transaction", func(t *testing.T) {
				rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{withMask(0b10)}, dummies(7)...)))
			})

			// App calls take the follower path like any other transaction.
			// The group is shaped like a staking deposit: two calls, a
			// payment to the app, and a call.
			t.Run("accept: app calls among the account's transactions", func(t *testing.T) {
				compiled, err := testnet.Client.TealCompile([]byte("#pragma version 10\npushint 1\n")).Do(context.Background())
				if err != nil {
					t.Fatalf("compile app program: %v", err)
				}
				program, err := base64.StdEncoding.DecodeString(compiled.Result)
				if err != nil {
					t.Fatal(err)
				}
				create := member{sender: account, leader: true, make: func(sp types.SuggestedParams, note []byte) (types.Transaction, error) {
					return transaction.MakeApplicationCreateTx(false, program, program, types.StateSchema{}, types.StateSchema{},
						nil, nil, nil, nil, sp, account, note, types.Digest{}, [32]byte{}, types.ZeroAddress)
				}}
				created := buildGroup(t, testnet, key, funderAddr, append([]member{create}, dummies(7)...))
				submitGroup(t, testnet, created)
				pending, _, err := testnet.Client.PendingTransactionInformation(algocrypto.GetTxID(created[0].Txn)).Do(context.Background())
				if err != nil || pending.ApplicationIndex == 0 {
					t.Fatalf("created app = %d, %v", pending.ApplicationIndex, err)
				}
				app := pending.ApplicationIndex
				call := func(leader bool) member {
					return member{sender: account, leader: leader, make: func(sp types.SuggestedParams, note []byte) (types.Transaction, error) {
						return transaction.MakeApplicationNoOpTx(app, nil, nil, nil, nil, sp, account, note, types.Digest{}, [32]byte{}, types.ZeroAddress)
					}}
				}
				stake := member{sender: account, make: func(sp types.SuggestedParams, note []byte) (types.Transaction, error) {
					return transaction.MakePaymentTxn(account.String(), algocrypto.GetApplicationAddress(app).String(), 100_000, note, "", sp)
				}}
				submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{call(true), call(false), stake, call(false)}, dummies(4)...)))
			})

			// An account rekeyed to the key's program is its own sender: it
			// needs a leader of its own, and the key's account's signature
			// doesn't serve it.
			t.Run("rekeyed account", func(t *testing.T) {
				native := algocrypto.GenerateAccount()
				if err := funder.FundMicroAlgosAndWait(native.Address.String(), 1_000_000); err != nil {
					t.Fatalf("fund: %v", err)
				}
				sp, err := testnet.GetSuggestedParams()
				if err != nil {
					t.Fatal(err)
				}
				rekey, err := transaction.MakePaymentTxn(native.Address.String(), native.Address.String(), 0, nil, "", sp)
				if err != nil {
					t.Fatal(err)
				}
				if err := rekey.Rekey(account.String()); err != nil {
					t.Fatal(err)
				}
				signer, err := algocrypto.SKToInMemorySigner(native.PrivateKey)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := transaction.Ed25519AccountTransactionSigner{Signer: signer}.SignTransactions([]types.Transaction{rekey}, []int{0})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := testnet.Client.SendRawTransaction(signed[0]).Do(context.Background()); err != nil {
					t.Fatalf("rekey: %v", err)
				}
				if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(rekey), 10); err != nil {
					t.Fatalf("confirm rekey: %v", err)
				}

				rekeyedLeader := member{sender: native.Address, leader: true}
				t.Run("accept: two leaders", func(t *testing.T) {
					both := append([]member{{sender: account, leader: true}, rekeyedLeader}, dummies(14)...)
					submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, both))
				})
				t.Run("accept: two accounts interleaved, each with a follower", func(t *testing.T) {
					// Masks 0b100 and 0b1000: each covers its own sender only.
					interleaved := append([]member{{sender: account, leader: true}, rekeyedLeader, {sender: account}, {sender: native.Address}}, dummies(12)...)
					submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, interleaved))
				})
				t.Run("reject: the key's own account's signature", func(t *testing.T) {
					borrowed := rekeyedLeader
					borrowed.signFor = func(txns []types.Transaction, _ int) []byte { return groupMessage(txns, 0) }
					both := append([]member{{sender: account, leader: true}, borrowed}, dummies(14)...)
					rejectGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, both))
				})
			})

			// Last, since it hands the account to another key: a rekey is
			// accepted on the account's last transaction in the group.
			t.Run("accept: a rekey as the account's last transaction", func(t *testing.T) {
				next := algocrypto.GenerateAccount()
				submitGroup(t, testnet, buildGroup(t, testnet, key, funderAddr, append([]member{leader, {sender: account, rekeyTo: next.Address}}, dummies(6)...)))
				info, err := testnet.Client.AccountInformation(account.String()).Do(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if info.AuthAddr != next.Address.String() {
					t.Fatalf("account's authorizer = %q, want %s", info.AuthAddr, next.Address)
				}
			})
		})
	}

	// Today's hash v2 spends always need dummies, so LocalNet never reaches
	// the ungrouped path on them. Compiling groupauth.VerifyTEAL over Ed25519
	// fits in one transaction and exercises a truly lone spend, a group of
	// one, and replay refusals on chain.
	t.Run("Ed25519 lone ungrouped", func(t *testing.T) {
		priv, bytecode, account := newEd25519GroupProgram(t, testnet)
		if err := funder.FundMicroAlgosAndWait(account.String(), 1_000_000); err != nil {
			t.Fatalf("fund Ed25519 groupauth account: %v", err)
		}
		sp, err := testnet.GetSuggestedParams()
		if err != nil {
			t.Fatal(err)
		}
		makePay := func(note byte) types.Transaction {
			t.Helper()
			txn, err := transaction.MakePaymentTxn(account.String(), funderAddr.String(), 0, []byte{'e', note}, "", sp)
			if err != nil {
				t.Fatal(err)
			}
			return txn
		}
		signLone := func(txn types.Transaction, msg []byte) types.SignedTxn {
			return types.SignedTxn{
				Txn:  txn,
				Lsig: types.LogicSig{Logic: bytecode, Args: [][]byte{stded25519.Sign(priv, msg)}},
			}
		}

		t.Run("accept: lone ungrouped transaction", func(t *testing.T) {
			txn := makePay(0)
			msg := groupauth.Message(txnIDBytes(txn), 0)
			submitGroup(t, testnet, []types.SignedTxn{signLone(txn, msg[:])})
		})
		t.Run("accept: single pre-grouped transaction (group of one)", func(t *testing.T) {
			txn := makePay(1)
			gid, err := algocrypto.ComputeGroupID([]types.Transaction{txn})
			if err != nil {
				t.Fatal(err)
			}
			txn.Group = gid
			msg := groupauth.Message(txnIDBytes(txn), 0)
			submitGroup(t, testnet, []types.SignedTxn{signLone(txn, msg[:])})
		})
		t.Run("reject: lone signature replayed into a group", func(t *testing.T) {
			tx0 := makePay(2)
			loneMsg := groupauth.Message(txnIDBytes(tx0), 0)
			tx1 := makePay(3)
			gid, err := algocrypto.ComputeGroupID([]types.Transaction{tx0, tx1})
			if err != nil {
				t.Fatal(err)
			}
			tx0.Group, tx1.Group = gid, gid
			rejectGroup(t, testnet, []types.SignedTxn{
				signLone(tx0, loneMsg[:]),
				{Txn: tx1, Lsig: types.LogicSig{Logic: bytecode}},
			})
		})
		t.Run("reject: lone signature replayed onto another lone transaction", func(t *testing.T) {
			tx0 := makePay(4)
			loneMsg := groupauth.Message(txnIDBytes(tx0), 0)
			tx1 := makePay(5)
			rejectGroup(t, testnet, []types.SignedTxn{signLone(tx1, loneMsg[:])})
		})
		t.Run("reject: raw TxID signature on a lone transaction", func(t *testing.T) {
			txn := makePay(6)
			rejectGroup(t, testnet, []types.SignedTxn{signLone(txn, algocrypto.TransactionID(txn))})
		})
	})
}
