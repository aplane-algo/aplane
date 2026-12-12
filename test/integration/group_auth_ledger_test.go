// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	stded25519 "crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// The node's refusals, by the stage that makes them: a LogicSig program
// (verification), an application's inner transaction (evaluation), and the
// ledger's authorizer check (evaluation).
const (
	refusedByProgram    = "rejected by logic"
	refusedByApp        = "unauthorized"
	refusedByAuthorizer = "should have been authorized by"
)

// rekeyerApproval approves every call, and when given accounts, sends a zero
// payment from the first that rekeys it to the second. It can do so only for
// an account whose authorizer is its own address.
const rekeyerApproval = `#pragma version 10
txn ApplicationID
bz done
txn NumAccounts
bz done
itxn_begin
int pay
itxn_field TypeEnum
txna Accounts 1
dup
itxn_field Sender
itxn_field Receiver
txna Accounts 2
itxn_field RekeyTo
int 0
itxn_field Fee
itxn_submit
done:
int 1
`

// ledgerFixture holds the accounts and programs the ledger cases share. The
// group program verifies Ed25519, which fits in one transaction, so groups
// need no padding; the ledger rules under test don't depend on the verifier.
type ledgerFixture struct {
	t       *testing.T
	testnet *harness.TestnetConfig
	program groupProgram
	payer   algocrypto.Account
}

// groupProgram is the group program over an Ed25519 key.
type groupProgram struct {
	private  stded25519.PrivateKey
	bytecode []byte
	address  types.Address
}

// step is one transaction of a group and how it is authorized, once the
// group ID is set.
type step struct {
	txn  types.Transaction
	auth func(txns []types.Transaction, i int) types.SignedTxn
}

// lead authorizes a leader under the group program, its signature over the
// mask the chain computes.
func (p groupProgram) lead() func([]types.Transaction, int) types.SignedTxn {
	return func(txns []types.Transaction, i int) types.SignedTxn {
		return p.leadWithMask(groupFollowerMask(txns, i))(txns, i)
	}
}

// leadWithMask authorizes a leader whose signature is over mask.
func (p groupProgram) leadWithMask(mask uint64) func([]types.Transaction, int) types.SignedTxn {
	return func(txns []types.Transaction, i int) types.SignedTxn {
		stxn := p.follow()(txns, i)
		message := groupauth.Message(txnIDBytes(txns[i]), mask)
		stxn.Lsig.Args = [][]byte{stded25519.Sign(p.private, message[:])}
		return stxn
	}
}

// follow attaches the group program with no arguments.
func (p groupProgram) follow() func([]types.Transaction, int) types.SignedTxn {
	return func(txns []types.Transaction, i int) types.SignedTxn {
		stxn := types.SignedTxn{Txn: txns[i], Lsig: types.LogicSig{Logic: p.bytecode}}
		if txns[i].Sender != p.address {
			stxn.AuthAddr = p.address
		}
		return stxn
	}
}

// native authorizes by key's signature, for its own account or one rekeyed
// to it.
func native(key algocrypto.Account) func([]types.Transaction, int) types.SignedTxn {
	return func(txns []types.Transaction, i int) types.SignedTxn {
		stxn := types.SignedTxn{Txn: txns[i]}
		copy(stxn.Sig[:], stded25519.Sign(key.PrivateKey, append([]byte("TX"), msgpack.Encode(txns[i])...)))
		if txns[i].Sender != key.Address {
			stxn.AuthAddr = key.Address
		}
		return stxn
	}
}

// group assigns a group ID and authorizes each step.
func (f *ledgerFixture) group(steps ...step) []types.SignedTxn {
	f.t.Helper()
	txns := make([]types.Transaction, len(steps))
	for i, s := range steps {
		txns[i] = s.txn
	}
	gid, err := algocrypto.ComputeGroupID(txns)
	if err != nil {
		f.t.Fatal(err)
	}
	for i := range txns {
		txns[i].Group = gid
	}
	stxns := make([]types.SignedTxn, len(steps))
	for i, s := range steps {
		stxns[i] = s.auth(txns, i)
	}
	return stxns
}

func (f *ledgerFixture) params(fees uint64) types.SuggestedParams {
	f.t.Helper()
	sp, err := f.testnet.GetSuggestedParams()
	if err != nil {
		f.t.Fatal(err)
	}
	sp.FlatFee = true
	sp.Fee = types.MicroAlgos(fees * sp.MinFee)
	return sp
}

// pay is a payment whose note keeps it apart from the account's others.
func (f *ledgerFixture) pay(from, to types.Address, amount uint64, note string) types.Transaction {
	f.t.Helper()
	txn, err := transaction.MakePaymentTxn(from.String(), to.String(), amount, []byte(note), "", f.params(1))
	if err != nil {
		f.t.Fatal(err)
	}
	return txn
}

// call calls app from the payer, paying for one inner transaction, with
// accounts passed to it.
func (f *ledgerFixture) call(app uint64, note string, accounts ...types.Address) types.Transaction {
	f.t.Helper()
	names := make([]string, len(accounts))
	for i, a := range accounts {
		names[i] = a.String()
	}
	txn, err := transaction.MakeApplicationNoOpTx(app, nil, names, nil, nil, f.params(2), f.payer.Address,
		[]byte(note), types.Digest{}, [32]byte{}, types.ZeroAddress)
	if err != nil {
		f.t.Fatal(err)
	}
	return txn
}

// send submits a lone transaction signed by key and waits for it.
func (f *ledgerFixture) send(key algocrypto.Account, txn types.Transaction) {
	f.t.Helper()
	stxn := native(key)([]types.Transaction{txn}, 0)
	submitGroup(f.t, f.testnet, []types.SignedTxn{stxn})
}

// rekey moves account, authorized by key, to target in a group of its own.
func (f *ledgerFixture) rekey(key algocrypto.Account, account, target types.Address) {
	f.t.Helper()
	txn := f.pay(account, account, 0, "rekey")
	txn.RekeyTo = target
	f.send(key, txn)
}

// newAccount makes and funds a native account.
func (f *ledgerFixture) newAccount(funds uint64) algocrypto.Account {
	f.t.Helper()
	account := algocrypto.GenerateAccount()
	f.send(f.payer, f.pay(f.payer.Address, account.Address, funds, "fund"))
	return account
}

// newRekeyer creates an application running rekeyerApproval; note keeps
// each creation apart.
func (f *ledgerFixture) newRekeyer(note string) (uint64, types.Address) {
	f.t.Helper()
	ctx := context.Background()
	compile := func(src string) []byte {
		compiled, err := f.testnet.Client.TealCompile([]byte(src)).Do(ctx)
		if err != nil {
			f.t.Fatalf("compile: %v", err)
		}
		program, err := base64.StdEncoding.DecodeString(compiled.Result)
		if err != nil {
			f.t.Fatal(err)
		}
		return program
	}
	approval, clear := compile(rekeyerApproval), compile("#pragma version 10\nint 1\n")
	create, err := transaction.MakeApplicationCreateTx(false, approval, clear, types.StateSchema{}, types.StateSchema{},
		nil, nil, nil, nil, f.params(1), f.payer.Address, []byte(note), types.Digest{}, [32]byte{}, types.ZeroAddress)
	if err != nil {
		f.t.Fatal(err)
	}
	f.send(f.payer, create)
	pending, _, err := f.testnet.Client.PendingTransactionInformation(algocrypto.GetTxID(create)).Do(ctx)
	if err != nil || pending.ApplicationIndex == 0 {
		f.t.Fatalf("created app = %d, %v", pending.ApplicationIndex, err)
	}
	return pending.ApplicationIndex, algocrypto.GetApplicationAddress(pending.ApplicationIndex)
}

// authorizer is account's authorizer on the ledger: its auth address, or
// the account itself when it has none.
func (f *ledgerFixture) authorizer(account types.Address) types.Address {
	f.t.Helper()
	info, err := f.testnet.Client.AccountInformation(account.String()).Do(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	if info.AuthAddr == "" {
		return account
	}
	addr, err := types.DecodeAddress(info.AuthAddr)
	if err != nil {
		f.t.Fatal(err)
	}
	return addr
}

func (f *ledgerFixture) wantAuthorizer(account, want types.Address) {
	f.t.Helper()
	if got := f.authorizer(account); got != want {
		f.t.Fatalf("authorizer of %s = %s, want %s", account, got, want)
	}
}

// refuse submits stxns and requires the node to refuse the transaction at
// index for reason, so an unrelated failure can't pass for the one under
// test.
func (f *ledgerFixture) refuse(stxns []types.SignedTxn, index int, reason string) {
	f.t.Helper()
	_, err := f.testnet.Client.SendRawTransaction(encodeGroup(stxns)).Do(context.Background())
	if err == nil {
		f.t.Fatal("submission unexpectedly succeeded")
	}
	txid := algocrypto.GetTxID(stxns[index].Txn)
	if !strings.Contains(err.Error(), reason) || !strings.Contains(err.Error(), txid) {
		f.t.Fatalf("want position %d (%s) refused for %q, got: %v", index, txid, reason, err)
	}
	f.t.Logf("position %d refused: %v", index, err)
}

// TestGroupAuthorizationLedger exercises the ledger premises the group
// program's proofs rest on, beyond what a program decides at one position:
// what can change an account's authorizer within a group, and what the
// leader's mask covers when it changes. The entry theorem needs only that
// other senders leave an account under the program alone until its first
// transaction; the general theorem also needs the account's own rekey or
// close-out, or the application holding it, to be the only ways its
// authorizer moves.
func TestGroupAuthorizationLedger(t *testing.T) {
	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("funding account: %v", err)
	}
	payer := algocrypto.GenerateAccount()
	if err := funder.FundMicroAlgosAndWait(payer.Address.String(), 20_000_000); err != nil {
		t.Fatalf("fund: %v", err)
	}
	private, bytecode, address := newEd25519GroupProgram(t, testnet)
	fixture := func(t *testing.T) *ledgerFixture {
		return &ledgerFixture{t: t, testnet: testnet, payer: payer,
			program: groupProgram{private: private, bytecode: bytecode, address: address}}
	}
	program := fixture(t).program

	// The entry case: the account is the program's own, so the program
	// authorizes it when the group starts. An application that doesn't hold
	// it can't move it before its first transaction.
	t.Run("an application without authority can't move an account under the program", func(t *testing.T) {
		f := fixture(t)
		account := program.address
		f.send(f.payer, f.pay(f.payer.Address, account, 1_000_000, "fund"))
		app, _ := f.newRekeyer("unrelated")

		t.Run("reject: an inner rekey before the account's first transaction", func(t *testing.T) {
			f := fixture(t)
			stxns := f.group(
				step{f.call(app, "move", account, f.payer.Address), native(f.payer)},
				step{f.pay(account, f.payer.Address, 0, "spend"), program.lead()},
			)
			f.refuse(stxns, 0, refusedByApp)
			f.wantAuthorizer(account, account)
		})
		t.Run("accept: the same call without the rekey", func(t *testing.T) {
			f := fixture(t)
			submitGroup(t, testnet, f.group(
				step{f.call(app, "pass"), native(f.payer)},
				step{f.pay(account, f.payer.Address, 0, "spend"), program.lead()},
			))
			f.wantAuthorizer(account, account)
		})
	})

	// The general case: an application holding the account moves it onto the
	// program by an inner transaction, which the program's scan can't see. The
	// account's first transaction must still verify as the leader.
	t.Run("an application holding an account moves it onto the program", func(t *testing.T) {
		f := fixture(t)
		app, appAddress := f.newRekeyer("holder")
		held := f.newAccount(1_000_000)
		f.rekey(held, held.Address, appAddress)
		f.wantAuthorizer(held.Address, appAddress)

		t.Run("reject: the first transaction after the move without a signature", func(t *testing.T) {
			f := fixture(t)
			stxns := f.group(
				step{f.call(app, "move", held.Address, program.address), native(f.payer)},
				step{f.pay(held.Address, f.payer.Address, 0, "spend"), program.follow()},
			)
			f.refuse(stxns, 1, refusedByProgram)
			f.wantAuthorizer(held.Address, appAddress)
		})
		t.Run("accept: a leader and a follower after the move", func(t *testing.T) {
			f := fixture(t)
			submitGroup(t, testnet, f.group(
				step{f.call(app, "move", held.Address, program.address), native(f.payer)},
				step{f.pay(held.Address, f.payer.Address, 0, "spend 1"), program.lead()},
				step{f.pay(held.Address, f.payer.Address, 0, "spend 2"), program.follow()},
			))
			f.wantAuthorizer(held.Address, program.address)
		})
	})

	// A rekey to another authority before a later transaction from the
	// account. aplane's planner refuses this group (S5); the ledger and the
	// program are tested here without it. The leader's mask covers the later
	// position however it is authorized.
	t.Run("an intermediate rekey to another authority", func(t *testing.T) {
		f := fixture(t)
		account := f.newAccount(1_000_000)
		f.rekey(account, account.Address, program.address)
		next := algocrypto.GenerateAccount()
		steps := func(f *ledgerFixture, leader, last func([]types.Transaction, int) types.SignedTxn) []step {
			rekey := f.pay(account.Address, f.payer.Address, 0, "rekey")
			rekey.RekeyTo = next.Address
			return []step{
				{f.pay(account.Address, f.payer.Address, 0, "spend 1"), leader},
				{rekey, program.follow()},
				{f.pay(account.Address, f.payer.Address, 0, "spend 2"), last},
			}
		}

		t.Run("reject: the old program after the rekey", func(t *testing.T) {
			// The program's scan refuses it during verification, before the
			// ledger's authorizer check would.
			f := fixture(t)
			f.refuse(f.group(steps(f, program.lead(), program.follow())...), 2, refusedByProgram)
		})
		t.Run("reject: a mask that leaves out the new authority's position", func(t *testing.T) {
			f := fixture(t)
			f.refuse(f.group(steps(f, program.leadWithMask(1<<1), native(next))...), 0, refusedByProgram)
		})
		t.Run("reject: the account's own key after the rekey", func(t *testing.T) {
			// The ledger requires the new authorizer, with no program at
			// that position.
			f := fixture(t)
			f.refuse(f.group(steps(f, program.lead(), native(account))...), 2, refusedByAuthorizer)
		})
		t.Run("accept: the new authority, covered by the leader's mask", func(t *testing.T) {
			f := fixture(t)
			submitGroup(t, testnet, f.group(steps(f, program.lead(), native(next))...))
			f.wantAuthorizer(account.Address, next.Address)
		})
	})

	// Closing an account deletes its record, the authorizer with it; paying
	// it again recreates it under its own key.
	t.Run("close and recreate a rekeyed account", func(t *testing.T) {
		f := fixture(t)
		account := f.newAccount(1_000_000)
		f.rekey(account, account.Address, program.address)
		steps := func(f *ledgerFixture, leader, last func([]types.Transaction, int) types.SignedTxn) []step {
			closing := f.pay(account.Address, f.payer.Address, 0, "close")
			closing.CloseRemainderTo = f.payer.Address
			return []step{
				{f.pay(account.Address, f.payer.Address, 0, "spend 1"), leader},
				{closing, program.follow()},
				{f.pay(f.payer.Address, account.Address, 200_000, "recreate"), native(f.payer)},
				{f.pay(account.Address, f.payer.Address, 0, "spend 2"), last},
			}
		}

		t.Run("reject: the program after the close-out", func(t *testing.T) {
			f := fixture(t)
			f.refuse(f.group(steps(f, program.lead(), program.follow())...), 3, refusedByProgram)
		})
		t.Run("reject: a mask that leaves out the recreated account's position", func(t *testing.T) {
			f := fixture(t)
			f.refuse(f.group(steps(f, program.leadWithMask(1<<1), native(account))...), 0, refusedByProgram)
		})
		t.Run("accept: the account's own key, covered by the leader's mask", func(t *testing.T) {
			f := fixture(t)
			submitGroup(t, testnet, f.group(steps(f, program.lead(), native(account))...))
			f.wantAuthorizer(account.Address, account.Address)
		})
	})
}
