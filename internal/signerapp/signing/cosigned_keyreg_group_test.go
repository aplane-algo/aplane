// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
)

// keyregTxn is a key registration from the account: online with placeholder
// participation keys, or offline.
func (a *cosignedAccount) keyregTxn(note int, online bool) types.Transaction {
	txn := types.Transaction{Type: types.KeyRegistrationTx, Header: a.header(note)}
	if online {
		txn.VotePK = types.VotePK{1}
		txn.SelectionPK = types.VRFPK{2}
		txn.StateProofPK = types.MerkleVerifier{3}
		txn.VoteFirst, txn.VoteLast, txn.VoteKeyDilution = 1, 1000, 10
	}
	return txn
}

// A cosigned bounded3 account's key registration takes the spend path, in a
// group as leader or follower. Where spends need the cosigner, only the leader
// carries its signature, over the leader's ID and a mask that covers every
// follower, and the program refuses the leader without it, a follower with no
// earlier transaction from its sender, and a follower after an earlier rekey or
// close. A key registration that rekeys, closes, gives up participation or is
// another type is refused whatever it carries, and each fee ceiling holds at the
// signer and in the program. Under cosigner_scope=rekey_only no transaction
// carries the cosigner's signature, and a cosigned rekey after a key
// registration is refused.
func TestCosignedKeyregGroupsNeedTheCosigner(t *testing.T) {
	first := types.Address{0x31}
	for _, base := range cosignedBases {
		for name, request := range map[string]map[string]string{
			"any": {boundary.ParameterSpendEffects: "pay,keyreg", boundary.ParameterRecipientScope: boundary.RecipientScopeAny, boundary.ParameterRekeyAuthority: boundary.RekeyRefused},
			"merkle": {boundary.ParameterSpendEffects: "pay,keyreg", boundary.ParameterRecipients: first.String() + "," + (types.Address{0x32}).String(),
				boundary.ParameterListEncoding: boundary.EncodingMerkle, boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey},
			"both ceilings": {boundary.ParameterSpendEffects: "pay,keyreg", boundary.ParameterRecipientScope: boundary.RecipientScopeAny, boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
				boundary.ParameterMaxFee: "100000", boundary.ParameterKeyregMaxFee: "200000"},
		} {
			t.Run(base.name+" all "+name, func(t *testing.T) {
				a := newCosignedAccount(t, base, request)
				if a.host.Contract != hostmeta.Bounded3Contract || !a.host.Cosigner.RequiresPath(hostmeta.PathSpend) {
					t.Fatalf("host %+v", a.host)
				}
				slot := a.cosignerSlot()
				for order, txns := range map[string][]types.Transaction{
					"keyreg leads":   {a.keyregTxn(0, true), a.pay(1, first), a.keyregTxn(2, false)},
					"keyreg follows": {a.pay(0, first), a.keyregTxn(1, true), a.pay(2, first)},
					"keyreg alone":   {a.keyregTxn(0, true)},
				} {
					g := a.mustSign(txns...)
					for i, stxn := range g.signed {
						args := stxn.Lsig.Args
						carries := slot < len(args) && len(args[slot]) > 0
						if carries != (i == 0) {
							t.Errorf("%s: transaction %d carries a cosigner signature: %v", order, i+1, carries)
						}
						if !a.accepts(g, i, args, nil) {
							t.Errorf("%s: the program refuses transaction %d", order, i+1)
						}
					}
					leader := g.signed[0].Lsig.Args
					if a.accepts(g, 0, withSlot(leader, slot, []byte{}), nil) {
						t.Errorf("%s: leader accepted without the cosigner's signature", order)
					}
					if a.accepts(g, 0, withSlot(leader, slot, message64(t, a, [32]byte{0xee}, 0)), nil) {
						t.Errorf("%s: leader accepted with a signature over another message", order)
					}
					if len(txns) > 1 {
						// The leader's mask must cover every follower.
						if a.accepts(g, 0, withSlot(leader, slot, message64(t, a, g.group.Entries[0].TxID, 0b010)), nil) {
							t.Errorf("%s: leader accepted with a mask that leaves out a follower", order)
						}
						// A follower with no earlier transaction from its sender is a
						// leader, and carries no cosigner signature.
						for i := 1; i < len(txns); i++ {
							if a.accepts(g, i, g.signed[i].Lsig.Args, func(f []avmsim.Txn) {
								for j := 0; j < i; j++ {
									f[j]["Sender"] = avmsim.B(bytes.Repeat([]byte{0x66}, 32))
								}
							}) {
								t.Errorf("%s: transaction %d accepted with no earlier one from its sender and no cosigner signature", order, i+1)
							}
						}
						// A follower after an earlier rekey or close.
						last := len(txns) - 1
						if a.accepts(g, last, g.signed[last].Lsig.Args, func(f []avmsim.Txn) { f[0]["RekeyTo"] = avmsim.B(first[:]) }) {
							t.Errorf("%s: follower accepted after an earlier rekey", order)
						}
						if a.accepts(g, last, g.signed[last].Lsig.Args, func(f []avmsim.Txn) { f[0]["CloseRemainderTo"] = avmsim.B(first[:]) }) {
							t.Errorf("%s: follower accepted after an earlier close", order)
						}
					}
					// The program refuses a key registration that rekeys, closes, gives
					// up participation or is another type, whatever it carries.
					for i, txn := range txns {
						if txn.Type != types.KeyRegistrationTx {
							continue
						}
						for what, change := range map[string]func(f []avmsim.Txn){
							"RekeyTo":          func(f []avmsim.Txn) { f[i]["RekeyTo"] = avmsim.B(first[:]) },
							"CloseRemainderTo": func(f []avmsim.Txn) { f[i]["CloseRemainderTo"] = avmsim.B(first[:]) },
							"Nonparticipation": func(f []avmsim.Txn) { f[i]["Nonparticipation"] = avmsim.U(1) },
							"TypeEnum 3":       func(f []avmsim.Txn) { f[i]["TypeEnum"] = avmsim.U(3) },
							"TypeEnum 6":       func(f []avmsim.Txn) { f[i]["TypeEnum"] = avmsim.U(6) },
							"TypeEnum 8":       func(f []avmsim.Txn) { f[i]["TypeEnum"] = avmsim.U(8) },
							"TypeEnum 0":       func(f []avmsim.Txn) { f[i]["TypeEnum"] = avmsim.U(0) },
						} {
							if a.accepts(g, i, g.signed[i].Lsig.Args, change) {
								t.Errorf("%s: keyreg %d accepted with %s", order, i+1, what)
							}
						}
					}
				}
				// The signer refuses a nonparticipating key registration and a hybrid.
				np := a.keyregTxn(0, false)
				np.Nonparticipation = true
				if _, err := a.sign(np); err == nil {
					t.Error("signer signed a nonparticipating keyreg")
				} else {
					t.Logf("nonparticipating: %s", err.Message)
				}
				hy := a.keyregTxn(0, false)
				hy.RekeyTo = first
				if _, err := a.sign(hy); err == nil {
					t.Error("signer signed a keyreg with RekeyTo")
				} else {
					t.Logf("hybrid: %s", err.Message)
				}
				if name == "both ceilings" {
					over := a.keyregTxn(0, false)
					over.Fee = 200001
					if _, err := a.sign(over); err == nil {
						t.Error("signer signed a keyreg over keyreg_max_fee")
					} else {
						t.Logf("over: %s", err.Message)
					}
					at := a.keyregTxn(0, false)
					at.Fee = 150000
					g, err := a.sign(at)
					if err != nil {
						t.Fatalf("keyreg at ceiling: %v", err.Message)
					}
					if !a.accepts(g, 0, g.signed[0].Lsig.Args, nil) {
						t.Error("program refuses a keyreg at its ceiling")
					}
					if a.accepts(g, 0, g.signed[0].Lsig.Args, func(f []avmsim.Txn) { f[0]["Fee"] = avmsim.U(200001) }) {
						t.Error("program accepts a keyreg over its ceiling")
					}
					payOver := a.pay(0, first)
					payOver.Fee = 100001
					if _, err := a.sign(payOver); err == nil {
						t.Error("signer signed a pay over max_fee")
					}
				}
			})
		}
		t.Run(base.name+" rekey_only", func(t *testing.T) {
			a := newCosignedAccount(t, base, map[string]string{
				boundary.ParameterSpendEffects: "pay,keyreg", boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
				boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey, boundary.ParameterCosignerScope: boundary.CosignerScopeRekeyOnly,
			})
			if a.host.Contract != hostmeta.Bounded3Contract || a.host.Cosigner.RequiresPath(hostmeta.PathSpend) {
				t.Fatalf("host %+v", a.host)
			}
			slot := a.cosignerSlot()
			g := a.mustSign(a.keyregTxn(0, true), a.pay(1, first), a.keyregTxn(2, false))
			for i, stxn := range g.signed {
				args := stxn.Lsig.Args
				if slot < len(args) && len(args[slot]) > 0 {
					t.Errorf("transaction %d carries a cosigner signature", i+1)
				}
				if !a.accepts(g, i, args, nil) {
					t.Errorf("the program refuses transaction %d", i+1)
				}
			}
			// The planner refuses a cosigned rekey after a key registration.
			if _, err := a.sign(a.keyregTxn(0, false), a.rekey(1, types.Address{0x41})); err == nil {
				t.Error("signed a cosigned rekey after a keyreg under rekey_only")
			} else {
				t.Logf("rekey after keyreg: %s", err.Message)
			}
		})
	}
}
