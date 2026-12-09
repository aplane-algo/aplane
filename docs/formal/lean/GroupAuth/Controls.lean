import GroupAuth.Witness

/-!
# v2's assumptions are needed

Each control drops one of the assumptions `v2_sound` uses, keeps every other in
full, and shows a v2 position the chain accepts and the signer never judged:

* `mask_clause_needed`: the mask clause of `V2Signer`;
* `auth_stable_needed`: `V2Chain.auth_stable`;
* `grouped_needed`: `accepts.grouped`, a group ID on every group of more than
  one transaction;
* `distinct_needed`: `accepts.distinct`;
* `size_guard_needed`: the leader's size check, `G.size ≤ maxGroupV2`.

Each reuses `GroupAuth.Witness`'s model, with its own ledger, group or signer.
-/

namespace GroupAuth.Controls

open Witness

/-! ## The mask clause -/

/-- The witness's signer, judging only the leaders. -/
def Sleaders : Signer E where
  judged K G j := K = 0 ∧ G = G0 ∧ (j = 0 ∨ j = 2 ∨ j = 4)
  signed := signed0

/-- A signer that judges each leader but not the positions in its mask leaves
followers unjudged. -/
theorem mask_clause_needed :
    Common E Sleaders 0 ∧ V2Chain E ∧
      (∀ m, Sleaders.signed 0 m →
        (∃ G l M, (1 < G.size → G.grouped = true) ∧ l < G.size ∧
          m = E.groupMsg (E.txid G l) M ∧ Sleaders.judged 0 G l) ∨
        ∀ t M, m ≠ E.groupMsg t M) ∧
      E.accepts s0 G0 L0 ∧ 1 < G0.size ∧ L0 1 = .lsig (.v2 0 0) 0 ∧
      ¬ Sleaders.judged 0 G0 1 := by
  refine ⟨⟨common.unforgeable, common.txid_cr⟩, v2chain signed0, ?_, accepted, by decide, rfl,
    fun ⟨_, _, h⟩ => by omega⟩
  intro m ⟨_, hm⟩
  refine Or.inl ?_
  rcases hm with rfl | rfl | rfl
  · exact ⟨G0, 0, 34, fun _ => rfl, by decide, rfl, rfl, rfl, Or.inl rfl⟩
  · exact ⟨G0, 2, 64, fun _ => rfl, by decide, rfl, rfl, rfl, Or.inr (Or.inl rfl)⟩
  · exact ⟨G0, 4, 0, fun _ => rfl, by decide, rfl, rfl, rfl, Or.inr (Or.inr rfl)⟩

/-! ## A stable authorizer -/

/-- A ledger that moves account 40 onto key 0's plain v2 program with no rekey. -/
def driftStep (s : Addr → Addr) (_ : Group) (_ : Nat) : Addr → Addr := fun a =>
  if a = 40 then progAddr (.v2 0 0) else s a

/-- The model on that ledger, in which `K` verifies nothing. -/
abbrev Edrift : Env := env driftStep fun _ _ => False

/-- A signer that judged and signed nothing. -/
def Snone : Signer Edrift where
  judged _ _ _ := False
  signed _ _ := False

/-- Account 40 signs natively, then follows under the program. -/
def G1 : Group := ⟨[⟨40, false, false, 0⟩, ⟨40, false, false, 1⟩], true⟩

theorem G1_distinct : ∀ i, i < 2 → ∀ j, j < 2 → G1.txn i = G1.txn j → i = j := by
  decide

/-- Every account authorizes itself. -/
def s1 (a : Addr) : Addr := a

def L1 : Nat → Auth
  | 0 => .native 40
  | _ => .lsig (.v2 0 0) 0

/-- If an account's authorizer can move with no rekey, a native transaction
can stand in for the leader. -/
theorem auth_stable_needed :
    Common Edrift Snone 0 ∧ V2Signer Edrift Snone 0 ∧
      (∀ t M t' M', Edrift.groupMsg t M = Edrift.groupMsg t' M' → t = t' ∧ M = M') ∧
      (∀ p q, Edrift.progAddr p = Edrift.progAddr q → p = q) ∧
      (∀ p, ¬ Edrift.nativeOk (Edrift.progAddr p)) ∧
      (∀ p, ¬ Edrift.isApp (Edrift.progAddr p)) ∧
      (∀ a, Edrift.nativeOk a → ¬ Edrift.isApp a) ∧
      Edrift.accepts s1 G1 L1 ∧ 1 < G1.size ∧ L1 1 = .lsig (.v2 0 0) 0 ∧
      ¬ Snone.judged 0 G1 1 := by
  have hch := v2chain fun _ _ => False
  refine ⟨⟨fun _ _ h => (of_decide_eq_true (p := False) h).elim, env_txid_cr _ _⟩,
    ⟨fun _ h => Or.inr fun _ _ => h.elim⟩, hch.groupMsg_inj, hch.progAddr_inj,
    hch.native_not_prog, hch.prog_not_app, hch.native_not_app, ?_, by decide, rfl, id⟩
  refine ⟨fun _ => rfl, fun i j hi hj h => G1_distinct i hi j hj h, ?_⟩
  intro i hi
  have hi : i < 2 := hi
  rcases i with _ | _ | i
  · exact ⟨(rfl : 40 % 4 = 0), rfl⟩
  · exact ⟨⟨follows Edrift G1 1 0 (by decide) rfl (by decide) 0 0, Or.inl rfl⟩, rfl⟩
  · omega

/-! ## A group ID on every larger group -/

/-- Account 12's transaction. -/
def tLone : Txn := ⟨12, false, false, 0⟩

/-- The transaction sent alone, ungrouped. -/
def Glone : Group := ⟨[tLone], false⟩

/-- The same transaction with a native one after it, ungrouped. -/
def Gbad : Group := ⟨[tLone, ⟨28, false, false, 1⟩], false⟩

/-- Key 0 signed the lone transaction's leader message, mask 0. -/
def signedLone (K : Key) (m : Msg) : Prop :=
  K = 0 ∧ m = .grp (.tx Glone tLone) 0

instance (K : Key) (m : Msg) : Decidable (signedLone K m) :=
  inferInstanceAs (Decidable (K = 0 ∧ _))

abbrev Elone : Env := env step signedLone

/-- The signer judged the lone transaction. -/
def Slone : Signer Elone where
  judged K G j := K = 0 ∧ G = Glone ∧ j = 0
  signed := signedLone

def Lbad : Nat → Auth
  | 0 => .lsig (.v2 0 0) 0
  | _ => .native 28

theorem Gbad_distinct : ∀ i, i < 2 → ∀ j, j < 2 → Gbad.txn i = Gbad.txn j → i = j := by
  decide

/-- Without a group ID, a TxID covers its transaction alone: a message signed
for the transaction sent alone is accepted inside a larger group the signer
never judged. -/
theorem grouped_needed :
    Common Elone Slone 0 ∧ V2Chain Elone ∧ V2Signer Elone Slone 0 ∧
      (∀ i j, i < Gbad.size → j < Gbad.size → Gbad.txn i = Gbad.txn j → i = j) ∧
      (∀ i, i < Gbad.size → Elone.authAccepts Gbad i (Lbad i) ∧
        Elone.authorizer (Lbad i) = Elone.auth (Elone.stateAt s0 Gbad i) (Gbad.sender i)) ∧
      1 < Gbad.size ∧ Gbad.grouped = false ∧ Lbad 0 = .lsig (.v2 0 0) 0 ∧
      ¬ Slone.judged 0 Gbad 0 := by
  refine ⟨⟨fun m _ h => of_decide_eq_true (p := signedLone 0 m) h, env_txid_cr _ _⟩,
    v2chain signedLone, ?_, fun i j hi hj h => Gbad_distinct i hi j hj h, ?_, by decide, rfl, rfl,
    fun ⟨_, h, _⟩ => absurd h (by decide)⟩
  · constructor
    intro m ⟨_, hm⟩
    refine Or.inl ⟨Glone, 0, 0, fun h => absurd h (by decide), by decide, hm, ⟨rfl, rfl, rfl⟩, ?_⟩
    intro j hj
    rw [show (0 : UInt64).toNat = 0 from rfl, Nat.zero_testBit] at hj
    cases hj
  · intro i hi
    have hi : i < 2 := hi
    rcases i with _ | _ | i
    · exact ⟨⟨leads Elone Gbad 0 (by decide) (by decide) 0 (by decide) 0 0
        (env_verify _ _ _ _ _ ⟨rfl, rfl⟩), Or.inl rfl⟩, by decide⟩
    · exact ⟨(rfl : 28 % 4 = 0), by decide⟩
    · omega

/-! ## Distinct transactions -/

/-- Account 12 sends the same transaction twice. -/
def Gdup : Group := ⟨[⟨12, false, false, 0⟩, ⟨12, false, false, 0⟩], true⟩

/-- Key 0 signed the leader's message, whose mask holds position 1. -/
def signedDup (K : Key) (m : Msg) : Prop :=
  K = 0 ∧ m = .grp (.tx Gdup (Gdup.txn 0)) 2

instance (K : Key) (m : Msg) : Decidable (signedDup K m) :=
  inferInstanceAs (Decidable (K = 0 ∧ _))

abbrev Edup : Env := env step signedDup

/-- The signer judged position 1 and signed its message, which is also
position 0's. -/
def Sdup : Signer Edup where
  judged K G j := K = 0 ∧ G = Gdup ∧ j = 1
  signed := signedDup

/-- Without distinct transactions, one TxID names two positions: a message
signed for one position's judgment is accepted at another. -/
theorem distinct_needed :
    Common Edup Sdup 0 ∧ V2Chain Edup ∧ V2Signer Edup Sdup 0 ∧
      (1 < Gdup.size → Gdup.grouped = true) ∧
      (∀ i, i < Gdup.size → Edup.authAccepts Gdup i (.lsig (.v2 0 0) 0) ∧
        Edup.authorizer (.lsig (.v2 0 0) 0) = Edup.auth (Edup.stateAt s0 Gdup i) (Gdup.sender i)) ∧
      Gdup.txn 0 = Gdup.txn 1 ∧ ¬ Sdup.judged 0 Gdup 0 := by
  refine ⟨⟨fun m _ h => of_decide_eq_true (p := signedDup 0 m) h, env_txid_cr _ _⟩,
    v2chain signedDup, ?_, fun _ => rfl, ?_, rfl, fun ⟨_, _, h⟩ => by omega⟩
  · constructor
    intro m ⟨_, hm⟩
    refine Or.inl ⟨Gdup, 1, 2, fun _ => rfl, by decide, hm, ⟨rfl, rfl, rfl⟩, ?_⟩
    intro j hj
    have := testBit_below 2 2 (by decide) (fun j => j = 1) (by decide) j hj
    exact ⟨rfl, rfl, this⟩
  · intro i hi
    have hi : i < 2 := hi
    rcases i with _ | _ | i
    · exact ⟨⟨leads Edup Gdup 0 (by decide) (by decide) 2 (by decide) 0 0
        (env_verify _ _ _ _ _ ⟨rfl, rfl⟩), Or.inl rfl⟩, by decide⟩
    · exact ⟨⟨follows Edup Gdup 1 0 (by decide) rfl (by decide) 0 0, Or.inl rfl⟩, by decide⟩
    · omega

/-! ## The size check -/

/-- `v2Accepts` with the leader's size bound a parameter. -/
def v2AcceptsUpTo (X : Env) (B : Nat) (K : Key) (G : Group) (i : Nat) (arg : Nat) : Prop :=
  (∀ j, j < i → G.sender j = G.sender i →
      (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
  ((∃ j, j < i ∧ G.sender j = G.sender i) ∨
    (G.size ≤ B ∧
      ∃ m, chainMaskU64 G i = some m ∧ X.verify K (X.groupMsg (X.txid G i) m) arg = true))

/-- At `maxGroupV2` it is the program's check. -/
theorem v2AcceptsUpTo_max (X : Env) (K : Key) (G : Group) (i arg : Nat) :
    v2AcceptsUpTo X maxGroupV2 K G i arg ↔ X.v2Accepts K G i arg := Iff.rfl

/-- 65 transactions, all from account 12. -/
def G65 : Group := ⟨(List.range 65).map fun k => ⟨12, false, false, k⟩, true⟩

/-- Bits 1 to 63: the follower at 64 shifts out of the uint64. -/
def M65 : UInt64 := 0xFFFFFFFFFFFFFFFE

theorem mask65 : chainMaskU64 G65 0 = some M65 := by decide +kernel

/-- Key 0 signed the leader's message over that mask. -/
def signed65 (K : Key) (m : Msg) : Prop := K = 0 ∧ m = .grp (.tx G65 (G65.txn 0)) M65

instance (K : Key) (m : Msg) : Decidable (signed65 K m) :=
  inferInstanceAs (Decidable (K = 0 ∧ _))

/-- A ledger in which nothing moves. -/
abbrev E65 : Env := env (fun s _ _ => s) signed65

/-- The signer judged the leader and the 63 positions in its mask. -/
def S65 : Signer E65 where
  judged K G j := K = 0 ∧ G = G65 ∧ j < 64
  signed := signed65

/-- Account 12 is on key 0's plain v2 program. -/
def s65 (a : Addr) : Addr := if a = 12 then progAddr (.v2 0 0) else a

theorem state65 : ∀ i, E65.stateAt s65 G65 i = s65 := by
  intro i
  induction i with
  | zero => rfl
  | succ i ih => exact ih

theorem senders65 : ∀ i, i < 65 → G65.sender i = 12 ∧ (G65.txn i).rekeys = false ∧
    (G65.txn i).closes = false := by
  decide +kernel

theorem distinct65 : ∀ i, i < 65 → ∀ j, j < 65 → G65.txn i = G65.txn j → i = j := by
  decide +kernel

/-- A leader that accepted a group of 65 would sign a mask that leaves out its
follower at 64, which the chain then accepts unjudged. -/
theorem size_guard_needed :
    Common E65 S65 0 ∧ V2Chain E65 ∧ V2Signer E65 S65 0 ∧
      (1 < G65.size → G65.grouped = true) ∧
      (∀ i j, i < G65.size → j < G65.size → G65.txn i = G65.txn j → i = j) ∧
      (∀ i, i < G65.size → (v2AcceptsUpTo E65 65 0 G65 i 0 ∧ E65.hostOk 0 G65 i 0) ∧
        E65.progAddr (.v2 0 0) = E65.auth (E65.stateAt s65 G65 i) (G65.sender i)) ∧
      64 < G65.size ∧ ¬ S65.judged 0 G65 64 := by
  have hch := v2chain signed65
  refine ⟨⟨fun m _ h => of_decide_eq_true (p := signed65 0 m) h, env_txid_cr _ _⟩,
    ⟨hch.groupMsg_inj, hch.progAddr_inj, hch.native_not_prog, hch.prog_not_app,
      hch.native_not_app, fun _ _ _ _ _ _ => rfl⟩, ?_, fun _ => rfl,
    fun i j hi hj h => distinct65 i hi j hj h, ?_, by decide, fun ⟨_, _, h⟩ => by omega⟩
  · constructor
    intro m ⟨_, hm⟩
    refine Or.inl ⟨G65, 0, M65, fun _ => rfl, by decide, hm, ⟨rfl, rfl, by decide⟩, ?_⟩
    intro j hj
    have := testBit_below M65.toNat 64 (by decide) (fun j => j < 64) (fun _ h _ => h) j hj
    exact ⟨rfl, rfl, this⟩
  · intro i hi
    have hi : i < 65 := hi
    have hs := senders65 i hi
    refine ⟨⟨⟨fun j hj _ => (senders65 j (by omega)).2, ?_⟩, Or.inl rfl⟩, ?_⟩
    · rcases i with _ | i
      · exact Or.inr ⟨by decide, M65, mask65, env_verify _ _ _ _ _ ⟨rfl, rfl⟩⟩
      · exact Or.inl ⟨0, by omega, by rw [hs.1]; rfl⟩
    · rw [state65, hs.1]
      rfl

end GroupAuth.Controls
