import GroupAuth.Soundness

/-!
# The assumptions hold together

A concrete model satisfies `Common`, `V2Chain` and `V2Signer` at once, with an
accepted group in which a v2 follower runs. So `v2_sound` is not vacuous: its
hypotheses can all be met, follower included.

Messages are symbolic terms, so the hashes are injective by construction. One
account, 10, is rekeyed to key 0's v2 program and sends two transactions; the
signer judged both and signed the leader's message.
-/

namespace GroupAuth.Witness

/-- Symbolic messages: one constructor per hash input. -/
inductive Msg where
  | tx (G : Group) (i : Nat)
  | grp (t : Msg) (M : Nat)
  deriving DecidableEq

/-- An injective code for programs. -/
def code : Prog → Nat
  | .v1 K => 3 * K
  | .v2 K => 3 * K + 1
  | .other n => 3 * n + 2

/-- `code`'s left inverse. -/
def decode (n : Nat) : Prog :=
  if n % 3 = 0 then .v1 (n / 3) else if n % 3 = 1 then .v2 (n / 3) else .other (n / 3)

theorem decode_v1 (n : Nat) : decode (3 * n) = .v1 n := by
  rw [decode, ite_eq_left (show 3 * n % 3 = 0 by omega), show 3 * n / 3 = n by omega]

theorem decode_v2 (n : Nat) : decode (3 * n + 1) = .v2 n := by
  rw [decode, ite_eq_right (show ¬ (3 * n + 1) % 3 = 0 by omega),
    ite_eq_left (show (3 * n + 1) % 3 = 1 by omega), show (3 * n + 1) / 3 = n by omega]

theorem decode_other (n : Nat) : decode (3 * n + 2) = .other n := by
  rw [decode, ite_eq_right (show ¬ (3 * n + 2) % 3 = 0 by omega),
    ite_eq_right (show ¬ (3 * n + 2) % 3 = 1 by omega), show (3 * n + 2) / 3 = n by omega]

theorem decode_code (p : Prog) : decode (code p) = p := by
  cases p with
  | v1 K => exact decode_v1 K
  | v2 K => exact decode_v2 K
  | other n => exact decode_other n

/-- Two transactions from account 10. -/
def G0 : Group := ⟨[⟨10, false, false, 0⟩, ⟨10, false, false, 1⟩]⟩

/-- The message the signer signed for the leader. -/
def leaderMsg : Msg := .grp (.tx G0 0) (chainMask G0 0)

/-- Program addresses are odd, native signers' even; no applications. -/
def E : Env where
  State := Unit
  auth _ _ := 2 * code (.v2 0) + 1
  step s _ _ := s
  isApp _ := False
  nativeOk a := a % 2 = 0
  Msg := Msg
  txid := .tx
  groupMsg := .grp
  progAddr p := 2 * code p + 1
  verify K m _ := decide (K = 0 ∧ m = leaderMsg)

def S : Signer E where
  judged K G j := K = 0 ∧ G = G0 ∧ j < 2
  signed K m := K = 0 ∧ m = leaderMsg

/-- Both positions run key 0's v2 program. -/
def L0 : Nat → Auth := fun _ => .lsig (.v2 0) 0

theorem common : Common E S where
  unforgeable K m sig h := by
    simpa [E, S] using h
  txid_cr G i G' i' _ _ h := by
    obtain ⟨rfl, rfl⟩ := Msg.tx.inj h
    exact ⟨rfl, rfl⟩

theorem v2chain : V2Chain E where
  groupMsg_inj t M t' M' h := Msg.grp.inj h
  progAddr_inj p q h := by
    have h' : 2 * code p + 1 = 2 * code q + 1 := h
    have hc : code p = code q := by omega
    rw [← decode_code p, ← decode_code q, hc]
  native_not_prog p := by
    show ¬ ((2 * code p + 1) % 2 = 0)
    omega
  prog_not_app _ := by simp [E]
  native_not_app _ _ := by simp [E]
  auth_stable _ _ _ _ _ _ := rfl

theorem v2signer : V2Signer E S 0 where
  signs_judged m h := by
    obtain ⟨_, rfl⟩ := h
    refine ⟨G0, 0, chainMask G0 0, by decide, rfl, ⟨rfl, rfl, by decide⟩, ?_⟩
    intro j hj
    have := (testBit_chainMask G0 0 j (by decide)).1 hj
    exact ⟨rfl, rfl, this.2.1⟩

theorem accepted : E.accepts () G0 L0 := by
  refine ⟨?_, ?_⟩
  · intro i j hi hj h
    have hi : i < 2 := hi
    have hj : j < 2 := hj
    rcases i with _ | _ | i <;> rcases j with _ | _ | j <;>
      first | rfl | omega | simp [G0, Group.txn] at h
  · intro i hi
    have hi : i < 2 := hi
    refine ⟨?_, rfl⟩
    rcases i with _ | _ | i
    · refine ⟨fun j hj => absurd hj (Nat.not_lt_zero j), Or.inr ?_⟩
      simp [E, leaderMsg]
    · refine ⟨fun j hj _ => ?_, Or.inl ⟨0, by decide, rfl⟩⟩
      have : j = 0 := by omega
      subst this
      exact ⟨rfl, rfl⟩
    · omega

/-- `v2_sound`'s hypotheses can all hold, with a follower in the group. -/
theorem v2_assumptions_consistent :
    ∃ (E : Env) (S : Signer E) (K : Key), Common E S ∧ V2Chain E ∧ V2Signer E S K ∧
      ∃ s0 G L, E.accepts s0 G L ∧
        ∃ i arg, i < G.size ∧ L i = .lsig (.v2 K) arg ∧ ∃ j, j < i ∧ G.sender j = G.sender i :=
  ⟨E, S, 0, common, v2chain, v2signer, (), G0, L0, accepted,
    1, 0, by decide, rfl, 0, by decide, rfl⟩

/-! ## Negative control: the mask clause is needed

`S'` judged only the leader, yet signed the same message, whose mask names
position 1. It meets `V2Signer` without its mask clause, and with `Common`
and `V2Chain` unchanged the chain accepts position 1, which it never judged.
So `v2_sound` depends on the signer building the mask from what it judged. -/

def S' : Signer E where
  judged K G j := K = 0 ∧ G = G0 ∧ j = 0
  signed K m := K = 0 ∧ m = leaderMsg

theorem common' : Common E S' where
  unforgeable K m sig h := by
    simpa [E, S'] using h
  txid_cr := common.txid_cr

theorem mask_clause_needed :
    Common E S' ∧ V2Chain E ∧
      (∀ m, S'.signed 0 m → ∃ G l M, l < G.size ∧ m = E.groupMsg (E.txid G l) M ∧
        S'.judged 0 G l) ∧
      E.accepts () G0 L0 ∧ L0 1 = .lsig (.v2 0) 0 ∧ ¬ S'.judged 0 G0 1 := by
  refine ⟨common', v2chain, ?_, accepted, rfl, ?_⟩
  · intro m ⟨_, hm⟩
    exact ⟨G0, 0, chainMask G0 0, by decide, hm, rfl, rfl, rfl⟩
  · intro ⟨_, _, h⟩
    exact absurd h (by decide)

end GroupAuth.Witness
