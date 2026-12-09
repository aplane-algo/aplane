import GroupAuth.Chain

/-!
# Soundness of v1 and v2

Both theorems prove the same property: a transaction the chain accepts under
key `K`'s program is one the signer judged under `K`, in that group.

* `v1_sound` uses `Common` and `V1Signer`.
* `v2_sound` uses `Common`, `V2Chain` and `V2Signer`.

`Common` is what both need. `V2Chain` is what v2 needs from Algorand and the
hash functions beyond it, and `V2Signer` is v2's counterpart of `V1Signer`.
The TEAL signature verifier is the same function, `Env.verify`, in both, so
its soundness is part of `Common.unforgeable` and cancels out of the
comparison. `GroupAuth.Witness` shows the assumptions hold together.
-/

namespace GroupAuth

/-- What both versions assume. -/
structure Common (E : Env) (S : Signer E) : Prop where
  /-- Unforgeability, with the TEAL verifier sound: a signature that verifies
  under `K` is over a message the signer signed with `K`. -/
  unforgeable : ∀ K m sig, E.verify K m sig = true → S.signed K m
  /-- Collision resistance of TxIDs: one TxID is one transaction in one group. -/
  txid_cr : ∀ G i G' i', i < G.size → i' < G'.size →
    E.txid G i = E.txid G' i' → G = G' ∧ G.txn i = G'.txn i'

/-- v1's signer: it signs a key's TxIDs only for positions it judged. -/
structure V1Signer (E : Env) (S : Signer E) (K : Key) : Prop where
  signs_judged : ∀ m, S.signed K m →
    ∃ G i, i < G.size ∧ m = E.txid G i ∧ S.judged K G i

/-- What v2 needs from Algorand and the hash functions beyond `Common`. -/
structure V2Chain (E : Env) : Prop where
  /-- Collision resistance of the group-auth message. -/
  groupMsg_inj : ∀ t M t' M', E.groupMsg t M = E.groupMsg t' M' → t = t' ∧ M = M'
  /-- Collision resistance of program addresses. -/
  progAddr_inj : ∀ p q, E.progAddr p = E.progAddr q → p = q
  /-- No native signature or multisig can be made for a program's address. -/
  native_not_prog : ∀ p, ¬ E.nativeOk (E.progAddr p)
  /-- A program's address is not an application's account. -/
  prog_not_app : ∀ p, ¬ E.isApp (E.progAddr p)
  /-- No native signature or multisig can be made for an application's account. -/
  native_not_app : ∀ a, E.nativeOk a → ¬ E.isApp a
  /-- An account's authorizer changes only through a transaction from it with
  `RekeyTo` or `CloseRemainderTo` set, or while an application holds it
  (`ledger/apply/payment.go`, `ledger/eval/eval.go`). -/
  auth_stable : ∀ s G j a, ¬ E.isApp (E.auth s a) →
    ¬ (G.sender j = a ∧ ((G.txn j).rekeys = true ∨ (G.txn j).closes = true)) →
    E.auth (E.step s G j) a = E.auth s a

/-- v2's signer (`approvedFollowerMask`): with a v2 key it signs only group-auth
messages, over a leader it judged and a mask of positions it judged. -/
structure V2Signer (E : Env) (S : Signer E) (K : Key) : Prop where
  signs_judged : ∀ m, S.signed K m →
    ∃ G l M, l < G.size ∧ m = E.groupMsg (E.txid G l) M ∧ S.judged K G l ∧
      ∀ j, M.testBit j = true → S.judged K G j

/-- v1: an accepted transaction under `K`'s v1 program was judged under `K`. -/
theorem v1_sound (E : Env) (S : Signer E) (K : Key)
    (hc : Common E S) (hs : V1Signer E S K)
    (s0 : E.State) (G : Group) (L : Nat → Auth) (hacc : E.accepts s0 G L)
    (i : Nat) (hi : i < G.size) (arg : Nat) (hL : L i = .lsig (.v1 K) arg) :
    S.judged K G i := by
  have hv : E.v1Accepts K G i arg := by
    have := (hacc.2 i hi).1
    rw [hL] at this
    exact this
  obtain ⟨G', i', hi', hm, hj⟩ := hs.signs_judged _ (hc.unforgeable _ _ _ hv)
  obtain ⟨rfl, htxn⟩ := hc.txid_cr G i G' i' hi hi' hm
  rw [hacc.1 i i' hi hi' htxn]
  exact hj

/-- An accepted authorization's authorizer is not an application's account. -/
theorem authorizer_not_app (E : Env) (hch : V2Chain E) (G : Group) (i : Nat) (x : Auth)
    (h : E.authAccepts G i x) : ¬ E.isApp (E.authorizer x) := by
  cases x with
  | lsig p arg => exact hch.prog_not_app p
  | native a => exact hch.native_not_app a h

/-- An accepted authorization whose authorizer is program `p`'s address is `p`. -/
theorem authorizer_prog (E : Env) (hch : V2Chain E) (G : Group) (i : Nat) (x : Auth)
    (p : Prog) (h : E.authAccepts G i x) (hp : E.authorizer x = E.progAddr p) :
    ∃ arg, x = .lsig p arg := by
  cases x with
  | lsig q arg =>
    exact ⟨arg, by rw [hch.progAddr_inj q p hp]⟩
  | native a =>
    have ha : a = E.progAddr p := hp
    exact absurd (ha ▸ h) (hch.native_not_prog p)

/-- The sender's authorizer is the same from position `l` to position `i` when
no transaction of its before `i` rekeys or closes it. -/
theorem auth_const (E : Env) (hch : V2Chain E) (s0 : E.State) (G : Group) (a : Addr)
    (l i : Nat) (hnotapp : ¬ E.isApp (E.auth (E.stateAt s0 G l) a))
    (hscan : ∀ j, j < i → G.sender j = a →
      (G.txn j).rekeys = false ∧ (G.txn j).closes = false) :
    ∀ d, l + d ≤ i → E.auth (E.stateAt s0 G (l + d)) a = E.auth (E.stateAt s0 G l) a := by
  intro d
  induction d with
  | zero => intro _; rfl
  | succ d ih =>
    intro hle
    have hprev := ih (by omega)
    rw [show l + (d + 1) = (l + d) + 1 by omega, Env.stateAt, ← hprev]
    apply hch.auth_stable
    · rw [hprev]; exact hnotapp
    · intro ⟨hs, hr⟩
      have ⟨h1, h2⟩ := hscan (l + d) (by omega) hs
      rw [h1, h2] at hr
      simp at hr

/-- v2: an accepted transaction under `K`'s v2 program was judged under `K`. -/
theorem v2_sound (E : Env) (S : Signer E) (K : Key)
    (hc : Common E S) (hch : V2Chain E) (hs : V2Signer E S K)
    (s0 : E.State) (G : Group) (L : Nat → Auth) (hacc : E.accepts s0 G L)
    (i : Nat) (hi : i < G.size) (arg : Nat) (hL : L i = .lsig (.v2 K) arg) :
    S.judged K G i := by
  -- Position i's program accepted it, and its authorizer is the sender's.
  have hvi : E.v2Accepts K G i arg := by
    have := (hacc.2 i hi).1
    rw [hL] at this
    exact this
  have hauthi : E.progAddr (.v2 K) = E.auth (E.stateAt s0 G i) (G.sender i) := by
    have := (hacc.2 i hi).2
    rw [hL] at this
    exact this
  -- The sender's first transaction in the group, l.
  obtain ⟨l, hli, hsl, hfirst⟩ :=
    exists_first (fun j => G.sender j = G.sender i) i ⟨i, Nat.le_refl i, rfl⟩
  have hl : l < G.size := by omega
  -- Its authorizer is the sender's at l, which is the sender's at i.
  have hauthl := (hacc.2 l hl).2
  rw [hsl] at hauthl
  have hconst := auth_const E hch s0 G (G.sender i) l i
    (by rw [← hauthl]; exact authorizer_not_app E hch G l _ (hacc.2 l hl).1)
    hvi.1 (i - l) (by omega)
  rw [show l + (i - l) = i by omega] at hconst
  -- So position l runs K's v2 program.
  obtain ⟨argl, hLl⟩ := authorizer_prog E hch G l (L l) (.v2 K) (hacc.2 l hl).1
    (by rw [hauthl, ← hconst, ← hauthi])
  have hvl : E.v2Accepts K G l argl := by
    have := (hacc.2 l hl).1
    rw [hLl] at this
    exact this
  -- With no earlier transaction from the sender, it took the leader path.
  have hverify : E.verify K (E.groupMsg (E.txid G l) (chainMask G l)) argl = true := by
    rcases hvl.2 with ⟨j, hj, hsj⟩ | hv
    · exact absurd (hsj.trans hsl) (hfirst j hj)
    · exact hv
  -- The signer signed that message, so it judged l and every position in the mask.
  obtain ⟨G', l', M, hl', hm, hjl, hjM⟩ := hs.signs_judged _ (hc.unforgeable _ _ _ hverify)
  obtain ⟨htx, hM⟩ := hch.groupMsg_inj _ _ _ _ hm
  obtain ⟨rfl, htxn⟩ := hc.txid_cr G l G' l' hl hl' htx
  rw [← hacc.1 l l' hl hl' htxn] at hjl
  -- Position i is l, or a later position from the sender, so in the mask.
  rcases Nat.eq_or_lt_of_le hli with heq | hlt
  · rw [← heq]; exact hjl
  · apply hjM
    rw [← hM]
    exact (testBit_chainMask G l i hl).2 ⟨hlt, hi, hsl.symm⟩

end GroupAuth
