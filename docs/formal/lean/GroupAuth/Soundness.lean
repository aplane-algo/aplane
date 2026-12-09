import GroupAuth.Chain

/-!
# Soundness of v1 and v2

Both theorems prove the same property: a transaction the chain accepts under
key `K`'s program, plain or composed, is one the signer judged under `K`, in
that group.

* `v1_sound` uses `Common` and `V1Signer`.
* `v2_sound` uses `Common`, `V2Chain` and `V2Signer`.

`Common` is what both need. `V2Chain` is what v2 needs from Algorand and the
hash functions beyond it, and `V2Signer` is v2's counterpart of `V1Signer`.
The TEAL signature verifier is the same function, `Env.verify`, in both, so
its soundness is part of `Common.unforgeable` and cancels out of the
comparison. A composed host's rules only add conditions, so neither proof
needs them. `GroupAuth.Witness` shows the assumptions hold together, and
`GroupAuth.Controls` that `v2_sound` fails without the mask clause,
`auth_stable`, the group-ID rule, distinct transactions or the leader's size
check.
-/

namespace GroupAuth

/-- What both versions assume, for key `K`. -/
structure Common (E : Env) (S : Signer E) (K : Key) : Prop where
  /-- Unforgeability of `K`, with the TEAL verifier sound: a signature that
  verifies under `K` is over a message the signer signed with `K`. -/
  unforgeable : ∀ m sig, E.verify K m sig = true → S.signed K m
  /-- Collision resistance of TxIDs: in groups of more than one transaction
  that carry their group ID, one TxID is one transaction in one group. A TxID
  covers the transaction's `Group` field, the hash of the group's
  transactions. An ungrouped transaction's TxID covers it alone, so it names
  its group only when that group is the one transaction; the chain refuses an
  ungrouped group of more than one (`checkTxnGroupID`). -/
  txid_cr : ∀ G i G' i', (1 < G.size → G.grouped = true) → (1 < G'.size → G'.grouped = true) →
    i < G.size → i' < G'.size → E.txid G i = E.txid G' i' → G = G' ∧ G.txn i = G'.txn i'

/-- v1's signer: with `K` it signs a TxID only for a position it judged, in a
group that carries its group ID if it holds more than one transaction. On
`/sign` the planner groups every such group (`finalizeGroup`) or checks the
ID it claims (`verifyClaimedGroupID`, `internal/signerapp/signing/planner.go`);
a cosigned account's components check the group they are given
(`ValidateGroupConsistency`, `internal/cosigner/canonical`). Any other
message it signs with `K` is no TxID: on a cosigned account, the assembly
receipt, a hash whose preimage starts with a length prefix (byte `0x00`),
where a TxID's starts with `"TX"`. -/
structure V1Signer (E : Env) (S : Signer E) (K : Key) : Prop where
  signs_judged : ∀ m, S.signed K m →
    (∃ G i, (1 < G.size → G.grouped = true) ∧ i < G.size ∧ m = E.txid G i ∧ S.judged K G i) ∨
      ∀ G i, m ≠ E.txid G i

/-- What v2 needs from Algorand and the hash functions beyond `Common`. -/
structure V2Chain (E : Env) : Prop where
  /-- Collision resistance of the group-auth message. Its mask is a fixed
  eight bytes, so distinct uint64 masks give distinct preimages. -/
  groupMsg_inj : ∀ t M t' M', E.groupMsg t M = E.groupMsg t' M' → t = t' ∧ M = M'
  /-- Collision resistance of program addresses. -/
  progAddr_inj : ∀ p q, E.progAddr p = E.progAddr q → p = q
  /-- No native authorization can be made for a program's address. -/
  native_not_prog : ∀ p, ¬ E.nativeOk (E.progAddr p)
  /-- A program's address is not an application's account. -/
  prog_not_app : ∀ p, ¬ E.isApp (E.progAddr p)
  /-- No native authorization can be made for an application's account. -/
  native_not_app : ∀ a, E.nativeOk a → ¬ E.isApp a
  /-- An account's authorizer changes only through a transaction from it with
  `RekeyTo` set (`ledger/apply/apply.go`, `Rekey`) or `CloseRemainderTo` set
  (`ledger/apply/payment.go`), or, when its authorizer is an application's
  address, through that application's inner transactions
  (`data/transactions/logic/eval.go`, `authorizedSender`). An application's
  own account is such an account. -/
  auth_stable : ∀ s G j a, ¬ E.isApp (E.auth s a) →
    ¬ (G.sender j = a ∧ ((G.txn j).rekeys = true ∨ (G.txn j).closes = true)) →
    E.auth (E.step s G j) a = E.auth s a

/-- v2's signer (`approvedFollowerMask`): with `K` it signs a group-auth
message only over a leader it judged and a mask of positions it judged, in a
group that carries its group ID if it holds more than one transaction, as in
`V1Signer`. Any other message it signs with `K` is no group-auth message: on a
cosigned account, the assembly receipt, whose preimage starts with byte
`0x00`, where a group-auth message's starts with `"APLANE_GROUP_AUTH_V1"`. -/
structure V2Signer (E : Env) (S : Signer E) (K : Key) : Prop where
  signs_judged : ∀ m, S.signed K m →
    (∃ G l M, (1 < G.size → G.grouped = true) ∧ l < G.size ∧ m = E.groupMsg (E.txid G l) M ∧
      S.judged K G l ∧ ∀ j, M.toNat.testBit j = true → S.judged K G j) ∨
    ∀ t M, m ≠ E.groupMsg t M

/-- v1: an accepted transaction under `K`'s v1 program, plain or composed, was
judged under `K`. -/
theorem v1_sound (E : Env) (S : Signer E) (K : Key)
    (hc : Common E S K) (hs : V1Signer E S K)
    (s0 : E.State) (G : Group) (L : Nat → Auth) (hacc : E.accepts s0 G L)
    (i : Nat) (hi : i < G.size) (h arg : Nat) (hL : L i = .lsig (.v1 K h) arg) :
    S.judged K G i := by
  have hv : E.v1Accepts K G i arg := by
    have := (hacc.positions i hi).1
    rw [hL] at this
    exact this.1
  rcases hs.signs_judged _ (hc.unforgeable _ _ hv) with ⟨G', i', hwf', hi', hm, hj⟩ | hno
  · obtain ⟨rfl, htxn⟩ := hc.txid_cr G i G' i' hacc.grouped hwf' hi hi' hm
    rw [hacc.distinct i i' hi hi' htxn]
    exact hj
  · exact absurd rfl (hno G i)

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
      rcases hr with hr | hr <;> exact Bool.false_ne_true hr

/-- v2: an accepted transaction under `K`'s v2 program, plain or composed, was
judged under `K`. -/
theorem v2_sound (E : Env) (S : Signer E) (K : Key)
    (hc : Common E S K) (hch : V2Chain E) (hs : V2Signer E S K)
    (s0 : E.State) (G : Group) (L : Nat → Auth) (hacc : E.accepts s0 G L)
    (i : Nat) (hi : i < G.size) (h arg : Nat) (hL : L i = .lsig (.v2 K h) arg) :
    S.judged K G i := by
  -- Position i's program accepted it, and its authorizer is the sender's.
  have hvi := (E.v2Accepts_iff K G i arg).1 (by
    have := (hacc.positions i hi).1
    rw [hL] at this
    exact this.1)
  have hauthi : E.progAddr (.v2 K h) = E.auth (E.stateAt s0 G i) (G.sender i) := by
    have := (hacc.positions i hi).2
    rw [hL] at this
    exact this
  -- The sender's first transaction in the group, l.
  obtain ⟨l, hli, hsl, hfirst⟩ :=
    exists_first (fun j => G.sender j = G.sender i) i ⟨i, Nat.le_refl i, rfl⟩
  have hl : l < G.size := by omega
  -- Its authorizer is the sender's at l, which is the sender's at i.
  have hauthl := (hacc.positions l hl).2
  rw [hsl] at hauthl
  have hconst := auth_const E hch s0 G (G.sender i) l i
    (by rw [← hauthl]; exact authorizer_not_app E hch G l _ (hacc.positions l hl).1)
    hvi.1 (i - l) (by omega)
  rw [show l + (i - l) = i by omega] at hconst
  -- So position l runs the same program: K's v2 check under the same host.
  obtain ⟨argl, hLl⟩ := authorizer_prog E hch G l (L l) (.v2 K h) (hacc.positions l hl).1
    (by rw [hauthl, ← hconst, ← hauthi])
  have hvl := (E.v2Accepts_iff K G l argl).1 (by
    have := (hacc.positions l hl).1
    rw [hLl] at this
    exact this.1)
  -- With no earlier transaction from the sender, it took the leader path: the
  -- group holds at most 16, and its arguments verify over its mask.
  obtain ⟨hsize, m, hm, hverify⟩ : G.size ≤ maxGroupV2 ∧ ∃ m, chainMaskU64 G l = some m ∧
      E.verify K (E.groupMsg (E.txid G l) m) argl = true := by
    rcases hvl.2 with ⟨j, hj, hsj⟩ | hv
    · exact absurd (hsj.trans hsl) (hfirst j hj)
    · exact hv
  -- The signer signed that message, so it judged l and every position in the mask.
  rcases hs.signs_judged _ (hc.unforgeable _ _ hverify) with
    ⟨G', l', M, hwf', hl', hmsg, hjl, hjM⟩ | hno
  · obtain ⟨htx, hM⟩ := hch.groupMsg_inj _ _ _ _ hmsg
    obtain ⟨rfl, htxn⟩ := hc.txid_cr G l G' l' hacc.grouped hwf' hl hl' htx
    rw [← hacc.distinct l l' hl hl' htxn] at hjl
    -- Position i is l, or a later position from the sender, so in the mask:
    -- in a group of at most 16 the program's mask is the specification's.
    rcases Nat.eq_or_lt_of_le hli with heq | hlt
    · rw [← heq]; exact hjl
    · apply hjM
      rw [← hM, chainMaskU64_toNat G l m (Nat.le_trans hsize (by decide)) hl hm]
      exact (testBit_chainMask G l i hl).2 ⟨hlt, hi, hsl.symm⟩
  · exact absurd rfl (hno _ _)

end GroupAuth
