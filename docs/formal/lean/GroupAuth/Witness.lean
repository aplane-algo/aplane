import GroupAuth.Soundness

/-!
# The assumptions hold together

A concrete model satisfies `Common`, `V2Chain` and `V2Signer` at once, with an
accepted group in which v2 followers run. So `v2_sound` is not vacuous: its
hypotheses can all be met, followers included.

Messages are symbolic terms, so the hashes are injective by construction. A
TxID is a term over the transaction and what its `Group` field names: the
group when it carries its group ID, nothing more when it is ungrouped
(`txCtx`). It never depends on the position.
The ledger state is each account's authorizer, and it moves within the group
(`dyn_moves`):

* account 12, on key 0's plain v2 program, leads at position 0, follows at 1,
  and rekeys to 16 at 5;
* account 24, on key 0's v2 program under a host whose rules read the
  arguments, leads at 2 and closes out at 6: two senders on one key;
* account 28 signs natively at 3, an application call;
* account 32, which an application holds, is rekeyed by that call to key 0's
  plain v2 program, and leads at 4.

The signer judged every v2 position and signed each leader's message.
`GroupAuth.Controls` reuses this model.
-/

namespace GroupAuth.Witness

/-- Symbolic messages: one constructor per hash input. -/
inductive Msg where
  /-- A TxID: the transaction, and the group its `Group` field names. -/
  | tx (G : Group) (t : Txn)
  /-- A group-auth message. -/
  | grp (t : Msg) (M : UInt64)
  deriving DecidableEq

/-! ## Program addresses -/

/-- An injective code for pairs. -/
def pairCode (a b : Nat) : Nat := 2 ^ a * (2 * b + 1)

/-- `pairCode`'s inverse, peeling at most `fuel` factors of 2. -/
def unpairCode : Nat → Nat → Nat × Nat
  | 0, n => (0, n / 2)
  | fuel + 1, n =>
    if n % 2 = 0 then ((unpairCode fuel (n / 2)).1 + 1, (unpairCode fuel (n / 2)).2)
    else (0, n / 2)

theorem unpairCode_pairCode (b : Nat) :
    ∀ a fuel, a ≤ fuel → unpairCode fuel (pairCode a b) = (a, b) := by
  intro a
  induction a with
  | zero =>
    intro fuel _
    have h : pairCode 0 b = 2 * b + 1 := by rw [pairCode, Nat.pow_zero, Nat.one_mul]
    cases fuel with
    | zero => rw [h, unpairCode, show (2 * b + 1) / 2 = b by omega]
    | succ f =>
      rw [h, unpairCode, ite_eq_right (show ¬ (2 * b + 1) % 2 = 0 by omega),
        show (2 * b + 1) / 2 = b by omega]
  | succ a ih =>
    intro fuel hf
    obtain ⟨f, rfl⟩ : ∃ f, fuel = f + 1 := ⟨fuel - 1, by omega⟩
    have h : pairCode (a + 1) b = 2 * pairCode a b := by
      rw [pairCode, pairCode, Nat.pow_succ, Nat.mul_comm (2 ^ a) 2, Nat.mul_assoc]
    rw [h, unpairCode, ite_eq_left (Nat.mul_mod_right 2 _),
      Nat.mul_div_cancel_left _ (by decide), ih f (by omega)]

theorem le_pairCode (a b : Nat) : a ≤ pairCode a b :=
  Nat.le_trans (Nat.le_of_lt Nat.lt_two_pow_self) (Nat.le_mul_of_pos_right _ (by omega))

/-- An injective code for programs. -/
def code : Prog → Nat
  | .v1 K h => 3 * pairCode K h
  | .v2 K h => 3 * pairCode K h + 1
  | .other n => 3 * n + 2

/-- `code`'s left inverse. -/
def decode (n : Nat) : Prog :=
  if n % 3 = 0 then .v1 (unpairCode (n / 3) (n / 3)).1 (unpairCode (n / 3) (n / 3)).2
  else if n % 3 = 1 then .v2 (unpairCode (n / 3) (n / 3)).1 (unpairCode (n / 3) (n / 3)).2
  else .other (n / 3)

theorem decode_code (p : Prog) : decode (code p) = p := by
  cases p with
  | v1 K h =>
    have hu := unpairCode_pairCode h K _ (le_pairCode K h)
    rw [code, decode, ite_eq_left (show 3 * pairCode K h % 3 = 0 by omega),
      show 3 * pairCode K h / 3 = pairCode K h by omega, hu]
  | v2 K h =>
    have hu := unpairCode_pairCode h K _ (le_pairCode K h)
    rw [code, decode, ite_eq_right (show ¬ (3 * pairCode K h + 1) % 3 = 0 by omega),
      ite_eq_left (show (3 * pairCode K h + 1) % 3 = 1 by omega),
      show (3 * pairCode K h + 1) / 3 = pairCode K h by omega, hu]
  | other n =>
    rw [code, decode, ite_eq_right (show ¬ (3 * n + 2) % 3 = 0 by omega),
      ite_eq_right (show ¬ (3 * n + 2) % 3 = 1 by omega), show (3 * n + 2) / 3 = n by omega]

/-- Addresses by residue mod 4: native signers 0, programs 1, applications 2. -/
def progAddr (p : Prog) : Addr := 4 * code p + 1

theorem progAddr_inj (p q : Prog) (h : progAddr p = progAddr q) : p = q := by
  have hc : code p = code q := by
    have h' : 4 * code p + 1 = 4 * code q + 1 := h
    omega
  rw [← decode_code p, ← decode_code q, hc]

/-! ## The ledger -/

/-- The body of an application call that rekeys, by an inner transaction,
every account an application holds to key 0's plain v2 program. -/
def appCall : Nat := 999

/-- The authorizers after position `j`: a rekey sets the sender's to the
address in the transaction's body, a close-out resets it to the account, and
an application call moves every account an application holds. -/
def step (s : Addr → Addr) (G : Group) (j : Nat) : Addr → Addr := fun a =>
  if (G.txn j).sender = a ∧ (G.txn j).rekeys = true then (G.txn j).body
  else if (G.txn j).sender = a ∧ (G.txn j).closes = true then a
  else if s a % 4 = 2 ∧ (G.txn j).body = appCall then progAddr (.v2 0 0)
  else s a

/-- The group a TxID names: `G` when it carries its group ID, otherwise the
transaction alone, ungrouped. -/
def txCtx (G : Group) (i : Nat) : Group :=
  if G.grouped then G else ⟨[G.txn i], false⟩

/-- In a group that carries its group ID if it holds more than one
transaction, a TxID names the group itself. -/
theorem txCtx_self (G : Group) (i : Nat) (hwf : 1 < G.size → G.grouped = true)
    (hi : i < G.size) : txCtx G i = G := by
  obtain ⟨txns, grouped⟩ := G
  cases grouped with
  | true => rfl
  | false =>
    have hi : i < txns.length := hi
    match txns, hwf, hi with
    | [], _, h => exact absurd h (Nat.not_lt_zero i)
    | [_], _, h =>
      have : i = 0 := by
        have h : i < 1 := h
        omega
      subst this
      rfl
    | _ :: _ :: l, hwf, _ => exact absurd (hwf (by show 1 < l.length + 1 + 1; omega)) Bool.false_ne_true

/-- The model, with the ledger moved by `st` and key `K` verifying exactly the
messages `sig K` holds. A host other than 0 accepts only the argument equal to
its number. -/
abbrev env (st : (Addr → Addr) → Group → Nat → Addr → Addr)
    (sig : Key → Msg → Prop) [∀ K m, Decidable (sig K m)] : Env where
  State := Addr → Addr
  auth s a := s a
  step := st
  isApp a := a % 4 = 2
  nativeOk a := a % 4 = 0
  Msg := Msg
  txid G i := .tx (txCtx G i) (G.txn i)
  groupMsg := .grp
  progAddr := progAddr
  verify K m _ := decide (sig K m)
  hostOk h _ _ arg := h = 0 ∨ arg = h

/-- The model's TxIDs are collision resistant in the sense `Common` asks. -/
theorem env_txid_cr (st : (Addr → Addr) → Group → Nat → Addr → Addr)
    (sig : Key → Msg → Prop) [∀ K m, Decidable (sig K m)] (G : Group) (i : Nat) (G' : Group)
    (i' : Nat) (hwf : 1 < G.size → G.grouped = true) (hwf' : 1 < G'.size → G'.grouped = true)
    (hi : i < G.size) (hi' : i' < G'.size)
    (h : (env st sig).txid G i = (env st sig).txid G' i') : G = G' ∧ G.txn i = G'.txn i' := by
  obtain ⟨hctx, htxn⟩ := Msg.tx.inj h
  rw [txCtx_self G i hwf hi, txCtx_self G' i' hwf' hi'] at hctx
  exact ⟨hctx, htxn⟩

theorem v2chain (sig : Key → Msg → Prop) [∀ K m, Decidable (sig K m)] :
    V2Chain (env step sig) where
  groupMsg_inj _ _ _ _ h := Msg.grp.inj h
  progAddr_inj := progAddr_inj
  native_not_prog p := by
    show ¬ ((4 * code p + 1) % 4 = 0)
    omega
  prog_not_app p := by
    show ¬ ((4 * code p + 1) % 4 = 2)
    omega
  native_not_app a h := by
    have h' : a % 4 = 0 := h
    show ¬ (a % 4 = 2)
    exact fun h2 => absurd (h'.symm.trans h2) (by decide)
  auth_stable s G j a hnotapp hnot := by
    have hna : ¬ (s a % 4 = 2) := hnotapp
    have h1 : ¬ ((G.txn j).sender = a ∧ (G.txn j).rekeys = true) :=
      fun ⟨hs, hr⟩ => hnot ⟨hs, Or.inl hr⟩
    have h2 : ¬ ((G.txn j).sender = a ∧ (G.txn j).closes = true) :=
      fun ⟨hs, hc⟩ => hnot ⟨hs, Or.inr hc⟩
    show step s G j a = s a
    unfold step
    rw [ite_eq_right h1, ite_eq_right h2, ite_eq_right (fun h => hna h.1)]

/-! ## The group -/

/-- Seven transactions; position 5 rekeys account 12 to 16, position 6 closes
account 24. -/
def G0 : Group := ⟨[⟨12, false, false, 0⟩, ⟨12, false, false, 1⟩, ⟨24, false, false, 2⟩,
  ⟨28, false, false, appCall⟩, ⟨32, false, false, 4⟩, ⟨12, true, false, 16⟩,
  ⟨24, false, true, 6⟩], true⟩

/-- Account 12 is on key 0's plain v2 program, 24 on its v2 program under
host 1, and an application (address 2) holds 32. -/
def s0 (a : Addr) : Addr :=
  if a = 12 then progAddr (.v2 0 0) else if a = 24 then progAddr (.v2 0 1)
  else if a = 32 then 2 else a

/-- How each position is authorized. -/
def L0 : Nat → Auth
  | 2 | 6 => .lsig (.v2 0 1) 1
  | 3 => .native 28
  | _ => .lsig (.v2 0 0) 0

/-- The leaders' masks: 12's later positions 1 and 5, 24's 6, and none for 32. -/
theorem masks : chainMaskU64 G0 0 = some 34 ∧ chainMaskU64 G0 2 = some 64 ∧
    chainMaskU64 G0 4 = some 0 := by
  decide

/-- The messages the signer signed with key 0. -/
def signed0 (K : Key) (m : Msg) : Prop :=
  K = 0 ∧ (m = .grp (.tx G0 (G0.txn 0)) 34 ∨ m = .grp (.tx G0 (G0.txn 2)) 64 ∨
    m = .grp (.tx G0 (G0.txn 4)) 0)

instance (K : Key) (m : Msg) : Decidable (signed0 K m) :=
  inferInstanceAs (Decidable (K = 0 ∧ _))

/-- The model with the signer's messages. -/
abbrev E : Env := env step signed0

/-- The signer judged every position but the native one, and signed each
leader's message. -/
def S : Signer E where
  judged K G j := K = 0 ∧ G = G0 ∧ (j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 4 ∨ j = 5 ∨ j = 6)
  signed := signed0

/-- The authorizers move: 12 is rekeyed out, 24 closes out, the application
moves 32 onto key 0, and two accounts run key 0's programs. -/
theorem dyn_moves :
    E.stateAt s0 G0 0 12 = progAddr (.v2 0 0) ∧ E.stateAt s0 G0 7 12 = 16 ∧
    E.stateAt s0 G0 0 24 = progAddr (.v2 0 1) ∧ E.stateAt s0 G0 7 24 = 24 ∧
    E.stateAt s0 G0 0 32 = 2 ∧ E.stateAt s0 G0 4 32 = progAddr (.v2 0 0) ∧
    L0 3 = .native 28 :=
  ⟨by decide, by decide, by decide, by decide, by decide, by decide, rfl⟩

theorem common : Common E S 0 where
  unforgeable m _ h := of_decide_eq_true (p := signed0 0 m) h
  txid_cr := env_txid_cr step signed0

/-- The bits of `x < 2 ^ n` are among its first `n`. -/
theorem testBit_below (x n : Nat) (hx : x < 2 ^ n) (P : Nat → Prop)
    (hP : ∀ j, j < n → x.testBit j = true → P j) : ∀ j, x.testBit j = true → P j := by
  intro j hj
  by_cases hjn : j < n
  · exact hP j hjn hj
  · have : x.testBit j = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by omega) (by omega)))
    rw [this] at hj
    cases hj

theorem v2signer : V2Signer E S 0 := by
  constructor
  intro m ⟨_, hm⟩
  refine Or.inl ?_
  rcases hm with rfl | rfl | rfl
  · refine ⟨G0, 0, 34, fun _ => rfl, by decide, rfl, ⟨rfl, rfl, by decide⟩, ?_⟩
    intro j hj
    have := testBit_below 34 6 (by decide) (fun j => j = 1 ∨ j = 5) (by decide) j hj
    exact ⟨rfl, rfl, by omega⟩
  · refine ⟨G0, 2, 64, fun _ => rfl, by decide, rfl, ⟨rfl, rfl, by decide⟩, ?_⟩
    intro j hj
    have := testBit_below 64 7 (by decide) (fun j => j = 6) (by decide) j hj
    exact ⟨rfl, rfl, by omega⟩
  · refine ⟨G0, 4, 0, fun _ => rfl, by decide, rfl, ⟨rfl, rfl, by decide⟩, ?_⟩
    intro j hj
    rw [show (0 : UInt64).toNat = 0 from rfl, Nat.zero_testBit] at hj
    cases hj

/-- No transaction appears twice in `G0`. -/
theorem G0_distinct : ∀ i, i < 7 → ∀ j, j < 7 → G0.txn i = G0.txn j → i = j := by
  decide

/-- A follower: an earlier transaction from its sender, and none of them
rekeys or closes. -/
theorem follows (X : Env) (G : Group) (i j : Nat) (hj : j < i) (hs : G.sender j = G.sender i)
    (hscan : ∀ j, j < i → G.sender j = G.sender i →
      (G.txn j).rekeys = false ∧ (G.txn j).closes = false) (K arg : Nat) :
    X.v2Accepts K G i arg :=
  (X.v2Accepts_iff K G i arg).2 ⟨hscan, Or.inl ⟨j, hj, hs⟩⟩

/-- A leader: no earlier transaction from its sender, and its arguments verify
over its mask. -/
theorem leads (X : Env) (G : Group) (i : Nat) (hfirst : ∀ j, j < i → G.sender j ≠ G.sender i)
    (hsize : G.size ≤ maxGroupV2) (m : UInt64) (hm : chainMaskU64 G i = some m) (K arg : Nat)
    (hv : X.verify K (X.groupMsg (X.txid G i) m) arg = true) : X.v2Accepts K G i arg :=
  (X.v2Accepts_iff K G i arg).2 ⟨fun j hj hs => absurd hs (hfirst j hj), Or.inr ⟨hsize, m, hm, hv⟩⟩

/-- The model verifies what `sig` holds. -/
theorem env_verify (st : (Addr → Addr) → Group → Nat → Addr → Addr)
    (sig : Key → Msg → Prop) [∀ K m, Decidable (sig K m)] (K : Key) (m : Msg) (arg : Nat)
    (h : sig K m) : (env st sig).verify K m arg = true :=
  decide_eq_true h

theorem accepted : E.accepts s0 G0 L0 where
  grouped _ := rfl
  distinct i j hi hj h := G0_distinct i hi j hj h
  positions i hi := by
    have hi : i < 7 := hi
    rcases i with _ | _ | _ | _ | _ | _ | _ | i
    · exact ⟨⟨leads E G0 0 (by decide) (by decide) 34 masks.1 0 0
        (env_verify _ _ _ _ _ ⟨rfl, Or.inl rfl⟩), Or.inl rfl⟩, by decide⟩
    · exact ⟨⟨follows E G0 1 0 (by decide) rfl (by decide) 0 0, Or.inl rfl⟩, by decide⟩
    · exact ⟨⟨leads E G0 2 (by decide) (by decide) 64 masks.2.1 0 1
        (env_verify _ _ _ _ _ ⟨rfl, Or.inr (Or.inl rfl)⟩), Or.inr rfl⟩, by decide⟩
    · exact ⟨(rfl : 28 % 4 = 0), by decide⟩
    · exact ⟨⟨leads E G0 4 (by decide) (by decide) 0 masks.2.2 0 0
        (env_verify _ _ _ _ _ ⟨rfl, Or.inr (Or.inr rfl)⟩), Or.inl rfl⟩, by decide⟩
    · exact ⟨⟨follows E G0 5 0 (by decide) rfl (by decide) 0 0, Or.inl rfl⟩, by decide⟩
    · exact ⟨⟨follows E G0 6 2 (by decide) rfl (by decide) 0 1, Or.inr rfl⟩, by decide⟩
    · omega

/-- `v2_sound`'s hypotheses can all hold, with a follower in the group. -/
theorem v2_assumptions_consistent :
    ∃ (E : Env) (S : Signer E) (K : Key), Common E S K ∧ V2Chain E ∧ V2Signer E S K ∧
      ∃ s0 G L, E.accepts s0 G L ∧
        ∃ i h arg, i < G.size ∧ L i = .lsig (.v2 K h) arg ∧
          ∃ j, j < i ∧ G.sender j = G.sender i :=
  ⟨E, S, 0, common, v2chain signed0, v2signer, s0, G0, L0, accepted,
    1, 0, 0, by decide, rfl, 0, by decide, rfl⟩

end GroupAuth.Witness
