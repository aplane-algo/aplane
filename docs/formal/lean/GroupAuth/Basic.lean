/-!
# Transactions and groups

A transaction carries the fields the programs read from other positions, and
an opaque `body` for everything else. A group is a finite list of them, and
whether they carry a group ID.
-/

namespace GroupAuth

/-- An address: an account, a program's address, or a signing key's. -/
abbrev Addr := Nat

/-- A signing key, standing for its public key. -/
abbrev Key := Nat

/-- A transaction: the fields the programs read through `gtxns`, and the rest. -/
structure Txn where
  sender : Addr
  /-- `RekeyTo` is set. -/
  rekeys : Bool
  /-- `CloseRemainderTo` is set. -/
  closes : Bool
  /-- Everything else the transaction carries. -/
  body : Nat
  deriving DecidableEq, Inhabited

/-- An atomic group: its transactions in order. -/
structure Group where
  txns : List Txn
  /-- The transactions carry the group's ID in their `Group` field. A lone
  transaction can be sent ungrouped (`Group` zero) or as a group of one, and the
  two have different TxIDs; a larger group is always grouped. -/
  grouped : Bool
  deriving DecidableEq

/-- `global GroupSize`. -/
def Group.size (G : Group) : Nat := G.txns.length

/-- The transaction at position `j`. -/
def Group.txn (G : Group) (j : Nat) : Txn := G.txns.getD j default

/-- The sender of position `j`. -/
def Group.sender (G : Group) (j : Nat) : Addr := (G.txn j).sender

/-- Some position has property `P`, so a first one does. -/
theorem exists_first (P : Nat → Prop) :
    ∀ n, (∃ k, k ≤ n ∧ P k) → ∃ l, l ≤ n ∧ P l ∧ ∀ j, j < l → ¬ P j := by
  intro n
  induction n with
  | zero =>
    intro ⟨k, hk, hP⟩
    have : k = 0 := by omega
    subst this
    exact ⟨0, Nat.le_refl 0, hP, fun j hj => absurd hj (Nat.not_lt_zero j)⟩
  | succ n ih =>
    intro ⟨k, hk, hP⟩
    by_cases hex : ∃ k, k ≤ n ∧ P k
    · obtain ⟨l, hl, hPl, hfirst⟩ := ih hex
      exact ⟨l, Nat.le_succ_of_le hl, hPl, hfirst⟩
    · have hkn : k = n + 1 := by
        apply Classical.byContradiction
        intro hne
        exact hex ⟨k, by omega, hP⟩
      subst hkn
      refine ⟨n + 1, Nat.le_refl _, hP, fun j hj hPj => hex ⟨j, by omega, hPj⟩⟩

end GroupAuth
