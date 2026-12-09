import GroupAuth.Basic

/-!
# The scan loop

`group_auth_loop` in `internal/groupauth/groupauth.go`'s `VerifyTEAL` runs
first in a v2 program. With a flag (`pushint 0`) and an index (`pushint 0`) on
the stack, it walks the positions before `txn GroupIndex` in order. At each
one whose sender is this transaction's, it asserts that `RekeyTo` is the zero
address, then that `CloseRemainderTo` is, and sets the flag (`pushint 1`).
After the loop, `bnz group_auth_follower` takes the follower path when the
flag is set; otherwise the program goes on as the leader.

`scanLoop` and `scan` transcribe it: `none` is a failed `assert`, which ends
the program, and `some found` is the flag the loop leaves. `scan_eq_some`
proves what the loop computes: it finishes exactly when no earlier
transaction from the sender rekeys or closes, and leaves the flag set exactly
when there is an earlier one. `scan_branch` states the program's branch on
the flag in the form the soundness proof reads.

`internal/groupauth/scan_lean_test.go` runs the rendered program against a Go
copy of `scan`.
-/

namespace GroupAuth

/-- `group_auth_loop` at index `k`, with `found` the flag on the stack and `n`
passes left before the index reaches `txn GroupIndex` (`i`). A transaction
from the sender asserts no `RekeyTo`, then no `CloseRemainderTo`, and sets the
flag. -/
def scanLoop (G : Group) (i : Nat) : (n k : Nat) → (found : Bool) → Option Bool
  | 0, _, found => some found
  | n + 1, k, found =>
    if G.sender k = G.sender i then
      if (G.txn k).rekeys = false then
        if (G.txn k).closes = false then scanLoop G i n (k + 1) true else none
      else none
    else scanLoop G i n (k + 1) found

/-- The loop as the program runs it: from index 0 with the flag clear, `i`
passes, over positions `0` to `i - 1`. -/
def scan (G : Group) (i : Nat) : Option Bool := scanLoop G i i 0 false

/-! The loop's index ranges. Each `omega` below proves one inequality with
only arithmetic in context: on a conjunction, or beside a hypothesis with `↔`
or `∃`, it splits cases classically and the proof gains `Classical.choice`. -/

theorem range_self (k n : Nat) : k < k + (n + 1) := by omega

/-- A position in `[k + 1, k + 1 + n)` is in `[k, k + (n + 1))`. -/
theorem range_of_tail {k n j : Nat} (h1 : k + 1 ≤ j) (h2 : j < k + 1 + n) :
    k ≤ j ∧ j < k + (n + 1) :=
  ⟨by omega, by omega⟩

/-- A position in `[k, k + (n + 1))` after `k` is in `[k + 1, k + 1 + n)`. -/
theorem tail_of_range {k n j : Nat} (h1 : k < j) (h2 : j < k + (n + 1)) :
    k + 1 ≤ j ∧ j < k + 1 + n :=
  ⟨by omega, by omega⟩

/-- With position `k` not from the sender, a sender's position in `[k, k + n + 1)`
is one in `[k + 1, k + 1 + n)`. -/
theorem exists_from_succ (P : Nat → Prop) (k n : Nat) (hk : ¬ P k) :
    (∃ j, k ≤ j ∧ j < k + (n + 1) ∧ P j) ↔ (∃ j, k + 1 ≤ j ∧ j < k + 1 + n ∧ P j) := by
  constructor
  · rintro ⟨j, h1, h2, h3⟩
    rcases Nat.eq_or_lt_of_le h1 with rfl | hlt
    · exact absurd h3 hk
    · exact ⟨j, (tail_of_range hlt h2).1, (tail_of_range hlt h2).2, h3⟩
  · rintro ⟨j, h1, h2, h3⟩
    exact ⟨j, (range_of_tail h1 h2).1, (range_of_tail h1 h2).2, h3⟩

/-- What `n` passes from index `k` compute. -/
theorem scanLoop_eq_some (G : Group) (i n : Nat) :
    ∀ (k : Nat) (found f : Bool), scanLoop G i n k found = some f ↔
      (∀ j, k ≤ j → j < k + n → G.sender j = G.sender i →
          (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
        (f = true ↔ (found = true ∨ ∃ j, k ≤ j ∧ j < k + n ∧ G.sender j = G.sender i)) := by
  induction n with
  | zero =>
    intro k found f
    have hnone : ¬ ∃ j, k ≤ j ∧ j < k + 0 ∧ G.sender j = G.sender i :=
      fun ⟨_, h1, h2, _⟩ => Nat.lt_irrefl k (Nat.lt_of_le_of_lt h1 h2)
    rw [scanLoop, Option.some.injEq]
    constructor
    · rintro rfl
      exact ⟨fun _ h1 h2 => absurd (Nat.lt_of_le_of_lt h1 h2) (Nat.lt_irrefl k), Or.inl,
        fun h => h.resolve_right hnone⟩
    · rintro ⟨_, hiff⟩
      rw [Bool.eq_iff_iff]
      exact ⟨fun h => hiff.2 (Or.inl h), fun h => (hiff.1 h).resolve_right hnone⟩
  | succ n ih =>
    intro k found f
    rw [scanLoop]
    by_cases hs : G.sender k = G.sender i
    · rw [ite_eq_left hs]
      by_cases hok : (G.txn k).rekeys = false ∧ (G.txn k).closes = false
      · rw [ite_eq_left hok.1, ite_eq_left hok.2, ih (k + 1) true f]
        have hex : ∃ j, k ≤ j ∧ j < k + (n + 1) ∧ G.sender j = G.sender i :=
          ⟨k, Nat.le_refl k, range_self k n, hs⟩
        constructor
        · rintro ⟨hall, hiff⟩
          refine ⟨?_, fun _ => Or.inr hex, fun _ => hiff.2 (Or.inl rfl)⟩
          intro j hkj hjn hsj
          rcases Nat.eq_or_lt_of_le hkj with heq | hlt
          · rw [← heq]
            exact hok
          · exact hall j (tail_of_range hlt hjn).1 (tail_of_range hlt hjn).2 hsj
        · rintro ⟨hall, hiff⟩
          refine ⟨?_, fun _ => Or.inl rfl, fun _ => hiff.2 (Or.inr hex)⟩
          intro j hkj hjn hsj
          exact hall j (range_of_tail hkj hjn).1 (range_of_tail hkj hjn).2 hsj
      · -- A rekey or a close-out from the sender: an `assert` fails.
        have hfail : (if (G.txn k).rekeys = false then
            (if (G.txn k).closes = false then scanLoop G i n (k + 1) true else none)
            else none) = none := by
          by_cases h1 : (G.txn k).rekeys = false
          · rw [ite_eq_left h1, ite_eq_right (fun h2 => hok ⟨h1, h2⟩)]
          · rw [ite_eq_right h1]
        rw [hfail]
        constructor
        · intro h
          cases h
        · rintro ⟨hall, _⟩
          exact absurd (hall k (Nat.le_refl k) (range_self k n) hs) hok
    · rw [ite_eq_right hs, ih (k + 1) found f,
        exists_from_succ (fun j => G.sender j = G.sender i) k n hs]
      constructor
      · rintro ⟨hall, hiff⟩
        refine ⟨fun j hkj hjn hsj => ?_, hiff⟩
        rcases Nat.eq_or_lt_of_le hkj with rfl | hlt
        · exact absurd hsj hs
        · exact hall j (tail_of_range hlt hjn).1 (tail_of_range hlt hjn).2 hsj
      · rintro ⟨hall, hiff⟩
        exact ⟨fun j hkj hjn hsj => hall j (range_of_tail hkj hjn).1 (range_of_tail hkj hjn).2 hsj,
          hiff⟩

/-- What the program's loop computes: it finishes exactly when no earlier
transaction from the sender rekeys or closes, and leaves the flag set exactly
when there is an earlier one. -/
theorem scan_eq_some (G : Group) (i : Nat) (f : Bool) :
    scan G i = some f ↔
      (∀ j, j < i → G.sender j = G.sender i →
          (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
        (f = true ↔ ∃ j, j < i ∧ G.sender j = G.sender i) := by
  rw [scan, scanLoop_eq_some]
  constructor
  · rintro ⟨hall, hiff⟩
    refine ⟨fun j hj hs => hall j (Nat.zero_le j) ((Nat.zero_add i).symm ▸ hj) hs, ?_⟩
    rw [hiff]
    constructor
    · rintro (h | ⟨j, _, hj, hs⟩)
      · cases h
      · exact ⟨j, Nat.zero_add i ▸ hj, hs⟩
    · rintro ⟨j, hj, hs⟩
      exact Or.inr ⟨j, Nat.zero_le j, (Nat.zero_add i).symm ▸ hj, hs⟩
  · rintro ⟨hall, hiff⟩
    refine ⟨fun j _ hj hs => hall j (Nat.zero_add i ▸ hj) hs, ?_⟩
    rw [hiff]
    constructor
    · rintro ⟨j, hj, hs⟩
      exact Or.inr ⟨j, Nat.zero_le j, (Nat.zero_add i).symm ▸ hj, hs⟩
    · rintro (h | ⟨j, _, hj, hs⟩)
      · cases h
      · exact ⟨j, Nat.zero_add i ▸ hj, hs⟩

/-- The program's branch on the flag: the follower path when it is set, the
leader's, which checks `P`, when it is clear. A failed `assert` takes neither. -/
theorem scan_branch (G : Group) (i : Nat) (P : Prop) :
    (scan G i = some true ∨ (scan G i = some false ∧ P)) ↔
      (∀ j, j < i → G.sender j = G.sender i →
          (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
        ((∃ j, j < i ∧ G.sender j = G.sender i) ∨ P) := by
  constructor
  · rintro (h | ⟨h, hP⟩)
    · obtain ⟨hall, hiff⟩ := (scan_eq_some G i true).1 h
      exact ⟨hall, Or.inl (hiff.1 rfl)⟩
    · exact ⟨((scan_eq_some G i false).1 h).1, Or.inr hP⟩
  · rintro ⟨hall, hor⟩
    by_cases hex : ∃ j, j < i ∧ G.sender j = G.sender i
    · exact Or.inl ((scan_eq_some G i true).2 ⟨hall, fun _ => hex, fun _ => rfl⟩)
    · exact Or.inr ⟨(scan_eq_some G i false).2 ⟨hall, ⟨Bool.noConfusion, fun h => absurd h hex⟩⟩,
        hor.resolve_left hex⟩

end GroupAuth
