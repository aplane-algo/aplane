import GroupAuth.Basic

/-!
# The follower mask

`group_auth_msg` in `internal/groupauth/groupauth.go` computes the leader's
follower mask with a loop that starts at `global GroupSize`, decrements the
index, and while the index is above `txn GroupIndex` doubles the mask and adds
1 when that position's sender is the leader's. It then shifts the mask left by
`txn GroupIndex + 1`. `maskLoop` and `chainMask` transcribe it.

`testBit_chainMask` proves the result sets bit `j` exactly for each later
position from the leader's sender. `chainMask_lt` bounds it by `2 ^ size`, so
in a group of at most 16 the TEAL uint64 arithmetic never wraps or overflows,
and the natural numbers here are the program's values.
-/

namespace GroupAuth

/-- The mask loop. `k` is the index before the loop decrements it. -/
def maskLoop (G : Group) (l : Nat) : Nat → Nat → Nat
  | 0, acc => acc
  | k + 1, acc =>
    if l < k then maskLoop G l k (acc * 2 + if G.sender k = G.sender l then 1 else 0)
    else acc

/-- The follower mask the leader at position `l` computes on chain. -/
def chainMask (G : Group) (l : Nat) : Nat :=
  maskLoop G l G.size 0 <<< (l + 1)

theorem testBit_maskLoop (G : Group) (l : Nat) :
    ∀ d acc t, (maskLoop G l (l + 1 + d) acc).testBit t =
      if t < d then decide (G.sender (l + 1 + t) = G.sender l) else acc.testBit (t - d) := by
  intro d
  induction d with
  | zero =>
    intro acc t
    simp [maskLoop]
  | succ d ih =>
    intro acc t
    rw [show l + 1 + (d + 1) = (l + 1 + d) + 1 by omega, maskLoop,
      ite_eq_left (show l < l + 1 + d by omega), ih]
    by_cases htd : t < d
    · rw [ite_eq_left htd, ite_eq_left (show t < d + 1 by omega)]
    · rw [ite_eq_right htd]
      by_cases hte : t = d
      · subst hte
        rw [ite_eq_left (show t < t + 1 by omega), Nat.sub_self, Nat.testBit_zero]
        by_cases h : G.sender (l + 1 + t) = G.sender l
        · simp only [h, ite_true, decide_true, decide_eq_true_eq]; omega
        · simp only [h, ite_false, decide_false, decide_eq_false_iff_not]; omega
      · rw [ite_eq_right (show ¬ t < d + 1 by omega),
          show t - d = (t - (d + 1)) + 1 by omega, Nat.testBit_succ]
        congr 1
        by_cases h : G.sender (l + 1 + d) = G.sender l
        · simp only [h, ite_true]; omega
        · simp only [h, ite_false]; omega

/-- The chain's mask holds exactly the later positions from the leader's sender. -/
theorem testBit_chainMask (G : Group) (l j : Nat) (hl : l < G.size) :
    (chainMask G l).testBit j = true ↔
      l < j ∧ j < G.size ∧ G.sender j = G.sender l := by
  obtain ⟨d, hd⟩ : ∃ d, G.size = l + 1 + d := ⟨G.size - (l + 1), by omega⟩
  rw [chainMask, hd, Nat.testBit_shiftLeft, testBit_maskLoop, Nat.zero_testBit]
  by_cases hj : l + 1 ≤ j
  · by_cases hjd : j - (l + 1) < d
    · rw [ite_eq_left hjd, show l + 1 + (j - (l + 1)) = j by omega]
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      constructor
      · intro ⟨_, h⟩; exact ⟨by omega, by omega, h⟩
      · intro ⟨_, _, h⟩; exact ⟨by omega, h⟩
    · rw [ite_eq_right hjd]
      simp only [Bool.and_false, Bool.false_eq_true, false_iff]
      omega
  · simp only [show ¬ (j ≥ l + 1) by omega, decide_false, Bool.false_and, Bool.false_eq_true,
      false_iff]
    omega

theorem maskLoop_lt (G : Group) (l : Nat) :
    ∀ d a acc, acc < 2 ^ a → maskLoop G l (l + 1 + d) acc < 2 ^ (a + d) := by
  intro d
  induction d with
  | zero =>
    intro a acc h
    simpa [maskLoop] using h
  | succ d ih =>
    intro a acc h
    rw [show l + 1 + (d + 1) = (l + 1 + d) + 1 by omega, maskLoop,
      ite_eq_left (show l < l + 1 + d by omega), show a + (d + 1) = (a + 1) + d by omega]
    apply ih
    rw [Nat.pow_succ]
    split <;> omega

/-- The mask stays below `2 ^ size`: at most `2 ^ 16` in an Algorand group. -/
theorem chainMask_lt (G : Group) (l : Nat) (hl : l < G.size) :
    chainMask G l < 2 ^ G.size := by
  obtain ⟨d, hd⟩ : ∃ d, G.size = l + 1 + d := ⟨G.size - (l + 1), by omega⟩
  have hv : maskLoop G l (l + 1 + d) 0 < 2 ^ d := by
    simpa using maskLoop_lt G l d 0 0 (by decide)
  rw [chainMask, hd, Nat.shiftLeft_eq,
    show 2 ^ (l + 1 + d) = 2 ^ d * 2 ^ (l + 1) by rw [← Nat.pow_add]; congr 1; omega]
  exact Nat.mul_lt_mul_of_pos_right hv (Nat.two_pow_pos _)

end GroupAuth
