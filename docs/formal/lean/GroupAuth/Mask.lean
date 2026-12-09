import GroupAuth.Basic

/-!
# The follower mask

`group_auth_msg` in `internal/groupauth/groupauth.go` computes the leader's
follower mask with a loop that starts at `global GroupSize`, decrements the
index, and while the index is above `txn GroupIndex` doubles the mask and adds
1 when that position's sender is the leader's. It then shifts the mask left by
`txn GroupIndex + 1`.

`maskLoop` and `chainMask` state that computation over the natural numbers, the
specification: `testBit_chainMask` proves it sets bit `j` exactly for each
later position from the leader's sender, and `chainMask_lt` bounds it by
`2 ^ size`.

`maskLoopU64` and `chainMaskU64` transcribe the program's uint64 arithmetic,
which is what the leader signs over. `chainMaskU64_toNat` proves the two agree
in a group of at most 64, so the program's mask is the specification's. Past
64 they do not: the doubling shifts a follower at position 64 or later out of
the mask. The leader's group-size check (`groupauth.MaxGroupSize`, 16, in
`GroupAuth.Chain`) keeps every group it signs inside the bound.

`internal/groupauth/mask_lean_test.go` runs the rendered program against a Go
copy of `chainMaskU64`.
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
    rw [Nat.add_zero, maskLoop, ite_eq_right (Nat.lt_irrefl l),
      ite_eq_right (Nat.not_lt_zero t), Nat.sub_zero]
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
    simp only [Nat.add_zero]
    rw [maskLoop, ite_eq_right (Nat.lt_irrefl l)]
    exact h
  | succ d ih =>
    intro a acc h
    rw [show l + 1 + (d + 1) = (l + 1 + d) + 1 by omega, maskLoop,
      ite_eq_left (show l < l + 1 + d by omega), show a + (d + 1) = (a + 1) + d by omega]
    apply ih
    rw [Nat.pow_succ]
    split <;> omega

/-- The mask stays below `2 ^ size`. -/
theorem chainMask_lt (G : Group) (l : Nat) (hl : l < G.size) :
    chainMask G l < 2 ^ G.size := by
  obtain ⟨d, hd⟩ : ∃ d, G.size = l + 1 + d := ⟨G.size - (l + 1), by omega⟩
  have hv : maskLoop G l (l + 1 + d) 0 < 2 ^ d := by
    have h := maskLoop_lt G l d 0 0 (by decide)
    rwa [Nat.zero_add] at h
  rw [chainMask, hd, Nat.shiftLeft_eq,
    show 2 ^ (l + 1 + d) = 2 ^ d * 2 ^ (l + 1) by rw [← Nat.pow_add]; congr 1; omega]
  exact Nat.mul_lt_mul_of_pos_right hv (Nat.two_pow_pos _)


/-! ## The program's uint64 values -/

/-- The mask loop over uint64, as the TEAL runs it. `shl 1` doubles the mask
and wraps; the `+ 1` that follows would fault on an overflow, but it always
lands on the zero bit the shift just made. -/
def maskLoopU64 (G : Group) (l : Nat) : Nat → UInt64 → UInt64
  | 0, acc => acc
  | k + 1, acc =>
    if l < k then maskLoopU64 G l k ((acc <<< 1) + if G.sender k = G.sender l then 1 else 0)
    else acc

/-- The follower mask the leader at position `l` computes, or `none` where the
final `shl` faults: a shift of 64 or more (`data/transactions/logic/eval.go`,
`opShiftLeft`), so a leader at position 63 or later. That fault is not what
bounds the mask; the leader's group-size check is. -/
def chainMaskU64 (G : Group) (l : Nat) : Option UInt64 :=
  if l + 1 < 64 then some (maskLoopU64 G l G.size 0 <<< UInt64.ofNat (l + 1)) else none

theorem maskLoopU64_toNat (G : Group) (l : Nat) :
    ∀ d a (acc : Nat), a + d ≤ 64 → acc < 2 ^ a →
      (maskLoopU64 G l (l + 1 + d) (UInt64.ofNat acc)).toNat = maskLoop G l (l + 1 + d) acc := by
  intro d
  induction d with
  | zero =>
    intro a acc ha hacc
    have hlt : acc < 2 ^ 64 :=
      Nat.lt_of_lt_of_le hacc (Nat.pow_le_pow_right (by omega) (by omega))
    rw [Nat.add_zero, maskLoopU64, maskLoop, ite_eq_right (Nat.lt_irrefl l),
      ite_eq_right (Nat.lt_irrefl l), UInt64.toNat_ofNat', Nat.mod_eq_of_lt hlt]
  | succ d ih =>
    intro a acc ha hacc
    rw [show l + 1 + (d + 1) = (l + 1 + d) + 1 by omega, maskLoopU64, maskLoop,
      ite_eq_left (show l < l + 1 + d by omega), ite_eq_left (show l < l + 1 + d by omega)]
    have hacc64 : acc < 2 ^ 64 :=
      Nat.lt_of_lt_of_le hacc (Nat.pow_le_pow_right (by omega) (by omega))
    have hnext : acc * 2 + (if G.sender (l + 1 + d) = G.sender l then 1 else 0) < 2 ^ (a + 1) := by
      rw [Nat.pow_succ]; split <;> omega
    have hnext64 : acc * 2 + (if G.sender (l + 1 + d) = G.sender l then 1 else 0) < 2 ^ 64 :=
      Nat.lt_of_lt_of_le hnext (Nat.pow_le_pow_right (by omega) (by omega))
    have hstep : ((UInt64.ofNat acc <<< 1) +
          if G.sender (l + 1 + d) = G.sender l then (1 : UInt64) else 0) =
        UInt64.ofNat (acc * 2 + if G.sender (l + 1 + d) = G.sender l then 1 else 0) := by
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      split
      · rename_i hs
        simp only [hs, ite_true] at hnext64
        change ((acc % 2 ^ 64) <<< (1 % 64) % 2 ^ 64 + 1) % 2 ^ 64 = (acc * 2 + 1) % 2 ^ 64
        rw [Nat.mod_eq_of_lt hacc64, show 1 % 64 = 1 by decide, Nat.shiftLeft_eq, Nat.pow_one,
          Nat.mod_eq_of_lt (show acc * 2 < 2 ^ 64 by omega), Nat.mod_eq_of_lt hnext64]
      · rename_i hs
        simp only [hs, ite_false, Nat.add_zero] at hnext64
        change ((acc % 2 ^ 64) <<< (1 % 64) % 2 ^ 64 + 0) % 2 ^ 64 = (acc * 2 + 0) % 2 ^ 64
        rw [Nat.mod_eq_of_lt hacc64, show 1 % 64 = 1 by decide, Nat.shiftLeft_eq, Nat.pow_one,
          Nat.mod_eq_of_lt hnext64, Nat.add_zero, Nat.mod_eq_of_lt hnext64]
    rw [hstep]
    exact ih (a + 1) _ (by omega) hnext

/-- In a group of at most 64, the mask the program computes is the
specification's. -/
theorem chainMaskU64_toNat (G : Group) (l : Nat) (m : UInt64)
    (hsize : G.size ≤ 64) (hl : l < G.size) (h : chainMaskU64 G l = some m) :
    m.toNat = chainMask G l := by
  by_cases hsh : l + 1 < 64
  case neg =>
    rw [chainMaskU64, ite_eq_right hsh] at h
    cases h
  have hm : m = maskLoopU64 G l G.size 0 <<< UInt64.ofNat (l + 1) := by
    rw [chainMaskU64, ite_eq_left hsh] at h
    exact (Option.some.inj h).symm
  obtain ⟨d, hd⟩ : ∃ d, G.size = l + 1 + d := ⟨G.size - (l + 1), by omega⟩
  have hloop : (maskLoopU64 G l G.size 0).toNat = maskLoop G l G.size 0 := by
    rw [hd]
    exact maskLoopU64_toNat G l d 0 0 (by omega) (by decide)
  have hlt : chainMask G l < 2 ^ 64 :=
    Nat.lt_of_lt_of_le (chainMask_lt G l hl) (Nat.pow_le_pow_right (by omega) hsize)
  have hshift : (UInt64.ofNat (l + 1)).toNat % 64 = l + 1 := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (show l + 1 < 2 ^ 64 by omega),
      Nat.mod_eq_of_lt hsh]
  rw [hm, UInt64.toNat_shiftLeft, hloop, hshift, ← chainMask]
  exact Nat.mod_eq_of_lt hlt

end GroupAuth
