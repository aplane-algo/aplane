import GroupAuth.Controls

/-!
# The axioms each theorem rests on

Each pin fails the build if its theorem, or anything it rests on, comes to
rest on `sorryAx` or any other axiom, such as the one `native_decide` adds.
Only Lean's standard `propext`, `Classical.choice` and `Quot.sound` appear.
The pinned theorems are the README's table.
-/

namespace GroupAuth

/-- info: 'GroupAuth.v1_sound' depends on axioms: [propext] -/
#guard_msgs in
#print axioms v1_sound

/-- info: 'GroupAuth.v2_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms v2_sound

/-- info: 'GroupAuth.testBit_chainMask' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms testBit_chainMask

/-- info: 'GroupAuth.chainMask_lt' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms chainMask_lt

/-- info: 'GroupAuth.chainMaskU64_toNat' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms chainMaskU64_toNat

/-- info: 'GroupAuth.scan_eq_some' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms scan_eq_some

/-- info: 'GroupAuth.scan_branch' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms scan_branch

/-- info: 'GroupAuth.Witness.v2_assumptions_consistent' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms Witness.v2_assumptions_consistent

/-- info: 'GroupAuth.Witness.dyn_moves' depends on axioms: [propext] -/
#guard_msgs in
#print axioms Witness.dyn_moves

/-- info: 'GroupAuth.Controls.mask_clause_needed' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms Controls.mask_clause_needed

/-- info: 'GroupAuth.Controls.auth_stable_needed' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms Controls.auth_stable_needed

/-- info: 'GroupAuth.Controls.grouped_needed' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms Controls.grouped_needed

/-- info: 'GroupAuth.Controls.distinct_needed' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms Controls.distinct_needed

/-- info: 'GroupAuth.Controls.size_guard_needed' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Controls.size_guard_needed

/-- info: 'GroupAuth.Controls.v2AcceptsUpTo_max' depends on axioms: [propext] -/
#guard_msgs in
#print axioms Controls.v2AcceptsUpTo_max

end GroupAuth
