# Lean proof: one signature per group is as sound as one per transaction

A Lean 4 proof that the v2 hash-based key types (`aplane.slhdsa128s.v2`,
`aplane.leansphincs-beta.v2`), which sign once per group per account, give the
same authorization guarantee as per-transaction signing: the model native
accounts and the v1 key types use, with the same signature scheme. The design
is [DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md](../../DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md).

## What is proved

Both theorems prove the same property: **a transaction the chain accepts under
key `K`'s program is one the signer judged under `K`, in that group.** The
program is the plain one or a composed host (`lsig/plainhost`,
`lsig/composeddsa`): overlays, bounds and a cosigner only add conditions after
the signature check, so the property holds for each.

| Theorem | File | Assumptions it uses |
|---|---|---|
| `v1_sound` | `GroupAuth/Soundness.lean` | `Common`, `V1Signer` |
| `v2_sound` | `GroupAuth/Soundness.lean` | `Common`, `V2Chain`, `V2Signer` |
| `testBit_chainMask` | `GroupAuth/Mask.lean` | none |
| `chainMask_lt` | `GroupAuth/Mask.lean` | none |
| `chainMaskU64_toNat` | `GroupAuth/Mask.lean` | none |
| `scan_eq_some` | `GroupAuth/Scan.lean` | none |
| `scan_branch` | `GroupAuth/Scan.lean` | none |
| `v2_assumptions_consistent` | `GroupAuth/Witness.lean` | none |
| `dyn_moves` | `GroupAuth/Witness.lean` | none |
| `mask_clause_needed` | `GroupAuth/Controls.lean` | none |
| `auth_stable_needed` | `GroupAuth/Controls.lean` | none |
| `grouped_needed` | `GroupAuth/Controls.lean` | none |
| `distinct_needed` | `GroupAuth/Controls.lean` | none |
| `size_guard_needed` | `GroupAuth/Controls.lean` | none |
| `v2AcceptsUpTo_max` | `GroupAuth/Controls.lean` | none |

The comparison is in the assumptions. `Common` is what both versions need.
`V2Chain` is what v2 needs beyond it, and `V2Signer` is v2's counterpart of
`V1Signer`. The TEAL signature verifier is the same function in both, so its
soundness, part of `Common.unforgeable`, cancels out.

- **`testBit_chainMask`:** the mask loop, stated over the natural numbers, sets
  bit `j` exactly for each position after the leader from the leader's sender.
- **`chainMask_lt`:** that mask stays below `2 ^ size`.
- **`chainMaskU64_toNat`:** the program's uint64 mask, transcribed from the
  TEAL in `internal/groupauth/groupauth.go`, equals that mask in a group of at
  most 64. See [the mask's width](#the-masks-width).
- **`scan_eq_some`:** the program's scan loop, transcribed from the same TEAL,
  finishes exactly when no earlier transaction from the sender rekeys or
  closes, and leaves its flag set exactly when there is an earlier one.
- **`scan_branch`:** the program's branch on that flag, with the loop replaced
  by what it computes. `v2Accepts_iff` applies it to `v2Accepts`, the form
  `v2_sound` reads. See [the scan loop](#the-scan-loop).
- **`v2_assumptions_consistent`:** a concrete model meets every assumption
  `v2_sound` uses, with an accepted group in which a v2 follower runs. So the
  theorem isn't vacuous. Its TxIDs cover the group only when it carries its
  group ID, as the chain's do.
- **`dyn_moves`:** in that group the authorizers move. An account is rekeyed
  out, one closes, an application moves an account it holds onto the key, two
  accounts run the key's programs, one under a host whose rules read the
  arguments, and a native signer sends between them.
- **The negative controls:** each drops one assumption, keeps every other in
  full, and shows an accepted v2 position the signer never judged.
  - **`mask_clause_needed`:** a signer that judges each leader but not the
    positions in its mask.
  - **`auth_stable_needed`:** a ledger that moves an account onto the key's
    program with no rekey, so a native transaction stands in for the leader.
  - **`grouped_needed`:** an ungrouped group of two. Its first transaction's
    TxID covers that transaction alone, so the message signed for it sent
    alone is accepted inside the group.
  - **`distinct_needed`:** the same transaction twice. One TxID names both
    positions, so a message signed for one position's judgment is accepted at
    the other.
  - **`size_guard_needed`:** a leader that accepts a group of 65 from one
    account. Its uint64 mask leaves out position 64, so a signer that judged
    the leader and every position in the mask leaves 64 unjudged, and the chain
    accepts it. The control's check differs from the program's only in its
    bound (`v2AcceptsUpTo_max`).

No proof uses `sorry` or adds an axiom. `GroupAuth/Axioms.lean` pins the
`#print axioms` output of each theorem in the table with `#guard_msgs`, so
`lake build` fails if one, or anything it rests on, comes to rest on `sorryAx`
or any axiom beyond Lean's standard `propext`, `Classical.choice` and
`Quot.sound`.

## The assumptions

Each is a field of a structure the theorems take as a hypothesis. None is a
global axiom. Each is stated for the one key `K` the theorem is about.

**`Common`, both versions:**

| Field | Stands for |
|---|---|
| `unforgeable` | `K`'s signature scheme is unforgeable and the TEAL verifier is sound: a signature that verifies under `K` is over a message the signer signed with `K`. |
| `txid_cr` | TxIDs are collision resistant over groups that carry their group ID when they hold more than one transaction. A TxID commits to its transaction and, through its `Group` field, to the whole group; an ungrouped transaction's TxID commits to it alone. |

**`V1Signer`:** with `K` the signer signs a TxID only for a position it
judged, in a group that carries its group ID if it holds more than one
transaction. On `/sign` the planner groups every such group (`finalizeGroup`)
or checks the ID it claims (`verifyClaimedGroupID`); a cosigned account's
components check the group they are given
(`canonical.ValidateGroupConsistency`). Any other message it signs with `K` is
no TxID. On a cosigned account
that is the assembly receipt (`hostAssemblyReceiptMessage`), a hash whose
preimage starts with a length prefix, byte `0x00`, where a TxID's starts with
`"TX"`.

**`V2Chain`, v2 only:**

| Field | Stands for |
|---|---|
| `groupMsg_inj` | The group-auth message, `SHA512/256("APLANE_GROUP_AUTH_V1" \|\| txid \|\| uint64_be(mask))`, is collision resistant. The mask is a uint64 in a fixed eight bytes. |
| `progAddr_inj` | Program addresses are collision resistant. |
| `native_not_prog` | No native signature or multisig can be made for a program's address. |
| `prog_not_app`, `native_not_app` | No outer transaction is authorized by an application's account: the address of any application ID, created or not. |
| `auth_stable` | An account's authorizer changes within a group only through a transaction from it with `RekeyTo` set (`ledger/apply/apply.go`, `Rekey`) or `CloseRemainderTo` set, or, when its authorizer is an application's address, through that application's inner transactions (`data/transactions/logic/eval.go`, `authorizedSender`). A close-out deletes the account record, `AuthAddr` included (`ledger/apply/payment.go`). An application's own account is such an account. |

**`V2Signer`:** with `K` the signer signs a group-auth message only over a
leader it judged and a mask of positions it judged (`approvedFollowerMask`),
in a group that carries its group ID as in `V1Signer`.
Any other message it signs with `K` is no group-auth message: the assembly
receipt's preimage starts with byte `0x00`, a group-auth message's with
`"APLANE_GROUP_AUTH_V1"`.

`auth_stable` is the assumption per-transaction signing never needs. A
consensus change that gave another way to change an account's authorizer within
a group would break v2 and not v1. `isApp` counts applications not yet created:
an account rekeyed to an application's address before the creation call that
makes it is then moved by that application.

The group-size bound is not an assumption about the chain. It is the leader's
own check, part of the v2 program the model transcribes.

## Groups

`Env.accepts` is Algorand's acceptance of an atomic group.

- **A group ID on every larger group.** A group of more than one transaction
  carries a group ID, which the chain recomputes from its transactions
  (`data/transactions/checks.go`, `checkTxnGroupID`). A TxID covers the
  `Group` field, so it commits to the whole group. An ungrouped transaction's
  TxID covers it alone, which is why `txid_cr` holds only over groups that
  follow the rule, and `grouped_needed` shows the proof needs it.
  `Group.grouped` also tells a lone transaction sent ungrouped from one sent as
  a group of one: their TxIDs differ.
- **No transaction twice.** The chain refuses a TxID already in the block
  (`ledger/eval/eval.go`, `checkDup`), and `distinct_needed` shows the proof
  needs it.

## The mask's width

The leader's program computes its mask in uint64 arithmetic, which wraps.
`maskLoopU64` and `chainMaskU64` transcribe it, and the leader signs over that
value. `chainMaskU64_toNat` proves it equals the specification's mask,
`chainMask`, in a group of at most 64. Past 64 it does not: the doubling shifts
a follower at position 64 or later out of the mask, and the final shift faults
for a leader at position 63 or later.

The leader refuses a group of more than 16 transactions
(`groupauth.MaxGroupSize`; `maxGroupV2` in `GroupAuth/Chain.lean`), today's
consensus limit, so the mask always fits. The lemma needs only 64, so the check
leaves room. The signer has its own backstop: `checkFollowerMask` refuses a
mask that leaves out a later position from the leader's sender, before any
signature.

`internal/groupauth/mask_lean_test.go` ties the transcription to the TEAL: it
runs the rendered program against a Go copy of `chainMaskU64` for every sender
pattern up to seven positions and a sample of sixteen, and refuses each mask
with one bit flipped. Those groups are within 16, where the uint64 and natural
masks agree. Past 64 the model rests on how the AVM shifts: `shl 1` drops the
top bit, and `opShiftLeft` faults on the final shift when it is 64 or more.
The test also holds `MaxGroupSize` to `maxGroupV2`, 16.

## The scan loop

A v2 program opens with a loop over the positions before its own
(`group_auth_loop`). At each one from its sender it asserts no `RekeyTo`, then
no `CloseRemainderTo`, and sets a flag. With the flag set the program takes the
follower path and accepts; with it clear the transaction is the leader and the
program checks its signature. `scanLoop` and `scan` in `GroupAuth/Scan.lean`
transcribe the loop, and `v2Accepts` is defined through `scan`, as it is
through `chainMaskU64` for the mask. `scan_eq_some` proves what the loop
computes, and `v2Accepts_iff` restates `v2Accepts` with the loop replaced by
it, which is what `v2_sound` reads.

`internal/groupauth/scan_lean_test.go` ties the transcription to the TEAL. It
runs the rendered program against a Go copy of `scan` at every position of
every sender pattern up to four positions, with every combination of rekeys
and close-outs, and of a sample of sixteen. Each position runs twice, with a
signature over its leader's message and with a wrong one, which tells a fault,
a follower and a leader apart.

## The model

- **`Basic.lean`:** transactions (sender, `RekeyTo` set, `CloseRemainderTo`
  set, and an opaque body) and groups as finite lists, with whether they carry
  a group ID.
- **`Mask.lean`:** the leader's mask loop over the natural numbers and in
  uint64, and its theorems.
- **`Scan.lean`:** the scan loop and what it computes.
- **`Chain.lean`:** Algorand's acceptance of a group, and the v1 and v2
  programs, plain or composed. A position's program is `Prog.v1 K host` or
  `Prog.v2 K host`: the signature check, then the host's rules, `Env.hostOk`.
  The v2 check is the program `VerifyTEAL` renders, the size check included.
- **`Soundness.lean`:** the assumptions and the two theorems.
- **`Witness.lean`:** the consistency witness.
- **`Controls.lean`:** the negative controls.
- **`Axioms.lean`:** the pinned axioms.

## The Go signer

That the signer meets `V1Signer` and `V2Signer` is not proved here.

- The TLA+ models `sign_boundary.tla` and `signer_invariants.tla` carry the
  same-sender rule and the order of the gates.
- `group_coverage.tla` carries the mask clause as GC1: whatever the gates
  report, a released signature is over a leader they all judged under its key
  and a mask of positions they all judged under it. That model transcribes
  the code and doesn't check it. The transcription rests on
  `internal/signerapp/signing/follower_mask.go`, the arch test
  `test/arch/follower_mask_provenance_test.go`, unit tests and review. Both
  signing paths build their masks with `approvedFollowerMasks` (`service.go`
  and `host_cosigner.go`), from the positions the gates judged, never from the
  group alone.

## Not covered

- **Cryptography is symbolic.** Hashes are injective and signatures
  unforgeable by assumption, not by a computational reduction to EUF-CMA and
  collision resistance. On paper that reduction is direct.
- **The program's straight-line code.** Both of the v2 program's loops are
  transcribed from the TEAL and run against it. The rest, the branch on the
  scan's flag, the leader's size check and its message, is written into
  `v2Accepts` from the TEAL by hand. The package's tests exercise it
  (`TestScanMatchesLean` each branch, `TestGroupSizeLimit` the size check,
  `TestMessage` the message), but no transcription of it is checked.
- **go-algorand.** `auth_stable` and the acceptance rules are assumptions about
  the node, cited, not proved.
- **The cosigner's once-per-group signature** (`cosigner2`) is not modelled.
  A cosigned host's rules are `Env.hostOk`, which the proof never needs.
- **Other LogicSig programs** stay `Prog.other` and may accept anything.
- **`judged` is per key, group and position**, not per request. The theorems
  say a position was judged in its group, not which request judged it.

Delegated LogicSigs and state proof transactions fit as `Auth.native`. A key
is one aplane key's DSA key pair, generated fresh.

## Building

The toolchain is pinned in `lean-toolchain`. The proof needs only core Lean,
no Mathlib. From the repository root:

```
make formal-lean
```

or, in this directory, `lake build`. A clean build means every proof checks
and every axiom pin holds. To list the axioms a theorem rests on:

```
printf 'import GroupAuth\n#print axioms GroupAuth.v2_sound\n' | lake env lean --stdin
```

CI doesn't build the proof. A PR that changes the code it transcribes or
assumes keeps it in step (`AGENTS.md`, "Formal Models"):

- `internal/groupauth/groupauth.go`, the v2 program and `MaxGroupSize`: its
  two loops have Go copies of their transcriptions in `mask_lean_test.go` and
  `scan_lean_test.go`, which change with them;
- `lsig/composeddsa/composer.go`, `GenerateTEAL`: the signature check before
  the host's rules;
- `internal/signerapp/signing/follower_mask.go`, the mask;
- the group ID on every larger group: `planner.go` (`finalizeGroup`,
  `verifyClaimedGroupID`) and `internal/cosigner/canonical/canonical.go`
  (`ValidateGroupConsistency`);
- what a spending key signs: `execution.go` (`signCryptoKey`) and
  `host_cosigner.go` (`signBaseComponents`, `hostAssemblyReceiptMessage`).
  A new message signed with the key must be told apart from a TxID and a
  group-auth message, or `V1Signer` and `V2Signer` no longer hold.

The traceability rows are GL1 to GL6 in `docs/FORMAL_TRACEABILITY.md`.
