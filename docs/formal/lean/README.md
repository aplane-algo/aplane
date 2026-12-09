# Lean proof: one signature per group is as sound as one per transaction

A Lean 4 proof that the v2 hash-based key types (`aplane.slhdsa128s.v2`,
`aplane.leansphincs-beta.v2`), which sign once per group per account, give the
same authorization guarantee as per-transaction signing: the model native
accounts and the v1 key types use, with the same signature scheme. The design
is [DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md](../../DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md).

## What is proved

Both theorems prove the same property: **a transaction the chain accepts under
key `K`'s program is one the signer judged under `K`, in that group.**

| Theorem | File | Assumptions it uses |
|---|---|---|
| `v1_sound` | `GroupAuth/Soundness.lean` | `Common`, `V1Signer` |
| `v2_sound` | `GroupAuth/Soundness.lean` | `Common`, `V2Chain`, `V2Signer` |
| `testBit_chainMask` | `GroupAuth/Mask.lean` | none |
| `chainMask_lt` | `GroupAuth/Mask.lean` | none |
| `v2_assumptions_consistent` | `GroupAuth/Witness.lean` | none |
| `mask_clause_needed` | `GroupAuth/Witness.lean` | none |

The comparison is in the assumptions. `Common` is what both versions need.
`V2Chain` is what v2 needs beyond it, and `V2Signer` is v2's counterpart of
`V1Signer`. The TEAL signature verifier is the same function in both, so its
soundness, part of `Common.unforgeable`, cancels out.

- **`testBit_chainMask`:** the mask loop, transcribed from the TEAL in
  `internal/groupauth/groupauth.go`, sets bit `j` exactly for each position
  after the leader from the leader's sender.
- **`chainMask_lt`:** the mask stays below `2 ^ size`. In a group of at most 16,
  the TEAL uint64 arithmetic never wraps or overflows, so the natural numbers in
  the model are the program's values.
- **`v2_assumptions_consistent`:** a concrete model meets every assumption
  `v2_sound` uses, with an accepted group in which a v2 follower runs. So the
  theorem isn't vacuous.
- **`mask_clause_needed`:** a negative control. With the signer allowed to sign
  a mask naming a position it never judged, and everything else unchanged, the
  chain accepts an unjudged follower. So `v2_sound` depends on the signer
  building the mask from what it judged.

No proof uses `sorry` or adds an axiom. `#print axioms` lists only Lean's
standard `propext`, `Classical.choice` and `Quot.sound`.

## The assumptions

Each is a field of a structure the theorems take as a hypothesis. None is a
global axiom.

**`Common`, both versions:**

| Field | Stands for |
|---|---|
| `unforgeable` | The signature scheme is unforgeable and the TEAL verifier is sound: a signature that verifies under `K` is over a message the signer signed with `K`. |
| `txid_cr` | TxIDs are collision resistant. A TxID commits to its transaction and, through its `Group` field, to the whole group. |

**`V1Signer`:** the signer signs a TxID with a v1 key only for a position it
judged.

**`V2Chain`, v2 only:**

| Field | Stands for |
|---|---|
| `groupMsg_inj` | The group-auth message, `SHA512/256("APLANE_GROUP_AUTH_V1" \|\| txid \|\| uint64_be(mask))`, is collision resistant. |
| `progAddr_inj` | Program addresses are collision resistant. |
| `native_not_prog` | No native signature or multisig can be made for a program's address. |
| `prog_not_app`, `native_not_app` | No outer transaction is authorized by an application's account. |
| `auth_stable` | An account's authorizer changes within a group only through a transaction from it with `RekeyTo` or `CloseRemainderTo` set, or while an application holds it. A close-out deletes the account record, `AuthAddr` included (`ledger/apply/payment.go`), and an application can rekey only an account already rekeyed to it. |

**`V2Signer`:** with a v2 key the signer signs only group-auth messages, over
a leader it judged and a mask of positions it judged (`approvedFollowerMask`).

`auth_stable` is the assumption per-transaction signing never needs. A
consensus change that gave another way to change an account's authorizer within
a group would break v2 and not v1.

## The model

- **`Basic.lean`:** transactions (sender, `RekeyTo` set, `CloseRemainderTo`
  set, and an opaque body) and groups as finite lists.
- **`Mask.lean`:** the leader's mask loop and its two theorems.
- **`Chain.lean`:** Algorand's acceptance of a group. No transaction appears
  twice, every position's program or native signature accepts it, and its
  authorizer is its sender's authorizer in the state the earlier positions
  leave. It also defines the v1 program and the v2 program as `VerifyTEAL`
  renders it.
- **`Soundness.lean`:** the assumptions and the two theorems.
- **`Witness.lean`:** the consistency witness and the negative control.

## Not covered

- **Cryptography is symbolic.** Hashes are injective and signatures
  unforgeable by assumption, not by a computational reduction to EUF-CMA and
  collision resistance. On paper that reduction is direct.
- **The scan loop.** The v2 program's loop over earlier transactions is modelled
  as the predicate it computes. Only the mask loop is transcribed from the TEAL.
- **go-algorand.** `auth_stable` and the acceptance rules are assumptions about
  the node, cited, not proved.
- **The Go signer.** That it meets `V1Signer` and `V2Signer` rests on the TLA+
  models (`sign_boundary.tla`, `signer_invariants.tla`), the arch test
  `test/arch/follower_mask_provenance_test.go`, tests and review.
- **The cosigner's once-per-group signature** (`cosigner2`) is not modelled.

## Building

The toolchain is pinned in `lean-toolchain`. The proof needs only core Lean,
no Mathlib.

```
cd docs/formal/lean
lake build
```

A clean build means every proof checks. To list the axioms each theorem rests
on:

```
printf 'import GroupAuth\n#print axioms GroupAuth.v2_sound\n' | lake env lean --stdin
```
