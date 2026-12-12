# Group Signature Coverage Machine-Checkable Model

> Status: TLC checked; the recorded positive run generated 96,496 distinct
> states at depth 2 with no counterexamples (groups of up to three
> positions), and the deep run 2,857,200 at depth 2 (up to four). Five
> expected-failure negative controls must keep producing their
> counterexamples. Four fail on `GC1_SignedOnlyWhatTheGatesJudged`:
> `group_coverage_negative_leader.cfg` (`LeaderJudged = FALSE`) after 48,249
> distinct states at depth 2, `group_coverage_negative_mask.cfg`
> (`MaskFromGates = FALSE`) after 48,705, `group_coverage_negative_key.cfg`
> (`MaskKeepsTheKey = FALSE`) after 48,817, and
> `group_coverage_negative_gates.cfg` (`EveryGate = FALSE`) after 48,255. The
> fifth, `group_coverage_negative_coverage.cfg` (`CoverageCheck = FALSE`),
> fails on `GC2_EveryFollowerJudged` after 48,705 at depth 2.

An account whose first transaction in a group authorizes its later ones (a
group-signing key, or a cosigned account) gets one signature per group, on
that first transaction, the leader. The signature binds the leader's
transaction ID and a follower mask, the later positions from the leader's
sender, and the leader's program refuses it unless the mask is the one it
computes from the group on chain. The mask is therefore the signer's
statement of which of the sender's later transactions it judged. This model
states that the statement is true on both node roles: a released signature
binds only positions every gate judged, and only once every later
transaction from the sender was judged.

The spec lives at [formal/group_coverage.tla](formal/group_coverage.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| GC1 | Every group signature released is over a leader that every gate judged under its key and a mask each of whose positions every gate judged under that key | `GC1_SignedOnlyWhatTheGatesJudged` |
| GC2 | No group signature is released unless every later transaction from its leader's sender was judged by every gate under its key | `GC2_EveryFollowerJudged` |

GC1 is the mask clause the Lean proof assumes: in the
[algorand-group-auth](https://github.com/makman568/algorand-group-auth/tree/f23b13abfe76696f78478ef54c8807553c0bc9f4)
specification, `proof/GroupAuth/Soundness.lean`'s
`PerSenderGroupSigner.signs_approved` (its S1) says the signer signs a
group-auth message only over a leader it approved and a mask of positions it
approved. With the chain holding the group to the mask, GC1 alone gives I11 on
chain. GC2 is the signer's own, layered, statement of I11: it refuses such a
group before any signature is made, where GC1 leaves the refusal to the chain.

## What TLC actually verifies

`Decide` transcribes the step after every gate has passed and before key
use opens, on each node role:

- Signer role: `internal/signerapp/signing/gate.go::runApprovalGates` keeps
  the positions that both `invariant_gate.go::rejectSignerInvariants` and
  the policy (`policyeval.Deny`) report judging, each with the key whose
  policy judged it (`judgedAuthorizers`).
  `follower_mask.go::approvedFollowerMasks` then runs
  `approvedFollowerMask` for every leader: it refuses a leader not judged
  under its key, builds the mask from the later positions from the leader's
  sender judged under that key, and, layered, refuses a mask that leaves
  out a later position from the sender (`checkFollowerMask`). One refusal
  refuses the request.
- Cosigner role: `cosigner_policy.go::runCosignerGates` keeps the positions
  that the invariants, the policy and `external_checks.go::runExternalChecks`
  all report (`judgedByAll`). `cosignerMessages` refuses a leader they did
  not judge, builds the mask from the later positions from its sender they
  judged, and makes the same layered check. `bindCosignerMessages` builds
  every message before it sets any, so one refusal refuses the request.

A group is a sequence of positions, each with a sender (one of two), a key
and the set of gate stages that report judging it. On the signer role the
key is the one the request signs the position with (one of two leading keys,
or none), and the stages are the invariants and the policy. On the cosigner
role the key marks a target the client named, and the stages add the
external checks, which report every position handed to them even when the
document has none. The stages' reports are free, any subset per position:
the claim is that the guards hold whatever the gates report, a stage run
over fewer positions than the others included. A leader is the first
position from its sender that the request signs with a leading key, or, on
a cosigner, the first named target from its sender.

The five constants are the five guards, each load-bearing, confirmed by
mutation:

| Mutation | Result |
|---|---|
| `LeaderJudged = FALSE` (negative control) | GC1 fails: a leader no gate judged is signed |
| `MaskFromGates = FALSE` (negative control) | GC1 fails: the mask is taken from the group, so it matches the leader's on chain and passes the layered check, and the signature reaches a follower no gate judged |
| `MaskKeepsTheKey = FALSE` (negative control) | GC1 fails: on the signer role, a later position from the sender judged under another key's policy enters the leader's mask |
| `EveryGate = FALSE` (negative control) | GC1 fails: a position one stage reports counts as judged, so a follower another stage skipped enters the mask |
| `CoverageCheck = FALSE` (negative control) | GC2 fails: a mask that leaves out a follower a gate skipped is signed. GC1 still holds, checked by hand in a scratch configuration, and the chain refuses the signature |

The same scratch copy confirmed the positive model is not vacuous: it
releases signatures with a non-empty mask on both roles, and two leaders'
signatures for one signer-role request.

## Modeling choices and limits

- The model starts where every gate has passed. A refusal releases nothing,
  and `signer_invariants.tla` orders the gates; neither is repeated here.
- The same-sender rule is not repeated either: `planGroupAuthorization` on
  the signer role (SI8 in `signer_invariants.tla`, GA1 in
  `sign_boundary.tla`) and `ComponentSignPlan.Covered` on the cosigner role
  (BS3 in `bounded_cosigner.tla`). Without it the model admits groups the
  planner refuses, such as a follower that names another key, which is how
  `MaskKeepsTheKey` gets its counterexample. The cosigner's refusal of a
  request that leaves out an earlier transaction from the sender
  (`component.go::prepareComponentSigning`) is not modeled either: a
  position before the leader is outside the mask and outside GC1 and GC2.
- A signer-role position is judged under its own key, the one the request
  signs it with (`judgedAuthorizers` reads `authKeys`), so the leader is
  always judged under its own key when it is judged at all.
  `TestFollowerMasksRefuseAFollowerTheGatesDidNotJudge` also refuses a
  leader recorded under another key, which the model cannot express.
- The approval binding that keeps the signer role's judged positions for
  the plan the operator approved (`approval_binding.go::bindApproval`, and
  its check before the masks are built) is a Go-level contract
  (`TestApprovalBindingRefusesUnapprovedAndChangedGroups`), as is what the
  gates record as they pass (`TestApprovalGatesRecordWhatTheyJudged`).
- The mask's filter on the leader's sender is not a guard here: a judged
  position from another sender in the mask breaks neither property, and the
  chain refuses the signature.
- The mask's encoding as a uint64 and the leader's group-size check are the
  spec's Lean proof's (GL2).
- The masks are built before key use opens, and a refusal opens none; key
  uses are `key_use_lock.tla`'s subject. The messages' cryptography is not
  modeled.

## How to check

```sh
make formal-test
make formal-test-deep
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/group_coverage.cfg \
  docs/formal/group_coverage.tla
java -jar tla2tools.jar -config docs/formal/group_coverage_negative_leader.cfg \
  docs/formal/group_coverage.tla
java -jar tla2tools.jar -config docs/formal/group_coverage_negative_mask.cfg \
  docs/formal/group_coverage.tla
java -jar tla2tools.jar -config docs/formal/group_coverage_negative_key.cfg \
  docs/formal/group_coverage.tla
java -jar tla2tools.jar -config docs/formal/group_coverage_negative_gates.cfg \
  docs/formal/group_coverage.tla
java -jar tla2tools.jar -config docs/formal/group_coverage_negative_coverage.cfg \
  docs/formal/group_coverage.tla
```
