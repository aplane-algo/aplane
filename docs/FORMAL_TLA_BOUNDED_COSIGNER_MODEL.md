# Bounded Cosigner Machine-Checkable Model

> Status: TLC checked over every abstract input combination; the recorded run
> generated 17,022,976 distinct reachable states at depth 4 and found no
> counterexamples for `Safety`. The normal configuration exhausts the model's
> full finite state space, so no deep configuration exists for this module.
> Expected-failure negative controls
> [formal/bounded_cosigner_negative_cosigned.cfg](formal/bounded_cosigner_negative_cosigned.cfg)
> (`BS3_CosignedAuthoritiesVerified` violated at 16,822,382 states, depth 3),
> [formal/bounded_cosigner_negative_uncosigned.cfg](formal/bounded_cosigner_negative_uncosigned.cfg)
> (`BS2_UncosignedPathWithoutCosigner` violated at 16,977,278 states, depth 4),
> [formal/bounded_cosigner_negative_passthrough.cfg](formal/bounded_cosigner_negative_passthrough.cfg)
> (`A8_PassthroughTxidBound` violated at 16,789,632 states, depth 3),
> [formal/bounded_cosigner_negative_coverage.cfg](formal/bounded_cosigner_negative_coverage.cfg)
> (`BS3_CosignedAuthoritiesVerified` violated at 16,991,470 states, depth 4),
> and
> [formal/bounded_cosigner_negative_follower.cfg](formal/bounded_cosigner_negative_follower.cfg)
> (`BS3_CosignedAuthoritiesVerified` violated at 16,989,678 states, depth 4)
> are recorded in `formal/metrics.json`.

This model checks the first-party client's stage order and the security-bearing
final acceptance boundary of the `cosigned2` choreography, and the passthrough
binding (A8) it took over from the retired cosigned assembly model. First-party
orchestration releases an ordinary base signature, requests the
cosigner only after signer policy and operator approval, and then uses the
shared `/sign/assemble` route, whose targets are all bounded-cosigner targets,
to derive and place the declared arguments.

A cosigned account's target takes one of three paths: spend, cosigned rekey
(the account's declared spending-key rekey), or listed rekey (a rekey to an
address on the account's rekey-to list). Which paths require the cosigner comes
from the account's `host.cosigner.required_on`, modeled by `spendCosigned`:
`CosignedPath(i)` is always `{"cosigned_rekey"}`, plus `"spend"` when
`spendCosigned` is `TRUE`. A listed rekey never takes the cosigner: the list is
the owner's standing statement. A path outside `CosignedPath(i)` needs the
spending key and its required derived arguments (Merkle proof for a bounded
spend, list proof for a listed rekey) and never the cosigner. The
signer's base component names the path, and the client asks the cosigner only
when that path is in `required_on`. The client's choices are inputs here: whether it asks the
cosigner (`askCosigner`) and whether it presents a signature it holds
(`presentCosigner`). A client that asks, skips, or drops wrongly is in the state
space, and assembly, which decides the path again from the canonical
transaction, must catch it. Assembly sees only what is presented: it cannot tell
whether a client asked the cosigner about an uncosigned path and dropped the
answer. That the first-party client never asks is a client property, pinned by
`TestBoundedCosignerSimulateUsesUserFirstChoreography`.

The cosigner signs once per group per account (contract `cosigner2`): its
signature binds the leader's transaction ID, and only the account's first
transaction in the group, the leader, carries it. The modeled target has a role,
leader or follower. A follower rests on its leader's signature, so assembly
admits one on a cosigned path only when spends need the cosigner, since its
leader, a spend, then checked it (`RefuseUnledFollower`). The client names each
target it asks the cosigner about (`named`); one it leaves out still rides on
the signature, so the cosigner judges every transaction from a target's sender
(`CoverSameSender`, `prepareComponentSigning`'s `Covered`). Since 2026-12-06
the node also takes the leader from the first named target and refuses a
request that leaves out an earlier transaction from the sender; the model's one
target doesn't carry that refusal, which is a model-extension candidate. Since
the same day the signature also binds the leader's follower mask, built from
the positions every gate reports judging (`bindCosignerMessages`), so a later
transaction from the sender that a gate skipped fails on chain, and the node
refuses before signing when the mask leaves one out. The model's one target has
no later position from its sender either, so that binding is
`group_coverage.tla`'s, on the cosigner role: a signature is released only when
every position after the leader from its sender was judged by every gate, with
a gate that skips a follower among its negative controls.

BS1 is an orchestration property, not a cosigner-endpoint authorization claim.
The cosigner endpoint does not receive or verify the prior base component, and a
direct client may request a cosigner component first. Such a component cannot
produce spend output without the independently verified base authority modeled
by BS3.

The spec lives at [formal/bounded_cosigner.tla](formal/bounded_cosigner.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| BS1 | In the modeled first-party flow, user policy, approval, and base release precede the cosigner request | `BS1_UserFirst` |
| BS2 | A path outside `CosignedPath(i)` (a listed rekey, or a spend when `~spendCosigned`) outputs with the receipt, the base signature and its required derived arguments, and with no cosigner signature presented | `BS2_UncosignedPathWithoutCosigner` |
| BS3 | Output on a path in `CosignedPath(i)` requires a valid assembly receipt plus valid base and cosigner authorities, the cosigner's policy judging this transaction whether or not the client named it, and, for a follower, spends needing the cosigner | `BS3_CosignedAuthoritiesVerified` |
| BS4 | Exact target coverage and path-valid argument sources gate output | `BS4_DeclaredArgumentsOnly` |
| BS5 | Canonical transaction bytes remain bound | `BS5_CanonicalGroupBound` |
| A8 | Passthrough bytes are kept only with the canonical entry's txid, a signature, and no locally held cosigned path (or unclassifiable locally held cosigned transaction) | `A8_PassthroughTxidBound` |
| BS6 | Invalid or signer-gate-rejected paths cannot output | `BS6_InvalidNeverOutputs` |
| BS7 | Failure returns no partial group | `BS7_AtomicOutput` |

## What TLC actually verifies

`Init` enumerates every combination of path (spend, cosigned rekey, listed
rekey or invalid), the target's role (leader or follower), whether the client
named it to the cosigner, whether spend is cosigned (`spendCosigned`), finalized-plan and classification outcomes, signer policy
and approval decisions, assembly-receipt validity, signature validity, whether
the client asks the cosigner and presents its signature, the cosigner's policy, metadata stability, exact
target coverage, argument-source/path-mask validity, derived-argument success
(the Merkle proof on a spend, the list proof on a listed rekey), the three
passthrough checks (decoded txid, signature present, and `~ptLocalCosignedPath`
standing for the fail-closed `rejectLocalCosignedPassthrough` helper), and
canonical-byte binding. TLC checks 17,022,976 distinct states,
depth 4, with no counterexample (`formal/metrics.json`). The paths are the same
on a bounded host (`bounded2`, or `bounded3`, whose key registrations classify
onto the spend path) and a plain host: the host decides only which transactions
classify onto which path, which `classified` abstracts.

TLC then explores the real stage order:

```text
planned -> base_released -> cosigner_released -> output
                         \------------------------^   (no cosigner asked)
       \-> rejected
```

The transition predicates transcribe the relevant decision boundaries in
`internal/engine/cosigned/submit.go` and
`internal/signerapp/signing/host_cosigner.go`. Unlike the one-shot assembly
models, the state graph checks that the first-party orchestration's cosigner
transition is not reachable before a successful base release. It does not model arbitrary direct calls to
the cosigner endpoint.

The base gate also includes the approval-binding check
(`signing/approval_binding.go::checkApprovalBinding`): after approval and before
any component is produced, the signer refuses a plan that differs
from the one the approval covered. It is one more fail-closed conjunct inside
`BaseGate` and needs no separate state.

Validation outcomes are intentionally abstract booleans. The model checks that
the implementation consumes each outcome at the correct gate; it does not
prove Falcon, Ed25519, SLH-DSA or leanSPHINCS cryptography, msgpack canonicalization, Merkle proof construction,
or generated TEAL.

## Mutation expectations

- Allowing `CosignerStep` from `planned` violates `BS1_UserFirst`.
- Removing the receipt conjunct or either signature conjunct from
  `AssembleStep` violates `BS3_CosignedAuthoritiesVerified`.
- Removing `AssembleStep`'s refusal of a presented cosigner signature on a
  path outside `CosignedPath(input)` (`ForbidUncosignedCosigner = FALSE`,
  [formal/bounded_cosigner_negative_uncosigned.cfg](formal/bounded_cosigner_negative_uncosigned.cfg)),
  or its derived-argument conjunct, violates
  `BS2_UncosignedPathWithoutCosigner`; removing its cosigner conjunct on a
  path in `CosignedPath(input)` (`CheckCosignedSig = FALSE`,
  [formal/bounded_cosigner_negative_cosigned.cfg](formal/bounded_cosigner_negative_cosigned.cfg))
  violates `BS3_CosignedAuthoritiesVerified`. Both negative controls are
  checked on every `make formal-test` run.
- Letting the cosigner judge only the targets a request names
  (`CoverSameSender = FALSE`,
  [formal/bounded_cosigner_negative_coverage.cfg](formal/bounded_cosigner_negative_coverage.cfg))
  violates `BS3_CosignedAuthoritiesVerified`: a transaction the client left out
  outputs on a verdict about the others.
- Admitting a cosigned follower when spends don't need the cosigner
  (`RefuseUnledFollower = FALSE`,
  [formal/bounded_cosigner_negative_follower.cfg](formal/bounded_cosigner_negative_follower.cfg))
  violates `BS3_CosignedAuthoritiesVerified`: a cosigned rekey after a spend
  rests on a leader that checked no cosigner signature.
- Removing source-layout, coverage, or byte-binding conjuncts violates BS4 or
  BS5.
- Removing any one of the three passthrough conjuncts (decoded txid, signature
  present, or `~input.ptLocalCosignedPath`) violates `A8_PassthroughTxidBound`.
  The decoded-txid and signature-present mutations were run on 2026-11-08, when
  A8 moved here, and violate `Safety`. Dropping `~input.ptLocalCosignedPath`
  (`ForbidLocalCosignedPassthrough = FALSE`,
  [formal/bounded_cosigner_negative_passthrough.cfg](formal/bounded_cosigner_negative_passthrough.cfg))
  is checked on every `make formal-test` run; the fail-closed refusal of an
  unclassifiable transaction inside `rejectLocalCosignedPassthrough` is pinned
  by `TestRejectLocalCosignedPassthrough`.
- Setting output on a failed branch violates BS6 or BS7.

The checked model passes its standard exhaustive run.

## Modeling choices and limits

- The cosigner's signature is one per sender, and assembly verifies that same
  signature on each of the sender's targets, so `cosignerSig` and `Presented`
  stand for it on a follower as on its leader. That only the leader carries it
  on chain, and that a follower's program scans for the leader and refuses after
  an earlier rekey or close-out, is checked in Go and the interpreter
  (`TestCosignedGroupsRestOnTheLeader`, `TestRekeysOnlyCosignedRekeyStandsAlone`).
- BS3's follower conjunct restates assembly's guard rather than deriving that
  the leader checked a signature, so its negative control shows the guard is
  present, not why it is needed. The program side of that argument is the
  interpreter's (`TestRekeysOnlyCosignedRekeyStandsAlone` runs the follower
  against the program).
- `coverage` stands for the cosigner judging every transaction from a target's
  sender. The user signer's same-sender coverage at base components and at
  assembly is modeled as SI8 in `signer_invariants.tla`, not here.
- Validation outcomes are group-wide: a false value means at least one target
  failed. Concrete duplicate, missing-index, and per-target signature cases
  remain in Go tests. The model deliberately has no target-count input because
  it would only duplicate identical abstract states without adding a
  per-target invariant.
- `sourceLayout` abstracts the complete bounded slot contract: base,
  derived/runtime, and cosigner sources plus their path masks. The Go
  implementation and compiler tests verify the concrete order and slot sizes.
- The bounded assembly receipt is an abstract boolean. The code mints a
  receipt signed by the spending key (the account's base: Falcon-1024, Ed25519, SLH-DSA-SHA2-128s or leanSPHINCS)
  when it releases the base component on any of the three paths, and verifies
  it against the spending public key during assembly, before checking the
  cosigner signature or placing any argument; `receipt` abstracts that whole
  verification, including the metadata-hash and runtime-argument binding
  checked concretely by `TestHostAssemblyReceiptBindsRuntimeAndMetadata`.
- The external-admin branch (the signer's admin partial plus offline completion)
  was removed with the admin key; BS2 now covers paths outside
  `CosignedPath(i)` (listed rekeys, and spends when `~spendCosigned`) in its
  place. Paths outside `required_on` may also be signed directly through
  ordinary `/sign`; this choreography still accepts them too.
- The cosigner node does not know a target's path; it applies its own policy
  (`reject_rekey`, `rekey_policy`) to whatever it is asked. `cosignerPolicy`
  abstracts that verdict for every path.
- Liveness is not claimed. Cosigner and approval availability fail closed; the
  model is concerned with what may be released, not eventual completion.

## Cosigned-flow properties checked in Go

These invariants came from the cosigned signing model, retired with the
dedicated cosigned account in phase 5 of the account overlays; they describe
code the cosigned flow (`cosigned2`) keeps. A8 is now machine-checked above.
A1, A3, A6, A7 and A14 described the dedicated account's user component and
its assembly, and were retired with it; BS3 and BS5 cover what assembly checks
in their place. Anchors are in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).

- **A2, direct signing rejects witness keys and cosigned paths.** `/sign`
  refuses a witness key, which signs only cosigner components through
  `/sign/component`, and any plan containing a host target whose path is in
  `host.cosigner.required_on`, which signs only through the cosigned flow. A
  cosigned account's paths outside `required_on` (rekey-only spends and listed
  rekeys) may be signed directly through `/sign`.
- **A4, cosigner policy before key load.** Cosigner-role component signing
  resolves and evaluates the requested witness key's policy (its own document,
  else the cosigner default) before loading the private key; with no policy
  snapshot loaded it fails closed.
- **A5, a component selector validates the key class.** A Witness Key ID loads
  only a cosigner key whose stored key type, category, selector and
  public/private pair agree.
- **A8, passthrough bytes stay bound to their group entry.** Assembly keeps
  passthrough signed bytes only when their decoded transaction ID equals the
  canonical entry's, a signature is present, and the effective signer (sender,
  or AuthAddr when rekeyed) is not a locally held cosigned account on a path in
  `host.cosigner.required_on` (failing closed if classification fails).
  Locally held uncosigned paths (rekey-only spends and listed rekeys signed via
  `/sign`) are admitted as passthrough.
- **A9, endpoint mapping is routing, not trust.** `/keys` resolves an
  operation-scoped route only; every required witness key needs exactly one live
  configured endpoint, with no implicit primary-signer fallback. Security still
  comes from assembly (BS3) and the on-chain program.
- **A10, component signatures are opaque to the client.** The client collects
  and forwards component signatures without verifying them, and does not link
  the verification primitives (`cmd/apshell` is pinned off
  `internal/sigconstruction/verify` and the Falcon libraries).
- **A11, the component response shape is exact.** One component per requested
  target, no unexpected or duplicate indices, the expected scheme, and on a
  base component the path it names.
- **A12, endpoint sync is atomic around hard failures.** Discovery writes no
  persisted routing state; failed endpoints contribute no routes, and usable
  results must still cover every required witness key uniquely.
- **A13, node role gates key classes.** A signer node refuses witness private
  keys; a cosigner node refuses spending keys, cosigned accounts included.
  Conflicting inventory fails closed for the whole node.
- **A15, clients route on versioned signing-flow metadata.** The cosigned
  choreography is `cosigned2`, frozen: a change mints a new label. Clients take
  `""` down the plain `/sign` path, a bounded account without a cosigner
  included, `cosigned2` through component orchestration and `rotating1` through
  the rotating flow, and refuse any other label, `cosigner1` and `bounded1`
  included, before any component request.

## How to check

```sh
make formal-test
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/bounded_cosigner.cfg \
  docs/formal/bounded_cosigner.tla
```

## Linking back

- Architecture: [ARCH_COSIGNED.md](ARCH_COSIGNED.md#corridor-v1),
  [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md), and
  [ARCH_COSIGNED.md](ARCH_COSIGNED.md).
- Traceability: BS1-BS7, A2, A4, A5, A8-A13 and A15 in
  [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).
- Concrete tests: `internal/signerapp/signing/host_cosigner_test.go`,
  `internal/engine/cosigned/submit_test.go`, and
  `internal/engine/cosigned/simulate_submit_test.go`.
