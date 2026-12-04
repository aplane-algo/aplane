# Formal Transaction Planning Model

> Status: precise English model, not machine-checked.
> This document formalizes the current transaction planning and signing-boundary
> semantics described by APlane's architecture docs.
> Invariant status (implemented / intended / deferred / etc.) is tracked in
> [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).

## Sources

Normative inputs:

- [ARCH_SIGNING.md](ARCH_SIGNING.md): request modes, group canonicalization,
  pre-grouped immutability, dummies, fee adjustment, and response alignment.
- [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract): `/plan` and `/sign`
  contract surface.
- [ARCH_POLICY.md](ARCH_POLICY.md#verdict-model) and
  [ARCH_STORE.md](ARCH_STORE.md): approval/policy compatibility, lifecycle,
  and signing-authority contracts.
- [ARCH_POLICY.md](ARCH_POLICY.md): policy verdict precedence and snapshot
  semantics.
- [ARCH_NETWORKS.md](ARCH_NETWORKS.md): transaction `GenesisHash` resolution for
  policy and planning.
- [FORMAL_POLICY_MODEL.md](FORMAL_POLICY_MODEL.md): policy precedence semantics
  applied after planning.
- [FORMAL_SIGNING_AUTHORITY_MODEL.md](FORMAL_SIGNING_AUTHORITY_MODEL.md):
  sign-mode authority requirements.
- [FORMAL_APPROVAL_COORDINATOR_MODEL.md](FORMAL_APPROVAL_COORDINATOR_MODEL.md):
  approval termination and fail-all semantics.

This model intentionally stays below the full daemon and above concrete Go code.
It describes what must be true of accepted transaction-planning and signing
requests, not how every byte parser or goroutine implements it.

## Notation

Pseudo-formal snippets in this document are relational pseudocode. `Reject(...)`
means no successful result exists for that input. `Sign(...) = signed` means the
request completed successfully with result `signed`.

## Abstract Objects

### Transaction

`Txn` is an Algorand transaction after successful decoding. The model observes:

- `group_id`
- `genesis_hash`
- `genesis_id`
- `sender`
- `auth_address`, as resolved for signer-owned signing work
- `fee`
- transaction fields relevant to warnings and policy, such as rekey, close,
  clawback, amount, asset ID, note, and lease

The model treats msgpack decoding, transaction ID calculation, and Algorand
signature verification as external primitives.

### Request Entry

Every request entry has exactly one mode:

| Mode | Fields | Meaning |
|------|--------|---------|
| `sign` | `auth_address` and `txn_bytes_hex` | signer-controlled slot that may be signed by this signer |
| `passthrough` | `signed_txn_hex` | already-signed slot preserved by this signer |
| `foreign` | `txn_bytes_hex` without `auth_address`; optional `lsig_resources` or native `pq_scheme` | context slot owned by another signer |

Invalid field combinations reject before planning starts.

### Request

`Request` is the ordered list of request entries plus endpoint metadata such as
`request_id`. Request entry order is the caller's intended group order before
server-added dummy slots.

### Planning Snapshot

`PlanningSnapshot` contains the stable runtime data needed for one planning
attempt:

- product-runtime key metadata,
- key metadata needed to classify signer-owned slots and LogicSig budgets,
- network genesis-hash resolver,
- dummy transaction template and size/budget rules,
- fee-pooling rules,
- policy snapshot for `/sign` policy phases.

For plan/sign parity, two snapshots are equivalent only when all values that can
affect planning are equal, including key metadata, LogicSig budget inputs, dummy
template fields, fee-pooling rules, network resolver, and group construction
rules.

The snapshot abstracts over locks and reload mechanics. Policy snapshot
semantics are modeled separately; runtime lock and reload behavior remains a
Go-level contract.

### Planned Group

`PlannedGroup` is the finalized unsigned group after successful planning:

- caller-requested transactions in finalized order,
- any server-added dummy transactions appended to the group,
- final group IDs,
- final fees,
- slot class for each finalized position (one of `sign`, `passthrough`,
  `foreign`, or `dummy`); the first three classes carry the request's
  `Mode` value verbatim, the fourth marks server-added positions,
- `RequestToFinalized`, a total mapping from each caller request index to the
  corresponding finalized group index,
- `FinalizedToRequest`, a partial inverse for finalized positions that came
  from caller request entries,
- mutation metadata such as dummies added, fees changed, group ID changed,
  passthrough count, and foreign count.

Server-added dummy positions are appended after caller request positions and
have no request index. Therefore:

```text
FinalizedIndex(i) = RequestToFinalized[i]
RequestIndex(j) = FinalizedToRequest[j] when j is not a dummy position
```

`/plan` returns the finalized unsigned transaction bytes from this object.
`/sign` uses this same object as its pre-approval, pre-signing input.

## Endpoint Abstraction

Define:

```text
Plan(snapshot, request)                          -> PlannedGroup | Reject
Sign(snapshot, request, approval_result)         -> SignedGroup  | Reject
ClientSimulate(snapshot, request, approval_result, algod) -> SimulateResult | Reject
```

`Sign` is decomposed as:

```text
planned   = Plan(snapshot, request)
decision  = PolicyAndApproval(snapshot.policy, planned, approval_result)
signed    = ExecuteSigning(snapshot, planned, decision)
```

`ClientSimulate` is decomposed as:

```text
if algod is unavailable: reject                           // before signing
signed = Sign(snapshot, request, approval_result)         // ordinary executable path
result = AlgodSimulate(algod, signed)                     // exact returned bytes
```

The signer has no simulation transition. It cannot distinguish
`ClientSimulate` from a caller that invokes `Sign` and later submits, stores, or
discards the result.

`Plan` performs group building only. It does not approve a request, produce
signatures, or assemble final LogicSig authorizations. `/plan` may still require
unlocked signer metadata because selected-path LogicSig resource calculation
depends on key metadata.

`Plan` is deterministic for a fixed request and equivalent planning snapshot:

```text
EquivalentSnapshot(s1, s2) =>
  Plan(s1, request) = Plan(s2, request)
```

Any dummy transaction generated by planning must be a deterministic function of
the request and planning snapshot. The model excludes random nonces, wall-clock
timestamps, or other ambient process state from dummy generation.

### Cross-Endpoint Snapshot Divergence

`/plan` and `/sign` arrive as separate HTTP requests and therefore observe
separate planning snapshots `s_plan` and `s_sign`. The model does not require
the caller to prove `EquivalentSnapshot(s_plan, s_sign)`; instead it requires
that `/sign` re-plans against its own snapshot and uses *that* result for
policy, approval, and signing. A `/sign` request that observed a tighter
policy or a different runtime lock state since `/plan` may therefore reject,
require review, or produce different mutation metadata even when the
caller-supplied request bytes are byte-identical to the earlier `/plan` call.
There is no caller-presented "plan token" that binds a `/plan` snapshot into
a later `/sign`.

Plan/sign planning parity (I4) is therefore a property of equivalent snapshots,
not a property of separate HTTP calls. Implementations may not skip `/sign`'s
own planning step.

## Planning Rules

### Mode Validation

1. Every entry must classify as exactly one of `sign`, `passthrough`, or
   `foreign`.
2. Passthrough and foreign entries must not appear in the same request.
3. All-foreign requests reject because the signer has no managed work to
   perform.
4. Sign-mode entries must resolve to signer-managed signing authority.
5. Foreign entries are never signer-owned work, even when they participate in
   planning context.
6. A sign-mode entry for a key whose key type is native (ed25519 or
   native PQ) must not carry `lsig_args`: a native key takes no runtime
   arguments, and planning refuses the request with 400 rather than signing
   with them dropped (`verifySignableKeys`). `sign_boundary.tla` carries no
   arguments, so this is checked by Go tests, not modeled.

### Decode and Network Validation

1. Sign and foreign entries decode unsigned transaction bytes from
   `txn_bytes_hex`.
2. Passthrough entries decode signed transaction bytes from `signed_txn_hex`.
   The bytes must be canonical and carry an authorization: a signature, a
   multisig, a LogicSig, or a native PQ signature.
3. Decode failures reject, and so does a passthrough with no authorization.
4. Every transaction must resolve through the configured `GenesisHash` network
   resolver.
5. All transactions in one request must have the same `GenesisHash`.
6. `GenesisID` is display and diagnostic data only; it is not the authority for
   planning or policy network lookup.

### Pre-Grouped Immutability

1. A request with a pre-existing group ID is immutable.
2. Immutable requests must preserve transaction order, fees, and group IDs.
3. If an immutable request would require dummy insertion, fee adjustment, or
   group-ID recomputation, planning rejects.
4. Passthrough requests require a pre-formed group shape because existing
   signatures would be invalidated by mutation.

### Ungrouped Canonicalization

For accepted ungrouped requests:

1. The server determines the finalized group shape.
2. Consensus-specific LogicSig resources are computed for sign-mode entries
   and for foreign entries that provide `lsig_resources`.
3. Required dummy transactions are generated deterministically from the request
   and planning snapshot, then appended to the finalized group.
4. Dummy insertion that would exceed Algorand group-size limits rejects.
5. Fees are adjusted or pooled according to the finalized group.
6. The group ID is computed over the finalized unsigned transactions.
7. `RequestToFinalized` maps every original request position to its finalized
   group position.
8. Mutation metadata records every dummy, fee, or group-ID change.

Single ungrouped requests with no additional LogicSig resource requirement may remain
ungrouped, matching the current transaction-flow contract.

A `presign-plan` plugin group reaches the signer as exactly this foreign-entry
case: the plugin-owned slots arrive as `foreign` entries carrying
`lsig_resources` for LogicSigs or `pq_scheme` for native PQ, so they
contribute to the resource plan but are never signed
by this signer (see
Signing Output Rules). The plugin's own signing of those slots, and the fully
`pregrouped-signed` all-plugin path that bypasses the signer entirely, are out
of scope here; their trust boundary is modeled in
[FORMAL_PLUGIN_SIGNING_MODEL.md](FORMAL_PLUGIN_SIGNING_MODEL.md).

## Policy and Approval Boundary

Planning precedes policy and approval for `/sign`.

Policy evaluation observes the finalized planned data:

- final fees,
- final group IDs,
- server-added dummy effects,
- signer-owned slots,
- passthrough and foreign slots as group context.

Transaction-level hard policy applies only to signer-controlled sign-mode slots.
Passthrough and foreign slots are not signed by this signer, but they remain
visible to group consistency checks, approval context, warning analysis, and
audit. One signer invariant, not policy, judges them: a rekey at any position
to a held aplane key that is not a valid rekey target refuses the request
(`rekey_target_not_valid`).

Policy verdict precedence is:

```text
Always Deny > Always Review > Always Approve > Operator Default
```

Therefore:

1. Any Always Deny match rejects before approval.
2. Any Always Review match blocks policy Always Approve and requires operator
   approval unless `user_auto_approve:true` satisfies it without a prompt.
3. Always Approve can sign without operator approval only when no Always Deny
   or Always Review rule matched.
4. `user_auto_approve` satisfies review requirements and approves unmatched
   requests, but cannot override a rejection.

## Signing Output Rules

For an accepted `/sign` request:

1. `signed[]` aligns 1:1 with finalized group positions.
2. Sign-mode slots contain newly signed or assembled transaction bytes.
3. Passthrough slots contain exactly the original `signed_txn_hex` bytes.
4. Foreign slots contain `""`.
5. Server-added dummy slots contain signer-generated signed dummy transactions.
6. No output signature may be produced for a foreign slot.
7. No passthrough output may be altered by the signer.

## Invariants

### I1: Mode Totality

Every accepted request entry has one and only one mode.

```text
Accepted(request) =>
  forall entry in request.entries:
    CountTrue(IsSign(entry), IsPassthrough(entry), IsForeign(entry)) = 1
```

### I2: Passthrough-Foreign Exclusion

No accepted request mixes passthrough and foreign modes.

```text
Accepted(request) =>
  not (ExistsPassthrough(request) and ExistsForeign(request))
```

### I3: All-Foreign Rejection

No all-foreign request is accepted.

```text
Accepted(request) => not AllEntriesAreForeign(request)
```

### I4: Plan/Sign Planning Parity

For the same request and equivalent planning snapshot, `/plan` and `/sign`
produce the same finalized unsigned group before `/sign` runs policy and
signing.

```text
EquivalentSnapshot(plan_snapshot, sign_snapshot) and
Plan(plan_snapshot, request) = planned =>
  SignPlanningStage(sign_snapshot, request) = planned
```

The invariant is about finalized unsigned transaction contents and group
position metadata, not about `/sign` response bytes after signatures are added.

### I5: Pre-Grouped Immutability

Accepted pre-grouped requests are never mutated.

```text
Accepted(request) and PreGrouped(request) =>
  planned.order = request.order and
  planned.fees = request.fees and
  planned.group_ids = request.group_ids and
  planned.dummies_added = 0
```

If those equalities cannot hold because LogicSig budget requires mutation,
planning rejects.

### I6: Finalized Data Is Reviewed

Any policy, warning, approval, or signing decision observes the planned
transaction data, not the caller's pre-planning draft.

```text
Sign(snapshot, request, approval) = signed =>
  PolicyInput(Sign) = Plan(snapshot, request).finalized_group
```

### I7: Foreign Slots Are Never Signed

For every accepted `/sign` request, foreign group positions produce no signer
signature.

```text
signed = Sign(snapshot, request, approval) =>
  forall i in RequestPositions(request):
    ModeAtRequest(i) = foreign =>
      signed.output[RequestToFinalized[i]] = ""
```

### I8: Passthrough Byte Preservation

For every accepted `/sign` request, passthrough bytes are returned unchanged.

```text
signed = Sign(snapshot, request, approval) =>
  forall i in RequestPositions(request):
    ModeAtRequest(i) = passthrough =>
      signed.output[RequestToFinalized[i]] = request.entries[i].signed_txn_hex
```

### I9: Hard Deny Dominance

An Always Deny policy match cannot be overridden by operator approval, Always
Approve, or `user_auto_approve:true`.

```text
Plan(snapshot, request) = planned and
AlwaysDenyMatches(snapshot.policy, planned) =>
  forall approval: Sign(snapshot, request, approval) rejects
```

### I10: Network Hash Authority

Planning and policy network selection are determined by `GenesisHash` alone.
`GenesisID` is not an input to network selection.

```text
forall txn1, txn2:
  txn1.genesis_hash = txn2.genesis_hash =>
    NetworkForPlanning(txn1) = NetworkForPlanning(txn2) and
    NetworkForPolicy(txn1)   = NetworkForPolicy(txn2)
```

In particular, varying only `genesis_id` while holding `genesis_hash` constant
must not change the selected network bucket. Unknown genesis hashes reject
before policy can select the wrong bucket.

### I11: Group Signature Coverage

A group-signing key (`aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2`)
signs once per group per account: its leader, the account's first transaction
in the group, carries the signature of the group message, and its followers
carry none. LogicSigs sit outside every transaction ID and the group
ID, so once the group leaves the signer anyone can attach the public program to
any transaction from that sender. Planning therefore refuses the request unless
every transaction from the sender is a sign slot naming the same key. A cosigned
account takes the same rule: its cosigner signs once per group, and only its
first transaction carries that signature (`cosigner2`). Under a cosigner of
rekeys only, planning also refuses a cosigned rekey after another of the
account's transactions, which its program would refuse.

```text
forall i in sign slots with GroupKey(key(i)), forall j in group:
  sender(j) = sender(i) =>
    mode(j) = sign and key(j) = key(i)
```

A transaction from the sender before its last may not rekey or close the
account; the program refuses the ones after it, and planning refuses the group
first. See section 7 of
[PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md](PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md).

## Client-Side Simulation Invariants

Simulation is a client workflow after ordinary signing, not a signer endpoint.
The invariants below constrain the composition of signing and algod routing.

### CS1: Authorization Equivalence

For equivalent snapshots and requests, simulation obtains the same signed group
as submission and traverses every ordinary policy and approval gate.

```text
ClientSimulateSigningStage(snapshot, request, approval_result) =
  Sign(snapshot, request, approval_result)
```

An Always Deny rejection, Always Review prompt, operator denial, runtime-lock
failure, or unresolved signing slot therefore has the same result regardless
of the client's intended route.

### CS2: Exact Signed Group Routing

The algod simulation input is byte-for-byte the complete executable group
returned by ordinary signing and, for cosigned flows, ordinary assembly.

```text
ClientSimulate(snapshot, request, approval_result, algod) = result =>
  result.algod_input = Sign(snapshot, request, approval_result)
```

The client must not re-plan, mutate, regroup, or automatically request a second
set of signatures after simulation failure.

### CS3: Signer Routing Ignorance

No request field or signer transition identifies a post-signing simulation
route. A signer approval authorizes release of executable signatures, not a
restricted simulation-only capability.

```text
SignerObservation(simulate_intent) = SignerObservation(submit_intent)
```

Audit events consequently attest to signature authorization and release; they
do not attest that algod simulated, submitted, or committed the group.

### CS4: Algod Availability Precedes Signing

The client rejects a simulation request before requesting any signatures when
its algod dependency is unavailable.

```text
not AlgodAvailable =>
  ClientSimulate rejects and Sign is not invoked
```

This ordering avoids spending an approval or releasing signatures for a client
configuration that cannot perform the requested route.

## Assumptions

This model assumes:

- Algorand transaction decoding is deterministic.
- Algorand group ID calculation is deterministic and correct.
- Cryptographic signing primitives satisfy their normal correctness properties.
- The planning snapshot is internally consistent for the duration of one
  request.
- The implementation's key metadata accurately reports structured LogicSig
  resource requirements for signer-owned slots.
- Consensus-specific LogicSig resource computation is an assumed-correct
  primitive in this model; a later companion model should cover the solver.
- Foreign `lsig_resources` is advisory and may be wrong; this model only requires
  that the planner uses the hint consistently.

## Non-Goals

This model does not prove:

- correctness of Ed25519 or Falcon algorithms,
- TEAL semantics,
- operator choices during manual approval,
- HTTP authentication or authorization,
- request cancellation behavior,
- filesystem reload ordering,
- server shutdown and runtime destruction ordering,
- backup/restore behavior,
- additional compliance-cosigner semantics beyond the current cosigned flow
  (`cosigned2`, on a bounded or a plain host).

Those belong in separate models or assumptions.

## Code and Test Anchors

These anchors are advisory pointers for traceability. They are not part of the
model and should be refreshed when code is renamed or ownership moves.

Implementation areas that should remain aligned with this model:

- `internal/signerapp/signing/planner.go`
- `internal/signerapp/signing/service.go`
- `internal/signerapp/signing/execution.go`
- `internal/signerapp/signing/approval.go`
- `internal/signerapp/signing/always_review.go`
- `internal/signerapp/signing/approval_binding.go` (`approvalDigest`,
  `checkApprovalBinding`: the signer refuses to sign anything other than the
  plan the approval covered, an I6 strengthening)
- `internal/signerapp/signing/rotating_flow.go` (rotating spends: prepare also
  sets `rekey_to` to the next stage, a mutation outside the canonicalization
  set above that the response reports separately; not modeled)
- `internal/clientsign/submit.go`
- `internal/engine/cosigned/submit.go`
- `internal/signing/simulate.go`
- `pkg/signerapi`
- `internal/signerclient`

High-value test anchors:

- mode classification rejects invalid combinations,
- passthrough and foreign cannot mix,
- all-foreign rejects,
- pre-grouped groups requiring dummies reject,
- `/plan` and `/sign` share the same finalized unsigned group,
- policy thresholds use adjusted fees,
- foreign slots return `""`,
- passthrough bytes return unchanged,
- Always Deny wins over every later approval path,
- client simulation calls ordinary `/sign` and never a signer simulation route,
- client algod receives the exact returned signed group,
- missing client algod rejects before any signature request,
- cosigned simulation uses ordinary component signing and assembly,
- simulation failure does not submit or automatically sign again.

## Open Questions

These are not blockers for the model, but they should be resolved before a
machine-checkable version:

1. Define the smallest implementation-level representation of an "equivalent
   planning snapshot" for `/plan` and `/sign` parity tests.
2. Decide whether passthrough `/plan` responses should be modeled as unsigned
   transaction projections only, or whether signed-byte preservation should be a
   `/sign`-only invariant.
