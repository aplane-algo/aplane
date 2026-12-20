# Enrollment Queue Machine-Checkable Model

> Status: TLC checked with `Keys = {k1, k2, k3}`, the client and agent roles,
> and `MaxPending = 2` under key symmetry; the recorded positive run
> generated 383,740 distinct reachable states at depth 19
> with no counterexamples, and the deep run (`enrollment_queue_deep.cfg`,
> four keys, `MaxPending = 3`) 10,662,778 distinct states at depth
> 25. The expected-failure negative control
> (`enrollment_queue_negative.cfg`, `RequireDurableAck = FALSE`) violates
> `EQ2_PendingAckSurvivesCrash` after 1,472 distinct states at depth
> 3 and must keep producing that exact counterexample.

This model checks the daemon-written documents that decide which SSH keys
may connect and in which role: one enrolled-key registry per role
(`identities/default/.ssh/authorized_keys` for clients, `agent_keys` for
agents) and the pending-enrollment queue (`pending_enrollments.json`). A
key's request to be enrolled in a role is answered at once and waits on
disk for the operator; every change to a document is one atomic, durable
publish that can fail before or after its rename. The model is about what
the node may tell a key, audit, or act on when such a write fails, what a
crash can then take back, and how a key keeps to one role through all of
it. What a revocation does to the key's live connections is
[connection_revocation.tla](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md).

The spec lives at [formal/enrollment_queue.tla](formal/enrollment_queue.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| EQ1 | No success answer (`pending`, `enrolled`) is given on the strength of a file whose last write did not complete its syncs | `EQ1_NoAckFromUnsyncedFile` |
| EQ2 | A request the key was told is pending stays in the queue, for the role it asked for, across a crash, until the operator answers it or it lapses | `EQ2_PendingAckSurvivesCrash` |
| EQ3 | A key told it is enrolled in a role stays in that role's registry across a crash, until it is revoked | `EQ3_EnrolledAckSurvivesCrash` |
| EQ4 | Every enrolled key was audited `CLIENT_ENROLLED` in its role, including keys whose registry write was applied but not durable | `EQ4_EnrolledKeysAudited` |
| EQ5 | The queue never exceeds `MaxPending`; a repeated request refreshes its entry instead of adding one | `EQ5_QueueBounded` |
| EQ6 | Rejecting never drops the request of a key its role's registry already holds | `EQ6_RejectNeverStrandsEnrolledKey` |
| EQ7 | No key is in two registries, across a crash, so a restart never finds registries that disagree about a key's role | `EQ7_RegistriesDisjoint` |
| EQ8 | An approval enrolls a key only in the role its request asks for | `EQ8_ApprovalKeepsRequestedRole` |

## What TLC actually verifies

The transitions transcribe `internal/signerapp/productruntime/runtime.go`
and the packages around it:

- A publish has three outcomes, from `fsutil.WriteFileDurable` as classified
  by `publishRegistryFileLocked` and `publishQueueFileLocked`: `ok` (renamed
  and synced), `early` (failed before the rename; the file holds the old
  document), and `late` (failed after the rename; the file holds the new
  document, which may not survive a crash). In every case the live view is
  whatever the file holds, so the model has one variable per document (a
  function of the role for the registries), plus the content known to be
  durable and a synced flag.
- `RequestEnrolled` and `RequestQueued` are `QueueEnrollment` and
  `enrollment.Service.Request`: the `already enrolled` answer, for the role
  asked, waits for that role's registry to be synced; a key another
  registry holds is refused (`ErrEnrolledInOtherRole`), as is a key whose
  waiting request asks for another role (`enrollqueue.ErrRoleConflict`), so
  a refresh keeps the request's role; a queued request is answered
  `pending` only when its write completed, and a late failure records the
  request (the operator can act on it, and it is audited and announced) but
  answers the key with an error so it retries. The retry refreshes the
  entry and is acknowledged only once a sync has succeeded.
- `Approve`, `Reject`, `Import`, and `Revoke` are `ApproveEnrollment`,
  `RejectEnrollment`, `ImportClientKey`, and `RevokeAuthorizedKey`. An
  approval names the role the operator approved and is refused unless it is
  the request's (`ErrRoleMismatch`). Before it, in the same hold of the
  store mutation lock, `enrollment.Service.Approve` ends an agent key's
  earlier changes durably (`change_queue.tla`'s `Enroll`) and refuses the
  approval if it cannot, the change queue damaged included; that refusal
  moves no document here, so it is no step of this model. Before that, an
  agent key's approval checks what it gives against the delegation digest
  it was sent and refuses a difference (`recovery_binding.tla`'s RB6),
  which moves no document here either. Nor does the refusal of an approval
  of either role shown another label than the request carries
  (`ErrLabelChanged`, checked beside the role). A client key's approval
  never reads the change queue or the store. Approval publishes the
  registry before the queue; a key that reached the live registry is
  audited whether or not the write was durable, and only an early registry
  failure leaves the request untouched. A publish that adds a key first makes every other
  registry durable and then refuses a candidate holding a key another
  registry holds (`publishRegistryLocked`, `ErrEnrolledInOtherRole`):
  `AddableTo` in the spec. Rejection refuses a request whose key its role's
  registry holds (`ErrAlreadyEnrolled`), after re-publishing that registry
  if it was left unsynced, since the check reads it. Import enrolls in the
  client role under the same rules as approval and clears a waiting request
  of either role. Revocation removes the key from the registry that holds
  it and reads no other. Each operation first re-publishes a file left
  unsynced by an earlier failure (`ensureRegistryDurableLocked`,
  `ensureQueueDurableLocked`), modeled as the `ResyncRegistry` and
  `ResyncQueue` actions that gate the operations.
- `Crash` is a restart: each file comes back as either what it last held or
  what was last durable, and `LoadRegistries` and `LoadEnrollmentQueue` read
  them as the state of record. `LoadRegistries` refuses to serve registries
  that share a key, which EQ7 shows never happens. `Lapse` is
  `enrollqueue.TTL`.

EQ1, EQ6 and EQ8 are mutation-sensitive history flags. `ackedUnsynced` is
set by a success answer whose file is not synced; it stays `FALSE` only
because `RequestEnrolled` waits for the registry and `RequestQueued`
acknowledges only an `ok` write. `rejectedEnrolled` is set by a rejection of
the request of a key its role holds; it stays `FALSE` only because of the
`k \notin reg[QRole(k)]` check. `misroled` is set by an approval whose role
is not the request's; it stays `FALSE` only because of the `QRole(k) = r`
check. Dropping any of these guards flips its flag and TLC reports a
`Safety` violation.

Validated by mutation: dropping the other registries' sync from
`AddableTo` violates EQ7 at depth 4 (a revocation from the agent registry
applies without syncing, the key is approved as a client, and a crash
brings it back to `agent_keys`); this was a bug in the code, found by this
model and fixed with `TestEnrollmentWaitsForOtherRegistriesToBeDurable`.
Dropping the overlap check from `AddableTo` violates EQ7 at depth 2;
dropping the role check from `Approve` violates EQ8; dropping the role
check from `RequestQueued`, so a refresh may switch roles, violates EQ2,
since the key's `pending` was for the role it first asked; dropping
`regSynced` from `RequestEnrolled` violates EQ1; and dropping the
enrollment check from `Reject` violates EQ6. Dropping the request-time
`HeldElsewhere` refusal violates nothing: it gives the key a clear answer,
and the approval's overlap check is what keeps the registries disjoint.

The negative control is a first-class run: with `RequireDurableAck = FALSE`,
`RequestQueued` answers `pending` on a late-failed write, `Crash` reverts the
queue to its durable content, and EQ2 fails in three steps: the key holds a
promise the node no longer has. The harness
(`scripts/run-formal-tests.py`) requires exactly that
`EQ2_PendingAckSurvivesCrash` violation, so the durable-acknowledgement rule
cannot silently stop being load-bearing.

## Modeling choices and limits

- Keys stand for public keys by fingerprint; labels, remote addresses,
  timestamps, and queue order are not modeled. An approval is bound to the
  label the operator was shown (`enrollment_label_changed`), but a label
  decides neither whether nor in what role a key is enrolled, and the code's
  label check only refuses more than the model's `Approve` does, so every
  run of the code is still a run of the model. That the check holds against
  a repeated request is tested, not checked here
  (`TestApproveEnrollmentRefusesAnotherLabel`,
  `TestAnApprovalIsBoundToTheLabelListed`). One entry per key is a
  `TypeOK` conjunct over the queue's `<<key, role>>` pairs.
- The roles are the role table's two, client and agent; nothing in the
  spec depends on there being two, and a further role is a further value of
  `Roles`. `ImportRole` is the role the operator's import enrolls in.
- "The view follows the file" is modeled by construction: a single variable
  is both. The code property that makes this sound, a failed publish
  reloading the file and installing whatever it holds, is pinned by
  `TestRevokeAuthorizedKeyFailedPublishDoesNotRetainStaleAuthority` and
  `TestRejectEnrollmentFailedPublishResyncsQueue`.
- A file that is unreadable after a failed publish is not modeled: the
  rename-based write leaves the file holding the old or the new document,
  never a torn one, so the model needs no third state for it. In the code
  the runtime then cannot tell which of the two the file holds, so it
  commits to the new one: the change is reported as applied, though not
  durable, and audited; meanwhile it serves an empty registry, which refuses
  every key, or holds an empty queue, which it never publishes
  (`roleRegistry.intended`, `pendingIntended`), though it lists, and an
  approval looks up, the queue the write intended (`PendingEnrollments`);
  and the next operation, once the file reads again, publishes the
  document the failed write intended, keeping that view if the publish
  fails again. The overlap check reads a registry's commitment rather
  than its placeholder (`committed`). The
  commitment is held in memory, so a restart before it is written serves
  what the file holds. `TestUnreadableRegistryIsNeverWrittenBackEmpty`,
  `TestRevocationHoldsWhenItsRepublishFailsAgain` and their neighbours in
  `unreadable_after_failed_write_test.go` pin it.
- `Lapse` removes an entry from the live and durable contents together,
  since every reader (`Parse`, `Pruned`) drops lapsed entries; the on-disk
  bytes are rewritten at the next publish.
- Revoke-all is not modeled separately here. It is one publish per
  registry, each emptying the registry under the same rule as `Revoke`, so
  each registry's step removes all its keys at once rather than one at a
  time as the model's `Revoke` does. It adds no key, so it cannot break
  EQ7, and a late failure leaves that registry unsynced as a `Revoke`
  would; this is argued, not checked. Its connection side is in
  [connection_revocation.tla](formal/connection_revocation.tla). The
  SSH-side caps on `enroll` connections and channels, and the apadmin
  notifications (a new request, and the `enrollment_changed` announcements
  of queue, registry, and connection changes) are outside the model; the
  caps are covered by `internal/sshtunnel/enrollment_bounds_test.go`.
- The model is safety-only. Operator answers are choices and carry no
  fairness. `Lapse` represents TTL pruning; the safety-only model does not
  prove eventual exit, and a repeated request refreshes the runtime TTL.

## How to check

```sh
make formal-test
make formal-test-deep
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/enrollment_queue.cfg \
  docs/formal/enrollment_queue.tla
java -jar tla2tools.jar -config docs/formal/enrollment_queue_negative.cfg \
  docs/formal/enrollment_queue.tla
```

The negative run is expected to fail with an `EQ2_PendingAckSurvivesCrash`
counterexample; the make harness asserts that expectation.

## Linking back

- Architecture: [ARCH_SECURITY.md](ARCH_SECURITY.md) ("Client Enrollment
  via SSH") and [ARCH_STORE.md](ARCH_STORE.md#ownership-and-access).
- Traceability: the Client Enrollment section and the Enrollment queue
  module section in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).
- Concrete tests: `internal/signerapp/productruntime/client_registry_test.go`,
  `internal/signerapp/enrollqueue/queue_test.go`,
  `internal/signerapp/enrollment/service_test.go`, and
  `internal/signerapp/daemon/enrollment_test.go`.
