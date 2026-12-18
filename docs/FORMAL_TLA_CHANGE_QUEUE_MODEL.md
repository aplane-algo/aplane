# Change Queue Machine-Checkable Model

> Status: TLC checked with one agent filing two changes and two
> generations minted after the first; the recorded positive run generated
> 3,033,738 distinct reachable states at depth 26 with no counterexamples,
> and the deep run (`change_queue_deep.cfg`, two agents with a change each,
> under symmetry, the same generation budget) 15,869,409 distinct states at
> depth 31. Eight expected-failure negative controls each turn one guard off
> and must keep producing their counterexample. One of them,
> `change_queue_negative_uncertain.cfg`, is the earlier code, which read
> the lineage after an uncertain commit: see "OQ1, resolved" below.

This model checks the change queue: the policy changes enrolled agents file
for an operator's review, and what becomes of each when the operator
approves it. An approval reserves the change durably, writes a durable
audit intent, commits the change's documents as a generation carrying the
change's operation ID, and records the outcome; one the node refuses before
any commit returns the change to pending, and a change an interrupted
approval left applying is resolved later from the store's lineage. The
queue file, the store root and the agent registry are each written with a
publish that can fail after its rename, and a crash can take back what was
not durable. The model is about what the queue may record, and what the
store may carry, when any of that fails part way: a generation never
carries a change's operation ID without a durable record that explains it,
a receipt never says applied or failed against what the store's lineage
holds, a change never outlives the enrollment it was filed under, and an
agent is never told a filing stands that a crash can take back.

The spec lives at [formal/change_queue.tla](formal/change_queue.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| CQ1 | A change's operation ID is carried by at most one generation ever minted, selected or not | `CQ1_OneGenerationPerOperation` |
| CQ2 | No generation carries a change's operation ID unless the change's reservation was durable and its audit intent written before the commit | `CQ2_CommitFollowsDurableReservationAndIntent` |
| CQ3 | A change's generation replaces the generation it was reserved at, whose policy is the base the change was filed on | `CQ3_CommitOnFiledBase` |
| CQ4 | A change recorded applied has a generation carrying its operation ID in the lineage the store root selects, across a crash | `CQ4_AppliedOnlyIfLineageHoldsOp` |
| CQ5 | A change recorded failed has no generation carrying its operation ID in that lineage, across a crash | `CQ5_FailedOnlyIfCommitDidNotLand` |
| CQ6 | A change is reserved, and so committed, only while its filer holds the enrollment the change was filed under | `CQ6_ReservedOnlyUnderTheFilersEnrollment` |
| CQ7 | An unlocked signer's store root is durable, so the lineage resolution reads before an approval is one a crash cannot take back | `CQ7_UnlockedRootIsDurable` |
| CQ8 | An agent is told its change is filed only once the queue holds it durably | `CQ8_AnsweredFilingIsDurable` |

## What TLC actually verifies

The transitions transcribe `internal/signerapp/admin/changes.go`,
`changes_approve.go`, and the packages around them:

- The queue file (`productruntime/changes.go::UpdateChanges` over
  `changequeue.Publish`) follows the enrollment documents' rule
  ([enrollment_queue.tla](FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md)): a publish
  completes, fails before its rename (the caller's refusal, so no step), or
  fails after it, leaving the file holding a queue a crash may take back;
  the view follows the file, and the next update re-publishes a queue left
  unsynced first (`ensureChangesDurableLocked`: `ResyncQueue`, and the
  `qSynced` guard on every queue update).
- `File` is `fileChangeLocked`: admitted for an unlocked signer and a filer
  the registry holds (`admitAgentLocked`; the connection's revocation flag
  is [connection_revocation.tla](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md)'s),
  on the current base (`checkProposal`), marking stale in the same update
  every pending change on another base (`markStale`). Only a durable
  publish answers the agent that its change is filed; a late one answers
  `change_not_durable`. `Replay` is `replayFilingLocked`: a retry under the
  same request ID answered with the change as filed, through
  `changequeue.Queue.Replay` inside `UpdateChanges`, so the queue is made
  durable (`ensureChangesDurableLocked`) before any answer. `End` is
  withdrawal, rejection and the lapse in `changequeue.Queue.Advance`.
- The approval holds the store mutation lock from `ApproveStale` or
  `ApproveReserve` to `Finish`, `Release` or `FinishAbandon`; only a
  revocation's registry publish and the operator's lock (`LeaveUnlocked`),
  which take no store lock, interleave with it; recovery cannot begin
  while the approval holds the store mutation lock. In order,
  `approveChangeLocked` refuses a signer in recovery or locked and a daemon
  with no audit log, runs `ResolveApplyingChanges`, then checks the change
  exists, is pending, has the content the operator reviewed, and its filer
  is enrolled (`principalEnrolled`) and still owns every key it names
  (`checkFilerStillOwns`), and then its base, ending it and every other
  pending change off the base as stale if the base moved
  (`endStaleLocked`). A refusal among these moves nothing, so it is no
  step. `ApproveReserve` is `reserveChangeLocked`: pending to applying,
  reserved at `ActivePaths().GenerationID()`; a reservation that is not
  durable is released. `Intent` is `LogChangeApplyIntentDurable`; an
  intent it cannot write releases the reservation the same way.
- `Commit` is `commitAndReload` in `admin/policy.go` with
  `policyapply.Commit`, which checks the expected policy set and snapshot
  again and mints with `Parent` the active generation and the change's
  `OperationID`. Its outcomes are `genstore.MintOutcomeOf`'s: the root
  moves durably; the root stays on its parent (any generation published is
  never selected, and is quarantined at the next reconcile); or the commit
  is uncertain (`genstore.RootCommitUncertain`, or a reload that failed
  after a commit that landed), the root visibly selecting the new
  generation whether or not durably, and the signer enters recovery
  (`productruntime.Runtime.FollowCommit`). `CommitRefused` is
  `commitAndReload` refusing a signer locked since the approval was
  admitted (`keystore.ErrStoreLocked`), with nothing minted, which
  `refusedBeforeCommit` turns into a release (`signer_locked`).
- `Release` is `releaseLocked` over `changequeue.Queue.Release`: applying
  back to pending, the reservation dropped, audited as `CHANGE_RELEASED`.
  Only a refusal before any commit releases; a commit that did not land
  ends the change failed.
- `Finish` and `FinishAbandon` are `finishApprovalLocked` and
  `finishLocked`: applied with the generation minted, failed when the
  commit did not land, and the change left applying when its outcome or
  its release cannot be recorded (`ReceiptError`) or the commit was
  uncertain. An uncertain commit answers `commit_uncertain` at once and
  reads no lineage: the root it wrote may not be durable, and the
  reconcile that brings the signer out of recovery syncs the root before
  it resolves the change. A release not recorded leaves the change
  applying for the next resolution, which finds no commit and records it
  failed.
- `Resolve`, `Unlock` and `Reconcile` are `ResolveApplyingChanges` and
  `lineageOutcome` over `genstore.FindOperation`: the walk from the
  authenticated current generation checks the manifest's operation
  (`policy-apply`) and operation ID before the base and stops at a prior
  whose seal is missing or does not verify (`Walk`). `opOf` stands for that
  pair: only an approved change's commit sets an operation ID (no admin
  request carries one; the operator's applies record `policy-` and the
  generation ID), so a generation carrying a change's ID is that change's.
  Resolution runs before every approval and at the end of
  `daemon/admin_services.go::reconcileGenerationsLocked`, after
  `genstore.ReconcileStoreRoot` has synced the root's directory (unlock,
  startup unlock, and the recovery reconcile `reconcileReloadAndPromote`).
  It never fails: a change whose lineage read fails stays applying.
- `RevokeRegistry` is the registry publish in
  `enrollment.Service.Revoke`/`RevokeAll`, before and outside the lock;
  `RevokePass` is `endConnections`, which under the lock retires the
  agent's pending changes (`RetireUnenrolledChangesLocked`) and only warns
  if it cannot. `Enroll` is `enrollment.Service.Approve` for an agent key,
  which retires the key's earlier changes durably under the lock before
  `ApproveEnrollment`, and refuses the enrollment if it cannot
  (`EnrollRetireLate`), or if the queue is damaged
  (`productruntime.ErrChangeQueueDamaged`, a refusal that moves nothing).
  A client key's enrollment never reads the queue. `epoch` is a ghost that counts each agent's
  enrollments, so a change can be tied to the enrollment it was filed
  under.
- `OperatorMint` is the operator's policy apply and any other store commit,
  which may leave the policy base as it is; an uncertain one enters
  recovery. `Prune` is offline generation pruning with the daemon stopped,
  which can break the lineage a later resolution walks. `Crash` is a
  restart: the queue, the root and the registry each come back as last
  written or last durable, the approval in flight and any revocation pass
  not yet run are gone, and the signer starts locked.

CQ2, CQ3, CQ6 and CQ8 are history flags, set by the step that would break
them: `unguardedMint` by a commit whose change's reservation is not
durable or whose intent was not written, `offBaseMint` by a commit whose
change was filed on another base or reserved at another generation,
`reservedOutsideEnrollment` by a reservation whose filer is not enrolled
or is enrolled anew since the change was filed, and `answeredUndurable` by
an answer that a change is filed while the durable queue lacks it.

Each negative control sets one guard constant to `FALSE` and must violate
the invariant its configuration names:

| Configuration | Guard off | Violates | Found after |
|---|---|---|---|
| `change_queue_negative_reserve.cfg` | `ReserveBeforeCommit`: commit without a durable reservation and intent | `CQ2_CommitFollowsDurableReservationAndIntent` | 108 states, depth 4 |
| `change_queue_negative_base.cfg` | `ChecksBase`: neither the approval nor the commit checks the base | `CQ3_CommitOnFiledBase` | 2,958 states, depth 6 |
| `change_queue_negative_filer.cfg` | `ApprovalChecksFiler`: the approval does not check its filer is enrolled | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 185 states, depth 4 |
| `change_queue_negative_reenroll.cfg` | `EnrollRetiresFirst`: an enrollment does not first retire the key's earlier changes | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 882 states, depth 5 |
| `change_queue_negative_resolve.cfg` | `ResolveWalksLineage`: resolution reads only the current generation | `CQ5_FailedOnlyIfCommitDidNotLand` | 18,872 states, depth 8 |
| `change_queue_negative_uncertain.cfg` | `UncertainWaitsForReconcile`: an approval reads the lineage of a root whose commit was uncertain, as the earlier code did | `CQ4_AppliedOnlyIfLineageHoldsOp` | 6,743 states, depth 7 |
| `change_queue_negative_release.cfg` | `ReleaseOnlyBeforeCommit`: an approval also releases after a commit that did not land or was uncertain | `CQ1_OneGenerationPerOperation` | 48,378 states, depth 9 |
| `change_queue_negative_replay.cfg` | `ReplayAfterSync`: a retried filing is answered from the live queue | `CQ8_AnsweredFilingIsDurable` | 44 states, depth 3 |

The filer control shows the approval's enrollment check is load-bearing,
not only layered: a revocation's retirement is best effort, and one that
did not run (a crash before its pass) or did not land leaves a change
pending that only the check refuses. The re-enrollment control is the
other half: a key enrolled again would pass the check, so its enrollment
must end the earlier changes durably first. The release control is why
`refusedBeforeCommit` names only a refusal with nothing minted: a commit
that did not land may still have published a generation carrying the
operation ID, so releasing that change lets a second approval mint
another.

Validated by mutation as well: each change below was made to the spec
alone and run under the positive configuration, the violated invariant
checked by itself with one worker.

| Mutation | Result |
|---|---|
| An approval starts from an applying change | `CQ1` after 47,750 states, depth 9 (its `CQ6` violation, 2,123 at depth 6, comes from `Crash` clearing a non-pending change's filed epoch, and is no finding) |
| The reconcile does not sync the root before resolving | `CQ7` after 60, depth 3; `CQ4` after 22,209, depth 8 |
| An approval's uncertain commit does not enter recovery | `CQ7` after 545, depth 5; `CQ4` after 18,720, depth 8 |
| An operator's uncertain commit does not enter recovery | `CQ7` after 6, depth 2 |
| An enrollment accepts a retirement that is not durable | `CQ6` after 10,281, depth 7 |
| A commit follows a reservation that is not durable | `CQ2` after 695, depth 5; `CQ1` after 137,209, depth 10 |
| A commit that did not land is released, the signer still unlocked | `CQ1` after 107,050, depth 10 |
| The walk checks the base before the operation ID | holds, 3,033,738 states: a change's generation is never its own reserved generation |
| Filing does not check the filer is enrolled | holds, 3,051,166 states: the approval's check covers it |
| Revocation does not retire the agent's changes | holds, 2,930,738 states: the approval's check covers it |
| The commit does not check the signer is still unlocked | holds, 3,239,812 states, with `CommitRefused` still possible: that check protects the runtime's reload ([recovery_binding.tla](FORMAL_TLA_RECOVERY_BINDING_MODEL.md), [key_use_lock.tla](FORMAL_TLA_KEY_USE_LOCK_MODEL.md)), not the queue |

## OQ1, resolved

OQ1 was the receipt of an uncertain commit. `finishApprovalLocked` used to
read the outcome from the lineage at once after a commit whose outcome was
`Uncertain`. A commit that failed with
`genstore.ErrStoreRootCommitDurabilityUnknown` leaves the root visibly
selecting the new generation while its directory sync failed, so the read
found the operation ID and the queue recorded the change applied, durably;
a crash before anything synced the root's directory could bring the root
back to the parent, the next reconcile quarantined the generation, and the
receipt named a generation the node never kept. That is
`change_queue_negative_uncertain.cfg`'s counterexample: six steps from the
initial state, the last a crash. The code now does what the positive
configuration models: an uncertain commit answers `commit_uncertain` and
leaves the change applying, and the reconcile that brings the signer out
of recovery syncs the root before it resolves the change
(`internal/signerapp/daemon/change_robustness_test.go::TestAnUncertainApprovalWaitsForTheReconcile`).
The negative configuration stays as a control on that guard, and CQ4 is
`implemented` in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).

## Modeling choices and limits

- A change is `<<agent, slot>>`, and its slot stands for its request ID;
  content, digests, labels, key ownership, the per-agent and node caps
  (`MaxOpenContentBytesPerFiler`, `MaxReceiptsPerFiler`), a request ID
  reused with other content (`ErrRequestConflict`), and the expiry stamp
  are not modeled. The checks at approval that read them (the digest the
  operator reviewed, `checkFilerStillOwns`) refuse without a step, as do
  the entry guards. What the agent reads of a failed commit (a fixed
  reason with the code) is not modeled.
- The policy base is a generation index: a mint that changes the policy
  serves its own index, and one that does not serves its parent's. A
  change's commit always changes the policy, since a change that is a
  no-op on its base is refused at filing and its base is checked again at
  approval; the `no_change` outcome is therefore not modeled.
- A generation the commit published but the root never selected is
  counted by CQ1 and never enters a lineage. Quarantine is not modeled
  further: it moves generations the root does not select, and resolution
  walks only from the root.
- `Resolve` may run whenever the signer is unlocked and the lock is free,
  rather than only at the start of an approval; that allows more runs than
  the code and hides none. `ResyncQueue` and `ResyncRegistry` likewise run
  at any time.
- `LeaveUnlocked`, the operator's lock, is taken only inside an approval,
  between its reservation and its commit, where it changes what the
  approval does. Elsewhere a lock is followed by an unlock that resolves,
  which `Crash` and `Resolve` already give, and the queue does not depend
  on the runtime state in between.
- Each lineage read may fail independently (`decided` is any subset of the
  applying changes), and a failed read, like a publish that fails before
  its rename, leaves the queue as it is.
- The queue file unreadable after a failed write, a damaged queue at
  startup (`ErrChangeQueueDamaged`, `apstore changes discard`) and receipt
  pruning are not modeled; a damaged queue refuses every queue step,
  enrollment of an agent key included, and moves nothing. Restore and rollback are not modeled either: they mint with the
  current generation as parent, so a change's generation stays in every
  later lineage, which is what resolution needs; their recovery binding is
  [recovery_binding.tla](FORMAL_TLA_RECOVERY_BINDING_MODEL.md)'s.
- The enrollment registry is reduced to membership with an
  applied-vs-durable publish; requests, roles and connections are
  [enrollment_queue.tla](FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md) and
  [connection_revocation.tla](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md).
  A revocation whose registry publish was not durable can be taken back by
  a crash; the key is then enrolled under the same epoch, and its changes,
  if their retirement was taken back too, may be approved, as the
  revocation did not happen.
- The model is safety-only. That a change left applying is eventually
  resolved, and a pending one eventually ended, is not checked.

## How to check

```sh
make formal-test
make formal-test-deep
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/change_queue.cfg \
  docs/formal/change_queue.tla
java -jar tla2tools.jar -config docs/formal/change_queue_negative_uncertain.cfg \
  docs/formal/change_queue.tla
```

Each negative run is expected to fail with the counterexample its
configuration names; the make harness asserts that expectation.

## Linking back

- Architecture: [ARCH_ADMIN.md](ARCH_ADMIN.md) ("Agent Change Review") and
  [ARCH_STORE.md](ARCH_STORE.md#layout) (the change queue).
- Traceability: the Change Queue section and the Change queue module
  section in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).
- Concrete tests: `internal/signerapp/changequeue/queue_test.go`,
  `internal/signerapp/productruntime/changes_test.go`,
  `internal/genstore/operation_test.go`, and
  `internal/signerapp/daemon/change_review_test.go`.
