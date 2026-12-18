# Change Queue Machine-Checkable Model

> Status: TLC checked with one agent filing two changes, each a policy
> change or an asset change for the one asset of the normal bounds, and
> two generations minted after the first; the recorded positive run
> generated 17,852,207 distinct reachable states at depth 26 with no
> counterexamples, and the deep run (`change_queue_deep.cfg`, two agents
> with a change each and two assets, agents and assets under symmetry, the
> same generation budget) 170,421,774 distinct states at depth 30. Changes
> for two different assets that both apply are explored only in the deep
> run, for CI's cost: a second asset makes the normal run, which CI runs
> on every push, about ten times the size of the run before asset changes
> (32,426,880 states under symmetry, some 30 minutes on the runner's
> single worker), and no invariant depends on that case, which shows only
> that one asset's commit leaves a change for another approvable. Nine
> expected-failure negative controls each turn one guard off and must
> keep producing their counterexample. One of them,
> `change_queue_negative_uncertain.cfg`, is the earlier code, which read
> the lineage after an uncertain commit: see "OQ1, resolved" below.

This model checks the change queue: the changes enrolled agents file for
an operator's review, policy documents or an asset to add to the node's
ASA set, and what becomes of each when the operator approves it. An
approval reserves the change durably, writes a durable audit intent,
commits the change as a generation carrying the change's operation ID, and
records the outcome; one the node refuses before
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
| CQ3 | A change's generation replaces the generation it was reserved at, which holds the base of the change's kind it was filed on: a policy change's policy set and snapshot, a new one in the model at every change's commit and every operator change to the ASA set, or an ASA set that can still add an asset change's asset | `CQ3_CommitOnFiledBase` |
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
- A change has one kind, fixed at `File`: `target` is `PolicyKind` or the
  asset, one of `Assets`, it proposes. Each kind has its own base
  (`nodeBase.stale`, `OffBase`). A policy change's is the policy set and
  the snapshot of the policy context it was filed on, a generation index
  here: every change's commit mints a new one, a policy change's and an
  asset change's (the snapshot digests the ASA set), as does the
  operator's ASA set change (`OperatorASA`), and the operator's policy
  apply (`OperatorMint`) mints one or keeps its parent's. In the code the
  snapshot is a content digest (`policycontext`), which can come back to
  an earlier value: a policy set back as it was, an asset added and then
  removed, or the removal of a confirmation a built-in shadows, which
  leaves the effective table and so the digest unchanged. The model
  counts each as a new base, as it did before asset changes for a policy
  set back as it was; that only removes behaviours in which a pending
  change becomes approvable again. An asset change's base is its own
  asset's entry in the ASA set, absent when it is filed
  (`nodeBase.assetMoved`). The code and the model both judge it by the
  set as it stands: a commit adding the asset, an approved change's or
  the operator's, takes the change off its base, and the operator's later
  removal of the asset puts it back on, if no publish marked it stale in
  between. No recorded configuration commits a change after that, which
  needs a third generation (`MaxGen` is 2). So a policy commit leaves a
  pending asset change approvable, changes for two assets may both apply
  (with two assets, in the deep run), and an asset commit makes every
  pending policy change, and every other change for its asset, stale.
- `File` is `fileChangeLocked`: admitted for an unlocked signer and a filer
  the registry holds (`admitAgentLocked`; the connection's revocation flag
  is
  [connection_revocation.tla](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md)'s),
  on the current base of its kind (`filePolicyChangeLocked`'s
  `checkProposal`; `fileAssetChange`'s `checkAssetProposal`, an asset the
  set can add), marking stale in the same update every pending change off
  its base (`markStale` over `nodeBase.stale`). An asset filing
  (`fileAssetChange`) reads the asset from the node's algod between two
  holds of the store mutation lock; the read moves nothing, so it is no
  step, and `File` is the second hold, which admits the filer and answers a
  replay again before it files. Only a durable publish answers the agent
  that its change is filed; a late one answers `change_not_durable`.
  `Replay` is `replayFilingLocked`: a retry under the same request ID
  answered with the change as filed, through `changequeue.Queue.Replay`
  inside `UpdateChanges`, so the queue is made durable
  (`ensureChangesDurableLocked`) before any answer. `End` is withdrawal,
  rejection and the lapse in `changequeue.Queue.Advance`.
- The approval holds the store mutation lock from `ApproveStale`,
  `ApproveDrift` or `ApproveReserve` to `Finish`, `Release` or
  `FinishAbandon`. An asset change's second read (`readProposedAsset`) comes
  before the lock and moves nothing; only a revocation's registry publish
  and the operator's lock (`LeaveUnlocked`), which take no store lock,
  interleave with it; recovery cannot begin while the approval holds the
  store mutation lock. In order, `approveChangeLocked` refuses a signer in
  recovery or locked and a daemon with no audit log, runs
  `ResolveApplyingChanges`, then checks the change exists, is pending, has
  the content the operator reviewed, and its filer is enrolled
  (`principalEnrolled`) and still owns every key it names
  (`checkFilerStillOwns`), and then its own base (`checkChangeBaseLocked`;
  `ChecksBase` for a policy change, `ChecksAssetBase` for an asset change),
  ending it and every other pending change off its base as stale if the base
  moved (`ApproveStale`, `endStaleLocked`). For an asset change
  `assetBaseLocked` then judges the read: an asset that changed since the
  filing, or is gone, ends the change stale, with every other pending change
  off its base, in one publish (`ApproveDrift`, `endStaleLocked` again); a
  read that failed, or none made for this change, refuses the approval with
  nothing moved. A refusal among these moves nothing, so it is no step.
  `ApproveReserve` is `reserveChangeLocked`: pending to applying, reserved
  at `ActivePaths().GenerationID()`; a reservation that is not durable is
  released. `Intent` is `LogChangeApplyIntentDurable`; an intent it cannot
  write releases the reservation the same way.
- `Commit` is `commitChangeLocked`: for a policy change
  `commitAndReload` in `admin/policy.go` with `policyapply.Commit`, which
  checks the expected policy set and snapshot again, and for an asset
  change `commitAssetChangeLocked` through `mutateASASetLocked` in
  `admin/asaset.go`, whose `addASAEntry` checks the network's chain and
  the asset's addability again; both mint (`mintGeneration` for the ASA
  set) with `Parent` the active generation and the change's
  `OperationID`, and both mint a new policy base, an asset change's by
  adding its asset to the ASA set.
  Its outcomes are `genstore.MintOutcomeOf`'s: the root moves durably; the
  root stays on its parent (any generation published is never selected,
  and is quarantined at the next reconcile); or the commit is uncertain
  (`genstore.RootCommitUncertain`, or a reload that failed after a commit
  that landed: `asa_commit_uncertain` and `asa_reload_failed` for an
  asset), the root visibly selecting the new generation whether or not
  durably, and the signer enters recovery
  (`productruntime.Runtime.FollowCommit`). `CommitRefused` is
  `commitAndReload` or `mutateASASetLocked` refusing a signer locked since
  the approval was admitted (`keystore.ErrStoreLocked`), with nothing
  minted, which `refusedBeforeCommit` turns into a release
  (`signer_locked`).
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
  authenticated current generation checks the manifest's operation (the
  one the change's kind commits, `operationFor`: `policy-apply`, or
  `asa-set-update` for an asset) and operation ID before the base and
  stops at a prior whose seal is missing or does not verify (`Walk`).
  `opOf` stands for that pair: only an approved change's commit sets an
  operation ID (no admin request carries one; the operator's applies
  record `policy-` and the generation ID, and the operator's ASA set
  changes `asa-` and the generation ID), so a generation carrying a
  change's ID is that change's.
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
  which may leave the policy base as it is, and `OperatorASA` the
  operator's `add_asa` or `remove_asa`, which adds an asset to the ASA set
  or removes it and so mints a new policy base too; an uncertain one
  enters recovery. `Prune` is offline generation pruning with the daemon stopped,
  which can break the lineage a later resolution walks. `Crash` is a
  restart: the queue, the root and the registry each come back as last
  written or last durable, the approval in flight and any revocation pass
  not yet run are gone, and the signer starts locked.

CQ2, CQ3, CQ6 and CQ8 are history flags, set by the step that would break
them: `unguardedMint` by a commit whose change's reservation is not
durable or whose intent was not written, `offBaseMint` by a commit whose
change is off its own kind's base or reserved at another generation,
`reservedOutsideEnrollment` by a reservation whose filer is not enrolled
or is enrolled anew since the change was filed, and `answeredUndurable` by
an answer that a change is filed while the durable queue lacks it.

Each negative control sets one guard constant to `FALSE` and must violate
the invariant its configuration names:

| Configuration | Guard off | Violates | Found after |
|---|---|---|---|
| `change_queue_negative_reserve.cfg` | `ReserveBeforeCommit`: commit without a durable reservation and intent | `CQ2_CommitFollowsDurableReservationAndIntent` | 300 states, depth 4 |
| `change_queue_negative_base.cfg` | `ChecksBase`: neither the approval nor the commit checks a policy change's base | `CQ3_CommitOnFiledBase` | 15,553 states, depth 6 |
| `change_queue_negative_assetbase.cfg` | `ChecksAssetBase`: neither the approval nor the commit checks an asset change's base, its asset still one the ASA set can add | `CQ3_CommitOnFiledBase` | 10,374 states, depth 6 |
| `change_queue_negative_filer.cfg` | `ApprovalChecksFiler`: the approval does not check its filer is enrolled | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 398 states, depth 4 |
| `change_queue_negative_reenroll.cfg` | `EnrollRetiresFirst`: an enrollment does not first retire the key's earlier changes | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 2,425 states, depth 5 |
| `change_queue_negative_resolve.cfg` | `ResolveWalksLineage`: resolution reads only the current generation | `CQ5_FailedOnlyIfCommitDidNotLand` | 94,755 states, depth 8 |
| `change_queue_negative_uncertain.cfg` | `UncertainWaitsForReconcile`: an approval reads the lineage of a root whose commit was uncertain, as the earlier code did | `CQ4_AppliedOnlyIfLineageHoldsOp` | 31,726 states, depth 7 |
| `change_queue_negative_release.cfg` | `ReleaseOnlyBeforeCommit`: an approval also releases after a commit that did not land or was uncertain | `CQ1_OneGenerationPerOperation` | 256,455 states, depth 9 |
| `change_queue_negative_replay.cfg` | `ReplayAfterSync`: a retried filing is answered from the live queue | `CQ8_AnsweredFilingIsDurable` | 102 states, depth 3 |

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
checked by itself with one worker. The counts were recorded on the model
before asset changes, when every change was a policy change.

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
  reused with other content (`ErrRequestConflict`), a key or asset a
  pending change of the same agent already names (`ErrTargetConflict`,
  so one agent may hold two changes for one asset here, which the code
  refuses and two agents may do), and the expiry stamp are not modeled.
  The checks at approval that read them (the digest the operator
  reviewed, `checkFilerStillOwns`) refuse without a step, as do the entry
  guards. What the agent reads of a failed commit (a fixed reason with the
  code) is not modeled.
- An asset change's base is reduced to its asset's entry in the ASA set.
  The network naming its chain is the node's configuration, which the
  model holds fixed. In the code a network that names another chain
  takes a pending asset change off its base (`nodeBase.assetMoved`, which
  `addASAEntry` checks again at the commit), so another change's filing,
  or an approval that finds its own base moved, marks it stale through
  `markStale`; no action stands for that remap. Built-in assets, which no
  change can name, are not modeled. What the
  read finds of the asset is not modeled either: `ApproveDrift` may end
  any pending asset change its approval admits, and a read that fails is
  a refusal, so no step. `opOf` stands for the manifest's operation and
  operation ID together: an asset change's commit records
  `asa-set-update` and its resolution looks for the operation its kind
  commits (`operationFor`), so the pair names the change for either
  kind.
- `OperatorASA` may always remove an asset. The code refuses a removal
  while a stored document names the asset (`RemoveASA`,
  `ResultCodeASAReferenced`), so the model allows more removals than the
  code: a sound over-approximation.
- The policy base is a generation index: a mint that changes the policy
  base serves its own index, and one that does not serves its parent's. A
  change's commit always changes it: a policy change that is a no-op on
  its base is refused at filing and its base is checked again at
  approval, so the `no_change` outcome is not modeled, and an asset
  change adds its asset to the ASA set, which the snapshot digests.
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
- The queue file unreadable after a failed write, a damaged queue at startup
  (`ErrChangeQueueDamaged`, `apstore changes discard`) and receipt pruning
  are not modeled; a damaged queue refuses every queue step, enrollment of
  an agent key included, and moves nothing. Restore and rollback are not
  modeled either: they mint with the current generation as parent, so a
  change's generation stays in every later lineage, which is what resolution
  needs; their recovery binding is
  [recovery_binding.tla](FORMAL_TLA_RECOVERY_BINDING_MODEL.md)'s. They can
  also replace the ASA set, several assets at once, which no action here
  does: `OperatorASA` adds or removes one asset per commit.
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
  `internal/signerapp/changequeue/asset_test.go`,
  `internal/signerapp/productruntime/changes_test.go`,
  `internal/genstore/operation_test.go`,
  `internal/signerapp/admin/changes_asset_test.go`,
  `internal/signerapp/daemon/change_review_test.go`, and
  `internal/signerapp/daemon/asset_change_test.go`.
