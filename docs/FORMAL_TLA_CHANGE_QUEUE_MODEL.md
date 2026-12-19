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
> that one asset's commit leaves a change for another approvable.
> Reference changes are checked in their own configuration
> (`change_queue_refs.cfg`: one agent filing two changes, each a policy
> change or a reference change for the one name with one of two
> envelopes, one generation after the first, no assets, envelopes under
> symmetry, and a restart of the process alone besides the power loss),
> whose recorded run generated 2,771,528 distinct states at depth 23 with
> no counterexamples, and its deep run (`change_queue_refs_deep.cfg`, two
> agents with a change each) 5,868,756 at depth 25; the normal and deep
> runs have no references and no restart of the process alone (see "Why
> the kinds are checked apart" below). Under `agent_changes` direct
> (`DirectMode`), `change_queue_direct.cfg` (one agent filing two changes,
> each a policy change or an asset change, the mode free to change between
> any two holds of the store mutation lock, one generation after the
> first) generated 641,842 distinct states at depth 22, and
> `change_queue_refs_direct.cfg` (`change_queue_refs.cfg`'s bounds with the
> mode free, but no restart of the process alone) 2,748,278 at depth 24;
> `change_queue_direct_gen2.cfg` (one change, two generations after the
> first, so a direct change's commit and the operator's both land)
> 206,766 at depth 19; their deep runs, `change_queue_direct_deep.cfg`
> (two generations after the first) and
> `change_queue_refs_direct_deep.cfg` (with restarts), reach 10,185,438
> states at depth 26 and 6,064,614 at depth 23 on the runner's one worker
> (24 on four), unchanged by the new guards and flags. The configurations before
> direct mode leave it out and keep their recorded state spaces.
> Twenty-one expected-failure negative controls each turn one guard off
> and must keep producing their counterexample. One of them, `change_queue_negative_uncertain.cfg`, is
> the earlier code, which read the lineage after an uncertain commit: see
> "OQ1, resolved" below.

This model checks the change queue: the changes enrolled agents file for
an operator's review, policy documents, an asset to add to the node's ASA
set, or a cosigner reference to import, and what becomes of each when the
operator approves it, or, under `agent_changes` direct, when its filing
applies it at once with its agent as the decider. An approval reserves the change durably, writes a
durable audit intent, commits the change as a generation carrying the
change's operation ID (or, for a reference, imports it into the product's
reference library), and records the outcome; one the node refuses before
any commit returns the change to pending, and a change an interrupted
approval left applying is resolved later from the store's lineage, or a
reference change from the library's file. The
queue file, the store root and the agent registry are each written with a
publish that can fail after its rename, and a crash can take back what was
not durable. The model is about what the queue may record, and what the
store may carry, when any of that fails part way: a generation never
carries a change's operation ID without a durable record that explains it,
a receipt never says applied or failed against what the store's lineage
holds, a reference change's receipt never says applied or failed against
whether its own import landed, a change never outlives the enrollment it
was filed under, and an agent is never told a filing stands that a crash
can take back.

The spec lives at [formal/change_queue.tla](formal/change_queue.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| CQ1 | A change's operation ID is carried by at most one generation ever minted, selected or not | `CQ1_OneGenerationPerOperation` |
| CQ2 | No generation carries a change's operation ID unless the change's reservation was durable and its audit intent written before the commit | `CQ2_CommitFollowsDurableReservationAndIntent` |
| CQ3 | A change's generation replaces the generation it was reserved at, which holds the base of the change's kind it was filed on: a policy change's policy set and snapshot, a new one in the model at every change's commit and every operator change to the ASA set, or an ASA set that can still add an asset change's asset; and a reference change's import is made over an absent name | `CQ3_CommitOnFiledBase` |
| CQ4 | A change recorded applied has a generation carrying its operation ID in the lineage the store root selects, across a crash (not a reference change, which mints none: CQ9) | `CQ4_AppliedOnlyIfLineageHoldsOp` |
| CQ5 | A change recorded failed has no generation carrying its operation ID in that lineage, across a crash (not a reference change) | `CQ5_FailedOnlyIfCommitDidNotLand` |
| CQ6 | A change is reserved, and so committed, only while its filer holds the enrollment the change was filed under | `CQ6_ReservedOnlyUnderTheFilersEnrollment` |
| CQ7 | An unlocked signer's store root is durable, so the lineage resolution reads before an approval is one a crash cannot take back | `CQ7_UnlockedRootIsDurable` |
| CQ8 | An agent is told its change is filed only once the queue holds it durably | `CQ8_AnsweredFilingIsDurable` |
| CQ9 | A reference change's receipt, in the queue file or its durable copy, says applied only if the change's own import reached the durable library, and failed only if it never did | `CQ9_ReferenceReceiptMatchesImport` |
| CQ10 | Generations that serve one policy base hold one ASA set: every commit that changes the set, an approved asset change's included, mints a new policy base | `CQ10_PolicyBaseFixesASASet` |
| CQ11 | A change applied without the operator's review, its agent the decider, was filed, reserved, and committed or imported while `agent_changes` was direct, and an asset change's filing read direct in both its holds of the store mutation lock | `CQ11_DirectOnlyUnderDirectMode` |
| CQ12 | A change its agent decides never waits for review: a filing is filed pending only where every read of the mode said review, an asset filing's two holds both, and a direct change the node refuses before its commit ends failed, never pending | `CQ12_DirectChangesNeverWaitForReview` |
| CQ13 | A change is reserved, an approval's or a direct filing's, only while the signer is unlocked and out of recovery | `CQ13_ReservedOnlyWhileUnlocked` |
| CQ14 | A change is reserved only on its own kind's base, a direct filing's included: a direct filing is judged as an approval is before its reservation, not only at its commit | `CQ14_ReservedOnItsBase` |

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
- `File` is `fileChangeLocked`: admitted for an unlocked signer
  (`AdmitsOnlyUnlocked`) and a filer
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
  The approval's admission (`ApprovalAdmits`) is the recovery and locked
  refusal; CQ13 observes every reservation's runtime state.
  `ApproveReserve` is `reserveLocked` over `changequeue.Queue.Reserve`:
  pending to applying, reserved at `ActivePaths().GenerationID()`. Then
  `applyReservedLocked`, the tail an approval and a direct filing share:
  a reservation that is not durable is refused through its `refuse`, for
  an approval `releaseLocked`. `Intent` is `LogChangeApplyIntentDurable`;
  an intent it cannot write is refused the same way.
- `Commit` is `commitChangeLocked`: for a policy change
  `commitAndReload` in `admin/policy.go` with `policyapply.Commit`, which
  checks the expected policy set and snapshot again, and for an asset
  change `commitAssetChangeLocked` through `mutateASASetLocked` in
  `admin/asaset.go`, whose `addASAEntry` checks the network's chain and
  the asset's addability again; both mint (`mintGeneration` for the ASA
  set) with `Parent` the active generation and the change's
  `OperationID`, and both mint a new policy base, an asset change's by
  adding its asset to the ASA set, which the policy context's snapshot
  digests (`AssetCommitMovesPolicyBase`; CQ10 observes it). A reference
  change has no `Commit`: `ImportRef` stands in for it, below.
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
  ends the change failed. Under a direct filing (`apprDirect`) the same
  refusal is `failReservedLocked`: applying to failed (`finishLocked`), as
  no review follows that could approve the change again
  (`DirectRefusalEndsFailed`; with it off the change returns to pending,
  which CQ12 refuses).
- Under `agent_changes` direct (`DirectMode`) the filing is the approval.
  `SetMode` is the operator's `agent_changes` update,
  `updateAdminSettingLocked` under `WithStoreMutation`
  (`SettingTakesStoreLock`), so the mode cannot change during any hold of
  the lock, an application's included. `FileBegin` is an asset filing's
  first hold (`fileAssetChange`): the filer admitted, no replay, and the
  mode read (`filingModeLocked`); `FileAbandon` is any end of the filing
  between the holds, the algod read failing, the request dropped, or the
  second hold's refusal. The hold that files reads the mode again
  (`HoldMode`; `ReadsModeUnderLock`), and an asset filing's second hold
  refuses one whose first hold read the other mode, in either direction,
  with nothing filed (`ModeAgrees`, `agent_changes_changed`;
  `RefusesModeChange`). Every filing hold, either mode's, first resolves
  the changes left applying (`resolveApplyingLocked` over
  `ResolveApplyingChanges`, which `Resolve` and `ResolveRef` cover,
  running whenever the lock is free), before its replay. Under review the
  hold files the change pending (`File`). Under direct it is `DirectFile`:
  `applyDirectLocked` through `fileJudgedLocked`, admitted as `File` is
  (`AdmitsOnlyUnlocked`), which judges the change as its filing
  does (`checkProposal`, `checkAssetProposal`), and for a reference as an
  approval does (`judgeReferenceLocked` over `referenceReadyLocked`, the
  hold-and-sync check the approval's `referenceBaseLocked` shares: the
  name not held, `ReferenceNameHeld(name, "")` under
  `ApprovalRespectsHold`, then the library synced under
  `ReserveSyncsLibrary` before the fresh read finds the name absent),
  reserves the generation current now, none for a reference, and in one
  publish (`reserveLocked` over `markStale` and `Queue.FileDirect`, which
  files the change already reserved, with the filer as `DecidedBy` and
  the record marked `direct`) marks stale every pending change off its
  base and files the change applying: none to applying, never pending.
  The approval's tail then runs as it does for the operator (`Intent`,
  `Commit` or `ImportRef`, `Finish` or `RefFinish`, `FinishAbandon`).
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
  power loss: the queue, the root and the registry each come back as last
  written or last durable, the approval in flight and any revocation pass
  not yet run are gone, and the signer starts locked. `Restart` is a
  restart of the process alone, in the configurations with references
  (`Restarts`): every file stays as the page cache holds it, so nothing
  live is taken back and nothing more is durable, and the same state is
  lost. `Signer.loadChangeQueue` (`daemon/run.go`) loads the queue file
  through `productruntime.Runtime.LoadChangeQueue`, which syncs the
  file's directory: the queue loaded is durable then, or, if that sync
  fails, marked not durable (`changesUnsynced`), and a later write or
  hold check publishes it again (`ResyncQueue`). With `LoadSyncsQueue`
  off, the queue loaded counts as durable whether or not it is, as before
  that sync. Every unlock's `genstore.ReconcileStoreRoot` syncs the same
  directory, but the hold does not rely on it.
- A reference change (`target` one of `Envelopes`, all for one name) has
  the name's file as its base: `lib`, absent or an envelope with its
  writer, and `libDurable`, what a crash cannot take back. The writer is a
  ghost (the change whose import wrote the file, or `NoOp` for the
  operator's); the code's file holds only the envelope, and the outcome is
  read from the envelope alone, as `sameReferenceAuthority` compares it.
  `File` is `fileReferenceChange` and `checkReferenceProposal`: the name
  absent, else a refusal (`no_change` for the same envelope,
  `reference_in_use` otherwise). `OffBase` is `referenceLibrary.moved`:
  the name holds anything. The approval is `referenceBaseLocked`: a name
  another change's record holds refuses it (`ReferenceNameHeld(name,
  rec.ID)`, `reference_name_held`, no step; `ApprovalRespectsHold`), the
  library's directory is synced (`fsutil.SyncDir`; a failed sync refuses,
  no step), and the fresh read ends the change stale (`ApproveStale`,
  `reference_in_use`) or lets it be reserved with no generation
  (`ApproveReserve`, `ChecksRefBase`), the sync making a removal that was
  not durable durable before the read (`ReserveSyncsLibrary`). The
  approving change's own record never holds the name against it: its
  reservation is written only once the queue is published again, and
  durably, before anything is imported; a queue that cannot be published
  again refuses that write (`change_queue_unavailable`), which is no step.
  `ImportRef` is `commitReferenceChangeLocked` over `cosignerrefs.Import`
  (`putRecord`: the product directory, which holds `cosigners/`, synced,
  then `fsutil.WriteFileDurable`): in any runtime state, since `Import`
  checks no lock; over an absent file it writes the change's envelope
  durably, or with its directory's sync failed, or fails before its rename
  (the product directory's sync failing included); over the same envelope
  it writes nothing, syncing the directory so that a retry makes an
  earlier import durable (`SyncLib`), and over another it fails. It sets
  `unguardedMint` and `offBaseMint` as `Commit` does. `RefFinish` is `referenceOutcome`
  and `finishApprovalLocked`: `cosigners/` synced (`ResolveSyncsLibrary`;
  no directory is failed), the name read back, and applied (the change's
  envelope), failed (nothing) or unknown (another envelope) recorded; a
  sync or read that fails is `FinishAbandon`, answered
  `reference_import_uncertain`, the change left applying. `CommitRefused`
  excludes a reference change. `ResolveRef` is `ResolveApplyingChanges`'s
  reference arm, which needs no keyring: the same sync and read for each
  reference change the queue holds applying, any subset of them decided.
  It runs at startup before the unlock and the admin listener
  (`daemon/run.go` `loadChangeQueue`), at each unlock, before each
  approval, and before each of the operator's imports and removals; the
  model runs it whenever the store mutation lock is free, in any runtime
  state. `NameHeld` is `productruntime.Runtime.ReferenceNameHeld(name,
  "")`: a reference change applying, or the queue's last write not durable
  and any reference record, a receipt included, naming the name, since the
  durable file may then still say applying (a late outcome, or a late
  release). `AdminImportRef` and `AdminRemoveRef` are
  `admin/cosigner_refs.go` `ImportCosignerReference` and
  `RemoveCosignerReference`, each resolving the applying reference changes
  and then refusing a held name (`referenceNameHeldLocked`,
  `HoldsReferenceName`), on an unlocked signer: their handlers refuse any
  other (`requireUnlockedRuntime`). That check comes before the store
  mutation lock, so an operator's lock can land between them, but the lock
  takes no store lock and moves neither the queue nor the library, so the
  import commutes with it. The removal is `fsutil.RemoveDurable`, whose
  directory sync may fail; a removal of a name already absent syncs the
  directory, so its retry makes the earlier removal durable, which
  `SyncLib`, any later sync of the library's directory, covers. `Crash`
  brings the file back as last durable and keeps a reference change's kind
  for as long as the queue holds it: a receipt keeps the name, which the
  hold reads, and its outcome is never a lineage's (CQ4 and CQ5 exclude
  reference changes).

CQ2, CQ3, CQ6, CQ8 and CQ9 are history flags or read one, set by the
step that would break them: `unguardedMint` by a commit or import whose
change's reservation is not durable or whose intent was not written,
`offBaseMint` by a commit whose change is off its own kind's base or
reserved at another generation, or an import over a name that is not
absent, `reservedOutsideEnrollment` by a reservation whose filer is not
enrolled or is enrolled anew since the change was filed,
`answeredUndurable` by an answer that a change is filed while the durable
queue lacks it, and `refWrote` by the step that makes a change's own
import durable in the library, which CQ9 compares with the change's
receipt. CQ11's flag, `undelegated`, is set by a direct filing made while
the mode is review, or an asset filing's whose first hold read review,
and by a commit or import of a direct filing's change made while the mode
is review; `apprDirect` is a ghost marking the application in flight as a
direct filing's. A direct filing also sets `reservedOutsideEnrollment` as
`ApproveReserve` does, so CQ6 observes its reservation. CQ12's flag,
`waitedDirect`, is set by a filing that files pending while the mode in
effect is direct, or an asset filing's whose first hold read direct, and
by a release that returns a direct filing's change to pending. CQ13's,
`reservedLocked`, and CQ14's, `reservedOffBase`, are set by a reservation,
`ApproveReserve`'s or `DirectFile`'s, made while the signer is not
unlocked, or of a change off its kind's base: a policy change not on the
current policy, an asset change whose asset the set holds, a reference
change whose name is not absent. They observe the reservation itself, so
a guard a commit's own check would catch later is still found missing at
the reservation.

Each negative control sets one guard constant to `FALSE` and must violate
the invariant its configuration names:

| Configuration | Guard off | Violates | Found after |
|---|---|---|---|
| `change_queue_negative_reserve.cfg` | `ReserveBeforeCommit`: commit without a durable reservation and intent | `CQ2_CommitFollowsDurableReservationAndIntent` | 300 states, depth 4 |
| `change_queue_negative_base.cfg` | `ChecksBase`: neither the approval nor the commit checks a policy change's base | `CQ3_CommitOnFiledBase` | 15,574 states, depth 6 |
| `change_queue_negative_assetbase.cfg` | `ChecksAssetBase`: neither the approval nor the commit checks an asset change's base, its asset still one the ASA set can add | `CQ3_CommitOnFiledBase` | 10,382 states, depth 6 |
| `change_queue_negative_filer.cfg` | `ApprovalChecksFiler`: the approval does not check its filer is enrolled | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 398 states, depth 4 |
| `change_queue_negative_reenroll.cfg` | `EnrollRetiresFirst`: an enrollment does not first retire the key's earlier changes | `CQ6_ReservedOnlyUnderTheFilersEnrollment` | 2,425 states, depth 5 |
| `change_queue_negative_resolve.cfg` | `ResolveWalksLineage`: resolution reads only the current generation | `CQ5_FailedOnlyIfCommitDidNotLand` | 94,755 states, depth 8 |
| `change_queue_negative_uncertain.cfg` | `UncertainWaitsForReconcile`: an approval reads the lineage of a root whose commit was uncertain, as the earlier code did | `CQ4_AppliedOnlyIfLineageHoldsOp` | 31,726 states, depth 7 |
| `change_queue_negative_release.cfg` | `ReleaseOnlyBeforeCommit`: an approval also releases after a commit that did not land or was uncertain | `CQ1_OneGenerationPerOperation` | 256,455 states, depth 9 |
| `change_queue_negative_replay.cfg` | `ReplayAfterSync`: a retried filing is answered from the live queue | `CQ8_AnsweredFilingIsDurable` | 102 states, depth 3 |
| `change_queue_negative_assetpolicy.cfg` | `AssetCommitMovesPolicyBase`: an asset change's commit keeps its parent's policy base | `CQ10_PolicyBaseFixesASASet` | 2,015 states, depth 5 |
| `change_queue_negative_refbase.cfg` | `ChecksRefBase`: neither the approval nor its reservation checks a reference change's name is absent | `CQ3_CommitOnFiledBase` (and `CQ9_ReferenceReceiptMatchesImport`) | 9,581 states, depth 6 |
| `change_queue_negative_hold.cfg` | `HoldsReferenceName`: the operator's import and removal ignore the hold | `CQ9_ReferenceReceiptMatchesImport` | 31,412 states, depth 7 |
| `change_queue_negative_approvalhold.cfg` | `ApprovalRespectsHold`: an approval reserves a reference change while its name is held | `CQ9_ReferenceReceiptMatchesImport` | 465,986 states, depth 11 |
| `change_queue_negative_refreserve.cfg` | `ReserveSyncsLibrary`: an approval reads the name and reserves without syncing the library's directory | `CQ9_ReferenceReceiptMatchesImport` | 31,501 states, depth 7 |
| `change_queue_negative_refsync.cfg` | `ResolveSyncsLibrary`: a reference change's outcome is read without syncing the library's directory | `CQ9_ReferenceReceiptMatchesImport` | 8,582 states, depth 6 |
| `change_queue_negative_loadsync.cfg` | `LoadSyncsQueue`: the queue loaded at a restart counts as durable without its directory's sync | `CQ9_ReferenceReceiptMatchesImport` | 396,252 states, depth 10 |
| `change_queue_negative_modeentry.cfg` | `ReadsModeUnderLock`: an asset filing's second hold trusts the mode its first hold read | `CQ11_DirectOnlyUnderDirectMode` | 3,358 states, depth 5 |
| `change_queue_negative_modeupgrade.cfg` | `RefusesModeChange`: an asset filing's second hold follows the mode it reads without comparing it with the first hold's | `CQ11_DirectOnlyUnderDirectMode` | 776 states, depth 4 |
| `change_queue_negative_modelock.cfg` | `SettingTakesStoreLock`: an `agent_changes` update does not wait for the store mutation lock | `CQ11_DirectOnlyUnderDirectMode` | 9,564 states, depth 6 |
| `change_queue_negative_directrelease.cfg` | `DirectRefusalEndsFailed`: a direct filing the node refuses before its commit returns to pending, as an approval's does | `CQ12_DirectChangesNeverWaitForReview` | 3,157 states, depth 5 |
| `change_queue_negative_admitlocked.cfg` | `AdmitsOnlyUnlocked`: an agent's filing is admitted while the signer is locked or in recovery | `CQ13_ReservedOnlyWhileUnlocked` | 1,274 states, depth 4 |

The first ten of these run on the normal configuration, the six reference
controls on `change_queue_refs.cfg`, the three mode controls and the
direct-release control on `change_queue_direct.cfg`'s bounds, and the
admission control on `change_queue_refs_direct.cfg`'s. The direct-release
control refuses a direct filing's change after its reservation (a
reservation not durable, an intent not written) and returns it to
pending, where it waits for a review nobody asked for. The admission
control files a direct reference change on a locked signer: a policy or
asset change's commit would refuse there (`CommitRefused`), but a
reference's import checks no lock, so the admission is its only gate. The mode-entry control begins an
asset filing under direct, switches to review while the asset is read,
and lets the second hold apply it at once on the first hold's read. The
mode-upgrade control is the other direction: a filing begun under review,
a switch to direct during the read, and a second hold that applies it on
its own read, so an asset read for review is applied without one; with
the comparison, the code refuses both (`agent_changes_changed`). The
mode-lock control switches to review once a direct filing's change is
reserved and its intent written, and its commit lands under review.
The reference controls each find a second writer of the name, or a read
of it that a crash can take back, while the file is the outcome's only
evidence. The base control files a change, has the operator import the
same envelope, and approves the change: its import writes nothing and its
receipt says applied. CQ3 is found first; CQ9 alone fails after 9,595
states at depth 6, when a restart after the reservation lets resolution
read the operator's file as the change's import. The hold control reserves
a change whose intent cannot be written and whose release is not
recorded, so it stays applying; the operator imports the change's
envelope, and resolution records the change applied. The approval-hold
control does the same with a second change for the name, from the same
agent here (the code refuses one agent a second pending change for a
name, so this is two agents' changes there; on the refs deep bounds, with
two agents, the control fails the same way after 662,945 states at depth
11): the second change imports the envelope, and resolution records the
first applied. The reserve control removes the operator's envelope with
the removal's directory sync failed, approves a change for the same
envelope, and crashes: the removed file comes back, and resolution
records the change applied. `cosignerrefs.Remove` is durable now
(`fsutil.RemoveDurable`), and a retried removal syncs the directory, but
a removal whose sync fails is not durable until then, so the approval's
own sync stays load-bearing; with every removal durable (a mutation
below) the reserve control holds. The sync control records applied an
import whose directory sync failed. The load-sync control releases a
reserved change whose release write was late, so the durable file still
says applying, restarts the daemon, which with `LoadSyncsQueue` off takes
the queue it loads as durable, lets the operator import the change's
envelope once the signer is unlocked (the hold's clause for a queue that
is not durable is gone), and a power loss brings back applying for
resolution to record applied. On the same bounds it breaks CQ8 sooner
(4,319 states, depth 5): a filing whose write was late, a restart, and a
retried filing answered from a queue that is not durable. The code was
safe before only because every unlock's `ReconcileStoreRoot` syncs the
same directory, which nothing recorded as load-bearing; the load's own
sync is now the guard.
The asset-policy control is the D3a spec review's mutation, which no
earlier invariant observed: with the asset commit keeping its parent's
policy base, `Safety` as it stood held, while two generations served one
policy base with different ASA sets; CQ10 now fails on it.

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

The reference kind's mutations were run on `change_queue_refs.cfg`, with
`Restart`, every invariant listed apart: a violation on one worker, the
first one recorded, a full run on eight (its count does not depend on the
workers):

| Mutation | Result |
|---|---|
| A crash forgets a reference record's kind once it is no longer pending | `CQ4` after 27,084 states, depth 7: a reference receipt read as a policy change's, with no generation behind it |
| The hold leaves out the queue that is not durable | `CQ9` after 79,228, depth 8: a release whose write was late, the operator's import, a crash that brings back applying, resolution |
| The hold, under a queue that is not durable, counts only pending and applying records | `CQ9` after 163,591, depth 9: a failed outcome whose write was late, the operator's import, a crash, resolution |
| A load whose directory sync fails counts the queue as durable | `CQ8` after 4,319, depth 5: a filing whose write was late, a restart, a retried filing answered from a queue that is not durable; `CQ9` alone after 398,196, depth 10, the load-sync control's trace |
| The unlock's reconcile syncs the queue's directory and the load does not (`LoadSyncsQueue` off; `Unlock` and `Reconcile` each start their resolution from `qDurable' = qLive`, `qSynced' = TRUE`, and a publish of what they decide that fails leaves `qDurable` at that synced queue) | holds, 2,290,900 states at depth 23: `ReconcileStoreRoot`'s sync would cover a restart too, but only because the operator's import waits for the unlock; the hold does not rely on it |
| As above, and the operator's import and removal run in any runtime state (`AdminImportRef` and `AdminRemoveRef` without `rt = "unlocked"`) | `CQ9` after 165,150, depth 9: a late release, a restart, the operator's import on the locked signer, a power loss, resolution |
| The operator's import and removal run in any runtime state | holds, 2,771,528 states, the positive run's count: with the load's sync, a locked signer adds no reachable state |
| The approval's hold counts the approving change's own record | holds, 2,771,528 states: the approval needs the queue durable anyway, so the change's own record never held it there; the exclusion is availability |
| Every removal is durable, and the approval does not sync the library (`ReserveSyncsLibrary` off) | holds, 1,598,436 states: the approval's sync covers only a removal whose own sync failed |
| Reference resolution runs only on an unlocked signer | holds, 2,771,408 states: where it runs is availability, not the receipt's truth |
| Filing does not check the name is absent | holds, 2,829,608 states: the approval's fresh read covers it |
| The approval's stale ending ignores the hold | holds, 2,774,408 states: ending a change stale writes no name; the code checks the hold first, and the change stays pending |

The direct path's mutations were run on one worker with the invariant
named checked alone, on `change_queue_direct.cfg` unless the row says
`refs`, on `change_queue_refs_direct.cfg`:

| Mutation of `DirectFile` | Result |
|---|---|
| No check that the filer is enrolled | `CQ6` after 709 states, depth 4: the agent's revocation is published, the mode becomes direct, and the revoked agent's filing is reserved |
| No check of the reference name's hold (refs) | `CQ9` after 545,544, depth 10: a direct filing for the name is left applying when its intent cannot be written; a second direct filing for the name imports it; resolution reads that import as the first change's own |
| No sync of the library before its read (refs) | `CQ9` after 61,842, depth 7: the operator imports the reference and removes it, the removal not yet durable; a direct filing for the name reserves; a crash brings the operator's record back, and resolution reads it as the change's own import |
| No check that the reference name is absent (refs) | `CQ3` after 22,891, depth 6: the operator imports the reference, and a direct filing for the name imports over it |
| No check that the asset is not in the set | `CQ14` after 2,712 states, depth 5: the change is reserved for an asset the set holds. The commit's own addability check (`addASAEntry`, `ChecksAssetBase`) would still refuse it, which is why it held before CQ14 observed the reservation |
| As above, and the commit does not check a direct change's base | `CQ14` after 2,712, depth 5; on `change_queue_direct_gen2.cfg`, `CQ3` after 14,921, depth 7: the direct change's commit lands off the base its filing read. `change_queue_direct.cfg` cannot reach the CQ3 violation, as with one generation the operator's commit and the change's cannot both land |
| The policy change's base is not recorded at filing, and the commit does not check a direct change's base | `CQ14` after 636, depth 4; on `change_queue_direct_gen2.cfg`, `CQ3` after 5,307, depth 6, for the same reason |
| No stale marking of the others | holds on every configuration, the deep run's included (10,374,038 states at depth 26): marking stale is hygiene, not safety, as each pending change's base is checked again at its approval (`ApproveStale`); the code's mutant that skips it is caught by its tests |
| No check that the signer is unlocked | `CQ13` after 1,203, depth 4 on refs (548, depth 4, on `change_queue_direct.cfg`): a direct reference filing reserves and imports on a locked signer. For a policy or asset change the commit's refusal (`CommitRefused`) would stop the commit, but a reference's import checks no lock, so the commit's refusal does not cover it |
| No durable queue first | holds, 659,804 states, and 2,774,254 on refs, which has no restart: the reservation's own publish must be durable before the intent and commit (CQ2), and the direct answer, which needs it, is not modeled (see below for every such guard) |

The steps around it, mutated the same way:

| Mutation | Result |
|---|---|
| A direct filing's refusal before its commit releases the change to pending (`Release`) | `CQ12` after 3,157, depth 5, as the direct-release control |
| A review filing's second hold does not compare the mode with the first's (`File` without `ModeAgrees`) | `CQ12` after 3,275, depth 5: an asset filing begun under direct is filed pending under review |
| A review filing does not read the mode (`File` without `HoldMode = "review"`) | `CQ12` after 164, depth 3: a filing under direct is filed pending |
| The approval does not refuse a locked signer (`ApprovalAdmits` without `rt = "unlocked"`) | `CQ13` after 335, depth 4 on `change_queue_refs.cfg`: a reference change is reserved and imported on a locked signer |

Some uses of two guards no invariant protects: the steps take them as the
code does, and a full run without them holds, so a fault there would be
caught only by the code's tests:

| Guard removed | Result |
|---|---|
| `AdmitsOnlyUnlocked` in `File` and `FileBegin` | holds, 696,870 states, and 2,909,818 on refs: neither reserves a change, and CQ13 is about reservations. In `DirectFile` CQ13 needs it (above). `TestEveryKindOfFilingIsRefusedLockedOrInRecovery` covers the code's refusal under both modes |
| `qSynced` in every step that updates the queue, all fourteen at once (the filings, endings, approvals, outcomes, resolutions, retirements and enrollment) | holds, 1,262,660 states, 3,965,442 on refs, 271,000 on `change_queue_direct_gen2.cfg`, 3,868,142 on `change_queue_refs.cfg`, with its restarts, and 34,549,492 on `change_queue.cfg`: each publish writes the whole queue, so a durable one covers the writes before it. `qSynced` itself is needed in two other places: `Replay` (`ReplayAfterSync`, CQ8), and the name hold's reading of a queue that is not durable (`HeldExcept`, CQ9) |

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
  reused with other content (`ErrRequestConflict`), a key, asset or
  reference name a pending change of the same agent already names
  (`ErrTargetConflict`, so one agent may hold two changes for one asset
  or one name here, which the code refuses and two agents may do), and
  the expiry stamp are not modeled.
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
- References have one name. Every reference change, and the operator's
  imports and removals, are for it; envelopes are model values, and two
  changes may propose the same one, which the approval-hold control needs.
  The Witness Key ID check (an ID imported under another name is refused
  at filing, `no_change`, and stale at approval) needs a second name and
  is not modeled; nor is the name's shape, the 64-character cap on an
  agent's name, or the node role (a cosigner node refuses reference
  filings in `rest`, before any step). An invalid entry under the name is
  a hand edit, out of scope as for every store file, so the positive
  configuration never reaches `unknown`: under the hold nothing but the
  change writes its name. A library that cannot be read is not modeled
  either: the filing refuses (`policy_unavailable`), `markStale` marks no
  reference change stale, and the approval refuses with nothing reserved,
  so each leaves a change pending or unfiled. The product directory's sync
  in `putRecord`, which the first import's new `cosigners/` directory
  needs, is part of the import's own durable write, and a missing
  directory reads as absent. The approval's `cosigners.manage` check
  (`authorizeReference`, under the store mutation lock on the record the
  approval reads) refuses with no step, and is not modeled.
- `Restart` runs only in the configurations with references (`Restarts`
  is FALSE elsewhere, so the normal and deep runs keep the state spaces
  recorded before it). The policy changes of the refs configurations see
  it, and the queue's load is the same for every kind. Asset changes,
  which only the normal and deep runs have, were explored across it once
  by hand: `change_queue.cfg` with `Restarts = TRUE` holds `Safety`,
  43,899,472 states at depth 24, two and a half times the normal run CI
  makes on every push.
- Reference resolution (`ResolveRef`) runs whenever the store mutation
  lock is free, in any runtime state, which over-approximates startup,
  unlock, each approval and each direct import or removal; the lineage
  resolution (`Resolve`, `Unlock`, `Reconcile`) is unchanged and leaves
  reference changes to it. `SyncLib` likewise runs at any time.
- A queue damaged at load holds no name (Q5 of the D3 design): the discard
  repair removes every receipt, and a wrong receipt grants nothing. The
  damaged queue is not modeled, as before. Its load is not synced either,
  so a power loss could still bring back an earlier file that said
  applying: that corner relies on every unlock's `ReconcileStoreRoot`,
  which syncs the same directory before the operator's import or removal,
  each waiting for an unlocked signer, can write the name. `ReferenceNameHeld` reads the
  queue a failed write intended when the file is unreadable after it; that
  case is not modeled either.
- The mode is the one in effect, which is the saved one whenever it is
  direct: a switch to direct is published only once saved, and only
  review, the restrictive value, is ever in effect unsaved
  ([setting_publish.tla](FORMAL_TLA_SETTING_PUBLISH_MODEL.md), SP2), so
  the code reads the mode in effect (`filingModeLocked`) and has no rule
  for a direct that is not saved. A review that is not saved is review
  here, as modeled; what an unsaved review may not do, an agent's
  enrollment or a restore giving an agent keys, is
  [recovery_binding.tla](FORMAL_TLA_RECOVERY_BINDING_MODEL.md)'s RB7.
- The direct-change budget is not modeled: it is charged after the change
  is judged and before the `Queue.FileDirect` publish, and refunded when
  the queue files nothing; its refusal files nothing
  (`direct_change_limit`), so it is no step, and it bounds a resource,
  not the agent's authority.
- What a direct filing answers (`directResult`) is not modeled: `201` with
  the change as the queue holds it once its reservation was durable, or
  once a later write recorded its outcome, which published the
  reservation again first; otherwise `change_not_durable`, and a retry
  returns it. CQ8 covers the filing answered pending; the direct answer
  is covered by tests
  (`TestADirectChangeTheQueueMayNotHoldIsResolvedLater`,
  `TestADirectRefusalAfterTheReservationEndsTheChangeFailed`).
- An asset filing's two holds are modeled only under `DirectMode`, where
  the mode read in the first matters; without it, as before direct mode,
  the filing is one step (`Begun`), and every earlier configuration keeps
  its recorded state space and its counterexamples' counts (`Next` keeps
  the steps' order, the direct steps after them). A policy or reference
  filing has one hold, whose read the mode cannot change.
- The model is safety-only. That a change left applying is eventually
  resolved, and a pending one eventually ended, is not checked.

### Why the kinds are checked apart

The normal and deep configurations have no envelopes, and
`change_queue_refs.cfg` no assets, so no run explores asset changes and
reference changes together. Each kind is judged by its own base: a
reference change's is its name's file, which no policy or asset commit
touches, and its import touches no generation, so it moves no policy base
(the policy context's snapshot digests the ASA set, not the reference
library) and stales only reference changes. The kinds therefore meet only
in the queue's shared steps: filing and the stale marking it does, the
store mutation lock an approval holds, release, revocation and
re-enrollment, the queue file's publish and crash, and resolution. Both
configurations explore those steps with a policy change beside the other
kind; a restart of the process alone, which only the refs configurations
explore, loads the queue the same way for every kind. The product of all three kinds, with the normal run's bounds, would
multiply the normal run that CI runs on every push (about 15 minutes on
its single worker) by the reference library's states. The direct
configurations split the same way: `change_queue_direct.cfg` has no
envelopes and `change_queue_refs_direct.cfg` no assets.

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
java -jar tla2tools.jar -config docs/formal/change_queue_refs.cfg \
  docs/formal/change_queue.tla
java -jar tla2tools.jar -config docs/formal/change_queue_direct.cfg \
  docs/formal/change_queue.tla
java -jar tla2tools.jar -config docs/formal/change_queue_refs_direct.cfg \
  docs/formal/change_queue.tla
java -jar tla2tools.jar -config docs/formal/change_queue_direct_gen2.cfg \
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
  `internal/signerapp/changequeue/reference_test.go`,
  `internal/signerapp/productruntime/changes_test.go`,
  `internal/genstore/operation_test.go`,
  `internal/signerapp/admin/changes_asset_test.go`,
  `internal/signerapp/daemon/change_review_test.go`,
  `internal/signerapp/daemon/asset_change_test.go`,
  `internal/signerapp/daemon/reference_change_test.go`, and
  `internal/signerapp/daemon/agent_direct_test.go`.
