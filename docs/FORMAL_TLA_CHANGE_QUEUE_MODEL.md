# Change Queue Machine-Checkable Model

> Status: TLC checked with one client filing two changes, each a policy
> change or an asset change for the one asset of the normal bounds, and
> two generations minted after the first; the recorded positive run
> generated 13,561,720 distinct reachable states at depth 24 with no
> counterexamples, and the deep run (`change_queue_deep.cfg`, two clients
> with a change each and two assets, clients and assets under symmetry,
> the same generation budget) about 206 million distinct states (on
> seventeen workers; its entry in `metrics_deep.json` records only that it
> completes). Changes for two different assets that both apply are
> explored only in the deep run, for CI's cost: a second asset multiplies
> the normal run, which CI runs on every push, and no invariant depends on
> that case, which shows only that one asset's commit leaves a change for
> another approvable. Reference changes are checked in their own
> configuration (`change_queue_refs.cfg`: one client filing two changes,
> each a policy change or a reference change for the one name with one of
> two envelopes, one generation after the first, no assets, envelopes
> under symmetry, and a restart of the process alone besides the power
> loss), whose recorded run generated 3,204,312 distinct states at depth
> 24 with no counterexamples, and its deep run
> (`change_queue_refs_deep.cfg`, two clients with a change each)
> 13,029,761 at depth 26; the normal and deep runs have no references and
> no restart of the process alone (see "Why the kinds are checked apart"
> below). The four positive runs count states under `UsedView`, which
> leaves out what an ended change no longer uses (see "Modeling choices
> and limits"). Twenty expected-failure negative controls each turn one
> guard off and must keep producing their counterexample. One of them,
> `change_queue_negative_uncertain.cfg`, is the earlier code, which read
> the lineage after an uncertain commit: see "OQ1, resolved" below.

This model checks the change queue: the changes that clients allowed to
deploy file for
the operator's review, policy documents, an asset to add to the node's ASA
set, or a cosigner reference to import, and what becomes of each when the
operator approves it. An approval reserves the change durably, writes a
durable audit intent, commits the change as a generation carrying the
change's operation ID (or, for a reference, imports it into the product's
reference library), and records the outcome; one the node refuses before
any commit returns the change to pending, and a change an interrupted
approval left applying is resolved later from the store's lineage, or a
reference change from the library's file. The
queue file, the store root and the client registry are each written with a
publish that can fail after its rename, and a crash can take back what was
not durable. The model is about what the queue may record, and what the
store may carry, when any of that fails part way: a generation never
carries a change's operation ID without a durable record that explains it,
a receipt never says applied or failed against what the store's lineage
holds, a reference change's receipt never says applied or failed against
whether its own import landed, a change never outlives the operator's
grant it was filed under (the "may deploy" flag on the client's enrolled
key), and a client is never told a filing stands that a crash can take
back.

The spec lives at [formal/change_queue.tla](formal/change_queue.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| CQ1 | A change's operation ID is carried by at most one generation ever minted, selected or not | `CQ1_OneGenerationPerOperation` |
| CQ2 | No generation carries a change's operation ID unless the change's reservation was durable and its audit intent written before the commit | `CQ2_CommitFollowsDurableReservationAndIntent` |
| CQ3 | A change's generation replaces the generation it was reserved at, which holds the base of the change's kind it was filed on: a policy change's policy set and snapshot, a new one in the model at every change's commit and every operator change to the ASA set, or an ASA set that can still add an asset change's asset; and a reference change's import is made over an absent name | `CQ3_CommitOnFiledBase` |
| CQ4 | A change recorded applied has a generation carrying its operation ID in the lineage the store root selects, across a crash (not a reference change, which mints none: CQ9) | `CQ4_AppliedOnlyIfLineageHoldsOp` |
| CQ5 | A change recorded failed has no generation carrying its operation ID in that lineage, across a crash (not a reference change) | `CQ5_FailedOnlyIfCommitDidNotLand` |
| CQ6 | A change is reserved, and so committed, only while its filer is enrolled and holds the grant to deploy the change was filed under | `CQ6_ReservedOnlyUnderTheFilersGrant` |
| CQ7 | An unlocked signer's store root is durable, so the lineage resolution reads before an approval is one a crash cannot take back | `CQ7_UnlockedRootIsDurable` |
| CQ8 | A client is told its change is filed only once the queue holds it durably | `CQ8_AnsweredFilingIsDurable` |
| CQ9 | A reference change's receipt, in the queue file or its durable copy, says applied only if the change's own import reached the durable library, and failed only if it never did | `CQ9_ReferenceReceiptMatchesImport` |
| CQ10 | Generations that serve one policy base hold one ASA set: every commit that changes the set, an approved asset change's included, mints a new policy base | `CQ10_PolicyBaseFixesASASet` |
| CQ11 | A change is reserved only while the signer is unlocked and out of recovery | `CQ11_ReservedOnlyWhileUnlocked` |
| CQ12 | A change is reserved only on its own kind's base: the approval judges it before its reservation, not only at its commit | `CQ12_ReservedOnItsBase` |
| CQ13 | A change is filed only by a client that may deploy as the registry stands when it is filed | `CQ13_FiledOnlyUnderTheGrant` |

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
  (`AdmitsOnlyUnlocked`) and a filer the registry holds and lets deploy, read
  again under the store mutation lock (`admitClientLocked` over
  `principalStands`, `FilingChecksGrant`; the connection's revocation flag is
  [connection_revocation.tla](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md)'s),
  on the current base of its kind (`filePolicyChangeLocked`'s
  `checkProposal`; `fileAssetChange`'s `checkAssetProposal`, an asset the
  set can add), marking stale in the same update every pending change off
  its base (`markStale` over `nodeBase.stale`). An asset filing
  (`fileAssetChange`) reads the asset from the node's algod between two
  holds of the store mutation lock; the read moves nothing, so it is no
  step, and `File` is the second hold, which admits the filer and answers a
  replay again before it files. Every filing hold first resolves the changes
  left applying (`resolveApplyingLocked` over `ResolveApplyingChanges`,
  which `Resolve` and `ResolveRef` cover, running whenever the lock is
  free), before its replay. Only a durable publish answers the client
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
  and may deploy (`principalStands`; `ApprovalChecksFiler`,
  `ApprovalChecksGrant`) and the node still holds every key it names
  (`checkKeysStillHeld`), and then its own base (`checkChangeBaseLocked`;
  `ChecksBase` for a policy change, `ChecksAssetBase` for an asset change),
  ending it and every other pending change off its base as stale if the base
  moved (`ApproveStale`, `endStaleLocked`). For an asset change
  `assetBaseLocked` then judges the read: an asset that changed since the
  filing, or is gone, ends the change stale, with every other pending change
  off its base, in one publish (`ApproveDrift`, `endStaleLocked` again); a
  read that failed, or none made for this change, refuses the approval with
  nothing moved. A refusal among these moves nothing, so it is no step.
  The approval's admission (`ApprovalAdmits`) is the recovery and locked
  refusal (`AdmitsOnlyUnlocked`); CQ11 observes every reservation's runtime state.
  `ApproveReserve` is its `changequeue.Queue.Reserve`:
  pending to applying, reserved at `ActivePaths().GenerationID()`. Then
  `applyReservedLocked`: a reservation that is not durable is refused
  through `releaseLocked`. `Intent` is `LogChangeApplyIntentDurable`;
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
  Resolution runs before every approval and every filing, and at the end of
  `daemon/admin_services.go::reconcileGenerationsLocked`, after
  `genstore.ReconcileStoreRoot` has synced the root's directory (unlock,
  startup unlock, and the recovery reconcile `reconcileReloadAndPromote`).
  It never fails: a change whose lineage read fails stays applying.
- `may` is the clients whose registry line lets them deploy
  (`clientregistry.Entry.MayDeploy`). It is part of the registry file, so
  `PublishRegistry` writes it with the membership, and a crash takes both
  back together or neither. `RevokeRegistry` is the registry publish in
  `enrollment.Service.Revoke`/`RevokeAll`, and `GrantOff` the one in
  `denyDeploy` (`productruntime.Runtime.SetClientDeploy`), each before and
  outside the lock; `RetirePass` is `endConnections`, and `denyDeploy`'s
  second step, which under the lock retires the key's pending changes
  (`RetireChangesLocked`, nothing for a key that may deploy by then). It is
  best effort: a revocation warns if it cannot, and taking the grant away
  reports it. `Enroll` is `enrollment.Service.Approve` and
  `enrollment.Service.ImportClient`: the registry publish alone, outside the
  lock, the key without the grant and the queue as it is
  (`EnrollGivesNoGrant`). `Grant` is `allowDeployLocked`: the
  operator lets an enrolled key deploy, under the lock, its earlier changes
  retired durably before the registry publish. It is refused if the
  retirement cannot be made durable (`RetireFirstLate`), or if the queue is
  damaged (`productruntime.ErrChangeQueueDamaged`, a refusal that moves
  nothing). A grant whose registry file cannot be read back after a failed
  write is refused too, and the registry committed to leaves it out
  (`publishRegistryFileLocked`, `addsGrant`), so it moves nothing here
  either. `epoch` is a ghost that counts the grants to each client, so a
  change can be tied to the grant it was filed under; a key enrolled again
  has none until the operator gives it one, so a grant is of one enrollment
  too.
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

CQ2, CQ3, CQ6, CQ8, CQ9 and CQ13 are history flags or read one, set by the
step that would break them: `unguardedMint` by a commit or import whose
change's reservation is not durable or whose intent was not written,
`offBaseMint` by a commit whose change is off its own kind's base or
reserved at another generation, or an import over a name that is not
absent, `reservedOutsideGrant` by a reservation whose filer may not
deploy or was given the grant anew since the change was filed,
`filedUngranted` by a filing of a client that may not deploy,
`answeredUndurable` by an answer that a change is filed while the durable
queue lacks it, and `refWrote` by the step that makes a change's own
import durable in the library, which CQ9 compares with the change's
receipt. CQ11's flag,
`reservedLocked`, and CQ12's, `reservedOffBase`, are set by a reservation
made while the signer is not unlocked, or of a change off its kind's base:
a policy change not on the current policy, an asset change whose asset the
set holds, a reference change whose name is not absent. They observe the
reservation itself, so a guard a commit's own check would catch later is
still found missing at the reservation.

Each negative control sets one guard constant to `FALSE` and must violate
the invariant its configuration names:

| Configuration | Guard off | Violates | Found after |
|---|---|---|---|
| `change_queue_negative_reserve.cfg` | `ReserveBeforeCommit`: commit without a durable reservation and intent | `CQ2_CommitFollowsDurableReservationAndIntent` | 355 states, depth 4 |
| `change_queue_negative_base.cfg` | `ChecksBase`: neither the approval nor the commit checks a policy change's base | `CQ3_CommitOnFiledBase` | 23,951 states, depth 6 |
| `change_queue_negative_assetbase.cfg` | `ChecksAssetBase`: neither the approval nor the commit checks an asset change's base, its asset still one the ASA set can add | `CQ3_CommitOnFiledBase` | 15,517 states, depth 6 |
| `change_queue_negative_filer.cfg` | `ApprovalChecksFiler`: the approval checks neither that its filer is enrolled nor that it may deploy | `CQ6_ReservedOnlyUnderTheFilersGrant` | 479 states, depth 4 |
| `change_queue_negative_approvalgrant.cfg` | `ApprovalChecksGrant`: the approval checks only that its filer is enrolled | `CQ6_ReservedOnlyUnderTheFilersGrant` | 484 states, depth 4 |
| `change_queue_negative_grant.cfg` | `GrantRetiresFirst`: a grant does not first retire the key's earlier changes | `CQ6_ReservedOnlyUnderTheFilersGrant` | 3,298 states, depth 5 |
| `change_queue_negative_filinggrant.cfg` | `FilingChecksGrant`: a filing checks only the enrollment under the store mutation lock | `CQ13_FiledOnlyUnderTheGrant` | 244 states, depth 3 |
| `change_queue_negative_enrollgrant.cfg` | `EnrollGivesNoGrant`: an enrollment lets the key deploy at once | `CQ6_ReservedOnlyUnderTheFilersGrant` | 3,339 states, depth 5 |
| `change_queue_negative_resolve.cfg` | `ResolveWalksLineage`: resolution reads only the current generation | `CQ5_FailedOnlyIfCommitDidNotLand` | 155,413 states, depth 8 |
| `change_queue_negative_uncertain.cfg` | `UncertainWaitsForReconcile`: an approval reads the lineage of a root whose commit was uncertain, as the earlier code did | `CQ4_AppliedOnlyIfLineageHoldsOp` | 50,451 states, depth 7 |
| `change_queue_negative_release.cfg` | `ReleaseOnlyBeforeCommit`: an approval also releases after a commit that did not land or was uncertain | `CQ1_OneGenerationPerOperation` | 427,180 states, depth 9 |
| `change_queue_negative_replay.cfg` | `ReplayAfterSync`: a retried filing is answered from the live queue | `CQ8_AnsweredFilingIsDurable` | 112 states, depth 3 |
| `change_queue_negative_assetpolicy.cfg` | `AssetCommitMovesPolicyBase`: an asset change's commit keeps its parent's policy base | `CQ10_PolicyBaseFixesASASet` | 2,664 states, depth 5 |
| `change_queue_negative_refbase.cfg` | `ChecksRefBase`: neither the approval nor its reservation checks a reference change's name is absent | `CQ3_CommitOnFiledBase` (and `CQ9_ReferenceReceiptMatchesImport`) | 15,344 states, depth 6 |
| `change_queue_negative_hold.cfg` | `HoldsReferenceName`: the operator's import and removal ignore the hold | `CQ9_ReferenceReceiptMatchesImport` | 54,075 states, depth 7 |
| `change_queue_negative_approvalhold.cfg` | `ApprovalRespectsHold`: an approval reserves a reference change while its name is held | `CQ9_ReferenceReceiptMatchesImport` | 999,429 states, depth 11 |
| `change_queue_negative_refreserve.cfg` | `ReserveSyncsLibrary`: an approval reads the name and reserves without syncing the library's directory | `CQ9_ReferenceReceiptMatchesImport` | 55,172 states, depth 7 |
| `change_queue_negative_refsync.cfg` | `ResolveSyncsLibrary`: a reference change's outcome is read without syncing the library's directory | `CQ9_ReferenceReceiptMatchesImport` | 13,300 states, depth 6 |
| `change_queue_negative_loadsync.cfg` | `LoadSyncsQueue`: the queue loaded at a restart counts as durable without its directory's sync | `CQ9_ReferenceReceiptMatchesImport` | 806,367 states, depth 10 |
| `change_queue_negative_admitlocked.cfg` | `AdmitsOnlyUnlocked`: a filing and an approval are admitted while the signer is locked or in recovery | `CQ11_ReservedOnlyWhileUnlocked` | 372 states, depth 4 |

The first thirteen of these run on the normal configuration, and the six
reference controls and the admission control on `change_queue_refs.cfg`. The admission
control approves a reference change on a locked signer: a policy or asset
change's commit would refuse there (`CommitRefused`), but a reference's
import checks no lock, so the admission is its only gate.
The three base controls find CQ3, at the commit, or the import, that runs
off the base; CQ12 alone fails sooner, at the reservation: after 856 states
at depth 4 with `ChecksBase` off, 466 at depth 4 with `ChecksAssetBase` off
and 489 at depth 4 with `ChecksRefBase` off.
The reference controls each find a second writer of the name, or a read
of it that a crash can take back, while the file is the outcome's only
evidence. The base control files a change, has the operator import the
same envelope, and approves the change: its import writes nothing and its
receipt says applied. CQ3 is found first; CQ9 alone fails after 15,371
states at depth 6, when a restart after the reservation lets resolution
read the operator's file as the change's import. The hold control reserves
a change whose intent cannot be written and whose release is not
recorded, so it stays applying; the operator imports the change's
envelope, and resolution records the change applied. The approval-hold
control does the same with a second change for the name, from the same
client here (the code refuses one client a second pending change for a
name, so this is two clients' changes there; on the refs deep bounds, with
two clients, the control fails the same way after 1,801,331 states at depth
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
(6,376 states, depth 5): a filing whose write was late, a restart, and a
retried filing answered from a queue that is not durable. The code was
safe before only because every unlock's `ReconcileStoreRoot` syncs the
same directory, which nothing recorded as load-bearing; the load's own
sync is now the guard.
The asset-policy control is the D3a spec review's mutation, which no
earlier invariant observed: with the asset commit keeping its parent's
policy base, `Safety` as it stood held, while two generations served one
policy base with different ASA sets; CQ10 now fails on it.

The filer control and the approval's grant control show the approval's check
of its filer is load-bearing, not only layered: the retirement at a
revocation, or when the grant is taken away, is best effort, and one that
did not run (a crash before its pass) or did not land leaves a change
pending that only the check refuses. The grant control is the other half: a
key given the grant again would pass the check, so the grant must end the
earlier changes durably first.

An enrollment ends nothing, so that a queue that is damaged or cannot be
written keeps no client out. What a client is owed after a revocation, or
after the grant is taken away, is that no change filed before is ever
approved, whatever is enrolled, imported or granted since, and also when
ending the change failed. CQ6 states it, since a grant's epoch is not the
earlier one's, and three guards carry it: the approval refuses a filer that
may not deploy (`ApprovalChecksGrant`), an enrollment does not give the
grant (`EnrollGivesNoGrant`), and a grant ends the earlier changes durably
first (`GrantRetiresFirst`). Each one's control breaks CQ6. The best-effort
retirement carries none of it: without it CQ6 holds (a mutation below).

The release control is why `refusedBeforeCommit` names only a refusal with
nothing minted: a commit that did not land may still have published a
generation carrying the operation ID, so releasing that change lets a second
approval mint another.

Validated by mutation as well: each change below was made to the spec
alone and run under the positive configuration, the violated invariant
checked by itself with one worker. The counts were recorded on the model
before asset changes, when every change was a policy change, and before the
grant to deploy.

| Mutation | Result |
|---|---|
| An approval starts from an applying change | `CQ1` after 47,750 states, depth 9 (its `CQ6` violation, 2,123 at depth 6, comes from `Crash` clearing a non-pending change's filed epoch, and is no finding) |
| The reconcile does not sync the root before resolving | `CQ7` after 60, depth 3; `CQ4` after 22,209, depth 8 |
| An approval's uncertain commit does not enter recovery | `CQ7` after 545, depth 5; `CQ4` after 18,720, depth 8 |
| An operator's uncertain commit does not enter recovery | `CQ7` after 6, depth 2 |
| A commit follows a reservation that is not durable | `CQ2` after 695, depth 5; `CQ1` after 137,209, depth 10 |
| A commit that did not land is released, the signer still unlocked | `CQ1` after 107,050, depth 10 |
| The walk checks the base before the operation ID | holds, 3,033,738 states: a change's generation is never its own reserved generation |
| Filing does not check the filer is enrolled | holds, 3,051,166 states: the approval's check covers it |
| Revocation does not retire the key's changes | holds, 2,930,738 states: the approval's check covers it |
| The commit does not check the signer is still unlocked | holds, 3,239,812 states, with `CommitRefused` still possible: that check protects the runtime's reload ([recovery_binding.tla](FORMAL_TLA_RECOVERY_BINDING_MODEL.md), [key_use_lock.tla](FORMAL_TLA_KEY_USE_LOCK_MODEL.md)), not the queue |

The grant's mutations, each on the final model:

| Mutation | Result |
|---|---|
| A grant accepts a retirement that is not durable | `CQ6` after 51,065, depth 7 |
| Neither a revocation nor taking the grant away retires the key's changes | holds, 12,854,244 states on `change_queue.cfg`, with a second grant, and 2,433,206 on `change_queue_refs.cfg`: the approval's check and the next grant's retirement cover it |
| A filing reads only the enrollment, checked for CQ6 alone | holds, 27,123,440 states: the approval's check covers it |

The reference kind's mutations were run on `change_queue_refs.cfg`, with
`Restart`, every invariant listed apart: a violation on one worker, the
first one recorded, a full run on eight (its count does not depend on the
workers). The counts were recorded on the model before the grant to deploy
and without `UsedView`, when the positive run had 2,771,528 states:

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

Some uses of two guards no invariant protects: the steps take them as the
code does, and a full run without them holds, so a fault there would be
caught only by the code's tests:

| Guard removed | Result |
|---|---|
| `AdmitsOnlyUnlocked` in `File` | holds, 3,331,008 states on `change_queue_refs.cfg`: a filing reserves nothing, and CQ11 is about reservations. `TestEveryKindOfFilingIsRefusedLockedOrInRecovery` covers the code's refusal |
| `qSynced` in every step that updates the queue, all at once (the filings, endings, approvals, outcomes, resolutions, and retirements) | holds, 4,812,314 states on `change_queue_refs.cfg`, with its restarts, and 27,749,012 on `change_queue.cfg`: each publish writes the whole queue, so a durable one covers the writes before it. `qSynced` itself is needed in two other places: `Replay` (`ReplayAfterSync`, CQ8), and the name hold's reading of a queue that is not durable (`HeldExcept`, CQ9) |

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

- A change is `<<client, slot>>`, and its slot stands for its request ID;
  content, digests, labels, the keys a change names, the per-client and node caps
  (`MaxOpenContentBytesPerFiler`, `MaxReceiptsPerFiler`), a request ID
  reused with other content (`ErrRequestConflict`), a key, asset or
  reference name a pending change of the same client already names
  (`ErrTargetConflict`, so one client may hold two changes for one asset
  or one name here, which the code refuses and two clients may do), and
  the expiry stamp are not modeled.
  The checks at approval that read them (the digest the operator
  reviewed, `checkKeysStillHeld`) refuse without a step, as do the entry
  guards. What the client reads of a failed commit (a fixed reason with the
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
  are not modeled; a damaged queue refuses every queue step, a
  grant included, and moves nothing. Restore and rollback are not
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
  A revocation, or a grant taken away, whose registry publish was not
  durable can be taken back by a crash; the key then has the same grant, and
  its changes, if their retirement was taken back too, may be approved, as
  the operator's step did not happen. The operator is told the publish was
  not durable.
- A registry publish that fails before its rename changes nothing, so it is
  no step: a grant that could not be taken away stands, and the operator is
  told so. The grant's durable audit intent, written before the retirement,
  refuses without a step and is not modeled.
- The route's own check of the grant, before a request's work, is not
  modeled; a filing's second check, under the lock, is what CQ13 observes.
- References have one name. Every reference change, and the operator's
  imports and removals, are for it; envelopes are model values, and two
  changes may propose the same one, which the approval-hold control needs.
  The Witness Key ID check (an ID imported under another name is refused
  at filing, `no_change`, and stale at approval) needs a second name and
  is not modeled; nor is the name's shape, the 64-character cap on a
  proposed name, or the node role (a cosigner node refuses reference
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
  by hand, before the grant to deploy and without `UsedView`:
  `change_queue.cfg` with `Restarts = TRUE` holds `Safety`, 43,899,472
  states at depth 24, two and a half times the normal run of the time.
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
- The positive configurations take two states that agree on `UsedView` as
  one (TLC's `VIEW`). It leaves out the base, the grant epoch and the
  reserved generation of a change that is neither pending nor applying, live
  or durable, and which of a policy or an asset it proposed. No step reads
  those of such a change, and no invariant does: a crash or a restart takes
  the durable queue's states, in which it is not pending or applying either,
  a filing sets the base and the epoch, and a reservation the generation.
  So two such states take the same steps, to states
  that agree on the view again, and the reduction loses no violation. The
  normal run was checked once without it: 40,155,959 states, no
  counterexample. On five small bounds, without symmetry, the views of the
  states reached without it were compared with the states reached with it,
  and the two sets are equal (the largest, 1,892,938 states).
  With symmetry as well, in the refs and deep configurations, the count
  depends a little on the order of exploration: TLC picks a state's
  representative among its permutations by every variable, those the view
  leaves out included, so two states with one view can count as two. That
  costs states and loses none. The refs deep run has 13,029,761 on one worker
  and 13,029,776 on six; without symmetry it has 50,709,660, no
  counterexample.
  A run that leaves out `TypeOK`, as a mutation's does that checks one
  invariant, must leave out the view or name `TypeOK` too: `TypeOK` reads
  every variable, and TLC fails to store a state whose values nothing read.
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
store mutation lock an approval holds, release, revocation,
re-enrollment and the grant, the queue file's publish and crash, and resolution. Both
configurations explore those steps with a policy change beside the other
kind; a restart of the process alone, which only the refs configurations
explore, loads the queue the same way for every kind. The product of all three kinds, with the normal run's bounds, would
multiply the normal run that CI runs on every push by the reference
library's states.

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
```

Each negative run is expected to fail with the counterexample its
configuration names; the make harness asserts that expectation.

## Linking back

- Architecture: [ARCH_ADMIN.md](ARCH_ADMIN.md) ("Change Review") and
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
  `internal/signerapp/daemon/change_admission_test.go`.
