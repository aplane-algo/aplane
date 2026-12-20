# Recovery Binding Machine-Checkable Model

> Status: TLC checked over the full finite state space; the recorded positive
> run generated 80,400 distinct reachable states at depth 30 with no
> counterexamples. The expected-failure negative control
> (`recovery_binding_negative.cfg`, `RecoveryBindsSelection = FALSE` and
> `MaintenanceReadsRoot = FALSE`) violates `RB1_MaintenanceFollowsRoot` after
> 154 distinct states at depth 5, and the second
> (`recovery_binding_negative_keep.cfg`, `KeepNeedsBoundSelection = FALSE`)
> violates `RB4_BindingFollowsRoot` after 61 distinct states at depth 4. The
> three restore delegation controls violate
> `RB5_RestoreDelegatesOnlyWhatWasConfirmed`:
> `recovery_binding_negative_delegation.cfg` (`RestoreChecksDelegation =
> FALSE`) after 435 distinct states at depth 6,
> `recovery_binding_negative_approval.cfg` (`ApprovalUnderLock = FALSE`)
> after 410 at depth 6, and `recovery_binding_negative_mode.cfg`
> (`ModeChangeUnderLock = FALSE`) after 1,873 at depth 8. The two enrollment
> delegation controls violate `RB6_EnrollmentGivesOnlyWhatWasConfirmed`:
> `recovery_binding_negative_enrollment.cfg` (`ApprovalChecksDelegation =
> FALSE`) after 38 distinct states at depth 3, and
> `recovery_binding_negative_nokey.cfg` (`NoKeyApprovalBindsMode = FALSE`,
> the code before the enrollment mode binding) after 36 at depth 3. The two
> saved-mode controls violate `RB7_AgentsGivenOnlyUnderSavedMode`:
> `recovery_binding_negative_unsaved.cfg` (`ApprovalNeedsSavedMode =
> FALSE`) after 465 distinct states at depth 6, and
> `recovery_binding_negative_restoreunsaved.cfg` (`RestoreNeedsSavedMode =
> FALSE`) after 2,617 at depth 9. Each must keep producing that exact
> counterexample.

This model picks up where [the store-root commit
model](FORMAL_TLA_STORE_ROOT_COMMIT_MODEL.md) leaves off. That model says how
a new generation becomes the authenticated root selection. This one asks
which generation the runtime then acts on, when the reload that follows a
root commit fails: the reload builds the generation the root selects before
it installs any of it, and then publishes it, publishes recovery's view of
it, or keeps the view in service (the failure rule,
`productruntime.Runtime.reloadView`). The model follows the keystore's cached binding, the key cache the signer
serves from, and the generation that recovery maintenance (deleted-archive
list and prune) operates on. It also follows what a restore gives to the
agents enrolled on the node, which the operator confirms with the delegation
digest of the restore's preview, and what an agent's enrollment approval
gives it, the `agent_changes` mode it enrolls the agent under and any keys
that record the agent, which the operator confirms with the digest of the
request's listing. An agent is enrolled, and a restore or rollback gives
an enrolled agent a key, only under a mode that is saved, so a restart,
which loads the saved mode, keeps the one the operator confirmed.

The spec lives at [formal/recovery_binding.tla](formal/recovery_binding.tla).

## What it covers

| Invariant | Meaning | TLA+ predicate |
|---|---|---|
| RB1 | Recovery maintenance acts only on the generation the root selects, never the superseded, sealed one | `RB1_MaintenanceFollowsRoot` |
| RB2 | Once a mutation has released the store lock, no signing request or key write is served from a key cache behind the root | `RB2_NoStaleServiceAfterMutation` |
| RB3 | A key cache behind the root means the runtime is mid-mutation or in recovery | `RB3_StaleCacheImpliesRecoveryOrMutation` |
| RB4 | Outside a mutation, the keystore's binding is the root's generation | `RB4_BindingFollowsRoot` |
| RB5 | A restore or rollback gives a key to an enrolled agent only as the digest it was sent confirms: to that agent, under the `agent_changes` mode in effect when it commits | `RB5_RestoreDelegatesOnlyWhatWasConfirmed` |
| RB6 | An agent's enrollment approval enrolls it under the `agent_changes` mode in effect when it publishes, and gives it the keys that record it as their generator, none included, only as the digest it was sent confirms both | `RB6_EnrollmentGivesOnlyWhatWasConfirmed` |
| RB7 | An agent's enrollment approval enrolls it, and a restore or rollback gives an enrolled agent a key, only while the `agent_changes` mode in effect is the one saved, which a restart loads | `RB7_AgentsGivenOnlyUnderSavedMode` |

## What TLC actually verifies

The transitions transcribe the post-commit reload and the recovery paths:

- `CommitRoot` and `BeginReload` take the store mutation lock; the first
  also moves the root selection (the commit itself is
  `store_root_commit.tla`, collapsed to one step here). They stand for
  `ApplyPolicy` in `internal/signerapp/admin/policy.go`, an agent's change
  the operator approves (`ApproveChange` in
  `internal/signerapp/admin/changes_approve.go`, which commits a policies
  change through the same `commitAndReload` and an asset change through
  `commitAssetChangeLocked`, over `mutateASASetLocked`; what the change
  queue records of it is `change_queue.tla`) or that its own filing
  applies under `agent_changes: direct` (`applyDirectLocked` in
  `internal/signerapp/admin/changes_direct.go`, which commits through the
  approval's tail, `applyReservedLocked` and `commitChangeLocked`, so by
  the same two calls), the ASA set confirm/remove
  mint in `internal/signerapp/admin/asaset.go` (`mutateASASet`, over
  `mutateASASetLocked`), the policy preset save/delete mint in
  `internal/signerapp/admin/policypresets.go` (`mutatePolicyPresets`), the
  rollback path in `internal/signerapp/backupadmin`, and the recovery
  reconcile in `internal/signerapp/daemon/admin_services.go`.
  `BeginReload` also stands for the reloads with no commit that run on an
  unlocked signer: the watcher's
  (`productruntime.Runtime.reloadFromWatcher`) and an in-place write's
  (key generation and deletion in `internal/signerapp/keyadmin`, template
  administration in `internal/signerapp/templateadmin`), each under the
  store mutation lock. Restore and rollback write a restored cosigner
  key's source token file inside their mint, beside its credential and
  per-key policy, so the token file is one more member of the generation
  they commit and the reload that follows publishes it; the transition and
  its guard order are unchanged.
- The offline template repair (`internal/signerapp/templaterepair`, run by
  `apstore template repair`) is outside `Next`: it commits with no runtime.
  apstore's exclusive store lock refuses a running signer, so no binding or
  key cache exists to fall behind the root, and nothing can `Serve` or
  `Maintain` until a signer starts. That signer is locked until its first
  unlock, whose build authenticates the root selection before anything can
  fail, and whose publish or recovery view binds it, so it begins as `Init`
  does, with the repaired generation, or the old one after a repair that did
  not commit, as `root`.
- `Build` is the reload's build, `internal/signerapp/startup/product_build.go`
  `Build`: it reads the root once and authenticates what it selects
  (`genstore.AuthenticateStoreRootSelection`), before anything that can
  fail, and installs nothing. The binding moves only when a view is
  published. A root that no longer authenticates gives no selection.
- `ReloadSucceed` publishes the whole view (`publishLocked`): the binding
  and the key cache follow the root's generation, and a reconcile lifts
  recovery. `ReloadFail` publishes recovery's view
  (`installRecoveryViewLocked`): bound to the build's selection, or to
  nothing (`RecoveryBindsSelection`), with no keys, and with
  `RecoveryBeforeRelease` it enters recovery in the same step the lock is
  released. `ReloadKeep` keeps the view in service, which the failure rule
  allows only while the root still selects the generation the view is
  bound to (`KeepNeedsBoundSelection`, `rootMoved`): a failure that is not
  a defect of the selected generation, on a store not in doubt. After a
  commit the root has moved, so every failure is `ReloadFail`. That is
  `productruntime.Runtime.FollowCommit`, which policy apply, an approved
  agent change or one a direct filing applies, the ASA set, the policy
  presets, restore and rollback call
  once their `WithKeyring` callback has returned, inside their
  `WithStoreMutation`; the recovery reconcile,
  `productruntime.Runtime.Reconcile`, enters recovery itself on any
  failure (it once did so only after `ReconcileStore` had released the
  lock). An approved change then records its outcome in the change queue
  under the same lock, or returns the change to pending if
  `commitAndReload` or `mutateASASetLocked` refused it with nothing
  committed (the signer locked since the approval was admitted); after an
  uncertain commit, which enters recovery, it writes nothing and leaves
  the change applying for the reconcile. None of these writes a generation
  or moves a binding (`change_queue.tla`). The reconcile's store step
  (`daemon/admin_services.go::reconcileGenerationsLocked`) ends, after the
  root authenticates, with resolving the changes an interrupted approval
  left applying; that step reads the lineage, writes only the change
  queue, and never fails, so it adds no failure to the reconcile and
  publishes nothing. A reload with no commit that finds a content defect
  in the selected generation (a failed validation, or two key files that
  resolve to one address) enters recovery itself, in
  `productruntime.Runtime.Reload`, before its caller releases the lock; it
  once published an empty key snapshot and left the signer unlocked.
  Policy apply, an agent change (approved, or applied by its direct
  filing), the ASA set change and the
  policy preset change commit only on an unlocked signer, and restore,
  rollback and the recovery reconcile run only on one unlocked or in
  recovery, each checked under the lock, as the watcher's reload and the
  in-place writes run only on one unlocked: a lock that landed while the
  request waited for the lock leaves the keyring open until its cleanup
  has run, and a commit there whose reload failed would call `SetRecovery`
  on a locked signer, which does nothing. A second unlock of an unlocked
  signer answers from the session and loads nothing (KU6 in [the key-use
  model](FORMAL_TLA_KEY_USE_LOCK_MODEL.md)), so it rebinds nothing. One
  that found the signer locked or in recovery holds the store mutation
  lock from its state read to its publish, as every entry into recovery
  does, so it never publishes over a recovery entered after it began, and
  its fence (`PublishUnlocked`) compares the session generation, which
  every entry into recovery moves, as well (KU5).
- `Serve` is a signing request or key write, gated by the runtime state
  (`IsUnlocked`; recovery is a distinct state that refuses both). A key write
  is an in-place write of the selected generation that mints nothing: key
  generation, key deletion, and a source token set or remove
  (`internal/signerapp/keyadmin/source_tokens.go`), each of which rechecks
  `IsUnlocked` under the store mutation lock (`lockUnlockedMutation`). None
  of them is a store-commit caller. `Maintain` is deleted-archive list or
  prune through `authenticatedSelection`, which reads and authenticates the
  root itself. Its `~lockHeld` guard is the store
  mutation lock both take: prune through `withStoreMutation`, list through
  `withStoreInspection`, whose `TryLock` answers `store_busy` instead of
  reading the archive while a mutation holds the lock.
- `RootDamaged` and `RootRepaired` stand for a `store-root.enc` that stops or
  resumes authenticating.
- A restore is `CheckRestore` then `CommitRestore`,
  `internal/signerapp/backupadmin/direct_restore.go` `loadAndCommit`: under
  the store mutation lock, after its conflict and label checks, it lists
  the keys it gives to enrolled agents (`backup.RestoreDelegations`), reads
  the `agent_changes` mode, and compares their digest
  (`adminproto.DelegationDigest`) with the one it was sent
  (`checkDelegations`, `RestoreChecksDelegation`), refusing a difference
  with `restore_delegation_mismatch` before it mints. Then, while it gives
  a key and the mode in effect is not saved (`RuntimeConfig.IsUnsaved`),
  it refuses with `agent_changes_unsaved` (`delegationUnsaved`,
  `RestoreNeedsSavedMode`), also before it mints. The digest it was sent
  is one a preview showed or none. A rollback is the same two steps,
  `direct_rollback.go` `RollbackRestore` (`checkRollbackDelegations`):
  under the lock it lists what writing its source generation's
  credentials gives (`rollbackDelegations`,
  by the same rule), compares their digest and refuses while the mode is
  not saved, as a restore does, before it mints. The preview, and a
  rollback's refusal, report that the mode is not saved
  (`agent_changes_unsaved`), outside the digest. `Preview` is
  `backupadmin.Service.PreviewRestore`, which marks the same keys by the
  same rule under the keyring but not the lock, and a rollback refused for
  what it gives, which reports the digest and changes nothing. The agents
  counted are `productruntime.Runtime.CommittedFingerprints`: what the
  agent registry stands committed to, a failed write's intended registry
  included, which the file becomes again without the lock; `enrolled` is
  that. The registries load before the admin listener starts. After
  `CommitRestore` the restore or rollback reloads as `CommitRoot` does.
  `CommitRestore` also sets `held`: the node holds the archived key, which
  records the agent as its generator, whether or not the agent is
  enrolled.
- An enrollment approval is `CheckEnroll` then `PublishEnroll`,
  `internal/signerapp/enrollment/service.go` `Approve`: under the store
  mutation lock (`ApprovalUnderLock`), it first looks the request up
  (`requireWaiting`, read-only, in the queue the runtime stands committed
  to, `productruntime.Runtime.PendingEnrollments`: no waiting request, or
  one for another role, is `invalid_request`, and one now under another
  label than the approval was shown `enrollment_label_changed`), then
  `givesLocked`
  (`internal/signerapp/enrollment/given.go`) reads the generation the
  store root selects (`genstore.ResolveStoreRootWithKeyring`,
  `keys.ScanKeysDirectory`) and the published key index, lists every key
  that records the agent as its generator in each, refuses with
  `key_index_stale` unless the two lists name the same keys, reads the
  `agent_changes` mode, and compares their digest
  (`adminproto.ModeAndKeysDigest`) with the one it was sent
  (`ApprovalChecksDelegation`), refusing a difference with
  `enrollment_delegation_mismatch` before it retires the agent's old
  changes or publishes. An agent that no key records has a digest too,
  over the mode and an empty key list, which its listing reports and its
  approval must send back (`NoKeyApprovalBindsMode`): the approval enrolls
  it under the mode, and under `direct` its changes apply without the
  operator's review. In the same hold `givesLocked` refuses while the mode
  in effect is not saved (`RuntimeConfig.IsUnsaved`, `agent_changes_unsaved`;
  `ApprovalNeedsSavedMode`), whatever digest it was sent, as a restart
  would load the saved mode instead; the listing reports that the mode is
  not saved, outside the digest. A client's approval gives nothing, has
  none, and is not refused for the mode. The approval then publishes the
  registry
  (`productruntime.Runtime.ApproveEnrollment`) and releases the lock. The
  digest it was sent is one a listing showed or none. `EnrollPreview` is
  the request's listing and announcement
  (`internal/signerapp/daemon/enrollment_service.go` `listingFor`, over
  `enrollment.GivenFromSnapshot`), which read the published key index,
  not the store and not under the lock, and an approval refused for what
  it gives, which reports the digest and changes nothing. An agent's
  approval is refused in recovery (`recovery_blocked`) and on a locked
  signer (`signer_locked`); `CheckEnroll` transcribes the first, and the
  model has no locked state. `held` starts either way: the node may hold
  a re-enrolled agent's keys already. Only a restore sets it here; a key
  generated in place needs an enrolled agent or the operator, and every
  key write takes the store mutation lock.
- `Revoke` is `Revoke` or `RevokeAll`, which publish the registry before
  they take the lock: one that overtakes a checked restore makes it give
  the key to no one, which RB5 allows. `SetMode` is an `agent_changes`
  update, `internal/signerapp/admin/service.go`
  `updateAdminSettingLocked`, which publishes under the same lock
  (`ModeChangeUnderLock`), to either mode, and whose save may fail. Its
  publication follows
  [setting_publish.tla](FORMAL_TLA_SETTING_PUBLISH_MODEL.md): `review`, the
  restrictive value, is in effect before its save and stays in effect,
  reported unsaved, if the save fails; `direct` is in effect only once
  saved, so its failed save changes nothing and is no step. An update to
  the mode in effect while it is unsaved is the retry that saves it.
  `saved` is the mode the product runtime config file holds, and `TypeOK`
  carries SP2's consequence, that only `review` is ever unsaved.

The first four constants are the reload's guards and the last seven the
delegation's, confirmed by mutation:

| Mutation | Result |
|---|---|
| `RecoveryBindsSelection = FALSE` alone | RB4 fails: a failed reload leaves the binding on the old generation |
| `KeepNeedsBoundSelection = FALSE` alone | RB2, RB3 and RB4 fail: a failed reload after a commit keeps serving the superseded generation, unlocked |
| `MaintenanceReadsRoot = FALSE` alone | all hold: with the binding fixed, the cached binding is the root |
| `RecoveryBeforeRelease = FALSE` alone | RB2 and RB3 fail: a request is served from the stale cache between lock release and recovery entry |
| `RecoveryBindsSelection` and `MaintenanceReadsRoot` `FALSE` (negative control) | RB1 fails in five steps: commit, build, reload fails with the binding left, prune acts on the old generation |
| `KeepNeedsBoundSelection = FALSE` (negative control) | RB4 fails in four steps: commit, build, the view is kept |
| `RestoreChecksDelegation = FALSE` alone (negative control) | RB5 fails in six steps: the agent's request is listed, its approval is checked and published, a restore sent no digest goes on, and commits giving the key to the agent; RB1 to RB4 and RB6 hold |
| `ApprovalUnderLock = FALSE` alone (negative control) | RB5 fails in six steps: a restore checks that it gives nothing, the agent's request is listed, its approval is checked and published, the restore commits giving it the key. RB6 fails too, and sooner, in five, by another interleaving: a listing shows the agent given no key under review, the approval checks that digest, the mode becomes direct while the approval holds no lock, the approval publishes, enrolling the agent under direct (a restore that commits the key there fails it too). RB1 to RB4 hold |
| `ModeChangeUnderLock = FALSE` alone (negative control) | RB5 fails in eight steps: the agent's request is listed, its approval is checked and published, a preview shows the key given under review, the restore checks that digest, the mode becomes direct, the restore commits. RB6 fails too, and sooner, in five: a listing shows what the approval gives under review, the approval checks that digest, the mode becomes direct, the approval publishes. RB1 to RB4 hold |
| `ApprovalChecksDelegation = FALSE` alone (negative control) | RB6 fails in three steps: with no key that records the agent, an approval sent no digest goes on, and publishes, enrolling the agent under a mode no digest confirmed. The control was written for the keyed case, which TLC no longer reports first: with `Init` restricted to `held = TRUE` it fails as written, also in three steps, giving the agent its key unconfirmed. RB1 to RB5 hold |
| `NoKeyApprovalBindsMode = FALSE` alone (negative control: the code before the enrollment mode binding) | RB6 fails in three steps, with no listing and the mode still `review`: `Init`, where no key records the agent; `CheckEnroll`, accepting an approval sent no digest, which is then what the approval gives; `PublishEnroll`, enrolling the agent. An approval with no digest confirms no mode, so a switch to `direct` after a listing would go through the same way. With `Init` restricted to `held = TRUE` it holds while the `ApprovalChecksDelegation` control fails, so the two are independent. RB1 to RB5 hold |
| `RestoreNeedsSavedMode = FALSE` alone (negative control: the code before the restore's saved-mode refusal) | RB7 fails in nine steps (2,617 states), ending with a restore whose digest confirms the mode in effect committing the key to the enrolled agent while that mode, `review`, is not the one saved, so a restart would put the key under `direct`. RB1-RB6 hold there (96,496 states, depth 30): RB5 binds the restore to the mode in effect, which the digest confirms |
| `ApprovalNeedsSavedMode = FALSE` alone (negative control: the code before the saved-mode refusal) | RB7 fails in six steps: the agent's request is listed under `review`; the operator switches to `direct`, then back to `review` with a save that fails, so `review` is in effect and `direct` saved; the approval checks the listing's digest, which still matches, and publishes, enrolling the agent under a mode a restart would replace with `direct`. RB1 to RB6 hold (142,112 distinct states at depth 31): the digest confirms the mode in effect, which is all RB6 asks |
| `CheckEnroll` without `~recovery`, `~approving` or `~enrolled` (each alone) | all hold: RB6 rests on the comparison and the lock. The recovery refusal is there because recovery's view holds no keys to read; the other two say one approval runs at a time, for a waiting request |

The negative control is the code before commit `b0e51275` and reproduces
the bug that commit fixed. The harness (`scripts/run-formal-tests.py`)
requires exactly that `RB1_MaintenanceFollowsRoot` violation.

## Modeling choices and limits

- One commit, from `old` to `new`; later mutations are reloads. A restore
  is that commit or no commit happens by it. The root commit protocol,
  publication durability, and quarantine are `store_root_commit.tla` and
  are not repeated here.
- The saved-mode rule (RB7) covers an agent's enrollment approval and a
  restore or rollback that gives an enrolled agent a key: both are bound
  to the mode a restart keeps. "Saved" is what the setting's save reports,
  and a save whose rename landed but whose directory sync failed
  (`fsutil.ErrPublishedNotDurable`) counts as saved
  (`admin/service.go` `updateAdminSettingLocked`), so "a restart keeps it"
  does not cover a power loss before that rename reaches the disk, which
  can bring the old file, and the old mode, back.
- One archived key and one agent, so a restore's delegation digest is the
  mode it was taken under, or none. An enrollment digest is the pair of
  whether the node holds that key, the only key that records the agent,
  and the mode: an agent's approval has one even when it gives no key,
  since it enrolls the agent under the mode (`NoKeyApprovalBindsMode`;
  without it, the code before the enrollment mode binding, such an
  approval has none). Listings and restore previews are kept apart
  (`listed`, `previewed`), as their digests are over different keys in the
  code. `held` stands for both the store and
  the published key index, which a reload that failed after a key write
  or deletion can leave behind the store. The listing reads the index;
  the approval's check reads the store; and the enrolled agent's
  management of its keys is read from the index (`admin.KeyOwnership`).
  The check therefore also reads the index and refuses with
  `key_index_stale` when the two differ in either direction, so at the
  check they are one `held`. They do not diverge before the publish:
  every key write takes the mutation lock the approval holds, a reload
  rebuilds the index from that unchanged store, and a lock clears the
  index, to be rebuilt from the same store at the next unlock (a lock
  during the reads is refused as `signer_locked`). A stale listing is
  then a refusal, not a run the model misses: `key_index_stale` while the
  index differs, `enrollment_delegation_mismatch` once a reload has
  caught up and the digest is not that of what the approval gives
  (`enrollment_delegation_test.go`'s
  `TestAgentApprovalWaitsForTheServedKeysToBeTheStores` and
  `given_test.go`'s `TestAgentApprovalNeedsTheServedKeysToBeTheStores`).
  The destination's credential, which decides whether
  the key is given (one naming the same agent gives nothing), is held fixed:
  every key write takes the store mutation lock, so none lands between the
  check and the commit. What the mode lets an agent do is outside the
  model; here it is only part of what the operator confirms.
- Signing is gated by the runtime state, not by the store mutation lock, so
  during a mutation a request may still be served from the key cache of the
  generation last scanned. That window is the accepted cost of a non-atomic
  runtime swap and is not flagged; RB2 is about the state after the lock is
  released, which is what recovery-before-release guarantees.
- Validation and scan failures are one nondeterministic outcome. Which
  generation content is invalid, and the exact error, are
  `internal/genstore` and `internal/keystore` concerns.
- Which failures are `ReloadFail` and which `ReloadKeep` is the failure
  rule's: a store in doubt, a root that moved or does not authenticate, and
  a content defect fail; anything else keeps. The model lets any failure take
  either action, under the keep guard, so it checks the root fact, which is
  what the invariants depend on. A reload with no commit (the watcher's,
  an in-place write's) follows the same rule: no commit moved the root, so
  its keep meets the guard, and a root that stops authenticating fails it as
  it fails a commit's. The property a content defect's
  entry exists for, that a generation with a content defect is never served,
  is not checked: the model has no generation content. A recovery entered
  for content found defective is a model-extension candidate. Recovery's
  view holds no keys and no source token index; the model keeps
  `cacheGen` and checks that recovery refuses to serve from it.
- `ReloadSucceed` lifts recovery, which in the code only a reconcile's
  publish does: a commit's build that succeeds in recovery (a restore or a
  rollback run under recovery, with `direct_restore.go` sampling recovery
  state inside the store mutation lock) publishes recovery's view and stays in
  recovery until `daemon/admin_services.go` runs `exitRecoveryIfReconciled`
  based on post-call state (`ir.IsRecovery()`), reporting `recovery_blocked`
  if that rescan still leaves the signer in recovery and skipping the
  non-explicit rescan under the lock if a concurrent unlock or explicit
  reconcile already promoted out of recovery. The model over-approximates by letting any successful
  reload leave recovery and does not model the separate post-restore/rollback
  `exitRecoveryIfReconciled` rescan (a model-extension candidate); every
  invariant it checks still holds, and the code's path is one of the runs the
  model allows.
- `CommitRoot` stands for policy apply, an agent change (approved, or
  applied by its filing under `agent_changes: direct`), the ASA
  set and the policy presets, and `CommitRestore` for restore and
  rollback; each also stands for a commit whose outcome is uncertain: the
  candidate is visible but not confirmed durable, or the root cannot be
  read back or matches neither the old record nor the candidate
  (`genstore.RootCommitUncertain`). `genstore.Mint` classifies these as
  `Uncertain` itself (`MintOutcomeOf`), and a caller treats any mint
  failure but `NotCommitted` as one it cannot vouch for; `FollowCommit`
  enters recovery before its build, since the caller cannot tell whether
  the root moved, and publishes recovery's view of what the build found
  after it. Policy apply, an agent change, the ASA set change and
  the policy preset change are refused unless the runtime is unlocked
  (`admin/policy.go::commitAndReload`,
  `admin/changes_approve.go::approveChangeLocked`, for a direct filing
  `admin/changes.go::admitAgentLocked` in its filing hold,
  `admin/asaset.go::mutateASASetLocked`,
  `admin/policypresets.go::mutatePolicyPresets`), so only restore and
  rollback commit from recovery. A refused mutation never takes
  `CommitRoot`, a run the model already has. The offline template repair,
  outside `Next`, repairs a store whose unlock entered recovery, and an
  uncertain repair is settled by the next unlock. A passphrase change
  withdraws signing up front (`BeginStoreMaintenance`) and a failure
  leaves the runtime locked rather than in recovery; locked refuses
  signing as recovery does, so RB2 and RB3 hold for it in substance. The
  same holds for a lock that lands during any mutation: `SetRecovery` does
  nothing on a locked signer, whose keys the lock cleared, and it stays
  locked.
- The offline `apstore` tools (`rebuild`, `policy sign`, `generations
  prune`, `source token discard`) run only with the daemon stopped, under the
  exclusive store lock, so there is no runtime key cache for them to leave
  behind the root; they are outside the model. `rebuild`'s first-generation
  commit is `store_root_commit.tla`'s.
- Recovery exit (`PromoteRecoveryToUnlocked`, the lock fence) is modeled as
  the successful reload lifting recovery; the race with a concurrent lock is
  a Go-level contract pinned by `internal/signerapp/runtime` tests.
- An unlock that begins in recovery is a second way out of it, not modeled
  here: it reconciles, reloads and publishes under one hold of the store
  mutation lock, so no commit lands inside it and it cannot publish over a
  recovery entered after it began (KU5). Which generation its own reload
  bound when it publishes is not checked by any model; it is a
  model-extension candidate.
  It builds with a keyring opened from the same store root and installs that
  keyring only when it publishes; if it re-enters recovery (for a content
  defect or a root that moved) or its build fails otherwise, it zeroes the
  keyring it opened and keeps recovery's own keyring (updating recovery's
  view and binding when it re-enters recovery, as pinned by
  `internal/signerapp/productruntime/unlock_exits_test.go::TestAnUnlockInRecoveryThatEntersRecoveryKeepsRecoverysKeyring`),
  so recovery maintenance and the reconcile still run. It once closed the
  keyring, and with it the binding, leaving recovery unable to act until a
  later unlock.
- The normal configuration already exhausts the model's full finite state
  space, so no deep configuration exists for this module; this note is the
  record required by the roadmap working rules.

## How to check

```sh
make formal-test
```

For the focused runs:

```sh
java -jar tla2tools.jar -config docs/formal/recovery_binding.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_keep.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_delegation.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_approval.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_mode.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_enrollment.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_nokey.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_unsaved.cfg \
  docs/formal/recovery_binding.tla
java -jar tla2tools.jar -config docs/formal/recovery_binding_negative_restoreunsaved.cfg \
  docs/formal/recovery_binding.tla
```

The negative runs are expected to fail with an `RB1_MaintenanceFollowsRoot`
counterexample, an `RB4_BindingFollowsRoot` one, three
`RB5_RestoreDelegatesOnlyWhatWasConfirmed` ones, two
`RB6_EnrollmentGivesOnlyWhatWasConfirmed` ones and two
`RB7_AgentsGivenOnlyUnderSavedMode` ones; the make harness asserts those
expectations. The `_approval` and `_mode` controls check RB5, which
they were written for; each also violates RB6, sooner, by another
interleaving: `_approval` in five steps against RB5's six, and `_mode` in
five against RB5's eight.

## Linking back

- Architecture: [ARCH_STORE.md](ARCH_STORE.md#generations) (reload binding
  and recovery maintenance), [ARCH_STORE.md](ARCH_STORE.md#ownership-and-access)
  and [ARCH_STORE.md](ARCH_STORE.md#restore-delegation).
- Traceability: the Recovery Binding section and the Recovery binding
  module section in [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).
- Concrete tests: `internal/signerapp/productruntime/view_test.go`,
  `internal/signerapp/daemon/reload_characterization_test.go`,
  `internal/signerapp/daemon/build_test.go`,
  `internal/signerapp/daemon/archive_selection_test.go`,
  `internal/signerapp/admin/policy_test.go`,
  `internal/signerapp/backupadmin/restore_delegation_test.go`,
  `internal/signerapp/enrollment/service_test.go`,
  `internal/signerapp/enrollment/given_test.go`,
  `internal/signerapp/daemon/enrollment_delegation_test.go`, and
  `internal/signerapp/daemon/agent_direct_test.go`
  (`TestAnAgentIsNotEnrolledWhileAgentChangesIsUnsaved`).
