---------------------------- MODULE change_queue ----------------------------
EXTENDS Integers, FiniteSets, TLC

(***************************************************************************
Change queue model: the changes enrolled agents file for an operator's
review, policy documents, an asset to add to the node's ASA set, or a
cosigner reference to import, and what becomes of each when the operator
approves it, across failed writes and crashes.

An agent files a change against the node's current base; it waits, pending,
in the change queue (pending_changes.json in the product directory, outside
the generation tree) until the operator approves or rejects it, its agent
withdraws it, it lapses, its base moves, or its agent is revoked. An
approval runs under the store mutation lock, in order: it reserves the
change durably (pending -> applying) with the generation current then,
writes a durable audit intent naming it, commits the change as a new
generation that carries the change's operation ID and takes the current
generation as its parent, and records the outcome (applied or failed). An
approval the node refuses before any commit, because the reservation is not
durable, the intent cannot be written, or the signer was locked in the
meantime, releases the change back to pending. A change an approval left
applying, because the process stopped, the outcome or the release could not
be recorded, or the commit was uncertain, is resolved from the store's
lineage: the generation carrying its operation ID means applied, a lineage
that reaches the reserved generation without one means failed, a lineage
broken before either (a pruned or unverifiable prior) means unknown, and a
store that cannot be read now leaves it applying. An agent that retries a
filing under the same request ID is answered with the change as filed, but
only from a durable queue.

Under agent_changes direct the agent's delegation stands in for the
operator's review. The hold of the store mutation lock that would file a
change pending reads the mode, and under direct files it already reserved
instead, its agent the decider (DirectFile): none -> applying, in one
publish that also marks stale the pending changes off their bases, after
the checks an approval makes of the change's base and, for a reference,
of its name's hold and the library's sync. The approval's tail then runs
unchanged (Intent, Commit or ImportRef, Finish or RefFinish), except that a
refusal before the commit ends the change failed (Release), as no review
follows. An asset filing holds the lock twice, reading the asset from
algod between the holds (FileBegin, the first, reads the mode); its second
hold refuses a filing whose first hold read the other mode, in either
direction, with nothing filed (agent_changes_changed). The operator's
agent_changes update (SetMode) takes the same lock, so the mode cannot
change during a hold. The model's mode is the mode in effect, which a
restart keeps. In the code a review whose save failed is in effect with
the saved mode behind it, which a restart loads (recovery_binding.tla
models that case); here that restart is a SetMode back to the saved mode,
which the model allows. A direct in effect is always the saved one: a
switch to direct is in effect only once saved, and only review is ever
unsaved (setting_publish.tla SP2).

A change has one kind, fixed when it is filed, and each kind its own base.
A policy change's base is the node's policy set and the snapshot of its
context, here a generation index: every change's commit mints a new one, a
policy change's and an asset change's (the snapshot digests the ASA set),
and so does every OperatorASA, while OperatorMint mints one or keeps its
parent's. In the code the snapshot is a content digest, which can come back
to an earlier value: a policy set back as it was, an asset added and then
removed, or a confirmation a built-in shadows removed, which leaves it
unchanged. The model counts each of these as a new base, which only removes
behaviours in which a pending change becomes approvable again. An asset
change names one asset of Assets, and its base is that asset's absence from
the ASA set, as at its filing. The code and the model both judge it by the
set as it stands: a commit that adds the asset, an approved change's or the
operator's, takes the change off its base, and the operator's later removal
of the asset puts it back on, if it was not marked stale in between. No
recorded configuration commits such a change after that: it needs a third
generation, and MaxGen is 2. So a policy commit leaves a pending asset
change approvable, changes for two assets may both apply, and an asset
commit makes stale every pending policy change and every other change for
its asset. An asset change's approval reads the asset again before the
store mutation lock; a read that finds it changed or gone ends the change
stale, with every other pending change off its base, in one publish
(ApproveDrift), and a read that fails refuses the approval and moves
nothing.

A reference change proposes a public witness envelope to import under a
name, one name here, in the product's cosigner reference library
(cosigners/<name>.json, outside the generation tree). Its base is the
name's file, absent when it is filed: a file under the name, the
operator's or another change's, takes it off its base. No commit touches
the library and its import touches no generation, so no other kind's base
moves a reference change's, and a reference approval moves no policy base:
the policy context's snapshot does not digest the library. Its approval
reserves no generation: under the store mutation lock it refuses a name
the hold holds, syncs the library's directory, reads the name again (stale
unless absent), reserves the change durably and writes the intent, imports
the envelope (ImportRef, standing in for Commit), then syncs and reads the
name back to record applied (the envelope there), failed (nothing there)
or unknown (another envelope), or leaves the change applying when a sync
or the read fails. The file is the only evidence of the outcome, so it
must have one writer: while a reference change for the name is applying,
or the queue's last write is not durable and a reference record names it,
the name is held (NameHeld), and neither the operator's import or removal
nor another approval for the name writes it; an approval's own record
never holds the name against it. A restart of the process alone (Restart)
keeps every file as the page cache holds it, so the queue it loads counts
as durable only once its directory is synced. A change left applying is
resolved from the file (ResolveRef), with no lineage and no keyring, at
startup before the unlock, at each unlock, before each approval, and
before each direct import or removal. Two changes may propose the same
envelope; the envelope stands for the key the code compares
(sameReferenceAuthority). A Witness Key ID under another name (refused at
filing, stale at approval) needs a second name and is not modeled.

The queue file is written as the enrollment documents are (see
enrollment_queue.tla): a publish completes ("ok"), fails before its rename
(nothing changes; the caller's refusal, so no step here), or fails after it
("late": the file holds the new queue, which a crash may take back). The
view follows the file, and the next update re-publishes a queue left
unsynced before changing it. The store root is the same kind of record: a
commit lands durably, does not land, or lands visibly with its durability
unknown (genstore.RootCommitUncertain), and the signer then enters
recovery until a reconcile, which syncs the root's directory, brings it
out. A crash brings each file back as its last or its last durable content.

The enrolled-agent registry is modeled only as far as the queue needs it:
membership, its own applied-vs-durable publish, and an enrollment epoch per
agent (a ghost that counts enrollments), so a change can be tied to the
enrollment it was filed under. A revocation publishes the registry first,
outside the store mutation lock, then retires the agent's pending changes,
best effort, under the lock; an agent key's enrollment retires its
earlier changes durably first and is refused if it cannot, the queue
damaged included. A client key's enrollment never reads the queue, and
clients are not modeled.

Nineteen guards are constants, TRUE in the positive configurations; each
negative configuration sets one FALSE and must violate the invariant it
names:

  ReserveBeforeCommit         an approval commits only after a durable
                              reservation and a durable intent (CQ2).
  ChecksBase                  an approval, and the commit under it, go
                              ahead with a policy change only on the policy
                              base it was filed on; otherwise the change is
                              marked stale (CQ3).
  ChecksAssetBase             an approval, and the commit under it, go
                              ahead with an asset change only while the ASA
                              set does not hold its asset; otherwise the
                              change is marked stale (CQ3).
  ApprovalChecksFiler         an approval refuses a change whose filer is
                              not enrolled (CQ6; layered on retirement,
                              which is best effort at revocation).
  EnrollRetiresFirst          an enrollment retires the key's earlier
                              changes durably before it enrolls it (CQ6).
  ResolveWalksLineage         resolution walks the lineage back to the
                              reserved generation, not just the current
                              generation (CQ5).
  UncertainWaitsForReconcile  an approval whose commit is uncertain leaves
                              the change applying for the reconcile that
                              syncs the root, rather than reading a root
                              not yet durable (CQ4).
  ReleaseOnlyBeforeCommit     an approval returns its change to pending
                              only when nothing was committed (CQ1).
  ReplayAfterSync             a retried filing is answered as filed only
                              from a durable queue (CQ8).
  AssetCommitMovesPolicyBase  an asset change's commit mints a new policy
                              base: the snapshot digests the ASA set (CQ10).
  ChecksRefBase               an approval goes ahead with a reference change
                              only while its name is absent; otherwise the
                              change is marked stale (CQ3, CQ9).
  HoldsReferenceName          the operator's import and removal refuse a
                              held name (CQ9).
  ApprovalRespectsHold        an approval refuses a reference change whose
                              name is held (CQ9).
  ReserveSyncsLibrary         an approval syncs the library's directory
                              before it reads the name and reserves (CQ9).
  ResolveSyncsLibrary         a reference change's outcome is read only
                              after the library's directory is synced (CQ9).
  LoadSyncsQueue              the queue loaded at a restart counts as
                              durable only once its directory is synced
                              (CQ9).
  ReadsModeUnderLock          an asset filing's second hold reads the mode
                              again rather than trusting the first's
                              (CQ11).
  RefusesModeChange           an asset filing's second hold refuses one
                              whose first hold read the other mode (CQ11).
  SettingTakesStoreLock       an agent_changes update waits for the store
                              mutation lock, so it never lands during an
                              application (CQ11).
  DirectRefusalEndsFailed     a direct filing the node refuses before its
                              commit ends failed, never pending, as no
                              review follows (CQ12).
  AdmitsOnlyUnlocked          an agent's filing is admitted only while the
                              signer is unlocked and out of recovery
                              (admitAgentLocked), the only gate for a direct
                              reference filing, whose import checks no lock
                              (CQ13). CQ13 needs it in DirectFile, which
                              reserves; in File and FileBegin, which reserve
                              nothing, no invariant does, and it is there
                              because the code refuses them too.
Restarts turns the process restart (Restart) on: TRUE only in the
configurations with references. DirectMode lets the mode change, and with
it the direct path and an asset filing's first hold: FALSE in every
configuration before direct mode, whose state spaces are as recorded then.
The mode starts review.

Code anchors:
  - File transcribes internal/signerapp/admin/changes.go fileChangeLocked,
    through filePolicyChangeLocked (checkProposal: the policy base
    current) or fileAssetChange's second hold of the store mutation lock
    (checkAssetProposal: the asset one the set can add; the read of the
    asset before it, outside the lock, moves nothing): admitAgentLocked
    (unlocked, not revoked, filer enrolled), markStale over nodeBase.stale
    and changequeue.Queue.File in one productruntime.Runtime.UpdateChanges;
    a late publish answers change_not_durable. Replay is replayFilingLocked
    over Queue.Replay, inside UpdateChanges. End is Withdraw, RejectChange
    and the lapse in changequeue.Queue.Advance.
  - ApproveStale, ApproveDrift, ApproveReserve, Intent, Commit,
    CommitRefused, Finish, Release and FinishAbandon transcribe
    internal/signerapp/admin/changes_approve.go approveChangeLocked (the
    entry guards: recovery, locked, no audit log; ResolveApplyingChanges;
    then found, pending, the content digest, filer enrolled through
    principalEnrolled, checkFilerStillOwns, then checkChangeBaseLocked:
    the change's own base by nodeBase.stale, and for an asset change
    assetBaseLocked, its base and then the read readProposedAsset made
    before the lock; a base moved, or an asset changed or gone, is
    endStaleLocked; a read that failed, and the other refusals, move
    nothing, so are no step), reserveLocked (Queue.Reserve with
    ActivePaths().GenerationID()), applyReservedLocked (a reservation not
    durable, or an intent LogChangeApplyIntentDurable cannot write, is
    refused through its refuse, for an approval releaseLocked),
    commitChangeLocked: for a policy change commitAndReload in
    admin/policy.go with policyapply.Commit (the expected set and
    snapshot), for an asset change commitAssetChangeLocked with
    admin/asaset.go mutateASASetLocked (addASAEntry: the asset still one
    the set can add); either refused on a signer no longer unlocked,
    Parent = active, OperationID, any mint failure but
    genstore.NotCommitted Uncertain; refusedBeforeCommit
    (keystore.ErrStoreLocked with nothing committed is released),
    releaseLocked over Queue.Release, finishApprovalLocked (an Uncertain
    outcome returns commit_uncertain with the change left applying for
    the reconcile) and finishLocked.
  - Resolve, Unlock and Reconcile transcribe ResolveApplyingChanges and
    lineageOutcome over internal/genstore/operation.go FindOperation (the
    manifest's Operation, operationFor the change's kind: policy-apply or
    asa-set-update, and OperationID checked before the base; a missing or
    unverifiable prior ends the walk with neither), called before each
    approval and at the end of
    internal/signerapp/daemon/admin_services.go
    reconcileGenerationsLocked, after genstore.ReconcileStoreRoot has synced
    the root's directory (unlock at startup, UnlockIdentity, and the
    recovery reconcile reconcileReloadAndPromote).
  - RevokeRegistry, RevokePass and Enroll transcribe
    internal/signerapp/enrollment/service.go Revoke and RevokeAll (the
    registry published first) with endConnections (the retirement under the
    store mutation lock, a failure only warned) and Approve
    (retireChangesLocked under MutationLock before ApproveEnrollment, a
    failure refusing the enrollment), over
    admin/changes_approve.go RetireUnenrolledChangesLocked (nothing for a
    principal that is no agent or is enrolled; a queue not durable or
    damaged, productruntime.ErrChangeQueueDamaged, is an error).
  - ResyncQueue is productruntime/changes.go ensureChangesDurableLocked;
    Publish is publishChangesFileLocked's three outcomes. OperatorMint is
    the operator's policy apply (admin/policy.go ApplyPolicy) and any other
    store commit, which may leave the policy base as it is; OperatorASA is
    the operator's add_asa or remove_asa (admin/asaset.go AddASA,
    RemoveASA), which mints a new policy base too, even where the code's
    digest comes back to an earlier one. LeaveUnlocked is the operator's
    lock, which takes no store lock. Prune is offline generation pruning.
    Crash is a power loss and Restart a restart of the process alone
    (LoadChangeQueue, LoadRegistries, the store root re-read; Restart's
    load sync is productruntime/changes.go LoadChangeQueue, called from
    daemon/run.go Signer.loadChangeQueue).
  - For a reference change (admin/changes.go fileReferenceChange,
    checkReferenceProposal; referenceLibrary.moved), File requires the
    name absent. ApproveStale and ApproveReserve transcribe
    changes_approve.go referenceBaseLocked: ReferenceNameHeld(name, the
    change's own ID) refuses (reference_name_held), fsutil.SyncDir of the
    library's directory, the fresh read (endStaleLocked,
    reference_in_use), then reserveLocked with no generation
    (changequeue.Queue.Reserve, Kind.MintsGeneration). ImportRef is
    commitReferenceChangeLocked over cosignerrefs.Import (putRecord: the
    product directory synced, then fsutil.WriteFileDurable); RefFinish is
    referenceOutcome (cosigners/ synced, cosignerrefs.Get) then
    finishApprovalLocked; FinishAbandon from "imported" is
    reference_import_uncertain. ResolveRef is ResolveApplyingChanges's
    reference arm through referenceOutcome, called with no keyring at
    startup (daemon/run.go loadChangeQueue, after LoadChangeQueue, before
    the unlock and the admin listener), at unlock, before each approval,
    and by admin/cosigner_refs.go ImportCosignerReference and
    RemoveCosignerReference before their hold check
    (referenceNameHeldLocked). NameHeld is productruntime/changes.go
    ReferenceNameHeld(name, ""). AdminImportRef and AdminRemoveRef are
    those two methods over cosignerrefs.Import and cosignerrefs.Remove
    (fsutil.RemoveDurable), behind their handlers' requireUnlockedRuntime.
    SyncLib is any later sync of the directory, a retried removal's
    included.
  - SetMode is internal/signerapp/admin/service.go UpdateAdminSetting for
    agent_changes (updateAdminSettingLocked under WithStoreMutation).
    FileBegin is fileAssetChange's first hold, its mode read by
    filingModeLocked after replayFilingLocked; FileAbandon is any end of
    the filing between the holds: a failed or cancelled read, or the
    second hold's refusal, agent_changes_changed among them. HoldMode is
    filingModeLocked in the hold that files: filePolicyChangeLocked's,
    fileReferenceChange's, fileAssetChange's second (ModeAgrees is the
    comparison with the first's). DirectFile is
    internal/signerapp/admin/changes_direct.go applyDirectLocked through
    fileJudgedLocked: ResolveApplyingChanges, the judge (checkProposal,
    checkAssetProposal, or judgeReferenceLocked: ReferenceNameHeld(name,
    "") and fsutil.SyncDir before the fresh read), ActivePaths, the
    direct-change budget's charge (DirectChangeCharger), then reserveLocked
    over markStale and Queue.FileDirect, which files the change already
    reserved, marked direct with its filer as DecidedBy, in one publish,
    and applyReservedLocked; Release under apprDirect is
    failReservedLocked (finishLocked failed). The budget is charged before
    that publish, so its refusal, like a judgment's, files nothing and is
    no step; a publish that files nothing refunds the charge, and the
    count is not modeled. The HTTP answer of a direct filing
    (directResult) is not modeled: CQ8 covers the filing answered pending.

See ../FORMAL_TLA_CHANGE_QUEUE_MODEL.md for the invariants, the modeling
choices, and how to run TLC.
***************************************************************************)

CONSTANTS
    Agents,                     \* enrolled agent principals
    Slots,                      \* changes per agent; a change is <<agent, slot>>
    MaxGen,                     \* generations minted after the first
    MaxEpoch,                   \* enrollments per agent, the first included
    NoOp,                       \* model value: a generation minted, or a reference written, under no change
    Assets,                     \* the assets an asset change may name
    Envelopes,                  \* the public witness envelopes a reference change may name, all for one name
    PolicyKind,                 \* model value: the target of a policy change
    Restarts,                   \* whether the daemon restarts without power loss (Restart)
    ReserveBeforeCommit,
    ChecksBase,
    ChecksAssetBase,
    ApprovalChecksFiler,
    EnrollRetiresFirst,
    ResolveWalksLineage,
    UncertainWaitsForReconcile,
    ReleaseOnlyBeforeCommit,
    ReplayAfterSync,
    AssetCommitMovesPolicyBase,
    ChecksRefBase,
    HoldsReferenceName,
    ApprovalRespectsHold,
    ReserveSyncsLibrary,
    ResolveSyncsLibrary,
    LoadSyncsQueue,
    DirectMode,                 \* whether agent_changes may be direct (SetMode, FileBegin, DirectFile)
    ReadsModeUnderLock,
    RefusesModeChange,
    SettingTakesStoreLock,
    DirectRefusalEndsFailed,
    AdmitsOnlyUnlocked

ASSUME MaxGen \in Nat /\ MaxEpoch \in Nat \ {0}
ASSUME NoOp \notin Agents \cup Envelopes
ASSUME PolicyKind \notin Assets \cup Envelopes
ASSUME Assets \cap Envelopes = {}
ASSUME {ReserveBeforeCommit, ChecksBase, ChecksAssetBase, ApprovalChecksFiler, EnrollRetiresFirst,
        ResolveWalksLineage, UncertainWaitsForReconcile,
        ReleaseOnlyBeforeCommit, ReplayAfterSync, AssetCommitMovesPolicyBase,
        ChecksRefBase, HoldsReferenceName, ApprovalRespectsHold,
        ReserveSyncsLibrary, ResolveSyncsLibrary, LoadSyncsQueue,
        Restarts, DirectMode, ReadsModeUnderLock, RefusesModeChange,
        SettingTakesStoreLock, DirectRefusalEndsFailed, AdmitsOnlyUnlocked} \subseteq BOOLEAN

Changes == Agents \X Slots
Filer(c) == c[1]
\* What a change proposes: documents against the policy base, an asset, or
\* a reference: an envelope to import under the one name.
Targets == {PolicyKind} \cup Assets \cup Envelopes
Gens == 0..MaxGen
NoGen == -1
\* The reference library's file for the one name: absent, or an envelope
\* with its writer, the change whose approval imported it or NoOp for the
\* operator's import. The writer is a ghost; the code's file holds only the
\* envelope, and resolution reads only that.
Absent == <<NoOp, NoOp>>
LibStates == {Absent} \cup (Envelopes \X (Changes \cup {NoOp}))

ChangeStates == {"none", "pending", "applying", "applied", "failed", "unknown",
                 "stale", "revoked", "ended"}
\* Where an approval holding the store mutation lock stands. "releasing" is
\* a reservation the node refused before any commit, to be returned to
\* pending: not durable, its audit intent not written, or its commit
\* refused because the signer was locked meanwhile.
\* "imported" is a reference change's import done, its outcome yet to be
\* read from the library.
ApprovalSteps == {"idle", "reserved", "releasing", "intended", "unaudited",
                  "landed", "notlanded", "uncertain", "imported"}
RuntimeStates == {"locked", "unlocked", "recovery"}
PubOutcomes == {"ok", "late"}
\* agent_changes, and what an asset filing's first hold read of it.
Modes == {"review", "direct"}
SeenStates == {"none"} \cup Modes

VARIABLES
    qLive,          \* the change queue the file holds: Changes -> ChangeStates
    qDurable,       \* the queue a crash cannot take back
    qSynced,        \* FALSE after a late-failed publish, until re-published (see Publish)
    base,           \* the policy base each policy change was filed on
    target,         \* each change's kind: PolicyKind, or the asset it proposes
    filedEpoch,     \* the filer's enrollment epoch when the change was filed
    res,            \* the generation each change was last reserved at
    nGen,           \* the last generation minted; 0..nGen exist
    parentOf,       \* each generation's parent, NoGen for the first
    opOf,           \* the change whose operation ID a generation carries, or NoOp
    policyOf,       \* the policy base each generation serves
    assetsOf,       \* the assets each generation's ASA set holds
    pruned,         \* generations whose seal is gone, ending a lineage walk
    rootLive,       \* the generation the store root selects
    rootDurable,    \* the selection a crash cannot take back
    reg,            \* the enrolled agents the registry file holds
    regDurable,     \* the registry a crash cannot take back
    epoch,          \* ghost: enrollments of each agent so far
    passDue,        \* agents whose revocation has published but not run its retirement
    rt,             \* the runtime state
    apprC,          \* the change the approval in flight is applying, or NoOp
    apprStep,       \* the approval's step; "idle" when the store lock is free
    unguardedMint,  \* history: a change's generation minted without a durable reservation and intent
    offBaseMint,    \* history: a change's generation minted off its base or reserved generation
    reservedOutsideEnrollment, \* history: a change reserved outside its filer's enrollment
    answeredUndurable, \* history: a filing answered as filed while the durable queue lacked it
    lib,            \* the reference library's file for the one name
    libDurable,     \* the file a crash cannot take back
    refWrote,       \* history: each change whose own import reached the durable library
    mode,           \* the node's agent_changes mode in effect
    seen,           \* the mode an asset filing's first hold read, while the filing is in flight
    apprDirect,     \* ghost: the application in flight is a direct filing's, its agent deciding it
    undelegated,    \* history: a change applied without review outside agent_changes direct
    waitedDirect,   \* history: a change filed pending although a mode read said direct, or a direct change returned to pending
    reservedLocked, \* history: a change reserved while the signer was locked or in recovery
    reservedOffBase \* history: a change reserved off its own kind's base

queueVars == <<qLive, qDurable, qSynced>>
changeVars == <<base, target, filedEpoch, res>>
storeVars == <<nGen, parentOf, opOf, policyOf, assetsOf, pruned, rootLive, rootDurable>>
regVars == <<reg, regDurable, epoch, passDue>>
apprVars == <<apprC, apprStep, apprDirect>>
historyVars == <<unguardedMint, offBaseMint, reservedOutsideEnrollment,
                 answeredUndurable, undelegated, waitedDirect, reservedLocked, reservedOffBase>>
refVars == <<lib, libDurable, refWrote>>
modeVars == <<mode, seen>>
vars == <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars, modeVars>>

-----------------------------------------------------------------------------
(* Helpers *)

CurrentPolicy == policyOf[rootLive]
CurrentAssets == assetsOf[rootLive]
Minted == 0..nGen
LockFree == apprStep = "idle"

\* The lineage of g: g and every ancestor, whether or not its seal remains.
RECURSIVE LineageFrom(_)
LineageFrom(g) ==
    IF parentOf[g] = NoGen THEN {g} ELSE {g} \cup LineageFrom(parentOf[g])

\* genstore.FindOperation from generation g for change c reserved at r: the
\* operation ID is checked before the base, and a prior whose seal is gone
\* (or the first generation's missing parent) ends the walk with neither.
\* The generation found is the one carrying the operation ID, unique by CQ1,
\* so the receipt's generation is not tracked apart.
RECURSIVE Walk(_, _, _)
Walk(g, c, r) ==
    IF opOf[g] = c THEN "applied"
    ELSE IF g = r THEN "failed"
    ELSE IF parentOf[g] = NoGen \/ parentOf[g] \in pruned THEN "unknown"
    ELSE Walk(parentOf[g], c, r)

\* lineageOutcome: what the store root's current lineage says of change c.
\* ResolveWalksLineage = FALSE is the negative control that reads only the
\* current generation.
LineageOutcome(c) ==
    IF ResolveWalksLineage
    THEN Walk(rootLive, c, res[c])
    ELSE IF opOf[rootLive] = c THEN "applied" ELSE "failed"

IsPolicy(c) == target[c] = PolicyKind
IsRef(c) == target[c] \in Envelopes

\* nodeBase.stale: a change off its own kind's base. A policy change was
\* filed on another policy base; an asset change's asset is one the ASA set
\* holds now, so the set can no longer add it; a reference change's name
\* holds anything now (referenceLibrary.moved).
OffBase(c) ==
    CASE IsPolicy(c) -> base[c] # CurrentPolicy
      [] IsRef(c) -> lib # Absent
      [] OTHER -> target[c] \in CurrentAssets

\* The guard that checks c's own base, at approval and at the commit.
ChecksOwnBase(c) ==
    CASE IsPolicy(c) -> ChecksBase
      [] IsRef(c) -> ChecksRefBase
      [] OTHER -> ChecksAssetBase

\* productruntime.Runtime.ReferenceNameHeld(name, except): a reference
\* change for the name other than except is applying, or the queue's last
\* write is not durable and any reference record names it, a receipt
\* included, so the durable file may still say applying. An approval passes
\* its own change as except; the operator's import and removal pass none.
HeldExcept(x) ==
    \E c \in Changes :
        /\ c # x
        /\ IsRef(c)
        /\ (qLive[c] = "applying" \/ (~qSynced /\ qLive[c] # "none"))

NameHeld == HeldExcept(NoOp)

\* referenceOutcome: what the library's file says of reference change c,
\* by its envelope alone (sameReferenceAuthority).
RefOutcome(c) ==
    IF lib = Absent THEN "failed"
    ELSE IF lib[1] = target[c] THEN "applied"
    ELSE "unknown"

\* The mode the hold that files change c, with target t, decides it under,
\* read under the store mutation lock that agent_changes updates take
\* (admin/changes.go Service.filingModeLocked): an asset filing's second
\* hold reads it again; with ReadsModeUnderLock FALSE it trusts the first
\* hold's read instead (seen). A policy or reference filing has one hold.
HoldMode(c, t) == IF t \in Assets /\ DirectMode /\ ~ReadsModeUnderLock THEN seen[c] ELSE mode

\* An asset filing's second hold refuses one whose first hold read the
\* other mode (agent_changes_changed), in both directions, nothing filed.
\* RefusesModeChange FALSE follows the second hold's read.
ModeAgrees(c, t) == (t \in Assets /\ DirectMode /\ ReadsModeUnderLock /\ RefusesModeChange) => seen[c] = mode

\* An asset filing's second hold follows its first (FileBegin). The
\* configurations without direct mode leave the first hold out, and with it
\* the mode check on it, so their asset filings are one step, as before
\* direct mode, and their state spaces are the ones recorded then.
Begun(c, t) == (t \in Assets /\ DirectMode) => seen[c] # "none"

\* refWrote once the durable file is ld: a change's own import is durable
\* when ld holds it.
Wrote(ld) == [d \in Changes |-> refWrote[d] \/ ld[2] = d]

\* markStale: every pending change off its base.
MarkStale(q) ==
    [d \in Changes |-> IF q[d] = "pending" /\ OffBase(d) THEN "stale" ELSE q[d]]

\* Queue.Retire: the agent's pending changes end as revoked.
Retire(q, a) ==
    [d \in Changes |-> IF Filer(d) = a /\ q[d] = "pending" THEN "revoked" ELSE q[d]]

\* UpdateChanges's publish of next, its queue already synced
\* (ensureChangesDurableLocked). A queue that does not change is not written.
\* Every step that updates the queue takes qSynced as that rule. No
\* invariant needs it there, in any of them or in all at once: each publish
\* writes the whole queue, so one that is durable makes the earlier ones
\* so. Replay's, which writes nothing, is what CQ8 needs (ReplayAfterSync),
\* and CQ9 needs the hold's reading of a queue not synced (HeldExcept).
Publish(next, o) ==
    IF next = qLive
    THEN UNCHANGED queueVars
    ELSE /\ qLive' = next
         /\ qDurable' = IF o = "ok" THEN next ELSE qDurable
         /\ qSynced' = (o = "ok")

\* A generation minted as g on top of the current one.
MintAt(g, op, policy, assets) ==
    /\ nGen' = g
    /\ parentOf' = [parentOf EXCEPT ![g] = rootLive]
    /\ opOf' = [opOf EXCEPT ![g] = op]
    /\ policyOf' = [policyOf EXCEPT ![g] = policy]
    /\ assetsOf' = [assetsOf EXCEPT ![g] = assets]

\* ResolveApplyingChanges over the changes the queue holds applying, other
\* than reference changes, which ResolveRef resolves from the library. Each
\* lineage read may fail (the store cannot be read now), leaving its change
\* applying; nothing decided, or a publish that fails before its rename or
\* whose re-publish of an earlier write fails, leaves the queue as it is.
ResolveApplying ==
    LET applying == {c \in Changes : qLive[c] = "applying" /\ ~IsRef(c)}
    IN  \/ UNCHANGED queueVars
        \/ \E decided \in (SUBSET applying) \ {{}}, o \in PubOutcomes :
               /\ qSynced
               /\ Publish([c \in Changes |-> IF c \in decided
                                              THEN LineageOutcome(c)
                                              ELSE qLive[c]], o)

-----------------------------------------------------------------------------
(* Initial state: a running, unlocked signer on its first generation, every
   agent enrolled once, and an empty queue. *)

Init ==
    /\ qLive = [c \in Changes |-> "none"]
    /\ qDurable = [c \in Changes |-> "none"]
    /\ qSynced = TRUE
    /\ base = [c \in Changes |-> 0]
    /\ target = [c \in Changes |-> PolicyKind]
    /\ filedEpoch = [c \in Changes |-> 0]
    /\ res = [c \in Changes |-> NoGen]
    /\ nGen = 0
    /\ parentOf = [g \in Gens |-> NoGen]
    /\ opOf = [g \in Gens |-> NoOp]
    /\ policyOf = [g \in Gens |-> 0]
    /\ assetsOf = [g \in Gens |-> {}]
    /\ pruned = {}
    /\ rootLive = 0
    /\ rootDurable = 0
    /\ reg = Agents
    /\ regDurable = Agents
    /\ epoch = [a \in Agents |-> 1]
    /\ passDue = {}
    /\ rt = "unlocked"
    /\ apprC = NoOp
    /\ apprStep = "idle"
    /\ unguardedMint = FALSE
    /\ offBaseMint = FALSE
    /\ reservedOutsideEnrollment = FALSE
    /\ answeredUndurable = FALSE
    /\ lib = Absent
    /\ libDurable = Absent
    /\ refWrote = [c \in Changes |-> FALSE]
    /\ mode = "review"
    /\ seen = [c \in Changes |-> "none"]
    /\ apprDirect = FALSE
    /\ undelegated = FALSE
    /\ waitedDirect = FALSE
    /\ reservedLocked = FALSE
    /\ reservedOffBase = FALSE

-----------------------------------------------------------------------------
(* Agent actions *)

\* fileChangeLocked: an unlocked signer, the filer enrolled, the change new,
\* of kind t; a policy change is filed on the current policy base, an asset
\* change only for an asset the ASA set does not hold, and pending changes
\* off their bases are marked stale in the same update. Only a durable
\* publish answers the agent that the change is filed; a late one answers
\* change_not_durable. waitedDirect records a change filed pending while
\* the mode in effect is direct, or an asset change whose first hold read
\* direct: a filing waits for review only where every read said review.
File(c, t, o) ==
    /\ AdmitsOnlyUnlocked => rt = "unlocked"
    /\ LockFree
    /\ Filer(c) \in reg
    /\ qLive[c] = "none"
    /\ qSynced
    /\ Begun(c, t)
    /\ ModeAgrees(c, t)
    /\ HoldMode(c, t) = "review"
    /\ t \in Assets => t \notin CurrentAssets
    /\ t \in Envelopes => lib = Absent
    /\ target' = [target EXCEPT ![c] = t]
    /\ base' = [base EXCEPT ![c] = IF t = PolicyKind THEN CurrentPolicy ELSE 0]
    /\ filedEpoch' = [filedEpoch EXCEPT ![c] = epoch[Filer(c)]]
    /\ qLive' = [MarkStale(qLive) EXCEPT ![c] = "pending"]
    /\ qDurable' = IF o = "ok" THEN qLive' ELSE qDurable
    /\ qSynced' = (o = "ok")
    /\ seen' = [seen EXCEPT ![c] = "none"]
    /\ waitedDirect' = (waitedDirect \/ mode = "direct" \/ (t \in Assets /\ seen[c] = "direct"))
    /\ UNCHANGED <<res, storeVars, regVars, rt, apprVars, refVars, mode>>
    /\ UNCHANGED <<unguardedMint, offBaseMint, reservedOutsideEnrollment, answeredUndurable,
                   undelegated, reservedLocked, reservedOffBase>>

\* replayFilingLocked over Queue.Replay: the agent retries a filing under
\* its request ID and is answered with the change as filed, whatever its
\* state now. The replay runs inside UpdateChanges, after
\* ensureChangesDurableLocked; ReplayAfterSync = FALSE answers from the
\* live queue, durable or not.
Replay(c) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ qLive[c] # "none"
    /\ ReplayAfterSync => qSynced
    /\ answeredUndurable' = (answeredUndurable \/ qDurable[c] = "none")
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars,
                   unguardedMint, offBaseMint, reservedOutsideEnrollment, undelegated,
                   waitedDirect, reservedLocked, reservedOffBase, refVars>>

\* Withdraw, RejectChange, or the lapse: a pending change ends.
End(c, o) ==
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = "ended"], o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* agent_changes direct: the mode, an asset filing's first hold, and a
   filing applied at once with its agent as the decider *)

\* updateAdminSettingLocked for agent_changes, under the store mutation
\* lock (SettingTakesStoreLock), so it never lands while an application,
\* an approval's or a direct filing's, holds the lock. The mode is the one
\* in effect; a switch to direct is published only once saved
\* (setting_publish.tla SP2), so a direct here is always the saved one.
SetMode(m) ==
    /\ DirectMode
    /\ SettingTakesStoreLock => LockFree
    /\ mode # m
    /\ mode' = m
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars,
                   refVars, seen>>

\* fileAssetChange's first hold of the store mutation lock: the filer
\* admitted, no change filed under the request ID (a replay ends the
\* filing), and the mode read. The asset is read from algod after it,
\* outside the lock, which moves nothing.
FileBegin(c) ==
    /\ DirectMode
    /\ AdmitsOnlyUnlocked => rt = "unlocked"
    /\ LockFree
    /\ Filer(c) \in reg
    /\ qLive[c] = "none"
    /\ seen[c] = "none"
    /\ seen' = [seen EXCEPT ![c] = mode]
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars,
                   refVars, mode>>

\* An asset filing between its holds ends with nothing filed: the read
\* failed, the second hold refused it (agent_changes_changed among the
\* refusals), or the request was dropped.
FileAbandon(c) ==
    /\ seen[c] # "none"
    /\ seen' = [seen EXCEPT ![c] = "none"]
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars,
                   refVars, mode>>

\* applyDirectLocked: the hold that would file the change decides direct,
\* and files it already reserved, its agent the decider, in one publish
\* that also marks stale every pending change off its base: none ->
\* applying, never pending. Before it, as an approval does but for the
\* reference authorization, which the delegation stands in for: the filing
\* is admitted (admitAgentLocked), its kind's base checked (checkProposal,
\* checkAssetProposal, or for a reference the name not held,
\* ReferenceNameHeld(name, ""), under ApprovalRespectsHold, the library
\* synced, under ReserveSyncsLibrary, and the name read absent), and the
\* generation current now reserved, none for a reference. Then the
\* approval's tail runs: Intent, Commit or ImportRef, and Finish or
\* RefFinish; a refusal before the commit, a reservation not durable
\* among them, ends the change failed (Release). undelegated records an
\* application decided under review, or an asset filing whose first hold
\* read review: the direct path is taken only where both reads say direct.
\* reservedOutsideEnrollment records a reservation outside the filer's
\* enrollment, as ApproveReserve's does; the filing is admitted in the same
\* hold, so the change's enrollment is the current one. reservedLocked and
\* reservedOffBase record a reservation while the signer is not unlocked,
\* or of a change off its kind's base, as ApproveReserve's do.
DirectFile(c, t, o) ==
    /\ DirectMode
    /\ AdmitsOnlyUnlocked => rt = "unlocked"
    /\ LockFree
    /\ Filer(c) \in reg
    /\ qLive[c] = "none"
    /\ qSynced
    /\ Begun(c, t)
    /\ ModeAgrees(c, t)
    /\ HoldMode(c, t) = "direct"
    /\ t \in Assets => t \notin CurrentAssets
    /\ t \in Envelopes => /\ ApprovalRespectsHold => ~NameHeld
                          /\ lib = Absent
    /\ target' = [target EXCEPT ![c] = t]
    /\ base' = [base EXCEPT ![c] = IF t = PolicyKind THEN CurrentPolicy ELSE 0]
    /\ filedEpoch' = [filedEpoch EXCEPT ![c] = epoch[Filer(c)]]
    /\ res' = [res EXCEPT ![c] = IF t \in Envelopes THEN NoGen ELSE rootLive]
    /\ libDurable' = IF t \in Envelopes /\ ReserveSyncsLibrary THEN lib ELSE libDurable
    /\ refWrote' = Wrote(libDurable')
    /\ Publish([MarkStale(qLive) EXCEPT ![c] = "applying"], o)
    /\ apprC' = c
    /\ apprStep' = IF o = "ok" THEN "reserved" ELSE "releasing"
    /\ apprDirect' = TRUE
    /\ reservedOutsideEnrollment' = (reservedOutsideEnrollment \/ Filer(c) \notin reg)
    /\ undelegated' = (undelegated \/ mode # "direct" \/ (t \in Assets /\ seen[c] # "direct"))
    /\ reservedLocked' = (reservedLocked \/ rt # "unlocked")
    /\ reservedOffBase' = (reservedOffBase \/ (t = PolicyKind /\ base'[c] # CurrentPolicy)
                                            \/ (t \in Assets /\ t \in CurrentAssets)
                                            \/ (t \in Envelopes /\ lib # Absent))
    /\ seen' = [seen EXCEPT ![c] = "none"]
    /\ UNCHANGED <<storeVars, regVars, rt, mode, unguardedMint, offBaseMint,
                   answeredUndurable, waitedDirect, lib>>

-----------------------------------------------------------------------------
(* Operator approval, under the store mutation lock from ApproveStale or
   ApproveReserve to Finish or FinishAbandon. *)

ApprovalAdmits(c) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ (ApprovalChecksFiler => Filer(c) \in reg)

\* endStaleLocked: the change's own base moved; every pending change off its
\* base is marked stale and the approval refused. A reference change's base
\* is read only once the name is not held by another change
\* (referenceBaseLocked); a held name refuses the approval, which moves
\* nothing, so is no step.
ApproveStale(c, o) ==
    /\ ChecksOwnBase(c)
    /\ ApprovalAdmits(c)
    /\ (IsRef(c) /\ ApprovalRespectsHold) => ~HeldExcept(c)
    /\ OffBase(c)
    /\ qSynced
    /\ Publish(MarkStale(qLive), o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

\* assetBaseLocked: the approval's second read, made before the lock, found
\* the asset changed since the filing, or gone. endStaleLocked ends the
\* change stale and marks every other pending change off its base in the
\* same publish, and the approval is refused.
ApproveDrift(c, o) ==
    /\ target[c] \in Assets
    /\ ApprovalAdmits(c)
    /\ qSynced
    /\ Publish([MarkStale(qLive) EXCEPT ![c] = "stale"], o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

\* reserveLocked, then applyReservedLocked: pending -> applying, reserved at
\* the current generation. A late-failed reservation is not durable and is
\* released.
\* ReserveBeforeCommit = FALSE goes straight to the commit, unreserved and
\* unaudited. A reference change reserves no generation; referenceBaseLocked
\* first refuses a name the hold holds (ApprovalRespectsHold) and syncs the
\* library's directory (ReserveSyncsLibrary), so a removal that was not
\* durable is before the change's base is read and its reservation written;
\* a sync that fails refuses the approval, which moves nothing.
ApproveReserve(c, o) ==
    /\ ApprovalAdmits(c)
    /\ ChecksOwnBase(c) => ~OffBase(c)
    /\ (IsRef(c) /\ ApprovalRespectsHold) => ~HeldExcept(c)
    /\ qSynced
    /\ res' = [res EXCEPT ![c] = IF IsRef(c) THEN NoGen ELSE rootLive]
    /\ libDurable' = IF IsRef(c) /\ ReserveSyncsLibrary THEN lib ELSE libDurable
    /\ refWrote' = Wrote(libDurable')
    /\ apprC' = c
    /\ apprDirect' = FALSE
    /\ reservedOutsideEnrollment' =
           (reservedOutsideEnrollment \/ Filer(c) \notin reg
                                      \/ epoch[Filer(c)] # filedEpoch[c])
    /\ reservedLocked' = (reservedLocked \/ rt # "unlocked")
    /\ reservedOffBase' = (reservedOffBase \/ OffBase(c))
    /\ IF ReserveBeforeCommit
       THEN /\ Publish([qLive EXCEPT ![c] = "applying"], o)
            /\ apprStep' = IF o = "ok" THEN "reserved" ELSE "releasing"
       ELSE /\ UNCHANGED queueVars
            /\ apprStep' = "unaudited"
    /\ UNCHANGED <<base, target, filedEpoch, storeVars, regVars, rt, unguardedMint,
                   offBaseMint, answeredUndurable, undelegated, waitedDirect, lib>>

\* LogChangeApplyIntentDurable: the durable audit intent, or a write
\* failure that releases the reservation.
Intent(written) ==
    /\ apprStep = "reserved"
    /\ apprStep' = IF written THEN "intended" ELSE "releasing"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC, apprDirect,
                   historyVars, refVars>>

\* commitChangeLocked: commitAndReload with policyapply.Commit for a policy
\* change, commitAssetChangeLocked with mutateASASetLocked for an asset
\* change, each checking the change's own base again. The generation is
\* minted on top of the current one, carrying the change's operation ID,
\* and mints a new policy base either way: an asset change's adds its
\* asset to the ASA set, which the snapshot digests. "notcommitted" leaves the
\* root on its parent (any generation published stays unselected and is
\* quarantined later); "uncertain" leaves it visibly selecting the new
\* generation, durably or not, and enters recovery. A reference change has
\* no commit: ImportRef stands in for it.
\* AssetCommitMovesPolicyBase = FALSE is the negative control in which an
\* asset change's commit keeps its parent's policy base, as if the snapshot
\* did not digest the ASA set (CQ10).
Commit(o) ==
    LET c == apprC
        g == nGen + 1
    IN
    /\ apprStep \in {"intended", "unaudited"}
    /\ ~IsRef(c)
    /\ rt = "unlocked"
    /\ nGen < MaxGen
    /\ ChecksOwnBase(c) => ~OffBase(c)
    /\ MintAt(g, c, IF IsPolicy(c) \/ AssetCommitMovesPolicyBase THEN g ELSE CurrentPolicy,
              IF IsPolicy(c) THEN CurrentAssets ELSE CurrentAssets \cup {target[c]})
    /\ unguardedMint' = (unguardedMint \/ ~(qDurable[c] = "applying" /\ apprStep = "intended"))
    /\ offBaseMint' = (offBaseMint \/ OffBase(c) \/ rootLive # res[c])
    /\ undelegated' = (undelegated \/ (apprDirect /\ mode # "direct"))
    /\ CASE o = "ok" ->
              /\ rootLive' = g /\ rootDurable' = g
              /\ apprStep' = "landed" /\ UNCHANGED rt
         [] o = "notcommitted" ->
              /\ UNCHANGED <<rootLive, rootDurable>>
              /\ apprStep' = "notlanded" /\ UNCHANGED rt
         [] o = "uncertain" ->
              /\ rootLive' = g /\ rootDurable' \in {rootDurable, g}
              /\ apprStep' = "uncertain" /\ rt' = "recovery"
    /\ UNCHANGED <<queueVars, changeVars, pruned, regVars, apprC, apprDirect,
                   reservedOutsideEnrollment, answeredUndurable, waitedDirect, reservedLocked,
                   reservedOffBase, refVars>>

\* commitAndReload refuses a signer locked since the approval was
\* admitted, before anything is minted (keystore.ErrStoreLocked);
\* refusedBeforeCommit releases the change. cosignerrefs.Import never
\* checks the lock, so a reference change is never refused so.
CommitRefused ==
    /\ apprStep \in {"intended", "unaudited"}
    /\ ~IsRef(apprC)
    /\ rt = "locked"
    /\ apprStep' = "releasing"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC, apprDirect,
                   historyVars, refVars>>

\* commitReferenceChangeLocked: cosignerrefs.Import of the change's
\* envelope under the name, in any runtime state (Import checks no lock),
\* past the hold, since the change's own applying record is what holds the
\* name. Over an absent file it writes the envelope durably ("ok": putRecord
\* syncs the product directory, which holds the library's, then
\* fsutil.WriteFileDurable), or renames it in place with the library
\* directory's sync failed ("late"), or fails before its rename ("fail",
\* the product directory's sync included); over the same envelope it writes nothing and
\* succeeds, and over another it fails. It marks unguardedMint and
\* offBaseMint as Commit does: a write without a durable reservation and
\* intent, or over a name that was not absent.
ImportRef(o) ==
    LET c == apprC
    IN
    /\ apprStep \in {"intended", "unaudited"}
    /\ IsRef(c)
    /\ unguardedMint' = (unguardedMint \/ ~(qDurable[c] = "applying" /\ apprStep = "intended"))
    /\ offBaseMint' = (offBaseMint \/ lib # Absent)
    /\ undelegated' = (undelegated \/ (apprDirect /\ mode # "direct"))
    /\ IF lib = Absent /\ o # "fail"
       THEN /\ lib' = <<target[c], c>>
            /\ libDurable' = IF o = "ok" THEN lib' ELSE libDurable
       ELSE UNCHANGED <<lib, libDurable>>
    /\ refWrote' = Wrote(libDurable')
    /\ apprStep' = "imported"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC, apprDirect,
                   reservedOutsideEnrollment, answeredUndurable, waitedDirect, reservedLocked,
                   reservedOffBase>>

\* referenceOutcome after the import, then finishApprovalLocked: the
\* library's directory synced (ResolveSyncsLibrary), the name read back,
\* and its outcome recorded. A
\* sync or read that fails leaves the change applying
\* (reference_import_uncertain): FinishAbandon.
RefFinish(o) ==
    LET c == apprC
    IN
    /\ apprStep = "imported"
    /\ qLive[c] = "applying"
    /\ qSynced
    /\ libDurable' = IF ResolveSyncsLibrary THEN lib ELSE libDurable
    /\ refWrote' = Wrote(libDurable')
    /\ Publish([qLive EXCEPT ![c] = RefOutcome(c)], o)
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ apprDirect' = FALSE
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars, lib>>

\* finishApprovalLocked: the outcome recorded. After an uncertain commit
\* the approval returns commit_uncertain and leaves the change applying
\* (FinishAbandon) for the reconcile; with the guard off, as the earlier
\* code did, it reads the lineage of a root whose durability is unknown.
Finish(o) ==
    LET c == apprC
        out == CASE apprStep = "landed" -> "applied"
                 [] apprStep = "notlanded" -> "failed"
                 [] apprStep = "uncertain" -> LineageOutcome(c)
    IN
    /\ apprStep \in {"landed", "notlanded"}
          \cup (IF UncertainWaitsForReconcile THEN {} ELSE {"uncertain"})
    /\ qLive[c] = "applying"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = out], o)
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ apprDirect' = FALSE
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars, refVars>>

\* The node refuses an application before its commit. An approval's change
\* goes back to pending, its reservation dropped (releaseLocked over
\* Queue.Release), for the operator to approve again; a direct filing's,
\* which no review follows, ends failed (failReservedLocked), under
\* DirectRefusalEndsFailed, and waitedDirect records one returned to
\* pending. ReleaseOnlyBeforeCommit = FALSE also releases after a commit
\* that did not land or was uncertain, as if the node had refused it.
Release(o) ==
    LET c == apprC
        out == IF apprDirect /\ DirectRefusalEndsFailed THEN "failed" ELSE "pending"
    IN
    /\ apprStep \in {"releasing"}
          \cup (IF ReleaseOnlyBeforeCommit THEN {} ELSE {"notlanded", "uncertain"})
    /\ qLive[c] = "applying"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = out], o)
    /\ waitedDirect' = (waitedDirect \/ (apprDirect /\ out = "pending"))
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ apprDirect' = FALSE
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, refVars>>
    /\ UNCHANGED <<unguardedMint, offBaseMint, reservedOutsideEnrollment, answeredUndurable,
                   undelegated, reservedLocked, reservedOffBase>>

\* The approval ends with the change as the queue holds it: the outcome's
\* or the release's publish failed before its rename, the re-publish of an
\* earlier write failed, the commit was uncertain, or a reference import's
\* outcome could not be read (a directory sync or the read failed). A
\* change left applying so is resolved later, from the lineage or, for a
\* reference change, from the library.
FinishAbandon ==
    /\ apprStep \in {"releasing", "landed", "notlanded", "uncertain", "imported"}
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ apprDirect' = FALSE
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, historyVars, refVars>>

\* ResolveApplyingChanges at the start of an approval, under the lock.
Resolve ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* Unlock and reconcile: genstore.ReconcileStoreRoot syncs the root's
   directory, then the applying changes are resolved. *)

Unlock ==
    /\ rt = "locked"
    /\ LockFree
    /\ rootDurable' = rootLive
    /\ rt' = "unlocked"
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, nGen, parentOf, opOf, policyOf, assetsOf, pruned,
                   rootLive, regVars, apprVars, historyVars, refVars>>

Reconcile ==
    /\ rt = "recovery"
    /\ LockFree
    /\ rootDurable' = rootLive
    /\ rt' = "unlocked"
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, nGen, parentOf, opOf, policyOf, assetsOf, pruned,
                   rootLive, regVars, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* The operator's other store commits and offline pruning *)

\* An operator's commit serving policy and assets, on top of the current
\* generation; an uncertain one enters recovery.
OperatorCommit(policy, assets, o) ==
    LET g == nGen + 1
    IN
    /\ rt = "unlocked"
    /\ LockFree
    /\ nGen < MaxGen
    /\ MintAt(g, NoOp, policy, assets)
    /\ rootLive' = g
    /\ IF o = "ok"
       THEN rootDurable' = g /\ UNCHANGED rt
       ELSE rootDurable' \in {rootDurable, g} /\ rt' = "recovery"
    /\ UNCHANGED <<queueVars, changeVars, pruned, regVars, apprVars, historyVars, refVars>>

\* ApplyPolicy, or another commit that leaves the policy base as it is.
OperatorMint(changesPolicy, o) ==
    OperatorCommit(IF changesPolicy THEN nGen + 1 ELSE CurrentPolicy, CurrentAssets, o)

\* AddASA or RemoveASA: asset a added to the ASA set or removed from it,
\* which mints a new policy base too. The code's snapshot digest can come
\* back to an earlier value (an add then a remove, or the removal of a
\* confirmation a built-in shadows); a new base for each only removes
\* behaviours in which a pending change becomes approvable again. The
\* code refuses a removal while a stored document names the asset; the
\* model may always remove.
OperatorASA(a, o) ==
    OperatorCommit(nGen + 1,
                   IF a \in CurrentAssets THEN CurrentAssets \ {a} ELSE CurrentAssets \cup {a},
                   o)

\* The operator locks the signer while an approval holds the store
\* mutation lock: the lock takes no store lock, so it can land there, and
\* the approval's commit is then refused. Recovery cannot begin while the
\* approval holds the store mutation lock. The model takes the step only
\* inside an approval: elsewhere what follows a lock is an unlock that
\* resolves, runs Resolve and Crash already give, and the queue does not
\* depend on the runtime state in between.
LeaveUnlocked ==
    /\ apprStep \in {"reserved", "intended", "unaudited"}
    /\ rt = "unlocked"
    /\ rt' = "locked"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, apprVars, historyVars, refVars>>

\* Offline pruning, with the daemon stopped: a generation the root does not
\* select loses its seal. Allowed whenever the signer is locked and no
\* approval runs, which includes the stopped daemon.
Prune(g) ==
    /\ rt = "locked"
    /\ LockFree
    /\ g \in Minted \ pruned
    /\ g # rootLive
    /\ g # rootDurable
    /\ pruned' = pruned \cup {g}
    /\ UNCHANGED <<queueVars, changeVars, nGen, parentOf, opOf, policyOf, assetsOf,
                   rootLive, rootDurable, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* Revocation and enrollment *)

\* Revoke: the registry publish, outside the store mutation lock.
RevokeRegistry(a, o) ==
    /\ a \in reg
    /\ reg = regDurable
    /\ reg' = reg \ {a}
    /\ regDurable' = IF o = "ok" THEN reg' ELSE regDurable
    /\ passDue' = passDue \cup {a}
    /\ UNCHANGED <<queueVars, changeVars, storeVars, epoch, rt, apprVars, historyVars, refVars>>

\* endConnections: under the lock, the revoked agent's pending changes are
\* retired, best effort, unless it is enrolled again by now.
RevokePass(a) ==
    /\ a \in passDue
    /\ LockFree
    /\ passDue' = passDue \ {a}
    /\ IF a \in reg
       THEN UNCHANGED queueVars
       ELSE \/ UNCHANGED queueVars
            \/ qSynced /\ \E o \in PubOutcomes : Publish(Retire(qLive, a), o)
    /\ UNCHANGED <<changeVars, storeVars, reg, regDurable, epoch, rt, apprVars,
                   historyVars, refVars>>

\* enrollment.Service.Approve: the key's earlier changes retired durably,
\* then the registry publish. EnrollRetiresFirst = FALSE skips the
\* retirement.
Enroll(a, o) ==
    /\ a \notin reg
    /\ reg = regDurable
    /\ LockFree
    /\ epoch[a] < MaxEpoch
    /\ IF EnrollRetiresFirst
       THEN /\ qSynced
            /\ qLive' = Retire(qLive, a)
            /\ qDurable' = qLive'
            /\ UNCHANGED qSynced
       ELSE UNCHANGED queueVars
    /\ reg' = reg \cup {a}
    /\ regDurable' = IF o = "ok" THEN reg' ELSE regDurable
    /\ epoch' = [epoch EXCEPT ![a] = epoch[a] + 1]
    /\ UNCHANGED <<changeVars, storeVars, passDue, rt, apprVars, historyVars, refVars>>

\* The retirement fails after its rename: the enrollment is refused.
EnrollRetireLate(a) ==
    /\ EnrollRetiresFirst
    /\ a \notin reg
    /\ LockFree
    /\ epoch[a] < MaxEpoch
    /\ qSynced
    /\ Retire(qLive, a) # qLive
    /\ Publish(Retire(qLive, a), "late")
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* The reference library: resolution from the file, the operator's import
   and removal, and the directory's sync *)

\* ResolveApplyingChanges for reference changes: referenceOutcome syncs the
\* library's directory (ResolveSyncsLibrary), then reads the name back for
\* each reference change the queue holds applying; a sync or a read that
\* fails leaves its change applying. It needs no keyring, so it runs in any
\* runtime state while the store mutation lock is free: at startup before
\* the unlock and the admin listener, at each unlock, before each approval
\* and each agent filing, and before each import or removal by the operator
\* (all of them over-approximated as any time).
ResolveRef(o) ==
    LET applying == {c \in Changes : IsRef(c) /\ qLive[c] = "applying"}
    IN
    /\ LockFree
    /\ qSynced
    /\ \E decided \in (SUBSET applying) \ {{}} :
           Publish([c \in Changes |-> IF c \in decided THEN RefOutcome(c) ELSE qLive[c]], o)
    /\ libDurable' = IF ResolveSyncsLibrary THEN lib ELSE libDurable
    /\ refWrote' = Wrote(libDurable')
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, lib>>

\* admin/cosigner_refs.go ImportCosignerReference: the operator imports
\* envelope e under the name, refused while the name is held
\* (HoldsReferenceName, reference_name_held). Only an import over an
\* absent file writes; over the same envelope it writes nothing, and over
\* another it fails. The operator's writes carry NoOp as their writer. The
\* handler (adminserver HandleImportCosignerReference) refuses a signer
\* that is not unlocked (requireUnlockedRuntime), before the store mutation
\* lock is taken. An operator's lock in between takes no store lock and
\* moves neither the queue nor the library, so the import commutes with it
\* and is taken here on an unlocked signer.
AdminImportRef(e, o) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ HoldsReferenceName => ~NameHeld
    /\ lib = Absent
    /\ lib' = <<e, NoOp>>
    /\ libDurable' = IF o = "ok" THEN lib' ELSE libDurable
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars,
                   refWrote>>

\* admin/cosigner_refs.go RemoveCosignerReference: the operator removes the
\* name's file, refused while the name is held; cosignerrefs.Remove's
\* directory sync (fsutil.RemoveDurable) completes ("ok") or fails ("late").
\* On an unlocked signer, as the import. A removal of an absent name syncs
\* the directory too, so a retry makes a late removal durable: SyncLib.
AdminRemoveRef(o) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ HoldsReferenceName => ~NameHeld
    /\ lib # Absent
    /\ lib' = Absent
    /\ libDurable' = IF o = "ok" THEN Absent ELSE libDurable
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars,
                   refWrote>>

\* Any later sync of the library's directory, the system's own included.
SyncLib ==
    /\ libDurable # lib
    /\ libDurable' = lib
    /\ refWrote' = Wrote(lib)
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars, lib>>

-----------------------------------------------------------------------------
(* Re-publication and crash *)

ResyncQueue ==
    /\ ~qSynced
    /\ qDurable' = qLive
    /\ qSynced' = TRUE
    /\ UNCHANGED <<qLive, changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

ResyncRegistry ==
    /\ reg # regDurable
    /\ regDurable' = reg
    /\ UNCHANGED <<queueVars, changeVars, storeVars, reg, epoch, passDue, rt,
                   apprVars, historyVars, refVars>>

\* A process restart with no power loss: the daemon killed or exited and
\* started again. Every file is as the page cache holds it, so nothing
\* live is taken back and nothing more is durable; the approval in flight
\* and any revocation pass not yet run are gone, and the signer starts
\* locked. Signer.loadChangeQueue loads the queue file
\* (productruntime.LoadChangeQueue), which syncs the file's directory: the
\* queue loaded is durable then, or, if that sync fails, marked not durable
\* (changesUnsynced), so the hold stands until a later write makes it
\* durable (ResyncQueue). LoadSyncsQueue = FALSE is the code before that
\* sync: the queue loaded counts as durable whether or not it is. Every
\* unlock's ReconcileStoreRoot syncs the same directory too, but the hold
\* does not rely on it. Restarts = FALSE leaves the step out.
Restart ==
    /\ Restarts
    /\ \E synced \in BOOLEAN :
          IF LoadSyncsQueue
          THEN /\ qDurable' = IF synced THEN qLive ELSE qDurable
               /\ qSynced' = synced
          ELSE /\ qDurable' = qDurable
               /\ qSynced' = TRUE
    /\ passDue' = {}
    /\ rt' = "locked"
    /\ apprC' = NoOp
    /\ apprStep' = "idle"
    /\ apprDirect' = FALSE
    /\ seen' = [c \in Changes |-> "none"]
    /\ UNCHANGED <<qLive, changeVars, storeVars, reg, regDurable, epoch, historyVars,
                   refVars, mode>>

\* A power loss: each file comes back as what it last held or what was last
\* durable; the approval in flight and any revocation pass not yet run are
\* gone, and the signer starts locked. A field no later step can read is
\* cleared (state-space hygiene): the base, kind and epoch of a change no
\* longer pending, and the reserved generation of one not applying, since
\* the approval that would commit it is gone. A reference change keeps its
\* kind for as long as the queue holds it: its receipt keeps the name, which
\* the hold reads, and its outcome is read from the library, not the
\* lineage.
Crash ==
    /\ \E q \in {qLive, qDurable}, r \in {rootLive, rootDurable}, e \in {reg, regDurable} :
           /\ qLive' = q /\ qDurable' = q
           /\ rootLive' = r /\ rootDurable' = r
           /\ reg' = e /\ regDurable' = e
           /\ base' = [c \in Changes |-> IF q[c] = "pending" THEN base[c] ELSE 0]
           /\ target' = [c \in Changes |-> IF q[c] = "pending" \/ (IsRef(c) /\ q[c] # "none")
                                            THEN target[c] ELSE PolicyKind]
           /\ filedEpoch' = [c \in Changes |-> IF q[c] = "pending" THEN filedEpoch[c] ELSE 0]
           /\ res' = [c \in Changes |-> IF q[c] = "applying" THEN res[c] ELSE NoGen]
    /\ qSynced' = TRUE
    /\ passDue' = {}
    /\ rt' = "locked"
    /\ apprC' = NoOp
    /\ apprStep' = "idle"
    /\ apprDirect' = FALSE
    /\ seen' = [c \in Changes |-> "none"]
    /\ lib' = libDurable
    /\ UNCHANGED <<nGen, parentOf, opOf, policyOf, assetsOf, pruned, epoch, historyVars,
                   libDurable, refWrote, mode>>

-----------------------------------------------------------------------------

\* The steps that move neither agent_changes nor an asset filing in flight.
\* Next keeps the order the steps had before direct mode, so every earlier
\* configuration, which leaves direct mode out, explores its states in the
\* same order and finds its counterexample at the same count.
Steady(A) == A /\ UNCHANGED modeVars

Next ==
    \/ \E c \in Changes, t \in Targets, o \in PubOutcomes : File(c, t, o)
    \/ \E c \in Changes, o \in PubOutcomes :
           Steady(End(c, o)) \/ Steady(ApproveStale(c, o)) \/ Steady(ApproveDrift(c, o))
           \/ Steady(ApproveReserve(c, o))
    \/ \E c \in Changes : Steady(Replay(c))
    \/ \E w \in BOOLEAN : Steady(Intent(w))
    \/ \E o \in {"ok", "notcommitted", "uncertain"} : Steady(Commit(o))
    \/ Steady(CommitRefused)
    \/ \E o \in PubOutcomes : Steady(Finish(o)) \/ Steady(Release(o))
    \/ Steady(FinishAbandon)
    \/ Steady(LeaveUnlocked)
    \/ Steady(Resolve)
    \/ Steady(Unlock)
    \/ Steady(Reconcile)
    \/ \E p \in BOOLEAN, o \in {"ok", "uncertain"} : Steady(OperatorMint(p, o))
    \/ \E a \in Assets, o \in {"ok", "uncertain"} : Steady(OperatorASA(a, o))
    \/ \E g \in Gens : Steady(Prune(g))
    \/ \E a \in Agents, o \in PubOutcomes :
           Steady(RevokeRegistry(a, o)) \/ Steady(Enroll(a, o))
    \/ \E a \in Agents : Steady(RevokePass(a)) \/ Steady(EnrollRetireLate(a))
    \/ \E o \in {"ok", "late", "fail"} : Steady(ImportRef(o))
    \/ \E o \in PubOutcomes : Steady(RefFinish(o)) \/ Steady(ResolveRef(o)) \/ Steady(AdminRemoveRef(o))
    \/ \E e \in Envelopes, o \in PubOutcomes : Steady(AdminImportRef(e, o))
    \/ Steady(SyncLib)
    \/ Steady(ResyncQueue)
    \/ Steady(ResyncRegistry)
    \/ Restart
    \/ Crash
    \/ \E c \in Changes, t \in Targets, o \in PubOutcomes : DirectFile(c, t, o)
    \/ \E c \in Changes : FileBegin(c) \/ FileAbandon(c)
    \/ \E m \in Modes : SetMode(m)

Spec == Init /\ [][Next]_vars

\* Agents are interchangeable; a change names its agent, so a permutation
\* of agents permutes changes with them. Assets are interchangeable too, and
\* so are envelopes. The configurations with references, which have no
\* assets, use RefSymmetry; those without, Symmetry.
AgentSymmetry == Permutations(Agents)
AssetSymmetry == Permutations(Assets)
EnvelopeSymmetry == Permutations(Envelopes)
Symmetry == AgentSymmetry \cup AssetSymmetry
RefSymmetry == AgentSymmetry \cup EnvelopeSymmetry

-----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ qLive \in [Changes -> ChangeStates]
    /\ qDurable \in [Changes -> ChangeStates]
    /\ qSynced \in BOOLEAN
    /\ base \in [Changes -> Gens]
    /\ target \in [Changes -> Targets]
    /\ filedEpoch \in [Changes -> 0..MaxEpoch]
    /\ res \in [Changes -> Gens \cup {NoGen}]
    /\ nGen \in Gens
    /\ parentOf \in [Gens -> Gens \cup {NoGen}]
    /\ opOf \in [Gens -> Changes \cup {NoOp}]
    /\ policyOf \in [Gens -> Gens]
    /\ assetsOf \in [Gens -> SUBSET Assets]
    /\ pruned \subseteq Minted
    /\ rootLive \in Minted /\ rootDurable \in Minted
    /\ reg \subseteq Agents /\ regDurable \subseteq Agents
    /\ epoch \in [Agents -> 1..MaxEpoch]
    /\ passDue \subseteq Agents
    /\ rt \in RuntimeStates
    /\ apprC \in Changes \cup {NoOp}
    /\ apprStep \in ApprovalSteps
    /\ (apprStep = "idle") <=> (apprC = NoOp)
    /\ unguardedMint \in BOOLEAN
    /\ offBaseMint \in BOOLEAN
    /\ reservedOutsideEnrollment \in BOOLEAN
    /\ answeredUndurable \in BOOLEAN
    /\ lib \in LibStates /\ libDurable \in LibStates
    /\ refWrote \in [Changes -> BOOLEAN]
    /\ mode \in Modes
    /\ seen \in [Changes -> SeenStates]
    /\ apprDirect \in BOOLEAN
    /\ apprStep = "idle" => ~apprDirect
    /\ undelegated \in BOOLEAN
    /\ waitedDirect \in BOOLEAN
    /\ reservedLocked \in BOOLEAN
    /\ reservedOffBase \in BOOLEAN

\* CQ1: a change's operation ID is carried by at most one generation ever
\* minted, selected or not.
CQ1_OneGenerationPerOperation ==
    \A c \in Changes : Cardinality({g \in Minted : opOf[g] = c}) <= 1

\* CQ2: no generation carries a change's operation ID unless the change's
\* reservation was durable and its audit intent written before the commit.
CQ2_CommitFollowsDurableReservationAndIntent == ~unguardedMint

\* CQ3: a change's generation replaces the generation it was reserved at,
\* which holds the base of the change's kind it was filed on: a policy
\* change's policy base, a new one at every change's commit and every
\* OperatorASA, or an ASA set without an asset change's asset; and a
\* reference change's import is made over an absent name.
CQ3_CommitOnFiledBase == ~offBaseMint

\* CQ4: a change recorded applied has a generation carrying its operation ID
\* in the lineage the store root selects, across a crash. A reference
\* change mints no generation: CQ9 is its receipt's rule.
CQ4_AppliedOnlyIfLineageHoldsOp ==
    \A c \in Changes :
        (~IsRef(c) /\ qLive[c] = "applied") => \E g \in LineageFrom(rootLive) : opOf[g] = c

\* CQ5: a change recorded failed has no generation carrying its operation
\* ID in the lineage the store root selects, across a crash.
CQ5_FailedOnlyIfCommitDidNotLand ==
    \A c \in Changes :
        (~IsRef(c) /\ qLive[c] = "failed") => \A g \in LineageFrom(rootLive) : opOf[g] # c

\* CQ6: a change is reserved, and so committed, only while its filer holds
\* the enrollment the change was filed under.
CQ6_ReservedOnlyUnderTheFilersEnrollment == ~reservedOutsideEnrollment

\* CQ7: an unlocked signer's store root is durable, so the lineage that
\* resolution reads before an approval is one a crash cannot take back.
CQ7_UnlockedRootIsDurable == rt = "unlocked" => rootLive = rootDurable

\* CQ8: an agent is told its change is filed only once the queue holds it
\* durably, so no crash takes back a filing the agent was told stands.
CQ8_AnsweredFilingIsDurable == ~answeredUndurable

\* CQ9: a reference change's receipt, live or durable, says applied only if
\* the change's own import reached the durable library, and failed only if
\* it never did: the name's file is evidence of the outcome because nothing
\* else writes the name while the change is applying or its receipt is not
\* durable.
CQ9_ReferenceReceiptMatchesImport ==
    \A c \in Changes : IsRef(c) =>
        \A q \in {qLive, qDurable} :
            /\ q[c] = "applied" => refWrote[c]
            /\ q[c] = "failed" => ~refWrote[c]

\* CQ10: generations that serve one policy base hold one ASA set. The
\* policy context's snapshot digests the ASA set, so every commit that
\* changes the set, an approved asset change's included, mints a new policy
\* base, and a pending policy change filed before it is off its base.
CQ10_PolicyBaseFixesASASet ==
    \A g, h \in Minted : policyOf[g] = policyOf[h] => assetsOf[g] = assetsOf[h]

\* CQ11: a change applied without review, its agent the decider, was filed,
\* reserved and committed or imported while agent_changes was direct, and
\* an asset change's filing read direct in both its holds.
CQ11_DirectOnlyUnderDirectMode == ~undelegated

\* CQ12: a change decided by its agent never waits for review: a filing is
\* filed pending only where every read of the mode said review, an asset
\* filing's two holds both, and a direct change the node refuses before
\* its commit ends failed, never pending.
CQ12_DirectChangesNeverWaitForReview == ~waitedDirect

\* CQ13: a change is reserved only while the signer is unlocked and out of
\* recovery: an approval's or a direct filing's. A reference change's
\* import checks no lock, so for a direct reference filing the admission is
\* the only gate.
CQ13_ReservedOnlyWhileUnlocked == ~reservedLocked

\* CQ14: a change is reserved only on its own kind's base, the one an
\* approval reads, a direct filing's included: a direct filing is judged
\* as an approval is before its reservation, not only at its commit.
CQ14_ReservedOnItsBase == ~reservedOffBase

Safety ==
    /\ TypeOK
    /\ CQ1_OneGenerationPerOperation
    /\ CQ2_CommitFollowsDurableReservationAndIntent
    /\ CQ3_CommitOnFiledBase
    /\ CQ4_AppliedOnlyIfLineageHoldsOp
    /\ CQ5_FailedOnlyIfCommitDidNotLand
    /\ CQ6_ReservedOnlyUnderTheFilersEnrollment
    /\ CQ7_UnlockedRootIsDurable
    /\ CQ8_AnsweredFilingIsDurable
    /\ CQ9_ReferenceReceiptMatchesImport
    /\ CQ10_PolicyBaseFixesASASet
    /\ CQ11_DirectOnlyUnderDirectMode
    /\ CQ12_DirectChangesNeverWaitForReview
    /\ CQ13_ReservedOnlyWhileUnlocked
    /\ CQ14_ReservedOnItsBase

=============================================================================
