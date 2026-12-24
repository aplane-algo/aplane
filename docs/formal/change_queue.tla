---------------------------- MODULE change_queue ----------------------------
EXTENDS Integers, FiniteSets, TLC

(***************************************************************************
Change queue model: the changes enrolled clients file for an operator's
review, policy documents, an asset to add to the node's ASA set, or a
cosigner reference to import, and what becomes of each when the operator
approves it, across failed writes and crashes.

A client files a change against the node's current base; it waits, pending,
in the change queue (pending_changes.json in the product directory, outside
the generation tree) until the operator approves or rejects it, its client
withdraws it, it lapses, its base moves, or its client is revoked. An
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
store that cannot be read now leaves it applying. A client that retries a
filing under the same request ID is answered with the change as filed, but
only from a durable queue.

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
before each of the operator's imports or removals. Two changes may propose the same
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

The enrolled-client registry is modeled only as far as the queue needs it:
membership, which of its keys the operator lets deploy (the grant, an option
on the key's line of the same file), its own applied-vs-durable publish, and
a grant epoch per client (a ghost that counts the grants), so a change can be
tied to the grant it was filed under. Only a key with the grant files a
change, and only its changes can be approved. A revocation, and the operator
taking the grant away, publish the registry first, outside the store mutation
lock, then retire the client's pending changes, best effort, under the lock.
An enrollment, by approval or import, starts without the grant. An
enrollment, and a grant, retire the key's earlier changes durably first and
are refused if they cannot, the queue damaged included. A grant's durable
audit intent is not modeled: it changes nothing here.

Twenty guards are constants, TRUE in the positive configurations; each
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
                              not enrolled, or may not deploy (CQ6; layered
                              on retirement, which is best effort at
                              revocation and when the grant is taken away).
  ApprovalChecksGrant         that check reads the grant, and not only the
                              enrollment (CQ6).
  FilingChecksGrant           a filing reads the grant again under the store
                              mutation lock, not only the enrollment (CQ13).
  GrantRetiresFirst           a grant retires the key's earlier changes
                              durably before it lets the key deploy (CQ6).
  EnrollRetiresFirst          an enrollment retires the key's earlier
                              changes durably before it enrolls it (CQ14;
                              layered on GrantRetiresFirst, since a key
                              enrolled has no grant yet).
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
  AdmitsOnlyUnlocked          a filing, and an approval, are admitted only
                              while the signer is unlocked and out of
                              recovery (CQ11). CQ11 needs it in
                              ApprovalAdmits; in File, which reserves
                              nothing, no invariant does, and it is there
                              because the code refuses that too.
Restarts turns the process restart (Restart) on: TRUE only in the
configurations with references.

Code anchors:
  - File transcribes internal/signerapp/admin/changes.go fileChangeLocked,
    through filePolicyChangeLocked (checkProposal: the policy base
    current) or fileAssetChange's second hold of the store mutation lock
    (checkAssetProposal: the asset one the set can add; the read of the
    asset before it, outside the lock, moves nothing): admitClientLocked
    (unlocked, not revoked, filer enrolled and allowed to deploy through
    principalStands), markStale over nodeBase.stale
    and changequeue.Queue.File in one productruntime.Runtime.UpdateChanges;
    a late publish answers change_not_durable. Replay is replayFilingLocked
    over Queue.Replay, inside UpdateChanges. End is Withdraw, RejectChange
    and the lapse in changequeue.Queue.Advance.
  - ApproveStale, ApproveDrift, ApproveReserve, Intent, Commit,
    CommitRefused, Finish, Release and FinishAbandon transcribe
    internal/signerapp/admin/changes_approve.go approveChangeLocked (the
    entry guards: recovery, locked, no audit log; ResolveApplyingChanges;
    then found, pending, the content digest, filer enrolled and allowed to
    deploy through principalStands, checkKeysStillHeld, then checkChangeBaseLocked:
    the change's own base by nodeBase.stale, and for an asset change
    assetBaseLocked, its base and then the read readProposedAsset made
    before the lock; a base moved, or an asset changed or gone, is
    endStaleLocked; a read that failed, and the other refusals, move
    nothing, so are no step), reserveLocked (Queue.Reserve with
    ActivePaths().GenerationID()), applyReservedLocked (a reservation not
    durable, or an intent LogChangeApplyIntentDurable cannot write, is
    refused through releaseLocked),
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
  - RevokeRegistry, GrantOff, RetirePass, Enroll and Grant transcribe
    internal/signerapp/enrollment/service.go Revoke and RevokeAll (the
    registry published first) with endConnections (the retirement under the
    store mutation lock, a failure only warned), denyDeploy (the same order,
    a failure reported), Approve and ImportClient (endEarlierChangesLocked
    under MutationLock before the registry publish, a failure refusing the
    enrollment), and allowDeployLocked (DurableClient, the audit intent,
    retireChangesLocked, then the registry publish), over
    admin/changes_approve.go RetireChangesLocked (nothing for a principal
    that may deploy; a queue not durable or damaged,
    productruntime.ErrChangeQueueDamaged, is an error) and
    productruntime/runtime.go SetClientDeploy.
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

See ../FORMAL_TLA_CHANGE_QUEUE_MODEL.md for the invariants, the modeling
choices, and how to run TLC.
***************************************************************************)

CONSTANTS
    Clients,                    \* enrolled client principals
    Slots,                      \* changes per client; a change is <<client, slot>>
    MaxGen,                     \* generations minted after the first
    MaxEpoch,                   \* grants to deploy per client, the first included
    NoOp,                       \* model value: a generation minted, or a reference written, under no change
    Assets,                     \* the assets an asset change may name
    Envelopes,                  \* the public witness envelopes a reference change may name, all for one name
    PolicyKind,                 \* model value: the target of a policy change
    Restarts,                   \* whether the daemon restarts without power loss (Restart)
    ReserveBeforeCommit,
    ChecksBase,
    ChecksAssetBase,
    ApprovalChecksFiler,
    ApprovalChecksGrant,
    FilingChecksGrant,
    GrantRetiresFirst,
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
    AdmitsOnlyUnlocked

ASSUME MaxGen \in Nat /\ MaxEpoch \in Nat \ {0}
ASSUME NoOp \notin Clients \cup Envelopes
ASSUME PolicyKind \notin Assets \cup Envelopes
ASSUME Assets \cap Envelopes = {}
ASSUME {ReserveBeforeCommit, ChecksBase, ChecksAssetBase, ApprovalChecksFiler, ApprovalChecksGrant,
        FilingChecksGrant, GrantRetiresFirst, EnrollRetiresFirst,
        ResolveWalksLineage, UncertainWaitsForReconcile,
        ReleaseOnlyBeforeCommit, ReplayAfterSync, AssetCommitMovesPolicyBase,
        ChecksRefBase, HoldsReferenceName, ApprovalRespectsHold,
        ReserveSyncsLibrary, ResolveSyncsLibrary, LoadSyncsQueue,
        Restarts, AdmitsOnlyUnlocked} \subseteq BOOLEAN

Changes == Clients \X Slots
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

VARIABLES
    qLive,          \* the change queue the file holds: Changes -> ChangeStates
    qDurable,       \* the queue a crash cannot take back
    qSynced,        \* FALSE after a late-failed publish, until re-published (see Publish)
    base,           \* the policy base each policy change was filed on
    target,         \* each change's kind: PolicyKind, or the asset it proposes
    filedEpoch,     \* the filer's grant epoch when the change was filed
    res,            \* the generation each change was last reserved at
    nGen,           \* the last generation minted; 0..nGen exist
    parentOf,       \* each generation's parent, NoGen for the first
    opOf,           \* the change whose operation ID a generation carries, or NoOp
    policyOf,       \* the policy base each generation serves
    assetsOf,       \* the assets each generation's ASA set holds
    pruned,         \* generations whose seal is gone, ending a lineage walk
    rootLive,       \* the generation the store root selects
    rootDurable,    \* the selection a crash cannot take back
    reg,            \* the enrolled clients the registry file holds
    may,            \* the clients whose line there lets them deploy
    regDurable,     \* the enrolled clients a crash cannot take back
    mayDurable,     \* the clients that may deploy a crash cannot take back
    epoch,          \* ghost: grants to each client so far
    passDue,        \* clients whose revocation, or grant's end, has published but not run its retirement
    rt,             \* the runtime state
    apprC,          \* the change the approval in flight is applying, or NoOp
    apprStep,       \* the approval's step; "idle" when the store lock is free
    unguardedMint,  \* history: a change's generation minted without a durable reservation and intent
    offBaseMint,    \* history: a change's generation minted off its base or reserved generation
    reservedOutsideGrant, \* history: a change reserved outside the grant its filer filed it under
    filedUngranted, \* history: a change filed by a client that may not deploy
    enrolledOverPending, \* history: a client enrolled with an earlier change of its own pending
    answeredUndurable, \* history: a filing answered as filed while the durable queue lacked it
    lib,            \* the reference library's file for the one name
    libDurable,     \* the file a crash cannot take back
    refWrote,       \* history: each change whose own import reached the durable library
    reservedLocked, \* history: a change reserved while the signer was locked or in recovery
    reservedOffBase \* history: a change reserved off its own kind's base

queueVars == <<qLive, qDurable, qSynced>>
changeVars == <<base, target, filedEpoch, res>>
storeVars == <<nGen, parentOf, opOf, policyOf, assetsOf, pruned, rootLive, rootDurable>>
regVars == <<reg, may, regDurable, mayDurable, epoch, passDue>>
apprVars == <<apprC, apprStep>>
historyVars == <<unguardedMint, offBaseMint, reservedOutsideGrant, filedUngranted,
                 enrolledOverPending, answeredUndurable, reservedLocked, reservedOffBase>>
refVars == <<lib, libDurable, refWrote>>
vars == <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* Helpers *)

CurrentPolicy == policyOf[rootLive]
CurrentAssets == assetsOf[rootLive]
Minted == 0..nGen
LockFree == apprStep = "idle"
\* ensureRegistryDurableLocked: the registry file, membership and grants
\* alike, is one a crash cannot take back. Every publish of it needs that.
RegSynced == reg = regDurable /\ may = mayDurable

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

\* refWrote once the durable file is ld: a change's own import is durable
\* when ld holds it.
Wrote(ld) == [d \in Changes |-> refWrote[d] \/ ld[2] = d]

\* markStale: every pending change off its base.
MarkStale(q) ==
    [d \in Changes |-> IF q[d] = "pending" /\ OffBase(d) THEN "stale" ELSE q[d]]

\* Queue.Retire: the client's pending changes end as revoked.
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
   client enrolled and allowed to deploy, and an empty queue. *)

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
    /\ reg = Clients
    /\ may = Clients
    /\ regDurable = Clients
    /\ mayDurable = Clients
    /\ epoch = [a \in Clients |-> 1]
    /\ passDue = {}
    /\ rt = "unlocked"
    /\ apprC = NoOp
    /\ apprStep = "idle"
    /\ unguardedMint = FALSE
    /\ offBaseMint = FALSE
    /\ reservedOutsideGrant = FALSE
    /\ filedUngranted = FALSE
    /\ enrolledOverPending = FALSE
    /\ answeredUndurable = FALSE
    /\ lib = Absent
    /\ libDurable = Absent
    /\ refWrote = [c \in Changes |-> FALSE]
    /\ reservedLocked = FALSE
    /\ reservedOffBase = FALSE

-----------------------------------------------------------------------------
(* Client actions *)

\* fileChangeLocked: an unlocked signer, the filer enrolled and allowed to
\* deploy as the registry stands under the lock (the route's own check came
\* before, FilingChecksGrant), the change new,
\* of kind t; a policy change is filed on the current policy base, an asset
\* change only for an asset the ASA set does not hold, and pending changes
\* off their bases are marked stale in the same update. Only a durable
\* publish answers the client that the change is filed; a late one answers
\* change_not_durable.
File(c, t, o) ==
    /\ AdmitsOnlyUnlocked => rt = "unlocked"
    /\ LockFree
    /\ Filer(c) \in (IF FilingChecksGrant THEN may ELSE reg)
    /\ filedUngranted' = (filedUngranted \/ Filer(c) \notin may)
    /\ qLive[c] = "none"
    /\ qSynced
    /\ t \in Assets => t \notin CurrentAssets
    /\ t \in Envelopes => lib = Absent
    /\ target' = [target EXCEPT ![c] = t]
    /\ base' = [base EXCEPT ![c] = IF t = PolicyKind THEN CurrentPolicy ELSE 0]
    /\ filedEpoch' = [filedEpoch EXCEPT ![c] = epoch[Filer(c)]]
    /\ qLive' = [MarkStale(qLive) EXCEPT ![c] = "pending"]
    /\ qDurable' = IF o = "ok" THEN qLive' ELSE qDurable
    /\ qSynced' = (o = "ok")
    /\ UNCHANGED <<res, storeVars, regVars, rt, apprVars, unguardedMint, offBaseMint,
                   reservedOutsideGrant, enrolledOverPending, answeredUndurable,
                   reservedLocked, reservedOffBase, refVars>>

\* replayFilingLocked over Queue.Replay: the client retries a filing under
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
                   unguardedMint, offBaseMint, reservedOutsideGrant, filedUngranted,
                   enrolledOverPending, reservedLocked, reservedOffBase, refVars>>

\* Withdraw, RejectChange, or the lapse: a pending change ends.
End(c, o) ==
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = "ended"], o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars, refVars>>

-----------------------------------------------------------------------------
(* Operator approval, under the store mutation lock from ApproveStale or
   ApproveReserve to Finish or FinishAbandon. *)

ApprovalAdmits(c) ==
    /\ AdmitsOnlyUnlocked => rt = "unlocked"
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ (ApprovalChecksFiler => Filer(c) \in (IF ApprovalChecksGrant THEN may ELSE reg))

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
    /\ reservedOutsideGrant' =
           (reservedOutsideGrant \/ Filer(c) \notin may
                                 \/ epoch[Filer(c)] # filedEpoch[c])
    /\ reservedLocked' = (reservedLocked \/ rt # "unlocked")
    /\ reservedOffBase' = (reservedOffBase \/ OffBase(c))
    /\ IF ReserveBeforeCommit
       THEN /\ Publish([qLive EXCEPT ![c] = "applying"], o)
            /\ apprStep' = IF o = "ok" THEN "reserved" ELSE "releasing"
       ELSE /\ UNCHANGED queueVars
            /\ apprStep' = "unaudited"
    /\ UNCHANGED <<base, target, filedEpoch, storeVars, regVars, rt, unguardedMint,
                   offBaseMint, filedUngranted, enrolledOverPending, answeredUndurable, lib>>

\* LogChangeApplyIntentDurable: the durable audit intent, or a write
\* failure that releases the reservation.
Intent(written) ==
    /\ apprStep = "reserved"
    /\ apprStep' = IF written THEN "intended" ELSE "releasing"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC,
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
    /\ CASE o = "ok" ->
              /\ rootLive' = g /\ rootDurable' = g
              /\ apprStep' = "landed" /\ UNCHANGED rt
         [] o = "notcommitted" ->
              /\ UNCHANGED <<rootLive, rootDurable>>
              /\ apprStep' = "notlanded" /\ UNCHANGED rt
         [] o = "uncertain" ->
              /\ rootLive' = g /\ rootDurable' \in {rootDurable, g}
              /\ apprStep' = "uncertain" /\ rt' = "recovery"
    /\ UNCHANGED <<queueVars, changeVars, pruned, regVars, apprC, filedUngranted,
                   reservedOutsideGrant, enrolledOverPending, answeredUndurable, reservedLocked,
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
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC,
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
    /\ IF lib = Absent /\ o # "fail"
       THEN /\ lib' = <<target[c], c>>
            /\ libDurable' = IF o = "ok" THEN lib' ELSE libDurable
       ELSE UNCHANGED <<lib, libDurable>>
    /\ refWrote' = Wrote(libDurable')
    /\ apprStep' = "imported"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC, filedUngranted,
                   reservedOutsideGrant, enrolledOverPending, answeredUndurable, reservedLocked,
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
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars, refVars>>

\* The node refuses an approval before its commit. Its change goes back to
\* pending, its reservation dropped (releaseLocked over Queue.Release), for
\* the operator to approve again. ReleaseOnlyBeforeCommit = FALSE also releases after a commit
\* that did not land or was uncertain, as if the node had refused it.
Release(o) ==
    LET c == apprC
    IN
    /\ apprStep \in {"releasing"}
          \cup (IF ReleaseOnlyBeforeCommit THEN {} ELSE {"notlanded", "uncertain"})
    /\ qLive[c] = "applying"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = "pending"], o)
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars, refVars>>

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
(* Revocation, enrollment, and the grant to deploy *)

\* publishRegistryLocked: the registry file replaced with the clients r and,
\* among them, those that may deploy m, durably ("ok") or not ("late").
PublishRegistry(r, m, o) ==
    /\ RegSynced
    /\ reg' = r /\ may' = m
    /\ regDurable' = IF o = "ok" THEN r ELSE regDurable
    /\ mayDurable' = IF o = "ok" THEN m ELSE mayDurable

\* Revoke: the registry publish, outside the store mutation lock.
RevokeRegistry(a, o) ==
    /\ a \in reg
    /\ PublishRegistry(reg \ {a}, may \ {a}, o)
    /\ passDue' = passDue \cup {a}
    /\ UNCHANGED <<queueVars, changeVars, storeVars, epoch, rt, apprVars, historyVars, refVars>>

\* denyDeploy: the operator takes the grant away, published outside the
\* store mutation lock as a revocation is.
GrantOff(a, o) ==
    /\ a \in may
    /\ PublishRegistry(reg, may \ {a}, o)
    /\ passDue' = passDue \cup {a}
    /\ UNCHANGED <<queueVars, changeVars, storeVars, epoch, rt, apprVars, historyVars, refVars>>

\* endConnections, and denyDeploy's second step: under the lock, the
\* client's pending changes are retired, best effort, unless it may deploy
\* again by now.
RetirePass(a) ==
    /\ a \in passDue
    /\ LockFree
    /\ passDue' = passDue \ {a}
    /\ IF a \in may
       THEN UNCHANGED queueVars
       ELSE \/ UNCHANGED queueVars
            \/ qSynced /\ \E o \in PubOutcomes : Publish(Retire(qLive, a), o)
    /\ UNCHANGED <<changeVars, storeVars, reg, may, regDurable, mayDurable, epoch, rt,
                   apprVars, historyVars, refVars>>

\* The key's earlier changes retired durably before an enrollment or a
\* grant; first = FALSE, a negative control's, skips it.
RetireFirst(a, first) ==
    IF first
    THEN /\ qSynced
         /\ qLive' = Retire(qLive, a)
         /\ qDurable' = qLive'
         /\ UNCHANGED qSynced
    ELSE UNCHANGED queueVars

\* enrollment.Service.Approve and ImportClient: the key's earlier changes
\* retired durably, then the registry publish, the key without the grant.
\* EnrollRetiresFirst = FALSE skips the retirement.
Enroll(a, o) ==
    /\ a \notin reg
    /\ LockFree
    /\ RetireFirst(a, EnrollRetiresFirst)
    /\ PublishRegistry(reg \cup {a}, may, o)
    /\ enrolledOverPending' =
           (enrolledOverPending \/ \E c \in Changes : /\ Filer(c) = a
                                                      /\ "pending" \in {qLive'[c], qDurable'[c]})
    /\ UNCHANGED <<changeVars, storeVars, epoch, passDue, rt, apprVars, unguardedMint,
                   offBaseMint, reservedOutsideGrant, filedUngranted, answeredUndurable,
                   reservedLocked, reservedOffBase, refVars>>

\* allowDeployLocked: the operator lets an enrolled key deploy, its earlier
\* changes retired durably, then the registry publish. GrantRetiresFirst =
\* FALSE skips the retirement.
Grant(a, o) ==
    /\ a \in reg \ may
    /\ LockFree
    /\ epoch[a] < MaxEpoch
    /\ RetireFirst(a, GrantRetiresFirst)
    /\ PublishRegistry(reg, may \cup {a}, o)
    /\ epoch' = [epoch EXCEPT ![a] = epoch[a] + 1]
    /\ UNCHANGED <<changeVars, storeVars, passDue, rt, apprVars, historyVars, refVars>>

\* The retirement fails after its rename: the enrollment, or the grant, is
\* refused.
RetireFirstLate(a) ==
    /\ \/ EnrollRetiresFirst /\ a \notin reg
       \/ GrantRetiresFirst /\ a \in reg \ may /\ epoch[a] < MaxEpoch
    /\ LockFree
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
\* and each client filing, and before each import or removal by the operator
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
    /\ ~RegSynced
    /\ regDurable' = reg
    /\ mayDurable' = may
    /\ UNCHANGED <<queueVars, changeVars, storeVars, reg, may, epoch, passDue, rt,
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
    /\ UNCHANGED <<qLive, changeVars, storeVars, reg, may, regDurable, mayDurable, epoch,
                   historyVars, refVars>>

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
    /\ \E q \in {qLive, qDurable}, r \in {rootLive, rootDurable},
           e \in {<<reg, may>>, <<regDurable, mayDurable>>} :
           /\ qLive' = q /\ qDurable' = q
           /\ rootLive' = r /\ rootDurable' = r
           /\ reg' = e[1] /\ regDurable' = e[1]
           /\ may' = e[2] /\ mayDurable' = e[2]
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
    /\ lib' = libDurable
    /\ UNCHANGED <<nGen, parentOf, opOf, policyOf, assetsOf, pruned, epoch, historyVars,
                   libDurable, refWrote>>

-----------------------------------------------------------------------------

Next ==
    \/ \E c \in Changes, t \in Targets, o \in PubOutcomes : File(c, t, o)
    \/ \E c \in Changes, o \in PubOutcomes :
           End(c, o) \/ ApproveStale(c, o) \/ ApproveDrift(c, o)
           \/ ApproveReserve(c, o)
    \/ \E c \in Changes : Replay(c)
    \/ \E w \in BOOLEAN : Intent(w)
    \/ \E o \in {"ok", "notcommitted", "uncertain"} : Commit(o)
    \/ CommitRefused
    \/ \E o \in PubOutcomes : Finish(o) \/ Release(o)
    \/ FinishAbandon
    \/ LeaveUnlocked
    \/ Resolve
    \/ Unlock
    \/ Reconcile
    \/ \E p \in BOOLEAN, o \in {"ok", "uncertain"} : OperatorMint(p, o)
    \/ \E a \in Assets, o \in {"ok", "uncertain"} : OperatorASA(a, o)
    \/ \E g \in Gens : Prune(g)
    \/ \E a \in Clients, o \in PubOutcomes :
           RevokeRegistry(a, o) \/ GrantOff(a, o) \/ Enroll(a, o) \/ Grant(a, o)
    \/ \E a \in Clients : RetirePass(a) \/ RetireFirstLate(a)
    \/ \E o \in {"ok", "late", "fail"} : ImportRef(o)
    \/ \E o \in PubOutcomes : RefFinish(o) \/ ResolveRef(o) \/ AdminRemoveRef(o)
    \/ \E e \in Envelopes, o \in PubOutcomes : AdminImportRef(e, o)
    \/ SyncLib
    \/ ResyncQueue
    \/ ResyncRegistry
    \/ Restart
    \/ Crash

Spec == Init /\ [][Next]_vars

\* Clients are interchangeable; a change names its client, so a permutation
\* of clients permutes changes with them. Assets are interchangeable too, and
\* so are envelopes. The configurations with references, which have no
\* assets, use RefSymmetry; those without, Symmetry.
ClientSymmetry == Permutations(Clients)
AssetSymmetry == Permutations(Assets)
EnvelopeSymmetry == Permutations(Envelopes)
Symmetry == ClientSymmetry \cup AssetSymmetry
RefSymmetry == ClientSymmetry \cup EnvelopeSymmetry

\* The state without what a change that has ended no longer uses, for VIEW:
\* its base, its filer's grant epoch, the generation it was reserved at, and
\* which kind other than a reference it was. A step or an invariant reads
\* those only of a change that is pending or applying, and a crash can make
\* one so again only from the durable queue, so states equal here take the
\* same steps, to states equal here, and keep the same invariants. A
\* reference change keeps its envelope: its receipt is judged by it, and it
\* can hold the name.
InUse(c) == {qLive[c], qDurable[c]} \cap {"pending", "applying"} # {}
UsedView ==
    <<queueVars,
      [c \in Changes |->
          IF InUse(c) THEN <<base[c], target[c], filedEpoch[c], res[c]>>
          ELSE <<0, IF IsRef(c) THEN target[c] ELSE PolicyKind, 0, NoGen>>],
      storeVars, regVars, rt, apprVars, historyVars, refVars>>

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
    /\ reg \subseteq Clients /\ regDurable \subseteq Clients
    /\ may \subseteq reg /\ mayDurable \subseteq regDurable
    /\ epoch \in [Clients -> 1..MaxEpoch]
    /\ passDue \subseteq Clients
    /\ rt \in RuntimeStates
    /\ apprC \in Changes \cup {NoOp}
    /\ apprStep \in ApprovalSteps
    /\ (apprStep = "idle") <=> (apprC = NoOp)
    /\ unguardedMint \in BOOLEAN
    /\ offBaseMint \in BOOLEAN
    /\ reservedOutsideGrant \in BOOLEAN
    /\ filedUngranted \in BOOLEAN
    /\ enrolledOverPending \in BOOLEAN
    /\ answeredUndurable \in BOOLEAN
    /\ lib \in LibStates /\ libDurable \in LibStates
    /\ refWrote \in [Changes -> BOOLEAN]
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

\* CQ6: a change is reserved, and so committed, only while its filer is
\* enrolled and holds the grant to deploy the change was filed under. A key
\* enrolled again has no grant, so a grant is of one enrollment.
CQ6_ReservedOnlyUnderTheFilersGrant == ~reservedOutsideGrant

\* CQ7: an unlocked signer's store root is durable, so the lineage that
\* resolution reads before an approval is one a crash cannot take back.
CQ7_UnlockedRootIsDurable == rt = "unlocked" => rootLive = rootDurable

\* CQ8: a client is told its change is filed only once the queue holds it
\* durably, so no crash takes back a filing the client was told stands.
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

\* CQ11: a change is reserved only while the signer is unlocked and out of
\* recovery. A reference change's import checks no lock, so for one the
\* approval's admission is the only gate.
CQ11_ReservedOnlyWhileUnlocked == ~reservedLocked

\* CQ12: a change is reserved only on its own kind's base, judged before its
\* reservation, not only at its commit.
CQ12_ReservedOnItsBase == ~reservedOffBase

\* CQ13: a change is filed only by a client that may deploy as the registry
\* stands when it is filed.
CQ13_FiledOnlyUnderTheGrant == ~filedUngranted

\* CQ14: an enrollment finds none of the key's earlier changes pending, in
\* the live queue or in the durable one.
CQ14_EnrollsOverNothingPending == ~enrolledOverPending

Safety ==
    /\ TypeOK
    /\ CQ1_OneGenerationPerOperation
    /\ CQ2_CommitFollowsDurableReservationAndIntent
    /\ CQ3_CommitOnFiledBase
    /\ CQ4_AppliedOnlyIfLineageHoldsOp
    /\ CQ5_FailedOnlyIfCommitDidNotLand
    /\ CQ6_ReservedOnlyUnderTheFilersGrant
    /\ CQ7_UnlockedRootIsDurable
    /\ CQ8_AnsweredFilingIsDurable
    /\ CQ9_ReferenceReceiptMatchesImport
    /\ CQ10_PolicyBaseFixesASASet
    /\ CQ11_ReservedOnlyWhileUnlocked
    /\ CQ12_ReservedOnItsBase
    /\ CQ13_FiledOnlyUnderTheGrant
    /\ CQ14_EnrollsOverNothingPending

=============================================================================
