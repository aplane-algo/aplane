---------------------------- MODULE change_queue ----------------------------
EXTENDS Integers, FiniteSets, TLC

(***************************************************************************
Change queue model: the policy changes enrolled agents file for an
operator's review, and what becomes of each when the operator approves it,
across failed writes and crashes.

An agent files a change against the node's current policy base; it waits,
pending, in the change queue (pending_changes.json in the product directory,
outside the generation tree) until the operator approves or rejects it, its
agent withdraws it, it lapses, its base moves, or its agent is revoked. An
approval runs under the store mutation lock, in order: it reserves the
change durably (pending -> applying) with the generation current then,
writes a durable audit intent naming it, commits the change's documents as
a new generation that carries the change's operation ID and takes the
current generation as its parent, and records the outcome (applied or
failed). An approval the node refuses before any commit, because the
reservation is not durable, the intent cannot be written, or the signer
was locked in the meantime, releases the change back to pending. A change
an approval left applying, because the process stopped, the outcome or the
release could not be recorded, or the commit was uncertain, is resolved
from the store's lineage: the generation carrying its operation ID means
applied, a lineage that reaches the reserved generation without one means
failed, a lineage broken before either (a pruned or unverifiable prior)
means unknown, and a store that cannot be read now leaves it applying.
An agent that retries a filing under the same request ID is answered with
the change as filed, but only from a durable queue.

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

Eight guards are constants, TRUE in the positive configuration; each
negative configuration sets one FALSE and must violate the invariant it
names:

  ReserveBeforeCommit         an approval commits only after a durable
                              reservation and a durable intent (CQ2).
  ChecksBase                  an approval, and the commit under it, go
                              ahead only on the base the change was filed
                              on; otherwise the change is marked stale (CQ3).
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

Code anchors:
  - File transcribes internal/signerapp/admin/changes.go fileChangeLocked
    (admitAgentLocked: unlocked, not revoked, filer enrolled; checkProposal:
    the base current; markStale and changequeue.Queue.File in one
    productruntime.Runtime.UpdateChanges; a late publish answers
    change_not_durable). Replay is replayFilingLocked over Queue.Replay,
    inside UpdateChanges. End is Withdraw, RejectChange and the lapse in
    changequeue.Queue.Advance.
  - ApproveStale, ApproveReserve, Intent, Commit, CommitRefused, Finish,
    Release and FinishAbandon transcribe
    internal/signerapp/admin/changes_approve.go approveChangeLocked (the
    entry guards: recovery, locked, no audit log; ResolveApplyingChanges;
    then found, pending, the content digest, filer enrolled through
    principalEnrolled, checkFilerStillOwns, the base, else endStaleLocked;
    a refusal among them moves nothing, so is no step),
    reserveChangeLocked (Queue.Reserve with ActivePaths().GenerationID();
    a reservation not durable, or an intent LogChangeApplyIntentDurable
    cannot write, is released), commitAndReload in admin/policy.go with
    policyapply.Commit (refused on a signer no longer unlocked; the
    expected set and snapshot, Parent = active, OperationID; any mint
    failure but genstore.NotCommitted is Uncertain), refusedBeforeCommit
    (keystore.ErrStoreLocked with nothing committed is released),
    releaseLocked over Queue.Release, finishApprovalLocked (an Uncertain
    outcome returns commit_uncertain with the change left applying for
    the reconcile) and finishLocked.
  - Resolve, Unlock and Reconcile transcribe ResolveApplyingChanges and
    lineageOutcome over internal/genstore/operation.go FindOperation (the
    manifest's Operation, policy-apply, and OperationID checked before the
    base; a missing or unverifiable prior ends the walk with neither), called before each approval and at the end
    of internal/signerapp/daemon/admin_services.go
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
    store commit, which may leave the policy base as it is. LeaveUnlocked
    is the operator's lock, which takes no store lock. Prune is offline
    generation pruning. Crash is a restart (LoadChangeQueue,
    LoadRegistries, the store root re-read).

See ../FORMAL_TLA_CHANGE_QUEUE_MODEL.md for the invariants, the modeling
choices, and how to run TLC.
***************************************************************************)

CONSTANTS
    Agents,                     \* enrolled agent principals
    Slots,                      \* changes per agent; a change is <<agent, slot>>
    MaxGen,                     \* generations minted after the first
    MaxEpoch,                   \* enrollments per agent, the first included
    NoOp,                       \* model value: a generation minted under no change
    ReserveBeforeCommit,
    ChecksBase,
    ApprovalChecksFiler,
    EnrollRetiresFirst,
    ResolveWalksLineage,
    UncertainWaitsForReconcile,
    ReleaseOnlyBeforeCommit,
    ReplayAfterSync

ASSUME MaxGen \in Nat /\ MaxEpoch \in Nat \ {0}
ASSUME NoOp \notin Agents
ASSUME {ReserveBeforeCommit, ChecksBase, ApprovalChecksFiler, EnrollRetiresFirst,
        ResolveWalksLineage, UncertainWaitsForReconcile,
        ReleaseOnlyBeforeCommit, ReplayAfterSync} \subseteq BOOLEAN

Changes == Agents \X Slots
Filer(c) == c[1]
Gens == 0..MaxGen
NoGen == -1

ChangeStates == {"none", "pending", "applying", "applied", "failed", "unknown",
                 "stale", "revoked", "ended"}
\* Where an approval holding the store mutation lock stands. "releasing" is
\* a reservation the node refused before any commit, to be returned to
\* pending: not durable, its audit intent not written, or its commit
\* refused because the signer was locked meanwhile.
ApprovalSteps == {"idle", "reserved", "releasing", "intended", "unaudited",
                  "landed", "notlanded", "uncertain"}
RuntimeStates == {"locked", "unlocked", "recovery"}
PubOutcomes == {"ok", "late"}

VARIABLES
    qLive,          \* the change queue the file holds: Changes -> ChangeStates
    qDurable,       \* the queue a crash cannot take back
    qSynced,        \* FALSE after a late-failed publish, until re-published
    base,           \* the policy base each change was filed on
    filedEpoch,     \* the filer's enrollment epoch when the change was filed
    res,            \* the generation each change was last reserved at
    nGen,           \* the last generation minted; 0..nGen exist
    parentOf,       \* each generation's parent, NoGen for the first
    opOf,           \* the change whose operation ID a generation carries, or NoOp
    policyOf,       \* the policy base each generation serves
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
    answeredUndurable \* history: a filing answered as filed while the durable queue lacked it

queueVars == <<qLive, qDurable, qSynced>>
changeVars == <<base, filedEpoch, res>>
storeVars == <<nGen, parentOf, opOf, policyOf, pruned, rootLive, rootDurable>>
regVars == <<reg, regDurable, epoch, passDue>>
apprVars == <<apprC, apprStep>>
historyVars == <<unguardedMint, offBaseMint, reservedOutsideEnrollment,
                 answeredUndurable>>
vars == <<queueVars, changeVars, storeVars, regVars, rt, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* Helpers *)

CurrentPolicy == policyOf[rootLive]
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

\* markStale: every pending change whose base is not the current one.
MarkStale(q) ==
    [d \in Changes |-> IF q[d] = "pending" /\ base[d] # CurrentPolicy
                       THEN "stale" ELSE q[d]]

\* Queue.Retire: the agent's pending changes end as revoked.
Retire(q, a) ==
    [d \in Changes |-> IF Filer(d) = a /\ q[d] = "pending" THEN "revoked" ELSE q[d]]

\* UpdateChanges's publish of next, its queue already synced
\* (ensureChangesDurableLocked). A queue that does not change is not written.
Publish(next, o) ==
    IF next = qLive
    THEN UNCHANGED queueVars
    ELSE /\ qLive' = next
         /\ qDurable' = IF o = "ok" THEN next ELSE qDurable
         /\ qSynced' = (o = "ok")

\* A generation minted as g on top of the current one.
MintAt(g, op, policy) ==
    /\ nGen' = g
    /\ parentOf' = [parentOf EXCEPT ![g] = rootLive]
    /\ opOf' = [opOf EXCEPT ![g] = op]
    /\ policyOf' = [policyOf EXCEPT ![g] = policy]

\* ResolveApplyingChanges over the changes the queue holds applying. Each
\* lineage read may fail (the store cannot be read now), leaving its change
\* applying; nothing decided, or a publish that fails before its rename or
\* whose re-publish of an earlier write fails, leaves the queue as it is.
ResolveApplying ==
    LET applying == {c \in Changes : qLive[c] = "applying"}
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
    /\ filedEpoch = [c \in Changes |-> 0]
    /\ res = [c \in Changes |-> NoGen]
    /\ nGen = 0
    /\ parentOf = [g \in Gens |-> NoGen]
    /\ opOf = [g \in Gens |-> NoOp]
    /\ policyOf = [g \in Gens |-> 0]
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

-----------------------------------------------------------------------------
(* Agent actions *)

\* fileChangeLocked: an unlocked signer, the filer enrolled, the change new;
\* it is filed on the current base, and pending changes on another base are
\* marked stale in the same update. Only a durable publish answers the
\* agent that the change is filed; a late one answers change_not_durable.
File(c, o) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ Filer(c) \in reg
    /\ qLive[c] = "none"
    /\ qSynced
    /\ base' = [base EXCEPT ![c] = CurrentPolicy]
    /\ filedEpoch' = [filedEpoch EXCEPT ![c] = epoch[Filer(c)]]
    /\ qLive' = [MarkStale(qLive) EXCEPT ![c] = "pending"]
    /\ qDurable' = IF o = "ok" THEN qLive' ELSE qDurable
    /\ qSynced' = (o = "ok")
    /\ UNCHANGED <<res, storeVars, regVars, rt, apprVars, historyVars>>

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
                   unguardedMint, offBaseMint, reservedOutsideEnrollment>>

\* Withdraw, RejectChange, or the lapse: a pending change ends.
End(c, o) ==
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ qSynced
    /\ Publish([qLive EXCEPT ![c] = "ended"], o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* Operator approval, under the store mutation lock from ApproveStale or
   ApproveReserve to Finish or FinishAbandon. *)

ApprovalAdmits(c) ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ qLive[c] = "pending"
    /\ (ApprovalChecksFiler => Filer(c) \in reg)

\* endStaleLocked: the base moved; every pending change off it is marked
\* stale and the approval refused.
ApproveStale(c, o) ==
    /\ ChecksBase
    /\ ApprovalAdmits(c)
    /\ base[c] # CurrentPolicy
    /\ qSynced
    /\ Publish(MarkStale(qLive), o)
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars>>

\* reserveChangeLocked: pending -> applying, reserved at the current
\* generation. A late-failed reservation is not durable and is released.
\* ReserveBeforeCommit = FALSE goes straight to the commit, unreserved and
\* unaudited.
ApproveReserve(c, o) ==
    /\ ApprovalAdmits(c)
    /\ ChecksBase => base[c] = CurrentPolicy
    /\ qSynced
    /\ res' = [res EXCEPT ![c] = rootLive]
    /\ apprC' = c
    /\ reservedOutsideEnrollment' =
           (reservedOutsideEnrollment \/ Filer(c) \notin reg
                                      \/ epoch[Filer(c)] # filedEpoch[c])
    /\ IF ReserveBeforeCommit
       THEN /\ Publish([qLive EXCEPT ![c] = "applying"], o)
            /\ apprStep' = IF o = "ok" THEN "reserved" ELSE "releasing"
       ELSE /\ UNCHANGED queueVars
            /\ apprStep' = "unaudited"
    /\ UNCHANGED <<base, filedEpoch, storeVars, regVars, rt, unguardedMint,
                   offBaseMint, answeredUndurable>>

\* LogChangeApplyIntentDurable: the durable audit intent, or a write
\* failure that releases the reservation.
Intent(written) ==
    /\ apprStep = "reserved"
    /\ apprStep' = IF written THEN "intended" ELSE "releasing"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC,
                   historyVars>>

\* commitAndReload with policyapply.Commit: the generation is minted on top
\* of the current one, carrying the change's operation ID. "notcommitted"
\* leaves the root on its parent (any generation published stays
\* unselected and is quarantined later); "uncertain" leaves it visibly
\* selecting the new generation, durably or not, and enters recovery.
Commit(o) ==
    LET c == apprC
        g == nGen + 1
    IN
    /\ apprStep \in {"intended", "unaudited"}
    /\ rt = "unlocked"
    /\ nGen < MaxGen
    /\ ChecksBase => base[c] = CurrentPolicy
    /\ MintAt(g, c, g)
    /\ unguardedMint' = (unguardedMint \/ ~(qDurable[c] = "applying" /\ apprStep = "intended"))
    /\ offBaseMint' = (offBaseMint \/ base[c] # CurrentPolicy \/ rootLive # res[c])
    /\ CASE o = "ok" ->
              /\ rootLive' = g /\ rootDurable' = g
              /\ apprStep' = "landed" /\ UNCHANGED rt
         [] o = "notcommitted" ->
              /\ UNCHANGED <<rootLive, rootDurable>>
              /\ apprStep' = "notlanded" /\ UNCHANGED rt
         [] o = "uncertain" ->
              /\ rootLive' = g /\ rootDurable' \in {rootDurable, g}
              /\ apprStep' = "uncertain" /\ rt' = "recovery"
    /\ UNCHANGED <<queueVars, changeVars, pruned, regVars, apprC,
                   reservedOutsideEnrollment, answeredUndurable>>

\* commitAndReload refuses a signer locked since the approval was
\* admitted, before anything is minted (keystore.ErrStoreLocked);
\* refusedBeforeCommit releases the change.
CommitRefused ==
    /\ apprStep \in {"intended", "unaudited"}
    /\ rt = "locked"
    /\ apprStep' = "releasing"
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, apprC,
                   historyVars>>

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
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars>>

\* releaseLocked over Queue.Release: applying -> pending, the reservation
\* dropped. ReleaseOnlyBeforeCommit = FALSE also releases after a commit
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
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, historyVars>>

\* The approval ends with the change as the queue holds it: the outcome's
\* or the release's publish failed before its rename, the re-publish of an
\* earlier write failed, or the commit was uncertain. A change left applying
\* so is resolved later from the lineage.
FinishAbandon ==
    /\ apprStep \in {"releasing", "landed", "notlanded", "uncertain"}
    /\ apprStep' = "idle"
    /\ apprC' = NoOp
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, rt, historyVars>>

\* ResolveApplyingChanges at the start of an approval, under the lock.
Resolve ==
    /\ rt = "unlocked"
    /\ LockFree
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* Unlock and reconcile: genstore.ReconcileStoreRoot syncs the root's
   directory, then the applying changes are resolved. *)

Unlock ==
    /\ rt = "locked"
    /\ LockFree
    /\ rootDurable' = rootLive
    /\ rt' = "unlocked"
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, nGen, parentOf, opOf, policyOf, pruned, rootLive,
                   regVars, apprVars, historyVars>>

Reconcile ==
    /\ rt = "recovery"
    /\ LockFree
    /\ rootDurable' = rootLive
    /\ rt' = "unlocked"
    /\ ResolveApplying
    /\ UNCHANGED <<changeVars, nGen, parentOf, opOf, policyOf, pruned, rootLive,
                   regVars, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* The operator's other store commits and offline pruning *)

\* ApplyPolicy, or another commit that leaves the policy base as it is.
OperatorMint(changesPolicy, o) ==
    LET g == nGen + 1
    IN
    /\ rt = "unlocked"
    /\ LockFree
    /\ nGen < MaxGen
    /\ MintAt(g, NoOp, IF changesPolicy THEN g ELSE CurrentPolicy)
    /\ rootLive' = g
    /\ IF o = "ok"
       THEN rootDurable' = g /\ UNCHANGED rt
       ELSE rootDurable' \in {rootDurable, g} /\ rt' = "recovery"
    /\ UNCHANGED <<queueVars, changeVars, pruned, regVars, apprVars, historyVars>>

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
    /\ UNCHANGED <<queueVars, changeVars, storeVars, regVars, apprVars, historyVars>>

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
    /\ UNCHANGED <<queueVars, changeVars, nGen, parentOf, opOf, policyOf,
                   rootLive, rootDurable, regVars, rt, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* Revocation and enrollment *)

\* Revoke: the registry publish, outside the store mutation lock.
RevokeRegistry(a, o) ==
    /\ a \in reg
    /\ reg = regDurable
    /\ reg' = reg \ {a}
    /\ regDurable' = IF o = "ok" THEN reg' ELSE regDurable
    /\ passDue' = passDue \cup {a}
    /\ UNCHANGED <<queueVars, changeVars, storeVars, epoch, rt, apprVars, historyVars>>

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
                   historyVars>>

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
    /\ UNCHANGED <<changeVars, storeVars, passDue, rt, apprVars, historyVars>>

\* The retirement fails after its rename: the enrollment is refused.
EnrollRetireLate(a) ==
    /\ EnrollRetiresFirst
    /\ a \notin reg
    /\ LockFree
    /\ epoch[a] < MaxEpoch
    /\ qSynced
    /\ Retire(qLive, a) # qLive
    /\ Publish(Retire(qLive, a), "late")
    /\ UNCHANGED <<changeVars, storeVars, regVars, rt, apprVars, historyVars>>

-----------------------------------------------------------------------------
(* Re-publication and crash *)

ResyncQueue ==
    /\ ~qSynced
    /\ qDurable' = qLive
    /\ qSynced' = TRUE
    /\ UNCHANGED <<qLive, changeVars, storeVars, regVars, rt, apprVars, historyVars>>

ResyncRegistry ==
    /\ reg # regDurable
    /\ regDurable' = reg
    /\ UNCHANGED <<queueVars, changeVars, storeVars, reg, epoch, passDue, rt,
                   apprVars, historyVars>>

\* A restart: each file comes back as what it last held or what was last
\* durable; the approval in flight and any revocation pass not yet run are
\* gone, and the signer starts locked. A field no later step can read is
\* cleared (state-space hygiene): the base and epoch of a change no longer
\* pending, and the reserved generation of one not applying, since the
\* approval that would commit it is gone.
Crash ==
    /\ \E q \in {qLive, qDurable}, r \in {rootLive, rootDurable}, e \in {reg, regDurable} :
           /\ qLive' = q /\ qDurable' = q
           /\ rootLive' = r /\ rootDurable' = r
           /\ reg' = e /\ regDurable' = e
           /\ base' = [c \in Changes |-> IF q[c] = "pending" THEN base[c] ELSE 0]
           /\ filedEpoch' = [c \in Changes |-> IF q[c] = "pending" THEN filedEpoch[c] ELSE 0]
           /\ res' = [c \in Changes |-> IF q[c] = "applying" THEN res[c] ELSE NoGen]
    /\ qSynced' = TRUE
    /\ passDue' = {}
    /\ rt' = "locked"
    /\ apprC' = NoOp
    /\ apprStep' = "idle"
    /\ UNCHANGED <<nGen, parentOf, opOf, policyOf, pruned, epoch, historyVars>>

-----------------------------------------------------------------------------

Next ==
    \/ \E c \in Changes, o \in PubOutcomes :
           File(c, o) \/ End(c, o) \/ ApproveStale(c, o) \/ ApproveReserve(c, o)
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
    \/ \E g \in Gens : Prune(g)
    \/ \E a \in Agents, o \in PubOutcomes :
           RevokeRegistry(a, o) \/ Enroll(a, o)
    \/ \E a \in Agents : RevokePass(a) \/ EnrollRetireLate(a)
    \/ ResyncQueue
    \/ ResyncRegistry
    \/ Crash

Spec == Init /\ [][Next]_vars

\* Agents are interchangeable; a change names its agent, so a permutation
\* of agents permutes changes with them.
AgentSymmetry == Permutations(Agents)

-----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ qLive \in [Changes -> ChangeStates]
    /\ qDurable \in [Changes -> ChangeStates]
    /\ qSynced \in BOOLEAN
    /\ base \in [Changes -> Gens]
    /\ filedEpoch \in [Changes -> 0..MaxEpoch]
    /\ res \in [Changes -> Gens \cup {NoGen}]
    /\ nGen \in Gens
    /\ parentOf \in [Gens -> Gens \cup {NoGen}]
    /\ opOf \in [Gens -> Changes \cup {NoOp}]
    /\ policyOf \in [Gens -> Gens]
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

\* CQ1: a change's operation ID is carried by at most one generation ever
\* minted, selected or not.
CQ1_OneGenerationPerOperation ==
    \A c \in Changes : Cardinality({g \in Minted : opOf[g] = c}) <= 1

\* CQ2: no generation carries a change's operation ID unless the change's
\* reservation was durable and its audit intent written before the commit.
CQ2_CommitFollowsDurableReservationAndIntent == ~unguardedMint

\* CQ3: a change's generation replaces the generation it was reserved at,
\* whose policy is the base the change was filed on.
CQ3_CommitOnFiledBase == ~offBaseMint

\* CQ4: a change recorded applied has a generation carrying its operation ID
\* in the lineage the store root selects, across a crash.
CQ4_AppliedOnlyIfLineageHoldsOp ==
    \A c \in Changes :
        qLive[c] = "applied" => \E g \in LineageFrom(rootLive) : opOf[g] = c

\* CQ5: a change recorded failed has no generation carrying its operation
\* ID in the lineage the store root selects, across a crash.
CQ5_FailedOnlyIfCommitDidNotLand ==
    \A c \in Changes :
        qLive[c] = "failed" => \A g \in LineageFrom(rootLive) : opOf[g] # c

\* CQ6: a change is reserved, and so committed, only while its filer holds
\* the enrollment the change was filed under.
CQ6_ReservedOnlyUnderTheFilersEnrollment == ~reservedOutsideEnrollment

\* CQ7: an unlocked signer's store root is durable, so the lineage that
\* resolution reads before an approval is one a crash cannot take back.
CQ7_UnlockedRootIsDurable == rt = "unlocked" => rootLive = rootDurable

\* CQ8: an agent is told its change is filed only once the queue holds it
\* durably, so no crash takes back a filing the agent was told stands.
CQ8_AnsweredFilingIsDurable == ~answeredUndurable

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

=============================================================================
