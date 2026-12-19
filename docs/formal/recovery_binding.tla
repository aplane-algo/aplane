-------------------------- MODULE recovery_binding --------------------------
EXTENDS TLC

(***************************************************************************
Recovery binding model: which generation the runtime acts on after a store
root commit whose follow-up reload fails.

store_root_commit.tla says how a new generation becomes the authenticated
root selection. This module picks up from there: the runtime holds a cached
binding to a generation (the keystore's active paths) and a key cache built
from the generation it last scanned successfully. A root-changing mutation
commits the root and then reloads, both under the store mutation lock. The
reload builds the generation the root selects before it installs any of it,
and then publishes it, publishes recovery's view of it, or keeps the view in
service. The build can fail (the selected generation does not validate, or
the root no longer authenticates), and the four guards checked here are what
keep a failed reload from leaving the runtime acting on the superseded,
sealed generation:

  RecoveryBindsSelection  recovery's view is bound to the selection the build
                          authenticated, or to nothing when the root did not
                          authenticate, so a failed reload still leaves the
                          binding on the root's generation.
  KeepNeedsBoundSelection a failed reload keeps the view in service only
                          while the root still selects the generation it is
                          bound to.
  MaintenanceReadsRoot    recovery maintenance (deleted-archive list and
                          prune) authenticates the root itself instead of
                          trusting the cached binding.
  RecoveryBeforeRelease   a failed post-commit reload enters recovery before
                          the mutation lock is released, so no request is
                          served from the stale key cache in between.

All four are TRUE in the code. The negative control sets the first and the
third to FALSE, the shape before commit b0e51275, and TLC reproduces that
bug: the reload fails, the binding stays on the old generation, and prune
acts on the sealed rollback target while the root selects the new generation
(RB1_MaintenanceFollowsRoot). A second negative control sets
KeepNeedsBoundSelection to FALSE: a failed reload after a commit keeps the
superseded generation's view, and the binding is behind the root outside a
mutation (RB4_BindingFollowsRoot).

A restore, or a rollback of one, is the root-changing mutation that can
give keys to agents: a credential it writes that records an agent enrolled
on the node as its generator, over none naming that agent, gives the agent
management of the key. The operator confirms what it gives with the
delegation digest a preview reports (a rollback's refusal reports it), over
the keys given, each with its agent, and the node's agent_changes mode; no
delegation has no digest. Enrolled means what the agent registry stands
committed to. Three guards keep a restore
from giving more than was confirmed:

  RestoreChecksDelegation the restore compares the digest it was sent with
                          the one it computes, under the store mutation
                          lock, before it commits.
  ApprovalUnderLock       an enrollment approval publishes the agent it
                          enrolls under the same lock, so no agent appears
                          between the check and the commit.
  ModeChangeUnderLock     an agent_changes update publishes under the same
                          lock, so the mode cannot change there either.

All three are TRUE in the code, and each has a negative control that sets
it alone to FALSE and violates RB5_RestoreDelegatesOnlyWhatWasConfirmed.

An enrollment approval gives an agent too: it enrolls the agent under the
agent_changes mode, which decides whether its changes wait for the
operator's review, and gives it every key the node holds that records the
agent as its generator, a re-enrolled agent's own and any a restore wrote
while its request waited, which may be none. The operator confirms both
with the digest the request's listing reports (a refusal reports it
again), over those keys and the mode. Two more guards, with the two above,
keep an approval from giving more than was confirmed:

  ApprovalChecksDelegation the approval compares the digest it was sent
                          with the one it computes from the generation the
                          root selects, under the store mutation lock,
                          before it publishes the agent.
  NoKeyApprovalBindsMode  an approval that gives the agent no key still has
                          a digest, over the mode and no key, which the
                          listing reports and the approval must send back.

Both are TRUE in the code. Each has a negative control that sets it alone
to FALSE and violates RB6_EnrollmentGivesOnlyWhatWasConfirmed; the second
is the code before the enrollment mode binding, where an agent no key
recorded was approved with no digest, so its mode went unconfirmed. With
ApprovalUnderLock FALSE, a restore can also commit the key between the
approval's check and its publish, and with ModeChangeUnderLock FALSE the
mode can change there.

The mode in effect can be ahead of the one saved, which a restart loads:
an update to review publishes it before its save, and stays in effect,
reported unsaved, if the save fails (setting_publish.tla, whose SP2 says
only the restrictive value is ever unsaved). An agent enrolled then, or
given a key by a restore or rollback then, would run under the saved mode
after a restart, not the one the operator confirmed. Two more guards keep
it from being enrolled or given a key so:

  ApprovalNeedsSavedMode  an agent's approval is refused while the mode is
                          not saved (agent_changes_unsaved), under the
                          lock that every agent_changes update takes.
  RestoreNeedsSavedMode   a restore or rollback that gives a key to an
                          enrolled agent is refused while the mode is not
                          saved (agent_changes_unsaved), under the same
                          lock, whatever digest it was sent.

Both are TRUE in the code, and each has a negative control that sets it
alone to FALSE and violates RB7_AgentsGivenOnlyUnderSavedMode.

Code anchors:
  - CommitRoot/BeginReload/Build/ReloadSucceed/ReloadFail/ReloadKeep
    transcribe internal/signerapp/admin/policy.go ApplyPolicy,
    internal/signerapp/backupadmin/direct_restore.go and
    direct_rollback.go, with internal/signerapp/productruntime/view.go
    FollowCommit and Reconcile over reloadView (the failure rule), and
    internal/signerapp/startup/product_build.go Build over
    internal/genstore/store_root.go AuthenticateStoreRootSelection and
    ValidateStoreRootSelection. BeginReload's reloads (the watcher's, an
    in-place write's) are productruntime.Runtime.Reload over the same
    reloadView: no commit moved the root, so ReloadKeep meets its guard
    unless the root stopped authenticating, which fails them.
  - Maintain transcribes internal/signerapp/daemon/admin_services.go
    authenticatedSelection as used by ListDeletedArchive (under
    withStoreInspection) and PruneDeletedArchive (under withStoreMutation).
  - Serve is a signing request or key write gated by the runtime state
    (internal/signerapp/runtime/runtime.go SetRecovery, IsRecovery; the
    IsUnlocked gate in internal/signerapp/rest/preconditions.go and
    internal/signerapp/signing/service.go).
  - RootDamaged/RootRepaired stand for a store-root.enc that stops or
    resumes authenticating (operator restore of a foreign or damaged file).
  - Preview transcribes internal/signerapp/backupadmin/service.go
    PreviewRestore over internal/backup/restore_delegation.go
    MarkDelegations, under the keyring but not the mutation lock, and a
    rollback refused with restore_delegation_mismatch, which reports the
    digest and changes nothing; CheckRestore and CommitRestore transcribe
    internal/signerapp/backupadmin/direct_restore.go loadAndCommit
    (RestoreDelegations and checkDelegations, then commit) and
    direct_rollback.go RollbackRestore (rollbackDelegations and the digest
    comparison, then Mint), each refusing with agent_changes_unsaved
    after the digest check while it gives a key and
    RuntimeConfig.IsUnsaved reports the mode (RestoreNeedsSavedMode),
    with the digest
    internal/adminproto/delegation.go DelegationDigest and the agents
    productruntime.Runtime.CommittedFingerprints.
  - EnrollPreview transcribes the request's listing and announcement,
    internal/signerapp/daemon/enrollment_service.go listingFor over
    internal/signerapp/enrollment/given.go GivenFromSnapshot, which read
    the published key index without the mutation lock, and an approval
    refused with enrollment_delegation_mismatch, which reports the digest
    and changes nothing; an agent's listing and refusal carry a digest
    whether or not any key records it (adminproto.ModeAndKeysDigest,
    over the mode and the keys, none included: NoKeyApprovalBindsMode).
    CheckEnroll and PublishEnroll transcribe
    internal/signerapp/enrollment/service.go Approve: under the mutation
    lock, givesLocked (given.go) reads the generation the root selects
    and the published key index, from which the enrolled agent's
    management of the keys is read, refuses with key_index_stale unless
    they list the same keys, so held stands for both, and the digest is
    compared (CheckEnroll), then the registry is published by
    productruntime.Runtime.ApproveEnrollment and the lock released
    (PublishEnroll). Neither diverges under the lock: key writes take it,
    a reload rebuilds the index from the unchanged store, and a lock
    clears it, to be rebuilt from that store at the next unlock (a lock
    during the reads is refused as signer_locked). An agent's approval is
    refused in recovery (givesLocked), which CheckEnroll's ~recovery
    transcribes; a locked signer is not modeled. Revoke transcribes
    enrollment.Service.Revoke and RevokeAll, which publish the registry
    before they take the lock. SetMode transcribes
    internal/signerapp/admin/service.go updateAdminSettingLocked for
    agent_changes, the restrictive review published before its save and
    direct only once saved; saved is what the product runtime config file
    holds, and mode # saved is RuntimeConfig.IsUnsaved, which
    CheckEnroll's ApprovalNeedsSavedMode guard reads as givesLocked does
    and EnrollPreview's listing reports (listingFor).

See FORMAL_TLA_RECOVERY_BINDING_MODEL.md for the prose companion.
***************************************************************************)

CONSTANTS RecoveryBindsSelection, KeepNeedsBoundSelection, MaintenanceReadsRoot, RecoveryBeforeRelease,
          RestoreChecksDelegation, ApprovalUnderLock, ModeChangeUnderLock, ApprovalChecksDelegation,
          NoKeyApprovalBindsMode, ApprovalNeedsSavedMode, RestoreNeedsSavedMode

Old == "old"
New == "new"
None == "none"
Gens == {Old, New}

Modes == {"review", "direct"}
\* A restore's delegation digest, abstracted: the archived key's agent is
\* the only one, and the archived key the only key that records it, so a
\* digest is the mode it was taken under, or NoDigest when the restore
\* gives nothing.
NoDigest == "nodigest"
Digests == Modes \cup {NoDigest}
DigestOf(agentEnrolled, m) == IF agentEnrolled THEN m ELSE NoDigest

\* An enrollment approval's digest, abstracted: over the keys it gives the
\* agent, which is whether the node holds the one key that records it, and
\* the mode it enrolls the agent under. With NoKeyApprovalBindsMode one
\* that gives no key has a digest too; without it (the code before the
\* enrollment mode binding) it has none, NoEnrollDigest.
NoEnrollDigest == <<>>
EnrollDigests == (BOOLEAN \X Modes) \cup {NoEnrollDigest}
EnrollDigestOf(h, m) == IF h \/ NoKeyApprovalBindsMode THEN <<h, m>> ELSE NoEnrollDigest

VARIABLES
    root,             \* the generation store-root.enc selects
    rootAuth,         \* store-root.enc authenticates under the held keyring
    bound,            \* the keystore's cached binding (active paths), or None
    cacheGen,         \* the generation the key cache was last built from
    lockHeld,         \* the store mutation lock is held
    built,            \* the generation the reload's build found the root
                      \* selecting, or None when it did not authenticate
    phase,            \* "idle" | "committed" | "built" | "failed"
    recovery,         \* the runtime is in recovery: signing and key writes refused
    maintainedStale,  \* history flag: maintenance acted on a generation other than root
    servedStale,      \* history flag: a request was served from a stale cache
                      \* after the mutation lock was released
    enrolled,         \* the agent that generated the archived key is enrolled
    mode,             \* the node's agent_changes mode in effect
    saved,            \* the agent_changes mode saved, which a restart loads
    previewed,        \* the digests the operator's previews have shown
    sent,             \* the digest the restore in progress was sent
    delegatedUnconfirmed, \* history flag: a restore gave a key to an agent
                      \* other than as the digest it was sent confirmed
    held,             \* the node holds a key that records the agent as its
                      \* generator
    listed,           \* the digests the listings of the agent's request have
                      \* shown the operator
    approving,        \* an approval of the agent is between its check and
                      \* its publish
    approvalSent,     \* the digest the approval in progress was sent
    enrolledUnconfirmed, \* history flag: an approval gave the agent a key
                      \* other than as the digest it was sent confirmed
    givenUnsaved      \* history flag: an approval enrolled the agent, or a
                      \* restore gave it a key, under a mode not saved

vars == <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery,
          maintainedStale, servedStale, enrolled, mode, previewed, sent,
          delegatedUnconfirmed, held, listed, approving, approvalSent,
          enrolledUnconfirmed, saved, givenUnsaved>>
delegationVars == <<enrolled, mode, previewed, sent, delegatedUnconfirmed,
                    held, listed, approving, approvalSent, enrolledUnconfirmed,
                    saved, givenUnsaved>>

Init ==
    /\ root = Old
    /\ rootAuth = TRUE
    /\ bound = Old
    /\ cacheGen = Old
    /\ lockHeld = FALSE
    /\ built = Old
    /\ phase = "idle"
    /\ recovery = FALSE
    /\ maintainedStale = FALSE
    /\ servedStale = FALSE
    /\ enrolled = FALSE
    /\ mode = "review"
    /\ previewed = {}
    /\ sent = NoDigest
    /\ delegatedUnconfirmed = FALSE
    \* The node may hold the agent's keys already: a re-enrolled agent's.
    /\ held \in BOOLEAN
    /\ listed = {}
    /\ approving = FALSE
    /\ approvalSent = NoEnrollDigest
    /\ enrolledUnconfirmed = FALSE
    /\ saved = "review"
    /\ givenUnsaved = FALSE

----------------------------------------------------------------------------
(* Mutations: commit then reload, under the store mutation lock *)

\* CommitRoot is a root-changing operation other than a restore or its
\* rollback (policy apply, the ASA set, the policy presets) taking the lock and
\* committing the new generation as the root selection. The commit itself
\* is store_root_commit.tla; here it is one step.
CommitRoot ==
    /\ ~lockHeld
    /\ phase = "idle"
    /\ rootAuth
    /\ root = Old
    /\ lockHeld' = TRUE
    /\ root' = New
    /\ phase' = "committed"
    /\ UNCHANGED <<rootAuth, bound, cacheGen, built, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

\* CheckRestore is a restore or rollback taking the lock with the digest it
\* was sent: one a preview showed, or none. With RestoreChecksDelegation it goes on
\* only when that is the digest of what it gives now, and with
\* RestoreNeedsSavedMode, when it gives the key to an enrolled agent, only
\* while the mode in effect is the one saved.
CheckRestore ==
    /\ ~lockHeld
    /\ phase = "idle"
    /\ rootAuth
    /\ root = Old
    /\ \E d \in previewed \cup {NoDigest}:
          /\ RestoreChecksDelegation => d = DigestOf(enrolled, mode)
          /\ sent' = d
    /\ RestoreNeedsSavedMode => (enrolled => mode = saved)
    /\ lockHeld' = TRUE
    /\ phase' = "checked"
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, built, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, mode, previewed, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, approving, approvalSent, enrolledUnconfirmed, saved, givenUnsaved>>

\* CommitRestore commits the restore's generation, still under the lock.
\* The key it writes goes to the agent if the agent is enrolled now, under
\* the mode in effect now; the first flag records a delegation other than
\* the one the sent digest confirmed, and the second one made while that
\* mode is not the one saved, which a restart would put the key under
\* instead. The node holds the key from now on, recording the agent,
\* whether or not it is enrolled.
CommitRestore ==
    /\ phase = "checked"
    /\ root' = New
    /\ phase' = "committed"
    /\ delegatedUnconfirmed' = (delegatedUnconfirmed \/ (enrolled /\ sent # DigestOf(TRUE, mode)))
    /\ givenUnsaved' = (givenUnsaved \/ (enrolled /\ mode # saved))
    /\ held' = TRUE
    /\ UNCHANGED <<rootAuth, bound, cacheGen, lockHeld, built, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, mode, previewed, sent>>
    /\ UNCHANGED <<listed, approving, approvalSent, enrolledUnconfirmed, saved>>

\* BeginReload is a reload with no commit: the recovery reconcile, the
\* watcher's reload, or an in-place write's. It runs under the same lock.
BeginReload ==
    /\ ~lockHeld
    /\ phase = "idle"
    /\ lockHeld' = TRUE
    /\ phase' = "committed"
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, built, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

\* Build is the reload's build: it reads the root once and authenticates
\* what it selects, and installs nothing. The binding stays where it is
\* until a view is published.
Build ==
    /\ phase = "committed"
    /\ built' = IF rootAuth THEN root ELSE None
    /\ phase' = "built"
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

\* ReloadSucceed: the selected generation validates and scans, and the whole
\* view is published: the binding and the key cache follow the root,
\* recovery (if any) lifts, and the lock is released.
ReloadSucceed ==
    /\ phase = "built"
    /\ built # None
    /\ bound' = built
    /\ cacheGen' = built
    /\ recovery' = FALSE
    /\ lockHeld' = FALSE
    /\ phase' = "idle"
    /\ UNCHANGED <<root, rootAuth, built, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

\* ReloadFail: the build failed, or the store is in doubt, and recovery's
\* view is published: with RecoveryBindsSelection it is bound to the build's
\* selection, or to nothing; without it (the pre-fix code) the binding stays.
\* The view holds no keys; the key cache's generation is kept here, and
\* recovery refuses to serve from it. With RecoveryBeforeRelease the runtime
\* enters recovery in the same step the lock is released; without it the
\* lock is released first and recovery is entered by a later step
\* (EnterRecoveryLate), leaving a window.
ReloadFail ==
    /\ phase = "built"
    /\ bound' = IF RecoveryBindsSelection THEN built ELSE bound
    /\ lockHeld' = FALSE
    /\ IF RecoveryBeforeRelease
       THEN recovery' = TRUE /\ phase' = "idle"
       ELSE recovery' = recovery /\ phase' = "failed"
    /\ UNCHANGED <<root, rootAuth, cacheGen, built, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

\* ReloadKeep: a build that failed for a reason that is not a defect of the
\* selected generation, on a store not in doubt, keeps the view in service
\* (row 5 of the failure rule). With KeepNeedsBoundSelection it may do so
\* only while the root still selects the generation the view is bound to;
\* otherwise the reload fails (row 3).
ReloadKeep ==
    /\ phase = "built"
    /\ KeepNeedsBoundSelection => (built # None /\ built = bound)
    /\ lockHeld' = FALSE
    /\ phase' = "idle"
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, built, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

EnterRecoveryLate ==
    /\ phase = "failed"
    /\ recovery' = TRUE
    /\ phase' = "idle"
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

----------------------------------------------------------------------------
(* What runs against which generation *)

\* Serve is a signing request or a key write. Signing is gated by the
\* runtime state only (not the mutation lock), so during a mutation it may
\* still run from the key cache; that window is the accepted cost of a
\* non-atomic runtime swap and is not flagged. Once the lock is released, a
\* request served from a cache behind the root is the bug the flag records.
Serve ==
    /\ ~recovery
    /\ servedStale' = (servedStale \/ (~lockHeld /\ cacheGen # root))
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale>>
    /\ UNCHANGED delegationVars

\* Maintain is deleted-archive list or prune. With MaintenanceReadsRoot it
\* authenticates the root itself and errors (no action) when the root does
\* not authenticate; without it (the pre-fix code) it trusts the cached
\* binding. Prune takes the mutation lock and list takes it with TryLock
\* (store_busy while it is held), so neither runs mid-mutation.
Maintain ==
    /\ ~lockHeld
    /\ LET target == IF MaintenanceReadsRoot THEN root ELSE bound
       IN  /\ IF MaintenanceReadsRoot THEN rootAuth ELSE bound # None
           /\ maintainedStale' = (maintainedStale \/ target # root)
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, servedStale>>
    /\ UNCHANGED delegationVars

----------------------------------------------------------------------------
(* Root authentication *)

RootDamaged ==
    /\ ~lockHeld
    /\ rootAuth
    /\ rootAuth' = FALSE
    /\ UNCHANGED <<root, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

RootRepaired ==
    /\ ~lockHeld
    /\ ~rootAuth
    /\ rootAuth' = TRUE
    /\ UNCHANGED <<root, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED delegationVars

----------------------------------------------------------------------------
(* What a restore gives: previews, enrollment and the agent_changes mode *)

\* Preview is a restore preview, or a rollback refused for what it gives:
\* each shows what it would give now, and the digest of it, and changes
\* nothing. A preview holds the keyring, not the mutation lock. It also
\* says whether the mode is saved, which is not in the digest: the restore
\* or rollback reads it again under the lock.
Preview ==
    /\ previewed' = previewed \cup {DigestOf(enrolled, mode)}
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, mode, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, approving, approvalSent, enrolledUnconfirmed, saved, givenUnsaved>>

\* EnrollPreview is a listing of the agent's waiting request, its
\* announcement, or an approval refused for what it gives: each shows what
\* approving it would give now, the mode and any key, and the digest of
\* it, and changes nothing. A listing reads the published key index, not
\* under the mutation lock. It also says whether the mode is saved, which
\* is not in the digest: an approval reads it again under the lock.
EnrollPreview ==
    /\ ~enrolled
    /\ listed' = listed \cup {EnrollDigestOf(held, mode)}
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, mode, previewed, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, approving, approvalSent, enrolledUnconfirmed, saved, givenUnsaved>>

\* CheckEnroll is an approval of the agent's request with the digest it was
\* sent: one a listing showed, or none. Under ApprovalUnderLock it takes the
\* mutation lock; with ApprovalChecksDelegation it goes on only when that
\* is the digest of what it gives now. An agent's approval is refused in
\* recovery, and with ApprovalNeedsSavedMode while the mode in effect is
\* not the one saved.
CheckEnroll ==
    /\ ~enrolled
    /\ ~approving
    /\ ~recovery
    /\ ApprovalUnderLock => ~lockHeld
    /\ ApprovalNeedsSavedMode => mode = saved
    /\ \E d \in listed \cup {NoEnrollDigest}:
          /\ ApprovalChecksDelegation => d = EnrollDigestOf(held, mode)
          /\ approvalSent' = d
    /\ approving' = TRUE
    /\ lockHeld' = (lockHeld \/ ApprovalUnderLock)
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, mode, previewed, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, enrolledUnconfirmed, saved, givenUnsaved>>

\* PublishEnroll publishes the agent and releases the lock. The agent is
\* enrolled under the mode in effect now and manages every key the node
\* holds that records it, which may be none: only the digest of both,
\* <<held, mode>>, confirms that, so the flag records an approval sent any
\* other. A restart would put the agent under the saved mode instead, so
\* the second flag records an approval published while the two differ.
PublishEnroll ==
    /\ approving
    /\ enrolled' = TRUE
    /\ approving' = FALSE
    /\ lockHeld' = (lockHeld /\ ~ApprovalUnderLock)
    /\ enrolledUnconfirmed' = (enrolledUnconfirmed \/ approvalSent # <<held, mode>>)
    /\ givenUnsaved' = (givenUnsaved \/ mode # saved)
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<mode, previewed, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, approvalSent, saved>>

\* Revoke publishes the registry without the agent before it takes the
\* lock: a restore it overtakes gives the key to no one.
Revoke ==
    /\ enrolled
    /\ enrolled' = FALSE
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<mode, previewed, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, approving, approvalSent, enrolledUnconfirmed, saved, givenUnsaved>>

\* SetMode is an agent_changes update to m, in one step under the mutation
\* lock (ModeChangeUnderLock), whose save succeeds or not (ok). review is
\* restrictive: it is in effect from before its save and stays so if the
\* save fails, ahead of the saved mode. direct is in effect only once
\* saved: a failed save changes nothing, and is not a step. An update to
\* the mode in effect while it is not saved saves it.
SetMode(m, ok) ==
    /\ ModeChangeUnderLock => ~lockHeld
    /\ mode # m \/ mode # saved
    /\ IF m = "review"
       THEN /\ mode' = m
            /\ saved' = IF ok THEN m ELSE saved
       ELSE /\ ok
            /\ mode' = m
            /\ saved' = m
    /\ UNCHANGED <<root, rootAuth, bound, cacheGen, lockHeld, built, phase, recovery, maintainedStale, servedStale>>
    /\ UNCHANGED <<enrolled, previewed, sent, delegatedUnconfirmed>>
    /\ UNCHANGED <<held, listed, approving, approvalSent, enrolledUnconfirmed, givenUnsaved>>

----------------------------------------------------------------------------
(* Next and Spec *)

Next ==
    \/ CommitRoot
    \/ CheckRestore
    \/ CommitRestore
    \/ BeginReload
    \/ Build
    \/ ReloadSucceed
    \/ ReloadFail
    \/ ReloadKeep
    \/ EnterRecoveryLate
    \/ Serve
    \/ Maintain
    \/ RootDamaged
    \/ RootRepaired
    \/ Preview
    \/ EnrollPreview
    \/ CheckEnroll
    \/ PublishEnroll
    \/ Revoke
    \/ \E m \in Modes, ok \in BOOLEAN : SetMode(m, ok)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ root \in Gens
    /\ rootAuth \in BOOLEAN
    /\ bound \in Gens \cup {None}
    /\ cacheGen \in Gens
    /\ lockHeld \in BOOLEAN
    /\ built \in Gens \cup {None}
    /\ phase \in {"idle", "checked", "committed", "built", "failed"}
    /\ recovery \in BOOLEAN
    /\ maintainedStale \in BOOLEAN
    /\ servedStale \in BOOLEAN
    /\ enrolled \in BOOLEAN
    /\ mode \in Modes
    /\ previewed \subseteq Digests
    /\ sent \in Digests
    /\ delegatedUnconfirmed \in BOOLEAN
    /\ held \in BOOLEAN
    /\ listed \subseteq EnrollDigests
    /\ approving \in BOOLEAN
    /\ approvalSent \in EnrollDigests
    /\ enrolledUnconfirmed \in BOOLEAN
    /\ saved \in Modes
    /\ givenUnsaved \in BOOLEAN
    \* setting_publish.tla's SP2: only the restrictive review is ever unsaved.
    /\ mode # saved => mode = "review"
    /\ lockHeld <=> (phase \in {"checked", "committed", "built"} \/ (approving /\ ApprovalUnderLock))

\* RB1: recovery maintenance acts only on the generation the root selects.
RB1_MaintenanceFollowsRoot == ~maintainedStale

\* RB2: once a mutation has released the lock, no request is served from a
\* key cache behind the root.
RB2_NoStaleServiceAfterMutation == ~servedStale

\* RB3: a key cache behind the root means the runtime is mid-mutation or in
\* recovery.
RB3_StaleCacheImpliesRecoveryOrMutation == cacheGen # root => (recovery \/ lockHeld)

\* RB4: outside a mutation, a binding is the root's generation.
RB4_BindingFollowsRoot == (~lockHeld /\ phase = "idle" /\ bound # None) => bound = root

\* RB5: a restore or rollback gives a key to an agent only as a preview the
\* operator confirmed showed it: to that agent, under the agent_changes mode
\* in effect when it commits.
RB5_RestoreDelegatesOnlyWhatWasConfirmed == ~delegatedUnconfirmed

\* RB6: an enrollment approval enrolls an agent under the agent_changes
\* mode in effect when it publishes, and gives it the keys that record it,
\* none included, only as a listing the operator confirmed showed both.
RB6_EnrollmentGivesOnlyWhatWasConfirmed == ~enrolledUnconfirmed

\* RB7: an enrollment approval enrolls an agent, and a restore or rollback
\* gives an enrolled agent a key, only under a saved agent_changes mode, so
\* a restart keeps the mode the operator confirmed (once the save is on
\* disk: a save the store could not make durable counts as saved).
RB7_AgentsGivenOnlyUnderSavedMode == ~givenUnsaved

Safety ==
    /\ TypeOK
    /\ RB1_MaintenanceFollowsRoot
    /\ RB2_NoStaleServiceAfterMutation
    /\ RB3_StaleCacheImpliesRecoveryOrMutation
    /\ RB4_BindingFollowsRoot
    /\ RB5_RestoreDelegatesOnlyWhatWasConfirmed
    /\ RB6_EnrollmentGivesOnlyWhatWasConfirmed
    /\ RB7_AgentsGivenOnlyUnderSavedMode

=============================================================================
