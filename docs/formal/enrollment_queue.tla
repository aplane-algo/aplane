-------------------------- MODULE enrollment_queue --------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************
Enrollment model: the daemon-written documents that decide which SSH keys
may connect and in which role, one enrolled-key registry per role
(identities/default/.ssh/authorized_keys for clients) and the
pending-enrollment queue (pending_enrollments.json), under the
applied-vs-durable publication rule. What revocation does to a key's
live connections is connection_revocation.tla.

A key asks to be enrolled in a role and is answered at once; the request
waits on disk until the operator approves it in that role (the key moves
into the role's registry), rejects it, or it lapses. Every change to a
document is one durable publish (fsutil.WriteFileDurable: stage, fsync,
rename, directory fsync), which can fail at three points:

  "ok"    renamed and synced; the new document is durable.
  "early" failed before the rename; the file still holds the old document.
  "late"  failed after the rename (the directory fsync); the file holds the
          new document but it may not survive a crash.

The runtime always serves what the file holds (the view follows the file,
never the other way round), remembers that the file is not known durable,
and re-publishes it before the next operation on that file. A change that
reached the file is "applied": it is audited and acted on even when the
publish failed late, and the caller is told so with ErrAppliedNotDurable.
A success answer to a key ("pending", "enrolled") is given only on the
strength of a synced file, so a crash never takes back what a key was told.
RequireDurableAck = FALSE is the deliberate negative control: a "pending"
answer given on a late-failed write is then taken back by a crash and
violates EQ2_PendingAckSurvivesCrash.

A key holds at most one role: the registries are disjoint, a waiting
request keeps the role it asked for until it is answered or lapses, and an
approval names the role the operator approved, which must be the
request's. A publish that adds a key first makes every other registry
durable, so its overlap check reads what a crash would bring back.

Code anchors:
  - RequestEnrolled/RequestQueued transcribe
    internal/signerapp/productruntime/runtime.go QueueEnrollment
    (ensureRegistryDurableLocked before the "already enrolled" answer,
    heldByOtherRoleLocked, ensureQueueDurableLocked,
    enrollqueue.Queue.WithRequest with its one-entry-per-key refresh,
    ErrRoleConflict and MaxPending cap) and
    internal/signerapp/enrollment/service.go Request, which answers a
    not-yet-durable queue write with an error so the key retries.
  - Approve/Reject/Import/Revoke transcribe runtime.go ApproveEnrollment
    (ErrRoleMismatch; ErrLabelChanged, which moves no document and is no
    step here, labels not being modeled; registry before queue; a late
    registry write still clears the request; an enrolled key is audited
    whether or not the write was durable), RejectEnrollment (refuses a
    request whose key its role's registry holds), ImportClientKey (enrolls
    in the client role, clears a
    waiting request of any role), and RevokeAuthorizedKey, over
    publishRegistryLocked (every other registry made durable before an
    addition, then the overlap check, ErrEnrolledInOtherRole) and
    publishQueueLocked.
  - ResyncRegistry/ResyncQueue are ensureRegistryDurableLocked and
    ensureQueueDurableLocked; Crash is the restart that reloads every file
    (LoadRegistries, which refuses registries that share a key and syncs
    the files' directory, so that what it read is durable, and
    LoadEnrollmentQueue); Lapse is enrollqueue.TTL (lapsed entries are
    dropped by every reader).
  - The publish outcomes are internal/fsutil/durable.go WriteFileDurable as
    classified by publishRegistryFileLocked and publishQueueFileLocked.

See FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md for the prose companion.
***************************************************************************)

CONSTANTS
    Keys,              \* key model values, e.g. {k1, k2, k3}
    Roles,             \* auth.Roles(), "client" today, and a stand-in for a further role
    ImportRole,        \* the role ImportClientKey enrolls in: "client"
    MaxPending,        \* enrollqueue.MaxPending (16 in code; small here)
    RequireDurableAck  \* TRUE in code; FALSE is the negative control

ASSUME ImportRole \in Roles
ASSUME MaxPending \in Nat /\ MaxPending >= 1

VARIABLES
    reg,              \* [Roles -> SUBSET Keys]: each live registry view, which equals its file
    regStable,        \* [Roles -> SUBSET Keys]: what each registry file is sure to hold after a crash
    regSynced,        \* [Roles -> BOOLEAN]: the last publish completed its syncs (~unsynced)
    queue,            \* waiting requests <<key, role>>, one per key: the live view, which equals the file
    queueStable,      \* the queue content guaranteed to survive a crash
    queueSynced,      \* the last queue publish completed its syncs (~pendingUnsynced)
    pendingAcked,     \* <<key, role>> told "pending" and since answered by no operator action or lapse
    enrolledAcked,    \* <<key, role>> told "enrolled" and since removed by no revocation
    audited,          \* <<key, role>> audited CLIENT_ENROLLED
    ackedUnsynced,    \* history flag: a success answer was read from an unsynced file
    rejectedEnrolled, \* history flag: a reject dropped the request of a key its role holds
    misroled          \* history flag: an approval enrolled a key in a role its request did not ask for

vars == <<reg, regStable, regSynced, queue, queueStable, queueSynced,
          pendingAcked, enrolledAcked, audited,
          ackedUnsynced, rejectedEnrolled, misroled>>

Outcomes == {"ok", "early", "late"}

\* Applied reports whether the file, and so the view, holds the new document.
Applied(o) == o # "early"

\* Waiting is the keys with a request; QRole is the role a waiting key's
\* request asks for.
Waiting == {p[1] : p \in queue}
QRole(k) == CHOOSE r \in Roles : <<k, r>> \in queue
WithoutKey(S, k) == {p \in S : p[1] # k}

\* HeldElsewhere reports a registry other than r's that holds k.
HeldElsewhere(k, r) == \E r2 \in Roles \ {r} : k \in reg[r2]

\* AddableTo is the overlap check before a publish that adds k to r's
\* registry. Every other registry is made durable first, so the check reads
\* what a crash would bring back. Dropping the regSynced conjunct lets a
\* revocation from another role that was applied but not synced return in
\* a crash beside the new key, violating EQ7.
AddableTo(k, r) ==
    /\ \A r2 \in Roles : regSynced[r2]
    /\ ~HeldElsewhere(k, r)

----------------------------------------------------------------------------
(* One durable publish of each document *)

\* PublishRegistry installs next as r's registry according to the outcome:
\* the view follows the file, the stable content moves only on a complete
\* sync, and any failure leaves the registry marked as needing a sync.
PublishRegistry(r, next, o) ==
    /\ reg' = [reg EXCEPT ![r] = IF Applied(o) THEN next ELSE @]
    /\ regStable' = [regStable EXCEPT ![r] = IF o = "ok" THEN next ELSE @]
    /\ regSynced' = [regSynced EXCEPT ![r] = (o = "ok")]

PublishQueue(next, o) ==
    /\ queue' = IF Applied(o) THEN next ELSE queue
    /\ queueStable' = IF o = "ok" THEN next ELSE queueStable
    /\ queueSynced' = (o = "ok")

RegistryUnchanged == UNCHANGED <<reg, regStable, regSynced>>
QueueUnchanged == UNCHANGED <<queue, queueStable, queueSynced>>

\* ClearRequest removes k's request as the operator's answer to it; once the
\* removal is applied the key's "pending" is answered, durable or not.
ClearRequest(k) ==
    \E o \in Outcomes :
        /\ PublishQueue(WithoutKey(queue, k), o)
        /\ pendingAcked' = IF Applied(o) THEN WithoutKey(pendingAcked, k) ELSE pendingAcked

----------------------------------------------------------------------------
(* Initial state: a daemon start over existing files, which LoadRegistries
   accepts only when no two registries hold the same key. Keys already
   enrolled were audited when they were enrolled. *)

Init ==
    /\ reg \in [Roles -> SUBSET Keys]
    /\ \A r1, r2 \in Roles : r1 # r2 => reg[r1] \cap reg[r2] = {}
    /\ regStable = reg
    /\ regSynced = [r \in Roles |-> TRUE]
    /\ queue \in SUBSET (Keys \X Roles)
    /\ \A p, q \in queue : p[1] = q[1] => p = q
    /\ Cardinality(queue) <= MaxPending
    /\ queueStable = queue
    /\ queueSynced = TRUE
    /\ pendingAcked = {}
    /\ enrolledAcked = {}
    /\ audited = {p \in Keys \X Roles : p[1] \in reg[p[2]]}
    /\ ackedUnsynced = FALSE
    /\ rejectedEnrolled = FALSE
    /\ misroled = FALSE

----------------------------------------------------------------------------
(* Requests *)

\* RequestEnrolled answers "enrolled" to a key already in r's registry. The
\* answer is read from the registry, so it waits for the registry to be
\* synced (ensureRegistryDurableLocked). The ackedUnsynced disjunct is the
\* EQ1 regression guard: it is FALSE because of the regSynced conjunct, and
\* dropping that conjunct flips it.
RequestEnrolled(k, r) ==
    /\ regSynced[r]
    /\ k \in reg[r]
    /\ enrolledAcked' = enrolledAcked \cup {<<k, r>>}
    /\ ackedUnsynced' = (ackedUnsynced \/ ~regSynced[r])
    /\ RegistryUnchanged /\ QueueUnchanged
    /\ UNCHANGED <<pendingAcked, audited, rejectedEnrolled, misroled>>

\* RequestQueued records a new request for r or refreshes a waiting one. A
\* key another role's registry holds is refused (ErrEnrolledInOtherRole), as
\* is a key whose waiting request asks for another role (ErrRoleConflict),
\* so a refresh keeps the request's role. A waiting key does not count
\* against the cap. The key is told "pending" only when the write completed
\* its syncs; a late failure records the request (the operator can act on
\* it) but answers an error so the key retries.
RequestQueued(k, r) ==
    /\ regSynced[r]
    /\ k \notin reg[r]
    /\ ~HeldElsewhere(k, r)
    /\ queueSynced
    /\ k \in Waiting => QRole(k) = r
    /\ k \in Waiting \/ Cardinality(queue) < MaxPending
    /\ \E o \in Outcomes :
        LET acked == o = "ok" \/ (~RequireDurableAck /\ o = "late")
        IN  /\ PublishQueue(WithoutKey(queue, k) \cup {<<k, r>>}, o)
            /\ pendingAcked' = IF acked THEN pendingAcked \cup {<<k, r>>} ELSE pendingAcked
            /\ ackedUnsynced' = (ackedUnsynced \/ (acked /\ o # "ok"))
    /\ RegistryUnchanged
    /\ UNCHANGED <<enrolledAcked, audited, rejectedEnrolled, misroled>>

----------------------------------------------------------------------------
(* Operator answers *)

\* Approve enrolls the key of a waiting request in r, the role the operator
\* approved, and removes the request. r must be the role the request asks
\* for (ErrRoleMismatch): the misroled disjunct is the EQ8 regression guard,
\* FALSE because of that conjunct. The registry is published first, after
\* the other registries are made durable, and a candidate holding a key
\* another registry holds is refused (ErrEnrolledInOtherRole); a key that
\* reached the live registry is audited as enrolled whether or not that
\* write was durable, and the request is then cleared. Only an early
\* registry failure leaves everything untouched. A key already enrolled in
\* r (an earlier approval whose queue write failed) writes no registry and
\* only clears the request.
Approve(k, r) ==
    /\ queueSynced
    /\ k \in Waiting
    /\ QRole(k) = r
    /\ misroled' = (misroled \/ QRole(k) # r)
    /\ regSynced[r]
    /\ IF k \in reg[r]
       THEN /\ RegistryUnchanged
            /\ audited' = audited
            /\ ClearRequest(k)
       ELSE /\ AddableTo(k, r)
            /\ \E oR \in Outcomes :
                /\ PublishRegistry(r, reg[r] \cup {k}, oR)
                /\ IF Applied(oR)
                   THEN /\ audited' = audited \cup {<<k, r>>}
                        /\ ClearRequest(k)
                   ELSE /\ audited' = audited
                        /\ QueueUnchanged
                        /\ pendingAcked' = pendingAcked
    /\ UNCHANGED <<enrolledAcked, ackedUnsynced, rejectedEnrolled>>

\* Reject drops a waiting request without enrolling its key. A request whose
\* key its role's registry already holds is refused (ErrAlreadyEnrolled):
\* dropping it would leave the key usable with no record that the operator
\* ever answered. The rejectedEnrolled disjunct is the EQ6 regression guard:
\* FALSE because of the k \notin reg conjunct, flipped if that check is
\* dropped. The check reads the registry, so a registry left unsynced is
\* re-published first, as for every operation that reads it.
Reject(k) ==
    /\ queueSynced
    /\ k \in Waiting
    /\ regSynced[QRole(k)]
    /\ k \notin reg[QRole(k)]
    /\ rejectedEnrolled' = (rejectedEnrolled \/ (k \in reg[QRole(k)]))
    /\ ClearRequest(k)
    /\ RegistryUnchanged
    /\ UNCHANGED <<enrolledAcked, audited, ackedUnsynced, misroled>>

\* Import enrolls a key the operator supplied directly, in ImportRole, under
\* the approval's overlap check: a key another registry holds is refused. A
\* waiting request for the same key, whatever role it asks for, is cleared
\* under the approval rule: a key that reached the live registry is audited
\* whether or not that write was durable, and the request is then cleared;
\* only an early registry failure leaves the queue untouched.
Import(k) ==
    /\ queueSynced /\ regSynced[ImportRole]
    /\ IF k \in reg[ImportRole]
       THEN /\ RegistryUnchanged
            /\ audited' = audited
            /\ IF k \in Waiting
               THEN ClearRequest(k)
               ELSE QueueUnchanged /\ pendingAcked' = pendingAcked
       ELSE /\ AddableTo(k, ImportRole)
            /\ \E oR \in Outcomes :
                /\ PublishRegistry(ImportRole, reg[ImportRole] \cup {k}, oR)
                /\ audited' = IF Applied(oR) THEN audited \cup {<<k, ImportRole>>} ELSE audited
                /\ IF Applied(oR) /\ k \in Waiting
                   THEN ClearRequest(k)
                   ELSE QueueUnchanged /\ pendingAcked' = pendingAcked
    /\ UNCHANGED <<enrolledAcked, ackedUnsynced, rejectedEnrolled, misroled>>

\* Revoke removes an enrolled key from the registry that holds it. Once the
\* removal is applied the key's "enrolled" answer no longer stands (its
\* connections are ended), durable or not; a crash may then restore the key,
\* which the revocation reported. A removal reads no other registry.
Revoke(k, r) ==
    /\ regSynced[r]
    /\ k \in reg[r]
    /\ \E o \in Outcomes :
        /\ PublishRegistry(r, reg[r] \ {k}, o)
        /\ enrolledAcked' = IF Applied(o) THEN enrolledAcked \ {<<k, r>>} ELSE enrolledAcked
    /\ QueueUnchanged
    /\ UNCHANGED <<pendingAcked, audited, ackedUnsynced, rejectedEnrolled, misroled>>

----------------------------------------------------------------------------
(* Time, repair, and failure *)

\* Lapse drops a request that outlived enrollqueue.TTL. Every reader prunes
\* lapsed entries, so the live and stable contents lapse together, and the
\* key's "pending" is over: it requests again.
Lapse(k) ==
    /\ k \in Waiting \/ \E p \in queueStable : p[1] = k
    /\ queue' = WithoutKey(queue, k)
    /\ queueStable' = WithoutKey(queueStable, k)
    /\ pendingAcked' = WithoutKey(pendingAcked, k)
    /\ RegistryUnchanged
    /\ UNCHANGED <<queueSynced, enrolledAcked, audited, ackedUnsynced, rejectedEnrolled, misroled>>

\* ResyncRegistry re-publishes r's registry left by an earlier failed write
\* before any operation on it proceeds. A resync that fails again changes
\* nothing (a stutter), and the operation it preceded is answered with an
\* error.
ResyncRegistry(r) ==
    /\ ~regSynced[r]
    /\ PublishRegistry(r, reg[r], "ok")
    /\ QueueUnchanged
    /\ UNCHANGED <<pendingAcked, enrolledAcked, audited, ackedUnsynced, rejectedEnrolled, misroled>>

ResyncQueue ==
    /\ ~queueSynced
    /\ PublishQueue(queue, "ok")
    /\ RegistryUnchanged
    /\ UNCHANGED <<pendingAcked, enrolledAcked, audited, ackedUnsynced, rejectedEnrolled, misroled>>

\* Crash restarts the daemon. Each file comes back as either what it last
\* held or what was last durable, and the restart reads every file as the
\* state of record. Keys keep what they were told.
Crash ==
    /\ (\E r \in Roles : ~regSynced[r]) \/ ~queueSynced
    /\ reg' \in {f \in [Roles -> SUBSET Keys] : \A r \in Roles : f[r] \in {reg[r], regStable[r]}}
    /\ regStable' = reg'
    /\ regSynced' = [r \in Roles |-> TRUE]
    /\ queue' \in {queue, queueStable}
    /\ queueStable' = queue'
    /\ queueSynced' = TRUE
    /\ UNCHANGED <<pendingAcked, enrolledAcked, audited, ackedUnsynced, rejectedEnrolled, misroled>>

----------------------------------------------------------------------------
(* Next and Spec *)

Next ==
    \/ \E k \in Keys, r \in Roles : RequestEnrolled(k, r)
    \/ \E k \in Keys, r \in Roles : RequestQueued(k, r)
    \/ \E k \in Keys, r \in Roles : Approve(k, r)
    \/ \E k \in Keys : Reject(k)
    \/ \E k \in Keys : Import(k)
    \/ \E k \in Keys, r \in Roles : Revoke(k, r)
    \/ \E k \in Keys : Lapse(k)
    \/ \E r \in Roles : ResyncRegistry(r)
    \/ ResyncQueue
    \/ Crash

Spec == Init /\ [][Next]_vars

\* Keys are interchangeable for the safety invariants.
KeySymmetry == Permutations(Keys)

----------------------------------------------------------------------------
(* Invariants *)

\* TypeOK also pins the meaning of "synced" (a synced file is its own stable
\* content) and the queue's one entry per key.
TypeOK ==
    /\ reg \in [Roles -> SUBSET Keys]
    /\ regStable \in [Roles -> SUBSET Keys]
    /\ regSynced \in [Roles -> BOOLEAN]
    /\ queue \subseteq Keys \X Roles
    /\ queueStable \subseteq Keys \X Roles
    /\ \A p, q \in queue : p[1] = q[1] => p = q
    /\ queueSynced \in BOOLEAN
    /\ pendingAcked \subseteq Keys \X Roles
    /\ enrolledAcked \subseteq Keys \X Roles
    /\ audited \subseteq Keys \X Roles
    /\ ackedUnsynced \in BOOLEAN
    /\ rejectedEnrolled \in BOOLEAN
    /\ misroled \in BOOLEAN
    /\ \A r \in Roles : regSynced[r] => regStable[r] = reg[r]
    /\ queueSynced => queueStable = queue

\* EQ1: no success answer is given on the strength of an unsynced file.
EQ1_NoAckFromUnsyncedFile == ~ackedUnsynced

\* EQ2: a request the key was told is pending is in the queue, for the role
\* it asked for, across crashes, until the operator answers it or it lapses.
EQ2_PendingAckSurvivesCrash == pendingAcked \subseteq queue

\* EQ3: a key told it is enrolled in a role is in that role's registry,
\* across crashes, until it is revoked.
EQ3_EnrolledAckSurvivesCrash == \A p \in enrolledAcked : p[1] \in reg[p[2]]

\* EQ4: every enrolled key was audited CLIENT_ENROLLED in its role, including
\* keys whose registry write was applied but not durable.
EQ4_EnrolledKeysAudited == \A r \in Roles : \A k \in reg[r] : <<k, r>> \in audited

\* EQ5: the queue never exceeds its cap; refreshes do not grow it.
EQ5_QueueBounded == Cardinality(queue) <= MaxPending

\* EQ6: rejecting never drops the request of a key its role's registry holds.
EQ6_RejectNeverStrandsEnrolledKey == ~rejectedEnrolled

\* EQ7: no key is in two registries, across crashes, so a restart never
\* finds registries that disagree about a key's role.
EQ7_RegistriesDisjoint ==
    \A r1, r2 \in Roles : r1 # r2 => reg[r1] \cap reg[r2] = {}

\* EQ8: an approval enrolls a key only in the role its request asks for.
EQ8_ApprovalKeepsRequestedRole == ~misroled

Safety ==
    /\ TypeOK
    /\ EQ1_NoAckFromUnsyncedFile
    /\ EQ2_PendingAckSurvivesCrash
    /\ EQ3_EnrolledAckSurvivesCrash
    /\ EQ4_EnrolledKeysAudited
    /\ EQ5_QueueBounded
    /\ EQ6_RejectNeverStrandsEnrolledKey
    /\ EQ7_RegistriesDisjoint
    /\ EQ8_ApprovalKeepsRequestedRole

=============================================================================
