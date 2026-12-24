----------------------- MODULE connection_revocation -----------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************
Connection revocation model: what revoking an enrolled SSH key does to the
key's live connections, so that once a revocation has run its flag pass no
store mutation is admitted on a connection the revoked enrollment
authenticated.

A connection is bound at its handshake to the role whose registry holds its
key, and is tracked only if that registry still holds the key when the
server takes the lock its flag pass finds connections under. A revocation
publishes the registry first; its flag pass then flags the key's tracked
connections under the store mutation lock, the lock under which a store
mutation's admission checks the flag, and the connections are closed
after. The flag is never cleared, so a flagged connection stays refused
even when its key is enrolled again. Revoke-all empties the registries and
flags every tracked connection in one pass.

The registries' durability is enrollment_queue.tla's subject; here every
publish that applied is in force, and a crash, which ends every connection
and revocation in progress, may bring back any registries that keep keys
disjoint. Enroll stands for an approval or an import, which
enrollment_queue.tla shows keep the registries disjoint. One connection per
key is modeled: a key's connections are tracked, flagged and admitted each
on its own, and the flag pass covers all of them at once.

Admit is a store mutation's admission. The authenticator also refuses a
request when its key is out of its connection's role's registry or its
connection is flagged, but it holds no lock, so the model leaves that
earlier check out: it only narrows the window, and the property rests on
the check under the lock.

A request can outlive its connection: its HTTP handler runs on after the
client goes, and the server stops tracking the connection, so no later
flag pass can reach it. Unregister is that step; the code sets the
connection's flag as it unregisters it, so the request is refused at
admission.

TrackRechecks = FALSE, AdmitChecksFlag = FALSE and UnregisterFlags = FALSE
are the negative controls: without the re-check a connection whose
handshake raced a revocation is tracked after the flag pass, violating
CR2_LiveConnectionsEnrolled; without the flag check a flagged connection
is admitted, violating CR1_NoAdmissionAfterRevocation; and without the
flag at unregistration a request in flight on a connection that has gone
is admitted after the revocation that could not find it, violating CR1.

Code anchors:
  - Handshake transcribes internal/sshtunnel/server.go handlePublicKeyAuth
    (roleOf: the role of the registry holding the key, bound to the
    connection); Track is handleConnection's stillEnrolledAs re-check under
    sshConnsMu before the connection is tracked.
  - Revoke transcribes internal/signerapp/productruntime/runtime.go
    RevokeAuthorizedKey and internal/signerapp/enrollment/service.go Revoke,
    which publishes the registry before touching any connection; FlagPass
    is enrollment/service.go endConnections over
    sshtunnel.Server.RevokeConnectionsForFingerprint (store mutation lock,
    then sshConnsMu). RevokeAll and FlagAll are RevokeAllAuthorizedKeys,
    Service.RevokeAll and Server.RevokeAllConnections.
  - Admit transcribes internal/signerapp/keyadmin/service.go
    lockAdmittedMutation (the flag checked under the store mutation lock);
    the flag is internal/auth/roles.go Revocation.
  - Unregister transcribes handleConnection's deferred unregistration,
    which sets the connection's flag with the delete under sshConnsMu.
  - Disconnect is any end of a connection and the requests on it: a
    failed handshake, a client that leaves, or
    Server.CloseConnectionsForFingerprint after the flag pass.

See FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md for the prose companion.
***************************************************************************)

CONSTANTS
    Keys,             \* key model values, e.g. {k1, k2, k3}
    Roles,            \* auth.Roles(), "client" today, and a stand-in for a further role
    TrackRechecks,    \* TRUE in code; FALSE is a negative control
    AdmitChecksFlag,  \* TRUE in code; FALSE is a negative control
    UnregisterFlags   \* TRUE in code; FALSE is a negative control

VARIABLES
    reg,              \* [Roles -> SUBSET Keys]: each registry's live view
    conn,             \* [Keys -> connection state]: the key's connection, if any
    revoking,         \* keys whose revocation applied and whose flag pass has not yet run
    revokingAll,      \* a revoke-all applied and its flag pass has not yet run
    staleAdmission    \* history flag: a mutation was admitted on a connection a finished revocation ended

vars == <<reg, conn, revoking, revokingAll, staleAdmission>>

NoConn == [st |-> "none", role |-> "none"]
ConnStates ==
    {NoConn} \cup [st : {"handshake", "live", "flagged", "orphan"}, role : Roles]

Enrolled == UNION {reg[r] : r \in Roles}

Disjoint(f) == \A r1, r2 \in Roles : r1 # r2 => f[r1] \cap f[r2] = {}

\* Stale reports a connection of k whose key is out of its role's registry
\* with no revocation of it still running its flag pass.
Stale(k) ==
    /\ k \notin reg[conn[k].role]
    /\ k \notin revoking
    /\ ~revokingAll

----------------------------------------------------------------------------

Init ==
    /\ reg \in {f \in [Roles -> SUBSET Keys] : Disjoint(f)}
    /\ conn = [k \in Keys |-> NoConn]
    /\ revoking = {}
    /\ revokingAll = FALSE
    /\ staleAdmission = FALSE

----------------------------------------------------------------------------
(* Registry changes *)

\* Enroll adds a key no registry holds to r's registry: an approval or an
\* import.
Enroll(k, r) ==
    /\ k \notin Enrolled
    /\ reg' = [reg EXCEPT ![r] = @ \cup {k}]
    /\ UNCHANGED <<conn, revoking, revokingAll, staleAdmission>>

\* Revoke removes k from the registry that holds it by a publish that
\* applied (one that failed before its rename changes nothing and runs no
\* flag pass); its flag pass follows.
Revoke(k, r) ==
    /\ k \in reg[r]
    /\ reg' = [reg EXCEPT ![r] = @ \ {k}]
    /\ revoking' = revoking \cup {k}
    /\ UNCHANGED <<conn, revokingAll, staleAdmission>>

\* FlagPass flags k's tracked connections, after the registry publish and
\* before the revocation is answered, under the store mutation lock.
FlagPass(k) ==
    /\ k \in revoking
    /\ revoking' = revoking \ {k}
    /\ conn' = [conn EXCEPT ![k] = IF @.st = "live" THEN [@ EXCEPT !.st = "flagged"] ELSE @]
    /\ UNCHANGED <<reg, revokingAll, staleAdmission>>

\* RevokeAll empties every non-empty registry whose publish applied, at
\* least one; with none applied nothing is revoked and no flag pass runs.
RevokeAll ==
    /\ \E A \in SUBSET {r \in Roles : reg[r] # {}} :
        /\ A # {}
        /\ reg' = [r \in Roles |-> IF r \in A THEN {} ELSE reg[r]]
    /\ revokingAll' = TRUE
    /\ UNCHANGED <<conn, revoking, staleAdmission>>

\* FlagAll flags every tracked connection.
FlagAll ==
    /\ revokingAll
    /\ revokingAll' = FALSE
    /\ conn' = [k \in Keys |-> IF conn[k].st = "live" THEN [conn[k] EXCEPT !.st = "flagged"] ELSE conn[k]]
    /\ UNCHANGED <<reg, revoking, staleAdmission>>

----------------------------------------------------------------------------
(* Connections *)

\* Handshake binds a connection to the role whose registry holds its key.
Handshake(k, r) ==
    /\ conn[k] = NoConn
    /\ k \in reg[r]
    /\ conn' = [conn EXCEPT ![k] = [st |-> "handshake", role |-> r]]
    /\ UNCHANGED <<reg, revoking, revokingAll, staleAdmission>>

\* Track registers a connection past its handshake only if its role's
\* registry still holds its key; otherwise the connection is refused.
Track(k) ==
    /\ conn[k].st = "handshake"
    /\ conn' = [conn EXCEPT ![k] =
                   IF ~TrackRechecks \/ k \in reg[conn[k].role]
                   THEN [@ EXCEPT !.st = "live"]
                   ELSE NoConn]
    /\ UNCHANGED <<reg, revoking, revokingAll, staleAdmission>>

\* Unregister stops tracking a live connection whose client has gone while
\* a request on it is still in flight. The flag is set with it; an
\* "orphan" is such a connection left unflagged, out of every later flag
\* pass's reach, which only the negative control reaches.
Unregister(k) ==
    /\ conn[k].st = "live"
    /\ conn' = [conn EXCEPT ![k] = [@ EXCEPT !.st = IF UnregisterFlags THEN "flagged" ELSE "orphan"]]
    /\ UNCHANGED <<reg, revoking, revokingAll, staleAdmission>>

\* Disconnect ends a connection, and every request on it, at any point.
Disconnect(k) ==
    /\ conn[k] # NoConn
    /\ conn' = [conn EXCEPT ![k] = NoConn]
    /\ UNCHANGED <<reg, revoking, revokingAll, staleAdmission>>

\* Admit lets a store mutation through on a connection that is not
\* flagged, tracked or not. The staleAdmission disjunct is the CR1
\* regression guard.
Admit(k) ==
    /\ \/ conn[k].st \in {"live", "orphan"}
       \/ ~AdmitChecksFlag /\ conn[k].st = "flagged"
    /\ staleAdmission' = (staleAdmission \/ Stale(k))
    /\ UNCHANGED <<reg, conn, revoking, revokingAll>>

\* Crash restarts the daemon: every connection ends, and with it any
\* revocation in progress; the registries come back as any that keep keys
\* disjoint, which covers a revocation the crash took back.
Crash ==
    /\ reg' \in {f \in [Roles -> SUBSET Keys] : Disjoint(f)}
    /\ conn' = [k \in Keys |-> NoConn]
    /\ revoking' = {}
    /\ revokingAll' = FALSE
    /\ UNCHANGED staleAdmission

----------------------------------------------------------------------------

Next ==
    \/ \E k \in Keys, r \in Roles : Enroll(k, r)
    \/ \E k \in Keys, r \in Roles : Revoke(k, r)
    \/ \E k \in Keys : FlagPass(k)
    \/ RevokeAll
    \/ FlagAll
    \/ \E k \in Keys, r \in Roles : Handshake(k, r)
    \/ \E k \in Keys : Track(k)
    \/ \E k \in Keys : Unregister(k)
    \/ \E k \in Keys : Disconnect(k)
    \/ \E k \in Keys : Admit(k)
    \/ Crash

Spec == Init /\ [][Next]_vars

\* Keys are interchangeable for the safety invariants.
KeySymmetry == Permutations(Keys)

----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ reg \in [Roles -> SUBSET Keys]
    /\ Disjoint(reg)
    /\ conn \in [Keys -> ConnStates]
    /\ revoking \subseteq Keys
    /\ revokingAll \in BOOLEAN
    /\ staleAdmission \in BOOLEAN

\* CR1: once a revocation has run its flag pass, no store mutation is
\* admitted on a connection the revoked enrollment authenticated.
CR1_NoAdmissionAfterRevocation == ~staleAdmission

\* CR2: a tracked, unflagged connection's key is in the registry of the
\* role the connection is bound to, unless a revocation of it is still
\* running its flag pass. With the registries disjoint, the connection acts
\* in no role other than the one that holds its key.
CR2_LiveConnectionsEnrolled ==
    \A k \in Keys : conn[k].st = "live" => ~Stale(k)

Safety ==
    /\ TypeOK
    /\ CR1_NoAdmissionAfterRevocation
    /\ CR2_LiveConnectionsEnrolled

=============================================================================
