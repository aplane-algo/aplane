--------------------------- MODULE group_coverage ---------------------------
(*
What a group signature binds, on either node role. An account whose first
transaction in a group authorizes its later ones (group_auth.go::leadsGroups:
a group-signing key, or a cosigned account) gets one signature per group,
on that first transaction, the leader. A group-signing key signs a group-auth
message (internal/groupauth) and a cosigner signs a message of the same shape
(internal/cosigner/message), each over the leader's transaction ID and a
follower mask: the later positions from the leader's sender. The leader's
program computes the mask from the group on chain and refuses a signature
over another, so the mask is the signer's statement of which of the
sender's later transactions it judged, and the chain holds the group to it.

Both roles build the mask from the positions the gates report judging,
never from the group:

  - signer role: gate.go::runApprovalGates keeps the positions that both the
    signer invariants (invariant_gate.go::rejectSignerInvariants) and the
    policy (policyeval.Deny) report judging, each with the key whose policy
    judged it (judgedAuthorizers). follower_mask.go::approvedFollowerMask
    refuses a leader not judged under its key, builds the mask from the
    later positions from its sender judged under that key, and, layered,
    refuses a mask that leaves out a later position from the sender
    (checkFollowerMask). approvedFollowerMasks runs it for every leader
    before key use opens; one refusal refuses the request.
  - cosigner role: cosigner_policy.go::runCosignerGates keeps the positions
    that the invariants, the policy and the external checks all report
    (judgedByAll). cosignerMessages refuses a leader they did not judge,
    builds the mask from the later positions from its sender they judged,
    and makes the same layered check; bindCosignerMessages builds every
    message before it sets any, so one refusal refuses the request.

Invariants:

  - GC1 : every group signature released is over a leader that every gate
          judged under its key and a mask each of whose positions every
          gate judged under that key. This is the mask clause the Lean
          proof assumes (algorand-group-auth's proof/GroupAuth/Soundness.lean,
          PerSenderGroupSigner.signs_approved).
  - GC2 : no group signature is released unless every later transaction
          from its leader's sender was judged by every gate under its key.
          The chain, which holds the group to the mask, is its backstop.

What the gates report is free: each position records which stages judged
it, any subset of them, so the claim is that the guards hold whatever the
gates report, a stage run over fewer positions included. The model starts
where every gate has passed: a refusal releases nothing, and
signer_invariants.tla orders the gates.

The model intentionally omits:

  - the same-sender rule (planGroupAuthorization on the signer role:
    SI8 in signer_invariants.tla, GA1 in sign_boundary.tla; Covered on the
    cosigner role: BS3 in bounded_cosigner.tla), and the cosigner's refusal
    of a request that leaves out an earlier transaction from the sender: a
    position before the leader is outside the mask and outside GC1 and GC2,
  - the approval binding that keeps the signer role's judged positions for
    the plan it approved (approval_binding.go::bindApproval and the binding
    check before the masks are built),
  - the mask's filter on the leader's sender: a judged position from
    another sender in the mask breaks neither property, and the chain
    refuses the signature,
  - the mask's encoding as a uint64 and the leader's group-size check,
    which the Lean proof covers,
  - the messages' cryptography, and the key use the signature is made in
    (key_use_lock.tla).

See FORMAL_TLA_GROUP_COVERAGE_MODEL.md for the prose companion.
*)
EXTENDS Naturals

CONSTANTS
    MaxPositions,       \* upper bound on the group's length (TLC bound)
    LeaderJudged,       \* a leader the gates did not judge is refused
    MaskFromGates,      \* the mask is built from what the gates judged
    MaskKeepsTheKey,    \* signer role: only positions judged under the
                        \* leader's key enter its mask
    EveryGate,          \* judged means every gate reports it, not any one
    CoverageCheck       \* layered: a mask that leaves out a later position
                        \* from the sender is refused before signing

ASSUME MaxPositions \in Nat /\ MaxPositions >= 1
ASSUME LeaderJudged \in BOOLEAN
ASSUME MaskFromGates \in BOOLEAN
ASSUME MaskKeepsTheKey \in BOOLEAN
ASSUME EveryGate \in BOOLEAN
ASSUME CoverageCheck \in BOOLEAN

Roles == {"signer", "cosigner"}

\* The stages that report the positions they judged. A cosigner request
\* whose document has no external checks still has the third stage:
\* runExternalChecks reports every position handed to it.
Stages(r) ==
    IF r = "signer" THEN {"invariants", "policy"}
                    ELSE {"invariants", "policy", "external"}

\* On the signer role, the key the request signs a position with, "none"
\* when it signs the position with no key that leads its group
\* (passthrough, foreign, contextual, or another kind of key). On the
\* cosigner role, "a" marks a target the client named and "none" any other
\* position: the node judges every covered position under one document.
Keys(r) == IF r = "signer" THEN {"a", "b"} ELSE {"a"}

Sender == 1..2

Position(r) == [
    sender    : Sender,
    key       : Keys(r) \cup {"none"},
    judged_by : SUBSET Stages(r)    \* the stages that report judging it
]

VARIABLES
    role,       \* the node role the request reaches
    group,      \* the group, with what each stage reports judging
    outcome,    \* "pending", "released" or "refused"
    signed      \* the group signatures released: leader, key and mask

vars == <<role, group, outcome, signed>>

----------------------------------------------------------------------------
\* A leader: the first position from its sender that the request signs with
\* a leading key (signer role: planGroupAuthorization's groupLeader), or the
\* first target named from its sender (cosigner role:
\* prepareComponentSigning).
Leaders ==
    {l \in DOMAIN group :
        /\ group[l].key # "none"
        /\ \A i \in 1..(l - 1) :
               ~(group[i].sender = group[l].sender /\ group[i].key # "none")}

\* The later positions from the leader's sender: what the chain's mask holds.
Later(l) == {j \in DOMAIN group : j > l /\ group[j].sender = group[l].sender}

\* What the code reads as judged: the positions every stage reports
\* (judgedAuthorizers, judgedByAll). The mutation reads any one stage.
GatesJudged(j) ==
    IF EveryGate THEN group[j].judged_by = Stages(role)
                 ELSE group[j].judged_by # {}

\* Position j was judged under key k: on the signer role, j's own key is the
\* one whose policy judged it (judgedAuthorizers keeps authKeys[j]); the
\* cosigner judges every position under one document.
UnderKey(j, k) == role = "cosigner" \/ group[j].key = k

\* approvedFollowerMask, cosignerMessages: the later positions from the
\* sender the gates judged under the leader's key. The mutation takes them
\* from the group, which is what the leader computes on chain.
MaskOf(l) ==
    IF MaskFromGates
        THEN {j \in Later(l) :
                 GatesJudged(j) /\ (~MaskKeepsTheKey \/ UnderKey(j, group[l].key))}
        ELSE Later(l)

\* The leader's own judgment. Its key is the one it is judged under.
LeaderPasses(l) == ~LeaderJudged \/ GatesJudged(l)

\* checkFollowerMask: the mask holds every later position from the sender.
Covers(l) == ~CoverageCheck \/ Later(l) \subseteq MaskOf(l)

\* Every group of up to MaxPositions positions, built one field at a time:
\* the deep bound's cosigner groups outnumber the million elements TLC
\* will construct as one set.
Init ==
    /\ role \in Roles
    /\ \E n \in 1..MaxPositions :
          \E senders \in [1..n -> Sender],
             keys \in [1..n -> Keys(role) \cup {"none"}],
             judged \in [1..n -> SUBSET Stages(role)] :
              group = [i \in 1..n |->
                          [sender |-> senders[i], key |-> keys[i], judged_by |-> judged[i]]]
    /\ outcome = "pending"
    /\ signed = {}

\* approvedFollowerMasks, bindCosignerMessages: every leader's mask is built
\* before any is used, and one refusal refuses the request.
Decide ==
    /\ outcome = "pending"
    /\ IF \A l \in Leaders : LeaderPasses(l) /\ Covers(l)
          THEN /\ outcome' = "released"
               /\ signed' = {[leader |-> l, key |-> group[l].key, mask |-> MaskOf(l)] :
                                l \in Leaders}
          ELSE /\ outcome' = "refused"
               /\ signed' = {}
    /\ UNCHANGED <<role, group>>

Next == Decide \/ (outcome # "pending" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
\* What GC1 and GC2 mean by judged under key k, whatever the code reads:
\* every stage reports j, under k's policy on the signer role.
JudgedUnder(j, k) == group[j].judged_by = Stages(role) /\ UnderKey(j, k)

\* A function-set membership, which TLC checks without enumerating the set.
TypeOK ==
    /\ role \in Roles
    /\ \E n \in 1..MaxPositions : group \in [1..n -> Position(role)]
    /\ outcome \in {"pending", "released", "refused"}
    /\ signed \subseteq [leader : 1..MaxPositions, key : {"a", "b"},
                         mask : SUBSET (1..MaxPositions)]
    /\ outcome # "released" => signed = {}

\* GC1: a released group signature binds only positions every gate judged
\* under its key, its leader included.
GC1_SignedOnlyWhatTheGatesJudged ==
    \A s \in signed :
        /\ JudgedUnder(s.leader, s.key)
        /\ \A j \in s.mask : JudgedUnder(j, s.key)

\* GC2: every later transaction from the leader's sender was judged.
GC2_EveryFollowerJudged ==
    \A s \in signed : \A j \in Later(s.leader) : JudgedUnder(j, s.key)

Safety ==
    /\ TypeOK
    /\ GC1_SignedOnlyWhatTheGatesJudged
    /\ GC2_EveryFollowerJudged

=============================================================================
