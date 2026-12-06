---------------------------- MODULE sign_boundary ----------------------------
(*
First machine-checkable model in the APlane formalization roadmap (M4).

This module formalizes a narrow slice of the transaction-planning and
signing boundary: enough to state and check the following invariants from
FORMAL_TXN_PLANNING_MODEL.md:

  - I1  : Mode Totality (encoded as a structural type)
  - I2  : Passthrough-Foreign Exclusion (via ValidRequest)
  - I3  : All-Foreign Rejection (via ValidRequest)
  - I7  : Foreign Slots Are Never Signed
  - I8  : Passthrough Byte Preservation
  - M4  : every signer-produced output belongs to a sign-mode slot, a
          signer-generated dummy slot, an unchanged passthrough slot,
          or is the empty string at a foreign slot.
  - GA1 : a group-signing key's one signature per group per account
          reaches only positions the signer itself planned and judged:
          every other transaction its sender sends in the group is a sign
          slot naming the same key, which carries no signature.

This module does NOT prove I9 (Hard Deny Dominance). The `verdict`
variable is a free oracle, not derived from policy rule tiers, so the
weaker DenyOutputSuppression invariant below is true by construction of
Init — it does not show that an Always Deny match cannot be overridden
by approval. Real I9 verification requires a separate module that
derives verdicts from rule application (planned for the M4 extension
step "Policy precedence").

The model intentionally omits:

  - cryptography (signature correctness, address derivation),
  - msgpack decode and Algorand transaction layout,
  - post-signing client routing to algod submission or simulation,
  - approval coordinator state (always-review, operator decision),
  - server shutdown ordering and runtime destruction,
  - LogicSig budget, fee adjustment, group-id recomputation,
  - HTTP authentication and fixed runtime binding,
  - filesystem reload ordering.

If those concerns become security-critical for a particular check,
add a separate module rather than extending this one.

See FORMAL_TLA_SIGN_BOUNDARY_MODEL.md for the prose companion.
*)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    MaxRequestEntries,  \* upper bound on caller request length (TLC bound)
    MaxDummies,         \* upper bound on planner-added dummies (TLC bound)
    SameSenderRule      \* the planner refuses a group-signing key's sender
                        \* that has a position it does not sign with that key

ASSUME MaxRequestEntries \in Nat /\ MaxRequestEntries >= 1
ASSUME MaxDummies        \in Nat
ASSUME SameSenderRule    \in BOOLEAN

----------------------------------------------------------------------------
(* Modes and slot classes *)

\* The caller's per-entry mode trichotomy.
RequestMode == {"sign", "passthrough", "foreign"}

\* Finalized group positions add a fourth class for server-added dummies.
SlotClass   == {"sign", "passthrough", "foreign", "dummy"}

----------------------------------------------------------------------------
(* Request entries and the request *)

\* `signed_id` is an opaque token standing in for `signed_txn_hex` on
\* passthrough entries. The model never inspects bytes; it only checks
\* preservation by token equality.
RequestEntry == [
    mode      : RequestMode,
    signed_id : 1..3
]

\* Validity rules from FORMAL_TXN_PLANNING_MODEL.md Mode Validation:
\* I2 (passthrough/foreign exclusion) and I3 (no all-foreign).
ValidRequest(r) ==
    /\ Len(r) >= 1
    /\ ~(\E i,j \in 1..Len(r) :
            r[i].mode = "passthrough" /\ r[j].mode = "foreign")
    /\ ~(\A i \in 1..Len(r) : r[i].mode = "foreign")

----------------------------------------------------------------------------
(* Planning *)

\* A finalized position remembers its slot class and, for non-dummy
\* positions, the originating request index. Server-added dummies have
\* source = 0.
PlannedSlot == [
    class  : SlotClass,
    source : 0..MaxRequestEntries
]

\* Plan(r, d) appends d dummy slots after the caller positions in order.
\* This abstracts away the planner's decision of *how many* dummies to add;
\* the model only constrains the shape, not the budget logic.
Plan(r, d) ==
    [i \in 1..(Len(r) + d) |->
        IF i <= Len(r)
        THEN [class |-> r[i].mode,  source |-> i]
        ELSE [class |-> "dummy",    source |-> 0]
    ]

----------------------------------------------------------------------------
(* Signing output *)

\* Per the planning model's Signing Output Rules, the output array
\* aligns 1:1 with finalized positions, with class-determined content.
\* String values are opaque tokens used only for equality checks.
SignOutput(r, p) ==
    [i \in 1..Len(p) |->
        CASE p[i].class = "sign"        -> "signed_" \o ToString(i)
          [] p[i].class = "passthrough" -> "preserved_" \o ToString(r[p[i].source].signed_id)
          [] p[i].class = "foreign"     -> ""
          [] p[i].class = "dummy"       -> "dummy_signed_" \o ToString(i)]

----------------------------------------------------------------------------
(* Group signing *)

\* Senders and the keys a sign slot can name, abstractly. Key 1 is a
\* group-signing key (internal/groupauth): one signature per group per
\* account. A cosigned account is one too here: its cosigner signs once per
\* group, on the first transaction (cosigner2), and the planner gives it the
\* same rule (group_auth.go::leadsGroups). Key 2 signs each transaction ID. They are separate from
\* RequestEntry, which composition.tla and approval_composition.tla copy.
Sender == 1..2
Key    == 1..2
GroupKey(k) == k = 1

\* A sign slot naming a group-signing key.
GroupSlot(r, keys, i) == r[i].mode = "sign" /\ GroupKey(keys[i])

\* planGroupAuthorization: every position from a sender a group-signing key
\* signs for is a sign slot naming that key. The leader's signature
\* authorizes every transaction its sender sends in the group, because
\* anyone can attach the public program to one as a follower.
SameSenderHolds(r, senders, keys) ==
    \A i, j \in 1..Len(r) :
        (GroupSlot(r, keys, i) /\ senders[j] = senders[i]) =>
            (r[j].mode = "sign" /\ keys[j] = keys[i])

\* The account's first group-signed position leads; the rest follow.
GroupLeader(r, senders, keys, i) ==
    /\ GroupSlot(r, keys, i)
    /\ \A j \in 1..(i - 1) : ~(GroupSlot(r, keys, j) /\ senders[j] = senders[i])

\* What a sign slot of a group-signing key carries: the leader the signature
\* of its leader's group message, a follower the program and no signature. Caller
\* positions keep their request index in the finalized group.
GroupOutput(r, senders, keys, p) ==
    [i \in 1..Len(p) |->
        IF p[i].source # 0 /\ GroupSlot(r, keys, p[i].source)
        THEN IF GroupLeader(r, senders, keys, p[i].source)
             THEN "group_signature" ELSE "follower_program"
        ELSE "none"]

----------------------------------------------------------------------------
(* State *)

VARIABLES
    request,       \* the caller's request
    senders,       \* each caller position's sender
    keys,          \* each sign slot's key (1 at other positions)
    dummies,       \* planner-added dummy count
    verdict,       \* "deny" or "approve"
    planned,       \* finalized planned group
    output,        \* /sign output array, or <<>> when verdict = "deny"
    group_out      \* what a group-signing key's sign slots carry, or <<>>

vars == <<request, senders, keys, dummies, verdict, planned, output, group_out>>

----------------------------------------------------------------------------
(* Initial state: every valid (request, dummies, verdict) combination *)

\* Bounded set of caller request sequences. `Seq(RequestEntry)` would
\* be infinite; this is the TLC-friendly truncation.
BoundedRequests ==
    UNION { [1..n -> RequestEntry] : n \in 1..MaxRequestEntries }

Init ==
    /\ request \in {r \in BoundedRequests : ValidRequest(r)}
    /\ senders \in [1..Len(request) -> Sender]
    \* A key is read only at a sign slot, so it is 1 elsewhere.
    /\ keys \in {k \in [1..Len(request) -> Key] :
                    \A i \in 1..Len(request) : request[i].mode # "sign" => k[i] = 1}
    /\ SameSenderRule => SameSenderHolds(request, senders, keys)
    /\ dummies \in 0..MaxDummies
    /\ verdict \in {"deny", "approve"}
    /\ planned = Plan(request, dummies)
    /\ output  = IF verdict = "approve" THEN SignOutput(request, planned)
                                        ELSE <<>>
    /\ group_out = IF verdict = "approve" THEN GroupOutput(request, senders, keys, planned)
                                           ELSE <<>>

\* No transitions; every initial state describes one accepted
\* (or denied) sign-request execution.
Next == UNCHANGED vars

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Invariants *)

\* I1 : Mode Totality
\* Every caller-request entry has exactly one mode. Encoded structurally:
\* RequestEntry.mode is drawn from RequestMode, which is a partition.

TypeOK ==
    /\ request \in Seq(RequestEntry)
    /\ ValidRequest(request)
    /\ dummies \in 0..MaxDummies
    /\ verdict \in {"deny", "approve"}
    /\ planned \in Seq(PlannedSlot)
    /\ Len(planned) = Len(request) + dummies
    /\ output \in Seq(STRING)
    /\ senders \in [1..Len(request) -> Sender]
    /\ keys \in [1..Len(request) -> Key]
    /\ group_out \in Seq({"none", "group_signature", "follower_program"})

\* I7 : Foreign Slots Are Never Signed
ForeignSlotsEmpty ==
    \/ output = <<>>
    \/ \A i \in 1..Len(planned) :
           planned[i].class = "foreign" => output[i] = ""

\* I8 : Passthrough Byte Preservation
PassthroughPreserved ==
    \/ output = <<>>
    \/ \A i \in 1..Len(planned) :
           planned[i].class = "passthrough" =>
               output[i] = "preserved_" \o ToString(request[planned[i].source].signed_id)

\* DenyOutputSuppression: a "deny" verdict produces empty output.
\* This is NOT I9 (Hard Deny Dominance). I9 requires that no approval
\* path can override an Always Deny match; here `verdict` is a free
\* oracle, so the invariant is true by construction of Init. A future
\* module that derives verdicts from rule tiers can promote this to a
\* real I9 statement.
DenyOutputSuppression ==
    verdict = "deny" => output = <<>>

\* Alignment: output length matches finalized positions when present.
OutputAligned ==
    output # <<>> => Len(output) = Len(planned)

\* M4 first target invariant
\* Every signer-produced output is either:
\*   - a signature on a sign-mode slot, or
\*   - a signature on a signer-generated dummy slot, or
\*   - a verbatim passthrough preservation, or
\*   - the empty string at a foreign slot.
SignerOutputBelongsToOwnedClass ==
    output # <<>> =>
        \A i \in 1..Len(output) :
            \/ (output[i] # "" /\ planned[i].class \in {"sign", "dummy"})
            \/ (output[i] # "" /\ planned[i].class = "passthrough"
                              /\ output[i] = "preserved_" \o ToString(request[planned[i].source].signed_id))
            \/ (output[i] = "" /\ planned[i].class = "foreign")

\* GA1 : a released group signature reaches every position its sender has
\* in the group, so each other one is a sign slot of the same key carrying
\* no signature: the signer planned it and policy judged it. A foreign,
\* passthrough or other key's position from that sender would be reachable
\* without that.
GA1_GroupSignatureReachesOnlyItsOwnSlots ==
    group_out # <<>> =>
        \A i, j \in 1..Len(request) :
            (group_out[i] = "group_signature" /\ senders[j] = senders[i] /\ j # i) =>
                (group_out[j] = "follower_program" /\ keys[j] = keys[i])

\* The conjunction the model should preserve.
Safety ==
    /\ TypeOK
    /\ ForeignSlotsEmpty
    /\ PassthroughPreserved
    /\ DenyOutputSuppression
    /\ OutputAligned
    /\ SignerOutputBelongsToOwnedClass
    /\ GA1_GroupSignatureReachesOnlyItsOwnSlots

============================================================================
