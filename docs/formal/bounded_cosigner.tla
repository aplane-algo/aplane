---------------------- MODULE bounded_cosigner ----------------------
(*
Machine-checkable model for the cosigned2 planning and assembly choreography
implemented by internal/engine/cosigned/submit.go and
internal/signerapp/signing/host_cosigner.go.

A cosigned account's target takes one of three paths: spend, cosigned rekey
(spending_rekey), or listed rekey. Which paths require the cosigner is declared
in the account's host.cosigner.required_on (modeled by spendCosigned: always
cosigned_rekey, plus spend when spendCosigned is TRUE; a listed rekey never
takes the cosigner). Paths outside required_on need the spending key and their
required derived arguments (Merkle proof for a bounded spend, list proof for a
listed rekey), and never the cosigner. The paths are the same on a bounded host
(contract bounded2, or bounded3, whose key registrations classify onto the
spend path) and a plain host (plain1): the host decides which transactions
classify onto which path, which this model abstracts as the classified input.
An account without a cosigner signs through /sign, not this flow. The signer's
base component names the path, and the client asks the cosigner only when that
path is in required_on; but the client may also ask or skip wrongly, and may
present or drop a cosigner signature it holds, so both choices are inputs here,
and assembly decides the path again.

The cosigner signs once per group per account (contract cosigner2): its
signature binds the leader's transaction ID, and only the account's first
transaction in the group, the leader, carries it. The modeled target has a role:
a leader, or a follower that rests on its leader's signature. A follower on a
cosigned path is admitted only when spends need the cosigner, since its leader,
a spend, then checked the signature. The client names each target it asks the
cosigner about (named); one it leaves out is still reached by the signature,
so the cosigner judges every transaction from a target's sender.

The model checks the security-bearing order and final acceptance boundary:

  BS1 : a cosigner request can occur only after finalized classification,
        signer policy, operator approval, and base-component release.
  BS2 : a path outside CosignedPath(input) (a listed rekey, or a spend when
        ~spendCosigned) outputs only with the assembly receipt, the base
        signature and its required derived arguments, and with no cosigner
        signature presented at assembly. Assembly cannot see whether the client
        asked the cosigner; that the first-party client never asks on an
        uncosigned path is a client property, tested in Go. (The number once
        covered the external-admin path; this branch takes its place.)
  BS3 : a path in CosignedPath(input) outputs only with a valid assembly
        receipt plus valid base and cosigner signatures, and with the
        cosigner's policy judging this transaction, named or not; a follower
        only when spends need the cosigner.
  BS4 : output requires exact target coverage and a path-valid argument-source
        layout; spend and listed rekey additionally require successful derived
        arguments (the Merkle proof, and the list proof).
  BS5 : output preserves the exact canonical bytes.
  A8  : passthrough bytes are kept only when their decoded transaction ID is
        the canonical entry's, a signature is present, and the effective signer
        is not a locally held cosigned path (or an unclassifiable transaction on
        a locally held cosigned account), which must be assembled instead.
        (Moved here from the retired guarded_assembly model with the dedicated
        cosigned account; the cosigned flow keeps the check.)
  BS6 : invalid or rejected paths never produce output.
  BS7 : output is atomic: failure at any stage produces no partial result.

Cryptography, transaction classification, metadata validation, argument
derivation, and byte comparison are abstracted to booleans. The model checks
that the implementation's gates consume those outcomes in the required order;
it does not prove Falcon, msgpack, Merkle proofs, or TEAL semantics.

This is a transition system. TLC explores the base-release, cosigner-release,
and bounded assembly stages. Validation outcomes are group-wide: a false value
means at least one target or passthrough entry failed.

See FORMAL_TLA_BOUNDED_COSIGNER_MODEL.md for the prose companion.
*)
EXTENDS TLC

CONSTANTS
    \* Guard switches for negative-control runs (all TRUE in the real model).
    CheckCosignedSig,               \* require Presented /\ cosignerSig on CosignedPath(input)
    ForbidUncosignedCosigner,       \* refuse Presented on AdmittedPath \ CosignedPath(input)
    ForbidLocalCosignedPassthrough, \* refuse ptLocalCosignedPath (A8 fail-closed helper)
    CoverSameSender,                \* the cosigner judges every transaction from a target's sender
    RefuseUnledFollower             \* refuse a cosigned follower when spends don't need the cosigner

ASSUME CheckCosignedSig \in BOOLEAN
    /\ ForbidUncosignedCosigner \in BOOLEAN
    /\ ForbidLocalCosignedPassthrough \in BOOLEAN
    /\ CoverSameSender \in BOOLEAN
    /\ RefuseUnledFollower \in BOOLEAN

----------------------------------------------------------------------------
(* Inputs and state *)

Path == {"spend", "cosigned_rekey", "listed_rekey", "invalid"}

(* The paths the cosigned flow carries, and those the cosigner signs for a
   given account contract (host.cosigner.required_on). *)
AdmittedPath == {"spend", "cosigned_rekey", "listed_rekey"}
CosignedPath(i) ==
    IF i.spendCosigned THEN {"spend", "cosigned_rekey"} ELSE {"cosigned_rekey"}

Input == [
    path         : Path,
    role         : {"leader", "follower"},
    spendCosigned : BOOLEAN,
    finalized    : BOOLEAN,
    classified   : BOOLEAN,
    metadata     : BOOLEAN,
    userPolicy   : BOOLEAN,
    approval     : BOOLEAN,
    receipt      : BOOLEAN,
    baseSig      : BOOLEAN,
    askCosigner  : BOOLEAN,
    \* the client named this transaction among the cosigner's targets
    named        : BOOLEAN,
    presentCosigner : BOOLEAN,
    cosignerPolicy : BOOLEAN,
    cosignerSig    : BOOLEAN,
    coverage     : BOOLEAN,
    sourceLayout : BOOLEAN,
    derived      : BOOLEAN,
    ptTxid       : BOOLEAN,
    ptHasSig     : BOOLEAN,
    \* TRUE when rejectLocalCosignedPassthrough rejects the passthrough:
    \* either a locally held cosigned path or an unclassifiable transaction
    \* on a locally held cosigned account (fail closed).
    ptLocalCosignedPath : BOOLEAN,
    bytes        : BOOLEAN
]

Stage == {
    "planned",
    "base_released",
    "cosigner_released",
    "output",
    "rejected"
}

VARIABLES
    input,
    stage,
    baseReleased,
    cosignerRequested,
    cosignerReleased,
    \* the cosigner's policy judged this transaction
    judged,
    output

vars == <<input, stage, baseReleased, cosignerRequested, cosignerReleased, judged, output>>

BaseGate(i) ==
    /\ i.finalized
    /\ i.classified
    /\ i.metadata
    /\ i.userPolicy
    /\ i.approval

Init ==
    /\ input \in Input
    /\ stage = "planned"
    /\ baseReleased = FALSE
    /\ cosignerRequested = FALSE
    /\ cosignerReleased = FALSE
    /\ judged = FALSE
    /\ output = FALSE

----------------------------------------------------------------------------
(* Choreography *)

(* POST /sign/component (base) for an admitted path. An invalid shape
   and every failed signer-domain gate reject before release. *)
BaseStep ==
    /\ stage = "planned"
    /\ baseReleased' = (input.path \in AdmittedPath /\ BaseGate(input))
    /\ stage' = IF input.path \in AdmittedPath /\ BaseGate(input) THEN "base_released" ELSE "rejected"
    /\ cosignerRequested' = FALSE
    /\ cosignerReleased' = FALSE
    /\ judged' = FALSE
    /\ output' = FALSE
    /\ UNCHANGED input

(* The client may request the cosigner only after successful user-side release.
   It asks when the component's path needs the cosigner; askCosigner lets it ask
   or skip wrongly, which assembly must catch. The cosigner judges the target by
   its own policy and does not know the path. Its signature covers every
   transaction from the sender, so it judges this one whether or not the client
   named it (prepareComponentSigning's Covered); without that, a transaction
   the client left out rides on a verdict about the others. *)
CosignerStep ==
    /\ stage = "base_released"
    /\ input.askCosigner
    /\ LET judges == input.named \/ CoverSameSender
           releases == judges => input.cosignerPolicy
       IN /\ cosignerRequested' = TRUE
          /\ judged' = judges
          /\ cosignerReleased' = releases
          /\ stage' = IF releases THEN "cosigner_released" ELSE "rejected"
    /\ UNCHANGED <<input, baseReleased, output>>

(* The cosigner signature reaches assembly only when the cosigner released one
   and the client sends it. *)
Presented == cosignerReleased /\ input.presentCosigner

(* POST /sign/assemble revalidates metadata, classifies the canonical
   transaction against the stored contract again, verifies the assembly
   receipt, signed by the spending key (Falcon, Ed25519, SLH-DSA or
   leanSPHINCS), against the bounded spending public key, and then checks exact
   target coverage, the
   base signature, the cosigner signature where the path needs one and its
   absence where it does not, source/path masks, derived arguments,
   passthrough binding (validateCosignedPassthrough: the
   decoded txid, a signature, and no locally held cosigned path or
   unclassifiable locally held cosigned transaction), and
   canonical transaction bytes before returning one atomic group. A client
   that skipped the cosigner assembles from base_released. *)
AssembleStep ==
    /\ \/ stage = "cosigner_released"
       \/ stage = "base_released" /\ ~input.askCosigner
    /\ LET success ==
            /\ input.path \in AdmittedPath
            /\ input.metadata
            /\ input.receipt
            /\ input.baseSig
            /\ (CheckCosignedSig => (input.path \in CosignedPath(input) => Presented /\ input.cosignerSig))
            /\ (RefuseUnledFollower => (input.role = "follower" /\ input.path \in CosignedPath(input) => input.spendCosigned))
            /\ (ForbidUncosignedCosigner => ((input.path \in AdmittedPath \ CosignedPath(input)) => ~Presented))
            /\ input.coverage
            /\ input.sourceLayout
            /\ (input.path \in {"spend", "listed_rekey"} => input.derived)
            /\ input.ptTxid
            /\ input.ptHasSig
            /\ (ForbidLocalCosignedPassthrough => ~input.ptLocalCosignedPath)
            /\ input.bytes
       IN
            /\ output' = success
            /\ stage' = IF success THEN "output" ELSE "rejected"
    /\ UNCHANGED <<input, baseReleased, cosignerRequested, cosignerReleased, judged>>

Next == BaseStep \/ CosignerStep \/ AssembleStep

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Invariants *)

TypeOK ==
    /\ input \in Input
    /\ stage \in Stage
    /\ baseReleased \in BOOLEAN
    /\ cosignerRequested \in BOOLEAN
    /\ cosignerReleased \in BOOLEAN
    /\ judged \in BOOLEAN
    /\ output \in BOOLEAN

BS1_UserFirst ==
    cosignerRequested =>
        /\ input.path \in AdmittedPath
        /\ baseReleased
        /\ BaseGate(input)

BS2_UncosignedPathWithoutCosigner ==
    (output /\ input.path \in (AdmittedPath \ CosignedPath(input))) =>
        /\ baseReleased
        /\ ~Presented
        /\ input.receipt
        /\ input.baseSig
        /\ input.derived

BS3_CosignedAuthoritiesVerified ==
    (output /\ input.path \in CosignedPath(input)) =>
        /\ baseReleased
        /\ cosignerRequested
        /\ Presented
        /\ input.receipt
        /\ input.baseSig
        /\ input.cosignerSig
        /\ judged
        /\ input.cosignerPolicy
        /\ (input.role = "follower" => input.spendCosigned)

BS4_DeclaredArgumentsOnly ==
    output =>
        /\ input.coverage
        /\ input.sourceLayout
        /\ (input.path \in {"spend", "listed_rekey"} => input.derived)

BS5_CanonicalGroupBound ==
    output => input.bytes

A8_PassthroughTxidBound ==
    output =>
        /\ input.ptTxid
        /\ input.ptHasSig
        /\ ~input.ptLocalCosignedPath

BS6_InvalidNeverOutputs ==
    (input.path = "invalid" \/ ~BaseGate(input)) => ~output

BS7_AtomicOutput ==
    /\ output => stage = "output"
    /\ stage = "rejected" => ~output
    /\ stage = "output" => input.path \in AdmittedPath

Safety ==
    /\ TypeOK
    /\ BS1_UserFirst
    /\ BS2_UncosignedPathWithoutCosigner
    /\ BS3_CosignedAuthoritiesVerified
    /\ BS4_DeclaredArgumentsOnly
    /\ BS5_CanonicalGroupBound
    /\ A8_PassthroughTxidBound
    /\ BS6_InvalidNeverOutputs
    /\ BS7_AtomicOutput

============================================================================
