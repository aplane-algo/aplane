# Transaction Signing

> How a transaction travels from apshell or an SDK client through apsigner to a
> signed group, and the compatibility-bearing apsigner HTTP wire contract that
> carries it: endpoints, request/response shapes, status codes, `/sign/cancel`,
> the error model, and SDK contracts.

This document describes the information flow between apshell (client) and apsigner (server) for transaction signing.
The first part explains the flow. The [HTTP API Contract](#http-api-contract)
part is the compatibility-bearing wire contract; its sections are marked as
such, and a change to them is a protocol change. For overall compatibility
scope, see [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md).

## Contents

- [Overview](#overview)
- [Message-to-Sign Specification](#message-to-sign-specification)
- [Group Signing Flow](#group-signing-flow)
- [The `/plan` Endpoint](#the-plan-endpoint)
- [Passthrough Mode (Multi-Party Signing)](#passthrough-mode-multi-party-signing)
- [Foreign Mode (Multi-Party Group Building)](#foreign-mode-multi-party-group-building)
- [Plugin Group Modes](#plugin-group-modes)
- [Server Control Flow Trace](#server-control-flow-trace)
- [Server-Side Processing by Key Type](#server-side-processing-by-key-type)
- [Dummy Transactions and Fee Pooling](#dummy-transactions-and-fee-pooling)
- [Policy and Approval](#policy-and-approval)
- [Client Usage](#client-usage)
- [How the Server Derives What to Sign](#how-the-server-derives-what-to-sign)
- [Bounded-Cosigner Flow](#bounded-cosigner-flow)
- [Summary Table](#summary-table)
- [HTTP API Contract](#http-api-contract) (compatibility-bearing)
  - [Endpoints](#endpoints)
  - [Request/Response Shapes](#requestresponse-shapes)
  - [Sign Cancellation Semantics](#sign-cancellation-semantics)
  - [HTTP Status Mapping](#http-status-mapping)
  - [Error Model](#error-model)
  - [SDK Contracts](#sdk-contracts)
- [Related Documents](#related-documents)

## Overview

APlane separates group construction from cryptographic authorization. The server first canonicalizes the group shape (group ID, fees, dummy budget), then authorizes each entry according to its key type: native Ed25519 signature, native Falcon-1024 authorization, DSA-backed LogicSig, or pure-TEAL LogicSig assembly.

APlane supports four fundamentally different authorization mechanisms:

| Type | Example | Where Signature Goes | Server Handles |
|------|---------|---------------------|----------------|
| **Ed25519** | Native Algorand keys | `SignedTxn.Sig` | Derive standard signing bytes and produce native Ed25519 signature |
| **Native Falcon-1024** | `native.falcon1024` (`authorization_kind:"native_pq"`) | `SignedTxn.PQsig` | Authorize the structured transaction with Falcon over the standard signing bytes; no LogicSig |
| **LogicSig DSA** | Falcon-1024 | `LogicSig.Args[0]` | Derive DSA message (transaction ID), sign it, assemble LogicSig |
| **Generic LogicSig** | HTLC | No signature | Assemble LogicSig bytecode and canonical runtime args |

For standard transactions, the client sends transactions to `/sign` and receives a finalized group representation. Each request entry uses one of three modes — **sign**, **passthrough**, or **foreign**; `/plan` uses the same request grammar but stops before approval and signing. See [Mode Selection](#mode-selection) below for the trichotomy.

**Plugin transactions**: external plugins can participate in transaction flow
through the default unsigned-intent path or one of the explicit group modes.
`groupMode:"presign-plan"` uses `/plan` with plugin-owned slots as foreign
entries, then calls the plugin back with canonical bytes through
`signTransactions` before `/sign` signs the managed slots.
`groupMode:"pregrouped-signed"` is fully plugin-signed and bypasses apsigner
entirely after local client review. See [Plugin Group Modes](#plugin-group-modes)
below and [ARCH_PLUGINS.md](ARCH_PLUGINS.md) for the plugin protocol.

**Group immutability rule**: Pre-grouped transactions (group ID already set)
are always immutable. The server will not add dummies, adjust fees, or
recompute the group ID. If a pre-grouped group has insufficient LogicSig
resources or aggregate fee, the request is rejected. Clients that need
server-side canonicalization must submit ungrouped transactions.

> **Approval semantics**: "Group" means 2+ client-requested transactions. Server-added dummies do not convert a single-transaction request into group approval mode.

---

## Message-to-Sign Specification

Each key type has a specific message derivation. This is critical for security—the server and on-chain verification must use the same derivation.

### Byte Domains

Three distinct byte representations appear in the signing flow:

| Domain | Content | Used For |
|--------|---------|----------|
| **Unsigned transaction encoding** | msgpack(txn) | Internal transaction representation |
| **Signing preimage** | `"TX"` + msgpack(txn) | Ed25519 signs this directly; Falcon hashes it to derive the transaction ID |
| **Transport field** (`txn_bytes_hex`) | Hex encoding of the signing preimage | Wire format in `/sign` and `/plan` requests. The server requires the `TX` prefix and the canonical encoding, and refuses anything else with 400. |

### Derivation by Key Type

| Key Type | Message Derivation | Size | On-Chain Verification |
|----------|-------------------|------|----------------------|
| **Ed25519** | `"TX"` + msgpack(txn) | Variable | Standard Algorand native signature verification |
| **Native Falcon-1024** (`native.falcon1024`) | `"TX"` + msgpack(txn) | Variable | Protocol-native `PQsig` verification |
| **Falcon-1024 DSA** | SHA512/256(`"TX"` + msgpack(txn)) = transaction ID | 32 bytes | `txn TxID` in TEAL |
| **Group-signing DSA** (`aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2`) | SHA512/256(`"APLANE_GROUP_AUTH_V1"` + leader TxID + uint64_be(follower mask)), once per group per account | 32 bytes | `txn TxID` and the mask computed from the group, under the domain tag in TEAL, on the account's first transaction; the rest carry no signature |
| **Generic LogicSig** | N/A (no signature) | - | TEAL conditions only |

### Implementation Details

**Ed25519** (standard Algorand keys):
```go
// Server signing path (internal/signerapp/signing/execution.go)
messageBytes = append([]byte("TX"), msgpack.Encode(txn)...)
signature = ed25519.Sign(privateKey, messageBytes)
```
The standard Algorand transaction path verifies this signature using the normal native signature rules.

**Falcon-1024 DSA** (post-quantum LogicSig):
```go
// Server signing path (internal/signerapp/signing/execution.go)
txnID := crypto.TransactionID(txn)  // SHA512/256("TX" + msgpack(txn))
messageBytes = txnID[:]             // 32 bytes
signature = falcon.Sign(privateKey, messageBytes)
```

On-chain TEAL verification:
```teal
txn TxID          // Push transaction ID (32 bytes)
arg 0             // Push signature (variable, at most 1,423 bytes)
pushbytes 0x<pubkey> // Push public key (1793 bytes)
falcon_verify     // Verify: returns 1 if valid
```

**Key invariant**: `crypto.TransactionID(txn)` in Go produces the same value as `txn TxID` in TEAL. Both compute SHA512/256 of `"TX"` prefix + msgpack-encoded transaction.

### Why Different Derivations?

- **Ed25519**: Signs full message for SDK compatibility. The Algorand SDK expects signatures over `"TX"` + msgpack.
- **Falcon-1024**: Signs the transaction ID (32 bytes) because:
  1. Falcon signatures are large (up to 1,423 bytes)—signing a 32-byte transaction ID is more efficient than signing the full preimage
  2. TEAL provides `txn TxID` opcode for verification
  3. Because the transaction ID is itself derived from the canonical Algorand transaction encoding, signing the txid still commits to the full transaction contents

### Test Vectors

Representative tests verify message derivation and provider consistency:

```go
// internal/logicsigdsa/dsa_test.go:TestFalcon1024V1Sign
// Signing with a private key is signer-only: lsig/falcon1024/signerops.
sig, err := signerops.New().Sign(priv, message)

// lsig/falcon1024/v1 tests verify that generated TEAL uses txn TxID and
// falcon_verify in the expected order.
```

## Group Signing Flow

The `/sign` endpoint accepts a `GroupSignRequest` containing one or more transactions:

```
┌─────────┐                                         ┌──────────┐
│ apshell │                                         │ apsigner│
└────┬────┘                                         └────┬─────┘
     │                                                   │
     │  POST /sign                                       │
     │  ┌────────────────────────────────────────┐       │
     │  │ GroupSignRequest {                     │       │
     │  │   request_id: "cli-...",               │       │
     │  │   requests: [                          │       │
     │  │     { auth_address, txn_bytes_hex },   │       │
     │  │     { auth_address, txn_bytes_hex },   │       │
     │  │     ...                                │       │
     │  │   ]                                    │       │
     │  │ }                                      │       │
     │  └────────────────────────────────────────┘       │
     │──────────────────────────────────────────────────>│
     │                                                   │
     │                         ┌─────────────────────────┐
     │                         │ Server processing:      │
     │                         │ 1. Decode transactions  │
     │                         │ 2. Validate group       │
     │                         │ 3. Add dummies if needed│
     │                         │ 4. Compute group ID     │
     │                         │ 5. Pool fees            │
     │                         │ 6. Request approval     │
     │                         │ 7. Sign each by type    │
     │                         │ 8. Return signed bytes  │
     │                         └─────────────────────────┘
     │                                                   │
     │  200 OK                                           │
     │  ┌────────────────────────────────────────┐       │
     │  │ GroupSignResponse {                    │       │
     │  │   signed: [                            │       │
     │  │     "<signed_txn_1_hex>",              │       │
     │  │     "<signed_txn_2_hex>",              │       │
     │  │     "<dummy_txn_hex>",  // if needed   │       │
     │  │     ...                                │       │
     │  │   ]                                    │       │
     │  │ }                                      │       │
     │  └────────────────────────────────────────┘       │
     │<──────────────────────────────────────────────────│
     │                                                   │
     │  Submit all signed bytes to algod                 │
     │                                                   │
```

See [HTTP API Contract](#http-api-contract) for the `/sign` request lifecycle, fixed runtime binding, and cancellation semantics.

### Request Format

```go
type GroupSignRequest struct {
    RequestID string        `json:"request_id,omitempty"` // Optional signer request lifecycle ID
    Requests []SignRequest `json:"requests"`
    Batch    *SignBatch    `json:"batch,omitempty"`      // Optional approval label: this request's place in a batch
}

type SignBatch struct {
    Position int `json:"position"` // 1-based
    Count    int `json:"count"`
}

// SignRequest supports three mutually exclusive modes:
// - Sign mode: auth_address + txn_bytes_hex (server signs with its key)
// - Passthrough mode: signed_txn_hex (already signed, included as-is)
// - Foreign mode: txn_bytes_hex without auth_address (context-only; another signer owns this txn)
type SignRequest struct {
    // Sign mode fields
    AuthAddress  string            `json:"auth_address,omitempty"`  // Which key to use for signing
    TxnBytesHex  string            `json:"txn_bytes_hex,omitempty"` // TX + msgpack(txn)
    LsigArgs      map[string]string       `json:"lsig_args,omitempty"`      // Runtime args for generic LSigs
    LsigResources *LogicSigResourceUsage `json:"lsig_resources,omitempty"` // Foreign/passthrough selected-path resources
    PQScheme      string                 `json:"pq_scheme,omitempty"`      // Foreign-only native-PQ scheme hint ("f1"); exclusive with lsig_resources
    AppCallInfo   *AppCallInfo            `json:"app_call_info,omitempty"`  // Optional approval metadata

    // Passthrough mode field
    SignedTxnHex string `json:"signed_txn_hex,omitempty"` // Already-signed txn (msgpack, hex)
}

type AppCallInfo struct {
    Mode   string `json:"mode,omitempty"`   // "raw" or "abi"
    Method string `json:"method,omitempty"` // ABI method signature when available
}
```

### Mode Selection

`/plan` and `/sign` accept three mutually exclusive per-entry modes:

- **Sign** — `auth_address` + `txn_bytes_hex`. The server signs the entry with its key.
- **Passthrough** — `signed_txn_hex`. The entry is already signed elsewhere
  and is preserved byte-for-byte. It requires a pre-formed group ID. A
  passthrough LogicSig also requires `lsig_resources`; the signer checks its
  declared program/argument bytes against the envelope and uses the reviewed
  opcode ceiling for planning.
- **Foreign** — `txn_bytes_hex` without `auth_address`. The entry is part of
  the group for canonicalization, policy context, and approval rendering, but
  is never signed by this signer. Optional `lsig_resources` declares
  `program_bytes`, `argument_bytes`, and `max_opcode_cost` for the foreign
  party's selected LogicSig authorization path.

Both or neither → error. Passthrough and foreign are mutually exclusive within
one request. Passthrough supplies already-signed bytes and preserves them
byte-for-byte; foreign entries are unsigned context and still participate in
decoding, group consistency, approval rendering, and LogicSig-resource math
through `lsig_resources` hints. Foreign mode can be used with ungrouped requests the
server canonicalizes, or with already pre-grouped requests that have sufficient
budget.

Aligning the grammar across `/plan` and `/sign` lets clients send one canonical full-group shape to the signer, have the signer evaluate the entire group for approval and policy context, and still receive signatures only for signer-owned entries. `/plan` returns canonical unsigned transactions; `/sign` signs only signer-owned entries, preserves passthrough entries, and returns `""` for foreign slots.

### Response Format

```go
type GroupSignResponse struct {
    Signed    []string        `json:"signed,omitempty"`    // Signed transactions (msgpack, hex)
    Mutations *MutationReport `json:"mutations,omitempty"` // Server modifications (nil if none)
}

type MutationReport struct {
    DummiesAdded     int    `json:"dummies_added,omitempty"`     // Dummy txns added for LSig resources
    GroupIDChanged   bool   `json:"group_id_changed,omitempty"`  // Group ID was computed/recomputed
    FeesModified     []int  `json:"fees_modified,omitempty"`     // Indices of fee-modified txns (0-based)
    TotalFeesDelta   int    `json:"total_fees_delta,omitempty"`  // Total fee increase (microAlgos)
    OriginalCount    int    `json:"original_count,omitempty"`    // Txns in original request
    FinalCount       int    `json:"final_count,omitempty"`       // Txns in signed response
    PassthroughCount int    `json:"passthrough_count,omitempty"` // Pre-signed txns included as-is
    ForeignCount     int    `json:"foreign_count,omitempty"`     // Foreign txns (not signed by this signer)
    Reason           string `json:"reason,omitempty"`            // e.g., "lsig_budget", "passthrough"
}
```

The `signed[]` slot rules are part of the wire contract; see [Request/Response Shapes](#requestresponse-shapes).

The `Mutations` field provides observability into server modifications:
- **Dummies**: If `dummies_added > 0`, the server added dummy transactions to
  meet LogicSig argument or opcode requirements.
- **Fees**: The `fees_modified` array lists transactions whose fees increased
  to meet the final group's aggregate consensus fee, including transaction
  bases, priced LogicSig program bytes, and native-PQ contributions.
- **Group ID**: If `group_id_changed` is true, the server computed a new group ID for an ungrouped request. Pre-grouped transactions remain immutable; requests that would require dummy insertion into a pre-grouped group are rejected.
- **Passthrough**: If `passthrough_count > 0`, some transactions were pre-signed and included as-is
- **Foreign**: This count is useful on both `/plan` and `/sign`. On `/sign`, foreign entries remain in the request as context-only slots and return `""` in the aligned `signed[]` response.

### `/sign` Processing Pipeline

When apsigner receives a grouped `/sign` request, it processes the group in this order:

1. Validate each request entry by mode.
   - `signed_txn_hex` means passthrough.
   - `auth_address` + `txn_bytes_hex` means sign mode.
   - `txn_bytes_hex` without `auth_address` means foreign mode.
   - Invalid field combinations are rejected before planning starts.

2. Decode all supplied transaction material.
   - Sign and foreign entries decode from `txn_bytes_hex`.
   - Passthrough entries decode from `signed_txn_hex`.
   - Malformed hex, a missing `TX` prefix on `txn_bytes_hex`, invalid msgpack,
     and bytes that are not the canonical encoding of what they decode to
     fail the request with 400.

3. Classify the group and enforce shape rules.
   - All-foreign groups are rejected because the signer has no signer-managed work to perform.
   - Pre-grouped passthrough groups must already have a stable group shape.
   - Requests that mix incompatible grouping assumptions are rejected.

4. Resolve the active consensus profile, calculate LogicSig resources, and
   append dummies if required.
   - This applies to sign-mode entries, foreign entries that provide
     `lsig_resources`, and passthrough LogicSigs whose declaration is required.
   - On v42, only pooled arguments and opcode capacity can require dummies;
     excess program bytes contribute to the group fee instead.
   - If dummy insertion would exceed Algorand's maximum group size, the request is rejected.

5. Pool or adjust fees if required by the finalized group.
   - Fee edits happen on the canonical unsigned transactions before signing.
   - These changes are reported back in `mutations`.

6. Build the canonical group.
   - The server determines the finalized transaction order and computes the
     group ID last, over the dummy-extended, fee-finalized transactions.
   - If the input is already pre-grouped and immutable, the server preserves that shape.
   - If the input is ungrouped, the server computes the canonical grouped form.

7. Run approval and policy evaluation on the finalized group.
   - The signer evaluates the whole group, including foreign context and passthrough entries.
   - Only sign-mode entries are candidates for actual signing by this signer.
   - In a group prompt each sign-mode entry names its `Signing key:`, the
     request's `auth_address`, so a header that counts several keys is
     answered position by position.
   - A passthrough entry names who authorizes it and with what, read from its
     signed bytes: `Authorized by: <address> (<kind>, not verified here)`. The
     address is the envelope's `sgnr` when set (then also "named as the
     sender's authorizer"), else the sender; the kind is a single signature,
     a multisig with its threshold, a native post-quantum signature, a
     LogicSig account or a delegated LogicSig, `NO SIGNATURE`, or `MALFORMED`
     when it carries more than one, or a LogicSig carries more than one
     delegation. A multisig whose keys and threshold make an address other
     than the authorizer's, like a LogicSig whose program address differs,
     names that address. The signer does not check that signature; the
     network does (`txnreview.Authorization`).
   - A foreign entry this signer's records connect to it is shown as such
     (`heldForeignPositions` in `internal/signerapp/signing/held_position.go`). A mixed
     cosigned group is signed in several requests, and each carries the others'
     positions as foreign entries, so the reviewer sees the same group more than once.
     - **What the signer knows.** It knows which keys it holds. It doesn't read the
       chain at this step, so it doesn't know which key authorizes an account now. The
       review says only the first.
     - **A sender whose key the signer holds** is headed `[THIS SIGNER HOLDS THIS
       ACCOUNT'S KEY - not signed in this request]`. The sender comes first: it is
       recognised whatever else the request names.
     - **Its rekey warning** reads the account's rekey-to list, so a listed rekey is
       named as a listed handover, not as a loss of control. This assumes the sender
       hasn't been rekeyed away, as the request that signs it does.
     - **A named authorizer.** On `/sign/component` a context position can name an
       `auth_address` for a sender that is another address. That the sender was rekeyed
       to it is the request's word, so the review reports it and doesn't vouch for it:
       - a `Named authorizer:` line says the signer holds the key and that it isn't
         checked against the chain;
       - when the signer doesn't hold the sender, the entry is headed `[NOT SIGNED IN
         THIS REQUEST - authorizer named by the request]` and counts as foreign;
       - either way the rekey warning takes no rekey-to list.
     - **Any other foreign entry** stays `[FOREIGN - not signing]`.
     - **The group line** counts the two apart: `N not signed in this request: M whose
       key this signer holds, K foreign`.
     - **A stored rekey-to list that doesn't read** is said under the heading, and the
       warning falls back to the unlisted text.
     - **Only the review text changes.** The entry is still not signed here and has no
       policy here; a rekey on it still forces review.
     - **Not recognised:** an entry on `/sign` whose sender was rekeyed to an account
       this signer holds. A foreign entry carries no `auth_address`, so it stays
       `[FOREIGN - not signing]`.

## The `/plan` Endpoint

The `/plan` endpoint provides group building without signing. It performs all the same processing as `/sign` (decoding, dummy calculation, fee pooling, group ID computation) but stops before approval and signing. The signer must be unlocked (key metadata is needed for dummy calculation).

**Use cases:**
- Build finalized canonical groups for plugin `presign-plan` and multi-party signing workflows
- Preview how the server will modify a group (dummies, fees) before committing
- Build finalized groups for multi-party signing workflows

**Request:** `GroupSignRequest`, using the same sign, passthrough, and foreign
modes as `/sign`. Passthrough and foreign remain mutually exclusive (request
validation rejects mixing them) because passthrough requires an immutable
pre-grouped group. Passthrough entries still take part in LogicSig resource and
fee calculation; an immutable group that would need more dummies is rejected.
Foreign requests may be ungrouped, in which case the
server canonicalizes them, or pre-grouped, in which case the server preserves
the shape if no extra dummies are needed.

**Response:** `GroupPlanResponse` — a dedicated type with a `transactions` field containing the finalized unsigned transaction bytes (with dummies, fees, and group ID applied):

```go
type GroupPlanResponse struct {
    Transactions []string        `json:"transactions,omitempty"` // TX-prefixed hex-encoded unsigned txns
    Mutations    *MutationReport `json:"mutations,omitempty"`
}
```

The `Transactions` array maps 1:1 to the finalized group positions. Each entry is a hex-encoded unsigned transaction with the `TX` prefix, ready for signing.

---

## Passthrough Mode (Multi-Party Signing)

Passthrough mode enables multi-party signing scenarios where some transactions in a group are signed by external parties.

### Use Case: Atomic Swap

```
1. Parties agree on group structure:
   [A's Falcon txn, B's Falcon txn, dummy1, dummy2, ...]
   Group ID computed and set on all transactions

2. Party B signs their Falcon transaction + dummies
   Passes to Party A: [A_unsigned, B_signed, dummies_signed]

3. Party A submits to apsigner:
   - A's transaction: Sign mode (auth_address + txn_bytes_hex)
   - B's transaction: Passthrough mode (signed_txn_hex)
   - Dummies: Passthrough mode (signed_txn_hex)

4. apsigner signs A's part, includes B's and dummies as-is
   Returns complete signed group

5. Party A submits to algod
```

### Request Example

```json
{
  "requests": [
    {
      "auth_address": "A_FALCON_ADDR...",
      "txn_bytes_hex": "545800..."
    },
    {
      "signed_txn_hex": "82a3736967..."
    },
    {
      "signed_txn_hex": "82a3736967..."
    }
  ]
}
```

### Constraints

1. **Pre-grouped required**: Passthrough transactions require a pre-set group ID. The server cannot add dummies or modify the group without invalidating existing signatures.

2. **Group structure is fixed**: The server calculates the complete resource
   requirement for a passthrough group but cannot change it. If the declared
   LogicSig resource demand requires more dummies than the immutable group
   already contains, planning rejects before additional signatures are released.

3. **Approval context still applies**: All transactions (including passthrough) still contribute to approval context, warning analysis, and audit visibility. Even though passthrough bytes are not modified, their decoded transaction contents are still part of the reviewed group.

---

## Foreign Mode (Multi-Party Group Building)

Foreign mode enables multi-party signing workflows where the server builds the complete group (dummies, fees, group ID) but does not sign transactions owned by another party.

This same foreign-mode shape is also valid on `/sign`. The distinction between the endpoints is not the request grammar but the side effects:

- `/plan` returns canonical unsigned transactions only
- `/sign` runs approval/signing, signs only local slots, preserves passthrough slots, and returns `""` for foreign slots

That allows clients to move from planning to signing without rewriting the request model.

### Example: Two-Party Foreign-Mode Signing

```
1. Construct the intended multi-party group shape.

2. Plan: One party sends all intended transactions to /plan with any needed
   `lsig_resources` hints for foreign slots.
   The signer returns the finalized canonical group with dummies, fees, and
   group ID.

3. Local sign: Each party signs its own finalized transactions outside the
   server-owned signer.

4. Sign: Each party sends the finalized group to their own /sign,
   using sign mode for owned transactions, foreign mode for unsigned
   transactions owned by the other party, and passthrough only for
   transactions that are already signed.

5. Assemble: Merge outputs if needed and submit the final group.
```

### Request Example

```json
{
  "requests": [
    {
      "auth_address": "ALICE_ADDR...",
      "txn_bytes_hex": "545800..."
    },
    {
      "txn_bytes_hex": "545800...",
      "lsig_resources": {
        "program_bytes": 1800,
        "argument_bytes": 1423,
        "max_opcode_cost": 20000
      }
    }
  ]
}
```

The second entry has `txn_bytes_hex` but no `auth_address` — this is a foreign
transaction. Its optional `lsig_resources` object tells the server the exact
final-program length and reviewed argument/opcode ceilings for the selected
authorization path, enabling consensus-correct dummy and fee calculation.

### Response

`/plan` returns canonical unsigned transactions, not signed placeholders:

```json
{
  "transactions": ["545800...", "545800..."],
  "mutations": {
    "foreign_count": 1,
    "dummies_added": 2,
    "group_id_changed": true
  }
}
```

### Constraints

1. **Cannot mix with passthrough**: Passthrough is already-signed byte
   preservation; foreign is unsigned context that participates in budget math.
   The combined shape is rejected.

2. **All-foreign is rejected by apsigner**: If every entry is foreign (nothing to sign), both `/sign` and `/plan` return 400 because apsigner has no managed signing work to perform.

3. **Policy applies to signer-controlled slots**: Hard policy linting runs only on signer-controlled transactions. Foreign slots are part of planning and approval context, but are not hard-rejected by the signer's policy engine. The `rekey_target_not_valid` signer invariant, which is not policy, judges every position, foreign ones included (see [Request/Response Shapes](#requestresponse-shapes)).

4. **`lsig_resources` is advisory for generic foreign entries**: It is a
   structured selected-path declaration used for dummy and program-fee
   planning. The server trusts the hint. Cosigned mixed-group clients provide
   signer-advertised values so client and server resource calculations stay in
   parity; incorrect hints can cause early pre-grouped rejection or later algod
   failure.

5. **Dummies are returned by this signer unless already supplied**: Dummy
   transactions created during foreign-mode group construction are assembled
   with APlane's embedded dummy LogicSig and returned in the signer's own
   output, not as foreign placeholders. In cosigned mixed groups, dummies may be
   client-created and signed locally, then sent as foreign context to the
   intermediate `/sign` and passthrough to `/sign/assemble`.

See [Mode Selection](#mode-selection) for the full trichotomy. The key
operational difference: passthrough requires a pre-formed group and is
preserved byte-for-byte, while foreign leaves an entry unsigned but visible and
budgeted.

---

## Plugin Group Modes

`groupMode:"presign-plan"` generalizes the mixed-signing shape for plugin-owned
signers whose key material cannot be exported. The plugin emits an unsigned
draft plus `pluginSigners`; apshell sends plugin-owned slots to `/plan` as
foreign entries with `lsig_resources` for LogicSig slots or `pq_scheme` for
native-PQ slots, verifies `/plan` preserved all
original fields except `Group` and `Fee`, calls the plugin's `signTransactions`
callback over the canonical bytes, then submits a `/sign` request with
plugin-signed slots as passthrough and managed slots in sign mode. Apshell
verifies the returned authorization class and observable LogicSig sizes match
the declaration, then retains the declaration on the final passthrough request.
This is the path used when plugin LogicSigs need pooled opcode/byte budget.

`groupMode:"pregrouped-signed"` is the all-plugin signed case. The plugin
returns already-signed, already-grouped bytes; apshell validates the embedded
group ID is self-consistent and submits the exact bytes verbatim. apsigner does
not plan, approve, or sign that group, so local client review is the human gate.

See [ARCH_PLUGINS.md](ARCH_PLUGINS.md) for the plugin group-mode wire contract.

---

## Server Control Flow Trace

The `/sign` endpoint has a single entry point and a single success path.
Product authentication and authorization, method enforcement, runtime
availability, JSON decoding, and empty-requests checks gate the request before any planning starts. The
`SignRequest` entries are then validated per mode (sign, passthrough, foreign)
and decoded — sign and foreign entries from `txn_bytes_hex`, passthrough
entries from `signed_txn_hex`. Decoded transactions are checked for group
consistency, recognized genesis network, transaction bounds (below), overlapping
validity windows, passthrough's pre-grouped requirement, and the presence of at
least one signable entry in the bound product runtime. Dummy calculation runs next
and enforces the maximum group size and pre-grouped immutability; if dummies are
needed for an immutable passthrough/pre-grouped group, it rejects. Otherwise
the planner creates them, adjusts fees, and recomputes the group ID. The finalized group passes through
hard policy linting, forced-review policy, explicit auto-approval, and then
either group-mode or single-transaction operator approval (or the
`user_auto_approve:true` approval shortcut).
Signing dispatches by key type — generic LogicSig, DSA LogicSig (signing the
32-byte transaction ID), native Falcon-1024 (structured authorization into
`SignedTxn.PQsig`), or Ed25519 (signing the `TX`-prefixed msgpack) — then
signs any dummies. The successful response is a `GroupSignResponse` carrying
the aligned `signed` slots plus a `mutations` report. Any failure short-circuits
to a non-2xx `signerapi.ErrorResponse` with `error` and a stable `code`;
`GroupSignResponse` is the success shape only.

**Transaction bounds.** A caller supplies transaction bytes directly, which
bypasses the checks an SDK constructor makes. The signer refuses, with a
`400` and before policy or approval, a transaction the network could never
accept for one of these reasons:

- `LastValid` is before `FirstValid`.
- The validity window, `LastValid - FirstValid`, is longer than `MaxTxnLife`.
- The note is longer than `MaxAbsoluteTxnNoteBytes`. A note above
  `MaxTxnNoteBytes` and within that maximum is valid and pays a per-byte
  surcharge, which fee planning adds.

Where it runs:

- In the planner, shared by `/plan` and `/sign`, beside the network check and
  before any key is looked up.
- On both rotating routes, beside their own network check and before any gate.
  A rotating spend's window is already capped at 100 rounds by its own rule,
  which answers first, so the note limit is the part that acts there.
- In frozen-component validation, after the group's own shape checks and
  before any gate.
- On a cosigner node, in the component gates, after the witness key is found
  and before the invariants and the policy.

Every position is checked, signed here or not, since one member the network
refuses fails the whole group.

The limits are read from the compiled consensus profile fee planning uses
(`lsigresource.CurrentConsensus`), never restated. That profile is one pinned
version for every network. The versions the signer accepts agree on both
limits, and a test holds that; a protocol change to either needs the pin moved.

This is not node validation, and passing it does not mean a transaction will
confirm: that also depends on chain state. The list is short on purpose.
Reproducing every consensus rule would make the signer refuse valid
transactions whenever it lagged a protocol upgrade. Other malformed
transactions, such as an asset with too many decimals or an application call
with too many arguments, are still refused only by the network at submission.

**Cross-slot network parameters.** Multi-transaction groups must target a
single network (identical `GenesisHash` across every transaction) and have
overlapping validity windows (`max FirstValid <= min LastValid`). Any group
that violates either rule is refused with `400` (`bad_request`) and without
auditing a policy refusal, across the planner (`/plan` and `/sign`),
frozen-component validation, and cosigner component gates (immediately after
transaction bounds, ahead of signer invariants, policy evaluation, and
external checks).

See `internal/signerapp/daemon/http_handlers_signing.go`'s `handleSign` for the dispatch
implementation, and `internal/signerapp/signing/planner.go` and
`internal/signerapp/signing/execution.go` for the planning and per-key
signing logic it drives.

### Branch Summary

| Category | Description |
|----------|-------------|
| Input validation | Identity, runtime availability, decode, format, network, consistency, passthrough/foreign checks |
| Policy and reviewability | Hard constraints, forced review, and explicit auto-approval before operator default; unsupported approval surfaces fail closed |
| Human approval | Group vs single txn, each using apadmin approval unless policy/`user_auto_approve:true` bypasses it |
| Signing | Generic LSig, DSA LSig, native Falcon-1024, Ed25519 |
| Failure shape | non-2xx `ErrorResponse{error, code}` |
| Success shape | `GroupSignResponse{Signed: [...], Mutations: {...}}` |

---

## Server-Side Processing by Key Type

When the server processes each transaction, it determines the signing method
based on the key type for `auth_address`. Product authentication binds the
request to the one `default` runtime; it does not select a runtime from caller
input. Key lookups then use that bound runtime.

### 1. Ed25519 Signing

Native single-signature Algorand signing places the Ed25519 signature in `SignedTxn.Sig`.

```
Server receives: { auth_address, txn_bytes_hex }
                          │
                          ▼
              ┌───────────────────────┐
              │ 1. Load private key   │
              │ 2. Key type:          │
              │    native.ed25519     │
              │ 3. Sign full txn bytes│
              │    (TX + msgpack)     │
              │ 4. Build SignedTxn {  │
              │      Txn: <txn>       │
              │      Sig: <64 bytes>  │
              │    }                  │
              │ 5. Return msgpack     │
              └───────────────────────┘
                          │
                          ▼
              Returns: msgpack(SignedTxn)
```

| Aspect | Value |
|--------|-------|
| Message signed | Full transaction bytes (`TX` + msgpack) |
| Signature size | 64 bytes |
| Signature location | `SignedTxn.Sig` |

#### Native Falcon-1024 Authorization

A `native.falcon1024` key (`authorization_kind:"native_pq"`) has no LogicSig
bytecode. The signer calls the provider's structured transaction authorizer,
which signs the `TX`-prefixed msgpack with Falcon-1024 and returns a
`SignedTxn` whose top-level `PQsig` carries the scheme (`f1`), address salt,
public key, and signature. The signer independently validates that envelope
before returning it.

| Aspect | Value |
|--------|-------|
| Message signed | Full transaction bytes (`TX` + msgpack) |
| Signature size | variable, at most 1,538 bytes |
| Signature location | `SignedTxn.PQsig` |
| Dummies | None; contributes native-PQ fee units (see [Native Falcon Authorization And Consensus Resources](#native-falcon-authorization-and-consensus-resources)) |

### 2. LogicSig DSA Signing (e.g., Falcon-1024)

Post-quantum signatures implemented via TEAL programs. The cryptographic signature goes in `LogicSig.Args[0]`.

```
Server receives: { auth_address, txn_bytes_hex }
                          │
                          ▼
              ┌───────────────────────┐
              │ 1. Load private key   │
              │ 2. Key type: falcon   │
              │ 3. Compute txn ID     │
              │    (32 bytes)         │
              │ 4. Sign txn ID with   │
              │    Falcon-1024        │
              │ 5. Load TEAL bytecode │
              │ 6. Build SignedTxn {  │
              │      Txn: <txn>       │
              │      Lsig: {          │
              │        Logic: <teal>  │
              │        Args: [<sig>]  │
              │      }                │
              │    }                  │
              │ 7. Return msgpack     │
              └───────────────────────┘
                          │
                          ▼
              Returns: msgpack(SignedTxn)
```

| Aspect | Value |
|--------|-------|
| Message signed | 32-byte transaction ID |
| Signature size | variable, at most 1,423 bytes (Falcon-1024) |
| Signature location | `LogicSig.Args[0]` |
| TEAL verifier | Embedded in `LogicSig.Logic` |

The TEAL verifier program:
1. Extracts signature from `Args[0]`
2. Computes transaction ID
3. Verifies signature against embedded public key
4. Returns 1 (approve) or 0 (reject)

#### Group-signing LogicSig DSA

A key for which `lsigprovider.AuthorizesGroups` reports true
(`aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2`, whose plain host answers
from its base) signs once per group per account (`internal/groupauth`). While the
group is finalized, `group_auth.go::planGroupAuthorization` gives each slot of
such a key a role: the account's first transaction in the group is the leader,
and the later ones are followers. The leader is sized on its path, carrying the
signature. A follower is sized on its path less the base signature slots
(`planner_runtime.go::logicSigUsage`), under the account's follower ceiling. The
executor signs `groupauth.Message(leader TxID, follower mask)` once on the
leader (its `TxID` commits to the group ID and sender when grouped, and to the
single transaction when ungrouped). Each follower gets the program with its base
signature slots empty and the proofs of its own per-transaction checks, so an
overlay or bounded account's rules hold on every transaction.

The follower mask has a bit for each later position from the sender, and the
leader's program computes it from the group. The signer builds it from the
positions the approval gates judged instead (`follower_mask.go::approvedFollowerMask`).
Each gate reports the positions it judged: the signer invariants those they
were run over and passed (`invariant_gate.go::rejectSignerInvariants`), and the
policy each slot it evaluated (`policyeval.Verdict.Judged`). `runApprovalGates`
keeps the positions both report, each with the key whose policy judged it
(`gate.go::judgedAuthorizers`), and the approval binding keeps them. Both
gates are run over the same slots, so the intersection is a consistency
check; a gate ever run over fewer leaves the rest out of the masks. The mask
holds the judged positions after the leader, under the leader's key, from its
sender. `/sign` and the base component path build every leader's mask after
the approval binding check and before key use opens
(`Service.approvedFollowerMasks`). They refuse a leader the gates didn't judge
under its key, a plan with no approval decision, and, layered, a mask that
leaves out a later transaction from the sender (`checkFollowerMask`). The
refusal is an internal error and a `SIGN_FAILED` whose reason begins
`coverage_fault:`, written whatever happens to the session afterwards. The
executor and `signBaseComponents` take the masks, and refuse a leader without
one rather than sign over an empty mask (`leaderFollowerMask`). If the same-sender rule below ever broke and that check
with it, the chain would refuse the signature.
`test/arch/follower_mask_provenance_test.go` confines every reference to
`groupauth.Message` and the cosigner's `message.Message` to reviewed sites. It
reads names, not data flow: it makes a new signing path a reviewed change, and
does not prove what a listed site passes.

The leader's signature reaches every transaction its sender sends in the group,
since LogicSigs sit outside every transaction ID and the group ID, and anyone can
attach the public program to one after the group leaves the signer. So planning
refuses, with 400 and before policy, a group in which a transaction from the
sender is a `foreign` or `passthrough` slot, names another authorizer, or carries
`lsig_args`. It also refuses a rekey or close-out of the sender before its last
transaction, which the program would refuse on chain. The frozen-component check
plans held positions the same way, so `/plan` and `/sign/component` agree on the
dummies. `sign_boundary.tla` (GA1) and `signer_invariants.tla` (SI8) model the
rule. The approval binding covers each slot's role, leader or follower
(`approval_binding.go::approvalDigest`).

`/keys` publishes no follower sizing: `logic_sig_resources` has the path cells
only. A client that passes another signer's group-signing account to `/plan` or
`/sign` as `foreign` slots, with `lsig_resources` from that signer's `/keys`,
sizes every one of the account's transactions as a leader carrying a whole
signature. A v2 signature's arguments are pooled at 1,000 bytes per transaction,
up to 16,000 in a group of 16. Two such transactions take nearly all of it
(15,480 bytes for leanSPHINCS, 15,712 for SLH-DSA), and a group with three is
refused as too large, though the signer holding the account would fit them. Sign
such a group on the signer that holds the account, which sizes the followers
itself. A cosigned account's group is not affected: its base components report
each target's planned `lsig_resources`, which the client forwards.

### 3. Generic LogicSig (e.g., HTLC)

TEAL programs that authorize transactions without cryptographic signatures. Authorization is purely through TEAL evaluation.

```
Server receives: { auth_address, txn_bytes_hex, lsig_args }
                          │
                          ▼
              ┌───────────────────────┐
              │ 1. Load key file      │
              │ 2. Key type: htlc     │
              │ 3. NO CRYPTOGRAPHIC   │
              │    SIGNING            │
              │ 4. Load TEAL bytecode │
              │ 5. Order runtime args │
              │    per stored schema  │
              │ 6. Build SignedTxn {  │
              │      Txn: <txn>       │
              │      Lsig: {          │
              │        Logic: <teal>  │
              │        Args: [<args>] │
              │      }                │
              │    }                  │
              │ 7. Return msgpack     │
              └───────────────────────┘
                          │
                          ▼
              Returns: msgpack(SignedTxn)
```

| Aspect | Value |
|--------|-------|
| Message signed | N/A (no signing) |
| Authorization | TEAL program logic only |
| Runtime args | Client sends by name, server orders |

#### Runtime Args

Generic LogicSigs may require runtime arguments, such as a preimage for a
Hash Time-Locked Contract (HTLC). The client sends args **by name**, and the
server orders them according to the runtime-arg schema stored in the key file
at generation time:

**Client sends:**
```json
{
  "auth_address": "ABC123...",
  "txn_bytes_hex": "...",
  "lsig_args": {
    "preimage": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  }
}
```

**Server uses the stored key-file schema to order args for `LogicSig.Args`.**
The live template is not consulted at sign time.

An argument's stored `byte_length` or `max_size` is what the key's LogicSig
resource profile counts for it. An argument that declares neither counts as 0
bytes in the profile `/keys` publishes. When the signer plans a request for
such a key, it adds the size of the value the request sends, so the dummy
count covers the argument actually sent. If such an argument is required and
the request leaves it out, planning refuses the request with 400 (`missing
required arg: <name>`, the message signing gives). This applies to `/plan`,
`/sign`, and a held contextual position on `/sign/component`. A plan made
without the value would be too small for the group that `/sign` later
receives with it. An optional argument left out counts as 0 bytes. Signing
still refuses any argument over the network's 4096-byte limit.

`lsig_args` is for a key that runs a program. A sign-mode position whose key
type is native (`native.ed25519` or `native.falcon1024`, a key that signs the
transaction itself; the authorization kind its registered metadata declares,
as `/keytypes` reports it) and that carries `lsig_args` is refused with 400
(`transaction N: lsig_args were given for <address>, whose <key type> key is
native and takes no LogicSig arguments`, N counted from 1), before planning,
policy or approval, on `/plan`, `/sign`, and a held contextual position on
`/sign/component`. Before, the arguments were dropped without a word. Every
key type now refuses an argument it does not take. The key type alone decides,
so a native key is refused whether or not its metadata entry is present.

apshell places a command's arguments by the sending account, as the user
addresses them (`arg:<name>=<value>` for every transaction,
`arg:<account>:<name>=<value>` for one account's; see
[USER_COMMANDS.md](USER_COMMANDS.md#logicsig-arguments)), and never by what a
key declares. An argument given for every transaction of a group with a
native position reaches that position, and this refusal names it.

---

## Dummy Transactions and Fee Pooling

Post-quantum signatures (e.g., Falcon up to 1,423 bytes) exceed Algorand's 1,000-byte LogicSig argument allowance per transaction. The server automatically adds dummy transactions when the active consensus resource rules require them.

### How It Works

1. Server analyzes transactions to identify LogicSig DSA signers
2. Resolves the selected path's program, argument, and opcode resources.
3. Solves the smallest consensus-valid group and creates required resource
   dummy self-payments.
4. Computes one aggregate fee requirement across the final group, checks that
   the caller's fees cover the caller's own transactions, and adds the
   signer's authorization charge on top, only to mutable signer slots. A
   caller surplus is never spent on the charge; see
   [Fee Ownership](FEE_HANDLING.md#fee-ownership).
5. Computes the group ID across the fee-finalized transactions.
6. Approves, signs, and returns the complete group.

### Example

For one Falcon transaction planned at the 1,423-byte signature ceiling under
v42:

- the individual argument allowance is 1,000 bytes;
- argument pooling therefore applies;
- the group must contain at least two transactions;
- program bytes are priced only if the final group's free program pool is
  insufficient; and
- the opcode ceiling must also fit `2 * 20,000`.

The server returns 2 signed transactions: the main transaction + 1 dummy.

### Native Falcon Authorization And Consensus Resources

Native Falcon authorization occupies top-level `SignedTxn.PQsig`, never
`SignedTxn.Sig` or `SignedTxn.Lsig`, and contributes `2e6` fixed-point fee
units in addition to the transaction's ordinary `1e6` base factor. This
APlane release supports exactly v42 and v43; clients reject an
algod that reports any other contract before constructing transactions and
refresh the check before executable signing or submission workflows.
The signer derives this authorization budget from local key metadata or a
passthrough `PQsig`. An unsigned foreign native-PQ slot in `/plan` or `/sign`
declares `pq_scheme: "f1"`, and a passthrough LogicSig declares
`lsig_resources`; [Request/Response Shapes](#requestresponse-shapes) specifies
both hints and how the signer checks them.

LogicSig program sizing and native-PQ contributions are consensus-defined.
This release compiles the authorization/resource contract shared by v42 and v43
into the signer. V43 changes account close-out eligibility, not these rules.
`internal/lsigresource` owns that closed consensus profile and the pure
fixed-point group/resource solver. `internal/signerapp/signing` selects and
validates per-slot authorization usages, invokes the solver, and applies its
resource result to canonical group and fee planning.

`/plan` and `/sign` never query a per-network algod. The client owns ordinary
transaction fee selection through its algod SuggestedParams response and
validates that response against the explicit v42/v43 allowlist.
First-party planning and executable workflows refresh this check before asking
apsigner to plan, releasing signatures, or submitting, including JavaScript
`plan()`, prebuilt transaction signing, plugin pre-sign callbacks, cosigned
signing, and verbatim pregrouped
submission/simulation. The apsigner `/plan` endpoint itself remains independent
of a client algod.
The signer rejects an ordinary fee deficit, then adds only authorization-
induced requirements: resource-dummy base fees, priced LogicSig program bytes,
and native-PQ contributions. It adds them on top of the caller's fees, never
out of a caller surplus, which may be paying for inner transactions. The signer's separately configured compile algod
remains responsible only for template compilation/simulation workflows.

### Server Modification Behavior

The server may modify transactions (add dummies, adjust fees, compute group ID) depending on the input format and whether large LogicSigs are involved:

| Input | Needs more resources/fees? | Dummies Added | Fees Modified | Group ID Modified |
|-------|-------------|---------------|---------------|-------------------|
| Single ungrouped txn | No | No | No | No (stays empty) |
| Single ungrouped txn | Yes | Yes | Yes | Yes (new group ID) |
| Single pre-grouped txn | No | No | No | No (preserved) |
| Single pre-grouped txn | Yes | **Rejected** | **Rejected** | **Rejected** |
| Multiple ungrouped txns | No | No | No | Yes (computed) |
| Multiple ungrouped txns | Yes | Yes | Yes | Yes (computed) |
| Multiple pre-grouped txns | No | No | No | No (preserved) |
| Multiple pre-grouped txns | Yes | **Rejected** | **Rejected** | **Rejected** |

**Pre-grouped transactions are immutable.** If they require additional dummies
or fees, the request is rejected — the client must submit ungrouped transactions
instead so the server can canonicalize the group. Pre-grouped groups are only
accepted if they already have sufficient LogicSig resources and aggregate fee.

**A single pre-grouped transaction** carries the group ID of a group of one,
computed over itself alone. `/sign` and `/plan` accept it: they check the
claimed ID against the transaction and treat it as immutable, and the network
accepts it too. Every reader of a frozen group refuses a single transaction
with any group ID: `/sign/component`, `/sign/assemble`, `/sign/rotating/sign`,
and the cosigned and rotating client flows. Such a transaction can therefore
go through `/sign` only. The signer never produces one: `/plan` assigns a group
ID only to two or more transactions.

### Modified Transaction Consistency

When transactions are modified (fees adjusted, group ID computed), the **modified transaction data** is used consistently throughout the approval flow:

- **Approval UI**: Displays the actual fees and group ID that will be signed
- **Policy violations**: Fee thresholds checked against actual (adjusted) fees

This ensures operators approve exactly what will be signed, and policy rules evaluate the actual transaction data rather than the original request.

The signer also enforces it. Before the approval gates run, it hashes what they
judge: every transaction of the final group, the bytes of each passthrough
slot, which slots are foreign, the key that signs each request and the
LogicSig arguments it signs with, and for a rotating spend the stage that
signs, the stage it hands the account to and that stage's address (for
`/sign/component`, the frozen group bytes, the component key, and each
target's transaction ID and message). Immediately before signing, each signing
path recomputes the hash and refuses with an internal error on any difference,
so nothing between approval and signing can change what is signed.

When modifications occur, the approval UI displays an explicit banner, in the
single-transaction prompt as in the group prompt:
```
[MODIFIED BY SERVER]
  • Added 1 dummy transaction(s) for LogicSig arguments/opcode budget
  • Group fee adjustment: +3001 microAlgos across transaction(s) [1]
  • Required LogicSig program contribution: about 1 microAlgos (5 charged byte(s))
  • Required native Falcon-1024 contribution: 2000 microAlgos
  • Group ID recomputed
```
The adjustment is the exact amount added. The contributions say what it is
for; each is rounded up to a whole microAlgo on its own while the adjustment
rounds the group's total once, so they need not add up to it, and the program
contribution, usually a fraction of a microAlgo per byte, is given as
approximate. A group whose fees already pay the requirement shows
`[FEE REQUIREMENT COVERED BY EXISTING FEES]` with the contributions.

A `/sign/component` request checks a frozen group and changes nothing, and so
does `/sign/rotating/sign`, which verifies the group `/sign/rotating/prepare`
built byte for byte. Their prompts say so instead of claiming changes they did
not make:
```
[FROZEN GROUP: checked as sent, not changed by this request]
  • 1 dummy transaction(s) for LogicSig arguments/opcode budget
  • 1030 microAlgos of fee added when the spend was prepared
  • Required LogicSig program contribution: about 30 microAlgos (300 charged byte(s))
  • The fees shown already include these; this request adds no dummies or fees
```
The added-fee line is what `/sign/rotating/prepare` added on top of the
client's fee for the authorization charge, so the operator can tell the two
apart. It is worded as done earlier, not as the planning prompt's "Group fee
adjustment", because this request changes nothing. A `/sign/component` group
is never raised and has no such line. A frozen request of one transaction with no dummies reads
`[FROZEN TRANSACTION: checked as sent, not changed by this request]` instead.

### Relevant Policy Parameters

The following runtime and policy settings affect server behavior. Policy
settings live in the selected generation's policy documents, in the v1 format
specified in [ARCH_POLICY.md](ARCH_POLICY.md#the-boundary): the node default
(`default.json`) or the signing key's own document
(`policies/<selector>.json`), whichever governs the key. Every policy field
below is required in each document; the "Shipped default" column is the value
in the embedded signer default a fresh store starts from.

| Setting | Source | Shipped default | Description |
|---------|--------|-----------------|-------------|
| `user_auto_approve` | `identities/default/config.yaml` | `false` | Sign non-rejected requests without TUI confirmation, including policy review requirements. |
| `transaction_types` | policy document (default or the key's own file) | `{"*": "allow"}` | Per-type verdict evaluated before every other rule: `reject` is a hard rejection, `review` forces operator review, `allow` continues to the rules below; `*` covers every type not named. |
| `rekeys` | policy document (default or the key's own file) | `reject_foreign_rekey` | The signer's rekey rejection, before approval: `reject_all_rekeys` rejects every non-zero `RekeyTo`, `reject_foreign_rekey` one whose target the current signer does not hold and that is not on the signing account's own rekey-to list, `allow_rekeys` none. What passes goes on to review and `user_auto_approve`. The signer's own rotation rekeys are never rejected. |
| `reject_close_remainder` | policy document (default or the key's own file) | `false` | Reject txns with non-zero `CloseRemainderTo` before approval. |
| `reject_asset_close` | policy document (default or the key's own file) | `false` | Reject txns with non-zero `AssetCloseTo` before approval. |
| `reject_clawback` | policy document (default or the key's own file) | `false` | Reject ASA clawback txns using `AssetSender` before approval. |
| `always_review_warnings` | policy document (default or the key's own file) | `true` | Require review for warning-level findings; User Auto-Approve satisfies it without a prompt. |
| `auto_approve_self_noop_transfer` | policy document (default or the key's own file) | `false` | Auto-approve a single 0 ALGO payment to self or 0-unit ASA transfer to self only when it has no caller-provided group, no passthrough/foreign slots, no rekey, no close remainder, no asset close, no clawback sender, no note, no lease, and normalized fee is at most 1000 microAlgos. Signer-generated LogicSig-budget dummies are allowed only when they exactly match APlane's dummy transaction shape and fee adjustment. |
| `max_fee_microalgos` | policy document (default or the key's own file) | `"0"` (no cap) | Reject txns whose fee exceeds the raw microAlgo ceiling. |
| `limits` | policy document (default or the key's own file) | none | Optional per-network, per-asset `review_above` (force review) and `reject_above` (reject) thresholds for ALGO payments (microAlgos) and ASA transfers (base units), as decimal strings keyed by `algo` or `asa:<id>`. |
| `transfer_policy` | policy document (default or the key's own file) | one `self-transfer` route; `on_no_route`, `close_on_no_route`, and `clawback_on_no_route` all `operator_default` | Route table for direct `pay` and `axfer` movements and the verdict for a movement no route covers. |

Signing behavior is governed by hard-reject safety policy, warnings, and approval.

---

## Policy and Approval

For the canonical current policy verdict model, see
[ARCH_POLICY.md](ARCH_POLICY.md). This section focuses on transaction-flow
consequences.

Signing resolves the policy per signing key (the key's own document, or the
node default) from one snapshot captured when the request's signing service
is built, then uses:

- the transaction-type verdict (`transaction_types`) first: `reject` is a
  hard rejection and `review` forces review, both as `transaction_type:<type>`,
- hard-reject signer safety policy before approval,
- forced-review policy before auto-approval,
- explicit auto-approval policy for narrow low-risk requests,
- warning analysis for operator-visible risk surfacing: rekey, close-out,
  asset close, clawback, application delete, clear-state, or update, asset
  reconfigure or destroy, asset freeze or unfreeze, a payment of ALGO to the
  zero address, and unusually high fees; and, for the request as a whole,
  two different accounts in it that look alike (shown, never a policy input);
  under `always_review_warnings` these force review on the signer's own legs,
  and a warning on a passthrough or foreign leg forces review regardless; a
  rotating account's rekey to the next stage the signer derived itself is a
  protocol rekey and is not a finding, and a rekey to an address on the
  account's own rekey-to list is still one, named as a handover,
- human approval or `user_auto_approve:true` for requests that are not auto-rejected or explicitly policy-approved, including matched review rules.

| Request Type | Warning / Review Surface | Human Approval |
|--------------|--------------------------|----------------|
| Single txn | Transaction warnings | Txn-level: `user_auto_approve:true` or TUI |
| Group (2+ txns in client request) | Group context and aggregated warnings | Group-level only: `user_auto_approve:true` or TUI |

**Key points**:
- "Group" means 2+ transactions in client request (server-added dummies don't change this)
- Groups never undergo per-transaction human approval
- hard-reject safety policy can block a request before approval
- `user_auto_approve:true` satisfies all signer review requirements without human approval; hard rejections still apply
- explicit auto-approval policy never bypasses hard-reject safety policy
- warning analysis informs approval, but remains separate from the hard-reject layer
- a request signs only in the session it began in: the daemon records the
  session generation (`LockGeneration`) when it builds the request's
  signing service, before it takes the request's key session, and every
  unlocked check of the request, the one after approval included, asks
  whether the signer is still unlocked in that session
  (`productruntime.Runtime.IsUnlockedIn`). A recovery and a reconcile while
  a request waits for approval end that session, and the request answers
  `locked` instead of signing on a plan made before them; the client sends
  it again. A lock ends the wait the same way.

### Approval Text Is Escaped

Much of an approval prompt is text the signer did not write: an asset's name,
unit and URL, a transaction's genesis ID, an ABI method label, an auth
address from the request. A prompt that showed it as it is would let a
client, or an asset's issuer, clear the operator's screen, move the cursor
back over lines already printed, start a line of its own, or reorder text
with a bidirectional control. So:

- the transaction description (`internal/txnreview`) escapes every
  free-form string where it shows it, so none can start a line of its own,
  and shows a note, an app argument or a box name quoted or as hex;
- `requestSigningApproval` (`internal/signerapp/signing/approval.go`), the
  one path by which a signing prompt reaches the operator, escapes the whole
  prompt (description, addresses, policy warnings and the review the
  description is printed from) with `internal/termsafe`, keeping only
  newlines and tabs;
- everything the signing service prints to the daemon's console (which
  apconsole shows in a pane) goes through `consoleOf`
  (`internal/signerapp/signing/console.go`), which escapes it with
  `termsafe.Lines`: control characters show escaped, newlines and tabs are
  kept, so the description prints as the lines it is. A value printed within
  one line is also escaped with `termsafe.Line` where it is printed, newline
  included, so it cannot start a line the signer did not write: the
  client-chosen transaction type in a policy rejection, in the review
  banner's rule ID and in a reviewability block, and the request ID in the
  approval wait line;
- apadmin and apapprover escape a request again where they decode it
  (`protocol.SignRequestMessage.TerminalSafe`), so a missed path on the
  signer still can't reach the terminal.

An escaped character is shown as its Go escape (`\x1b`, `\r`, `\u202e`), so
the operator sees that it was there.

### Chain State in the Review

Once a request is to be put to an operator, after every gate, the approval
service reads each of the review's accounts from the signer's node
(`addChainState` in `internal/signerapp/signing/review_chain.go`, through
`chainread.Reader.ReadAccounts`) and adds its ALGO balance to the review. A
request that `user_auto_approve` answers, policy rejects, or reviewability
blocks reads nothing.

The same read gives each account's authorizer. It is not shown; it only
settles whether the review calls the account signable, by the rule apshell's
account list uses (`cache.IsAccountSignable`): a rotating account the signer
holds is signable at any stage, and any other account only when the signer
holds an aplane key for its authorizer that is not a rotating account's: a
rotating key signs for its own account alone. apshell's rule also asks for an
authorization kind it knows, which every key a signer holds for an
authorizer has. Until the chain is read, or where it
can't be, an account the signer holds or the request signs for is signable.

The node is chosen from the genesis hash and checked as the rotating flow's
is. The read has its own deadline (2s), apart from the operator's approval
wait. A node that is not configured, fails, or does not answer in time
leaves the review saying why, and the prompt is sent all the same.

What the node says is shown and decides nothing: no gate, policy rule or
auto-approval reads it, so every decision stays a function of the request and
the signer's own state, and `appolicy try`/`test` reproduce it. It changes
only how a close-out reads (`closeTarget` in `review_chain.go`,
`Review.MarkCloseTargets` in `internal/txnreview`). A close-out, ALGO or ASA,
is critical unless the read shows the balance goes to a signable account
whose authorizer's key is a valid rekey target, one that can authorize
another account. Such a close-out says "another signable address" and is a
warning. One to an account the read shows is not signable says "a
non-signable address" and stays critical. Every other close-out keeps
"another address" and stays critical, though the accounts list may call its
target signable:
- a target the node was not asked about, did not report, or could not be
  read for: an account the signer holds may have been rekeyed away, and one
  it does not hold rekeyed to a key it does;
- a held rotating account, whose key signs on one network the review does
  not know;
- an account whose authorizer's key is not a valid rekey target, such as a
  generic LogicSig, whose program decides what it signs.

The read is of the accounts as they stand before the request runs. A group
that rekeys a close-out's target elsewhere carries that rekey's own critical
warning. A plan carries the invalid rekey targets of its key snapshot
whatever the group does, since both a rekey's warning and a close-out's read
them.
The description ends with the same accounts, so apapprover shows what
apadmin draws. The daemon's console copy of the description is printed
before the read and has no accounts. The node's operator learns which
accounts each reviewed request touches.

### Approval Waits and Cancellation

Signing approval timeout is the product-runtime `approval_wait` value,
defaulting to 4 minutes.

For HTTP `/sign`, request context cancellation cancels queued or pending manual
approval waits when the cancellation reaches apsigner. Clients that need
reliable prompt dismissal across tunnels or other transports should also send
`POST /sign/cancel` with the same `request_id` from a fresh request context.
Canceled approval requests are removed from the coordinator and must not be
delivered later as stale prompts. If the request was already sent to an admin
client, apsigner sends a best-effort `sign_request_canceled` notification with
reason `client_canceled` so the client can dismiss the prompt. Approval timeout
also removes the request and sends `sign_request_canceled` with reason
`timeout`. Both are distinct from operator rejection; the current HTTP mapping
is service unavailable. An unknown or no-longer-live `request_id` returns
`not_found`. Request IDs are not scoped per principal: the lookup is global
across authenticated clients. `/sign/cancel` request and
response shapes and the `canceled`/`not_found` states are in
[Sign Cancellation Semantics](#sign-cancellation-semantics).

When the signer's session ends (a lock, an entry into recovery from unlocked,
the start of store maintenance, or an unlock that lost to a lock), the product
runtime ends every approval wait in flight
(`Coordinator.EndSessionSignRequests`), a lock first of all, before it waits
for key users. The coordinator counts session ends: the prompt on screen is
answered as withdrawn and dismissed with reason `session_ended`, requests
queued behind it stop waiting and are never shown, and a request registered
in the ended session (`BeginSignRequest`) that asks for approval later is
refused, and so is one sent without a `request_id`. A request from the ended
session cannot sign afterwards (past its approval, the session check refuses
it), so none is left looking approvable. Such a request answers `locked` ("the signer's
session ended while the request waited for approval; send it again") and is
audited as `approval_withdrawn_session_ended`, not as an operator rejection.
A session end cancels no request's context. A request that is still planning,
or waiting at its gates, meets the session check and answers `locked`. Every
signing and assembly path past its gates and approval — rotating sign, ordinary
`/sign`, base and cosigner-role `/sign/component`, and `/sign/assemble`
— registers a key use (`KeyUseContext`) for its post-approval key load and use
(never spanning operator approval wait) and releases it once loaded key
material is zeroed and before any blocking audit write:

- A lock, the start of store maintenance, or an unlock that lost to a lock
  cancels every registered key use and waits for each to zero its loaded key
  material and release before clearing the key session and keyring. Any signing
  or assembly request whose key use was canceled withholds its signatures and
  answers `locked` (on `/sign` and base `/sign/component`, an approved
  request stopped before `SIGN_APPROVED` is audited as
  `session_ended_after_approval`). After releasing its key use, every route
  makes a final session check before returning: for audited signing paths
  (`/sign`, base and cosigner `/sign/component`, and rotating sign)
  that check runs after `SIGN_APPROVED` is written, withholding the signatures
  and recording a countermanding `SIGN_FAILED` (`LogSignWithheld`) if the
  session ended during the audit write; for `/sign/assemble` it runs directly
  after the key use ends.
- An entry into recovery keeps the keyring, cancels every registered key use,
  and stops the key session with recovery's view, which holds no keys. Any
  signing or assembly request whose key use is canceled, whose next key load
  hits the stopped session, or whose post-release check sees that the session
  it began in ended withholds its signatures and answers `locked`.

A session end that comes after an operator answered overrides an approval,
which could no longer sign, but not a rejection, which is recorded as the
operator's. One refused at the check after its gates and
approval passed is audited as `session_ended_after_approval`. A request sent
again under the same ID belongs to the new session and is handled as new.
Only the signer withdraws a request; an operator's rejection stays a
rejection whatever reason text it carries.

When the apadmin session a prompt was shown to disconnects, or another
session displaces it, before answering, the coordinator withdraws that prompt
(`FailAllPendingRequests`, reason `approver_disconnected` or
`approver_displaced`): nobody rejected the request. It answers `unavailable`,
as a request that finds no apadmin connected does, with a message that names
the disconnect or the replacement, and is audited as
`approval_withdrawn_apadmin_disconnected` or
`approval_withdrawn_apadmin_displaced`.
Requests queued behind it are not withdrawn: they are shown to the next
session, or fail because none is connected. A displacement promotes the
replacement before it withdraws, so a request shown to the replacement in that
moment is withdrawn too, and reported as displaced. A disconnect that also locks the
signer (`lock_on_disconnect`) ends the session too, and a request that sees
the session end first answers `locked` as above.

---

## Client Usage

### Simple Flow (Recommended)

```go
// Build transactions with suggested params
txns := []types.Transaction{txn1, txn2, ...}

// Sign and submit via /sign endpoint
// Server handles dummies, fees, grouping, and signing
txIDs, submittedTxns, err := clientsign.SignAndSubmitViaGroup(
    txns,
    authCache,
    signerClient,
    algodClient,
    clientsign.SubmitOptions{
        WaitForConfirmation: waitForConfirmation,
        Verbose:             verbose,
        LsigArgsMap:         lsigArgsMap, // one map per position; nil if none
    },
)
```

### Manual Flow

```go
// Build requests
requests := []signerapi.SignRequest{
    {
        AuthAddress: "ABC123...",
        TxnBytesHex: hex.EncodeToString(append([]byte("TX"), msgpack.Encode(txn)...)),
    },
}

// Send to server
resp, err := signerClient.RequestGroupSignWithContext(ctx, requests)

// After checking the response, decode every nonempty slot and submit the group once.
var groupBytes []byte
for _, hexStr := range resp.Signed {
    signedBytes, err := hex.DecodeString(hexStr)
    if err != nil || len(signedBytes) == 0 { /* abort incomplete/invalid group */ }
    groupBytes = append(groupBytes, signedBytes...)
}
_, err = algodClient.SendRawTransaction(groupBytes).Do(ctx)
```

---

## How the Server Derives What to Sign

The server looks up the key type for `auth_address` and derives the message to sign:

| Key Type | Message to Sign | Rationale |
|----------|-----------------|-----------|
| `native.ed25519` | Full transaction bytes (`TX` + msgpack) | Standard Algorand Ed25519 signing |
| `native.falcon1024` | Full transaction bytes (`TX` + msgpack) | Native Falcon-1024 authorization into `SignedTxn.PQsig` |
| `aplane.falcon1024.v1` (or other DSA) | 32-byte transaction ID | LogicSig DSA schemes sign the transaction ID |
| `aplane.htlc.v1` (or other generic) | N/A (no signing) | Generic LogicSigs don't need signatures |

This design achieves **true client key-type agnosticism**: clients send transaction bytes rather than cryptographic signing preimages.
They still route on advertised signing flows and resource metadata.

---

## Bounded-Cosigner Flow

For inventory rows with `signing_flow: cosigned2`, paths outside
`host.cosigner.required_on` (a rekey-only account's spends and Corridor
`only_these` listed rekeys) may be signed directly through ordinary `/sign`
when none of the account's transactions in the group needs the cosigner. When
one does (or when using `cosigned2` uniformly), every transaction from that
sender in the group is a base target, those outside `required_on` included,
and the client must:

1. call `POST /plan` to freeze canonical bytes, dummies, fees, and group ID;
2. call `POST /sign/component` with `kind:"base"` on the user signer, which validates the
   group and applies signer policy/operator approval before returning base args,
   the assembly receipt, each target's `path` (`spend`, `spending_rekey`, or
   `listed_rekey`) and the resources the signer planned for it
   (`lsig_resources`);
3. finish any ordinary signer slots (other accounts' positions) through `/sign`,
   budgeting each cosigned position on its
   component's `lsig_resources`, then request the cosigner-role signature over those exact
   finalized bytes with `POST /sign/component` for every target whose `path` is
   in `host.cosigner.required_on`; when no target needs one, send no cosigner
   request;
4. call `POST /sign/assemble` on the user signer with the components, leaving
   `cosigner_signature` empty on paths outside `required_on`;
5. submit or simulate the exact returned signed group.

The flow carries a cosigned account's spends, its cosigned rekeys (spending key
and cosigner) and its listed rekeys (spending key alone). Ordinary `/sign`
signs paths outside `host.cosigner.required_on` and rejects any plan containing
a host target whose path is in `required_on` with `cosigner_required`. The
`path` mark routes the request only: `/sign/assemble` classifies the canonical
transaction against stored metadata again, through the planner's function, and
requires a cosigner signature on paths in `required_on` and refuses one on
paths outside `required_on`. A wrong mark can stall a request, never weaken it.
`cosigned2` was minted when a base component's need for the cosigner began to
come from `host.cosigner.required_on`, so a client that knows only an older
choreography refuses a cosigned key instead of asking the cosigner for a path
that takes none.

## Summary Table

| Aspect | Ed25519 | Native Falcon-1024 | LogicSig DSA | Generic LogicSig |
|--------|---------|--------------------|--------------|------------------|
| **What server signs** | Full txn bytes | Full txn bytes | 32-byte transaction ID | N/A |
| **Signature size** | 64 bytes | variable, at most 1,538 bytes | variable, at most 1,423 bytes (Falcon) | N/A |
| **Needs dummies** | No | No (adds native-PQ fee units) | According to pooled argument/opcode resources | According to pooled argument/opcode resources |
| **Runtime args** | No | No | Optional for composed DSA | Optional |
| **Authorization** | Signature verification | Protocol verifies `PQsig` | TEAL verifies sig | TEAL logic only |

Bounded LogicSig DSA is the transaction-aware case: pure spends,
spending-key rekeys, and listed rekeys use their declared base, derived, and
runtime argument slots. On a cosigned account, paths listed in
`host.cosigner.required_on` add the cosigner slot after the Layer-3 slots and
use the user-first `cosigned2` component choreography above; paths outside
`required_on` (`rekey_only` spends and listed rekeys) may also sign directly
through `/sign` (with the cosigner slot omitted) when none of the account's
transactions in the group needs the cosigner.

A pure rekey under `only_these` takes the `listed_rekey` path, sized from that
path's resource profile. Under `plus_cosigned` a pure rekey to a listed target
takes `listed_rekey`, and one to any other target the cosigned `spending_rekey`.
The planner checks the target against the account's stored `rekey_to` entries
and refuses one that isn't listed, where the account takes no other rekey, with
`rekey_target_not_listed` before anything is signed. The executor
rebuilds the list from the spending private key and the stored entries, requires
its root to equal the stored `rekey_list.root`, and places the target's 160-byte
proof in the list-proof slot; recipient proofs stay empty. The tree is specified
in [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md#rekey-to-list-compatibility-contract).
The refusal, and under `plus_cosigned` the path a plan takes, tell an enrolled
client whether a target is listed, before any approval: the hiding tree keeps the
list from the chain, not from the signer's clients. This is a documented property,
not an oversight; a client able to plan a rekey can find the list's members.

---

## HTTP API Contract

> **Compatibility-bearing.** Everything under this heading is wire contract:
> request/response shapes, status codes, fixed runtime binding, the
> `/sign/cancel` lifecycle, the error model, and SDK contracts.

This contract is consumed by `apshell`, the in-tree `internal/signerclient`, and external SDK clients in the `aplane-algo/aplanesdk` repo (Go, TypeScript, Python). It documents the request/response wire format, status codes, fixed runtime binding, the `/sign/cancel` lifecycle, the error model, and the SDK contracts.
The SDKs are for spender clients: they cover transaction signing and account
inventory, not the agent-only routes (`/cosigners`, `/policy/...`,
`/assets/lookup`, `/accounts/authorizers`, `/changes`, `/admin/generate/compare`). Their one consumer is apdeploy, which ships from this
repository and calls them through `internal/signerclient` with the DTOs of
`pkg/signerapi`; their fixtures are in `test/contracts/agentapi/`.
The DTO and error-code source of truth is `pkg/signerapi`, which in-repo
callers import directly.

The current signer HTTP protocol is `2.0`. Version 2 removes the signer-owned
ordinary and cosigned simulation endpoints and their DTOs. Simulation-capable
clients must use ordinary signing followed by client-side algod simulation.
This is a coordinated breaking change: clients that call the removed routes
receive `404` and must be upgraded with apsigner.

The product-facing HTTP API is a single-signer API. A request is authenticated
by the SSH connection it arrived on: the enrolled key that authenticated
that connection becomes the request's `client:<fingerprint>` principal (or
`agent:<fingerprint>` for an agent's key, which reaches only `/status`,
`/keys`, `/keytypes`, `/cosigners`, `/admin/generate`,
`/admin/generate/prepare`, `/admin/generate/compare`, the policy reads under `/policy/`,
`/assets/lookup`, `/accounts/authorizers` and its changes under `/changes`), and
every authenticated handler uses the process-owned product runtime. HTTP requests and authorization
resources carry no runtime or store selector. Status and audit fields identify
request state and principals without a runtime ID.

### Endpoints

| Method | Path | Auth | Requires Unlock |
|--------|------|------|-----------------|
| `GET` | `/health` | no | no |
| `GET` | `/status` | yes | no |
| `GET` | `/keys` | yes | yes |
| `GET` | `/keytypes` | yes | no (while locked, the built-in key types only; see below) |
| `GET` | `/cosigners` | yes (agents only) | yes |
| `GET` | `/policy/context` | yes (agents only) | yes |
| `GET` | `/policy/default` | yes (agents only) | yes |
| `GET` | `/policy/keys/{selector}` | yes (agents only) | yes |
| `POST` | `/assets/lookup` | yes (agents only) | yes |
| `POST` | `/accounts/authorizers` | yes (agents only) | yes |
| `POST` | `/changes` | yes (agents only) | yes |
| `GET` | `/changes` | yes (agents only) | yes |
| `GET` | `/changes/{id}` | yes (agents only) | yes |
| `DELETE` | `/changes/{id}` | yes (agents only) | yes |
| `POST` | `/sign` | yes | yes |
| `POST` | `/sign/component` | yes | yes |
| `POST` | `/sign/assemble` | yes | yes |
| `POST` | `/sign/rotating/prepare` | yes | yes |
| `POST` | `/sign/rotating/sign` | yes | yes |
| `POST` | `/sign/cancel` | yes | no |
| `POST` | `/plan` | yes | yes |
| `POST` | `/admin/generate` | yes | yes |
| `POST` | `/admin/generate/prepare` | yes | yes |
| `POST` | `/admin/generate/compare` | yes (agents only) | yes |
| `DELETE` | `/admin/keys` | yes | yes |

Method enforcement: every endpoint answers only the methods the table above
gives it.
Any other method, `HEAD` included, returns `405` with `code:"bad_request"`.

Transport behavior:

- all responses are `Content-Type: application/json`,
- non-2xx responses use `signerapi.ErrorResponse` with top-level `error` plus
  a stable machine-readable `code` (see `pkg/signerapi/error_codes.go`);
  clients branch on `code`, never on `error` message text; endpoint-specific
  success DTOs are not the error envelope,
- request `Content-Type` is not enforced,
- malformed JSON returns `400`,
- request bodies are strict: a member the endpoint's request type does not
  declare, at any depth, returns `400` with `request has unknown field
  "<name>"`. It is not ignored. Data after the JSON value returns `400` too.
  A body whose read fails (a timeout, a body cut short), before or after the
  value, returns `400` with `failed to read request body`, not either of
  those. Every endpoint that reads a body applies this. Go's decoder matches a
  member to a declared field regardless of letter case, so send names as
  documented,
- oversized bodies return `413`,
- request body limit is 5 MB for POST endpoints.

Error codes:

The stable wire-contract `code` values that clients branch on are defined in
`pkg/signerapi/error_codes.go`; their HTTP status mapping is owned by
`internal/signerapp/svcerr` (`Kind.HTTPStatus()`):

| Code | Meaning | HTTP status |
|------|---------|-------------|
| `bad_request` | malformed or invalid request input | `400` |
| `unauthorized` | missing or invalid authentication | `401` |
| `forbidden` | authenticated request the signer refuses (policy or role) | `403` |
| `locked` | signer keystore is locked, or the session the request began in has ended (a lock, store maintenance such as a passphrase change, or a recovery and a reconcile, since it began); send it again | `403` |
| `not_found` | unknown key or resource | `404` |
| `unavailable` | temporary inability to serve the request | `503` |
| `cache_refresh` | store mutated but the signer key cache failed to refresh | `500` |
| `internal` | unexpected server-side failure | `500` |
| `cosigner_required` | a cosigned account's transaction whose path is in `host.cosigner.required_on`, on a plain or bounded host, sent to ordinary `/sign` | `400` |
| `rekey_target_not_listed` | a rekey on a host account with a rekey-to list, plain or bounded, to an address not on the list; nothing was signed | `400` |
| `rotating_signing_required` | rotating account sent to `/plan`, `/sign` or `/sign/component` | `400` |
| `rotating_stage_unproven` | the signer has not yet found the rotating account's live stage; its background scan continues and a retry usually succeeds | `409` |
| `rotating_stage_changed` | the account's authorizer moved between prepare and sign; no signature was released, rebuild and prepare again | `409` |
| `rekey_target_not_valid` | in a request that reaches the signer's gates, a transaction at any position of the group, whether this signer signs it or not (passthrough, foreign and contextual positions included), rekeys an account, its own address included, to an address this signer holds an aplane key for that records it is not a valid rekey target, a held rotating account included; the message names that position; refused under every `rekeys` setting before policy; nothing was signed | `403` |
| `label_in_use` | a generation, or its preparation, whose label another aplane key on the node holds; a generation whose reply was lost may hold it, so read `/keys` before choosing another label | `409` |
| `key_delete_refused` | a client's deletion of a key not generated over the same SSH connection, or with a policy or source tokens of its own since, or of a generic LogicSig whose file has been written again since; the message says which, and an operator can delete the key | `403` |
| `deleted_archive_full` | a client's deletion the signer's deleted archive has no room for, beside the part kept for the operator; nothing was deleted, and it can succeed once an operator prunes the archive | `409` |
| `policy_snapshot_changed` | a policy read pinned to a `snapshot` the node's policy has moved on from; read `/policy/context` again | `409` |
| `policy_invalid` | a proposed change whose documents the node's admission refuses; the message names up to 8 problems | `422` |
| `no_change` | a proposed change that leaves the node's policy as it is, or a proposed reference the node already holds, under its name or another | `409` |
| `change_conflict` | a request ID used before for a different change, or a key, an asset or a reference name a pending change of the same agent already names | `409` |
| `reference_in_use` | a proposed cosigner reference whose name the node already uses, for another reference or an entry that is not a valid one | `409` |
| `agent_changes_changed` | an asset change during whose filing the node's `agent_changes` mode changed, either way; nothing was filed: read `/status` and submit again | `409` |
| `change_not_pending` | a withdrawal of a change that is no longer pending | `409` |
| `change_queue_full` | the agent has 16 changes or 8 MiB of documents open, or the node 64 or 32 MiB; withdraw one or wait for review | `429` |
| `asset_in_set` | an asset lookup or asset change for an asset the node's ASA set already has, built in or confirmed; nothing was read | `409` |
| `rate_limited` | the caller is past a budget: 20 chain reads (an asset lookup is one, an authorizer read one for each account), or 30 change filings and withdrawals, a minute, an asset change counting against both, or under `agent_changes: direct` 60 policies or asset changes filed an hour, each of which copies the node's store (a window held in memory, which a restart resets); try again when the window is over | `429` |
| `rotating_window_not_current` | the rotating spend's validity window is not acceptable at the round the signer read (`first_valid` more than 2 rounds ahead, or fewer than 10 rounds before `last_valid`); this attempt released no signature, rebuild the validity rounds and prepare again | `409` |

An empty `code` means the failure had no specific classification. New codes
may be added; existing values must not change meaning.

Each code belongs to one of two sets, each pinned by its own `error_codes.json`
and `error_code_classifications.json`. The shared set, the codes any route may
answer, is in `test/contracts/signerapi/` and the SDKs mirror it. The agent
set, the codes only the agent-only routes answer (`policy_snapshot_changed`,
`asset_in_set`, `rate_limited`, `policy_invalid`, `no_change`,
`change_conflict`, `change_queue_full`, `change_not_pending`,
`reference_in_use` and `agent_changes_changed` today), is in
`test/contracts/agentapi/` and is not part of the SDKs: a client is refused `403 forbidden` at those routes
before any of them can arise. A new code that only agent routes answer joins
the agent set. The contract tests require every constant in
`pkg/signerapi/error_codes.go` to be in exactly one set, with its
classification.

Timeout behavior:

- `apsigner` sets HTTP `ReadHeaderTimeout` to 5 seconds, `ReadTimeout` to 30
  seconds, `IdleTimeout` to 120 seconds, and `WriteTimeout` to
  `MaxApprovalWait + 2m` so a valid manual approval wait can complete before
  the server write deadline.
- The REST listener accepts at most 64 concurrent connections; further
  connections wait in the kernel accept queue until one closes. Request
  headers are limited to 64 KiB (`431 Request Header Fields Too Large`
  beyond that). Both bound what unauthenticated loopback clients can make the
  signer allocate; `mlockall` keeps that memory resident.
- Only authenticated requests keep their connection alive. Every response to
  an unauthenticated request (`/health`, authentication failures, unknown
  routes) carries `Connection: close`, so an unauthenticated client holds a
  connection slot for at most one request and its header timeout and cannot
  keep every slot busy with keep-alive requests.
- the repo-owned `internal/signerclient` uses per-request default deadlines:
  `/health` 3 seconds, `/status` 5 seconds, inventory requests 30 seconds
  (the agent reads `/cosigners`, `/policy/...`, `/assets/lookup`,
  `/accounts/authorizers`, `GET /changes` and `GET /changes/{id}` among
  them), mutations 60 seconds
  (`/admin/generate`, and `/admin/generate/prepare` and
  `/admin/generate/compare`, which wait on the store's mutation lock,
  `POST /changes` and `DELETE /changes/{id}` among them), `/plan` 60 seconds,
  `/sign/rotating/prepare` 60 seconds, `/sign/cancel` 5 seconds,
  `/sign/component` 2 minutes for cosigner targets, `/sign/assemble` 2 minutes,
  and `/sign`, `/sign/rotating/sign`, or approval-bearing `/sign/component` based on approval wait.
  Base `/sign/component` requests can
  block on operator approval and use the same approval-aware deadline as
  `/sign`.
- caller-provided contexts with earlier deadlines are preserved.
- `internal/signerclient` accepts only a route's success statuses: `200`,
  and for `POST /changes` `201` (a new change) or `200` (a replayed
  `request_id`). Another answer, another `2xx` included, is an
  `HTTPStatusError` carrying the status and the error body's `code`, on
  which callers decide; `/keys` alone reads `403 locked` as a locked
  signer's answer, and `/sign/cancel` reports a refusal as a plain error.
- before `/sign`, `internal/signerclient` attempts `/status` discovery; when
  `approval_wait_seconds` is known and valid, the `/sign` deadline is
  `approval_wait + 30s`, otherwise it falls back to 6 minutes.
- external SDK clients should mirror the same effective behavior for `/sign`.
  A fixed SDK default shorter than the product-runtime approval wait is a
  compatibility bug because it can cancel a valid manual approval flow before
  apsigner's approval timeout expires.

Fixed runtime binding:

- HTTP auth resolves the enrolled key of the request's SSH connection to a
  `client:<fingerprint>` or `agent:<fingerprint>` principal; requests carry no
  credential, and the
  loopback listener answers only `/health`.
- authenticated handlers use the process-owned product runtime; requests carry
  no runtime or store selector.
- missing or invalid credentials return `401`; authorization failures return
  `403`.

### Request/Response Shapes

`/sign` and `/plan` share request type `signerapi.GroupSignRequest`
from `pkg/signerapi/types.go`:

- top-level fields: optional `request_id`, `requests[]`, optional `batch`
- each entry is one of:
  - sign: `auth_address`, `txn_bytes_hex`, optional `lsig_args`, optional `app_call_info`
  - passthrough: `signed_txn_hex`; if the signed envelope uses LogicSig,
    `lsig_resources` is required
  - foreign: `txn_bytes_hex` without `auth_address`, with at most one
    authorization-resource hint: optional `lsig_resources` or native-PQ
    `pq_scheme` (`f1`)

The signer derives authorization shape for locally held keys. An unsigned
foreign native-PQ slot must declare `pq_scheme:"f1"` so pooled protocol fees
are correct. A foreign LogicSig slot declares `lsig_resources` with
`program_bytes`, `argument_bytes`, and `max_opcode_cost`.

A passthrough LogicSig also requires `lsig_resources`. The signer verifies
`program_bytes` and `argument_bytes` against the signed envelope and uses the
declared reviewed `max_opcode_cost`; it never substitutes a guessed minimum for
immutable foreign bytecode. Supplying `lsig_resources` for a non-LogicSig
passthrough is rejected. The retired combined `lsig_size` field is an unknown
field like any other and is refused, not ignored; dropping it would understate
LogicSig resources.

A passthrough's signed transaction must carry an authorization: a signature, a
multisig, a LogicSig, or a native PQ signature. The signer adds none and
returns the bytes as signed, so one with none is refused with 400 (`signed
transaction carries no signature`), as `/sign/assemble` refuses it. A
multisig counts only if at least one subsig is signed, whether it signs the
transaction or delegates a LogicSig (`msig` or `lmsig`); one with none can
never meet its threshold. A LogicSig with a program and no delegation is an
escrow (contract account) LogicSig and counts. `/sign`, `/plan`, and
`/sign/assemble` apply the same check.

A request names no sender: approval display, authority, policy, and audit use
the sender decoded from `txn_bytes_hex`.

`app_call_info` is approval-rendering metadata on the shared request DTO:

- `mode`: `raw` or `abi`
- `method`: ABI method signature when `mode:"abi"`. It must be printable
  ASCII (bytes 0x20 to 0x7e), as every ABI signature is; anything else is
  refused with 400 on every request that carries `app_call_info` (`/sign`,
  `/plan`, the component and rotating sign requests).

`batch` is approval-rendering metadata too. A client that sends several
requests one at a time, each for its own approval, such as apshell's `send`
to several recipients without `atomic`, labels each with its place:
`position` of `count`, with `1 <= position <= count <= 100000`. Anything else
is refused with 400 on every request that takes it (`/sign`, `/plan`, the
component and rotating sign requests). The signer cannot check it: it shows
it as the client's (`Request 2 of 3 from the client, each approved on its
own` in the text, `batch` in the review) and it decides nothing. It is not
part of the approval binding, as `app_call_info` is not.

`/sign` uses `app_call_info` to render application-call approval prompts.
The label is the client's claim: the signer shows it only when the call's
first argument is exactly the label's 4-byte selector, which binds the label's
hash and nothing more. The review says so: the line reads `Method (the client's label, not
verified): <signature>`, followed by the four selector bytes, the part the app
acts on. `/plan` accepts the same request DTO but does not perform approval or
signing.

An application call's description lists every resource the call names: the
accounts, apps, assets and boxes lists, and the access list (`al`) that
replaces them in newer transactions, entry by entry, with holding, local-state
and box entries resolved to the entries they point at. An empty entry is shown
as adding box read and write budget, which is what the network takes it to
mean. The description also shows `RejectVersion` when set.

`request_id` is optional and is used by `/sign` to correlate a live synchronous
sign request with a later `/sign/cancel` request. If absent, the signer mints
a random one (`req-` and 16 hex digits from `crypto/rand`) for its audit
entries and approval line, but `/sign` does not return it, so external clients
cannot cancel the request by ID. A supplied `request_id` is used as given, as
the audit `operation_id` too: the signer does not check that it is unique, so
a client that reuses one, or sends one shaped like a minted ID, has requests
that share it. It never identifies the operator prompt:
every approval prompt carries its own unguessable, single-use ID that apsigner
generates, so an operator's answer reaches only the prompt it was given for. A
client that cancels a request and resubmits under the same `request_id` gets a
new prompt, and a late answer to the old one matches nothing. Clients that need explicit cancellation should set
`request_id` to an opaque ASCII identifier of at most 128 characters using
letters, digits, `-`, `_`, `.`, or `:`.

See [Mode Selection](#mode-selection) for the foreign/passthrough/sign distinction. The contract surface:

- Both endpoints accept the same per-entry modes; mixing passthrough and foreign in one request is invalid, and all-foreign requests are rejected on both endpoints.
- `/plan` performs canonical group building only. It never touches keys and returns canonical unsigned transactions in `transactions[]`.
- `/sign` performs canonical group building plus approval/signing.
  Signer-controlled cosigned accounts are rejected before approval because
  they require the component/assembly endpoints; `/plan` may admit them to
  freeze those cosigned workflows. Transaction-level hard policy is
  applied only to signer-controlled slots; passthrough and foreign entries
  contribute to group consistency, approval context, warning analysis, and
  audit visibility. The `rekey_target_not_valid` signer invariant judges them
  as it judges every position.
- Apsigner has no simulation endpoint or simulation request mode. Full
  simulation obtains an executable group through ordinary `/sign`; cosigned
  and bounded-cosigner groups both use `/plan`, `/sign/component`, and
  `/sign/assemble`, and the client verifies the assembled group against the
  frozen canonical bytes. The client then sends the exact returned group to its configured algod simulate
  endpoint. Apsigner cannot distinguish this from a request whose result will
  be submitted, so policy, review, approval, signing, and audit semantics are
  identical.
- Client simulation fails before requesting signatures when no client algod is
  configured. Once signatures are returned, the client holds reusable,
  network-submittable bytes until their validity window expires.
- Plugin-generated simulation follows the same rule: canonicalize as needed,
  obtain every managed signature through ordinary signing, preserve plugin
  passthrough signatures, and send the exact final group from the client to
  algod simulation.
- First-party client workflows validate the live algod consensus identifier
  before asking apsigner to plan, requesting or releasing signatures, invoking
  plugin signers, or broadcasting/simulating a pregrouped signed group. This is
  an apshell/engine boundary; apsigner's `/plan` endpoint remains
  network-independent and uses its compiled v42 contract without querying
  algod.

`/sign` response (`signerapi.GroupSignResponse`):

- `signed`
- optional `mutations`

Errors arrive as a non-2xx `ErrorResponse`.

`/sign` response semantics:

- `signed[]` always aligns 1:1 with the finalized group positions.
- sign-mode entries contain hex-encoded signed transaction msgpack blobs.
- passthrough entries contain the original signed transaction bytes, returned unchanged.
- foreign entries contain the empty string `""`.
- server-added dummy slots appear as appended signed dummy transactions.
- The ordinary client `/sign` path treats `mutations` as an authorization to
  transform transaction bodies, not merely as display metadata. Before
  simulation or submission it verifies the report counts and fee delta,
  permits only reported fee increases and group-ID assignment on original
  positions, recomputes the canonical final group ID, and reconstructs every
  appended dummy transaction and its embedded LogicSig authorization. Any
  unreported field change, malformed report, or non-canonical dummy fails
  closed on the client. One check reconciles the original positions on this
  path, on the cosigned `/plan` and on the plugin `presign-plan` `/plan`: a
  reported fee must have risen, the rises must sum without overflowing to a
  `total_fees_delta` that is not negative, and nothing else may differ but the
  group ID. Those two plans rebuild appended dummies with the same canonical
  dummy check, validity window, genesis and lease included.
- The client submits the signed bytes it receives as given, so every signed
  transaction it submits (an ordinary `/sign` response, an assembled cosigned
  group, the managed slots of a `presign-plan` group, a plugin's
  `pregrouped-signed` group, a rotating spend) must be the canonical encoding
  of the transaction it checked. Trailing data, a second transaction, a
  repeated field or an explicit empty field is refused before anything is
  simulated or submitted.
- Bounded pure spends, spending-key-authorized rekeys, and listed rekeys return
  complete LogicSigs from `/sign` when the transaction's path is not in
  `host.cosigner.required_on` (accounts without a cosigner, rekey-only spends,
  and listed rekeys). A rekey on an account that takes only listed rekeys, to an
  address not on its list, is rejected with `code:"rekey_target_not_listed"`.
- Any transaction of a cosigned account whose path is in
  `host.cosigner.required_on` is rejected on `/sign` with
  `code:"cosigner_required"`; it must use the `cosigned2` choreography below.
- Rotating accounts (`signing_flow: rotating1`) are rejected before approval
  with `code:"rotating_signing_required"` on `/plan`, `/sign` and
  `/sign/component`.
- The signer invariants run in this order, before policy, on every path that
  reaches the approval gates: the valid rekey target check, the rotating
  check, then the nonparticipation check. Every request that reaches the
  gates is judged at every position by the first. A request refused before
  the gates is refused for that earlier reason, with its own code, and
  nothing is signed: for example a cosigned account's cosigned path sent to
  `/sign` (`cosigner_required`), a witness or rotating key type as an
  ordinary signing authority, a `/sign/component` target that is not an
  admitted cosigned spend or rekey, or a planning error. Those checks keep
  their order.
- A group in which any transaction rekeys an account, its own address
  included, to an address this signer holds an aplane key for, when that key
  records that it is not a valid rekey target (`valid_rekey_target` false,
  recorded from its key type's declaration when the key was created, as an
  `aplane.htlc.v1` account and every rotating account record), is rejected
  before policy runs, on every path that reaches the approval gates, with
  HTTP `403` and `code:"rekey_target_not_valid"`. For a request that reaches
  the gates, it judges every position of the group as it will go on chain,
  not only the positions this signer signs:
  passthrough, foreign and contextual positions are judged too, and so is a
  request in which the signer signs nothing, such as a passthrough-only
  `/sign`. The signer puts no signature into a group that makes one of its
  own aplane keys that is not a valid rekey target an account's authority. A
  rekey to a held rotating account gets this code at every position: a
  rotating account's address is its stage 0 program, a one-time stage key, so
  an account rekeyed to it would be stuck on that stage, outside the
  rotation, and every later signature for it would reuse that key. It judges
  the key snapshot the request was planned with, the one the `rekeys` rule
  and the approval warnings read: the plan carries those held addresses
  (`PlanResult.InvalidRekeyTargets`). Clients branch on the
  code; the message, `transaction N: rekey_target_not_valid: cannot rekey to
  <address>: this signer holds its aplane key (<key type>), which is not a valid
  rekey target (valid_rekey_target: false)`, followed for a rotating key type
  by `; it is a rotating account, and its address is a one-time stage key; an
  account rekeyed to it would be stuck on that stage, and every signature
  would reuse that key`, is for people and the audit log, which records the
  refusal at the position it names and at each position the signer signs
  (see [ARCH_SECURITY.md](ARCH_SECURITY.md)). The key type's author declared that
  such a key may not be the signing authority an account is rekeyed to: an
  HTLC account's program never checks `Sender`, forbids every rekey and
  allows only a payment that closes the whole balance. This is a signer
  invariant, not a policy setting: no `rekeys` value lifts it,
  `allow_rekeys` included, and neither does the account's rekey-to list (see
  [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#valid-rekey-target)). A foreign target,
  one the signer holds no aplane key for, is left to the `rekeys` setting,
  which still judges only the positions this signer signs. The cosigner role
  holds no account aplane keys; there the invariant refuses a rekey, at any
  position, to the address of an Ed25519 cosigner key the node holds, and a
  request whose rekey targets it cannot check is refused.
- A signed position that rekeys any other account to a rotating account this
  signer holds is rejected with `403` and `code:"forbidden"` by the rotating
  check, which reads the key type rather than the key record. It is a second
  line behind the valid rekey target check: every rotating key type declares
  that it is not a valid rekey target and every rotating aplane key records
  that, so the check above refuses such a rekey first, and this one fires
  only if a rotating key's record ever said otherwise. The rotating flow's
  own rekeys go to stage addresses and are unaffected. apshell's `rekey`
  refuses the same target before building the transaction, and fails closed
  on any target whose `signing_flow` it cannot route an authorizer through.
- A `keyreg` with `Nonparticipation` set at a position this signer signs is
  rejected with `403` before policy runs, on both node roles: on the signer
  role in the approval gates (`/sign`, bounded components, rotating sign), and
  on a cosigner, after it confirms it holds the component key and before its
  policy (`/sign/component`). Both roles run the same list of signer
  invariants (`rejectSignerInvariants`) and audit a refusal as
  `signer_invariant:`. Going nonparticipating
  can't be undone, and the account can never take part in consensus again, so
  no policy can allow it; a `keyreg` `allow` covers online and offline
  registrations only. Passthrough and foreign positions are not this signer's
  signatures and are not judged by it, nor by the rotating check
  (`internal/signerapp/signing/invariant_gate.go`).

`/plan` response (`signerapi.GroupPlanResponse`):

- `transactions`
- optional `mutations`

Errors arrive as a non-2xx `ErrorResponse`.

`MutationReport` fields:

- `dummies_added`
- `group_id_changed`
- `fees_modified`
- `total_fees_delta`
- `original_count`
- `final_count`
- `passthrough_count`
- `foreign_count`
- `reason`

`/sign/component` accepts `signerapi.ComponentRequest`: optional `request_id`,
frozen TX-prefixed `group_bytes_hex[]`, discriminated `targets[]`,
`contextual_positions[]`, a contiguous `dummy_positions[]` suffix, and an
optional `batch` label as on `/sign`. The three position sets form a closed
partition. A client sends `batch` on the user signer's base component request,
the one an operator answers; a cosigner has no operator.

A contextual position is one this request doesn't sign and its policy doesn't
judge; policy and the operator see it on the later `/sign`. The
`rekey_target_not_valid` invariant judges it here too, as it judges every
position of the frozen group. It comes in two forms:

- **Another party's position** carries no `auth_address`. The signer sizes its
  authorization from the caller's `lsig_resources` or `pq_scheme` hint.
- **One of the signer's own accounts** carries `auth_address`, and `lsig_args`
  where a bounded account needs them to be classified. The signer sizes it from
  its own records, exactly as `/plan` did, and refuses a hint on it. An
  `auth_address` the signer doesn't hold is refused, and so is a rotating
  account. Only a `base` request sizes the group, so only it takes
  these two fields; a `cosigner` request refuses them.

The frozen group must carry exactly the dummies its resources require, so the
client marks the same positions as the signer's own on `/plan` (in sign mode)
and here. apshell and the SDKs send every non-cosigned position this way: each
is signed later through `/sign`, so the signer must hold its key, and a group
with a position it doesn't hold is refused by the client before planning.

Target `kind` is `cosigner` or `base`; kind-specific fields are
rejected on other kinds.
Dummy classification is semantic in both directions: every declared dummy must
match the canonical signer-added suffix form, and a canonical dummy suffix may
not be relabeled as caller-supplied original positions.

The endpoint never plans or mutates a group. Base targets are
policy- and operator-gated and use the live `/sign/cancel` lifecycle. Cosigner
targets use deterministic cosigner policy without operator approval. Base
authorization is reconstructed from frozen bytes and signer-held metadata,
including resources, fees, runtime arguments, and the canonical dummy suffix.
The response is `signerapi.ComponentResponse`, with `request_id` and
kind-tagged `components[]`. Cosigner components carry `signature`; base
components carry `auth_address`, `base_signatures[]`, canonical `runtime_args`,
`assembly_receipt`, `path`: `spend`, `spending_rekey`, or `listed_rekey`, the
path the signer classified, and `lsig_resources`, what the signer planned for the
target in the frozen group. A cosigned account's transaction after its first in
the group plans less than its path, since the first carries the cosigner's
signature (`cosigner2`); a client gives each cosigned position its component's
`lsig_resources` when it signs the group's other positions through `/sign`. A base component with any other `path`, or
without `lsig_resources` or with one outside the LogicSig limits, fails
validation, and so does a cosigner component with a `path` or `lsig_resources`.
The signer reports what it sized for the frozen group, from the same snapshot,
and refuses a target it sized nothing for. A client asks the cosigner for every
base target whose `path` is in `host.cosigner.required_on`, an account's targets
in one request: the cosigner refuses (400) a request that leaves out a target
sender's first transaction in the group, which checks its signature. Every component
carries `target_index`, `kind`, and `signature_scheme`.

The bounded assembly receipt, signed by the account's spending key once per
account per group, commits to the account, normalized durable metadata, and each
of the account's targets with its position, TxID and sorted runtime arguments,
under `APLANE_BOUNDED_COSIGNER_ASSEMBLY_V2`. `/sign/assemble` checks it, so the
signer will not assemble released base material into another account, another
metadata instance, another set of targets, or another set of runtime
arguments. The chain does not check the receipt. The program verifies the base
signature (over the TxID, or the group message on a group-signing base) and,
on the account's first transaction in the group, the cosigner's signature over
that transaction's ID and its follower mask (`cosigner2`). A client holding both signatures can build
the LogicSig itself with other runtime arguments. The TxID still fixes the
transaction's effects; only which branch of the author's Layer 3 accepts it
can differ from what was approved.

`/sign/assemble` accepts `signerapi.AssemblyRequest`: optional `request_id`,
the frozen group, `targets[]`, and optional `passthrough[]`. Every target is a
cosigned account's (bounded-cosigner) position, so a target names no kind, and
carries base signatures, runtime arguments, an assembly receipt, and a cosigner
signature, which is optional on the wire: a path the cosigner doesn't sign, such
as a listed rekey, carries none.
`cosigner_source_request_id` needs a `cosigner_signature`. Every position is
covered exactly once. The response is
`signerapi.AssemblyResponse` with `request_id` and aligned `signed_group[]`.

Assembly verifies each cosigned account's targets together. Every transaction
in the group from a target's sender must be one of that account's targets. For
each target it reloads durable metadata, classifies the canonical transaction
again through the planner's function and checks its runtime arguments; then it
verifies the receipt over all of the account's targets. It verifies the base
signature against the TxID, or on a group-signing base against the group
message over the TxID of the sender's first transaction in the group. On a path
the cosigner signs (`required_on`), it verifies the cosigner signature against
the TxID of the sender's first transaction in the group (`cosigner2`); a
missing one there, or one on another path, such as a listed rekey, is refused.
When spends don't need the cosigner, a target that needs it after another of
its sender's transactions is refused, as the program would. Assembly derives
only declared signer-generated arguments, including the list proof on a listed
rekey, and checks the LogicSig address and authorizer. A follower's LogicSig
leaves out the cosigner signature, and on a group-signing base the base
signature: the sender's first transaction carries them. Assembly request IDs
are correlation-only and are not cancelable through `/sign/cancel`.

#### Rotating accounts (`rotating1`)

A rotating account keeps one address while its authorizing stage program
changes on every spend. Stage `n` is a program over the Falcon-1024 and
Ed25519 keys derived for `n` from the account's seed and the stage's
hash-based key (for the XMSS triple, the root of the tree serving `n` and the
stage's 64-leaf index range; for the WOTS+C triple, the root of the stage's own
tree); stage 0's
program address is the account. Both endpoints use the `sign_request` action,
resolve the key by the account address, refuse any account that is not
rotating, and read the account's authorizer and the round from the signer's
own node (see `ARCH_NETWORKS.md`). The chain identifies the live stage, and
the seed derives its successor. XMSS and WOTS+C also use release history,
restored from the audit log, to avoid choosing previously used leaves. That
history cannot be reconstructed from the seed or the chain.

The invariant every release upholds: a signature from stage `n` is released
only while `n` is the authorizer, and its transaction rekeys the account to
stage `n + 1`. So every landed rotation installs a stage that has never
signed, and the keys a signature reveals control the account only until that
transaction, or a later rotation, confirms.

`/sign/rotating/prepare` request (`signerapi.RotatingPrepareRequest`):

- `account`: the rotating account address
- `txn_bytes_hex`: one unsigned, ungrouped, TX-prefixed transaction from the
  account, with no `rekey_to`, no close-out, the account's genesis hash, and a
  validity window of at most 100 rounds. It must be canonically encoded:
  bytes that do not re-encode to themselves are refused, as on sign.
- optional `request_id`

The signer reads the authorizer, finds its stage `n` (through the stage
address table, confirmed by derivation), sets `rekey_to` to stage `n + 1`'s
address derived from the seed, adds the resource dummies the key type's
profile needs (two for the WOTS+C triple), sets fees
and the group ID with the same group builder `/sign` and `/plan` use, and
returns the exact unsigned group. It stores nothing.
Preparation needs no approval and reveals nothing secret. Each time prepare
loads the seed (to read the key's identity, and for each derivation) it holds
it in a key use, as sign does (below): the chain read and table writes happen
outside those windows, and a lock that refuses or cuts one short ends the
request with the locked error. Both endpoints check the account against the key
index before the first key use, so an account that is malformed, unknown or not
rotating gets `bad_request`, not the locked error, even while the signer locks.
An account whose
live stage the signer has not found yet is refused with
`rotating_stage_unproven` after a bounded foreground search (30 s); the
background scan continues and a retry succeeds once it has caught up.

`/sign/rotating/prepare` response (`signerapi.RotatingPrepareResponse`):

- `account`, `rekey_to`
- `stage`: the live stage, which will sign; `target`: always `stage + 1`
- `transactions`: the final unsigned group, TX-prefixed hex
- `mutations`: the ordinary mutation report (dummies, fees, group ID)

Clients simulate exactly these bytes and send them back unchanged.

`/sign/rotating/sign` request (`signerapi.RotatingSignRequest`):

- `account`
- `transactions`: the prepared group
- optional `request_id`, cancelable through `/sign/cancel` while live
- optional `app_call_info`: app-call metadata for the approval prompt, as on
  `/sign`; it is checked against the spend's bytes when rendered and is not
  signed
- optional `batch`: the request's place in a batch, as on `/sign`

The group's `rekey_to` names stage `n + 1`, which fixes `n`; the request
carries no stage of its own and nothing is carried over from prepare. The
signer finds `n + 1` in the table, re-derives stage `n + 1` from the seed
and refuses unless it matches `rekey_to`, and rebuilds the group from the
presented spend: the result must be byte-identical to what was presented,
so the group can only be that spend plus the rotation's own `rekey_to`,
fee, group ID and canonical dummies. The signer keeps nothing from prepare,
so it does not and cannot check that the presented spend is the one the
client prepared: a client may change the spend between the two calls, and
what the signer binds is the presented transaction, which is what policy
evaluates and the operator sees. Preserving the user's intent across
prepare and sign is the client's job (first-party clients verify the
prepared group against the transaction they sent, below). It then runs the
ordinary policy gates and operator approval; the rotation target counts as
the signer's own address and a protocol rekey, so no `rekeys` value rejects it. After approval, under the
account's lock, it reads the chain again and refuses unless the authorizer
is still stage `n` (`rotating_stage_changed` otherwise: nothing was signed),
`first_valid` is at most 2 rounds ahead of the round read, and at least 10
rounds remain before `last_valid` (`rotating_window_not_current` otherwise:
no signature was released). A window longer than 100 rounds does not depend
on the round; it is refused before any chain read, as `bad_request`. It
proves stage `n + 1` can sign, signs
the TxID with stage `n`'s keys (Falcon-1024, a hash-based signature and
Ed25519), verifies every signature, and, for a stateless family (SLH-DSA),
whose signing is slow, reads the chain once more and applies the same
authorizer and window rules to that round (`rotating_stage_changed` or
`rotating_window_not_current`; the signature it computed is discarded, not
released). It then writes a
`ROTATING_RELEASE` audit entry (account, TxID, stage, `last_valid`, and for
a leaf family the tree and leaf index) with a durable sync, records the
release in memory, and responds. The sign path is a key user for every load
of the seed: the identity read and the target derivation before approval each
hold it in a short key use of their own, and the signing window after approval
holds it in a third. Neither earlier window spans the approval wait or a chain
read. The signing window spans one chain read, for a stateless family only:
SLH-DSA's read after signing comes before the seed is zeroed. That read runs
under the window's context, so a lock cancels it instead of waiting for it.
A lock cancels each window and waits for the seed to be zeroed, which for the
signing window happens before the audit write; a refused or cancelled key use
(the stateless re-read cancelled by the lock included) answers with the locked
error; a request whose own context ended, or a re-read that failed for its own
reason (the node's error, its own timeout), answers `unavailable`. It
refuses the release if the signer locked since approval, the request was cancelled
or the key was removed, both before that write and after the last audit write.
The last audit write is the `SIGN_APPROVED` entry for the group as signed; a
refusal after it is recorded as `SIGN_FAILED` (`signature withheld ...`), so
the log says the signature never left. The `ROTATING_RELEASE` entry stays and
only makes the leaf look used (see
[Audit Logger](ARCH_SECURITY.md#audit-logger)).

For a family whose stage holds several one-time leaves
(`rotatingkey.Profile.LeavesPerStage`), the signer chooses the leaf under
the account lock, from its release memory: a recorded transaction keeps its
leaf, so an identical retry reproduces its hash-based signature. Otherwise
the TxID's first byte picks a leaf inside the stage's range and the first
unused leaf upward from it, wrapping, is taken. For two independent,
unchosen TxIDs, signers sharing a seed but no history collide with probability
`1 / LeavesPerStage`. This is not an adversarial bound: whoever controls the
transaction's contents can target a leaf in about `LeavesPerStage` attempts.
Intact history selects an unused leaf regardless of that pick while capacity
remains. When every leaf is used, the pick is reused and reported; exhaustion
does not itself refuse a release.

Signing waits for release-history restoration as described below. An audit
write failure is logged as a warning and does not withhold the signature.
The release remains recorded in process memory, but after that memory is
lost the missing audit entry can lead to undetected leaf reuse. Audit history
supports both leaf selection and alerts; losing it can forfeit the hash-based
one-time security claim even though Falcon-1024 and Ed25519 remain required.

There is no limit on releases per stage. Two spends prepared from the same
stage both rekey to the same `n + 1`; whichever lands second is rejected by
the ledger ("should have been authorized by"), and nothing the signer could
store would change that outcome.

`/sign/rotating/sign` response (`signerapi.RotatingSignResponse`):

- `signed`: the signed group, hex msgpack; the spend carries the stage program
  as its LogicSig and an `auth_address` for stages above 0
- `stage`: the stage whose keys the signature revealed; `target`: `stage + 1`
- `txid`, `group_id`: the identifiers clients use to track the outcome

Creating and using rotating accounts:

- `aplane.rotating-triple-wotsc.v1` (Falcon-1024 + WOTS+C + Ed25519 stages)
  is a `Library` key type: an operator enables it, then generates with the
  single creation parameter `network`: any network the signer knows
  (built-in or configured, which `/keytypes` lists as the parameter's
  `options`), or a base64 genesis hash. A future rotating key type would use
  this flow unchanged and differ only in its stage program and resource
  profile. Like every key
  type, their recovery material never leaves the signer: neither the admin
  protocol nor HTTP returns the mnemonic, and backups carry the seed.
  Mnemonic import is refused.
- First-party clients route on the sender's own `signing_flow: rotating1`,
  not on its on-chain authorizer, which is a stage address the signer never
  lists. A rotating spend is sent alone; the client caps its validity window
  at 100 rounds and rebuilds it when it is too narrow ever to be signed
  (fewer than 10 rounds, rebuilt at 100), starts too far ahead of the current
  round, or has aged, saying which, prepares, and verifies the prepared group
  as it verifies an ordinary `/sign` response: the mutation report's counts
  must match the group, the spend may differ from what was sent only in
  `rekey_to`, which must be the reported address, the group ID and a fee raise
  the report lists, and the raises must add up to the report's
  `total_fees_delta`; appended transactions must be the canonical dummies,
  and `target` must be `stage + 1`. It shows the checked fee raise once per
  send whether or not verbose is on, simulates the unsigned group, and only
  then signs. The
  signed group must be the prepared transactions exactly, with the prepared
  stage, target, transaction ID and group ID echoed, every dummy carrying the
  canonical dummy authorization, and the spend authorized by a stage program
  alone that is the account itself only at stage 0, is named as the signer
  after, and is never the rekey target. apshell also requires that program to
  carry the prepared stage's number in its stage prefix; the SDKs do not check
  it yet. The client submits exactly the
  returned bytes, and forwards the spend's app-call metadata for the approval
  prompt. A ledger refusal of the spend's authorizer is reported as another
  release from the same stage landing first, with the advice to prepare
  again, only when the ledger expects the spend's own rekey target; any other
  expected authorizer is reported as it is. A
  `rotating_stage_changed` or `rotating_window_not_current` refusal means no
  signature was released, and the client prepares again, up to three
  attempts in all, with the SDK's rule: after `rotating_stage_changed` it
  prepares the same transaction, rebuilding the window only if it is no
  longer current; after `rotating_window_not_current` it rebuilds the window
  from the current round at the maximum 100 rounds, since the same width
  would leave the operator no more time, and says so. It retries on these two
  codes only, never on message text.
  Simulate-only requests stop before signing, so they reveal no keys.

Stage table worker: while unlocked, a background worker reads every rotating
account's authorizer from the signer's own node right after unlock and then
about every 30 seconds, keeps each account's stage address table
([ARCH_STORE.md](ARCH_STORE.md#stage-address-tables)) extended to
`rotating.stage_horizon` stages past the live stage, subject to family
preparation ceilings, and publishes status. For SLH-DSA the effective horizon
is `min(configured, 2)`, with at most four address derivations per account per
pass (hint probes and successor/lookahead derivations share that budget) and one derivation at
a time within each chunk. Request-time discovery also stops after four new
addresses and returns `rotating_stage_unproven` if still unresolved; subsequent
requests and recovery continue from retained sparse coverage. Required target
rederivation and successor signing verification remain part of every spend,
outside that discovery budget. The limits are per operation, not a global
CPU quota; the worker retains its pacing and recovery grant limits.
Simultaneous identical address jobs share derivation within the credential
and session lifetime. At most four jobs run concurrently, with the single
background worker consuming at most one slot. Reload/unlock and operator
recovery changes wake the worker rather than waiting for the idle interval.
Readiness describes the last observation only; sign always repeats its full
fresh-chain, approval, timing and target-opening checks.
An authorizer that is not in the table is classified before anything is
derived, in this order:

1. stage 0: no auth address, or the account's own address;
2. a stage in the table;
3. a credential this signer holds (`held_key`): the account was rekeyed
   away from its rotating stages, nothing is searched for, and a prepare
   refuses with `bad_request` naming that key;
4. `unknown`: not a stage this signer has derived and not a key it holds.

Only an unknown authorizer is searched for, under a *recovery grant*: one
bounded derivation run through sparse gaps that stops when the authorizer
appears. The worker grants automatically from a per-account, per-unlock
allowance (`rotating.recovery_max_stages`, default 1,024, counting actual probes, never replenished within the unlock, capped in derivation time
by `rotating.recovery_timeout`); once the allowance is spent or the timeout
reached, that authorizer is suppressed for the rest of the unlock and the
account is left unresolved with a `/status` note, exactly as a non-rotating
account rekeyed to an address the signer does not hold is left alone. A
lock followed by an unlock begins a new epoch with a fresh allowance, and so
does a recovery followed by a reconcile: recovery ends the unlocked session,
and the grants, allowances and suppressions of that session go with it.
Session ownership is one rule, enforced in one place: the session is the
lock runtime's generation, which every lock and maintenance transition, and
every entry into recovery, advances under the runtime's own mutex and an
unlock leaves unchanged; an
operation captures it once when it starts (the worker pass together with
the context a lock cancels, an operator request at entry) and carries it
into every call; and the recovery memory, which holds a live reader of the
generation, on every entry under its own mutex rebinds to the live
generation if it moved, discarding the ended session's grants and
allowances, and admits the caller only if its session is the live one. An
operation is therefore invalid from the moment the generation differs from
the one it captured, whether or not anything else has observed the new
session, and no path depends on who notices a lock first. A lock that lands
right after an operation was admitted ends the session it was admitted to,
which the next entry discards. The
allowance is kept on the runtime, not on the grant: a grant that ends,
whatever the reason, never gives it back (work that completes after a grant
was superseded or cancelled still counts), and a credential removed and
imported again within the unlock does not get a new one. An observation
that resolves an account on its own, as a cached stage or a held key, ends
any grant still active for it. No search is ever
read as proof that the account was exited; the note names the operator's two
remedies, `apadmin rotate recover` and `apadmin key delete`, and recommends
neither.

Candidates come from four places: the table's hint (a backup's sealed stage
or the worker's last own observation), which the search goes forward from;
release memory, when the table has no hint; an operator's `stage` hint; and,
when `networks.<token>.indexer` is configured for the account's network, the
chain. The chain's candidate is the search's first step. A grant without an
operator's hint, automatic or operator, looks up once, before its first
derivation: `chainread.Reader.LookupLastRotation` asks the Indexer chosen by
genesis hash like algod, in one request, for the account's newest outgoing
rekey, one result, and uses it only if its top-level sender is the account;
otherwise the outcome is `no_outgoing_rekey` and the search runs. The sender
role also matches a clawback's asset sender, and a zero-amount clawback needs
no opt-in, so any clawback address of any asset can name the account and
suppress the lookup at one minimum fee; a larger limit would only multiply
that cost, so one result is asked for, the simplest rule and the lightest
query for the Indexer. If
that result is a spend by the account, on the account's chain, handing the
account to the authorizer the worker read from algod, signed by a stage
program alone whose address is its signer, the candidate is the program's
stage number plus one. The worker derives it through the grant's deriver,
charged to the grant and the pass, paced and bounded like every probe, and
skips it only when the table holds a verified other address for that stage.
A match finishes the grant as `found` after one derivation and is recorded
as the worker's own observation. A miss stays in the table and is never the
table's hint or a search anchor; on a grant's last stage it ends the grant as
exhausted, as any probe would. Every other outcome (`unavailable`,
`no_outgoing_rekey`, `not_current`, `not_a_stage_program`, `wrong_network`, or
no Indexer) derives nothing, so the search that follows is the search without
one. The lookup opens no seed and is not a key use; it runs within 10 seconds,
one request for one result with no further page, a 128 KiB body and
the fields it checks alone decoded, and is not retried within a
grant: a new grant, after the authorizer changes, at the next unlock, or by
`apadmin rotate recover`, looks up again. A lookup that fails to reach the Indexer
or be answered by it pauses that network's Indexer for 60 seconds
(`chainread.IndexerPause`, one per signer, shared by every chain reader): a
connection, dial or TLS error, the lookup's own timeout, a status outside
2xx (a redirect among them), headers too large to read, or a body the
transport reports cut short. A grant whose lookup starts inside the pause
asks nothing, its lookup is recorded as `unavailable`, and its search runs.
A 2xx answer refused for what its body holds (over the cap, malformed,
against a decoding rule, or a result without a confirmed round) is
`unavailable` for that account only and pauses nothing; nor does a lookup
its caller's own context ended, as a lock does, or any other outcome. Lookups run inline in the
worker's single pass, so this keeps a stalling Indexer from holding the pass
for one timeout per unknown account. A prepare's foreground discovery does not
look up. The worker logs one info line per lookup.

An operator can grant a search with their own budget, through the
`rotating_recover` admin message over IPC ([ARCH_ADMIN.md](ARCH_ADMIN.md);
action `keys.recover`, resource `key`), which `apadmin rotate recover` sends.
No HTTP route starts or cancels one, and neither clients nor agents hold the
action. The request is `account`, `action` (`start` or `cancel`), and for a
start the optional `stage` hint, `window` (probe radius, default 64, at most
4,096), `max_stages` (default 4,096) and `timeout_seconds` (default 300). A
start without `stage` begins with the chain lookup, like an automatic grant,
so it is also how to retry a lookup after an Indexer outage. A start needs the
signer unlocked and answers `signer_locked` otherwise; a cancel answers while
locked, as a success that cancelled nothing. An operator grant replaces a
running automatic grant, whose charge stands, and is refused
(`invalid_request`, "cancel it first") while another operator grant runs. Both
actions are audited as `ROTATING_RECOVERY`, naming the admin session, with the
grant in `grant_id`. apadmin sends the request from an `auth_only` session,
whose end never locks the signer and so never ends the grant. The handler
writes the grant and returns; the worker is woken immediately and executes it
in bounded passes, charging the grant per derivation so a budget of 100
derives at most 100 and a cancel lands between two derivations. Stage
derivation is random access, so a hinted grant derives the hinted stage
directly and compares it to the authorizer,
then probes outward (hint+1, hint−1, …) within the window, one derivation
per probe; a stage is accepted only when its derived address equals the
chain's authorizer, so a wrong hint costs time, never a wrong stage. The
matching probe is retained immediately and discovery ends, even on the
last allowed probe. Successor preparation is separate; historical gaps stay
unfilled. Failed probes also persist. General discovery prefers the latest
observation before interleaving forward candidates with lower gaps; prepares
and the worker share that ordering. Prepares are not grants: a prepare whose live stage is not
cached still runs its own discovery under `DefaultDiscoveryTimeout` and
charges nothing.

Restore: a rotating key restored from a backup, rebuilt or re-imported has its
seed authority. Managed backups may also supply a sealed stage candidate;
without one, record the observed stage from `rotate status`, so that an
operator can use `apadmin rotate recover <address> --stage N` when discovery
exhausts its allowance.
With an Indexer configured, the account usually resolves on the worker's next
pass by itself, one derivation after the lookup.
The signer derives candidates and compares them with its configured chain;
until a candidate matches the live authorizer, requests are refused with
`rotating_stage_unproven` and `/status` carries a note. A backup far behind
the chain can exhaust the automatic allowance; `apadmin rotate recover`, with a
stage hint when the operator knows roughly how many spends the account has
made, finishes the job.

Alerts: the signer remembers the newest release per account (stage, TxID,
`last_valid`, and for a leaf family every leaf the stage has released) in
process memory, rebuilt at unlock from the newest `ROTATING_RELEASE` audit
entry per account (read from the audit log and its two rotated predecessors;
each rotation copies forward every account's newest stage: all of it up to 64
releases, and every used leaf past that). The rebuild merges with
what the stage released while the log was being read, so a leaf used in
that window stays listed, and an audited release from a stage the account
has already moved past is ignored. A spend from a leaf family that arrives
before its account's audited release has been restored waits for it,
bounded by the request's own context. Under the account lock, the signer
reads the leaf history and restore state together and refuses if a reset
has made the history pending again.

Each restore is bound to the lock generation captured before its session,
context and unlocked-state check, and the memory serves only that session: a
spend in any other session waits for a restore of its own. A session ends
when the signer leaves the unlocked state, by a lock or by entering recovery,
and both advance the generation. A reconcile that ends a recovery can bring
back an account the earlier restore skipped, so the session it opens is
restored again. A restore interrupted by a lock,
cancellation, recovery or refused key use leaves unrestored accounts held;
the worker retries instead of opening the wait. A completed restore with no
entries, or an ordinary failure unrelated to interruption, opens the affected
wait. Such a failure can leave history missing and allow undetected reuse.

The signer checks every rotating account's authorizer on its own node right
after unlock and then about every 30 seconds while unlocked (a nominal
interval: chain reads and paced derivation can stretch it). A release whose
`last_valid` has passed while its stage is still the authorizer raises a
warning: that transaction can never confirm and the revealed keys still
control the account. A release still within its window is a note. A read
that shows the account past the release clears it; a stale read never
erases a newer release. The record lists the stage's releases, each pair
of leaf and TxID once, so a TxID that a retry signed on a second leaf after
the history was lost leaves both leaves used. A release that repeats a leaf
over a different TxID marks the record as reused (an identical retry does
not, nor does one TxID on two leaves), and the mark survives until the
account moves past the stage; the audit reader applies the same rules
across the entries it can see, so a reuse whose entries the log lost goes
unreported. An earlier release from the same stage
that expired while a newer one is still within its window is reported
through the newer one: the stage is the same, and the newer transaction
either lands and moves the account or expires and raises the warning, which
then gives the attempt count, or says the stage has signed more than one
transaction if a leaf repeated. Because a one-time leaf has signed two messages, a reused stage that is still live
raises a warning even while the newest release is within its window: until
the account moves, the stage rests on Falcon-1024 and Ed25519. A stateless
family has no leaf to reuse, so it reports only the in-flight note.
Warnings appear in the daemon log once when they
appear and once when they clear, in authenticated `/status` `warnings`, in
apadmin's status bar, and in apshell's `rotate status`; notes appear in
`/status` `notes`. The remedy for an expired release is a rotate-only spend
through the endpoints above. Alerts themselves are observational. The release
history that feeds them also guides one-time leaf selection, so a missing
warning does not establish that no leaf was reused.

`/keys` response:

- `keys[]` with `address`, `public_key_hex`, `key_type`. The list is the
  whole of an unlocked signer's keys: a signer that locks while it builds the
  list answers as a locked signer does (403, `locked`), never with a short or
  empty list
- optional `authorization_kind` with closed account-authorization values
  `ed25519`, `native_pq`, or `logic_sig`. It is derived from the durable key
  category and is authoritative for choosing the transaction authorization
  envelope. Witness rows omit it because they are not spending accounts.
  Clients read it rather than derive it from `key_type`. apshell refuses a
  row without a kind it knows on the prepare path (building a transaction,
  `canSignFor`) and neither lists nor shows it as signable; a pre-built group
  (JavaScript `sign()`, a transaction file, a plugin's default group,
  presign-plan managed slots, cosigned contextual positions) reads no kind and
  leaves authorization to the signer.
- optional `signing_flow`: explicit signing choreography label. `cosigned2`
  selects the user-first bounded
  component/cosigner/assembly flow for a cosigned account's spends and rekeys,
  on a plain or bounded host, `rotating1` selects the rotating account
  prepare and sign flow, and empty means ordinary `/sign`, the path of a
  bounded or plain host account without a cosigner too. Clients
  dispatch these cases explicitly and fail closed on labels they do not
  implement, the retired `cosigner1` and `bounded1` included.
- optional `cosigner_component_key_type`: the cosigner component key type used by
  this key's `signing_flow` (for `cosigned2`)
- optional `host`: present for a bounded or plain host
  account, with an empty `signing_flow` or `cosigned2`.
  It contains `contract` (`bounded2`, `bounded3`, or `plain1` for a plain host account without bounds),
  `base_signature_arg_layout`, `rekey` (`refused` or `spending_key`),
  optional `rekey_list` (`contract` `rekey_list1`, `depth`, and `root`: a pure
  rekey may go to a listed address with the spending key alone, under
  `rekey: refused` (*only these*) or, with a cosigner, `rekey: spending_key`
  (*plus cosigned*); the entries are never published), `cosigner` (for
  `cosigned2`; its `required_on` is `[spend]` when `rekey: refused`, or
  `[spend, spending_rekey]` or `[spending_rekey]` beside
  `rekey: spending_key`), `runtime_args`,
  `derived_args`, the path-specific
  `argument_layout` (each slot with `spend`, `spending_rekey`, and
  `listed_rekey` rules), and `bounds`. `bounds` is present on `bounded2` and
  `bounded3` and absent on `plain1`, which has no host rules; it holds
  `spend_effects`, `max_fee` (the fee ceiling: always present on `bounded2`,
  and `0` is a value; on `bounded3` the ceiling of every transaction but a key
  registration, absent when there is none), `keyreg_max_fee` (`bounded3` only:
  a key registration's ceiling, absent when there is none) and
  `layer3_policy`. A client takes the fee ceiling from `bounds` on a
  `bounded2` host, never from a zero, and refuses a host whose `contract` and
  `bounds` disagree. This is routing and assembly
  metadata, not permission; signer
  classification and stored bytecode remain authoritative.
- optional `logic_sig_resources`, containing final compiled program bytes and
  path-specific argument-byte and maximum-opcode-cost ceilings; a bounded row
  has `spend`, `spending_rekey`, and `listed_rekey` cells, and a pure rekey to
  a listed target is sized from `listed_rekey`. There is no follower cell for
  a group-signing account's later transactions (see
  [Group-signing LogicSig DSA](#group-signing-logicsig-dsa))
- optional `is_generic_lsig`
- `valid_rekey_target`: the value this aplane key recorded when it was created,
  from its key type's declaration then (always present). When it is false, the
  signer refuses a rekey of any account to this address, the account's own
  included, under every `rekeys` setting (`rekey_target_not_valid`)
- optional `label` and `generated_by`: the key's provenance as its record
  holds it (see [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#key-files)). A label
  locates a key and grants nothing; `generated_by` is the principal ID that
  generated or imported the key. A key written before provenance existed has
  neither. Older SDKs ignore both, as they ignore any field they do not know
- optional `is_witness_key`: cosigner-key rows set it and use `address` as
  the Witness Key ID, not as an Algorand spending address.
  Witness Key IDs are always 52-character uppercase base32
  SHA-512/256 digests over the domain-separated key-type/public-key tuple;
  `public_key_hex` carries the full component public key.
- optional `signing_args`: the key file's stored signing schema captured at
  generation time, not the live template/provider schema; this is what the
  signer enforces at sign time for that specific key. SDK consumers must treat
  an absent field the same as an empty list.
- optional `parameters`: non-secret key creation parameters needed by clients
  to orchestrate key-type-specific workflows. For cosigned account rows this
  includes `cosigner_public_key`, the cosigner public key embedded in the
  account LogicSig bytecode; its key family and size are those of the
  account's `cosigner_component_key_type`. SDK consumers must treat this as
  signer-owned metadata, not as proof of remote cosigner endpoint ownership.
  Host account rows expose only the reviewed public parameter projection: the
  recipient list the program enforces, under the name its template gives that
  parameter (`recipients` for a plain host), and the framework-injected
  `cosigner_public_key`. A
  template account's inline list is left out when the template is not
  registered here as it was when the account was made, since only the template
  names the parameter. Newly stored bounded parameters are
  omitted until explicitly classified as public; `/keys` never defaults to
  exposing the complete stored creation-parameter map.
- optional `template_provenance_status`, `template_provenance_note`; these are
  informational comparisons between stored key template
  provenance and the registered local definition, not signing gates. The
  fingerprint covers behavior and a YAML template's `valid_rekey_target`, and
  is identifier-independent, so renaming a
  `key_type`, family, or base key type does not by itself produce a conflict

`template_provenance_status` values:

- `conflict`: the stored `template_fingerprint` is not byte-identical to the
  registered local provider/template fingerprint for `key_type`. That includes
  a stored fingerprint with another version prefix than the current `1:`, with
  no prefix, or with a malformed hash
- `unavailable`: no provider/template fingerprint can be resolved for
  `key_type`

Absence of `template_provenance_status` means no provenance note is known or no
stored provenance was available. These fields do not change `/sign` behavior.

`/status` response:

- `node_role`: optional signer node role (`signer` or `cosigner`); omitted when unset
- `role`: the caller's role, the role its SSH key is enrolled in (`client` or
  `agent`)
- `agent_changes`: the node's `agent_changes` setting (`review` or
  `direct`), how a change an enrolled agent files takes effect: held for the
  operator's review, or applied at once by its filing. It is a setting, not
  policy, so it is reported while the signer is locked too. A filing reads
  the mode again under the store mutation lock and acts on that read
- `build_version`: apsigner build string for skew diagnosis
- `state`: runtime state (`locked`, `unlocked`, `recovery`, or `unknown`)
- `signer_locked`: false exactly when the signer can sign
- `key_count`: number of loaded keys
- `keyset_revision`: process-local unsigned revision counter for the published
  key snapshot. It starts at a random value below 2^52 on process start and
  increments after each successful key reload/snapshot publish, so it stays
  below 2^53 and exact as a JavaScript number. Clients may compare this value
  for equality across status polls to decide whether to refresh `/keys`. It is
  not a durable storage version and carries no order: a restarted apsigner
  starts elsewhere, so a revision a client cached before the restart almost
  certainly does not match the new process's, and the client refreshes.
- `approval_wait_seconds`: effective manual signing approval wait, in seconds,
  for the product runtime. Clients may use this value to size `/sign`
  request deadlines. Clients must tolerate this field being omitted.
- `warnings`: optional persistent operator-facing health warnings. Clients
  should display non-empty warnings and must tolerate this field being omitted.
  They include rotating account alerts (see Rotating accounts); those name
  accounts and never appear on `/health`. The store inspection behind the deleted
  archive's warnings is shared with `/health` and reused for 5 seconds.
- `notes`: optional informational lines that need no action, such as a
  rotating account's release still in flight, a live stage the signer is
  still scanning for, or an authorizer it could not place. Clients must
  tolerate this field being omitted.
- `rotating[]`: optional, one `signerapi.RotatingAccountStatus` per rotating
  account from the worker's last complete pass (a pass during which a lock
  refused or cut an account's key use is treated as not having happened and
  publishes nothing, so this and the alerts in `warnings` stay as the pass
  before it left them): `account`, the observed `authorizer`
  and `round` (absent when the last read failed), `classification`
  (`stage`, `held_key`, `unknown`, `unobserved`), `stage` when classified as
  a stage, `cached_entries` (the number of sparse address records),
  `preparation` (`locating`, `preparing_successor`, `ready`, `unresolved`),
  and optional `recovery`
  (`signerapi.RotatingRecoveryStatus`: the active grant's `kind`,
  `grant_id`, `stages_charged`, `max_stages`, `active_seconds`, `hint` and
  `found_stage`; why the last grant `stopped`, with `stopped_kind`,
  `stopped_grant_id` and `stopped_stage`; the automatic
  `allowance_spent`, `allowance_max` and `suppressed_authorizer`; and
  optional `lookup` (`signerapi.RotatingStageLookupStatus`), the chain lookup
  the active grant began with, or the last stopped grant's when none is
  active: `outcome` (`candidate`, `unavailable`, `no_outgoing_rekey`,
  `not_current`, `not_a_stage_program`, `wrong_network`), and for a
  candidate its `stage` and `probe` (`matched`, `missed`, `already_cached`;
  absent when the probe was cut short), with the spend's `tx_id` and
  `round` when one was read. `lookup` is absent when no lookup ran,
  including when no Indexer is configured). Absent while locked or without
  rotating accounts. Clients must tolerate the field being omitted.

`/keytypes` response:

- `key_types[]` with `key_type`, `family`, `display_name`, `description`, optional `authorization_kind` (`ed25519`, `native_pq`, or `logic_sig`), `mnemonic_word_count`, `mnemonic_import`, `mnemonic_scheme`, optional `signing_flow`, optional `cosigner_component_key_types` (the cosigner key types an account of the type can take, the default first: one for a fixed bounded type, `aplane.witness-falcon1024.v1` and `aplane.witness-ed25519.v1` for a plain host), optional definition-level `host`, optional `per_key_contract`, optional `boundary_schema`, `valid_rekey_target` (always present: the key type author's current declaration that an aplane key of this type may be the signing authority an account is rekeyed to, its own account included, subject to that key's own restrictions; each aplane key records it when created; see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#valid-rekey-target)), optional `deprecated`, `creation_params[]`, `runtime_args[]`
- each `creation_params` entry includes `name`, `label`, `description`, `type`, `required`, and optional `max_length`, `input_modes[]`, `options[]`, `min_items`, `max_items`, `min`, `max`, `example`, `placeholder`, `default`
- each `input_modes` entry includes `name` and optional `label`, `transform`, `byte_length`, and `input_type`
- each `runtime_args` entry includes `name`, `type`, and optional `label`, `description`, `required`, `byte_length`, and `max_size`

`per_key_contract: true` marks a type whose accounts each select their own contract at
generation. It has no `signing_flow` or `host`, so clients route its
accounts by `/keys`. Its optional cosigner stays a plain optional parameter: a
reference never turns into a required selector with a default.

`boundary_schema` names the boundary file grammar a per-key type's requests take:
`aplane.boundary.v1` on every plain host. It is absent on a type whose requests no
grammar describes. Clients offer boundary presets and boundary files only when it
names a grammar they know, never from `per_key_contract` alone.

`deprecated`, when true, marks a key type new accounts should not use (the v1
hash plain hosts, whose v2 successors replace them). A deprecated type still
signs and can still be generated; generation warns.

`/keytypes` is a metadata contract. It describes enabled key types and their
creation/runtime argument shapes for new key generation. The
`runtime_args` here come from the live template/provider schema and are
distinct from the per-key snapshot returned by `/keys`, which is the source of
truth for signing an existing key. `mnemonic_import` is the explicit user-facing
mnemonic import capability; clients must not infer importability from
`mnemonic_word_count`. It does not otherwise expose whether the binary
has populated signer-side signing, keygen, or mnemonic registries.
Client/signer provider-boundary refactors must preserve this schema and field
meaning.

`/keytypes` answers while the signer is locked, in the same shape. A locked
store's key type activation records cannot be read, so the locked answer lists
the built-in key types only: those enabled by default for the node's role
(`native.ed25519`, `native.falcon1024` and `aplane.falcon1024.v1` on a signer node; the two
witness key types on a cosigner node). A library key type the store enables
(`aplane.ed25519.v1`, a rotating type) and every template-backed type appear
only after unlock. Cosigner reference options apply as when unlocked: they
live outside the generation and need no unlock.

The plain Falcon, Ed25519, SLH-DSA-SHA2-128s and leanSPHINCS LogicSig types are plain
hosts, listed in `/keytypes` as per-key types (`per_key_contract`) with
`boundary_schema` `aplane.boundary.v1`: `aplane.falcon1024.v1` on every signer node,
since it is default-enabled, and `aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and
`aplane.leansphincs-beta.v1` once enabled. The advertised LogicSig types report
`mnemonic_import: false`.
See [plain hosts](ARCH_KEYTYPES.md#plain-hosts).

The `family` field carries the middle segment of the canonical
`publisher.family.vN` identifier and is intended for display and grouping;
the canonical `key_type` is what clients send back on subsequent requests.
Clients route signing by the advertised `signing_flow`; server registries and
stored metadata resolve the provider and any composed template's base primitive.

`/admin/generate`:

- request has `key_type`, optional `parameters`, and optional `label`: the
  key's label, unique on the node (`409` `label_in_use` when another aplane
  key holds it). The key records the label and the caller's principal
  (`generated_by`), which `/keys` reports
- no `name` field
- an agent's request follows the agent rules (`400` `bad_request` otherwise):
  - it gives a `label`
  - it names a cosigner only by the Witness Key ID of an imported reference,
    in the `cosigner` parameter. A `cosigner_public_key`, or a reference
    name, is refused. A `cosigner_key_type` that contradicts the reference
    is refused, as it is for any caller
  - the signer resolves the ID against its references under the store's
    mutation lock, which reference changes also take, and refuses the
    request unless the account resolution chose embeds that reference's key
    and type, and no other cosigner
  - a `cosigner` on a key type that takes none is refused, not ignored
  - when no valid reference has the ID and some reference files are not
    valid, an agent is told so, not which files or why: `/cosigners` leaves
    them out
- a parameter the key type does not take is `400` `bad_request` naming it,
  for any caller, never dropped: a native or witness key type takes none, a
  rotating one only `network`, and a LogicSig key type those it declares
  (see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#account-generation))
- a request from a connection whose key was revoked is refused with `401`
  `unauthorized` at admission, under the mutation lock, even when the key has
  been enrolled again since
- response has `address`, optional `public_key_hex`, `key_type`, optional
  `is_witness_key`, optional `parameters`, and
  optional `warnings`: a list of strings, the signer's advice about the account it
  created, such as a fee limit below what the account's own transactions cost,
  or a cosigner key this signer also holds as an account's key.
  A warning refused nothing
- no mnemonic in REST response
- a LogicSig generation that cannot compile its TEAL answers:
  - no algod (none configured for `teal_compile_network`, or the signer could
    not build a client for it): `503` `unavailable`, with the message
    `key generation failed: no algod for TEAL compilation; set a valid
    networks.<network>.algod.server in the signer's config.yaml for the
    network that teal_compile_network names, and restart the signer`
  - the compile outlasting the signer's own 15-second timer, waiting for
    algod's reply or reading it: `503`
    `unavailable`, `key generation failed: algod did not answer the TEAL
    compile within 15s`
  - the caller's deadline or cancellation, algod failing the compile, or any
    other internal failure: `500` `internal`, `key generation failed`

  No reply carries algod's error, the endpoint or the token, and no key is
  written

`/admin/generate/prepare`:

- request is `/admin/generate`'s, judged under the same rules for the caller's
  role, the agent rules and the label check included. The parameters are
  checked by the check generation runs, a generic LogicSig's provider or
  every other key type's generator, so a parameter the key type does not
  take is refused here as there, and a key type no LogicSig provider
  describes is refused when this signer has no generator for it
- creates nothing, changes no store state, and grants nothing: generation
  repeats every check
- response has `key_type`, optional `parameters` (normalized, with a
  cosigner's Witness Key ID resolved to the reference's public key), optional
  `host` (the account's host contract; a cosigner's `component_key_id` is its
  Witness Key ID, and fields set only from the final program are absent), and
  optional `warnings`. No address: it depends on a spending key that does not
  exist yet
- open to clients and agents (`keys.generate`)

`/admin/generate/compare`:

- `POST`; agents only (`keys.compare`, which the product admin's allowlist
  also holds), `403` for a client; a locked signer answers `403 locked`
- request is `/admin/generate`'s with `address`, a key the caller generated.
  It tells apdeploy whether a key it already holds under a deployment's label
  is the one the deployment would create. `address` names the key as the
  node names its keys, in canonical form: an Algorand address on a signer, a
  Witness Key ID on a cosigner, where an agent compares the witness keys it
  generated; any other value, none included, is `400 bad_request`
- an agent compares only the keys whose `generated_by` is its own principal,
  as it reads only their policies; a caller of any other role compares any
  key. A key the node does not hold is `404 not_found`, and a client's,
  another agent's, or one that records no generator is `403 forbidden`
- the key is read from the store, under the store's mutation lock, which
  every key write takes, never from the key index the signer serves, which
  a reload that failed after a key change leaves behind the store: a key
  deleted and made again under the same address (a generic LogicSig's is
  its program's hash) is compared as the store records it, its generator
  and key type included. An entry in the keys directory that does not read,
  a damaged key file or one that is no aplane key, leaves the store
  defective (the next reload enters recovery) and what it records unknown,
  so the comparison refuses with `500 internal` whichever key it names, as
  an agent's enrollment approval does; a retry does not help until the
  operator repairs the store
- the request is prepared as `/admin/generate/prepare` prepares it, with
  every check generation makes before it builds the key, so a request
  generation would refuse is refused rather than compared, unless only
  building the key (rendering and compiling its program, writing its file)
  finds the fault. Among them are a key type the operator disabled, a
  `require_contained` or `require_cosigner` set since the key was made, and
  a rotating key type's network. The label check is the one difference: the
  compared key's own label passes it, and a label any other key holds is
  still `409 label_in_use`
- creates nothing, writes nothing, and mints no generation
- response has `result` and optional `differences`, a list of facts, each
  with `fact` and, for a parameter, `name`. The facts are compared in order:
  - `key_type`: when it differs, nothing else is compared
  - `definition`: the fingerprint of the definition the key records as its
    provenance, against the one the request would record. A key type with
    no definition fingerprint (a native or rotating key, the plain host's
    plain program) records none, and its request would record none either:
    there is no definition to compare, and it is no difference
  - `parameter`: each normalized creation parameter either side has, by
    name. A key whose host has a rekey-to list records `rekey_to_root`,
    which generation derives from the new spending key and a request never
    carries, so it is left out there; on any other key a parameter of that
    name is compared, since a generic template may declare one (a composed
    template may not: install refuses it)
- `result` is:
  - `match`: no fact differs and every fact either side has is established;
    `differences` is absent
  - `differs`: at least one fact differs; `differences` lists those
  - `unverifiable`: none differs, and at least one cannot be established
    from the key's record; `differences` lists those. A key that records no
    definition fingerprint while the request would record one leaves
    `definition` unverifiable. Only LogicSig keys record their creation
    parameters. Of the other key types only a rotating one takes any, its
    network, and it keeps that as a genesis hash only in its encrypted
    payload, which a scan of the store does not read out, so a rotating
    request, which must name a network, always compares as `unverifiable`,
    never a match. A native or witness request with a parameter is refused
    before any comparison, as its generation would be
- the answer names facts, never the key's values. It is still an equality
  test of each value the key records against the request's: a request
  names a value and learns whether the key records the same one, for every
  creation parameter, those `/keys` does not list included, and `rekey_to`,
  a rekey-to list's entries, as one whole list. That is the caller's own
  key, which it generated from a request naming those values; any other
  key is refused before the request is prepared, so the comparison reveals
  nothing of a key that is not the caller's
- the boundary digest is not a fact of its own: a key does not record it,
  and it is a digest of the selected program's fingerprint, its profile and
  its behavior parameters, which the definition fingerprint and the
  parameters already fix, so it could never disagree with them

`/cosigners`:

- `GET`; agents only (`cosigners.view`), `403` for a client
- response has `cosigners`: every valid cosigner reference on the node,
  whether the operator imported it or an agent's reference change did
  (approved, or applied by its filing under `agent_changes: direct`), and
  whether or not an account uses it, each with `name`,
  `component_key_type` and `component_key_id` (its Witness Key ID, as
  `host.cosigner.component_key_id` carries it for an account that embeds
  the key). A reference file that is not valid is left out
- answers on a locked signer, as `/keytypes` does

`/policy/context`, `/policy/default`, `/policy/keys/{selector}`:

- `GET`; agents only (`policy.view`), `403` for a client; a locked signer
  answers `403 locked`. They let an agent see what a policy change it
  proposes would be judged against. They give no source token or token
  binding, no file path, and no warning about another key; the default and
  a key's document are given whole, so on a cosigner an agent sees each
  external source's `base_url`, check paths and token header, but never a
  token. Error messages are fixed text, without store detail
- `/policy/context` has `node_role`, `rules_version`, `networks[]` (each
  `network` and base64 `genesis_hash`), `assets[]` (the node's effective ASA
  table: each `genesis_hash`, `asset_id`, `name`, `unit_name`, `decimals`,
  `origin` (`builtin` or `operator`), and `network` when a token names the
  genesis hash), and the digests a change names as its base:
  `context_sha256`, `policy_set_sha256` and `snapshot_sha256`
  (`admin.Service.GetPolicyContext`, the same values `policy_context` gives
  the admin protocol)
- `/policy/default` and `/policy/keys/{selector}` have `selector`, `source`
  (`own`: the key's own document; `default`: the node default, which governs
  a key with no document of its own), `document` (the exact stored text),
  `sha256` (of the document) and `snapshot_sha256`, all read from one state
  of the node's policy. A `snapshot` query parameter, a SHA-256 digest in
  hex of either case (anything else is `400 bad_request`), pins the read:
  when the node's policy snapshot is no longer that digest the read is
  refused with `409 policy_snapshot_changed`, so a read and a later change
  can name the same base
- `/policy/keys/{selector}` names a key the node holds (an address on a
  signer, a Witness Key ID on a cosigner), otherwise `404 not_found`
  (`default` included: the default has its own route). An agent reads only
  the keys whose `generated_by` is its own principal; any other, a client's
  or another agent's, is `403 forbidden`. `/keys` already names each key's
  generator, so the refusal reveals nothing

`/changes`, `/changes/{id}`:

- agents only (`changes.propose`), `403` for a client; a locked signer
  answers `403 locked`. An agent proposes a policy change, an asset to
  add to the ASA set, or a cosigner reference to import, and reads and
  withdraws its own. It never sees another agent's change: one names as `404
  not_found`. Under `agent_changes: review` a proposal is applied only when
  the operator approves it (see `approve_change` in
  [ARCH_ADMIN.md](ARCH_ADMIN.md)); under `direct` the filing applies it at
  once (below)
- `POST /changes` files a change. The request has `request_id` (optional,
  at most 128 of `A-Z a-z 0-9 . _ : -`), `kind` (`policies`, `asset` or
  `reference`), and exactly the content its kind names (`400 bad_request` otherwise). For
  kind `policies`, `policies`: `base_policy_set_sha256` and
  `base_snapshot_sha256`, the base the agent read from `/policy/context`,
  and `documents[]`, 1 to 64, each with `selector` (`default`, or a key the
  agent generated) and `document`, the whole new text. Filing admits the
  connection under the store mutation lock (not revoked, the key still
  enrolled, the signer unlocked and not in recovery; `401 unauthorized` for
  a revoked key) and judges the proposal there: every selector the default
  or a key the agent generated (`403 forbidden`; `404 not_found` for a key
  the node does not hold), the base the node's current one (`409
  policy_snapshot_changed`), the documents valid as the node would admit
  them, the policy set they leave within its size limit included (`422
  policy_invalid`), and a change (`409 no_change`). Answers `201` with the
  filed `change`; a repeated `request_id` with the same content answers
  `200` with the change it filed and `replayed: true`, whatever the node's
  policy is by then, and with other content `409 change_conflict`. A filing
  written but not durable answers `503 unavailable`; a retry with the same
  `request_id` returns the change once the queue is durable. An agent has
  at most 16 changes and 8 MiB of documents open (`429 change_queue_full`),
  and the node 64 and 32 MiB. Filing first marks stale every pending change
  whose base the node has moved from. Send a `request_id`: under `direct`
  it is how a filing whose answer was lost, or that answered `503`, learns
  what became of its change
- for kind `asset`, `asset`: `network` and `asset_id`, checked as
  `/assets/lookup` checks them; the node never takes an observation from
  an agent, and a request carrying one is `400 bad_request`. Under the
  store mutation lock the filing admits the connection, resolves the
  network to its chain (`400 bad_request` for one the node does not know)
  and answers a repeated `request_id` from the change it filed, matched on
  the chain and the asset (`409 change_conflict` for another), without
  reading the chain again. Without the lock it reads the asset from the
  node's algod as `/assets/lookup` does, with its refusals: `409
  asset_in_set`, `404 not_found`, `503 unavailable`. Under the lock again
  it checks the network still names the chain (`409
  policy_snapshot_changed` otherwise) and the asset is still addable, and
  files what it read. Each hold reads the node's `agent_changes` mode, and
  a mode that changed between them, either way, refuses the filing with
  `409 agent_changes_changed`, nothing filed: read `/status` and submit
  again. An agent proposes an asset once at a time (`409
  change_conflict`); other agents may propose it as well. Approving an
  asset changes the ASA set, which the snapshot of every pending policy
  change digests, so each of those reads `stale` once it is applied
- for kind `reference`, `reference`: `name`, 1 to 64 characters, and
  `envelope`, the cosigner's public witness document
  (`aplane.witness-key-public.v1`: `schema`, `key_type`, `witness_key_id`,
  `public_key_hex`), as the operator's `apadmin cosigner import` takes it.
  A signer node only: a cosigner node answers `403 forbidden`. The node
  parses the envelope as that import does, and the name must already be a
  reference name in its canonical form (lowercase letters, digits, `.`,
  `-`, `_`, starting with a letter or digit, no `..`), else `400
  bad_request`. Under the store mutation lock the filing admits the
  connection, answers a repeated `request_id` by its content digest, and
  judges the proposal against the node's cosigner references: the same
  key already under the name, or the key under another name, is `409
  no_change` (an agent names a cosigner by its Witness Key ID, which
  `GET /cosigners` lists); anything else under the name, an entry that is
  not a valid reference included, is `409 reference_in_use`; references
  that cannot be read are `503 unavailable`. An agent proposes a name once
  at a time (`409 change_conflict`). An approval imports the reference and
  mints no generation; it makes no policy or asset change stale, nor they
  it. A reference change is stale once its name is used, or its Witness
  Key ID is under another name
- a change has `id` (`chg-` and 16 hex digits), `request_id`, `kind`,
  `state`, `selectors` (a policies change's keys; `[]` for an asset or a
  reference), `content_sha256` (the digest of its kind and content an
  approval names: a policies change's base and documents, an asset
  change's network, chain, ID and every field the node observed, not when,
  or a reference change's name, key type, Witness Key ID and public key),
  `created_at`,
  `expires_at` (7 days on), `state_changed_at`, `stale` (a pending change
  whose base the node has moved from: no approval applies it),
  `generation_id` once applied (none for a reference, which mints no
  generation), `reason` (the operator's on a rejection, or why an
  application failed: a fixed text, naming the code where the node had
  one, never the node's error), `asset` for an asset change (`network`,
  `genesis_hash`, `asset_id`, receipts included), `reference` for a
  reference change (`name`, `key_type`, `witness_key_id`, receipts
  included), and its content while it is open on `GET /changes/{id}` only:
  `policies`, the asset's `observed_at` and `observation` (the
  `/assets/lookup` shape, `total` a decimal string), what an approval
  reads again and must find unchanged (a direct filing reads the asset
  once, so its observation is that read), or the reference's
  `public_key_hex`.
  States: `pending`, `applying`, `applied`, `failed`, `unknown` (the
  store's lineage cannot tell whether an interrupted application's commit,
  an approval's or a direct filing's, landed), `rejected`, `withdrawn`, `expired`, `stale` and `revoked` (its
  agent's key was revoked). A change that ends drops its documents,
  observation or public key; the node keeps its receipt 7 days, at most 128 of each
  agent's and 1,024 in all, the oldest dropped first
- `GET /changes` lists the agent's changes newest first, `limit` 1 to 100
  (50 by default) and `cursor` the `next_cursor` a page gave; `GET
  /changes/{id}` reads one; `DELETE /changes/{id}` withdraws a pending one
  (`409 change_not_pending` once it is not) and answers its receipt; a
  withdrawal written but not durable answers `503 unavailable`, and the
  node writes the queue again before its next change
- each principal makes at most 30 filings and withdrawals a minute,
  counted as chain reads are; past that `POST` and `DELETE` answer `429
  rate_limited` without taking the store mutation lock. An asset filing,
  which may read the network, also counts one chain read. Under
  `direct` a policies or asset change, each of which mints a generation
  that copies the node's store, also counts against at most 60 direct
  changes an hour per agent. It is charged under the store mutation lock
  once the filing is judged, and refunded when the queue then files
  nothing (a conflict, or a publish that fails outright), so what is
  counted is each direct change the queue filed, whatever became of it, a
  failed one included. Past that the filing answers `429 rate_limited`,
  saying each such change copies the store, nothing filed. The limit
  bounds the store's growth, not what the agent may change; a reference
  change mints no generation and is not counted. The count is held in the
  daemon's memory, in a fixed window per agent that starts at its first
  charge, so a restart resets it
- under `agent_changes: direct` (`internal/signerapp/admin/changes_direct.go`)
  `POST /changes` applies the change as an approval would, in the same
  hold of the store mutation lock that admitted the agent and read the
  mode, the agent recorded as the one who decided it. Judged as above, it
  is checked as an approval checks it, but for an asset change, whose
  filing's own read, seconds old, is the only one: no second read is made.
  For a reference change the name must not be held by another reference
  change (`503 unavailable`, from `reference_name_held`, retry shortly)
  and the reference directory is synced before it is read (`503
  unavailable` if it cannot be). The daemon needs its audit log: without
  one, because it could not be opened at startup, the filing answers `503
  unavailable` ("try again later"), but no retry succeeds until the
  operator repairs the audit log and restarts the daemon. It is then
  filed already `applying`, committed or imported, and its outcome
  recorded. Every outcome the queue holds durably answers `201` with the
  change, its state saying what became of it: `applied` with
  `generation_id` (none for a reference), `failed` with `reason` (the node
  refused it after filing it, before any commit, or the commit did not
  land; a failed change is not returned to review), or `applying` while
  its outcome is still being read (an uncertain commit or import, or an
  outcome the queue could not record). `GET /changes/{id}` only reads the
  change: one left `applying` because the queue could not record its
  outcome is resolved, from the store's lineage or the name's file, by the
  next hold that files a change, which resolves changes left applying
  before it answers a retry, so by its agent's retry with the same
  `request_id` or any agent's new filing, under either mode, or by the
  operator's next approval or the next unlock; a reference change's also
  by the operator's next cosigner reference import or removal, or a
  restart. An uncertain commit is resolved by the store's reconcile. An
  application whose reservation the queue may not hold durably, and
  whose outcome it could not record either, answers `503 unavailable`; a
  retry with the same `request_id` returns the change once the queue is
  durable. A refusal before the change is filed answers as under `review`
  and files nothing. Changes filed under `review` stay pending after a
  switch to `direct`. A switch to `direct` is published only once it is
  saved, so a filing never acts on a `direct` that a restart would not
  keep
- the queue is `identities/default/pending_changes.json`, outside the
  generation tree and never in a backup (see [ARCH_STORE.md](ARCH_STORE.md))

`/assets/lookup`:

- `POST`; agents only (`policy.view`), `403` for a client; a locked signer
  answers `403 locked` and reads nothing
- request has `network` and `asset_id`, both required (`400 bad_request`);
  a network the node has no genesis hash for is `400 bad_request`
- response has `asset`: one observation of the asset through the node's own
  algod for that network, with `network`, `genesis_hash`, `asset_id`,
  `name`, `unit_name`, `decimals`, `total` (a decimal string: totals reach
  2^64-1), `default_frozen`, `url`, `creator`, `manager`, `reserve`,
  `freeze` and `clawback` (`admin.Service.LookupASA`). The read lasts at
  most 15 seconds and ends when the request does. An asset the node's ASA
  set already has, built in or confirmed, is `409 asset_in_set` and is not
  read; one the algod answers it does not have is `404 not_found`; any other
  failed read, a network with no algod configured included, is `503
  unavailable` with a fixed message that names nothing of the node's algod.
  The node keeps nothing: the observation is the agent's to show, and the
  node never takes one back from an agent
- each lookup counts one against the principal's 20 chain reads a minute,
  which `/accounts/authorizers` shares, counted from its first in the
  window; every lookup that passes the request checks counts, one the
  signer then refuses included. Past that the route answers `429
  rate_limited` without reading the network. The budget is in memory and
  starts over when the signer restarts

`/accounts/authorizers`:

- `POST`; agents only (`policy.view`), `403` for a client; a locked signer
  answers `403 locked` and reads nothing. apdeploy asks it whether a
  deployment's declared rekeys happened
- request has `network`, `key` and `accounts`. `key` names an aplane key
  the agent generated, as the node names its keys, and admits the agent as
  it does for a key's policy read: a key the node does not hold is `404
  not_found`, a client's, another agent's or one that records no generator
  `403 forbidden`. It does not scope the accounts: an agent with one key may
  read any account's authorizer, which is public chain data. `accounts` are
  1 to 16 distinct Algorand addresses, each in its canonical form. A missing
  `network` or `key`, any other `accounts`, or a network the node has no
  genesis hash for is `400 bad_request`
- response has `network`, `genesis_hash`, `round` (the earliest round among
  the accounts read), `accounts[]`, each read account's `address` and
  `authorizer`, its auth address or, when it has none, the account itself,
  and `unread[]`, the accounts whose own read failed, each list in the
  request's order. It carries no balance, and the node keeps nothing
- the accounts are read through the node's own algod for the network, its
  genesis hash checked first (`chainread.Reader.ReadAccounts`), in at most
  15 seconds, ending when the request does. An account the algod answers
  for under another address is unread. When no account is read, a node on
  another chain or a network with no algod configured included, the route
  answers `503 unavailable` with a fixed message that names nothing of the
  node's algod; the signer's log has the read's detail, the node's failure
  or each account's
- the checks run in this order: the request's shape and address forms, the
  network's mapping, the key, then the budget. Each account counts one
  against the principal's 20 chain reads a minute, which asset lookups
  share. A request that passes every check before the budget counts all its
  accounts, one the node then fails to read included (a mapped network
  with no algod among them); a refusal before the budget, an unmapped
  network included, counts nothing. One the budget has no room for is `429
  rate_limited`, counts nothing and reads nothing

`/admin/keys`:

- `DELETE` with query param `address`
- a client deletes only a key it generated over the same SSH connection, from
  any of its channels, while the key has no policy or source tokens of its own
  (`403 key_delete_refused`). The connection is the session, however long it
  stays open; a reconnection is a new one and can delete none of the earlier
  keys. The checks run in order: unlocked and not revoked, the key held (`404
  not_found`), created on this connection (and, for a generic LogicSig, not made
  again, restored or re-encrypted since), no policy or tokens of its own, room
  in the deleted archive (`409 deleted_archive_full`). See
  [ARCH_SECURITY.md](ARCH_SECURITY.md#client-key-deletion)
- nothing on chain is read: the account's balance, accounts rekeyed to the key,
  and cosigned accounts that name a witness key are the caller's to check
- success response is the empty object `{}`; non-2xx failures use
  `ErrorResponse`

`/health`:

- `status` (`healthy` or `degraded`)
- `service`
- `build_version`: apsigner build string for skew diagnosis
- `signer_locked`
- `warnings`: optional persistent operator-facing health warnings. `/health`
  is unauthenticated, so its warnings omit error detail such as store paths
  (the authenticated `/status` warnings keep it), and the store inspection
  behind them, shared with `/status`, is reused for 5 seconds.

### Sign Cancellation Semantics

`/sign` is a synchronous HTTP API. While a request is live,
apsigner tracks its optional `request_id` in memory so `/sign/cancel` can cancel
the request context and withdraw any pending manual approval prompt. This
tracking is not a durable request table, not a polling API, and not an exposed
async signing state machine.

Cancelable: live `/sign`, `/sign/rotating/sign`, and approval-bearing base `/sign/component`. Cosigner-only
`/sign/component` and `/sign/assemble` request IDs are correlation-only. Once a cancelable request
is no longer live, later `/sign/cancel` calls return `state:"not_found"`.

`/sign/cancel` request (`signerapi.CancelSignRequest`):

- `request_id`

`/sign/cancel` response (`signerapi.CancelSignResponse`):

- `state`

`/sign/cancel` withdraws a live `/sign`, `/sign/rotating/sign`, or
approval-bearing base
`/sign/component` request. It is idempotent
for client behavior. A valid, authenticated cancel request returns `200` with
its `state`; cancellation miss is represented in `state`, not as an HTTP
error. Cosigner-only `/sign/component` and `/sign/assemble` request IDs are
correlation fields rather than live cancel handles and return `not_found` if
supplied to `/sign/cancel`.

Cancel response states:

- `canceled`: apsigner accepted cancellation for a matching live request,
  canceled a pending approval prompt, or accepted a duplicate cancel while that
  live request was unwinding.
- `not_found`: no live cancelable request matched the supplied `request_id`.

Invalid `request_id` syntax returns `400`.

### HTTP Status Mapping

| Condition | Status |
|-----------|--------|
| Malformed JSON | 400 |
| Unknown request field, or data after the JSON value | 400 |
| Request body read failure | 400 |
| Oversized body | 413 |
| Wrong method | 405 |
| Missing/invalid credentials | 401 |
| Product runtime unavailable / node failure | 503 |
| Key generation with no algod for TEAL compilation (DSA or generic LogicSig) | 503 (`code:"unavailable"`, saying what to configure) |
| Key generation's TEAL compile outlasting the signer's 15-second timer | 503 (`code:"unavailable"`) |
| Key generation ended by the caller's own deadline or cancellation | 500 (`key generation failed`) |
| Authorization denied by `auth.Authorizer` | 403 |
| Locked signer (handler entry) | 403 (`code:"locked"`) |
| Operator/policy rejection | 403 |
| Signer locked after planning | 403 (`code:"locked"`) |
| No approval client connected | 503 |
| Approval timeout | 503 |
| Approval wait canceled by request context or deadline | 503 |
| Invalid request shape, hex, msgpack, groups, params | 400 |
| Unknown address / missing key | 400 |
| Missing key on delete | 404 |
| LogicSig key file missing `signing_metadata_version`, or carrying the wrong version | Rejected when the file is parsed: at scan and at every key load; a restore skips that key and restores the rest. May surface as unknown address, or as 500 if the file changed after the scan |
| LogicSig key file has an unknown or inconsistent derivation record (`lsig_derivation`) | Rejected during scan; a restore skips that key and restores the rest; may surface as unknown address |
| LogicSig key file bytecode derives an on-curve address | Rejected during scan; a restore skips that key and restores the rest; may surface as unknown address; if detected during signing, 500 |
| Native Falcon key file carrying `pq_scheme` or `pq_address_salt`, or without `recovery_entropy` | Rejected when the file is parsed: at scan and at every key load; a restore skips that key and restores the rest; may surface as unknown address |
| Internal provider failure | 500 |

Additional compatibility-sensitive request failures:

- missing `txn_bytes_hex` for sign mode: `400`
- a request body member the endpoint's request type does not declare,
  including the retired `lsig_size`: `400` naming the member
- passthrough entries whose signed transaction carries no signature,
  including a multisig with no signed subsig: `400`
- passthrough entries without an existing group ID: `400`
- passthrough LogicSig entries without `lsig_resources`, with declarations
  whose program/argument sizes differ from the signed envelope, or with
  `lsig_resources` on a non-LogicSig passthrough: `400`
- immutable pre-grouped transactions that would require extra dummies: `400`
- requests whose required dummies would push the group above 16 transactions: `400`
- invalid runtime args or generic LogicSig arg decoding: `400`
- `lsig_args` on a sign-mode entry whose key is native (ed25519 or native PQ): `400`
- a required runtime argument that declares no size, left out of `/plan`,
  `/sign`, or a `/sign/component` held contextual position: `400`
- missing TEAL compile algod configuration for LogicSig generation, DSA or
  generic: `503` `unavailable`
- missing `address` query parameter on delete: `400`
- all-foreign `/sign` or `/plan` requests: `400` because apsigner has no signer-managed work to perform

### Error Model

Internal sentinel errors include, for example:

- `internal/keystore`: `ErrKeyNotFound`, `ErrStoreLocked`
- `internal/crypto`: `ErrInvalidPassphrase`, the one store-root open failure
  that means the passphrase does not open the store root

Errors are wrapped with contextual `%w`. Signer services classify them with
`errors.Is` into typed `ServiceError` kinds (`internal/signerapp/svcerr`), and
only the resulting `code` and HTTP status reach clients; sentinel identity and
message text are not part of the wire contract.

SDK-facing typed errors in Go include:

- `ErrAuthentication`
- `ErrNotEnrolled`
- `ErrEnrollment`
- `ErrSigningRejected`
- `ErrSignerUnavailable`
- `ErrKeyNotFound`
- `ErrSignerLocked`
- `ErrKeyDeletion`
- `ErrConfigNotFound`

### SDK Contracts

The companion SDK source communicates via the same HTTP REST API as `apshell`,
through an SSH tunnel authenticated with the client's enrolled SSH key;
requests carry no auth header. SDK implementation and release publication are
owned by the separate `aplane-algo/aplanesdk` repository.

The SDKs are for spender clients. They cover transaction signing (`/plan`,
`/sign`, the component, assembly and rotating requests, `/sign/cancel`) and
account inventory (`/status`, `/keys`, `/keytypes`); they also still expose key
generation and deletion. The agent-only routes (`/cosigners`, `/policy/context`,
`/policy/default`, `/policy/keys/{selector}`, `/assets/lookup`,
`/accounts/authorizers`, `/changes`, `/admin/generate/compare`) and the error
codes only they answer are not part of the SDKs: their one consumer is
apdeploy, which ships from this repository and uses `pkg/signerapi` directly.

Cross-SDK compatibility-bearing behavior:

- the high-level signing calls return one list, one entry per signed
  transaction, including any the signer appended; no call returns a
  concatenation
- passthrough semantics are first-class for final signing; passthrough
  LogicSigs require selected-path `lsig_resources`, with observable sizes
  checked against the signed envelope
- high-level signing helpers, results and errors hold signed transactions as
  raw bytes, decoded once from server hex and checked as one canonical signed
  transaction per entry; types that mirror the wire keep hex
- `FromEnv` and connection helper path resolution are part of the product contract
- Enrollment helpers return the authenticating key's SHA256 fingerprint and
  pending/already-enrolled state, validating the reply against the local key.
  Pending means the request was queued for later admin approval; it does not
  authorize API connections. Go exposes `RequestEnrollment`, TypeScript
  `requestEnrollment`, and Python `request_enrollment`, with endpoint-selecting
  from-env variants. Go uses `ErrNotEnrolled` for refused client authentication
  and `ErrEnrollment` for enrollment failures; TypeScript and Python expose
  `AuthenticationError` and `EnrollmentError` for those respective failures.
- SDK-native prepared transaction models carry unsigned transaction bytes plus
  signer metadata such as effective auth address, optional LogicSig args,
  optional selected-path LogicSig resource hints, optional app-call display metadata, and
  SDK-side preflight checks. Prepared groups preserve caller/apshell-equivalent
  transaction ordering before handoff to `/plan`, `/sign`, or the
  cosigned component flow.
- For a bounded account, SDKs select the resource path from inventory: `spend`
  for a pure spend, `spending_rekey` for a pure rekey under
  `rekey: spending_key` without a list, and `listed_rekey` for a pure rekey under
  `rekey: refused` with `rekey_list`. They parse `rekey_list` and the
  `listed_rekey` path-mask field, and classify `rekey_target_not_listed`
  as a request error
  (`test/contracts/signerapi/error_code_classifications.json`). For a
  `cosigned2` account they take the path from the base component's
  `path` instead, since under *plus cosigned* only the signer knows whether a
  target is listed.
- For equivalent normalized typed transaction intents, SDK prep should converge
  with apshell's core prep behavior for transaction fields, suggested params,
  flat-fee handling, auth-address semantics, LogicSig runtime args, app-call
  metadata, and group ordering. SDKs do not need to copy shell grammar,
  aliases, prompts, or rendering.
- For ordinary APlane-managed signing, SDK prep must not take ownership of
  final group ID assignment, signer-managed dummy insertion, fee pooling,
  policy, approval, or signing. Those remain apsigner-owned behavior behind
  `/plan` and `/sign`.
- Cosigned prepared signing requires frozen canonical bytes before component
  signatures are requested. The normative SDK sequence is: classify cosigned
  targets; construct intended original transactions; send those originals to
  `/plan`, every one in sign mode with its account's `auth_address` (the signer
  sizes each from its own records, so no resource hint is sent); validate the
  returned canonical group and mutation report; derive the
  target/context/dummy position partition; locally sign only the canonical
  dummy suffix returned by `/plan`; obtain the required base and
  cosigner components, asking the cosigner for no `listed_rekey` target and
  sending no cosigner request when no target needs one; call ordinary `/sign` for any non-cosigned original
  positions; and call `/sign/assemble` with the frozen group and signed
  passthrough positions. Resource hints are planning inputs, not locally
  inserted transactions. Final cosigned assembly remains signer-owned, and
  submission or simulation uses the exact assembled group. Base
  `/sign/component` requests run the signer-domain approval gates and can block
  on operator approval, so SDK deadlines for them follow the same
  approval-aware rule as `/sign`, not the short cosigner-role component deadline.
- SDKs expose the authenticated `/status` DTO, including
  `build_version`, `keyset_revision`, and
  `approval_wait_seconds`, plus optional persistent operator-facing `warnings`,
  and include the matching signer API fixture in their contract suites.
- SDK `/sign` calls should include an opaque `request_id` when the client may
  need cancellation. SDKs should expose `/sign/cancel` and use it for
  best-effort cleanup when a local timeout, caller cancellation, or transport
  disconnect ends a live synchronous signing request. Go supports
  caller-initiated cancellation through `context.Context`; Python high-level
  signing accepts a caller-owned `request_id` so applications can cancel from
  another thread; TypeScript high-level signing accepts a caller-owned
  `requestId` and `AbortSignal`.
- Each SDK has a one-call send (`SendPrepared` / `SendPayment` in Go,
  `sendPrepared` / `sendPayment` in TypeScript, `send_prepared` /
  `send_payment` in Python) that picks the signing flow from the `signing_flow`
  of the key record the signer returns, signs, checks the signed group against
  what was prepared, submits exactly those bytes and waits for confirmation.
  Submission and the wait are algosdk's own calls, unchanged: the SDKs do not
  interpret the node's answer, and a failure there is reported with algosdk's
  error as its cause, together with the signed group. It adds no endpoint: it composes `/keys`, `/plan`, `/sign`, the component and
  assembly requests and the rotating requests described here. A key whose
  `signing_flow` the SDK does not know is refused, never signed through
  another flow.
- The SDKs run the rotating flow themselves: `/sign/rotating/prepare`, their
  own check of the prepared group, an unsigned simulation (empty signatures
  allowed, signers fixed), then `/sign/rotating/sign`, their check of the
  signed group, and immediate submission. They retry at most three times, and
  only on `rotating_stage_unproven`, `rotating_stage_changed` and
  `rotating_window_not_current`, which each say this attempt released no
  signature. The prepared and signed answers of every rotating family are
  pinned by shared vectors in the SDK repo
  (`contracts/signerapi_vectors/rotating_vectors.json`).
- An SDK must tell a refusal from a lost answer. At a request that can
  release a signature (`/sign`, `/sign/component`, `/sign/assemble`,
  `/sign/rotating/sign`), a 200 answer that cannot be read, or an exchange
  that ended after the request may have been written, is an unknown outcome
  carrying the request ID, not a refusal: the caller must not sign a
  replacement. A request that was provably never posted is a plain error and
  sends no `/sign/cancel`. Because the signer never submits and never changes
  a transaction's validity rounds, the SDKs treat the group's earliest last
  valid round as the point after which no signature released by a request can
  execute, and report it on these errors.
- The SDKs read every 200 answer strictly: exactly one JSON object, a null
  or absent field as its zero value, an unknown field ignored, and a wrongly
  typed field, an out-of-range number or trailing data as unreadable. A new
  field can be added to an answer freely; changing the type of an existing
  field breaks every SDK.
- For a `cosigned2` account the SDKs find the cosigner themselves when the
  client was created from a client data directory: they read `/keys` from each
  `endpoints.yaml` endpoint with role `cosigner` and use the one that lists a
  witness record whose address is the Witness Key ID derived from its key type
  and public key. More than one endpoint listing the key is refused. The
  cosigner is resolved before the base `/sign/component` request for
  every target that cannot take the `listed_rekey` path, and afterwards, only
  if the path needs one, for a target that can.

Go SDK specifics:

- `ConnectSSH(host, sshKeyPath, opts)` establishes the SSH tunnel with the client key, then HTTP
- `FromEnv(opts)` resolves the client SSH identity and signer endpoint routing from the client data dir
- `NewSignerClient(baseURL)` supports caller-owned transport and direct client construction
- `SetHTTPClient(client)` overrides the HTTP transport for advanced callers.
  If caller-owned transport sets a global timeout shorter than the effective
  signing approval wait, the SDK cannot extend that deadline.
- `GetKeysResponseWithContext(ctx)` returns `*KeysResult`, which embeds the
  `/keys` DTO (`KeysResponse`) and adds a client-side `Locked` flag; locked
  state is not part of the HTTP DTO.
- `GetStatusWithContext(ctx)` returns the raw `/status` DTO for keyset
  revision and approval-wait discovery
- `PlanRequestsWithContext(ctx, requests)` and `SignRequestsWithContext(ctx, requests)` expose server-shaped `/plan` and `/sign` request flows directly
- raw request methods operate on SDK DTOs (`SignRequest`, `KeysResponse`,
  `PlanGroupResponse`, `GroupSignResponse`) rather
  than the base64-returning convenience layer. The `/sign` response is
  `GroupSignResponse`.
- `Config.NewAlgodClient(network)` is part of the supported Go SDK config surface
- `SigningArg` is the `/keys` name for `RuntimeArg`
- input uses `go-algorand-sdk` `types.Transaction`

TypeScript and Python SDKs preserve the same broad behaviors:

- high-level convenience signing APIs return raw bytes per signed transaction
  and may reject unresolved foreign placeholders, which have no signed entry
  to return
- raw request APIs preserve per-slot wire outputs (hex), including native
  `/sign` foreign slots returned as empty strings
- signer status helpers expose `/status` and are used to size signing
  request deadlines when callers do not provide an earlier explicit timeout
- raw `signRequests` / `sign_requests` APIs accept one or more `/sign` request
  entries and expose the native `/sign` response for adapters that already own
  transaction encoding
- simulation helpers use ordinary raw signing APIs and then call the SDK's
  client-configured algod simulation endpoint with the returned executable group
- AlgoKit Utils adapters are optional client-side projections over the native
  SDK client. They provide the AlgoKit `addr` plus transaction-signer shape and
  call raw `/sign` for the indexes AlgoKit asks them to sign. They do not
  mutate or re-plan groups or run the SDK-native typed prep layer.

Primary SDK sources live in the separate MIT-licensed
`aplane-algo/aplanesdk` repository. When `APLANE_SDKS_REPO` points at a local
SDK checkout, this repo's `make integration-test` and `make integration-test-reuse`
targets also run the SDK live signer integration suites through
`test/run-sdk-integration.sh`; when unset, that bridge is skipped, and when set
to a non-directory path, the make target fails before running SDK tests.

Committed JSON golden fixtures for signer API contract tests live in two
directories, and both round-trip through the public DTO structs in
`pkg/signerapi`:

- `test/contracts/signerapi/` is the SDK contract: signing and account
  inventory, and the shared error codes. The external SDK repository mirrors
  it byte for byte.
- `test/contracts/agentapi/` is the agent-only routes' contract, with the
  error codes only they answer. It is tested in this repository only and never
  copied to the SDK repository.

These fixtures are compatibility source material: update them intentionally
with any wire-contract change, not as generated test runtime state.
With an SDK checkout available,
`make contract-sync-check APLANESDK_DIR=/path/to/aplanesdk` verifies that the
SDK's copy of `test/contracts/signerapi/` matches
(`scripts/check-signerapi-contracts-sync.sh` diffs the whole directory). The
normal in-repo `contract-test` target covers both directories but does not
perform that cross-repository comparison.
Cross-language SDK prep parity fixtures are owned in the external SDK
repository because they exercise SDK transaction builders rather than signer
HTTP DTOs; update them when SDK prep request-shape behavior intentionally
changes.

Known-answer key derivation fixtures live in
`test/integration/key_derivation_regression_test.go`. They pin deterministic
addresses for supported DSA and template-backed LogicSig derivation paths.
Update those expected addresses intentionally, in the same change as the
behavior change, when a versioned derivation path, salt style, TEAL template
body, seed derivation, or generator changes.

## Related Documents

- [`ARCH_CRYPTO.md`](ARCH_CRYPTO.md) - Cryptographic subsystem architecture
- [`TXN_BYTES_HEX.md`](TXN_BYTES_HEX.md) - Why we send full transaction bytes
- [`TXN_MIXED_GROUPS.md`](TXN_MIXED_GROUPS.md) - Mixed transaction groups with multiple key types
- [`DEV_KEYTYPES.md`](DEV_KEYTYPES.md) - Adding new key types and LogicSig templates
