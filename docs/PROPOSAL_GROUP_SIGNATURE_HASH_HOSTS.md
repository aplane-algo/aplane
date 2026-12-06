# Proposal: One Signature per Group for the Hash-Based Plain Hosts

**Status:** accepted 2026-12-03 and being built as `aplane.slhdsa128s.v2` and
`aplane.leansphincs-beta.v2`. The design as accepted is in
[section 7](#7-design-record), and [section 8](#8-review-resolution) records which
points of sections 1-6 and the Pass-2 analysis it takes. Where they disagree,
sections 7 and 8 win. [Section 9](#9-design-record-overlays-and-bounds-on-v2) adds
overlays and bounds to v2, and
[section 10](#10-design-record-the-cosigner-signs-once-per-group) (accepted
2026-12-04) has every cosigner sign once per group.
**Applies to:** `aplane.leansphincs-beta.v1` and `aplane.slhdsa128s.v1`, through a
new key type for each. Existing accounts are unchanged, except that section 10
retires the old cosigner check on every cosigned account.

## 1. Problem

Algorand authorizes each transaction on its own. aplane's plain program checks a
signature over that transaction's own TxID, so every transaction an account sends in
a group carries its own signature. With the hash-based keys that limits a group to
two transactions from the account.

| Key type | Signature | Opcodes to verify | Transactions' worth per signature |
|---|---|---|---|
| `aplane.leansphincs-beta.v1` | 7,740 bytes | 91,437 | 8 (bytes) |
| `aplane.slhdsa128s.v1` | 7,856 bytes | up to about 156,000 (cost cap) | 8 (bytes and opcodes) |

A group has at most 16 transactions, which pool 16,000 bytes of LogicSig arguments
and 320,000 opcodes (`internal/lsigresource/solver.go`). Each transaction brings
1,000 bytes and 20,000 opcodes, whatever its type, and the signer adds dummies only
for the shortfall.

What doesn't fit today, in transactions needed against the maximum of 16:

| Operation (transactions from the account) | leanSPHINCS | SLH-DSA-128s |
|---|---|---|
| Réti deposit (4; 5 with the reward-token opt-in) | 31 (39) | 32 (40) |
| Réti withdraw (3; 4 with the opt-in) | 24 (31) | 24 (32) |
| Any app interaction that sends more than two transactions | over 16 | over 16 |

The same Réti deposit from a native Ed25519 account is a 4-transaction group with no
dummies. The Réti numbers come from the example plugin in
`examples/external_plugins/reti`, which sends every transaction of a deposit or
withdrawal from the staking account.

## 2. Idea

One signature covers every transaction the account sends in the group:

- **Leader:** the first transaction in the group from the account verifies a hash
  signature over its domain-tagged transaction ID (section 4.1). When grouped,
  its transaction ID covers the group ID, which commits to every transaction in
  the group.
- **Followers:** each later transaction from the same account accepts if an earlier
  transaction in the group is from the same account. The group is accepted only if
  every transaction passes. The first transaction from the account has no earlier
  one, so it must take the leader path. By induction, every follower rests on a
  leader that verified the signature.

A follower can name the earlier index in a 1-byte argument, checked as
`index < txn GroupIndex` and `gtxns <index> Sender == txn Sender`, or the program
can loop over the earlier indices. Arguments aren't covered by any signature, but
any earlier same-sender transaction will do, so a tampered index gains nothing.

Resulting groups:

| Operation | Real | Dummies | Group |
|---|---|---|---|
| Réti deposit, leanSPHINCS | 4 (5) | 4 (3) | 8 |
| Réti withdraw, leanSPHINCS | 3 (4) | 5 (4) | 8 |
| Two spends from one account | 2 | 6 | 8 (16 today) |

Program bytes: each transaction still carries the whole program, about 1 KB for
leanSPHINCS. An 8-transaction group allows 8,000 free program bytes under the
planner's rule, enough for about seven such transactions before the per-byte
surcharge applies. Check this against the planner before relying on it.

## 3. It is a new key type

The program changes, so do the addresses. Existing `aplane.leansphincs-beta.v1` and
`aplane.slhdsa128s.v1` accounts keep their programs. Possible names:
`aplane.leansphincs-group-beta.v1` and `aplane.slhdsa128s-group.v1`, or a new
construction in `internal/sigconstruction` shared by both. It needs its own keys and
must never sign raw TxIDs.

## 4. Design points

### 4.1 Sign the leader's domain-tagged transaction ID (required)

A bare group ID isn't specific to one sender: if two accounts in the group are
authorized by the same program, say the program's own account and another account
rekeyed to it, one signature over the group ID would serve as both accounts'
leader. Sign `sha512_256(domain || txn TxID)` on the leader instead. When the
leader is in a group, its `TxID` commits to its `Group` field (which commits to
every transaction in the group, in order) and to its `Sender`, so two accounts
on one key have different leader IDs and need two signatures. The program
computes it with one hash opcode, and it's 32 bytes, which is leanSPHINCS's
fixed message size. The domain string also keeps these messages apart from raw
v1 TxID signatures ("TX"), group IDs ("TG") and aplane's other signed messages.

### 4.2 Ungrouped single transactions

Signing `sha512_256(domain || txn TxID)` works without a special case for an
ungrouped transaction (group ID of 32 zero bytes). Its `txn GroupIndex` is 0, so
the follower loop finishes immediately and runs the leader verification over its
own `TxID`, which binds that exact single transaction—as v1 and native Ed25519
do—with no `GroupID != 0` guard needed in TEAL or the signer.

### 4.3 The signer evaluates every transaction it authorizes (required)

Today the signer signs only the indices it is asked to sign, and any other
transaction from the account in the group stays unauthorized. With one signature
per group, the leader's signature authorizes every transaction from the account in
the group. The signer must therefore treat all of them as signed by it: run policy,
review and approval on each, and refuse when the group holds a transaction from the
account that it wasn't asked to sign.

This is the largest change. It touches signer guards that the formal models
transcribe (`sign_boundary.tla`, `signer_invariants.tla`; see
[FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md)), so the models change with it.

### 4.4 Rekeys inside the group

The program can't see another transaction's authorizer: as far as this note's
author knows, TEAL has no field for it (verify this). A follower trusts an earlier
same-sender transaction without knowing that it ran this program. If an earlier
transaction in the group rekeyed the account, an earlier transaction from it may
have been signed by another key. That key legitimately held the account at the
time, so this isn't an escalation, but it is subtle.

Simplest first rule: a transaction from the account accepts only if no earlier
transaction from the account in the group has a non-zero `RekeyTo`. A rekey is then
possible only on the account's last transaction in the group, which is what listed
rekeys and Corridor need. Check inner transactions too: an application can rekey an
account only if the account is rekeyed to that application.

### 4.5 Overlays and bounds

The `plain1` cosigner and rekey-to list and the `bounded2` shapes check each
transaction separately. Followers must still run every per-transaction rule; only
the signature check is shared. The cosigner signs TxIDs and an assembly receipt
today (`internal/signerapp/signing/host_cosigner.go`), so a cosigned version needs
its own design. Alternatively, the first version is the plain program only, with no
overlays or bounds.

### 4.6 When the signer signs

The signer already finalizes the group, dummies included, before it signs TxIDs,
because a TxID includes the group ID. So the group ID is available at the same
point. A pre-grouped (immutable) group arrives with a fixed ID, and signing it is no
different from signing its TxIDs today.

### 4.7 Replay

The signature authorizes exactly one group or one lone transaction. Duplicate
detection and the validity window stop replay, as they do for TxID signatures.

### 4.8 Existing signer checks

The second signing run that guards against faults (see
[ARCH_CRYPTO.md](ARCH_CRYPTO.md)) is per signature, so it applies unchanged. So does
the SLH-DSA-128s cost cap, since the leader carries the only verification.

## 5. Alternatives considered

- **Rekey to a stand-in key in one atomic group:** rekey to the stand-in, then the
  operation, then the rekey back. Algorand checks each authorizer against the state
  left by the earlier transactions in the group. With a native Ed25519 stand-in a
  leanSPHINCS Réti deposit is 8 transactions, and the hash key's signature covers
  the whole group, so the stand-in can sign nothing outside it. It needs apshell to
  follow rekeys within a group when it picks each transaction's signer, in code that
  `plugin_signing.tla` models. A plugin can build the group but has no way to name a
  signer per transaction.
- **A helper account for Réti's two padding calls:** the hash account then sends
  only the payment and `addStake`, two signatures in a 16-transaction group. This is
  a plugin-only change; the opt-in goes first, in its own 8-transaction group. It
  needs a testnet check that Réti still works with the padding calls from another
  sender.
- **Rekey, operation, rekey back as three separate groups:** works today from a JS
  script (`rekey()`, `plugin()` and `unrekey()` in a `try`/`finally`). It isn't
  atomic, and the stand-in holds the account until the rekey back.

## 6. Before building

- Confirm against the AVM documentation that LogicSig mode has `global GroupID`,
  `gtxns` with a stack index and `txn GroupIndex`, and that no transaction field
  exposes the authorizer.
- Prototype the leader and follower TEAL in `internal/avmsim`, with mutation tests
  for each rule: a zero group ID, a missing leader, a follower pointing forward,
  another sender, an earlier rekey, and the sender left out of the message.
- The usual gates: a high-depth review, a LocalNet run that includes a Réti-shaped
  group, and model updates for the signer changes in section 4.3.

## Pass-2 analysis

Independent review of sections 1–6 against the codebase (2026-12-03). Preserves
findings and trade-offs as a second pass rather than rewriting the original note.

### Verdict

The core cryptographic and AVM induction idea is sound and strictly cleaner than
the section 5 alternatives if multi-transaction app interactions from hash-based
accounts are a product goal. Beyond unlocking Réti and general 3+ tx app groups,
it halves 2-tx batches (16 → 8 txns) and cuts signing latency by N× for N-tx
groups (one sign-twice run instead of N).

Before building, the design needs two security tightenings, one AVM correction,
and explicit coverage of planner, executor, and simulator scope. Shipping v1
plain-only (no overlays, bounds, or cosigner) is strongly recommended.

### Security tightenings required

1. **Drop the 1-byte follower `index` argument; enforce a full `0 .. GroupIndex - 1`
   loop checking both `RekeyTo` and `CloseRemainderTo` (sections 2 and 4.4).**
   - Section 2's 1-byte `index` option breaks section 4.4: in
     `[tx0: S (old key, RekeyTo=0), tx1: S (old key, RekeyTo=P), tx2: S (P follower pointing to tx0)]`,
     checking only the pointed-to `index` skips `tx1`'s rekey and executes `tx2`
     under `P` without `P`'s signature.
   - Checking only `RekeyTo == ZeroAddress` also leaves a `CloseRemainderTo`
     loophole: in Algorand consensus, a payment with `CloseRemainderTo != ZeroAddress`
     that empties an account (with no assets/apps) deletes the account record and
     resets `AuthAddr` back to the account's own address. If `S == P` was rekeyed
     away to another key or restricted LogicSig `K`, `K` could close `P` in `tx0`
     (`RekeyTo=0`, `CloseRemainderTo=X`), have `tx1` re-fund `P` (resetting
     `AuthAddr` back to `P`), and execute `tx2` as a `P` follower without `P`'s
     signature.
   - **Fix:** No follower arguments. Run one deterministic loop over
     `i = 0 .. txn GroupIndex - 1` (at most 15 iterations): whenever
     `gtxns i Sender == txn Sender`, assert both `gtxns i RekeyTo == ZeroAddress`
     and `gtxns i CloseRemainderTo == ZeroAddress`, and record `hasEarlier = 1`.
     If `hasEarlier == 1`, accept (`pushint 1; return`); otherwise assert
     `txn GroupID != bzero(32)` and verify the signature over
     `sha512_256(domain || txn GroupID || txn Sender)`. With both fields zero on
     all earlier same-sender txns, `S.AuthAddr` cannot change via outer txns,
     account deletion, or inner txns (an app can only inner-rekey `S` if
     `S.AuthAddr` is already that app's address, which cannot sign an earlier
     outer tx).

2. **Tighten section 4.3: key the signer invariant on `txn.Sender` and forbid
   `foreign`, `passthrough`, and other `AuthAddress` slots.**
   - Checking only `AuthAddress` or relying on `HeldForeign` misses three bypasses:
     - *External account rekeyed to `P` + `foreign`:* If external `S` (`S != P`,
       not in the keystore) is rekeyed on-chain to `P`, a client submits
       `tx0 (Sender=S, AuthAddress=P, sign)` and `tx1 (Sender=S, foreign)`. Once
       `P` signs `tx0`, the attacker attaches `P`'s public bytecode (no args) to
       `tx1` as a follower.
     - *`passthrough` signature swap:* The signer does not cryptographically
       verify `passthrough` bytes in `internal/signerapp/signing/planner.go`. A
       client submitting `tx0 (Sender=S, AuthAddress=P, sign)` and
       `tx1 (Sender=S, passthrough)` with arbitrary signed bytes can replace
       `tx1`'s signature with `P`'s follower bytecode without changing `GroupID`,
       bypassing policy and approval for `tx1`.
     - *Unapproved slot before the leader:* If `tx0 (Sender=S, foreign/passthrough)`
       precedes `tx1 (Sender=S, AuthAddress=P, sign)`, the attacker moves `P`'s
       leader signature to `tx0` and makes `tx1` the follower.
   - **Required planner invariant:** For every `Sender` that has at least one
     `sign`-mode slot under a group-signing key `P`, *every* transaction in the
     group with that `Sender` must be a `sign`-mode slot with `AuthAddress == P`
     (no `foreign`, no `passthrough`, no other `AuthAddress`). Also fail fast at
     plan time if any non-final transaction for that `Sender` sets non-zero
     `RekeyTo` or `CloseRemainderTo`, and reject group-signing keys from
     cosigner/component/frozen-component paths in v1.
   - Both `docs/formal/sign_boundary.tla` (currently independent per-slot modes)
     and `docs/formal/signer_invariants.tla` need this cross-slot same-sender
     coupling invariant.

### AVM and simulator verification (section 6 answers)

- **`global GroupID` does not exist:** Use **`txn GroupID`** (TEAL v1, 32 bytes;
  all zero when ungrouped). `global` only exposes `GroupSize`.
- **Confirmed in LogicSig mode:** `txn GroupIndex` (TEAL v1) and stack-indexed
  `gtxns Sender`, `gtxns RekeyTo`, and `gtxns CloseRemainderTo` (TEAL v3) are
  valid in LogicSig mode.
- **Confirmed no authorizer field:** No `txn`/`gtxns` field exposes `AuthAddr` or
  `Lsig` (`acct_params_get AcctAuthAddr` is Application mode only).
- **`internal/avmsim` gap:** `internal/avmsim/avmsim.go` executes a single `Txn`
  map and does not currently implement `gtxns` or group context (`txn GroupID`
  and `txn GroupIndex` work via the map, but prototyping the follower loop needs
  a small `Group []Txn` + `gtxns` extension to `avmsim` first).

### Planner, resource, fee, and execution scope (codebase check)

- **Program bytes and fee surcharges (section 2 checked against `solver.go` and
  `native_pq_fee.go`):**
  - Current compiled plain programs are 931 B (934 B salted) for
    `lsig/leansphincsbeta/v1` and 1,064 B (salted) for `lsig/slhdsa128s/v1`.
    Leader/follower logic plus `sha512_256(domain || GroupID || Sender)` adds
    roughly 80–110 B (~1,010–1,040 B and ~1,140–1,170 B).
  - `MaxProgramBytes = 16,000` is per transaction, not per group.
    `freeProgramBytes = GroupSize * 1,000`; excess bytes are not rejected and
    cost 0.1 microAlgo/byte (`PerByteTxnSurcharge=100`, `feeFactorScale=1_000_000`,
    `MinTxnFee=1_000`).
  - Réti groups (4–5 real + 3–4 dummies = 8 txns, 8,000 B free) total ~4.1–5.9 KB
    and incur **zero program surcharge** for both families. Even 16 same-sender
    SLH-DSA-128s txns (~18.7 KB) add only ~270 microAlgos total, already handled
    by `applyGroupFees`.
- **SLH-DSA-128s opcode headroom:**
  - `lsig/slhdsa128s/v1/cost.go` caps plain `MaxOpcodeCost = 155,949`
    (`HostOpcodeCeiling = 159,948`) against an 8-tx budget of 160,000.
  - Plain mode has 4,051 opcodes of headroom — enough for `sha512_256` (35) plus
    leader/follower loops across 8 txns (~800–1,000 opcodes worst-case), provided
    followers declare their small follower opcode cost instead of `MaxOpcodeCost`.
  - If overlays are ever added, `HostOpcodeCeiling` leaves only 52 opcodes, so
    `MaxSignedSteps` would need to drop slightly to keep 8-tx overlay groups from
    spilling to 9 txns.
- **Plumbing seams not detailed in sections 1–6:**
  - `internal/signerapp/signing/planner_runtime.go` (`calculateLogicSigResources`)
    currently assigns full `ArgumentBytes` and `MaxOpcodeCost` to every LogicSig
    slot. It must group slots by `(Sender, AuthAddress)` for group-signing keys
    and assign leader `Usage` to the lowest index and follower `Usage` (full
    `ProgramBytes`, `0` `ArgumentBytes`, small loop `MaxOpcodeCost`) to the rest.
    External/client pre-grouped fee estimation (`pkg/signerapi`, `internal/engine`)
    would also need leader/follower awareness if immutable groups are supported.
  - `internal/signerapp/signing/execution.go` (`executeGroupSigning`) currently
    signs slot-by-slot over `txn.ID()`. It must derive
    `sha512_256(domain || GroupID || Sender)` once per `(Sender, AuthAddress)`
    (enforcing `GroupID != 0`), run sign-twice + verify once for the leader, and
    attach bare `LogicSig{Logic: bytecode}` (no args) to followers.
  - **Réti compatibility confirmed:** `examples/external_plugins/reti/src/reti-plugin.ts`
    returns raw unsigned transactions and `internal/engine/plugin_transactions.go`
    strips `txn.Group`, so Réti groups reach the signer as mutable ungrouped
    requests and receive dummies and fee pooling automatically.

### Scope, alternatives, and key-type notes

- **Plain-only v1 (section 4.5):** `bounded2` forbids `appl` transactions anyway,
  so Réti and DeFi flows only need plain (or later `plain1`). Shipping v1
  plain-only solves the motivating use cases with minimal blast radius. (If
  cosigning is ever added, a per-tx Ed25519 cosigner adds only 64 B/tx — 4 txns
  is `7,740 + 256 = 7,996 B`, still 8 txns — whereas a Falcon cosigner would need
  group-level cosigner signing too.)
- **Section 5 alternatives:**
  - *Atomic rekey-to-stand-in:* Strictly worse. Even though the hash key's
    signature on `tx0` commits to `GroupID`, it requires minting/managing
    ephemeral stand-in keys, tracking intra-group `AuthAddr` shifts through
    `plugin_signing.tla` and review UI, and fails under policies or allowlists
    that restrict rekeys.
  - *Helper account for Réti's two `gas` calls:* Only a cheap throwaway stopgap
    if Réti is the sole immediate need; reward-token opt-in still needs a
    separate group, and any other 3+ tx app flow remains unsupported.
- **Key-type proliferation (section 3):** Keeping existing `aplane.slhdsa128s.v1`
  and `aplane.leansphincs-beta.v1` accounts unchanged is right. Longer term, when
  `leansphincs` graduates out of beta to `aplane.leansphincs.v1`, consider
  whether group-signing should be the only plain mode rather than carrying two
  permanent plain variants.

### Downsides vs. current per-TxID v1

1. **Security and trust-boundary shift (largest downside):**
   - *Loss of on-chain 1:1 per-transaction isolation:* Today, Algorand consensus
     guarantees signing `tx0`'s `TxID` can never authorize `tx1` from the same
     `Sender`, even if the signer had a bug in `foreign` or `passthrough`
     handling. Under group-signing, one signature authorizes every transaction
     from `Sender` in the group and the follower bytecode is public (no args).
     That shifts a critical safety boundary from on-chain cryptography into the
     signer's group-validation guard (section 4.3); a bug or future bypass in
     that check turns a partial-group sign into unauthorized blind-signing of
     other same-sender slots.
   - *Consensus-coupled TEAL invariant:* Current v1 TEAL verifies only
     `Sig(txn TxID)` with zero cross-transaction logic. Group-sig TEAL relies on
     an inductive invariant over Algorand's intra-group state transitions
     (`RekeyTo`, `CloseRemainderTo`, inner-tx rekey rules), making it harder to
     audit and slightly more sensitive to future AVM changes that could alter
     `AuthAddr` mid-group.
2. **Permanent architectural complexity:**
   - Adds a second signing paradigm alongside the uniform per-`TxID` model used
     by every other key type, spanning `planner.go`, `planner_runtime.go`,
     `execution.go`, `sign_boundary.tla`, and `signer_invariants.tla`.
   - Doubles hash-based plain key types in `sigconstruction`, docs, tests, and
     user choice; existing v1 addresses cannot upgrade in place.
3. **Features and semantics lost vs. current v1:**
   - No `plain1` (cosigner / rekey-to list) or `bounded2` (transfer bounds) out
     of the box.
   - No partial-group / mixed-authorizer signing for the same `Sender` (cannot
     mix a signed slot with a `foreign` or `passthrough` slot from `Sender`).
   - No mid-group rekeying into or out of the key while spending in both halves
     of the group (`RekeyTo` and `CloseRemainderTo` are valid only on `Sender`'s
     last slot).
4. **External tooling and verification friction:**
   - Offline verification is no longer per-transaction: auditing a follower
     requires the entire group (to locate the leader and verify `GroupID` and
     earlier `RekeyTo`/`CloseRemainderTo`) plus knowledge of the custom
     `sha512_256(domain || leader TxID)` message format instead of raw `TxID`.
   - Any external SDK or dApp constructing an immutable (pre-grouped) transaction
     group must understand leader vs. follower resource budgeting to size dummies
     and fees up front.
5. **Minor on-chain overhead:**
   - +~80–110 program bytes per transaction and a small loop cost per follower
     (negligible for fees, but consumes ~800–1,000 of SLH-DSA-128s's 4,051-opcode
     plain headroom in an 8-tx group).

**Trade-off summary:** Current v1 is strictly simpler and safer for cold storage,
simple 1–2 tx transfers, and `plain1`/`bounded2` vaults. Group-sig pays a real
complexity and trust-boundary cost in exchange for multi-tx app/DeFi usability
(like Réti), half-size 2-tx groups, and N× faster multi-tx signing.

## 7. Design record

The record [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#design-record) asks for, for the
plain program of the two v2 key types. Overlays and bounds on v2 get their own
entry before they are built (section 7.9).

**Classification:** a new protocol design. The signature constructions are
unchanged; the authority binding changes, because the spending proof signs a group
transcript instead of a transaction ID.

### 7.1 Identity and scope

- Key types `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2`, in the existing
  families `aplane.slhdsa128s` and `aplane.leansphincs-beta`. Their constructions
  are v1's: `slhdsa-sha2-128s` and `leansphincs-keccak-beta1`.
- Mechanism: a LogicSig plain program, opt-in like v1.
- Reused: the plain `/sign` choreography, with no `signing_flow` label; the
  LogicSig resource solver; hedged signing with its second run (sign twice).
- Introduced: the group spending message (7.4), the signer's same-sender rule
  (7.6), and a follower path in the stored opcode profile (7.5).

### 7.2 Operation authority

- One signature by the spending key authorizes every transaction the account sends
  in the group. As on v1's plain program, that covers any transaction type,
  rekeys and close-outs included.
- The leader is the account's first transaction in the group (or a lone
  ungrouped transaction). It verifies the signature over its domain-tagged
  transaction ID.
- A follower is any later transaction from the account. It loops over every
  earlier transaction in the group and, for each one from the same sender,
  asserts that `RekeyTo` and `CloseRemainderTo` are zero. Having found one, it
  needs no signature. So a rekey or close-out is possible only on the account's
  last transaction in the group under this program.
- Policy gates: every transaction from the account in the group is a sign slot
  (7.6), so policy, review and approval run on each one, as for v1.
- Forbidden: signing when the group holds a transaction from the account that
  isn't a sign slot under the same key.
- Recovery: as v1. The key file is the only authority; there is no mnemonic.

### 7.3 Cryptography and custody

The algorithms, key generation from `crypto/rand`, and the second signing run
are v1's. Each v2 account has a fresh key. A v2 key never signs a raw
transaction ID and a v1 key never signs a group message; the domain string
separates the messages anyway.

### 7.4 Bindings

The leader signs `sha512_256("APLANE_GROUP_AUTH_V1" || txn TxID)`, 32 bytes.

- **Group:** when grouped, the leader's transaction ID covers its `Group` field,
  which commits to every transaction in the group, in order, and through them to
  the network (genesis hash) and the validity window. Moving the leader into any
  other group or running it ungrouped changes its `TxID`.
- **Lone transaction:** when ungrouped, the signature binds that single
  transaction alone.
- **Account:** the leader's transaction ID commits to its `Sender`. Two accounts
  authorized by the same program have different leader transactions with
  different IDs, so each needs its own signature.
- **Not bound, by design:** the authorizing program's address (the follower rule
  keeps one authorizer per sender across the group) and LogicSig arguments
  (outside every ID). Pinning the leader's transaction ID adds no constraint over
  `(GroupID, Sender)`, because the group already decides which transaction is
  the sender's first.

### 7.5 Durable authority

The key file has v1's shape. The key type is v2, and the stored LogicSig
resource profile gains a follower opcode ceiling beside the leader's. Bytecode
is persisted as for v1. Nothing is derived.

### 7.6 Choreography

- Clients use plain `/sign` with no new label.
- The signer finalizes the group, dummies included, then works per
  (sender, authorizer) under a v2 key. It builds the message once, signs once
  with the second run, puts the signature arguments on the lowest-index
  transaction, and attaches the bare program to the rest.
- **Same-sender rule:** if any slot signs for sender S under v2 key P, every
  transaction in the group from S must be a sign slot with authorizer P. A
  `foreign` slot, a `passthrough` slot or another authorizer for S is refused
  before signing. The reason is that LogicSigs sit outside every transaction ID
  and the group ID. After the signer returns, anyone can attach P's public
  program as a follower to any transaction from S in the group, so the leader's
  signature authorizes all of them.
- The planner also refuses a non-final transaction from S with `RekeyTo` or
  `CloseRemainderTo` set. The program refuses it too. This is a layered guard,
  so a slow hash signature isn't made for a group that would fail.
- A v2 key is refused in the cosigner, component and frozen-component paths.
- **Partial signing:** not possible for a v2 account, by the same-sender rule.
- **Retry:** a new group is a new message; nothing is persisted.
- **Immutable groups:** as for v1. They must meet the resources without dummies.
- **Restore:** unchanged.

### 7.7 Resources and compatibility

- **Leader:** v1's argument bytes (7,856 for SLH-DSA-128s, 7,740 for leanSPHINCS),
  and v1's opcodes plus the group loop and domain-tagged `txn TxID` hash.
- **Follower:** the program only, no argument bytes, and the loop's opcodes (at
  most 15 iterations).
- **Group size:** N of the account's transactions need max(8, N) transactions,
  one signature in all. v1 needs 8 per transaction.
- **Fees:** each transaction carries the program, so a large group pays the
  solver-priced surcharge beyond `group size x 1,000` program bytes (about
  270 microAlgos for 16 SLH-DSA-128s transactions).
- **SLH-DSA-128s cost cap:** the leader and up to 7 followers still fit the
  8-transaction pool.
- **Version boundary:** new key types; v1 is unchanged.

The exact program sizes and opcode ceilings are pinned by golden programs and
LocalNet traces when the programs are built.

### 7.8 Evidence

- **Simulator tests:** a lone ungrouped transaction verifies; each mutation
  fails: a leader signature used on another transaction or group; a follower
  with no earlier same-sender transaction and no signature; an earlier
  same-sender `RekeyTo`; an earlier same-sender `CloseRemainderTo`; two accounts
  on one key reusing one signature; a raw v1-style signature over the TxID; a
  message without the domain.
- **Golden programs and cost constants** from node traces.
- **LocalNet runs:**
  - a lone spend;
  - two and eight of the account's transactions in one group;
  - a group shaped like a Réti deposit;
  - a rekey as the account's last transaction;
  - an account rekeyed to a v2 key beside the key's own account (two leaders);
  - on-chain refusal of a follower without a leader, and after an earlier
    rekey or close-out.
- **Planner refusals:** an unrequested same-sender slot, and a `foreign` or
  `passthrough` slot from the account.
- **Formal models:** `sign_boundary.tla` and `signer_invariants.tla` gain the
  same-sender rule, with negative controls.
- **An SDK integration test.**

### 7.9 Not covered

- **Overlays and bounds on v2:** the cosigner, the rekey-to list and the
  `bounded2` shapes. They need their own entry: how the cosigner signs once per
  group, followers running per-transaction rules, and SLH-DSA-128s's opcode
  budget, where an overlay program already uses all but a few dozen opcodes of
  the pool.
- **Retiring v1 from generation:** once v2 covers overlays. v1 keeps signing.

## 8. Review resolution

Checked against go-algorand and aplane on 2026-12-03.

**Taken:**

- 4.1 (domain-tagged leader transaction ID, which also handles ungrouped single
  transactions in 4.2 without a zero-group guard; revised 2026-12-06 from
  `GroupID || Sender` while v2 was unreleased).
- Pass-2 tightening 1: the full loop over earlier transactions, checking both
  `RekeyTo` and `CloseRemainderTo`. A close-out clears the whole account record,
  `AuthAddr` included (`ledger/apply/payment.go`, `CloseAccount`), and the
  authorizer check runs against the state left by earlier transactions in the
  group (`ledger/eval/eval.go`).
- Pass-2 tightening 2: the same-sender rule keyed on `Sender` (7.6), with the
  sharper reason given there.
- The resource, execution, simulator and Réti findings in the Pass-2 codebase
  check.
- The downside that per-transaction isolation moves from consensus into the
  signer's same-sender rule. That rule is now the security boundary, which is why
  the formal models carry it.

**Not taken:**

- Section 2's 1-byte follower index. It is broken, as Pass-2 shows.
- Pass-2's "`global GroupID` does not exist; use `txn GroupID`". `global GroupID`
  exists from TEAL v5 in both modes (`data/transactions/logic/fields.go`), and no
  `txn GroupID` field exists. Section 4.1's wording was right.

**Corrected:** `sha512_256` costs 45 opcodes from TEAL v2, not 35. The 52 spare
opcodes for an SLH-DSA-128s overlay program are counted against 160,000. The pool
the cost cap uses reserves the dummies' opcodes, which leaves fewer than 41.

## 9. Design record: overlays and bounds on v2

Section 7.9 left overlays and bounds out. This is their record. They are built in
two steps: E1, bounds, rekey settings and the rekey-to list; then E2, the
cosigner. Decision D4 was revised (user, 2026-12-03) so that the cosigner signs
each transaction, as on v1. Section 10 supersedes that revision: the cosigner
signs once per group, on every cosigned account.

**Classification:** existing contracts (`plain1`, `bounded2`) on new bases. The
base check is section 7's group authorization in place of the TxID signature.
Every per-transaction rule runs on each of the account's transactions, leader
and followers alike.

### 9.1 Identity and scope

`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` become plain hosts:
`plainhost.Wrap` over the v2 operations, with v1's parameters, presets and
boundary files. With no parameters, a v2 key type is section 7's plain program,
byte for byte.

### 9.2 Operation authority

- Each transaction obeys the account's bounds, rekey setting and rekey-to list,
  checked by its own program run with its own proofs.
- Section 7's group rules still hold: a rekey or close-out only on the account's
  last transaction in the group.
- **E2:** the cosigner signs once per group (section 10).

### 9.3 Bindings

- The spending signature binds the leader's transaction ID under the group-auth
  domain tag, and through it the group and the sender (7.4).
- A proof binds its own transaction's recipient or rekey target.
- **E2:** a cosigner signature binds the group and the sender (section 10.4).

### 9.4 Durable authority

Host metadata is v1's (`plain1` or `bounded2`), with base key type v2. A host
opcode profile may carry a follower ceiling beside its path ceilings.

### 9.5 Choreography

- Uncosigned paths sign through `/sign`. The leader carries the signature
  arguments and its proofs. A follower carries the base signature slots empty,
  then its own proofs.
- **E2:** cosigned paths use `cosigned2` as section 10.6 describes.

### 9.6 Resources

- **Follower arguments:** on each path, the path's stored argument bytes less
  the base signature slots, the account's stored layout. Like a v1 transaction, a
  follower is sized for its path's largest arguments. A Merkle list's proof is
  512 bytes on each transaction, so an SLH-DSA-128s v2 account with a Merkle
  recipient list fits 15 of its own transactions in a group, and a leanSPHINCS
  one 16.
- **Follower opcode ceiling:** the group fragment's worst case plus the overlay
  allowance (4,000). Overlay and bounded programs end in `return`, so no salt
  runs. The ceiling is part of each program's fingerprint, as the leader's is.
- **SLH-DSA-128s step cap:** a lone v2 spend under overlays must still fit eight
  transactions, so the v2 step cap is derived from the v2 overhead. Plain and
  host accounts share one key type and its signer operations, so they share the
  cap.
- **Larger groups:** a group of a bounded SLH-DSA-128s v2 account's
  transactions can need more than eight, because each follower spends opcodes
  on its own checks. The planner sizes it.

### 9.7 Evidence

- **Simulator** (`internal/signerapp/signing/group_host_test.go`):
  - A Merkle account's payment, asset transfer, opt-in, self payment and listed
    rekey, signed as one group, are each accepted.
  - Twenty changed transactions are refused. Among them: an unlisted recipient
    or rekey target, a close, a clawback, another transaction's proof, and a
    follower after an earlier rekey or close.
  - A limits-only account's sixteen payments stay under its fee ceiling.
  - On eight programs, the signer and the program agree on every follower:
    plain1 under each rekey setting, Merkle under each, an inline list, and
    limits only.
  - Every program without a cosigner builds on both bases
    (`lsig/plainhost/groupbases_test.go`).
- **On chain** (`test/integration/group_auth_signer_test.go`):
  - A bounded v2 account's group of listed payments lands within the declared
    leader and follower ceilings, and the signer refuses a payment off the list.
  - An overlay account's payment and listed rekey land, with the rekey as a
    follower.
- **E2:** section 10.9.

## 10. Design record: the cosigner signs once per group

Decision (user, 2026-12-04): every cosigned account's cosigner signs once per
group per account, not each transaction. This supersedes section 9.5's E2 bullet
and the 2026-12-03 revision of D4. A group is atomic, and the cosigner already
receives the whole frozen group and gives one verdict per request. A signature per
transaction adds bytes, not assurance. The release has no backwards
compatibility: it doesn't sign accounts made with the old cosigner check.

**Classification:** a new cosigner contract, `cosigner2`, on every program with a
cosigner check. The `cosigned2` flow keeps its steps, and its wire shapes but
one optional field: a base component reports what the signer planned for its
target (`lsig_resources`), which clients give the target in a mixed group's
later `/sign`. The spending key's signature is unchanged: once per transaction
on a v1 base, once per group on a v2 base (section 7).

### 10.1 Identity and scope

- **Covered:** every program `composeddsa` renders with a cosigner check. That is
  `plain1` and `bounded2` hosts over every base (Falcon-1024, Ed25519,
  SLH-DSA-128s and leanSPHINCS, v1 and v2) and bounded templates.
- **Retired:** `cosigner1`, the check over each transaction ID, and its role byte
  `0x02`, which is never reused.
- **Unchanged:** uncosigned accounts, plain programs and rotating keys, which
  have no cosigner.

### 10.2 Operation authority

- **What the cosigner approves:** the account's transactions in one group. Its
  signature binds the group and the account, not a transaction.
- **Cosigner node:** it judges every transaction from each target's sender in the
  frozen group, not only the targets the request names, before signing. Policy,
  signer invariants and external checks run over that set, with one verdict for
  the request, as today. A client can't get a group signature by naming only
  the account's harmless transactions.
- **The account's signer:** the same-sender rule of section 7.6 extends to every
  cosigned account. Every transaction from the account in the group is a base
  target of the same key. A rekey or close-out may only be the account's last
  transaction. Under a rekeys-only cosigner, a cosigned rekey is the account's
  only transaction in the group.

### 10.3 Cryptography and custody

- **Message:** `SHA512/256("APLANE_COSIGNER_V1" || 0x03 || B || Sender)`. `B` is
  `global GroupID`, or the transaction ID of an ungrouped transaction. A
  canonical group of one carries no group ID, so a lone Ed25519 cosigned spend is
  ungrouped. The new role byte separates it from the retired message, whose
  input is shorter.
- **Keys and schemes:** unchanged (Falcon-1024 and Ed25519 witness keys).

### 10.4 Bindings

- **Leader:** the account's first transaction in the group. Where its path needs
  the cosigner, its program checks the cosigner's signature over the message.
- **Follower:** a later transaction from the same sender. Its program finds an
  earlier transaction from its sender and asserts that none of them rekeys or
  closes. Then, on a path that needs the cosigner, it accepts only when spends
  are in `required_on`; otherwise it refuses.
- **Why a follower may rely on its leader:**
  - With no earlier rekey or close-out, the sender's authorizer is the same on the
    leader as on the follower, so both run this program.
  - An account's leader with followers is a spend, since rekeys and close-outs
    come last.
  - When spends need the cosigner, that spend path checked the signature.
- **v2 bases:** the group authorization's loop already makes the earlier
  rekey and close-out checks. The cosigner check keeps its own loop, so one
  fragment serves every base.
- **Assembly receipt:** one per account per group, over the group binding, the
  stored metadata and each target's transaction ID and runtime arguments. It
  replaces one per transaction, which on a hash base cost a hash signature per
  transaction.

### 10.5 Durable authority

- New accounts store `cosigner2`.
- A key file with `cosigner1` is an incompatible key format. The key scan skips
  it with a warning, as for any retired schema, and the rest of the store loads.
  No reader of the old form is kept.
- Moving funds or rekeying an old cosigned account needs the previous release,
  before the upgrade. The release notes say so.

### 10.6 Choreography

`cosigned2` keeps its steps:

1. `/plan` and base components: one base component per target, as today. Every
   target of the account carries the account's receipt and, on a v2 base, the
   group signature. Each also reports what the signer planned for its target
   (`lsig_resources`): a follower plans less than its path, since its leader
   carries the cosigner's signature.
2. Cosigner components: one per requested target, each carrying the account's
   group signature.
3. Assembly checks each cosigner signature against the account's message and
   puts it on the leader only; followers get an empty cosigner slot. A follower on
   a path that needs the cosigner is refused unless spends are in `required_on`.

Every transaction from a sender with one that needs the cosigner is a base
target, a path that takes no cosigner (a Corridor account's listed rekey)
included: the signer refuses the group otherwise, since the cosigner's one
signature reaches them all. The SDKs and apshell route that way, and copy the
signatures and receipt without reading them. In a mixed group they give each
cosigned position the `lsig_resources` its base
component reports when they sign the group's other positions through `/sign`,
where they used to size it from the account's path: a follower sized on its
path would ask for more than the frozen group holds, and `/sign` refuses an
immutable group that needs more.

### 10.7 Resources

- **Bytes:** one cosigner signature per account per group. With a Falcon
  cosigner (1,423 bytes budgeted), a leanSPHINCS v2 account fits 13 to 16 of its
  transactions in a group, where per-transaction cosigning fitted 4 or 5.
- **Sizing:** a cosigned account's follower is sized on its path less the
  cosigner's signature slot, and on a v2 base less the base signature slots too.
  The signer's planner sizes followers this way, and each base component reports
  the result (`lsig_resources`), which apshell and the SDKs forward for a
  cosigned target in a mixed group.
- **Opcodes:** the check costs a leader 13 more than a per-transaction check,
  and 9 for each earlier transaction in the group. The costliest overlay path
  on a v1 hash base, 2,831 as measured on a node, is then at most 2,979 as the
  last of sixteen, inside the 4,000 allowance.

### 10.8 Formal model

`bounded_cosigner.tla` models one target per account. It gains an account's
positions with leader and follower roles:

- **BS3** becomes: a transaction on a path that needs the cosigner outputs only
  if its account's leader carries a valid cosigner signature over the account's
  message, and the cosigner's policy judged every transaction from the sender.
- **Negative controls:** a follower accepted on a cosigner path when spends
  aren't in `required_on`, and a node that judges only the named targets.

### 10.9 Evidence

- **Simulator:** grouped, cosigned `plain1`, plus-cosigned Merkle and Corridor
  accounts on the Falcon v1 and leanSPHINCS v2 bases, with an Ed25519 cosigner;
  ungrouped, as leaders, every cosigned arrangement and shape on every base (the
  agreement harness).
  - A leader with the group signature is accepted. A follower with no cosigner
    signature is accepted under a cosigner of spends and rekeys, and refused
    under rekeys only.
  - A follower after an earlier rekey or close-out is refused.
  - A signature over another group or sender is refused.
  - An ungrouped transaction binds its transaction ID.
- **On chain:** cosigned groups of several transactions from one account, with
  Falcon and Ed25519 cosigners, on Falcon and v2 bases. Corridor and plain host
  ceilings are checked against node traces.
- **SDKs:** the suites pass, updated for the base components'
  `lsig_resources`.

### 10.10 Not covered

Rotating keys, which have no cosigner, and any change to cosigner policy
documents.
