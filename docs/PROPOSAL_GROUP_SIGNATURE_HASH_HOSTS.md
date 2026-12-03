# Proposal: One Signature per Group for the Hash-Based Plain Hosts

**Status:** future design note, not scheduled. Written 2026-12-03.
**Applies to:** `aplane.leansphincs-beta.v1` and `aplane.slhdsa128s.v1`, through a
new key type for each. Existing accounts are unchanged.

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
  signature over a message derived from the group ID (section 4.1). The group ID
  commits to every transaction in the group.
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
must never sign TxIDs.

## 4. Design points

### 4.1 Bind the sender into the message (required)

A bare group ID isn't specific to one sender. If two accounts in the group are
authorized by the same program, say the program's own account and another account
rekeyed to it, one signature over the group ID would serve as both accounts'
leader. Sign `sha512_256(domain || GroupID || Sender)` instead. The program computes
it with one hash opcode, and it's 32 bytes, which is leanSPHINCS's fixed message
size. The domain string also keeps these messages apart from TxIDs ("TX") and group
IDs ("TG").

### 4.2 Refuse an ungrouped transaction (required)

A transaction that isn't in a group has a group ID of 32 zero bytes. The program
must reject a zero group ID, and the signer must never sign one. Otherwise one
signature would authorize every ungrouped transaction from the account. Hash-key
spends always have dummies, so they are always grouped.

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

The signature authorizes exactly one group. Duplicate detection and the validity
window stop replay, as they do for TxID signatures.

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
