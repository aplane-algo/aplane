# Design: One Signature per Group for the Hash-Based Plain Hosts

**Covers:** the plain program of the two v2 key types (section 3), overlays and
bounds on them (section 4), and the cosigner's once-per-group signature on every
cosigned account (section 5). v1 accounts keep their programs. The cosigner
signs once per group on every base, per-transaction bases included (section
5.1).

The group program itself (the spec's `perSenderGroup` scheme), its messages and
the signer requirements it rests on are specified, with a Lean proof of its
soundness and conformance vectors, in
[sender-group-sig](https://github.com/makman568/sender-group-sig/tree/55851e01c437bf4eedbd2b2e949093eff0d43b8e),
protocol version 1.0.0. This document is aplane's record of it: the key types,
the gates, overlays, the cosigner and costs. The spec's *approved* is aplane's
*judged by every gate under the key*.

Appendix A walks through the attack the same-sender rule and the follower mask
stop.

## 1. Problem

Algorand authorizes each transaction on its own. A v1 plain program checks a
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

What doesn't fit on v1, in transactions needed against the maximum of 16:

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
  signature over its domain-tagged transaction ID (section 3.4). When grouped,
  its transaction ID covers the group ID, which commits to every transaction in
  the group.
- **Followers:** each later transaction from the same account accepts if an
  earlier transaction in the group is from the same account and none of those
  earlier ones rekeys or closes the account. The group is accepted only if every
  transaction passes. The first transaction from the account has no earlier
  one, so it must take the leader path. By induction, every follower rests on a
  leader that verified the signature.

A follower finds its leader by looping over the earlier transactions in the
group. It reads no argument (section 6).

Resulting groups:

| Operation | Real | Dummies | Group |
|---|---|---|---|
| Réti deposit, leanSPHINCS | 4 (5) | 4 (3) | 8 |
| Réti withdraw, leanSPHINCS | 3 (4) | 5 (4) | 8 |
| Two spends from one account | 2 | 6 | 8 (16 on v1) |

Program bytes: each transaction still carries the whole program, about 1 KB for
leanSPHINCS. Program bytes never add dummies. Beyond the group's free
`group size x 1,000` bytes they only add a per-byte fee surcharge (section 3.7).

What it costs against v1:

- **Per-transaction isolation leaves consensus.** With per-transaction signing,
  a signature over one transaction's ID can never authorize another transaction
  from the account, whatever the signer gets wrong. With group signing the
  leader's signature reaches every transaction from the account in the group,
  and a follower's program is public and takes no argument. The signer's
  same-sender rule (3.6) becomes the boundary; the follower mask (3.4) puts the
  part after the leader back on chain.
- **The program reasons across the group.** A follower rests on an induction
  over the group's earlier transactions (3.2), not on a check of its own
  transaction alone.
- **No partial signing** for the account (3.6), and a rekey or close-out only
  as its last transaction in the group (3.2).
- **Checking a follower offline needs the whole group:** its leader, the earlier
  transactions' `RekeyTo` and `CloseRemainderTo`, and the group-auth message.

## 3. Design record: the plain program

The record [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#design-record) asks for, for the
plain program of the two v2 key types. Overlays and bounds on v2 are section 4,
and the cosigner section 5.

**Classification:** a new protocol design. The signature constructions are
unchanged; the authority binding changes: one spending proof, over the leader's
domain-tagged transaction ID and follower mask, authorizes every transaction the
account sends in the group, where per-transaction signing has one proof per
transaction ID.

**Follower mask:** the leader's message binds a follower mask, a bit for each
later position from the account, and the signer builds it from the positions its
gates judged under the key, never from the group. A follower checks no
signature, so where per-transaction signing needs the signer's signature on
every transaction, a follower that the signer misclassified (foreign,
passthrough or under another key) would ride on the leader's. The leader's
transaction ID refuses a missed transaction before the leader (3.4); the mask
refuses one after it. Together they put the same-sender rule (3.6) on the chain,
and the cosigner's equivalent with it (5.4).

### 3.1 Identity and scope

- Key types `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2`, in the existing
  families `aplane.slhdsa128s` and `aplane.leansphincs-beta`. Their constructions
  are v1's: `slhdsa-sha2-128s` and `leansphincs-keccak-beta1`.
- Mechanism: a LogicSig plain program, opt-in like v1.
- Reused: the plain `/sign` choreography, with no `signing_flow` label; the
  LogicSig resource solver; hedged signing with its second run (sign twice).
- Introduced: the group spending message (3.4), the signer's same-sender rule
  (3.6), and a follower path in the stored opcode profile (3.5).

### 3.2 Operation authority

- One signature by the spending key authorizes every transaction the account sends
  in the group. As on v1's plain program, that covers any transaction type,
  rekeys and close-outs included.
- The leader is the account's first transaction in the group (or a lone
  ungrouped transaction). It verifies the signature over its domain-tagged
  transaction ID and its follower mask, which it computes from the group.
- A follower is any later transaction from the account. It loops over every
  earlier transaction in the group and, for each one from the same sender,
  asserts that `RekeyTo` and `CloseRemainderTo` are zero. Having found one, it
  needs no signature. So a rekey or close-out is possible only on the account's
  last transaction in the group under this program.
- Why a follower may rely on its leader: no transaction field exposes another
  transaction's authorizer, so a follower can't check that its leader ran this
  program. Algorand checks each authorizer against the state the group's
  earlier transactions leave, and only a rekey or a close-out from the account
  can change it: a close-out deletes the account record, `AuthAddr` included,
  and an application can rekey the account only while the account is already
  rekeyed to it. With neither on an earlier transaction from the account, its
  first transaction in the group ran this program, as the leader.
- Policy gates: every transaction from the account in the group is a sign slot
  (3.6), so policy, review and approval run on each one, as for v1.
- Forbidden: signing when the group holds a transaction from the account that
  isn't a sign slot under the same key.
- Recovery: as v1. The key file is the only authority; there is no mnemonic.

### 3.3 Cryptography and custody

The algorithms, key generation from `crypto/rand`, and the second signing run
are v1's. Each v2 account has a fresh key. A group-signing key never signs a raw
transaction ID and a per-transaction key never signs a group message; the domain
string separates the messages anyway.

### 3.4 Bindings

The leader signs `sha512_256("APLANE_GROUP_AUTH_V1" || txn TxID ||
uint64_be(mask))`, 60 bytes hashed.

- **Group:** when grouped, the leader's transaction ID covers its `Group` field,
  which commits to every transaction in the group, in order, and through them to
  the network (genesis hash) and the validity window. Moving the leader into any
  other group or running it ungrouped changes its `TxID`.
- **Lone transaction:** when ungrouped, the signature binds that single
  transaction alone.
- **Leader:** the signature verifies only on the transaction whose ID it signs.
  An unjudged transaction from the account before that one would be the
  account's first in the group, so it would take the leader path and fail.
- **Account:** the leader's transaction ID commits to its `Sender`. Two accounts
  authorized by the same program have different leader transactions with
  different IDs, so each needs its own signature.
- **Followers:** the mask has bit `j` set for each later position `j` from the
  sender. The leader computes it on chain: a loop from the last position down
  to the one after the leader, then a shift by the leader's position. Followers
  never compute it. The signer builds its mask from the positions the approval
  gates report judging with the leader under its key (`approvedFollowerMask`),
  and, layered, checks it against the group's own transactions from the
  sender before key use opens, so a coverage fault is an internal error and a
  `SIGN_FAILED` whose reason begins `coverage_fault:`. If that check ever
  broke too, the chain would refuse the signature. A mask built from the group
  would match whatever the gates judged; an arch test
  (`test/arch/follower_mask_provenance_test.go`) confines every reference to
  the message function to reviewed sites. It reads names, not data flow.
- **Group size:** the leader refuses a group of more than 16 transactions
  (`groupauth.MaxGroupSize`) before its mask loop. The mask has one bit a
  position in a uint64, and the loop shifts it by one at each step, which wraps:
  a follower at position 64 or later would drop out of the mask without
  failing, under a leader at position 62 or earlier. The program bounds the
  group itself, so the binding depends neither on the signer's own refusal
  (`checkFollowerMask`) nor on consensus keeping groups to 16.
- **Replay:** the signature authorizes exactly one group or one lone
  transaction. Duplicate detection and the validity window stop replay, as for
  a signature over a transaction ID.
- **Not bound, by design:** the authorizing program's address (the follower rule
  keeps one authorizer per sender across the group) and LogicSig arguments
  (outside every ID).

### 3.5 Durable authority

The key file has v1's shape. The key type is v2, and the stored LogicSig
resource profile gains a follower opcode ceiling beside the leader's. Bytecode
is persisted as for v1. Nothing is derived.

### 3.6 Choreography

- Clients use plain `/sign` with no new label.
- The signer finalizes the group, dummies included, then works per (sender,
  authorizer) under a group-signing key. It builds the message once, signs once
  with the second run, puts the signature arguments on the lowest-index
  transaction, and attaches the bare program to the rest.
- **Same-sender rule:** if any slot signs for sender S under group-signing key
  P, every transaction in the group from S must be a sign slot with authorizer
  P. A `foreign` slot, a `passthrough` slot or another authorizer for S is
  refused before signing. The reason is that LogicSigs sit outside every
  transaction ID and the group ID. After the signer returns, anyone can attach
  P's public program as a follower to any transaction from S in the group, so
  the leader's signature authorizes all of them. Appendix A walks through the
  attack.
- The planner also refuses a non-final transaction from S with `RekeyTo` or
  `CloseRemainderTo` set. The program refuses it too. This is a layered guard,
  so a slow hash signature isn't made for a group that would fail.
- A cosigned group-signing account signs through `cosigned2` (section 5.6). A
  frozen component applies the same-sender rule and sizes the account's leader
  and followers as `/plan` did.
- **Partial signing:** not possible for a group-signing account, by the
  same-sender rule.
- **Retry:** a new group is a new message; nothing is persisted.
- **Immutable groups:** as for v1. They must meet the resources without dummies.
- **Restore:** unchanged.

### 3.7 Resources and compatibility

- **Leader:** v1's argument bytes (7,856 for SLH-DSA-128s, 7,740 for leanSPHINCS),
  and v1's opcodes plus the group loop, the mask loop and the message hash.
- **Follower:** the program only, no argument bytes, and the loop's opcodes (at
  most 15 iterations).
- **Group size:** N of the account's transactions need max(8, N) transactions,
  one signature in all. v1 needs 8 per transaction.
- **Fees:** each transaction carries the program, so a large group pays the
  solver-priced surcharge beyond `group size x 1,000` program bytes (about
  300 microAlgos for 16 SLH-DSA-128s transactions).
- **SLH-DSA-128s cost cap:** the leader and up to 7 followers still fit the
  8-transaction pool.
- **Version boundary:** new key types; v1 is unchanged.

The group check adds at most 378 opcodes to a leader, beside the verifier, and
costs a follower at most 399 (`internal/groupauth`). A leader with `k` other
transactions before it, `m` after it and `f` of those the account's costs
`78 + 12k + 15(m - f) + 20f`, at most 378 as the first of sixteen of the
account's transactions; 4 of it is the group-size check. The SLH-DSA-128s v2 step cap is 2,897. Each v2
package's `cost.go` holds its ceilings, and golden programs
(`testdata/golden.teal`) and node traces pin them.

### 3.8 Evidence

- **Simulator tests:** a lone ungrouped transaction verifies; each mutation
  fails: a leader signature used on another transaction or group; a follower
  with no earlier same-sender transaction and no signature; an earlier
  same-sender `RekeyTo`; an earlier same-sender `CloseRemainderTo`; two accounts
  on one key reusing one signature; a raw v1-style signature over the TxID; a
  message without the domain; a mask that leaves out a follower or names
  another sender's transaction; a group of 17, and one of 65 with a follower
  at position 64, each signed over the mask the chain would compute without
  the size check, which accepts both.
- **Golden programs and cost constants** from node traces.
- **LocalNet runs:**
  - a lone spend;
  - two and eight of the account's transactions in one group;
  - a group shaped like a Réti deposit;
  - a rekey as the account's last transaction;
  - an account rekeyed to a v2 key beside the key's own account (two leaders);
  - two accounts on one key interleaved, each with a follower (masks `0b100`
    and `0b1000`);
  - on-chain refusal of a follower without a leader, and after an earlier
    rekey or close-out;
  - on-chain refusal of a mask that leaves out a follower, of a zero mask in a
    group with one, and of one that names another sender's transaction;
  - node traces of the leader's cost at the first and last of sixteen, before
    the account's and others' transactions.
- **Gate provenance:**
  - The approval gates record what they judged on each way through them (an
    operator's review, the operator default, an auto-approval), and keep a
    position only when the invariants and the policy both report it.
  - Through the real gates, `/sign` signs the leader over its followers'
    positions, and so does the base component path for a cosigned v2
    account.
  - A follower left unjudged, or judged under another key's policy, a leader
    left unjudged and a plan without an approval decision are refused by the
    mask build both paths run before key use opens, with a `coverage_fault:`
    failure record. The executor and the base component path each refuse a
    leader their caller gave no mask.
  - Negative controls, each failing the tests: the cross-check removed; the
    mask built from the group inside `approvedFollowerMask`; the executor or
    the base component path signing over a zero mask; a leader without a mask
    signed; the failure record dropped; the invariants reporting only their
    first position; and `judgedAuthorizers` ignoring the policy's list.
  - They cannot tell a gate that reports the request's positions from one
    that reports what it judged: the gates judge every slot the signer signs,
    so the two agree on every group the planner accepts, and telling them
    apart would need a fault seam in production code. The same holds for
    when the masks are built: no test can reach a refusal through the real
    gates to show it comes before key use. Both rest on review and the arch
    test.
- **Planner refusals:** an unrequested same-sender slot, and a `foreign` or
  `passthrough` slot from the account.
- **Formal models:** `sign_boundary.tla` and `signer_invariants.tla` carry the
  same-sender rule, with negative controls. `group_coverage.tla` carries the
  follower mask on both node roles: a released signature binds only positions
  every gate judged under its key (GC1), and none is released unless every
  later transaction from its sender was judged (GC2). Its negative controls
  include a gate that skips a follower and a mask built from the group.
- **Lean proof**, in the
  [sender-group-sig](https://github.com/makman568/sender-group-sig/tree/55851e01c437bf4eedbd2b2e949093eff0d43b8e)
  spec: an accepted transaction under a key's group program, plain or composed,
  is one the signer judged under that key, from the assumptions per-transaction
  signing needs plus Algorand's authorizer rules and the signer's mask, less the
  chain's rule against a transaction twice: the mask leaves the leader's own bit
  clear, which does its work. For an account already under the program when the
  group starts, a second theorem, `protected_at_entry`, needs the address
  assumptions only of the program's own address, which aplane keeps off the
  Ed25519 curve (`internal/lsigsalt`), and covers every top-level transaction
  from the account in the group. A third, `one_signing_at_entry`, concludes that
  one signing approved them all, from premises about one execution: the digests
  its leaders compare, the signings actually made with the key, and the ledger
  before the account's first transaction. aplane's mask accounting supplies the
  per-signing premise: each mask comes from one request's judgments. The mask
  loop is transcribed from the TEAL in uint64 and proved to name exactly the
  sender's later positions in a group of at most 64; the bound comes from the
  leader's own size check, not an assumption about the chain. The scan loop over
  the earlier transactions is transcribed too, and proved to fault on an earlier
  rekey or close-out from the sender and otherwise to tell a follower from the
  leader. The spec's conformance vectors, generated by the proof, give the
  program's decision at every position of 5,583 groups;
  `TestProgramMatchesSpecVectors` runs the rendered program against them in CI.
  Witnesses show the assumptions of each theorem hold together, and negative
  controls show the mask clause, the authorizer rules, the group ID on every
  larger group (the chain's rule and the signer's clause apart), the leader's
  clear bit where a transaction may appear twice, and the size check are each
  needed.
- **An SDK integration test.**

### 3.9 Not covered here

- **Overlays, bounds and the cosigner:** sections 4 and 5.
- **v1 is not retired.** v1 accounts keep signing, and v1 can still be generated
  by name. apadmin labels it deprecated, the key type list reports it, and
  generating one warns that it is deprecated.

## 4. Design record: overlays and bounds on v2

Section 3 is the plain program. This is the record for overlays and bounds on
v2: bounds, rekey settings and the rekey-to list here, and the cosigner, which
signs once per group on every cosigned account, in section 5.

**Classification:** existing contracts (`plain1`, `bounded2`) on new bases. The
base check is section 3's group authorization in place of the TxID signature.
Every per-transaction rule runs on each of the account's transactions, leader
and followers alike.

### 4.1 Identity and scope

`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` are plain hosts:
`plainhost.Wrap` over the v2 operations, with v1's parameters, presets and
boundary files. With no parameters, a v2 key type is section 3's plain program,
byte for byte.

### 4.2 Operation authority

- Each transaction obeys the account's bounds, rekey setting and rekey-to list,
  checked by its own program run with its own proofs.
- Section 3's group rules still hold: a rekey or close-out only on the account's
  last transaction in the group.
- **Cosigner:** the cosigner signs once per group (section 5).

### 4.3 Bindings

- The spending signature binds the leader's transaction ID under the group-auth
  domain tag, and through it the group and the sender (3.4).
- A proof binds its own transaction's recipient or rekey target.
- **Cosigner:** a cosigner signature binds the leader's transaction ID, as the
  spending signature does, under its own domain tag (section 5.4).

### 4.4 Durable authority

Host metadata is v1's (`plain1` or `bounded2`), with base key type v2. A host
opcode profile may carry a follower ceiling beside its path ceilings.

### 4.5 Choreography

- Uncosigned paths sign through `/sign`. The leader carries the signature
  arguments and its proofs. A follower carries the base signature slots empty,
  then its own proofs.
- **Cosigner:** cosigned paths use `cosigned2` as section 5.6 describes.

### 4.6 Resources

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

### 4.7 Evidence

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
- **Cosigner:** section 5.9.

## 5. Design record: the cosigner signs once per group

Every cosigned account's cosigner signs once per group per account, not each
transaction. A group is atomic, and the cosigner receives the whole frozen
group and gives one verdict per request, so a signature per transaction would
add bytes, not assurance.

The cosigner's message binds the leader's transaction ID, as the base's does.
A binding over the group ID and the sender would commit to the same group but
name no leader: if the node failed to judge one of the sender's transactions
that comes before the ones it judged, a signature over the group and the
sender would verify there, while one over the named leader's ID fails there
(5.4). The node takes the leader from the request's first named target and
refuses a request that leaves out an earlier transaction from the sender (5.2).

The message also binds the leader's follower mask, as the base's does (3.4).
The node builds it from the positions every gate judged, after they all pass.
If the node ever failed to judge one of the sender's transactions after the
leader, by leaving it out of the set it judges or by a gate that judges the
named targets only, its signature would leave that position out of the mask
and fail on chain.

**Classification:** a new cosigner contract, `cosigner2`, on every program with
a cosigner check, signed through the `cosigned2` flow. A base component reports
what the signer planned for its target (`lsig_resources`), which clients give
the target in a mixed group's later `/sign`. The spending key signs once per
transaction on a per-transaction base and once per group on a group-signing base
(section 3).

### 5.1 Identity and scope

- **Covered:** every program `composeddsa` renders with a cosigner check. That is
  `plain1` and `bounded2` hosts over every base (Falcon-1024, Ed25519,
  SLH-DSA-128s and leanSPHINCS, v1 and v2) and bounded templates.
- **Not supported:** `cosigner1`, a cosigner check over each transaction ID.
  Its role byte `0x02` is never reused.
- **Not affected:** uncosigned accounts, plain programs and rotating keys, which
  have no cosigner.

### 5.2 Operation authority

- **What the cosigner approves:** the account's transactions in one group. Its
  signature binds the leader's transaction ID, which covers the group and the
  account, and reaches every one of the account's transactions in the group.
- **Cosigner node:** it judges every transaction from each target's sender in the
  frozen group, not only the targets the request names, before signing. Policy,
  signer invariants and external checks run over that set, with one verdict for
  the request. A client can't get a group signature by naming only
  the account's harmless transactions.
- **The messages come last:** the node sets each target's messages only once
  every gate has passed (`bindCosignerMessages`), with the mask built from the
  positions all of them report judging: the signer invariants and the external
  checks those they were run over and passed, the policy's verdict each slot
  it evaluated. It builds every message before it sets any, and refuses when
  the leader isn't among them and, layered, when the mask leaves out a later
  transaction from the sender: an internal error, and a `SIGN_FAILED` whose
  reason begins `coverage_fault:`, as on the signer. Signing refuses a plan
  whose messages were never bound.
- **The leader is named:** the node takes each sender's leader from the
  request's first named target from it, never from the group's other
  positions or from the set it judges. It refuses (400), before any gate, a
  request whose sender has an earlier transaction in the group that the request
  doesn't name. Such a group can't land, and refusing it keeps the node from
  judging, approving and auditing it. The refusal is a layered guard: the
  binding stays the defence if it breaks. Clients name every target whose path
  is in `required_on`, which always includes the leader, since a leader with a
  follower that needs the cosigner is a spend that needs it too.
- **The account's signer:** the same-sender rule of section 3.6 extends to every
  cosigned account. Every transaction from the account in the group is a base
  target of the same key. A rekey or close-out may only be the account's last
  transaction. Under a rekeys-only cosigner, a cosigned rekey is the account's
  only transaction in the group.

### 5.3 Cryptography and custody

- **Message:** `SHA512/256("APLANE_COSIGNER_V1" || 0x03 || L || uint64_be(M))`,
  59 bytes hashed. `L` is the leader's transaction ID: the sender's first
  transaction in the group, or an ungrouped transaction itself. `M` is the
  leader's follower mask, as on the base (3.4). Only the leader checks the
  signature, so on chain `L` is `txn TxID` and the leader computes `M` from the
  group. The role byte separates it from `cosigner1`'s message over one
  transaction ID, role `0x02`.
- **Keys and schemes:** unchanged (Falcon-1024 and Ed25519 witness keys).

### 5.4 Bindings

- **Leader:** the account's first transaction in the group. Where its path needs
  the cosigner, its program checks the cosigner's signature over the message.
- **Follower:** a later transaction from the same sender. Its program finds an
  earlier transaction from its sender and asserts that none of them rekeys or
  closes. Then, on a path that needs the cosigner, it accepts only when spends
  are in `required_on`; otherwise it refuses.
- **Group size:** the leader refuses a group of more than 16 transactions before
  it computes the mask, as a group-signing base does (3.4), so the mask fits a
  uint64 whatever consensus allows.
- **Why a follower may rely on its leader:**
  - With no earlier rekey or close-out, the sender's authorizer is the same on the
    leader as on the follower, so both run this program.
  - An account's leader with followers is a spend, since rekeys and close-outs
    come last.
  - When spends need the cosigner, that spend path checked the signature.
- **What the binding commits to:** the leader's transaction ID includes the
  group ID, which commits to every transaction in the group, and the sender. A
  signature can't serve another group or sender, and it reaches every
  transaction the sender has in the group, so the cosigner node judges all of
  them (5.2).
- **It names the leader:** a signature over a later transaction's ID fails on
  the sender's first transaction, which checks it. A binding over the group ID
  and the sender would commit to the same group but name no leader (section 6).
- **It names the followers:** the mask holds the positions the node judged
  after the leader. A signature whose mask leaves out a later transaction from
  the sender fails on the leader, which computes the mask from the group.
- **Group-signing bases:** the group authorization's loop already makes the
  earlier rekey and close-out checks. The cosigner check keeps its own loop, so
  one fragment serves every base.
- **Assembly receipt:** one per account per group, over the account, a hash of
  the stored metadata, and each target's position, transaction ID and runtime
  arguments. It reaches the group through those transaction IDs. One receipt
  per transaction would cost a hash signature per transaction on a hash base.

### 5.5 Durable authority

- Cosigned accounts store `cosigner2`.
- A key file with `cosigner1` is an incompatible key format. The key scan skips
  it with a warning, and the rest of the store loads.

### 5.6 Choreography

`cosigned2` has three steps:

1. `/plan` and base components: one base component per target. Every target of
   the account carries the account's receipt and, on a group-signing base, the
   group signature. Each also reports what the signer planned for its target
   (`lsig_resources`): a follower plans less than its path, since its leader
   carries the cosigner's signature.
2. Cosigner components: one per requested target, each carrying the account's
   signature over its leader's transaction ID. The request names the account's
   first transaction in the group (5.2).
3. Assembly checks each cosigner signature against the account's message and
   puts it on the leader only; followers get an empty cosigner slot. A follower on
   a path that needs the cosigner is refused unless spends are in `required_on`.

Every transaction from a sender with one that needs the cosigner is a base
target, a path that takes no cosigner (a Corridor account's listed rekey)
included: the signer refuses the group otherwise, since the cosigner's one
signature reaches them all. The SDKs and apshell route that way, and copy the
signatures and receipt without reading them. In a mixed group, when they sign
the group's other positions through `/sign`, they give each cosigned position
the `lsig_resources` its base component reports, not a size from the account's
path: a follower sized on its path would ask for more than the frozen group
holds, and `/sign` refuses an immutable group that needs more.

### 5.7 Resources

- **Bytes:** one cosigner signature per account per group. With a Falcon
  cosigner (1,423 bytes budgeted), a leanSPHINCS v2 account fits 13 to 16 of its
  transactions in a group, where a cosigner signature per transaction would fit
  4 or 5.
- **Sizing:** a cosigned account's follower is sized on its path less the
  cosigner's signature slot, and on a group-signing base less the base signature
  slots too. The signer's planner sizes followers this way, and each base
  component reports the result (`lsig_resources`), which apshell and the SDKs
  forward for a cosigned target in a mixed group.
- **Opcodes:** the check costs a leader 4 more than a per-transaction check,
  9 for each earlier transaction in the group, 21 for the mask with its
  group-size check, and 15 for each later transaction, 20 when it is the
  account's. The costliest overlay path on a v1 hash base, 2,831 as measured on
  a node, is then at most 3,156 as the first of sixteen of the account's
  transactions, inside the 4,000 allowance.

### 5.8 Formal model

`bounded_cosigner.tla` models one target per account, with the account's
positions in leader and follower roles:

- **BS3:** a transaction on a path that needs the cosigner outputs only
  if its account's leader carries a valid cosigner signature over the account's
  message, and the cosigner's policy judged every transaction from the sender.
- **Negative controls:** a follower accepted on a cosigner path when spends
  aren't in `required_on`, and a node that judges only the named targets.
- **Not modeled:** the node's refusal of a request that leaves out the sender's
  first transaction (5.2). The model's one target has no earlier position, so
  the refusal is a model-extension candidate.
- **The follower mask** is modeled in `group_coverage.tla`, on the cosigner role
  as on the signer's: a cosigner signature is released only when every
  position after the leader from its sender was judged by every gate (GC2),
  over a mask of positions they all judged (GC1).
- **The Lean proof** covers a cosigned account's own signature, on a
  per-transaction or group-signing base: the cosigner's check is among the
  host's rules (`Env.hostOk`), which the proof never needs. It doesn't model the
  cosigner's once-per-group signature; `group_coverage.tla` carries its mask
  (GC1, GC2).

### 5.9 Evidence

- **Simulator:** grouped, cosigned `plain1`, plus-cosigned Merkle and Corridor
  accounts on the Falcon v1 and leanSPHINCS v2 bases, with an Ed25519 cosigner;
  ungrouped, as leaders, every cosigned arrangement and shape on every base (the
  agreement harness).
  - A leader with the group signature is accepted. A follower with no cosigner
    signature is accepted under a cosigner of spends and rekeys, and refused
    under rekeys only.
  - A follower after an earlier rekey or close-out is refused.
  - A signature over another group or sender is refused, and so is one over a
    later transaction's ID on the leader, or over a mask that leaves out a
    follower.
  - An ungrouped transaction binds its transaction ID.
  - A leader whose signatures verify is refused in a group of 17, on a Falcon
    and a v2 base, and accepted in one of 16.
- **Node:** a request that leaves out the sender's first transaction is refused
  before any gate, key load or audit record. A gate stage that skipped a
  follower, was run over the targets only, or skipped the leader leaves every
  message unset, records a coverage fault, and the plan cannot sign. Negative
  controls: the tests fail on a node whose cross-check is gone, on one that
  builds the mask from the group inside `cosignerMessages`, on one that drops
  the record, and on invariants that report fewer positions than the policy.
  As on the signer, they cannot tell a stage that reports the request's
  positions from one that reports what it judged; that part rests on review
  and the arch test.
- **On chain:** cosigned groups of several transactions from one account, with
  Falcon and Ed25519 cosigners, on Falcon and v2 bases. Corridor and plain host
  ceilings are checked against node traces. A Corridor cosigner signature over
  a mask that names a follower the group lacks is refused, with either
  cosigner.
- **SDKs:** the suites cover the base components' `lsig_resources`.

### 5.10 Not covered

Rotating keys, which have no cosigner, and any change to cosigner policy
documents.

## 6. Alternatives considered

- **Signing the bare group ID:** two accounts authorized by one program, such
  as the program's own account and one rekeyed to it, would share one
  signature.
- **Signing the group ID and the sender,**
  `sha512_256(domain || global GroupID || txn Sender)`, with a zero group ID
  refused in the program and in the signer. A lone transaction would have no
  binding of its own, so every spend would have to be grouped: a hash
  signature's dummies always make it so, but a smaller signature would not. It
  also names no leader (5.4). The leader's transaction ID binds a lone
  transaction to itself and a grouped one to its group and sender, for any
  signature scheme and size, with no guard.
- **A follower argument naming its leader's index:** only the named transaction
  would be checked, so an earlier rekey or close-out between it and the
  follower would go unseen. If S's first transaction is signed by its old key,
  its second rekeys it to P, and its third runs P's program naming position 0,
  the third spends under P with no signature from P.
- **The cosigner signing the group ID and the sender:** it commits to the same
  group as the leader's transaction ID but names no leader. If the node failed
  to judge one of the sender's transactions that comes before the ones it
  judged, the signature would verify there (section 5).
- **No follower mask:** the same-sender rule alone keeps the leader's signature
  from reaching an unjudged follower, but only while every signing path applies
  it. A group-signing follower checks no signature, so a coverage fault after
  the leader, whether a broken same-sender rule, a position left out of the
  judged set or a gate stage that judges only the named targets, would fail
  open. The mask, built from the positions the gates judged, makes the chain
  refuse it, on the base (3.4) and the cosigner (5.3). Its loop runs only on the
  leader.
- **A follower count in place of the mask:** off chain the mask holds only
  positions from the sender after the leader, so equal counts mean equal sets,
  and a count saves 4 opcodes per transaction scanned and the final shift. Not
  adopted: the mask is clearer and records the positions, and the cost is
  affordable.
- **A cross-check off chain only:** comparing the mask with the group before
  signing catches the same faults at no on-chain cost, unless the check itself
  is lost. Kept as a layered guard in both roles; the on-chain mask is what
  survives its loss.
- **A cosigner signature per transaction on v2:** with a Falcon cosigner it
  fits 4 or 5 of a leanSPHINCS v2 account's transactions in a group, against 13
  to 16 (5.7).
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
- **Rekey, operation, rekey back as three separate groups:** works from a JS
  script (`rekey()`, `plugin()` and `unrekey()` in a `try`/`finally`). It isn't
  atomic, and the stand-in holds the account until the rekey back.

## Appendix A. A malicious client, step by step

This appendix shows why a group-signing account needs the same-sender rule (3.6)
and the follower mask (3.4). It walks through the attack they stop, first with
both guards removed and then with each one put back. The attacker controls the
client that sends the sign request: a compromised apshell, a malicious plugin or
a dApp's front end. Containing such a client is what the signer's policy is for.

### A.1 Setup

- Account S is authorized by a v2 SLH-DSA-128s key K, held on the signer.
- K's policy approves a Réti deposit, automatically or after an operator's
  review. It would refuse or escalate a 50,000 ALGO payment to an unknown
  address.

### A.2 The attack, with both guards removed

1. **The client builds the group.** Positions count from 0, as the mask's bits
   do.

   | Position | Transaction |
   |---|---|
   | 0 | S calls the `gas` app (padding) |
   | 1 | S calls the `gas` app |
   | 2 | S pays the Réti pool 1,000 ALGO |
   | 3 | S calls `addStake` |
   | 4 | **S pays the attacker 50,000 ALGO** |
   | 5–7 | padding from another account, for the 8 transactions' worth of argument bytes the signature needs |

   It computes the group ID over all eight. Position 4's contents are fixed
   from here on.
2. **The client sends the request.** Positions 0–3 name `auth_address` K.
   Position 4 is a `foreign` slot, another party's transaction to be signed
   elsewhere, with no `auth_address`. The signer recomputes the group ID over
   all eight, and it matches.
3. **The signer plans and judges.** Positions 0–3 are K's slots. Position 4 is
   foreign, so no key's policy judges it. Policy, review and approval see a Réti
   deposit and approve it.
4. **The signer signs.** Position 0, S's first transaction, is the leader. The
   signer signs `SHA512/256("APLANE_GROUP_AUTH_V1" || TxID_0)` with K, puts the
   signature on position 0, and attaches K's bare program to positions 1–3.
   Position 4 comes back unsigned.
5. **The client attaches the program.** It copies K's program from position 1
   onto position 4, with no argument. LogicSigs sit outside every transaction
   ID, so the group ID and `TxID_0` are unchanged.
6. **The client submits, and the chain accepts.**
   - Position 0 finds no earlier transaction from S, so it is the leader. Its
     signature over `TxID_0` verifies.
   - Positions 1–3 each find an earlier transaction from S that neither rekeys
     nor closes the account, so each passes as a follower.
   - Position 4 finds positions 0–3 from S, none rekeying or closing, so it
     passes as a follower. No signature is checked.

   The group is accepted, and 50,000 ALGO leaves S on a signature the signer
   gave to a deposit.

**Variant, another key:** in step 2 the request names K2, another key on the
signer with a looser policy, for position 4. Policy is chosen by the key a slot
names, not by the sender, so position 4 passes K2's policy and is signed with
K2. In step 5 the client throws that signature away, since S isn't rekeyed to
K2 and the chain would refuse it, and attaches K's program instead. The outcome
is the same.

**On v1 the attack fails at step 6.** Position 4 needs its own signature over
`TxID_4`, which only the signer can make.

### A.3 What stops it

1. **The same-sender rule, at step 3.** The planner refuses the request before
   any gate runs: "transaction 5 is from S, whose key K authorizes the whole
   group through its first transaction: sign every transaction from it here"
   (`planGroupAuthorization`; the message counts from 1). The variant is
   refused at the same point, since position 4 names K2 where S's key is K.
   This guard alone stops the attack, provided every path that signs for S
   applies it: `/sign`, and the base component path when S is cosigned (5.6).
   A cosigner node applies its own equivalent (5.2).
2. **The mask's cross-check, at step 4, before key use opens.** Suppose a path
   misclassified position 4. The signer builds the mask from the positions the
   gates judged under K (`approvedFollowerMask`): bits 1–3, `0x0E`.
   `checkFollowerMask` finds position 4 from S without its bit and refuses with
   a `coverage_fault:` failure record. In the variant, position 4 was judged,
   but under K2, so its bit is still missing.
3. **The chain, at step 6.** Suppose the cross-check failed too. The signature
   is over `(TxID_0, 0x0E)`, but the leader computes the mask from the group
   itself: bits 1–4, `0x1E`. The messages differ, the signature fails, and the
   whole group is refused.
