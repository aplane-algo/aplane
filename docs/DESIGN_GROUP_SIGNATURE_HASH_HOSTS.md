# Design: One Signature per Group for the Hash-Based Plain Hosts

**Status:** built, not yet released. The v2 key types `aplane.slhdsa128s.v2` and
`aplane.leansphincs-beta.v2` sign once per group per account, and every cosigned
account's cosigner signs once per group too (contract `cosigner2`). Built in
aplane #476-#485 and #488, and aplanesdk #97-#102. The proposal was accepted
on 2026-12-03 and the cosigner change on 2026-12-04; on 2026-12-06, before
release, the leader's binding moved from the group ID and sender to the leader's
transaction ID (section 6), and the cosigner's binding followed it (section 5).
The same day both leaders' messages gained a follower mask, the positions of
the account's later transactions that the signer judged (sections 3.4 and 5.3).

**Covers:** the plain program of the two v2 key types (section 3), overlays and
bounds on them (section 4), and the cosigner's once-per-group signature on every
cosigned account (section 5). v1 accounts keep their programs, and the
per-transaction cosigner check, `cosigner1`, is retired (section 5.1).

Sections 1 to 6 describe the design as built. The appendices keep the proposal's
notes (appendix A), its independent review (appendix B) and how that review was
resolved (appendix C). Where they differ from sections 1 to 6, sections 1 to 6
win.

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

## 3. Design record: the plain program

The record [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#design-record) asks for, for the
plain program of the two v2 key types. Overlays and bounds on v2 are section 4,
and the cosigner section 5.

**Classification:** a new protocol design. The signature constructions are
unchanged; the authority binding changes: one spending proof, over the leader's
domain-tagged transaction ID and follower mask, authorizes every transaction the
account sends in the group, where v1 has one proof per transaction ID.

Decision (user, 2026-12-06), before release: the leader's message binds a
follower mask, a bit for each later position from the account, and the signer
builds it from the positions its gates judged under the key, never from the
group. A v2 follower checks no signature, so where v1 needs the signer's
signature on every transaction, a v2 follower that the signer misclassified
(foreign, passthrough or under another key) would ride on the leader's. The
leader's transaction ID already refuses a missed transaction before the leader
(section 6); the mask refuses one after it. It moves the same-sender rule
(3.6) onto the chain, and the cosigner's equivalent with it (5.4).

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
- Policy gates: every transaction from the account in the group is a sign slot
  (3.6), so policy, review and approval run on each one, as for v1.
- Forbidden: signing when the group holds a transaction from the account that
  isn't a sign slot under the same key.
- Recovery: as v1. The key file is the only authority; there is no mnemonic.

### 3.3 Cryptography and custody

The algorithms, key generation from `crypto/rand`, and the second signing run
are v1's. Each v2 account has a fresh key. A v2 key never signs a raw
transaction ID and a v1 key never signs a group message; the domain string
separates the messages anyway.

### 3.4 Bindings

The leader signs `sha512_256("APLANE_GROUP_AUTH_V1" || txn TxID ||
uint64_be(mask))`, 60 bytes hashed.

- **Group:** when grouped, the leader's transaction ID covers its `Group` field,
  which commits to every transaction in the group, in order, and through them to
  the network (genesis hash) and the validity window. Moving the leader into any
  other group or running it ungrouped changes its `TxID`.
- **Lone transaction:** when ungrouped, the signature binds that single
  transaction alone.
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
- **Not bound, by design:** the authorizing program's address (the follower rule
  keeps one authorizer per sender across the group) and LogicSig arguments
  (outside every ID).

### 3.5 Durable authority

The key file has v1's shape. The key type is v2, and the stored LogicSig
resource profile gains a follower opcode ceiling beside the leader's. Bytecode
is persisted as for v1. Nothing is derived.

### 3.6 Choreography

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
- A cosigned v2 account signs through `cosigned2` (section 5.6). A frozen
  component applies the same-sender rule and sizes the account's leader and
  followers as `/plan` did.
- **Partial signing:** not possible for a v2 account, by the same-sender rule.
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
  270 microAlgos for 16 SLH-DSA-128s transactions).
- **SLH-DSA-128s cost cap:** the leader and up to 7 followers still fit the
  8-transaction pool.
- **Version boundary:** new key types; v1 is unchanged.

The group check adds at most 374 opcodes to a leader, beside the verifier, and
costs a follower at most 399 (`internal/groupauth`). A leader with `k` other
transactions before it, `m` after it and `f` of those the account's costs
`74 + 12k + 15(m - f) + 20f`, at most 374 as the first of sixteen of the
account's transactions; the mask added 137 to the worst case, which was 237 as
the last of sixteen. The SLH-DSA-128s step cap fell from 2,901 to 2,897 for it.
Each program grows 47 bytes. Each v2 package's `cost.go` holds its ceilings, and
golden programs (`testdata/golden.teal`) and node traces pin them.

### 3.8 Evidence

- **Simulator tests:** a lone ungrouped transaction verifies; each mutation
  fails: a leader signature used on another transaction or group; a follower
  with no earlier same-sender transaction and no signature; an earlier
  same-sender `RekeyTo`; an earlier same-sender `CloseRemainderTo`; two accounts
  on one key reusing one signature; a raw v1-style signature over the TxID; a
  message without the domain; a mask that leaves out a follower or names
  another sender's transaction.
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
- **Formal models:** `sign_boundary.tla` and `signer_invariants.tla` gain the
  same-sender rule, with negative controls. Not modeled: the follower mask's
  property, that no group signature is released unless every transaction from
  its sender in the group was judged under its authorizer. It sits next to SI8
  in `signer_invariants.tla` and is a model-extension candidate, with a gate
  that skips a follower as its negative control.
- **An SDK integration test.**

### 3.9 Not covered here

- **Overlays, bounds and the cosigner:** sections 4 and 5.
- **v1 is not retired.** v1 accounts keep signing, and v1 can still be generated
  by name. apadmin labels it deprecated, the key type list reports it, and
  generating one warns that it is deprecated (#483).

## 4. Design record: overlays and bounds on v2

Section 3 is the plain program. This is the record for overlays and bounds on
v2, built in two steps: E1, bounds, rekey settings and the rekey-to list; then
E2, the cosigner. A revision of decision D4 (2026-12-03) had the cosigner sign
each transaction, as on v1. Section 5 supersedes it: the cosigner signs once per
group, on every cosigned account.

**Classification:** existing contracts (`plain1`, `bounded2`) on new bases. The
base check is section 3's group authorization in place of the TxID signature.
Every per-transaction rule runs on each of the account's transactions, leader
and followers alike.

### 4.1 Identity and scope

`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` become plain hosts:
`plainhost.Wrap` over the v2 operations, with v1's parameters, presets and
boundary files. With no parameters, a v2 key type is section 3's plain program,
byte for byte.

### 4.2 Operation authority

- Each transaction obeys the account's bounds, rekey setting and rekey-to list,
  checked by its own program run with its own proofs.
- Section 3's group rules still hold: a rekey or close-out only on the account's
  last transaction in the group.
- **E2:** the cosigner signs once per group (section 5).

### 4.3 Bindings

- The spending signature binds the leader's transaction ID under the group-auth
  domain tag, and through it the group and the sender (3.4).
- A proof binds its own transaction's recipient or rekey target.
- **E2:** a cosigner signature binds the leader's transaction ID, as the
  spending signature does, under its own domain tag (section 5.4).

### 4.4 Durable authority

Host metadata is v1's (`plain1` or `bounded2`), with base key type v2. A host
opcode profile may carry a follower ceiling beside its path ceilings.

### 4.5 Choreography

- Uncosigned paths sign through `/sign`. The leader carries the signature
  arguments and its proofs. A follower carries the base signature slots empty,
  then its own proofs.
- **E2:** cosigned paths use `cosigned2` as section 5.6 describes.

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
- **E2:** section 5.9.

## 5. Design record: the cosigner signs once per group

Decision (user, 2026-12-04): every cosigned account's cosigner signs once per
group per account, not each transaction. This supersedes the 2026-12-03
revision of D4. A group is atomic, and the cosigner already receives the whole
frozen group and gives one verdict per request. A signature per transaction adds
bytes, not assurance. The release has no backwards compatibility: it doesn't
sign accounts made with the old cosigner check.

Decision (user, 2026-12-06), before release: the cosigner's message binds the
leader's transaction ID, as the base's does since #485, in place of the group ID
and the sender. Both commit to the same group, but only the transaction ID names
the leader. If the node ever failed to judge one of the sender's transactions
that comes before the ones it judged, its signature over the group and the
sender would verify there; a signature over the named leader's ID fails there
(5.4). The node takes the leader from the request's first named target and
refuses a request that leaves out an earlier transaction from the sender (5.2).

Decision (user, 2026-12-06), before release: the cosigner's message also binds
the leader's follower mask, as the base's does (3.4). The node builds it from
the positions every gate judged, after they all pass. If the node ever failed
to judge one of the sender's transactions after the leader, by leaving it out
of the set it judges or by a gate that judges the named targets only, its
signature would leave that position out of the mask and fail on chain.
**Classification:** a new cosigner contract, `cosigner2`, on every program with a
cosigner check. The `cosigned2` flow keeps its steps, and its wire shapes but
one optional field: a base component reports what the signer planned for its
target (`lsig_resources`), which clients give the target in a mixed group's
later `/sign`. The spending key's signature is unchanged: once per transaction
on a v1 base, once per group on a v2 base (section 3).

### 5.1 Identity and scope

- **Covered:** every program `composeddsa` renders with a cosigner check. That is
  `plain1` and `bounded2` hosts over every base (Falcon-1024, Ed25519,
  SLH-DSA-128s and leanSPHINCS, v1 and v2) and bounded templates.
- **Retired:** `cosigner1`, the check over each transaction ID, and its role byte
  `0x02`, which is never reused.
- **Unchanged:** uncosigned accounts, plain programs and rotating keys, which
  have no cosigner.

### 5.2 Operation authority

- **What the cosigner approves:** the account's transactions in one group. Its
  signature binds the leader's transaction ID, which covers the group and the
  account, and reaches every one of the account's transactions in the group.
- **Cosigner node:** it judges every transaction from each target's sender in the
  frozen group, not only the targets the request names, before signing. Policy,
  signer invariants and external checks run over that set, with one verdict for
  the request, as today. A client can't get a group signature by naming only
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
  group. The role byte separates it from the retired message over one
  transaction ID, role `0x02`.
- **Keys and schemes:** unchanged (Falcon-1024 and Ed25519 witness keys).

### 5.4 Bindings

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
- **What the binding commits to:** the leader's transaction ID includes the
  group ID, which commits to every transaction in the group, and the sender. A
  signature can't serve another group or sender, and it reaches every
  transaction the sender has in the group, so the cosigner node judges all of
  them (5.2).
- **It names the leader:** a signature over a later transaction's ID fails on
  the sender's first transaction, which checks it. The first binding, the group
  ID and the sender, committed to the same group but named no leader (section
  6).
- **It names the followers:** the mask holds the positions the node judged
  after the leader. A signature whose mask leaves out a later transaction from
  the sender fails on the leader, which computes the mask from the group.
- **v2 bases:** the group authorization's loop already makes the earlier
  rekey and close-out checks. The cosigner check keeps its own loop, so one
  fragment serves every base.
- **Assembly receipt:** one per account per group, over the account, a hash of
  the stored metadata, and each target's position, transaction ID and runtime
  arguments. It reaches the group through those transaction IDs. It
  replaces one per transaction, which on a hash base cost a hash signature per
  transaction.

### 5.5 Durable authority

- New accounts store `cosigner2`.
- A key file with `cosigner1` is an incompatible key format. The key scan skips
  it with a warning, as for any retired schema, and the rest of the store loads.
  No reader of the old form is kept.
- Moving funds or rekeying an old cosigned account needs the previous release,
  before the upgrade. The release notes say so.

### 5.6 Choreography

`cosigned2` keeps its steps:

1. `/plan` and base components: one base component per target, as today. Every
   target of the account carries the account's receipt and, on a v2 base, the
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
signatures and receipt without reading them. In a mixed group they give each
cosigned position the `lsig_resources` its base
component reports when they sign the group's other positions through `/sign`,
where they used to size it from the account's path: a follower sized on its
path would ask for more than the frozen group holds, and `/sign` refuses an
immutable group that needs more.

### 5.7 Resources

- **Bytes:** one cosigner signature per account per group. With a Falcon
  cosigner (1,423 bytes budgeted), a leanSPHINCS v2 account fits 13 to 16 of its
  transactions in a group, where per-transaction cosigning fitted 4 or 5.
- **Sizing:** a cosigned account's follower is sized on its path less the
  cosigner's signature slot, and on a v2 base less the base signature slots too.
  The signer's planner sizes followers this way, and each base component reports
  the result (`lsig_resources`), which apshell and the SDKs forward for a
  cosigned target in a mixed group.
- **Opcodes:** the check costs a leader 4 more than a per-transaction check,
  9 for each earlier transaction in the group, 17 for the mask, and 15 for each
  later transaction, 20 when it is the account's. The costliest overlay path
  on a v1 hash base, 2,831 as measured on a node, is then at most 3,152 as the
  first of sixteen of the account's transactions, inside the 4,000 allowance;
  it was 2,970 before the mask. The first binding cost a leader 13 more. Every
  cosigned program grows 46 bytes.

### 5.8 Formal model

`bounded_cosigner.tla` models one target per account. It gains an account's
positions with leader and follower roles:

- **BS3** becomes: a transaction on a path that needs the cosigner outputs only
  if its account's leader carries a valid cosigner signature over the account's
  message, and the cosigner's policy judged every transaction from the sender.
- **Negative controls:** a follower accepted on a cosigner path when spends
  aren't in `required_on`, and a node that judges only the named targets.
- **Not modeled:** the node's refusal of a request that leaves out the sender's
  first transaction (5.2). The model's one target has no earlier position, so
  the refusal is a model-extension candidate.
- **Not modeled:** the follower mask: a cosigner signature is released only
  when every position after the leader from its sender was judged by every
  gate, and a leader accepts it only over the group's own mask. It is a
  model-extension candidate, with a gate that skips a follower as its negative
  control.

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
- **Node:** a request that leaves out the sender's first transaction is refused
  before any gate, key load or audit record. A gate stage that skipped a
  follower, was run over the targets only, or skipped the leader leaves every
  message unset, records a coverage fault, and the plan cannot sign. Negative
  controls: the tests fail on a node whose cross-check is gone, on one that
  builds the mask from the group inside `cosignerMessages`, on one that drops
  the record, and on invariants that report fewer positions than the policy. As on the signer, they cannot tell a stage that
  reports the request's positions from one that reports what it judged; that
  part rests on review and the arch test.
- **On chain:** cosigned groups of several transactions from one account, with
  Falcon and Ed25519 cosigners, on Falcon and v2 bases. Corridor and plain host
  ceilings are checked against node traces. A Corridor cosigner signature over
  a mask that names a follower the group lacks is refused, with either
  cosigner.
- **SDKs:** the suites pass, updated for the base components'
  `lsig_resources`.

### 5.10 Not covered

Rotating keys, which have no cosigner, and any change to cosigner policy
documents.

## 6. Alternatives considered

- **Signing the group ID and the sender:** the first build signed
  `sha512_256(domain || global GroupID || txn Sender)` and refused a zero group
  ID, in the program and in the signer. A lone transaction then had no binding
  of its own, so every spend had to be grouped: a hash signature's dummies always
  made it so, but a smaller signature would not. The leader's transaction ID
  binds a lone transaction to itself and a grouped one to its group and sender,
  for any signature scheme and size, with no guard. Changed 2026-12-06, before
  release.
- **A follower argument naming its leader's index:** rejected. Only the named
  transaction would be checked, so an earlier rekey or close-out between it and
  the follower would go unseen (appendix B, tightening 1).
- **The cosigner signing the group ID and the sender:** the first `cosigner2`
  build (2026-12-04). It committed to the same group as the leader's transaction
  ID, but named no leader: if the node failed to judge one of the sender's
  transactions that came before the ones it judged, the signature verified
  there. Replaced 2026-12-06, before release, by the leader's transaction ID
  (section 5).
- **Binding the set of positions the cosigner judged:** the leader would compute
  on chain every position its sender has in the group and compare it with a
  signed set. First rejected: it seemed to catch only a bug in computing that
  set, and to cost an SLH-DSA leader opcodes it lacked. Adopted on 2026-12-06,
  before release, as the follower mask, on both the base (3.4) and the cosigner
  (5.3). Built from the positions the gates judged, it catches any coverage
  fault after the leader: a broken same-sender rule, a position left out of the
  set, or a gate stage that judges only the named targets. A v2 follower checks
  no signature, so without it such a fault fails open. The mask loop runs only
  on the leader, and the step cap gave up 4 steps for it.
- **A follower count in place of the mask:** off chain the mask holds only
  positions from the sender after the leader, so equal counts mean equal sets,
  and a count saves 4 opcodes per transaction scanned and the final shift. Not
  adopted: the mask is clearer and records the positions, and the cost is
  affordable.
- **A cross-check off chain only:** comparing the mask with the group before
  signing catches the same faults at no on-chain cost, unless the check itself
  is lost. Kept as a layered guard in both roles; the on-chain mask is what
  survives its loss.
- **A cosigner signature per transaction on v2:** the 2026-12-03 revision of D4,
  replaced by section 5. With a Falcon cosigner it fitted 4 or 5 of a
  leanSPHINCS v2 account's transactions in a group, against 13 to 16.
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

## Appendix A. The proposal's notes

Sections 3, 4 and 6 of the proposal as accepted on 2026-12-03; its sections 1, 2
and 5 became sections 1, 2 and 6 above. Points A.2.1, A.2.2 and A.2.7 were
revised for the transaction ID binding on 2026-12-06. They are kept for their
reasoning: sections 3 to 5 are authoritative.

### A.1 It is a new key type

The program changes, so do the addresses. Existing `aplane.leansphincs-beta.v1` and
`aplane.slhdsa128s.v1` accounts keep their programs. Possible names:
`aplane.leansphincs-group-beta.v1` and `aplane.slhdsa128s-group.v1`, or a new
construction in `internal/sigconstruction` shared by both. It needs its own keys and
must never sign raw TxIDs.

### A.2 Design points

#### A.2.1 Sign the leader's domain-tagged transaction ID (required)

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

#### A.2.2 Ungrouped single transactions

Signing `sha512_256(domain || txn TxID)` works without a special case for an
ungrouped transaction (group ID of 32 zero bytes). Its `txn GroupIndex` is 0, so
the follower loop finishes immediately and runs the leader verification over its
own `TxID`, which binds that exact single transaction—as v1 and native Ed25519
do—with no `GroupID != 0` guard needed in TEAL or the signer.

#### A.2.3 The signer evaluates every transaction it authorizes (required)

Today the signer signs only the indices it is asked to sign, and any other
transaction from the account in the group stays unauthorized. With one signature
per group, the leader's signature authorizes every transaction from the account in
the group. The signer must therefore treat all of them as signed by it: run policy,
review and approval on each, and refuse when the group holds a transaction from the
account that it wasn't asked to sign.

This is the largest change. It touches signer guards that the formal models
transcribe (`sign_boundary.tla`, `signer_invariants.tla`; see
[FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md)), so the models change with it.

#### A.2.4 Rekeys inside the group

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

#### A.2.5 Overlays and bounds

The `plain1` cosigner and rekey-to list and the `bounded2` shapes check each
transaction separately. Followers must still run every per-transaction rule; only
the signature check is shared. The cosigner signs TxIDs and an assembly receipt
today (`internal/signerapp/signing/host_cosigner.go`), so a cosigned version needs
its own design. Alternatively, the first version is the plain program only, with no
overlays or bounds.

#### A.2.6 When the signer signs

The signer already finalizes the group, dummies included, before it signs TxIDs,
because a TxID includes the group ID. So the group ID is available at the same
point. A pre-grouped (immutable) group arrives with a fixed ID, and signing it is no
different from signing its TxIDs today.

#### A.2.7 Replay

The signature authorizes exactly one group or one lone transaction. Duplicate
detection and the validity window stop replay, as they do for TxID signatures.

#### A.2.8 Existing signer checks

The second signing run that guards against faults (see
[ARCH_CRYPTO.md](ARCH_CRYPTO.md)) is per signature, so it applies unchanged. So does
the SLH-DSA-128s cost cap, since the leader carries the only verification.

### A.3 Before building

- Confirm against the AVM documentation that LogicSig mode has `global GroupID`,
  `gtxns` with a stack index and `txn GroupIndex`, and that no transaction field
  exposes the authorizer.
- Prototype the leader and follower TEAL in `internal/avmsim`, with mutation tests
  for each rule: a zero group ID, a missing leader, a follower pointing forward,
  another sender, an earlier rekey, and the sender left out of the message.
- The usual gates: a high-depth review, a LocalNet run that includes a Réti-shaped
  group, and model updates for the signer changes in A.2.3.

## Appendix B. Pass-2 analysis

The independent review of the proposal, kept as written. It reviewed the first
binding, `sha512_256(domain || GroupID || Sender)` with a zero-group guard, which
section 6 explains was replaced. Its section numbers are the proposal's: its
sections 2 and 5 are sections 2 and 6 here, and its sections 3, 4 and 6 are
appendix A.1, A.2 and A.3. Its "v1" is the first release of the group-signing
key types.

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
   - Strictly requires `GroupID != 0` (never supports ungrouped single
     transactions, even if Algorand ever raises per-tx LogicSig limits enough for
     standalone hash signatures).
4. **External tooling and verification friction:**
   - Offline verification is no longer per-transaction: auditing a follower
     requires the entire group (to locate the leader and verify `GroupID` and
     earlier `RekeyTo`/`CloseRemainderTo`) plus knowledge of the custom
     `sha512_256(domain || GroupID || Sender)` message format instead of `TxID`.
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

## Appendix C. Review resolution

Checked against go-algorand and aplane on 2026-12-03.

**Taken:**

- A.2.1 (the leader's domain-tagged transaction ID, which also handles
  ungrouped single transactions, A.2.2, without a zero-group guard; revised
  2026-12-06 from `GroupID || Sender` while v2 was unreleased, section 6).
- Pass-2 tightening 1: the full loop over earlier transactions, checking both
  `RekeyTo` and `CloseRemainderTo`. A close-out clears the whole account record,
  `AuthAddr` included (`ledger/apply/payment.go`, `CloseAccount`), and the
  authorizer check runs against the state left by earlier transactions in the
  group (`ledger/eval/eval.go`).
- Pass-2 tightening 2: the same-sender rule keyed on `Sender` (3.6), with the
  sharper reason given there.
- The resource, execution, simulator and Réti findings in the Pass-2 codebase
  check.
- The downside that per-transaction isolation moves from consensus into the
  signer's same-sender rule. That rule is now the security boundary, which is why
  the formal models carry it.

**Not taken:**

- The proposal's 1-byte follower index (section 6). It is broken, as Pass-2
  shows.
- Pass-2's "`global GroupID` does not exist; use `txn GroupID`". `global GroupID`
  exists from TEAL v5 in both modes (`data/transactions/logic/fields.go`), and no
  `txn GroupID` field exists. The proposal's wording was right. The cosigner
  message uses `global GroupID` (section 5.3); the leader's binding no longer
  does.

**Corrected:** `sha512_256` costs 45 opcodes from TEAL v2, not 35. The 52 spare
opcodes for an SLH-DSA-128s overlay program are counted against 160,000. The pool
the cost cap uses reserves the dummies' opcodes, which leaves fewer than 41.
