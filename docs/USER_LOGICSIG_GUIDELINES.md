<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# User LogicSig Guidelines

> **TL;DR**
> - The LogicSigs bundled with APlane (the plain hosts with their overlays and
>   their bounded allowlist shapes, HTLC, and the other
>   signer-gated DSA providers) are safe to fund and use as documented.
> - Anything you compile yourself — your own TEAL, your own YAML template, or
>   an externally-supplied LogicSig — needs to pass the full review checklist
>   below before you fund the account.
> - See [Security Review Checklist](#security-review-checklist) for the
>   review items.

This document is a security and design guide for APlane LogicSig key type
templates and LogicSig-backed key types. It is intended for users, operators,
and template authors who want to design, review, or reason about
template-derived LogicSig policies.

Apply these review criteria and risk areas to every templated LogicSig TEAL
policy, whether it is:

- a generic TEAL-only LogicSig
- a signer-gated DSA LogicSig
- a composed DSA LogicSig with extra TEAL conditions

## Table of Contents

- [Signing Authority](#signing-authority)
- [Scope](#scope)
- [LogicSig Categories](#logicsig-categories)
- [Interpretation Rules](#interpretation-rules)
- [Security Review Checklist](#security-review-checklist)
- [Common Pitfalls](#common-pitfalls)
- [Design Guidance](#design-guidance)
- [Security Profiles And Claims](#security-profiles-and-claims)
- [Concrete TEAL Safeguard Patterns](#concrete-teal-safeguard-patterns)
- [Review Expectations](#review-expectations)
- [Suggested Author Workflow](#suggested-author-workflow)
- [Bundled LogicSigs In APlane](#bundled-logicsigs-in-aplane)
- [How To Use Bundled LogicSigs Safely](#how-to-use-bundled-logicsigs-safely)
- [Appendix: Strict-Fee Generic LogicSigs](#appendix-strict-fee-generic-logicsigs)
- [Related Documents](#related-documents)

## Signing Authority

**Signing authority lives in the key file, not in the template.** Every
provider-backed LogicSig key file stores its final compiled bytecode,
derivation metadata, and signing metadata at creation time. TEAL v13 auto-salted records carry
`lsig_derivation: algod_v13_auto_salt`; unsalted records have no
`lsig_derivation`. Sign-time code
uses the stored metadata;
DSA-backed keys invoke the appropriate base signing provider to produce and
pack signatures. Templates are used for generation, discovery, lifecycle, and
provenance, not to reconstruct missing signing metadata. Template provenance
conflicts or absence may warn in inventory but do not by themselves invalidate
a valid key.

Rotating accounts use a different credential format: the key file stores the
seed, network genesis hash and stage-zero public record, with no compiled
bytecode or signing metadata. The signer derives each stage program locally.
For XMSS and WOTS+C, the audit log separately preserves the leaf-use history
needed to avoid reuse after restart; the seed cannot reconstruct that history.

## Scope

Use this guidance for:

- new generic LogicSig templates
- new Falcon or other DSA-composed templates
- review of existing LogicSig TEAL
- user-supplied or library-supplied YAML templates

Use it before funding a LogicSig account, before enabling a template for
production use, and before approving a new built-in LogicSig provider or
template family.

This is not a general Algorand application-contract guide. Application-only
topics such as app update/delete authorization and inner transaction fee
management are outside this document unless a LogicSig template explicitly
checks grouped application-call transactions.

## LogicSig Categories

### Generic LogicSig

A generic LogicSig is TEAL-only authorization. Once the account is funded, any
network participant may be able to submit transactions that satisfy the TEAL.

This means TEAL itself must fully express the intended spending policy. Do not
assume an off-chain operator, wallet UI, or signer approval layer will always
be present.

### Signer-Gated DSA LogicSig

A signer-gated LogicSig uses TEAL to verify one or more cryptographic
signatures, typically over `txn TxID`, with signatures carried in
`LogicSig.Args`.

This model is often safer when policy review and transaction approval remain in
the signer. But it also means some protections may live outside TEAL. Be clear
about which rules are enforced in TEAL and which are enforced by signer policy.

### Composed DSA LogicSig

A composed DSA LogicSig combines a DSA verification base with additional TEAL
constraints such as allowlists, timelocks, or hashlocks.

These policies should be reviewed both as cryptographic verification logic and
as TEAL spending policy.

## Interpretation Rules

Use the following two rules when reading the rest of this document and the
per-key-type notes below:

1. Generic, DSA-less LogicSigs are public once funded. Their security must be
   carried by TEAL itself, because any network participant may be able to
   exercise any path the TEAL permits.
2. Signer-gated DSA LogicSigs rely primarily on the signer authorization
   boundary. For those key types, TEAL restrictions may be present as an
   additional safeguard, but the signer approval path remains the main security
   control unless the key type explicitly claims a stronger self-contained
   on-chain policy.

## Security Review Checklist

Apply this checklist to every LogicSig policy. Some sections are conditional:
if the template does not use a feature such as time, app-call companions, or
batch ASA distribution, mark that section not applicable rather than inventing
irrelevant checks.

### 1. Authorization Model

- Is the LogicSig signatureless once funded, or does it require signer-gated
  DSA signatures?
- If signer-gated, what protection remains in signer approval rather than TEAL?
- If signatureless, can any network participant trigger every allowed path?
- Is that public executability acceptable for the account being funded?

### 2. Fee Drain

- Does TEAL cap `txn Fee`?
- Does it handle grouped transactions and fee pooling intentionally?
- Can an attacker submit a valid transaction with an excessive fee and drain the
  account?
- Are helper paths such as key registration or ASA opt-in subject to the same
  fee protections?

Signatureless LogicSigs are especially exposed here. If TEAL permits a path and
does not cap fees, anyone may be able to spend the account down through fees
alone.

### 3. Rekey Protection

- Is rekey forbidden, restricted, or allowed by design?
- If rekey is restricted in TEAL, are helper and alternate paths covered, not
  just the main spend path?
- If the LogicSig is signer-gated, is rekey intentionally left to signer policy?
- Is the template's `valid_rekey_target` right? It is the author's declaration
  that an aplane key of this type may be the signing authority an account is
  rekeyed to, its own account included, subject to the program. Read the
  program with another account as `Sender`; a program that never checks
  `Sender` authorizes for every account rekeyed to it. Install requires the
  field. It is part of the template's definition, and a key records it when
  the key is created; a wrong value is corrected by a new version of the
  template ([ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#correcting-a-wrong-declaration)).

Public generic LogicSigs usually should not allow unconstrained rekey, because
anyone who can exercise an allowed path may be able to transfer account control.
Signer-gated LogicSigs may instead rely on signer approval and local policy for
rekey decisions.

### 4. Close-Out Protection

For ALGO payments:

- Is `CloseRemainderTo` forbidden, restricted to intended recipients, or allowed?
- If it is not enforced in TEAL, is the signer-policy or workflow boundary clear?

For ASA transfers:

- Is `AssetCloseTo` forbidden, restricted to intended recipients, or allowed?
- If it is not enforced in TEAL, is the signer-policy or workflow boundary clear?

Check all paths consistently:

- normal sends
- claim paths
- refund paths
- helper transactions
- signer-gated paths

### 5. Asset Clawback Protection

- Is clawback sender use through `AssetSender` forbidden, restricted, or allowed?
- If clawback behavior is restricted in TEAL, are asset helper paths covered by
  the same rule?
- If it is not enforced in TEAL, is the signer-policy or workflow boundary clear?

### 6. Asset ID Protection

- For every ASA transfer path, does TEAL check `txn XferAsset` against the
  intended asset or an explicit allowlist?
- Are ASA opt-in helper paths restricted to the same approved asset set?
- Does an empty asset allowlist disable the helper path rather than allowing
  arbitrary assets?
- If asset ID checks are left to signer policy, is that boundary clear and is
  the template signer-gated?

Any public LogicSig that checks amount and receiver but not `XferAsset` may
authorize the wrong asset.

### 7. Transaction Type Allowlist

- Does the LogicSig reject unexpected transaction types, or is transaction-type
  control intentionally left to signer policy?
- Are app calls, asset config, asset freeze, and other irrelevant types
  explicitly excluded when the TEAL is meant to be self-contained?
- Are intentionally allowed types documented?

Prefer explicit `txn TypeEnum` checks for public or self-contained TEAL policies.
Signer-gated signing primitives may deliberately leave transaction type control
to signer approval and local policy.

### 8. Key Registration And Opt-In Paths

- Are `keyreg` and ASA opt-in paths intentionally allowed?
- If the template is signatureless, is it acceptable that anyone can submit
  those transactions?
- Can public opt-in increase minimum balance requirements or clutter state?
- Can public key registration alter participation state in an unintended way?

If these paths are not a clear product requirement, remove them.

### 9. Time Semantics And Replay

Apply this section only when the template uses round checks, expirations,
unlock rounds, refund/claim windows, or one-spend-per-period behavior.

- Are round checks based on the correct transaction field?
- Should the policy depend on `FirstValid`, `LastValid`, or both?
- Can a transaction created before a timeout remain valid after the timeout due
  to a wide validity window?
- If the template claims one spend per period, does it require a nonzero
  deterministic `txn Lease`?
- If repeated execution within a time window is intended, is that documented?

For LogicSig timelocks, prefer deliberate use of transaction validity fields.
Do not assume a single round comparison captures the intended before/after
behavior. First/last-valid checks alone do not make smart-signature execution
single-use: a caller can vary unchecked fields and produce multiple valid
transaction IDs in the same period unless the lease or another explicit
mechanism enforces mutual exclusion.

The bounded framework has no timelock policy. A bounded template that needs a time
check writes it in author TEAL, and the review reports it as a custom policy. No rekey
passes through Layer 3, so a time check delays spends only: it holds a rekey back only
on an account that refuses rekeys. Under `only_these` a rekey to a listed address is
accepted before the unlock round, so the check holds only while the listed keys' holders
cooperate.

### 10. Group Semantics

Apply this section when the template permits grouped execution, depends on
other transactions, uses `Gtxn` or `GroupIndex`, supports sponsored fees, or
must remain compatible with APlane dummy transactions.

- Does correctness depend on `GroupSize`, `GroupIndex`, or specific companion
  transactions?
- If grouped transactions are allowed, can another group member make the
  LogicSig transaction dangerous?
- Does fee pooling introduce drain risk?
- Are dummy transactions or signer-side group mutation compatible with the TEAL
  policy?
- If the template uses `Gtxn`, relative group indexes, companion app calls, or
  sponsored fees, does it assert the expected group size or otherwise prove the
  allowed group shape?

Grouped behavior should be modeled intentionally, not assumed safe.

### 11. App-Call Companion Checks

Apply this section only when the stateless LogicSig template validates grouped
application-call transactions. LogicSigs cannot read application state, but they
can inspect app-call transaction fields in the same group.

- If the LogicSig validates a companion application call, does it check
  `OnCompletion`?
- Does it require the intended application ID?
- Does it require the intended method selector or application arguments?
- Does it reject `ClearState` calls when the policy expects approval-program
  execution?

Checking only `TypeEnum == appl` is not enough when correctness depends on the
approval program running. A `ClearState` application call executes the clear
state program instead.

### 12. ASA Distribution Liveness

Apply this section only when the LogicSig template coordinates a grouped ASA
distribution or requires multiple ASA transfers as part of its policy.

- Does the policy push ASAs to multiple recipients in one group?
- Can one receiver who has not opted in cause every transfer in the operation
  to fail?
- Can the design use pull-over-push instead, where each receiver claims
  independently after opting in?
- If push distribution is required, can failures be isolated per recipient
  rather than blocking the whole group?

This is primarily a liveness and denial-of-service concern, but it matters for
LogicSig designs that coordinate batch ASA movement.

### 13. Runtime Args

- Are all runtime args validated in TEAL?
- Are missing args rejected?
- Are wrong lengths rejected?
- Are extra args harmless or rejected?
- Are alternate encodings handled consistently?
- Is every arg at most 4,096 bytes, and are there at most 255 args? The network refuses
  a LogicSig past either limit whatever its group looks like, and a template that
  declares one can't be installed.

Remember: LogicSig args are not part of `txn TxID`. The signature covers the
transaction, not mutable LogicSig args. Treat every runtime arg as attacker
controlled unless TEAL fully validates it.

### 14. Template Substitution

- Are all template variables declared?
- Are they validated by type and format?
- Are addresses canonicalized so equivalent inputs derive the same address?
- For composed DSA templates, does the suffix avoid an unintended `return`?
  APlane's composed-DSA generator rejects `return` in YAML suffixes and appends
  its own final return after DSA verification and suffix checks. When reviewing
  standalone or externally generated TEAL, a stray `return` can
  short-circuit the intended verification flow.
- Does substitution yield TEAL literals of the intended type for addresses,
  byte strings, integers, and lists?
- Does the template TEAL avoid raw `bytecblock`/`intcblock`, numeric `bytec N`
  or `intc N`, and short forms such as `bytec_0` or `intc_0` so compiler-owned
  TEAL v13 auto-salting can safely manage generated constant blocks?

Template substitution mistakes can silently change the policy being deployed.

### Non-Relocatable Template TEAL

APlane-generated LogicSigs must derive off-curve account addresses. The
concrete salt style is chosen by APlane as part of the versioned
provider/template derivation contract, not by user YAML. Templates with omitted
`derivation_version` are unsalted and compile exactly as written, succeeding
only if the unmodified bytecode already derives an off-curve LogicSig address.
Templates use `derivation_version: 3` and TEAL v13 compiler auto-salting;
APlane persists and validates the compiler's final bytecode rather than patching
it. Any other `derivation_version` is rejected with `derivation_version N is
not supported`; such a template must set `derivation_version: 3`. User-authored template TEAL must not hand-write raw `bytecblock`
or `intcblock` declarations, numeric `bytec` or
`intc` references, or short forms such as `bytec_0` or `intc_0`. Use declared
template variables, symbolic `$name` references, and generated-mode list
expansion instead.

### Final-Bytecode Resource Review

Resource metadata must describe the final compiler-returned bytecode, after
auto-salting. For every reachable authorization path, review and pin:

- exact `program_bytes` from the persisted final program;
- the maximum permitted `argument_bytes`, including variable-length signature
  ceilings (1,423 bytes for deterministic compressed Falcon-1024); and
- a `max_opcode_cost` ceiling demonstrated at the worst permitted runtime
  argument/value sizes, including dynamic opcode costs.

Declare a reviewed ceiling as top-level `max_opcode_cost` when an accepted path
can exceed one transaction's opcode budget or when an absolute bound should be
recorded explicitly. If the field is omitted, APlane uses the numeric
one-transaction ceiling shared by every consensus version it currently
supports: 20,000. An explicit zero is rejected.

Omission is a practical authoring default, not proof of a maximum. APlane-owned
templates retain explicit declarations and maximum-input simulation vectors;
third-party authors should review loops and dynamically priced operations and
use an explicit override when a path may exceed 20,000.

Do not publish one combined `program + args` size. On v42, argument and opcode
capacity may require resource dummies while excess program bytes are paid by a
group fee surcharge. The signer must finish resource planning and fee mutation
before assigning the group ID or requesting any signature.

### 15. Signature Binding

For DSA LogicSigs:

- Does the verifier sign the intended message (`txn TxID`)?
- Is the public key embedded correctly?
- Are signature args ordered correctly?
- Are signature lengths and formats validated consistently with the TEAL opcode?

If the message binding is wrong, the LogicSig may verify a signature that does
not actually authorize the intended transaction.

## Common Pitfalls

These are recurring failure modes to watch for.

### Public Fee-Griefable Generic LogicSigs

A generic LogicSig that allows a valid path but does not cap `txn Fee` can be
drained by anyone willing to submit valid transactions with excessive fees.

This includes helper paths, not just normal send paths.

### Public Helper Paths With Real Cost

Public key registration and public ASA opt-in may be technically valid yet
unsafe in practice because they:

- consume fees
- may increase minimum balance
- can clutter the account state
- may alter participation state unexpectedly

### Incomplete Close-Out Controls

A policy may block `CloseRemainderTo` but forget `AssetCloseTo`, or vice versa.
Review both ALGO and ASA close-out behavior explicitly.

### Over-Reliance On Signer Policy

A signer-gated LogicSig may enforce only "signature present" plus one extra
condition, while all other transaction safety relies on signer-side approval.

This can be acceptable, but it should be a deliberate design choice. Do not
mistake a signer-policy-dependent template for a self-contained TEAL spending
policy.

### Timeout Window Mistakes

A policy that checks only one validity field can accidentally allow a claim or
spend created before a timeout to remain valid after the timeout.

Always test transactions whose validity window crosses the boundary.

### Time-Based Replay Without Lease

For templates that intend to allow only one spend per period, checking
`FirstValid` and `LastValid` is not enough. A caller can create multiple
transactions that all satisfy the same round checks but differ in unchecked
fields, producing distinct transaction IDs. Use a deterministic nonzero lease
for single-use periodic authorization.

### Asset Substitution

ASA transfer TEAL that checks receiver and amount but not `XferAsset` may
authorize a different asset than the one the template designer intended.
Every ASA path should either bind the exact asset ID or use an explicit
creation-time allowlist.

### Missing Group Shape Checks

Templates that inspect companion transactions with `Gtxn` can be abused when
they do not also constrain the group shape. If the policy assumes exactly one
companion payment or app call, assert that shape instead of relying only on
fixed indexes.

### ClearState Companion Calls

When a LogicSig template checks that another transaction is an application
call, it must also check the `OnCompletion` mode if it depends on
approval-program behavior. A `ClearState` call executes the clear state
program, not the approval program.

### Push-Based ASA Distribution DoS

For templates that coordinate batch ASA movement, pushing ASA transfers to
multiple recipients in one atomic operation can make the whole operation depend
on every receiver being opted in. Prefer pull-based claim flows or isolate
failures so one recipient cannot block all recipients.

## Design Guidance

### Prefer Explicit Safety Checks

Every LogicSig should make deliberate choices about:

- transaction types
- fees
- rekey
- ALGO close-out
- ASA close-out
- clawback behavior
- helper paths

If a behavior is not explicitly intended, reject it.

### Treat Generic LogicSigs As Public Programs

Once funded, a generic LogicSig is effectively a public on-chain program.
Assume any allowed path may be exercised by an arbitrary third party.

For bundled generic LogicSigs, a strong default is to require an exact minimal
fee such as `txn Fee == 1000`. This prevents the LogicSig account from becoming
an open-ended fee payer. A fee ceiling is also acceptable when every path closes
the account, because each path can then run only once.

### Be Clear About The Security Boundary

For signer-gated LogicSigs, decide whether the template is:

- a complete spending policy in TEAL, or
- an extra condition layered on top of signer approval

Document that choice and review the template accordingly.

### Keep Policy Consistent Across Paths

Many bugs come from enforcing safety rules only on the main payment path while
helper, refund, opt-in, or alternate paths remain less restricted.

Check every branch.

### Prefer Pull Over Push For ASA Distribution

When a LogicSig template coordinates ASA distribution, a pull design is usually
safer than one transaction group that pushes assets to many recipients. In a
pull design, each recipient opts in first and then claims independently. That
avoids turning one missing opt-in into a denial of service against the whole
operation.

### Use Leases For Single-Use Periodic Authorization

If a LogicSig template is meant to authorize one transaction per time period,
use a deterministic nonzero `txn Lease` tied to the period and template
domain. Round checks define when a transaction is valid; a lease prevents
multiple different transaction IDs from being accepted for the same sender and
period.

## Security Profiles And Claims

Template authors should be able to state which security profile a LogicSig
claims and which controls are TEAL-enforced versus signer-policy-owned. This
does not replace code review, but it prevents ambiguity.

### Public Generic Strict

Use this profile for generic TEAL-only templates that may be funded directly.
The template should enforce:

- transaction type allowlist
- exact fee, explicitly modeled sponsored-fee group, or a fee ceiling when every
  path closes the account
- `RekeyTo == ZeroAddress`
- payment close-out policy
- asset close-out policy
- asset sender / clawback policy
- asset ID allowlist for every ASA path
- group shape checks whenever group fields are used
- lease checks when single-use or periodic behavior is claimed
- runtime argument length and type checks
- no public key registration path unless deliberately declared
- no arbitrary ASA opt-in path

### Composed Signer-Gated

Use this profile for composed DSA templates where signer approval is the main
authorization boundary. The template should enforce:

- signature verification over `txn TxID`
- runtime argument validation
- no early `return` in the TEAL suffix
- complete TEAL coverage for any extra policy it claims, such as allowlist,
  hashlock, or timelock behavior

Fields intentionally left to signer policy should be listed explicitly:
fee, rekey, payment close-out, asset close-out, asset sender, transaction type,
group shape, asset IDs, and any app-call completion or lease behavior that is
in scope for the template.

### Self-Contained Composed

Use this profile only when a DSA-composed template claims both signer-gating and
a full on-chain spending policy. It should satisfy the public-generic controls
for the transaction behavior it permits, plus the DSA signature-binding
requirements.

## Concrete TEAL Safeguard Patterns

These snippets are patterns for review. Template mode, generated variables, and
branch structure may change the exact form, but the policy intent should remain
visible in TEAL.

### Rekey

```teal
txn RekeyTo
global ZeroAddress
==
assert
```

### Strict Fee

```teal
txn Fee
int 1000
==
assert
```

If fee pooling is required, constrain the group shape and prove which
transaction pays the fee. Do not let a public LogicSig account pay unbounded
fees. See [Why Strict Fee Is The Default](#why-strict-fee-is-the-default) for when
a ceiling is acceptable instead.

### Payment Close-Out

```teal
txn CloseRemainderTo
global ZeroAddress
==
assert
```

Allowlist policies may instead allow zero, self, or the same approved
destination set used for `Receiver`.

### Asset Close-Out

```teal
txn AssetCloseTo
global ZeroAddress
==
assert
```

Allowlist policies may instead allow zero, self, or the same approved
destination set used for `AssetReceiver`.

### Asset Sender / Clawback

```teal
txn AssetSender
global ZeroAddress
==
assert
```

Only omit this when clawback sender use is an explicit, reviewed part of the
template.

### Asset ID

```teal
txn XferAsset
int <asset_id>
==
assert
```

For multiple assets, generate canonical membership checks from a `uint64[]`
creation parameter. Empty allowlists should disable the ASA helper path, not
allow every asset.

### Group Shape

```teal
global GroupSize
int <expected_size>
==
assert
```

When using relative indexes, also prove the current `GroupIndex` and referenced
indexes have the intended transaction types and cannot be out of bounds.

### Lease

```teal
txn Lease
byte <domain_separated_period_lease>
==
assert
```

The lease must be nonzero and deterministic. Do not accept an arbitrary caller
provided lease when the template's purpose is replay prevention.

### App-Call Completion

```teal
gtxn <index> TypeEnum
int appl
==
assert

gtxn <index> OnCompletion
int NoOp
==
assert
```

Also check the intended application ID and method selector when policy depends
on a specific application method.

## Review Expectations

Before relying on a LogicSig in production, verify both positive and negative
cases.

Positive cases should show intended behavior succeeds, such as:

- transfer to an allowed recipient
- close-out to an explicitly allowed close address
- hashlock spend with the correct preimage
- timelock spend after the unlock condition

Negative cases should show forbidden behavior fails, such as:

- excessive fee on a public generic LogicSig
- rekey attempt
- send to an unapproved recipient
- ALGO close-out to an unapproved address
- ASA close-out when not explicitly allowed
- clawback path when not explicitly allowed
- transfer or opt-in of an unapproved ASA ID
- wrong group size or wrong companion transaction type
- `ClearState` companion app call where `NoOp` is required
- missing or wrong lease for a single-use periodic policy
- missing or malformed runtime args
- timeout-crossing cases that should be rejected

## Suggested Author Workflow

When designing or reviewing a LogicSig TEAL policy:

1. Classify it as generic, signer-gated DSA, or composed DSA.
2. Choose the security profile it claims: public generic strict, composed
   signer-gated, or self-contained composed.
3. Write down the intended authorization boundary and which fields are
   TEAL-enforced versus signer-policy-owned.
4. Review the policy against every checklist section above.
5. Test both valid and invalid transactions, including edge cases.
6. Fund and deploy only after the policy is explicit about fees, rekey,
   close-out, clawback, helper paths, asset IDs, group shape, app-call
   completion, lease behavior, and timing behavior.

## Bundled LogicSigs In APlane

APlane bundles both signer-gated LogicSig providers and template library
entries. New signer stores enable none of them except the Falcon plain host
`aplane.falcon1024.v1`, with its overlays and bounds: other compiled providers
need enabling and bundled templates need explicit import. Users should understand the
security model of each one before funding or relying on it.

Each key type declares `valid_rekey_target`
([ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#valid-rekey-target)): `true` for the plain
hosts `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and
`aplane.leansphincs-beta.v1`, `false` for the rotating key types and for
`aplane.htlc.v1`.

### Signer-Gated Compiled Providers

These are Go-defined LogicSig DSA providers. Their TEAL is generated in code
and compiled through algod at derivation time.

#### `aplane.falcon1024.v1`

- pure Falcon-1024 LogicSig DSA
- default-enabled and signer-gated
- with no parameters, best understood as a signing primitive rather than a full
  TEAL spending policy

With no parameters this provider verifies a Falcon signature over the
transaction. Transaction policy is expected to live primarily in signer approval
and local signer policy. It is also a plain host: with overlays it renders
`plain1` (see [Plain Host With A Cosigner](#plain-host-with-a-cosigner)), and
with bounds a bounded account (see [Plain Host With Bounds](#plain-host-with-bounds)).

#### `aplane.ed25519.v1`

- Ed25519 LogicSig DSA
- library-visible and signer-gated
- with no parameters, best understood as a LogicSig signing primitive rather
  than a full TEAL spending policy
- a plain host with the same overlays and bounds as `aplane.falcon1024.v1`, on
  a classical spending key

This provider verifies an Ed25519 signature over the transaction inside a
LogicSig. It is distinct from the `native.ed25519` key type: `native.ed25519`
signs as a normal Algorand account, while `aplane.ed25519.v1` derives an
off-curve LogicSig account whose program performs Ed25519 verification.
Transaction policy is expected to live primarily in signer approval and local
signer policy.

#### `aplane.slhdsa128s.v1`

- deprecated for new accounts in favour of `aplane.slhdsa128s.v2`; still signs
- SLH-DSA-SHA2-128s LogicSig DSA (FIPS 205, pure interface, empty context)
- library-visible and signer-gated
- with no parameters, best understood as a LogicSig signing primitive rather
  than a full TEAL spending policy
- a plain host with the same overlays and bounds as `aplane.falcon1024.v1`, on
  a hash-based post-quantum spending key; not a base for YAML templates

This provider verifies a 7,856-byte SLH-DSA-SHA2-128s signature over the
transaction ID inside a LogicSig, through a frozen TEAL verifier. Implements
SLH-DSA-SHA2-128s as specified in FIPS 205 (pure interface, empty context);
checked against the NIST ACVP vectors; not CMVP-validated. A plain spend is one
8-transaction group, and paths with a list proof or a Falcon cosigner take 9 or
10; a `bounded2` account's fee ceiling defaults to 50,000 microAlgos, and a `bounded3`
one, as the presets make, has none unless it is created with one. Transaction policy
is expected to live primarily in signer approval and local signer policy. See
[ARCH_CRYPTO.md](ARCH_CRYPTO.md#slh-dsa-sha2-128s-plain-host).

#### `aplane.leansphincs-beta.v1`

- deprecated for new accounts in favour of `aplane.leansphincs-beta.v2`; still
  signs
- leanSPHINCS LogicSig DSA over Ethereum's Keccak-256, an opt-in beta pinned to
  the leanVM specification at commit `daa95928`
- library-visible and signer-gated
- with no parameters, best understood as a LogicSig signing primitive rather
  than a full TEAL spending policy
- a plain host with the same overlays and bounds as `aplane.falcon1024.v1`, on
  a hash-based post-quantum spending key; not a base for YAML templates

This provider verifies a 7,740-byte leanSPHINCS signature over the transaction ID
inside a LogicSig, at 91,437 opcodes for every signature. leanSPHINCS is not a
NIST or FIPS standard; the argument for it is the leanSPHINCS proof of strong
unforgeability. Keys and signatures match EthLib's leanSPHINCS test vectors. A
key must not sign more than 2^30 messages, and nothing counts them. A plain spend
or a listed rekey is one 8-transaction group, and paths with a Merkle recipient
list's proof or a Falcon cosigner take 9 or 10; a `bounded2` account's fee ceiling
defaults to 50,000 microAlgos, and a `bounded3` one, as the presets make, has none
unless it is created with one. An account stays on the beta's parameters for
good, since its address is its program's hash. Transaction policy is expected to
live primarily in signer approval and local signer policy. See
[ARCH_CRYPTO.md](ARCH_CRYPTO.md#leansphincs-plain-host-beta).

#### `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2`

- v1's keys, signatures and TEAL verifiers, library-visible and signer-gated
- one signature per group per account: the account's first transaction in the
  group verifies a signature over
  `SHA-512/256("APLANE_GROUP_AUTH_V1" || TxID || uint64_be(mask))` (its own
  transaction ID, which commits to the group ID and sender when grouped, or that
  single transaction when ungrouped, and a bit for each later position from the
  sender, which it computes from the group, refusing a group of more than 16;
  the signer builds the mask from the positions its gates judged), and each
  later one
  checks that an earlier transaction from its sender exists and that none of
  them rekeys or closes out (`internal/groupauth`)
- plain hosts with v1's overlays and bounds, checked on every one of the
  account's transactions, and v1's cosigner, whose signature the first one
  checks for the account's whole group; not bases for YAML templates

A group-signing program is only as safe as the signer's rule that every
transaction its sender sends in the group is one the signer signed with the same
key: LogicSig arguments sit outside every transaction ID and the group ID, so
anyone can attach the public program to such a transaction once the group leaves
the signer. The signer refuses a group that breaks the rule before signing. A
v2 account fills a 16-transaction group with its own transactions, where v1 fits
two. See [USER_KEYTYPES.md](USER_KEYTYPES.md#group-signing-accounts) and
the design record,
[DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md](DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md).

#### `aplane.rotating-triple-wotsc.v1`

- dedicated compiled stage program, library-visible and signer-gated: the
  account's address is fixed while each spend rekeys it to the next stage's
  program, with a Falcon-1024, a WOTS+C and an Ed25519 signature all required.
  WOTS+C isn't a standard construction
- each stage requires, in order, a non-zero rekey that is not the sender, no
  close-out, a validity window of at most 100 rounds, a WOTS+C signature of
  exactly 628 bytes (argument 0), an Ed25519 signature over the TxID (argument
  1) and a Falcon-1024 signature over the TxID (argument 2), then verifies the
  WOTS+C signature against the stage's tree of 64 keys: the leaf index must be
  below 64 and the digest's digits must sum to exactly 240
- every accepted run costs exactly 15723 opcode units, and signature arguments
  total at most 2115 bytes, so a spend needs two resource dummies
- the signer, not TEAL, guarantees that every rekey targets the account's
  next never-revealed stage; the program accepts any other non-sender rekey
  target. The live stage may sign again before a rotation confirms. With
  intact release history, an identical retry keeps its leaf and a different
  transaction uses an unused leaf while one remains. Leaf selection uses
  process memory restored from the audit log; signing waits while restoration
  is pending. Exhaustion or missing history can cause reuse, which is reported
  only when the history reveals it. A leaf used for two different messages
  loses its one-time security claim; Falcon-1024 and Ed25519 remain required
  until a rotation confirms. See
  [USER_KEYTYPES.md](USER_KEYTYPES.md#rotating-triple-wotsc-accounts)

#### `aplane.rotating-triple-xmss.v1`

- compiled opt-in rotating account with RFC 8391 `XMSS-SHA2_16_256` as its
  hash-based key: one tree of 65,536 leaves serves 1,024 stages, each
  stage owning 64 leaves, and the program embeds the tree's root and public
  seed and the stage's leaf range
- each stage requires, in order, the same rekey, close-out and validity
  checks, an XMSS signature of exactly 2,692 bytes whose index lies in the
  stage's range (argument 0), an Ed25519 signature (argument 1) and a
  Falcon-1024 signature (argument 2), then verifies the XMSS signature as
  the RFC specifies: `H_msg`, 67 masked WOTS+ chains, the L-tree and the
  16-level authentication path, with `sha256`, `concat`, `extract3`,
  `replace3`, `b^` and one subroutine
- accepts only a signature whose hashed message has a WOTS+ checksum of at
  most 511, which caps an accepting run at 525 chain steps; the signer
  meets the cap by choosing the randomizer `r` among the PRF outputs of
  counters 0, 1, ... (counter 0 being the RFC's own input), so every
  signature stays a valid RFC 8391 signature while the stage refuses some
  valid RFC signatures (`ARCH_CRYPTO.md`)
- worst-case opcode cost 95,859 and 4,179 argument bytes, so a spend needs
  four resource dummies; the cost is 25,509 plus 134 per chain step for
  both program shapes, pinned against the node's budget report at the step
  ceiling in the LocalNet test
- the signer chooses the leaf and reports a repeat; a repeated leaf leaves
  the stage on Falcon-1024 and Ed25519 until the account moves, and the
  successor's program rejects the retired range; see
  [USER_KEYTYPES.md](USER_KEYTYPES.md#rotating-triple-xmss-accounts)

#### `aplane.rotating-triple-slhdsa.v1`

Compiled opt-in rotating account, requiring Falcon-1024, Ed25519 and
SLH-DSA (the SLH-DSA-SHA2-128s construction with a two-layer hypertree, not
a FIPS 205 parameter set) over the TxID. Same transaction permissions and
rotation guards as XMSS; no leaf index or checksum cap. Signature arguments
total at most 5887 bytes, which needs a six-transaction group; the
68647-opcode ceiling fits in four. Transaction policy belongs to signer approval; the program requires
rekey away from sender, forbids ALGO close and caps the validity span at 100.
See [USER_KEYTYPES.md](USER_KEYTYPES.md#rotating-triple-slh-dsa-accounts).

Stage programs of every rotating type are assembled locally rather than
through algod, using the TEAL v13 assembler's salt rule, and are cross-checked
against the stock assembler in tests. Each opens with its stage number, an
eight-byte constant the program never reads, so every stage has its own
address and a spend's program shows which stage signed it. Transaction policy
beyond those checks lives in signer approval and local signer policy.

#### Plain Host With Bounds

A plain host with bounds (`aplane.falcon1024.v1`, `aplane.ed25519.v1`,
`aplane.slhdsa128s.v1` or `aplane.leansphincs-beta.v1` with any bounds parameter)
is a bounded account: its spending key with a `bounded2` program chosen from a
fixed set of shapes, one for each combination the contract allows.
`aplane.falcon1024.v1` is default-enabled and spends with Falcon-1024;
`aplane.ed25519.v1` spends with a classical Ed25519 key, `aplane.slhdsa128s.v1`
with SLH-DSA-SHA2-128s, and `aplane.leansphincs-beta.v1` with leanSPHINCS. The composer-owned envelope admits only pure payments, pure asset transfers,
independently authorized asset opt-ins, or a pure self-payment rekey, caps the
protected transaction fee, and denies close and clawback effects before Layer 3.
A rekey never reaches Layer 3. With `rekey_authority=refused` the account has no
rekey path. Without a cosigner, a `spending_key` rekey needs only
the spending signature; with one it needs the cosigner's signature too. With
`rekey_authority=only_these` a rekey also needs a signer-built proof that the target is
on the account's rekey-to list, fixed at creation, and never the cosigner. With
`plus_cosigned` (cosigned accounts only) a listed target takes the spending signature
and the proof, and any other target the spending signature and the cosigner's.

Its framework recipient list constrains `Receiver`/`AssetReceiver`, inline or
as a Merkle root. For a Merkle list,
the signer generates the 512-byte proof for a non-self receiver; callers do not
pass it (see the
[Merkle compatibility contract](ARCH_BOUNDED_DSA.md#merkle-allowlist-compatibility-contract)).
Asset and amount
limits stay in signer policy, because one program is valid on every network and
asset IDs are network-local. See
[USER_KEYTYPES.md](USER_KEYTYPES.md#bounded-accounts) and
[ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md).

A bounded cosigner signs every path in `required_on`, and never a listed rekey:
on spend-cosigned accounts (`cosigner_scope: all`, the default) that is every
spend and every cosigned rekey; on rekey-only accounts
(`cosigner_scope: rekey_only`, such as the Guarded Allowlist preset) that is
only spending-key rekeys, while spends use the spending key alone through
`/sign`. A cosigned `spending_key` or `plus_cosigned` account is only as strong
as its two online keys: whoever holds the spending key and the cosigner, or
controls the cosigner node's policy, can rekey it anywhere, out of its recipient
list. Only `refused` and `only_these` bound where the account can go
independently of those keys. A spend-cosigned account whose cosigner is lost can
no longer spend (a rekey-only account can still spend within its bounds, and
cannot execute cosigned rekeys); under `only_these` or `plus_cosigned` its
listed key can still take it over. A `refused` account with a cosigner can
neither close nor be rekeyed, so its funds cannot be recovered if the cosigner
is lost.

#### Plain Host With A Cosigner

A plain host with a cosigner and no bounds (`aplane.falcon1024.v1`,
`aplane.ed25519.v1`, `aplane.slhdsa128s.v1` or `aplane.leansphincs-beta.v1`,
contract `plain1`) advertises
`cosigned2`. Under default
`cosigner_scope: all`, both a base component and a cosigner component are
required on every spend and cosigned rekey, so cosigner policy is the spending
boundary. Under `cosigner_scope: rekey_only`, spends use the spending key alone
through `/sign` (generation warns that spends have no bounds or cosigner) and
only spending-key rekeys require the cosigner. It replaced the dedicated
cosigned account type.

The Guarded Allowlist preset of `aplane.falcon1024.v1` is a bounded account
with `cosigner_scope: rekey_only` and `rekey_authority: spending_key`: spends
stay within its framework recipient allowlist using the spending key alone
through `/sign`, while rekeying out requires the cosigner through `cosigned2`.

The Corridor preset of `aplane.falcon1024.v1` is instead a spend-cosigned
bounded account. It requires a cosigner signature only on bounded spend paths,
applies a framework-owned Merkle recipient policy, and can be rekeyed only to an
address on its rekey-to list, with the spending key alone. Its flow is
`cosigned2` (listed rekeys may also sign directly through `/sign`). See
[KEYTYPE_CAPABILITIES.md](KEYTYPE_CAPABILITIES.md) for the per-operation matrix
and [ARCH_COSIGNED.md](ARCH_COSIGNED.md#corridor-v2) for its complete contract.

### Template Library

These ship as plaintext YAML install sources. New signer stores do not
install them automatically. Enable one through apadmin's KeyType Library or
explicitly import its YAML into the product store before generating accounts.

`aplane.htlc.v1` is the only template in the library. Allowlist
accounts use the bounds of a plain host, such as a preset of
`aplane.falcon1024.v1`.

#### Generic Templates

These are signatureless once funded. If the TEAL permits a path, any network
participant may be able to exercise it.

##### `aplane.htlc.v1`

- generic hash-time-lock style template
- public once funded
- ALGO only; it accepts no asset transfer or opt-in
- every path closes the account, so each runs once; a zero close target is
  rejected, both at creation and by the program, because it means no close-out
- a claim's preimage must be exactly 32 bytes
- fee ceiling of 10,000 microAlgos
- no key registration path
- `valid_rekey_target: false`: the program never checks `Sender` and forbids
  every rekey, so an account rekeyed to an HTLC account could only ever be
  closed to its recipient or refund address. The signer refuses a rekey of any
  account to it, the HTLC account's own address included, as
  `rekey_target_not_valid` under every `rekeys` setting, though it holds the
  HTLC's aplane key

HTLC-style policies should be reviewed with special care around validity-window
crossing behavior and preimage handling.

In `aplane.htlc.v1`, `timeout_round` is enforced in TEAL on both validity fields:

- refund path requires `txn FirstValid >= timeout_round`
- claim path requires `txn LastValid < timeout_round`

In other words, `timeout_round` is the first round at which a refund
transaction may begin its validity window, and a claim's whole validity window
must end before that round. The windows never overlap, so a backdated claim
cannot land after the timeout. That is what lets a swap rely on one side's timeout
being shorter than the other's.

Both paths need no signature, so anyone may submit them; the destination is
fixed. Required close-out is what makes that safe. With a partial payment, anyone
could repeat zero-amount payments and burn the balance in fees once the preimage
is public or the timeout has passed.

The program is not bound to a network, and `timeout_round` means a different time
on each one. Fund the address on one network only.

A claim's preimage must be exactly 32 bytes, the size Bitcoin HTLCs require. The
program is public, so whoever holds the secret can submit a preimage of any
length, not only what aplane sends. Without the check, a secret the swap's other
chain refuses would still claim this account, and the counterparty could not use
it there. Generate the secret at random: whoever guesses it can claim.

For a swap, use an atomic group on one chain; an HTLC is for swaps across chains.
Use a new secret for every swap. Once a claim is broadcast, the secret is public
whether or not the claim lands, and anyone can claim whatever else is locked
under its hash.

## How To Use Bundled LogicSigs Safely

Before funding or using a bundled LogicSig:

1. Determine whether it is public-once-funded or signer-gated.
2. Review fee behavior explicitly.
3. Review rekey, ALGO close-out, ASA close-out, and clawback behavior.
4. Review helper paths such as key registration and asset opt-in.
5. Review asset ID checks for every ASA path.
6. Review group shape and companion app-call completion checks when grouped
   logic or app calls are involved.
7. For time-based policies, test boundary and crossing-window cases; for
   single-use periodic policies, require a lease.
8. For runtime-arg policies, test missing, malformed, and extra args.
9. Do not assume a bundled template is safe for your exact use case without
   checking its full transaction policy.

Credential backups do not carry template YAML. A restored key retains its
durable LogicSig signing metadata, but any generation source or signer-side
provider it requires must be installed independently. Review the template
policy before funding or depending on the LogicSig.

## Appendix: Strict-Fee Generic LogicSigs

For DSA-less generic LogicSigs, APlane uses a strict-fee model as the safe
default:

- the generic LogicSig pays only the minimal fixed transaction fee
- the TEAL does not allow flexible or escalated fee payment by the escrow

This is intentional. Public generic LogicSigs should not carry open-ended fee
liability, because any allowed caller may otherwise turn the escrow into an
economic sink.

### Why Strict Fee Is The Default

There is a real tradeoff between:

- strict fee enforcement, which prevents fee drain but may be less flexible
- flexible fee allowance, which helps liveness under congestion but reintroduces
  fee abuse risk

For public generic LogicSigs, APlane resolves this in favor of safety:

- exact fee checks remove fee-griefing against the LogicSig account
- they also avoid accidentally turning reusable public templates into
  user-funded fee pools

The exception is a program where every path closes the account, such as
`aplane.htlc.v1`. Each path runs once, so a ceiling limits the griefing to a single
fee, while an exact fee could strand the funds if the network minimum rose above it.

### Design Principles

- use strict fixed fees as the default for public generic LogicSigs, or a fee
  ceiling when every path closes the account
- only allow sponsored-fee grouped execution through explicit, carefully
  designed TEAL rules
- bind every ASA path to an intended `XferAsset` or approved asset allowlist
- use deterministic nonzero leases for single-use periodic LogicSig templates
- check `OnCompletion` for companion app calls that must run approval logic
- keep template TEAL relocatable: do not depend on raw `bytecblock`/`intcblock`
  layout or numeric `bytec`/`intc` references, because the TEAL v13 compiler
  owns salt placement used to keep generated LogicSig addresses off-curve

## Related Documents

- [DEV_KEYTYPES.md](DEV_KEYTYPES.md) — key type categories, registries, YAML
  schema, and tests
- [AGENTS_KEYTYPES.md](AGENTS_KEYTYPES.md) — agent checklist for safe key type
  and LogicSig template work
- [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#logicsig-providers) — LogicSig provider
  architecture
- [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md) — compatibility-bearing contracts,
  including LogicSig-facing surfaces
- Trail of Bits / Crytic
  [Algorand Not So Smart Contracts](https://github.com/crytic/building-secure-contracts/tree/master/not-so-smart-contracts/algorand)
  — external examples covering rekeying, fee drain, close-out, group size,
  replay, asset ID, ASA liveness, and app-call completion pitfalls
