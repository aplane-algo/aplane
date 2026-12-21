# Key Type And Template Management

This guide explains how operators manage APlane key types. It focuses on
runtime use, not on writing new provider code or authoring TEAL policies.

For development details, see [DEV_KEYTYPES.md](DEV_KEYTYPES.md). For LogicSig
policy design, see [USER_LOGICSIG_GUIDELINES.md](USER_LOGICSIG_GUIDELINES.md).
For the full architecture-level key/keytype state matrix, see
[ARCH_STORE.md](ARCH_STORE.md#keys-and-key-types).

## Concepts

### Authorization types

APlane separates the account authorization mechanism from additional signing
authorities:

| Account authorization type | Meaning | Examples |
|---|---|---|
| **Native** | Protocol account signature without a LogicSig. | `native.ed25519`, `native.falcon1024` |
| **DSA LogicSig** | A LogicSig verifies digital signatures and may add transaction policy. | `aplane.falcon1024.v1`, bounded allowlists, cosigned accounts |
| **Generic LogicSig** | TEAL-only account with no DSA private key. | `aplane.htlc.v1` |

DSA LogicSigs may use a **plain** signature-only program, a **plain host**
(the spending key and the overlays, no host rules), a **bounded** policy, an
expert-mode **custom** schema-v1 composed policy, or a dedicated compiled
provider policy. The cosigner is an additional authority, not a DSA policy
category. The Corridor preset of `aplane.falcon1024.v1` composes this
cosigner authority under the bounded contract; it is not a dedicated policy.

| Auxiliary authority type | Meaning |
|---|---|
| **Cosigner witness key** | A signer-managed, non-account witness used through `/sign/component` and assembled into a cosigned account's transaction. |

A cosigner witness key has type `aplane.witness-falcon1024.v1` or
`aplane.witness-ed25519.v1`. A plain host account takes either; the file the
cosigner exports says which, so the account form needs no choice. On a Falcon
account an Ed25519 cosigner is a second algorithm beside the spending key's:
it hedges against a weakness in Falcon, though not against a quantum computer.
Its `.cos` record uses durable category `witness` and can sign only the cosigner component
domain.

### Definition and availability

APlane has two optional key type paths:

| Kind | Example | Where definition lives | How to enable |
|---|---|---|---|
| Compiled provider | `aplane.ed25519.v1` (plain host) | Go code in the current binary | `apadmin keytype enable` or apadmin KeyType Library |
| YAML template | `aplane.htlc.v1` | Plaintext library YAML, then encrypted product-local `.template` after import | `apadmin template import` or apadmin KeyType Library |

The protocol-native key types, `native.ed25519` and `native.falcon1024`, and the Falcon plain
host `aplane.falcon1024.v1` are default-enabled on signer nodes; they are available
without extra steps and cannot be turned off.
The plain LogicSig types `aplane.falcon1024.v1`, `aplane.ed25519.v1`,
`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` (and the deprecated v1 of
those two) are plain hosts (see
[Plain hosts](#plain-hosts)): with no parameters the plain program, with overlays a
`plain1` account, and with bounds a bounded account (see
[Bounded Accounts](#bounded-accounts)). `aplane.ed25519.v1` and the SLH-DSA and
leanSPHINCS hosts are library-visible and, like the rotating types,
require product-local enablement. None takes mnemonic import. Existing and restored
keys remain visible and signable whether or not their type permits creation.

YAML templates are different: a library YAML file is only an install source. It
does not become an active key type until it is imported into the product store.
New stores install no templates; import any library template explicitly with
the template-management commands below.

### Valid rekey targets

Every key type carries `valid_rekey_target`: the key type author's declaration
that an aplane key of this type may be the signing authority an account is
rekeyed to, its own account included, subject to that key's own restrictions
(its bounds, a cosigner, its program). The protocol-native types and the plain
hosts declare true. The rotating key types and `aplane.htlc.v1` declare false.
An HTLC's program never checks `Sender`, forbids every rekey and allows only a
payment that closes the whole balance, so an account rekeyed to an HTLC account
could only ever be closed to its recipient or refund address.

Each aplane key records its key type's declaration when the key is created, and
keeps that value. A template's declaration is part of its definition: importing
the same key type with another declaration is refused as a template conflict,
as any other change to an installed version is. The signer's `/keytypes` reports each key type's
declaration as `valid_rekey_target`, and `/keys` the value each key recorded.

The signer refuses a rekey of any account to an address it holds the aplane key
for when that key recorded that it is not a valid rekey target, the account's
own address included. The refusal names its reason, `rekey_target_not_valid`.
Such a target is held, not foreign, and no policy setting lifts the refusal:
not `rekeys: allow_rekeys`, and not the account's
[rekey-to list](#rekey-to-lists). The `rekeys` setting decides only about
foreign targets, addresses the signer holds no aplane key for. See
[USER_POLICY.md](USER_POLICY.md).

#### Correcting a wrong declaration

No command edits the value a key recorded, and a compiled key type's value is
fixed in code. If a template declared the wrong value:

1. Publish a new version of the template (for example `.v2` in place of
   `.v1`) with the right `valid_rekey_target`, and import it with
   `apadmin template import`.
2. Generate new aplane keys from the new version. Existing keys keep the value
   they recorded.

A generic LogicSig key, such as an HTLC, generated from the new version with the
same parameters has the same address, and its record replaces the old
version's record for that address. A key of a composed template (a DSA
LogicSig) is generated from a new random seed, so it gets a new address; move
the old account's funds to it. Delete an old key once you no longer need it,
with `apadmin key delete` or in the apadmin TUI (apshell deletes only keys its
own session created). Deleting checks nothing on chain, so first make sure that:

- the account is closed out, and no other account is rekeyed to it. What such an
  account still holds can't be spent without the key;
- no cosigned account names it, if it is a witness key. Nothing on the node
  knows about those accounts, so nothing refuses the deletion.

A deleted key stays in the deleted archive until `apadmin archive prune`, but no
command takes it back out; see [USER_STORE_MGMT.md](USER_STORE_MGMT.md).

## Operator Mental Model

Normal operator screens answer one primary question: can this product runtime create
new keys of this type right now?

| Display | Meaning |
|---|---|
| Enabled | The signer can discover this key type and generate new keys. |
| Disabled | The key type needs to be enabled, imported, or repaired before new keys can be generated. |
| Template mismatch | An existing key has an informational template-provenance note, such as a missing or changed creation template. The precise reason is shown in details. |

Existing keys remain signable from their stored key metadata. A template mismatch note
does not mean the key has stopped working; it means the original creation
template should be reviewed before relying on provenance or creating more keys
of that type.

The apadmin KeyType Library and `apadmin keytype` CLI use `Enable` and
`Disable` for both compiled providers and installed YAML templates. Internally,
compiled providers write or remove a product enablement record, while YAML
templates keep their encrypted `.template` file installed and toggle the
product state record. Operators do not need separate verbs for those storage
details.

## Useful Commands

Use `-d <path>` or `APSIGNER_DATA` to select the signer data directory:

```bash
apadmin -d $APSIGNER_DATA template list
apadmin -d $APSIGNER_DATA template show example.my_escrow.v1 --show-sensitive-template
apadmin -d $APSIGNER_DATA template import library/templates/aplane.htlc.v1.yaml
apadmin -d $APSIGNER_DATA template remove example.my_escrow.v1
apadmin -d $APSIGNER_DATA keytype enable aplane.ed25519.v1
apadmin -d $APSIGNER_DATA keytype disable aplane.ed25519.v1
```

In `apadmin`, the KeyType Library presents both library-visible compiled
providers and importable YAML templates. It is the normal interactive path for
enabling and disabling key types for generation. Detail and confirmation
screens use `Enable` and `Disable` consistently for both source types.

In `apshell`, use:

```text
keytypes
generate <key_type> [param=value ...]
```

`keytypes` lists only key types currently exposed by the connected signer.
While the signer is locked that is the built-in key types only (on a signer
node `native.ed25519`, `native.falcon1024` and `aplane.falcon1024.v1`), and `keytypes` says
so; key types enabled in the store, and template-backed ones, are listed once
it is unlocked. Generating one of those with parameters, or from a boundary
file, while the signer is locked says the signer is locked rather than that
the type is unknown.
Use the full canonical key type shown by `keytypes`, for example
`aplane.htlc.v1` or `example.my_escrow.v1`. Files, IPC/HTTP
responses, and JSON fields use the same canonical `publisher.family.vN`
identifier.

A key type takes only the parameters `keytypes` lists for it, and the signer
refuses any other rather than ignoring it. `native.ed25519` and
`native.falcon1024` take none, so `generate native.ed25519 network=testnet`
is refused, as is a mnemonic import that carries a parameter.

### Native Falcon versus Falcon LogicSig

The names intentionally describe different account types:

| Key type | Authorization | Recovery | Network requirement |
|---|---|---|---|
| `native.falcon1024` | Protocol-native top-level `PQsig` | 25-word Algorand mnemonic | this release supports exactly consensus v42 and v43 |
| `aplane.falcon1024.v1` | TEAL v13 LogicSig containing a Falcon signature | Encrypted key file or managed backup | recognized network using supported consensus v42 or v43 |

There is no conversion between them. A mnemonic or backup entry for one type
cannot be imported as the other. Native Falcon transactions also consume a
higher protocol fee; APlane presents and applies the required fee adjustment
before approval.

Use encrypted backups for every LogicSig account. Mnemonic import, export,
and recovery are reserved for native accounts; no LogicSig type takes a
mnemonic. See [mnemonic backup and recovery](ARCH_KEYTYPES.md#mnemonic-backup-and-recovery).

All bundled APlane LogicSig types are kept off the Ed25519 curve by the TEAL
v13 assembler's salt rule. Provider-backed types compile through algod and
store the compiler's auto-salted bytecode; the rotating account assembles and
salts each stage program locally with the same rule, storing no bytecode
(see [Rotating Accounts](#rotating-accounts)). This was an in-place
pre-release derivation change: delete and regenerate any earlier development
LogicSig keys rather than expecting their old addresses to remain stable.

## Compiled Providers

Compiled providers are registered from Go code when `apsigner` starts. The
protocol-native `native.ed25519` and `native.falcon1024` and the Falcon plain host
`aplane.falcon1024.v1` are default-enabled on signer nodes;
other selectable compiled account providers are library-visible
and require product-local enablement. On cosigner nodes,
`aplane.witness-falcon1024.v1` and `aplane.witness-ed25519.v1` are
default-enabled for witness credentials.

Enable a library-visible compiled provider:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.ed25519.v1
```

This enables the Ed25519 plain host; see [Plain Hosts](#plain-hosts). Enable
the SLH-DSA-SHA2-128s plain host, `aplane.slhdsa128s.v2`, and the leanSPHINCS beta,
`aplane.leansphincs-beta.v2`, the same way. Bounded,
cosigned and Corridor accounts on Falcon-1024 need no enabling: they are
accounts of `aplane.falcon1024.v1`, and Corridor is its Corridor preset.

Before generating a cosigned account, choose **Export Cosigner Key** on the
cosigner. On the primary signer, start **Generate account** in `apadmin`,
select a plain host, choose **Standard Cosigned** (or a preset), then open the
**Cosigner** field and choose **Use key file...** or **Paste public JSON...**. Compare the complete Witness Key ID with the value
shown on the cosigner and import; the form returns with that key selected. A
key that is already imported is offered under its existing name rather than
imported again. The UI submits the stable Witness Key ID and the signer
resolves it to the full public key; the normal workflow does not ask the
operator to paste Falcon hex.

The **Cosigners** manager (`e` in signer-side `apadmin`) remains available for
managing imported keys directly. Press `i` to import a key file or
`p: Paste JSON` to paste the public document using your terminal's paste
shortcut, review or edit the proposed reference name, and compare the full
Witness Key ID. Multiline JSON is accepted up to 64 KiB, with the same
validation and signer-reference import as file import. Choosing
`Generate account` from an imported key shows only enabled account key types
compatible with that witness type.

The key file contains the public key only; it carries no address. Client
routing, client enrollment, and SSH host trust are separate explicit steps
in apshell, which is given the cosigner's address directly.

The cosigner-side `apadmin` export screen also offers **SHOW JSON**, which prints
the full JSON directly in the terminal for manual copying without creating
a file. Press Enter to return to the export screen. This uses terminal
scrollback and natural wrapping without inserting newlines into JSON values.
File export and the batch stdout command also preserve the original JSON bytes.

In apshell, run `endpoints add <cosigner-url>`, using the address the cosigner
export screen showed. Approve the **Client Access Request**
in cosigner-side apadmin after comparing the complete client SSH key
fingerprint on both screens. If enrollment is pending, rerun setup after
approval. Apshell then confirms the node role and advertised witness metadata.
The client does not compare against the exported key file; the signer embeds
that trust anchor. The
client stores the connection, not the key: another key on the same cosigner
needs no client change.

Connect apshell to the primary signer and run `cosigner status` to inspect the
cosigned account's cosigner route. apadmin uses local IPC and never reads or
writes the client endpoint registry or SSH identity.

For scripting, batch import/export, and separate endpoint/enrollment operations,
see [the cosigner command reference](USER_COMMANDS.md#apadmin-cosigner) and
[advanced manual endpoint configuration](USER_COMMANDS.md#advanced-manual-endpoint-configuration-and-discovery).

`aplane.ed25519.v1` is also a LogicSig base. `native.ed25519` remains
available for ordinary account creation and mnemonic import. A base needs no
enablement when used by an enabled composed template.

Enabling writes or updates:

```text
identities/default/generations/<selected-generation>/keytypes/<key_type>.json
```

with:

```json
{
  "key_type": "aplane.ed25519.v1",
  "source": "compiled",
  "state": "enabled",
  "fingerprint": "1:<behavior-only sha256 hex>",
  "activated_at": "..."
}
```

Disable a library-visible compiled provider:

```bash
apadmin -d $APSIGNER_DATA keytype disable aplane.ed25519.v1
```

Disabling removes the product enablement record after checking that no
existing keys use that key type.

`keytype enable` can also re-enable an already-installed disabled YAML template.
It does not import a new YAML source; use `template import` for that.

## Plain Hosts

`aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v2` and
`aplane.leansphincs-beta.v2` (and the deprecated v1 of the last two) are plain
hosts: a spending key with the overlays and bounds you choose.
`aplane.falcon1024.v1` needs no setup; enable `aplane.ed25519.v1`,
`aplane.slhdsa128s.v2` or `aplane.leansphincs-beta.v2` first
(`apadmin keytype enable`). What you ask for picks the account:

- **No parameters**: the plain program, the spending-key check alone.
- **Overlays only** (`rekey_authority`, and optionally `cosigner` and
  `rekey_to`): the spending key and the overlays, with no on-chain fee ceiling and
  no transaction-type list. Every transaction that doesn't rekey is a spend, of
  any type, closes and clawback included.
- **Bounds** (any of `spend_effects`, `recipients`, `recipient_scope`,
  `list_encoding`, `max_fee`) beside the same overlays: a
  [bounded account](#bounded-accounts).

The overlays:

| Parameter | Values |
|---|---|
| `rekey_authority` | `refused` (never rekeyed), `spending_key` (with the cosigner too on a cosigned account), `only_these` (only to a listed address, with the spending key alone), or `plus_cosigned` (a listed address with the spending key alone, any other with the cosigner) |
| `cosigner` | optional: a cosigner reference name or Witness Key ID; `plus_cosigned` needs one |
| `cosigner_scope` | optional, needs `cosigner`: `all` (default: spends, plus spending-key rekeys when enabled) or `rekey_only` (only spending-key rekeys; spends use the spending key alone; requires `rekey_authority` `spending_key` or `plus_cosigned`) |
| `rekey_to` | with `only_these` or `plus_cosigned`: the 1 to 16 addresses the account may be rekeyed to |

```text
generate aplane.falcon1024.v1 cosigner=<witness-key-id> rekey_authority=spending_key
generate aplane.ed25519.v1 rekey_authority=only_these rekey_to=<address>
generate aplane.falcon1024.v1
```

In apadmin, **Generate account** on a plain host opens its preset screen (see
[Choosing rules in apadmin](#choosing-rules-in-apadmin)). **Standard** generates the
plain program at once, with nothing to choose: the spending key alone signs every
transaction, rekeys included, as on a native account. It is what apshell's `generate`
makes with no parameters.

**Standard Cosigned**, with no bounds, opens the overlay controls:

- **Cosigner (required)**: Enter opens the cosigner picker.
- **Cosigner on**: **Spends and rekeys** (`all`, the default) or **Rekeys only**
  (`rekey_only`, which requires a cosigned rekey setting).
- **Add rekey-to addresses**: full addresses, one per line or comma-separated.
- **Allow rekeys** (without a list): starts at **Yes, spending key and cosigner**.
  **No, never** can't be undone later: the setting is part of the account's program.
  With addresses in the list, this becomes **Rekey-to option**: **Only these
  addresses** or **These, plus others with the cosigner**.

The review that follows says what the choices add up to. For an account without
bounds that has overlays but no cosigner, such as one that is never rekeyed or is
rekeyed only to listed addresses, use a boundary file or apshell's `generate`, as in
the examples above.

The plain program is the same program composed accounts are built on. A cosigned
account without bounds advertises the `cosigned2` flow. Under default
`cosigner_scope=all`, its cosigner is asked for every spend and cosigned rekey,
and the cosigner's policy is what restricts what it signs. Under
`cosigner_scope=rekey_only`, its cosigner is asked only on rekeys (spends sign
through `/sign` by the spending key alone, and creation warns that spends have no
bounds or cosigner). One without a cosigner signs through ordinary `/sign`, by the
spending key alone. The Ed25519 plain host's spending key is classical, not post-quantum,
with or without bounds; the apadmin review says so.

#### Cosigned accounts in a group

The cosigner signs once per group for each cosigned account, not once per
transaction: its signature covers the ID of the account's first transaction in
the group, which commits to the group and the account, and the positions of the
account's later transactions that it judged, and only that transaction carries
it. A group of several of the
account's transactions therefore carries one cosigner signature, which matters
most with a Falcon cosigner, at about 1.2 KB a signature. The cosigner sees the
whole group and judges every one of the account's transactions in it.

Group rules for a cosigned account:

- Every transaction from the account in the group is signed in the same request,
  through the cosigned flow when any of them needs the cosigner, a listed rekey
  included. apshell and the SDKs route them so.
- A rekey or close-out must be the account's last transaction in the group.
- With `cosigner_scope=rekey_only`, a cosigned rekey must be the account's only
  transaction in the group, since its spends carry no cosigner signature.

Accounts made before this release check the cosigner on each transaction
(contract `cosigner1`) and are no longer signed: move their funds, or rekey
them, with the previous release before upgrading.

Which arrangement suits an account is your choice: APlane offers every one,
including those that protect little, such as an account whose only overlay
is a rekey-to list (the address is pinned to listed keys, but the spending key
alone can spend or close everything).

### SLH-DSA-SHA2-128s accounts

> **Deprecated for new accounts:** use `aplane.slhdsa128s.v2` (see
> [Group-signing accounts](#group-signing-accounts)), which takes the
> same parameters and signs once per group. A v1 account still signs. apadmin
> labels v1 deprecated, and generating one by name works with a warning.

`aplane.slhdsa128s.v1` is a plain host whose spending key is SLH-DSA-SHA2-128s,
the hash-based signature of FIPS 205. Implements SLH-DSA-SHA2-128s as specified in
FIPS 205 (pure interface, empty context); checked against the NIST ACVP vectors;
not CMVP-validated. It takes the same grammar as `aplane.falcon1024.v1`: no
parameters for the plain program, overlays for a `plain1` account, and bounds,
presets included, for a [bounded account](#bounded-accounts). Unlike the Falcon
and Ed25519 types, it is not a base for YAML templates: a composed template can't
name it as `base_key_type`. Its cosigner can be either type. The SLH-DSA spending
key is required on every path, so an Ed25519 cosigner never makes the account
weaker than SLH-DSA.

Enable it through apadmin's KeyType Library, or:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.slhdsa128s.v1
```

Then generate it as any plain host: in apadmin, **Generate account** opens its
preset screen, and in apshell:

```text
generate aplane.slhdsa128s.v1
generate aplane.slhdsa128s.v1 rekey_authority=only_these rekey_to=<address>
generate aplane.slhdsa128s.v1 --boundary rules.yaml
```

Its signature is 7,856 bytes, which sets what its transactions cost:

- A plain spend is one 8-transaction group: the account's transaction and 7
  resource dummies the signer adds, or other transactions of the group in their
  place. The fee is 8 minimum fees (0.008 ALGO) plus the signer's charge. A path
  that also carries a list proof takes 9 transactions, and one with a Falcon
  cosigner 10; an Ed25519 cosigner alone stays at 8.
- Checking a signature can cost up to 183,172 opcodes, more than eight
  transactions pool, so the signer releases only signatures within a cost cap
  and otherwise signs again; in practice it never needs to.
- A group's other transactions count toward its budget, and other LogicSigs in
  it draw on the same budget. Two plain spends from such accounts fit one
  16-transaction group.
- A pre-grouped request must already carry that budget: the signer never adds
  dummies to a group that is already fixed.
- A `bounded2` account's fee limit is 50,000 microAlgos unless you set another, five
  times the 10,000 minimum of its costliest path's group, so a spend that pays for
  its own group still leaves room for the signer's charge. A `bounded3` account, as
  the presets make, has no fee limit unless it is created with one.
- A policy fee cap (`max_fee_microalgos`) is checked against the account's own
  transaction, which carries the whole group's fee. The
  [cosigner presets](ARCH_POLICY.md) cap it at 10,000 microAlgos. An account with
  a Falcon cosigner spends in a 10-transaction group, which reaches that at the
  minimum fee, so a cosigner node that serves such accounts needs a higher cap;
  an Ed25519-cosigned spend's group of 8 or 9 stays under it. The signer presets'
  80,000 is enough.
- Signing takes about 0.7 s, and a cosigned spend about twice that, since it
  also signs an assembly receipt, one per account per group. The signer signs each message twice and
  releases the signature only if both runs agree, so a one-off hardware fault
  during signing can't release a signature that weakens the key.

The key has no recovery phrase: it is generated from random bytes, not words.
Back it up as an encrypted aplane key file, with
[managed backups](USER_STORE_MGMT.md#managed-backup-with-apadmin)
(`apadmin backup create`) and restore.

### leanSPHINCS accounts (beta)

> **Deprecated for new accounts:** use `aplane.leansphincs-beta.v2` (see
> [Group-signing accounts](#group-signing-accounts)), which takes the
> same parameters and signs once per group. A v1 account still signs. apadmin
> labels v1 deprecated, and generating one by name works with a warning.

`aplane.leansphincs-beta.v1` is a plain host whose spending key is leanSPHINCS, a
hash-based signature over Ethereum's Keccak-256, offered as an opt-in beta. It is
not a NIST or FIPS standard; the argument for its security is the leanSPHINCS
proof. It follows the leanVM specification at commit `daa95928`, which calls its
parameters "not the definitive parameter set", hence "beta" in the name. Its keys
and signatures match EthLib's leanSPHINCS test vectors. They do not verify under
Ethereum's proposed verifier (EIP-8141, a draft), which moved to a newer
leanSPHINCS parameter set on 2026-12-11.

An account stays on its parameters for good, because its address is the hash of
its program. A later specification would be a new key type (the family's next
version, or a family of its own for a definitive parameter set), and moving to
it means moving the funds, or rekeying the account to a new key.

It takes the same grammar as `aplane.falcon1024.v1`: no parameters for the plain
program, overlays for a `plain1` account, and bounds, presets included, for a
[bounded account](#bounded-accounts). Like `aplane.slhdsa128s.v1`, it is not a
base for YAML templates. Its cosigner can be either type. The leanSPHINCS
spending key is required on every path, so an Ed25519 cosigner never makes the
account weaker than leanSPHINCS.

Enable it through apadmin's KeyType Library, or:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.leansphincs-beta.v1
```

Then generate it as any plain host: in apadmin, **Generate account** opens its
preset screen, and in apshell:

```text
generate aplane.leansphincs-beta.v1
generate aplane.leansphincs-beta.v1 rekey_authority=only_these rekey_to=<address>
generate aplane.leansphincs-beta.v1 --boundary rules.yaml
```

Its signature is 7,740 bytes, which sets what its transactions cost:

- A plain spend is one 8-transaction group: the account's transaction and 7
  resource dummies the signer adds, or other transactions of the group in their
  place. The fee is 8 minimum fees (0.008 ALGO) plus the signer's charge. A spend
  with an Ed25519 cosigner and a listed rekey stay at 8; a spend that carries a
  Merkle recipient list's proof takes 9, and one with a Falcon cosigner 10. A
  Corridor account spends in 10 and makes a listed rekey in 8.
- Checking a signature costs 91,437 opcodes, the same for every signature, so
  unlike `aplane.slhdsa128s.v1` it needs no cost cap.
- A group's other transactions count toward its budget, and other LogicSigs in
  it draw on the same budget. Two plain spends from such accounts fit one
  16-transaction group.
- A pre-grouped request must already carry that budget: the signer never adds
  dummies to a group that is already fixed.
- A `bounded2` account's fee limit is 50,000 microAlgos unless you set another, five
  times the 10,000 minimum of its costliest path's group, so a spend that pays for
  its own group still leaves room for the signer's charge. A `bounded3` account, as
  the presets make, has no fee limit unless it is created with one.
- A policy fee cap (`max_fee_microalgos`) is checked against the account's own
  transaction, which carries the whole group's fee. The
  [cosigner presets](ARCH_POLICY.md) cap it at 10,000 microAlgos, which binds only
  an account with a Falcon cosigner: its spends take 10 transactions, which reach
  that at the minimum fee, so a cosigner node that serves such accounts needs a
  higher cap. The signer presets' 80,000 is enough.
- A key must not sign more than 2^30 messages (about 1.07 billion). Nothing
  counts them.
- Signing takes about 0.4 s, and a cosigned spend about twice that, since it
  also signs an assembly receipt. The signer signs each message twice and
  releases the signature only if both runs agree, so a one-off hardware fault
  during signing can't release a signature that weakens the key.

The key has no recovery phrase: it is generated from random bytes, not words.
Back it up as an encrypted aplane key file, with
[managed backups](USER_STORE_MGMT.md#managed-backup-with-apadmin)
(`apadmin backup create`) and restore.

### Group-signing accounts

`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` have v1's spending keys
and signatures, but one signature covers every transaction the account sends in a
group. The first of them carries the signature, over the group, the account and
the positions of the account's later transactions, which the program checks
against the group, and the rest carry none. A v1 account signs each transaction on its
own, so a group holds at most two of its transactions. A v2 account can fill a
16-transaction group, which a multi-transaction app interaction such as a staking
deposit needs. A lone spend works as on v1: one 8-transaction group at the same
fee.

What changes:

- **Every transaction from the account in the group is signed together.** The
  signer refuses a group that holds a transaction from the account it wasn't asked
  to sign with the same key: a `foreign` or `passthrough` slot, or another
  authorizer. Policy and approval judge each transaction, as on v1.
- **A rekey or close-out must be the account's last transaction in the group.**
  The program refuses the account's later transactions, and the signer refuses
  such a group before signing.
- **Bounds, overlays and a cosigner.** v2 types are plain hosts and take v1's
  bounds, rekey settings, rekey-to list, cosigner and presets. Each of the
  account's transactions obeys them on its own, and each carries its own proof:
  the recipient's for a list, the target's for a listed rekey. The cosigner
  signs once per group too, as it does for every cosigned account (see
  [Cosigned accounts in a group](#cosigned-accounts-in-a-group)), so a
  Falcon-cosigned leanSPHINCS v2 account fits 13 to 16 of its transactions in a
  group.
- **New addresses.** A v2 account is a new account with a new key; existing v1
  accounts keep their programs and keep signing. To move, send the funds to a v2
  account, or rekey the v1 account to one.
- **v1 is deprecated: new accounts should use v2.** apadmin's generate list and
  KeyType Library label the v1 types deprecated. Generating a v1 account by name
  still works, and review and the result warn that the type is deprecated.

Enable either through apadmin's KeyType Library, or:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.leansphincs-beta.v2
```

Then generate it as any plain host, with no parameters for the plain program:

```text
generate aplane.leansphincs-beta.v2
generate aplane.leansphincs-beta.v2 --boundary rules.yaml
```

A bounded SLH-DSA-SHA2-128s v2 account's group can take more than eight
transactions when it holds several of the account's transactions: each one runs
its own checks, and their opcodes come out of the same pool. The signer plans
the group's size.

Each transaction carries the program, about 1 KB, so a large group of the account's
transactions pays a small surcharge for the program bytes beyond one size unit per
transaction: about 300 microAlgos for 16 SLH-DSA-SHA2-128s transactions. The
signer plans it with the group's fee.

## Bounded Accounts

A bounded account is a plain host account with bounds: an `aplane.falcon1024.v1`,
`aplane.ed25519.v1`, `aplane.slhdsa128s.v2` or `aplane.leansphincs-beta.v2` account (or one of the deprecated v1 of the last two) limited to the transfer kinds you choose
and to a fixed list of recipients. The transfer kinds are `pay`, `axfer`, `asset_opt_in` and
`keyreg` (key registration). apadmin's presets and Custom bounds start with all four; a
boundary file or `generate` names its own. With `keyreg` it is a `bounded3` account: it can register participation keys, and has only
the fee limits you set, none by default. Without `keyreg` it is a `bounded2` account, with
a fee limit per transaction (its key type's default unless you set another: 10,000
microAlgos on `aplane.falcon1024.v1` and `aplane.ed25519.v1`, 50,000 on the SLH-DSA and
leanSPHINCS hosts). A limits-only account has no list:
it can pay anyone, and only its transfer kinds and fee limits apply. The
overlays (a cosigner, a rekey setting, a rekey-to list) sit beside the bounds, as on any
plain host account. `aplane.falcon1024.v1` needs no setup; `aplane.ed25519.v1`,
`aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` must be enabled first, and the Ed25519 spending key is classical. Choose the rules when you generate the
account. They are compiled into the account's program, so they cannot change
afterwards, and editing a file later does nothing to an existing account.

### Choosing rules in apadmin

Generate a key and choose a plain host, such as `aplane.falcon1024.v1`. The preset screen,
**New <type> Account**, lists each choice by its title and describes the selected one:

| Choice | What it sets | You supply |
|---|---|---|
| Standard | Nothing: the plain program, where the spending key alone signs every transaction, rekeys included (see [Plain Hosts](#plain-hosts)) | Nothing |
| Standard Cosigned | No bounds: a cosigner and the overlays, with rekeys by the spending key and the cosigner unless you change it | Cosigner, and the overlay choices |
| Allowlist | All transfer kinds; no fee limit; the spending key alone can rekey it, to any address; automatic list encoding | Recipients |
| Guarded Allowlist | All transfer kinds; no fee limit; spends use the spending key alone within the recipient list, and rekeys require the cosigner (`cosigner_scope: rekey_only`, `rekey_authority: spending_key`); automatic list encoding | Recipients, cosigner |
| Locked Allowlist | All transfer kinds; no fee limit; it can be rekeyed only to an address on its [rekey-to list](#rekey-to-lists); automatic list encoding | Recipients, rekey-to addresses |
| Corridor | All transfer kinds; no fee limit; a cosigner on every spend; Merkle list; it can be rekeyed only to an address on its rekey-to list, with the spending key alone | Recipients, rekey-to addresses, cosigner |
| Custom bounds | Nothing fixed: every bounds field, without a file; the transfer kinds start as all four | Transfer kinds, and any of recipients, recipient scope, list encoding, fee limit and key registration fee limit (left empty, none; without `keyreg`, the fee limit is the key type's default) |
| Load boundary file | Whatever the file says | The file |

"All transfer kinds" means `pay`, `axfer`, `asset_opt_in` and `keyreg`, so an account made
from a preset is `bounded3` and has no fee limit, as an ordinary Algorand account has none.
It can still pay only its recipients, and the signer's policy still judges each
transaction. For a narrower list, such as ALGO only or no key registrations, for a
limits-only account, or for a fee limit, use Custom bounds or a boundary file. Without
`keyreg` the account is `bounded2`, and its fee limit defaults to 10,000 microAlgos on
`aplane.falcon1024.v1` and `aplane.ed25519.v1`, and 50,000 on the SLH-DSA and leanSPHINCS
hosts, v1 and v2.

A bounded choice's form shows its bounds first (recipients, or with
Custom bounds every bounds field), then the same overlay choices as Standard Cosigned: **Optional
cosigner** (or **Cosigner (required)**), **Cosigner on** (once a cosigner is selected or
required), **Add rekey-to addresses**, and **Allow rekeys** or, with a list, **Rekey-to
option**. A preset fills them in as the table says and you can change them: a cosigner
and a rekey-to list the preset asks for are required, and the rekey choice offers every
setting that fits, **No, never** included (under **Rekeys only**, rekey choices narrow to
spending-key rekey without a list, or listed plus cosigned with one).

Before generating, apadmin shows what the signer resolved, including the cosigner it will
use (**Required** for spend-cosigned accounts, or **Rekeys only** for `rekey_only`
accounts). For an account with a rekey-to list, the Rekey row reads "Only these N addresses,
spending key alone". A cosigned account that takes rekeys reads "Spending key and cosigner", or, with a
list beside them, "These N, spending key alone; others need the cosigner". Press `d` for
every parameter, fingerprint, and recipient; the details also say which kind of
protection the rekey setting is (independent of the online keys, or only as strong as
them), list every rekey-to address, flag each one this signer holds, and, on a
post-quantum account, say which held targets are classical and ask you to confirm the
rest are post-quantum, since an address doesn't reveal its key type. These are
statements: nothing here refuses a choice.

The review also shows the signer's warnings on one line, with the full text under
**DETAILS**. A warning refuses nothing: **GENERATE** stays available. There are four
warning families:

- a rekey-only cosigned account without a recipient list (`plain1` + `rekey_only` warns
  "Spends have no bounds or cosigner.", and a limits-only bounded account with
  `recipient_scope: any` + `rekey_only` warns "Spends can pay anyone without a cosigner.";
  Guarded Allowlist and other allowlist accounts have a recipient list and raise no such
  warning);
- a fee limit below what one of the account's transactions costs on its own;
- a cosigner key that this signer also holds as an account's key;
- a rekey-to list that names the account's own Ed25519 cosigner's address.

One warning shows as its first sentence. Several show as one line with their count, and
**DETAILS** lists each in full:

```text
Warning: 2 things to read before generating. See details.
```

For the fee limit, on the review:

```text
Warning: Fee limit 0 is too low to pay alone. See details.
```

In the details:

```text
Fee limit 0 is too low to pay alone. A transaction on its own costs more:
spend (at least <fee>), spending_rekey (at least <fee>). Batch it with others that
share the cost, or have another account in the group pay its fees.
```

- It lists each path the limit falls short of (`spend`, `spending_rekey`,
  `listed_rekey`), with the least that path costs as a transaction on its own.
- It is advice. The account is still created if you choose **GENERATE**, and it works
  in a group that covers the cost: several of its own transactions sharing it, each
  within the limit, or another account paying. A fee limit of 0 makes an account that
  never pays a fee itself, so it always needs another account to pay.
- The figure is a lower bound, worked out from the keys the program must hold before the
  program exists. A limit just above it can still fall short, and signing says so when
  it plans the group.

For a cosigner key this signer holds, on the review:

```text
Warning: The cosigner is a key this signer holds. See details.
```

In the details:

```text
The cosigner is a key this signer holds. It is the key of <address>, so the
cosigner isn't independent of this signer: whoever controls this signer's keys
can give both signatures.
```

- It appears when the cosigner public key is also the key of an account in this
  signer's key list, and it names that account.
- It is allowed. The two roles sign different messages, so a signature made as the
  cosigner can't be used as the account's, or the other way round.
- What you give up is independence. A cosigner is a second party only if its private
  key is somewhere this signer's operator can't reach. Use a key held on a separate
  cosigner node for that.
- One choice is still refused: an account's own spending key can't be its cosigner.
- You should rarely see it. A cosigner key is generated on a cosigner node and can't be
  imported from a recovery phrase, and a node is a signer or a cosigner, never both. So
  the warning appears only when key material was copied between nodes by hand.

The screen after generation names each warning again by its first sentence, under the
new account's address. Press `w` there to read them in full. With more than two, the
screen shows how many there are instead of naming each. A warning can be there that the
review didn't show, when this signer's keys changed between the review and the
generation; `w` is then the only place to read it.

After generating, press `s` to save a receipt beside where apadmin was started. A receipt
documents the account, including its rekey-to addresses. It cannot restore one: use
encrypted backups for that. The chain never reveals a rekey-to list, so keep the receipt
of an account with one as private as the list.

### Boundary files

A boundary file applies to the plain type you use it with: `generate aplane.falcon1024.v1
--boundary rules.yaml` in apshell, or **Load boundary file** in apadmin. It names no key
type. It must be a regular file of at most 8 MiB. A symbolic link is refused.

```yaml
schema: aplane.boundary.v1
spend: [pay, axfer, asset_opt_in, keyreg]
max_fee: 10000
recipients:
  - EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI
  - CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM
encoding: auto
rekey:
  authority: only_these
  to:
    - GMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZ6LH5CFA
cosigner: ops-cosigner
```

These addresses are illustrations, not funding destinations. This file caps every
transaction but a key registration at 10,000 microAlgos, and key registrations not at
all.

| Field | Meaning |
|---|---|
| `schema` | Required. Must be `aplane.boundary.v1`. |
| `spend` | Any of `pay`, `axfer`, `asset_opt_in`, `keyreg`; the presets and Custom bounds take all four. `keyreg` lets the account register participation keys, online or offline; a registration that gives up participation for good is always refused. On a cosigned account a key registration takes the spend path: the cosigner signs it unless `cosigner_scope` is `rekey_only`. Leave `spend` out for an account without bounds: the file then describes the overlays alone, and may not set `recipients`, `recipient_scope`, `encoding`, `max_fee` or `keyreg_max_fee`. An empty list is refused. |
| `recipients` | With `spend`, required unless `recipient_scope: any` is set. 1 to 65,536 distinct nonzero addresses, written literally: aliases and sets are not expanded. |
| `recipient_scope` | Optional. Left out or written as `listed`, the file needs a list. `any` makes a limits-only account: no list, and it can't be combined with `recipients` or `encoding`. Leaving out the list never means `any`: you must write it. |
| `encoding` | Optional, and needs a list. `auto` (the default) is inline through 10 recipients and Merkle above that. `inline` accepts at most 30. |
| `max_fee` | Optional, and needs `spend`. The most the account may pay in fees on one transaction: a whole number of microAlgos in plain decimal (no sign or leading zero), at most 9,007,199,254,740,991, written as a number or a string. Left out, it is the key type's default: 10,000 on `aplane.falcon1024.v1` and `aplane.ed25519.v1`, 50,000 on the SLH-DSA and leanSPHINCS hosts, v1 and v2. Writing the default makes the same account as leaving it out. With `keyreg` in `spend` it caps every transaction but a key registration, and left out there is no limit. Any value is accepted, 0 included. Below what one of its transactions costs on its own, the account needs a group that shares the cost or another account to pay; the apadmin review warns about that. |
| `keyreg_max_fee` | Optional, and needs `keyreg` in `spend`. The most the account may pay in fees on one key registration, written as `max_fee` is. Left out, there is no limit. An incentive-eligible registration pays at least 2,000,000 microAlgos, so a lower limit, plus what the registration costs on its own, draws a warning in the apadmin review. |
| `rekey.authority` | Required. `refused` (never rekeyed), `spending_key` (the spending key can rekey, to any address; with a cosigner, only together with the cosigner, to a target the cosigner's policy allows), `only_these` (the spending key alone can rekey, but only to an address in `rekey.to`; a cosigner is not asked), or `plus_cosigned` (needs a cosigner: the spending key alone to an address in `rekey.to`, or the spending key and the cosigner to any other target the cosigner's policy allows). |
| `rekey.to` | Required with `only_these` and `plus_cosigned`, and refused with `refused` and `spending_key`. 1 to 16 distinct nonzero addresses, written literally. See [Rekey-to lists](#rekey-to-lists). |
| `cosigner` | Optional. A cosigner reference name on the signer, or a Witness Key ID. `plus_cosigned` needs one. |
| `cosigner_scope` | Optional, and needs `cosigner`. `all` (default: spends, plus spending-key rekeys when enabled) or `rekey_only` (only spending-key rekeys; spends use the spending key alone; requires `rekey.authority` `spending_key` or `plus_cosigned`). |

Every combination the fields allow is an account, and which one suits yours is your
choice; the review says what it means. A `refused` account has no way out but its
transfers: with `spend: [asset_opt_in]` alone it can never pay out its ALGO.

```yaml
schema: aplane.boundary.v1
rekey:
  authority: spending_key
cosigner: ops-cosigner
```

This file has no `spend`, so it describes a cosigned account without bounds: by default
(`cosigner_scope: all`) the cosigner is asked for every spend and every rekey, and its
policy decides what it signs; adding `cosigner_scope: rekey_only` asks the cosigner only
on rekeys (creation warns that spends have no bounds or cosigner). apshell's local summary
says "Bounds: none".

A limits-only account limits how it spends, not to whom: whoever holds its spending key
(and its cosigner, if it has one) can send everything it holds to any address, one
transaction at a time. It still can't close or clawback, or pay more than its fee limit,
if it has one, per transaction.

Unknown fields, duplicate keys, YAML aliases, and non-string values are refused
(`max_fee` and `keyreg_max_fee` alone may be numbers), and the file has no way to carry TEAL or a template.

The fee limits are compiled into the account's program. On a `bounded2` account a limit
other than the key type's default is the same arrangement of rules with that value, and it
has its own fingerprint and boundary digest. On a `bounded3` account each limit it sets does
the same, and with none the program checks no fee.

The list's encoding changes what becomes public. Inline shows the whole list once the
program is published. A Merkle spend reveals its recipient and proof, so it reduces
exposure but does not hide the list. An account can also always pay itself, whatever the
list says, subject to its transfer kinds.

### Rekey-to lists

With `only_these`, the account can be rekeyed only to an address on its rekey-to list,
fixed when it is created, and only with the spending key alone. Every other rekey is
refused by the program. It is how a Locked Allowlist or Corridor account keeps a
way out without letting the spending key send it anywhere: list a recovery key you hold
somewhere else. On a cosigned account the cosigner is not asked for a listed rekey, so a
Corridor account whose cosigner is gone can no longer spend, but its listed key can still
take it over.

With `plus_cosigned`, which needs a cosigner, a listed address still takes the spending
key alone, and any other rekey needs the spending key and the cosigner. The cosigner
node's `rekey_policy` decides which other targets it signs. Such an account, like a
cosigned `spending_key` account, is only as strong as its two online keys: whoever holds
both can rekey it anywhere, out of its recipient list.

- **A listed address can take the account over** at any time the spending key chooses,
  without the cosigner. A stolen spending key can push the account onto a listed key, but
  it gains nothing unless it also holds that key. List only keys you control and keep
  apart from this signer.
- **The listed key decides the account's algorithm after a handover.** A native Ed25519
  key puts the account on a classical key. For a post-quantum account, list a native
  `native.falcon1024` account, for example one on a separate apsigner kept offline. The signer
  can tell an address's key type only for keys it holds.
- **The list stays private.** The program commits only to a salted root that reveals
  nothing about the entries, `/keys` never shows them, and a listed rekey reveals only the
  address it goes to. The salts come from the spending key, so the list is in every
  backup of the key and can't be used without it. apadmin's review and receipt, and the
  parameters apshell's `generate` returns, do show the addresses. The list is hidden
  from the chain, not from this signer's enrolled clients: a client can learn whether
  an address is listed by asking `/plan` for a rekey to it, which refuses an unlisted
  target, or by attempting the rekey, so treat an enrolled client as able to find the
  list's members.
- **Any address can be listed, with one exception, so check the list.** Generation
  doesn't refuse an address that could never act on the account, such as a cosigner
  key's native address, since a cosigner key never signs as an account. Such an entry
  is a dead branch.
- **The exception: a rotating account this signer holds.** Generation refuses a list
  that names one, with "cannot rekey to `<address>`: it is a rotating account, and its
  address is a one-time stage key". The signer would never sign that rekey, so the entry
  would be a way out that doesn't exist. The check has three limits:
  - It catches only rotating accounts this signer holds, because an address doesn't
    reveal its key type. Don't list a rotating account held on another signer either.
  - It catches only the rotating account's own address. The addresses of its later
    stages are one-time keys too, and neither this check nor the signer's refusal at
    signing knows them. Don't list a stage address.
  - It runs only when an account is created. An account that already has such an
    entry keeps working, and that entry stays a dead branch.
- **The list can't change.** A mistaken list can't be repaired: move the funds out
  while the account can still spend.

To use it, rekey the account to a listed address as usual (`rekey <account> to
<address>` in apshell). The signer builds the list proof itself. It refuses an address
that isn't on the list with `rekey_target_not_listed` before anything is signed.
Every listed rekey needs operator review, which User Auto-Approve satisfies; the approval
says the account is being handed to an address on its rekey-to list and, when this signer
doesn't hold that address, that the account leaves this signer's custody. Signer policy
decides too: the default `rekeys: reject_foreign_rekey` lets a listed target through as
if this node held it, and `reject_all_rekeys` rejects it (see
[USER_POLICY.md](USER_POLICY.md)). On a cosigned account the client sends a listed rekey
without asking the cosigner, so the cosigner node's `reject_rekey` and `rekey_policy` don't
apply to it: the list is the owner's standing statement. An unlisted rekey under
`plus_cosigned` goes to the cosigner as any cosigned rekey does.

### Creating an account from apshell

```
generate aplane.falcon1024.v1 --boundary rules.yaml
generate aplane.falcon1024.v1 --boundary rules.yaml --result account.json
generate aplane.falcon1024.v1 spend_effects=pay rekey_authority=spending_key recipients=ADDR1,ADDR2
generate aplane.falcon1024.v1 spend_effects=pay rekey_authority=only_these recipients=ADDR1,ADDR2 rekey_to=COLD1
generate aplane.falcon1024.v1 spend_effects=pay rekey_authority=plus_cosigned recipients=ADDR1,ADDR2 rekey_to=COLD1 cosigner=ops-cosigner
generate aplane.ed25519.v1 spend_effects=pay,axfer rekey_authority=refused recipient_scope=any
```

With `--boundary`, apshell shows a local summary and asks before creating the account.
The summary lists the fee limit and a rekey-to list's addresses; for a file without `spend` it says "Bounds: none".
A file without `max_fee` shows the key type's default, such as `50000 (default)`, or
"the key type's default" when this apshell doesn't carry the key type; with `keyreg`
in `spend` it shows each limit the file sets, and "none" for one it leaves out. On
a cosigned account it says the cosigner is not asked for a listed address, and names
who can make any other rekey. The
signer has not seen that summary, so a cosigner name in it is unresolved, and editing
that reference before creation changes which cosigner is used. Prefer a Witness Key ID:
it can only select that cosigner, and apshell checks the created account against it.
After creation, apshell shows what the signer actually stored, and any warning the
signer raised about the account, such as a fee limit too low for the account to pay alone
or a cosigner key this signer holds. apshell has
no review step for that warning: it arrives with the created account, which you can
delete before funding it.

`--result <file>` saves that as JSON, for any key type. It is not a receipt: only apadmin's review can issue one,
with fingerprints and a digest.

### Restricting new accounts

`aplane.falcon1024.v1` cannot be turned off, but two settings in apadmin's Settings panel set
a minimum for new plain host accounts. `require_contained` requires new accounts to be
contained: they must refuse every rekey or take only listed ones (`only_these`) and have a
recipient list, so they can pay only listed recipients, and hand the account at most to a
listed key. A limits-only account is not contained, with or without a cosigner. A `spending_key` account is never
contained, with or without a cosigner, and neither is a `plus_cosigned` one: whoever
holds its online keys can rekey it anywhere. Fees are outside that limit: an account with a fee limit caps each transaction's fee,
but a stolen spending key can still spend the balance on fees, one transaction at a
time, and one with no fee limit, as the presets make, can spend it in one. `require_cosigner` ("Require cosigner on spends" in apadmin) refuses accounts without a cosigner on spends, including `rekey_only` cosigned accounts. They apply on every route, to
every plain host: an account without bounds is never contained, and the plain program,
with no cosigner, fails both. They do not affect existing accounts or imported templates.

Review these points before funding an account:

- A spending-key rekey can leave the boundary at any time, to any address. On a cosigned
  account it needs the cosigner too, and the cosigner's `rekey_policy` picks the targets,
  but the two keys together can still leave. This signer's `rekeys` setting applies first:
  under the default `reject_foreign_rekey`, a cosigned rekey to an address it doesn't hold
  needs `allow_rekeys` in the account's policy. A listed rekey can leave at any time too,
  but only to a listed address.
- A `refused` account never changes its authority: whatever its transfer kinds can't
  send, and everything after a lost cosigner, stays where it is.
- An `only_these` account can change its authority only by a handover to a listed
  address. A lost cosigner stops every spend and cosigned rekey, but not a listed rekey.
  A lost cosigner or a mistaken recipient list or rekey-to list cannot be
  repaired: move the funds out while the account can still spend, or hand it to a listed
  key, and create a new one.
- These rules limit recipients and transfer kinds. They do not limit amounts or spending
  speed. Use signer policy for that.

## Rotating Accounts

The rotating key types are library-visible compiled key types for an account
whose address never changes while the program that authorizes it changes on
every spend. They differ in their hash-based key:
[XMSS](#rotating-triple-xmss-accounts),
[SLH-DSA](#rotating-triple-slh-dsa-accounts) or
[WOTS+C](#rotating-triple-wotsc-accounts). The shared workflow applies to
all of them; their signature, resource, and retry differences are described below.
Each program (a *stage*) checks three signatures over the transaction
ID: Falcon-1024, a SHA-256 hash-based signature, and Ed25519. Their keys are derived
from one seed held only by the signer. A stage's
public keys are revealed only when it signs, and the same spend rekeys the
account to the next, never-revealed stage. All three signatures must verify
over the same transaction ID. The live stage remains authorized until a
rotation confirms.

Enable the key type, then generate an account bound to one network:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.rotating-triple-xmss.v1
```

In apadmin, **Generate account** asks for one parameter, `network`, and offers
every network the signer knows: the built-in `mainnet`, `testnet` and
`betanet`, plus any configured under `networks.<name>` with a
`genesis_hash`, such as `localnet`. A raw base64 genesis hash is also accepted.
The form pre-selects the signer's only configured custom network when there
is exactly one, and `testnet` otherwise; it never pre-selects `mainnet`.
A rotating account is bound to one network: its stages
are derived with that network's genesis hash, so the same seed gives different
addresses on different networks. The account address is stage 0's program
address. Fund it like any other account.

Spending works through apshell as usual. `send` and other single-transaction
commands route through the `rotating1` flow automatically: the signer reads
which stage currently controls the account from its own node, prepares the
transaction (setting the rekey to the next stage, adding the resource
dummies and the fees), apshell checks and simulates the exact group before
anything is signed, and the signer signs after approval and a fresh read of
the chain. The key type sets the cost. Every spend carries resource dummies
to make room for its three signatures, and pays one minimum fee per transaction:

| Key type | Signature bytes, at most | Transactions per spend | Minimum fee | Stage program |
|---|---|---|---|---|
| XMSS | 4,179 | 5 | 0.005 ALGO | about 2,700 bytes |
| SLH-DSA | 5,887 | 6 | 0.006 ALGO | about 2,800 bytes |
| WOTS+C | 2,115 | 3 | 0.003 ALGO | about 2,500 bytes |

Restrictions:

- A rotating account's transaction is always sent alone; it cannot be part
  of a larger group. Any single transaction type works: payments, asset
  opt-in, transfer and opt-out, application calls, and key registration.
  Rotating accounts are designed for single-transaction use, including
  payments, asset operations, and compatible application calls. Workflows
  that put more than one user transaction in an atomic group, whether a
  second one from the same account or one from another party, run from an
  ordinary account instead. The resource dummies the signer adds around a
  spend are not user transactions.

  "Single-transaction use" is about how each action is composed, not how
  often the account acts. Every action is one transaction from the account,
  standing alone as the only user transaction in its group, and the account
  can take as many such actions as you like, one after another: opt in to an
  asset today, receive it, send some of it tomorrow, each as its own
  transaction and its own rotation. What it rules out is a single atomic
  outcome that needs two user transactions, such as a payment paired with
  the application call that consumes it, extra application calls added for
  opcode budget, or the account's transaction grouped with another party's
  in a swap or an escrow.
- Every spend rekeys the account to its next stage, so a contract that
  refuses calls carrying a rekey rejects every call from a rotating account.
  apshell simulates before anything is signed, so such a call fails without
  consuming a stage.
- Its validity window is at most 100 rounds, and it cannot close out.
- Ordinary `/plan`, `/sign` and plugin signing paths refuse the account with
  `rotating_signing_required`.
- There is no way to hand the account to another key. To leave the scheme,
  move the funds to another account.
- Rotating accounts do not support mnemonic export or import. Back them up
  with a [managed backup](USER_STORE_MGMT.md#managed-backup-with-apadmin). Native-key
  mnemonic export is a separate workflow.

Related commands:

- `rotate <account>` sends a 0-ALGO payment to itself, which only rotates.
- `rotate status [<account>]` shows the on-chain authorizer, the signer's
  view of the account (live stage, cached stages, any search running or
  stopped), alerts and notes.

When the signer cannot place the authorizer on its own, an operator can have it
search for the live stage with `apadmin rotate recover` (see Backups and
restore).

Alerts: the signer remembers the latest transaction it signed from each
account until it sees the account move past the stage that signed it. While
unlocked, it checks each rotating account after unlock and then about every
30 seconds, and raises an alert
(daemon log, `/status` warnings, the apadmin status bar and `rotate status`)
when a signed transaction expired while its stage still controls the
account. Answer the alert with `rotate <account>`. The memory is rebuilt at
unlock from the signer's audit log. Preserve that log for both release alerts
and XMSS or WOTS+C leaf-use history: losing the history can cause undetected
leaf reuse after a restart or restore. The seed cannot reconstruct it.

Two transactions signed from the same stage both rotate to the same next
stage. The first to confirm wins; the ledger rejects the second because the
account has already moved. If a send fails to submit and you resend it after
another spend went through, expect that rejection; prepare it again.

Each WOTS+C or XMSS leaf must authenticate only one distinct message. A
stage normally signs one spend, but may sign again before a rotation
confirms: for example, an expired transaction may need a repair spend
(`rotate`), or a failed submission may be rebuilt with a fresh validity
window. Each stage has 64 one-time leaves. With intact history, an identical
retry keeps its leaf and a different transaction takes an unused leaf while
one remains.

If a leaf signs two different messages, its one-time security claim is lost;
Falcon-1024 and Ed25519 remain required until the account rotates. When the
signer knows both releases, it reports reuse as a warning ("stage N has
signed more than one transaction") for as long as that stage controls the
account, even while a release is still in flight. Reuse and expired-release
warnings clear once a chain read shows the account has moved. Missing audit
history can prevent detection, so absence of a warning does not prove that
no leaf was reused.

### Rotating triple XMSS accounts

`aplane.rotating-triple-xmss.v1` uses Falcon-1024 and Ed25519 keys per
stage with RFC 8391 XMSS (`XMSS-SHA2_16_256`) as its hash-based key. One
XMSS tree of 65,536 one-time leaves serves 1,024 consecutive stages, and
each stage signs with its own 64 leaves; the stage program refuses a
signature from any other leaf. What that changes for you:

- **Creating the account takes seconds**, not an instant: the signer builds
  the first tree (about 20 seconds on four cores) before it can show the
  address. The next tree is built in the background once the account passes
  the middle of the current one, so rotations never wait for it in normal
  operation.
- **Fees are higher.** The three signatures total up to 4,179
  bytes, so every spend carries four resource dummies and pays five minimum
  fees, two more than the WOTS+C triple; a stage program is about 2,700
  bytes. The verifier's opcode budget fits the same five transactions
  because the stage accepts only signatures whose hashed message meets a
  checksum cap, which the signer satisfies by choosing the randomizer, a
  step invisible to you and to any RFC 8391 verifier.
- **Retries can use separate leaves.** With intact release history, a stage
  can release up to 64 distinct transactions, each on its own leaf, preserving
  the one-time rule. `rotate status` notes the attempt count ("attempt 2 of
  64"). The 65th distinct transaction reuses a leaf; missing history or
  independent signers sharing a seed can cause earlier reuse. The signer
  warns only about reuse it can detect. A reused leaf loses its one-time
  security claim; Falcon-1024 and Ed25519 remain required until rotation.
- **Standards.** The signature format, verifier and parameter set are RFC
  8391 XMSS. The signer manages leaf indices on a best-effort basis through
  its release memory and audit log, as described above, so it does not meet
  the RFC's requirement that an index never be reused and is not a
  conformant stateful XMSS signer in the sense of RFC 8391 or NIST SP
  800-208. The XMSS half is one of three independent hedges.

Everything else is the same: one network per account, the same restrictions,
`rotate` and `rotate status`, the operator's `apadmin rotate recover`, the
alerts, and the backup and restore rules below.

### Rotating triple WOTS+C accounts

`aplane.rotating-triple-wotsc.v1` uses a tree of 64 WOTS+C one-time keys alongside
Falcon-1024 and Ed25519, with fresh keys per stage. It's the cheapest rotating type:
3 transactions per spend (2 resource dummies), a minimum group fee of 0.003 ALGO,
and a 628-byte hash signature. Its transaction-type, rekey, close-out and validity
restrictions are the same as XMSS.

WOTS+C isn't a standard. A change to this key type would derive different accounts
from the same seed. It uses 16-byte (128-bit) hash outputs,
compared with XMSS's 32-byte outputs. Output size alone does not establish a
security level or equivalence to SLH-DSA. Falcon-1024 and Ed25519 are still
required for every spend.

With intact release history, each stage can sign 64 different transactions on
different leaves. An identical signing retry keeps its recorded leaf; a rebuilt
transaction takes an unused leaf while one remains. Exhaustion itself does not
cause refusal: the 65th different transaction reuses a leaf and is reported until
the account moves past the stage. A failed transaction doesn't cause reuse by
itself, but missing history or two signers sharing a seed can cause earlier reuse.
History can be lost through backup restore, an audit write failure followed by
restart, a damaged or deleted audit log, or an ordinary audit-restore failure. Log
rotation keeps it, since each rotation copies the live stage's releases forward,
unless two rotations running fail to copy them. The signer can't report reuse it
can't see, so don't run two signers for one account.

If a leaf has signed two different transactions, send a rotate-only spend promptly. See
[the specification](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#91-failed-transactions-and-leaf-reuse).

### Rotating triple SLH-DSA accounts

`aplane.rotating-triple-slhdsa.v1` uses SLH-DSA alongside Falcon-1024 and
Ed25519, with fresh keys per stage. Its SLH-DSA parameter set is the
SLH-DSA-SHA2-128s construction with a two-layer hypertree, sized for keys
that each sign a few messages; it is not a FIPS 205 parameter set. Its
transaction-type, rekey, close-out and validity restrictions are the same as
XMSS. It uses 6 transactions per spend (5 resource dummies), with a minimum
group fee of 0.006 ALGO. The SLH signature is 4400 bytes, split over two
arguments. The hypertree height is fixed when the signer is built; an ordinary
build compiles only at height 22, while a `-tags testmode` build at the
standard SLH-DSA-SHA2-128s height, which exists for evaluation, derives
different accounts from the same seed and needs 10 transactions.
[The evaluation record](SLHDSA_EVALUATION.md) has the measured lifecycle
costs, the lifetime-use assumptions and the review and qualification work
that remains.

SLH-DSA needs no one-time leaf tracking: retries and restored copies do not
exhaust a leaf range. The signer still reports an expired release while its
stage controls the account, and the usual rotation and recovery commands apply.
Stage derivation computes a fresh SLH root for each address actually probed.
Lookahead is capped at two stages, with at most four address derivations per
account per background pass and per request-time discovery. Increasing
`rotating.stage_horizon` cannot override this ceiling; smaller horizons are
honored.

Recovery uses a sparse cache. A matching backup hint, or an operator's
`apadmin rotate recover <address> --stage N`, lets the signer derive that stage
and its successor without rebuilding stages 0 through N-1. Without a useful
hint, discovery may need multiple bounded passes. Until the live stage is proven
from the seed and chain, signing returns `rotating_stage_unproven`; inspect
`rotate status` for progress.

Stateless signing does not mean unlimited use of one key. The documented
lifetime envelope aggregates signing across restored copies, retries, failed
or discarded attempts and successor self-tests; there is no persistent
signature counter. Ordinary rotation gives each stage a fresh key.

Enable it through apadmin's KeyType Library, or:

```sh
apadmin -d "$APSIGNER_DATA" keytype enable aplane.rotating-triple-slhdsa.v1
```

Then select it when generating a key and choose the bound network, as for
the other rotating accounts. Restart apsigner with the new binary before
looking for the new library entry.

### Backups and restore

The key file contains the seed and network binding needed to derive the
account's stages. On every signing request, the signer checks the current
authorizer against its own algod. It keeps a non-authoritative, sparse cache
of stage addresses and observations under `identities/default/stages/`.
Loaded entries are verified against the seed; a stage must also match the
chain before it can authorize a spend.

Managed backups can carry a recovery hint, not the full cache or audit log.
A matching hint lets a restored signer prepare the live stage and its successor
directly. If the hint is missing or stale, bounded discovery or an operator's
`apadmin rotate recover <address> --stage N` may be needed. Until proof succeeds,
signing returns `rotating_stage_unproven`. Use `rotate status` to inspect progress.

The cache can be removed while the signer is stopped without losing the
credential, but this loses recovery hints and may delay signing. Preserve the
audit log separately if release alerts and XMSS or WOTS+C leaf-use history must
survive recovery. `rotating.stage_horizon` in `config.yaml` (default 4096) requests
lookahead past the live stage, subject to family limits (SLH-DSA: at most two).

The background catch-up is bounded. When the signer sees an authorizer it
cannot place, neither a stage it has already derived nor another key it
holds, it searches on its own for at most `rotating.recovery_max_stages`
candidate stages (default 1024), once per account per unlock, within
`rotating.recovery_timeout` of derivation time. Discovery uses available
observations and probes gaps in the sparse cache; the budget limits work,
not the highest stage number that a hint can name.
When that budget is exhausted, `rotate status` shows a note: the authorizer
is not among the stage addresses the signer has cached, and the last search
stopped with its reason. This is the same situation as any other account
that was rekeyed to an address this signer does not hold, and the signer
treats it the same way: it is information, not an alert, and signing from
the account is refused with an explanation until it is resolved. An operator
resolves it, on the signer's own machine, in one of two ways, and the signer
recommends neither, because it cannot tell them apart:

- The account was advanced elsewhere, for example by another signer holding
  the same seed while this one was down, or the restored backup is far
  behind. `apadmin rotate recover <address>` searches further with a budget of
  the operator's choosing (`--max-stages`, default 4096), or, when it is known
  roughly how many spends the account has made,
  `apadmin rotate recover <address> --stage N` starts there: stage derivation is random access, so the
  signer derives stage N directly and compares it to the chain, probes a few
  stages either side (`--window`, default 64), and once it matches prepares
  that stage and its successor without deriving the entire earlier history. To
  find N, open the account's last confirmed spend in a block explorer that
  shows its LogicSig program: bytes 3 to 10 of the program, counting from 0,
  are the number of the stage that signed it, big-endian, and N is that number
  plus one. A wrong hint costs time, never a wrong stage: a stage is accepted
  only when its derived address equals the chain's authorizer. The search runs
  in the background; `rotate status` shows its progress, and
  `apadmin rotate recover <address> cancel` stops it.
- The account no longer belongs to this key. Once that is confirmed
  independently, `apadmin key delete` deletes the key. A failed search is never
  that confirmation.

Locking and unlocking the signer grants a fresh automatic allowance. Set
`rotating.recovery_max_stages: 0` to turn the automatic search off; operator
recovery and the search a spend request runs for itself keep working.

## YAML Templates

YAML templates define LogicSig key types. Bundled library sources live under:

```text
library/templates/*.yaml
```

Import a YAML template:

```bash
apadmin -d $APSIGNER_DATA template import library/templates/aplane.htlc.v1.yaml
```

Import encrypts the YAML into the product keystore and enables the key type
for the signer. A template must declare `valid_rekey_target` (see
[Valid rekey targets](#valid-rekey-targets)); import refuses one that does not.

New stores install no template. For an allowlist or Corridor account,
use a [preset of a plain host](#bounded-accounts). The only bundled
template is `aplane.htlc.v1`.

Generated provider-backed LogicSig keys store the final compiler-auto-salted
off-curve bytecode and its derivation marker in the `.key` file (rotating
accounts store none; see [Rotating Accounts](#rotating-accounts)). Unsalted
records have no derivation marker. Keys also
store the signing-argument schema
as `signing_args`. That schema is captured from the template/provider
`runtime_args` when the key is created. The installed template is required for
additional key creation and provenance checks, but not for signing an existing
key.

Installed template availability is not a revocation mechanism. A
self-contained LogicSig key signs from its stored bytecode and durable signing
metadata even when its template is not installed.

List installed templates:

```bash
apadmin -d $APSIGNER_DATA template list
```

Show installed template YAML:

```bash
apadmin -d $APSIGNER_DATA template show example.my_escrow.v1 --show-sensitive-template
```

The explicit flag is required because template source can contain sensitive
policy material.

Remove an installed template:

```bash
apadmin -d $APSIGNER_DATA template remove example.my_escrow.v1
```

Removal is allowed only when no product keys use that key type, and it
archives the encrypted template rather than discarding it.

The apadmin KeyType Library can also disable and re-enable installed YAML
templates. Disabling keeps the encrypted `.template` file installed but hides
the key type from discovery and generation. Like removal, disable is rejected
when keys of that type exist.

`apadmin keytype enable <key-type>` and
`apadmin keytype disable <key-type>` use the same enable/disable vocabulary for
installed YAML templates as they do for compiled providers. The implementation
handles the storage difference behind the scenes.

For the full filesystem layout and state-record transitions for disable,
enable, remove, and reload, see
[DEV_KEYTYPES.md](DEV_KEYTYPES.md) (Product Filesystem State).

## Worked Example: HTLC

`aplane.htlc.v1` is the bundled example of a generic LogicSig, and shows both kinds
of input a key type can take: creation parameters, fixed into the address when the
account is generated, and runtime arguments, supplied with each transaction.

An HTLC holds ALGO until one of two things happens. The recipient claims the whole
balance with a secret before a timeout, or the refund address reclaims it after.
It has no private key, so anyone may submit either transaction, but the destination
is fixed.

Install the template and generate an account. Make a random 32-byte secret and take
its SHA-256:

```bash
apadmin -d $APSIGNER_DATA template import library/templates/aplane.htlc.v1.yaml
SECRET_HEX=$(openssl rand -hex 32)
printf %s "$SECRET_HEX" | xxd -r -p | sha256sum
```

```text
generate aplane.htlc.v1 hash=SHA256_HEX recipient=ADDR1 refund_address=ADDR2 timeout_round=50000000
```

`hash`, `recipient`, `refund_address` and `timeout_round` are creation parameters.
Write `timeout_round` without a leading zero: TEAL reads such a number as octal, so
generation refuses it. Fund the account like any other, on one network only, because
a round number means a different time on each network:

```text
send 1 algo from alice to HTLC_ADDRESS
```

To claim, pass the secret as the `preimage` runtime argument. It must be exactly 32
bytes:

```text
close HTLC_ADDRESS to ADDR1 arg:preimage=0xSECRET_HEX
```

To refund once `timeout_round` has passed, no argument is needed:

```text
close HTLC_ADDRESS to ADDR2
```

Use `close`, not `send`. The program accepts only a payment that closes the account,
because a repeatable partial payment would let anyone burn the balance in fees.

The transaction must also fit its window. A claim must expire before `timeout_round`,
and `apshell` uses a validity window of about 1,000 rounds, so start a claim at least
that long before the timeout, and set timeouts well beyond it. An SDK client can set
a shorter window.

For a swap on one chain, use an atomic group instead. An HTLC is for swaps across
chains, where each side locks funds under the same hash and the side holding the
secret sets the longer timeout. The program takes only a 32-byte secret, the size a
Bitcoin HTLC requires. Use a new secret for every swap: once a claim is broadcast, the
secret is public. See [USER_LOGICSIG_GUIDELINES.md](USER_LOGICSIG_GUIDELINES.md) for
the security review.

## Reload Behavior

On unlock or reload, `apsigner`:

1. Reads product key type state records.
2. Skips disabled installed templates.
3. Decrypts and prepares enabled installed YAML templates without registering them.
4. Validates compiled-provider enablement records against the current binary.
5. Scans keys using stored key metadata (sized through the key type's provider if already registered, and through its base key type otherwise).
6. Registers the prepared template providers together with the scanned keys at publish.

The state records are what `apsigner` trusts. A stray encrypted `.template`
file without a matching state record is ignored on purpose.

After successful template or key type changes through `apadmin`,
the daemon reloads the product runtime.

## Warnings And Recovery

### Conflicting compiled key type record

Example:

```text
conflicting compiled key type records ignored on reload: [aplane.ed25519.v1] (re-pin each with `apadmin keytype enable <key_type>`)
```

This means the product has an enabled compiled-provider state record whose
stored fingerprint is not the current provider fingerprint, byte for byte: a
provider-definition (behavior) change, or a fingerprint from another
fingerprint format version. The fingerprint is behavior-only, so a pure rename
of a key type, family, or base key type does not trigger this.

Refresh the enablement record:

```bash
apadmin -d $APSIGNER_DATA keytype enable aplane.ed25519.v1
```

This updates the state-record fingerprint. It does not rewrite existing key
files.

### Invalid or externally edited YAML template

Reload rejects templates whose encrypted YAML no longer matches the
fingerprint stored in the state record, byte for byte: a changed behavior or
`valid_rekey_target` declaration, or a stored fingerprint from another
fingerprint format version. This is a content defect; see
[Repairing a template record](#repairing-a-template-record).

Do not edit installed `.template` files in place.

A disabled template's record is not checked against its template until you
enable it: a reload compares only an enabled record's fingerprint. An enable
whose record no longer matches the stored template is refused with nothing
changed, and names the fingerprint each holds. The offline repair does not
see such a record. Import the template again from a file you trust with
`apadmin template import`, which pins the record to that file's definition
and enables it; if the file's definition differs from the stored template,
remove the template with `apadmin template remove` first.

### State record without template file

Reload reports this as an orphaned installed template, also a content defect;
see [Repairing a template record](#repairing-a-template-record).

### Repairing a template record

A template record defect is an externally edited record (its fingerprint is
not the one its encrypted template computes) or an orphaned record (a record,
enabled or disabled, whose template file is missing). Found at unlock, it fails
the selected generation's validation: unlock reports `recovery_blocked` and
the signer stays in recovery. `apadmin template import` needs an unlocked
signer, and a backup restore keeps the same record, so neither repairs it
there.

Stop `apsigner`, then preview the defects:

```bash
apstore -d $APSIGNER_DATA template repair
```

The preview lists each defective key type with its defect, the actions it
allows, and the number of keys of that type. For an external edit it also
shows the fingerprint the record pins and the one its stored template
computes, and states how many of the keys were created from the stored
template and how many from another definition. Healthy templates are not
listed and cannot be named.

Each defect takes one of two actions, and the preview recommends neither for
an external edit:

- **`repin`**, for an external edit only: rewrite the record's fingerprint to
  the one the stored template computes, keeping its state and activation time.
  The stored template is encrypted for its key type under the current
  passphrase term, so another key type's template does not open in its place.
  That binding is to the key type and the term, not to the generation or the
  definition: an earlier definition of the same key type, from a prior
  generation or the deleted archive, opens as well, and a repin would pin it.
  Keys whose recorded fingerprint differs read `conflict` afterwards.
- **`drop`**, for any defect and the only action for an orphaned record:
  delete the record. An externally edited template is also moved to
  `deleted/keytypes/`, as `apadmin template remove` moves it. Keys of the type
  keep signing from their stored metadata, but no new key of the type can be
  created until the template is imported again.

The key files are authenticated and the record is not, so the keys are the
evidence. Keys created from the stored template point at the record as what
changed; keys created from another definition point at the template. Repin
only if you know why the record and the template differ, for example after a
fingerprint-format change. Otherwise drop the record, start `apsigner`, and
import the template again from a file you trust with `apadmin template
import`, which pins only the definition that file holds.

Name every defect in one run, each under one verb. Without `--confirm` the
command previews the repair and changes nothing:

```bash
apstore -d $APSIGNER_DATA template repair repin example.escrow.v1 drop example.retired.v1
apstore -d $APSIGNER_DATA template repair repin example.escrow.v1 drop example.retired.v1 --confirm
```

With no signer running, nothing else reconciles the generation store, so a
repair with `--confirm` first does what an unlock of a locked signer does: it quarantines a
generation an earlier mint published but never committed, and discards
staging residue, such as what an interrupted repair leaves, and says what it
moved. The preview says when that is pending. It reads the generation as it
stands and writes nothing: damage about a crash-residue file is labelled as
residue a `--confirm` run discards first, not as damage. Residue can hide
other damage from the preview, so the `--confirm` run classifies the
generation again after it reconciles, and refuses if the defects it finds no
longer match those named or anything else is damaged. A retry after a failed
or interrupted repair therefore needs nothing else.

The repair commits a new generation (operation `template-repair`) whose parent
is the damaged generation, which is kept, sealed, until generation pruning;
`apadmin restore rollback` does not return to it. Key files are never touched. Start and unlock `apsigner` afterwards; it unlocks normally.

The repair is refused, and changes nothing but what reconciliation moved, for
a key type that is not a template record defect, a re-pin of a record with no
template file, or a defect left unnamed. It is also refused for damage it does
not repair, and the preview names it:

- **Damage unlock also refuses**, such as a malformed key file, an unreadable
  template, or a damaged policy or node-role sidecar: the repair would not let
  the signer unlock. Repair that damage first, or move the store aside and
  rebuild it from a backup archive with `apstore rebuild` (see
  [Rebuild an Absent Keystore](USER_STORE_MGMT.md#rebuild-an-absent-keystore)).
  A rebuilt store has the archive's credentials and per-key policies but no
  templates or key type state, so import the templates again after the first
  unlock.
- **Damage only a commit refuses**, which unlock never reads. The preview
  gives the step for each:
  - a deleted-archive member that does not verify: start `apsigner`, which
    unlocks into recovery, remove it with `apadmin archive prune --confirm
    <deleted/path>` (an archived policy document together with its sidecar),
    stop `apsigner`, and repair again;
  - a file in the deleted archive that is no member, which archive prune
    cannot remove: with `apsigner` stopped, move it out of the store's
    `deleted/` directory;
  - a parent generation that has lost its seal: with `apsigner` stopped,
    restore it from the same snapshot as the rest of the store, or move it
    out of the store;
  - a generation too large for any successor: prune deleted-archive members
    in recovery as above until it fits, or, if the keys alone are over the
    limit, rebuild from a backup with `apstore rebuild --address` for the keys
    to keep, since a signer in recovery cannot delete keys;
  - more cosigner credentials than any commit accepts: rebuild with
    `apstore rebuild --address` for the credentials to keep;
  - a source token file of a key the node does not hold: with `apsigner`
    stopped, remove it with `apstore source token discard <selector>`.

While the signer is unlocked, a reload after an install or after a change to
the store's files can also find a defect without leaving the signer. A
reimport repairs it there as well: the import writes the template file and
rewrites its record with the current fingerprint.

```bash
apadmin -d $APSIGNER_DATA template import path/to/template.yaml
```

## Compatibility Rules

`key_type` names are compatibility boundaries. Do not redefine an existing key
type in place, its `valid_rekey_target` included. Use versioned names such as:

```text
example.my_escrow.v1
example.my_escrow.v2
```

For APlane-defined key types, the standard format is:

```text
publisher.family.vN
```

For example:

```text
aplane.falcon1024.v1
aplane.ed25519.v1
aplane.htlc.v1
```

The protocol-native key types are `native.<scheme>` instead, with no version:
`native.ed25519` and `native.falcon1024`.

Use the full canonical key type in command input. On disk, in backups, in
policy files, in IPC/HTTP JSON, in SDK-facing fields, and in UI display, the key
type remains canonical.

Existing key files keep their own stored LogicSig bytecode, derivation metadata,
and signing metadata. Enabling, disabling, importing, or removing a
key type controls subsequent discovery and generation; it does not rewrite
existing key files.
