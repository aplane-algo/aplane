# Signer Policy

Signer policy is the product-scoped safety layer that decides whether a
signing request should be rejected, forced through operator review, explicitly
approved, or left to the operator default.

## One Default, A File Per Key When Needed

Every node holds one default policy, `default.json`. It is the rulebook for
every key the node holds that has no policy of its own. A key that needs
different rules gets its own file, `policies/<key>.json`, and that file
replaces the default for that key wholesale: nothing is inherited, every field
is written out, and a change to the default no longer reaches the key. A key
without a file follows the default, including every later change to it.

Both node roles use the same document format and the same rules; they differ
in what a key is and in what the role may express:

- **On a signer node, a key is a signing address.** The default governs every
  key the node holds, whatever its type, including the spending key's side of a
  cosigned (cosigner-backed) account. Generating or importing a key adds it to the default's
  set; nothing is written per key until you give the key a file of its own.
- **On a cosigner node, a key is a cosigner witness, selected by its Witness
  Key ID.** A cosigner key's policy governs every cosigned account composed with
  that witness. This set is virtual: the cosigner does not hold
  those accounts and cannot list them. Any signer holding the key's public
  reference can compose new accounts with it, and the cosigner learns of one
  when a request for it arrives. Routes with `sources: ["*"]` accept every such
  account; routes naming addresses or sets pin the document to accounts the
  operator has agreed to witness for.

A cosigned account is governed on both nodes at once, and a transfer must be
allowed by both: the signer's policy for the account and the cosigner's policy
for the witness. The stricter document decides. The aPlane client asks the
signer first, so a rejection reported as a signer error means the signer's
policy said no and the cosigner was not consulted.

### Where policy lives

Policy is a set of v1 JSON documents stored beside the product keys in the
selected store generation:

```text
identities/default/generations/<selected-generation>/default.json
identities/default/generations/<selected-generation>/default.json.hmac
identities/default/generations/<selected-generation>/policies/<key>.json
identities/default/generations/<selected-generation>/policies/<key>.json.hmac
identities/default/generations/<selected-generation>/deleted/policies/   # files of deleted keys
```

`<key>` is the signing address on a signer node and the Witness Key ID on a
cosigner node. Each `.hmac` sidecar authenticates the exact document bytes. A
missing or mismatched sidecar, a document that does not decode, or a
generation with no `default.json` makes the node refuse to load rather than
silently loading something else. Deleting a key archives its file under
`deleted/policies/`; a key's file travels with the key in backups.

The document format, field types, and acceptance rules are specified in
[ARCH_POLICY.md](ARCH_POLICY.md#the-boundary); the machine-readable schema is
[`pkg/policyschema/policy.v1.schema.json`](../pkg/policyschema/policy.v1.schema.json).

### The shipped signer default

`apstore initialize` and `apstore rebuild` seed `default.json` from the
shipped default for the node role. On a signer node that is:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "default",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": false,
  "reject_asset_close": false,
  "reject_clawback": false,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "0",
  "transaction_types": { "*": "allow" },
  "transfer_policy": {
    "on_no_route": "operator_default",
    "close_on_no_route": "operator_default",
    "clawback_on_no_route": "operator_default",
    "routes": [
      {
        "id": "self-transfer",
        "description": "Any account may send any asset to itself",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["self"]
      }
    ]
  }
}
```

A key with no file therefore rejects a rekey to an address this node does not
hold, forces operator review of anything warning analysis flags (a rekey, an
ALGO or ASA close-out, a clawback, an application delete, clear-state, or
update, an asset reconfigure, destroy, freeze, or unfreeze, a payment of ALGO
to the zero address, or a fee above 1 ALGO), and leaves everything else to the
operator default. Every transaction
type is allowed through, there is no fee cap, and a transfer that matches no
route is neither rejected nor reviewed by routing: with `user_auto_approve:
false` the operator is asked, with `user_auto_approve: true` it is signed.
Tighten the default before turning the operator switch on, or give the keys
that matter files of their own.

### The shipped cosigner default

A cosigner node's shipped default denies everything:

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "default",
  "reject_close_remainder": false,
  "reject_asset_close": false,
  "reject_clawback": false,
  "reject_rekey": true,
  "max_fee_microalgos": "0",
  "transaction_types": { "*": "reject" },
  "transfer_policy": {
    "routes": []
  }
}
```

A cosigner key with no file signs nothing. Cosigner policy has only two
outcomes, reject or sign, so the default cannot defer to an operator; giving a
cosigner key a file is the act of saying what it may witness.

A cosigner is driven entirely by that file, and the file can be as open as
you want it:

- `transaction_types` may allow any type, `"*"` included. Routes govern `pay`
  and `axfer`. Any other type you allow is signed on its type alone, for any
  account composed with the key, within the document's other rules such as the
  fee cap.
- `rekey_policy` may use `"*"` as a sender or a target, and `"self"` as a
  target, which allows a rekey back to the account's own address.
  `{"sender": "*", "targets": ["*"]}` co-signs any rekey that is a zero-amount
  payment to self, the only rekey shape a cosigner signs; `pay` must be
  allowed for it to pass.
- A route may set `allow_close` with a `"*"` destination, which lets any
  matching account be closed out to any address. A close-out moves the whole
  balance, and the route's amount limits don't bound it.

`check` and `apply` print an advisory for each of these, saying what the
choice means. They never refuse it. The one thing no policy can allow is a
`keyreg` with nonparticipation.

### Cosigner presets

To give a cosigner key (or the cosigner default) rules without writing routes
from nothing, start from a preset: a named starting document for one common
intent. A preset is only starting text. It goes through the same `check`,
`diff`, and `apply` as any other document, and the diff shows exactly what it
opens compared with what governs the key now.

| Preset | Allows | You set |
|--------|--------|---------|
| `deny-all` | Nothing | |
| `rekey-guard` | Rekeying any account to the addresses in `@rekey_targets`; no spend | the addresses: `@rekey_targets` starts empty, and until you add one every rekey is refused |
| `self-only` | Any account sending any asset to itself (ASA opt-ins, self-payments) | |
| `listed-destinations` | Any account sending any asset to the addresses in `@destinations` | the addresses: `@destinations` starts empty, and until you add one every transfer is refused |
| `capped-any` | Any transfer anywhere, refusing an ALGO transfer above the cap on a capped network | the cap, 100 ALGO on mainnet as shipped; add other networks yourself |
| `any-transfer` | Any transfer anywhere; no spend protection, for testing | |

Every preset refuses close-outs, clawbacks, and every transaction type other
than payments and asset transfers, and caps the fee at 0.01 ALGO; edit the
document to change any of that. Every preset but `rekey-guard` refuses every
rekey. Every preset can be applied as it stands.

`rekey-guard` is for an account whose cosigner guards only rekeys
(`cosigner_scope: rekey_only`, such as the Guarded Allowlist key type preset).
Its spends never ask the cosigner, so the preset cosigns no spend; it cosigns
a rekey only to an address you add to `@rekey_targets`. A rekey to an address
on the account's own rekey-to list never asks the cosigner, so it doesn't
need listing. Setting `"reject_rekey": false` alone, as in any other preset,
still refuses every rekey: the cosigner also needs a `rekey_policy` edge, which
`rekey-guard` supplies.

```bash
apadmin policy template --list-presets
apadmin policy template --preset listed-destinations --key <WitnessKeyID> > key.json
```

`--preset` needs no node and no passphrase. In the apadmin TUI, Policy
Defaults (`p`) lists the presets: enter shows a preset's text and `x` its
plain-language explanation. Pressing `e` on the node default there, or `p`
on a cosigner key's Key Details, first asks for the starting text: the
current document, or one of the presets, built-in or the node's own. A
preset chosen for a key with a policy of its own replaces that policy once
you review and apply it.

### Signer presets

A signer key has presets too, stricter starting points than the shipped
signer default (which allows every transaction type and leaves routing
misses to the operator default). They share three names with the cosigner
presets but not their meaning, so the command line takes `--role signer` to
select them; without `--role`, `--preset` and `--list-presets` mean the
cosigner presets, as before.

| Preset | Allows | You set |
|--------|--------|---------|
| `deny-all` | Nothing: every transaction is rejected | |
| `self-only` | Payments and asset transfers to the sender itself (ASA opt-ins, self-payments, nonzero ones too) | |
| `listed-destinations` | Payments and asset transfers to the addresses in `@destinations`; an ASA opt-in passes only if the sender is listed | the addresses: `@destinations` starts empty, and until you add one every transfer is rejected |
| `transfers-only` | Payments and asset transfers to any address; amounts are not capped | |

Every signer preset rejects every other transaction type (application calls,
asset configuration and freezes, key registration), close-outs, clawbacks
and routing misses; rejects rekeys to an address this node does not hold;
sends warnings to review; and leaves self no-op auto-approval off. What the
presets do not do:

- **They do not approve anything.** A permitted transaction goes to the
  Operator Default (or to review, when a warning asks for it), so it follows
  User Auto-Approve: with it off, you approve each one; with it on, nothing
  asks. No preset changes that setting.
- **They do not forbid rekeys.** A rekey to another key this signer holds can
  still be allowed, and that key's own policy then governs the account. A
  preset limits destinations and transaction types; it is not a custody
  boundary.
- **They do not cap amounts.** Only the fee is capped, at 0.08 ALGO per
  transaction. That stops a client burning the balance in fees on transfers
  the routes allow. It covers a full group of 16 payments or asset
  transfers at the minimum fee, every member at its most expensive
  authorization (a Falcon-delegated LogicSig at the largest program size)
  with the largest note allowed (76,916 microAlgos). It does not cover a group that
  pools other transactions' fees onto this key's, such as an app call
  paying for its inner transactions, or fees under network congestion:
  raise `max_fee_microalgos` for those.
- **They do not inherit.** A preset for one key replaces the node default for
  that key, and may be looser than it.

Routes match the transaction's sender, so `sources: ["*"]` also covers
accounts rekeyed to the key.

```bash
apadmin policy template --role signer --list-presets
apadmin policy template --role signer --preset listed-destinations --key <ADDRESS> > key.json
```

In the apadmin TUI, `e` on the signer default in Policy Defaults, or `p` on
a key's Key Details, offers the same choice of starting text as on a
cosigner.

### Your own presets

A node can keep presets of its own: policies you saved as starting text,
beside the built-in ones. Like a built-in preset, one is only where a policy
starts. Applying it gives the key, or the node default, a full copy, so
editing or deleting the preset later never changes a policy that started
from it.

```bash
apadmin policy export > ops.json            # or write one from a template
apadmin policy preset save ops ops.json     # save it as the preset "ops"
apadmin policy preset list                  # the node's own presets
apadmin policy preset show ops > ops.json   # write one out to edit
apadmin policy preset save --replace ops ops.json
apadmin policy preset delete ops
apadmin policy preset clear                 # delete them all
```

A preset is saved as the node default, so the file's `"key"` must be
`"default"`; to save a key's own policy, change its `"key"` first. The
document must be a valid default for the node's role. What the node would
refuse to apply today, such as a network it does not know, is a warning and
does not stop the save, since the policy you start from it is checked again
when you apply it. A name is lowercase letters, digits, `-` and `_`, and
cannot be a built-in preset's. A node holds at most 32 presets, each at most
256 KiB, and all of them at most 1 MiB as the node stores them (about three
of the largest).

`save` without `--replace` refuses a name that is taken. `--replace` reads
the preset again just before it saves and replaces only that, so it cannot
overwrite a change made in the moment between; it does not know what you
read earlier with `show`, so a change someone made since then is replaced.
Saving the document a preset already holds changes nothing. Presets need a
running, unlocked signer; `apadmin policy rescue` has none. They are not part
of the node's policy, so saving one changes no `policy_set_sha256` and never
interrupts a review in progress. Backups do not carry them. A release that
changes the policy format lists a preset that no longer decodes as invalid;
delete it or save a new one.

In the apadmin TUI, Policy Defaults (`p`) lists the node's presets under
"Node presets", after the built-in ones: enter shows one, `x` there explains
it, `e` edits it and `d` deletes it. `n` starts a new preset from the row it
is pressed on, or from anything else it lists: the node default, a built-in
or node preset, or a key's own policy, which becomes a default. Edit it,
then press `s` (or `ctrl+s`) to save; a new preset asks for its name first.
Editing the node default or a key's policy offers the node's presets after
the built-in ones.

If the presets file itself is damaged, so it no longer authenticates, every
other preset command fails, and so does a passphrase change, which signs the
file again; refused, the change leaves the signer locked, as any refused
passphrase change does. No other change reads the presets. `apadmin policy
preset clear`, on the unlocked signer, deletes every preset without reading
them and repairs it.

### When to give a key its own file

Keep keys on the default while one rulebook fits them all: the default is
reviewed once, and every key added later is covered without a policy change.
Give a key a file when its rules differ in kind, not only in degree:

- a treasury key whose transfers are an allowlist with `on_no_route: reject`
  while the other keys stay on the operator default,
- a key that may never sign application calls or key registrations,
- a key with a tighter fee cap or an earlier review threshold,
- on a cosigner node, every witness that is meant to sign at all.

A key file is a complete document, so a shared address or asset set is copied
into every file that uses it; `apply` takes several files in one commit and
`diff` shows each, which keeps the copies reviewable. A node holds at most
8,192 key files.

### Key registrations from a bounded account

A bounded account whose bounds include `keyreg` (a `bounded3` account, as every
account made from apadmin's presets is) can go
online, rotate its participation keys and go offline. The shipped default
signer policy lets such a registration through to the operator default, but
the signer presets reject `keyreg` and cap fees at 0.08 ALGO, and every
shipped cosigner policy rejects it. An incentive-eligible registration pays
2,000,000 microAlgos, with the fee of the account's spend path on top, which
the signer adds.

Where a shipped policy stands in the way, give the key a document of its own
that allows `keyreg` and caps fees high enough for an eligible registration:
on the signer, the account's address; on a cosigner node, the Witness Key ID
of its cosigner, when spends need the cosigner. A cosigner under
`cosigner_scope: rekey_only` is never asked to sign a key registration.

```json
  "max_fee_microalgos": "2010000",
  "transaction_types": { "*": "reject", "pay": "allow", "axfer": "allow", "keyreg": "allow" },
```

The account's `keyreg_max_fee`, if it has one, is a sound cap: the program
refuses any registration above it anyway. Know what the recipe also changes:

- **The cap covers every type.** `max_fee_microalgos` is one cap for the
  whole document, so the account's transfers may now carry fees up to it too.
  An account generated with `max_fee` still has its transfers capped by its
  own program; one without has nothing else capping their fees at the signer.
  For a tight cap on transfers, set `max_fee` when the account is generated.
- **The registration is still reviewed on the signer.** Its fee is above
  1 ALGO, which is a warning, so under `always_review_warnings` (on in the
  shipped default and the presets) the operator is asked unless User
  Auto-Approve is on.
- **A cosigner signs on the type alone.** With `keyreg` allowed, the
  cosigner signs a key registration for any account composed with the key,
  within the document's fee cap, and asks no one.

## What Policy Controls

Policy applies after request planning has identified the transactions this
signer controls. It is separate from:

- authentication and authorization, which decide who may ask for signing,
- key unlock state, which decides whether signing keys are usable,
- `user_auto_approve`, which satisfies review requirements without a prompt
  and approves unmatched requests, but cannot override a rejection,
- app-call inner transaction behavior, which is not inspected by transfer
  routing.

Policy verdicts are ordered conservatively:

```text
Always Deny > Always Review > Always Approve > Operator Default
```

This means a reject rule cannot be approved through an operator prompt, and a
review rule blocks matching policy auto-approval rules. With
`user_auto_approve:true`, review requirements are satisfied automatically,
so no connected apadmin is needed. Hard rejection rules still apply. Nothing
is displayed on that path, so transaction types the approval screen cannot
show (state proof, heartbeat) sign as well; reject them by type for a key an
agent drives if it must never issue them. Within Always Deny and Always Review, the `transaction_types` verdict is
evaluated first: a rejected type never reaches the other rules, and the
rejection names the type. A spending-key, cosigned or listed rekey of a bounded
account always needs review (rule id `host_rekey_requires_review`), ahead of
every approval rule; User Auto-Approve satisfies it.

The policy for a request is resolved per signing key from one snapshot taken
when the request's signing service is built: the key's own file if it has one,
otherwise the default. A policy reload never changes a request already in
flight, and a key whose policy cannot be resolved fails closed.

## Editing Policy

Write or edit a policy file outside the node, review it with
`apadmin policy check FILE`, then install it with `apadmin policy apply FILE`.
While `apsigner` is stopped, use the `apadmin policy rescue` forms instead.

`apadmin policy` connects through authenticated local admin IPC, follows the
daemon's node role, unlocks the product when required, and never needs
filesystem access to the private signer store.

```bash
apadmin policy status
apadmin policy export > default.json
apadmin policy export --key <key> > key.json
apadmin policy export --all ~/policy-export   # every document, with the node's context
apadmin policy check default.json key.json
apadmin policy apply default.json key.json
apadmin policy apply - < default.json
```

Each file is one document and names what it is in its `key` field:
`"default"` for the node default, or the key it governs. `apply` replaces the
listed documents and leaves every other key's document unchanged.

### Exporting the whole policy

`apadmin policy export --all DIR` writes every active document, exactly as
stored, into the new or empty directory `DIR`: the default as `default.json`
and each key's own document as `<key>.json`, mode 0600. It also writes the
node's policy context to `DIR/.appolicy/node.json`: its role, the networks it
maps, its ASA set, and the digests of the documents it held. A cosigner
export also records, for every key with a token (one that follows the
default included) and for the default, the names of the sources it has a
token for; never a token. It reads them with the session's `policy.update`;
without it, or when the node will not say, the export records none and says
so. `appolicy` uses
that file to check the documents against this node rather than against the
built-in tables (see [Checking policy files offline](#checking-policy-files-offline-with-appolicy)).
The export reads every document from one state of the node and writes
nothing if the policy or its context changes while it is being read; run it
again. An export that fails part way leaves a marker in `.appolicy`, and
`appolicy` and `apadmin` refuse its files until you export again into a new
directory.

Reviews show each ASA threshold in the node's terms: an asset in the
node's ASA set as display units with its base units, decimals, asset ID and
network, for example `2.5 USDC (2500000 base units; 6 decimals, asset
31566704 on mainnet)`, and any other asset in base units only.

When `check`, `diff` or `apply` is given files from an export, it first
compares the node with the export. If the node's policy, ASA set or network
map changed since, it stops before showing any review:

```text
apadmin: the export DIR/.appolicy/node.json (taken 2026-11-01T12:00:00Z) is stale: the node's policy changed since; export again and carry your edits over (policy_export_stale)
```

The old export does not track what changed, so apadmin cannot tell whether
your edits still fit the node. There are two ways on:

- **Export again.** Export into a new directory and carry your edits over.
  Each file is a complete document, so carrying an edited file over means
  copying it into the new export in place of the fresh copy. If the same
  document also changed on the node since the old export, merge the two by
  hand.
- **Review against the node as it is now.** `--no-node-context` skips the
  export comparison:

  ```bash
  apadmin policy diff --no-node-context DIR/<key>.json
  apadmin policy apply --no-node-context DIR/<key>.json
  ```

  `diff` and `apply` always compare a file with the document that governs
  its key now, not with the export, so the review shows exactly what the
  apply changes on the live node. Apply when the review shows only your
  edits. If it shows a change you did not make, the file would undo a change
  made on the node since the export; export again instead.

After any successful apply, an export taken before it is stale, including
the rest of the same export. Applying several files from one export in one
command keeps them together. Files from two exports, or from an export and
elsewhere, are refused in one command. `--node-context FILE` names the
context to compare instead of the one beside the files.

A file is from an export when its directory holds `.appolicy/`. Files
elsewhere (and stdin) are applied as before, and apadmin notes that there is
no export baseline to compare. Either way, the node still checks the review
against its state at commit: an apply is refused if anything the review saw
changed before it is committed.

To start a file for a key, write out the node's current default with the key
filled in and edit it:

```bash
apadmin policy template --key <key> > key.json
apadmin policy template > default.json
```

The template carries a `//` comment saying what it is and that every field is
required; a template applied unchanged gives the key exactly the rules it was
already following. Policy files may carry `//` and `/* */` comments anywhere
outside strings. `apadmin` removes them before the document reaches the node,
so `apadmin policy export` returns the stored document without them; keep the
commented file if you want the notes. `apstore policy check` and `sign` read
documents already in the store, which must be plain JSON.

`apadmin policy template --embedded signer|cosigner [--key K]` writes the
shipped default for that role instead of the node's own, and
`apadmin policy template [--role signer|cosigner] --preset NAME [--key K]`
writes a [cosigner preset](#cosigner-presets), or with `--role signer` a
[signer preset](#signer-presets). These, with `--list-presets`, are the
forms that need no node and no passphrase, for writing policy on a machine
that has no store.

The apadmin TUI can also load one policy file: open Policy Defaults (`p`), press `a`,
and enter the file path, or press `ctrl+o` to browse for it. The browser
starts in your newest `~/policy-export-*` directory and lists `.json` files.
The TUI checks the file, shows the same diff as `apadmin policy diff`, and
applies it only after you press `y`. The file's `"key"` field names the
document, and the TUI refuses a file for a key the node does not hold; generate or import the key first. The path must name a
regular file, not a symlink. A file from an export is compared with the node
as `apadmin policy apply` does: the TUI refuses an unfinished export, and a
stale one before the review. The TUI has no `--no-node-context`. To load a
file from a stale export, export again, or copy the file into a directory
that has no `.appolicy/` and load the copy. The TUI then reviews the copy
against the node as it is now, the same as `--no-node-context`. Apply it only
when the review shows just your edits (see
[Exporting the whole policy](#exporting-the-whole-policy)). The TUI does not
remove documents or take several files at once; `apadmin policy` covers
those.

To take a copy of the node's current policy, open Policy Defaults (`p`) and press
`x`. The TUI writes the same export as `apadmin policy export --all`, into a
new or empty directory (the prompt suggests `~/policy-export-<time>`): the
node default as `default.json`, each key's own document as `<key>.json`, and
the node's context as `.appolicy/node.json`; `ctrl+o` browses for where to
create it. It refuses a directory that already holds files, and it writes
nothing if the policy or its context changed while the documents were being
read; refresh and export again. The files can be checked and explained
offline with `appolicy`, edited in any text editor, and installed again with
`apadmin policy apply`.

### Editing a policy in apadmin

Policy Defaults (`p` on the key list) shows what keys start from: the node
default, which governs every key without a policy of its own, then the
role's built-in presets and the node's own, then any stored file for a key
the node no longer holds
("Policies for keys not held"). Below the list, the selected row shows its
status in full and its document's size, SHA-256, and applied time, or a
preset's summary in full. Enter opens a document or a preset, and `x` there
switches between its text and its plain-language explanation.

To change the node default without a file, select it and press `e`. To
change one key's policy, press `p` on its Key Details screen (an account key
on a signer node, a cosigner key on a cosigner node); the key list marks
each key that has a policy of its own with "own policy". The document opens
in the editor. Edit it, then press `s` (or `ctrl+s`): apadmin checks the
document, shows the same diff as a file load, and applies it only after you
press `y`. Nothing is stored before that. Leaving the editor, or applying,
returns you to where you opened it.

The editor has two views of the one document, and `ctrl+g` switches between
them:

- **The form**, where it opens. The document is an outline (summary, guards,
  fee cap, transaction types, limits, sets, transfers, routes) beside a form
  of the selected section's fields, with every problem shown on the field it
  concerns, checked as you edit against this node's networks and ASA set.
  Fields the document lacks are marked missing, optional fields that are not
  set are shown so they can be set, and members the format does not define
  are listed under "Other fields", so nothing in the document is hidden.
  - **Reading:** `tab` moves between the outline and the form, `v` shows a
    field in full, `]` and `[` jump between problems, `p` lists them, `x`
    explains the document, and `?` lists every key.
  - **Editing:** enter edits the selected field and space toggles a yes/no
    one. Choices offer only what the node's role allows; amounts are typed
    in display units when the asset's decimals are known (the editor shows
    them and where they came from) and stored in base units; address lists
    are checked as you type, and tab inserts a suggestion the field accepts
    (`*`, `self`, a set of the right kind, a network, or an address or asset
    the document already uses). An asset is typed by its ID, bare
    (`31566704`) or as `asa:31566704`, and stored as `asa:<id>`. A new
    limit's asset can also be named, as in `mainnet usdc`: the unit name or
    name of an asset in this node's ASA set on that network, ignoring case
    in ASCII letters only, the built-in assets first and only then those you
    confirmed with `apadmin asa add`. A name is ASCII letters, digits, `.`,
    `_` and `-`; a name two such assets share is refused, and so is a name
    with any other character: type the ID. `algo`, in any case, is always
    the native coin.
    Before you press enter, the editor shows what the ID is on the field's
    network and whether this node's ASA set has it. `a` adds to a section (a route, a
    set, a member, a limit, a transaction type, a rekey edge, or a starting
    value for a missing or broken part). An address set, each network's list
    in one, and blocked destinations (once the document has the field; `a`
    on Blocked destinations adds the first) each start with a row naming the
    list and counting its addresses: enter there adds an address to that
    list, and `d` there removes the list. `C` copies the selected route,
    address or rekey edge, `d` removes the selected field or route, and `u`
    and `ctrl+r` undo and redo. The format, role and key cannot be changed:
    the editor changes this one document.
  - **Trying:** `t` opens a form to try a transaction against the document as
    edited, with the same answer and assumptions as `appolicy try`; on a
    signer key's own document the sender starts as that key. On a document
    with external checks the form ends with Answers: `check-id=FILE` pairs
    separated by spaces, as `--answer` takes them. Enter tries it.
  - While the document has an error, the line under the form starts with
    "does not pass check"; warnings alone do not set it.
- **The JSON view** is the document's JSON as text, for pasting or for
  editing it whole. `ctrl+g` takes it back to the form, as one edit that `u`
  undoes there. JSON that does not parse, or that changes the `"key"` or
  `"role"` field, stays in the JSON view with the reason, so you can fix it
  where you changed it.

- **A key on the default opens on the default.** Selecting a key that has no
  file of its own opens the editor on the node default with the key filled in,
  marked "No policy of its own yet". Applying it, changed or not, gives the key
  its own policy. Any other document opens as stored.
- **Presets.** `e` on the default or on any key first asks what to start
  from: the document it would open on anyway, one of the role's presets
  ([cosigner](#cosigner-presets), [signer](#signer-presets)), or one of the
  node's own ([Your own presets](#your-own-presets)). For a key that
  has its own policy, a preset resets it: the review shows what changes from
  the key's current policy, and applying replaces it.
- **Comments.** The JSON view takes `//` and `/* */` comments outside
  strings. They are removed when the document goes back to the form, which
  says so, and before the document reaches the node, so they never appear in
  the stored document. A syntax error is still reported at the line and
  column of the text as you see it.
- **Errors keep your edits.** If the node rejects the document, its problems
  stay until the next check: on their fields in the form, and listed under
  the text in the JSON view. Pressing `n` in the review, or leaving a failed
  apply, returns to the view you checked from with your edits as you left
  them.
- **Leaving.** `esc` closes the editor (in the form, `esc` in a section's
  fields first returns to the outline). If the document changed, it asks
  once before discarding; a change of layout alone is not a change.
- **Pasting.** Use your terminal's paste (for example `ctrl+shift+v` or
  `cmd+v`) in the JSON view. `ctrl+v` there does nothing.
- **Very large policies.** A document of more than 10,000 lines of JSON can
  be edited in the form but not in the JSON view; to edit one as text, export
  it with `apadmin policy export`, edit the file, and load it with `a`.
- **One document at a time.** The `"key"` field must stay the document you
  opened; to set another key's policy, load a file or open that key.

Editing in apadmin uses the session you are already logged in to. Unlike the
batch `apadmin policy` commands, it does not take over from a running apadmin
or lock the node when it finishes.

`apadmin policy` requires a verb:

| Verb | Meaning |
|------|---------|
| `status` | List the node's default policy and each held key's coverage, with size, SHA-256, and applied time per document, and the `policy_set_sha256` of the whole set |
| `export [--key K]` | Write one document to stdout exactly as stored: the node default, or key K's own policy |
| `check FILE...` | Validate files against the node without writing; `-` reads one file from stdin |
| `diff FILE...` | Describe how the files differ from the policy that governs each key now, marking each change tightened, loosened, or changed |
| `apply FILE...` | Check, show the diff, ask for confirmation, then replace the documents in one commit; `-` reads one file from stdin |
| `remove K...` | Show the diff, ask for confirmation, then delete the keys' own policies; the keys follow the node default. The default cannot be removed |
| `template [--key K]` | Write the node's current default policy as the starting document for key K, or annotated as the default itself |
| `template --embedded signer\|cosigner [--key K]` | Write the shipped default for that role instead; needs no node and no passphrase |
| `template [--role signer\|cosigner] --preset NAME [--key K]` | Write a preset instead (cosigner without `--role`); needs no node and no passphrase |
| `template [--role signer\|cosigner] --list-presets` | List the presets for the role (cosigner without `--role`) |

`check`, `diff` and `apply` also take `--node-context FILE`, to compare the
node with that export context instead of the one beside the files, and
`--no-node-context`, to compare it with none; see
[Exporting the whole policy](#exporting-the-whole-policy).

`apply` and `remove` ask "Apply these changes?" on the terminal. Pass `--yes`
to skip the question in scripts; without a terminal and without `--yes` they
refuse. Reformatting a file changes nothing, so applying it reports
`policy unchanged`. The other verbs are noninteractive.

`status` prints one line per document and one per held key:

```text
signer policy
  default       sha256 3f1c9b...  812 bytes  applied 2026-10-14T09:12:40Z
keys (3)
  CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM  own policy    sha256 9a7e02...  1431 bytes  applied 2026-10-14T10:03:11Z
  EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI  default
  GMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZ6LH5CFA  key not held  sha256 c41d77...  980 bytes  applied 2026-09-30T16:20:05Z
policy_set_sha256 7d2a4e...
```

`own policy` is a key governed by its own file, `default` a key following the
node default, and `key not held` a stored file whose key this node does not
hold (for example after the key was deleted elsewhere and restored without
it, or a file applied before the key was imported).

`diff` compares each file with the document that governs its key now. A new
key file is compared with the default the key followed, headed "the key gets a
policy of its own; compared with the node default it followed"; a replacement
is compared with the key's own document; a removal is compared with the
default the key will follow, headed "policy of its own removed; the key
follows the node default". A change to the default also names the held keys
it governs ("governs 2 held key(s): ...", or "governs no held key; every held
key has a policy of its own"). Each line is marked `tightened`, `loosened`, or
`changed`:

```text
key.json:
  changed    /: the key gets a policy of its own; compared with the node default it followed
  tightened  /max_fee_microalgos: no cap → 0.01 ALGO
  tightened  /transaction_types/appl: allow → review
  tightened  /transfer_policy/on_no_route: operator_default → reject
```

`check` prints errors with the JSON Pointer of the failing field and prints
warnings that do not block an apply: a file for a key the node does not hold
("policy is for a key this node does not hold"), reject settings that override
a route's `allow_close` or `allow_clawback`, routes for a transfer type the
document's `transaction_types` rejects, a cosigner document whose routes
permit movements with no fee cap, and the wide choices: a cosigner type with
no routing behind it, a rekey rule open to any target, and a route that closes
out to any address. For [external checks](#external-checks) it also warns of
a source on plain http, a check that uses a fact some of what it covers never
has, a check for a network no route covers, and a source whose token the key
has none of. A check's `networks` are checked as a route's are: a network the
node does not map is an error (`admission:unknown_network`), so a misspelled
`"mainet"` cannot leave a check that never runs.

`apply` runs `check` first, prints its warnings, and stops on errors. It then
applies the change against the `policy_set_sha256` it read at the start, so the
signer rejects the change if the active policy changed in the meantime. On
success the signer writes the exact submitted bytes plus fresh sidecars as a
new store generation and activates the resulting runtime policy immediately;
`apply` prints the new generation ID and `policy_set_sha256`. An apply that
would leave the policy set unchanged prints `policy unchanged` and writes no
generation. Each apply that changes the set leaves a retained generation until
explicit generation pruning; see
[USER_STORE_MGMT.md](USER_STORE_MGMT.md).

"Immediately" means for requests that arrive after the apply. A request is
evaluated against the policy in force when it arrives, and it keeps that
verdict for its whole life, including while its approval prompt waits in
apadmin or apapprover and while it is queued behind another prompt. Approving
such a request signs it under the policy it was evaluated against, not the one
you just applied. If a tighter policy must also cover requests already waiting,
reject the waiting prompts (or lock the signer, which fails every pending
approval) before or after the apply; the clients retry and are evaluated under
the new policy.

Every online verb authenticates first; if the daemon is locked, even the
read-only `status`, `export`, and `check` commands unlock it before reading
policy state and are therefore not guaranteed to preserve the daemon's lock
state.

An online apply, and a change to the node's ASA set, needs the signer
unlocked when it runs. While it is locked, an unlock still in progress on
another connection included, the change is refused with `signer_locked`
and nothing is written; once the unlock completes, apply again. A stopped
signer takes `apadmin policy rescue` instead.

### The node's ASA set

A node keeps an ASA set: the built-in asset table plus the assets you confirm
on it. It does two things only: it labels assets (name, unit name, decimals),
and it decides which specific assets your policy documents may name. It never
decides what a transaction may do: a route with `"assets": ["*"]` still lets
any asset through, listed or not.

An asset is identified by its chain and its ID. The same ID on another
network is another asset, or none: `31566704` is USDC on mainnet only.

```bash
apadmin asa list                       # built-ins and confirmations, with the network naming each chain now
apadmin asa add private-dev 1234567    # look it up on the node and confirm it
apadmin asa remove private-dev 1234567 # remove a confirmation
```

- **add** reads the asset from the network's configured algod, after
  checking that node serves the network's chain, and shows its chain, name,
  unit name, decimals, total, creator and issuer addresses. A clawback or
  freeze address is called out: it means the issuer can take or freeze
  holdings. Only the name, unit name and decimals are recorded; the issuer's
  addresses can change later. You confirm before anything is stored
  (`--yes` skips the prompt), and the node reads the asset again and adds it
  only if nothing changed. A built-in asset needs no confirmation.
- **remove** is refused while any of the node's policy documents names the
  asset, and lists where. An entry whose network now names another chain is
  shown as inactive and removed with `--genesis HASH ID`.
- Adding and removing commit a new store generation, like a policy apply.
  Backups do not carry the ASA set: after restoring a backup onto a fresh
  node, confirm the assets again.
- An enrolled agent can propose an asset (`POST /changes` with kind
  `asset`); the node reads it from its own algod and keeps what it read for
  your review in `apadmin changes show`, which also flags assets whose name
  or unit reads the same. Approving it adds it as **add** does: the node
  reads the asset again and adds it only if nothing changed (see
  [apadmin changes](USER_COMMANDS.md#apadmin-changes)). Under
  `agent_changes: direct` the agent's filing adds it at once, with no review
  and no second read: the filing's own read, seconds old, is the only one.

`apadmin policy check` and `apply` refuse a document you submit that names
something the node does not know:

- a network the node does not map (a typo such as `mainet` in a `limits` key
  would otherwise silently drop that limit);
- an asset outside the ASA set;
- a direct `asa:<id>` route term in a route over several networks or `*`,
  since the ID names an asset on one chain only (list one network, or use an
  asset set with a member per network);
- a route that has no asset on one of the networks it applies to (`*` means
  every network the node knows).

Only documents you submit are checked. A document already stored keeps
working as it did, and never blocks an apply of other documents or an ASA set
change; its problems appear as alerts in the node's status until you fix it.
Submitting it again, even unchanged, requires fixing it, and removing it needs
no repair first. `appolicy` reports the same problems offline: as errors for
files from an export, which carries the node's networks and ASA set, and as
warnings otherwise.

#### Fixing documents the node refuses

A direct `asa:<id>` term in a route over several networks names a different
asset, or none, on each chain. Nothing rewrites it for you, because only you
know which asset you meant on each network. Either give the route one
network:

```json
{"id": "usdc-out", "networks": ["mainnet"], "sources": ["*"],
 "assets": ["asa:31566704"], "destinations": ["*"]}
```

or name the asset on each network with an asset set, which may hold members
for only some networks:

```json
"asset_sets": {
  "usdc": {"mainnet": ["asa:31566704"], "testnet": ["asa:10458941"]}
},
"transfer_policy": {"routes": [
  {"id": "usdc-out", "networks": ["mainnet", "testnet"], "sources": ["*"],
   "assets": ["@usdc"], "destinations": ["*"]}
]}
```

A route over `"*"` with an asset set needs a member on every network the node
knows, or an `algo` or `*` alternative for the others; list the networks
instead when the route is meant for some of them. A network the node does not
map is usually a typo; otherwise map it in the node's `networks` config. An
asset outside the ASA set is added with `apadmin asa add NETWORK ID` after
checking what the lookup shows.

Amounts in approval prompts and limit messages come from the same ASA set:
a known asset in its display units with its base units beside them, for
example `ASA Transfer: 1.5 XYZ (150 base units), asset #9, private-dev`, and
any other in base units with "Not in this node's ASA set". Limit messages,
from document limits and route limits alike, name the asset and network, for
example `transfer routing amount 1.5 XYZ (150 base units) of asset #9 exceeds
reject threshold 1 XYZ (100 base units) on private-dev`. A prompt keeps the
values it was created with even if the ASA set changes while it waits.

### Checking policy files offline with appolicy

`appolicy` checks, formats, explains, tries, and tests policy files without a
node, a store, or a passphrase. It is installed with the signer binaries.
Policy is edited in apadmin (see [Editing a policy in apadmin](#editing-a-policy-in-apadmin));
`appolicy open` and `appolicy PATH`, its former editor, now say so.

```bash
apadmin policy export --all policy/ # on the node: the documents and the node context
appolicy check treasury.json        # errors and warnings, by JSON Pointer
appolicy check policy/              # every *.json file in a directory
appolicy check --json policy/       # the same report as JSON, for CI
appolicy fmt policy/                # rewrite files in canonical form
appolicy explain treasury.json      # one document in plain language
appolicy try treasury.json --from ADDR --to ADDR --amount 600000000 --network mainnet
                                    # what the document decides for one transaction
appolicy try cosigner.json --from ADDR --to ADDR --amount 5 --network mainnet \
  --answer screen-destination=screen.json
                                    # judge an external check on a canned answer
appolicy test policy/               # re-run the saved cases in policy/.appolicy/cases.json
```

- **The node context.** Files from an export
  (`apadmin policy export --all DIR`) are checked against the node the export
  was taken from, using `DIR/.appolicy/node.json`: its networks, its ASA set
  (the assets it knows, with their decimals and names) and its role. A
  network the node does not map, an asset outside its set, an ambiguous
  `asa:<id>` route term, or a route with no asset on one of its networks is
  an error, since the node would refuse to admit it; the role of the node
  seeds new documents, and a document for the other role is an error. Other
  files are checked against the built-in networks and assets only, and those
  problems are warnings. `--node-context FILE` uses a context from elsewhere.
  `check` says which it used and how old the export is: the context is an
  offline snapshot, and `apadmin policy apply` refuses files from an export
  the node has since moved on from. An unfinished export, a damaged context
  file, or files from two exports is an error, never a quiet fallback to the
  built-in tables. appolicy never reads a signer's data directory; the
  removed `--signer-data` flag is refused with a pointer to the export.

  A cosigner export also lists, for every key with a token and for the
  default, the sources it had a token for and the destination each was set
  for (as a binding, never a token), a key that has no document of its own
  yet included; a key it does not list had none. check then warns of a
  source that takes a token its document's key had none of, or had one for
  another base URL, pins, header or prefix (`external_check:token_not_set`),
  since every lookup to it would refuse, so a new document written for a key
  from the export is checked against the tokens that key already has. The default's tokens
  serve only the default document. Without a node context, or from an export
  that lists no token names (a signer, a session without `policy.update`, or
  a rescue that could not read a token file), check says nothing about
  tokens. A token
  set or removed after the export does not make the export stale: tokens are
  not policy.

- **check** decodes each file with the node's own decoder, so it reports the
  same errors at the same JSON Pointers, and the same warnings, as
  `apadmin policy check`. It exits 0 when no file has an error and 1 when one
  does; warnings never fail it. Every file named, directly or through a
  directory, is checked as one set: each document is identified by its
  `"key"` field, not its file name, and check also reports a second `default`
  document, a key in two files, or documents for different roles.
- **What it cannot know.** It does not see the node: which keys the node
  holds or which policy it runs now. From an export it knows the node's
  networks and ASA set as they were when the export was taken. Run
  `apadmin policy diff` and `apply` to review and install a file.
- **fmt** rewrites a file with two-space indentation and fields in a fixed
  order, so repeated edits give stable diffs. It leaves a file that is not
  valid JSON untouched, refuses a file with comments unless you pass
  `--strip-comments` (move notes into `description` fields), and refuses to
  overwrite a file that changed on disk after it was read. `--check` only
  lists the files it would change.
- **try** asks what one valid document decides for one transaction, through
  the same policy evaluator the signer runs. A signer document rejects the
  transaction, requires review (naming the rule), approves it without review
  (the self no-op rule), or leaves it to the operator default; a cosigner
  document permits or rejects it. Describe the transaction with `--from`,
  `--to` (an address or `self`), `--amount` in base units (microAlgos, or the
  asset's raw units), and optionally `--asset`, `--network` (default
  `testnet`, and the result then says it was assumed), `--fee` (default 1000), `--close-to`, `--clawback-from` and
  `--rekey-to`; those three take no zero address, which Algorand reads as
  none, and saved cases and apadmin's editor refuse it the same way. A rekey is foreign unless you add `--rekey-held` to say the
  node holds the target's key; `reject_foreign_rekey` treats a target on the
  signing account's rekey-to list the same way, so try a listed target with
  `--rekey-held`. `--json` prints the result as JSON. It exits 0
  whatever the verdict and 2 for bad input.

  **External checks.** When a cosigner document with external checks permits
  the transaction, try lists the lookups the cosigner would make for it,
  each as its source and `GET` request rendered from the transaction, with
  identical requests merged as the cosigner merges them. No source is asked
  and no token is read. `--answer CHECK-ID=FILE`, repeated for more checks,
  judges a check on the answer in `FILE`, with the cosigner's own rules, for
  every unit the check applies to:

  ```text
  $ appolicy try cosigner.json --from TREAS... --to OPS... --amount 5 --network mainnet \
      --answer ops-switch=ops.json --answer screen-destination=screen.json
  cosigner.json (cosigner document "MYJZ..."): this cosigner policy document permits the supplied transaction, but external check screen-destination refuses it
    [external_check:screen-destination] external check screen-destination refused the pay movement of transaction 0; source screening, GET /api/v2/addresses/OPS...?chain=algorand: /risk/score = 72, want le 30
  lookups the cosigner would make:
    ops: GET /signing/MYJZ..., for ops-switch
    screening: GET /api/v2/addresses/OPS...?chain=algorand, for screen-destination
    treasury: GET /allowance/TREAS.../algo, for daily-allowance
  judged on the answers given:
    ops-switch, the request: passes
    screen-destination, the pay movement of transaction 0: refuses (external_check:screen-destination): /risk/score = 72, want le 30
  still to decide, with no answer given:
    daily-allowance, the pay movement of transaction 0: treasury GET /allowance/TREAS.../algo
  ```

  - **The outcome.** `approve` when every check that applies is answered
    and passes; `reject` with the check's rule ID when one refuses; and
    `conditional_approve` while a check that applies has no answer, naming
    the checks that passed and those that still decide. When several refuse,
    try reports the one the cosigner would: a missing token first, then a
    failed lookup, then a rule that does not hold.
  - **What a refusal shows.** The detail and the request, as the cosigner's
    audit record has them, for example `/risk/score = 72, want le 30`. The
    cosigner tells a requester only which check refused which unit; try is
    your own tool.
  - **The answer file** is read as the cosigner reads a source's answer: at
    most the source's `max_response_bytes`, strict JSON with no duplicate
    keys, nesting at most 64 deep, and number literals of at most 64
    characters. An answer the cosigner would not read is a failed lookup,
    `external_check:<id>:unavailable`, and is not judged.
  - **The echo.** A check with `echo_pointer` passes on any string there,
    since no request ID was sent, and try says its echo cannot be verified
    offline. A missing value, or one that is not a string, still fails.
  - **Refusals that need no answer.** A unit that lacks a fact its check uses
    is refused before any lookup, with `external_check:<id>:missing_fact`:
    `amount` on a close-out, or `rekey_to` on a transaction that does not
    rekey. try reports it with or without answers.
  - **Bad input.** An answer for a check the document does not have, or for
    one that does not apply to the transaction, exits 2.
  - **The witness key.** A key's own document is tried as a request for that
    key. The default document governs every key without its own, so a
    request rendered from it writes the witness key as `default`.
  - **JSON.** `--json` adds to `external_checks`: `apply` (the checks that
    apply), `lookups` (each `source`, `path` and the `checks` judged on its
    answer), `judged` (each `check`, `unit`, `source`, `path`, `result` of
    `pass` or `fail`, and for a failure its `rule_id` and `detail`;
    `echo_unverified` when the echo was taken on trust), `pending` (the units
    with no answer), and `refusal` (`rule_id`, `check`, `unit`, `source`,
    `path`, `detail`) when one refuses.

  The answer is the document's, not the node's, and it lists what it
  assumed: the fee you entered, no fee or dummies the signer adds for
  LogicSig or post-quantum keys, an unknown key type, and no refusals the
  signer makes before policy. For a cosigner document it also assumes the
  cosigner holds the witness key and applies this document. Networks come
  from the node context, exactly as exported, else the built-in networks
  only; the same mapping compiles the document, so a custom network's routes
  resolve.
- **test** re-runs the workspace's saved cases: tries written down with the
  answer expected, so an edit that changes a decision you already made is
  caught before the document is installed. You write the cases yourself (see
  [Testing a document offline](#testing-a-document-offline) for an example).
  They live in `.appolicy/cases.json` in the workspace directory (the default is the current directory), which is never
  read as a policy document. Each case names a document by its path in the
  workspace, the transaction, and the outcome (`reject`, `review`, `approve`
  or `default`, the words try prints) with its rule. A cosigner document
  with external checks has a fifth outcome, `conditional_approve`: the policy
  approves and a check that applies has no answer, so the cosigner signs only
  if its checks pass:

  ```json
  {
    "format": "aplane.policy-cases.v1",
    "cases": [
      {
        "name": "600 ALGO top-up to ops needs review",
        "document": "treasury.json",
        "txn": {"network": "mainnet", "sender": "TREAS...", "receiver": "OPS...", "amount": 600000000},
        "expect": {"outcome": "review", "rule_id": "transfer_policy:treasury-to-ops:review_above"}
      }
    ]
  }
  ```

  The transaction takes try's fields (`network`, default `testnet`; `sender`;
  `receiver`; `amount`; `asset`; `fee`, default 1000; `close_to`;
  `clawback_from`; `rekey_to`; `rekey_target_held`). A review or approval
  matches its deciding rule; a rejection matches its first violation's rule,
  or any rejection when `rule_id` is omitted.

  A case judges its external checks through the same code as `try
  --answer`. Per check ID it may give `answers`, each either one `answer`
  for every unit of the check or `by_path`, one answer per rendered request
  path and query as try lists them, and `failures`, a named way every lookup
  of the check fails, to pin a fail-closed outcome:

  ```json
  {
    "name": "screening down refuses",
    "document": "cosigner.json",
    "txn": {"network": "mainnet", "sender": "TREAS...", "receiver": "OPS...", "amount": 5},
    "answers": {
      "ops-switch": {"answer": {"enabled": true}},
      "screen-destination": {"by_path": {
        "/api/v2/addresses/OPS...?chain=algorand": {"sanctioned": false, "risk": {"score": 3, "level": "low"}}
      }}
    },
    "failures": {"daily-allowance": "timeout"},
    "expect": {"outcome": "reject", "rule_id": "external_check:daily-allowance:unavailable"}
  }
  ```

  The failures are `timeout`, `unreachable`, `status`, `too_large`,
  `not_json`, `certificate`, `pin_mismatch` and `token_not_set`. Each
  refuses as the cosigner would: `token_not_set` with
  `external_check:<id>:token_not_set`, the others with
  `external_check:<id>:unavailable`. An answer is read as the cosigner reads
  one, from its text without the file's indentation. A check with neither
  still decides. A case kept from a try keeps the answers it was judged on;
  an answer the cosigner would not read is kept as `not_json` or
  `too_large`. The file is refused whole when a check has both an answer and
  a failure, an answer has both or neither of `answer` and `by_path`, a
  `by_path` key is not a request path, or a failure is not one of these. A
  case cannot run when it answers a check its document does not have or
  that does not apply, names a request the check does not make, or names a
  failure its source cannot have (`pin_mismatch` without pins,
  `certificate` on plain http, `token_not_set` for a source without a
  token).

  test exits 0 when every case passes, 1 when one fails, and 2 when the file
  is bad or a case cannot run (its document is missing or invalid, or its
  answers do not fit it). It writes nothing.
- **explain** describes a valid document. Amounts are shown in base units and,
  where the asset's decimals are known, in display units: from the node's
  ASA set in the export, else from the built-in asset table.

`apadmin policy rescue` is the stopped-service rescue command family. It takes
the same verbs, reads the store named by `APSIGNER_DATA` or `-d` directly, and
follows the node role recorded in the store. Reads (`status`, `export`,
`check`, `diff`, `template`) hold the shared store lock; `apply` and `remove`
hold the exclusive store lock and require a stopped daemon. Rescue applies use
the same check and commit rules as the daemon and also commit a new
generation. With no signer running, nothing else reconciles the generation
store, so `apply` and `remove` first do what an unlock of a locked signer does: they
quarantine a generation an earlier mint published but never committed, and
discard crash residue, and say what they moved. A retry after an interrupted or
failed apply therefore needs nothing else. On a systemd store, run rescue as
root only while `apsigner` is stopped; a root-run `apply` or `remove` hands
the store back to its service principal on every outcome, a failed one
included.

Rescue reads the source token files only to warn of a missing token. When a
token file cannot be read, rescue still runs: it says in one line which
selector's file it could not read and that `apstore source token discard
<selector>` removes a damaged one (an entry of the source token directory
that is no token file it names instead, to be removed by hand with the
daemon stopped), and then gives no missing-token warning, as for a locked
node. An `apply` is then refused before anything is
committed, since a new generation is admitted only with every token file
whole: discard the damaged file, or restore it from a backup, first.

Rescue commands need the store passphrase to verify the sidecars:

```bash
apadmin -d "$APSIGNER_DATA" policy rescue status
apadmin -d "$APSIGNER_DATA" policy rescue export > default.json
APSIGNER_PASSPHRASE="$passphrase" apadmin -d "$APSIGNER_DATA" policy rescue apply - < default.json
```

`APSIGNER_PASSPHRASE` supplies the passphrase for local IPC and rescue policy
commands. A command that reads its policy from a named file may also read one
passphrase line from nonterminal stdin. `check -` and `apply -` reserve stdin
for the document and require the environment passphrase or a controlling
terminal. For remote administration, SSH into the signer machine and run
apadmin there; all named paths then refer to that machine.

For documents placed or edited by hand in the selected generation:

```bash
apstore -d "$APSIGNER_DATA" policy check
apstore -d "$APSIGNER_DATA" policy sign
apstore -d "$APSIGNER_DATA" policy verify
```

`apstore policy check` validates every stored document (the default and each
key file) without requiring sidecars, reports a document that has no sidecar
yet, and warns about files for keys the node does not hold. A document whose
sidecar is missing or no longer matches was placed by hand, so it is checked
like a submitted one: an unknown network or an asset outside the ASA set
fails the check. A document whose sidecar still verifies was accepted before
and is only warned about. `apstore policy sign` refuses the same documents,
then writes fresh sidecars for every stored document. `apstore policy verify`
verifies every sidecar and compiles the policy. These are offline maintenance
operations; stop `apsigner` and use `sudo` for a systemd store. Hand edits take
effect only after the next successful signer start, reload, or unlock. Normal
production changes should use `apadmin policy check` and `apadmin policy
apply`.

## Fields

Every document is complete: each verdict-bearing field is required, nothing is
filled in by the node, and an unknown field is rejected. Fields a role does
not support are rejected in that role's documents. Amounts are decimal strings
in base units, and ASA IDs are written `asa:<id>`.

| Field | Role | Required | Meaning |
|-------|------|----------|---------|
| `format` | both | yes | `"aplane.policy.v1"`. |
| `role` | both | yes | `"signer"` or `"cosigner"`; must match the node. |
| `key` | both | yes | `"default"` for the node default, or the key the file governs: a signing address on a signer node, a Witness Key ID on a cosigner node. Must match the file name. |
| `description` | both | no | Notes for reviewers. |
| `rekeys` | signer | yes | How the signer treats a txn with a non-zero `RekeyTo`: `reject_all_rekeys` rejects it; `reject_foreign_rekey` rejects it unless this node holds the target or the target is on the signing account's own [rekey-to list](USER_KEYTYPES.md#rekey-to-lists) (the shipped default); `allow_rekeys` rejects nothing. This setting only rejects: a rekey it lets through still meets the rekey warning, review rules and operator approval, and User Auto-Approve can approve it. A rejection outranks all of those. The signer's own rotation rekeys are never rejected. |
| `reject_rekey` | cosigner | yes | Reject every txn with non-zero `RekeyTo` this cosigner is asked to sign. With `false`, a rekey still fails unless `rekey_policy` allows the edge. A bounded account's listed rekey never asks the cosigner, so this doesn't stop it. |
| `reject_close_remainder` | both | yes | Reject payment txns with non-zero `CloseRemainderTo`. |
| `reject_asset_close` | both | yes | Reject ASA transfer txns with non-zero `AssetCloseTo`. |
| `reject_clawback` | both | yes | Reject ASA clawback txns using `AssetSender`. |
| `always_review_warnings` | signer | yes | Require operator review for warning-level findings unless User Auto-Approve is on. |
| `auto_approve_self_noop_transfer` | signer | yes | Auto-approve exact low-risk 0-amount self-transfer shapes. |
| `max_fee_microalgos` | both | yes | Reject txns whose fee exceeds this microAlgo ceiling; `"0"` means no cap. |
| `transaction_types` | both | yes | Map from transaction type (`pay`, `axfer`, `acfg`, `afrz`, `appl`, `keyreg`, `stpf`, `hb`) or `*` to `allow`, `review`, or `reject`; `*` covers every type not named and is required in a signer document. A cosigner document may `allow` any type, `*` included, and may not use `review`; it may leave `*` out, which rejects every type not named. |
| `limits` | both | no | Per-network, per-asset `review_above` / `reject_above` thresholds in base units; cosigner documents take `reject_above` only. |
| `address_sets` | both | no | Named address sets for routes, local to this document. |
| `asset_sets` | both | no | Named per-network asset sets for routes, local to this document. |
| `transfer_policy` | both | yes | Source/asset/destination route table for direct ALGO and ASA movements: `routes` (required, may be empty) and `blocked_destinations`. Signer documents also require `on_no_route`, `close_on_no_route`, and `clawback_on_no_route`. |
| `rekey_policy` | cosigner | no | Allow-list for pure 0 ALGO self-payment rekeys by sender and target. A sender or a target may be `*`; a target may be `self`, the sender's own address. |
| `external_sources` | cosigner | no | REST sources the document's external checks ask, by name; appears with `external_checks`. See [External checks](#external-checks). |
| `external_checks` | cosigner | no | Lookups whose answers must satisfy the check's rules before the cosigner signs; they only refuse. See [External checks](#external-checks). |

Cosigner policy never produces review verdicts: there is no `review_above`, no
`review` type verdict, and no `on_no_route` family (an unmatched movement,
close-out, or clawback is always rejected).

`rekeys` decides only about foreign targets, addresses the node holds no aplane
key for. Apart from it, and under every `rekeys` value, the signer refuses a
rekey of any account, its own address included, to an address it holds an
aplane key for when that key is not a
[valid rekey target](USER_KEYTYPES.md#valid-rekey-targets), such as an
`aplane.htlc.v1` account. The refusal comes before policy, with the error code
`rekey_target_not_valid`. Neither `allow_rekeys` nor the account's
rekey-to list lifts it. It covers every transaction of the group, not only the
ones this signer signs: a transaction another party signed or will sign that
makes such a rekey refuses the whole request.
`appolicy try` tests the document alone and does not model it.

`transaction_types` is evaluated before everything else. `reject` is Always
Deny for the type (rule id `transaction_type:<type>`), `review` is Always
Review, and `allow` lets the type continue to the other rules. A type the
map does not name takes the `*` verdict.

Limits are keyed by network, then by asset:

```json
"limits": {
  "mainnet": {
    "algo": { "review_above": "100000000", "reject_above": "1000000000" },
    "asa:31566704": { "reject_above": "5000000000" }
  }
}
```

Document-level and route-level limits are separate checks and both apply.

For cosigner rekey authorization, set `"reject_rekey": true` to refuse every
rekey the cosigner is asked to sign. To authorize a controlled rekey, set
`"reject_rekey": false` and add `rekey_policy.allowed` entries:

```json
"rekey_policy": {
  "allowed": [
    { "sender": "SENDERADDR...", "targets": ["TARGETADDR..."] }
  ]
}
```

Each `sender` and `targets` item may be an Algorand address or a reference to
a flat `address_sets` entry such as `@corridor_accounts`. Network-specific
address sets are not accepted for rekey policy. The target transaction must be
a pure 0 ALGO self-payment with non-zero `RekeyTo` and no close remainder.

`rekey_policy` applies to every cosigned rekey of a cosigned account, on a
plain or bounded host: a `spending_key` rekey on a cosigned account, or a target
off the list under `plus_cosigned`.
A listed rekey takes the spending key alone and never asks the cosigner, so on
an account with a [rekey-to list](USER_KEYTYPES.md#rekey-to-lists)
`"reject_rekey": true` doesn't stop a rekey to a listed address, and
`rekey_policy` picks only the targets of cosigned rekeys. The list is the
owner's standing statement, fixed in the account's program. A Corridor account
takes only listed rekeys, so it never asks the cosigner about one. To stop
listed rekeys, set the signer document's `rekeys` to `reject_all_rekeys`.

## Writing a key policy

This section builds one signer key's document from the template to a
complete policy with guards, a type allow-list, limits, named sets, and
routes. Each step changes a part of the document; the complete result is in
[step 7](#7-the-complete-document) and can be checked and applied as it
stands. The addresses and asset IDs are examples: replace them with your own.
The same steps, applied to `template` with no `--key`, rewrite the node
default. A cosigner key's document uses the same sets and routes with no
review fields; see [Cosigner Documents](USER_TRANSFER_ROUTING.md#cosigner-documents).

### 1. Start from the template

```bash
apadmin policy template --key CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM > treasury.json
```

The template is the node's current default with the key filled in. On a fresh
store that is the shipped default from
[above](#the-shipped-signer-default) with
`"key": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"` and a
`//` header saying so. Applied unchanged, it gives the key exactly the rules it
was already following; the point of the file is what you change next. Every
field stays in the file: a key file is complete, and `check` rejects one that
drops a required field.

### 2. Set document-wide guards

Edit the scalar settings at the top level, next to `key`:

```json
  "description": "Treasury key",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": true,
  "reject_asset_close": false,
  "reject_clawback": true,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "10000",
```

- `reject_*` settings are Always Deny: a matching transaction is rejected
  before any prompt and cannot be approved by an operator. Here ALGO
  close-outs and clawbacks are rejected for this key, and a rekey to an
  address this node does not hold stays rejected.
- `always_review_warnings` requires an operator prompt when User Auto-Approve
  is off and warning analysis finds a rekey, an ALGO or
  ASA close-out, a clawback, an application delete, clear-state, or update, an
  asset reconfigure, destroy, freeze, or unfreeze, a payment of ALGO to the
  zero address, or a fee above 1 ALGO. A
  rotating account's own rotation, the rekey to the next stage the signer
  derives itself, is not a finding. A transaction in the group that this
  node does not sign (a passthrough or foreign slot) is sent to review as
  `always_review_warnings` on any of these findings, a payment of ALGO to
  the zero address included, even with `always_review_warnings` off.
- `max_fee_microalgos` rejects a transaction whose fee, as finally signed,
  exceeds the cap. That fee includes anything the signer adds for LogicSig
  budget or post-quantum keys, so set the cap above what those keys need.
  `"0"` is no cap.

### 3. Allow only the transaction types the key needs

```json
  "transaction_types": {
    "*": "reject",
    "pay": "allow",
    "axfer": "allow",
    "keyreg": "review"
  },
```

The treasury key moves funds and, with an operator watching, registers
participation keys. Every other type (`acfg`, `afrz`, `appl`, `stpf`, `hb`) is
rejected by `*` before any other rule runs; the rejection is reported as
`transaction_type:appl` and the like. `review` is Always Review: a `keyreg`
prompts when User Auto-Approve is off; with it on, review is satisfied automatically. Keep `*` in the map; it is
required.

A `keyreg` verdict, `allow` included, covers online and offline registrations
only. The signer refuses a nonparticipating `keyreg` itself, whatever the
policy says: it marks the account as unable to participate, permanently.

### 4. Add document-level limits

```json
  "limits": {
    "mainnet": {
      "algo": { "review_above": "100000000", "reject_above": "1000000000" },
      "asa:31566704": { "reject_above": "5000000000" }
    }
  },
```

Document limits are ceilings for this key on that network: a mainnet ALGO
payment above 100 ALGO needs operator review, one above 1000 ALGO is
rejected, and a USDC transfer above 5000 USDC is rejected. Amounts are
decimal strings in base units (microAlgos; USDC has 6 decimals), and
`review_above` must not exceed `reject_above`. Routes cannot raise these
ceilings; they can only add thresholds of their own. A network named here
must be one the node's configuration maps a genesis hash to.

### 5. Name the accounts and assets

```json
  "address_sets": {
    "treasury": ["CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"],
    "ops": {
      "mainnet": ["EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI"],
      "testnet": ["GMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZ6LH5CFA"]
    }
  },
  "asset_sets": {
    "usd": {
      "mainnet": ["asa:31566704"],
      "testnet": ["asa:10458941"]
    }
  },
```

An address set is either a flat list, which applies on every network, or a
map from network to addresses. Asset sets are always per network because ASA
IDs are network-local. Sets do nothing on their own; routes reference them as
`@treasury`, `@ops`, and `@usd`. Sets are local to the document: a key file
that needs the same sets as the default carries its own copy.

### 6. Make transfers an allowlist

Replace `transfer_policy`, keeping the `self-transfer` route:

```json
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "blocked_destinations": ["KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE"],
    "routes": [
      { "id": "self-transfer", "...": "as in the template" },
      {
        "id": "treasury-to-ops",
        "description": "Treasury tops up ops in ALGO",
        "networks": ["mainnet"],
        "sources": ["@treasury"],
        "assets": ["algo"],
        "destinations": ["@ops"],
        "limits": {
          "mainnet": { "algo": { "review_above": "500000000" } }
        }
      },
      {
        "id": "treasury-usd-payouts",
        "description": "Treasury pays anyone in USD, capped per payment",
        "networks": ["mainnet", "testnet"],
        "sources": ["@treasury"],
        "assets": ["@usd"],
        "destinations": ["*"],
        "limits": {
          "mainnet": { "asa:31566704": { "reject_above": "1000000000" } },
          "testnet": { "asa:10458941": { "reject_above": "1000000000" } }
        }
      }
    ]
  }
```

How to read this:

- The three `*_on_no_route` fields decide what happens to a direct transfer,
  close-out, or clawback that matches no route. The template inherited
  `operator_default` from the shipped default, which leaves misses to the
  operator; `reject` turns the route list into an allowlist. The values are
  `reject`, `review`, and `operator_default`.
- A route is an allowance for direct ALGO and ASA transfers from `sources`
  of `assets` to `destinations` on `networks`. Treasury may pay ops in ALGO
  on mainnet and anyone in USD on either network; every other direct
  transfer from this key is a route miss and is rejected.
- A route matches by the transaction's **sender**, but the document is
  chosen by the **key that signs**. A key that signs for its own address
  needs routes naming that address, a set holding it, or `*`. After a
  rekey the two differ: if account A is rekeyed to this key, this file
  governs A's transactions, and its routes must name A, not the key. On a
  cosigner node the document belongs to a Witness Key ID and its `sources`
  are cosigned account addresses; see
  [Cosigner Documents](USER_TRANSFER_ROUTING.md#cosigner-documents).
- A route match lets the transfer continue through the other rules; it is
  not an approval. The document limits from step 4 and the warning review
  from step 2 still apply.
- Route `limits` add thresholds for that route. Treasury payments to ops
  above 500 ALGO are reviewed; USD payouts above 1000 USDC are rejected. A
  route's limits may only name networks and assets the route covers.
- When several routes match one transfer, the lowest threshold among them
  wins. A wildcard route with a limit therefore caps every narrower route it
  overlaps; put key-wide ceilings in the document `limits` instead.
- `blocked_destinations` is checked before any route, so the wildcard
  `treasury-usd-payouts` route cannot pay the blocked address.
- Close-outs and clawbacks are rejected unless a matching route sets
  `allow_close` or `allow_clawback`, and the `reject_*` settings from step 2
  override even that. For those routes, asset opt-ins, and the exact
  matching rules, see [USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md).

### 7. The complete document

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
  "description": "Treasury key",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": true,
  "reject_asset_close": false,
  "reject_clawback": true,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "10000",
  "transaction_types": {
    "*": "reject",
    "pay": "allow",
    "axfer": "allow",
    "keyreg": "review"
  },
  "limits": {
    "mainnet": {
      "algo": { "review_above": "100000000", "reject_above": "1000000000" },
      "asa:31566704": { "reject_above": "5000000000" }
    }
  },
  "address_sets": {
    "treasury": ["CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"],
    "ops": {
      "mainnet": ["EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI"],
      "testnet": ["GMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZ6LH5CFA"]
    }
  },
  "asset_sets": {
    "usd": {
      "mainnet": ["asa:31566704"],
      "testnet": ["asa:10458941"]
    }
  },
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "blocked_destinations": ["KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE"],
    "routes": [
      {
        "id": "self-transfer",
        "description": "Any account may send any asset to itself",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["self"]
      },
      {
        "id": "treasury-to-ops",
        "description": "Treasury tops up ops in ALGO",
        "networks": ["mainnet"],
        "sources": ["@treasury"],
        "assets": ["algo"],
        "destinations": ["@ops"],
        "limits": {
          "mainnet": { "algo": { "review_above": "500000000" } }
        }
      },
      {
        "id": "treasury-usd-payouts",
        "description": "Treasury pays anyone in USD, capped per payment",
        "networks": ["mainnet", "testnet"],
        "sources": ["@treasury"],
        "assets": ["@usd"],
        "destinations": ["*"],
        "limits": {
          "mainnet": { "asa:31566704": { "reject_above": "1000000000" } },
          "testnet": { "asa:10458941": { "reject_above": "1000000000" } }
        }
      }
    ]
  }
}
```

A larger variant with close-out and clawback routes is the contract fixture
[`test/contracts/policy/v1/signer_key_full.json`](../test/contracts/policy/v1/signer_key_full.json),
which the schema and decoder tests keep valid; its cosigner counterpart is
`cosigner_key_full.json` beside it.

### 8. Check, diff, and apply

```bash
apadmin policy check treasury.json
apadmin policy diff treasury.json
apadmin policy apply treasury.json
```

`check` reports errors with the JSON Pointer of the failing field and prints
warnings; for this document there are none. Against a fresh store, `diff`
opens with "the key gets a policy of its own; compared with the node default
it followed", then marks the guards, the type verdicts, the fee cap, the
limits, the route-miss actions, and the blocked destination `tightened`, the
two new routes `loosened`, and the description and sets `changed`. Confirm the
changes are the ones you intended, then apply. `status` now lists the key as
`own policy`. Work through the [Validation Checklist](#validation-checklist)
before relying on the policy.

To take the key back to the default later, `apadmin policy remove <key>`
shows the effective change (marked `loosened` where the default is more
permissive) and asks before deleting the file.

### What this policy does not control

- **Inner transactions.** Routing inspects the signed transaction only, not
  what an application does with it.
- **Group totals.** Thresholds apply to each transaction. A group of several
  transfers that are each below a threshold is not summed against it.
- **Accounts after a rekey.** A key file is selected by the key that signs.
  Once an account is rekeyed to another key this node holds, that key's
  policy governs it, file or default.
- **The operator default.** `user_auto_approve` lives in
  `identities/default/config.yaml`, outside the policy documents.
- **Who may ask and whether keys are unlocked.** Client enrollment and
  unlock state are separate from policy.

## Basic Example

A node default that keeps the shipped guards, rejects ALGO close-outs, and
caps fees at 1 ALGO:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "default",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": true,
  "reject_asset_close": false,
  "reject_clawback": false,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "1000000",
  "transaction_types": { "*": "allow" },
  "transfer_policy": {
    "on_no_route": "operator_default",
    "close_on_no_route": "operator_default",
    "clawback_on_no_route": "operator_default",
    "routes": [
      {
        "id": "self-transfer",
        "description": "Any account may send any asset to itself",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["self"]
      }
    ]
  }
}
```

This rejects foreign rekeys and ALGO close-outs, forces review for
warning-level findings, and rejects any transaction fee above 1 ALGO. Route
misses stay with the operator default. Apply it with
`"key": "default"` and it governs every key without a file of its own;
[Writing a key policy](#writing-a-key-policy) builds a document that makes
one key's transfers an allowlist.

## Transfer Routing

`transfer_policy` is the route table for direct signer-controlled ALGO and ASA
movements. It can constrain:

- source account,
- asset,
- destination,
- network,
- amount thresholds,
- close-out and clawback behavior.

A matching route means the movement may continue through the remaining policy
pipeline. It is not an approval. Routing can reject a movement or force review,
but it never auto-approves signing.

Minimal signer shape (the other required fields omitted here for brevity):

```json
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "blocked_destinations": [],
    "routes": []
  }
```

`on_no_route` controls in-scope transfer movements that match no route:

| Value | Meaning |
|-------|---------|
| `reject` | Route misses are rejected. This is the allowlist mode. |
| `review` | Route misses require operator review. This is useful during rollout. |
| `operator_default` | Route misses produce no routing verdict. |

`close_on_no_route` and `clawback_on_no_route` accept the same values and are
required too, so the stricter close-out and clawback fallback is always
explicit. They apply only when no route matches; a matching route that lacks
`"allow_close": true` or `"allow_clawback": true` still rejects.

`blocked_destinations` is checked before route matching, so a wildcard route
cannot rescue a blocked recipient.

For detailed route fields, movement extraction, amount unit rules, close-out
and clawback behavior, grouped transactions, cosigner documents, and routing
audit IDs, see [USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md).

## Common Allowlist Example

This signer default allows all direct ALGO and ASA transfers to two approved
recipients and denies direct transfers to all other recipients, for every key
without a file of its own:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "default",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": false,
  "reject_asset_close": false,
  "reject_clawback": false,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "0",
  "transaction_types": { "*": "allow" },
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "routes": [
      {
        "id": "approved_recipients_all_assets",
        "description": "Allow all assets to approved recipients.",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["APPROVEDADDRESS1...", "APPROVEDADDRESS2..."]
      }
    ]
  }
}
```

With `"on_no_route": "reject"`, any covered transfer movement that does not
match the route is rejected, including an ASA opt-in, since the
`self-transfer` route is not in this document. Non-transfer policy layers
still apply independently.

The cosigner equivalent is one file per witness key. Its `transfer_policy`
holds only `routes` and `blocked_destinations`, its `transaction_types` may
allow any type (every type it does not name is rejected, so
`"*": "reject"` may be left out), and a finite fee cap keeps a permitted
self-payment from carrying any fee (a cosigner has no warning review, and
`check` warns when routes exist with no cap):

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ",
  "reject_close_remainder": false,
  "reject_asset_close": false,
  "reject_clawback": false,
  "reject_rekey": true,
  "max_fee_microalgos": "5000",
  "transaction_types": {
    "*": "reject",
    "pay": "allow",
    "axfer": "allow"
  },
  "transfer_policy": {
    "routes": [
      {
        "id": "approved_recipients_all_assets",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["APPROVEDADDRESS1...", "APPROVEDADDRESS2..."]
      }
    ]
  }
}
```

Start such a file with `apadmin policy template --key <WitnessKeyID>` on the
cosigner node: it writes the deny-all default with the key filled in, and the
allow-list is what you add.

## External checks

A cosigner key's document can make the cosigner ask other services about a
request before it signs. An external check is a REST lookup: the cosigner
sends a `GET` request, built from the transaction, to a source the document
names, and the JSON answer must satisfy the rules the check states. Checks
add facts the transaction does not carry:

- **An ops switch.** A service you run says whether this witness key may
  sign now, so you can stop the key signing without changing its policy.
- **Address screening.** A screening service's sanctions flag or risk score
  for each destination.
- **An allowance kept elsewhere.** A treasury service reports how much an
  account may still send of an asset, and the payment's amount must fit it.
- **An approval kept elsewhere.** A ticket system says that a payment to
  this destination is approved.

Only cosigner documents take `external_sources` and `external_checks`; a
signer document with either is refused. This section is a guide;
[ARCH_POLICY.md](ARCH_POLICY.md#external-sources-and-checks) has the full
grammar and the exact request the cosigner sends.

### How checks decide

- **Checks only refuse.** A check can turn a signature into a refusal, never
  a refusal into a signature. A source that is down, wrong or compromised
  can stop the cosigner signing; it cannot make the cosigner sign anything
  the document refuses.
- **They run only when the policy would sign.** The checks are the
  cosigner's last step. Nothing is sent to a source for a request that the
  document, or an earlier step, already refuses.
- **Every rule of every check that applies must hold.** A check applies
  where its scope, `networks` and `movement_kinds` match the request; a
  check that matches nothing in the request makes no lookup.
- **Any failed lookup refuses.** A timeout, a refused connection, a
  redirect, a status other than 200, an answer over its size limit or not
  strict JSON, a value a rule needs that is missing or of the wrong type,
  and a token the source needs that is not set all refuse the request.
- **Nothing waits and nothing is remembered.** A refused request stays
  refused; the client sends it again to have it judged again. Answers are
  never cached, so every request asks again.

### A worked example

This document lets the cosigner sign mainnet payments and asset transfers to
any address, behind two checks: an ops switch on the cosigner's own machine,
which takes no token, and a screening service, which takes one.

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ",
  "description": "Mainnet payments to any address, screened, behind an ops switch",
  "reject_close_remainder": true,
  "reject_asset_close": true,
  "reject_clawback": true,
  "reject_rekey": true,
  "max_fee_microalgos": "5000",
  "transaction_types": { "*": "reject", "pay": "allow", "axfer": "allow" },
  "transfer_policy": {
    "routes": [
      {
        "id": "payments-out",
        "networks": ["mainnet"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["*"]
      }
    ]
  },
  "external_sources": {
    "ops": { "base_url": "http://127.0.0.1:8650" },
    "screening": {
      "base_url": "https://screen.example.com/api",
      "token": { "header": "Authorization", "prefix": "Bearer " },
      "timeout_ms": 2000
    }
  },
  "external_checks": [
    {
      "id": "ops-switch",
      "description": "The ops service can stop this witness signing",
      "source": "ops",
      "scope": "request",
      "networks": ["*"],
      "path": "/signing/{witness_key}",
      "require": [ { "pointer": "/enabled", "op": "eq", "bool": true } ]
    },
    {
      "id": "screen-destination",
      "description": "Screen the destination of every payment and asset transfer",
      "source": "screening",
      "scope": "movement",
      "networks": ["mainnet"],
      "movement_kinds": ["pay", "axfer"],
      "path": "/v2/addresses/{destination}",
      "query": { "chain": "algorand" },
      "require": [
        { "pointer": "/sanctioned", "op": "eq", "bool": false },
        { "pointer": "/risk/score", "op": "le", "number": "30" }
      ]
    }
  ]
}
```

- **`ops-switch`** runs once per request and asks
  `GET http://127.0.0.1:8650/signing/<Witness Key ID>`. The answer must hold
  `"enabled": true`. Plain `http://` is allowed only to `localhost` or a
  loopback address, so this suits a service on the cosigner's own machine.
- **`screen-destination`** runs for each payment and asset transfer on
  mainnet and asks
  `GET https://screen.example.com/api/v2/addresses/<destination>?chain=algorand`,
  with the header `Authorization: Bearer <token>`. The answer must say the
  address is not sanctioned and its risk score is at most 30. This answer
  passes:

  ```json
  {"address": "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI", "sanctioned": false, "risk": {"score": 4, "level": "low"}}
  ```

  Members the rules do not name, such as `level` here, are ignored.

The document names the header the token goes in and the text before it,
never the token itself. A policy document is exported and reviewed in plain
text; the token is a secret, set on the node and kept encrypted with the
key.

On the cosigner node, apply the document:

```bash
apadmin policy apply MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json
```

Among its warnings, apply says the `ops` source is not encrypted and that the
`screening` token is not set yet:

```text
warning: MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json /external_sources/ops/base_url: source ops is reached over plain http on this machine; its answers and any token are not encrypted
warning: MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json /external_sources/screening/token: source screening takes a token and MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ has none set, so every lookup to it refuses; set one with apadmin source token set MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ screening
```

Its diff marks each check added `tightened` and each source added `changed`.
Until the token is set, every mainnet payment and asset transfer is refused
with `external_check:screen-destination:token_not_set`. Set it:

```bash
apadmin source token set MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ screening
```

apadmin shows where the document sends the token, the base URL, TLS pins,
header and prefix, and asks `Set a token for this destination? [y/N]:`.
Answer `y` once that is the service the token is for. It then prompts
`Enter the token for source screening:` without echoing what you type, and
prints `token set for source screening on MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ`. The
token is bound to that destination: should a later document send
`screening` anywhere else, the cosigner stops sending the token, and the
checks refuse with `token_not_set` until you set it again for the new
destination. A script passes `--binding`, the binding `apadmin source token
list` prints for the source, and `--token-stdin`, and writes the token to
apadmin's stdin; a token is never a command-line argument (see
[USER_COMMANDS.md](USER_COMMANDS.md#apadmin-source-token)). The token can be
set only once the document that sends it is applied. Check the result:

```bash
apadmin source token list MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ
```

```text
SELECTOR                                              SOURCE     SET                   STATE
MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ  screening  2026-11-21T09:30:12Z  in use

MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ screening:
  base URL  https://screen.example.com/api
  TLS pins  none (the system's trust roots)
  header    Authorization
  prefix    "Bearer "
  binding   9f2e8d5973cff5f52185bcae6b4049a9703cc19e470ecc61661627c3aab73bb7
```

`in use` means a source of the document takes the token and one is set for
where the document sends it, `set for another destination` that one was set
before the document moved the source, so it is not sent, `needed` that a
source takes one and none is set, and `unused` that a token is set that no
source of the document takes. `ops` takes no token, so it has no row. No
command shows a token's value.

### What a refusal looks like

The requester is told which check refused which part of the request, and
the rule ID, never what the source answered. In apshell:

```text
✗ Failed: failed to sign and submit: cosigner component signing failed for Witness Key ID MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ (aplane.witness-falcon1024.v1) via ssh://cosigner.example.com:2222: signer error (403): cosigner policy rejected request: external check screen-destination refused the pay movement of transaction 0 (external_check:screen-destination)
```

The SDKs receive the same 403 policy rejection. The cosigner's audit log has
the rest: the source, the request and what failed.

```bash
jq 'select(.policy_rule_id // "" | startswith("external_check:")) | {timestamp, txn_auth, txn_sender, reason, policy_rule_id}' "$APSIGNER_DATA/audit.log"
```

```json
{
  "timestamp": "2026-11-21T09:41:07.302848383Z",
  "txn_auth": "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ",
  "txn_sender": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
  "reason": "cosigner_policy_rejected: external_check:screen-destination: external check screen-destination refused the pay movement of transaction 0; source screening, GET /api/v2/addresses/EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI?chain=algorand: /risk/score = 72, want le 30",
  "policy_rule_id": "external_check:screen-destination"
}
```

A signed request's record says which checks passed, in its `txn_details`:
`external checks passed: ops-switch, screen-destination (2 lookups)`.
Cosigner rejections share the audit log's rate limit; past it, they are
counted in a `COSIGNER_REJECTIONS_SUPPRESSED` record instead (see
[USER_LOGGING.md](USER_LOGGING.md#authentication)).

| Rule ID | Why the check refused |
|---------|-----------------------|
| `external_check:<id>` | A rule of the check does not hold for the answer, or the answer does not echo the request ID |
| `external_check:<id>:unavailable` | The lookup failed: a timeout, no connection, a redirect, a status other than 200, an answer too large or not strict JSON, a certificate or pin that does not match; also a node that cannot run checks |
| `external_check:<id>:token_not_set` | The source takes a token and the document's selector has none, or has one set for another base URL, pins, header or prefix; nothing was sent |
| `external_check:<id>:missing_fact` | What the check runs on lacks a fact it uses, such as `amount` on a close-out; nothing was sent |
| `external_check:<id>:too_many_lookups` | The request needs more than 32 lookups; nothing was sent |

### Reference

These tables are a summary; the full grammar is in
[ARCH_POLICY.md](ARCH_POLICY.md#external-sources-and-checks).

**Sources.** `external_sources` maps a name (lowercase letters, digits, `-`
and `_`) to a source:

| Field | Meaning |
|-------|---------|
| `base_url` | Required. `https://` with a host, an optional port and a path prefix; `http://` only to `localhost` or a loopback address |
| `token` | `header`, and an optional `prefix` such as `"Bearer "`: the header the key's token is sent in. Absent: no token is sent |
| `timeout_ms` | Per lookup, 100 to 10000; absent means 2000 |
| `max_response_bytes` | Answer size cap, 1 to 1048576; absent means 65536 |
| `tls_spki_sha256` | 1 to 8 pinned server keys, for `https://` only; see [TLS](#tls) |

**Checks.** Each check has an `id`, unique in the document and part of its
rule IDs, a `source`, a `scope`, `networks` (`["*"]` or a list, as on
routes), a `path` that starts with `/` and is appended to the source's
`base_url`, optional `query` parameters, an optional `echo_pointer` where the
answer must hold the request's `X-Aplane-Request-Id`, and `require`, one to
eight rules. A `movement` check may name the `movement_kinds` it is for:
`pay`, `pay_close`, `axfer`, `axfer_optin`, `asset_close`, `clawback`; absent
means every kind.

**Scopes and facts.** The scope says what one lookup is for. `path` and the
`query` values are templates whose `{fact}` placeholders, and a rule's `fact`
operand, name facts of the check's scope:

| Scope | Runs | Facts |
|-------|------|-------|
| `request` | Once per request | `network`, `witness_key` |
| `transaction` | Once per transaction the cosigner signs | Those of `request`, and `sender`, `txid`, `type`, `fee`, `rekey_to` |
| `movement` | Once per transfer movement of such a transaction | Those of `transaction`, and `kind`, `source`, `asset_source` (a clawback's), `destination`, `asset` (`algo` or `asa:<id>`), `asset_id`, `amount` (base units) |

No fact is free text: a note, application arguments and asset names never
reach a lookup. `type` is a transaction type a document can name; a
transaction of any other type has no `type`, so a check that uses it refuses
that transaction with `external_check:<id>:missing_fact`. `witness_key` is
the requested Witness Key ID as the node holds it, with any surrounding space
removed. A fact that would not render as one path segment (empty, `.`,
`..`, or holding `/` or `\`) refuses the request with `external_check:<id>:unavailable`. Requests
that render the same are made once.

**Rules.** A rule compares the value at `pointer`, a JSON Pointer into the
answer, with one operand:

| `op` | Operand | Holds when the value |
|------|---------|----------------------|
| `eq`, `ne` | `number`, `string`, `bool` or `fact` | Is of the operand's type, and equals it or differs from it |
| `lt`, `le`, `gt`, `ge` | `number`, or a `fact` that is a number | Is a number, and compares so |
| `in`, `not_in` | `numbers` or `strings`, 1 to 64 of them | Is of their type, and is one of them or none of them |
| `present`, `absent` | None | Is there, or is not |

Every operator but `present` and `absent` fails on a missing value, a
`null` or a value of another type, `ne` and `not_in` included; `present`
holds for any value there, `null` too. Numbers are compared as exact
decimals, so `1`, `1.0` and `1e0` are equal; a `number` operand is a decimal
string, as amounts are.

**Limits.**

- 8 sources and 8 checks per document, and 8 rules per check.
- 32 lookups per request, at most 4 at a time, and 16 at a time to one
  origin (`scheme://host:port`) across the node.
- Each lookup waits its source's `timeout_ms`, and all of a request's
  lookups end within 10 seconds. The audit record says which ended it:
  `timeout after 2s` for the source's own timeout, `the request's 10s limit
  for all lookups ran out` for the shared one.
- An answer is read only with status 200, within `max_response_bytes`, and
  as strict JSON: one value, no duplicate keys, nesting at most 64 deep.
- A token is 1 to 1024 bytes of visible ASCII, and a selector holds at most
  8.

### What surprises

- **A check that uses `amount` refuses close-outs.** A close-out's amount is
  not known when it is signed, so a `movement` check that uses `amount`
  refuses every `pay_close` and `asset_close` it covers, with
  `external_check:<id>:missing_fact`. Adding a `treasury` source,
  `{"base_url": "https://treasury.example.com", "token": {"header": "X-Api-Key"}}`,
  and this allowance check to the example

  ```json
  {
    "id": "daily-allowance",
    "source": "treasury",
    "scope": "movement",
    "networks": ["mainnet"],
    "path": "/allowance/{source}/{asset}",
    "require": [ { "pointer": "/remaining", "op": "ge", "fact": "amount" } ]
  }
  ```

  makes `check` warn:

  ```text
  MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json /external_checks/2: warning: check daily-allowance uses amount, which a close-out does not have, so it refuses every pay_close and asset_close it sees; name the kinds it is for in movement_kinds
  ```

  Leave the close-outs out with `"movement_kinds": ["pay", "axfer"]`, and
  decide them with `reject_close_remainder` and the routes' `allow_close`.
- **A `pay` check also runs on a cosigned rekey.** The cosigner signs a
  rekey as a 0 ALGO payment from the account to itself, so a `movement`
  check for `pay` runs on it with the account as `destination`. The new
  authority is the `transaction` fact `rekey_to`, which only a rekey has.
  A check that uses `rekey_to` refuses every transaction that does not
  rekey, and `check` warns of that, so give such a check only to a key
  that is asked for nothing but rekeys.
- **A key on the node default uses the default's sources and tokens.** A
  key with no document of its own follows `default.json`: the default's
  checks run for it, and its sources are sent the tokens set for `default`,
  with `apadmin source token set default <source>`. A key's own tokens
  serve only its own document, and nothing is inherited between the two.
  `apadmin source token list <key>` for such a key says it follows the node
  default and lists the rows of `default`.

### What external checks do not give

- **A hard cap.** A lookup is a read. Two requests made at once both see the
  same remaining allowance and both pass, and the source never learns what
  was signed unless it watches the chain itself. An allowance read from a
  source is a soft cap.
- **Arithmetic.** A rule compares one value of the answer with a constant
  or with one fact. "Amount times price is at most the limit" cannot be
  written; have the source return the computed value and compare that.
- **Revocation.** Removing a token does not revoke it. Generations made
  while it was set keep a copy until they are pruned, and every backup made
  while it was set keeps one. Revoke a token at the service that issued it.
- **Privacy from the source.** A lookup carries the facts its path and query
  name, such as an address, an asset or an amount, and the source learns
  them. Nothing is sent for a request the policy refuses.
- **An on-chain binding.** Nothing about the checks is in an account's
  program; they decide only whether the cosigner signs.

### TLS

- **System roots by default.** An `https://` source is verified against the
  system's root certificates and its host name, needs TLS 1.2 or later, and
  goes through the environment's HTTP proxy, as algod and the Indexer do. A
  redirect is never followed.
- **Pinning a server key.** `tls_spki_sha256` lists the SHA-256 of the
  server's public key (its SubjectPublicKeyInfo), in standard base64. With
  pins, the root certificates play no part: the server's certificate must
  be valid for the host name and within its validity period, and its public
  key must be one of the pins. Compute a pin from the running server:

  ```bash
  openssl s_client -connect screen.example.com:443 -servername screen.example.com </dev/null 2>/dev/null \
    | openssl x509 -pubkey -noout \
    | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary \
    | openssl enc -base64
  ```

  or from its certificate file, with `openssl x509 -in server.pem -pubkey
  -noout` as the first command. A pin names a key, not a certificate: a
  renewed certificate for the same key still matches. Before the service
  moves to a new key, add the new key's pin beside the current one, and
  remove the old pin after the move:

  ```json
  "screening": {
    "base_url": "https://screen.example.com/api",
    "token": { "header": "Authorization", "prefix": "Bearer " },
    "tls_spki_sha256": [
      "yvZJv80CTIywOLP+/JhHYN4epPNb8XllczG5YJYQaGw=",
      "WFtUnlG7CijukE0PYMnLJGYvp/m3E/gieTZWG1cGV2M="
    ]
  }
  ```

- **Plain `http://` only to loopback.** A source on `http://` must be
  `localhost` or a loopback address, takes no proxy, and is refused when the
  address actually dialed is not loopback. Its answers and any token it is
  sent are not encrypted, and `check` and `apply` warn of it
  (`external_check:plain_http_source`).

### Testing a document offline

`appolicy` checks and tries a document with external checks without a node
or a source. Keep canned answers out of the policy directory, or in a
subdirectory such as `answers/`, since `appolicy check DIR` reads every
`*.json` file in `DIR` as a policy document.

```bash
appolicy check MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json
appolicy explain MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json
```

`explain` describes each source and each check in words: what it asks, how
often, and the rules the answer must satisfy.

`try` shows the lookups the cosigner would make for one transaction, and
with `--answer` judges each check on a canned answer, here one with a risk
score of 72:

```text
$ appolicy try MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json \
    --from CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM \
    --to EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI \
    --amount 5000000 --network mainnet \
    --answer ops-switch=answers/ops.json --answer screen-destination=answers/screen.json
MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json (cosigner document "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"): this cosigner policy document permits the supplied transaction, but external check screen-destination refuses it
  [external_check:screen-destination] external check screen-destination refused the pay movement of transaction 0; source screening, GET /api/v2/addresses/EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI?chain=algorand: /risk/score = 72, want le 30
lookups the cosigner would make:
  ops: GET /signing/MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ, for ops-switch
  screening: GET /api/v2/addresses/EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI?chain=algorand, for screen-destination
judged on the answers given:
  ops-switch, the request: passes
  screen-destination, the pay movement of transaction 0: refuses (external_check:screen-destination): /risk/score = 72, want le 30
```

Saved cases, which you write, keep such tries, with their answers or with a
named failure, in `.appolicy/cases.json`, and `appolicy test` runs them
again, so an edit that changes a decision shows before you apply it:

```json
{
  "format": "aplane.policy-cases.v1",
  "cases": [
    {
      "name": "a clean destination is signed",
      "document": "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json",
      "txn": {"network": "mainnet", "sender": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", "receiver": "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI", "amount": 5000000},
      "answers": {
        "ops-switch": {"answer": {"enabled": true}},
        "screen-destination": {"answer": {"sanctioned": false, "risk": {"score": 4}}}
      },
      "expect": {"outcome": "approve"}
    },
    {
      "name": "screening down refuses",
      "document": "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ.json",
      "txn": {"network": "mainnet", "sender": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", "receiver": "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI", "amount": 5000000},
      "answers": {"ops-switch": {"answer": {"enabled": true}}},
      "failures": {"screen-destination": "timeout"},
      "expect": {"outcome": "reject", "rule_id": "external_check:screen-destination:unavailable"}
    }
  ]
}
```

```text
$ appolicy test
ok    a clean destination is signed
ok    screening down refuses
2 case(s), 0 failed, 0 could not run (built-in networks only)
```

Files from `apadmin policy export --all DIR` on an unlocked cosigner also
record which sources each key had a token for, so `appolicy check DIR` warns
of a token that is not set. The rest of `try`, its JSON output and the case
format are in
[Checking policy files offline with appolicy](#checking-policy-files-offline-with-appolicy).

### Tokens and backups

- **A key's tokens travel in its backup.** A backup carries each cosigner
  key's tokens with the key, encrypted under the export passphrase, and a
  restore writes them with the key, so its checks can authenticate at once.
  `restore preview` names the sources a key has a token for, never a token.
- **The node default's tokens do not.** After restoring onto a new node, set
  them again with `apadmin source token set default <source>`.
- **Deleting a key archives its tokens with it**, as its policy is archived.

See [USER_STORE_MGMT.md](USER_STORE_MGMT.md) for restore conflicts and
rollback. In the apadmin TUI, Key Details for a cosigner key shows each
source of the document that governs it with its token state, then any stored
token that belongs to none of them, and `o` sets or removes a token. `unused`
is a token for a source the document does not have, and `unused (key)` one of
the key's own when it follows the node default; either can only be removed.

## Validation Checklist

Before relying on a policy:

1. While writing, run `appolicy check FILE` and `appolicy explain FILE`; they
   need no node. In apadmin's editor, the form checks the document as you
   edit it. Then run `apadmin policy check FILE` (or `apadmin policy
   rescue check FILE` while the daemon is stopped), which also checks the
   file against the node's keys, and read its warnings.
2. Confirm the route miss behavior is intentional, especially
   `"on_no_route": "reject"`, `"close_on_no_route": "reject"`, and
   `"clawback_on_no_route": "reject"`, and that `transaction_types` rejects
   nothing the key legitimately signs.
3. Confirm address and asset set names resolve on the intended networks.
4. Confirm amounts are decimal strings in raw base units.
5. Run `apadmin policy status` and confirm each held key shows the coverage
   you expect: `own policy` or `default`. On a cosigner node, a key on the
   shipped default rejects every request.
6. Install the policy with `apadmin policy apply FILE`, which signs the
   sidecars and activates the policy. For hand-placed documents, run
   `apstore policy sign` and start the signer.
7. For a cosigner document with external checks, try it with
   `appolicy try --answer` on the answers each source gives, set its tokens,
   and confirm `apadmin source token list <key>` shows no token `needed`.

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| Edited policy has no effect | The file was checked but not applied, or a document repaired in a stopped store has not been loaded by a successful signer start, reload, or unlock. |
| A change to the default has no effect on one key | The key has a policy of its own; `apadmin policy status` shows it as `own policy`. Edit that file, or `remove` it so the key follows the default. |
| Signer refuses to load policy | A sidecar is missing or does not match its document, a document does not decode, or the generation has no `default.json`. |
| `apply` fails with `policy_snapshot_changed` | Something the review saw changed before the apply committed: another apply, an ASA set change, or a network mapping change. Check the current state with `apadmin policy status` and apply again to review the node as it is now. |
| `check` rejects a file with "missing required field" | Key files and defaults are complete documents; start from `apadmin policy template --key K` rather than a fragment. |
| `check` rejects a file with "is not accepted in a cosigner document" | The file carries a signer-only field (`rekeys`, `always_review_warnings`, `auto_approve_self_noop_transfer`, the `*_on_no_route` family, `review_above`, or a `review` type verdict). |
| `export --key K` fails with `policy_document_not_found` | The key has no policy of its own; it follows the default, which `export` without `--key` returns. |
| `check`, `diff` or `apply` fails with `policy_export_stale` | The files come from an export the node has moved on from: its policy, ASA set or network map changed since. Export again with `export --all` into a new directory and copy your edited files into it, or run `diff --no-node-context FILE` to review against the live node and `apply --no-node-context FILE` when the diff shows only your edits (in the TUI, load a copy from outside the export). See [Exporting the whole policy](#exporting-the-whole-policy). |
| A cosigner key rejects every request | It has no file and follows the deny-all default; give it one with `apadmin policy template --key <WitnessKeyID>`, edited and applied. |
| A cosigned request is refused with `external_check:<id>:token_not_set` | The check's source takes a token and none is set for the document that governs the key, or the token was set before the document moved the source to another base URL, pins, header or prefix (`apadmin source token list <key>` shows it `set for another destination`); a key on the node default uses the tokens of `default`. Set it with `apadmin source token set`; see [External checks](#external-checks). |
| A cosigned request is refused with `external_check:<id>:unavailable` | The check's lookup failed. The cosigner's audit log says how: a timeout, a status, an answer that is not strict JSON, a certificate or pin that does not match. |
| A request is rejected with `transaction_type:<type>` | The governing document's `transaction_types` rejects that type, directly or through `*`. |
| A transfer is rejected unexpectedly | `"on_no_route": "reject"`, a blocked destination, close/clawback denial, or a stricter matching route threshold. |
| A route does not match an ASA | ASA IDs are network-local; check the transaction network and any `asset_sets` mapping. |
| A route in a key file never matches | Its `sources` do not name the transaction's sender. The file governs what its key signs, but routes match the sender: the key's own address when it signs for itself, the original account's address when that account is rekeyed to the key, or a cosigned account address on a cosigner node. |

For implementation-level details, see [ARCH_POLICY.md](ARCH_POLICY.md). For
network token rules, see [ARCH_NETWORKS.md](ARCH_NETWORKS.md).
