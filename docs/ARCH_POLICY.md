# Policy Architecture

> The signer policy system on both node roles: the verdict model that decides
> what `apsigner` may sign, the v1 policy document format
> (`aplane.policy.v1`) that expresses it, how documents are stored and
> accepted, and the operator surface that changes them.

This document holds the approval and policy compatibility contracts. A node
accepts, signs, and enforces exactly what the format and its semantic checks
admit; the verdict model below says what the accepted rules mean.

## Contents

- Verdict model: [Status](#status), [Scope](#scope),
  [Verdict Model](#verdict-model), [Policy Selection](#policy-selection),
  [Runtime Snapshot Semantics](#runtime-snapshot-semantics)
- Rules by tier: [Always Deny](#always-deny), [Always Review](#always-review),
  [Always Approve](#always-approve), [Operator Default](#operator-default),
  [Transfer Routing](#transfer-routing), [Transaction Scope](#transaction-scope),
  [Bounded Authorization Interaction](#bounded-authorization-interaction),
  [Rotating Account Interaction](#rotating-account-interaction)
- Document format: [The Boundary](#the-boundary), [Role Domains](#role-domains),
  [Parsing](#parsing), [Terms](#terms), [Fields](#fields), [Routes](#routes),
  [Limits](#limits), [External Sources and Checks](#external-sources-and-checks),
  [Semantic Rules](#semantic-rules),
  [Embedded Defaults](#embedded-defaults)
- Storage and acceptance: [Storage](#storage),
  [Storage and Acceptance](#storage-and-acceptance)
- Operations: [Admin Surface](#admin-surface),
  [Backup and Restore](#backup-and-restore),
  [Audit and Observability](#audit-and-observability),
  [Changes From `policy.yaml`](#changes-from-policyyaml),
  [Source Files](#source-files)

## Status

This document covers two domains:

- the **client-signing** policy: tier-based verdicts over
  signer-controlled transactions with an operator default fallback,
- the **cosigner** policy implemented for cosigner component signing:
  policy-as-authorization for `/sign/component`, no operator default, no
  review verdict.

The client-signing domain applies to ordinary `/sign` requests and to
base `/sign/component` requests: a cosigned account's base component
runs the same hard rejection, always-review, and operator approval sequence,
with the cosigned account as the per-target policy key and non-target group
positions evaluated as foreign context. Cosigner-role `/sign/component` requests use the
cosigner domain (see [ARCH_COSIGNED.md](ARCH_COSIGNED.md)).

Both domains are written in one v1 JSON document format, `aplane.policy.v1`,
specified in [The Boundary](#the-boundary) through
[Embedded Defaults](#embedded-defaults). The document's
`role` field says which domain it is for, and the two roles share one
decoder, one compiler, one differ, one fixture corpus, one storage layout,
and one verdict-model description. Fields that apply to only one domain are
tagged inline.

The format is implemented. The decoder, semantic validation, and compiler live in `internal/policy` (`jsontree.go`,
`doc_v1.go`, `doc_v1_compile.go`), storage and sidecar handling in
`internal/policy/store_v1.go`, the shipped defaults in
`internal/policy/defaults/`, and the shared check/commit rules in
`internal/signerapp/policyapply`. Every contract fixture is checked against
both the JSON Schema and the decoder. The system is unreleased, so v1 does
not read or migrate `policy.yaml`.

## Scope

Policy governs keys. Every node has one **default** document, the complete
rulebook for every key that has no document of its own, and zero or one
complete document per key. A key with a document of its own is governed by
that document alone; a key without one is governed by the default. There is
no inheritance, no merge, and no per-field override between the two: a key's
document replaces the default wholesale.

On a signer node a key is an account the node holds, selected by its Algorand
address; its document covers all signing by that account, including the
spending key's side of a cosigned account. Membership changes with key generation, import, and
deletion, and per-account rules live either in the account's own document or
in routes whose `sources` name the account. On a cosigner node a key is a
cosigner key, selected by its Witness Key ID; its document covers component
signing by that key for every cosigned account composed with it.
That set is virtual: the node does not hold those accounts, cannot enumerate
them, and learns of one when a `/sign/component` request names it, so the
document's `sources` are the cosigner operator's only control over
membership. A cosigned account is in both a signer key's scope and a cosigner
key's scope, and both documents must allow a movement.

Signer policy decides what `apsigner` may produce a signature for after
request planning has identified the signable units. For client signing, the
unit is a signer-controlled transaction; for cosigner, the unit is a
target transaction in `/sign/component`. Policy is separate from:

- authentication and authorization, which decide who may ask for signing,
- key ownership and unlock state, which decide whether signing keys are usable,
- User Auto-Approve, which satisfies client-signing review requirements
  without a human prompt; when off, unmatched requests need manual review. Cosigner has no operator default.

## Verdict Model

Hard policy rejections always win. Among policy verdicts, the most
restrictive matching verdict wins. User Auto-Approve satisfies any review
requirement without a human prompt, but cannot override a rejection.

| Tier | Decision owner | Effect |
|------|----------------|--------|
| Always Deny | Policy | Reject the request before approval |
| Always Review | Policy | Require operator approval unless User Auto-Approve is on |
| Always Approve | Policy | Sign without operator approval |
| Operator Default | Admin setting | Review or approve according to `user_auto_approve` |

Precedence:

```text
Always Deny > Always Review > Always Approve > Operator Default
```

Operational flow:

1. Evaluate policy rules. Inside Always Deny and Always Review the
   transaction-type verdict runs first and alone, so a rejected or reviewed
   type names the type rather than a later rule.
2. If any Always Deny rule matches, reject.
3. Else if any Always Review rule matches, record the rule and require approval;
   `user_auto_approve:true` satisfies that requirement without a prompt.
4. Else if any Always Approve rule matches, sign.
5. Else use Operator Default:
   - `user_auto_approve:false` requires approval.
   - `user_auto_approve:true` signs without approval.

The engine is ordered and short-circuiting. `policyeval.Evaluate`
(`internal/signerapp/policyeval`) computes the client-signing verdict: `Deny`
runs the Always Deny rules over every signer position, then `ReviewRule` the
Always Review rules, then `ApprovalRule` the Always Approve rules; any Always
Deny violation rejects the request and no later phase can approve it. The
evaluator is pure. `runApprovalGates` in `internal/signerapp/signing` calls it
after the signer's own refusals and acts on the verdict: a 403 rejection, the
operator approval path with the review rule, an auto-approval, or the
Operator Default. A signer position with no policy is a 500, not a
rejection. With the cosigner role, the same evaluator returns Approve or
Reject for every target, and the cosigner's `/sign/component` path acts on it
(see Verdict Mapping By Role). The verdict fixtures in `test/contracts/policy/v1/verdicts` freeze
what each signing path decides.

For client signing, Always Review blocks matching policy Always Approve rules.
`user_auto_approve:true` satisfies Always Review without consulting apadmin,
including foreign/passthrough warnings and bounded rekey review. Cosigner rejects review-producing policy
instead of treating it as a promptable phase.

### Verdict Mapping By Role

The four-tier model is the canonical shape for **client-signing** requests.
**Cosigner** is policy-as-authorization with no human in the loop, so its
normal verdict surface has two outcomes (reject or sign). The shared phase
order is still used, but review is not a valid cosigner outcome:

| Phase | Client signing | Cosigner |
|-------|----------------|-------------|
| Always Deny | Reject | Reject |
| Always Review | Operator approval or User Auto-Approve | Invalid outcome; treated as a policy rejection |
| Always Approve | Sign without approval | Sign |
| Operator Default | Per `user_auto_approve` | Not applicable; unmatched cosigner requests reject |

The deterministic cosigner surface is enforced at decode on a cosigner node:
a cosigner document has no `always_review_warnings`, no `review_above`
thresholds, no `on_no_route`, `close_on_no_route`, or `clawback_on_no_route`
fields, no `review` value in `transaction_types`, and unknown fields are
rejected. If implementation ever encounters a review verdict while
evaluating a cosigner component request, it is treated as a policy
rejection (403) rather than waiting for a prompt.

`user_auto_approve` is client-signing-only and has no cosigner analog. The
effective value is `identities/default/config.yaml`'s `user_auto_approve`,
inheriting the root `config.yaml` value when unset.

## Policy Selection

The daemon compiles a `policyruntime.NodePolicy` snapshot per generation:
`{Role, Documents, Default, Keys}`, where `Default` is the compiled node
default and `Keys` maps each selector with a document of its own to its
compiled policy. `PolicyFor(selector)` returns `Keys[selector]` when present
and `Default` otherwise. Selection is by the key that signs, never by the
transaction sender:

- ordinary `/sign` requests select by the request's `auth_address`, so a
  rekeyed account uses the policy of its auth address;
- base `/sign/component` requests select by the cosigned account;
- cosigner-role `/sign/component` requests select by the `component_key`
  Witness Key ID. A key the node does not hold fails as a bad request
  (`Witness Key ID "<id>" not found`) before any policy evaluation. The held
  key's policy is then resolved (its own document, or the node default, which
  ships deny-all), and only after it authorizes the request is the cosigner
  key loaded for signing.

Every slot of a request resolves through the same resolver, so a mixed group
whose slots sign under different keys evaluates each slot under its own key's
document. A policy that cannot be resolved (policy not loaded) fails closed.

## Runtime Snapshot Semantics

The product runtime publishes policy updates atomically. Readers see either
the previous policy snapshot or the replacement snapshot; they must not observe
a partially applied policy.

Each signing request captures one `NodePolicy` snapshot when its signing
service is constructed, and the service's `PolicyFor` resolver closes over
that value. It never reads the runtime's current policy per call, so every
slot of a group resolves against the same snapshot, and two resolutions on
one service return the same policy even if a reload lands between them. That
snapshot governs the request through policy evaluation, approval waiting, and
final signature execution. A later successful policy reload or `apadmin`
online policy apply applies only to signing requests that start after the new
snapshot is published. In-flight requests are not re-evaluated or canceled
merely because the policy changed while they were waiting for approval. This
is a deliberate contract, not a gap: deny and review verdicts are decided with
the policy at the time the request is presented, not at the time the operator
approves it. A request whose prompt is in front of the operator, or queued
behind another prompt for up to `approval_wait`, signs under the policy it
was evaluated against when approved. An operator who needs a tighter policy
to cover requests already waiting rejects those prompts or locks the signer,
which fails every pending approval (see [USER_POLICY.md](USER_POLICY.md),
"Editing Policy").

## Always Deny

Always Deny rules are hard safety guards. They cannot be approved by an
operator prompt and are evaluated before all other policy or approval phases.

Policy fields by domain:

| Field | Domain | Meaning |
|-------|--------|---------|
| `transaction_types` `reject` | common | Reject every transaction of that type; evaluated first and suppresses the other transaction guards; transfer-routing deny verdicts for the same transaction may still be listed alongside it |
| `rekeys` | signer | The signer's rejection rule for a non-zero `RekeyTo`: `reject_all_rekeys`, `reject_foreign_rekey` (the default: reject a target the product signer runtime does not hold, unless it is on the signing account's own rekey-to list), or `allow_rekeys` |
| `reject_rekey` | cosigner | Reject every transaction with non-zero `RekeyTo` the cosigner is asked to sign; a listed rekey on a bounded account never asks it |
| `rekey_policy` | cosigner | Allow-list for pure 0 ALGO self-payment rekeys by sender and rekey target. A sender or a target may be `*`, and a target may be `self` (a rekey back to the account's own address), so the list can be fully open. On a bounded account it picks cosigned-rekey targets only |
| `reject_close_remainder` | common | Reject payment transactions with non-zero `CloseRemainderTo` |
| `reject_asset_close` | common | Reject ASA transfers with non-zero `AssetCloseTo` |
| `reject_clawback` | common | Reject ASA clawback transactions using `AssetSender` |
| `max_fee_microalgos` | common | Reject transactions whose raw microAlgo fee exceeds the configured ceiling; `"0"` is no ceiling |
| `limits` `reject_above` | common | Per-network, per-asset raw ceilings for ALGO payments (microAlgos) and ASA transfers (base units) |
| `transfer_policy` | common | For client signing, produces deny verdicts for blocked destinations, route misses, close/clawback misses, and `reject_above`; for cosigner, routing is the allow-list for the transfer types (`pay`, `axfer`); any other type the document allows is authorized by its type verdict alone |

The transaction-type rule emits `transaction_type:<type>`, where `<type>` is
the Algorand type string (`pay`, `axfer`, `acfg`, `afrz`, `keyreg`, `appl`,
`stpf`, `hb`). The map's `*` entry decides every type it does not name. A
`keyreg` verdict never covers a nonparticipating registration: the signer
refuses one itself, before any policy runs, on both node roles (see
[Request/Response Shapes](ARCH_SIGNING.md#requestresponse-shapes) in
ARCH_SIGNING.md). On a
cosigner node a type the document doesn't allow is rejected here, and `*` may
be omitted, which rejects every type not named. A cosigner document may allow
any type; one it allows other than `pay` and `axfer` is signed on this verdict
alone.

A `bounded3` account's key registration is judged like any other `keyreg`,
on the signer and, on a path that needs the cosigner, on the cosigner. The
format has no per-type fee cap, so an account that registers keys gets a
per-key document with `transaction_types.keyreg: allow` and a
`max_fee_microalgos` that covers an incentive-eligible registration (2,000,000
microAlgos plus the signer's charge). That cap is the document's only one, so
it also bounds the account's transfers at the node: only the account's own
compiled `max_fee`, set at generation, caps them tighter. The fee is above the
1 ALGO warning, so `always_review_warnings` still sends it to review. The
recipe is in [USER_POLICY.md](USER_POLICY.md#key-registrations-from-a-bounded-account).

`rekeys` only rejects. `reject_all_rekeys` rejects every rekey, a listed one
included; `reject_foreign_rekey` evaluates the rekey target against the set of
addresses held by the current signer, which is meaningful only when the signer
owns the sender, and counts the signing account's own rekey-to list as declared
targets: the list is the owner's standing statement that those addresses may take
the account. Each position counts only its own account's list, never another
position's. `allow_rekeys` rejects none. What it lets through goes on through the
rest of policy as any transaction does: the rekey warning, review rules,
operator approval, and User Auto-Approve, which can approve it. A rejection
outranks all of those. None of the three rejects the signer's own protocol
rekeys (a rotation's next stage), so a rotating account keeps spending under
`reject_all_rekeys`. A `Config` never given a value rejects every rekey. A held rotating account is never an acceptable target: the signer
refuses that rekey before policy runs, whatever the policy says (see
[ARCH_SIGNING.md](ARCH_SIGNING.md)).

The `rekeys` setting decides only about foreign targets: addresses the signer
holds no aplane key for. Separately, and under every `rekeys` value, the signer
refuses a rekey of any account, its own address included, to an address it
holds an aplane key for when that key records that it is not a valid rekey
target (`valid_rekey_target` false, recorded from its key type's declaration
when the key was created, such as an `aplane.htlc.v1` account). This is a
signer invariant that runs before policy, with its own error code,
`rekey_target_not_valid`. Neither `allow_rekeys` nor the account's rekey-to
list lifts it (see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#valid-rekey-target)).
Unlike `rekeys`, which judges only the positions the signer signs, it judges
every position of the group: a passthrough or foreign transaction that makes
such a rekey refuses the whole request.
So with foreign rekeys refused, an account can be rekeyed only to a held aplane
key that is a valid rekey target; with them allowed, it can be rekeyed to any
address except a held aplane key that is not one. `reject_rekey` is the cosigner analog and ignores key
ownership: when true, it rejects every rekey the cosigner is asked to sign. When
it is false, the cosigner still fails closed unless `rekey_policy.allowed`
authorizes the exact sender-to-target edge and the target transaction is a pure
0 ALGO self-payment with no close remainder.

This cosigner-domain rekey surface sees every cosigned rekey of a cosigned
account, on a plain or bounded host: a spending-key rekey on a cosigned account,
or an unlisted target under *plus cosigned*. A
listed rekey takes the spending key alone and never asks the cosigner, so on an
account with a rekey-to list `reject_rekey: true` does not stop a rekey to a
listed address, and `rekey_policy` picks only cosigned-rekey targets. The list is
the owner's standing statement, compiled into the account's program. A Corridor
v1 account takes only listed rekeys, so its cosigner never sees a rekey. To stop
listed rekeys, use the signer's `rekeys: reject_all_rekeys`.

Network-scoped rules derive transaction network identity from `GenesisHash`,
not `GenesisID`.

### Known-network gate

Every signing path refuses a transaction whose genesis hash maps to no network
the node knows, before any policy rule runs. The known networks are the
built-in mainnet, testnet, and betanet plus any operator mapping
(`networks.<token>.genesis_hash`, see
[ARCH_NETWORKS.md](ARCH_NETWORKS.md#transaction-planning)). The gate exists
because asset references are only meaningful on a known network: `asa:31566704`
names a different asset, or none, on each network, so no rule that names an
asset can be applied without one. It is applied to every transaction, including
transactions that name no asset, such as a cosigner rekey (a 0 ALGO
self-payment), so that no signing path has to prove it cannot carry an asset
reference. Rules that do not depend on the network, such as `rekey_policy` and
the transaction-type verdicts, take no network input. `/sign`,
bounded-cosigner, cosigned user-component, and cosigner component requests
are all refused with a bad request (400) before policy; a cosigner audits
nothing for it, as for its other bad requests (a key it does not hold,
transaction bounds, mixed networks or disjoint validity windows).
Rotating-account spends are checked against the resolver too, and must also
carry the genesis hash recorded in the account's key, the network it was
created for.

Document-level `limits.<network>.<asset>.reject_above` is the deny side of
transfer guards. If a matching `review_above` is also configured, `reject_above`
must be greater than or equal to it ([Semantic Rules](#semantic-rules)).

Policy documents store amounts as decimal strings in base units (microAlgos
for ALGO); review and rejection text use display units.

`transfer_policy` is a route table for direct `pay` and `axfer`
movements. It can reject blocked destinations, route misses,
close-out misses according to `close_on_no_route`, clawback misses according to
`clawback_on_no_route`, matched close-out movements without `allow_close:true`,
matched clawback movements without `allow_clawback:true`, and matching
movements above a route's `reject_above` threshold. For client signing, routes
never auto-approve a request; a route match only lets the movement continue
through the remaining policy phases. For cosigner, routing is the allow-list
for the transfer types. See [Transfer Routing](#transfer-routing).

## Always Review

Always Review rules require a human approval prompt when User Auto-Approve
is off. With it on, the matched rule remains visible in console and audit
output, but no approval client is needed. The whole tier is client-signing-only: the
cosigner domain has no operator above the signer, so decode refuses every
review-producing field and value in a cosigner document. If a
review verdict is reachable while evaluating a cosigner
component request, it is treated as a policy rejection (403).
See [Verdict Mapping By Role](#verdict-mapping-by-role).

Policy fields by domain:

| Field | Domain | Meaning |
|-------|--------|---------|
| `transaction_types` `review` | signer | Require operator review for every transaction of that type; evaluated first in this tier, so the prompt names the type |
| `always_review_warnings` | signer | Require operator review when warning analysis finds risk markers |
| `limits` `review_above` | signer | Per-network, per-asset raw thresholds that require review for ALGO payments and ASA transfers |
| `transfer_policy.on_no_route: review` | signer | Forces ordinary route misses to review for client signing |
| `transfer_policy.close_on_no_route: review` | signer | Forces close-out route misses to review for client signing |
| `transfer_policy.clawback_on_no_route: review` | signer | Forces clawback route misses to review for client signing |
| `transfer_policy` `review_above` | signer | Route-level review threshold |

The transaction-type rule emits the same `transaction_type:<type>` ID as its
deny counterpart; the phase that emits it says which. A type `review` is
Always Review, so it defeats `auto_approve_self_noop_transfer`, while
`user_auto_approve:true` satisfies the review requirement.

Document-level `review_above` thresholds are the review side of transfer
guards. They are evaluated after Always Deny. For example, an ASA transfer above
`limits.testnet["asa:10458941"].review_above` requires approval unless it has
already been rejected by the matching `reject_above` threshold.

For client signing, unknown genesis hashes trigger a distinct fail-closed rule
that forces review when a configured transfer-guard review threshold cannot be
mapped to a network token. This rule is independent of the configured threshold
values.

Because the known-network gate runs first on every signing path, the
policy-level `unknown_genesis_hash`, `review_unknown_genesis_hash`, and
`transfer_policy:unknown_genesis_hash` rules are defense in depth: they keep
the rules that read the network fail-closed if policy is ever evaluated for
an unknown one. Rules that take no network input, such as a cosigner's
`rekey_policy`, and the network scoping of external checks have no such
second line: for them the gate is the only guard.

Transfer routing review outcomes are evaluated after hard-reject policy passes
and before auto-approval. Routing review applies only to signer-controlled
direct transfer movements; passthrough and foreign request slots are not
governed by this signer's route table. See
[Transfer Routing](#transfer-routing).

Warning analysis covers the fields below. The rules live in `internal/txnreview/findings.go`, a client-safe package, so apshell's review of a plugin-built group applies the same ones; `approval.ViolationFor` (`internal/signerapp/approval/types.go`) turns its findings into approval violations. Add a rule in `findings.go`, never in the conversion:

- rekey fields,
- ALGO close-out fields,
- ASA close-out fields,
- ASA clawback fields, when `AssetSender` names an account other than the
  sender (a transfer naming the sender itself is a clawback of its own
  holding: the description says so, but it is not a warning, so it forces no
  review and `reject_clawback` does not refuse it),
- application delete, clear-state, and update (`OnCompletion`
  `DeleteApplication`, `ClearState`, `UpdateApplication`),
- asset reconfigure (`acfg` naming an existing asset; the warning names the
  resulting Manager, Reserve, Freeze, and Clawback addresses, with
  `(cleared)` for a zeroed role) and asset destroy,
- asset freeze and unfreeze (`afrz`),
- a key registration that marks the account nonparticipating (the signer
  refuses to sign one; the rule exists for a review that has no signer behind
  it), and one that carries only one of the vote and selection keys,
- a payment of a non-zero ALGO amount to the zero address, which no one can
  spend from (a builder that leaves the receiver unset makes one); a zero
  payment to it, an asset transfer to it and an unset close-to are not
  findings,
- unusually high fees above 1 ALGO.

A finding is critical, a warning, or a notice. A rekey to an account this
signer holds a valid aplane key for, the account's own address included, is a
notice: it keeps control here, so every display shows it in the ordinary
colour with no warning sign, and apadmin's risk line does not count it. A
notice is still a finding wherever findings are counted: it forces review
under `always_review_warnings` and on a passthrough or foreign leg as any
warning does. Every other rekey is critical: to an address the signer holds
no aplane key for, to one on the account's rekey-to list that it does not
hold, or to a held aplane key that is not a valid rekey target. The signer's
own protocol rekey, a rotating account's next stage, is no finding at all.

`always_review_warnings` governs only the signer's own legs. A warning on a
passthrough or foreign leg of a group this signer co-signs always forces
review even with `always_review_warnings` off. That includes a payment of
ALGO to the zero address: a group in which another party's leg pays a
non-zero amount to it asks for review whatever `always_review_warnings`
says. User Auto-Approve satisfies that review without a prompt.
Warnings on the signer's own legs are still displayed when
`always_review_warnings:false`; they simply do not force review in that mode.

One warning is about the request as a whole, not one transaction: two
different accounts in it that look alike, sharing six or more characters
counted from both ends of the address together (`internal/txnreview/lookalike.go`).
Every address the request names is compared, the accounts an app call
references (its `accounts` and the account entries of its `access` list)
included, since an app may pay them. A shortened address keeps a few characters of each end, and address poisoning
searches for an address that matches them. The warning names both addresses
in full. It is shown wherever a prompt is shown, is in the review's
`findings`, and is in apshell's review of a plugin-built group; it is not a
policy input, so it forces no review on its own and
`appolicy try` does not report it.

## Always Approve

Always Approve rules are explicit low-risk rules stored in policy. They are
evaluated only after Always Deny and Always Review have not matched.

Policy fields by domain:

| Field | Domain | Meaning |
|-------|--------|---------|
| `auto_approve_self_noop_transfer` | signer | Auto-approve a tightly constrained self no-op transfer |

`auto_approve_self_noop_transfer` is client-signing-only because its "self"
predicate references the signer-owned account. It has no defined meaning for
cosigner: a cosigner is not the owner of the sender it is authorizing.
The field does not exist in a cosigner document. If an invalid
effective cosigner policy is injected in tests, the
rule simply does not match a cosigner request because no signer-owned address
is in scope to compare against.

`auto_approve_self_noop_transfer` applies only to a single signer-controlled
request with no caller-provided group, no passthrough or foreign slots, no
rekey, no close remainder, no asset close, no clawback sender, no note, no
lease, and normalized fee at most 1000 microAlgos.

The real transaction must be one of:

- a 0 ALGO payment to self,
- a 0-unit ASA transfer to self.

Signer-generated LogicSig-budget dummy transactions are allowed only when they
use APlane's embedded dummy LogicSig address, match the real transaction's
network and validity window, carry no fee, and the real transaction's fee
increase exactly covers those dummies.

Priced program bytes and native-PQ fee contributions disable this narrow
auto-approval. The ASA form may opt into an asset if the account does not
already hold it.

The self no-op shape is not exempt from transfer routing: routing judges it
like any other transfer, and the 0-unit ASA form is also an ASA opt-in. The
auto-approval rule runs only after routing produced no deny or review verdict,
so it controls only whether a permitted self no-op skips manual approval.

## Operator Default

Operator Default is not policy. It is the fallback behavior for client-signing
requests that did not match Always Deny, Always Review, or Always Approve. It
does not apply to cosigner: an unmatched cosigner component request is
Always Deny per [Verdict Mapping By Role](#verdict-mapping-by-role).

The same setting also satisfies every Always Review requirement when enabled.
It never overrides Always Deny or the signer's validation and authorization gates.
The setting is:

```yaml
user_auto_approve: false
```

Location:

```text
identities/default/config.yaml
```

Behavior:

- `user_auto_approve:false`: unmatched client-signing requests require operator review.
- `user_auto_approve:true`: all non-rejected client-signing requests sign without operator review, including those matching review rules.
- cosigner component requests: ignored; the verdict is reject.

Under the shipped signer default, route misses and non-transfer types produce
no verdict, so with the switch on a key with no document of its own signs
whatever the default does not reject, and with it off a
human approves. Turning the switch on without per-key documents is that
choice.

## Transfer Routing

`transfer_policy` is the implemented v1 route table for direct transfer
movements. The same routing engine applies to both client-signing and
cosigner evaluation, reading the document that governs the signing key: its
own, or the node default. Transfer routing is not projected through admin IPC
as separate settings; it travels only inside whole policy documents.

For client signing, a route match means "allowed to continue through the
normal policy phases"; it does not approve signing and never produces an
Always Approve verdict.

For cosigner, routing is the allow-list for the transfer types, `pay` and
`axfer`. A cosigner component request is eligible to sign only when every
target's type is allowed, every movement extracted from a target is covered by
a matching route, and no route or transaction guard produces a deny verdict.
A target of any other type the document allows has no movements, so routing
gives it no verdict: its type verdict alone authorizes it. A cosigner document cannot express review-producing behavior, so a
cosigner route outcome is always sign or reject. In other words: for client signing, routing is a
guardrail; for cosigner, routing is an allow-list.

Always Deny and deterministic transaction guards run before cosigner
allow-list success. A route match cannot rescue a target rejected by type,
rekey, close-out, clawback, fee, amount, blocked-destination, or
unsupported-shape rules.

For client-signing evaluation, an `on_no_route: review` miss produces Always
Review. Cosigner documents cannot express review or operator-default routing
outcomes, so operators keep review behavior in signer documents and write a
deterministic allow-list in cosigner documents.

For operator examples and troubleshooting, see
[USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md).

Routing's shape is deliberately conservative:

- For client signing, it produces only Always Deny or Always Review verdicts.
  A matching route is allow-to-continue, not approval, because fee, rekey,
  close-out, clawback, warning, threshold-guard, and Operator Default
  behavior must still be able to apply.
- For cosigner, it is an allow-list: every target movement must be covered
  by a matching route, and any deny verdict rejects the request.
- It denies by absence rather than by general explicit deny routes. In v1,
  operators grant allowed source/asset/destination paths. In a signer
  document, `on_no_route` decides what a miss means; in a cosigner document,
  every miss rejects. The narrow exception is `blocked_destinations`,
  a global concrete-address deny list that runs before route matching. This
  avoids source-scoped and route-local deny/allow precedence rules.
  `on_no_route: review` lets client signing send route misses to operator review.
- Threshold-map transfer guards are evaluated independently. Their review/deny
  thresholds and audit rule IDs apply, and routes cannot weaken them.
- Close/clawback reject booleans are evaluated independently. Route-level
  `allow_close:true` and `allow_clawback:true` permit matching movements only
  within routing; they do not override `reject_close_remainder`,
  `reject_asset_close`, or `reject_clawback`. This overlap is permitted rather
  than rejected: the reject booleans always win, so a route allow flag cannot
  weaken them. `check` and `apply` report the overlap as a warning
  ([Advisories](#advisories)); it never blocks an apply.

Routing extracts movements only from direct payment and asset-transfer
transactions:

- `pay` creates a normal ALGO movement from `Sender` to `Receiver`.
- non-zero `CloseRemainderTo` creates an additional `pay_close` movement.
- normal `axfer` creates an ASA movement from `Sender` to `AssetReceiver`.
- an ASA opt-in is represented as `axfer_optin` when the receiver is the
  sender, amount is zero, `AssetSender` is zero, and `AssetCloseTo` is zero.
- non-zero `AssetCloseTo` creates an additional `asset_close` movement.
- clawback is represented as `clawback` when `AssetSender` is non-zero and not
  equal to `Sender`; the route must match `sources`, `asset_sources`, `assets`,
  and `destinations`.

Together, `pay`, `pay_close`, `axfer`, `axfer_optin`, `asset_close`, and
`clawback` are the supported cosigner transfer-movement surface. A target with
non-zero `RekeyTo` is decided by the separate `reject_rekey`/`rekey_policy`
path instead of routing.

Other transaction types produce no routing movement. For client signing they
continue through the remaining policy phases once `transaction_types` allows
them. On a cosigner node, a type the document doesn't allow is rejected by the
transaction-type rule, and one it does allow is authorized by its type verdict
alone, subject to the document's other transaction rules; the advisories report
each such type ([Advisories](#advisories)). Passthrough, foreign, and non-target
group slots are not governed by this signer's route table because this signer is
not producing signatures for those slots.

For each extracted movement, routing checks `blocked_destinations` before
network-dependent route matching. The block applies to normal ALGO payment
receivers, ALGO close remainder destinations, normal ASA transfer receivers,
ASA close-out destinations, and ASA clawback receivers. ASA opt-ins are not
blocked by this field. Because the blocked list is global, it can reject even
when the transaction `GenesisHash` is unknown.

After that check, routing resolves the transaction `GenesisHash` to a network
token. If the hash cannot be resolved, routing emits
`transfer_policy:unknown_genesis_hash`. In a signer document its tier follows
`on_no_route`: Always Deny for `reject`, Always Review for `review`, and no
routing verdict for `operator_default`. In a cosigner document it is always
Always Deny.

Verdict production for each movement:

1. If the movement kind is covered by `blocked_destinations` and the movement
   destination is blocked, Always Deny.
2. Matching routes are collected by network, source, asset, destination, and,
   for clawback only, asset source.
3. If no route matches a close-out movement, apply `close_on_no_route`.
4. If no route matches a clawback movement, apply `clawback_on_no_route`.
5. If no route matches any other movement, apply `on_no_route`.

   A cosigner document has none of these three fields; every miss in steps 3
   to 5 is Always Deny.
6. A close-out movement with matching routes is Always Deny unless at least one
   matching route has `allow_close:true`.
7. A clawback movement with matching routes is Always Deny unless at least one
   matching route has `allow_clawback:true`.
8. If the amount is known and any matching route has a `reject_above` for the
   movement's network and asset, the lowest such threshold wins; amounts
   strictly greater than that value are Always Deny.
9. If the amount is known and any matching route has a `review_above` for the
   movement's network and asset, the lowest such threshold wins; amounts
   strictly greater than that value are Always Review.
10. Otherwise, client-signing routing produces no verdict and the request
   continues to warning review, explicit auto-approval, or Operator Default.
   For cosigner routing, a target movement that reaches this step is
   covered by policy; if every target movement is covered and no deny guard
   matched, the transfer-policy portion of cosigner authorization succeeds.

No movement is exempt from routing. The self no-op shape used by
`auto_approve_self_noop_transfer` is routed like any other transfer, so under
`"on_no_route": "reject"` it needs a route to `self` (the shipped default's
`self-transfer` route is one). Signer-generated LogicSig-budget dummy
transactions are not signer requests and are never routed. For cosigner, the
self no-op predicate never fires because it requires signer-owned address
context.

Non-routing rule IDs:

- `transaction_type:<type>` for a `transaction_types` `reject` or `review`
- `reject_all_rekeys` or `reject_foreign_rekey`, the `rekeys` value that
  rejected
- `reject_close_remainder`, `reject_asset_close`, and `reject_clawback`: each
  reject flag emits its field name
- `max_fee_exceeded` for `max_fee_microalgos`
- `max_algo_payment_exceeded`, `max_asa_amount_exceeded`, and
  `unknown_genesis_hash` for `limits.*.reject_above`
- `review_algo_payment_exceeded`, `review_asa_amount_exceeded`, and
  `review_unknown_genesis_hash` for `limits.*.review_above`
- `always_review_warnings`
- `auto_approve_self_noop_transfer`
- `host_rekey_requires_review`

Routing rule IDs:

- `transfer_policy:blocked_destination`
- `transfer_policy:route_miss`
- `transfer_policy:unknown_genesis_hash`
- `transfer_policy:close_route_miss`
- `transfer_policy:clawback_route_miss`
- `transfer_policy:close_rejected`
- `transfer_policy:clawback_rejected`
- `transfer_policy:<route_id>:close_rejected`
- `transfer_policy:<route_id>:clawback_rejected`
- `transfer_policy:<route_id>:reject_above`
- `transfer_policy:<route_id>:review_above`

The per-route IDs use the stable grammar
`transfer_policy:<route_id>:<outcome>`, where `<outcome>` is one of
`close_rejected`, `clawback_rejected`, `reject_above`, or `review_above`.
`review_above` rule IDs are client-signing-only. Cosigner can emit
blocked-destination, route-miss, close/clawback rejection, unknown-genesis, and
`reject_above` IDs, but review-producing route outcomes are invalid for
cosigner component requests.

Cosigner component policy rule IDs are the common rule IDs above (type,
reject flags, fee, limits, routing) plus one cosigner-only ID:

- `cosigner_policy:reject_rekey`

It is emitted when the cosigner rejects a non-zero `RekeyTo` because
`reject_rekey` is set, the rekey shape is unsupported (not a pure 0 ALGO
self-payment without close remainder), or `rekey_policy.allowed` has no
matching sender-to-target edge. A cosigner key with no document of its own is
governed by the default like any other key; under the shipped deny-all
default every request is rejected with `transaction_type:<type>`.

An external check refuses with `external_check:<check_id>` when one of its
rules does not hold, and with `external_check:<check_id>:<outcome>` when it
could not be judged:

- `unavailable`: the lookup failed, or the node cannot run checks;
- `missing_fact`: the unit lacks a fact the check uses;
- `token_not_set`: the source declares a token and the document's selector
  has none set for it, or one set for another destination: another
  `base_url`, pins, header or prefix (`apadmin source token set` sets one);
- `too_many_lookups`: the request would need more than 32 lookups.

See [External Sources and Checks](#external-sources-and-checks).

## Transaction Scope

For client signing, Always Deny, Always Review, and Always Approve rules
evaluate signer-controlled request slots only. Passthrough and foreign slots
are not signed by this signer, so they are not evaluated by this signer's
transaction-level policy (the transaction-type rule included). They still
participate in request planning, group consistency checks, group context,
warning display, approval rendering, and audit visibility, and a warning on a passthrough or foreign leg always forces
review, whatever `always_review_warnings` says. The `rekey_target_not_valid`
signer invariant, which is not policy, judges them as it judges every
position.

For cosigner, the evaluated slots are the `target_indices` of a
`/sign/component` request. The cosigner node does not own the sender
account; "target" means "transaction this cosigner is being asked to authorize"
rather than "transaction signed by a key this identity holds." Non-target
group members (including passthrough slots prepared by the user signer and
foreign slots) participate in group context, warning display, and the
operator-facing approval description, but they do not receive their own
cosigner policy verdict.

Groups receive group-level approval. A grouped request does not fan out into
separate per-transaction human approvals. For cosigner this is trivially
true because no human approval is involved.

Broader group-level or structural policy constraints are not part of this compatibility surface.

## Bounded Authorization Interaction

The `bounded2` on-chain envelope is independent of signer policy. Signer policy may
reject a transaction admitted by the LogicSig but can never widen the compiled
envelope or raise its `max_fee`.

Every transaction classified onto a bounded rekey path, spending-key
(`spending_rekey`, cosigned or not) or listed (`listed_rekey`), triggers the
stable client-signing Always Review rule
`host_rekey_requires_review`, on ordinary `/sign` and on the `cosigned2`
base component step alike. The rule runs after hard
rejection and before every Always Approve or Operator Default path. It therefore
defeats `auto_approve_self_noop_transfer` and warning configuration;
`user_auto_approve:true` satisfies it without a prompt.
A client intent to simulate is not an exception because apsigner releases the
same executable signatures and receives no simulation designation.

A rekey on an *only these* account to an address not on its list never reaches
policy: the planner refuses it with `rekey_target_not_listed`, because the
program would reject it. Under *plus cosigned* such a target is a cosigned rekey
instead. A listed rekey does reach policy, where
`reject_foreign_rekey` counts its target as declared (see
[Always Deny](#always-deny)) and `reject_all_rekeys`
rejects it. It remains a warning finding: the warning says the transaction hands
the account to an address on its rekey-to list and, when this signer does not hold
that address, that the account leaves this signer's custody.

Policy decides on two nodes for a cosigned rekey. Signer policy and approval gate
the spending key's base component as for any rekey; the cosigner node then
applies `reject_rekey`, the `rekey_policy` edge and the pure shape before its key
signs. A listed rekey is decided by signer policy and approval alone: the
cosigner is never asked.

The approval description names the operation, sender, rekey target,
transaction fee and compiled ceiling, and authorization mode; a listed rekey's mode
is "spending key only, to an address on the account's rekey-to list". See
[ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md).

## Rotating Account Interaction

A rotating account (`signing_flow: rotating1`) rekeys on every spend. The
rotation target is the signer's own next stage, derived from the account's
seed but never stored as a key file. For that request only, the signer adds
the target to the held-address set, so `reject_foreign_rekey` treats it as
the signer's own address, and marks it as a protocol rekey, which no
`rekeys` value rejects: the signer set
the `RekeyTo` itself and proved it derives from the seed before approval
ran, so warning analysis reports no finding for it and
`always_review_warnings` does not match on it. A rotating spend therefore
reaches the operator only through the same rules as any other spend from
that key. Every other rule applies unchanged, and any other dangerous field
on the spend (an asset close, a clawback) is still a finding, as on any other
spend. The approval
description names the signing stage, the target stage and the target
address.

There is no exit from the scheme: a rotating account leaves it by moving
its funds out, never by rekeying to an outside address, so no rule needs to
distinguish one rekey target from another. See
[ARCH_SIGNING.md](ARCH_SIGNING.md#rotating-accounts-rotating1).

## The Boundary

The policy document is the signer/cosigner interface. A node accepts, signs,
and enforces exactly what this format and its semantic checks admit; it does
not care what produced the document. People, LLMs, scripts, and external tools
are all producers outside the boundary.

Consequences:

- Every rule the node relies on is checked at acceptance (`apadmin policy
  check`/`apply`, `apstore policy check`/`sign`, and every load), never only by
  a producer.
- Errors name the failing location as a JSON Pointer, so any producer can fix
  the exact field.
- The schema is a versioned contract. Changing it is a deliberate new
  `format` version.
- There is no policy editor in the node. Review happens through `check` and
  `diff` before `apply`, which shows the same diff and asks for confirmation.
- `appolicy` (`cmd/appolicy`, core in `internal/signerapp/policyauthor`) is a
  producer: it checks, formats, and explains policy files offline with the
  node's own decoder and advisories, and never talks to a node or writes a
  store. For files from an export (`apadmin policy export --all`) it reads
  the node context the export wrote, `.appolicy/node.json`
  (`aplane.policy-node-context.v2`, selected by `internal/policyexport`), and
  checks admission against it, as errors; otherwise against the built-in
  networks and assets, as warnings. It uses the exported networks and ASA
  table exactly, never merging newer built-ins into them, and never reads a
  signer data directory (`test/arch/appolicy_boundary_test.go` keeps it off
  the store and the admin protocol). `appolicy try` and `appolicy test` ask
  what a document decides through the node's own pure evaluator
  (`policyeval`), for one direct transfer at a time: they are not a full
  transaction simulator and not an oracle for the policy a node runs now.
  For a cosigner document with external checks they plan the lookups with
  the cosigner's own `externalcheck.BuildPlan` and judge each check on an
  answer the author supplies (`try --answer`, or a case's `answers`) with
  `externalcheck.ParseAnswer` and `externalcheck.JudgeOffline`, or on a named
  lookup failure (a case's `failures`, `externalcheck.FailureOf`). They never
  contact a source and never see a token. Offline there is no request ID, so
  `JudgeOffline` passes the string at a check's `echo_pointer` to `Judge` as
  the request ID and reports the echo as unverified; `Judge`, which the
  cosigner runs, still compares the echo with the ID it sent.
  Saved cases, which the operator writes, live in `.appolicy/cases.json` in
  the workspace, in their own
  format, `aplane.policy-cases.v1` (`policyauthor/cases.go`), separate from
  the node context and from the daemon's verdict fixtures. A case may carry,
  per check ID, `answers` (one `answer` for every unit, or `by_path`, one per
  rendered request) and `failures`; both fields are optional, so the format
  keeps its name. An export of a cosigner records, beside the context and
  outside its digests, the source names every selector with a token has one
  for and the binding each was set with, a key that follows the node default
  and has no document of its own included (`source_tokens` in
  `.appolicy/node.json`, read from the node's `source_token_list`, a page at
  a time, which needs `policy.update`). A selector it does not list had
  none. `appolicy check` then reports `external_check:token_not_set` for a
  source that takes a token its selector lacked at the export, or held for
  another destination than the file's; from an export that recorded no names (a
  signer, a session without `policy.update`, a rescue that could not read a
  token file) it reports nothing about tokens. Since the names are not digested, a token set or removed
  after the export does not make `apadmin policy apply` refuse the export as
  stale: tokens are not policy, and a live apply reports the advisory
  against the live token index. The commands and the case format are
  described for operators in
  [USER_POLICY.md](USER_POLICY.md#checking-policy-files-offline-with-appolicy).
- apadmin's policy editor (`policyauthor/authortui`, hosted by
  `internal/signerapp/signertui`; see
  [ARCH_ADMIN.md](ARCH_ADMIN.md#policy-editor)) lays out one document as an
  outline and fields over a `policyauthor.Session`, checked against the live
  node's context (`policyauthor.LiveNodeContext`). A document's strings (a
  JSON `\u001b` decodes to a raw ESC) can hold terminal control sequences or
  bidirectional controls, so the editor shows each as its escape, as the rest
  of the apadmin TUI does
  ([ARCH_ADMIN.md](ARCH_ADMIN.md#showing-outside-text)): the views escape the
  text they lay out, and the whole body passes through `termsafe.Screen`.
  The value in the edit bar is shown escaped but edited as it is.
- Comments are a producer convenience, not part of the format. The apadmin
  policy commands and the apadmin TUI accept `//` and `/* */` comments
  outside strings and remove them (`policytext.StripComments`) before the
  document is sent, so the node never sees or stores them. `apstore policy
  check|sign` act on documents already in the store, which must be strict
  JSON.
- Nothing in a document is implied. Every verdict-bearing field is required,
  and the decoder fills in no defaults. The one exception: a cosigner
  document may omit `transaction_types["*"]`, and every unnamed type is then
  rejected (see [Transaction Types](#transaction-types)). Optional fields are only those
  whose absence means "no such thing": no description, no thresholds, no sets, no
  blocked destinations, no rekey edges.

The machine-readable schema is
[`pkg/policyschema/policy.v1.schema.json`](../pkg/policyschema/policy.v1.schema.json)
(JSON Schema 2020-12). It is a `oneOf` over a signer variant and a cosigner
variant discriminated by `role`, each with `additionalProperties: false`, so
a field the role does not support fails the schema before it reaches the
node. Examples are in
[`test/contracts/policy/v1/`](../test/contracts/policy/v1/): valid documents at
the top level, named for the role and shape they exercise
(`signer_default.json`, `signer_key_full.json`, `signer_key_minimal.json`,
`signer_uint64_max.json`, `cosigner_default.json`, `cosigner_key_full.json`,
`cosigner_key_minimal.json`); schema-invalid documents in `invalid/`; and
documents the schema accepts but the node's semantic rules reject in
`semantic_invalid/`. The fixture test decodes each valid document against the
role its name states. The judge fixtures in
[`test/contracts/policy/v1/external/`](../test/contracts/policy/v1/external/README.md)
(`aplane.policy-external-judge.v1`) freeze the external check rule
semantics: each case is a check's rules and optional `echo_pointer`, a
unit's facts, an answer and the expected pass or fail, run through the
decoder, the answer reader and `externalcheck.Judge`.

## Role Domains

One document format serves both roles. The `role` field selects the field
set and must match the node role; the `key` field says whether the document
is the node default or one key's own.

A signer document:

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
  "auto_approve_self_noop_transfer": true,
  "max_fee_microalgos": "1000",
  "transaction_types": { "*": "allow", "appl": "review" },
  "limits": {
    "mainnet": { "algo": { "review_above": "100000000" } }
  },
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "routes": []
  }
}
```

A cosigner document, here for one key:

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "<WitnessKeyID>",
  "reject_close_remainder": false,
  "reject_asset_close": false,
  "reject_clawback": false,
  "reject_rekey": false,
  "max_fee_microalgos": "2000",
  "transaction_types": { "*": "reject", "pay": "allow", "axfer": "allow" },
  "transfer_policy": { "routes": [] },
  "rekey_policy": {
    "allowed": [
      { "sender": "<address-or-@set>", "targets": ["<address-or-@set>"] }
    ]
  }
}
```

The signer field set has no `reject_rekey` or `rekey_policy`, which belong to
the cosigner field set; the cosigner field set has none of the signer's
review-producing or ownership-referencing fields. Field tables with the
required/optional/rejected column per role are in
[Fields](#fields).

Client-signing semantics:

- Some fields are valid only in a signer document because their semantics
  reference "this signer owns the account" (`rekeys`,
  `auto_approve_self_noop_transfer`) or their verdict only makes sense with an
  operator above the signer (`always_review_warnings`, `review_above`
  thresholds, `on_no_route: review`, `transaction_types` `review`).

Cosigner semantics:

- `reject_rekey` and `rekey_policy` are valid only in a cosigner document.
- `rekeys`, `always_review_warnings`,
  `auto_approve_self_noop_transfer`, `review_above`, and the three route-miss
  actions do not exist there.
- `transaction_types` may `allow` any type, `*` included; `review` is never
  accepted. `*` may be omitted, and every unnamed type is then rejected:
  `{ "pay": "allow", "axfer": "allow" }` is a complete map. A `keyreg` verdict
  never covers nonparticipation, which the node always refuses.
- `transfer_policy` is required and is the allow-list for `pay` and `axfer`.
  Route misses, unallowed close-outs, and unallowed clawbacks always reject.
  A type routing doesn't govern is authorized by its type verdict alone, and
  the document's advisories say so.
- `rekey_policy` is the allow-list for non-zero `RekeyTo` transactions when
  `reject_rekey` is false. It authorizes only pure 0 ALGO self-payment rekeys
  whose sender and target match an allowed edge. A sender or a target may be
  `*`. A target may be `self`, the sender's own address: a rekey back to the
  account's own key. `self` is not a sender term, since a sender is always
  itself; use `*`.
  On a cosigned bounded account it sees cosigned rekeys only: a listed rekey
  never asks the cosigner, so neither `rekey_policy` nor `reject_rekey` applies
  to it.

A signer document's `transfer_policy` that contains review-producing behavior
(`on_no_route: review`, `review_above`, and similar fields) is valid for client
signing, but it is not a cosigner allow-list. Cosigner authorization comes only
from the document that governs the requested cosigner key.

## Parsing

- UTF-8 JSON object, at most 1 MiB. No comments: a producer that accepts
  them removes them before sending (see [The Boundary](#the-boundary)).
- Unknown fields are rejected at every level, including fields the other
  role supports.
- **Duplicate object keys are rejected.** Standard decoders silently keep the
  last value, so the node uses a decoder that detects duplicates.
- Trailing data after the document is rejected.
- `format` is required and must be `aplane.policy.v1`.
- `role` is required and must be `signer` or `cosigner`, and must equal the
  node role: a signer document is not accepted on a cosigner node, nor the
  reverse. The role selects which fields are required and which are
  rejected.
- `key` is required and must be `default` or the selector of a key the role
  can hold: an Algorand address (checksum verified) on a signer node, a
  Witness Key ID on a cosigner node. It must equal the file name the
  document is stored as, or the key the request names it for.
- Amounts are decimal strings in base units (microAlgos for ALGO, base units
  for an ASA), e.g. `"5000000"`, from `0` through `18446744073709551615`
  (uint64) without leading zeros. ASA IDs in `asa:<id>` share that range,
  starting at `1`. JSON numbers are rejected because many producers lose
  precision above 2^53. The schema enforces the exact range, so producers
  catch overflow before the node does.

## Terms

| Term | Syntax | Meaning |
|------|--------|---------|
| Address | 58-character Algorand address | One account; checksum is verified |
| Witness Key ID | 52-character uppercase base32 | One cosigner key |
| Network | `^[a-z0-9][a-z0-9_-]*$`, max 64 | A configured network token, e.g. `mainnet` |
| Asset | `algo` or `asa:<id>` | One asset; ASA IDs are network-specific |
| Set reference | `@<name>` | A named set defined in the same document |
| Wildcard | `*` | Any value in that position |
| `self` | `self` | Destinations only: the movement's own source |
| Transaction type | `pay`, `axfer`, `acfg`, `afrz`, `keyreg`, `appl`, `stpf`, `hb`, or `*` | A `transaction_types` entry; `*` covers every type the map does not name |

Bare numeric ASA IDs are not accepted; write `asa:<id>`.

## Fields

One document type serves both roles. The role column says whether a field is
required, optional, or rejected on each role; a rejected field fails the
schema and the decoder. Nothing has a default: a required field that is
absent is an error, and an optional field that is absent means none.

| Field | Type | Signer | Cosigner | Meaning |
|-------|------|--------|----------|---------|
| `format` | `"aplane.policy.v1"` | required | required | Document format |
| `role` | `"signer"` \| `"cosigner"` | required | required | Node role the document is for; must equal the node's |
| `key` | `"default"` or selector | required | required | The document this is: the node default, or one key's own; must equal the file name |
| `description` | string, at most 1024 characters | optional | optional | Notes for reviewers |
| `rekeys` | `"reject_all_rekeys"` \| `"reject_foreign_rekey"` \| `"allow_rekeys"` | required | rejected | Reject every rekey, a rekey to an address this signer does not hold and the signing account does not list, or none |
| `reject_close_remainder` | bool | required | required | Reject ALGO close-outs |
| `reject_asset_close` | bool | required | required | Reject ASA close-outs |
| `reject_clawback` | bool | required | required | Reject ASA clawbacks |
| `reject_rekey` | bool | rejected | required | Reject every rekey the cosigner is asked to sign; when false, `rekey_policy` decides |
| `always_review_warnings` | bool | required | rejected | Send warning findings to operator review |
| `auto_approve_self_noop_transfer` | bool | required | rejected | Auto-approve a constrained self no-op transfer |
| `max_fee_microalgos` | amount | required | required | Reject a higher transaction fee; `"0"` is no cap |
| `transaction_types` | map | required | required | Per-type verdict, evaluated before every other rule; see [Transaction Types](#transaction-types) |
| `limits` | limits | optional | optional | Per-network, per-asset thresholds: `review_above` and `reject_above` on a signer node, `reject_above` only on a cosigner node |
| `address_sets` | sets | optional | optional | Named address sets for routes and rekey edges |
| `asset_sets` | sets | optional | optional | Named asset sets for routes |
| `transfer_policy` | object | required | required | Transfer routing; see below |
| `rekey_policy` | object | rejected | optional | `allowed: [{sender, targets}]` rekey edges |
| `external_sources` | map | rejected | optional | REST sources by name; see [External Sources and Checks](#external-sources-and-checks) |
| `external_checks` | list | rejected | optional | Refuse-only checks over the sources' JSON answers; set with `external_sources` or not at all |

`transfer_policy`:

| Field | Type | Signer | Cosigner | Meaning |
|-------|------|--------|----------|---------|
| `on_no_route` | `reject` \| `review` \| `operator_default` | required | rejected | Verdict for an unmatched movement |
| `close_on_no_route` | same | required | rejected | Verdict for a close-out no route allows |
| `clawback_on_no_route` | same | required | rejected | Verdict for a clawback no route allows |
| `blocked_destinations` | addresses | optional | optional | Always rejected as destinations; checked before route matching |
| `routes` | routes | required | required | The allow-list; may be empty; order does not grant priority |

A document always routes: there is no switch that turns routing off. A
signer document that wants routing to decide nothing has no routes and
`operator_default` for the three miss actions (a `*` to `*` route would still
reject close-outs and clawbacks, which need `allow_close`/`allow_clawback`); a
document with no routes and `on_no_route: reject` rejects every transfer.

Each document is self-contained; sets are not shared between documents, and
a key's document does not see the default's sets.

### Transaction Types

`transaction_types` maps a transaction type, or `*`, to `allow`, `review`,
or `reject`. The `*` entry covers every type the map does not name. It is
required on a signer node, where it is a choice; on a cosigner node it may be
omitted, and a missing `*` rejects. The verdict is evaluated first, before every other rule: `reject` is
Always Deny and `review` is Always Review, both with rule ID
`transaction_type:<type>`; `allow` lets the transaction continue through the
other rules (routing and limits for `pay` and `axfer`). A compiled policy
with no map rejects every type.

On a cosigner node every value is `allow` or `reject`: a cosigner has no
operator, so `review` is refused. Any type may be allowed, `*` included.
Routing governs `pay` and `axfer`. Any other allowed type has no route table
behind it: the cosigner signs it for any account composed with the key, on
the type verdict alone, subject to the document's other transaction rules
(the fee cap among them). The document's advisories report each such type
(`policy_scope:cosigner_type_without_routing`). No verdict covers a `keyreg`
with nonparticipation, which the node refuses before any policy. A cosigner
document may leave `*` out; the decoder records no entry, every type the map
does not name resolves to `reject` with rule ID `transaction_type:<type>`,
and the policy diff treats an omitted `*` as equal to an explicit
`"*": "reject"`.

```json
"transaction_types": { "*": "reject", "pay": "allow", "axfer": "allow", "keyreg": "review" }
```

## Routes

| Field | Type | Meaning |
|-------|------|---------|
| `id` | `^[a-z0-9][a-z0-9_-]*$`, max 64 | Unique within the document; appears in rule IDs |
| `description` | string | Notes for reviewers |
| `networks` | `["*"]` or network list | Networks the route applies to |
| `sources` | address terms | Senders the route covers |
| `assets` | asset terms | Assets the route covers |
| `destinations` | address terms or `self` | Receivers the route allows |
| `limits` | limits | Thresholds for this route; `reject_above` only on a cosigner node |
| `allow_close` | bool | Allow close-outs to these destinations |
| `allow_clawback` | bool | Allow clawbacks; requires `asset_sources` |
| `asset_sources` | address terms | Accounts assets may be clawed back from |

`id`, `networks`, `sources`, `assets`, and `destinations` are required.

Network names are APlane network context tokens as defined in
[ARCH_NETWORKS.md](ARCH_NETWORKS.md). A route's
`networks` field may be exactly `["*"]` or a list of concrete tokens, but not a
mix of `*` and concrete tokens.

Address sets accept either a flat list, which applies on every network, or a
map keyed by network context token. `*` is not a valid network key inside an
address set; use the flat-list shape for all-network membership. A list may
be empty, the flat one or one network's, and then matches no address: a
route or rekey edge that needs a member of it matches nothing. A network map
names at least one network. Asset sets
are maps from network context token to asset terms (`algo` or `asa:<id>`); they do not accept a
flat-list shape because ASA IDs are network-local.

`blocked_destinations` is a flat list of concrete Algorand addresses. It does
not accept `self`, `*`, or `@address_set` terms. The list is global in v1:
it is not source-scoped, asset-scoped, or network-scoped.

## Limits

```json
"limits": {
  "mainnet": {
    "algo":         { "review_above": "100000000", "reject_above": "1000000000" },
    "asa:31566704": { "reject_above": "5000000000" }
  }
}
```

Limits are keyed by network, then by asset, so a threshold always applies to
exactly one asset in its own base units. The same shape is used at document
level and on routes. Each threshold object sets at least one of
`review_above` and `reject_above`; on a cosigner node `review_above` is
rejected and `reject_above` is required.

Document-level and route-level limits are separate checks and both apply: a
movement is rejected or sent to review if it exceeds the document's threshold
for its asset or the strictest threshold among its matching routes. An asset a
route covers but its `limits` does not mention has no route-level threshold;
document-level limits still apply to it.

## External Sources and Checks

A cosigner document may define **external checks**: REST lookups whose JSON
answers must satisfy rules the document states, and the **sources** those
lookups go to. A signer document carries neither field.

Checks only refuse. They judge a request the policy would sign, and every
rule of every check that applies must hold for it to be signed. They can
never allow what the policy rejects. Any lookup that cannot be made or read
refuses the request.

**Tokens.** A source that declares a `token` is sent the token its
selector holds: the document's key, `default` for the node default. Tokens
are set with `apadmin source token set` and kept encrypted in the store with
the key, never in a document (see
[ARCH_STORE.md](ARCH_STORE.md#source-token-files)). Each token is bound to
the destination it was set for: the source's `base_url` as written, its
`tls_pins`, its token `header` and its `prefix`. A change of any of them
leaves the token unsent until it is set again for the new destination or
the document moves back (see
[ARCH_SECURITY.md](ARCH_SECURITY.md#external-source-tokens)). A check on a
source that declares a token the selector has none of, or one bound to
another destination, refuses with `external_check:<id>:token_not_set`, and a
live check or apply by a session with `policy.update`, a rescue, and
`appolicy check` against an export that recorded the node's tokens warn of
it (`external_check:token_not_set`, see [Advisories](#advisories)): an apply
that moves a source names the token it leaves behind. Which
sources have a token is readable only at `policy.update`
([ARCH_ADMIN.md](ARCH_ADMIN.md)). A node that
cannot run checks at all refuses with `external_check:<id>:unavailable`.

```json
"external_sources": {
  "screening": {
    "base_url": "https://screen.example.com/api",
    "token": { "header": "Authorization", "prefix": "Bearer " },
    "timeout_ms": 2000,
    "max_response_bytes": 65536
  },
  "ops": { "base_url": "http://127.0.0.1:8650" }
},
"external_checks": [
  {
    "id": "screen-destination",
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
  },
  {
    "id": "ops-switch",
    "source": "ops",
    "scope": "request",
    "networks": ["*"],
    "path": "/signing/{witness_key}",
    "require": [ { "pointer": "/enabled", "op": "eq", "bool": true } ]
  }
]
```

### Sources

`external_sources` maps a source name (`^[a-z0-9][a-z0-9_-]*$`, at most 64
characters) to a source. A document has at most 8.

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `base_url` | URL, at most 512 characters | yes | Scheme, host, optional port and path prefix of every lookup |
| `token` | object | no | Absent: no token is sent. Present: the key must have a token for this source |
| `token.header` | header name, at most 64 characters | yes, in `token` | Header that carries the token |
| `token.prefix` | printable ASCII, at most 32 characters | no | Written before the token, for example `"Bearer "` |
| `timeout_ms` | whole number, 100 to 10000 | no | Per lookup; absent means 2000 |
| `max_response_bytes` | whole number, 1 to 1048576 | no | Answer size cap; absent means 65536 |
| `tls_spki_sha256` | list of 1 to 8 pins | no | Pinned server keys |

- **`base_url`** is `https://` with a host, or `http://` when the host is
  `localhost` or a loopback address literal. It has no user info, query or
  fragment, and its path follows the literal path rule below.
- **`token.header`** is none of the headers the cosigner sets itself: `Host`,
  `Content-Length`, `Content-Type`, `Accept`, `Cache-Control`, `User-Agent`,
  `X-Aplane-Request-Id`.
- **A pin** is the padded standard base64 of the SHA-256 of an acceptable
  server SubjectPublicKeyInfo: 32 bytes, written canonically. Pins are for
  `https://` sources only.
- **The token itself is never in the document.** A policy document is
  exported and reviewed in plain text; a token is a secret kept with the key.

### Checks

`external_checks` lists at most 8 checks.

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `id` | `^[a-z0-9][a-z0-9_-]*$`, max 64 | yes | Unique within the document; appears in rule IDs |
| `description` | string | no | Notes for reviewers |
| `source` | source name | yes | A source of this document |
| `scope` | `request` \| `transaction` \| `movement` | yes | What one lookup is for |
| `networks` | `["*"]` or network list | yes | Networks the check applies to, as on routes; a listed network the node does not map is refused at admission (`admission:unknown_network`), as a route's is |
| `movement_kinds` | list of movement kinds | no; `movement` scope only | Kinds the check applies to; absent means every kind |
| `path` | template, at most 512 characters | yes | Appended to the source's `base_url` path; starts with `/` |
| `query` | map of name to template, at most 16 | no | Query parameters, written in name order |
| `echo_pointer` | JSON Pointer | no | The answer must hold the lookup's request ID at this pointer |
| `require` | list of 1 to 8 rules | yes | Every rule must hold |

**Scopes and facts.** A check runs once per unit of its scope: once per
component request, once per transaction the cosigner signs, or once per
transfer movement of such a transaction, in the movement model of
[Transfer Routing](#transfer-routing). Facts are the values a template or a
rule can use. A scope has its own facts and those of the scopes above it.

| Fact | Scope | Value |
|------|-------|-------|
| `network` | request | The group's network context token; absent when the node knows no network for the genesis hash |
| `witness_key` | request | The requested Witness Key ID, canonical: the request's `component_key` with surrounding space trimmed, as the key lookup and the policy selection use it |
| `sender` | transaction | The transaction's sender address |
| `txid` | transaction | The transaction ID |
| `type` | transaction | The transaction type, for example `pay`: one of the [transaction types](#transaction-types) a document names; absent for any other type |
| `fee` | transaction | Fee in microAlgos (a number) |
| `rekey_to` | transaction | The rekey target; absent when the transaction does not rekey |
| `kind` | movement | `pay`, `pay_close`, `axfer`, `axfer_optin`, `asset_close`, `clawback` |
| `source` | movement | The movement's source account |
| `asset_source` | movement | The account an asset is clawed back from; `clawback` only |
| `destination` | movement | The movement's destination |
| `asset` | movement | `algo` or `asa:<id>` |
| `asset_id` | movement | `0` for ALGO, else the ASA ID (a number) |
| `amount` | movement | Amount in base units (a number); absent on a close-out |

No fact is free text: the note, application arguments and asset names are
never facts, so a transaction cannot put arbitrary characters into a lookup.
Every fact is the node's own rendering of a value from a fixed vocabulary or
a fixed encoding: an address, a transaction ID, a Witness Key ID, a decimal
number, a movement kind, `algo` or `asa:<id>`, a network token, or a
transaction type the document format knows. A transaction whose type is any
other text has no `type` fact, and a network the node does not know is no
`network` fact (a cosigner refuses an unknown genesis hash before policy, so
no request reaches the checks without one). A unit that lacks a fact its check uses is refused with
`external_check:<id>:missing_fact`.

**Templates.** A template is literal text with `{fact}` placeholders, each a
fact of the check's scope. Braces have no other use.

- Literal text in `path` (and in a `base_url` path) is RFC 3986 path
  characters and `/`, with no `%`, no `?` or `#`, no `.` or `..` segment and
  no empty segment. Percent-encoding is refused so that no encoded `..` or
  `/` can hide in a document.
- A query parameter name matches `^[A-Za-z0-9._~-]+$`. A query value is at
  most 256 characters and has no control characters.

**Rules.** A rule compares the value at `pointer`, an RFC 6901 JSON Pointer
into the answer, with one operand.

| `op` | Operand | The value must be |
|------|---------|-------------------|
| `eq`, `ne` | `number`, `string`, `bool` or `fact` | Of the operand's type |
| `lt`, `le`, `gt`, `ge` | `number`, or a `fact` that is a number | A JSON number |
| `in`, `not_in` | `numbers` or `strings`, 1 to 64 entries | Of the list's element type |
| `present`, `absent` | none | Present, or absent |

A `number` operand is a decimal string of at most 40 digits, without
exponent or leading zeros, as amounts are. A `string` operand is at most
1024 bytes.

### Running the checks

`runCosignerGates` runs the checks last, after the policy verdict
(`internal/signerapp/signing/external_checks.go`). Nothing is looked up for
a request an earlier gate refused, so transaction facts leave the node only
when the answer is not already no.

1. **Plan** (`externalcheck.BuildPlan`). For every check and every unit it
   applies to, the request is rendered and the unit's facts are kept.
   Identical requests are merged into one lookup. A unit that lacks a fact
   its check uses refuses here, before any lookup. A request may need at most
   32 lookups.
2. **Fetch** (`externalcheck.Fetcher`). At most 4 lookups are in flight per
   request and 16 per URL origin (`scheme://host:port`) across the node,
   however a source writes it: the host's case, an address's spelling, and the
   scheme's default port written or left out make no other origin. Each lookup
   has its source's timeout, and all of a request's lookups share a
   10-second deadline. The audit record tells the two apart by the context's
   cause: a lookup that ran past its source's timeout fails with `timeout
   after 2s` (the source's `timeout_ms`), and one the shared deadline ended
   with `the request's 10s limit for all lookups ran out`, followed by
   `before the lookup was made` for one still waiting for its place among
   the request's lookups, or `while waiting for a place at the source` for
   one waiting at the origin. A lookup is never started once the deadline
   has passed. Every lookup uses a fresh connection, and nothing is cached.
3. **Judge** (`externalcheck.Judge`). Each check's rules, and its echo when
   it has one, are applied to the answer of its lookup. Checks that share a
   lookup are judged separately.

The first failure refuses the request and cancels the remaining lookups.

**The request.** This shape is what a source can rely on:

```text
GET <base_url path, trailing "/" removed><rendered path>?<query, in name order>
Accept: application/json
Cache-Control: no-store
User-Agent: apsigner/<version>
X-Aplane-Request-Id: <32 hex characters, fresh per lookup>
<token.header>: <token.prefix><token>      (when the source declares a token)
```

A fact is escaped as one path segment in the path, and a query value is
escaped whole. Behind the facts' own forms, rendering refuses a lookup in
which a fact in the path would be empty, `.` or `..`, or would hold `/` or
`\`, and one in which a fact in a query value would be
empty: `external_check:<id>:unavailable`, "a fact would not render as one
path segment" (or "would render empty"). The method is always GET, with no
body and no cookies. The rendered URL must still be at the source's scheme,
host and port.

**The connection.**

- An `https://` source honors the environment's HTTP proxy, as algod and
  the Indexer do, and requires TLS 1.2 or later. Without pins the system
  roots and the host name decide.
- With `tls_spki_sha256`, chain verification is off and the server's key
  is trusted directly, as an SSH host key is. The connection is accepted
  only when the leaf certificate is valid for the host name, is within its
  validity period, and has a pinned public key.
- An `http://` source uses no proxy and connects only to a loopback
  address. The check is made on the address actually dialed, so a
  `localhost` that resolves elsewhere is refused.
- A redirect is never followed.

**The answer.** It is accepted only with status 200, response headers within
16 KiB (`MaxResponseHeaderBytes`), compression disabled (`DisableCompression`)
so the wire body is bounded directly by `max_response_bytes`, and
strict JSON (`internal/strictjson`): valid UTF-8, one value with nothing after
it, no duplicate keys, nesting at most 64 deep, and number literals of at most
64 characters with an exponent within ±64. The `Content-Type` header is not
checked. Anything else is a failed lookup.

**Judging.**

- A rule holds only on a value of the right type. A missing value, a
  `null` and a value of another type all fail, for `ne` and `not_in` too.
- Numbers are compared as exact decimals, never floats: `1`, `1.0` and
  `1e0` are equal, and `-0` equals `0`.
- Strings are compared byte for byte.
- An array is indexed only by `0` or a number without sign or leading
  zeros.
- With `echo_pointer`, the string there must equal the lookup's
  `X-Aplane-Request-Id`.

These semantics are frozen by the judge fixtures in
[`test/contracts/policy/v1/external/`](../test/contracts/policy/v1/external/README.md).

**Refusals.** A refusal is a 403 policy rejection. The requester is told the
check, its rule ID and the unit, for example `external check
screen-destination refused the pay movement of transaction 0
(external_check:screen-destination)`. What the source answered is written
only to the cosigner's audit record, with the source, the request path and
what failed, for example `/risk/score = 72, want le 30`. A quoted string is
cut to 64 characters with control and non-ASCII characters escaped. A signed
request's audit record names the checks that passed and the lookup count.

**Locking.** The fetch step holds a key use (`KeyUseContext`). A lock
cancels its context, which ends every lookup at once, and waits for the
release. A request overtaken by a lock is refused as locked, and one that
was canceled as canceled; neither is audited as a refusal.

## Semantic Rules

Checked at acceptance in addition to the schema:

1. Every address checksum is valid; every amount and ASA ID is within the
   uint64 range (also enforced by the schema).
2. `role` equals the node role, and `key` equals the file name or the key
   the request names the document for.
3. Every `@name` reference resolves to a set of the matching kind in the same
   document.
4. Route IDs are unique.
5. In each threshold, `review_above` ≤ `reject_above` when both are set.
6. Route `limits` name only networks the route covers (any network when
   `networks` is `["*"]`) and only assets the route covers on that network
   (directly, through a referenced set, or through `*`).
7. `allow_clawback` and `asset_sources` appear together; `self` is not
   allowed in `asset_sources` or in a clawback route's destinations.
8. `blocked_destinations` holds addresses only (no sets, `self`, or `*`).
9. `rekey_policy` references only flat address sets; rekey edges are not
   network-scoped. `self` is not a `rekey_policy` sender.
10. `external_sources` and `external_checks` appear together. Check IDs are
    unique, every check names a source of the document, and every source is
    used by a check.
11. A check's templates and `fact` operands use only facts of its scope;
    `movement_kinds` appears only with `scope: movement`; each rule's operand
    fits its `op`.

Errors report the JSON Pointer of the failing value, for example
`/transfer_policy/routes/1/limits/mainnet/asa:31566704/reject_above`.

### Advisories

A valid document can still have a shape worth a second look: one policy
layer cannot weaken another, and a wide choice is easy to make without seeing
what it means. Nothing coherent is refused; the system says what the choice
does. `check` and `apply` report these as warnings
(`internal/policy/advisory.go`); they never block an apply. Each warning
carries the JSON Pointer of the first field its condition names, for example
`/reject_asset_close` or `/max_fee_microalgos`, which is the field an author
would change to resolve it:

| Rule ID | Condition |
|---------|-----------|
| `policy_overlap:reject_close_remainder:route_close_allow` | `reject_close_remainder` is true and a route sets `allow_close` |
| `policy_overlap:reject_asset_close:route_close_allow` | `reject_asset_close` is true and a route sets `allow_close` |
| `policy_overlap:reject_clawback:route_clawback_allow` | `reject_clawback` is true and a route sets `allow_clawback` |
| `policy_overlap:transaction_types:route_unreachable` | A route can never match: `transaction_types` rejects every type it could match (`pay` for ALGO, `axfer` for an ASA; a route with `asset_sources` matches only clawbacks, which are `axfer`). Or it names an asset that only a rejected type moves: ALGO when `pay` is rejected, an ASA (or an asset set holding one) when `axfer` is. An asset set counts only on the networks the route applies to. A route of `"*"` assets names none, so a document that rejects `axfer` to keep to ALGO gets no advisory for it |
| `policy_fee:cosigner_routes_without_fee_cap` | A cosigner document lets the cosigner sign, through a route, a type allowed without routing or a rekey rule that can match, and `max_fee_microalgos` is `"0"`; a cosigner has no warning review, so a transaction it signs could carry any fee |
| `policy_scope:cosigner_type_without_routing` | A cosigner document allows a type other than `pay` or `axfer`; nothing but the type verdict stands behind it. A `"*": "allow"` is always reported, since it also covers any type a later release adds |
| `policy_scope:rekey_policy_any_target` | A `rekey_policy` rule's targets include `*`, `reject_rekey` is false and `pay` is allowed; that sender may rekey to any address |
| `policy_scope:route_close_to_any_address` | A route sets `allow_close` with a `*` destination, and a close-out it covers can pass (`reject_close_remainder` for ALGO, `reject_asset_close` for an ASA); any matching account may be closed out to any address, and the route's limits don't bound a close-out |
| `external_check:fact_absent_for_covered_units` | A check uses a fact some of the units it covers never have, so it refuses every one of them: `amount` on a close-out kind, `asset_source` on a kind other than `clawback`, or `rekey_to`, which only a rekey has |
| `external_check:network_without_route` | A check names a network no route covers, so no transfer there reaches it |
| `external_check:plain_http_source` | A source is reached over plain `http://` on loopback; its answers and any token are not encrypted |
| `external_check:token_not_set` | A source declares a `token` and the document's selector has none set, or one set for another `base_url`, pins, header or prefix, so every lookup to it refuses. Only a live `apadmin policy check` and `apply` by a session with `policy.update` (against the token index, while unlocked), `apadmin policy rescue` (against the token files, when every one can be read), and `appolicy check` (against the tokens and bindings an export of the node recorded, for every selector with a token) report it, at `/external_sources/<name>/token`; the document alone does not say which tokens are set |

## Embedded Defaults

The shipped defaults live at `internal/policy/defaults/signer.json` and
`internal/policy/defaults/cosigner.json` (`go:embed`, `policy.EmbeddedDefault`)
and are decoded in a test so they can never drift from the format. They seed
`default.json` when a store is created and are what
`apadmin policy template --embedded` prints.

The shipped signer default rejects a foreign rekey, sends warning-level
findings to review, routes self-transfers and opt-ins, and leaves every other
transfer and every non-transfer type to the operator default, so a fresh
signer key behaves like most signers: it signs under `user_auto_approve: true`
and prompts under `false`. A foreign rekey is always rejected
(`rekeys: reject_foreign_rekey`). Review rules
for rekey, close-out, clawback, app update or delete, asset reconfigure, asset
freeze, a payment to the zero address, or high fee are satisfied automatically
when User Auto-Approve is on.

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

The cosigner default rejects everything: a cosigner has no operator to ask
and no warning review, so a key signs nothing until its operator writes every
allowance, fee ceiling included.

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

Neither default carries a description, which would outlive the starting
state. The integration test environment (`test/setup-test-env.sh`) replaces
the signer default with a permissive one (every `reject_*` false,
`always_review_warnings` false, `*` allowed, no routes, all three route-miss
actions `operator_default`) so test keys need no per-key documents.

## Storage

Policy is product-scoped and stored in the selected generation under the
retained product namespace. The layout is the same on both node roles; the
root `node.yaml` role decides which documents are accepted:

```text
identities/default/generations/<selected-generation>/default.json
identities/default/generations/<selected-generation>/default.json.hmac
identities/default/generations/<selected-generation>/policies/<selector>.json
identities/default/generations/<selected-generation>/policies/<selector>.json.hmac
identities/default/generations/<selected-generation>/deleted/policies/<selector>.json[.hmac]
```

`<selector>` is an Algorand address on a signer node and a Witness Key ID on a
cosigner node. `deleted/policies/` holds the archived pair of a deleted key.
Every generation holds `default.json`; a load without it fails closed. A new
store's `default.json` is seeded from the embedded default for
the node role at `apstore initialize` and `apstore rebuild`
(`policy.WriteEmbeddedDefault`); see [Embedded Defaults](#embedded-defaults).
The default can be replaced but never removed.

`policies/` may hold only `<selector>.json` pairs; the selector is checked by
shape (`storepaths.ValidatePolicySelector`: a 58-character address or a
52-character Witness Key ID) before the decoder checks the checksum and the
role. A document for a key the node does not hold is accepted, so policy can
be installed before its key, and reported by `check` and `status`.

Product runtime settings such as `user_auto_approve`,
`lock_on_disconnect`, and `passphrase_timeout` live separately in:

```text
identities/default/config.yaml
```

`user_auto_approve` is shown in `apadmin` as `User Auto-Approve`. It is not a
policy rule; it satisfies all signer review requirements without a prompt
and approves unmatched requests. Hard rejections still apply.

### Sidecars

Each `.hmac` sidecar authenticates the exact document bytes with the
`internal/integritysidecar` format, using a key derived from the product
store's current term key. A missing or mismatched sidecar, or a document that
fails decoding or semantic validation, fails the whole policy load: the node
refuses to unlock or reload rather than loading defaults or skipping the
document. On reload failure, the previous in-memory policy remains active.

The sidecar authenticates only the document bytes. The HMAC is not bound to a
file name, so every document carries a signed `key` field that must equal the
file it is stored as: `default` for `default.json`, the selector for
`policies/<selector>.json`. A mismatch is rejected.

The policy integrity key is derived inside `internal/crypto` from the named
product-store term key with HKDF-SHA256 using info string
`aplane policy integrity v1`. The derived 32-byte key is neither persisted nor
returned to policy callers; they use keyring-confined sign/verify operations.

Sidecar JSON fields:

- `version`: integer sidecar version; currently `2`
- `algorithm`: currently `hmac-sha256`
- `key_id`: currently `keystore-master-hkdf-v1`
- `integrity_term`: positive term whose derived policy-integrity key signs the
  document
- `hmac`: hex HMAC-SHA256 over the exact policy document bytes
- `policy_sha256`: optional diagnostic SHA-256 of the policy document
- `signed_at_unix`: optional diagnostic signing timestamp

Only `version`, `algorithm`, `key_id`, `integrity_term`, and `hmac` are
security fields. Sidecar JSON is strict: unknown fields, trailing documents,
and non-canonical MAC encodings are rejected.
`policy_sha256` and `signed_at_unix` are diagnostic
metadata; tampering with those fields does not affect the policy integrity
decision.

### Key Lifecycle

- Deleting a key (`storemut.DeleteKey`) archives its policy pair under
  `deleted/policies/` in the same generation, on both roles.
- A key's document travels with it in backups (`policies/<selector>.apb`) and
  is installed with it on restore; the default is never in a backup (see
  [Backup and Restore](#backup-and-restore)).
- Changing several documents lands in one generation commit.

## Storage and Acceptance

- Every apply or removal, online or rescue, verifies the active policy and
  mints a new generation with manifest operation `policy-apply` through
  `genstore.Mint`. An apply that
  leaves the policy set unchanged commits nothing. Each committed apply
  leaves the outgoing generation retained until explicit generation pruning.
- `default.json` and `default.json.hmac` are generation authority files,
  pinned in the generation manifest and seal. `policies/` and
  `deleted/policies/` are generation leaf namespaces.
- During initial locked startup, a policy integrity failure prevents the
  admin-auth unlock from completing and is reported as `auth_result` with
  `code:"unlock_failed"`.
- Online changes require an unlocked signer store and reload the runtime
  from the committed generation. The unlocked state is checked under the
  store mutation lock, so a change made while an unlock is still in flight
  on another connection is refused with `signer_locked` rather than
  committed before the unlock publishes. Offline rescue works on a stopped
  store and does not take this path.
- Every digest covers the exact stored bytes; there is no canonical
  re-serialization. `policy_set_sha256` is the lowercase hex SHA-256 over the
  sorted lines `<key> <document sha256>\n`, one per document, where `<key>`
  is `default` or the selector. `apply_policy` requires it as the
  optimistic-concurrency base.
- A node holds at most 8,192 per-key documents (`policyapply.MaxPolicies`);
  a change past the cap is rejected with `policy_set_too_large` before
  anything is written. The default does not count.
- Passphrase rotation re-signs every policy sidecar: the default, every
  per-key document, and the archived documents under `deleted/policies/`.
  Restore rollback restores `keys/`, `keytypes/`, and `policies/` (re-signed
  under the current term) and keeps the outgoing default.
- Store validation (`storevalidate`) loads and verifies the policy and verifies archived policy
  sidecars.

Acceptance of a candidate change (`policyapply.Candidate`, shared by the
daemon and `apadmin policy rescue`; `apstore policy` reuses only the coverage
helpers):

1. The request names at least one document or removal. `default` cannot be
   removed; a removed key must have a document of its own; a key may appear
   only once across documents and removals; every non-default key is a
   well-formed selector.
2. The resulting set holds a default and at most `MaxPolicies` per-key
   documents.
3. Each submitted document decodes for the node role and its key
   ([Parsing](#parsing), [Fields](#fields), [Semantic Rules](#semantic-rules)).
   Decode errors are returned as problems with the document key and the
   JSON Pointer of the failing value.
4. The resulting set compiles.
5. `check` additionally reports warnings, which never block an apply:
   advisories for each submitted document ([Advisories](#advisories)) and
   key coverage, where a document for a key the node does not hold is
   reported as "policy is for a key this node does not hold". A key on the
   default is covered, not a gap.

## Admin Surface

`apadmin policy` operates against the live signer through admin IPC. Policy
documents are written outside the node, reviewed with
`apadmin policy check FILE...`, and installed with `apadmin policy apply
FILE...` (or `apadmin policy rescue check|apply` while the daemon is stopped).
There is no policy editor in the node and no scalar policy-settings IPC.

The admin protocol and `internal/signerapp/admin` expose five policy messages:
`get_policy`, `get_policy_document`, `get_policy_context`, `check_policy`, and
`apply_policy`. The
node role decides which documents a request may carry; there is no target
selector. `get_policy` returns a summary: each document's key, SHA-256, size,
and applied time (the default first), each held key's coverage (`own`,
`default`, or `key_not_held` for a stored document whose key is not held),
and `policy_set_sha256`, a digest over the whole document set.
`get_policy_document` returns one document's exact bytes by key (`default` or
a selector), optionally only while the node is still at a given composite
snapshot; it names no source token. `get_policy_context` returns the node's policy context (role,
admission rules version, network map, effective ASA set) with
`context_sha256` and `snapshot_sha256`, the composite digest of the context
and `policy_set_sha256` (`internal/policycontext`; encodings pinned in
`test/contracts/policycontext/v1/`). `check_policy` validates candidate
documents and removals without writing and returns errors and warnings; its
missing-token warnings are given only to a session with `policy.update`,
the authorization that reads token names.
`apply_policy` requires `expected_policy_set_sha256` for optimistic
concurrency and `expected_snapshot_sha256`, the snapshot the review was built
against, so a change to the ASA set or network map between review and commit
refuses it as a policy change does; it validates the
resulting document set, and, when the resulting set differs from the active
one, commits it as one new generation (operation `policy-apply`); the runtime
publishes the new policy immediately. An apply adds or replaces each listed document (each names its key), deletes the keys
in `remove`, and keeps every other document; `default` can be replaced but
not removed. Every digest covers exact document bytes. Message payloads are
in [ARCH_ADMIN.md](ARCH_ADMIN.md#policy-messages); generation behavior is
in [ARCH_STORE.md](ARCH_STORE.md#generations).

`apadmin policy` requires a verb; the same verbs run online and under
`apadmin policy rescue` against a stopped store:

| Verb | Behavior |
|------|----------|
| `status` | Print `<role> policy`, the default's digest, size, and applied time, then `keys (<n>)` with each held key as `own policy` (with its document summary) or `default`, each stored document for a key not held as `key not held`, and `policy_set_sha256` |
| `export [--key K]` | Write one stored document exactly as stored: the default, or key `K`'s own document |
| `export --all DIR` | Write every stored document exactly as stored into the new or empty `DIR`, with the node's context in `DIR/.appolicy/node.json`, fetched against one snapshot; the writer is shared with the signer TUI's `x` (`apadminapp.WritePolicyExport`, `internal/policyexport`) |
| `check FILE...\|-` | Validate documents against the node; print errors and warnings |
| `diff FILE...\|-` | Describe how the files differ from the policy that governs each key now, without writing |
| `apply [--yes] FILE...\|-` | Run `check`, stop on errors, print the diff, confirm, then apply against the `policy_set_sha256` and composite snapshot the review read |
| `remove [--yes] K...` | Run `check`, stop on errors, print the diff, confirm, then delete keys' own documents; the keys follow the default. `default` is refused |
| `template [--key K]` | Write the node's current default as the starting document for key `K`, or annotated as the default itself |
| `template --embedded signer\|cosigner [--key K]` | Write the shipped default for that role instead; needs no node and no passphrase |
| `template [--role signer\|cosigner] --preset NAME [--key K]` | Write a preset instead (cosigner without `--role`); needs no node and no passphrase |
| `template [--role signer\|cosigner] --list-presets` | List the presets for the role (cosigner without `--role`) |
| `preset list` | List the node's own presets, each with its summary, or that it no longer decodes for the node |
| `preset show NAME` | Write one of them, indented |
| `preset save [--replace] NAME FILE` | Save the default policy `FILE` as the preset `NAME`; with `--replace`, replace the node's preset of that name, naming the document read |
| `preset delete NAME` | Delete a preset, naming the document read; documents started from it are unchanged |
| `preset clear` | Delete every preset without reading them: the repair for a presets file that no longer authenticates |

Each file is one document and names its key in its `key` field; several
files apply in one commit. Diffs are effective: `diff` compares decoded
documents (`policy.DiffPolicyV1`, through `policyreview.DiffCandidate` and
`DiffRemoval`), so formatting and key order never appear as changes, and each
key's candidate is compared with the document that governs the key now. A
new per-key document is compared with the default the key followed (summary
"the key gets a policy of its own; compared with the node default it
followed"); a replacement with the key's own document; a removal with the
default the key will follow after the change, which is the submitted default
when the same apply replaces it ("policy of its own removed; the key follows
the node default"). A change to the default also names the held keys it
reaches ("governs N held key(s): ..." or "governs no held key; every held
key has a policy of its own"). Each change names a path (routes by id) and
is marked `tightened`, `loosened`, or `changed`. A line marked `tightened`
always allows no more; where a change may loosen anything it is marked
`loosened`, since the Changes screen highlights only those. Raising or
removing a threshold, clearing a `reject_*` flag, moving a type toward
`allow`, adding a route, route term, or member of a set a route or rekey
rule uses, relaxing a route-miss action, or removing a blocked destination
loosens; the reverse tightens, with one exception. What a route stops
matching, because it is removed, loses a term, or a set it uses loses a
member, falls to another route or the route-miss action, and that can be
looser where the route restricted it: by a threshold, or, on an ordinary
route without `allow_close`, by refusing a close the next document's
`close_on_no_route` would let through (`restricts`). Narrowing such a route
loosens; narrowing any other tightens. A route that gains or loses
`asset_sources`, with `allow_clawback`, changes kind, matching clawbacks only
or never, so that loosens either way. A fee cap of `"0"` is compared as no
cap, matching enforcement. A route added or removed is compared with an
empty route, so its networks, sources, assets, destinations, limits and
settings follow its `route added` or `route removed` line, each marked
with that line's effect; a removed route that restricted what it matched
says so. A set added or removed lists its members the same way, and a route
term that names a set shows the set's members beside it. Free text,
a description or an external source's URL, is shown as an ASCII Go string
literal (`%+q`), so it can carry no line break, lookalike letter or arrow:
the only `→` on a line is the diff's own, between the two values. ASA
thresholds are rendered in the node's context at the reviewed snapshot
(`policy.DiffPolicyV1`, `policyreview.ContextLabel`): an asset its
ASA set knows shows in display units with its base units, decimals, ID and
network beside them, and an unknown asset in base units only, with no
decimal count guessed. The apply names that snapshot, so the amounts
reviewed are the ones committed. Address sets
are compared on the members they cover on each network, so moving between
flat and per-network forms is described by what changes where. Removing a
restrictive per-key document can loosen (on a signer node it can enable
silent outbound signing under auto-approve); the preview shows that as
loosened lines against the default, never as a bare "policy removed".
`apply` and `remove` ask for confirmation on the controlling terminal, never
stdin; `--yes` skips it. Output names the committed generation or reports
`policy unchanged`. `apply` skips the commit only when every submitted
document decodes identical to the active one; a document that differs but
leaves effective permissions unchanged (term order, or a cosigner `*` entry
written out or omitted) is still applied, and `diff` reports it as "the
document differs, but effective permissions are unchanged".

Admission (`internal/policyadmission`, run by `policyapply.Candidate` and by
`apstore policy check`/`sign` for each document whose sidecar is missing or
does not verify) refuses a submitted document that names a network the node does not map
(in a route, a limits key, a set key or an external check's `networks`), an
asset outside its ASA set, a direct `asa:<id>` route term over several
networks or `*`, or a route with no asset alternative on one of its networks
(a union over the route's sets, `algo` and `*`). It is not part of decoding or
compilation: stored documents are never checked at startup, restore,
rollback, rotation or runtime publication, keep their meaning, and report the
same problems as status alerts (`policyadmission.StoredAlerts`), so a legacy
document never blocks an unrelated apply or ASA set change. Submitting it
again, even unchanged, requires fixing it; removing it does not.

`check`, `diff` and `apply` select the context of the export their files
come from (`policyexport.Discover`; `--node-context FILE` overrides it,
`--no-node-context` selects none) and, before any review, refuse with
`policy_export_stale` when the node's live snapshot is not the export's
baseline snapshot, which the reader recomputed from the file's own
contents. That is the export-to-review check; the snapshot an apply sends is
the review-to-commit check. An unfinished or damaged export, files from two
exports, or a mix of exported and other files is an error rather than a
fallback to no context. Files not from an export are reviewed against the
node as it is, and the command says there is no export baseline.

Online verbs authenticate through admin IPC and unlock a locked identity with
the authenticated passphrase before policy access; this applies to read-only
verbs too.

Templates: `apadmin policy template [--key K]` prints the node's current
`default.json` (online, or from the stopped store under `rescue`) with `key`
set to `K`, or annotated as the default itself when `--key` is omitted. A
key that gets a document of its own therefore starts from exactly what it was
already doing. `apadmin policy template --embedded signer|cosigner [--key K]`
prints the shipped default instead, and `--preset NAME [--key K]` prints a
preset, from the catalog `--role signer|cosigner` selects (cosigner when
omitted, as before signer presets existed; the role is never inferred from
the name, and a name from the other catalog says which `--role` to add);
these and `--list-presets` are the forms that need no node,
store, or passphrase (`policycmd.Command.NeedsNoNode`). The online and rescue
forms fail rather than fall back to the shipped default, so a customized node
default is never silently replaced by the shipped one. Each template carries
a header comment; stripped of it, a template decodes equal to the document it
stands for (`policytext.Template`, `policytext.EmbeddedTemplate`).

### Presets

Presets (`policytext.Presets`, `policytext.PresetTemplate`) are named
starting documents per role, embedded from
`internal/signerapp/policytext/presets/<role>/*.jsonc`. A preset is starting
text only: it adds no policy semantics and reaches the node through the same
check, diff, and apply; after creation the document has no link to it.

A node also holds presets of its own, saved by its operator
(`internal/policypresets`, format `aplane.policy-presets.v1`, in the
generation's `policy_presets.json` under the `policy-presets` integrity
domain; `internal/policypresetstore`). Each is an `aplane.policy.v1`
document for the node's role with `key: "default"`, named by lowercase
letters, digits, `-` and `_` (at most 40), never a built-in preset's name of
either role. A node holds at most 32, each at most 256 KiB compact and the
file at most 1 MiB as stored, indented (about three of the largest). A save must decode as the node's default
(`policyapply.PresetProblems`); what admission would refuse today, and the
document's advisories, are warnings, since a document started from it is
checked again when applied. Signing never reads them, so unlock does not: a
stored preset that no longer decodes, after a release changes the format, is
listed as invalid and never blocks anything. Only the presets' readers
authenticate them, so a file that does not authenticate fails only the
preset requests, and a passphrase change, which re-signs it, never another
commit; `apadmin policy preset clear` replaces it with none. A document
started from one is a full copy, so editing or deleting a preset never
changes a key's or the default's policy. They are not part of
`policy_set_sha256` or the composite snapshot, so a preset change never
invalidates a policy review. Backups do not carry them.

Cosigner presets exist because the shipped cosigner default cosigns nothing,
so every new cosigner key needs routes before it is usable. Every cosigner
preset sets the three `reject_*` flags for close-outs and clawbacks, allows
only `pay` and `axfer` (`rekey-guard` only `pay`), and caps the fee at 10000
microAlgos. Every preset but `rekey-guard` sets `reject_rekey`:

| Preset | Allows | Ships with |
|--------|--------|------------|
| `deny-all` | Nothing | |
| `rekey-guard` | A rekey of any account, as a 0 ALGO self-payment, to the addresses in `@rekey_targets`; no spend. For `cosigner_scope: rekey_only` accounts, whose spends never ask the cosigner | an empty `@rekey_targets`, so it refuses every rekey until addresses are added |
| `self-only` | Any account sending any asset to itself (ASA opt-ins, self-payments) | |
| `listed-destinations` | Any account sending any asset to the addresses in `@destinations` | an empty `@destinations`, so it refuses every transfer until addresses are added |
| `capped-any` | Any transfer anywhere, refusing an ALGO transfer above the cap on a capped network | a 100 ALGO cap on mainnet; other networks are uncapped until added |
| `any-transfer` | Any transfer anywhere; no spend protection, for testing | |

Every preset applies as shipped: none holds a value `check` rejects. Tests
pin that each preset passes the JSON Schema and the decoder with no
advisory, that an unchanged `listed-destinations` refuses every transfer,
and that each allows exactly what its name says once its set has an
address. For `rekey-guard` they run rekeys through the cosigner verdict:
unchanged it refuses every rekey, and with a target listed it cosigns only a
0 ALGO self-payment rekey to that target.

Signer presets are a stricter start than the shipped signer default:

| Preset | Allows |
|--------|--------|
| `deny-all` | Nothing |
| `self-only` | `pay` and `axfer` to the sender itself |
| `listed-destinations` | `pay` and `axfer` to `@destinations`, which ships empty; an opt-in needs the sender listed |
| `transfers-only` | `pay` and `axfer` to any address |

Each sets `transaction_types` `"*": "reject"` (required on a signer),
`rekeys: reject_foreign_rekey`, the three `reject_*` flags, `always_review_warnings`,
`auto_approve_self_noop_transfer: false`, `reject` for all three routing
misses, and routes over `"*"` networks, sources and assets with no close or
clawback allowance. The fee cap is 80000 microAlgos: the fee goes to the
fee sink whatever the route, so without a cap a client could burn the
balance through fees on transfers `self-only` and `listed-destinations`
permit. 80000 covers a full group of 16 payments or asset transfers at the
minimum fee. The planner adds, per member: one base fee, the note bytes
beyond the free allowance, the native Falcon-1024 contribution, and its share of
the LogicSig program-byte surcharge; a Falcon-delegated LogicSig pays both
of the last two. At the largest note and program that is 76916 microAlgos
on v42 and v43 (`TestSignerPresetFeeCapCoversAFullGroup` derives it from the
consensus parameters). It is not a universal bound: fees other members pool onto
this key's transaction (an app call's inner transactions) and congestion
fees can exceed it, and the documents say to raise it then. The signer
presets do not approve (a permitted transaction reaches the Operator
Default or review, so User Auto-Approve decides), do not forbid a rekey to
another held key, and do not cap amounts; `policytext.SignerPresetNote`
says so in each template and in the `--list-presets` listing. Tests check each template's
guards on the compiled config and its verdicts through `policyeval`.

`apadmin policy rescue VERB` runs the same verbs directly against the store with
the same rules as the daemon (the shared `internal/signerapp/policyapply`
package). It reads root `node.yaml` for the role, verifies the policy
sidecars with the store passphrase, and rejects `--ipc-path`. Read verbs hold
the shared store lock; `apply` and `remove` hold the exclusive store mutation
lock and therefore require a stopped daemon; they reconcile the generation
store first, as an unlock does. On a systemd store, offline use requires
root. A root-run rescue change of a production store restores the owner
recorded in root-controlled `install/service-principal.json` before returning,
whatever the outcome. Online and
rescue policy commands read the passphrase from `APSIGNER_PASSPHRASE`, a
terminal, or one stdin line; when the document is read from stdin the
passphrase must come from `APSIGNER_PASSPHRASE` or the controlling terminal.

For deliberately hand-placed documents in a stopped store, `apstore policy
check` validates every stored document (the default and each per-key file)
without requiring sidecars, refuses a document whose sidecar is missing or
does not verify when admission would refuse it (one that still verifies is
only warned about), warns about missing sidecars, and warns about documents
for keys not held; `apstore policy sign` applies the same checks, then
re-signs every sidecar in the selected generation;
`apstore policy verify` verifies the sidecars with the store passphrase and
compiles the documents. `apstore policy sign` is an offline store mutation
and requires the store mutation lock. Hand-placed documents take effect only
after the next successful reload, unlock, or restart.

The apadmin TUI Policy Defaults view lists the node default first, then the
role's built-in presets and the node's own, then stored documents for keys
not held; held keys
are not listed, and the key list marks those with a document of their own
("own policy", from the `get_policy` summary it reads with the keys). Enter
opens a document or a preset's text, and `x` there shows it explained;
`e` edits the default, and `p` on a key's Key Details edits that key's
document (a key on the default opens the editor on the default with the key
filled in, marked "No policy of its own yet"). Both first offer the presets,
built-in then the node's own, and a chosen preset opens marked with its
name; `a` loads a file; review shows the effective diff; `y` applies. `n`
starts a node preset and `e` and `d` edit and delete one; a preset is saved
with `save_policy_preset`, without a review.

## Backup and Restore

A key's own policy travels with the key, on both roles. A backup of a key
that has a document of its own carries `policies/<selector>.apb`: the exact v1
document, encrypted under the export passphrase and listed in the sealed
manifest. Restore validates it against the key and installs it with a
sidecar signed by the destination store, in the same generation commit as
the credential:

| Destination | Archive | Result |
|---|---|---|
| no document for the key | document | installed |
| the same document | same | nothing to do |
| a different document | document | conflict; `replace_existing` replaces it |
| a document | none | the destination's document is kept |

A restored key without an archived or existing document follows the
destination's default: on a cosigner node that is deny-all, so the key
rejects every request until a document is applied; on a signer node it is the
shipped permissive default unless the operator changed it. Restore rollback
removes the per-key documents restore installed along with its keys.

Backups carry no `default.json`, approval setting, network mapping, or other
operational configuration: a restored key with no document of its own runs
under the destination's current default, which the operator owns. Restore
requires the admin authorization action `identity.restore`.

## Audit and Observability

Signing outcome audit records carry `policy_rule_id` and (on client-signing
approvals) `approval_source` (`human`, `user_auto_approve`, or
`always_approve`):

- Always Deny records (`SIGN_REJECTED`) on both signer-role client signing
  and cosigner component signing carry the first violated rule ID in
  `policy_rule_id` as well as full violation details in `reason`.
- Always Review matches produce `SIGN_APPROVED` or `SIGN_REJECTED` records with
  the matched rule in `policy_rule_id`. On `SIGN_APPROVED`, `approval_source`
  distinguishes a human decision (`human`) from User Auto-Approve
  (`user_auto_approve`).
- Always Approve outcomes produce `SIGN_APPROVED` with the matched approval
  rule in `policy_rule_id` and `approval_source:"always_approve"`.
- Operator Default outcomes produce records with no `policy_rule_id` and, on
  `SIGN_APPROVED`, `approval_source:"human"` or
  `approval_source:"user_auto_approve"`.

The signer also prints `[POLICY] ...` lines to its console output for each
policy decision:

- `[POLICY] Txn auto-approved (<rule_id>)` when an Always Approve rule
  matches.
- `[POLICY] Group/Txn requires manual review (<rule_id>)` when an Always Review
  rule forces a prompt, or `[POLICY] Cosigned component request requires manual
  review (<rule_id>)` for a cosigned user-component request.
- `[USER AUTO-APPROVE] ...` when User Auto-Approve approves without prompting;
  a satisfied review requirement is also printed with its rule ID.

Cosigner component signing uses the same policy rule identifiers for decoded
transaction facts. Cosigner component approvals and policy rejections are
recorded through existing `SIGN_APPROVED`/`SIGN_REJECTED` audit events with the
Witness Key ID in `txn_auth`, the decoded sender in `txn_sender`, and the
policy rule in `policy_rule_id` when applicable. Cosigner policy rejections
are rate limited; suppressed records are summarized by
`COSIGNER_REJECTIONS_SUPPRESSED` (see
[ARCH_SECURITY.md](ARCH_SECURITY.md#audit-logger)). The
architecture overview is in [ARCH_COSIGNED.md](ARCH_COSIGNED.md);
compatibility-bearing audit details live in
[ARCH_SECURITY.md](ARCH_SECURITY.md#audit-logger).

## Changes From `policy.yaml`

| `policy.yaml` | v1 |
|---------------|----|
| YAML | JSON with `format`, `role`, and `key` |
| `review_algo_payments`, `max_algo_payments`, `review_asa_amounts`, `max_asa_amounts` | One `limits` field |
| Route `limits` + `limits_by_network`, with a one-asset-per-network rule | Route `limits` keyed by network and asset |
| `transfer_policy.address_sets` / `asset_sets` | Top-level `address_sets` / `asset_sets` |
| `transfer_policy.schema_version` | Removed; `format` versions the document |
| Route `close: {allow}` / `clawback: {allow}` | `allow_close` / `allow_clawback` |
| Route `enabled` | Removed; omit a route to disable it |
| `transfer_policy.enabled` | Removed; a document always routes |
| Bare numeric ASA IDs | `asa:<id>` only |
| Cosigner `on_no_route` / `close_on_no_route` / `clawback_on_no_route` (must be `reject`) | Removed; always reject |
| Absent fields resolved through product defaults | Every verdict-bearing field required; nothing implied, except that a cosigner document may omit `transaction_types["*"]`, and every unnamed type is then rejected (see [Transaction Types](#transaction-types)) |
| One document per node with `key_overrides` by address or Witness Key ID | One node default plus zero or one complete document per key; no inheritance |
| Implicit transaction-type behavior | `transaction_types` with a `*` entry, required in a signer document; a cosigner document may omit it, which rejects every unnamed type |
| Sidecar `policy_mtime_ns` | Removed (already gone) |

## Source Files

Implementation source of truth:

- `internal/policy/config.go`: effective (compiled) policy model, including
  the per-type verdict map.
- `internal/policy/lint.go`: Always Deny transaction checks, type rule first.
- `internal/policy/review.go`: Always Review checks, type rule first.
- `internal/policy/ruleids.go`: stable rule IDs, including
  `TransactionTypeRuleID`.
- `internal/policy/transfer_routing.go`: compiled transfer routing model and
  validation.
- `internal/policy/transfer_routing_eval.go`: direct transfer movement
  extraction and route evaluation.
- `internal/policy/jsontree.go`, `internal/policy/doc_v1.go`,
  `internal/policy/doc_v1_compile.go`: v1 document decoding, role gating,
  semantic validation, and compilation.
- `internal/policy/defaults.go`, `internal/policy/defaults/*.json`: the
  embedded defaults that seed `default.json`.
- `internal/policy/advisory.go`: non-blocking document advisories.
- `internal/policy/diff_v1.go`: decoded-document differ.
- `internal/policy/external_checks_v1.go`,
  `internal/policy/external_checks_review.go`: a cosigner document's
  external sources and checks, their advisories and their differences.
- `internal/policy/store_v1.go`: policy document storage, sidecars, archive,
  and the policy-set digest.
- `internal/signerapp/policyruntime`: `NodePolicy` load, compile, and
  `PolicyFor`.
- `internal/signerapp/policyapply`: shared check and generation-commit rules for
  online apply, rescue, and `apstore`.
- `internal/signerapp/policyreview`: reading policy files for review, and the
  effective per-key diff.
- `internal/signerapp/policytext`: comment stripping, templates, and cosigner
  presets.
- `internal/txnreview/findings.go`: warning analysis, shared with apshell's plugin group review; `approval.ViolationFor` (`internal/signerapp/approval/types.go`) turns a finding into an approval violation.
- `cmd/apadmin/policy.go`: policy command adapter and local IPC transport selection.
- `internal/signerapp/policycmd`: online and offline-rescue policy workflows.
- `internal/signerapp/policyeval`: the pure verdict evaluator for client
  signing and the cosigner: Always Deny, Always Review, Always Approve, and
  the cosigner's per-target rules.
- `internal/signerapp/signing/gate.go`: the client-signing gate sequence that
  acts on the verdict.
- `internal/signerapp/signing/cosigner_policy.go`: cosigner key and policy
  selection, and the rejection and audit that act on its verdict.
- `internal/signerapp/signing/approval.go`: policy resolution per slot,
  approval prompts, and operator default behavior.
- `internal/signerapp/signing/service.go`: the per-request `PolicyFor`
  snapshot.
- `internal/signerapp/admin/policy.go`: admin policy read, check, and apply
  service.
- `internal/asaset`, `internal/asasetstore`: the ASA set (`aplane.asa-set.v1`),
  its built-in table, and its authenticated storage in a generation.
- `internal/policypresets`, `internal/policypresetstore`: a node's own policy
  presets (`aplane.policy-presets.v1`) and their authenticated storage in a
  generation; `internal/signerapp/admin/policypresets.go` lists, reads,
  saves and deletes them.
- `internal/policycontext`: the pure policy context (role, networks, ASA
  set) and the context and snapshot digests.
- `internal/policyadmission`: the admission rules for submitted documents.
- `internal/policyexport`: `apadmin policy export --all` and the node
  context file (`aplane.policy-node-context.v2`) appolicy reads, with the
  tokens and their bindings of a cosigner export.
- `internal/signerapp/externalcheck`: the external check plan, fetcher,
  judge and runner; `offline.go` holds what appolicy judges with offline
  (`JudgeOffline`, `FailureOf`).
- `cmd/appolicy`, `internal/signerapp/policyauthor`: the offline check,
  format, explain, try with canned external check answers
  (`try_external.go`), and saved cases; `policyauthor/authortui`: apadmin's
  policy editor.
