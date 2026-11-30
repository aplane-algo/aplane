# Formal Signing Authority Model

> Status: precise English model, not machine-checked.
> This document formalizes the current sign-time authority semantics for
> existing key files, especially LogicSig keys.
> Invariant status (implemented / intended / deferred / etc.) is tracked in
> [FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md).

## Sources

Normative inputs:

- [ARCH_STORE.md](ARCH_STORE.md): key-file, v1 signing-metadata,
  off-curve, template reload, backup/restore, and signing-authority contracts.
- [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md): durable authority map for key files,
  templates, policy, and runtime indexes.
- [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md): signer startup, key scan, runtime index, and
  architectural invariants.
- [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#logicsig-providers): LogicSig provider and
  off-curve salting architecture.
- [FORMAL_TXN_PLANNING_MODEL.md](FORMAL_TXN_PLANNING_MODEL.md): sign-mode slots
  that must resolve to signer-managed signing authority.

## Scope

This model covers how an existing key file authorizes signing behavior after it
has been created, imported, restored, or loaded by `apsigner`.

Witness keys and cosigned paths (any host path listed in
`host.cosigner.required_on`) are existing key files, but their request path is
not ordinary `/sign`: direct signing rejects them (A2) and the component-signing
plus assembly workflow is modeled separately in
[FORMAL_TLA_BOUNDED_COSIGNER_MODEL.md](FORMAL_TLA_BOUNDED_COSIGNER_MODEL.md).
Paths of a cosigned account outside `required_on` (rekey-only spends and listed
rekeys) may sign directly through `/sign`.

Rotating account keys are refused on ordinary `/sign`, `/plan`, and the
component paths as well (`signing/rotating_gate.go::rejectRotatingKeyType`) and
sign only through `/sign/rotating/prepare` and `/sign/rotating/sign`
(`signing/rotating_flow.go::PrepareRotatingWithContext`,
`SignRotatingWithContext`). That flow reuses the ordinary approval gates.
`rotating_leaf_release.tla` models its one-time leaf choice and
`key_use_lock.tla` its key-use window at lock; the rest of the flow
(prepare-time `rekey_to`, stage proofs, timing) is unmodeled.

It does not model:

- the cryptographic correctness of Ed25519, Falcon, ECDSA, or TEAL opcodes,
- full template generation semantics,
- algod TEAL compilation,
- mnemonic generation,
- storage encryption details,
- operator approval policy.

## Notation

Pseudo-formal snippets in this document are relational pseudocode. `Reject(...)`
means no successful load/sign/restore result exists for that input.

## Abstract Objects

### Key File

`KeyFile` is an encrypted managed credential payload: account authority uses
`.key`, and cosigner witness authority uses `.cos`. It becomes observable only
after the product store's current term key decrypts it. The model observes:

- key type,
- key category,
- native key material for native keys,
- LogicSig bytecode for LogicSig keys,
- `signing_metadata_version`,
- `lsig_derivation`, absent for unsalted bytecode,
- `signing_args`,
- `base_key_type`,
- optional `template_fingerprint`,
- creation parameters and provenance data.

The encrypted envelope and KDF are outside this model except for the assumption
that decryption succeeds only with the product store's current term key and the
credential's own object context in the envelope's authenticated data.

### Signing Authority Record

`SigningAuthority(key)` is the durable sign-time authority extracted from a
valid key file.

For native keys:

```text
SigningAuthority = stored native key material + key_type
```

For generic LogicSig keys:

```text
SigningAuthority = stored LogicSig bytecode + stored signing_args
                   + stored derivation record
```

For DSA-backed LogicSig keys:

```text
SigningAuthority = stored LogicSig bytecode + stored signing_args
                   + stored derivation record + stored base_key_type
                   + stored private signing material
```

The signer-side base cryptographic provider identified by `base_key_type` must
be available when a DSA-backed LogicSig needs a cryptographic signature. The
composed template/provider that originally generated the key type is not
required to reconstruct already-stored LogicSig bytecode or runtime arguments.

### Template Definition

`TemplateDefinition` is source material for generation, discovery, inventory,
library installation, and provenance checks. It is not sign-time authority for
an existing key file.

`template_fingerprint` is provenance metadata. A mismatch may be reported by
inventory surfaces, but it does not change the signability or signing behavior
of an otherwise valid existing key.

### Runtime Key Index

`RuntimeKeyIndex` is the in-memory projection created by scanning valid key
files after unlock or reload. It maps addresses to key metadata needed by
planning and signing. Concretely it exposes:

- `Resolve(address) -> KeyFile | NotFound` - maps an address to the durable
  key file that authorizes signing for it,
- `KeyType(address) -> key_type | NotFound` - the stored key type used by
  signing dispatch and fail-closed signability checks,
- `LogicSigResources(address) -> profile | NotFound` - final program bytes and
  selected-path argument/opcode ceilings used for planning.

The runtime index is a cache of valid key-file authority. It is not an
independent source of durable signing authority.

Canonical filename binding is a store invariant, not a selection preference.
A scan accepts a managed credential only when its name is
`Selector(payload) || ExtensionForCategory(payload.category)`: account
categories use `<AlgorandAddress>.key`, while witness category uses
`<WitnessKeyID>.cos`. See S13.

At scan, a selector mismatch or category/extension mismatch is skipped as
invalid authority rather than failing the scan: the file installs no runtime
entry, the other files are still scanned, and the scan reports it with one
`filename_mismatch` warning whose reason names the class or selector that does
not match (`internal/keys/keys.go`). A reload's build then fails closed on any scan
warning (`internal/signerapp/startup/product_build.go::Build`): it fails the
selected generation's validation, a content defect, and the reload or unlock
enters recovery's view, with no keys, which holds the identity in recovery
with signing blocked. The store-commit gate
(`internal/signerapp/storevalidate`) refuses a candidate generation with any
scan warning the same way. Canonical filename binding removes the selection
ambiguity by construction: each valid payload has exactly one
category-selected canonical name. A noncanonical artifact is diagnostic
evidence of operator or tooling error; it never shadows the canonical file,
but its presence blocks signing until it is removed or replaced.

Selector-collision rejection remains a defensive fallback for impossible or
buggy states in which two accepted credentials resolve to the same selector. If
that fallback is ever hit, reload fails closed and invalidates any
previously-published snapshot rather than selecting a winner.

Recovery is operator-driven and performed while `apsigner` is stopped: a
noncanonical artifact must be validated before canonical placement or removed,
then the identity is reloaded.

### Auth Address Binding

A sign-mode entry supplies an `auth_address`. The signer must obtain the
key used to authorize that slot through `RuntimeKeyIndex.Resolve(auth_address)`.
The transaction sender is not the binding handle: rekeyed accounts have a
sender different from their authorizing key, and the planner already routes
through `auth_address` for that reason.

## Load and Scan Rules

### Payload Parsing

1. Key payload parsing has one canonical schema boundary.
2. Canonical payloads store creation parameters in `parameters` and LogicSig
   bytecode in `lsig_bytecode`.
3. Duplicate JSON object members, unknown fields, and obsolete cosmetic aliases
   reject instead of selecting a value by precedence.

### LogicSig v1 Metadata

Every signable LogicSig key must be a v1 signing-metadata key:

```text
signing_metadata_version = 1
```

The key parser refuses a LogicSig key file without that version, with or
without the `host` object. Key scan, every key load and
restore run the parser, so such a file never loads to sign; the signer makes
no separate check at signing time (S2).

### Stored Bytecode and Args

For LogicSig signing:

1. Stored bytecode is the bytecode to assemble into the LogicSig.
2. Stored `signing_args` defines runtime argument order.
3. Missing and empty `signing_args` are equivalent and mean no runtime args.
4. A live template definition must not reconstruct missing bytecode or missing
   signing args for an existing key.

### Off-Curve Requirement

Every persisted LogicSig key file must derive an off-curve LogicSig account
address from its stored bytecode.

Rules:

1. The derivation record must be known and internally consistent: an unsalted
   key has no `lsig_derivation`, and an `algod_v13_auto_salt` key stores final
   TEAL v13+ bytecode and an `lsig_opcode_profile` valid for its kind (the
   default path alone without `host`, the three host paths
   with it).
2. The stored bytecode, not derivation metadata alone, determines the LogicSig
   address.
3. Changing derivation metadata without changing stored bytecode does not
   change the key address, but an inconsistent record is rejected.
4. Key scan, signer load, backup verify, and restore reject unknown or
   inconsistent derivation records and bytecode that derives an on-curve
   address.

### Address Identity

Address identity derives from key material:

- native Ed25519 keys derive their address from stored public/private key material;
  native PQ keys derive it from the stored public key with the scheme and
  canonical address salt their key type fixes, which the key file does not
  store,
- DSA-backed LogicSig keys derive their account address from stored LogicSig
  bytecode,
- generic LogicSig keys may persist an `address` field for inventory and lookup,
  but the cryptographic LogicSig address is still derived from stored bytecode.

Signing metadata fields such as `signing_args`, `signing_metadata_version`,
`base_key_type`, `template_fingerprint`, and `lsig_derivation` are not
independent address derivation inputs.

## Signing Rules

Define:

```text
CanSign(key, request_args) -> true | Reject(reason)
AssembleAuthorization(key, txn, request_args) -> SignedOrAuthorizedTxn
```

Rules:

1. `CanSign` succeeds only when `key` has valid sign-time authority.
2. Native signing uses stored native key material.
3. Generic LogicSig signing assembles stored bytecode with runtime args ordered
   by stored `signing_args`.
4. DSA-backed LogicSig signing derives the key-type signing message, signs with
   stored private signing material, and packs the signature according to the
   signer-side base provider named by `base_key_type`.
5. The generic/composed template registered under the key's `key_type` is not
   consulted to assemble args at sign time.
6. Runtime args supplied by a caller must match the stored signing-argument
   contract. A native key (ed25519 or native PQ) has none: a sign-mode entry
   that supplies `lsig_args` for a key whose key type is native is
   refused at planning (`verifySignableKeys`), on `/plan`, `/sign` and a held
   contextual position on `/sign/component`, before policy and approval,
   rather than signed with them dropped. No TLA model carries runtime args;
   this is checked by Go tests, not modeled.

## Invariants

### S1: Key File Authority

Existing-key signing behavior is a function of the decrypted key payload alone,
not of any live template definition. The base cryptographic provider named by
`base_key_type` must be registered for the behavior to be total, but the
provider is not an independent input; its identity is read from the payload.

```text
SignBehavior(existing_key) = F(stored_key_payload)
                             defined when provider(payload.base_key_type) is registered
```

Provider registration is an availability precondition, not an input that
could alter the behavior.

### S2: LogicSig v1 Required

No LogicSig key without v1 signing metadata can sign or restore as a signable
key.

```text
LogicSig(key) and key.signing_metadata_version != 1 => RejectForSigning(key)
```

### S3: Stored Bytecode Authority

LogicSig account identity and LogicSig assembly use stored bytecode.

```text
LogicSigAddress(key) = AddressOf(key.stored_bytecode)
LogicSigProgramForSigning(key) = key.stored_bytecode
```

### S4: Stored Signing Args Authority

Runtime argument ordering for existing LogicSig keys comes from stored
`signing_args`.

```text
ArgumentOrder(key) = key.stored_signing_args
```

### S5: No Template Reconstruction

Missing signing metadata for an existing key cannot be recovered from a live
template during signing.

```text
MissingDurableSigningMetadata(key) => RejectForSigning(key)
```

### S6: Off-Curve LogicSig Requirement

Every accepted persisted LogicSig key derives an off-curve address from stored
bytecode.

```text
AcceptedLogicSigKey(key) => OffCurve(AddressOf(key.stored_bytecode))
```

### S7: Derivation Record Consistency, Not Address Authority

The derivation record must name a known format and match it, but address
identity is still derived from bytecode.

```text
AcceptedLogicSigKey(key) =>
  key.lsig_derivation in {absent, algod_v13_auto_salt} and
  (key.lsig_derivation = algod_v13_auto_salt =>
     TEALVersion(key.stored_bytecode) >= 13 and
     ValidOpcodeProfile(key.lsig_opcode_profile, Bounded(key)))
AddressIdentity(key) = AddressOf(key.stored_bytecode)
```

### S8: Template Fingerprint Is Provenance Only

Template fingerprint mismatch may affect inventory reporting but not sign-time
behavior.

```text
TemplateFingerprintMismatch(key) =>
  SignBehavior(key) unchanged
```

### S9: Alias Conflict Rejects

Payload aliases with conflicting values reject at parse time.

```text
ConflictingAliases(payload) => RejectPayload(payload)
```

### S10: Runtime Index Is A Projection

The runtime key index does not authorize signing behavior that exceeds what
some validly loaded key file granted at the most recent scan-converged point.

```text
ResolvedAtScanPoint(t).index[address] = entry =>
  ExistsValidKeyFile(address, t) and
  entry is derived from that key file
```

The qualifier `at scan-converged point t` exists because reload is
asynchronous: between an on-disk change and the next completed scan, the
index may briefly describe state that no longer matches the filesystem. The
invariant constrains the relationship at scan-converged points, not at
arbitrary wall-clock instants.

Multi-field atomicity is enforced for planning by materializing a
per-request key-index snapshot. `Resolve`, `KeyType`, `LogicSigResources`, and the
signer-local known-address set used by request policy are derived from that
one copied snapshot rather than from separate live runtime reads. A reload
that completes after the snapshot is captured applies only to later
planning requests.

### S11: Key Selection Comes From The Index

For every accepted sign-mode entry, the key used to authorize the slot is
the one the runtime index resolves for the supplied `auth_address`. No
other lookup path (request fields, transaction sender, template registry,
audit log replay) can supply the signing key.

```text
SignMode(entry) and Accepted(entry) =>
  KeyForSlot(entry) = RuntimeKeyIndex.Resolve(entry.auth_address)
```

If `Resolve` returns `NotFound`, planning rejects before signing runs. The
implementation must not silently fall back to a different address or recover
a key by recomputing addresses from `signing_metadata_version`,
`base_key_type`, `template_fingerprint`, or `lsig_derivation` alone.

### S12: Auth Address Selects The Policy Document

The selector for client-signing policy selection (the key's own document if
one exists, else the node default) is the request `auth_address`. It is not
derived from transaction sender. This preserves rekey semantics: a rekeyed
account is judged by the policy of the signing authority address.

```text
SignMode(entry) and Accepted(entry) =>
  EffectivePolicyKey(entry) = entry.auth_address
```

Missing key-type metadata still fails closed for signing dispatch and LogicSig
budget planning.

### S13: Canonical Filename Binding

Filename binding is a store invariant. A managed credential is loadable only
if its canonical filename matches both the selector and category derived from
its decrypted payload. The filename is not trusted as authority.

```text
CanonicalName(p) = Selector(p) || ExtensionForCategory(Category(p))

Category(p) in {ed25519, native_pq, dsa_lsig, generic_lsig, rotating_lsig} =>
  ExtensionForCategory(Category(p)) = ".key"

Category(p) = witness =>
  ExtensionForCategory(Category(p)) = ".cos"

FileName(f) != CanonicalName(Payload(f)) =>
  RuntimeKeyIndex.Resolve(Selector(Payload(f))) unchanged by f and
  f is reported as invalid managed-credential authority
```

Canonical writers use the same function. Restore may replace an exact
canonical destination only with `replace_existing:true` in the live restore
request (`overwrite` is the internal persistence option) and always rejects a
contradictory `.key`/`.cos` class for the same selector. `.cos.json` is outside
the managed-credential candidate set. Accepted duplicate selectors
remain a fatal collision fallback rather than selecting by directory order.

Status: implemented. See
[FORMAL_TRACEABILITY.md](FORMAL_TRACEABILITY.md) for concrete code and test
anchors.

## Assumptions

This model assumes:

- the product store's current term key correctly decrypts the key payload,
- provider registration supplies required base cryptographic providers for DSA
  signing when the stored key references them,
- transaction planning already selected a sign-mode slot and auth address,
- policy and lifecycle checks have allowed final signing to proceed.

## Non-Goals

This model does not prove:

- encryption envelope security,
- mnemonic correctness,
- off-curve salting search completeness,
- TEAL program semantic safety,
- cryptographic algorithm correctness,
- backup archive encryption or transport security,
- backup restore completeness (which keys end up loaded),
- policy approval correctness.

The model *does* constrain the key-payload validity rules that backup verify
and restore must enforce (off-curve LogicSig requirement, v1 metadata, etc.).
That is a property of the payload, not of backup machinery.

## Code and Test Anchors

These anchors are advisory pointers for traceability. They are not part of the
model and should be refreshed when code is renamed or ownership moves.

Implementation areas that should remain aligned with this model:

- `internal/keys`
- `internal/keystore`
- `internal/signingargs`
- `internal/signerapp/signing`
- `internal/signerapp/templates`
- `internal/signerapp/keyadmin`
- `internal/signerapp/backupadmin`
- `internal/lsigsalt`
- `lsig/`

High-value test anchors:

- LogicSig keys without `signing_metadata_version` reject for signing/restore,
- LogicSig keys with unknown or inconsistent derivation records reject,
- compiler-auto-salted keys whose bytecode predates TEAL v13, or whose
  `lsig_opcode_profile` is missing or invalid, reject,
- on-curve LogicSig bytecode rejects,
- conflicting key payload aliases reject,
- generic LogicSig signing uses stored `signing_args`,
- DSA LogicSig signing uses stored `base_key_type`,
- template fingerprint mismatch does not change signability,
- reload may change generation/discovery state but not existing-key signing
  behavior,
- sign-mode `auth_address` resolves through the runtime index; unresolved
  addresses reject in planning,
- policy document selection uses `auth_address`, not transaction sender,
- misnamed key files are skipped instead of being loaded under their
  payload-derived address.

## Open Questions

These should be resolved before a machine-checkable model:

1. Decide whether to model each key category separately or represent native,
   generic LogicSig, and DSA-backed LogicSig as one sum type.
2. Identify the smallest set of malformed key payload fixtures needed to cover
   the rejection invariants.
3. ~~Address-collision rejection (intended S13).~~ **Resolved as canonical
   filename binding.** The chosen form is now stated in S13 and implemented
   at key scan (`internal/keys/keys.go`). Canonical writes/imports/restores use
   the category-sensitive name function; misnamed and wrong-class files are
   skipped rather than allowed to shadow canonical authority.
4. ~~Cross-read snapshot consistency.~~ **Resolved.** Planning materializes a
   per-request key-index snapshot from the runtime once and uses that copied
   view for key-file resolution, key-type selection, LogicSig budget sizing,
   and signer-local known-address policy checks.
