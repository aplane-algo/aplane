# Key Types

Unified developer guide for adding a new signable key type or LogicSig template to
APlane.

Before designing a new combination of rotation, bounded policy, or cosigning,
read
[Designing a new combination](ARCH_KEYTYPES.md#designing-a-new-combination)
in `docs/ARCH_KEYTYPES.md`. Its capability map distinguishes existing
implementations from combinations that require a new protocol contract.

This document is the single canonical DEV guide for:

- what kind of key type you are adding
- which registries and packages must change
- what tests and docs must be updated

AI agents generating or reviewing custom templates should also read
[`AGENTS_KEYTYPES.md`](AGENTS_KEYTYPES.md), which gives the operational
safety checklist for user-loaded YAML templates.

For the complete key file and key type state machines, including backup/restore
and disabled/fingerprint-conflict behavior, see
[ARCH_STORE.md](ARCH_STORE.md#keys-and-key-types).

## Signing Authority

**Signing authority lives in the key file, not in the template.** Every
provider-backed LogicSig key file stores its final compiled bytecode,
derivation record, and signing metadata at creation time. (The rotating
account is the exception: its key file stores a seed, a genesis hash and
stage 0's public record, and every stage program is assembled locally from a
frozen template at signing time; see category E.) Current
compiler-auto-salted keys record
`lsig_derivation: algod_v13_auto_salt`; keys from an unsalted template record
no `lsig_derivation`.
Sign-time code uses that stored metadata;
DSA-backed keys still use the appropriate base signing provider to produce and
pack signatures. Templates are used for generation, discovery, lifecycle, and
provenance, not to reconstruct missing signing metadata. Template provenance
conflicts or absence may warn in inventory but do not by themselves invalidate
a current-format key.

`bounded2` is the framework-enforced execution contract of every schema-v2
composed DSA template and of every bounded shape of the plain hosts. Read
[ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md) before changing schema-v2 composed
templates, transaction-effect classification, argument slots, or the `cosigned2`
signing flow.

## Key Type Source Model

A key type has two separate classifications:

- **Behavior category**: what kind of signer/account behavior it represents.
- **Definition source**: where the provider or template definition comes from.

The source model is:

| Source | Meaning | Registration time | Scope |
|---|---|---|---|
| Go-defined | Provider/template implemented directly in Go and registered from code | Process startup | Built into the binary; visibility is governed by `internal/keytypecatalog` |
| User-loaded YAML | YAML installed into the signer keystore from the template library or a supplied path | Unlock/reload after the product keyring is open, unless the installed template is disabled | Product-store runtime capability |

Built-in compiled key types are Go-defined in the default build. Default-enabled
compiled key types are immediately visible. Library-visible compiled key types
are binary capabilities exposed through the KeyType Library and require
product-store enablement before they appear in generation surfaces.
User-loaded templates are not built-ins; they become available only for the
product store whose keystore contains the encrypted `.template` file and has not
disabled that installed template.

Feature code must not write template files or key-type state records directly.
Route install, import, enable, disable, and remove transitions through
`internal/templatelibrary`. Live administrative workflows in
`internal/signerapp/templateadmin` supply the store mutation lock and
runtime reload; store initialization installs no templates.
`internal/templatestore` and `internal/keytypestate` expose persistence
primitives, while `internal/signerapp/templates` is a read-only runtime reload
owner. A template's specification (`BaseTemplateSpec`, its checks and the
template types) is `internal/templatespec`, which needs no store: the LogicSig
template packages, which clients link, import it and not `templatestore`
(`test/arch/binary_dependencies_test.go` holds them to that).

Terminology:

- `family` is the middle segment of `publisher.family.vN`; in YAML templates
  it is the declared `family` field. A composed template has its own `family`
  (e.g. `family: falcon1024-allowlist`) — that names the template's own
  version line, separate from whatever it signs with.
- `base_key_type` is how a composed template names its signature construction,
  e.g. `base_key_type: aplane.falcon1024.v1` to produce and pack Falcon-1024
  signatures. Every production base is a construction of one primitive; see
  "Signature constructions" in [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md).
- `base_key_type` is not the account owner or a universal route for metadata,
  key generation, mnemonic import, TEAL, or cosigned assembly. The full
  `key_type` owns those semantics unless a narrower contract explicitly
  delegates one operation.
- `RoutingFamily()` on Go provider types (backed by a `FamilyName` field/constant)
  is the registry routing key used by current registry plumbing; persistent
  identity is always the full `key_type`.

Templates are generation/catalog definitions. The stored signing metadata
referenced above is `signing_metadata_version`, `lsig_derivation`,
`lsig_opcode_profile`, `base_key_type` for DSA LogicSig keys, and optional
`signing_args`.
`lsig_derivation: algod_v13_auto_salt` records that the final TEAL v13 bytecode
was salted by the configured algod compiler; a key from an unsalted template has
no `lsig_derivation`. A record without a
valid `lsig_opcode_profile` must be regenerated: an auto-salted one fails to
parse, and an unsalted one parses but key scan skips it with an
`incompatible_key_format` warning, so it never signs. `lsig_opcode_profile` stores only reviewed per-path opcode
ceilings; program length and argument maxima are derived from the final
bytecode and the frozen argument layout. Every LogicSig key
uses signing-metadata version 1. Host accounts' keys persist the full
typed `host` contract, including the static base, derived,
runtime, and optional cosigner argument layout; path masks; profile; and maximum
signed size. Key files whose stored bytecode
derives an on-curve LogicSig address, or whose derivation marker does not match
their metadata, are rejected during key scan. Key files lacking
`signing_metadata_version` are
rejected when signing or restore would otherwise depend on missing durable
signing metadata.

Off-curve salting is generated by the TEAL v13 assembler, not authored in
templates or reproduced by APlane. APlane persists the final compiled bytecode,
verifies that the compiler-reported address matches it, and rejects an on-curve
address. The derivation mode is part of a versioned provider/template contract:
templates with omitted `derivation_version` are unsalted and compile exactly as
written, succeeding only if the unmodified bytecode already derives an
off-curve LogicSig address. Template `derivation_version: 3` requires TEAL v13
and delegates salting to the compiler, and is the only explicit contract
accepted. Template validation rejects any other value, with `derivation_version
N is not supported`; such a template must set `derivation_version: 3`. Provider-owned
bare DSA versions use compiler auto-salting. Assignments are: omitted
`derivation_version` means unsalted, and explicit `derivation_version: 3` means
compiler-owned TEAL v13 auto-salting.
The bundled `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and
`aplane.leansphincs-beta.v1` (plain programs, and every overlay and bounded program of
the plain hosts) all use the compiler-owned mode. User template TEAL cannot choose salt style, must remain relocatable,
and must not depend on absolute constant-block layout or numeric `bytec`/`intc`
indexes.

The public inventory materializes these contracts as
`logic_sig_resources`. Each selected path contains `program_bytes`,
`argument_bytes`, and `max_opcode_cost`. Foreign `/plan` and `/sign` entries use
the same shape under `lsig_resources`. These values are consensus inputs, not
display estimates: derive program length after compiler auto-salting, use a
proven maximum for variable arguments, and demonstrate opcode ceilings against
worst permitted runtime operand sizes.

Generic and composed templates may omit top-level `max_opcode_cost`. Omission
uses the numeric one-transaction ceiling shared by every consensus version
APlane currently supports: 20,000. The effective value is persisted in key
metadata. An explicit positive value is an absolute override; explicit zero
and values above the supported 320,000 whole-group pool are rejected.

APlane-owned templates keep explicit reviewed declarations and maximum-input
simulation vectors. Omission is a usability default, not evidence that an
arbitrary program's worst-case cost has been proven.

For APlane-owned types, add a maximum-input accepted vector to the integration
opcode-ceiling gate. `harness.ValidateDeclaredOpcodeCeiling` simulates the exact
production-generated signed group through the same algod selected by the signer
fixture's `teal_compile_network` and rejects missing/zero cost reporting or
consumption above the declared ceiling. Simulation is evidence for the reviewed
vectors; it is not a general proof over arbitrary TEAL inputs.

Key files may also store `template_fingerprint`, the versioned compatibility
fingerprint of the template or composed provider that created the key, when
known. It covers the definition's behavior and, for a YAML template, its
`valid_rekey_target` declaration. This is provenance for inventory warnings
only; it is not signing authority and must not override stored
bytecode/signing metadata.

Fingerprint authoring rules:

- The fingerprint hashes only behavior-bearing definition fields (TEAL /
  `teal_suffix`, `salt_style`, the base primitive token, `template_mode`,
  `template_variables`, `parameters`, `runtime_args`, and the effective opcode
  profile) and a YAML template's `valid_rekey_target` declaration, which is
  part of its definition. A compiled provider's fingerprint has no
  declaration; its catalog entry carries it, as it carries `Deprecated`, which
  is advice for new accounts outside the fingerprint. Identity, routing, and
  display fields (`key_type`, `family`, `version`, `publisher`,
  `display_name`, `description`, `display_color`, labels/examples) are
  forbidden from the hash, so an identifier or display rename never changes
  the fingerprint.
- Base key types are projected to a frozen `base_primitive` token namespace
  (`FingerprintBasePrimitive`): add rows, never rename tokens. A base-identifier
  rename adds a new raw->token row pointing at the existing token, so the hash
  stays the same.
- Bump `CompatibilityFingerprintVersion` only on a fingerprint-formula change
  (the canonical field set or hashing/projection rules), and update the goldens
  with it; a rename is not a formula change and must never bump the version. The
  stored form is `"<version>:<sha256hex>"`, today `1:<sha256hex>`. A stored
  fingerprint matches only when it is byte-identical to the one the current code
  computes, so one with another version prefix, no prefix, or a malformed hash is a
  mismatch like any other. A bump therefore changes every stored fingerprint:
  installed template records then read as externally edited and keys as
  conflicting, so a bump is a store format change. Ship a bump either in a
  new-install-only release or with a one-release window that verifies each
  stored record under the old version and rewrites it to the new one; key files
  need their own answer, such as a provenance rewrite or accepting the
  conflict. A store that reaches recovery this way is repaired by one
  `apstore template repair repin` run naming every record, apsigner stopped.
- A base-key-type or provider-identifier rename is a separate compatibility
  event from the fingerprint: key files store the raw `base_key_type`, so the
  renamed identifier needs a retained registry alias or those keys cannot sign.
  The `base_primitive` projection stabilizes the fingerprint, not signing.

Credential backups do not bundle template YAML. Restored keys retain durable
signing metadata, and the destination must provide any required signer-side
base provider through its normal installation flow. The creation template
is not required for restoring or signing a key with complete durable metadata.

Shipped YAML template sources live under the top-level `library/templates/`
directory and are installed into the product namespace before use. Source-tree
YAML files are install sources only; the runtime form is the encrypted
`.template` file plus key type state record. New stores install none of them.

Go-defined key types:

| Key type | Behavior category | Definition source | Catalog visibility | Primary definition |
|---|---|---|---|---|
| `native.ed25519` | Native signing key | Go-defined | default-enabled | `internal/signing/ed25519`, `internal/keygen/ed25519.go` |
| `native.falcon1024` | Protocol-native PQ signing key | Go-defined | default-enabled on signer nodes | `internal/signing/falcon1024` |
| `aplane.falcon1024.v1` | Plain host: the plain Falcon program, 15 `plain1` arrangements with overlays, or one of 675 bounded shapes with bounds (315 `bounded2`, 360 `bounded3` with key registrations), selected per key | Go-defined | default-enabled on signer nodes | `lsig/falcon1024/v1/provider.go`, `lsig/plainhost`, `internal/boundary` |
| `aplane.witness-falcon1024.v1` | Witness key held by a cosigner | Go-defined | default-enabled on cosigner nodes | `internal/witness`, `lsig/falcon1024/keygen/witness.go` |
| `aplane.witness-ed25519.v1` | Ed25519 witness key held by a cosigner | Go-defined | default-enabled on cosigner nodes | `internal/witness`, `lsig/ed25519/keygen/witness.go` |
| `aplane.ed25519.v1` | Plain host on Ed25519, with the same grammar | Go-defined | library-visible | `lsig/ed25519`, `lsig/plainhost`, `internal/boundary` |
| `aplane.slhdsa128s.v1` | Plain host on SLH-DSA-SHA2-128s (FIPS 205), with the same grammar; not a template composition base; deprecated for new accounts by `aplane.slhdsa128s.v2` | Go-defined | library-visible | `lsig/slhdsa128s`, `internal/sigconstruction/slhdsa_sha2_128s.teal`, `lsig/plainhost`, `internal/boundary` |
| `aplane.leansphincs-beta.v1` | Plain host on leanSPHINCS over Keccak-256, an opt-in beta, with the same grammar; not a template composition base; deprecated for new accounts by `aplane.leansphincs-beta.v2` | Go-defined | library-visible | `lsig/leansphincsbeta`, `internal/crypto/leansphincs`, `internal/sigconstruction/leansphincs_keccak_beta1.teal`, `lsig/plainhost`, `internal/boundary` |
| `aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2` | Plain hosts on the same bases that sign once per group per account (`internal/groupauth`), with the same grammar; not template composition bases | Go-defined | library-visible | `lsig/slhdsa128s/v2`, `lsig/leansphincsbeta/v2`, `lsig/plainhost`, `internal/groupauth` |

Compiled key types can be registered as binary capabilities without being
default-visible for generation. Visibility is recorded in
`internal/keytypecatalog`: only the protocol-native `native.ed25519` and `native.falcon1024`
and the Falcon plain host `aplane.falcon1024.v1` (signer nodes) and the witness key types `aplane.witness-falcon1024.v1` and
`aplane.witness-ed25519.v1` (cosigner nodes) are default-enabled. The plain `aplane.falcon1024.v1`,
`aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and `aplane.leansphincs-beta.v1` providers
are plain hosts, and `aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and
`aplane.leansphincs-beta.v1` are library-visible and enabled per node. With no
parameters they are the plain program (and the Falcon and Ed25519 types the composition
base of templates), with overlay parameters only they render `plain1`, and with any
bounds parameter a `bounded2` shape. No LogicSig type takes mnemonic
import. See [plain hosts](ARCH_KEYTYPES.md#plain-hosts).

Product-store enablement records affect creation, not existing-key signing. The current
public mnemonic-import types are `native.ed25519` and `native.falcon1024`; internal
seed handlers are separate from user-facing eligibility. Restore neither
creates nor changes enablement records and does not need the creation template
when the key carries complete signing metadata and its base provider is present.

`native.falcon1024` is not a LogicSig provider. It uses the explicit
`native_pq` authorization kind, a 25-word Algorand mnemonic, top-level
`SignedTxn.PQsig`, and the `internal/signing/falcon1024` signer-only provider.
Do not route it through `lsig/falcon1024` or reuse the BIP-39 seed derivation
contract of `aplane.falcon1024.v1`.

Installed YAML templates use the same state-record model. The encrypted
`.template` file under the selected generation's `keytypes/<key_type>.template` is
the durable installed source. The adjacent JSON record stores the source
(`yaml_generic`, `yaml_composed`, or `compiled`), state (`enabled` or
`disabled`), compatibility fingerprint, and enablement timestamp. Removing a YAML
template moves the encrypted template source to the product-store deleted key
type archive.

## Key Type Terminology

Use these terms consistently:

| Term | Applies to | Meaning |
|---|---|---|
| **Registered provider** | Go-defined or loaded providers | Provider code is present in a process-global registry and can be looked up by key type. For compiled providers this happens at startup; for user-loaded YAML templates it happens on runtime reload after installation. |
| **Binary capability** | Compiled providers | The current binary contains and registers the provider code, whether or not the product store enables that key type. |
| **Default-enabled** | Compiled providers | Catalog availability `default_enabled`; the product runtime can see and create the key type without a product-store state record. |
| **Library-visible** | Compiled providers | Catalog availability `library`; the provider is registered in the binary and appears in the KeyType Library, but an enabled product-store state record is required before it appears in generation surfaces. |
| **Enabled in product store** | Library-visible compiled providers | An enabled `source:"compiled"` state record exposes the compiled key type to product discovery and generation surfaces. |
| **Installed** | YAML templates | The selected generation has an encrypted `.template` file under `keytypes/<key_type>.template`; plaintext files under `library/templates/` are only install sources. |
| **Template disabled** | Installed YAML templates | A `source:"yaml_*"` state record has `state:"disabled"`; the encrypted template remains installed but is hidden from discovery and generation until re-enabled. |
| **Registered on reload** | Enabled installed YAML templates | On unlock/reload, the signer decrypts and prepares enabled installed templates and scans keys during the build, then registers their providers at publish. Disabled installed templates are skipped. |

Avoid using "inactive" as a durable technical term. Prefer precise phrases
such as "library-visible but not enabled in the product store" or
"installed but disabled".

Bundled YAML templates, if installed:

| Library key type | Behavior category | Install command | Runtime storage |
|---|---|---|---|
| `aplane.htlc.v1` | Generic LogicSig template | `apadmin template import library/templates/aplane.htlc.v1.yaml` | selected generation `keytypes/aplane.htlc.v1.{json,template}` |

`aplane.htlc.v1` is the only bundled template. Allowlist accounts use the
bounds of a plain host. Composed-template tests use inline fixtures, such
as those in `lsig/composeddsa/bounded_fixtures_test.go`.

These template files are install sources, not product built-ins. They do not
appear in `apshell keytypes` or the `apadmin` generate view until installed and
enabled in the product store, then loaded by `apsigner`. New stores start with
none of them installed. The `apadmin`
KeyType Library lists plaintext library entries and also reports installed
templates that do not have a matching library YAML source; those
installed-only rows are derived from encrypted `.template`
filenames and may not have parameter metadata.

## Product Filesystem State

All key-type state in this section belongs to the fixed product store under
`identities/default/`; no runtime selector is exposed.

Template key type state is represented by one plaintext state record per
key type, plus an encrypted template body when the source is YAML:

| State | Filesystem representation |
|---|---|
| Not installed | No selected-generation `keytypes/<key_type>.json` state record |
| Installed and enabled | `keytypes/<key_type>.json` has `source:"yaml_generic"` or `source:"yaml_composed"` and `state:"enabled"`; `keytypes/<key_type>.template` holds the encrypted YAML |
| Installed and disabled | Same files, but the state record has `state:"disabled"` |
| Removed | The state record is deleted and the `.template` file has been moved out of active storage to selected-generation `deleted/keytypes/<key_type>.template` |

Filesystem actions for YAML templates:

| Operation | Filesystem action |
|---|---|
| Install | Encrypts YAML into `keytypes/<key_type>.template` and writes an enabled state record |
| Disable | Leaves both files in place and changes the state record to `disabled` |
| Enable | Leaves both files in place and changes the state record to `enabled` |
| Remove | Deletes the state record and moves the active `.template` file to `deleted/keytypes/<key_type>.template` |

Key deletion uses the same product-store archive root:

```text
generations/<selected-generation>/keys/<address>.key
  -> generations/<selected-generation>/deleted/keys/<address>.key

generations/<selected-generation>/keys/<witness_key_id>.cos
  -> generations/<selected-generation>/deleted/keys/<witness_key_id>.cos

generations/<selected-generation>/policies/<key>.json      # the key's own policy, if any
  -> generations/<selected-generation>/deleted/policies/<key>.json
```

A key's own policy file (and its `.hmac` sidecar) is archived with the key,
so a re-imported key starts on the node default. Archived keys, policies, and
templates are outside active key/template scans. A user-requested
template removal must archive the `.template` file; internal rollback after a
failed live install may directly remove a newly written template because it is
undoing an incomplete operation rather than preserving user-deleted history.

Compiled providers use state records rather than moving provider code:

| Operation | Filesystem action |
|---|---|
| Enable library-visible compiled provider | Writes selected-generation `keytypes/<key_type>.json` with `source:"compiled"` and `state:"enabled"` |
| Disable library-visible compiled provider | Deletes selected-generation `keytypes/<key_type>.json` after the unused-key guard passes |

## Step 1: Classify the Key Type

Choose exactly one primary category.

> **Three resolution axes — don't collapse them.** Wiring a key type touches three
> separate mechanisms: **Resolve** (key type → implementation, via family-keyed
> registries), **Classify** (category facts, via string switches in the neutral
> `internal/cosigner/keytypes` leaf), and **Behave** (the operation, via
> provider-capability interfaces). They are deliberately distinct because each is
> called from a place with different availability (registry? provider instance?
> neither?). Read [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md); routing by
> `BaseKeyType` or moving classification onto provider interfaces violates
> those availability boundaries.

### A. Native Signing Key

Examples:
- `native.ed25519`
- `native.falcon1024` (native PQ)

Characteristics:
- native Algorand authorization
- Ed25519 signature goes in `SignedTxn.Sig`; native Falcon-1024 uses `SignedTxn.PQsig`
- not a LogicSig
- takes no creation parameters: its generator embeds `keygen.NoParams`, so
  preparation, generation and mnemonic import refuse one rather than drop it

Typical code areas:
- `internal/signing/`
- algorithm metadata / keygen / mnemonic registries

### B. Generic LogicSig Template

Example:
- `aplane.htlc.v1`

Characteristics:
- TEAL-only authorization
- no cryptographic signature
- key stores compiled bytecode plus creation params

Typical code areas:
- `library/templates/*.yaml`, installed with `apadmin template import`, or
- `lsig/<template>/template.go` only for a true product built-in

Reference implementation: `library/templates/aplane.htlc.v1.yaml`.

### C. DSA LogicSig Provider

Examples:
- `aplane.falcon1024.v1`
- `aplane.ed25519.v1`

Characteristics:
- cryptographic signature verified by TEAL
- signature goes in `LogicSig.Args`
- private key material exists

Typical code areas:
- `lsig/<family>/`
- `internal/logicsigdsa`
- `internal/signing`

Reference implementations: `lsig/falcon1024/` and `lsig/ed25519/`.

### D. Composed DSA Template

Examples:
- a template whose allowlist comes from a framework policy, as in the
  [framework-policy example](#bounded-schema-schema_version-2) below
- a template whose rule is author TEAL, such as a time check the author writes

Characteristics:
- DSA base plus additional constraints
- Layer 3 is a framework policy with no TEAL, an author TEAL suffix that creation
  params feed, or a framework allowlist followed by author TEAL
- declared in YAML; every composed policy is a template spec, including each
  bounded shape of the plain hosts, which is built in Go

Typical code areas:
- `lsig/composeddsa/`
- base-family registration code that calls `composeddsa.RegisterBase`

Reference implementation: `lsig/composeddsa/` plus the two template-base
registrations, in `lsig/falcon1024/register.go` and `lsig/ed25519/register.go`.

### E. Rotating Account

Examples:
- `aplane.rotating-triple-slhdsa.v1` (Falcon-1024 + two-layer
  SLH-DSA-SHA2-128 + Ed25519; stateless hash signing, no leaf allocation)
- `aplane.rotating-triple-xmss.v1` (Falcon-1024 + RFC 8391 XMSS + Ed25519
  stages; one XMSS tree per 1,024 stages, 64 leaves per stage)
- `aplane.rotating-triple-wotsc.v1` (Falcon-1024 + WOTS+C + Ed25519 stages; each
  stage is its own tree of 64 leaves)

Characteristics:
- the account address is fixed while its authorizing program changes on every
  spend; no program is stored
- the key file (category `rotating_lsig`) holds a seed, the genesis hash and
  stage 0's public keys, and holds the signing authority: the live stage is
  read from the chain at every request, and a plaintext stage address cache
  is checked against the seed and chain before use
- XMSS and WOTS+C select leaves using release history restored from the audit
  log. That history is separate from the credential and address cache; losing
  it can cause undetected leaf reuse. Signing waits while its restore is pending
- it has no `lsigprovider`; it signs only through the `rotating1` flow, which
  reads the signer's own node

Typical code areas:
- `internal/rotatingkey` (string classifiers, per-type profiles of frozen
  sizes, shared timing bounds)
- `internal/rotatingstage` (the stage prefix every stage program opens with,
  and its reader)
- `internal/keys` (`rotating_lsig` validation through `RegisterRotatingCodec`)
- `internal/stagetable` and `internal/storepaths` (the stage address cache)
- `internal/signing` (`RotatingStageOps` registry)
- `internal/signerapp/chainread` (the signer's own chain read)
- `internal/signerapp/signing` (prepare, sign, release memory, status)
- `internal/signerapp/daemon` (stage table worker, status publication)
- `internal/clientsign` and `internal/engine` (client routing and checks)
- `internal/crypto/rotatinghybrid` (the HKDF stage deriver, labelled per key
  type)
- `internal/crypto/xmss` (RFC 8391 XMSS-SHA2_16_256) and
  `lsig/rotatingtriplexmss/` (its stage program, the XMSS half of the stage
  ops with the public tree cache, and its record layout); `tools/xmssoracle`
  regenerates the package's vectors from an independent implementation
- `internal/crypto/wotsc` (the WOTS+C tree primitive) and
  `lsig/rotatingtriplewotsc/` (its stage program, the WOTS+C half of the stage
  ops, and its record layout); `tools/wotscoracle` regenerates the package's
  vectors from a second implementation
- `internal/crypto/slhdsa` (the SLH-DSA primitive, parametric in the
  hypertree shape) and `lsig/rotatingtripleslhdsa/` (its stage program for the
  built-in hypertree height, the SLH-DSA half of the stage ops, and its record
  layout)
- `lsig/rotatingfamily/` (what they share: `signerreg` registers a key
  type from its descriptor and provides the generator, `stagesign` the
  stage's Ed25519 and Falcon-1024 half, `stageprog` the stage program's salt
  search and strict parse, and `rotatingtest` the contract suite; verifier tests
  run in the offline AVM interpreter `internal/avmsim`)

These are protocol-level key types, not templates. A new rotating stage
scheme is a new key type on the same flow:
- a `rotatingkey` profile;
- a stage package with a frozen template that opens with the
  `internal/rotatingstage` prefix and an assembler cross-check, built on
  `stageprog`;
- the hash-based half of its stage on `stagesign`, with stage ops registered
  under the key type;
- a stage 0 record layout and a `rotatingfamilyreg.Descriptor`;
- a stored-payload fixture and golden vectors;
- a `rotatingtest.Run` call.

Do not model it as a provider.

## Step 2: Choose the Implementation Style

### Generic LogicSig: Go vs YAML

Use **Go** when:
- the template needs custom control flow that is awkward in YAML
- the template has special validation or runtime arg handling
- the template is core enough to justify a built-in provider

Use **YAML generic template** when:
- the template is mostly declarative
- parameters map cleanly to creation-time values
- the TEAL is straightforward and parameterized
- a YAML file under the top-level `library/templates/` directory is the right fit

### DSA Template: Go vs YAML

Use **Go** when:
- the type is a core DSA/base provider
- the derivation behavior is algorithm-specific

Use **YAML composed template** when:
- the base DSA key type already exists
- you are adding a constrained variant by framework policy or TEAL suffix
- parameters map cleanly to the policy or to suffix substitution
- a YAML file under the top-level `library/templates/` directory is the right fit

Prefer a framework policy over author TEAL when one fits: a recipient allowlist needs
no TEAL at all. For a custom rule on top of an allowlist, declare both rather than
rewriting the list check. See [Bounded schema](#bounded-schema-schema_version-2).

`composeddsa.NewComposedDSA` can define a composed type in Go, but no shipped type uses
it for a composed policy. Each base version's `NewProvider` uses it to build the plain
program, and tests use it.

## YAML Template Notes

Optional generic YAML templates live at:

```text
library/templates/<publisher>.<family>.v<version>.yaml
```

Optional composed DSA YAML templates live at paths such as:

```text
library/templates/aplane.falcon1024-<constraint>.v<version>.yaml
```

Composed DSA YAML declares both the generic composed template type and the DSA
base key type. All YAML templates declare a publisher namespace:

```yaml
template_type: composed
base_key_type: aplane.falcon1024.v1
publisher: aplane
family: falcon1024-constraint
version: 1
```

In composed templates, `base_key_type` selects the signature construction only. It
does not rename the template, collapse its metadata into the base provider, or
make the base provider responsible for the template's TEAL, creation params, or
runtime args.

Files in the top-level `library/templates/` directory are install sources, not
active key types by presence alone. Installing one of these YAML entries through
`apadmin template import` or the authenticated KeyType Library flow writes an encrypted `.template` file and
adjacent enabled state record under the product store's `keytypes/`
directory. Enabled installed templates are registered on the product store's
reload/unlock path.

Disabling an installed YAML template is different from removing it. Disable
writes `state:"disabled"` into selected-generation `keytypes/<key_type>.json`
and leaves the encrypted `.template` file in place so the template can be
re-enabled later. Remove deletes the state record and moves the encrypted
`.template` source to selected-generation `deleted/keytypes/<key_type>.template`.

Disabling or removing an installed YAML key type must be treated as
compatibility-sensitive. Disable is a reversible, state-only hide from discovery
and future generation, while remove archives the encrypted `.template` source
and deletes the state record. Both operations scan product-store keys with the master
key and reject the operation when the key type is still in use; existing keys
remain signable from their own stored LogicSig bytecode, off-curve salt
counter, and signing metadata.

Compiled-provider disable follows the same in-use rule: deleting a key type
state record is rejected while any key still uses that compiled library-visible
`key_type`. Default-enabled compiled providers do not have a disable transition.

Supported creation parameter types:

- `address`
- `uint64`
- `bytes`
- `address[]`
- `uint64[]`

For `address[]` and `uint64[]`, input is a comma-separated string:

```text
recipients=ADDR1, ADDR2, ADDR3
allowed_assets=123, 456, 789
```

Rules:

- whitespace around items is trimmed
- duplicates are rejected
- item order is canonicalized; `address[]` and `uint64[]` are unordered by definition
- `uint64[]` is canonicalized numerically
- a scalar `uint64` value or default is plain decimal: generation and
  template install refuse a leading zero, because a generated template puts
  the value into the TEAL as written, and TEAL reads such a number as octal;
  `uint64[]` items are canonicalized instead
- a composed template can't declare a parameter key generation sets
  itself, which today is `rekey_to_root`, the root of a rekey-to list:
  install refuses it (`composeddsa.GeneratedParameterError`), since
  generation would take the value out before rendering the TEAL
- strict templates use `$variable` constant references declared in
  `template_variables`
- generated templates use bounded list expansion before scalar `@variable`
  substitution
- template TEAL must be relocatable: user-authored TEAL may not contain raw
  `bytecblock`/`intcblock` declarations or numeric constant references such as
  `bytec 0`, `intc 0`, `bytec_0`, or `intc_0`; use template variables and
  symbolic references so APlane can own generated constants and any
  derivation-version salt anchor safely

Supported list-expansion construct:

```teal
{{range @recipients}}
...
{{.}}
...
{{end}}
```

Not supported:

- nested ranges
- `if`
- `len`
- arbitrary `{{...}}` constructs

## Adding a Signature Construction

A base key type names a signature construction: an ordered list of primitive components
that must all verify. [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#signature-constructions) defines
the terms. Every production base is a construction of one, so most work never reaches this
section. A multi-component base needs review of its encoding, credential, and contract
support, and it needs code: the catalog and the support policy are compiled, so a template
or config file can't create one.

A new family owns what the catalog doesn't hold: key generation, the credential, and
signing.

1. **Primitive, only if the catalog lacks one.** Add a `PrimitiveID` and a profile to
   `internal/sigconstruction/primitive.go`: public key size, argument slots, the reviewed
   rendering function, and signature packing. Add its verifier to
   `internal/sigconstruction/verify/verify.go`. The catalog is linked into clients, so it can
   hold no signing code or Falcon library. A new opcode can also mean a new contract:
   `bounded2` freezes TEAL 13.
2. **Construction.** Add its `Definition` to `internal/sigconstruction/construction.go` and
   map the base key type in `baseConstructions`. Component order sets argument positions and
   encoding, so it's frozen once shipped. No component is primary.
3. **Signature encoding.** `PackSignature` refuses a multi-component construction because
   none is defined. Define it before anything can sign, including how each component's
   proof is delimited. A `Sign` must return no usable partial result if a component fails,
   and must clear what it already produced.
4. **Family package.** Create `lsig/<family>/`, following `lsig/ed25519/` and
   `lsig/falcon1024/`:

   ```text
   lsig/<family>/
   |-- register.go   metadata and client registration, including composeddsa.RegisterBase
   |-- family/       names, sizes and the base description
   |-- v1/           provider, DSAOps adapter, and any cost calculation of its own
   |-- v2/           the same, for a family with a second version
   |-- keygen/       witness key generation, only for a family with a witness key type
   |-- signerops/    signing
   `-- signerreg/    signer-side registration
   ```

   `register.go` builds each version's plain program once, wraps it with
   `plainhost.MustWrap` and, for a template base, passes the same program to
   `composeddsa.RegisterBase`; neither restates its operations, family or version.
   Its metadata's family and LogicSig versions must match its plain hosts':
   `dsafamily.RegisterClient` panics otherwise.

   A family that is not a template base, such as `lsig/slhdsa128s/` or
   `lsig/leansphincsbeta/`, doesn't call `composeddsa.RegisterBase`. A family with
   no mnemonic registers its generator with `GeneratorSpec.RawSeedSize`
   (`lsig/dsafamily/signerreg`) instead of a mnemonic handler: `GenerateRandom` then
   hands its ops that many bytes from crypto/rand, and mnemonic generation finds no
   handler and fails.

   The adapter delegates to the catalog: `BuildVerifyTEAL` to `VerifyTEAL`,
   `SignatureArgLayout` to `Layout`, and `BuildSignatureArgs` to `PackSignature`.
   `Construction()` is part of `DSAOps` and must return the construction the catalog
   lists for the base's name: `RegisterBase` panics otherwise, and bounded generation
   refuses a directly composed base whose ops disagree with its name. Key separation reads
   the construction's components, so a witness key reused as one component is refused.
5. **Wiring.** Add the family to `lsig/clientreg/register.go` and `lsig/signerreg/`.
6. **Compatibility token.** Add a row to `fingerprintBasePrimitives` in
   `internal/lsigprovider/fingerprint.go`. The tokens feed fingerprints and the host
   boundary digest, so never rename one.
7. **Workflow support.** Add a `hostSupportPolicy` entry in
   `lsig/composeddsa/host_support.go`. Grant only what you've reviewed: a registered base
   with no entry can't generate bounded accounts. Admission is for new accounts only;
   signing has its own table, `hostSigningConstructions` in
   `internal/signerapp/signing/host_construction.go`, of the workflows the signer
   completes. Add the signing rows first: `TestBoundedGenerationAdmitsOnlySignableWorkflows`
   fails if admission grants a workflow signing can't finish. Cosigner support also needs
   the template rule in `template.go` and a receipt encoding to change.

Test that family sizes match the catalog, as `TestCatalogMatchesFalconSizes` does, and that
the base passes `TestEveryProductionBaseResolvesToASupportedConstruction`. Use a fresh key
type name: `TestRetiredKeyTypeProductsDoNotReturn` denies retired identifiers and paths.

Before a construction is real, tests can compose it without touching production:
`lsig/composeddsa/export_test.go` composes on a base that's never registered, and
`TestCompositeLogicSigsExecuteLocalnet` runs fixtures on a real AVM.

### Adding a plain host

`plainhost.Wrap(plain, base)` makes a family's plain program a host, over the plain
program's own signature operations and salt style and under the plain key type's
identity. It builds the fifteen `plain1` arrangements at once and fails if one can't be
built. Each `bounded2` shape `Shapes()` lists is built on its first use, and a shape that
can't be built fails that use; `TestEveryShapeResolvesAndAgreesWithItsMetadata` builds
every shape, so none ships. Each family wraps its own plain provider when it registers, with `plainhost.MustWrap`
(`lsig/falcon1024/register.go`, `lsig/ed25519/register.go`, `lsig/slhdsa128s/register.go`,
`lsig/leansphincsbeta/register.go`).

`plainhost.Base` carries only what the host adds. `OpcodeCeiling` is every overlay and
bounded program's ceiling on every path, and is part of each program's fingerprint:
20,000 on Falcon-1024 and Ed25519 (`lsigresource.SingleTransactionOpcodeCeiling`), and
159,948 on SLH-DSA-SHA2-128s, its verifier at the signer's cost cap (2,906 chain steps)
plus a 4,000 overlay allowance, and 95,437 on leanSPHINCS (`v1.HostOpcodeCeiling`), its
verifier's fixed 91,437 plus the same allowance.
`DefaultMaxFee` is a `bounded2` program's fee ceiling when the request names none: 10,000
(`boundary.DefaultMaxFee`) on Falcon-1024 and Ed25519, 50,000 on SLH-DSA-SHA2-128s and
leanSPHINCS. A `bounded3` program has no default: each of its two ceilings,
`max_fee` and `keyreg_max_fee`, is none unless the request names it. `Wrap`
refuses zero, or an opcode ceiling above `lsigresource.MaximumDeclaredOpcodeCost` or a fee
above `hostmeta.MaxFeeLimit`. A stored `bounded2` account persists `max_fee` only when it differs from
its base's default, and the `max_fee` parameter's description names that default; a
`bounded3` account persists each ceiling it has.

Listing a shape grants nothing. A shape can build and still be refused at generation,
because the support policy decides. Don't put a support check in provider construction:
inventory and durable load reach it, and `ARCH_BOUNDED_DSA.md` explains why that sends
stores to recovery.

A wrapped type reaches clients through `per_key_contract` and `boundary_schema` with no
client code. First check `TestEveryBoundaryProviderSupportsTheBoundaryWorkflow`, which
requires every type that declares a `boundary_schema` to resolve every preset. A host
that can't resolve one fails it, and the fix is narrower discovery and client routing,
not an exclusion from the test. New shapes go after the existing ones in `Shapes()`, and a
change to what a program renders needs a revision in `lsig/plainhost/fingerprint.go`:
`TestBoundsFingerprintGoldens` and `TestPlainHostGrammarGoldens` say which.

## Provider Interfaces

LogicSig key types register with the unified `internal/lsigprovider` registry.
Native signing keys such as `native.ed25519` use the native signing, keygen, mnemonic,
and algorithm registries instead. The LogicSig interface hierarchy is
documented in [`ARCH_KEYTYPES.md`](ARCH_KEYTYPES.md#logicsig-providers).

Summary:

- `LSigProvider` — base interface for all LogicSig types (identity, params, args)
- `SigningProvider` — extends LSigProvider with signature metadata and `DeriveLsig`
- `AlgodConfigurable` — implemented by any provider that needs runtime TEAL compilation
- `InstanceResolver` — implemented by a provider whose contract varies by key (the
  plain hosts)

Generic LogicSig templates implement `genericlsig.Template` (which extends
`LSigProvider` with `GenerateTEAL` and `CompileWithSalt`).

DSA providers implement `SigningProvider` and typically `AlgodConfigurable`.
No LogicSig provider declares mnemonic import: it is native-only.

### Client/Signer Boundary For DSA Providers

Provider metadata and LogicSig derivation are client-visible. Private-key
operations are signer-only.

Signer and keygen paths must not call private-key methods through
`internal/logicsigdsa` or the client metadata registry. Instead, signer-side
registrations pass explicit operation handles:

- `internal/signing.NewLogicSigProvider(...)` receives
  `map[keyType]LogicSigSignerOps`.
- `lsig/dsafamily/signerreg.NewLogicSigGenerator(family, ...)` receives
  `map[keyType]LogicSigKeygenOps`.
- provider-specific `signerops` packages own key generation, signing, and
  mnemonic conversion.
- the rotating account registers none of the above: its `signerreg` installs
  a key-file codec (`keys.RegisterRotatingCodec`), stage operations
  (`signing.RegisterRotatingStageOps`) and a generator (`keygen.Register`),
  and it has no `lsigprovider` entry because it signs only through the
  `rotating1` flow. With no provider to validate its creation parameters,
  its generator checks them itself (`keygen.Generator.CheckParams`), so
  preparing a generation refuses the network generation would refuse.

The versioned key type should be registered explicitly whenever the key type has
unique key generation or signing behavior. A **shared-ops fallback** is allowed
only when multiple key types share the same private-key operation and only the
LogicSig derivation/TEAL differs: in that case, multiple keys may resolve to one
entry in the ops map instead of each registering its own. For example, Falcon
composed templates such as an imported `example.falcon1024-allowlist.v1` may resolve through
the shared-ops fallback to the `aplane.falcon1024.v1` ops entry because they
share key generation and signing with it; the template changes params and TEAL,
not the private-key algorithm.

Do not rely on the shared-ops fallback for a future version with changed seed
derivation, key format, signature format, mnemonic behavior, or signing
semantics. Such a version needs a distinct versioned ops entry, for example
`aplane.falcon1024.v2`.

## Creation Params vs Runtime Args

**Creation params** are provided when the LogicSig is created. They are
substituted into the TEAL source and become part of the compiled bytecode. Once
compiled, they cannot be changed — they define the account address.

**Runtime args** are provided at transaction signing time. They are passed as
`LogicSig.Args` entries (`arg 0`, `arg 1`, etc.) and evaluated by the TEAL
program each time a transaction is submitted.

The network refuses a LogicSig with more than 255 arguments, or with any one argument
over 4,096 bytes. Both are node constants (`lsigresource.MaxLogicSigArgs` and
`MaxLogicSigArgBytes` restate them), and no group shape lifts them: dummy transactions
pool program size and opcode budget only. A template that declares past either can't
be installed. A `byte_length` or `max_size` above 4,096 is refused, and so is a count
above 255, which for a composed template includes the base's signature arguments. Every
runtime argument sets exactly one of `byte_length` or `max_size`, so the signer can
size the LogicSig before it sees a value; one with neither is refused at install. A
signature larger than 4,096 bytes has to be split across arguments by its provider.

The limits are checked at three points. Install runs template admission
(`generictemplate.ValidateSpecAdmission`, `composeddsa.ValidateTemplateAdmission`).
Key generation checks a bounded account's whole argument layout. Signing refuses a
supplied argument value over 4,096 bytes. Nothing is re-checked at load: a template
installed, or a key stored, before a limit existed keeps loading, because a store
reload fails closed on any template or key it can't validate. Put a new restriction
on templates or keys in an admission check (install or generation), never in the
validation a store runs at load (`ValidateSpec`, `ValidateTemplateSpec`, provider
construction, `PrepareKeystoreTemplateRegistration`, durable metadata `Validate`).

| | Creation Params | Runtime Args |
|---|---|---|
| When provided | Key generation | Transaction signing |
| Embedded in | TEAL bytecode | LogicSig.Args |
| TEAL access | `$variable` constants in strict mode; `@variable` only in generated mode | `arg 0`, `arg 1`, etc. |
| Affects address | Yes | No |
| Example | recipient address set, unlock round | hashlock preimage |

## YAML Schema

See any existing `.yaml` file in `library/templates/` for the full
schema. The core fields are:

```yaml
schema_version: 1            # required at install; 2 for a bounded composed template
derivation_version: 3
max_opcode_cost: 20000  # optional absolute override; omission defaults to 20000
template_type: <type>        # generic | composed; optional for generic templates
base_key_type: <key_type>    # composed signature construction; omitted for generic templates
template_mode: <mode>        # strict | generated
publisher: <namespace>       # lowercase namespace owner, for example aplane
family: <name>              # lowercase, no spaces
version: <int>              # integer version
display_name: "<Name>"      # human-readable
description: "<text>"       # short description
display_color: "<code>"     # ANSI color code (optional)
valid_rekey_target: false   # required at install; see below

parameters:
  - name: <id>              # creation-time parameter
    label: "<Label>"        # human-readable
    description: "<text>"   # tooltip
    type: <type>            # address | uint64 | bytes | address[] | uint64[]
    required: true
    # uint64 only:
    min: <n>
    max: <n>
    max_length: <n>          # optional UI/validation length hint
    default: "<value>"       # optional default for optional params
    # address only:
    nonzero: true            # reject the zero address
    # list types only:
    min_items: <n>
    max_items: <n>

template_variables:          # strict mode only
  - name: <id>               # used in TEAL as $id
    source: parameter        # runtime args are not creation-time variables
    parameter: <param-name>
    type: <type>             # address | uint64 | bytes
    constant: <kind>         # byte for address/bytes, int for uint64

runtime_args:               # optional
  - name: <id>              # used in CLI tokens as arg:<id>=<value> or arg:<account>:<id>=<value>; no ':' in it
    label: "<Label>"
    description: "<text>"
    type: <type>            # bytes | string | uint64
    required: true
    byte_length: <n>        # fixed length; set this or max_size; at most 4096
    max_size: <n>           # ceiling for a variable-length arg; sizes its budget; at most 4096

teal: |
  #pragma version 13
  // strict mode: $variable constant references
```

The text fields every client shows (`display_name`, `description`, each
parameter's `label`, `description`, `example`, `placeholder`, `default`, options
and input mode labels, and each runtime argument's `label` and `description`,
bounded ones included) are single-line text, and must print as they are written.
Install and import refuse a template whose text holds a line break, another
control or format character (a bidirectional control or zero-width character
among them), or invalid UTF-8; a YAML double-quoted string decodes `\e` and
`\u` escapes into such characters. The one exception is the line break a YAML
block scalar (`description: |` or `>`) ends a description with: it is dropped,
so a one-line block scalar is accepted, and the library, the signer's key-type
list (`/keytypes`, its bounded contract included) and its key list (`/keys`
signing arguments and bounded contracts) show the description without it (the
installed YAML keeps it as written, and so does an account's recorded signing
metadata).
A description that still holds a line break, such as a `|` block of two lines,
is refused; a `>` block folds its lines into one. The error names the field and
shows the text escaped. The library lists such a file as invalid. It is an
admission check (`checkTemplateText` in `internal/templatelibrary`): a template
installed before it keeps loading, and apadmin shows its text escaped.

`valid_rekey_target` is the key type author's declaration that an aplane key of
this type may be the signing authority an account is rekeyed to, its own account
included, subject to that key's own restrictions (its bounds, a cosigner, its
program). Set it to `true` only if you make that declaration. A program that
never checks `Sender` authorizes for every account rekeyed to it, so read the
TEAL with another account as `Sender`. When a key records `false`, the signer
refuses every rekey to its address, the account's own address included. Install
refuses a template that leaves the field out, with an error naming it. Each
aplane key records the declaration when it is created (`valid_rekey_target` in
the key record), and the signer reads the key's value. The field is part of the
template's definition and its compatibility fingerprint: install refuses the
same key type with another declaration, as it refuses any other change to the
same version. A wrong declaration is corrected by a new version of the template
with the right one, and new keys created from it; see
[Correcting a wrong declaration](ARCH_KEYTYPES.md#correcting-a-wrong-declaration).
A compiled key type declares the same attribute in its
`internal/keytypecatalog` entry, where the value is fixed in code. See
[Valid rekey target](ARCH_KEYTYPES.md#valid-rekey-target).

Strict variable constants by type. These constant blocks are emitted by the
APlane renderer before compiler-owned auto-salting; template authors
should still avoid hand-written constant blocks in TEAL source.

| Type | Input | TEAL Output |
|------|-------|-------------|
| `address` | `ABC...XYZ` | decoded 32-byte value in `bytecblock` |
| `uint64` | `12345` | value in `intcblock` |
| `bytes` | `deadbeef` | `0xdeadbeef` in `bytecblock` |

### Bounded schema (`schema_version: 2`)

A bounded composed template uses schema v2, which adds a required `bounded` block
to the fields above. [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md#yaml-contract) is the
authoritative contract. This lists every field, so it is a reference and not one valid
template: for example, `cosigner` cannot be combined with a spending-key rekey.

```yaml
schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: generated     # strict | generated
# ...publisher, family, version, display_name, max_opcode_cost, valid_rekey_target as above

bounded:
  contract: bounded2         # templates can't declare plain1, the plain host's contract
  spend_effects: [pay, axfer, asset_opt_in]  # non-empty subset
  max_fee: 10000             # required; 0 to 2^53 - 1
  rekey: spending_key        # required: refused (no rekey path) | spending_key | only_these (refused plus a rekey-to list) | plus_cosigned (spending_key plus a rekey-to list; needs a cosigner)
  cosigner:                  # optional; Falcon base only
    contract: cosigner2
    required_on: [spend, spending_rekey]   # [spend] with refused or only_these
  layer3:                    # optional; required without teal, may be used with it
    policy: merkle_allowlist     # see the list below
    recipients_parameter: recipients
  derived_args:              # required by the Merkle policies
    - name: merkle_proof
      kind: merkle_allowlist_proof
      parameter: recipients
      max_size: 512
  runtime_args:              # read by teal; top-level runtime_args reject
    - name: preimage
      type: bytes            # bytes | string | uint64
      max_size: 64
      required_on: [spend]   # exactly [spend]: a rekey never reaches Layer 3
```

The rules that most often surprise authors:

- At least one of `bounded.layer3` and `teal` is required. With both, the allowlist runs
  first, then the TEAL, and both must pass. Do not write the stored values
  `fixed_allowlist_custom` or `merkle_allowlist_custom` in a template.
- `bounded.layer3.policy` is `fixed_allowlist` or `merkle_allowlist`.
- The recipients parameter must be a required `address[]` with `min_items: 1`.
  `max_items` is at most 30 for the fixed policies and 65,536 for the Merkle policies.
- The framework has no time policy. Write a time condition in the TEAL, alone or after
  an allowlist.
- With no `teal`, extra parameters and `runtime_args` are rejected, because nothing
  would read them.
- The cosigner parameters are injected by the framework and cannot be declared.
  `bounded_` and `__aplane_` are reserved.
- With `rekey: only_these` or `plus_cosigned` the framework injects the `rekey_to`
  parameter (1 to 16 addresses) and the `rekey_list_proof` derived argument. A template
  can't declare that derived argument, and a `rekey_to` it declares must match the
  injected one. The list is private: no template variable, author TEAL or derived
  argument may read `rekey_to`, since a recipient-tree proof over it is unsalted and
  each spend would publish one. The signer builds the salted list proof. See the
  [rekey-to list contract](ARCH_BOUNDED_DSA.md#rekey-to-list-compatibility-contract).
- `bounded.rekey` is required. A cosigner's `required_on` names every path it signs:
  `[spend]` with `refused` or `only_these`, and `[spend, spending_rekey]` or
  `[spending_rekey]` (rekey-only cosigning) with `spending_key` or `plus_cosigned`;
  any other list is refused. A listed rekey never asks the cosigner. `plus_cosigned`
  needs a cosigner: without one, the spending key could already rekey anywhere.
- With `rekey: refused` and no list the account can neither close nor be rekeyed, so a
  transfer is the only way anything leaves it: without `pay` its ALGO is stuck, and with
  `asset_opt_in` but no `axfer` an asset it opts into is. The framework does not refuse
  such a profile; whether to keep a transfer is the author's choice. Under `only_these`
  a listed address is a way out.
- Author TEAL reads `arg 1` onward, in the static slot order: base signatures, derived
  arguments, runtime arguments, cosigner signature. A runtime argument
  beside a Merkle proof is therefore `arg 2`. Under `only_these` or `plus_cosigned` the
  list proof is the last derived argument, so that runtime argument is `arg 3`.
- No Layer 3 rule applies to a rekey: a spending-key or listed rekey checks the
  spending signature, the fee ceiling and the pure rekey form only (and, listed, the
  list proof; cosigned, the cosigner signature), never the recipient list or the author rule. An
  author-TEAL time condition therefore holds a rekey back only with `rekey: refused`;
  under `only_these` a listed rekey still passes.
- Author TEAL cannot use `return`.

A framework-policy template has no `teal` at all. This is a complete one, less
display text:

```yaml
schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: generated
publisher: example
family: falcon1024-allowlist
version: 1
display_name: "Falcon-1024 Allowlist"
max_opcode_cost: 20000
valid_rekey_target: true

bounded:
  contract: bounded2
  spend_effects: [pay, axfer, asset_opt_in]
  max_fee: 10000
  rekey: spending_key
  layer3:
    policy: fixed_allowlist
    recipients_parameter: recipients

parameters:
  - name: recipients
    type: address[]
    required: true
    min_items: 1
    max_items: 30
```

A short author-TEAL example is a time check. The framework has no timelock policy:
this is the author's own code, and the review reports it as a custom policy. The
template refuses rekeys, so nothing leaves the account before the unlock round:

```yaml
schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: example
family: custom-timelock
version: 1
display_name: "Custom Timelock"
max_opcode_cost: 20000
# Rekey is refused, so an account rekeyed to it could never be rekeyed away.
valid_rekey_target: false

bounded:
  contract: bounded2
  spend_effects: [pay, axfer, asset_opt_in]
  max_fee: 10000
  rekey: refused

parameters:
  - name: unlock_round
    type: uint64
    required: true
    max_length: 20
    min: 1

template_variables:
  - name: unlock_round
    source: parameter
    parameter: unlock_round
    type: uint64
    constant: int

teal: |
  txn FirstValid
  $unlock_round
  >=
  assert
```

## TEAL Security Patterns

Templates should make security-relevant behavior explicit. For public generic
LogicSigs and self-contained TEAL spending policies, the following are common
conservative patterns. For signer-gated signing primitives or composed
partial-condition templates, a behavior may deliberately be left to signer
approval and local signer policy; document that boundary instead of implying
the TEAL is a full spending policy.

```teal
// Conservative default: prevent RekeyTo takeover in TEAL
txn RekeyTo
global ZeroAddress
==
assert

// Conservative default: prevent unauthorized CloseRemainderTo drain
txn CloseRemainderTo
global ZeroAddress
==
assert

// Conservative default: restrict transaction type
txn TypeEnum
int pay
==
assert

// Time-based check: use txn FirstValid, NOT global Round
// (global Round is restricted in LogicSig mode on some networks)
txn FirstValid
$unlock_round
>=
assert
```

## Go Security Patterns

DSA providers handle private key material and must follow these rules:

```go
// Zero all sensitive data after use
defer crypto.ZeroBytes(privateKey)
defer crypto.ZeroBytes(seed)

// Use crypto/rand for entropy — never math/rand
import "crypto/rand"
_, err := rand.Read(entropy)

// Validate key sizes before operating
if len(publicKey) != family.PublicKeySize {
    return nil, fmt.Errorf("invalid public key size: expected %d, got %d",
        family.PublicKeySize, len(publicKey))
}

// Require algod client before derivation, so generation can say what to configure
if a.algodClient == nil {
    return nil, "", fmt.Errorf("%w: call SetAlgodClient before DeriveLsig", lsigprovider.ErrAlgodNotConfigured)
}
```

## Common Mistakes

### Wrong: Typo in template variable name

```yaml
parameters:
  - name: recipient
    type: address
teal: |
  $recepient   # TYPO: will fail validation
```

### Wrong: min/max on non-uint64 type

```yaml
parameters:
  - name: addr
    type: address
    min: 1          # ERROR: min/max only valid for uint64
```

### Wrong: Missing TEAL security checks

```teal
// BAD: No RekeyTo check allows account takeover
txn Receiver
$recipient
==
return
```

### Wrong: Using global Round in LogicSig

```teal
// BAD: global Round may not work in LogicSig mode
global Round
$timeout
>=
```

Use `txn FirstValid` instead.

### Wrong: Runtime arg index mismatch

If `BuildArgs` returns `[signature, preimage]`, then:
- `arg 0` = signature
- `arg 1` = preimage

Declaring runtime args in a different order than `BuildArgs` emits them will
silently produce wrong values.

## Complete YAML Example

A full generic template showing all field types and both spending paths:

```yaml
schema_version: 1
derivation_version: 3
max_opcode_cost: 20000
template_type: generic
template_mode: strict
publisher: aplane
family: escrow
version: 1
display_name: "Escrow"
description: "Hold funds until recipient provides approval code, or sender reclaims after timeout"
display_color: "33"
valid_rekey_target: false   # see valid_rekey_target above

parameters:
  - name: recipient
    label: "Recipient Address"
    description: "Address that can claim funds with the approval code"
    type: address
    required: true
    example: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
    placeholder: "Enter recipient address"

  - name: approval_hash
    label: "Approval Hash"
    description: "SHA256 hash of the approval code (32 bytes, hex)"
    type: bytes
    required: true
    max_length: 64
    example: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

  - name: timeout_round
    label: "Timeout Round"
    description: "Round after which sender can reclaim funds"
    type: uint64
    required: true
    min: 1
    example: "50000000"

  - name: sender
    label: "Sender Address"
    description: "Original sender who can reclaim after timeout"
    type: address
    required: true

template_variables:
  - name: recipient
    source: parameter
    parameter: recipient
    type: address
    constant: byte
  - name: approval_hash
    source: parameter
    parameter: approval_hash
    type: bytes
    constant: byte
  - name: timeout_round
    source: parameter
    parameter: timeout_round
    type: uint64
    constant: int
  - name: sender
    source: parameter
    parameter: sender
    type: address
    constant: byte

runtime_args:
  - name: approval_code
    label: "Approval Code"
    description: "The secret whose SHA256 hash matches approval_hash"
    type: bytes
    required: false
    max_size: 64

teal: |
  #pragma version 13
  // Escrow: claim with approval code, or refund after timeout

  // Security: Prevent RekeyTo
  txn RekeyTo
  global ZeroAddress
  ==
  assert

  // Check if timeout passed
  txn FirstValid
  $timeout_round
  >=
  bnz refund_path

  // === CLAIM PATH (before timeout) ===
  arg 0
  sha256
  $approval_hash
  ==
  assert

  txn Receiver
  $recipient
  ==
  assert

  txn CloseRemainderTo
  $recipient
  ==
  txn CloseRemainderTo
  global ZeroAddress
  ==
  ||
  assert

  int 1
  return

  // === REFUND PATH (after timeout) ===
  refund_path:
      txn Receiver
      $sender
      ==
      assert

      txn CloseRemainderTo
      $sender
      ==
      txn CloseRemainderTo
      global ZeroAddress
      ==
      ||
      assert

      int 1
      return
```

## Checklist

Use this checklist for every new key type.

- [ ] Pick the category from Step 1.
- [ ] Choose Go or YAML style from Step 2.
- [ ] Define the final versioned key type string.
- [ ] Define the family string.
- [ ] Confirm whether the type needs runtime args.
- [ ] Confirm whether the type needs creation params only.
- [ ] Decide `valid_rekey_target`: in the YAML for a template, in the
      `internal/keytypecatalog` entry and `internal/keytypecatalog/rekey_target_test.go`
      for a compiled key type.
- [ ] Add or update tests.
- [ ] Update user-facing docs if the key type is intended for operators.
- [ ] Update architecture/dev docs if the mechanism or supported family set changed.
- [ ] Verify the key type appears in runtime discovery in the right state: immediately for default-enabled types, after enablement for library-visible compiled providers, and after install plus enable/reload for user-loaded templates.

## Naming Checklist

- [ ] Key type is versioned, e.g. `aplane.htlc.v1`.
- [ ] Publisher is a stable lowercase namespace owner, e.g. `aplane`.
- [ ] Family is stable and lowercase, e.g. `allowlist`.
- [ ] Display name is concise and operator-readable.
- [ ] Description is short and accurate.

## Registry Checklist

The exact registries depend on the category.

### Generic LogicSig Template

- [ ] Go-defined templates implement or produce a provider visible through `internal/genericlsig`
- [ ] Go-defined templates register with the unified `internal/lsigprovider` registry
- [ ] Go-defined templates are reachable from an owning startup path such as `lsig/clientreg.RegisterClient()` or `lsig/signerreg.RegisterSigner()`
- [ ] User-loaded YAML parses from `library/templates/*.yaml` or another supplied path
- [ ] User-loaded YAML installs into the product encrypted template store with a key type state record, can be disabled by setting that record to `disabled`, and is not registered directly from startup registration

Common paths:
- `lsig/<template>/template.go`
- `library/templates/*.yaml`
- `internal/templatelibrary/library.go`
- `internal/templatespec/spec.go`
- `internal/templatestore/store.go`
- `lsig/clientreg/register.go`

### DSA LogicSig Provider

- [ ] Registers with `internal/logicsigdsa`
- [ ] A composable base resolves to a construction in `internal/sigconstruction` and has a `hostSupportPolicy` decision
- [ ] Registers algorithm metadata / mnemonic handlers as needed
- [ ] Registers signing provider with explicit signer ops, not by relying on the client metadata provider
- [ ] Registers keygen with explicit keygen ops, not by relying on the client metadata provider
- [ ] Uses versioned ops entries for any version with distinct keygen/signing semantics
- [ ] Uses the shared-ops fallback only when multiple key types share private-key operations and differ only in LogicSig derivation/TEAL
- [ ] Registers key/address processing for the key type
- [ ] Registers product visibility in `internal/keytypecatalog` through `lsig/clientreg/register.go`
- [ ] Client-safe metadata/derivation is reachable from `lsig/clientreg.RegisterClient()`
- [ ] Signer-side signing/keygen/mnemonic handlers are reachable from `lsig/signerreg.RegisterSigner()`
- [ ] If library-visible, has enablement/discovery tests before generation is allowed

Common paths:
- `lsig/<family>/register.go`
- `lsig/<family>/keys/register.go`
- `lsig/<family>/signerreg/register.go`
- `lsig/clientreg/register.go`

### Composed DSA Template

- [ ] Produces a ComposedDSA provider
- [ ] Registers with `internal/logicsigdsa`
- [ ] Keeps `composeddsa.DSAOps` client-safe: metadata, TEAL generation, and signature-argument packing only
- [ ] Supplies private-key operations through signer-side `signerops` packages when needed
- [ ] If defined in Go, which no shipped composed policy is, the type is reachable from `lsig/composeddsa` or equivalent composed template registration code
- [ ] If defined in Go, the type is reachable from an owning startup path such as `lsig/clientreg.RegisterClient()` or `lsig/signerreg.RegisterSigner()`
- [ ] User-loaded YAML installs into the product encrypted template store with a key type state record, can be disabled by setting that record to `disabled`, and is not registered directly from startup registration

## Parameter Checklist

### Creation Params

- [ ] Every creation param is represented in `CreationParams()`
- [ ] `ValidateCreationParams(...)` or shared validation covers every param
- [ ] Strict templates declare every `$variable` in `template_variables`
- [ ] Generated templates keep every `@variable` matched to a creation param
- [ ] Template TEAL is relocatable: no user-authored `bytecblock`,
      `intcblock`, numeric `bytec`/`intc`, `bytec_N`, or `intc_N`
- [ ] Unused creation params are rejected if the path uses strict validation

Supported scalar types:
- `address`
- `uint64`
- `bytes`

Supported list types:
- `address[]`
- `uint64[]`

### Runtime Args

- [ ] Runtime args only exist when needed at signing time
- [ ] `RuntimeArgs()` names match UI/CLI usage
- [ ] `BuildArgs(...)` ordering is correct
- [ ] Required runtime args are enforced
- [ ] No argument is over 4,096 bytes, and signature plus runtime args number at most 255

## TEAL Checklist

- [ ] TEAL version is appropriate
- [ ] Rekey behavior is explicit: TEAL-enforced, signer-policy-enforced, or deliberately allowed
- [ ] Close behavior is explicit
- [ ] Transaction type behavior is explicit
- [ ] Runtime arg indexes match the provider's arg layout
- [ ] Creation params are substituted safely
- [ ] The resulting TEAL is understandable and commented when non-obvious

## List Expansion Checklist

Use this only if the template needs repeated checks such as a receiver
allowlist or approved ASA opt-in IDs.

- [ ] Use `address[]` or `uint64[]` only
- [ ] Use `{{range @name}} ... {{.}} ... {{end}}`
- [ ] Keep it creation-time only
- [ ] Do not use nested ranges
- [ ] Do not use unsupported `{{...}}` constructs
- [ ] Validate duplicates and empty items are rejected
- [ ] Treat `address[]` and `uint64[]` as unordered; add a new list type if order ever becomes semantic
- [ ] Remember `uint64[]` items are sorted numerically, not lexically
- [ ] Consider TEAL/program size growth from expansion

## Tests Checklist

At minimum, add focused tests covering:

- [ ] registration / discovery
- [ ] parameter validation
- [ ] TEAL generation
- [ ] runtime args behavior if applicable
- [ ] duplicate registration safety if a runtime-loaded path is involved

Examples:

### Generic LogicSig / Generic Template

- [ ] `go test ./lsig/generictemplate/...`
- [ ] add provider/template unit tests
- [ ] ensure the template appears in template-library tests if shipped under `library/templates/`

### DSA / ComposedDSA

- [ ] `go test ./lsig/<family>/...`
- [ ] add suffix/parameter generation tests
- [ ] verify the composed provider path generates expected TEAL

### TUI / Discovery

- [ ] `go test ./cmd/apadmin/... ./internal/signerapp/signertui/...`
- [ ] ensure default-enabled key types are discoverable without product-store enablement
- [ ] ensure library-visible compiled providers appear in the KeyType Library and become discoverable after product-store enablement
- [ ] ensure user-loaded templates appear after installation and runtime reload/unlock, disappear when disabled, and reappear when enabled again

## User Docs Checklist

If operators are expected to use the new key type:

- [ ] add at least one `generate` example to [`USER_COMMANDS.md`](USER_COMMANDS.md)
- [ ] update any user guide that depends on the feature

## Architecture Docs Checklist

If the supported key-type catalog changed:

- [ ] update [`ARCH_CRYPTO.md`](ARCH_CRYPTO.md)

If a new mechanism or template capability changed:

- [ ] update the relevant developer guide
- [ ] update architecture docs only if subsystem behavior changed materially

## Runtime Verification Checklist

Before considering the key type complete:

- [ ] build successfully
- [ ] run focused tests
- [ ] confirm default-enabled key types appear in `apshell keytypes`
- [ ] confirm library-visible compiled key types appear in `apshell keytypes` after enablement
- [ ] confirm user-loaded key types appear in `apshell keytypes` after installation, enable, and reload/unlock
- [ ] confirm default-enabled key types appear in `apadmin` generate-key selection
- [ ] confirm library-visible compiled key types appear in `apadmin` generate-key selection after enablement
- [ ] confirm user-loaded key types appear in `apadmin` generate-key selection after installation, enable, and reload/unlock
- [ ] if applicable, confirm it can be generated end-to-end on a signer instance

## Category Routing Summary

If you are adding:

- a hand-written generic TEAL LogicSig:
  - use the **Generic LogicSig Template** path above

- a YAML generic template:
  - use the **Generic LogicSig: Go vs YAML** choice plus the **YAML Template Notes** above

- a new DSA/base provider:
  - use the **DSA LogicSig Provider** path above

- a Falcon/ECDSA constrained variant by TEAL suffix:
  - use the **Composed DSA Template** path above
  - and apply the **YAML Template Notes** if it is YAML-backed
