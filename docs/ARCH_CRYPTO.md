# Cryptographic Subsystem

This document describes the cryptographic architecture in APlane.
For the detailed key-type workflow and terminology, see
[`DEV_KEYTYPES.md`](DEV_KEYTYPES.md). For compatibility-bearing on-disk
contracts, see [`ARCH_CONTRACTS.md`](ARCH_CONTRACTS.md).

## Overview

APlane supports three authorization categories:

1. `native.ed25519` native signing keys
2. `native.falcon1024` protocol-native post-quantum signing keys
3. LogicSig authorization, including DSA-backed providers such as
   `aplane.falcon1024.v1` and generic templates such as `aplane.htlc.v1`

These share storage and runtime plumbing, but not the signing behavior:

- native Ed25519 signs directly into `SignedTxn.Sig`
- native Falcon-1024 signs directly into top-level `SignedTxn.PQsig` with scheme
  `f1`; this release supports consensus v42 and v43 and carries a two-base-fee PQ
  contribution
- DSA-backed LogicSig providers derive LogicSig bytecode and place a
  cryptographic signature in `LogicSig.Args`
- generic LogicSig templates authorize by TEAL only and use runtime args
  without cryptographic key material

## Package Layout

The cryptographic subsystem is split across these packages:

| Area | Primary packages |
|---|---|
| Native signing | `internal/signing`, `internal/signing/ed25519`, `internal/signing/falcon1024` |
| LogicSig provider interfaces, registry, and off-curve validation | `internal/lsigprovider`, `internal/logicsigdsa`, `internal/genericlsig`, `internal/lsigsalt` |
| Built-in LogicSig families | `lsig/`, especially `lsig/falcon1024`, `lsig/ed25519`, `lsig/slhdsa128s`, `lsig/leansphincsbeta`, `lsig/plainhost`, `lsig/composeddsa`, `lsig/generictemplate`, `lsig/rotatingtriplewotsc`, `lsig/rotatingtriplexmss`, `lsig/rotatingtripleslhdsa`, `lsig/rotatingfamily` |
| Algorithm metadata, keygen, mnemonics | `internal/algorithm`, `internal/keygen`, `internal/mnemonic` |
| Key-type visibility and state | `internal/keytypecatalog`, `internal/keytypestate` |
| Encrypted key/template persistence | `internal/crypto`, `internal/keys`, `internal/keystore`, `internal/templatestore`, `internal/templatelibrary` |
| Signer reload and template registration | `internal/signerapp/templates` |

## Provider Model

Provider registration is explicit and idempotent:

- binary entrypoints call `RegisterProviders()`,
- `lsig/clientreg.RegisterClient()` aggregates client-safe LogicSig metadata and derivation,
- `lsig/signerreg.RegisterSigner()` adds signer-side LogicSig signing/keygen/mnemonic handlers,
- native Ed25519, native Falcon-1024, and the Ed25519 LogicSig provider are
  registered separately,
- registries are queried dynamically.

The provider boundary is two-tiered. Client-visible registries describe what
key types exist and how their LogicSig metadata is assembled:
`internal/lsigprovider`, `internal/logicsigdsa`, `internal/genericlsig`,
`internal/algorithm`, and `internal/keytypecatalog`.
Those registries do not own private-key execution. Signer-side registries own
private-key behavior: `internal/signing`, `internal/keygen`, and
`internal/mnemonic`.

This split is a hard dependency boundary, not only a startup preference:

- `cmd/apshell` calls `lsig/clientreg.RegisterClient()` and
  the client registration for native Ed25519 and Falcon. It must not populate
  signer-side signing, keygen, or mnemonic registries or link
  `github.com/algorand/falcon`.
- `cmd/apsigner`, `cmd/apadmin`, `cmd/apstore`, and local `cmd/apconsole`
  composition call `lsig/signerreg.RegisterSigner()` plus Ed25519 and native
  Falcon signer registration.
- `internal/logicsigdsa.LogicSigDSA` is metadata and derivation only; it does
  not expose `GenerateKeypair` or `Sign`.
- `internal/lsigprovider.SigningProvider` exposes compatibility-bearing
  metadata, not signer execution.
- LogicSig private-key execution is wired through explicit signer-side handles
  such as `internal/signing.LogicSigSignerOps`,
  `lsig/dsafamily/signerreg.LogicSigKeygenOps`, and provider `signerops`
  packages.

Client-only binaries can therefore render key-type and LogicSig metadata
without importing Falcon CGO packages or Falcon mnemonic code.

Signer-side key loading has one owner per concern. The keystore
(`internal/keystore`) parses and validates the decrypted canonical payload via
`internal/keys`, resolves the provider through
`signing.GetProviderForKey(keyType, baseKeyType)`, and passes the minimal typed
`signing.ProviderKey` (routing identity plus private key material) to
`Provider.LoadKeyMaterial`. Providers never parse durable storage JSON and
return only the key type and the cryptographic value; the keystore stamps the
storage metadata envelope (category, base key type, public key, bytecode,
parameters, signing args) onto the returned `KeyMaterial`. `ProviderKey` byte
slices are valid only for the duration of the load call — the keystore zeroes
them on return, so providers deep-copy anything they retain.

Provider registries are process-global compatibility registries. Key type names
are globally unique within one `apsigner` process. Availability is enforced by
the product keystore plus product-store key type state rather than a private
provider namespace. Compatible re-registration
of the same template definition is idempotent; conflicting same-`key_type`
definitions are reported/rejected.

Key type strings are canonical compatibility identifiers, not display labels.
Except for the `native.ed25519` and `native.falcon1024` key types, APlane-defined LogicSig/template and
compiled-provider key types use `publisher.family.vN`, such as
`aplane.falcon1024.v1`, `aplane.htlc.v1`, or
`aplane.witness-falcon1024.v1`. Human CLI/TUI surfaces, storage, protocol,
provider registration, migration code, and SDK-facing fields use the full
canonical identifier.

For key-type naming, `family` is the middle segment of
`publisher.family.vN`; compiled providers register a publisher-qualified
`Family` (`publisher.family`), and provider `RoutingFamily()` is a separate
routing key (see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#the-three-axes)). Composed templates point at their signing provider via
`base_key_type` (e.g. `base_key_type: aplane.falcon1024.v1` signs with
Falcon-1024); their own identity is still named by the `family` segment of
their canonical `key_type`.

Built-in and bundled key types include:

- `native.ed25519`
- `native.falcon1024` (top-level protocol `PQsig`, 25-word recovery)
- plain DSA LogicSigs `aplane.falcon1024.v1`, `aplane.ed25519.v1`,
  `aplane.slhdsa128s.v1` and `aplane.leansphincs-beta.v1`, which are also plain
  hosts: with a rekey setting and optional cosigner and rekey-to list they render
  `plain1`, and with bounds as well (transfer kinds, a recipient list, or limits
  only) a `bounded2` shape, or with key registrations among the transfer kinds a
  `bounded3` one
- the witness keys `aplane.witness-falcon1024.v1` and
  `aplane.witness-ed25519.v1`, held by a cosigner
- the generic `aplane.htlc.v1` template
- the rotating accounts `aplane.rotating-triple-xmss.v1`,
  `aplane.rotating-triple-slhdsa.v1` and `aplane.rotating-triple-wotsc.v1`
  (library-visible, signer-only)

Creation parameters are part of the provider boundary. `internal/lsigprovider`
owns shared parameter metadata and normalization helpers used by UI adapters,
admin key operations, key generation, and template expansion. Supported list
creation parameter types include `address[]` and `uint64[]`. `address[]` is
unordered by definition: values are trimmed, validated as comma-separated
address lists, and canonicalized into sorted order before address derivation,
TEAL generation, and key-file persistence. `uint64[]` values are likewise
treated as unordered and canonicalized numerically. Order-sensitive list
semantics require a separate explicit list type rather than changing these
unordered list types. Admin key generation/import canonicalizes provider params
at the admin boundary so persisted key files and API/admin responses are
stable; lower provider and key-generation layers normalize defensively because
they may be called outside the admin service path.

### Native Ed25519

`native.ed25519` is the native Algorand signing path. Its provider and mnemonic/keygen
components live under `internal/signing/ed25519`, and registration is wired
from binary entrypoints rather than hidden `init()` side effects.

### Native Falcon-1024

`native.falcon1024` is Algorand protocol-native post-quantum authorization. Its
client-safe metadata and address derivation live in
`internal/signing/falcon1024`; signer-only generation, payload validation, and
transaction signing live below that package and link `github.com/algorand/falcon`.
Recovery uses a 25-word Algorand mnemonic encoding 32 bytes of entropy. It is
not compatible with the BIP-39 seed derivation or key material used by the
LogicSig key type `aplane.falcon1024.v1`. Every native Falcon-1024 credential keeps
the original entropy inside its encrypted payload, so local apadmin can
explicitly export it. The payload stores no scheme or address salt:
`keys.NativePQAddress` derives the salt and address from the public key, and
the key type fixes the scheme (`keys.NativePQScheme`, which the fee planner
reads too; the Falcon-1024 envelope uses the same `Scheme` constant from
`internal/signing/falcon1024`).

### DSA-backed LogicSig providers

Built-in LogicSig DSA providers live under `lsig/`. The compiled providers are:

| Key type | Registered family | Availability |
|---|---|---|
| `aplane.falcon1024.v1` | `aplane.falcon1024` | default-enabled on signer nodes (plain host) |
| `aplane.ed25519.v1` | `aplane.ed25519` | library-visible (plain host) |
| `aplane.slhdsa128s.v1` | `aplane.slhdsa128s` | library-visible (plain host, deprecated for new accounts by v2; see [SLH-DSA-SHA2-128s plain host](#slh-dsa-sha2-128s-plain-host)) |
| `aplane.leansphincs-beta.v1` | `aplane.leansphincs-beta` | library-visible (plain host, beta, deprecated for new accounts by v2; see [leanSPHINCS plain host (beta)](#leansphincs-plain-host-beta)) |
| `aplane.slhdsa128s.v2` | `aplane.slhdsa128s` | library-visible (plain host that signs once per group per account, `internal/groupauth`) |
| `aplane.leansphincs-beta.v2` | `aplane.leansphincs-beta` | library-visible (plain host, beta, that signs once per group per account) |

These providers implement the unified `internal/lsigprovider.SigningProvider`
surface. `internal/logicsigdsa` is the DSA-oriented filtered view over
that unified registry.

The rotating key types are also compiled, library-visible catalog entries,
but they have no client-side LogicSig provider and do not register in
`internal/lsigprovider`; signer binaries register their storage, stage
cryptography, and generators through `lsig/signerreg`.

### Signature constructions

Bounded programs, their gates, and shared verification take their layouts and
verification sequences from `internal/sigconstruction`. A construction is an ordered
all-of list of primitive components, and today's bases are constructions of one, so
their programs and proofs are the raw single-algorithm forms they always were. Signing
stays at its role-specific sites behind its capability checks: shared verification
needs no private material and grants no authority. See "Signature constructions" in
[ARCH_KEYTYPES.md](ARCH_KEYTYPES.md).

### Generic LogicSig templates

Generic LogicSig templates are TEAL-only providers. `internal/genericlsig`
provides the template-oriented filtered view over the same unified registry.

Template YAML files under top-level `library/templates/` are install sources,
not active key types by presence alone. New stores install none of them; a
template becomes active only after installation and reload/unlock by the
signer. Only the protocol-native `native.ed25519` and `native.falcon1024` key types and the
Falcon plain host `aplane.falcon1024.v1` are enabled by default.

### Off-curve LogicSig salting

All newly generated APlane LogicSig accounts are kept off the Ed25519 curve at
generation time by the TEAL v13 compiler's auto-salting assembler. Straight
Falcon, Ed25519 LogicSig, SLH-DSA-SHA2-128s LogicSig, leanSPHINCS LogicSig, cosigned cosigner, composed DSA, and explicit
`derivation_version: 3` template paths compile through algod, accept the final
compiler-produced bytecode only when the reported address matches it, and
reject an on-curve result. The key file records
`lsig_derivation: algod_v13_auto_salt` and the authoritative final bytecode.

Templates that omit `derivation_version` remain unsalted and succeed only when
their unmodified compiled bytecode already derives an off-curve address; their
key files record no `lsig_derivation`. APlane has no
counter-byte salt of its own: `internal/lsigsalt` only validates a final
program's address, and no load, scan, restore or rebuild re-derives or patches a
stored program. New template definitions reject derivation versions 1 and 2
and must not author a salt marker, salt preamble, or salt-style selector.
Signing always uses the stored final bytecode and never recomputes salting from
a live template.

The rotating accounts (`aplane.rotating-triple-xmss.v1`,
`aplane.rotating-triple-slhdsa.v1` and
`aplane.rotating-triple-wotsc.v1`) are the one exception to both rules. They
store no bytecode: each stage's
program is assembled locally from a frozen template and the stage's public
constants, and when the unsalted address is on-curve, the stage package
appends `intcblock 1 <salt>` with the lowest salt in `[0, 128)` that gives an
off-curve address, exactly as the TEAL v13 assembler does. Stage derivation
owns this rule because stages must be derived offline, at every request and
in bulk in the background, without trusting a node for addresses. A test
compares the local bytes with algod's assembler output for salted and
unsalted stages.

A rotating stage requires three signatures, each over the TxID: a Falcon-1024
signature, an Ed25519 signature (`ed25519verify_bare`) and a hash-based
signature whose scheme the key type fixes. All three must verify over the same
TxID. No reduction shows that forging the exact WOTS+C construction necessarily
breaks SHA-256, so what a forgery needs depends on the scheme; see
[KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#9-security-properties-and-claims).

The hash-based keys of the XMSS and WOTS+C triples are one-time, and each stage
holds 64 of them. The rotation makes every stage sign once in normal operation.
A second signature from a stage, after an expired release and its repair or a
client re-signing a rebuilt transaction, takes another leaf. A leaf that signs
twice loses only the hash-based half and still rests on Falcon-1024 and Ed25519
until the next release lands. Nothing prevents it; the signer reports it
(`ARCH_SIGNING.md`, rotating alerts).

`aplane.rotating-triple-xmss.v1` uses RFC
8391 XMSS (`internal/crypto/xmss`, parameter set `XMSS-SHA2_16_256`: SHA-256,
n = 32, w = 16, h = 16). One tree of 65,536 one-time leaves serves 1,024
consecutive stages, and each stage owns 64 of its leaves: stage `n` uses
tree `n div 1024` and indices `64 (n mod 1024)` onward, a range its stage
program enforces on the index the signature carries. The construction is
the RFC's: a 32-byte hash address per call, `PRF`, `PRF_keygen` as the
reference implementation and SP 800-208 define it, masked WOTS+ chains, an
L-tree over the 67 chain ends, and a 16-level authentication path, with
`H_msg(r || root || idx, TxID)` as the signed message. Public keys and
signatures are byte-compatible with the XMSS reference implementation: the
package's vectors come from an independent implementation checked against
it, and the reference's own SHA-256 vector is reproduced in the tests. The
stage program verifies all of it with `sha256`, `concat`, `extract3`,
`replace3`, `b^` and one subroutine, at 25,509 plus 134 per chain step: the
`toByte(3) || SEED` prefix of every `PRF` call is hoisted into the per-phase
address prefixes, a chain step is kept as `step << 32` so one `itob` yields
both trailing address words, and the chain element and node inputs stay on
the stack.

The stage accepts a signature only when the hashed message's WOTS+ checksum
is at most 511 (`stage.MaxChecksum`). With a, b, d the hexadecimal digits of
the checksum, a verifier runs exactly 45 + 255a + 15b chain steps, so the
cap bounds an accepting run at 525 steps (a checksum of 512 already needs
555) and the program's cost at 25,509 + 134 × 525 = 95,859, which with the
4,179 argument bytes makes a five-transaction group. The signer meets the
cap by choosing the randomizer `r = PRF(SK_PRF, toByte(c, 28) ||
toByte(idx, 4))` for the first counter c = 0, 1, ... (at most 64,
`xmss.SignBounded`) whose message hash qualifies. Counter 0 is RFC 8391's
own input, so about four signatures in five are byte-identical to the RFC
signer's, and every signature verifies under any RFC 8391 verifier, which
reads `r` from the signature: the package's vector file carries 32 bounded
signatures, 10 of them with a searched randomizer, that the independent
oracle verified when it generated the file and that the signer must
reproduce byte for byte. The result is the RFC 8391 XMSS-SHA2_16_256
signature format and verification equations with deterministic
checksum-bounded randomizer selection and a stage-level checksum
constraint; the stage refuses some valid RFC signatures, and the signer
claims no RFC or SP 800-208 conformance for its signing procedure. The cap
does not weaken the one-time signature: a forgery must dominate the
released digits on all 67 chains, dominating the 64 message chains forces
the forger's checksum to be at most the released one, and dominating the
three checksum chains forces it to be at least that, so every digit must be
equal. That argument uses only the monotone checksum encoding, never the
distribution of the released digest, and the cap only removes signatures
the stage would otherwise accept. (The same grinding in a stronger form,
fixing the checksum and dropping its chains, is WOTS+C in the SPHINCS+C
proposal.) A leaf signed twice over different messages is broken with or
without the cap, as the leaf rule documents.

Per tree the signer derives the XMSS secret seed, PRF key and public seed
(HKDF label `APLANE_ROTATING_XMSS_V1`, tags `0x20` to `0x22`, counter = tree
number, genesis hash in every expansion); per stage the Falcon-1024 and
Ed25519 seeds as the other rotating types do. The tree's public nodes (about 4 MiB) are
a cache the signer rebuilds from the seed; no secret is cached.

A leaf must sign one
message, and a stage normally uses one leaf per transaction, so a stage can
release up to 64 distinct transactions before any leaf repeats; the signer
chooses leaves (`ARCH_SIGNING.md`, rotating accounts) and reports a repeat.
A repeated leaf weakens that leaf's one-time property for the rest of the
stage, and the stage rests on Falcon-1024 and Ed25519 until the next
rotation lands, exactly as a twice-signed triple stage does; the successor's
program rejects the retired range, so the exposure ends there. The
signature format, verifier and parameter set are RFC 8391; index
management is best effort, so the signer is not a conformant stateful
XMSS signer in the sense of RFC 8391 or SP 800-208, and makes no such claim.

## Unified Registry

`internal/lsigprovider` is the single runtime registry for LogicSig providers.
It defines:

- `LSigProvider` for shared identity/display/parameter metadata
- `SigningProvider` for LogicSig DSA signature metadata and derivation

`internal/logicsigdsa` and `internal/genericlsig` are not separate registries.
They are filtered views into `internal/lsigprovider`.

Private-key signing, key generation, and mnemonic generation/import execution
live in signer-side registries, not in `internal/lsigprovider`.

The runtime model:

- compiled providers are registered during process startup
- enabled installed YAML templates are registered during runtime reload/unlock
- lookup is by stable versioned `key_type`
- family lookup is metadata, not a second source of truth

## Registration And Visibility

Compiled LogicSig providers are registered through `lsig/clientreg.RegisterClient()` for
client-safe metadata/derivation and `lsig/signerreg.RegisterSigner()` for
signer-side signing, keygen, and mnemonic handlers. Ed25519 follows the same split through
`internal/signing/ed25519.RegisterClient()` and
`internal/signing/ed25519/signerreg.RegisterSigner()`; native Falcon-1024 uses
`internal/signing/falcon1024.RegisterClient()` and
`internal/signing/falcon1024/signerreg.RegisterSigner()`.

Compiled provider registration is distinct from default visibility. The
`internal/keytypecatalog` package records whether a compiled key type is
default-enabled or library-visible. Registered but
non-default providers remain binary capabilities, but are filtered out of
generation surfaces until the product-store activation layer enables them.
Terminology is
intentional: **registered** means provider code exists in a process-global
registry; **default-enabled** and **library-visible** are
catalog availability states; **activated** means the product store has opted into a library-visible
compiled provider; **installed** means the product store has an encrypted YAML
template; **enabled** means the key type appears in product discovery,
generation, and import surfaces. See [DEV_KEYTYPES.md](DEV_KEYTYPES.md) for
the full glossary.

Visibility states recorded by `internal/keytypecatalog`:

- `default_enabled`: visible to the product runtime, subject to node-role gates
- `library`: compiled capability exists but needs product-store enablement

Product-store key type enable/disable metadata is owned by
`internal/keytypestate`. State records live under
the selected generation's `keytypes/<key_type>.json` via
`internal/storepaths.GenPaths.KeyTypeRecord()`. They make compiled
library-visible providers such as the plain host `aplane.ed25519.v1` available
to the product runtime for key type discovery and
generation when `source:"compiled"` and `state:"enabled"`. Mnemonic import is
native-only (`keymgmt.SupportsMnemonicImport`); no LogicSig type takes it.
Installed YAML templates use the same record with `source:"yaml_generic"` or
`source:"yaml_composed"` and store the encrypted template body in the adjacent
selected-generation `keytypes/<key_type>.template` file.

The operator-facing CLI and TUI expose these transitions as `Enable` and
`Disable`. The stable admin protocol wire messages remain `activate_key_type`
and `deactivate_key_type`: for compiled providers, enable writes or refreshes
the compiled state record and disable removes it after verifying that no
product-store key uses that `key_type`; for installed YAML templates, enable sets
the record state to enabled and disable verifies the same unused-key guard, then
sets the record state to disabled without removing the encrypted template.
Removing
a YAML template remains destructive and is also blocked while any stored
product-store key depends on that `key_type`. Restore preserves credential
signing authority without creating provider activation records; destination
generation/discovery enablement remains local configuration.

Deletion archives are product-store. Key deletion moves encrypted key files to
the selected generation's `deleted/keys/`; template removal moves encrypted
template files to its `deleted/keytypes/`. These archives are
outside active key/template scans.

Optional YAML templates have a source-library lifecycle:

- repository and release source files live under the top-level `library/templates/` directory,
- install and test setup flows copy those plaintext YAML files into the signer data root at
  `<APSIGNER_DATA>/library/templates/`,
- `internal/storepaths.Paths.TemplateLibraryDir()` is the source of truth for the signer-data library path,
- library YAML files are reference material only; they are not active key types by being present on disk,
- `apadmin` browses the signer-data library over the admin IPC protocol,
- installing a library template parses and encrypts the YAML into the product template store under
  the selected generation's `keytypes/<key_type>.template` and writes an enabled state record,
- the runtime reload path builds first (reads key-type state records, skips disabled installed templates,
  prepares enabled installed templates without registering them, and scans keys) and then registers the
  prepared providers at publish.

The user-facing mixed library is the KeyType Library. It can list both YAML
template entries and compiled-provider entries. Template entries are installed
from YAML and can then be enabled or disabled in the product store;
compiled-provider entries use the same product-store state.

The encrypted product-store `.template` files are the runtime source of truth
for optional key-type generation and discovery, not for signing already-created
keys. The plaintext `library/templates/` copy is only an install source and may
be refreshed by installer or packaging flows without changing active key types
until an admin installs a template.

Relevant registries:

- client-visible LogicSig metadata: `internal/lsigprovider`,
  `internal/logicsigdsa`, `internal/genericlsig`
- compiled-provider visibility: `internal/keytypecatalog`
- algorithm metadata: `internal/algorithm`
- signer-side signing providers: `internal/signing/registry.go`
- signer-side mnemonic handlers: `internal/mnemonic`
- signer-side key generators: `internal/keygen`

## Key-Type Source Model

The key-type source model is:

| Source | Meaning |
|---|---|
| Go-defined compiled provider | Built into the binary and registered at startup |
| User-loaded YAML | Installed into the product keystore and registered on reload/unlock if enabled |

"Registered" and "visible for generation" are different concepts.
For terminology and lifecycle rules, defer to
[`DEV_KEYTYPES.md`](DEV_KEYTYPES.md).

## Storage And Encryption

### `store-root.enc` and `.keystore`

`internal/crypto/store_root.go` defines strict `aplane.store-root.v1`. The
record combines the passphrase-wrapped `aplane.keyring.v3` payload with the
selected generation ID and a current-term selection MAC. The MAC includes an
exact digest of the wrapped-keyring subobject, preventing keyring/selector
mix-and-match.

The keyring contains a single current term plus any retained historical terms
and exact generation-seal anchors. Ordinary envelope and integrity operations
authorize only the current term. Retired terms are exposed only through the
anchor-gated historical APIs in `internal/genstore`.

The plaintext root header carries the bounded Argon2id parameters and salt
needed to derive the KEK. New roots are written with release defaults (time 2,
memory 65,536 KiB, parallelism 4); readers accept time in `[2, 4]`, memory in
`[65,536, 262,144]` KiB (64–256 MiB), and fixed parallelism 4, and derive from
the stored parameters. The keyring payload is AES-256-GCM sealed (with the KDF
parameters bound into the header AAD); successful unwrap is the passphrase
check. The KEK is zeroed before return and is not cached. Strict parsing and
size/KDF limits run before expensive derivation.
A failed unwrap, or an empty passphrase, is `crypto.ErrInvalidPassphrase`, the
only store-root error a caller may report as a wrong passphrase (AEAD cannot
tell a wrong passphrase from altered sealed-keyring bytes or altered in-range
KDF parameters or salt). Every other
failure (an unreadable, unparsable or unsupported root, a selection that does
not authenticate, a damaged selected generation) is a damaged store:
apsigner logs its cause and answers `authentication_failed` at login or
`unlock_failed` at unlock, headless startup reports the cause instead of the
unlock.yaml helper hint, and `apstore` exits 1 (operation failed) rather
than 3, its exit for `invalid_passphrase`.

Ordinary generation commits authenticate a fresh exact root read under the
mutation lock, preserve its wrapped-keyring bytes, and recompute only the
selector and MAC. Passphrase change creates a fresh term and publishes the new
wrapped keyring with the successor selector in that same atomic replacement.
There is no pending-term authority or resumable rotation state.

`.keystore` is the static version 6, `store-root/v1` layout gate. Older stores
are rejected with rebuild-from-backup guidance; no in-place migration or
compatibility parser is provided.

Term keys are random stored keys, not passphrase-derived values. Root seal and
open zero the plaintext and the decoded term keys, but encoding/json keeps its
own copies of the base64 text in buffers aplane cannot clear; that limit is
accepted and described in ARCH_SECURITY.md under "Residual Copies".

### `.key` and `.cos`

Encrypted `.key` files hold Algorand account authority: native keys,
DSA-backed LogicSig keys, and generic LogicSig instances. Encrypted `.cos`
files hold cosigner-custodied witness authority. Both use the same keystore
term envelope and canonical payload codec; category determines the sole valid
extension. Compatibility is split across:

- `envelope_version` for the encryption envelope
- `format_version` for the decrypted payload schema, 1 for every category

LogicSig entries store final bytecode, the `lsig_derivation` contract, signing
metadata, and parameters rather than reconstructing authorization from a live
template at sign time. Every entry also records `valid_rekey_target`, its key
type's declaration when the key was created, as a plain payload field. A compiler-auto-salted entry records
`lsig_derivation: algod_v13_auto_salt`; an unsalted entry has no
`lsig_derivation`. DSA-backed entries
also carry the base signing metadata needed to produce provider-specific
signatures.

### `.template`

Installed template definitions are stored as encrypted YAML. They are the
runtime source of truth for optional installed templates. Template removal moves
the encrypted source into the product-store deleted-template archive rather
than treating the library YAML as active state.

### Encryption model

`internal/crypto` uses AES-256-GCM for encryption.

- at-rest encryption under a keyring term is `envelope_version: 3`, carrying
  `{envelope_version, term, nonce, ciphertext}`
- standalone passphrase-based encryption used for backup/export is
  `envelope_version: 2`

Standalone version 2 writes the same Argon2id release defaults and accepts the
same bounded reader range defined above for `store-root.enc`, deriving from the
validated stored parameters. A single-credential envelope is limited to 1 MiB
(`MaxStandaloneEnvelopeBytes`); larger envelopes, such as the sealed backup
manifest and archived policy documents, pass an explicit bound to
`DecryptStandaloneLimited`. Missing or out-of-range KDF values are rejected
before Argon2id runs.

The term envelope's additional authenticated data binds the term and the
object's logical identity: a class and a canonical selector.

| Class | Selector |
| --- | --- |
| `account-key` | Algorand address |
| `cosigner-credential` | Witness Key ID |
| `keytype-template` | key type |
Historical generation authority is deliberately separate from ordinary
current-state opening. `VerifyHistoricalGenerationSealIntegrity` verifies only
the generation-seal domain under a resident retired term, and
`OpenHistoricalGenerationEnvelope` opens only an explicitly expected resident
term. Callers do not receive a general retired-term grant:
`internal/genstore` must first match the exact `HistoricalGenerationAnchor`,
verify the anchored seal and exact manifest, and match an exact member
buffer's authenticated size, digest, and term before invoking the historical
open. Neither possession of the retired key nor possession of the anchor alone
is sufficient.

Unlock opens the keyring once and reuses its term keys for key and template
decryption until lock.

## Keystore Runtime

`internal/keystore.FileKeyStore` is the concrete keystore.

It owns:

- fixed product-store key directory resolution
- keyring caching and zeroing
- scan-time `address -> KeyScanInfo` caching
- on-demand decryption of specific keys

`internal/keystore.KeySession` is the runtime guard that tracks whether key use
is allowed. The signer's lock/unlock lifecycle uses this split:

- unlock opens the keyring, scans templates, scans keys, and activates the key
  session
- lock zeroes every term key, destroys the key session, and invalidates runtime
  access

## Signing Behavior

### Native Ed25519

Native keys sign transactions directly using the standard Algorand path.

### DSA-backed LogicSig

LogicSig DSA providers:

- generate or import key material
- compile and validate final off-curve LogicSig bytecode and address
- sign the provider-specific message
- build `LogicSig.Args` in provider-defined order

The signer server owns canonical group shaping, dummy calculation, fee
pooling, and final transaction assembly.

### Generic LogicSig

Generic templates:

- compile TEAL-derived bytecode and validate compiler-owned off-curve salting at
  generation time when derivation version 3 is selected
- validate creation params and runtime args
- build `LogicSig.Args` from runtime args only
- do not use cryptographic private signing keys

## Template Lifecycle

YAML templates follow this lifecycle:

1. plaintext YAML exists in `library/templates/` or another supplied path
2. new signer-store initialization or an admin installs it with `apadmin template import`
3. installation encrypts the YAML into `keytypes/<key_type>.template` and writes an enabled state record
4. reload/unlock prepares enabled installed templates and scans keys during the build, then registers their providers at publish
5. disable sets the state record to `disabled` and keeps the encrypted `.template`
6. remove deletes the state record and archives the encrypted `.template`

That lifecycle is compatibility-sensitive. A template-backed `key_type` cannot
be redefined in place. Disabling an installed YAML template is a reversible
state-only hide from future discovery and generation, and removing the encrypted
installed template archives the template file and deletes its state record. Both
operations are blocked while product-store keys still depend on that `key_type`;
compiled-provider disable uses the same unused-key guard because it removes
the product store's compiled-provider opt-in.

## Security Notes

- Private key material stays on the signer host.
- Passphrases and decrypted key data are zeroed promptly with
  `crypto.ZeroBytes`. The copies that cannot be zeroed (string-based mnemonic
  code, encoding/json buffers) are listed under "Residual Copies" in
  ARCH_SECURITY.md.
- Term keys are cached only while unlocked.
- On reload/unlock, the build prepares enabled installed templates and scans
  keys before registering providers at publish. The scan's signature-size
  lookup reads the process-wide registry (using the key type's provider if
  already registered and its base key type otherwise) and yields the same
  result before and after registration, pinned by
  `internal/signerapp/daemon/build_test.go::TestKeyScanMatchesBeforeAndAfterComposedTemplateRegistration`.
- The versioned `key_type` is the stable compatibility identifier across
  storage, UI, and protocols.

## Source Of Truth Files

Start here when changing the subsystem:

- `internal/lsigprovider/provider.go`
- `internal/lsigprovider/registry.go`
- `internal/logicsigdsa/dsa.go`
- `internal/genericlsig/registry.go`
- `lsig/clientreg/register.go`
- `internal/keytypecatalog/catalog.go`
- `internal/keytypestate/state.go`
- `internal/crypto/keyring.go`
- `internal/crypto/store_root.go`
- `internal/crypto/term_envelope.go`
- `internal/crypto/encryption.go`
- `internal/keys/file_types.go`
- `internal/keys/payload_codec.go`
- `internal/keystore/file.go`
- `internal/keystore/session.go`
- `internal/signerapp/productruntime/view.go`
- `docs/DEV_KEYTYPES.md`
- `docs/ARCH_OVERVIEW.md`
- `docs/ARCH_CONTRACTS.md`

## SLH-DSA-SHA2-128s plain host

`aplane.slhdsa128s.v1` (`lsig/slhdsa128s`, family `aplane.slhdsa128s`) is an
opt-in compiled plain host whose spending key uses the standard SLH-DSA-SHA2-128s
parameter set of FIPS 205: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14,
lg w = 4, m = 30. Implements SLH-DSA-SHA2-128s as specified in FIPS 205 (pure
interface, empty context); checked against the NIST ACVP vectors; not
CMVP-validated. The primitive is `internal/crypto/slhdsa` at the standard shape
(`slhdsa.SHA2128s`), the code the rotating SLH-DSA triple below runs at its
rescaled shape.

- **Keys.** The public key is 32 bytes, PK.seed || PK.root; the private key is 64
  bytes, SK.seed || SK.prf || PK.seed || PK.root. Key generation draws 48 bytes
  (SK.seed || SK.prf || PK.seed) from Go's `crypto/rand` and runs
  `slh_keygen_internal` (FIPS 205 algorithm 18) on them, with no KDF and no
  mnemonic in between. The shared LogicSig generator draws them in its raw-seed
  mode (`GeneratorSpec.RawSeedSize` in `lsig/dsafamily/signerreg`), and mnemonic
  generation finds no handler for the family and fails. The key has no recovery
  phrase: its backup is the encrypted aplane key file.
- **FIPS mode.** `crypto/rand` is an SP 800-90A DRBG only when the signer runs
  with `GODEBUG=fips140=on`. That is the documented setting for FIPS deployments;
  the key type does not require it.
- **Message.** Every signature covers M' = 0x00 || 0x00 || TxID: the pure
  interface with an empty context, over the raw 32-byte TxID.
- **Signing.** Hedged, the FIPS 205 default: each signature takes a fresh 16-byte
  opt_rand from `crypto/rand`. Before a signature leaves the signer it must
  verify under the key's own public key, and a second signing run with the same
  opt_rand must give the same bytes; one that fails either is never released
  (`signerops.ErrSelfCheck`). Verification catches a fault that leaves the
  signature inconsistent. A fault that corrupts a FORS tree, or a hypertree tree
  below the top one, before its path and root are read from it gives a signature
  that verifies, in which the one-time key above that tree has signed a wrong
  root; with a second signature through that key, anyone could forge. Signing
  is deterministic given opt_rand and a transient fault does not repeat
  identically, so the second run catches it. Only the signature kept under the
  cost cap is run twice. Signing takes about 0.7 s; a cosigned spend also signs
  its assembly receipt with the spending key, so it takes about twice that.
- **Signature.** 7,856 bytes, carried in three LogicSig arguments: 2,928 (R and
  the FORS signature), 2,816 (hypertree layers 0 to 3) and 2,112 (layers 4 to 6).
- **Verifier.** The frozen TEAL core `internal/sigconstruction/slhdsa_sha2_128s.teal`
  is the catalog primitive and construction `slhdsa-sha2-128s`, and the template
  fingerprint projects the base to the frozen `base_primitive` token
  `slhdsa-sha2-128s-lsig-v1`. Signer-side verification is in
  `internal/sigconstruction/verify`: the signer holding a cosigned account
  checks its spending proof there before it releases a base component, and at
  assembly checks it again with the assembly receipt, which the spending key
  signs and which travels in the same three-slot encoding. The cosigner never
  sees either.
- **Cost.** The plain program is 1,061 bytes (1,064 when algod salts it). Its
  opcode cost is exactly 36,802 + 41 × WOTS+ chain steps. A layer takes at most
  510 steps, 3,570 over seven, so the verifier's worst case is 183,172; typical
  signatures take about 1,890 chain steps (spread about 70) and cost 110,000 to
  117,000. The plain program ends without `return`, so when algod salts it the
  appended `intcblock` runs too, one more opcode. Overlay and bounded programs
  end in `return`, so their salt never runs. The costliest overlay measured is
  2,831 (a spend with a Merkle recipient list and an Ed25519 cosigner; 2,631
  with a Falcon cosigner), and a listed rekey's overlay is 286. The cosigner
  check's scan of the group, added since, costs 4 more and 9 for each earlier
  transaction, and its follower mask, with its check that the group holds at
  most 16, 21 more and 15 for each later transaction, 20 when it is the
  account's: at most 3,156 as the first of sixteen of the account's
  transactions, inside the 4,000 allowance.
- **Cost cap.** The signer releases only signatures of at most 2,906 chain
  steps: over that, it zeroes the signature and signs again with fresh
  randomness, which in practice never happens, up to 16 attempts before it
  refuses with `signerops.ErrCostCap`. Each attempt is an ordinary hedged
  signature. So the plain program declares 155,949 and overlay and
  bounded programs 159,948 on every path (the verifier at the cap plus a 4,000
  overlay allowance), both within the 159,979 that eight transactions pool after
  their dummies' own 3 opcodes each. The program itself still accepts every
  valid signature, up to 183,172.
- **Group.** The arguments set the group: 7,856 bytes for the signature, plus a
  cosigner signature (64 for Ed25519, up to 1,423 for Falcon) and a list proof
  (160 for a rekey-to list, 512 for a Merkle recipient list) where the path takes
  one. A plain spend, or one with an Ed25519 cosigner and no proof, is one
  8-transaction group, for 8 minimum fees (0.008 ALGO) plus the signer's charge;
  a path with a proof takes 9, and one with a Falcon cosigner 10. A `bounded2`
  account's default fee ceiling is 50,000 microAlgos; a `bounded3` account, as
  the presets make, has none unless it is created with one.
- **Limits.** The group's other transactions count toward its pool, so the
  signer adds dummies only to make up what they leave short, and other
  LogicSigs in the group draw on the same budget. Two plain spends authorized by
  128s keys fit one 16-transaction group. The signer never adds dummies to an
  immutable group, so a pre-grouped request must already carry the budget.
- **Evidence.** The TEAL core runs in the test interpreter against the Go
  primitive: valid signatures, a flipped bit in every 16-byte node, wrong
  lengths and swapped layers. It also runs the 14 NIST ACVP sigVer cases whose
  input fits the AVM's 4,096-byte value limit; the other 14 have long messages
  and are covered by the Go primitive's own test (production messages are 34
  bytes). A golden program pins the bytes, and node traces on LocalNet pin the
  cost formula.

It is not a composition base for YAML templates. With overlays and bounds it is
a plain host like the others (see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#plain-hosts)),
with a Falcon-1024 or Ed25519 cosigner. Its spending key is required on every
path, so an Ed25519 cosigner never lowers an account below SLH-DSA. It is a
separate key type from `aplane.rotating-triple-slhdsa.v1`, whose hypertree is
rescaled; that type's height-63 build stays review-only
([SLHDSA_EVALUATION.md](SLHDSA_EVALUATION.md)).

## leanSPHINCS plain host (beta)

`aplane.leansphincs-beta.v1` (`lsig/leansphincsbeta`, family
`aplane.leansphincs-beta`) is an opt-in compiled plain host whose spending key is
leanSPHINCS over Ethereum's Keccak-256. The primitive is
`internal/crypto/leansphincs`. The family name carries "beta" because leanVM calls
these parameters "not the definitive parameter set". A change to the
specification during the beta would ship as the family's next key type version
(`aplane.leansphincs-beta.v2` is group signing, on these parameters), and a
definitive parameter set as its own family, such as `aplane.leansphincs.v1`. A
beta account stays on its parameters for good, because its address is its
program's hash: moving to a later version means moving the funds, or rekeying the
account to a new key.

- **Specification.** The leanVM repository at commit `daa95928` (2026-12-02).
  Keys and signatures are byte-compatible with EthLib's leanSPHINCS test vectors
  (EthLib commit `c4474ed4`, CC0-1.0), vendored in
  `internal/crypto/leansphincs/testdata/ethlib` and pinned by tests. EIP-8141, a
  draft, verified these parameters until 2026-12-11, when it and leanVM moved to
  those of `ethereum/lean-sphincs` (a 36-byte public key and a 5,646-byte
  signature), so a beta signature does not verify under the EIP's verifier.
- **Parameters.** Ethereum's Keccak-256 throughout, the function the AVM's
  `keccak256` opcode computes, not SHA3-256. n = 16; a hypertree of 3 layers of
  heights 8, 8 and 10 from the bottom (h = 26); FORS with k = 24 trees of height
  a = 10; WOTS+C one-time signatures of 64 chains of base-4 digits, whose sum must
  be exactly 128. A 32-bit counter makes the sum come out right, and the signer
  searches for the least admissible one. F, H, T_l and PRF are each
  Trunc16(Keccak-256(PK.seed || ADRS || M)), with FIPS 205's full 32-byte address.
- **Keys.** The public key is 32 bytes, PK.seed || PK.root. The private key is
  SK.seed, 32 bytes, the whole secret key, drawn from Go's `crypto/rand`. It has
  no recovery phrase: its backup is the encrypted aplane key file, as for
  `aplane.slhdsa128s.v1`. Key generation, which builds the top tree, takes about
  0.12 s.
- **Message.** Every signature covers the raw 32-byte TxID, framed by
  leanSPHINCS's own PRF_msg (context "leanSPHINCS"). The key type makes no
  FIPS 205 claim.
- **Signing.** Hedged: each signature takes a fresh 16-byte opt_rand from
  `crypto/rand`, which enters only PRF_msg, the randomizer R. R picks the FORS
  instance, but each one-time key above it signs the same value whatever R is,
  and its counter search is deterministic, so a key never reveals two codewords.
  Before a signature leaves the signer it must verify under the key's own public
  key, and a second signing run with the same opt_rand must give the same bytes;
  one that fails either is never released (`signerops.ErrSelfCheck`). The second
  run is for a fault that corrupts a FORS or lower-layer tree before its path
  and root are read from it: the signature still verifies, but the one-time key
  above that tree has signed a wrong root, and with a second signature through
  that key anyone could forge. It also catches a fault in a counter search that
  ends on a later admissible counter: a valid signature that reveals a second
  codeword under one key. A transient fault does not repeat identically.
  Both runs read the top tree, which the signer rebuilds from SK.seed for each
  signature; a fault there gives a root no program embeds, and no one-time key
  signs it. Signing takes about 0.4 s: 0.12 s to rebuild the top tree and 0.12 s
  for each run. A cosigned spend also signs its assembly receipt with the
  spending key, so it takes about twice that. Verifying takes well under a
  millisecond.
- **Signature.** 7,740 bytes, carried in three LogicSig arguments: 2,128 (R and
  FORS trees 0 to 11), 2,112 (FORS trees 12 to 23) and 3,500 (the three hypertree
  layers).
- **Verifier.** The TEAL core `internal/sigconstruction/leansphincs_keccak_beta1.teal`
  is the catalog primitive and construction `leansphincs-keccak-beta1`, and the
  template fingerprint projects the base to the `base_primitive` token
  `leansphincs-keccak-beta1-lsig-v1`.
- **Cost.** The verifier costs exactly the same for every valid signature:
  91,437 opcodes, 491 Keccak-256 calls at 130 each (63,830) plus fixed
  bookkeeping, measured on a node by the LocalNet test. When algod salts the plain
  program, the salt's one opcode runs too, for 91,438. The plain program declares
  91,438 (`v1.MaxOpcodeCost`), and every overlay and bounded program declares
  95,437 on every path (`v1.HostOpcodeCeiling`: the verifier plus the 4,000
  overlay allowance 128s uses). Since the cost never varies, no cost cap is
  needed, unlike 128s.
- **Group.** The arguments set the group, not the opcodes: 7,740 bytes for the
  signature, plus a cosigner signature (64 for Ed25519, up to 1,423 for Falcon)
  and a list proof (160 for a rekey-to list, 512 for a Merkle recipient list)
  where the path takes one. A plain spend (7,740), one with an Ed25519 cosigner
  (7,804) and a listed rekey (7,900) are each one 8-transaction group, for 8
  minimum fees (0.008 ALGO) plus the signer's charge. A Merkle recipient-list
  proof makes 9 (8,252, or 8,316 with an Ed25519 cosigner), and a Falcon cosigner
  10 (up to 9,163, or 9,675 with a Merkle proof). A Corridor account spends in 10
  and makes a listed rekey in 8. A `bounded2` account's default fee ceiling is
  50,000 microAlgos, five times the 10,000 minimum of its costliest path's
  10-transaction group; a `bounded3` account, as the presets make, has none
  unless it is created with one.
- **Limits.** Two plain spends fit one 16-transaction group (15,480 argument
  bytes), tested on chain. The signer never adds dummies to an immutable group, so
  a pre-grouped request must already carry the budget. A key must not sign more
  than 2^30 messages; nothing counts them.
- **Security.** leanSPHINCS is not a NIST or FIPS standard. The argument for it is
  the leanSPHINCS proof: strong unforgeability, with a forgery probability of at
  most (q + 2^19) × 2^-127 after q signatures, for q up to about 1.18 billion.

It is not a composition base for YAML templates. With overlays and bounds it is
a plain host like the others (see [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#plain-hosts)),
with a Falcon-1024 or Ed25519 cosigner, and it is a valid rekey target.

## Rotating SLH-DSA triple

`aplane.rotating-triple-slhdsa.v1` is an opt-in compiled implementation of
`rotating1`, frozen by its first release (v0.45.0). Its stage requires Falcon-1024, Ed25519 and SLH-DSA signatures,
the last under a rescaled parameter set: the SLH-DSA-SHA2-128s construction
of FIPS 205 with its hypertree shortened from seven layers of height 9 to
two layers of height 11 (`slhdsa.Rescaled128`). That set is not a FIPS 205
parameter set. `internal/crypto/slhdsa` owns the primitive, which is
parametric in the hypertree shape; `lsig/rotatingtripleslhdsa` owns the
frozen stage, private operations and codec. The primitive's pinned NIST ACVP
vectors run the standard SLH-DSA-SHA2-128s shape through the same code the
rescaled shape uses, covering key generation, deterministic and randomized
signing, and positive/negative verification; the rescaled shape is pinned by
golden vectors of its own.
Independent security review and production qualification are still pending;
passing vectors and pinning compatibility bytes do not establish either.
The [evaluation record](SLHDSA_EVALUATION.md) specifies the lifetime signing
envelope, preparation policy, reproducible lifecycle benchmarks and remaining
qualification gates.

The design record for this new implementation of an established contract:

1. **Identity and authority:** fixed account, fresh stage per spend; reuse
   existing rotating1 prepare/sign endpoints, canonical grouping, signer policy
   and approval. Same transaction types and guards as XMSS and WOTS+C: rekey away from
   sender, no ALGO close, validity span <=100. Signer derives the next stage and
   proves it opens. No cosigner or external-admin path is introduced.
2. **Cryptography and bindings:** all three signatures bind the raw 32-byte
   TxID, hence sender, genesis, group, next authority and validity window.
   SLH uses the pure external interface with empty context (`0000 || TxID`)
   and deterministic opt_rand = PK.seed. Parameters are n=16, h=22, d=2,
   h'=11, a=12, k=14, w=16: FORS, WOTS+ and every hash function are those
   of SLH-DSA-SHA2-128s; only the hypertree is shorter. The standard set's
   63-level hypertree exists so one key can sign 2^64 messages; a rotating
   stage key signs a handful, and the two-layer tree supports the per-stage
   signing bound stated in [SLHDSA_EVALUATION.md](SLHDSA_EVALUATION.md).
   There is no checksum cap or signature grinding.
3. **Derivation and custody:** existing network-bound HKDF with the distinct
   label `APLANE_ROTATING_TRIPLE_SLHDSA_V1`; per-stage tags 1 (Falcon), 2
   (Ed25519), 3 (SLH SK.seed), 4 (SLH SK.prf), 5 (SLH PK.seed). The stored
   64-byte BIP-39 seed is the sole secret. No new custody boundary or shared
   tree cache. Derived secret material is erased after use.
4. **Durable authority:** unchanged rotating credential shape; the stage-zero
   public record is seed16 || root16 || Falcon1793 || Ed25519 32 = 1857 bytes.
   Parsing rederives the entire stage-zero record; program bytes are derived,
   never persisted. Stage address tables remain reconstructible caches.
5. **Choreography and retries:** existing group-planning, fees, approval,
   dummy signing and recovery helpers. An explicit `StatelessHash` profile
   skips leaf selection/history and one-time reuse warnings. Release/expiry
   observations remain, including audit restoration; legacy audit leaf fields
   are zero placeholders and are discarded on restore for this profile.
   After expensive signing, the signer rereads authorizer and round, then, as for
   every rotating family, checks cancellation, unlocked generation and key presence
   before returning bytes.
   An aged window (`rotating_window_not_current`) or changed stage
   (`rotating_stage_changed`) requires fresh preparation. No signature is
   released or recorded on those failures.
6. **Resources and compatibility:** frozen TEAL v13 template, 2845 bytes
   unsalted / 2848 salted, canonical first off-curve salt as other rotating
   stages. Args 0..3 are R+FORS (2928), both HT layers (1472), Ed25519 (64),
   Falcon (<=1423): 5887 bytes total. Each stays below the AVM byte-value
   limit. The exact cost is 26827 + 41 times WOTS+ chain steps. A layer's
   checksum c lies in 0..480 and requires c + 45 - digitSum16(c) steps, at
   most 510; two layers give a ceiling of 68647, inside four transactions.
   The argument bytes decide the group: planning uses 6 transactions (5
   dummies), with no program surcharge and 6000 microAlgos at minimum fees.
   The key-type ID, derivation labels and tags are unchanged; the stage
   template, stage identities and resource profile changed when the
   hypertree was rescaled, a pre-release freeze decision rather than a
   compatible update. They changed again, for all three rotating types, when
   every stage program began to carry its stage number
   ([KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#31-stage-program)).
   The height is a build-time constant
   (`internal/rotatingkey.RotatingSlhdsaHeight`): the stage package carries a
   frozen verifier, template, argument layout and measured cost model for
   both 22 and 63, and `internal/rotatingkey` the matching literals, so
   changing the constant and rebuilding selects the standard
   SLH-DSA-SHA2-128s shape instead (2874 / 2877 bytes, args R+FORS, four
   HT layers, three HT layers, Ed25519, Falcon, 9343 bytes, cost
   40890 + 41 times steps, ceiling 187260, ten transactions). The two
   heights are different accounts for the same seed. Released builds use
   22; the constant is for evaluation, not an operator setting. Ordinary
   builds fail to compile at any height other than 22
   (`internal/rotatingkey/height_pin.go`), so height-63 review builds require
   `-tags testmode`, and a height-63 key type that graduates after independent
   review ships under its own key-type identifier.
7. **Evidence:** strict parser and salted/unsalted stock-assembler equality;
   pinned stage identities, network separation, per-component signature
   rejection, repeated stateless signing and secret erasure; library
   enablement/generation/storage tests; service rotation, restore, expiry and
   post-sign refusal tests. `TestVerifierMatchesPrimitive` runs the TEAL
   verifier source of both shapes in a test interpreter (the AVM subset it
   uses; costs and the Ed25519 and Falcon opcodes are out of scope) and
   requires it to accept exactly what `slhdsa.Verify` accepts, offline.
   `TestRotatingSLHTripleOnChain` exercises actual
   transitions, obsolete authorizers, guards, damaged R/FORS/HT components,
   exact lengths and the declared opcode ceiling on both program shapes.
   Node measurements match the affine formula; this does not claim that a
   random signature attains the conservative all-layers maximum.

## Rotating WOTS+C triple

`aplane.rotating-triple-wotsc.v1` requires Falcon-1024, Ed25519 and a signature
from a tree of 64 WOTS+C keys, built per stage, over the raw TxID. The
contract is in [KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#12-wotsc-variant).
What it claims and doesn't claim is in [section 12.8](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#128-claims).

The design record for this new implementation of an established contract:

1. **Identity and authority:** fixed account, fresh stage per spend, existing
   rotating1 endpoints, canonical grouping, policy and approval. Same transaction
   types and guards as XMSS. No cosigner or external-admin path.
2. **Cryptography and bindings:** all three signatures bind the raw 32-byte TxID.
   Parameters are n=16, w=16, 32 chains, digit sum 240, h=6, with the FIPS 205 SHA2
   tweakable hash and address layout. The fixed sum replaces checksum chains: the
   signer searches at most 8,192 deterministic randomizers, and the verifier requires
   the sum.
3. **Derivation and custody:** existing network-bound HKDF with the distinct label
   `APLANE_ROTATING_TRIPLE_WOTSC_V1`; per-stage tags 1 (Falcon), 2 (Ed25519), 3
   (SK.seed), 4 (SK.prf), 5 (PK.seed). The stored 64-byte BIP-39 seed is the sole
   secret, and each tree's public nodes are rebuilt per call in about 5 ms.
4. **Durable authority:** unchanged rotating credential shape, with a 1857-byte
   stage-zero record (seed16 || root16 || Falcon1793 || Ed25519 32), rederived in full
   on parse.
5. **Choreography and retries:** the existing leaf choice, release memory, audit
   restore and reuse reporting. State chooses the leaf, never whether to sign. The
   open test never signs with a leaf.
6. **Resources and compatibility:** TEAL v13 template, not frozen, 2494 bytes unsalted /
   2497 salted, 2115 argument bytes, exactly 15723 opcode units on every accepted run,
   a three-transaction group and no program surcharge.
7. **Evidence:** vectors from a second implementation, the verifier run offline
   against the primitive with mutated verifiers, and on-chain acceptance, rejection
   and cost on LocalNet.
