# Engineering Contracts

> Index of APlane's compatibility-bearing contracts. Each contract lives in the
> document that owns its subject; this index says where. The compatibility scope
> and the configuration contracts, which have no other owner, are kept here.
> For system orientation, ownership, and architecture, see [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md).

## Contents

- [Where Each Contract Lives](#where-each-contract-lives)
- [Current Release Compatibility Scope](#current-release-compatibility-scope)
- [Configuration Contracts](#configuration-contracts)

## Where Each Contract Lives

| Contract | Owner |
|---|---|
| HTTP API wire shapes, status codes, `/sign/cancel` | [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract), [`test/contracts/signerapi/`](../test/contracts/signerapi/README.md) (the SDK contract: signing, account inventory and the shared error codes), [`test/contracts/agentapi/`](../test/contracts/agentapi/README.md) (the agent-only routes, apdeploy's, and the error codes only they answer; not in the SDKs) |
| Error model | [ARCH_SIGNING.md](ARCH_SIGNING.md#error-model) |
| SDK contracts | [ARCH_SIGNING.md](ARCH_SIGNING.md#sdk-contracts) |
| Admin protocol, admin error codes, admin client capabilities | [ARCH_ADMIN.md](ARCH_ADMIN.md#admin-protocol-contract) |
| apshell parsing | [ARCH_SHELL.md](ARCH_SHELL.md#parsing-contracts) |
| Signer data directory layout and store formats (store root, term envelopes, managed credential files, key type records, template files, stage address tables) | [ARCH_STORE.md](ARCH_STORE.md) |
| Generations, reload, key watching, backup and restore | [ARCH_STORE.md](ARCH_STORE.md) |
| Client data directory layout, endpoint registry, client caches | [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#client-data-model) |
| apdeploy credential directory and its nodes file (`aplane.apdeploy-nodes.v1`, `nodes.yaml`) | [ARCH_SHELL.md](ARCH_SHELL.md#credential-directory), [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#deployment-client-storage); source `internal/apdeployapp` |
| apdeploy deployment file (`aplane.deployment.v1`), its resolved manifest (`*.resolved.yaml`, the same schema), the JSON of a plan, an apply and a status and their codes, the request ID form (`ag1:`) | [ARCH_SHELL.md](ARCH_SHELL.md#deployment-file); source `internal/deployment`, `internal/apdeployapp` |
| apdeploy's MCP tools: the table (names, descriptions, input schemas), their results and error codes, the manual `reference` gives, and the file names, kinds and bounds of `write_files` and `read_files` | [ARCH_SHELL.md](ARCH_SHELL.md#apdeploy-tools), [USER_APDEPLOY_MCP_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md); source `internal/apdeployapp/tools*.go`, pinned by `internal/apdeployapp/testdata/tools.golden` and `test/arch/testdata/apdeploy_codes.golden` |
| Who authorizes an account, as a node tells an agent (`POST /accounts/authorizers`): at most 16 accounts a request, from the agent's 20 chain reads a minute | [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract), [`test/contracts/agentapi/`](../test/contracts/agentapi/README.md); how apdeploy reads it, [ARCH_SHELL.md](ARCH_SHELL.md#deployment-plan) |
| Policy document format and storage | [ARCH_POLICY.md](ARCH_POLICY.md#the-boundary), [`test/contracts/policy/v1/`](../test/contracts/policy/v1/) |
| Approval and policy verdicts | [ARCH_POLICY.md](ARCH_POLICY.md#verdict-model) |
| External check request (what a cosigner sends a source, and the answer it accepts) | [ARCH_POLICY.md](ARCH_POLICY.md#running-the-checks) |
| External check rule semantics (judge fixtures, `aplane.policy-external-judge.v1`) | [ARCH_POLICY.md](ARCH_POLICY.md#running-the-checks), [`test/contracts/policy/v1/external/`](../test/contracts/policy/v1/external/README.md); source `internal/signerapp/externalcheck/judge.go` |
| Policy context and snapshot digests, the node context file (`aplane.policy-node-context.v2`, with a cosigner export's tokens and their bindings beside the digests, at most 32 MiB) | [ARCH_POLICY.md](ARCH_POLICY.md#storage-and-acceptance), [`test/contracts/policycontext/v1/`](../test/contracts/policycontext/v1/README.md) |
| ASA set file (`aplane.asa-set.v1`, `asa_set.json` in a generation) | [ARCH_POLICY.md](ARCH_POLICY.md#storage-and-acceptance), [ARCH_STORE.md](ARCH_STORE.md), [`test/contracts/asaset/v1/`](../test/contracts/asaset/v1/); source `internal/asaset`, `internal/asasetstore` |
| Policy presets file (`aplane.policy-presets.v1`, `policy_presets.json` in a generation) | [ARCH_POLICY.md](ARCH_POLICY.md#presets), [ARCH_STORE.md](ARCH_STORE.md), [`test/contracts/policypresets/v1/`](../test/contracts/policypresets/v1/); source `internal/policypresets`, `internal/policypresetstore` |
| Saved policy cases (`aplane.policy-cases.v1`, `.appolicy/cases.json`, with external check `answers` and `failures`) | [ARCH_POLICY.md](ARCH_POLICY.md#the-boundary), [USER_POLICY.md](USER_POLICY.md#checking-policy-files-offline-with-appolicy); source `internal/signerapp/policyauthor/cases.go` |
| Approval waits and cancellation | [ARCH_SIGNING.md](ARCH_SIGNING.md#approval-waits-and-cancellation) |
| Native Falcon authorization and consensus resources | [ARCH_SIGNING.md](ARCH_SIGNING.md) |
| Authentication, SSH, client enrollment, revocation | [ARCH_SECURITY.md](ARCH_SECURITY.md#ssh-tunnel-transport-layer) |
| Audit log | [ARCH_SECURITY.md](ARCH_SECURITY.md#audit-logger) |
| Cosigner component message and canonicalization, cosigner key file, public key reference library | [ARCH_COSIGNED.md](ARCH_COSIGNED.md) |
| `bounded2` and `bounded3` authorization, path declaration, canonical encodings, rekey-to list tree (`rekey_list1`), and inventory | [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md) |
| Plain host bounds and overlays (`aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`, `aplane.leansphincs-beta.v1`): boundary file (`aplane.boundary.v1`), account receipt (`aplane.boundary-receipt.v1`), boundary digest | [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#the-bounds), [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md#host-boundary-digest); source `internal/boundary`, `lsig/plainhost` |
| Rotating key types: frozen sizes, stage programs, derivation | [KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md), [ARCH_CRYPTO.md](ARCH_CRYPTO.md#rotating-slh-dsa-triple), [ARCH_SIGNING.md](ARCH_SIGNING.md#rotating-accounts-rotating1) for the `rotating1` flow; source `internal/rotatingkey/rotatingkey.go`, `lsig/rotatingfamily/` |
| Key type identifiers | [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#key-type-identifier-contract) |
| Network context tokens and genesis hashes | [ARCH_NETWORKS.md](ARCH_NETWORKS.md) |
| Plugin contract | [ARCH_PLUGINS.md](ARCH_PLUGINS.md) |
| Model provider protocol (`providerStatus`, `complete`, `cancelComplete`, provider confirmations and groups) | [ARCH_PLUGINS.md](ARCH_PLUGINS.md#model-providers) |
| ZeroSignal plugin state (`payer.key`, `settings.json`, `spend.json`) | [`plugins/zerosignal/README.md`](../plugins/zerosignal/README.md#state), [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#plugins) |
| MCP tool contract | [ARCH_SHELL.md](ARCH_SHELL.md#tool-surface) |
| Client output classes, logging pipeline, deferred delivery | [ARCH_SHELL.md](ARCH_SHELL.md#client-output-and-logging) |
| Runtime ownership and shutdown | [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md#lockunlock-lifecycle) |
| Standalone swap client | [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md#standalone-swap-client) |

## Current Release Compatibility Scope

### Fixed Product Store Boundary

An `apsigner` process owns exactly one signing-state aggregate and one product
store. The aggregate has no runtime ID, registry, or selector. The durable
roots are `identities/default/` and `backups/default/`; `default` is the fixed
directory name, not an authorization principal or request value.

Startup performs a no-follow check of direct `identities/` entries before it
loads the client registry, keys, policy, or watchers. A directory, ordinary file, hidden
entry, or symlink with any name other than `default` is rejected. An existing
`default` entry must be a real directory and not a symlink. A missing
`identities/` tree or missing `default` uses the explicit blank-store
initialization behavior.

HTTP authentication resolves the enrolled key that authenticated the
request's SSH connection and produces `client:<fingerprint>` or
`agent:<fingerprint>`, by the registry that holds it; it cannot choose
a runtime. Normal SSH usernames must be exactly `aplane`, and client enrollment
must be exactly `enroll`.
Product HTTP, admin, CLI, SDK, and audit surfaces expose no runtime selector.

Internal storage APIs also expose no product-store selector:
`internal/storepaths.Paths` binds `identities/default/` and
`backups/default/` when constructed from the signer data root, generation and
backup operations accept that bound `Paths` value, and the runtime aggregate
has no ID field or accessor. One process-wide store mutation lock serializes
live mutation and watcher reload. Template activation, authentication,
administration, and signing always bind to that store.

Until APlane reaches a stable `v1.0` compatibility contract, in-place
installer upgrades are intentionally narrow:

- existing install directories are supported in place only when their
  `install/release.json` reports at least the installer's minimum supported
  upgrade version,
- installers require source release metadata before modifying an installation;
  Git checkout installs without `release.json` derive it from the built binaries'
  embedded version, commit, and build timestamp (matching signer/client version
  and commit, or client alone in client-only mode). Successful installs persist
  this metadata for future upgrade checks; unknown build stamps are rejected,
- install directories below that floor or without release metadata require a
  fresh install root unless the operator explicitly passes the installer
  `-f`/`--force` upgrade-check override,
- no config, key, cache, or endpoint migration utility is shipped,
- signer stores unlock only with keystore marker version 6 and the
  `store-root/v1` layout tag; stores in any other format are rejected at
  unlock, rotation, rebuild, and policy-sign. Keys move between installs via
  backup archives restored into a freshly initialized store,
- usable apclient signer routing is endpoint-based and lives in
  `endpoints.yaml`; top-level client `config.yaml` `ssh:` and `signer_port:`
  routing is rejected in this release,
- config files, product-runtime settings, admin IPC names, SDK DTO field names, caches,
  and generated docs examples may be reset or reshaped by a release before
  `v1.0`.

This section deliberately does not weaken the security-sensitive key contracts
in [ARCH_STORE.md](ARCH_STORE.md#keys-and-key-types): encrypted key files,
keystore metadata, and signing provider lookup still define whether an existing
key can be unlocked, validated, and signed by a future release.

## Configuration Contracts

### Client Config

Source of truth: `internal/config/config.go`. External SDK config loaders in
`aplane-algo/aplanesdk` are related client-side loaders with similar defaults
and path resolution, but they are not strict validation mirrors.

The low-level loader returns defaults when the data directory is empty or
`config.yaml` is missing or unreadable (a read error other than not-found also
prints a warning to stderr); callers that need stricter startup behavior must enforce it
separately. The client data directory is resolved from the first of:

- `-d <path>`
- `APCLIENT_DATA`

Client config is loaded from `config.yaml` under the resolved data directory.
It has no version field: its field set is its format, so a `schema_version`
line is refused like any other unknown field. A file with no YAML document
(empty, blank or only comments) is refused with `config file <path> is
empty`. Only the first YAML document is decoded, and `{}`, `---` or `null`
decode as an empty mapping.
Installer-written client configs include `networks` entries for `testnet`,
`mainnet`, and `localnet`, and restrict `networks_allowed` to `mainnet` and
`testnet` by default; existing configs are left unchanged if the
installer is pointed at a supported in-place upgrade target.
Unknown YAML fields are rejected by the Go loader. The error names the field,
says it is unknown or no longer supported (a typo, or a field this version no
longer reads, such as one an earlier version wrote), and says to remove it.

The Go `Config` type contains no signer-routing fields. Current signer and
cosigner routing is loaded from `endpoints.yaml` into `ClientEndpointRegistry`.
Top-level client `config.yaml` `ssh:` and `signer_port:` fields are rejected;
they are not compatibility aliases.

`apshell` process startup goes through `internal/bootstrap/shell.Load`: it
requires a resolved client data directory, requires `<data_dir>/config.yaml` to
exist, validates the selected network against `networks_allowed`, requires a
`networks.<network>.algod` entry for the selected network, and requires that
entry's `server`.

Validation:

- `network`, `networks_allowed`, and `networks` keys are network context tokens
- network context tokens must be 1-64 characters, start with a lowercase ASCII letter or digit, and contain only lowercase ASCII letters, digits, `_`, or `-`
- if `networks_allowed` is set, `network` must be in it
- top-level client `ssh:` and `signer_port:` routing is not supported; signer
  routing lives in `endpoints.yaml`
- relative SSH paths in endpoint records resolve against the client data dir
- `theme` is the local client UI preference of apshell; it does not mutate
  signer config. apadmin and apconsole use the signer's saved `theme` once
  connected and detect the terminal before that
- `signer_status_poll_interval` parses as a Go duration string; empty defaults
  to `10s`, `"0"` disables background `/status` polling, and nonzero values
  below `1s` are rejected
- `networks.<token>.algod` is normalized into the runtime algod map
- a reserved token (`mainnet`, `testnet`, `betanet`) must point at an algod with
  that network's genesis hash. Loading the file does not check it: `apshell`
  refuses to switch to a token whose algod reports another, and to plan, sign or
  submit on one
- the companion Go, TypeScript, and Python SDKs accept exactly apshell's
  `config.yaml` field names, at every depth, and refuse any other, top-level
  `endpoint`, `ssh`, `signer_port` and `algod` included, with apshell's
  `config field "<name>" is unknown or no longer supported`. They validate
  only the values they read, so some files apshell refuses still load in an
  SDK: an empty file or a bad `signer_status_poll_interval`. They resolve
  SSH-only connection profiles from `endpoints.yaml`.
  First-use trust is an explicit connection/enrollment option, not a
  config.yaml routing field.

### Server Config

Source: `internal/serverconfig/serverconfig.go`

Loaded from `-d <path>` or `APSIGNER_DATA`.
It has no version field: its field set is its format, so a `schema_version`
line is refused like any other unknown field. A file with no YAML document is
refused with the same message as the client's, so a config truncated to
nothing never starts the signer on the defaults; a missing file does, with a
warning.
Installer-written signer configs include `networks` entries for `testnet`,
`mainnet`, and `localnet`; existing configs are left unchanged if the installer
is pointed at a supported in-place upgrade target.
Unknown YAML fields are rejected by the Go loader. The error names the field,
says it is unknown or no longer supported (a typo, or a field this version no
longer reads, such as one an earlier version wrote), and says to remove it.

Process-global settings live in `config.yaml`. Product runtime settings live in
`identities/default/config.yaml`; nil means inherit from process defaults.
Unknown fields, including `decommissioned`, fail parsing. An absent file means
no overrides; one with no YAML document (empty, blank or only comments) is
refused with `config file <path> is empty` by the load and by a setting's
save, which would otherwise write back only its own key. A null document
(`---`, `~` or `null`) reads as an empty mapping, no overrides, on both.

Signer policy participates in the ordered approval engine.
The active node-role policy is product-store scoped and stored in the selected
generation as v1 JSON documents in one format, `aplane.policy.v1`
([ARCH_POLICY.md](ARCH_POLICY.md#the-boundary)), with the same layout on both
node roles: `default.json`, the node default that governs every key without a
document of its own, and one `policies/<selector>.json` per key that has one
(selector: the account address on a signer node, the Witness Key ID on a
cosigner node). A key's own document replaces the default wholesale; nothing
is inherited. Each document has a sibling `.hmac` sidecar that authenticates
its exact bytes with a key derived from the product store key. The signer approval
switch `user_auto_approve` satisfies review requirements without a prompt, lives in
`identities/default/config.yaml`, and is not a policy document field. Policy
documents are verified and loaded on unlock/reload before the key scan; any
document failing HMAC verification or decode, or a generation without
`default.json`, makes the node refuse to load policy instead of falling back
to defaults. A document carries a `role` that must match the node role and a
`key` that must match its file name; either mismatch is rejected.
Online policy changes are authenticated whole-document `apply_policy` calls, and
stopped-daemon changes go through `apadmin policy rescue apply|remove`; each
committed change of either kind mints a new generation (see
[ARCH_POLICY.md](ARCH_POLICY.md#storage-and-acceptance)). Offline
`apstore policy sign` is a separate path: it re-signs the sidecars of
hand-placed documents inside the selected generation without minting one, and
the documents take effect at the next reload, unlock, or restart.
There is no scalar policy-settings IPC.

Validation:

- `teal_compile_network` and server `networks` keys must be valid network context tokens
- `networks.<token>.algod` is normalized into the runtime algod map
- `networks.<token>.genesis_hash` maps one base64 or hex encoded 32-byte genesis hash to that custom network context token
- `networks.<token>.indexer` (`server`, `token`) is optional and normalized into the runtime Indexer map; a non-empty `server` must be an http or https URL with a host, and the load error names the network, not the URL. It is a file setting, not a writable admin setting. The stage table worker reads it to choose a rotating search's first candidate, and reports what that lookup found as the optional `/status` field `rotating[].recovery.lookup` (`signerapi.RotatingStageLookupStatus`, [ARCH_SIGNING.md](ARCH_SIGNING.md#rotating-accounts-rotating1)), an additive field; the contract fixture `status_response_rotating.json` carries it
- `mainnet`, `testnet`, and `betanet` are reserved built-in Algorand network tokens; custom genesis-hash mappings cannot use those tokens or remap their built-in genesis hashes
- duplicate genesis-hash mappings and duplicate custom token mappings are rejected at config load
- relative SSH server paths resolve against the signer data dir
- `theme` is not a `config.yaml` field: the signer-admin UI theme is a
  product runtime setting in `identities/default/config.yaml`, saved by the
  admin setting update path. A `config.yaml` that sets it fails parsing as an
  unknown field
- `endpoint.signer_port` is the loopback REST API port behind the signer
  endpoint. It defaults to `11270`.
- `endpoint.ssh.listen_address` is the SSH listener bind host/address. It
  defaults to `127.0.0.1` and is deployment-owned `config.yaml` state, not a
  writable admin setting.
- `endpoint.ssh.port` is the SSH listener port. It defaults to `1127`.
- `endpoint.advertise_url` is optional operator-declared endpoint handoff
  routing metadata. It is deployment-owned `config.yaml` state, not a writable
  admin setting, and is not inferred from the SSH bind address. It must be
  `ssh://host[:port]`, the one URL form client endpoint records accept; a
  config naming another scheme fails to load.
- Admin IPC `endpoint_display_url` is display-only metadata derived by
  apsigner. It equals `endpoint.advertise_url` when configured; otherwise it is
  derived from the SSH listener. For a wildcard IPv4 bind (`0.0.0.0`), apsigner
  may use the kernel-selected primary outbound IPv4 address; if no usable
  address is detected, it falls back to `127.0.0.1`. A wildcard IPv6 bind
  (`::`) displays `::1`. Without an advertise URL and a live SSH port, no
  display URL is produced.
- the passphrase helper is configured only in product
  `identities/default/unlock.yaml` (`unlockconfig.LoadPassphraseHelper`); `config.yaml`
  has no passphrase helper field. When a helper is configured, the runtime forces lock-on-disconnect off and the session timeout to 0 instead
  of rejecting the settings
- `ipc_path` is the admin IPC Unix socket path. It defaults to
  `<APSIGNER_DATA>/aplane.sock` for same-UID deployments and
  `/run/apsigner/aplane.sock` under systemd; a custom systemd path must be in a
  service-owned protected runtime directory outside signer data.
- `rotating.stage_horizon` is how many stages past a rotating account's live
  stage the signer derives ahead into its stage address table. It defaults to
  `4096`, subject to family preparation ceilings: SLH-DSA uses at most two
  stages of lookahead, four address derivations per account per fill pass,
  and one derivation at a time within a chunk. Its request-time discovery
  also stops after four address derivations. Smaller caller limits apply.
  These are local work limits, not authority, wire or lifetime-signature limits.
- `rotating.recovery_max_stages` (default `1024`) is the automatic search
  allowance per rotating account per unlock for an authorizer the signer
  cannot place, counted from the table's edge; `0` disables automatic
  search. `rotating.recovery_timeout` (default `5m`) caps one automatic
  search's derivation time. Operator recovery (`apadmin rotate recover`)
  and request-time discovery are independent of both.
- `approval_wait` must parse as a positive Go duration between 30 seconds and
  30 minutes. The default is `4m`. The product runtime configuration may
  override the process default.
- `passphrase_timeout` must be `"0"` (no idle timeout) or parse as a
  non-negative Go duration. The default is `15m`. A value that does not parse
  fails the load, in `config.yaml` and in the product runtime configuration
  alike; it is never read as `0`.
- initialized signer data roots must contain root `node.yaml` with role
  `signer` or `cosigner`. New initialization defaults to `signer` unless a
  cosigner node is explicitly requested. Product runtime config `mode` is an
  unsupported field and is rejected.
- node role gates key generation, mnemonic import, restore, signer key reload,
  and signing service dispatch. Hand-placed key files or restored keys from the
  forbidden role are not usable; role-conflicting active inventory fails closed
  for the node.
- node role parsing and `node.yaml` integrity sidecars are owned by
  `internal/noderole`; role-versus-key-type allowance decisions are owned by
  `internal/keyclass`.
- the selected generation's `node.yaml.hmac` is strict sidecar version 2 with
  algorithm
  `hmac-sha256`, key ID `keystore-master-hkdf-node-role-v1`, an explicit
  positive `integrity_term`, and a canonical lowercase HMAC-SHA256 over the
  exact root `node.yaml` bytes. Only the current term is authorized while the
  keyring remains settled and single-term.
- `require_memory_protection:true` requires disabled core dumps and successful memory locking

Built-in Algorand genesis-hash mappings are source-defined:

- `mainnet`: `wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=`
- `testnet`: `SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=`
- `betanet`: `mFgazF+2uRS1tMiL9dsj01hJGySEmPN28B/TjjvpVW0=`

Signer policy network identity is derived from transaction `GenesisHash`, not `GenesisID`. `GenesisID` may appear in transaction descriptions and diagnostics, but it is not the authoritative key for policy lookup.

Operational rules:

- missing `store-root.enc` is not a startup error; it forces locked-start behavior
- a signer data dir containing `.prod` is systemd-managed; `apsigner`
  refuses manual startup unless `APLANE_SYSTEMD_MANAGED=1` or parent PID is 1
- missing the effective `networks.<teal_compile_network>.algod.server` is a warning because TEAL-dependent generation will fail later
- headless mode with `user_auto_approve:false` is only a warning because
  transactions require an admin approver
- the signer never writes `config.yaml`, and nothing changes the loaded
  process config after startup
- runtime reads that need configuration should use snapshots or narrow accessors rather than holding mutable `ServerConfig` pointers
- product-runtime settings and policy writes are serialized by the store mutation lock
- node role is immutable in supported tools; create a separate signer data root
  for the other role

### LocalNet Setup Utility

Source: `cmd/aplocalnet/main.go` and `internal/aplocalnet/setup.go`.

`aplocalnet` is an operator-run setup utility for an already running AlgoKit
LocalNet. It has a Bubble Tea TUI by default, `--check` for reachability-only
inspection, and `--apply` for non-interactive mutation. It is not a long-running
runtime service and does not add HTTP or admin-protocol endpoints. The TUI's
primary action is labeled `apply`.

Data directory resolution:

- client data: `--client-data`, then `APCLIENT_DATA`, then `~/aplane/apclient`
- signer data: `--signer-data` or `-d`, then `APSIGNER_DATA`, then
  `~/aplane/apsigner`

Endpoint and token resolution:

- algod URL: `--algod-url`, then `APLANE_LOCALNET_ALGOD_URL`, then
  `http://localhost:4001`
- algod token: `--algod-token`, then `APLANE_LOCALNET_TOKEN`, then the
  well-known AlgoKit LocalNet default token
  `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- Indexer URL: `--indexer-url`, then `APLANE_LOCALNET_INDEXER_URL`; its token
  is the algod token. A given URL must pass the signer's own rule (an http or
  https URL with a host, `config.ValidateIndexerServer`), or the tool refuses
  it before writing anything, and it is then written over any existing
  `networks.localnet.indexer`. With neither, `http://localhost:8980` is
  written only when the algod URL is the tool's own default
  (`http://localhost:4001`) and the signer config has no
  `networks.localnet.indexer` entry; an entry the operator set, or emptied
  (`server: ""`) to keep the lookup off, is left alone. With another algod
  URL no Indexer is written, since the default port may not be that
  network's Indexer and the algod token would go to whatever listens there.
  The tool reports what the signer config names afterwards, by host only
  (`Signer Indexer:` and the TUI's `Indexer` line). Beside another algod it
  warns: of a kept entry, that it may have been written for another algod
  and `--indexer-url` replaces it; with none, that none was written and
  `--indexer-url` adds one. It is written to the signer only and is not
  checked for reachability: an unreachable Indexer leaves rotating stage
  searches as they are without one
- KMD URL: `--kmd-url`, then `APLANE_LOCALNET_KMD_URL`; if omitted, no
  persistent KMD override is written and the bundled LocalNet plugin uses its
  own default of `http://localhost:4002`

Endpoint URL inputs are trimmed and trailing slashes are removed.

`--check` constructs an algod client, reads status and versions, canonicalizes
the returned genesis hash, prints LocalNet metadata, and writes nothing.

`--apply` and the TUI apply path perform the same reachability check. The TUI
uses the resolved client and signer paths it displays. Non-interactive
`--apply` targets the explicitly supplied data roots: `--client-data` or
`APCLIENT_DATA` enables client mutation, and `--signer-data`/`-d` or
`APSIGNER_DATA` enables signer mutation. If no explicit target source is
present, client data defaults to `~/aplane/apclient` and signer data defaults
to `~/aplane/apsigner`. At least one target is required after resolution. For
each selected target it then:

- write signer `config.yaml` with `networks.localnet.algod.server`,
  `networks.localnet.algod.token`, `networks.localnet.indexer.server`,
  `networks.localnet.indexer.token`, and `networks.localnet.genesis_hash`
- write client `config.yaml` with `network: localnet`,
  `networks.localnet.algod.server`, and `networks.localnet.algod.token`
- append `localnet` to a non-empty `networks_allowed` list when needed so the
  new default network remains valid; missing or empty `networks_allowed` remains
  unconstrained
- ensure `$APCLIENT_DATA/plugins.yaml` has an `enabled_plugins` sequence and
  contains `algokit-localnet`
- warn, but complete, if `algokit-localnet` is enabled but missing under
  `$APCLIENT_DATA/plugins.available/algokit-localnet`
- if a KMD URL override is supplied, add or replace
  `export APLANE_LOCALNET_KMD_URL='...'` in `apenv.sh` discovered at either
  `dirname(APCLIENT_DATA)/apenv.sh` or `$APCLIENT_DATA/apenv.sh`; if no
  `apenv.sh` is found, emit a warning telling the operator to export the value
  before starting `apconsole`

All file writes use a temporary file, file sync, atomic rename, and directory
sync. Existing ownership is preserved where possible; existing modes are
clamped to the mutator's ceiling. Newly created files use `0600` for signer
config and `0644` for client config/plugin/env files. Symlink and non-regular
targets are rejected.

### Passphrase Helper Contract

Sources: `internal/signerapp/unlockconfig/unlock.go` owns product-store
`unlock.yaml` persistence; `internal/serverconfig/passphrasecmd.go` owns helper
execution, output decoding, environment filtering, and validation.

- `unlock.yaml` argv is used as written, so its `argv[0]` must be absolute
  (`appass` always writes absolute paths)
- `unlock.yaml` is parsed without known-field checking, so unknown keys are
  ignored
- `argv[0]` must resolve to an absolute path that is not a directory, has an
  execute bit, and is not group- or world-writable
- the verb `read` or `write` is injected as argv[1], ahead of the configured
  arguments
- helper timeout is 5 seconds; a timeout kills the helper's whole process group
- the helper's stdout must close when it exits: if a process it started still
  holds stdout one second after the helper exits (or is killed), the run fails,
  whatever the exit status
- a run that fails for any reason kills the helper's whole process group, so
  nothing the helper left in it outlives the failure
- stdout over 8 KiB is an error
- stderr is discarded
- one trailing `\n` (or `\r\n`) is stripped
- payload may be raw bytes, `base64:<payload>`, or `hex:<payload>`
- NUL bytes and empty output are rejected
- environment is built from `passphrase_command_env` plus `CREDENTIALS_DIRECTORY` allowlist, not inherited wholesale
- write flow sends passphrase on stdin and requires constant-time round-trip match on stdout

### Server Listen Contract

- SSH is always enabled at startup using configured or default SSH settings
- REST binds `127.0.0.1:<endpoint.signer_port>`
- SSH binds `<endpoint.ssh.listen_address>:<endpoint.ssh.port>` and hands API
  channels to the REST listener with the authenticated connection identity.
  Direct loopback REST requests have no identity, so only `/health` succeeds.
  The default `endpoint.ssh.listen_address` is `127.0.0.1`.
- `endpoint.signer_port`, `endpoint.ssh.*`, and `endpoint.advertise_url` are
  configured in signer `config.yaml`. Admin settings may report those values,
  but do not mutate listener bind or handoff URL state. Changing
  `endpoint.signer_port` or `endpoint.ssh.*` requires restarting apsigner.
- Admin settings may also report `endpoint_display_url` for UI chrome. This is
  not exported endpoint handoff metadata and must not be persisted by admin
  clients as `endpoint.advertise_url`.
