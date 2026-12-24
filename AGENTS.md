# Repository Guidelines

Guidelines for AI agents and contributors working on the APlane codebase.

## Read First

Before making architectural, protocol, storage, or refactor-sensitive changes, read:

- `docs/ARCH_OVERVIEW.md`: system overview, components, ownership map, runtime model, architectural seams, and source-of-truth files
- `docs/ARCH_CONTRACTS.md`: index of compatibility-bearing contracts and where each lives, plus the compatibility scope and configuration contracts
- `docs/ARCH_DATA_MODEL.md`: system-wide durable, runtime, wire, and cache data model, with its catalog
- `docs/ARCH_STORE.md`: signer store layout, ownership, generational commit and recovery, key and key type lifecycle, and backup and restore
- `docs/ARCH_POLICY.md`: policy verdict model and rule inventory, the `aplane.policy.v1` document format, and storage and acceptance
- `docs/ARCH_SIGNING.md`: transaction signing flow and the HTTP API contract (wire shapes, status codes, `/sign/cancel`, error model, SDK contracts)
- `docs/ARCH_ADMIN.md`: admin protocol contract (message catalog, payloads, writable settings) and the apadmin TUI
- `docs/ARCH_SECURITY.md`: authentication, SSH transport, client enrollment, audit log, and the product authorization model
- `docs/ARCH_CRYPTO.md`: cryptographic design
- `docs/ARCH_KEYTYPES.md`: key type dimensions and resolution axes, key type identifiers, and LogicSig providers
- `docs/ARCH_COSIGNED.md`: cosigned signing and cosigner nodes, and the Corridor v2 profile
- `docs/ARCH_BOUNDED_DSA.md`: bounded DSA contracts, effect inventory, and canonical encodings
- `docs/ARCH_NETWORKS.md`: network context tokens, genesis-hash mapping, and network-scoped policy behavior
- `docs/ARCH_SHELL.md`: client side: engine, REPL and parsing contracts, app interaction, the MCP surface, and the deployment client `apdeploy`
- `docs/ARCH_PLUGINS.md`: plugin system architecture

Before generating or modifying key types or LogicSig templates, also read:

- `docs/AGENTS_KEYTYPES.md`: agent-specific checklist for safe key type and LogicSig template work
- `docs/DEV_KEYTYPES.md`: canonical developer guide for key type categories, registries, YAML schema, and tests
- `docs/USER_LOGICSIG_GUIDELINES.md`: security and design guide for LogicSig TEAL policies, with a review checklist and bundled-template inventory

Use `AGENTS.md` as the short operational guide and the engineering docs as the authoritative detailed reference.

## Project Structure & Module Organization
APlane is the overarching Project name. Its goal is to provide an ops substrate that puts safety first.
Signer is one of the two major components; it holds keys and signs transactions.
Apshell is the other major component; it provides a shell-like interface to generate and submit transactions to the network.

### Terminology: aplane key vs DSA private key
In aplane an unqualified "key" is an account's key file (record), and a generic
LogicSig account is a key in that sense. Write "aplane key" for the key file and
"DSA private key" for signature-algorithm key material; never call a held record
"keyless", "not a key", or "foreign" (foreign means the signer holds no aplane key
for the address).

### Binaries (`cmd/`)
- `cmd/apshell/`: Interactive shell, scripting environment, plugin host, and MCP surface
- `cmd/apsigner/`: Thin signing-daemon entrypoint for flags and provider registration; `internal/signerapp/daemon` owns the HTTP/IPC/SSH runtime
- `cmd/apadmin/`: TUI and batch admin client over local IPC; owns all general
  live administration plus explicit offline policy rescue workflows
- `cmd/apconsole/`: Secure-machine console wrapper for apshell/apadmin/apsigner panes
- `cmd/apapprover/`: Approval-only admin client over IPC
- `cmd/apstore/`: Stopped-daemon initialize/policy/verify/rebuild operations,
  offline generation pruning, template record repair and key inventory, and
  permission audit/migration; it has no live admin transport
- `cmd/appass/`: Passphrase auto-unlock setup TUI
- `cmd/appass-file/`: Dev-only plaintext passphrase helper (insecure)
- `cmd/appass-systemd-creds/`: Production passphrase helper using systemd-creds (TPM2/host key)
- `cmd/approbe/`: Installer/helper liveness probe and canonical signer IPC-path resolver
- `cmd/appolicy/`: Offline policy file tools: check, format, explain, try, and test (saved cases); files only, never a node or store
- `cmd/apdeploy/`: Deployment client that builds signer and cosigner networks from
  empty nodes, which are apshell's endpoints: its credential directory, enrollment, node status, its
  own changes, a deployment file's plan, apply and status, and the network
  language (`.net` files) that writes one.
  It reaches a node only over SSH with its own key enrolled in the agent role;
  never an admin, no IPC or admin protocol
- `cmd/aplocalnet/`: LocalNet setup TUI/CLI for algod reachability, client/signer network config, plugin activation, and KMD plugin environment
- `cmd/configdoc/`: Documentation generator for configuration
- `cmd/applugin-checksum/`: Checksum generator for plugins

### Core Internal Areas
- `internal/engine/`: Client-side business logic and transaction orchestration
- `internal/apdeployapp/`: apdeploy's workflows (credentials, nodes, enrollment, status, changes, plan, apply, deployment status) with typed requests and results, and the MCP tool table over them
- `internal/deployment/`: The deployment file (`aplane.deployment.v1`): strict parse, validation, references, generation order and resolved form; bytes in, values out
- `internal/netlang/`: The network language (`.net` files): parser, compiler to a deployment file and its policies, and the description `apdeploy show` prints; text and names in, values out
- `internal/clientstate/`: Cache-backed client mutation and display state
- `internal/engine/connect/`: Signer connection state, tunnel lifecycle, and signer-facing HTTP
- `internal/appresult/`: Shared structured results and MCP projection
- `internal/signerapp/`: Signer runtime, approval, identity, signing, and template lifecycle
- `internal/keystore/`, `internal/keys/`, `internal/crypto/`: Keystore storage, key scanning, encryption, passphrase handling
- `internal/signing/`, `internal/lsigprovider/`, `lsig/`: Native signing and LogicSig provider registries/families
- `internal/sigconstruction/`: Client-safe catalog of signature constructions: primitives, layouts, public key parsing, and verification rendering
- `internal/protocol/`: IPC admin message catalog and envelope definitions
- `internal/adminproto/`: Transport-neutral admin request/result types and framed connections
- `internal/signerapp/adminserver/`: Server-side admin sessions, dispatch, and handlers
- `internal/transport/`: Admin client transport and request/response dispatch
- `internal/plugin/`: Plugin discovery, manifest, lifecycle, and JSON-RPC protocol
- `internal/scripting/`, `internal/jsapi/`: Goja runtime and JavaScript bindings
- `internal/sshtunnel/`: SSH tunnel server/client
- `internal/config/`: Client and server configuration loading/validation
- `internal/clientlog/`: Client logging pipeline; see "Client Output and Logging" in `docs/ARCH_SHELL.md`

For a current ownership map and source-of-truth files, prefer `docs/ARCH_OVERVIEW.md` over this summary.

### Cryptographic Modules (`lsig/`)
- `lsig/falcon1024/`: Falcon-1024 post-quantum signature implementation
  - `family/`: Family constants and metadata
  - `v1/`: Versioned standard implementation
  - `keygen/`: Key generation
  - `signerops/`: Signer-side signing operations
  - `signerreg/`: Signer registration
- `lsig/ed25519/`: Ed25519 LogicSig DSA family (base key type `aplane.ed25519.v1`)
- `lsig/slhdsa128s/`: SLH-DSA-SHA2-128s (FIPS 205) LogicSig DSA family (`aplane.slhdsa128s.v2`, which signs once per group, and `aplane.slhdsa128s.v1`, deprecated for new accounts): a plain host only, not a template composition base; no mnemonic, key from crypto/rand; hedged signing, run twice and verified before release
- `lsig/leansphincsbeta/`: leanSPHINCS over Keccak-256 LogicSig DSA family (`aplane.leansphincs-beta.v2`, which signs once per group, and `aplane.leansphincs-beta.v1`, deprecated for new accounts), an opt-in beta pinned to leanVM `daa95928`: a plain host only, not a template composition base; no mnemonic, key from crypto/rand; hedged signing, run twice and verified before release; primitive in `internal/crypto/leansphincs`
- `lsig/plainhost/`: The plain host: wraps `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2` and `aplane.leansphincs-beta.v1`/`.v2` with the overlay arrangements (`plain1`: an optional cosigner and rekey-to list, no host rules) and the bounds (`bounded2` shapes: transfer kinds, recipient list or limits only, beside the overlays; `bounded3` shapes add key registrations and two optional fee ceilings, and are what the presets make), under each base's opcode ceiling and default fee ceiling (`plainhost.Base`); the family-neutral boundary file grammar, presets, and receipt are in `internal/boundary/`
- `lsig/composeddsa/`: Runtime-compiled LogicSig composer for DSA-based schemes (bounded and plain hosts, overlays, composed templates)
- `lsig/dsafamily/`: Shared DSA family registration descriptors and key generator
- `lsig/generictemplate/`: YAML-backed provider for generic LogicSigs

### Other Directories
- `docs/`: Architecture and usage documentation
- SDKs live in the separate [`aplane-algo/aplanesdk`](https://github.com/aplane-algo/aplanesdk) repo (Go, TypeScript, Python). They cover spender clients: signing and account inventory. This repo owns the HTTP DTOs in `pkg/signerapi/` and the contract fixtures in `test/contracts/signerapi/` that the SDK repo mirrors. The agent-only routes are not in the SDKs; their fixtures and error codes are in `test/contracts/agentapi/`, tested here only.
- `test/integration/`: Integration tests with test harness
- `examples/`: JavaScript scripts and external plugin examples
- `analysis/`: Security analysis tools (keyzero, keylog, insecurerand, seedphrase)
- `docker/`: Docker playground configuration
- `resources/`: TEAL programs and other resources
- `temp/`: Untracked directory for temporary files

## Build, Test, and Development Commands

### Building
```bash
make all              # Build everything
make apshell           # Build apshell
make apsigner         # Build signing server
make apadmin       # Build admin TUI
make apstore       # Build offline bootstrap/rescue tool
```

### Cross-Compilation (ARM64)
```bash
make bin-arm64        # Build all binaries for ARM64
make bin-amd64        # Build all binaries for AMD64
```

### Testing
```bash
make test             # Run unit tests (excludes integration)
make unit-test        # Run unit tests only
make integration-test # Run integration tests (requires .env.test)
go test ./...         # Direct test invocation
go test -race ./...   # With race detector
```

### Security Analysis
```bash
make security-analysis    # Run all security analyzers
make analyze-keyzero      # Check key material zeroing
make analyze-keylog       # Check for keys in logs
make analyze-insecurerand # Check for insecure random
make analyze-seedphrase   # Check for BIP-39 seed phrases in files
make analyze-keyfiles     # Check that no aplane key file (*.key) is tracked
```

### Client Logging
Client packages report diagnostics through `log/slog`, getting the logger at call
time, and hosts decide where they go. Results, prompts, and progress keep their own
paths. See "Client Output and Logging" in `docs/ARCH_SHELL.md`.
```bash
make logging-reach-check  # Prove binaries without a handler can't log (CI-only)
```

### Static Analysis
```bash
go vet ./...              # Go vet
staticcheck ./...         # Staticcheck
golangci-lint run ./...   # Golangci-lint
~/go/bin/gosec ./...      # Security scanner
```

### Example Plugins
```bash
make install-example-plugins  # Install npm dependencies for example plugins
make build-example-plugins    # Rebuild example plugins that have TS build outputs
make check-example-plugins    # Check if example plugin build outputs are stale
make applugin-checksums         # Generate checksums.sha256 for all example plugins
```

## CLI Conventions

### apshell Commands
- Interactive REPL with command history
- Requires data directory: `-d <path>` or `APCLIENT_DATA` env var
- Config file: `<data_dir>/config.yaml`
- Commands: `connect`, `network`, `balance`, `send`, `keyreg`, `sign`, `run`, `help`
- JavaScript scripting via `js script.js`
- Tab completion for addresses, commands, assets
- For the broader command and MCP surface, prefer `docs/ARCH_OVERVIEW.md` and `docs/ARCH_SHELL.md`

### apsigner
- Starts signing server with HTTP REST API and IPC interface
- Requires data directory: `-d <path>` or `APSIGNER_DATA` env var
- Config file: `<data_dir>/config.yaml`
- Endpoints: see `docs/ARCH_SIGNING.md` for the current HTTP surface
- Authentication: the client's enrolled SSH key; API channels arrive through the SSH server with that identity, the loopback port answers only `/health`

### apadmin
- TUI for key management and apsigner control
- Commands: `generate`, `import`, `export`, `delete`, `list`, `unlock`
- IPC authentication via passphrase

### Exit Codes
- `0`: Success
- `1`: Operation failed / signature invalid
- `2`: Usage error / configuration error

## Coding Style & Naming Conventions

### Formatting
- Use `gofmt -s -w .` (required)
- Tabs for indentation (Go default)
- Line length: ~100-120 chars preferred

### Naming
- Exported: `PascalCase` (e.g., `SigningProvider`, `KeyStore`)
- Unexported: `camelCase` (e.g., `loadKey`, `validateToken`)
- Interfaces: noun or noun phrase (e.g., `Authenticator`, `KeyStore`)
- Test files: `*_test.go`

### Error Handling
- Return `error`; avoid `panic` in library code
- Wrap errors with context: `fmt.Errorf("failed to load key: %w", err)`
- Use sentinel errors for expected conditions: `ErrKeyNotFound`, `ErrInvalidPassphrase`
- Cryptographic failures (e.g., `crypto/rand` failure) may panic as they indicate system issues

### Package Separation
- CLI concerns: `cmd/*/`
- Shell application workflows: `internal/apshellapp/`
- Business logic: `internal/engine/`
- Cryptographic primitives: `internal/crypto/`, `lsig/`
- Interfaces: `internal/auth/`, `internal/keystore/`, `internal/signing/`
- Avoid catch-all utility packages; keep helpers in owning packages or focused packages such as `internal/fsutil/` and `internal/storepaths/`

### Apshell Boundary Rule
- `cmd/apshell` is adapter-only: parse input, handle REPL/UI prompts, manage MCP/plugin/runtime wiring, and render results.
- Do not add new shell business logic or command workflow decisions to `cmd/apshell`.
- `internal/apshellapp` owns shell command workflows and shell-facing use-cases.
- New shell features should land in `internal/apshellapp` with typed request/result APIs and behavior tests in `internal/apshellapp`.
- `internal/engine` owns reusable client/runtime mechanics and lower-level transaction operations, not shell command semantics.
- `cmd/apshell` should call `internal/apshellapp` for command behavior rather than reaching into behavior-owning `internal/engine` APIs directly.

### Interface Design
- Keep interfaces small and focused
- Define interfaces where they're used, not where implemented
- Use compile-time checks: `var _ Interface = (*Implementation)(nil)`

### Keeping Code Lean
- **No compatibility code.** There are no external users. When a format, API
  or behaviour changes, change every caller and delete the old path: no shims,
  deprecated aliases, fallbacks or legacy readers.
- **Delete what nothing uses.** Remove code when its last production caller
  goes, along with the tests that only kept it alive. Code reached only from
  tests is dead.
- **No unused generality.** Add an option, interface, registry or parameter
  only once a second real caller needs it.
- **No thin wrappers.** A function that only forwards its arguments gets
  inlined; call the real one.
- **One flow per outcome.** If two paths reach the same result, keep one.
- **Decide outcomes in types.** Use typed errors, sentinels or result values
  that callers can test, never message text.
- **Check once.** A guard belongs where its owner enforces it, so don't repeat
  a check the callee already makes. A deliberately layered guard says so in a
  comment.
- **Comments say why.** Don't narrate what the next line does.
- **Split complex functions.** gocognit (60) and nestif (8) are enforced.
  Split a function that goes over rather than adding a `nolint`.

## Testing Guidelines

### Framework
- Go `testing` package
- Table-driven tests where appropriate
- Test files: `*_test.go` alongside source

### Test Types
- Unit tests: Test individual functions/methods
- Integration tests: In `test/integration/`, require `.env.test` with credentials
- Run integration tests: `INTEGRATION=1 go test ./test/integration/...`

### Coverage
- Focus on critical paths: crypto, signing, authentication
- Include negative cases and error conditions
- Use `go test -cover ./...` to check coverage

### Mocking
- Use interfaces for dependencies to enable mocking
- Example: `Authenticator` interface allows mock auth in tests

### Formal Models
TLA+ models in `docs/formal/` transcribe security-critical guards from the
code. `docs/FORMAL_TRACEABILITY.md` maps each property to its code and test
anchors; `docs/FORMALIZATION_ROADMAP.md` holds the inventory and the working
rules for changing a model. CI's `make formal-test` checks only the specs
against their recorded metrics and cannot see the code drift away from them,
so a PR that changes modeled code keeps the correspondence itself.

The group program (the spec's `perSenderGroup` scheme; `perTxn` is
per-transaction signing) is specified, with a Lean proof of its soundness, in
[sender-group-sig](https://github.com/makman568/sender-group-sig), at
the protocol version and commit `internal/groupauth/spec_vectors_test.go`
pins. CI runs the rendered program against the spec's conformance vectors. A
change to the program goes to the spec first, as a new protocol version; then
copy in its new vectors and update the test's version, commit and hash. The
spec's *approved* is aplane's *judged by every gate under the key*.

| Code | Model |
|---|---|
| `internal/signerapp/approval/` | `approval_coordinator.tla`, `approval_composition.tla` |
| `internal/signerapp/daemon/ipc.go`, `internal/signerapp/adminserver/session.go`, `displacement.go` | `session_ownership.tla` |
| `internal/genstore/` (commit, root commit, reconcile, quarantine), `internal/storepass/rotate.go`, `internal/crypto/store_root.go`, `internal/signerapp/templaterepair/repair.go`, `internal/signerapp/policycmd/rescue.go`, `internal/signerapp/storevalidate/validate.go` | `store_root_commit.tla` |
| store-commit callers (`internal/signerapp/admin/`, `backupadmin/`, `templaterepair/`, `policycmd/`), `internal/signerapp/productruntime/view.go` (`FollowCommit`, `Reconcile`, `reloadView`, the recovery view), `internal/signerapp/startup/product_build.go` (`Build`), `internal/keystore/file.go`, `internal/signerapp/keyadmin/source_tokens.go` (`changeSourceTokens`), `daemon/admin_services.go`, what a restore or rollback gives to agents: `internal/backup/restore_delegation.go`, `internal/adminproto/delegation.go`, `internal/signerapp/backupadmin/rollback_generation.go` (`rollbackDelegations`), `direct_restore.go` (`delegationUnsaved`: refused while `agent_changes` is unsaved, after the digest), `direct_rollback.go`, `internal/signerapp/productruntime/runtime.go` (`CommittedFingerprints`), `internal/signerapp/daemon/run.go` (registries load before the admin listener), `internal/signerapp/enrollment/service.go` (`Approve` under the store mutation lock), `internal/signerapp/admin/service.go` (the `agent_changes` update), what an agent's enrollment approval gives it, the `agent_changes` mode with any keys: `internal/signerapp/enrollment/given.go` (`givesLocked`, `GivenFromSnapshot`, `gives.digest`: a digest for every agent, none for a client; `givesLocked` refuses an agent while `agent_changes` is unsaved), `internal/adminproto/delegation.go` (`ModeAndKeysDigest`: over the mode and an empty list for an agent given no key), `internal/signerapp/daemon/enrollment_service.go` (`listingFor`) | `recovery_binding.tla` |
| `internal/signerapp/enrollqueue/`, `enrollment/service.go` (request, approve, reject, import, revoke), `productruntime/runtime.go` (each role's registry and the queue: publication, the overlap check, `LoadRegistries`) | `enrollment_queue.tla` |
| `internal/sshtunnel/server.go` (`handlePublicKeyAuth`: the role bound at the handshake; `handleConnection`: `stillEnrolledAs` before tracking, the flag set at unregistration; `RevokeConnectionsForFingerprint`, `RevokeAllConnections`), `internal/signerapp/enrollment/service.go` (`Revoke`, `RevokeAll`, `endConnections`), `internal/signerapp/productruntime/runtime.go` (`RevokeAuthorizedKey`, `RevokeAllAuthorizedKeys`, `EnrolledRole`), `internal/signerapp/daemon/product_authenticator.go` (`Authenticate`), `internal/signerapp/keyadmin/service.go` (`lockAdmittedMutation`), `internal/signerapp/admin/changes.go` (`admitAgentLocked`), `internal/auth/roles.go` (`Revocation`) | `connection_revocation.tla` |
| `internal/signerapp/changequeue/`, `internal/signerapp/admin/changes.go` (`fileChangeLocked`, `filePolicyChangeLocked`, `fileAssetChange`, `fileReferenceChange`, `checkReferenceProposal`, `replayFilingLocked`, `admitAgentLocked`, `markStale`, `nodeBase`, `referenceLibrary.moved`, under `agent_changes` direct `filingModeLocked`, `fileJudgedLocked`, `judgeReferenceLocked`), `changes_direct.go` (`applyDirectLocked`: the judged filing filed already reserved in one publish, `Queue.FileDirect`, the budget charged before it and refunded when nothing is filed; `failReservedLocked`; `directResult`), `changes_approve.go` (`approveChangeLocked`, `checkChangeBaseLocked`, `assetBaseLocked`, `referenceBaseLocked`, `referenceReadyLocked`, `resolveApplyingLocked`, `reserveLocked`, `applyReservedLocked`, `commitChangeLocked`, `commitReferenceChangeLocked`, `referenceOutcome`, `refusedBeforeCommit`, `releaseLocked`, `finishApprovalLocked`, `lineageOutcome`, `operationFor`, `ResolveApplyingChanges`, `RetireUnenrolledChangesLocked`), `asaset.go` (`AddASA`, `RemoveASA`, `mutateASASetLocked`, `addASAEntry`), `cosigner_refs.go` (`ImportCosignerReference`, `RemoveCosignerReference`, `referenceNameHeldLocked`: resolution, then the hold), `internal/signerapp/productruntime/changes.go` (`UpdateChanges`, `ensureChangesDurableLocked`, `ReferenceNameHeld`, `LoadChangeQueue`: the directory's sync after the load), `internal/genstore/operation.go` (`FindOperation`), `internal/signerapp/daemon/admin_services.go` (`reconcileGenerationsLocked`: resolution after the root's sync), `run.go` (`loadChangeQueue`: reference resolution after `LoadChangeQueue`, before the unlock and the admin listener), `internal/cosigner/cosignerrefs/cosignerrefs.go` (`Import`, `Remove`, `putRecord`), `internal/signerapp/adminserver/handlers.go` (`HandleImportCosignerReference`, `HandleRemoveCosignerReference`: `requireUnlockedRuntime`), `internal/signerapp/enrollment/service.go` (`Approve`: retirement before enrollment; `endConnections`: retirement under the lock), `internal/signerapp/admin/service.go` (`updateAdminSettingLocked`: the `agent_changes` update under the store mutation lock) | `change_queue.tla` |
| `internal/signerapp/signing/host_cosigner.go`, `component_assemble.go` (passthrough), `component.go` (`prepareComponentSigning`: the cosigner's coverage), `internal/engine/cosigned/submit.go` | `bounded_cosigner.tla` |
| `internal/engine/plugin_*.go`, `internal/apshellcli/external_plugins.go`, `plugin_group_review.go`, `internal/apshellapp/submission.go`, `internal/engine/accounts.go` (`CurrentKeys`, `RekeyTargetsFromKeys`) | `plugin_signing.tla` |
| `internal/signerapp/signing/planner.go`, `execution.go`, `service.go`, `gate.go`, `group_auth.go`, `internal/signerapp/policyeval/`, `pkg/signerapi/` | `sign_boundary.tla`, `policy_precedence.tla`, `composition.tla` |
| `internal/signerapp/signing/rotating_release.go`, `rotating_flow.go` (leaf choice), `rotating_tables.go`, `internal/signerapp/daemon/stage_table_worker.go`, `internal/signerapp/audit/rotating.go`, `rotating_carry.go` | `rotating_leaf_release.tla` |
| `internal/signerapp/productruntime/runtime.go` (`KeyUseContext`, `drainKeyUsers`, `performLockCleanup`, `Unlock`, `unlockHeld`, `answerFromSession`), `internal/signerapp/productruntime/view.go` (`buildOpened`, `publishUnlock`, `unlockBuildFailed`, `unlockIntoRecovery`), `internal/signerapp/runtime/runtime.go` (`Lock`, `BeginMaintenance`, `SetRecovery`, `BeginAttempt`, `PublishUnlocked`, `EnterRecovery`), `internal/signerapp/signing/rotating_flow.go` (key use, `releaseRefused`), `rotating_session.go`, `internal/signerapp/signing/service.go` (`openKeyUse`, `keyUseRefused`, `signGroupWithPlanContext`, `signComponentWithContext`, `AssembleWithContext`), `execution.go` (`executeGroupSigning`), `host_cosigner.go`, `component_sign.go`, `component_assemble.go`, `external_checks.go` (key use around the lookups), `internal/signerapp/daemon/signing_service.go`, `internal/signerapp/keyadmin/export.go`, `internal/signerapp/productruntime/view.go` (`EnterRecovery`, `reloadViewLocked`, `enterRecoveryViewLocked`: the entry into recovery and the end of key uses; `afterReload`: the recovery hook's `IsRecovery()` gate), `internal/signerapp/daemon/admin_services.go` (`UnlockIdentity`, `reconcileReloadAndPromote`), `run.go` (`unlockAtStartup` before `startIPCServer`), `internal/signerapp/storeadmin/service.go` (maintenance republish under the store lock) | `key_use_lock.tla` |
| `internal/signerapp/admin/service.go` (`updateAdminSettingLocked`, `parseAdminSetting`, `restricts`, `recordSettingIntentDurable`), `internal/signerapp/productruntime/config.go` (`SetUnsaved`, `IsUnsaved`) | `setting_publish.tla` |
| `internal/signerapp/signing/planner.go` (`validateGroupBeforePolicy`, `validateNetworkParams`, `finalizeGroup`), `group_auth.go` (`planGroupAuthorization`), `frozen_component.go` (`ValidateFrozenComponentContext`), `invariant_gate.go`, `rotating_gate.go`, `cosigner_policy.go` (`runCosignerGates`), `external_checks.go` (`runExternalChecks`), `gate.go` (`runApprovalGates`) | `signer_invariants.tla` |
| `internal/signerapp/signing/gate.go` (`judgedAuthorizers`), `follower_mask.go` (`approvedFollowerMask`, `approvedFollowerMasks`, `checkFollowerMask`), `cosigner_policy.go` (`judgedByAll`, `cosignerMessages`, `bindCosignerMessages`), `external_checks.go` (`runExternalChecks`: the positions it reports judging) | `group_coverage.tla` |
| `internal/groupauth/groupauth.go` (`VerifyTEAL`, `MaxGroupSize`), `lsig/composeddsa/composer.go` (`GenerateTEAL`: the signature check before the host's rules), `internal/signerapp/signing/follower_mask.go`, the group ID on every larger group: `planner.go` (`finalizeGroup`, `verifyClaimedGroupID`), `internal/cosigner/canonical/canonical.go` (`ValidateGroupConsistency`), and what a spending key signs: `execution.go` (`signCryptoKey`), `host_cosigner.go` (`signBaseComponents`, `hostAssemblyReceiptMessage`) | the `sender-group-sig` spec and its Lean proof, through `internal/groupauth/spec_vectors_test.go` |

When a PR touches these paths:
- Renaming, moving, or deleting a function or test: grep
  `FORMAL_TRACEABILITY.md` and the `FORMAL_TLA_*_MODEL.md` companions for it
  and update the anchor in the same PR.
- Changing the order or presence of a guard a spec transcribes (check order,
  recovery before lock release, fail-all triggers, verdict precedence,
  publication order): update the spec, its prose companion, and the
  traceability row in the same PR, run `make formal-test` (and
  `make formal-test-deep` where the model has a deep config), and follow the
  roadmap's working rules for metrics and negative controls. Never weaken a
  spec to make a check pass; if the code no longer implements a guard, say so
  in the PR and ask.
- Adding a new path that performs a modeled transition (a new store-commit
  caller, session exit, approval outcome, plugin group mode, sign-request
  mode, or durable store-root/generation transition): add it to the
  traceability row and the companion's list of what the action stands for.
  If no model covers it, name it in the PR description as a model-extension
  candidate.
- Handler additions, UI work, and refactors that keep every guard in place
  need only the anchor check.

The periodic drift review recorded in the roadmap is a backstop for what
slips through, not the process.

## Security Guidelines

### Key Material
- Reading a running signer's memory is outside the threat model. What is
  defended is the process boundary: memory is locked against swap
  (`mlockall()`) and core dumps are disabled. See "Process Memory Threat
  Model" in `docs/ARCH_SECURITY.md`.
- Hold secrets in buffers aplane owns: `[]byte`, `protocol.SensitiveBytes`,
  or `internal/secretbuf` for input that grows. Zero them on every exit path
  with `crypto.ZeroBytes(data)`, refusals and early returns included.
- Do not turn a secret into a string to call a function aplane owns; give the
  function a bytes parameter.
- Zeroing is defence in depth, not a guarantee. Do not write a parser or
  encoder only to avoid a copy a library makes. List the copy under "Residual
  Copies" in `docs/ARCH_SECURITY.md` instead.
- Never log key material or passphrases

### Authentication
- HTTP: connection identity from the enrolled SSH key that opened the tunnel (no header credential)
- IPC: Passphrase verified against Argon2id-derived master key
- See `docs/ARCH_SECURITY.md` for the authentication, security, and authorization architecture

### Cryptography
- Use `crypto/rand` for random bytes (never `math/rand`)
- AES-256-GCM for encryption
- Argon2id for key derivation (memory-hard, GPU-resistant)
- Falcon-1024 for post-quantum signatures

### Managed Credential File Format
Managed credential files (`.key` account authority and `.cos` cosigner witness
authority) use the same layered versioning:
- `envelope_version`: Encryption envelope format (AES-GCM parameters, salt/nonce encoding)
- `format_version`: Decrypted payload schema (key fields, structure); 1 for every category
- `signing_metadata_version` (LogicSig keys only): durable LogicSig signing-metadata schema; `1` on every LogicSig key

This allows independent evolution of the encryption envelope, the payload schema, and LogicSig signing metadata.

### Input Validation
- Validate all user input
- Use hex decoding with error checking
- Verify transaction bytes match claimed transaction ID (anti-blind-signing)

## Commit & Pull Request Guidelines

### Commits
- Concise, imperative subject lines (e.g., "Add KeyStore interface")
- Keep changes focused and atomic
- Do not include AI attribution in commit messages

### Pull Requests
- Clear description of changes and rationale
- Include tests for new functionality
- Update documentation if behavior changes
- Ensure all tests pass: `make test`
- Run static analysis before submitting

### Before Committing
```bash
go build ./...        # Ensure it compiles
go test ./...         # Run tests
go vet ./...          # Check for issues
gofmt -s -w .         # Format code
```

## Configuration Files

### Key Files
- `identities/default/.ssh/authorized_keys`: daemon-owned registry of enrolled client SSH keys (mode 0600)
- `identities/default/store-root.enc`: The sole authenticated key-authority and generation-selection record
- `identities/default/.keystore`: Static layout marker (version 6, store-root/v1)
- `identities/default/generations/<gen-id>/keys/*.key`: Encrypted account-authority records (mode 0600)
- `identities/default/generations/<gen-id>/keys/*.cos`: Encrypted cosigner witness credentials (mode 0600)
- `config.yaml`: Process-global server configuration
- `identities/default/config.yaml`: Product runtime settings
- `identities/default/unlock.yaml`: Product passphrase-helper configuration
- `identities/default/generations/<gen-id>/default.json` (node default) and `policies/<selector>.json` (per-key, on both node roles): `aplane.policy.v1` JSON policy documents, each with a `.hmac` sidecar
- `identities/default/generations/<gen-id>/asa_set.json`: Optional ASA set (`aplane.asa-set.v1`) with a `.hmac` sidecar; absent means the built-in assets only
- `identities/default/pending_changes.json`: The agents' change queue (filed policy changes and their receipts); outside the generation tree, never in a backup

See `docs/ARCH_STORE.md` for the full on-disk layout and `docs/ARCH_CONTRACTS.md` for where each compatibility contract lives.

### Environment Variables
- `APCLIENT_DATA`: Data directory for apshell (config, plugins) and apdeploy, which share its endpoints and pinned host keys; apdeploy's own SSH key is in `apdeploy/`
- `APSIGNER_DATA`: Data directory for apsigner (config, keys, IPC socket)
- `TEST_PASSPHRASE`: Passphrase for testing (auto-unlocks apsigner)
- `TEST_FUNDING_MNEMONIC`: Funding account for integration tests
- `DISABLE_MEMORY_LOCK`: Skip memory locking (for testing)
- `INTEGRATION`: Enable integration tests

## Documentation

### Architecture Docs (`docs/`)
- `ARCH_OVERVIEW.md`: System overview, components, ownership map, runtime model, architectural seams, and source-of-truth files
- `ARCH_CONTRACTS.md`: Index of compatibility-bearing contracts and where each lives, plus the compatibility scope and configuration contracts
- `ARCH_DATA_MODEL.md`: System-wide durable, runtime, wire, and cache data model, with its catalog
- `ARCH_STORE.md`: Signer store layout, ownership, generational commit and recovery, key and key type lifecycle, and backup and restore
- `ARCH_POLICY.md`: Policy verdict model and rule inventory, the `aplane.policy.v1` document format, and storage and acceptance
- `ARCH_SIGNING.md`: Transaction signing flow and the HTTP API contract (wire shapes, status codes, `/sign/cancel`, error model, SDK contracts)
- `ARCH_ADMIN.md`: Admin protocol contract (message catalog, payloads, writable settings) and the apadmin TUI
- `ARCH_SECURITY.md`: Authentication, SSH transport, client enrollment, audit log, and the product authorization model
- `ARCH_CRYPTO.md`: Cryptographic design
- `ARCH_KEYTYPES.md`: Key type dimensions and resolution axes, key type identifiers, and LogicSig providers
- `ARCH_COSIGNED.md`: Cosigned signing and cosigner nodes, and the Corridor v2 profile
- `ARCH_BOUNDED_DSA.md`: Bounded DSA contracts, effect inventory, and canonical encodings
- `ARCH_NETWORKS.md`: Network context tokens, genesis-hash mapping, and network-scoped policy behavior
- `ARCH_SHELL.md`: Client side: engine, REPL and parsing contracts, app interaction, the MCP surface, and the deployment client `apdeploy`
- `ARCH_PLUGINS.md`: Plugin system architecture

### User Docs
- `USER_INSTALL.md`: Installation and upgrade guide
- `USER_QUICKSTART.md`: Quickstart guide
- `USER_CONFIG.md`: Configuration guide
- `USER_CONFIG_REFERENCE.md`: Generated configuration reference
- `USER_POLICY.md`: Signer policy guide
- `USER_TRANSFER_ROUTING.md`: Transfer routing deep dive
- `USER_ZEROSIGNAL.md`: ZeroSignal, the bundled model provider for `ask`: enabling, funding, recovery and withdrawal
- `USER_STORE_MGMT.md`: Keystore management, backup, and restore guide
- `USER_COMMANDS.md`: Command reference
- `USER_KEYTYPES.md`: Key type and template management guide
- `USER_JSAPI.md`: JavaScript scripting API guide
- `USER_LOGGING.md`: Logging behavior and configuration
- `USER_LOGICSIG_GUIDELINES.md`: LogicSig security and design guide, review checklist, and bundled-template inventory
- `USER_APDEPLOY.md`: Building signer and cosigner networks with `apdeploy` by hand: setup and two walkthroughs

### Developer Docs
- `DEV_BUILD.md`: Build instructions
- `DEV_TESTING.md`: Test suite documentation
- `AGENTS_KEYTYPES.md`: Agent checklist for safe key type and LogicSig template work
- `DEV_KEYTYPES.md`: Unified guide for adding key types and LogicSig templates
- `DEV_GUIDELINES.md`: General development guidelines

### Transaction Docs
- `TXN_BALANCE_VERIFICATION.md`: Balance verification transactions
- `TXN_BYTES_HEX.md`: Transaction bytes hex format
- `FEE_HANDLING.md`: Fee ownership between client and signer, and group fee planning
- `TXN_MIXED_GROUPS.md`: Mixed transaction groups

## Plugin Development

### Plugins
- Standalone executables communicating via JSON-RPC over stdin/stdout
- Can be written in any language
- See `examples/external_plugins/` for the in-tree reference plugin (`echo-plugin`)
- Must implement plugin manifest and command handlers

### Network Handling
- Plugins must use execution context network, not initialization network
- See `docs/ARCH_PLUGINS.md` for best practices
