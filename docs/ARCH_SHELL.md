# Shell Architecture

> The client side of APlane: the `internal/engine` mechanics beneath `apshell`,
> the REPL surface, application interaction, the MCP surface, and the
> deployment client `apdeploy`.

Compatibility-bearing parts of this document are the
[parsing contracts](#parsing-contracts) and the
[MCP tool contract](#tool-surface); [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md)
indexes them.

This document does not define the signer HTTP API, the admin protocol, or the
signing flow; see [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract),
[ARCH_ADMIN.md](ARCH_ADMIN.md#admin-protocol-contract), and
[ARCH_SIGNING.md](ARCH_SIGNING.md).

## Contents

- [Overview](#overview)
- [Layering](#layering)
- [Design Philosophy](#design-philosophy)
- [Engine](#engine)
- [REPL Surface](#repl-surface)
- [App Interaction](#app-interaction)
- [MCP Surface](#mcp-surface)
- [Deployment Client (`apdeploy`)](#deployment-client-apdeploy)
- [Client Output and Logging](#client-output-and-logging)
- [Key Files](#key-files)
- [Related Documentation](#related-documentation)

## Overview

The Engine subsystem (`internal/engine/`) is the core business-operations layer
for APlane Shell. It sits beneath the shell application layer in
`internal/apshellapp`, which owns shell-facing command semantics and workflow
orchestration. The engine provides reusable transaction logic, cache-backed
runtime state, signer connectivity, and network operations that can be shared
across `apshell` REPL, MCP, scripting, and CLI one-shot flows. It is not the
backend for `apadmin` or `apapprover`, which talk to `apsigner` over the admin
protocol over local IPC.

`apshell` is the interactive shell for APlane. The REPL surface handles user
interaction (readline, tab completion, colored output) and delegates command
semantics to `internal/apshellapp` above `internal/engine`. The MCP surface
shares the same parsing and rendering pipeline but produces structured JSON
instead of terminal text; see [MCP Surface](#mcp-surface). The signer admin
TUI is a separate client over the admin protocol; see [ARCH_ADMIN.md](ARCH_ADMIN.md#signer-admin-tui).

## Layering

```
+-----------------------------------------------------------+
|                       apshell UI                          |
|   REPL (readline)            MCP server (stdio JSON-RPC)  |
+--------------------+--------------------------------------+
|     internal/shellrepl  +  internal/cmdspec  (parsing)    |
+-----------------------------------------------------------+
| internal/apshellcli (shared result + text/machine rendering) |
+-----------------------------------------------------------+
|     internal/addressbook  (alias / set / @signers / @all) |
+-----------------------------------------------------------+
|     internal/apshellapp   (shell command workflows)       |
+-----------------------------------------------------------+
|     internal/engine       (reusable client mechanics)     |
+-----------------------------------------------------------+
```

REPL-specific state remains in `REPLState`. Shell command workflows live in
`internal/apshellapp`. Lower-level client mechanics live in `internal/engine`
behind the app facade. The same `apshellapp` boundary is consumed by the MCP
server.

### Architecture Diagram

```
+-----------------------------------------------------------------------------+
|                              UI Layer                                       |
|                                                                             |
|   +--------------+    +--------------+    +--------------+                  |
|   |   CLI Mode   |    |  REPL Mode   |    |  JS / MCP    |                  |
|   |  (one-shot)  |    | (interactive)|    |  surfaces    |                  |
|   +------+-------+    +------+-------+    +------+-------+                  |
|          |                   |                   |                          |
|          |    +--------------+--------------+    |                          |
|          |    | internal/shellrepl/         |    |                          |
|          |    | + internal/cmdspec          |    |                          |
|          |    |   - ParseSendCommand()      |    |                          |
|          |    |   - ParseOptinCommand()     |    |                          |
|          |    |   - ParseRekeyCommand()     |    |                          |
|          |    |   - shared token/byte/addr  |    |                          |
|          |    |   - etc.                    |    |                          |
|          |    +--------------+--------------+    |                          |
|          |                   |                   |                          |
|          |    +--------------+--------------+    |                          |
|          |    |    Resolution Layer         |    |                          |
|          |    |  - Alias -> Address         |    |                          |
|          |    |  - @set -> [Addresses]      |    |                          |
|          |    |  - "1.5" -> 1500000         |    |                          |
|          |    |  - "USDC" -> 31566704       |    |                          |
|          |    +--------------+--------------+    |                          |
+----------------------------+------------------------------------------------+
                             |
                   +---------v---------+
                   |                   |
                   | internal/         |
                   | apshellapp        |
                   |                   |
                   | Shell command     |
                   | semantics         |
                   | orchestration     |
                   | result shaping    |
                   |                   |
                   +---------+---------+
                             |
                   +---------v---------+
                   |                   |
                   |  internal/engine  |
                   |                   |
                   |  Business Logic   |
                   |  - Transactions   |
                   |  - Balances       |
                   |  - Signing        |
                   |  - Connections    |
                   |  - Caches         |
                   |                   |
                   +---------+---------+
                             |
+----------------------------+------------------------------------------------+
|                            |      Foundation Layer                          |
|                            |                                                |
|   +-----------+    +-------v-------+    +-------------+                     |
|   |signing/   |    |    algo/      |    |   cache/   |                     |
|   |           |    |               |    |             |                     |
|   |Providers  |    | AlgodClient   |    |  Caches     |                     |
|   |KeyMaterial|    | Transactions  |    |  Resolvers  |                     |
|   +-----------+    +---------------+    +-------------+                     |
|                                                                             |
+-----------------------------------------------------------------------------+
```

## Design Philosophy

### Principle: Engine Separation from UI Concerns

Transaction preparation methods operate on:
- **Pre-resolved 58-character Algorand addresses** (not aliases like "alice")
- **Pre-resolved asset IDs** (uint64, not names like "USDC")
- **Amounts in base units** (uint64 microAlgos or base asset units)

The REPL/UI layer and `internal/apshellapp` are responsible for:
- Parsing user input
- Expanding sets ("@validators" -> ["ADDR1", "ADDR2", ...])
- Converting amounts ("1.5" ALGO -> 1500000 microAlgos)
- Formatting output for display
- Providing command history, tab completion, etc. The history is
  `~/.apshell_history`, owner-only (mode `0600`) whether readline or the
  apconsole shell pane writes it (`internal/apshellcli/history.go`); with the
  home directory unknown, history is off rather than written to the current
  directory

Shell ownership is layered:
- `internal/apshellcli` owns command registry, command adapters, REPL/session
  mechanics, MCP mode, plugin argument normalization, and shell rendering
- `internal/shellrepl` owns shell command tokenization and top-level
  transaction command grammar
- `internal/cmdspec` owns shared parsing and resolution helpers used by those
  command parsers

However, some convenience methods in the Engine do accept aliases and resolve them internally (e.g., `GetBalance()`, `BuildSigningContext()`). The Engine also owns alias, set, and signer caches. The boundary is partially clean: transaction preparation is alias-agnostic, but query and signing-context methods are not.

This separation ensures:
1. **Testability**: Engine logic can be unit tested without UI dependencies
2. **Reusability**: The same Engine powers `internal/apshellapp` across REPL, MCP, scripting, and CLI modes
3. **Consistency**: All `apshell` entrypoints behave identically for the same inputs
4. **Clarity**: Clear boundaries prevent mixing concerns

## Engine

This section covers `internal/engine/`, the reusable client mechanics beneath
`internal/apshellapp`.

### File Organization

```
internal/engine/
├── core.go                # Shared client infrastructure and runtime state
├── engine.go              # Engine facade embedding *Core, constructor, options
├── errors.go              # Sentinel errors (ErrNoAlgodClient, ErrNotConnected, etc.)
├── results.go             # Result types (StatusResult, BalanceResult, etc.)
├── accounts.go            # Account queries, balance checks, participation status
├── app_call.go            # Raw and ABI-backed app call preparation
├── app_deploy.go          # Application deployment
├── app_read.go            # App state reads (global, local, box)
├── asa.go                 # ASA-oriented engine entry points
├── assets.go              # ASA info, resolver-backed metadata access
├── atomic.go              # Atomic transaction group helpers
├── cache.go               # Alias and set management
├── connect/               # Signer HTTP requests and SSH tunnel lifecycle state
│   ├── client.go          # Signer client construction and request helpers
│   ├── lifecycle.go       # Connect/disconnect and tunnel lifecycle
│   ├── cosigner_endpoint.go # Cosigner endpoint connection helpers
│   ├── signing.go         # Signer-facing plan/sign requests
│   └── state.go           # Mutex-protected ConnectionState
├── connection.go          # Core-facing connection facade
├── consensus.go           # Algod consensus compatibility checks
├── cosigner_status.go     # Cosigner endpoint and account inventory status
├── group.go               # PreparedGroup, grouped preparation and execution
├── cosigned.go             # Cosigned package wiring and public re-exports
├── cosigned/               # Isolated cosigned-account client orchestration
│   ├── discovery.go       # Cosigner endpoint/key discovery
│   ├── inspect.go         # Setup-time cosigner endpoint inspection
│   ├── signer.go          # Narrow dependency surface and Signer type
│   ├── status.go          # Point-in-time route and connection observations
│   └── submit.go          # Cosigned and bounded-cosigner component signing, assembly, and submission
├── init.go                # Package initialization
├── keygen_params.go       # Key-generation parameter normalization
├── keymgmt.go             # Key management operations
├── keyreg.go              # Key registration (online/offline)
├── output_error.go        # Output/error formatting helpers for results
├── payment.go             # Payment preparation
├── plugin_pregrouped.go   # Pre-grouped plugin transaction submission
├── plugin_presign.go      # Plugin pre-sign planning flow (mixed managed/plugin groups)
├── plugin_signing.go      # Shared helpers for plugin transaction submission
├── plugin_transactions.go # Plugin transaction processing
├── rekey.go               # Rekey/unrekey operations
├── rotating.go            # Rotating-account queries and signer status lines
├── signer_cache.go        # Signer cache helpers and cosigned metadata access
├── signing.go             # SigningContext, auth address handling
├── status_sync.go         # /status keyset-revision synchronization
├── transaction.go         # Transaction submission and confirmation
├── txnwrite.go            # Transaction JSON file writing
└── *_test.go              # Unit tests
```

Shared ASA metadata and amount handling lives in `internal/asa`.
`internal/engine` consumes that package for:

- network-aware ASA reference resolution,
- metadata lookup through canonical built-ins, cache, and live sources,
- raw/display amount conversion boundaries,
- consistent operator-facing formatting.

`internal/asa/registry` owns built-in ASA metadata and explicit convenience
aliases. `internal/cache` is the persistence/fetch layer for cached ASA
metadata, while `internal/asa` is the preferred caller-facing API for
amount/ref handling. Current-network cached metadata is checked before
registry aliases so local cache entries can override convenience names; unknown
or ambiguous symbolic references fail instead of silently choosing an asset.

### Engine Structure

#### Core Infrastructure and Engine Facade

```go
// Core owns infrastructure shared by Engine domain operations.
type Core struct {
    *clientstate.State
    Connection *connect.ConnectionState
    // cache watcher, signer-cache synchronization, execution flags,
    // and cosigner endpoint configuration
}

// Engine is the application facade. Domain operations are methods on Engine
// and reach shared infrastructure through the embedded Core.
type Engine struct {
    *Core
}
```

`clientstate.State` owns the client data directory, selected network, algod
client, and client-side caches. `connect.ConnectionState` owns signer HTTP and
SSH tunnel lifecycle state. `Core` adds the client-data lock, cache watcher,
signer-cache synchronization, and shared address/signability/asset resolution.
Domain command operations such as payments, assets, apps, key management, and
cosigned signing remain methods on `Engine`.

Cosigned signing is intentionally isolated in `internal/engine/cosigned`. It does
not import `internal/engine`; the facade constructs a short-lived
`cosigned.Signer` from concrete connection/cache/algod dependencies plus a
narrow read-only signer-cache view. `cosigned.go` owns that wiring and re-exports
the discovery types and error sentinels used by existing engine callers. The
dependency and exported-surface boundaries are pinned by `test/arch`.

The same isolated package dispatches explicit inventory flow labels. For
`cosigned2` accounts, clients route by sender against cached
`host.cosigner.required_on`: a sender none of whose transactions needs the
cosigner (such as a `rekey_only` account's spend, or a Corridor listed rekey
alone) goes directly through `/sign`, while every transaction from a sender with
one in `required_on` (or missing cached `required_on`, failing closed) uses
`cosigned2` user-first bounded component release, cosigner-role component
signing, and bounded assembly, on a plain or bounded host. Each base component
names its path; the client asks the cosigner only for targets whose path is in
`required_on`, sends no cosigner request when no target needs one, and budgets
each cosigned position in a mixed group on its component's `lsig_resources`, what the signer planned for it. It rejects
unknown labels, `bounded-cosigner1` and the retired `cosigner1` and `bounded1`
among them. Accounts with the overlays but no online cosigner advertise no flow
and continue through ordinary signing. A `plain1` account has no fee ceiling:
the client caches each account's contract and checks a planned fee against a
`bounded2` account's `max_fee`, and against a `bounded3` account's ceiling for
the transaction's type, `keyreg_max_fee` for a key registration and `max_fee`
for any other, when the account has it.

Submission and confirmation diagnostics are returned on typed result values as
`Output` strings and structured warnings. Shell rendering lives in
`internal/apshellcli`, so `internal/engine` does not own a user-facing output
writer.

The Engine exposes resolver-backed ASA access through methods such as:

- `ASAResolver()`
- `ResolveASAReference(...)`
- `GetASAInfoWithContext(...)`

Callers use those entry points or `internal/asa` directly rather than reaching into `AsaCache` for reference resolution or display formatting.

#### Functional Options Pattern

A session's Engine comes from `NewInitializedEngine(network, cfg, dataDir)`,
which loads the client caches from the data directory. `NewEngine` builds one
from functional options, which tests use to set only the state they need:

```go
eng := engine.NewEngine("testnet",
    engine.WithDataDir(dataDir),
    engine.WithAlgodClient(client),
    engine.WithASACache(asaCache),
    engine.WithAliasCache(aliasCache),
    engine.WithSignerCache(signerCache),
    engine.WithAuthCache(authCache),
    engine.WithSetCache(setCache),
)
```

### Error Types

The Engine defines sentinel errors for common conditions:

```go
var (
    ErrNotConnected     = errors.New("not connected to Signer")
    ErrInvalidAddress   = errors.New("invalid address or alias")
    ErrInvalidAssetID   = errors.New("invalid asset ID")
    ErrNoSigningKey     = errors.New("no signing key available for address")
    ErrAlreadyConnected = errors.New("already connected")
    ErrInvalidNetwork   = errors.New("invalid network")
    ErrSimulationFailed = signing.ErrSimulationFailed
    ErrSignerLocked     = errors.New("signer is locked — unlock via apadmin before signing")
    ErrNoAlgodClient    = errors.New("algod client not configured")
    ErrAliasNotFound    = errors.New("alias not found")
    ErrSetNotFound      = errors.New("set not found")
)
```

These allow callers to handle specific error conditions:

```go
result, err := engine.SignAndSubmit(ctx, prep, true)
if errors.Is(err, engine.ErrNotConnected) {
    fmt.Println("Please connect to Signer first")
    return
}
```

### Result Types

The Engine returns structured result types rather than printing directly:

```go
// StatusResult holds data for the status command
type StatusResult struct {
    Network          string
    IsConnected      bool
    ConnectionTarget string
    SigningMode      string // "remote", "disconnected"
    WriteMode        bool
    ASACacheCount    int
    AliasCacheCount  int
    SetCacheCount    int
    SignerCacheCount int
}

// BalanceResult holds account balance information
type BalanceResult struct {
    Address     string
    Alias       string // empty if no alias
    AlgoBalance uint64 // microAlgos
    Assets      []AssetBalance
    AuthAddr    string // if rekeyed
    MinBalance  uint64
}

// AssetBalance represents a single ASA holding
type AssetBalance struct {
    AssetID   uint64
    Amount    uint64
    UnitName  string
    Decimals  uint64
    IsFrozen  bool
    IsOptedIn bool
}

// ConnectionResult holds a successful connection's outcome
type ConnectionResult struct {
    AlreadyConnected bool
    Target           string
    KeyCount         int
    Locked           bool
}

// ParticipationResult holds consensus participation status for an account
type ParticipationResult struct {
    Address           string
    IsOnline          bool
    VoteKey           string
    SelectionKey      string
    StateProofKey     string
    VoteFirstValid    uint64
    VoteLastValid     uint64
    VoteKeyDilution   uint64
    IncentiveEligible bool
}
```

### Transaction API

#### Parameter Types

All transaction methods receive strongly-typed parameter structs with pre-resolved addresses:

```go
// SendPaymentParams for ALGO payments
type SendPaymentParams struct {
    From       string // Resolved sender address (58-char)
    To         string // Resolved receiver address (58-char)
    Amount     uint64 // Amount in microAlgos
    Note       string
    Fee        uint64
    UseFlatFee bool
    Close      bool   // close the account to To
}

// SendASAParams for ASA transfers
type SendASAParams struct {
    From       string // Resolved sender address (58-char)
    To         string // Resolved receiver address (58-char)
    AssetID    uint64 // Resolved asset ID
    Amount     uint64 // Amount in base units
    Note       string
    Fee        uint64
    UseFlatFee bool
}

// OptInParams for ASA opt-in
type OptInParams struct {
    Account    string // Resolved address (58-char)
    AssetID    uint64
    Fee        uint64
    UseFlatFee bool
}

// KeyRegParams for key registration (online/offline)
type KeyRegParams struct {
    Account           string
    Mode              string // "online" or "offline"
    VoteKey           string
    SelectionKey      string
    StateProofKey     string
    VoteFirst         uint64
    VoteLast          uint64
    KeyDilution       uint64
    IncentiveEligible bool   // 2 ALGO fee unless already eligible; see below
}

// RekeyParams for rekeying accounts
type RekeyParams struct {
    From       string // Account to rekey
    To         string // New auth address
    Fee        uint64
    UseFlatFee bool
}

// CloseAccountParams for closing accounts
type CloseAccountParams struct {
    From       string // Account to close
    CloseTo    string // Recipient of remaining ALGO
    Fee        uint64
    UseFlatFee bool
}

// OptOutParams for ASA opt-out
type OptOutParams struct {
    Account    string
    AssetID    uint64
    CloseTo    string // Recipient of remaining balance
    Fee        uint64
    UseFlatFee bool
}

// AtomicPaymentParams for atomic group payments
type AtomicPaymentParams struct {
    From   string
    To     string
    Amount uint64
    Note   string
}

// AtomicASAParams for atomic group ASA transfers
type AtomicASAParams struct {
    From    string
    To      string
    AssetID uint64
    Amount  uint64
    Note    string
}
```

#### Prepare-Then-Submit Pattern

Transaction operations follow a two-phase pattern:

```go
// Phase 1: Prepare transaction (validate, build, check balances)
prep, balanceCheck, err := engine.PreparePayment(ctx, SendPaymentParams{
    From:   "ABC123...",  // Pre-resolved address
    To:     "DEF456...",  // Pre-resolved address
    Amount: 1000000,      // 1 ALGO in microAlgos
})

// UI can display balance warnings from balanceCheck
if !balanceCheck.SufficientFunds {
    fmt.Printf("Warning: Insufficient funds\n")
}

// Phase 2: Sign and submit, with the command's LogicSig arguments placed by
// sender (engine.LsigArgs{} for none), waiting for confirmation
result, err := engine.SignAndSubmit(ctx, prep, args, true)
```

#### LogicSig Arguments

A command's `arg:` words carry LogicSig arguments in two forms:
`arg:<name>=<value>` for every transaction the command builds, and
`arg:<account>:<name>=<value>` for the transactions sent by that account (an
address or an alias). The user-facing rules are in
[USER_COMMANDS.md](USER_COMMANDS.md#logicsig-arguments). Arguments are not a
preparation input: the `Prepare*` parameter structs carry none, and the submit
methods take them.

- `internal/cmdspec/lsigarg.go` parses a word into `cmdspec.LsigArg` (the
  target as written, the name, the decoded value) and refuses a malformed
  word, a name holding `:`, a set as the target, and a name repeated for a
  target written the same way. It cannot resolve aliases.
- `internal/apshellapp/lsig_args.go::resolveLsigArgs` is the one place a
  command's words are resolved, once per command, before anything is sent.
  It resolves each target with the command's address resolver, refuses a
  target that is not one of the accounts the command was asked to send from
  (a set expanded; a skipped sweep source still counts), and refuses, after
  resolution, a name given twice to one transaction: twice for one account,
  or both untargeted and for an account. It returns an `engine.LsigArgs`.
  For a plugin command it runs in `CheckPluginGroup`, against the senders of
  the first result's transactions, before the review; the check then refuses
  a presign-plan group in which an argument reaches a slot the plugin signs
  (`::refusePluginSignedLsigArgs`: the plugin's sign request has no field for
  them), and the group keeps the result.
- `engine.LsigArgs` (`internal/engine/lsig_args.go`) is the only way to hand
  the engine arguments: its fields are unexported, and it is made by
  `NewLsigArgs(untargeted, bySender)` or `UntargetedLsigArgs(m)`. The JS API's
  `lsigArgs` option is `UntargetedLsigArgs(m)`, and on an atomic payment
  `NewLsigArgs(nil, bySender)`, by the payment's sender. The engine places it
  by sender on every route:
  `signAndSubmitGroup` (single, atomic, prepared group, default plugin draft,
  and through it the rotating and cosigned routes) and
  `SignAndSubmitWithPluginSigners` set each position's map from
  `LsigArgs.For(sender)`; a presign-plan slot the plugin signs gets none.
  The engine judges nothing in it, except through the existing pre-sign
  check (`validateSubmitLsigArgs`; for a presign-plan group's managed slots,
  `checkManagedSlotsReady`), which compares each position's map with
  the declared arguments of the sender's effective signer in the signer
  cache, after `refreshSubmitSigningState`. A key the cache describes no
  arguments for passes; the signer judges every key, and refuses
  `lsig_args` for a native key.

Which names a key takes is never used to place an argument. A transaction
file (`sign`) carries none. Two transactions from one sender in one command
get the same arguments.

#### Key Registration Incentive Fee

`KeyRegParams.IncentiveEligible` asks for incentive eligibility, which a
registration gets by carrying a 2 ALGO fee. `PrepareKeyReg` refuses it on an
offline registration. When it is set, `PrepareKeyReg` reads the account's
eligibility from algod and sets the 2 ALGO fee only when the account is not
eligible yet: an eligible account keeps its eligibility at the ordinary fee.
A failed read refuses the registration. Without the request there is no read.
What the read found is `TransactionPrepResult.Incentive` (`AlreadyEligible`),
nil when nothing was requested. `apshellapp` copies it to
`KeyRegCommandResult` (`IncentiveRequested`, `AlreadyIncentiveEligible`); the
shell prints it after the submission, and the keyreg projection carries it as
`incentive_requested` and `already_incentive_eligible`. The command line and
JavaScript `keyreg()` both go through `PrepareKeyReg`. The read is algod's
current view, so two eligible registrations sent before the first confirms
each pay the fee.

#### Available Transaction Methods

| Method | Description |
|--------|-------------|
| `PreparePayment` | Prepare ALGO payment |
| `PrepareASATransfer` | Prepare ASA transfer |
| `PrepareOptIn` | Prepare ASA opt-in |
| `PrepareOptOut` | Prepare ASA opt-out with balance handling |
| `PrepareKeyReg` | Prepare key registration (online/offline) |
| `PrepareRekey` | Prepare rekey transaction |
| `PrepareClose` | Prepare account close (with validation) |
| `PrepareAtomicPayments` | Prepare atomic ALGO group |
| `PrepareAtomicASATransfers` | Prepare atomic ASA group |
| `PrepareAppDeploy` | Prepare app creation |
| `PrepareAppCallRaw` | Prepare raw app call |
| `PrepareAppCallMethod` | Prepare ABI-backed app call |
| `PrepareGroup` | Assemble prepared transactions into a group |
| `ExecutePreparedGroup` | Sign and submit a prepared group |
| `SignAndSubmit` | Sign and submit single transaction |
| `SignAndSubmitAtomic` | Sign and submit atomic group |
| `SignAndSubmitTransactions` | Sign pre-built transactions |
| `SignAndSubmitWithPluginSigners` | Run the pre-sign planning flow for mixed plugin/managed groups |
| `ValidateAtomicPayments` | Validate atomic ALGO payments |
| `ValidateAtomicASATransfers` | Validate atomic ASA transfers |
| `WaitForConfirmation` | Wait for transaction confirmation |

### Signing API

#### SigningContext

The Engine builds signing contexts that encapsulate all information needed to sign:

```go
type SigningContext struct {
    Address           string // Resolved address (the account)
    SigningAddr       string // Auth address (may differ if rekeyed)
    KeyType           string // e.g., "native.ed25519", "aplane.falcon1024.v1", "aplane.htlc.v1"
    SigSize           int    // Crypto signature size (for fee calculation), 0 for ed25519 and generic lsigs
    AuthorizationKind algorithm.AuthorizationKind
}

// BuildSigningContext handles:
// 1. Alias resolution (accepts address or alias)
// 2. Auth address lookup (for rekeyed accounts)
// 3. Key type and LSig metadata retrieval
signingCtx, err := engine.BuildSigningContext(ctx, "ABC123...")
```

#### Auth and Signing Helpers

```go
// RefreshAuthCache refreshes auth addresses from blockchain
err := engine.RefreshAuthCache(ctx)

// IsRekeyed checks if address is rekeyed
isRekeyed, authAddr := engine.IsRekeyed(address)

// CanSignForAddressWithKind checks signing capability and the authorization
// envelope the key type produces
canSign, kind := engine.CanSignForAddressWithKind(address)
```

### Connection API

#### SSH Tunnel Connection

`ConnectWithTunnel` is the product-facing remote connection path used by
`apshell`. It opens, or reuses, an SSH connection to the signer, gives the
signer client an HTTP transport that opens a channel to the signer's REST API
for each connection, and populates the signer cache after connection. Nothing
listens on the client machine. `ctx` bounds the setup (the TCP dial, the SSH
handshake, a host-key prompt and the first `/keys` read), so cancelling the
command that connects, or apconsole quitting during its startup connect,
ends it; the connection it makes has its own lifetime, which `Disconnect`
ends.

The transport and the lifetime belong to `internal/sshtunnel`, beside the SSH
client, so that every client binary that connects over SSH uses the same ones.
`internal/engine/connect` keeps apshell's signer connection, tunnel lifecycle
and signer-facing HTTP (`ConnectWithTunnel`, `ConnectCosignerWithSSH`, the
enrollment request) and calls them.
`sshtunnel.NewHTTPTransport(client, authority)` dials nothing but `authority`,
the placeholder host the signer client's requests name, opening an SSH channel
to the node's REST API for each connection; it closes an idle connection after
90 seconds, before the node's HTTP server does at 120, since a POST sent on a
connection the server is closing is not retried. `sshtunnel.NewConnectionLifetime(ctx)` gives the SSH
connection a context that ends with `ctx` until setup is detached, and after
that only when its owner cancels it (`Disconnect`, or a cosigner connection's
cleanup). A cosigner connection (`ConnectCosignerWithSSH`) uses both the same
way.

```go
result, err := engine.ConnectWithTunnel(
    ctx,         // the connecting command's context
    target,      // display label, e.g. "host.example.com (ssh:1127)"
    host,        // "host.example.com"
    sshPort,     // 1127
    identityFile,    // SSH private key path (optional, uses agent if empty; created if missing); the enrolled key is the credential
    knownHostsPath,  // known_hosts file for SSH verification
    hostKeyApproval, // TOFU callback for unknown SSH host keys
    onDisconnect,    // optional lifecycle callback
)
```

#### Connection Management

```go
// Check connection status
if engine.IsConnected() { ... }

// Get connection info
target := engine.GetConnectionTarget()

// Disconnect
engine.Disconnect()

// Ask the node to enroll this client's key in the client role; returns at
// once with the key's SHA256 fingerprint and whether the request now waits
// for the operator (Pending) or the key was already enrolled
result, err := engine.RequestEnrollmentWithContext(ctx, host, sshPort, identityFile,
    knownHostsPath, label, hostKeyApproval, onEnrollmentStart)
```

apshell always enrolls in the client role: `RequestEnrollmentWithContext`
calls `sshtunnel.Client.RequestEnrollment` with `auth.RoleClient`, which sends
that role's `enroll` verb (see "Client Enrollment via SSH" in
[ARCH_SECURITY.md](ARCH_SECURITY.md)).

### Cache Management API

#### Aliases

```go
// List all aliases
aliases := engine.ListAliases()

// Get specific alias
alias := engine.GetAlias("alice")

// Add/update alias
result, err := engine.AddAliasWithContext(ctx, "alice", "ABC123...")

// Remove alias
addr, err := engine.RemoveAlias("alice")
```

#### Sets

```go
// List all sets
sets := engine.ListSets()

// Get specific set
set := engine.GetSet("validators")

// Add set
result, err := engine.AddSet("team", []string{"alice", "bob"})

// Modify set
result, err := engine.AddToSet("team", []string{"charlie"})
result, err := engine.RemoveFromSet("team", []string{"alice"})

// Remove set
count, err := engine.RemoveSet("team")
```

#### Cache Staleness & Integrity

Caches can become stale when chain state or another process changes shared
client data. Signer and network checks reject some stale authority/state inputs,
but cache validation is not a guarantee that resolved addresses or amounts
match an operator's intent:

| Cache | Source of Truth | Staleness Cause | Worst Case |
|-------|----------------|-----------------|------------|
| **SignerCache** | apsigner `/keys` | Key added/deleted on signer | Missing key → signing error; stale key → server rejects |
| **AuthCache** | Blockchain `auth-addr` | Account rekeyed externally | Wrong signer → transaction rejected by network |
| **AliasCache** | Persisted operator alias state | Another client changes an alias | A stale resolved address may still be a valid recipient; inspect the resolved transaction |
| **SetCache** | Persisted operator set state | Another client changes membership | Stale recipients may still be valid addresses |
| **ASACache** | Blockchain + builtins | Stale or incorrect metadata | Display-unit conversion may select unintended base units; the signer sees those base units |

**Note**: There is no LSig cache in the Engine. LSig bytecode is stored in the signer's key files and retrieved per-signing-operation.

The blockchain enforces the effective authorizer, and apsigner applies policy
to decoded transaction bytes. Neither can infer an intended recipient or
display-unit amount from a stale alias/set/ASA cache. Shared client mutations
use the cooperative lock, and passive cache watching refreshes snapshots at
command boundaries; those mechanisms improve freshness rather than prove intent.

**Self-healing mechanisms**:
- SignerCache: rebuilt from `/keys` on `keys`/`accounts` commands, tab completion,
  `/status` keyset-revision changes, and cosigned submit paths whose cached
  signer row is missing current signing-flow or cosigner metadata
- AuthCache: auto-refreshes individual entries when a cached auth address leads to an unsignable key,
  and every confirmed submission refreshes the sender of each rekey it carried
  when the client tracks that sender, an alias, a signer key, or an account
  with an entry already, so a plugin's own account gets none
  (`refreshAfterConfirmedSubmit`, on every engine submission path); a failed
  refresh is the result's `AuthRefreshWarning`, an `auth_cache_refresh_failed`
  warning in `apshellapp`
- ASACache: fetches from blockchain on cache miss

#### Algod Client

The algod HTTP client uses a 30-second `ResponseHeaderTimeout` — the maximum time to wait for the server to begin responding. This prevents indefinite hangs when using remote algod providers (e.g., Nodely). The timeout does not limit response body reads, only the initial server response.

### Account API

```go
// Get balance
result, err := engine.GetBalance(ctx, address)

// Get account info (all known accounts)
accounts, err := engine.ListAccounts()

// Get participation status
result, err := engine.GetParticipationStatus(ctx, address)

// Check incentive eligibility
eligible, err := engine.GetIncentiveEligibility(ctx, address)
```

### Thread Safety

Connection state is protected by a mutex:

```go
type ConnectionState struct {
    Mu               sync.Mutex
    SignerClient     *signerclient.Client
    SSHTunnelClient  *sshtunnel.Client
    TunnelCancel     context.CancelFunc
    ConnectionTarget string
    connectingTarget string
    portDialTimeout  func(network, address string, timeout time.Duration) (net.Conn, error)
}

func (e *Engine) IsConnected() bool {
    return e.Connection.IsConnected()
}
```

### Commands Using Engine

| Command | Engine Methods Used |
|---------|---------------------|
| send | `PreparePayment`, `PrepareASATransfer`, `SignAndSubmit` |
| optin | `PrepareOptIn`, `SignAndSubmit` |
| optout | `PrepareOptOut`, `SignAndSubmit` |
| rekey/unrekey | `PrepareRekey`, `SignAndSubmit` |
| close | `PrepareClose`, `SignAndSubmit` |
| sweep | `PreparePayment`, `PrepareASATransfer`, `SignAndSubmit` |
| sign | `SignAndSubmitTransactions` |
| keyreg | `PrepareKeyReg`, `SignAndSubmit` |
| app | `PrepareAppDeploy`, `PrepareAppCallRaw`, `PrepareAppCallMethod`, `ExecutePreparedGroup` |
| alias | ListAliases, GetAlias, AddAliasWithContext, RemoveAlias |
| sets | ListSets, GetSet, AddSet, RemoveSet, AddToSet, RemoveFromSet |
| balance | `GetBalance`, `GetASAInfoWithContext` |
| accounts | `ListAccounts` |
| participation | `GetParticipationStatus` |
| status | `GetStatus` |
| connect | `ConnectWithTunnel` |
| disconnect | `Disconnect` |
| enroll, endpoints add | `RequestEnrollmentWithContext` |
| rekey refresh | `RefreshAuthCache`, `RefreshAuthAddressWithContext` |

### Benefits of the Engine Pattern

1. **Single Source of Truth** - All business logic lives in one place
2. **Testability** - Engine methods can be unit tested independently
3. **Consistency** - Identical behavior across REPL, JS, MCP, and CLI
4. **Maintainability** - Clear separation of concerns
5. **Extensibility** - New UIs can be added with thin adapters
6. **Documentation** - Parameter types serve as contracts

## REPL Surface

This section covers the interactive `apshell` surface in `internal/apshellcli`,
`internal/shellrepl`, and `internal/cmdspec`.

### Session State

`internal/apshellcli/state.go` defines `REPLState`:

```go
type REPLState struct {
    Out                    io.Writer
    App                    *apshellapp.App
    DataDir                string
    CommandRegistry        *command.Registry
    Scripts                ScriptSession
    LineReader             func() (string, error)
    LineReaderContext      func(context.Context) (string, error) // cancellation-aware line reader for embedded hosts
    SetPrompt              func(string)
    AutoConfirm            bool
    HostKeyApproval        func(host, fingerprint string) (bool, error)
    HostKeyApprovalContext func(context.Context, string, string) (bool, error) // cancellation-aware host-key approval for embedded hosts
    ProgressLine           func(string)
    currentCommandCtx      context.Context
    runtimeMu              sync.Mutex // serializes background signer-cache polling with command execution and readline completion
}
```

`REPLState` holds no copy of the client config. The app owns it: commands read
`App.Config`, and endpoint aliases resolve in `apshellapp`, which keeps the
config and the engine's endpoint registry on the same view of
`endpoints.yaml`. `test/arch` enforces this.

Command text rendering flows through an injected `io.Writer`. MCP does not
capture that writer: it marshals the already-computed command result. The
terminal-only `config` display remains the reviewed process-global-output
exception and is blocked from MCP automation.

### Command Handler Pattern

```go
func (r *REPLState) cmdSend(args []string, _ *command.Context) (command.Result, error) {
    // 1. PARSE: shell tokens to structured params
    params, err := shellrepl.ParseSendCommand(args)

    // 2. APP: delegate workflow semantics and engine orchestration
    result, err := r.app().Send(r.commandContext(), apshellapp.SendRequest{...})

    // 3. RESULT: bind presentation-only renderers to computed data
    return newShellCommandResult(renderSend(result), projectSend(result))
}
```

### Command Parsing

`internal/shellrepl/` owns top-level tokenization and per-command parsers that
return structured parameter types:

```go
cmdName, args, err := ParseCommand(line)
params, err := ParseSendCommand(args)                  // TransactionParams
params, err := ParseOptinCommand(args)                 // OptInParams
params, err := ParseOptoutCommand(args)                // OptOutParams
params, err := ParseCloseCommand(args)                 // CloseParams
params, err := ParseRekeyCommand(args, isUnrekey)      // RekeyParams (rekey vs unrekey)
params, err := ParseSweepCommand(args)                 // SweepParams
params, err := ParseTakeCommand(args)                  // KeyRegParams
```

`internal/cmdspec/` owns shared primitives that handlers consume rather than
re-implementing: bracket-aware `key=value` parsing, byte-value decoding,
address and address-list handling, and semantic ASA input helpers.

#### Parsing Contracts

The `apshell` command surface remains compatibility-sensitive even when internal parsing is refactored.

Parsing contracts:

- bracketed address lists such as `[ A1 A2 ]` and `[A1 A2]` are accepted where a command already accepts address-list input,
- `generate` parameter parsing is bracket-aware for `key=value` arguments,
- `generate` reads its own flags, `--boundary <file>` and `--result <file>`, and sends neither to the signer; every `param=value` is the signer's. A boundary file sets every parameter, so it cannot be combined with others,
- LogicSig `arg:<name>=<value>` and `arg:<account>:<name>=<value>` parsing keeps the split local to `internal/cmdspec/lsigarg.go`: the word is split at its first `=`, the part before it at its one `:` (none for an untargeted word, more than one refused, so a name may not contain `:`), and the value side uses the shared byte parser,
- byte-oriented shell inputs support `hex:`, `b64:`, `text:`/`str:`, `int:`, `addr:`, and `0x...`; bare text is accepted only where command behavior allows it, and never when it contains a colon,
- ASA-facing commands may parse shell input into semantic values (`AssetRef`, `AmountText`) before command execution, but this does not change user syntax,
- `send` and `sweep` parse their required `from`/`to`/`leaving` structure first and only treat later tokens as trailing options, so positional address/account inputs may legitimately equal keywords such as `atomic`, `nowait`, or `leaving` without being reinterpreted as flags.
- an option that takes one value is given once: a second value is refused with `<option> given more than once` (`cmdspec.SeenOptions`, and `cmdspec.AddLsigArg` for an `arg:` name repeated for one written target; a repeat that depends on resolving the target is refused by `apshellapp.resolveLsigArgs`), never read as the last value. An option with two spellings, such as `--pay`/`pay=`, is one option. List options (`--arg`, `arg-raw=`, `account=`, `app=`, `asset=`, `box=`) and `arg:` with different names or for different accounts repeat; flags without a value (`nowait`, `atomic`) may repeat to no effect. `generate` refuses a repeated parameter key in `cmdspec.ParseKeyValueArgs`.

### Address Resolution

`internal/addressbook/resolver.go` converts user-friendly names to addresses.
The resolver consults the alias and set caches, plus optional providers
(`SignerProvider`, `AllAddressesProvider`, `HoldersProvider`) set as fields
for the reserved `@signers`, `@all`, and `@holders(...)` dynamic sets:

```go
resolver := &addressbook.Resolver{
    AliasCache:      &aliasCache,
    SetCache:        &setCache,
    SignerProvider:  signerAddresses,
    AllProvider:     allAddresses,
    HoldersProvider: holdersOf,
}

addr,  err := resolver.ResolveSingle("alice")
addrs, err := resolver.ResolveList([]string{"alice", "@team", "@signers"})
```

`ResolveList` accepts a mix of aliases, raw addresses, user-defined `@setname`
references, and the dynamic `@signers`/`@all`/`@holders(<asset>)` sets.
The engine's providers list each dynamic set sorted, so a command over one
sees its accounts in the same order every time. `@holders(<asset>)` queries
every known account and fails, naming each account it could not query,
rather than leave out one that may hold the asset, since the set drives
sends and sweeps. `ResolveSingle` enforces a single result and returns
`MultipleAddressError` when a set expands to more than one address.

### Tab Completion

`internal/shellrepl/autocomplete.go` provides context-aware tab completion using
`ArgSpec` definitions from the command registry. External plugins declare their
argument types in `manifest.json` via `arg_specs` and support address, asset,
set, keyword, number, file, and conditional branching. The `custom` type is
reserved for plugin-provided completion; the runtime returns no custom
suggestions. Completion (`resolveArgSpec`) and the plugin argument
normalization in `apshellapp` read branches with one resolver,
`cmdspec.ArgSpecAt`, so both select the same spec at every position, nested
branches included. Discovery refuses a manifest whose branches the resolver
could not read (see [ARCH_PLUGINS.md](ARCH_PLUGINS.md#the-manifest-manifestjson));
for specs that skipped discovery, the resolver reports such a branch, and
completion offers nothing there while normalization passes the arguments from
there on as typed, logging the reason at `debug`.

Built-in commands complete in two layers. `ContextCompleter.Do` first tries
context paths that understand a command's argument positions and match account
addresses case-insensitively (`completeAddressFromCommand`, plus dedicated
`alias`, `rekey`, and `rotate` completers). Only lines none of them claim fall
through to the readline prefix tree, which compares case-sensitively against
uppercase addresses, so a lowercase prefix finds nothing there. A command
whose arguments include accounts should therefore be covered by a context
path. Keywords stay case-sensitive where the command handler compares them
exactly: readline only appends the rest of a suggestion, so folding case would
complete `RE` into a word the handler rejects.

Completion runs under `runtimeMu`, which a running command holds for its whole
run. A command's own prompts (an approval, pasted lines) read through the same
readline instance and ask for an answer, not a command, so while the
interactive REPL runs a command the completer offers nothing and takes no
lock. Waiting for it there would never end, since the command is waiting for
the line.

The completer readline gets at startup is the only one it ever has: it
builds the completion tree at each Tab, from the network, plugins and caches
as they are then, so a network switch or a signer cache the status poller
refreshed needs no new completer. readline reads its configured completer
on its own goroutine, so replacing it later would race with that read.

### Command Result Rendering

Every registered handler returns a `command.Result`:

```go
type Result interface {
    RenderText(w io.Writer) error
    MarshalMachine() ([]byte, error)
}
```

The REPL executes once and calls `RenderText`; MCP resolves the canonical
command, enforces its explicit structured/blocked policy, executes once, and
calls `MarshalMachine`. Renderers operate only on already-computed data and may
be called repeatedly without network reads, signing, submission, or mutation.

Machine projections in `command_projections.go` are explicit security
allowlists. A plugin's `data` and `presentation` are passed through to JS and
MCP exactly as the plugin returned them, except that JS `plugin()` sets
`txids` and `steps` in `data` for a run that submitted transactions.
One-shot `simulate <transaction-command>` invokes the same result-bearing
executor while simulation is temporarily forced and restores the prior mode
with deferred cleanup. It returns the command's own result, unwrapped, so a
command without a machine projection (one with interactive prompts) is
simulated in the REPL as it runs without simulate. The result is drawn after
that, so a command reads the mode when it runs and passes it to its
rendering; a renderer never asks for the mode itself.

### Command Dispatch

```go
func (r *REPLState) executeCommand(cmd Command) error {
    result, err := r.executeCommandResult(cmd)
    // ... handle errors, then render result once
    return result.RenderText(r.Out)
}
```

Built-in commands are registered at startup via `initCommandRegistry()` with
`Handler: command.NewInternalHandler(r.cmdSend)`:

```go
mustRegister(registry, &command.Command{
    Name:    "send",
    Handler: command.NewInternalHandler(r.cmdSend),
})
```

Built-in automation policies are not set inline. They live in the central
`builtInAutomationPolicies` map in `registry.go`, and `mustRegister` applies
the matching policy, panicking for a built-in command that has none.

External plugins are never added to the registry. They are discovered at
runtime by the plugin manager and matched by command name from their
`manifest.json`. Plugin results flow through the same result-bearing execution
and presentation system as built-in commands. See
[ARCH_PLUGINS.md](ARCH_PLUGINS.md) for plugin details.

### Generate Options

`--boundary` and `--result` are apshell's own flags. `App.SplitGenerateOptions` in
`internal/apshellapp` takes them out of `generate`'s arguments, as `--flag file` or
`--flag=file`, and refuses any other `--` argument, a missing or empty file, and a flag
given twice. Every `param=value` is the signer's, so a template may declare a parameter
called `boundary` or `result` and receive it, and no lookup is needed to tell them apart.

`--boundary` alone reads the signer's key types (`App.CheckBoundaryKeyType`), before the
file is read: a type without `boundary_schema` `aplane.boundary.v1` is refused (the plain
hosts report it), and so is a failed lookup or a type the signer doesn't report. That is the
path's only lookup, since `GenerateKeyFromLiterals` fetches none. Generation without
`--boundary` gains no dependency on it.

This only picks a client flow. See "Client routing" in
[ARCH_KEYTYPES.md](ARCH_KEYTYPES.md) for what the field does and doesn't promise.

### Error Handling

| Mode | Behavior |
|------|----------|
| REPL | Print error message, continue loop |
| MCP  | Return `NewToolResultError(msg)`, continue serving |

The TUI uses its own error display; see [ARCH_ADMIN.md](ARCH_ADMIN.md#signer-admin-tui).

### Approval CLI (apapprover)

`apapprover` is a minimal interactive approval client for signer IPC. It is a
separate CLI surface from `apshell` and the `apadmin` TUI and is intended for
focused approval workflows.

| Aspect | Detail |
|--------|--------|
| Input | stdin `y/n` approval loop |
| Output | FIFO approval queue rendered to terminal |
| State | In-memory pending queue of signing and client-enrollment requests |
| Transport | Local IPC admin protocol |

Signing and client-enrollment requests share a single FIFO queue. Policy
violations included in sign requests are shown to the approver. Signing
approval requests time out after the product runtime's effective `approval_wait` value,
which defaults to 4 minutes. Enrollment requests do not use the signing
approval timeout: they persist in the signer's queue for up to seven days after
the latest request for that key, every request still waiting is announced to
`apapprover` when it connects, and `y`/`n` answers one by fingerprint with
`approve_enrollment` or `reject_enrollment`. An approval names the label the
request was shown with; if the key has asked again under another label since,
the signer refuses it, and the request is shown again as it waits now, under a
new code.

## App Interaction

App interaction extends APlane from a transaction-centric shell into an
application-aware execution layer for Algorand smart contracts.

It supports:
- application state reads
- raw application calls
- ARC-4 / ABI-backed method calls
- grouped app execution with companion payments
- scripting access through the JS runtime
- signer-side approval descriptions for app calls

### Scope

App interaction includes:
- app state reads from algod
- app call transaction preparation in `internal/engine`
- shell-facing app command orchestration in `internal/apshellapp`
- explicit ABI loading from local files
- grouped execution through a first-class `PreparedGroup`
- CLI and JS user surfaces
- signer approval rendering for application calls

App interaction does not include:
- interactive `group create/add/build/send` REPL state
- ABI discovery from network sources
- provider-layer redesign
- external authorizers such as ECDSA / EIP-712
- protocol-specific adapters for individual dApps

### Core Invariant

The main architectural invariant is:

**`PreparedGroup` is the canonical boundary between transaction preparation and grouped execution.**

App interaction does not introduce a new authorization abstraction, but it makes
grouped app execution explicit rather than treating it as ad hoc
`[]types.Transaction` plumbing at the outer layers.

This keeps the app interaction work compatible with the signer flow.

### Design Goals

#### Engine-first

Core app preparation lives in `internal/engine`. Shell-facing command
workflows, alias resolution, and result shaping sit above that layer in
`internal/apshellapp`. `internal/apshellcli` owns shell command parsing, REPL
handling, and rendering, while `cmd/apshell` stays the thin binary adapter for
flags, provider registration, bootstrap, and mode selection.

This follows the same design rule as the rest of APlane:
- the engine operates on resolved addresses, numeric IDs, and prepared inputs
- `internal/apshellapp` owns shell command semantics and app-facing orchestration
- UI layers parse user syntax and format results

#### Explicit ABI sourcing

ABI-backed calls require an explicit local ABI path. The system does not attempt
to discover ARC-4 contracts from the network.

This keeps method resolution deterministic and avoids introducing network
coupling, caches, or ambiguous discovery semantics into the engine.

#### Group-first for real dApp flows

Many Algorand app interactions require more than one transaction. Companion
payments are the common first example.

Grouped execution is an engine primitive instead of modeling app calls only as
standalone transactions.

#### Reuse the signer pipeline

App interaction prepares richer transaction plans, then routes them through
the shell-app to engine to signer path.

### Architecture

#### App Interaction Layering

```
┌──────────────────────────────────────────────────────────────┐
│ User Surfaces                                                │
│                                                              │
│  apshell CLI         apshell JS API          MCP exposure    │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ Shell Application Layer                                      │
│                                                              │
│  app read commands   raw call workflows   deploy workflows   │
│  method-call workflows                                       │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ Engine                                                       │
│                                                              │
│  app reads   raw app calls   ABI method calls   groups       │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ Existing signer/submission path                              │
│                                                              │
│  group planning   approval prompts   signing   submission    │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ Algod / Algorand SDK                                         │
└──────────────────────────────────────────────────────────────┘
```

#### Main packages

| Package | Responsibility |
|---------|----------------|
| `internal/apshellapp/` | Shell-facing app command orchestration and result shaping |
| `internal/engine/app_read.go` | App info/global/local/box reads |
| `internal/engine/app_call.go` | Raw and ABI-backed app call preparation |
| `internal/engine/app_deploy.go` | App deployment preparation and created-app lookup |
| `internal/appspec/` | ARC-4 contract loading, method resolution, argument encoding |
| `internal/engine/group.go` | `PreparedGroup`, grouped preparation, grouped execution |
| `internal/appinput/` | Shared parsing helpers used by CLI and JS |
| `internal/apshellcli/commands_app*.go` | CLI adapter and app command parsing surface |
| `internal/jsapi/apps.go` | JS app interaction bindings |
| `internal/txnreview/describe.go` | The description of a transaction, app calls included, shown by the signer's approval prompt and by apshell's plugin group review |
| `internal/txnreview/findings.go` | What a reviewer must not miss: rekeys, closes, clawbacks, app updates, deletes and clear-states, asset reconfigures, destroys and freezes, a payment of ALGO to the zero address, and an unusually high fee. The signer's approval warnings (`approval.ViolationFor`) and the plugin group review are both built from it |
| `internal/txnreview/lookalike.go` | The warning that two accounts in one request look alike. The signer's prompt and the plugin group review both give it, for the group as a whole |
| `internal/apshellapp/lookalike.go` | A send's receiver or a sweep's destination typed as an address that looks like a held account or an address-book entry (`txnreview.LookAlike`). The CLI asks before anything is signed (`ConfirmLookalikes`); without a prompt (MCP, scripts) the command goes on and its result warns |
| `internal/txnreview/review.go`, `effects.go` | A request as data (`Review`): what the signer prints its approval text from and sends to apadmin as `review`. apshell does not draw one |

### App State Reads

App interaction provides five engine read operations:
- `ReadAppInfo(ctx, appID)`
- `ReadAppGlobalState(ctx, appID)`
- `ReadAppLocalState(ctx, address, appID)`
- `ReadAppBox(ctx, appID, name)`
- `ListAppBoxes(ctx, appID)`

The CLI exposes these as:
- `app read info <app-id>`
- `app read global <app-id>`
- `app read local <app-id> <account>`
- `app read box <app-id> <box-name>`
- `app read boxes <app-id>`

Results are returned as structured JSON objects. Box names and values are
represented in both raw-safe and human-readable forms where possible so the same
surface works for scripting and manual inspection.

### App Call Preparation

#### Raw calls

Raw app calls are prepared directly from explicit app arguments and references.

Supported preparation inputs include:
- sender
- app arguments
- foreign accounts
- foreign apps
- foreign assets
- box references
- on-completion
- update-only approval and clear programs
- note
- fee / flat-fee control

The engine entrypoint is:
- `PrepareAppCallRaw(ctx, params RawAppCallParams)`

The CLI surface is:
- `app call raw <app-id> from <account> ...`

Raw-call CLI arguments also include:
- `approval=` / `approval-teal=` / `approval-bin=` and `clear=` / `clear-teal=` / `clear-bin=` when `oncomp=update`
- `arg:<name>=<value>` and `arg:<account>:<name>=<value>` LogicSig arguments, given at submission and placed by sender; a `--pay` companion payment is from the same account and gets the same

This path is the protocol-level fallback and does not depend on ABI metadata.

#### App deploy

Application deployment is also prepared in the engine so program loading,
compilation, schema sizing, and sender/signing context all live below the UI
layer.

Supported deployment inputs include:
- sender
- approval program path
- clear program path
- source vs compiled program selection
- global and local schema sizing
- extra pages
- note
- fee / flat-fee control

The engine entrypoint is:
- `PrepareAppDeploy(ctx, params AppDeployParams)`

The CLI surface is:
- `app deploy from <account> approval=<path>|approval-teal=<path>|approval-bin=<path> clear=<path>|clear-teal=<path>|clear-bin=<path> ...`

After confirmed submission, the engine can also resolve the created
application:
- `LookupCreatedApplication(ctx, txID)`

A deploy that confirmed succeeds even when that lookup fails, since failing
it would invite a second deploy: `app deploy` returns its `tx_id` and
`confirmed` with no `app_id`, sets `app_lookup_error` to the lookup's error
and warns, and JavaScript `appDeploy()` returns the same fields instead of
throwing.

#### ABI-backed method calls

ARC-4 method calls build on top of the raw path.

The ABI layer:
- loads a contract JSON file from disk
- resolves a method by name or full signature
- encodes typed arguments
- prepends the selector
- delegates to the raw preparation path

Each method argument becomes one app argument holding its ABI encoding.
`appspec.ResolveMethod` refuses a method that this cannot express, with an
error that names the ARC-4 feature it would need:
- a transaction argument (`txn`, `pay`, `keyreg`, `acfg`, `axfer`, `afrz`,
  `appl`), which ARC-4 places as a companion transaction in the group
- a reference argument (`account`, `asset`, `application`), which ARC-4
  encodes as an index into the call's reference arrays
- more than 15 arguments, which ARC-4 fits into the 16 app arguments by
  packing the 15th and later into one tuple

The engine entrypoint is:
- `PrepareAppCallMethod(ctx, params MethodAppCallParams)`

The CLI surface is:
- `app call <app-id> <method> --abi <path> from <account> --arg ...`

This keeps ABI handling out of the signer and out of the low-level transaction
execution path.

### `PreparedGroup`

Grouped execution is represented by `PreparedGroup`:

```go
type PreparedGroup struct {
    Entries []PreparedGroupEntry
}

type PreparedGroupEntry struct {
    Transaction    types.Transaction
    SigningContext *SigningContext
    AppCallInfo    *signerapi.AppCallInfo
}
```

This type is owned by the engine. It represents:
- ordered transactions
- their derived signing metadata

LogicSig arguments are not part of it: `ExecutePreparedGroup` takes an
`engine.LsigArgs` and places it by sender.

It does not represent authorization proofs, wallet sessions, or external
signing workflows.

#### Why `PreparedGroup` exists

It serves three roles:

1. It gives grouped app execution a stable engine-level type.
2. It preserves transaction-order metadata needed by the signer path.
3. It provides a clean boundary for companion-payment flows without requiring an
   interactive group builder.

#### Group preparation and execution

The engine exposes:
- `PrepareGroup(preps ...*TransactionPrepResult)`
- `PreparePaymentAppGroupWithContext(ctx, prepper, payment, app)`
- `PreparePaymentMethodGroupWithContext(ctx, prepper, payment, app)`
- `ExecutePreparedGroup(ctx, group, args, wait)`

The first concrete grouped dApp pattern is companion payment plus app call.

Both CLI and JS support this through a `pay` option:
- ABI-backed calls can prepend a payment to the app address
- raw calls can do the same without ABI metadata

The resulting group is signed and submitted through the group flow
rather than through a special-purpose protocol.

The paired helper methods are convenience helpers for the concrete grouped
patterns. More complex composition should
prepare transactions independently and compose them through
`PrepareGroup(...)` rather than multiplying bespoke helper functions.

This also marks a complexity boundary for `apshell`: the shell exposes
common app-interaction primitives and lightweight grouped patterns, but
it is not a general-purpose protocol orchestration DSL. When a
workflow requires richer multi-step composition, protocol-specific planning, or
substantial off-chain logic, the preferred approach is a custom script,
program, or adapter built on the same engine primitives.

### User Surfaces

#### CLI

The primary user surface is `apshell`.

Supported commands include:
- `app read info|global|local|box|boxes`
- `app deploy ...`
- `app call raw ...`
- `app call <app-id> <method> --abi <path> ...`
- grouped companion-payment calls with `--pay <microalgos>`
- `simulate <command>` using the simulate prefix

The CLI remains responsible for:
- numeric and byte parsing
- user-facing syntax
- command help and completion

Alias resolution and asset-name resolution for app calls are owned by
`internal/apshellapp` before requests reach `internal/engine`.

#### JavaScript API

App interaction also exposes bindings to the Goja-based scripting layer.

The JS API includes:
- `appDeploy(from, approvalPath, clearPath, opts)`
- `appInfo(appId)`
- `appGlobal(appId)`
- `appLocal(appId, account)`
- `appBox(appId, boxName)`
- `appBoxes(appId)`
- `appCallRaw(appId, from, appArgs, opts)`
- `appCall(appId, method, abiPath, from, args, opts)`

This is a convenience surface, not a separate architecture. JS bindings call
into the same engine primitives as the CLI.

One binding calls a shell workflow instead: `sweep()` runs `apshellapp`'s
sweep through `jsapi.Sweeper`, which the app hands to the runner
(`apshellapp/script_runtime.go`). `apshellapp` imports `jsapi`, so the
dependency points that way. The function and the command are one
implementation. The other bindings that share a command's name (`close()`,
`rekey()`) still prepare their transaction through the engine themselves.

#### Shared input parsing

`internal/appinput/` holds app-specific parsing helpers reused by shell and JS
surfaces, including:
- byte value decoding
- on-completion parsing

This keeps app-call input handling consistent across user surfaces.

#### MCP

MCP exposure is not a separate execution architecture. It is another thin user
surface over the same engine methods described in this document.

That means:
- MCP does not define its own transaction-preparation model
- MCP does not bypass `PreparedGroup`
- MCP should not accumulate app semantics that differ from CLI or JS

The engine remains the source of truth for app reads, app call preparation, and
grouped execution regardless of which surface invokes it.

### Reference Normalization

Application calls may include explicit references such as:
- foreign accounts
- foreign apps
- foreign assets
- box references

These are treated as engine preparation inputs rather than as surface-specific
concerns. The architectural rule is:

- user surfaces parse and resolve inputs
- the engine owns transaction construction
- any canonicalization or merge policy belongs in the engine, not in CLI, JS,
  or MCP wrappers

App interaction does not include a rich reference-planning abstraction. The
engine's merge policy is small and fixed:

- References the caller lists are sent exactly as given: in order, with
  repeats, and with the called app if it is listed. A program reads them by
  position, so the engine never deduplicates or reorders them. A zero app or
  asset ID is refused, not dropped.
- An app needed only by a box reference is appended, and only when the list
  doesn't already have it.
- A box written without an app ID is parsed with app ID 0, the called app,
  and always encodes as index 0, so its bytes don't depend on the rest of the
  list. Don't normalise 0 to the called app's ID: that would move it.
- A box with an app ID follows the Algorand SDK's rule: the first matching
  entry in the list, and index 0 when the ID is the called app's and the list
  doesn't have it.

Any later merge rule between ABI-derived and user-supplied references belongs
in the engine too, and has to keep the caller's entries where they were put.

### Signer Approval Descriptions

`apsigner` describes application calls during approval.

The signer renders:
- app ID
- sender
- on-completion label
- formatted app arguments
- foreign accounts, apps, and assets
- box references

This does not make the signer ABI-aware in a general sense. It makes app calls
reviewable at the approval boundary by improving raw transaction visibility.

### Testing Strategy

App interaction uses a repo-owned integration fixture rather than relying
only on third-party contracts.

#### Test fixture

The fixture app in `test/fixtures/testapp/` is small and focused.
It supports:
- global state mutation
- local state
- box writes and reads
- grouped companion-payment deposit flow

#### Integration harness

The harness in `test/integration/harness/testapp.go` deploys and seeds the test
app directly for integration tests.

#### Coverage

The integration suite exercises:
- app deploy and created-app lookup
- app info reads
- app reads
- raw app calls
- ABI-backed app calls
- grouped payment + app call execution
- grouped simulation
- JS API bindings

This gives app interaction a stable in-repo validation environment instead of
depending on protocol-specific external fixtures.

### Relationship to Transaction Flow

App interaction does not replace the transaction flow documented in
`ARCH_SIGNING.md`. It extends the preparation side of that flow.

The engine produces richer prepared transactions and prepared groups, but
authorization and submission go through the signer pipeline.

This is an important architectural constraint:
- app interaction is additive
- signer providers are unchanged
- grouped execution reuses the canonicalization and submission path

## MCP Surface

MCP mode (`apshell --mcp`) exposes apshell as an MCP server over stdio,
allowing LLM clients to drive shell commands and JavaScript
programmatically. It shares the same parsing layer, `apshellapp` workflows,
and result-bearing execution as the REPL (see [REPL Surface](#repl-surface))
but produces structured JSON instead of terminal text.

```
+----------+  JSON-RPC/stdio  +------------------+  SSH tunnel  +-----------+
|   LLM    | <--------------> |  apshell --mcp   | <----------> |  apsigner |
|  client  |                  |  (8 MCP tools)   |              |  (signer) |
+----------+                  +------------------+              +-----------+
```

### Tool Surface

**Compatibility-bearing.** The tool names, parameters, and response shapes in
this section, including the [`js`](#js-tool), [`doc`](#doc-tool),
[`jssave`](#jssave-tool), and [`jslist`](#jslist-tool) subsections, and the
error result shape in [Submission Outcomes](#submission-outcomes), are the MCP
tool contract that [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md) indexes. MCP clients
and LLM prompts depend on them; change them only as a deliberate contract
change.

The MCP server registers eight tools, each defined with its handler in one
table, `mcpTools` (`internal/apshellcli/mcp_tools.go`). The same table serves
the [embedded agent](#embedded-agent-ask); where the two hosts differ, the
table branches on its host (`mcpHost` or `askHost`):

| Tool | Parameters | Purpose |
|------|-----------|---------|
| `execute` | `command` (string) | Run a shell command (built-in or plugin) |
| `mcp_reference` | none | Live command reference generated from the registry, including plugin commands but not a model provider's |
| `js` | `code` (string) | Execute JavaScript in the Goja runtime, returns `{value, output}` |
| `js_reference` | none | Embedded `USER_JSAPI.md` reference text (stateless) |
| `mcp_manual` | none | Embedded `USER_MCP_MANUAL.md` operating manual (stateless) |
| `doc` | `name` (string, optional), `section` (string, optional), `full` (bool, optional) | List the bundled reference docs, or return one, its outline, or one section (embedded, with `<dataDir>/docs` overlay) |
| `jssave` | `path` (string), `code` (string, optional), `last` (bool, optional), `overwrite` (bool, optional) | Save JavaScript by filename into `scripts/` (or absolute path) |
| `jslist` | none | List saved scripts as `[{name, size, mtime}, ...]` |

The `jssave` and `jslist` handlers share `saveJSScript` and `listJSScripts`
with the REPL counterparts (the ask host's `jssave` uses `saveAskScript`
instead), and the `js` handler uses the MCP-only `captureJSExecution`. All three produce structured JSON directly without going
through the shell parser. The REPL `js` command accepts a `-help` flag that prints the JS
API reference; MCP clients fetch the same reference via `js_reference`.

LLMs pull command and API references on demand via `mcp_reference` and
`js_reference`, the operating manual via `mcp_manual`, and the deep reference
docs via `doc`, rather than having them injected periodically.

#### `js` tool

Executes JavaScript in the Goja runtime.

Response shape:

```json
{"value": <return-value>, "output": "<print-output>", "submissions": [...]}
```

- `value`: the JSON-serialized return value of the last expression (omitted if `undefined`/`null`)
- `output`: captured `print()` output (omitted if empty)
- `submissions`: the outcome of each submission failure a JavaScript function threw during the run and the script caught (omitted if none); see [Submission Outcomes](#submission-outcomes)

Errors are returned as MCP error results. If `print()` output was produced before the error, it is prepended to the error message. A run during which a JavaScript function threw a submission failure, caught or not, also has the structured content described in [Submission Outcomes](#submission-outcomes), with every such outcome of the run.

The `code` argument is required.

The script runs under the tool call's context, but the MCP stdio server does
not currently deliver a client's cancel to a running tool:
`internal/apshellcli/mcp.go` starts it with `context.Background()`, and
mcp-go v0.27.0 handles one message at a time
and does not act on `notifications/cancelled`. So nothing stops a `js` call
before its script ends, an endless loop included, and the server answers no
other request meanwhile.

What does interrupt a script is a cancelled context. `scripting.GojaRunner`
interrupts the interpreter when the context it runs under is cancelled, as
the REPL's and apconsole's command context is on Ctrl-C, so an endless loop
ends and the execution lock is released. A run that ends while its context is
cancelled returns `script interrupted: <ctx.Err()>`, wrapping the context's
error whatever ended the run; when an error of the script's own ended it
before the interrupt (a host call failing under the cancelled context), that
error is wrapped too and its text follows (`...; the script ended with:
<error>`). A watcher goroutine per run delivers the interrupt and exits when
the run ends, and the runner clears any interrupt before and after each run,
so none reaches a later script. A host call running at the cancellation is
not cut short; it ends under the cancelled context. Its result never reaches
the script, so `jsapi` prints it on the script's output (`<fn>() ended after
the script was interrupted, returning: ...` or `..., failing with: ...`), a
returned value as one line of JSON cut at 256 bytes. A host call the script
starts after the cancellation, before the interrupt reaches it, does not run:
it throws `<fn>() not run: the script was interrupted (...)` and prints
nothing. See [USER_JSAPI.md](USER_JSAPI.md#stopping-a-script).

**Script time.** A runner given a budget (`GojaRunner.SetBudget`; only the
ask host sets one, `apshellapp.AskScriptBudget`, 30 s) meters each run's
script time with a clock in `internal/scripting/budget.go`. Everything
counts, including argument conversion and a getter that runs inside a host
call, except the blocking operations the bindings pause the clock for:
`jsapi`'s `defer a.blocking()()`, placed in each binding that waits on the
signer, algod, a plugin or a prompt, after it has turned its arguments into
Go values, so no JavaScript runs while the clock is stopped. Pauses nest,
and each resumes with the time left; no call gets a fresh allowance. When
the time runs out the clock interrupts the interpreter with
`scripting.ErrBudgetSpent`, leaving the operation in progress and its
context alone, so its own timeout and a cancel still apply. Cancellation
stays active during a pause and takes precedence: a run that ends once its
time ran out fails with `ErrBudgetSpent` whatever ended it, unless its
context was cancelled. `hostCall` treats a spent budget as it treats a
cancellation: a call that ends after it prints its outcome (`<fn>() ended
after the script ran out of time, ...`), and one started after it does not
run. The budget limits script time, not real time: a run of slow reads can
take far longer, until Ctrl-C.

#### `doc` tool

Lists or reads the reference docs bundled for a model operating apshell
(`CURATED_DOCS` in the Makefile, which leaves out maintainer and
operator-only docs). With no `name`, it returns the index: each doc's name,
first heading and size in KB. With `name` (with or without `.md`), a doc up to
16 KB comes back whole and a longer one as its outline, every heading below
the title with the size of its section, because a fetched doc is paid for
on every later turn of an ask. `section` returns one section with its
subsections: a heading matches by its text, ignoring case, spacing and
backticks, or else by the text's start, and `Parent > Heading` picks among
repeated headings; a heading that still matches several sections returns
their paths instead. `full=true` returns a long doc whole. Lines in fenced
code blocks are never headings.

#### `jssave` tool

Saves JavaScript code to a file for later execution via `js <file.js>`.

- `path` is required
- `code` is required unless `last=true`
- if `path` contains no `/`, it is saved under the data directory's `scripts/` folder
- otherwise, `path` must be absolute, so `/` must be the first character
- `.js` is appended if missing
- existing files are rejected unless `overwrite=true`

Returns `{"path": "<absolute path>"}` on success.

#### `jslist` tool

Returns saved JavaScript scripts in the data directory's `scripts/` folder.

No parameters. Response shape:

```json
[{"name": "<filename>", "size": <bytes>, "mtime": <unix seconds>}, ...]
```

Entries are sorted by name. Returns an empty array if the directory does not exist or contains no `.js` files.

### Configuration

The installer writes `$APCLIENT_DATA/.mcp.json` and
`$APCLIENT_DATA/.codex/config.toml` for the installed `apshell` binary and data
directory. `.mcp.json` supports MCP clients that read Claude-style JSON
configuration:

```json
{
  "mcpServers": {
    "my_aplane": {
      "command": "/path/to/my_aplane/bin/apshell",
      "args": ["--mcp", "-d", "/path/to/my_aplane/apclient"]
    },
    "my_aplane_2": {
      "command": "/path/to/my_aplane_2/bin/apshell",
      "args": ["--mcp", "-d", "/path/to/my_aplane_2/apclient"]
    }
  }
}
```

Codex reads project-scoped MCP configuration from `.codex/config.toml` when the
client data directory is opened as a trusted Codex project:

```toml
[mcp_servers.my_aplane]
command = "/path/to/my_aplane/bin/apshell"
args = ["--mcp", "-d", "/path/to/my_aplane/apclient"]
```

Each server instance uses its own data directory (`-d` flag), which determines
the config, caches, SSH identity, plugin catalog, and plugin activation config.

### Startup Sequence

1. Run the shared `clientenroll.LoadEnrolledClient` preflight: a default signer endpoint and a trusted signer host in the endpoint `known_hosts_path` are required, with MCP-specific hints. Whether the client's key is enrolled is known only to the signer, so an unenrolled key fails the startup connection instead. Failure exits non-zero before any other startup work.
2. Create `REPLState` with initialized runtime state and app facade.
3. Set `AutoConfirm: true` (non-interactive) and redirect REPL/app output to `os.Stderr`.
4. Save the real stdout for MCP transport, then redirect `os.Stdout` to `os.Stderr` so stray prints do not corrupt the JSON-RPC stream.
5. Initialize the command registry and the plugin runtime (`initPluginRuntime`).
6. Require an operational startup signer connection (`attemptStartupConnection`); MCP exits if the connection cannot be established.
7. Build the tool table (`mcpTools(state, mcpHost)`). The `execute` tool's description is the base reference plus discovered plugin `mcp.md` files.
8. Register the eight tools, each under the session lock (`lockMCPTools`), and serve over stdio using the saved real stdout.

### `execute` Routing

MCP and the REPL use the same parser, canonical registry lookup, handler, and
already-computed command result:

```
Command received
    |
    v
+------------------+
| Resolve built-in |-------> Aliases inherit their primary command policy
+--------+---------+
         |
         v
+------------------+
| Blocked?         |--yes--> Error before handler invocation
+--------+---------+
         | no
         v
+------------------+
| Execute once     |-------> command.Result
+--------+---------+
         |
         v
+------------------+
| MarshalMachine   |-------> JSON bytes in MCP text-content envelope
+------------------+
```

Every automation-enabled built-in and external plugin command returns a
`command.Result`. The REPL calls `RenderText`; MCP calls `MarshalMachine`.
Machine projections are explicit allowlists and never reconstruct results by
capturing terminal output. A structured success with nil, empty, or invalid
JSON is rejected.

Machine projections are allowlists. They omit secrets, authorization headers,
credential paths, raw config, signed transaction bytes not deliberately in the
contract, and terminal-only render lines. A plugin's `data` and `presentation`
are passed through to JS and MCP exactly as the plugin returned them, except
that JS `plugin()` sets `txids` and `steps` in `data` for a run that submitted
transactions.

JSON results are returned as text containing JSON bytes via `mcp.NewToolResultText(string(data))`, not as typed JSON content objects.

#### Submission Outcomes

Every submission goes through `internal/signing/ed25519.go::SubmitTransactionsWithContext`.
When it fails at or after the submit call, the error is a
`*signing.SubmissionError` with the IDs of every signed transaction in the
group, budget dummies included, how far the group got, and algod's HTTP
answer to the submit call when it gave one (`Answer`, its status and message
as given):

| `state` | `submitted` | Meaning |
|---|---|---|
| `submitted` | `true` | algod accepted the group, and the confirmation wait then ended with an error (a timeout, a pool error the node reported, a failed status read) |
| `unknown` | `false` | the submit call ended without a 400 answer from algod: with no HTTP answer (a lost connection, a timeout, the context ending during the call) or with another HTTP status, so algod may have the group |
| `rejected` | `false` | algod answered the submit call with HTTP 400. A group already in the ledger gets this answer too, so it says nothing about whether the group is on the network: the reason decides |
| `not_sent` | `false` | the context had ended before the submit call was made, so nothing was sent |

The vocabulary follows the SDK's `SubmissionError`: `submitted` is true only
when algod's submit call succeeded. aplane does not interpret algod's answer:
it says whether algod answered and hands over what algod or the confirmation
wait said, with no matching on its text. The error's text is unchanged, and
every layer above wraps it with `%w`. `appresult.SubmissionsFromError` reads
one outcome for each `SubmissionError` in the error, following wrapped and
joined errors, and for each one an `appresult.SubmissionFailures` error
reports. An error without one did not fail at a submit call or a
confirmation wait. It says nothing about submissions that completed before
the failure, such as earlier ones in the same script or plugin run.

Each outcome's `message` says what happened:

| `state` | `message` |
|---|---|
| `submitted` | `Submitted: algod accepted transaction(s) <ids>, and waiting for their confirmation ended with: <the wait's error>. Check these IDs on the network before retrying.` |
| `unknown`, with an answer | `Submission outcome unknown: algod answered the submit request for transaction(s) <ids> with HTTP <status>: <algod's message>. Check these IDs on the network before retrying.` |
| `unknown`, without | `Submission outcome unknown: the submit request for transaction(s) <ids> got no answer from algod, so they may have been accepted. Check these IDs on the network before retrying.` |
| `rejected` | `algod answered the submit request for transaction(s) <ids> with an error. Read the reason before retrying: a transaction already in the ledger is answered this way too.` |
| `not_sent` | `Not sent: the context had ended before the submit call for transaction(s) <ids> was made, so nothing was sent.` |

`execute` and `js` turn an error into an MCP error result through
`mcpErrorResult`. An error with no outcome and no unsubmitted item is its
text alone, even when the command returned a structured result with it.
Otherwise the first text content is the error text, then one sentence for
each outcome and one `<from> -> <to>: <reason>` line for each item that
failed before reaching algod. The second text content is JSON with `error`,
`submissions` and, when there are such items, `unsubmitted`; the command's
structured result is not attached, so each outcome is reported
once:

```json
{
  "error": "atomic transaction group failed: failed to sign and submit atomic group: confirmation failed: wait for transaction id AAAA… timed out",
  "submissions": [
    {
      "state": "submitted",
      "submitted": true,
      "txids": ["AAAA…", "BBBB…"],
      "error": "confirmation failed: wait for transaction id AAAA… timed out",
      "message": "Submitted: algod accepted transaction(s) AAAA…, BBBB…, and waiting for their confirmation ended with: wait for transaction id AAAA… timed out. Check these IDs on the network before retrying."
    }
  ]
}
```

An outcome's sentence names transaction IDs only, never transaction contents
or argument values. An unsubmitted item's reason is the item's own error text,
as a partly successful send already reports it in `items[].error`: a balance
check's amounts, or the signer's refusal. Nothing retries.

Commands that report items record each item's outcome as `submission` on the
item of their successful result: `validate`, and a non-atomic `send` or a
`sweep` in which some items succeeded. A `validate` in which every item
failed returns its result with an error whose text is `all N validation(s)
failed`. The shell result carries that error as its terminal failure: the
REPL draws each item and then returns it, which stops a script, while MCP,
which reads the structured result alone, returns that result, each item's
error and `submission` in it, and no error. A non-atomic `send` or a `sweep` in
which every item failed, one item included, returns its result with an error
whose text is `all N transaction(s) failed`, so the command fails: the REPL
draws each item and then returns the error, which stops a script. That
error wraps none of the items' errors, so no item's sentinel matches it and
the REPL renders each item's submission output once, in the result; it
reports the items' `SubmissionError`s as an `appresult.SubmissionFailures`,
so its MCP error result lists each item's outcome in `submissions`. An item
that failed before reaching algod (a balance check, the signer refusing or
unreachable, a signing error) has no outcome; the error reports its reason
as an `appresult.UnsubmittedFailures`, and the MCP error result appends one
`<from> -> <to>: <reason>` line per such item to its text and lists them in
`unsubmitted`, so the client can tell what to fix. A plugin
step whose submission failed is still a plugin result (see
[success:false Handling](#successfalse-handling)), with its outcome in
`submissions`.

JavaScript functions that submit throw their failure through `jsapi`'s
`throwSubmitError`, the one place they report it. The thrown `Error` carries
`txids` and, for one submission, `submission` (see
[USER_JSAPI.md](USER_JSAPI.md)). `throwSubmitError` also records the outcomes
in the run's recorder, which the `js` tool sets with `jsapi.RecordSubmissions`
on the run's context, so the tool reports every outcome of the run whether
the script caught the error or not, on a successful result and on an error
result alike. A function that does not throw, such as a `sweep()` in which
only some items failed, records nothing; its result's items carry their
errors. The REPL output is unchanged: it prints the error text and the
submission output, which lists the IDs, and nothing of the outcome.

#### Blocked Commands

| Command | Reason |
|---------|--------|
| `js` | Use the `js` MCP tool instead |
| `jssave` | Use the `jssave` MCP tool instead |
| `jslist` | Use the `jslist` MCP tool instead |
| `help`, `h` | Use `mcp_reference` instead |
| `config` | Use the safe `status` command instead |
| `script` | Issue commands individually or use `js` |
| `enroll` | Client enrollment needs interactive host trust; run it in a real apshell |
| `cosigner` | `cosigner status` is unavailable through MCP; use apshell directly |
| `endpoints add` | Guided cosigner endpoint setup needs interactive host trust and an operator approval wait; other `endpoints` subcommands remain structured |
| `endpoints create --role signer` or `other-signer` | Through MCP a signer endpoint comes only from the operator's exported envelope, by `endpoints import`; `create` of a cosigner endpoint remains structured |
| `plugins enable`, `plugins disable` | Which plugins run in apshell, and may ask the signer to sign, is for a person to decide; `plugins` and `plugins <name>` remain structured |
| `clear`, `cls` | Terminal clearing has no machine meaning |
| `quit`, `exit`, `q` | Use MCP disconnect instead |
| `keyreg` (no args) | Paste mode requires interactive input |

Policies are attached to primary registry commands after alias resolution, so
aliases cannot bypass a block. One-shot `simulate <command>` runs the command
it names, so `mcpAutomationRefusal` applies that command's policy as well:
`simulate keyreg` is refused like `keyreg`, and so is a simulated command MCP
blocks. Explicit `keyreg` arguments and non-`add` `endpoints` subcommands
remain structured.

### stdout/stderr Separation

MCP uses stdout exclusively for JSON-RPC transport. All other output goes to
stderr:

```go
mcpStdout := os.Stdout    // Save real stdout for MCP
os.Stdout = os.Stderr     // Redirect process stdout to stderr
state.SetOutput(os.Stderr) // REPL/app output goes to stderr
```

This prevents stray `fmt.Printf` calls from corrupting the MCP transport.

### Plugin Behavior

#### success:false Handling

Plugin commands that return `success: false` (e.g., usage messages, validation
errors) are returned as normal MCP tool results with the full JSON payload,
not as MCP transport errors. This matches the REPL contract where these are
informational messages, not hard failures. A step whose submission failed at
or after algod's submit call is reported the same way, with `success: false`,
the steps that completed in `steps`, and the failing step's outcome in
`submissions` (see [Submission Outcomes](#submission-outcomes)).

#### Plugin Documentation (mcp.md)

Plugins can include an `mcp.md` file in their directory to provide
LLM-specific instructions. At startup, the MCP server discovers plugins and
appends any `mcp.md` content to the `execute` tool description. A model
provider's `mcp.md` is never appended: its commands are not an agent's (see
[ARCH_PLUGINS.md](ARCH_PLUGINS.md#model-providers)). Because `mcp.md`
is read on the host outside the plugin sandbox, it must be a regular file (never
a symlink, directory, or FIFO) inside a non-symlink plugin directory and at most
64 KiB; non-conforming files are ignored with a warning.

```
plugins.available/my-plugin/
|-- manifest.json
|-- my-plugin
|-- mcp.md            <-- Auto-loaded into MCP tool description
`-- checksums.sha256
```

The `mcp.md` should describe commands, parameters, return data shapes, and
usage notes that help the LLM use the plugin correctly. Example:

```markdown
# My Plugin

- `my-plugin action <account>` — Example command description

Document commands, parameters, return data shapes, and usage notes that help
the LLM use the plugin correctly.
```

### Concurrency

MCP calls may overlap, and every tool's handler shares one shell session, so
`lockMCPTools` runs each handler under one mutex. The handlers in `mcpTools`
take no lock of their own. mcp-go v0.27.0's stdio server handles one message
at a time, so today the lock is a safeguard against a transport that
overlaps calls.

## Embedded Agent (`ask`)

`ask <question>` gives a model the MCP tool surface from inside an
interactive shell. The model runs in a [model provider
plugin](ARCH_PLUGINS.md#model-providers); apshell runs the loop and the tools.

```
REPL line "ask ..."  -->  apshellapp.RunAsk  -->  modelask.Ask.Run  <-- complete -->  provider plugin
                                |
                     askTools (mcpTools, askHost)
                                |
             command registry / Goja / plugins / signer
```

`internal/modelask` owns the loop, behind two interfaces: `Provider` (one
`complete` call) and `ToolExecutor` (the offered tools and one call). It
holds what any client-side host needs to run a model over its tools: the
loop, reply and call checks, the paid-turn and size checks, the provider's
status check and adapter (`PluginProvider`, over a plugin host's
`providerStatus` and `complete`), provider selection and consent
(`Consent`, over the host's scope). The host supplies the system prompt,
the limits (`Limits`) and the conversation so far, and gets the
conversation back with the ask's messages after it.
`internal/apshellapp/ask.go` is apshell's use of it: its prompt, its limits,
a fresh conversation for each ask, and its scope. `internal/apshellcli/ask.go`
owns the command, consent, the executor over the shared table and
rendering. No MCP library type crosses into `apshellapp` or `modelask`.

**Who may ask.** Only a line a person typed at the top level of the
readline REPL or the apconsole shell pane starts an ask. The REPL's prompt
loop and the pane's `Session.ExecuteLineCaptured` alone set
`Command.Interactive` (through `parseTypedLine`), and it reaches the handler
as `command.Context.Interactive`. Every nested dispatch builds its `Command`
without it, so `script`, one-shot `simulate`, MCP, the agent's own `execute`
and the basic fallback REPL cannot start one. `ask`'s automation policy is
blocked as well, which refuses it to `execute`. An ask line is taken whole,
not tokenized: a question's apostrophes and `#`s are not shell syntax.

**In apconsole.** The pane receives a command's output when the command
ends, except what the command flushes (`REPLState.flushOutput`), which
`Session.captureOutput` delivers at once on the pane's progress lines, in
order. Every prompt flushes first, a line prompt and a host-key prompt
alike, so the person sees what they are asked about, such as the consent
text or a plugin's review; the ask also flushes before its first model turn
and before and after each tool call, so its progress shows as it goes. The
REPL's output is live, and flushing there does nothing.

**Provider and consent.** An ask uses the first model provider
`plugins.yaml` enables (`modelask.SelectProvider`): with none it says so and
sends nothing, and with several it warns once a session, naming the one it
uses and the others. Each ask first
asks the provider for its settings (`providerStatus`, checked before they
are shown), then prints the provider, the model, the network and the signer,
and for a metered provider the network it pays on, so both networks show on
every ask. The first ask in a session shows what leaves the machine (the
question, the tool descriptions with the plugins' `mcp.md`, and every result
the model asks for), what the model can do, the model, the routing
requirements, and a metered provider's payer and spending limits, and asks
to allow it. The answer holds for the session, for that scope
(`apshellapp.AskScope`: provider, network, signer endpoint and connection,
and the plugins an agent can reach) and for those settings
(`modelask.Consent`); an ask under any others asks again. Every turn
carries the settings revision agreed to, and the provider refuses a turn
under any other. Declining sends nothing.

**The loop** (`RunAsk`, through `modelask.Ask.Run`):

1. Each ask has a 128-bit random ID and a fresh conversation: the host's
   system prompt, then the question. Nothing is kept between asks, so the
   person cannot answer the model, and the system prompt says so: the
   model must not ask a question or for confirmation, but carry out a clear
   request, or change nothing and say what is missing.
2. Each round sends the conversation and the tools, as OpenAI chat
   messages and function tools derived from the table's schemas. A request
   whose params encode to over 512 KiB is not sent, and the ask ends:
   nothing is truncated or dropped to make it fit. A document, the result
   of `js_reference`, `mcp_manual`, `mcp_reference` or `doc`, that would
   take the next request over is replaced by an error telling the model
   its size and the room left, and to ask for a smaller document
   (`ToolExecutor.Unsent`).
3. A metered provider's reply is used only with billing in the payer's
   asset, a verified receipt and a settlement pending or confirmed
   ([ARCH_PLUGINS.md](ARCH_PLUGINS.md#complete)): otherwise the ask ends.
   The reply must be one assistant choice. Text with `finish_reason` `stop`
   is the answer. Tool calls with `finish_reason` `tool_calls` are a batch,
   checked whole before any call runs: unique IDs, and arguments that are
   one JSON object. A reply may make any number of calls, up to what is
   left of the ask's 32.
   A call whose arguments do not match the tool's schema (an unknown,
   missing or mistyped argument) runs nothing and counts against the 32: it
   is answered with an error result giving the reason, so the model can
   call it again. So is a call to a tool the ask does not offer, whose
   error names the tools there are. Two kinds of reply are not kept, and
   none of their calls runs: one with `finish_reason` `length`, cut off at
   the provider's output limit, calls or not (`modelask.CutOff`), and one
   that asks for more calls than the ask has left (`modelask.TooManyCalls`).
   The conversation keeps a placeholder in the model's place and a note in
   the person's role telling the model why (cut off, so write less in one
   reply; or asked for N calls with M left, so make fewer), so the roles
   still alternate, and the ask goes on within its rounds; `Result.Notes`
   holds the positions of the host's messages. Two such replies in a row,
   of either kind, end the ask (`RepliesRefused`); a kept reply starts the
   count again. Anything else ends the ask; nothing is retried.
4. Calls run one at a time. The person sees each call that acts
   (`execute`, `js`, `jssave`, `jslist`) before it runs, with its outcome
   after; document reads and calls to unknown tools are not shown. Before
   each call and each round, a cancel (Ctrl-C) ends the ask;
   during a model turn it cancels the turn with `cancelComplete`
   ([ARCH_PLUGINS.md](ARCH_PLUGINS.md#cancelcomplete)), and the ask says
   when the provider did not confirm and was stopped.
   Each result goes back to the model as a `tool` message with its call's
   ID: the MCP `CallToolResult` JSON, with its error flag and ordered
   content. Prompt answers never go to the model.
   The host counts no spend: what turns cost is bounded by the provider's
   own per-ask and daily limits, which consent shows.
   A turn the model never replied to, or whose replies the host kept none
   of, leaves nothing in the conversation, the message that started it
   included.
5. A call whose outcome ends the ask is its last: one the watch halts the
   ask on (below), or one that changes the ask's scope.
6. Round 20, or any round after the 32nd call, offers no tools, so the
   model must answer.

Every ask ends by printing the answer or why it stopped, and nothing else:
no header, counts, transaction list or charges. A submission's transaction
IDs and state are in the output of the call that made it: a command prints
its own, and after a `js` call the ask lists the submissions algod accepted
for it (`AskWatch.CallSubmissions`), which a script prints only if it
chooses. A failure's output names the IDs to check before retrying. The
payer's `status_command` and `recover_command`, shown at consent, show the
payer's state and recover unfinished payments; consent also shows the
payer's limits and its balance as the provider last read it, or unknown,
which never holds up the ask. The answer and every error that can carry
model or plugin text are escaped (`termsafe`).

**Waiting and stopping.** An ask goes on only while every submission it
makes is known to be confirmed. `apshellapp.AskWatch` carries this: the ask
command creates it over the command's context, and every command, script and
signer request the ask runs gets the watch's context, through
`bindCommandContext`, which also binds the signer client's fallback context.
`internal/submitwatch` puts the watch on a context, and the layers that see
outcomes report to whatever watch they find there:

| Source | Event |
|---|---|
| `signing.SubmitTransactionsWithContext`, the submission boundary | `Accepted` when algod takes the group, `Confirmed` after the wait, `Failed` with the `*signing.SubmissionError` of every failure at or after the submit call (`not_sent` included) |
| `signerclient`'s sign-family requests (`/sign`, `/sign/rotating/sign`, `/sign/component`) | `Refused` with the `*signerclient.HTTPStatusError` of a non-200 answer |
| The item loops of non-atomic `send`, `sweep` and `validate` | `Unsubmitted` when an item fails before its submit call |
| The plugin step loop, `processPluginResultStructured`, for the REPL, MCP and JS `plugin()` | `Unfinished` when a run fails after a step it submitted, before its result reaches MCP or the script: neither reports a plugin's own failure as an error |
| `confirm` in the REPL | `Declined` when the person declines, or the prompt cannot be read |

Under a watch, every path that takes a wait option waits: the shell's
parsers and the JavaScript `send`, `sweep`, `sign` and option-taking
helpers resolve the wait with `submitwatch.Wait` while building the request,
before anything branches on it, so `nowait` and `{wait: false}` have no
effect in an ask. Outside an ask nothing changes.

The watch halts the ask on the first of these, and the halt cancels the
ask's context, so nothing more is signed, sent or dispatched under it, even
from JavaScript that catches the error:

| Halt | Cause |
|---|---|
| `HaltSubmission` | Any failed submission: `submitted` (accepted, confirmation failed), `unknown`, `rejected` or `not_sent` |
| `HaltDenied` | A signer denial: `forbidden` (operator, policy or cosigner policy), `rekey_target_not_listed`, `rekey_target_not_valid`. Other refusals, `locked` among them, decided nothing and reach the model as errors |
| `HaltDeclined` | A declined confirmation, or one that could not be asked. Plain questions (`yesNo`), such as the incentive-eligibility question, do not halt |
| `HaltPartial` | A tool call with an accepted submission that ended in an error, or in which an item failed before its submit call; at once, mid-call, for an `Unfinished` plugin run beside an accepted submission |
| `HaltUnconfirmed` | A tool call that leaves an acceptance whose confirmation the watch never saw: the backstop for a path that did not wait |

`askTools.Call` brackets each call with `BeginCall` and `EndCall`; the halt
is the call's stop value, so the call is the ask's last and the model is not
asked again. An interrupt (Ctrl-C) ends the ask as an interrupt and halts
nothing. A failure with no
side effect, such as an unknown account, is an ordinary tool error the model
can correct. Simulation, plugin escrow operations and MCP outside an ask are
unchanged.

**Host differences.** The ask host differs from MCP in these ways:

| | MCP | Ask |
|---|---|---|
| Prompts | `AutoConfirm` on: prompts are refused or skipped | The REPL's prompts, answered by the person; the model cannot answer them |
| JavaScript | The session's runner and last snippet, with no time limit | A runner and last snippet of the ask's own, the person's restored after; each call has 30 s of script time ([Script time](#js-tool)) |
| `jssave` path | A filename in `scripts/`, or an absolute path | A single filename in `scripts/`, written through an `os.Root` on the folder: created exclusively, or replaced by rename only with `overwrite`; a link or folder at the name is refused |
| `execute` output | The machine result only | The machine result to the model, and the command's own rendering to the terminal |
| Lock | `lockMCPTools` | None: the ask command holds the session's `runtimeMu` |

**History.** The REPL turns readline's automatic history off and saves each
line itself, leaving out ask lines, failed and cancelled ones included. A
command's prompt answers are saved as before. The apconsole pane leaves ask
lines (`apshellcli.AskLine`) out of its own history and the history file,
and saves no prompt answers.

### Chat (`chat`)

`chat` is a conversation with the same model over the same tools, in the
window `apdeploy chat` uses (`internal/chatui`).

```
REPL line "chat"  -->  chatui.RunWindow  -->  chatSession.Send  -->  apshellapp.Chat.Send  -->  modelask.Conversation.Send  -->  modelask.Ask.Run
                                                     |
                                          askTools (mcpTools, askHost), one AskWatch a turn
```

**The engine** (`modelask.Conversation`) is the one apdeploy's chat runs
on: the kept history, closing and dropping a turn that did not finish,
consent checked before each send against the host's scope and the
provider's settings, the size limit, and the log `/save` renders, with the
host's notes marked. A host gives it its prompt and limits, and for each
turn its scope and tools (`modelask.Host`). `apshellapp.Chat` is apshell's:
its chat prompt (the person replies and confirms in the window, a decline
ends the turn), an ask's limits for each turn (20 rounds, 32 calls), and
`AskScope` through the provider. `/save` writes `chats/chat-TIME.md` in
the data directory, mode 0600, created exclusively; the doc tool reads only
`docs/`, so the model never reads a transcript.

**Who may chat.** As for `ask`, only a line typed at the readline REPL's
prompt (`Command.Interactive`), with the automation policy blocked; and the
REPL's terminal (`REPLState.terminal`, set by `StartREPL`, stdin and stdout
both terminals). So scripts, MCP, the agent's `execute`, JS, apconsole's
pane and the basic REPL cannot start one. The command holds `runtimeMu` for
the whole chat, as an ask does; the window's goroutines run each turn, each
read of the provider's settings for the consent and each command such as
`/balance`, and `chatSession.close` cancels and waits for all of them
before the shell is given back.

**Each turn** runs as an ask: a fresh `AskWatch` over the window's turn
context, bound as the command context, so every command and signer request
runs under it, a halt cancels it, and Ctrl-C ends it. One JavaScript
session serves the whole chat. `askTools` runs in window mode: it prints
no `[ask]` lines, and the window shows each call (`chatSession.Call`).

**The shell's input and output.** While the window is open
(`REPLState.enterChat`), `REPLState.Out` is the session, which files what
each command writes under the running call (`chatOutput`, by the
`CallStarted` ID) and turns what is written outside a call into the turn's
notices. A call's output is kept twice: a copy to show under the call, cut
at 64 KiB and escaped once each time it grows, and what a question has yet
to show, which is never cut. Every `[y/N]` question, `confirm`'s and
`yesNo`'s, goes to `chatSession.prompt`, which raises a chatui question
(`TurnIO.Ask`) below all the call wrote since the last question, APlane's
own review last, and blocks the call until the person answers. A question
below more than 1 MiB is not asked: `confirm` takes the refusal as a
decline (`HaltDeclined`), as it does no, Esc, and a question closed by a
cancel. Any other read of the person's input (`readPromptLine`'s line,
`readInteractiveLine`, so `readLinesUntil` too) is refused
(`errChatReadsPromptsOnly`), so a chat reads no secret: the only answers it
takes are yes and no. No package apshell links reads a hidden line, masks
one or puts the terminal in raw mode, and only the listed REPL, line
reader, script and MCP functions use standard input
(`test/arch/shell_secret_reads_test.go`). The restore runs however the
window ends, a panic, which `RunWindow` returns, or a cancel included.

**Answering a question.** The window asks yes or no for the consent, a
turn's question and whether to leave while a turn runs, and takes the
answer one way: it waits for a quiet moment (a bubbletea tick, 300 ms,
from when the question is put in place, since bubbletea does not say when
it has drawn it), and every key before the moment ends is dropped and
starts it again. Then `y` or `n`, a key read alone, picks the answer and
starts the wait once more, and a separate Enter after it gives it; any
other key takes the pick back and starts the wait again. So a `y` counts
only after a quiet moment, and so does the Enter after it: a message typed
straight through a question, with a `y` in it and an Enter at its end, a
paste, several runes read at once and a held Enter do not answer it. After
a key of a message, typed in the composer or at the question, the wait is
1.5 s, so a slow typist's "why" does not answer with its last letter. The
scroll keys move through what it asks about at any time and count as no
answer. Esc declines a question or the consent, and stays at the leave
prompt. A question taller than the transcript shows, beside its prompt, how
many of its lines are out of view and the key that shows them (`pgup: N
more lines above`); it is a hint and holds nothing up. Plain mode, for no
terminal, reads its consent as a line, and a host's question as the next line
of the input: `y` or `yes` agrees, and the end of the input ends the turn.

**Signer waits.** During a chat the shell's progress lines
(`REPLState.ProgressLine`), the signer client's "Waiting for approval from
Signer..." among them, go into the call's output and onto the window's
status line (`TurnIO.Activity`) until the call writes more, submits or
ends: the turn's submit watch clears it when algod accepts a submission,
so the signer's answer does not stand through the wait for confirmation. A
cancel ends the sign request's context, and the client withdraws it with
`/sign/cancel`.

**Confirmations a chat cannot reach.** A model provider's commands run only
when typed at the prompt (`ErrProviderCommand`), and the window takes no
shell command, so a provider's settings change and its payer's transfers
are never confirmed in a chat. Their prompts would go through the same
reader.

## Deployment Client (`apdeploy`)

`apdeploy` is the client an assistant, or a person, uses to build signer and
cosigner networks from empty nodes. It has its credential directory, the
nodes it knows, its enrollment at a node, each node's status, the withdrawal
of its own changes, the deployment file with its plan, apply and status, the
[tools](#apdeploy-tools) that give an assistant the same over MCP, and a
[chat](#apdeploy-chat) that gives them to a model provider plugin's model.

### Boundary

`apdeploy` reaches a node only over SSH, with its own key enrolled there in the
agent role (`auth.RoleAgent`, principal `agent:SHA256:<fingerprint>`). It is
never an admin: it speaks neither IPC nor the admin protocol, and links no
store package. Of `internal/signerapp` it links only the offline policy
checks, as `appolicy` does. It shares nothing with `apshell`: not its data
directory's SSH identity, its `endpoints.yaml`, `internal/engine/connect` or
`internal/clientenroll`. It shares apshell's client data root only for its
chat's model provider plugin: `plugins.yaml`, `plugins.available/` and
`plugin-state/`.

```
cmd/apdeploy             flags, prompts, rendering, the MCP transport, the chat's adapter, clientlog host
internal/netlang         the network language: parse, compile, describe (text and names in, files out)
internal/apdeployapp     credentials, nodes, enroll, status, changes, plan, apply, deployment status, tools, the chat (typed requests and results)
internal/chatui          the chat window and plain mode, over a host's session (no host's code)
internal/modelask        the ask loop, its checks, the conversation engine, and the model provider adapter
internal/deployment      the deployment file: parse, validate, references, order, resolved form (bytes in, values out)
internal/sshtunnel       SSH connection, host-key pins, enrollment, HTTP over SSH channels
internal/signerclient    the node's HTTP API
```

`cmd/apdeploy` is adapter-only, as `cmd/apshell` is: the workflows live in
`internal/apdeployapp`, which the MCP tools call too. API requests name
the authority `node.aplane.invalid:80`; `sshtunnel.NewHTTPTransport` carries
each connection over an SSH channel to the node's API and dials nothing
else, so nothing listens on the agent's machine.

### Credential Directory

The `apdeploy` directory in the client data directory, which is `-d DIR` or
`APCLIENT_DATA`, as for apshell. With neither, a command refuses to run. The
two clients share the endpoints and the pinned host keys in it, not a
credential: apdeploy's key is its own.

| Path | Mode | Content |
|---|---|---|
| `DIR/apdeploy/` | 0700 | The directory |
| `id_ed25519` | 0600 | The agent's Ed25519 SSH key. Only `init` makes it, through `sshtunnel.CreateIdentityKey` |
| `id_ed25519.pub` | 0644 | Its public key, for the operator to hand to a node's operator. Every `init` writes it from the key; apdeploy never reads it |
| `apply.lock` | 0600 | Empty. `apdeploy apply` and the tools that generate a key, file a change or write files hold a lock on it, so one of them runs at a time with these credentials |

- **Every command but `init`** refuses the directory when it is missing, a
  symlink, not a directory, or has any group or other permission bit, and
  refuses `id_ed25519` or `apply.lock` when one is a symlink, not a regular file, or has a group or other bit. A missing
  directory or key is `ErrNoCredentials`, the rest `ErrUnsafeCredentials`.
  The check covers the directory and its files, not the client data directory
  around it, whose endpoints and pins are guarded as they are for apshell.
- **`init`** makes the directory, 0700, or narrows an existing one to 0700
  and says so on stderr, even when it then fails. When the directory had a
  group or other write bit and init failed before writing `id_ed25519.pub`, it
  adds that another user could have changed that file meanwhile.
  It refuses a symlinked directory, and a key that is a symlink or open to
  group or other users, which another user may have read: it narrows the
  directory, never a key. It never replaces a key, which a node may have
  enrolled: run again, it reports the key there.
- **`id_ed25519.pub`** is written from the key by every `init`, through a
  temp file renamed over it (`fsutil.ReplaceFile`), at 0644, so the file the
  operator hands on never names another key: one an earlier key left, or one
  another user put there while the directory was open. `init` says so when
  the file held anything else, and refuses a symlink there.
- **The key file is the only credential.** Every connection sets
  `RequireIdentityFile`: a missing key is `ErrNoIdentityKey`, never a new key
  or the SSH agent's keys.
- **The nodes are the endpoints** in the client data directory's
  `endpoints.yaml` (`config.LoadClientEndpointRegistry`; see
  [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#endpoint-registry)), whatever their
  role: a node's name is its alias, and the node says its own role. apdeploy
  reads the file and never writes it: a person adds a node in apshell. (An
  assistant over apshell's own MCP can still create and delete cosigner
  endpoints and delete an `other-signer`; a node at a new address stays refused
  until a person runs `enroll`.) A signer other than the client's default has the role
  `other-signer`. An endpoint's `known_hosts_path` applies to apdeploy; its
  `identity_file` is apshell's key and does not. No node state is cached: a
  command reads the node.

### Commands

```
apdeploy [-d DIR] init
apdeploy [-d DIR] enroll NAME [--label TEXT]
apdeploy [-d DIR] nodes [NAME]
apdeploy [-d DIR] keys NODE [--json]
apdeploy [-d DIR] keytypes NODE [--json]
apdeploy [-d DIR] references NODE [--json]
apdeploy [-d DIR] change list NODE [--cursor CURSOR] [--json]
apdeploy [-d DIR] change withdraw NODE ID
apdeploy [-d DIR] show NETWORK [--json]
apdeploy [-d DIR] export NETWORK DEPLOYMENT-DIR
apdeploy [-d DIR] plan FILE [--json]
apdeploy [-d DIR] apply FILE [--json]
apdeploy [-d DIR] status FILE [--write-resolved PATH] [--json]
apdeploy policy check FILE POLICY [--json]
apdeploy policy explain FILE POLICY
apdeploy policy try FILE POLICY --from ADDR --to ADDR|self --network NAME [--amount N] [--asset-id ID] [--fee N]
               [--close-to ADDR] [--clawback-from ADDR] [--rekey-to ADDR [--rekey-held]] [--answer CHECK-ID=FILE]... [--json]
apdeploy [-d DIR] policy context NODE [--json]
apdeploy [-d DIR] policy template NODE [--json]
apdeploy policy template --role signer|cosigner [--json]
apdeploy [-d DIR] --mcp --workspace WORKSPACE
apdeploy [-d DIR] chat --workspace WORKSPACE [--plain]
apdeploy --version
```

| Command | What it does |
|---|---|
| `init` | Makes the credential directory and key, or reports the key there, writes `id_ed25519.pub`, and prints the key's fingerprint and public key |
| `enroll` | Asks the node to enroll the agent's key as an agent (`RequestEnrollment` with `auth.RoleAgent`, the `enroll-agent` exec) and prints `pending SHA256:<fingerprint>`, or `enrolled` when the node holds the key already. The whole request, dial to answer, is bounded at 60 seconds: the node answers at once, and the operator approves later. The label is trimmed as the node records it, and printable ASCII of at most 64 bytes, as a node admits. With none given it is `apdeploy-<hostname>`, the hostname's bytes outside printable ASCII and its spaces dropped and the label cut to 64 bytes, or `apdeploy` when nothing is left. For a node with no pinned host key it first connects once under the agent's key and shows the key: the prompt goes to stderr, the answer comes from stdin, and only `y` or `yes` trusts it. See **Host keys** |
| `nodes` | Reads each node's `/status`, or one node's, over its own connection: the node's role, its state, the role it holds the agent's key in, and `agent_changes` (`review` or `direct`) |
| `keys`, `keytypes`, `references` | `list_keys`, `list_keytypes` and `list_references` for a person (`Agent.Keys`, `KeyTypes`, `References`, which the tools call): a table of each key's selector, label, type and generator; each type with the parameters it takes; each reference's name, type and Witness Key ID. `--json` prints the tool's result |
| `change list` | `list_changes` (`Agent.Changes`): a page of this agent's changes on NODE, newest first, a line each with its ID, state, filing time and subject, and a stale mark or the operator's reason under it. A page that is not the last ends with the command for the next, `--cursor` set; `--json` prints the tool's result |
| `change withdraw` | Withdraws a pending change of this agent's, of any kind (`DELETE /changes/{id}`), and prints what it was: its subject, when it was filed and its content's digest. NODE is an endpoint alias, and ID is checked to be a change ID before it is put in a request. One withdrawn already is a success, so a run whose answer was lost can be repeated; one in any other state is `ErrChangeNotPending`, which names that state. A node answers another agent's change as it does one that does not exist. The plan names this command for a change the file does not ask for |
| `show` | Compiles a [network file](#network-file) and prints what it means, account by account, and what holds each rule; `--json` prints the `netlang.Description` struct. It reads no node |
| `export` | Writes the deployment and policy files a network file compiles to, in a directory it makes if there is none. It replaces no file |
| `plan` | Reads FILE, a deployment file or a network file, the files it names and every node it uses, and prints what apply would do; `--json` prints the `Plan` struct. It writes nothing. See [Deployment Plan](#deployment-plan) |
| `apply` | Carries the plan out, and prints what it wrote, the plan read afterwards, and who acts next; `--json` prints the `ApplyResult` struct. See [Deployment Apply](#deployment-apply) |
| `status` | Says where the deployment stands, and what it hands to people; `--json` prints the `DeploymentStatus` struct. It writes nothing on any node, and no file but the one `--write-resolved` names. See [Deployment Status](#deployment-status) |
| `policy` | `check_policy`, `explain_policy` and `try_policy` for a person (`apdeployapp.CheckPolicy`, `ExplainPolicy`, `TryPolicy`), as `check`, `explain` and `try`: the same code over FILE's directory as the workspace, POLICY taken from the current directory and then relative to it, each flag a tool argument, `--answer` read from a file anywhere, as `appolicy try` reads one. Each `@node.label` is a pinned key's selector, or a stand-in until it exists, and the output names the key again. It reads no node and no credential directory, so `-d` is not needed. Exit 1 for a check with an error or a file that is no policy document, 2 for arguments the tool refuses, a path outside FILE's directory, or an invalid deployment file |
| `policy context`, `policy template` | `policy_context` and `policy_template` (`Agent.PolicyContext`, `PolicyTemplate`): what NODE evaluates policy with, as rows of its role, networks, assets and digests; and NODE's default document, or with `--role` the one APlane ships (`ShippedPolicyTemplate`), printed as it is. These read a node and need the credential directory, but for `--role`, which reads neither. `--json` prints the tool's result |
| `--mcp` | Serves the tools over `WORKSPACE` until the client disconnects or apdeploy is interrupted, and then exits 0. See [apdeploy Tools](#apdeploy-tools) |
| `chat` | Talks with a model provider plugin's model over the tools, in a window or line by line, until the person leaves; exit 0 then. See [apdeploy chat](#apdeploy-chat) |

**Host keys.** apdeploy and apshell share the pins: the endpoint's
`known_hosts` file. Only `enroll` trusts a host key on first use, and only
interactively; a pin apshell made serves as well. Every other connection sets
no approval handler, so a host with no pin is `ErrUnknownHostKey`, reported
with apdeploy's advice to run `enroll`. A pin that differs is always
`ErrHostKeyMismatch`, never replaced: a person checks the new key with the
node's operator, removes the old line from `known_hosts`, and enrolls again.

**`nodes`** is node-level: whether apdeploy can work on the node, not whether
a deployment has converged. A node that cannot be read is reported with a
code, and the other nodes are still read:

| Code | Meaning |
|---|---|
| `ok` | The node answered and holds the key in the agent role |
| `not_agent` | The node answered but holds the key in another role |
| `not_enrolled` | The node refused the key: its enrollment is pending, rejected or revoked, which the node does not tell apart |
| `host_key_unknown` | The endpoint's `known_hosts` file pins no host key for the node |
| `host_key_mismatch` | The node's host key is not the one pinned |
| `unavailable` | The node could not be reached or did not answer |

```text
$ apdeploy nodes
NODE              STATUS        NODE ROLE  STATE     AGENT ROLE  CHANGES
finance-cosigner  not_enrolled  -          -         -           -
finance-signer    ok            signer     unlocked  agent       review
finance-cosigner: the node refuses this agent's key: its enrollment is pending, rejected or revoked
```

**Output.** Results go to stdout; prompts, warnings and logs go to stderr.
Text a node sent, an error, and a path the operator gave are escaped with
`termsafe.Line`, and so is a URL; an endpoint alias and an enrollment label are
printed as they are, since only text safe to show passes their checks. The exit code
is 0 on success, `-h` included, which prints apdeploy's usage after any
command. It is 1 when a command fails, an unreadable `endpoints.yaml` included,
when `nodes` finds a node that is not `ok`, when `apdeploy plan` or
`apdeploy apply` has an operation blocked, in conflict or to withdraw (a
wait is 0), when `apdeploy status` finds the deployment `blocked` or in
`conflict` (`pending` is 0) or does not write the resolved manifest it is
asked for, because the deployment is not `converged`, its files changed while
the nodes were read, or the file exists already, or when one of them is
interrupted. It is 2 for a usage
error, an invalid node name, URL or change ID given on the command line, an
invalid deployment or network file and a path its workspace refuses included.

### Network File

A file whose name ends in `.net` is in the network language: one-line
statements that describe accounts on one signer, what each may do, and what
cosigners sign for them.
`internal/netlang` compiles it to an `aplane.deployment.v1` file and the policy
files that names, in memory; `plan`, `apply` and `status` then parse and bind
those as they do files, so every check of a deployment applies. The statements
are in [USER_APDEPLOY.md](USER_APDEPLOY.md#2-describe-a-network).

- **Same input, same bytes.** The compiler is pure. The same file and the same
  names give the same deployment and policies, so an apply after a failure goes
  on from what the node holds.
- **Names** come from apshell's data directory (`apdeployapp.clientNames`): the
  networks in `config.yaml` and its `networks_allowed`, and the alias, set and
  ASA caches. A dynamic set (`@all`, `@signers`) is refused, since a program's
  list is fixed. An account may not have an alias's name. The plan and
  the description carry each alias and set used with its addresses.
- **Nothing is guessed.** An account the file's rules limit needs a statement on
  sending, on rekeying and on fees. A problem is a `netlang.Problem` with its
  line; all are reported at once, and exit 2.
- **Layers.** The account's program holds who it may pay, its rekey-to list,
  its fee limit and what its cosigner must sign. The signer's policy repeats
  these and adds which asset may go to whom, which a program cannot say; the
  cosigner's adds the most it signs for and the rekeys it allows. `Describe`
  names the layer of each rule.
- **Cosigners.** `needs X for payments` compiles to a cosigner of the default
  scope, and `may be rekeyed anywhere with X` to `rekey_authority:
  spending_key` with one, scoped `rekey_only` when payments need none. No
  statement says that a cosigner signs everything: a rekey to a listed address
  never asks it. Each account has a witness key and a reference of its own,
  `SIGNER--ACCOUNT` (a digest stands for an endpoint name no key label can
  hold), so a cosigner's document governs one account and those that
  may be rekeyed to it. A limit is the document's, on every route. An ASA's
  decimals come from apshell's built-ins or cache.
- **Anchors.** `ed25519 anchor, guarded by falcon` makes a native key and a
  bounded key `NAME-guard`, and a rekey from one to the other. An anchor's
  address does not depend on its rules, so anchors can name each other; bounded
  accounts that do are refused as a cycle. No account may be rekeyed to an
  anchor, whose plain key nothing limits.
- **The prompt.** `apdeploy edit` (`cmd/apdeploy/edit.go`, readline) adds lines
  through `apdeployapp.NetworkEdit`, which keeps no copy: each call reads the
  file, and a change is written before it returns. `netlang.Check` compiles an
  unfinished file, and marks a problem that is something missing
  (`Problem.Lacks`) apart from one that is wrong; `Add` refuses a line that
  makes a new one of the second sort, and any line while one can't be read. The
  prompt's `apply` passes the plan the person agreed to (`ApplyRequest.Agreed`),
  and one that no longer matches the file is refused. `netlang.Complete` gives what may come
  next from the statements and a `Vocabulary`, apshell's names and nodes. It
  needs a terminal.
- **Aliases for the new accounts.** An apply's result suggests one for each
  account whose key exists, after the file and the account: `mesh-a`. `apply`
  at a terminal asks before `SaveAliases` writes them, under the client data
  lock. No alias is replaced, and an account that has one gets no other. A
  guard key gets none: it is not an address to pay.
- **Not taken:** `--write-resolved` and the `policy` commands, which work on
  files on disk: use `export` first.

### Deployment File

`aplane.deployment.v1` is what `internal/deployment` parses: the nodes a
deployment uses, the keys on them, the cosigner references, assets and rekeys
it needs, and the policy and boundary files it names.

```yaml
schema: aplane.deployment.v1
nodes:
  vault:   {endpoint: finance-signer, role: signer, default: policies/default.json}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-falcon1024.v1, policy: policies/witness.json}
  vault.hot:   {key_type: native.ed25519, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters:
      spend_effects: pay
      recipients: ["@vault.hot"]
      rekey_authority: refused
      cosigner: "@control.ops"
    policy: policies/treasury.json
  vault.ops: {key_type: native.ed25519, policy: policies/ops.json}
  vault.ops-guard:
    key_type: aplane.slhdsa128s.v2
    boundary: ops-guard.yaml
    policy: policies/ops-guard.json
references:
  - {node: vault, name: ops-cosigner, witness: "@control.ops"}
assets:
  - {node: vault, network: mainnet, asset_id: 1234567}
rekeys:
  - {network: mainnet, account: "@vault.ops", to: "@vault.ops-guard"}
```

| Field | Rule |
|---|---|
| `nodes.<node>` | A name in the label grammar. `endpoint` is an endpoint alias in `endpoints.yaml`, bound once, and so is the URL it names; `role` is `signer` or `cosigner`, checked against the node; `default`, optional, is the policy file to make the node default |
| `keys.<node>.<label>` | `key_type`, a witness's on a cosigner and an account's on a signer; `parameters` (strings, or lists of strings joined with commas) or `boundary` (an `aplane.boundary.v1` file), never both; `policy`, a file or `inherit`; `expected_selector`, optional, pins the key to one address or Witness Key ID |
| `references[]` | Imports a declared witness's public key on a signer, under a canonical name. A node has one reference to a witness |
| `assets[]` | Adds an asset to a node's ASA set. `asset_id` is a plain decimal number, so no other YAML number form is read as another asset |
| `rekeys[]` | On `network`, `account` (a declared account, or an address) answers to the declared key `to`, on a signer. An account appears once a network, is not rekeyed to itself, and no target is itself rekeyed. A person signs every rekey: apdeploy never does |

**References.** A whole string `@<node>.<label>` names a declared key, and is
expanded only where a position takes a key: an account at a creation parameter
the node types `address` or `address[]`, a boundary file's `recipients` and
`rekey.to`, a policy document's address positions (`policy.AddressPositions`,
pinned to the published schema) and `rekeys[]`; a witness at `cosigner`, a
cosigner document's `key` and `references[].witness`. A key of the wrong kind,
or one the file does not declare, is refused, and so is text that begins with
`@` at such a position and is no reference. Anywhere else the string stays
as written, except in a generation parameter that takes no address, where the
plan refuses it (`reference_untyped`). A literal cosigner is a Witness Key ID,
since a node refuses an agent that names a reference or gives the raw
`cosigner_public_key`.

**Order.** A key follows the keys its generation parameters name. A cycle is
refused with its label path, and where a key on it is a rekey's target, with
the account to name instead. Where accounts name each other as recipients and
not every one is such a target, it has the way out: an ordinary account for each,
named in the others' parameters and rekeyed to the key that limits it. `names_authorizer` warns of an address position
that names a rekey's target: on chain the rekeyed account's own address sends
and receives.

**Problems** are all reported, each with a path and a code from a closed set
(`deployment.Code`, pinned with the plan's codes by
`test/arch/apdeploy_codes_test.go`). A file is at most 256 KiB (`too_large`),
and rekeys at most 20 accounts to keys on one node (`too_many_rekeys`): the
node reads who authorizes each account, at most 20 a minute for one agent, so
no run could confirm more. A larger deployment is split into several files.

### Workspace

A deployment's files are read from the directory of its file, its workspace,
each once a run. A path is relative, slash-separated, and has no `..`, `.` or
empty component. Reads go through `os.Root`, and every component is checked
with `Lstat`, since `os.Root` follows a symlink that stays inside: no symlink
is followed, only a regular file is read, and the file opened must be the one
checked. A run reads at most 64 files and 8 MiB; a deployment file is at most
256 KiB, and policy and boundary files are within their own decoders' limits.
The workspace and the credential directory are never one inside the other,
compared as files, not by name. A refusal is `ErrWorkspace`. The command line
writes one file here, the [resolved manifest](#deployment-status); an
assistant's `write_files` writes the others ([apdeploy Tools](#apdeploy-tools)).

### Deployment Plan

The plan is a list of operations, each with an ID that is the same every run,
a status and a code (`apdeployapp.OpCode`, a closed set):

| Operation | ID | Brings about |
|---|---|---|
| `generate` | `gen:vault.treasury` | A declared key, held by this agent under its label |
| `reference` | `ref:vault/ops-cosigner` | A cosigner reference on a signer |
| `asset` | `asset:vault/mainnet/1234567` | An asset in a node's ASA set |
| `policies` | `pol:vault` | A node's declared default and its keys' own documents, in one change |
| `rekey` | `rekey:mainnet/@vault.ops` | An account's authorizer, by a person's hand |
| `network` | `net:mainnet` | Listed only when nodes map one network name to different chains |
| `change` | `change:vault/<change ID>` | Nothing: an open change of this agent's that no other operation names |

| Status | Meaning |
|---|---|
| `matched` | The node already has it |
| `create` | Apply generates the key |
| `propose` | Apply files a change |
| `withdraw` | Every document is in place, and apply withdraws the agent's open policies changes that would replace one of them |
| `waiting` | On other operations, an open change, or a person |
| `blocked` | An operator, or the file, must act first |
| `conflict` | The node holds something the file contradicts |

- **Reads.** A node is read between two `/status` reads that agree on
  `keyset_revision`, and its policy at one snapshot; a node that keeps moving
  is read three times, then `unsettled`. A node that cannot be read blocks its
  own operations and no others, and is never taken for empty. One that is
  locked or in recovery is `blocked node_locked`, and the detail says which. A
  node has two minutes to answer one plan, connecting and all its answers
  included; once they are spent, what it did not answer is `node_slow`, to be
  planned again later. It is `unavailable` when it
  lists a key by anything but a selector of its role, more changes than the 144
  it keeps for one agent, or pages of changes that do not advance. An interrupt
  ends the plan with an error.
- **Held keys.** A key under the label is this agent's, matches the pin, and is
  compared by the node itself (`POST /admin/generate/compare`); `match` alone
  is `matched`. Parameters are never compared here. When the plan creates a key
  that a held key was made with another of, it warns (`strands_held_key`): the
  held one can then only be in conflict.
- **Keys no node can confirm.** A node keeps no readable record of what a
  rotating key was made from, so one could not be matched after it is created:
  a type whose `/keytypes` entry signs by the rotating flow is `blocked
  contract_unverifiable` before creation. A held one is a conflict with the
  same code.
- **Parameters a key type does not take.** A node refuses to generate or
  compare a key with one, so a key the file gives a parameter that its type's
  `/keytypes` entry does not list is `blocked parameter_unknown`, held or not.
  A type that takes a cosigner lists `cosigner` only once the node holds a
  reference it can embed, so that name is accepted for any such type.
- **Cosigned accounts** wait for a reference to their witness on their own
  node. One under any name serves; with none held or declared the account is
  `blocked reference_undeclared`. A declared reference whose witness the node
  holds under another name is `matched`, with the warning
  `reference_other_name`: a node takes no second reference to one witness.
- **Assets** are looked up by the node on its own chain, at most 20 a plan for
  each node, its chain reads for a minute, and no more after it answers
  `rate_limited`. The rest are `waiting rate_limited`, and the plan says it is
  partial (`unresolved partial`). An asset with an open change is not looked up,
  so filing the ones shown lets the next plan reach the rest. Assets a node's
  time runs out before are `waiting node_slow`, and the plan is partial too.
- **Policies** are checked with `policyauthor`, as `appolicy` checks them,
  against the node's own context rebuilt from `/policy/context`, with the
  assets the plan adds. A key that does not exist yet is checked with a
  placeholder selector, and the plan lists the check as `unresolved`. A context
  that does not rebuild to the node's digest, or under other admission rules,
  is `unresolved context_skew`.
- **Rekeys.** A target that can be no rekey target, or an account of a rotating
  type, is a conflict before any key exists. An account written as an address is
  first looked for among the declared keys, held or pinned, and every key the
  nodes hold, and gets the checks the reference would; only an address none of
  them has is `unresolved policy_unreadable`. As soon as a pin or a held key
  gives the addresses, two rekeys of one account, or one to itself or to a
  rekeyed account, are a conflict. Otherwise the rekey waits for both
  keys and for the policies of the target's node and the account's, then is
  tried (`policyauthor.Try`) against the account's policy, and checked against
  its program's rekey rule. The key tried is the account's authorizer, so the
  account's current one is read first.
- **Authorizers.** For `plan` and `status`, the node that holds a rekey's
  target reads who authorizes the account now, through its own algod (`POST
  /accounts/authorizers`), once the rekey's keys and policies are in place. An
  apply never reads it: its rekeys are `waiting authorizer_unread`, and it
  points to the status. Accounts go 16 to a request, each once a run, from the
  same 20 chain reads a minute as the asset lookups, which a plan makes first.
  What the budget or a `rate_limited` answer leaves unread is `waiting
  rate_limited`, what a node's time does is `waiting node_slow`, and the plan
  is partial. An authorizer is what that node's algod says at a round
  (`authorizer`: the address, the round, and the node and label that hold it),
  not proof of it, and the output says so.
  - `matched` when it is the rekey's target, and only then.
  - `waiting authorizer_unread`, to be tried again, when the node answers
    `unavailable`, as it does when its algod fails or it has none for the
    network, when its answer does not arrive, or when it lists the account as
    unread.
  - `blocked rekey_unverifiable` when its answer is none: a chain that is not
    the network's, a refusal, text that is no response, or one that leaves an
    account out or gives an authorizer that is no address.
  - Otherwise `waiting rekey_pending`, for the account's holder. An account
    authorized by neither its own key nor the target is still pending, with the
    warning `rekey_from_listed_address` when the authorizer is on the target's
    own rekey-to list, which is how a recovery looks, and
    `rekey_from_other_address` when it is not. Its detail, and its `rekey`
    step, say that an account that left on purpose has its rekey taken out of
    the file, and so does the `fund` step's text. Beside it, `still_payable`
    names the declared keys whose generation parameters, other than a rekey-to
    list or a cosigner, and the policy files whose route destinations,
    directly or through an address set they name
    (`policy.DestinationPositions`), still name the account by any spelling:
    as the rekey writes it, its address, or the reference of a declared key
    pinned to or holding that address (`deployment.Bundle.Payers`). They can
    pay whoever now holds it. It is advice only, reads nothing more than the
    file, and is gone once the account's rekey is out of the file.
  - A signer no node of the deployment holds has a policy apdeploy cannot try:
    `unresolved policy_unreadable`. So has one that several nodes hold when the
    file declares it on none of them (`authorizer.nodes`): which one signs is
    its holder's choice. Where the file declares it, that node is the signer's.
- **Recovery.** A key whose program keeps a rekey-to list gets
  `recovery_rekey_refused` when an address on that list can be no rekey target,
  which a signer that holds the target refuses before policy, and another
  leaves to policy alone (the detail says which, and that the list can be
  corrected only before the key is generated), or when its policy, as the file has it,
  refuses a rekey to one, at the minimum fee, with the rules and, for a route
  miss, the route it lacks. The detail has the assistant ask first, since a shut
  way out may be meant, and for a key that follows the default, open it with a
  document of the key's own rather than a changed default. It is tried for each account the key is to authorize, on the rekey's
  network, or for no rekey's target for the key's own account, on the networks
  its routes name, or all the node maps when they are no allow-list. It is the
  file's document, or the node's default where the key follows that and the file
  gives none, so it needs neither the key nor the policy in place, and every
  plan, an apply's and a status's included, says it. A node the plan blocks
  gets no such warning, and one whose policy rules apdeploy does not know gets
  only the first kind.
- **Recovery keys.** An account rekeyed to a key is governed by that key's
  policy. So each declared key on another's rekey-to list is tried too, with
  its policy as the file has it or the default it follows: from each account
  that can be rekeyed to it, a payment to an address the file does not name, of
  ALGO and of each asset that the routes the account spends by now name one by
  one on the network. One refused is `recovery_key_shut`, with the rules, and
  says whether a rekey back to the account's own key is refused as well; that
  alone is no warning, since the funds can leave. The warning does not say the
  funds are stuck: the policy may still pay an address the file names. A
  recovery key the file does not declare is not tried, since its policy is not
  the agent's to read, and neither is one while its node, or the node of the
  key it recovers from, cannot be planned.
- **Changes already filed.** apdeploy keeps no state. A filing's request ID is
  `ag1:<intent>:<base>:<attempt>`, derived from its content and, for policies,
  the policy set and snapshot it is written against, so the plan finds its own
  changes in `GET /changes`: an open one is waited on. Any ended change of
  content that is not live, one the operator rejected or the agent withdrew
  itself included, is proposed again under a new attempt. An asset's or a reference's open change is
  recognized by what it names too, however it was filed. `supersedes` lists the
  pending policies changes with other content for a key the file gives a policy,
  the default included, which apply withdraws, and `ends` the stale ones the
  node ends when the new one is filed.
  A pending change the node lists as `stale` is not open: the operator cannot
  approve it, so the plan neither waits for it nor asks anyone to withdraw it.
- **Changes the file does not want.** No open change of this agent's is left out
  of the plan. One for an asset or a reference the file does not declare, for a
  declared reference name with another witness, or with policies for none of the
  keys the file gives one, is `blocked change_unwanted`, and the plan is not
  settled: it may be another deployment's, so a person decides, and the detail
  names the command, `apdeploy change withdraw NODE ID`. It holds nothing back, since a node takes changes for different keys side by side.
  While the operation it may belong to still waits, or it is being applied, it
  is `waiting change_pending`.
- **Changes left applying.** A node that could not record what became of a
  direct change lists it as `applying`, and settles it when it next takes a
  filing or an approval, or is unlocked. The operation that asks for its content
  is `waiting change_pending`, or when that is live already the change is listed
  by itself, and apply files it again. One the file does not ask for is left to
  the node's operator.
- **Rejected documents.** A policies change that files again, alone or beside
  other documents, the documents of a change the operator rejected warns, with
  the change and its reason (`rejected_document`), while it is proposed and while
  it is open, so an apply's answer says it too. It refuses nothing: whether to
  go on is the person's to decide. A receipt keeps only a digest of everything
  its change held, so the plan knows this while every document of that change is
  still as the file has it.
- **Rounds** are the rounds of review a node's changes take: references and
  assets, 16 open changes at a time, then policies.
- **The default.** Where the plan generates keys it explains the node's current
  default, which a new key follows until a new default or its own document is
  live.

### Deployment Apply

Apply works in rounds. A round plans from a fresh read of every node, makes
the writes that plan allows, node by node, each node's withdrawals first and
the rest in the plan's order, and leaves what remains to the next round. The
run ends with the first plan that allows none, and that plan is its result. So
every write follows from what the nodes hold, no state is kept between runs,
and a run after any failure goes on from where the nodes stand. Under
`agent_changes: direct` one run does the whole deployment; under `review` it
ends when only changes to review are left, and is run again once the operators
decided.

| Write | For | Route |
|---|---|---|
| `generate` | `create` | `POST /admin/generate/prepare`, then `POST /admin/generate` |
| `file` | `propose` | `POST /changes`, under the request ID the plan derived |
| `file`, again | A change left `applying` | `GET /changes/{id}`, then `POST /changes` under the change's own request ID, with the file's content and the base the change was written against |
| `withdraw` | `supersedes` | `DELETE /changes/{id}`, before any other write to the node, so that nothing that stops those leaves the old change for an operator to approve |

- **A conflict** anywhere in a round's plan ends the run before that round's
  first write. Rekeys are never written, and no round reads an authorizer, so
  no chain read fails a finished apply, and the status after it has the
  minute's reads to itself. Once every other operation is `matched`, the next
  step is `status`, for the rekeys, made or not.
- **Once a run.** A change that ended without its content (`expired`,
  `failed`, `unknown`, `rejected`, withdrawn) is filed again, under the next attempt, once
  a run; after that the operation is `waiting already_tried`, or `blocked
  change_failed`. A filing the node carried out without answering counts, once
  the node lists its change as ended. A key is generated once a run.
- **A superseded change that could not be withdrawn** makes its operation
  `blocked`, with the refusal's code, the change's ID in the detail and
  `supersedes`, and the run not settled, whatever else the operation waits for.
  Nothing is filed in its place.
- **A change left applying** is filed again once a run, answered or not; only
  the read before it is tried a second time. The node settles it first, then
  answers with the change that request ID made, so no second change comes of it,
  whatever the first became meanwhile: the receipt of a change that has just
  ended is the last the node drops. One it still lists as applying is `blocked
  node_unhealthy`.
- **No answer.** A write whose connection ended, or that a node answered with
  a 5xx, is reported `unknown`: the node may have carried it out. The next
  round's plan finds what it did, the key by its label, the change by its
  request ID. If it did nothing, the write is made once more when there was no
  answer or the node said `unavailable`. That makes no duplicate: a node
  generates one key under a label, and answers a request ID it knows with the
  change it filed. When the second fares no better, the operation is `blocked
  node_unavailable`. A node that answers nothing twice gets no more writes; one
  that says `unavailable`, as it does of an asset its algod cannot read, gets
  its others.
- **Refusals** are mapped by code, never by text (`refusals.go`; a test fails
  when the node's API gains a code that is not mapped):

  | Node's code | Operation, if still undone | Tried again in the run | The node's other writes |
  |---|---|---|---|
  | `bad_request`, `forbidden`, `not_found`, `label_in_use`, `reference_in_use` | `blocked node_refused` | No | Go on |
  | `policy_invalid` | `blocked policy_invalid` | No | Go on |
  | `change_conflict` | `blocked change_conflict` | No | Go on |
  | `policy_snapshot_changed`, `agent_changes_changed`, `no_change`, `asset_in_set` | `blocked node_unsettled` | Once | Go on |
  | `change_not_pending` | `blocked node_unsettled` | No | Go on |
  | `unavailable` | `blocked node_unavailable` | Once | Go on |
  | No answer | `blocked node_unavailable` | Once | Stop |
  | `rate_limited` | `waiting rate_limited` | No | Stop |
  | `change_queue_full` | `waiting queue_full` | No | Stop |
  | `internal`, `cache_refresh` | `blocked node_unhealthy` | No | Stop |
  | `locked` | `blocked node_locked` | No | Stop |
  | `unauthorized` | `blocked agent_revoked` | No | Stop |
  | Any other | `blocked node_refused` | No | Stop |

  Once a refusal that stops the node stands, the run writes nothing more to
  that node, and its other operations get the same code, and the same status
  unless they have a change still to withdraw. The other nodes go on.
- **Generated keys.** Prepare checks the values of the key's parameters, which
  the plan does not, and gives the contract. A listed key that is not the one
  the node answered, or has another contract than it prepared, is `blocked
  contract_mismatch` for that run, and nothing is built on it. In any plan, an
  account whose program embeds another witness than the file's is `conflict
  contract_differs`.
- **Assets** are not looked up, since filing one makes the node read the chain,
  from the same 20 a minute. A node's policies change is filed once no declared
  asset of that node is still to be filed or reviewed: an added asset would end
  it as stale.
- **Bounds.** A node has ten minutes to answer one apply, connecting, its plans
  and its writes included, and a plan's two minutes within them. Time spent on
  one node is not taken from another. A node whose ten minutes are spent gets
  no more requests, and the next step is `apply_again`. A run makes at most
  five rounds for each key, reference, asset and node of the file, and one more
  that only reads; it withdraws or files again at most 16 open changes of a
  node, as many as a node holds for one agent. An interrupt ends the run
  with an error and exit 1, after printing every write that was sent; the one
  under way is `unknown`. A second apply with the same credential directory is
  refused (`ErrApplyRunning`).
- **Next steps** (`NextCode`) name who acts: `resolve_conflict`,
  `review_changes` (with the node and its change IDs), `node_operator`,
  `fix_deployment`, `apply`, `apply_again`, `status`, `decide_rekey`, `rekey`.
  `status` is a deployment status to run: the one after an apply, or another
  after a minute when a status could not read every authorizer. Only a status
  gives `apply`, for what apply would write, and `decide_rekey` and `rekey`,
  for the accounts' holders; nothing is applied while there is a conflict.

### Deployment Status

`apdeploy status` is the plan's own read, the authorizers included, with no
asset looked up: one that is not in a node's set is `propose`, whatever the
chain says of it. It shows every operation, matched ones too.

| State (`DeploymentState`) | When |
|---|---|
| `converged` | Every operation is `matched`, the rekeys included, and nothing is `unresolved`. Every node was read, and no change of the agent's is open: either would be an operation that is not matched |
| `pending` | Apply, an operator or an account's holder has something left to do, or a check was not made in full |
| `blocked` | An operator, or the file, must act first |
| `conflict` | A node holds something the file contradicts |

The worst operation decides. `converged` is a statement about one read: who
authorizes an account is each node's own algod's word, and apdeploy sees no
access token, no balance, and not whether an account can spend.

- **The handoff** (`handoff`) is what each node holds of the deployment, for
  its operator to compare in apadmin: the pinned host key, the default's digest,
  and each key's selector, type, the program's bounds (spend effects, maximum
  fee, recipients and rekey authority, in a boundary file's words, so
  `only_these` and not the node's `refused` beside a list), cosigner and the nodes that hold it, and
  which policy it follows, with the digest. It comes from the node's answers,
  not from the file, but for the rekey-to list, which a node shows only as a
  digest: the node confirmed the file's when it compared the key. The recipient
  list is the one parameter of `/keys` that its key type gives addresses, so a
  template may name it anything; when a node lists none, the handoff says so.
- **Human steps** (`human_steps`, `HumanStepCode`) are given once every
  operation but the rekeys is `matched`: an account funded or rekeyed before
  then would answer to a policy that is not in place. In order: `inspect`,
  `back_up` and `spender` (the nodes an apshell connects to; one holds a signer
  and at most 12 cosigners; its text gives the operator's `apadmin endpoint
  export`, then `endpoints import` and `enroll` in apshell, then `connect` and
  an `endpoints add` for each cosigner, at the URL apdeploy reaches each node
  at, under its endpoint's alias and role, so they also serve the apshell that
  shares those endpoints; past 12 cosigners, the `endpoints add`
  lines come in groups of 12, one apshell each, every one enrolled with the
  signer); then `fund` for every account still to be rekeyed,
  before `rekey` for any; then `check`, or `test_spend` once converged. Each
  step for an account names its network with the genesis hash the nodes map it
  to.
- **Funding.** The `fund` step asks for 1 ALGO (`amount`, in microAlgos). It
  covers a new account's 0.1 ALGO minimum balance and the rekey's fee for any
  key type, about 0.016 ALGO at most, a full group of 16, at the normal minimum
  fee. What is left stays in the account. The step is there for every account
  to be rekeyed, since apdeploy reads no balance, and says to skip it for one
  that holds that much above its minimum balance.
- **An account that was probably recovered**, one that answers to an address on
  the target's own rekey-to list, gets neither a `fund` nor a `rekey` step but
  `decide_rekey`: it says what the rekey would undo and that the holder must
  decide, and gives no command. The operation stays `waiting rekey_pending`
  with its warning. An account under any other authorizer keeps its steps, and
  the `fund` and `rekey` ones repeat the warning.
- **Rekeys are handed over, never made.** A `rekey` step names the node whose
  signer holds the account's authorizer now, with the apshell commands to run
  there, and `rekey refresh` for any other apshell that spends from the
  account, which would go on asking for the old authorizer. The commands for an
  account that is rekeyed already begin with that refresh too. An authorizer
  held by no node of the deployment, or undeclared by several, gets no command
  but that one: its wallet, or the node its holder picks, signs the transaction
  described. The text says what to check in apshell first, since apshell sends
  a rekey without asking; what answers for the account afterwards; and whether
  it can be rekeyed again, calling the rekey one-way only when the target's
  program allows no rekey at all. A node's label that is none is quoted and cut
  short, and a policy source, digest or key type is cut to the width a real one
  takes, so padding cannot look like a row. Commands hold only addresses,
  network names and the words of the command. Each selector, authorizer and
  change ID a node sends is checked to be one when it is read, so no text of a
  node's or a file's can add to a command.
- **The resolved manifest** (`--write-resolved`) is the deployment file with
  `expected_selector` on every key (`deployment.Resolved`): given to apply, it
  can make no key anew. It is written only when the deployment is `converged`,
  beside the deployment file, where the paths in it hold, under a name ending
  in `.resolved.yaml`, and only as a new file: mode 0600, through a temp file
  linked to its name, so it is whole or absent and replaces nothing, a symlink
  included. The deployment's files are read again first, and a change since the
  nodes were compared with them refuses the write (`ErrFilesChanged`). What is
  to be written is parsed again and must be the same deployment with the pins
  added, so text that YAML does not give back as it was, a value that begins
  with a line break, say, has no resolved form. Comments are not kept, and
  it is at most 256 KiB, as any deployment file. It holds no secret. The result
  gives its SHA-256 and those of the files it was made from, to be kept
  together.

### apdeploy Tools

`apdeploy [-d DIR] --mcp --workspace WORKSPACE` serves the workflows to an
assistant, over MCP on stdin and stdout. The tools are one table,
`apdeployapp.Toolset.Tools()`: each one's name, description, input schema and
whether it only reads, pinned by `internal/apdeployapp/testdata/tools.golden`.
`cmd/apdeploy/mcp.go` adapts that table to the protocol and adds nothing to it.

| Tools | What they call |
|---|---|
| `nodes`, `node_status`, `withdraw_change`, `deployment_plan`, `deployment_apply`, `deployment_status` | What the command of the same purpose calls. A deployment tool answers with the struct `--json` prints, pinned by `TestCommandLineAndToolsGiveOneResult` |
| `list_keys`, `list_keytypes`, `list_references`, `get_policy`, `policy_context`, `list_changes` | One of the node's own routes, with the node's answer beside the node's name |
| `policy_template`, `check_policy`, `explain_policy`, `try_policy` | The node default, or `policyauthor` over a file of the workspace, as `appolicy` uses it |
| `generate_key`, `file_change` | One write of an apply's, by itself |
| `names` | `apshell`'s networks, assets, aliases and sets, from the client data, as a network file may name them |
| `explain_network` | What `apdeploy show` prints of a network file, or its problems by line |
| `write_files`, `read_files` | The workspace's files |
| `reference` | `docs/USER_APDEPLOY_MCP_MANUAL.md`, embedded by `internal/docassets`: what comes before its heading "Files written by hand", or with `by_hand` the rest, which few networks need |

- **What only a person does has no tool**: `init`, `enroll` and adding or
  removing an endpoint, and with them trusting a host key. No tool prompts, but in
  `apdeploy chat` those that write on a node [ask the person first](#apdeploy-chat). Nothing
  approves a change or makes a rekey: a node gives an agent no route for either.
- **Whoever calls a tool may be following somebody else's text.** Node text is in
  the fields that name it as such, `detail`, `reason`, labels and documents, and
  the instructions and the manual call it data. A node's answer is read to 8 MiB
  and a refusal to 32 KiB, a tool's answer is at most 8 MiB, and a character that
  does not print is escaped in it (`termsafe.JSON`). An answer holds no path
  of this machine: an error's text loses the two directories' and any beside them
  (`withoutPaths`, `connectError`).
- **The steps left to people keep their cautions.** `human_steps` have the lines
  the command line prints in `text`, with `step_notes` and a node's `note`, written
  once in `handoff_text.go`. What a node sent is in them only if it is of its kind:
  a known effect, setting or policy source, an address, a label, a digest. Anything
  else is called not recognised, and of a list the lines say how many entries were
  left out, and name at most 20. The manual has the assistant hand them over unchanged,
  and has the person run `apdeploy status FILE` in their own terminal
  before they fund or rekey anything: the chat's copy is only as trustworthy as the
  assistant.
- **Arguments** are decoded strictly: an unknown field, also one that differs only
  in case, a missing one, and an integer JSON does not carry exactly are
  `invalid_argument`. A schema is derived from the struct its arguments are decoded
  into.
- **A failure** is a `ToolError` with `isError` set: a `ToolErrorCode`, a detail,
  the node's own code, the problems of a file, and in `result` what the call did
  all the same. A node that could not be reached or read gives its
  `NodeStatusCode`. `outcome_unknown` is a write nothing answered, or that the
  node failed at: it may have been carried out. A panic in a tool is `internal`,
  with nothing of the fault in the answer: the stack goes to stderr, and the server
  goes on.
- **One call at a time.** The toolset serializes its calls, and `generate_key`,
  `file_change`, `write_files` and `deployment_apply` also hold `apply.lock`, so
  none runs beside an apply from the command line: the second is `apply_running`.
  An apply reads its files under that lock, so it never reads half a bundle.
- **No call waits for an operator.** An apply answers with what it left to whom.
- **`file_change` and `generate_key`** keep what an apply checks of the one
  change: a key is prepared before it is generated, documents are checked against
  the node's context, the request ID is the one an apply derives, content that is
  open already is not filed twice, and a reference imports only a witness key this agent generated, read
  from its cosigner. What they leave out, their descriptions say: no deployment
  file is compared, `@node.label` is not expanded, nothing is ordered or waited
  for, and no other change is withdrawn. The node decides in any case.
- **Files.** `write_files` and `read_files` take plain ASCII names that end in
  `.net`, `.yaml`, `.yml` or `.json`, with no component that begins with a dot, and follow
  no symlink, nor read a file that has a second hard link. A path in a deployment
  file is held to the same for the tools, though not for the command line. A
  draft that ends in `.net` must begin with the language's first statement, and any
  other must decode strictly as a deployment, a boundary or a policy file, and each
  replaces only a file that does (`checkDraftKind`, which gives that kind's reason);
  what it says may still be wrong. None goes where a signer has its store, which
  would make the workspace a data directory (`makesStore`). A
  bundle is at most 64 files and 8 MiB, each at most 1 MiB (a deployment 256 KiB, a network file 64 KiB), and is
  checked whole before anything is written: a path twice, also in another case, a
  file that is a directory of another, and a `*.resolved.yaml` are refused. Every
  file is then written beside its place, 0600, and each renamed to it in order. A
  failure before the first rename has changed no file, though directories made for
  the bundle stay; one during them leaves the files the error's `result` lists, in
  order, and the rest as they were. A draft is replaced, a resolved manifest never.
  What a killed run left, `.apdeploy-*`, is removed an hour later by the next
  `write_files` to its directory.
- **A workspace is nowhere near a signer's or a client's data**, where a file could
  be a node's configuration. `NewToolset` refuses one that is, lies in or holds a
  data directory, searching at most 4096 directories below it, and each path is
  checked again when it is used. `workspace_place.go` knows a data directory by its
  store, `identities/default`, or by its `node.yaml`, `endpoints.yaml` or
  `config.yaml`, if that decodes as the file APlane reads there. The workspace is opened once, when apdeploy starts, so a directory
  put at its path later is not used.
  A deployment file, and its resolved manifest, are in the workspace's own
  directory, so a path means the same in the file, in a tool and in a command.
- **Offline tools** know the built-in networks and assets. `try_policy` takes a
  network that is not built in, where the document or the deployment file's
  rekeys and assets name it, or any valid name for a document that names no
  network but `*`, as if the node maps it (`Networks.Assuming`): a
  document names networks by token alone, so it decides as on any node with that
  mapping, and `assumes` says so. Any other name is refused with the names it
  would take, so a misspelt one is not tried. It refuses the zero address as a
  rekey, close or clawback address, which Algorand reads as none. With `deployment` set, an
  `@node.label` is the key's pinned selector or a placeholder, and the result has
  the reference in the placeholder's place.

**The transport.** stdout carries messages and nothing else: `os.Stdout` is stderr
while apdeploy serves. The MCP server handles one message at a time and reads none
meanwhile, so `readRequests` reads ahead, up to 16 messages. When stdin ends, or on
SIGINT, SIGTERM or SIGHUP (unless it was ignored from the start, as under `nohup`),
the call that runs is cancelled, as an interrupt cancels a
command, and no message read ahead is begun; a write under way is then
`outcome_unknown`, and the next apply finds what came of it. The end of stdin is
seen only once all before it was read, so of more than 16 waiting messages the
first are still carried out. `notifications/cancelled`
is not acted on, since the server does not read it while a call runs. A message over
32 MiB, or one that is not strict JSON, as with one member twice, is answered with a
JSON-RPC error by `readRequests` and goes no further; the session goes on. Half a
message at the end of stdin is dropped.

**The manual** names every tool, every code and every field of the files an
assistant writes, and nothing else as one:
`test/arch/apdeploy_manual_test.go` compares it with the code.

### apdeploy chat

```
apdeploy [-d DIR] chat --workspace WORKSPACE [--plain]
```

The chat gives the [tools](#apdeploy-tools) over `WORKSPACE` to the model of
the first model provider plugin `DIR`'s `plugins.yaml` enables, the
plugins apshell runs. It warns once when it passes others over.

**Hosting.** `apdeployapp.OpenModelHost` opens a plugin manager on the
client data root and runs the provider alone, for `providerStatus`,
`complete` and `cancelComplete` (through `modelask.PluginProvider`). It
starts no other plugin, and never runs a plugin's commands or asks one to
sign; the model is offered apdeploy's tools and no plugin's. The manager's
state lock lets one host run a provider at a time: while apshell, or another
chat, holds it, the chat says the provider is in use.

**The session** (`apdeployapp.Chat`, on `modelask.Conversation`, which
apshell's `chat` shares) is a conversation of the person's turns. Each turn is one `modelask.Ask.Run` under its own ask ID, with the
host's system prompt (the manual, and how a chat differs from an MCP
client) and limits: 30 rounds and 48 calls. The history a run
returns is kept for the next, always sendable: a call that did not run is
answered as not run, an oversize result is replaced by an error, and a turn
that ended without an answer closes with the host's note of why. A call ID
the conversation used before is refused. The session's log, which `/save`
writes, keeps more than the history: every turn, one the history keeps
nothing of included, with the person's message and the host's note of why
it stopped, and marks which messages are the host's, from each turn's
`Result.Notes`.

**Consent.** The person agrees before the first turn to `ChatScope` (the
provider's name, the workspace, the nodes in `endpoints.yaml`) and the
provider's settings (`modelask.Consent`), shown with each node's status
and, for a metered provider, the payer, its limits and its balance. A
turn under anything else is refused before it is sent
(`ErrConsentNeeded`), and a tool call after which the scope changed ends
its turn. Everything shown of the provider comes from its status.

**Agreement.** Nothing the model asks for is written on a node before the person
says yes to it, and the tools enforce that, not the prompt: `Chat.Send` gives the
toolset an `AgreeFunc`, and `deployment_apply`, `generate_key`, `file_change` and
`withdraw_change` put a `Proposal` to it first (`proposal.go`). For an apply that
is the files as they were read, the deployment's own first, what a network file
means or each policy document says, and the plan, all from one reading; the plan
agreed to is then what the apply is held to, so one whose files, aliases, sets or
nodes' endpoints have changed since is refused (`ErrChangedSincePlan`,
`files_changed`). For the others it is the node and its URL, and the call's
arguments, with the documents of a policies change as they are filed and what
they say, or what the change to withdraw is; the connection made before the
question carries the write. Where there is nothing to write, or the call would
be refused, nothing is asked. The host numbers each line of a file, and breaks
long ones itself, so that no text in it passes for apdeploy's. Nothing in it is the model's text about the call. A no is `declined`, and
a question closed or cancelled `interrupted`. After an apply the new accounts'
aliases are offered in the same way. The toolset of `--mcp` has no `AgreeFunc`:
an MCP client asks its own user before it runs a tool, and the manual has the
assistant show them the file. A network file that `write_files` wrote is also
shown whole under its call.

**Spend.** The session counts no spend and has no cap of its own: what its
turns cost is bounded by the provider's per-ask and daily limits. Each
paid turn's billing is still checked (asset, verified receipt, settlement)
as every ask's is. `/balance` asks the provider's status again
(`Chat.Payer`) and shows the payer's balance as the provider last read
it, with its limits; a balance the provider could not read, or gave
malformed, is unknown, which never holds up consent, a turn or the
session. The status line shows no money.

**The size limit.** After a turn, the request the history makes
(`Ask.RequestSize`) is checked against `jsonrpc.MaxCompleteBytes`. Once it
reaches that the conversation is full: it
sends nothing more (`ErrChatFull`), and the status line says so, until the
person types `/clear`. That empties the history, the log `/save` writes and
the window, and in apshell the chat's script variables, and keeps the
consent. A tool result that does not fit ends its turn and is not kept, so
the conversation may go on. Nothing is summarised or dropped without
the person asking. A message that would take the request over the limit is
refused, and a shorter one may be sent (`ErrMessageTooLarge`); the window's composer and plain mode's line
reader take no more than that much.

**The window** (`internal/chatui`) renders the engine's events
(`modelask.Event`: a round started, the model's text, a reply cut off or
asking for too many calls, a call started or finished) and what the host's `chatui.Session` gives it: the
header, the consent text, each call's line, detail and the steps it leaves
to people, the status line and the slash commands. It knows no host and no
plugin (`test/arch/chat_boundary_test.go`). It lays out at 80x24 and
larger, says when a window is too small, and escapes the whole screen
last (`termsafe.Screen`), after the host escaped its text and chatui the
model's. It reads the consent, the leave prompt and a host's questions as
[apshell's chat](#chat-chat) describes under *Answering a question*: `y` or
`n` alone, then a separate Enter, and no key before the question has been
shown. A question taller than the window shows its end, or with `FromTop`, as
apdeploy's do, its beginning, and the status line how much is below. Plain mode (`chatui.RunPlain`) runs the same session line by line,
when asked for or when stdin or stdout is no terminal; a question takes the
next line as its answer. The conversation is
kept in memory only; `/save` writes it to the workspace as Markdown, 0600,
through the workspace's confined create. Every text in it is fenced, so no
model or tool text can forge a heading, and the host's notes go under
`## Host`. A command whose `chatui.Command.AfterEnd` is set (`/save` and
`/balance`) still runs once a failure has ended the session: the window stays open, and
plain mode offers them once before it leaves.

### Boundary Tests

- `test/arch/chat_boundary_test.go` keeps `cmd/apdeploy`,
  `internal/apdeployapp` and `internal/chatui` from naming a plugin's
  commands, its signing, a plugin start of their own or apshell's list of
  the plugins a model may run, called or taken as a method value, and `internal/chatui` from importing any
  host or plugin package but the JSON-RPC types.
- `test/arch/binary_dependencies_test.go` keeps `apdeploy` off every
  signer store package, and off every `internal/signerapp` package but
  `externalcheck`, `policyauthor`, `policyeval` and `policytext`.
- `test/arch/apdeploy_boundary_test.go` keeps `cmd/apdeploy` and
  `internal/apdeployapp` from reaching the admin protocol, its IPC and
  transport, the generation store, the keystore, key generation, mnemonics,
  the signer-side provider registrations, and apshell's client
  (`internal/engine/connect`, `internal/clientenroll`), on linux, darwin and
  windows, as the binary rule is checked.
- `apdeploy` is a logging host, and `internal/apdeployapp` writes no output of
  its own (see the logging [Enforcement](#enforcement)).

## Client Output and Logging

Client programs produce four kinds of output, and each has one owner:

| Class | What it is | Path |
|---|---|---|
| Result | The answer to a command, or something the user must keep | Typed application result, rendered by the host (`r.Out`, `command.Result`) |
| Prompt | Asks for a decision or input | The line reader, or the host's approval handler |
| Progress | Status that matters while an operation runs | `ProgressLine`, the signer client's `ProgressOut` (discarded when unset; wired by the host), or a host callback |
| Log | Operational diagnostics | `log/slog`, through the handler the host installs |

If a command's answer would be incomplete without a message, it is a result, and
no log level may hide it.

### Logging Pipeline

Packages call `log/slog` and import nothing of ours, so a shared package doesn't
need to know whether it runs under a terminal, a TUI, or an MCP host. Each host
calls `clientlog.Install` once, before it builds anything that can log.

A source gets its logger at call time:

```go
func logger() *slog.Logger { return slog.With("component", "cache") }
```

A package variable built with `slog.With` would bind the default handler during
package initialization, before the host installs one, and bypass the pipeline.

The handler renders one readable line, keeping every attribute and escaping the
whole line, since names, values, and errors can all carry outside text:

```text
[cache] warning: failed to save auth cache error="disk full"
[plugin mithras stderr] cannot find module foo
```

A plugin's output has `component=plugin` and its name in a separate attribute,
because a plugin chooses its name and could otherwise pass as `cache`.

| Level | Meaning | Examples |
|---|---|---|
| `error` | A failure nothing else reports | Recovered keepalive panic |
| `warn` | The operator should know or act | Cache tampering, connection loss, key revocation, skipped plugin, failed plugin's last lines |
| `info` | Routine detail | Plugin stderr, sandbox line, host key saved |
| `debug` | Detail for diagnosing the client | Cache hits, SSH connection close errors, response-close errors |

The default level is `warn`, except that `--mcp` starts at `info`, because its
stderr is the host's log rather than a display. `APSHELL_DEBUG` starts any mode at
`debug`, and `loglevel` changes the level at runtime. Text that reaches the
standard `log` package has no level, so the host assigns it `warn` rather than
hide it.

| Host | Where logs go |
|---|---|
| `apshell` REPL | stderr, through readline while it runs so the prompt is redrawn |
| `apshell --script`, `--mcp`, `apapprover`, `apadmin` batch modes, `apdeploy` | stderr |
| apconsole | `clientlog.Deferred`, pulled into the shell pane; written out on exit if the node has no shell |
| `apadmin` TUI | `clientlog.Deferred`, written out on exit; lost notifications are shown live |
| `appolicy`, `aplocalnet`, `applugin-checksum` | No handler, because they can't log (see [Enforcement](#enforcement)) |
| `apstore`, `apsigner` | Outside this contract |

An admin TUI shows lost notifications as a count in its status bar, independently
of any log level, so that one condition doesn't depend on log delivery. Any other
diagnostic a pane-less TUI must show live needs its own decision about how.

### Deferred Delivery

While a TUI owns the terminal, nothing may write to it directly, and a log call
can come from the TUI's own update loop, so a writer can't wait for the display.
`clientlog.Deferred` is a bounded queue the TUI pulls from with a blocking
`tea.Cmd`. It holds records from before the TUI exists, so warnings raised during
startup still reach the pane.

- Records leave in submission order. Severity only affects eviction: when the
  queue is full, ordinary records go first, so lower-level traffic can't evict a
  warning. Warning traffic can, and a marker reports it. The queue promises order
  and accounting, not that nothing is lost.
- A batch stays held until `Update` has stored it and acknowledged it, so a batch
  the TUI never received is still there when it stops.
- `Flush` waits for what was submitted before the call, so a command's own
  diagnostics appear above its result. A dropped record counts once its marker is
  delivered.
- `Close` runs as soon as the TUI stops, before anything that can exit. It writes
  everything unacknowledged, and later records go straight to stderr.

### What This Doesn't Promise

A bounded queue can lose warnings under warning overflow, though it reports that.
Synchronous stderr can block or fail. An acknowledgment means the TUI stored a
line, not that anyone read it. With `info` on, a failed plugin's lines are
best-effort: another source can evict them from a TUI's queue.

### What Stays Outside the Pipeline

- The key-scan warning in `internal/keys` is shared with the signer and writes to
  stderr itself. Client hosts never reach it.
- A program's reason for stopping, such as apconsole's `logErrorf`, stays a direct
  write, because it must not depend on a log level.
- `apapprover` uses `cmdlog` for its interface. Only its diagnostics are logs.
- `apadmin` prints its startup warnings before the TUI opens. They describe optional
  capabilities, and using one reports its own error, so they need no live display.
- Terminal output from `internal/apshellcli` belongs to the host, not to a source.

### Enforcement

`test/arch/client_logging_test.go` keeps client packages from writing diagnostics
directly, keeps packages from retaining the default logger during initialization,
and limits process logging setup to `cmd/*`. It also rejects `slog.NewLogLogger` and
direct handler calls, and requires every binary that links a logging source to
install a handler or be listed with a reason. Its exceptions are result and progress
fallbacks, and the list shrinks as those writers become required.

`make logging-reach-check` proves a binary with no handler can't log. It analyzes
each binary as built for production and requires `Logger.log` and `Logger.logAttrs`
to be listed as unreachable, so a call that becomes reachable fails it even if no
dependency changed, and so does a Go release that renames them. It applies to the
platform it runs on and to ordinary logging only, which is why the test above
rejects the other routes.

`analysis/keylog` checks structured logging arguments by name. That is not secret
detection: it can't see a secret inside a struct. Plugin stderr can hold anything a
plugin prints, so it is kept off disk, and failure replay is a deliberate exception
to its usual filtering.

## Key Files

Engine files are listed in [File Organization](#file-organization) and app
interaction packages in [Main packages](#main-packages).

| File | Purpose |
|------|---------|
| `internal/apshellcli/state.go` | `REPLState` definition |
| `internal/apshellcli/commands.go` | Command dispatch |
| `internal/apshellcli/command_result.go` | Shared command-result implementation |
| `internal/apshellcli/command_projections.go` | Safe machine projection types |
| `internal/apshellcli/mcp.go` | MCP server startup, policy enforcement, tool description, plugin doc loading |
| `internal/apshellcli/mcp_tools.go` | MCP tool table (each tool's definition and handler, for both hosts) and the session lock |
| `internal/apshellcli/ask.go` | The `ask` command: origin check, consent, the executor over the tool table, rendering |
| `internal/apshellcli/ask_scripts.go` | The ask host's confined `jssave` |
| `internal/apshellapp/ask.go` | apshell's ask: its prompt, limits and scope |
| `internal/modelask/` | The ask loop and its checks, tool schemas, events, the paid-turn receipt check, the provider adapter, provider selection and consent |
| `internal/apshellapp/ask_watch.go` | The ask's watch: its submission record and halts |
| `internal/scripting/budget.go` | A run's script-time budget and its clock |
| `internal/submitwatch/` | The watch on a context, and the forced wait |
| `internal/apshellcli/render.go` | Human presentation helpers |
| `internal/apshellcli/external_plugins.go` | Plugin execution and `PluginResult` construction |
| `internal/shellrepl/command.go` | Top-level tokenization (`ParseCommand`) |
| `internal/shellrepl/parser.go` | Per-command parsers |
| `internal/shellrepl/autocomplete.go` | Tab completion |
| `internal/cmdspec/` | Shared parsing helpers (`key=value`, bytes, addresses, asset refs) |
| `internal/apshellapp/` | Shell command semantics and runtime facade |
| `internal/appresult/` | Shared structured result types |
| `internal/command/help.go` | Help rendering (writes to `io.Writer`) |
| `internal/addressbook/resolver.go` | Address resolution (aliases, sets, `@signers`, `@all`) |
| `cmd/apdeploy/main.go` | apdeploy's command line: flags, the host-key prompt, rendering |
| `internal/apdeployapp/credentials.go` | The agent's credential directory: `Init`, `Open` and their refusals |
| `internal/apdeployapp/nodes.go`, `pins.go` | The endpoints as nodes, and their pinned host keys |
| `internal/apdeployapp/enroll.go` | Enrollment in the agent role, which pins a host key on first use |
| `internal/apdeployapp/status.go` | Node status and the connection to a node's API |
| `internal/deployment/deployment.go`, `bundle.go` | The deployment file, and the deployment with its policy and boundary files: validation, references, order, expansion |
| `internal/apdeployapp/workspace.go`, `workspace_files.go`, `workspace_place.go` | The confined reads of a deployment's files; an assistant's bundles; where a workspace may be |
| `internal/apdeployapp/handoff.go`, `handoff_text.go` | What each node holds and the steps left to people; their words |
| `internal/apdeployapp/tools.go`, `tools_nodes.go`, `tools_policy.go`, `tool_errors.go` | The tool table, its schemas and arguments; each tool; what a failure answers |
| `internal/apdeployapp/node_errors.go` | What a failed request to a node comes to, and the bounds of a node's answer |
| `cmd/apdeploy/mcp.go` | The tools over MCP on stdin and stdout |
| `internal/netlang/` | The network language: its statements, the compiler to a deployment and policies, and the description |
| `internal/apdeployapp/network.go`, `names.go` | `Agent.Show`, `Agent.Export` and network files in place of a deployment; the names apshell's data gives them |
| `internal/apdeployapp/plan.go` | `Agent.Plan`, the plan's types and codes |
| `internal/apdeployapp/planner.go`, `planner_policies.go`, `planner_rekeys.go`, `planner_changes.go` | Each operation's rules: keys, references and assets; policies; rekeys; open changes no operation names |
| `internal/apdeployapp/nodeview.go`, `requestid.go` | One consistent read of a node; request IDs and what the agent's changes say of content |
| `cmd/apdeploy/plan.go` | The plan as text and JSON |
| `internal/apdeployapp/apply.go` | `Agent.Apply`, its rounds and writes |
| `internal/apdeployapp/refusals.go`, `next.go`, `apply_lock.go` | What each refusal of a node's comes to; who acts after a run; one apply at a time |
| `cmd/apdeploy/apply.go` | An apply's result as text and JSON |
| `internal/apdeployapp/proposal.go` | What a chat's model asks to write on a node, as the person agrees to it |
| `internal/apdeployapp/chat.go`, `chat_tools.go`, `chat_host.go`, `chat_transcript.go` | The chat session, its consent and balance; its tools; the model provider host; `/save` |
| `internal/chatui/` | The chat window and plain mode, over a host's `Session` |
| `cmd/apdeploy/chat.go` | The chat command, and the session as the window shows it |

## Related Documentation

- [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md) - Overall system architecture
- [ARCH_CRYPTO.md](ARCH_CRYPTO.md) - Cryptography layer (signing, key generation)
- [ARCH_SIGNING.md](ARCH_SIGNING.md) - Transaction signing flow
- [ARCH_PLUGINS.md](ARCH_PLUGINS.md) - Plugin manifests, `mcp.md`, and lifecycle
- [ARCH_ADMIN.md](ARCH_ADMIN.md#signer-admin-tui) - Signer admin TUI (separate admin-protocol client)
- [USER_CONFIG.md](USER_CONFIG.md) - Configuration reference
- [USER_JSAPI.md](USER_JSAPI.md) - JavaScript API reference exposed via `js_reference`
- [USER_MCP_MANUAL.md](USER_MCP_MANUAL.md) - Condensed operating manual exposed via `mcp_manual`
- [USER_APDEPLOY_MCP_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md) - The manual of apdeploy's tools, exposed via `reference`
- [USER_APDEPLOY.md](USER_APDEPLOY.md) - apdeploy by hand: setup and two walkthroughs
