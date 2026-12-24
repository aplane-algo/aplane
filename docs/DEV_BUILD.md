# Build Instructions

This project builds several first-party commands and developer helpers:

1. **apshell** - client shell, JavaScript runner, MCP server, and plugin host
2. **apsigner** - signing daemon, HTTP API, admin protocol, approval coordinator, and SSH tunnel server
3. **apadmin** - TUI and batch admin client over local IPC, owning all general live administration plus policy rescue
4. **apconsole** - secure-machine unified console for apshell, apadmin, and apsigner panes
5. **apapprover** - minimal approval-only CLI over local IPC
6. **apstore** - stopped-daemon keystore bootstrap, verification, and rescue client
7. **appass** - passphrase auto-unlock setup TUI
8. **aplocalnet** - LocalNet setup TUI/CLI
9. **appass-file** - dev-only plaintext passphrase helper
10. **appass-systemd-creds** - Linux/systemd production passphrase helper using systemd credentials
11. **approbe** - installer-facing signer liveness probe
12. **appolicy** - offline policy file check, format, explain, try, and test
13. **apdeploy** - deployment client: its credential directory, nodes, enrollment, node status, its own changes, plan, apply and status of a deployment or a network file over SSH, and the same as MCP tools
14. **applugin-checksum** - plugin checksum generator
15. **configdoc** - configuration reference generator

## Project Structure

```text
aplane/
├── cmd/
│   ├── apshell/              # Shell, scripting, MCP, and plugin host
│   ├── apsigner/            # Signing daemon and admin/HTTP/SSH runtime
│   ├── apadmin/             # Admin TUI and live batch client
│   ├── apconsole/            # Secure-machine unified console
│   ├── apapprover/           # Approval-only CLI
│   ├── apstore/              # Stopped-daemon bootstrap and rescue flows
│   ├── appass/               # Passphrase auto-unlock TUI
│   ├── aplocalnet/           # LocalNet setup TUI/CLI
│   ├── appass-file/            # Dev passphrase helper
│   ├── appass-systemd-creds/   # Linux systemd-creds passphrase helper
│   ├── approbe/                # Installer liveness probe
│   ├── appolicy/               # Offline policy file check, format, explain, try, test
│   ├── apdeploy/               # Deployment client: nodes, enrollment, plan, apply and status of a deployment or a network file over SSH; MCP tools
│   ├── applugin-checksum/      # Plugin integrity helper
│   └── configdoc/            # Config reference generator
├── internal/
│   ├── apshellapp/           # Shell command workflows and result APIs
│   ├── apdeployapp/          # apdeploy workflows: credentials, nodes, enrollment, status, changes, plan, apply, deployment status, MCP tools
│   ├── deployment/           # Deployment file: validation, references, generation order
│   ├── netlang/              # Network language: .net files to a deployment and policies
│   ├── engine/               # Client-side business logic and signer connection state
│   ├── clientstate/          # APCLIENT_DATA-scoped caches and local state
│   ├── signerapp/            # Signer runtime, identity, approval, and key/template lifecycle
│   ├── signing/              # Native signing and signer-facing helpers
│   ├── lsigprovider/         # LogicSig provider interfaces and registry
│   ├── keytypecatalog/       # Compiled key type availability
│   ├── keytypestate/         # Product-store key type state records
│   ├── keys/                 # Key file scanning and persistence helpers
│   ├── keystore/             # Keystore metadata and encrypted key storage
│   ├── templatestore/        # Encrypted product template store
│   ├── templatespec/         # Template specification, store-free
│   ├── templatelibrary/      # Plaintext KeyType Library parsing and install prep
│   ├── transport/            # Admin transport clients
│   ├── sshtunnel/            # SSH tunnel server/client
│   ├── plugin/               # External plugin discovery and JSON-RPC runtime
│   ├── scripting/            # JavaScript runtime orchestration
│   ├── jsapi/                # JavaScript bindings
│   └── config/               # Client and server config loading/validation
├── lsig/
│   ├── falcon1024/           # Falcon-1024 DSA provider
│   ├── ed25519/              # Ed25519 LogicSig DSA provider
│   ├── slhdsa128s/           # SLH-DSA-SHA2-128s LogicSig DSA provider (plain host)
│   ├── leansphincsbeta/      # leanSPHINCS (Keccak-256, beta) LogicSig DSA provider (plain host)
│   ├── plainhost/            # Plain host: plain LogicSig types with optional overlays and bounds
│   ├── generictemplate/      # YAML-backed generic LogicSig providers
│   └── composeddsa/          # DSA + TEAL-suffix composition helpers
├── library/templates/        # KeyType Library YAML sources
├── test/integration/         # End-to-end integration tests
├── examples/                 # Example scripts and external plugins
├── analysis/                 # Security analyzers
├── Makefile                  # Build automation
└── docs/                     # Documentation
```

## Building

Linux CGO binaries are built with **musl-based static linking** by default for
portability. Pure Go helpers are built with `CGO_ENABLED=0`. macOS builds are
dynamically linked because Apple does not support fully static binaries.

### Prerequisites

- Go 1.27+
- Node.js 22.22.0 (the version reti pins) and npm only when explicitly building TypeScript example plugins

#### For macOS builds:

```bash
# Install Xcode Command Line Tools (required for CGO)
xcode-select --install

# Verify Go sees a working C toolchain
go env CGO_ENABLED
clang --version
```

#### For x86_64 Linux builds:

```bash
# Install musl compiler (Debian/Ubuntu)
sudo apt-get install musl-tools

# Or download from https://musl.cc/
curl -O https://musl.cc/x86_64-linux-musl-cross.tgz
tar -xzf x86_64-linux-musl-cross.tgz
export PATH="$PWD/x86_64-linux-musl-cross/bin:$PATH"
```

#### For ARM64 Linux builds:

```bash
# The default ARM64 cross-compiler is Zig.
# Install Zig from https://ziglang.org/download/ and verify:
zig version

# Optional: override the compiler if you have a musl cross toolchain.
make bin-arm64 ARM64_CC=aarch64-linux-musl-gcc
```

### Option 1: Using Makefile (recommended)

```bash
# Build the default runtime binaries
make all

# Build individual binaries
make apshell
make apsigner
make apadmin
make apconsole
make apapprover
make apstore
make appass
make aplocalnet
make appass-file
make appass-systemd-creds
make approbe
make appolicy
make apdeploy
make applugin-checksum

# Generate development artifacts
make config-docs

# Build release-layout binaries
make bin-amd64
make bin-arm64
make bin-darwin-amd64
make bin-darwin-arm64
make bin-windows-amd64   # client-only apshell.exe

# Build bundled external plugin payloads
make bundled-plugins
make bundled-plugins-linux
make bundled-plugins-darwin

# Build local release archives
make release-local

# Run the canonical full verification gate
make integrity-check

# Clean binaries and bundled plugin builds
make clean
```

`make all` builds the default runtime binaries and runs `compile-teal` first.
Precompiled token files are committed, but if `resources/dummy.teal` is newer
than the token files then `goal` must be available to recompile them.
Developer helpers such as `configdoc` are built or run separately when
needed. `applugin-checksum` is built by `make all` because
the bundled plugin checksum target depends on it.

`make bin-windows-amd64` builds only the client-side `apshell.exe`; Windows
does not ship signer/admin/runtime binaries. `make release-local` includes
`aplane-client_<version>_windows_amd64.zip` when `zip` is available.

`make bundled-plugins` builds installable bundled plugin payloads from
`plugins/` (`algokit-localnet` and `zerosignal`, host binaries) for local
installs from a checkout. `make bundled-plugins-linux` and `make
bundled-plugins-darwin` build target-specific release payloads of every
plugin under `plugins/`, with `scripts/build-bundled-plugin-target.sh`, at
`dist/bundled-plugins/<os>-<arch>/<plugin>`. GitHub release packaging
consumes those target payloads so archives ship ready-to-install bundled
plugins. Production bundled plugin builds do not require Node.js or npm.

The full archives stage every bundled plugin, skipping one whose payload was
not built for the target. The Linux and macOS client-only archives
(`aplane-client_<version>_<os>_<arch>.tar.gz`, built only by `release.yml`) hold
`apshell` and `apdeploy`, and of the plugins carry `zerosignal` alone, staged with `scripts/stage-bundled-plugins.sh
--plugin zerosignal`; a plugin named that way is required, so a missing
payload fails the packaging. The Windows client zip holds `apshell.exe` alone:
`apdeploy` does not run there, and bundled plugins build for Linux and macOS only.

For targeted local Linux packaging without the full release matrix, use
`scripts/package-bootstrap-release.sh`. `--version` controls the archive label
in `aplane_<version>_linux_<arch>.tar.gz`; `--release-version` controls the
embedded `release.json` version copied into installs for diagnostics and
upgrade gating. When `--release-version` is omitted, it defaults to
`--version` or `git describe`.

A release can carry a note for every operator who installs it, such as that
it is new-install only or that native Falcon-1024 keys move by recovery phrase.
Commit it as `install_readme.txt` at the repository root in the commit you
tag. `release.yml`, `make release-local` and
`scripts/package-bootstrap-release.sh` copy it beside `install.sh` in every
archive that ships `install.sh`, and ship none when there is none; the
client-only archives have no installer and do not carry it. `install.sh`
prints it before anything else, `--help` and argument errors included, as
plain text: nothing in it is expanded. When a terminal is attached it then
waits for Enter; the Docker smokes answer that prompt in their `expect`
scripts. Remove or replace it once the release
is cut, or the next release carries it too. A checkout install from a commit
that has one shows it the same way.

### Option 2: Manual build commands

```bash
mkdir -p bin

# Build apshell with musl static linking
CGO_ENABLED=1 CC=musl-gcc go build -ldflags '-extldflags "-static"' \
  -o bin/apshell ./cmd/apshell

# Build apsigner with musl static linking
CGO_ENABLED=1 CC=musl-gcc go build -ldflags '-extldflags "-static"' \
  -o bin/apsigner ./cmd/apsigner

# Build apsigner ARM64 cross-compile with Zig/musl
CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC='zig cc -target aarch64-linux-musl' \
  go build -ldflags '-extldflags "-static"' -o bin/apsigner-arm64 ./cmd/apsigner

# Build admin, keystore-management, and helper tools
CGO_ENABLED=1 CC=musl-gcc go build -ldflags '-extldflags "-static"' \
  -o bin/apadmin ./cmd/apadmin
CGO_ENABLED=1 CC=musl-gcc go build -ldflags '-extldflags "-static"' \
  -o bin/apconsole ./cmd/apconsole
CGO_ENABLED=0 go build -o bin/apapprover ./cmd/apapprover
CGO_ENABLED=1 CC=musl-gcc go build -ldflags '-extldflags "-static"' \
  -o bin/apstore ./cmd/apstore
CGO_ENABLED=0 go build -o bin/appass ./cmd/appass
CGO_ENABLED=0 go build -o bin/aplocalnet ./cmd/aplocalnet
CGO_ENABLED=0 go build -o bin/appass-file ./cmd/appass-file
CGO_ENABLED=0 go build -o bin/appass-systemd-creds ./cmd/appass-systemd-creds
CGO_ENABLED=0 go build -o bin/approbe ./cmd/approbe
CGO_ENABLED=0 go build -o bin/appolicy ./cmd/appolicy
CGO_ENABLED=0 go build -o bin/apdeploy ./cmd/apdeploy
CGO_ENABLED=0 go build -o bin/applugin-checksum ./cmd/applugin-checksum
CGO_ENABLED=0 go build -o bin/configdoc ./cmd/configdoc

# Regenerate config reference docs
go run ./cmd/configdoc > docs/USER_CONFIG_REFERENCE.md

# Verify static linking on Linux CGO binaries
ldd bin/apshell
ldd bin/apsigner

# Clean
make clean
```

## Running

### apshell CLI

```bash
# Set data directory (or use -d flag)
export APCLIENT_DATA=~/aplane/apclient

# Start interactive REPL
bin/apshell

# Or with explicit data directory
bin/apshell -d ~/aplane/apclient

# Connect to the configured signer, then list available signing keys
apshell> enroll
apshell> connect
apshell> keys

# Send transactions
apshell> send 10 algo from mykey to RECEIVER...
```

`connect` reads the default signer endpoint from
`$APCLIENT_DATA/endpoints.yaml`. Passing an endpoint alias connects to that
named profile. This release does not support top-level `ssh:` or
`signer_port:` routing in client `config.yaml`.

### Signer Server

```bash
# Set data directory (or use -d flag)
export APSIGNER_DATA=~/aplane/apsigner

# Start the signer server
bin/apsigner

# Or with explicit data directory
bin/apsigner -d ~/aplane/apsigner
```

### apadmin (Admin TUI)

```bash
# Set data directory (uses same as apsigner)
export APSIGNER_DATA=~/aplane/apsigner

# Interactive TUI mode over local IPC
bin/apadmin

# Or with explicit data directory
bin/apadmin -d ~/aplane/apsigner

# For remote administration, log in to the signer machine
ssh -t user@signer 'apadmin -d /path/to/signer-data'
```

### apconsole (Unified Secure-Machine Console)

```bash
# Set both signer and shell data directories
export APSIGNER_DATA=~/aplane/apsigner
export APCLIENT_DATA=~/aplane/apclient

# Local secure-machine wrapper; attaches to an existing apsigner IPC socket
# or starts apsigner as an owned child when no socket exists.
bin/apconsole

# Or with explicit data directories
bin/apconsole -d ~/aplane/apsigner -client-data ~/aplane/apclient

# Or with an install-root profile
bin/apconsole -config ~/aplane/apconsole.yaml

# Run the console on the signer machine; its admin pane uses local IPC.
ssh -t user@signer 'apconsole -d /path/to/signer-data -client-data /path/to/apclient'
```

### apapprover (Signing Approval)

```bash
# Set data directory
export APSIGNER_DATA=~/aplane/apsigner

# Start approver (connects via IPC, prompts for passphrase)
bin/apapprover
```

### apadmin and apstore

```bash
# Set data directory
export APSIGNER_DATA=~/aplane/apsigner

# Initialize a stopped store with apstore
bin/apstore initialize

# Use apadmin for live signer-managed backup and restore operations
bin/apadmin backup create all

# Export a managed backup to an external directory
bin/apadmin backup export aplane-backup-YYYYMMDD-HHMMSS.nnnnnnnnn.tar.gz /path/to/backups

# Backup specific key
bin/apadmin backup create address ABC123...

# Import and restore credentials. Import prompts for the export passphrase and
# validates the archive before publishing it in managed backup storage.
# Restore validates the selected credentials and commits them atomically under
# the destination's default policy and configuration, installing each restored
# key's archived per-key policy.
bin/apadmin backup import /path/to/aplane-backup.tar.gz
bin/apadmin restore preview aplane-backup.tar.gz
bin/apadmin restore apply aplane-backup.tar.gz
bin/apadmin restore rollback
bin/apadmin restore reconcile

# Verify backup (accepts an external archive path or backup directory)
bin/apstore verify /path/to/aplane-backup.tar.gz

# Change passphrase
bin/apadmin changepass

# List, show, or install encrypted product-store templates
bin/apadmin template list
bin/apadmin template show aplane.htlc.v1 --show-sensitive-template
bin/apadmin template import library/templates/aplane.htlc.v1.yaml
```

### appass (Auto-Unlock Setup)

```bash
export APSIGNER_DATA=~/aplane/apsigner

# apsigner must be stopped for offline auto-unlock edits
bin/appass
bin/appass -d ~/aplane/apsigner
```

## Plugin System

APlane Shell supports **external plugins**: standalone executables that run as
separate processes and communicate via JSON-RPC over stdin/stdout. Plugins can
be written in any language.

Included example plugins:

- `echo-plugin`: development-only protocol illustration; not bundled or
  installed
- `reti`: TypeScript/Node.js Réti staking-protocol example, built into a
  standalone executable with Node SEA. Source lives under
  `examples/external_plugins/reti/`; it is source-only and not included in
  production release archives
- `tinymanswap` and `folks`: Go examples that speak to Tinyman v2 and Folks
  Finance contracts directly, each README recording the on-chain interface it
  uses. Sources live under `examples/external_plugins/`; they are source-only
  and not included in production release archives

Production bundled plugins live under `plugins/`:

- `algokit-localnet`: bundled LocalNet operations plugin, installed to
  `plugins.available` but not enabled by default
- `zerosignal`: the ZeroSignal model provider for `ask`, installed to
  `plugins.available` but not enabled by default. It is its own Go module;
  `make zerosignal-check` verifies, vets, lints, race-tests and cross-builds
  it, and the release payload builds it as that module

Plugins are installed under `$APCLIENT_DATA/plugins.available` and loaded only
when their directory names are listed in `$APCLIENT_DATA/plugins.yaml`.

Build and validate bundled and example plugins with:

```bash
make bundled-plugins
make bundled-plugins-linux
make bundled-plugins-darwin
make install-example-plugins
make build-example-plugins
make check-example-plugins
make applugin-checksums
```

`make bundled-plugins` builds host payloads for the plugins under `plugins/`.
`make bundled-plugins-linux` and `make bundled-plugins-darwin` build
target-specific payloads of each for release packaging. Every directory under
`plugins/` is a bundled plugin whose executable has its name; the build,
staging and install scripts find them there, so adding one needs no list.
For a one-shot dev install of every example plugin, run `make example-plugins`
from the repo root. It builds every example, copies each one with a complete
payload (including `echo-plugin`) into `$APCLIENT_DATA/plugins.available/`,
and writes `plugins.yaml` enabling all of them. The target is destructive on
those two paths and is intended for dev client data directories only.
`make build-example-plugins` only builds and does not touch `$APCLIENT_DATA`.

For `reti`, Node.js and npm are build-time requirements for the explicit
example workflow only. Production release builds do not install npm packages or
ship `reti` runtime payloads.

The installer copies runtime plugin catalog entries into
`$APCLIENT_DATA/plugins.available` when they are present in the archive.
Payloads are staged as
`plugins.available/<plugin>/{manifest.json,checksums.sha256,<plugin>}`, with
the plugin's `README.md` beside them.
When installing from a repo checkout, `install.sh` verifies each payload
before replacing binaries. If the checkout only has a bundled plugin's
source files, rootless installs build its host payload; sudo installs stop
with a remediation command so the checkout is not rewritten with root-owned
plugin build outputs. Activation is preserved in `plugins.yaml`; first-install
creates an empty activation list.

Plugin discovery requires a valid `checksums.sha256`; regenerate it with
`bin/applugin-checksum <plugin-directory>` or `make applugin-checksums`.

See
[examples/external_plugins/README.md](../examples/external_plugins/README.md#installing-in-a-dev-environment)
for the `make example-plugins` dev-install workflow, and
[ARCH_PLUGINS.md](ARCH_PLUGINS.md) for plugin architecture details.

## Verification

```bash
# Unit tests excluding integration tests
make test

# Go signer API contract fixtures
make contract-test

# Integration tests; regenerates .env.test and the shared fixture first
make integration-test-localnet   # or integration-test-testnet

# Full stack gate: formatting, vet, module tidy, lint, deadcode, security
# analyzers, race tests, cross-builds, smoke tests, contracts, integration,
# and a clean-tree check
make integrity-check
```

## Security Setup

Enable memory locking to prevent key material from being swapped to disk:

```bash
# For apsigner, which owns unlocked key material
sudo setcap cap_ipc_lock+ep bin/apsigner
```

Set `require_memory_protection: true` in signer `config.yaml` when startup
should fail if memory locking is unavailable. `apadmin`, `apconsole`,
`apstore`, `appass`, `aplocalnet`, `approbe`, `appolicy`, and `apdeploy` perform
admin, setup, rescue, policy-file, liveness-probe, or node-building workflows
and do not need this capability.

## Notes

- **apshell** does not hold signer-managed private keys; signing is delegated to `apsigner`
- **apsigner** stores all private keys encrypted at rest
- **apadmin** provides TUI and batch administration over local IPC, including
  backup/restore, passphrase rotation, catalogs, online policy, and explicit
  offline policy rescue
- **apconsole** composes shell, signer-admin, and daemon panes on the secure signer machine
- **apapprover** handles approval-only workflows over local IPC
- **apstore** performs stopped-daemon initialize, policy integrity, external
  backup verification, rebuild rescue, permission migration, generation
  pruning, and offline key inventory; it has no live admin transport
- **appass** edits the product runtime's auto-unlock configuration while `apsigner` is stopped
- **aplocalnet** configures a running AlgoKit LocalNet as apshell's default network, updates apsigner genesis mapping, enables the LocalNet plugin, and can persist a KMD URL override for plugin processes
- **appass-systemd-creds** is built for Linux/systemd releases; Darwin release archives omit it
- **approbe** checks local signer IPC liveness for installer live-daemon gating
- **appolicy** checks, formats, explains, tries, and tests policy files offline; it never contacts a node or writes a store
- **apdeploy** builds signer and cosigner networks from empty nodes; it reaches a node only over SSH with its own key enrolled as a client that may deploy, never as an admin. Its MCP manual is embedded, so it needs `make compile-docassets`
- Signature operations require admin approval unless policy explicitly approves them or the product runtime has `user_auto_approve:true`
- Plugin system uses external processes communicating via JSON-RPC
- Cross-compilation targets Linux ARM64/AMD64 and Darwin ARM64/AMD64
- Linux CGO binaries use musl static linking; macOS binaries are dynamically linked
- KeyType Library YAML sources live under `library/templates/` in the repo or `<APSIGNER_DATA>/library/templates/`; installed templates and adjacent state records live in the selected generation's `keytypes/`, new signer stores start with the Falcon allowlist v1 template installed there, other templates must be imported/enabled, and removed keys/templates are archived in that generation's `deleted/`
- See [USER_CONFIG.md](USER_CONFIG.md) for configuration reference
