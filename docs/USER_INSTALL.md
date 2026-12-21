# Installation Guide

> **Compatibility:** this is APlane's first supported release. Stores and
> backups from earlier internal tags are not supported migration inputs. See
> [RELEASE_NOTES.md](RELEASE_NOTES.md).

APlane supports three install modes:

| Mode | Command | Use Case |
|------|---------|----------|
| **Local** (default) | `./install.sh [--role signer\|cosigner] [path]` | Development, demos, multi-instance. Rootless by default, no systemd. |
| **Client-only** | `./install.sh --client` | apshell and apdeploy on Linux/macOS, connecting to a remote signer. |
| **Systemd** | `sudo ./install.sh --systemd [--role signer\|cosigner] [operator-root] [--bindir <path>] [--no-enable] [--no-start]` | systemd service for production servers. |

**Requirements:** Linux with systemd for `--systemd` mode. Auto-unlock requires systemd 250+ (Ubuntu 24.04+, Debian 12+, RHEL/Rocky 9+, Fedora 36+). Local and bootstrap `--client` modes work on both Linux and macOS. Windows is client-only via the `aplane-client_<version>_windows_amd64.zip` release archive.

**Mode prompt:** on Linux, an `install.sh` run on a terminal with no
`--systemd`, `--client`, path or `APLANE_INSTALL_ROOT` asks which install to
make; any of those skips the prompt. When a production install is in place (an
`apsigner.service` unit in `/etc/systemd/system`), the prompt shows its data
directory, and its version when you can read it, and asks whether to upgrade
it: yes re-runs the installer with `sudo` in `--systemd` mode, and no stops
without changing anything. Otherwise it asks for a production (`--systemd`) or
a local install, local by default.

**Optional `--systemd` flags:**

| Flag | Description |
|------|-------------|
| `--bindir <path>` | Install binaries into `<path>` instead of `/usr/local/bin`. |
| `--no-enable` | Skip `systemctl enable apsigner` so the service does not start on boot. |
| `--no-start` | Skip `systemctl start apsigner` so the service is installed but not started. |

**Node role:** local and systemd installs default to `--role signer`. Use
`--role cosigner` only for a dedicated cosigner data root. Node roles are
immutable; create separate top-level roots for signer and cosigner nodes.

**Environment defaults:** `APLANE_INSTALL_ROOT` supplies the optional
`[path]` / `[operator-root]` argument when it is omitted. `APLANE_BINDIR`
supplies the default `--systemd --bindir` value when `--bindir` is omitted.
Command-line arguments take precedence over environment variables, and
environment variables take precedence over prompts/defaults.
Installer-generated `apenv.sh` files export `APLANE_INSTALL_ROOT`; systemd
operator `apenv.sh` also exports `APLANE_BINDIR` and pairs `APSIGNER_DATA`
with the daemon IPC path resolved by `approbe`: an omitted path, or one naming
the in-store default, relocates to `/run/apsigner/aplane.sock`, while a valid custom external
path is preserved. This lets clients reach a private managed store without
reading it.
The bootstrap wrapper also accepts `APLANE_VERSION`,
`APLANE_ENABLE_SERVICE`, `APLANE_START_SERVICE`, and
`APLANE_REQUIRE_MINISIGN`.

## Table of Contents

- [Local Install (Default)](#local-install-default)
- [Install via curl Bootstrap](#install-via-curl-bootstrap)
- [Upgrade Compatibility](#upgrade-compatibility)
- [Client-Only Install (apshell)](#client-only-install-apshell)
- [Install from Release Tarball](#install-from-release-tarball)
- [Systemd Install](#systemd-install)
- [Quick Start](#quick-start)
- [Prerequisites](#prerequisites)
- [Step 1: Build](#step-1-build)
- [Step 2: Install Binaries](#step-2-install-binaries)
- [Step 3: Create Service User](#step-3-create-service-user)
- [Step 4: Install the systemd Service](#step-4-install-the-systemd-service)
- [Step 5: Initialize the Keystore](#step-5-initialize-the-keystore)
- [Step 6: Enable and Start](#step-6-enable-and-start)
- [Managing the Service](#managing-the-service)
- [Multiple Instances](#multiple-instances)
- [Product Runtime Layout](#product-runtime-layout)
- [Installer Files Reference](#installer-files-reference)
- [How Passphrase Encryption Works](#how-passphrase-encryption-works)
- [Changing the Passphrase](#changing-the-passphrase)
- [Migrating to a New Machine](#migrating-to-a-new-machine)
- [Uninstalling](#uninstalling)
- [Troubleshooting](#troubleshooting)

---

## Local Install (Default)

Local mode installs both the signer and client into a single directory under the current user — no systemd, no system users, and no root unless you opt into Linux memory locking. This is the default when running `install.sh` without flags.

```bash
# Install to ~/aplane (default)
./install.sh

# Install to a custom path
./install.sh /path/to/my/aplane

# Install a dedicated local cosigner node
./install.sh --role cosigner ~/aplane-cosigner

# Equivalent custom path via environment
APLANE_INSTALL_ROOT=/path/to/my/aplane ./install.sh
```

### What gets created

```
<install-path>/
├── apsigner/             # Signer data directory ($APSIGNER_DATA)
│   ├── bin/               # apsigner, apadmin, apapprover, apstore, appass, approbe, appolicy, and other signer-side tools
│   ├── config.yaml        # Signer config (ports, SSH, algod, Indexer)
│   ├── library/           # KeyType Library install sources
│   │   └── templates/     # Optional template YAML install sources for apadmin
│   ├── .ssh/              # SSH host key
│   └── identities/default/ # Keystore (created during install)
│       ├── store-root.enc
│       ├── .keystore
│       └── .ssh/          # authorized_keys and agent_keys: enrolled SSH keys
├── apclient/              # Client data directory ($APCLIENT_DATA)
│   ├── bin/               # apshell, aplocalnet, apdeploy
│   ├── config.yaml        # Client config (network and UI defaults)
│   ├── endpoints.yaml     # Client endpoint registry
│   ├── .mcp.json          # MCP client config for apshell --mcp
│   ├── .codex/config.toml # Codex project MCP config for apshell --mcp
│   ├── plugins.yaml       # Enabled plugin names
│   ├── plugins.available/  # Installed plugin catalog entries
│   └── scripts/           # Saved JavaScript/MCP snippets
├── apconsole.yaml         # Console profile (relative data paths)
├── apenv.sh               # Environment file (PATH, APLANE_INSTALL_ROOT, APSIGNER_DATA, APCLIENT_DATA)
└── start.sh               # Unified console launcher (apconsole)
```

The installer sets the local install root and signer data directory to mode
`0700`. The local IPC socket is stored below the signer data directory, so each
installer-owned ancestor must be private even when the user's umask would
otherwise create a group-writable directory.

### Ports

Each local install selects **random available ports** in the dynamic range (49152–65534) for both the signer REST API and the SSH tunnel. This allows multiple independent APlane instances on the same machine without port conflicts. The selected ports are written into `apsigner/config.yaml` and the primary signer record in `apclient/endpoints.yaml`.

For `--role cosigner`, the selected ports are written into `apsigner/config.yaml`
and an `apclient/endpoints.yaml` `local-cosigner` endpoint. The generated
endpoint registry intentionally has no default signer endpoint.

When it writes a new cosigner config, local and systemd installs ask for the
DNS name or IP address that remote apshell clients use to reach the cosigner.
The answer sets `endpoint.advertise_url`, which the cosigner key export
screen shows as the address clients add with `endpoints add`. A non-loopback
address also sets `endpoint.ssh.listen_address` to `0.0.0.0` (`::` for IPv6)
so remote clients can connect. Leave it blank when apshell runs only on the
cosigner machine; the listener then stays on `127.0.0.1`.

### Confirmation prompt

Before creating any files, the installer displays a summary and asks for confirmation:

```
=== apsigner installer (local mode) ===

  Mode:        fresh install
  Node role:   signer
  Install to:  /home/user/aplane
  Signer:      /home/user/aplane/apsigner
  Client:      /home/user/aplane/apclient
  Signer port: 52847
  SSH port:    61203

Proceed with installation? [Y/n]
```

On Linux local installs, the installer also asks whether to enable enforced
memory locking for `apsigner`. If you accept, it uses `sudo setcap
cap_ipc_lock+ep` on the installed `apsigner` binary and writes
`require_memory_protection: true` so startup fails if memory locking is not
available. macOS does not use Linux capabilities, so this prompt is skipped.

### Keystore initialization

The installer runs `apstore initialize --role <role>` locally before first node
startup to create the keystore. You'll be prompted to set a passphrase. This
passphrase is needed each time you unlock the signer or cosigner via `apadmin`.

### Environment setup

The installer creates `apenv.sh` and optionally adds it to your shell rc file (`.bashrc` or `.zshrc`). Source it to set up your environment:

```bash
source /path/to/aplane/apenv.sh
```

This adds the binary directories to `PATH` and exports
`APLANE_INSTALL_ROOT`, `APSIGNER_DATA`, and `APCLIENT_DATA`.

### Starting the system

The installer-generated launcher loads the environment for this install and
starts the unified console:

```bash
cd /path/to/aplane
./start.sh
```

For local signer nodes, this opens shell, signer admin, and daemon panes in one
Bubble Tea console while preserving the same apshell, apadmin, and apsigner
transport interfaces. Unlock the signer pane, then run `enroll` in
the shell pane. Local `apconsole` probes the live loopback SSH endpoint before
pinning the local signer's SSH host key into the client `known_hosts` file.
When the signer's host key has changed, the new pin replaces the old one.
Approve the request in the signer pane; that enrolls the client's SSH key at
the signer. Then run `connect` in the shell pane.

For local cosigner nodes, `apconsole` shows the cosigner admin pane and daemon pane
only. Unlock the cosigner in that console, then follow
[Configure a cosigner for cosigned accounts](#configure-a-cosigner-for-cosigned-accounts)
to export its public key and configure access from your transaction client.

Or start components individually:

```bash
source apenv.sh
apsigner              # Start the signer
apadmin               # Unlock and manage keys (in another terminal)
apshell                # Transaction shell (in another terminal)
```

### After installing

For a signer node:

1. Run `./start.sh` from the install root
2. Unlock the signer pane with the keystore passphrase
3. Generate a signing key in the signer pane (press `g`)
4. In the shell pane, run `enroll` to enroll the client's SSH key at the signer
5. Compare the complete SSH-key fingerprint with the one shown by `enroll`,
   then approve the matching request in the signer pane
6. Run `connect` in the shell pane

For a cosigner node:

1. Run `./start.sh` from the install root
2. Unlock the cosigner admin pane with the keystore passphrase
3. Follow [Configure a cosigner for cosigned accounts](#configure-a-cosigner-for-cosigned-accounts)
   below to export the key and add the connection in apshell.

`enroll` creates the client SSH key if it is missing, queues the
request at the node, and returns at once. An operator approves the key in
`apadmin` or `apapprover` whenever convenient; the request pops up if they are
connected and is shown again at their next login. The key is the client's
only credential; nothing else is issued or stored. Run `connect` once the
request is approved. Enrolling at a cosigner leaves the primary signer
connection unchanged.

### Configure a cosigner for cosigned accounts

Witness trust, endpoint routing, and transport credentials are deliberately
separate: the cosigner's key file goes to the signer, and each client is given
the cosigner's address. Complete them in this order:

1. On the cosigner node, generate a cosigner key, `aplane.witness-falcon1024.v1`
   (offered first) or `aplane.witness-ed25519.v1`, and choose
   **Export Cosigner Key** from its success or key-details screen. The file
   is the public key only. The result screen shows the address clients should
   use, from the configured `endpoint.advertise_url`.
2. On the primary signer, choose a key type that takes a cosigner: the
   plain host `aplane.falcon1024.v1`, which is enabled by default and whose
   Corridor preset is cosigned, or `aplane.ed25519.v1`, `aplane.slhdsa128s.v2` or
   `aplane.leansphincs-beta.v2`, enabled first through the KeyType Library. Start **Generate account** in `apadmin`, select that
   type and **Standard Cosigned** (or a preset), open **Cosigner**
   (**Optional cosigner** under a preset that doesn't require one, such as
   Allowlist), and choose **Use key file...**. Compare
   the complete Witness Key ID with the value shown on the cosigner, import,
   and finish generating the account. A key that is
   already imported is offered under its existing name.
3. In `apshell`, run `endpoints add <cosigner-url>`. Accept or edit the
   suggested connection name. Compare the full client SSH key fingerprint shown
   by apshell with the **Client Access Request** in cosigner-side apadmin, then
   approve the request. If enrollment was pending, rerun `endpoints add` after
   approval. Apshell then confirms the node is a cosigner and reports the keys
   it advertises and the account's route.

Run `cosigner status` at any time to inspect routes before funding or rekeying.
It is a point-in-time connection check, not confirmation of transaction policy
or on-chain validity. The shipped cosigner policy rejects signing requests;
configure a suitable node-default or per-witness policy before use. See
[the cosigner policy guide](USER_POLICY.md#the-shipped-cosigner-default).

The key file contains the public key and nothing else. It never contains the
cosigner's address, the private cosigner key, or SSH host trust. The client never sees it: it keeps only the connection, so another key
on the same cosigner needs no client change.

### Advanced: enroll with an existing local cosigner endpoint

For an already configured `local-cosigner` endpoint, you can enroll the
client's key separately. In another terminal, source the install's `apenv.sh`,
start apshell, and run `enroll --endpoint local-cosigner`. Approve
the queued request in the cosigner admin pane after comparing the complete
client SSH fingerprint. This manual access step does not import a public
cosigner key into the primary signer.

For new cosigned-account setup, use the guided flow above. See
[advanced endpoint commands](USER_COMMANDS.md#advanced-manual-endpoint-configuration-and-discovery)
for manual routing and discovery.

### Multiple local instances

Simply install to different paths:

```bash
./install.sh ~/demo-buyer
./install.sh ~/demo-seller
./install.sh --role cosigner ~/demo-cosigner
```

Each instance gets its own random ports, keystore, and `start.sh` launcher. They can run simultaneously without interference.

### Running processes

A local or client install refuses to run while a process started from a binary
under the install root is still running, apconsole or apsigner for example, and
lists each one. That includes one left running after the install root was
deleted: its binary shows as `(deleted)`, and such a signer cannot be reached
any more, because its IPC socket went with the directory. Quit apconsole or stop
the listed processes, then rerun the install.

### Existing install paths

In-place upgrades are supported only when the existing install meets the
installer's minimum supported version. Installs below that floor, or without
`install/release.json`, must use a fresh install root and fresh
`apclient`/`apsigner` data directories.

When pointed at an existing path, the installer:
- Existing `config.yaml` files are left unchanged
- `apconsole.yaml` is refreshed with the local console profile
- Bundled plugin catalog payloads (`algokit-localnet`, `zerosignal`) are
  refreshed under `apclient/plugins.available/`; each plugin's saved state
  under `apclient/plugin-state/` is kept
- Repo-checkout installs verify bundled plugin payloads before replacing
  binaries. If only plugin source files are present, rootless `install.sh`
  builds the host payloads; sudo installs stop with a
  remediation command instead of leaving stale bundled plugins in place.
- Plugin activation is controlled by `apclient/plugins.yaml`. On first install
  the installer creates an empty activation list; existing activation choices
  are preserved when the installer is re-run. Enable an installed plugin with
  `plugins enable <name>` in apshell, then restart apshell.
- If local signer/client ports disagree, the installer warns. Client signer
  routing is edited in `apclient/endpoints.yaml`.
- A canonical template is written to `config.yaml.aplane-installer.new` for review
- An initialized signer keystore is preserved when upgrade checks pass;
  unsupported installs require a fresh install root

To inspect an environment without changing it, run:

```bash
./installer/scripts/aplane-env-audit.sh
```

The audit script checks resolved data directories, config presence, signer/client
port consistency, listeners, IPC socket state, SSH key permissions,
and common partial-install states. IPC discovery is delegated to `approbe`; an
explicit `--signer-data` suppresses inherited socket overrides, while normal
environment-selected discovery honors an `APSIGNER_DATA`/
`APSIGNER_IPC_PATH` pair.

### Uninstalling a local install

```bash
./uninstall.sh [path]
./uninstall.sh --local
```

This removes installer-managed local artifacts: binaries under `apsigner/bin/`
and `apclient/bin/`, generated `apenv.sh`, `apconsole.yaml`, `start.sh`, the
copied `uninstall.sh`, and the shell rc source block for this install. It
preserves `apsigner/` and `apclient/` state by default, including signer keys,
configuration, audit logs, client SSH key, SSH trust, plugins, scripts, caches,
and swap state. Use `--local` to force local uninstall mode; when no path is
provided, it prompts for the local APlane directory. If you run the copied
`<install-path>/uninstall.sh`, the prompt defaults to that install path.

At the end, the uninstaller prints the retained paths and explicit `rm -rf`
commands for irreversible state destruction. Only run those commands after
backing up any keys, audit logs, or client state you still need.

---

## Install via curl Bootstrap

Use the bootstrap installer to download and install in one step:

```bash
# Default: local install (rootless, no systemd)
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | bash

# Local install to a custom root
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- /path/to/aplane
```

For Systemd:

```bash
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --systemd
```

This bootstrap script:
- Detects architecture (`amd64`/`arm64`)
- Downloads the matching GitHub release tarball
- Verifies checksums, refuses a release without its minisign signature, and
  verifies that signature if `minisign` is installed
- Runs the bundled `install.sh`, which first shows the release's
  `install_readme.txt` when it carries one (see
  [Install from Release Tarball](#install-from-release-tarball))
- In `--systemd` mode, enables and starts the `apsigner` systemd service

Useful options:

```bash
# Client-only (apshell, no signer — see next section; works on macOS too)
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --client

# Systemd mode (systemd service)
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --systemd

# Pin a specific release
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --version v1.2.3

# Require minisign verification (fails if minisign is unavailable)
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  APLANE_REQUIRE_MINISIGN=1 bash

# Systemd mode with a custom binary directory
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --systemd --bindir /usr/local/bin

# Equivalent systemd defaults via environment
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  APLANE_INSTALL_ROOT=/srv/operator/aplane APLANE_BINDIR=/opt/aplane/bin \
  bash -s -- --systemd
```

---

## Upgrade Compatibility

Direct installs from a Git checkout record release metadata from the built
`apsigner` and `apshell` binaries (`apshell` alone for `--client`). Build them
with `make` first; missing build stamps or mismatched signer/client versions
stop installation before the target is changed. Release archives must include
their supplied `release.json`. Every successful install writes
`install/release.json` for subsequent upgrade checks.

An existing checkout install that lacks this file still requires a one-time
`./install.sh --force <install-root>` after verifying its compatibility. That
installation writes the metadata so later upgrades can use the normal check.

This release supports in-place upgrades only when the existing install meets
the installer's minimum supported version. If the existing install is below the floor, or
if the installer cannot read `install/release.json`, install into a fresh root
and initialize fresh `apclient` and `apsigner` data directories. Preserve the
source install directory separately until you have confirmed the fresh environment
has the keys, policy, endpoint routing, client enrollments, and network configuration you
intend to use.

Use `-f` or `--force` only when you intentionally need to bypass that installer
upgrade check. The override does not skip process/service stop checks or other
safety validation; it only permits an in-place install when the release metadata
is missing, unreadable, or below the installer's supported upgrade floor.

---

## Client-Only Install (apshell)

If you only need client tools and will connect to a remote signer, use
`--client`. On Linux and macOS this installs `apshell`, `aplocalnet` and `apdeploy`
under `~/aplane/apclient/` by default, with no root, systemd, or signer binaries.
An upgrade from a release without `apdeploy` adds it.

**Works on both Linux and macOS.** The bootstrap script auto-detects the OS and downloads the correct tarball. Windows users should use the `aplane-client_<version>_windows_amd64.zip` release archive, which contains `bin\apshell.exe`, `config.yaml`, `.ssh\`, and `README.txt`. It has no `apdeploy`, which does not run on Windows.

The release also has `aplane-client_<version>_<os>_<arch>.tar.gz` for Linux and macOS: `bin/apshell` and `bin/apdeploy` with a `config.yaml`, to extract and run in place, with no installer. Extract a newer one over it to upgrade, after moving your own `config.yaml` aside. To remove it, delete those two binaries, or the directory once you have kept what is yours.

```bash
curl -fsSL https://raw.githubusercontent.com/aplane-algo/aplane/main/bootstrap-install.sh | \
  bash -s -- --client
```

Or from an extracted release tarball:

```bash
./install.sh --client
```

This installs:
- `~/aplane/apclient/bin/apshell` — the transaction shell binary
- `~/aplane/apclient/bin/aplocalnet` — LocalNet configuration helper
- `~/aplane/apclient/bin/apdeploy` — the deployment client, which builds signer and cosigner networks; it keeps its own credential directory, wherever you make one with `apdeploy init`
- `~/aplane/apclient/config.yaml` — client configuration (network and UI defaults)
- `~/aplane/apclient/endpoints.yaml` — client endpoint registry; new installs start with a `primary` signer endpoint
- `~/aplane/apclient/.mcp.json` — MCP client configuration for `apshell --mcp`
- `~/aplane/apclient/.codex/config.toml` — Codex project MCP configuration for `apshell --mcp`; Codex loads it when started from this trusted client directory
- `~/aplane/apclient/.ssh/id_ed25519` — SSH key for signer tunnel, generated during install if `ssh-keygen` is available or by `apshell enroll` when first needed
- `~/aplane/apclient/plugins.yaml` — enabled plugin names; new installs start with an empty activation list
- `~/aplane/apclient/plugins.available/algokit-localnet/` — bundled LocalNet operations plugin, loaded only when `algokit-localnet` is listed in `plugins.yaml`
- `~/aplane/apclient/plugins.available/zerosignal/` — bundled ZeroSignal model provider for `ask`, loaded only when `zerosignal` is listed in `plugins.yaml`; it pays for inference in USDC on mainnet from its own payer account
- `~/aplane/apclient/scripts/` — saved JavaScript/MCP snippets

**After installing:**

1. Ensure `~/aplane/apclient/bin` is on your `PATH`, or invoke `apshell` by full path
2. Edit `~/aplane/apclient/endpoints.yaml` to set your remote signer host
3. Run `apshell`, then use `enroll` to generate or reuse your SSH key and ask the signer to enroll it; the command returns at once
4. Ask the signer operator to approve the queued request in `apadmin` or `apapprover` (or to import your public key), then run `connect`

The `enroll` flow enrolls the client's SSH key, which is its only
credential. It does not enroll a cosigner witness as a cosigned-account
co-authority. For cosigned accounts, follow
[Configure a cosigner for cosigned accounts](#configure-a-cosigner-for-cosigned-accounts).
After approval, run `connect` in interactive `apshell`.

**Constraints:** `--client` cannot be combined with `--systemd` or `--bindir`. It must not be run as root.

**Uninstalling:**

```bash
./uninstall.sh --client
```

This removes installer-created client assets under `~/aplane/apclient/` by
default, or `[path]/apclient/` if you passed a custom root. User-edited
`config.yaml` files are kept, generated SSH keys and installer MCP templates
are removed, bundled and external plugins are left in place, and the directory
is removed only if it becomes empty. `apdeploy`'s credential directory and
workspaces are never touched, wherever they are.

---

## Install from Release Tarball

No build tools required. Download a release tarball from GitHub:

```bash
# Download and extract
tar xzf aplane_*_linux_amd64.tar.gz
cd aplane

# Local install (default — rootless, no systemd)
./install.sh

# Or to a custom path:
./install.sh ~/my-aplane

# Systemd (systemd service):
sudo ./install.sh --systemd
```

The tarball contains:

```
aplane/
├── bin/            # All binaries (apsigner, apshell, apadmin, etc.)
├── installer/      # systemd files and installer helper scripts
│   └── scripts/    # systemd, environment-audit, and MCP config helpers
├── library/
│   └── templates/  # Template library copied into $APSIGNER_DATA/library/templates
├── plugins.available/ # Bundled plugin catalog
├── install.sh      # Installer
├── install_readme.txt # Release notes for the installer, when the release has some
└── uninstall.sh    # State-preserving uninstaller
```

A release can carry `install_readme.txt` beside `install.sh`: a note from the
maintainers about this release, such as that it installs only into a fresh
root, or that an old install must be removed first. `install.sh` prints it
before anything else, in every mode and for `--help` too, after a few blank
lines, between two rules of `=` characters. When a terminal is attached, it then waits for
Enter (`Press Enter to continue, or Ctrl+C to stop...`), so the note can't
scroll past unread; an unattended install, with no terminal, carries on
without waiting, and the note is the first thing install.sh writes to the
log. When the mode prompt re-runs the installer under sudo for a production
install, the re-run does not show the note again. An empty note
prints nothing. If the note is there but cannot be read, the
installer stops with `Error: cannot read install_readme.txt at <path>`.

`install.sh --systemd` accepts an optional operator root path plus `--bindir`
for a custom binary directory (default: `/usr/local/bin`):

```bash
sudo ./install.sh --systemd --bindir /opt/aplane/bin
sudo ./install.sh --systemd /srv/operator/aplane --bindir /opt/aplane/bin
sudo ./install.sh --systemd --role cosigner /srv/operator/aplane-cosigner
sudo APLANE_INSTALL_ROOT=/srv/operator/aplane APLANE_BINDIR=/opt/aplane/bin ./install.sh --systemd
```

If you sourced `<operator-root>/apenv.sh`, preserve the installer variables
across `sudo` explicitly:

```bash
sudo APLANE_INSTALL_ROOT="$APLANE_INSTALL_ROOT" APLANE_BINDIR="$APLANE_BINDIR" ./install.sh --systemd
```

In-place upgrades are supported only when the existing install meets the
installer's minimum supported version. For installs below that floor, run `install.sh`
against a new local root or use `--systemd` with a fresh signer data directory.
Use `-f` or `--force` only for an intentional installer upgrade-check override.

- Existing `config.yaml` is left unchanged
- A canonical template is written to `config.yaml.aplane-installer.new`
- If an initialized signer keystore is from an unsupported install, the installer stops and
  asks you to use a fresh install root

If `config.yaml.aplane-installer.new` is created, review and merge intentionally:

```bash
sudo -u aplane diff -u "$DATA_DIR/config.yaml" "$DATA_DIR/config.yaml.aplane-installer.new" || true
```

---

## Systemd Install

This section covers installing apsigner as a systemd service on Linux.

By default, the systemd installer initializes the keystore, starts the
service in **locked state**, and expects you to unlock via `apadmin`.

Systemd installs always enable enforced memory locking for `apsigner`.
The systemd unit grants `CAP_IPC_LOCK`, sets `LimitMEMLOCK=infinity`, and writes
`require_memory_protection: true` in the signer config so startup fails if
memory locking cannot be enabled.

Systemd installs are marked as systemd-managed. Start and stop them with `systemctl`, not by running `apsigner` directly. Manual startup is blocked for systemd-managed data directories unless explicitly overridden for diagnostics.

### What gets created

Systemd mode installs binaries into `/usr/local/bin` by default, or the
directory passed with `--bindir`. The signer data directory is the `aplane`
service user's home directory, normally `/var/lib/apsigner`.

Key systemd paths:

| Path | Purpose |
|------|---------|
| `/var/lib/apsigner/` | Private signer data directory, owned by `aplane:aplane`, mode `0700` |
| `/var/lib/apsigner/config.yaml` | Private signer configuration, owned by `aplane:aplane`, mode `0600` |
| `/var/lib/apsigner/identities/default/` | Product keystore, keys, policy, and unlock settings |
| `/run/apsigner/aplane.sock` | Group-connectable admin IPC socket (`0660`) in a non-group-writable runtime directory (`0750`) |
| `/var/lib/apsigner/install/uninstall.sh` | Bundled systemd uninstaller |
| `/var/lib/apsigner/install/service-principal.json` | Root-controlled service uid/gid used by signer-store permission repair |
| `/etc/systemd/system/apsigner.service` | systemd service unit |
| `<operator-root>/` | Operator workspace for the user who ran `sudo install.sh --systemd`; defaults to `~<installing-user>/aplane/` |
| `<operator-root>/apclient/` | apshell client config, scripts, plugin activation config, and bundled plugin catalog |
| `<operator-root>/apenv.sh` | Environment file for `APLANE_INSTALL_ROOT`, `APLANE_BINDIR`, `APSIGNER_DATA`, `APSIGNER_IPC_PATH`, `APCLIENT_DATA`, and `PATH` |
| `<operator-root>/apconsole.yaml` | apconsole profile pointing at `./apclient` and `/var/lib/apsigner` |

The service starts locked unless you later configure a passphrase helper.
Users who run `apadmin` must be members of the `aplane` group so they can
connect to `/run/apsigner/aplane.sock`; group membership does not allow them to
read `/var/lib/apsigner`. `appass` changes systemd passphrase handling and should be
run with `sudo appass -d /var/lib/apsigner` while `apsigner` is stopped.
All general running-daemon operations run through `apadmin` as the operator
over authenticated IPC. `apstore` is reserved for stopped-daemon bootstrap,
rescue, verification, generation pruning, and permission migration; those
commands use `sudo` on systemd stores. Local data directories do not. The tools
refuse the wrong mode before prompting or touching the store.

For unattended operation, install normally first, stop the service, then use
`sudo appass -d /var/lib/apsigner` to configure a passphrase helper such as
`systemd-creds`.

### Existing systemd installs

Systemd in-place upgrades are supported only when the existing install meets
the installer's minimum supported version. Otherwise, use a fresh signer data
directory.

The installer refuses to continue while `apsigner.service` is active,
activating, reloading, or deactivating so it does not replace binaries under a
live daemon.

```bash
sudo systemctl stop apsigner
sudo ./install.sh --systemd
```

When pointed at an existing systemd install after the service is stopped, the
installer checks `install/release.json` before upgrading an initialized signer
store. Passing this check permits installation; it does not transform data
whose shape is outside the current compatibility contract.

Eligible upgrades close the data-directory root, run the read-only
`apstore permissions preflight`, then run `permissions migrate` and
`permissions audit` before installing store-relative management content or
restarting. Migration validates the complete
store inventory before changing it, refuses symlinks, hardlinks, unexpected
object types, or unsafe ancestors, and clamps recognized signer state to the
private ownership contract.

If `identities/default/passphrase.cred` exists, the
installer re-adds the matching `LoadCredentialEncrypted=` directive to the
new unit so the daemon can auto-unlock without rerunning
`sudo appass -d /var/lib/apsigner` and select **Systemd credentials**.

---

## Quick Start

For the impatient — build from source and install at `/var/lib/apsigner` as the `aplane` user.

### Locked-start mode (default)

```bash
# Build runtime binaries, bundled plugins, and applugin-checksum
make all

# Install binaries
sudo cp bin/apsigner bin/apadmin bin/apconsole bin/apapprover bin/apstore bin/appass bin/aplocalnet \
        bin/appass-file bin/appass-systemd-creds bin/approbe bin/appolicy bin/apdeploy bin/applugin-checksum /usr/local/bin/
sudo chmod 755 /usr/local/bin/appass-systemd-creds

# Create service user
sudo useradd -r -m -d /var/lib/apsigner -s /usr/sbin/nologin aplane
sudo chown aplane:aplane /var/lib/apsigner
sudo chmod 700 /var/lib/apsigner

# Install the systemd service
sudo ./installer/scripts/systemd-setup.sh aplane aplane /usr/local/bin --data-dir /var/lib/apsigner

# Write signer config
sudo -u aplane tee /var/lib/apsigner/config.yaml <<'EOF'
passphrase_timeout: "15m"
lock_on_disconnect: true
user_auto_approve: false
EOF
sudo chmod 600 /var/lib/apsigner/config.yaml

# Initialize keystore, then enable and start
sudo apstore -d /var/lib/apsigner initialize
sudo systemctl enable apsigner
sudo systemctl start apsigner

# Unlock as an operator in the aplane group, or use apconsole
apadmin
```

> **Note:** This manual Quick Start calls `systemd-setup.sh` without
> `--memory-lock`, so unlike the automated `install.sh --systemd` installer it
> does not enable enforced memory locking. To match the automated installer,
> pass `--memory-lock` to `systemd-setup.sh` and add
> `require_memory_protection: true` to `config.yaml`.

### Auto-unlock setup after install (requires systemd 250+)

```bash
# Install and initialize first
sudo ./install.sh --systemd

# Stop the daemon before changing passphrase auto-handling
sudo systemctl stop apsigner

# Configure the helper in the offline TUI, then start again
sudo appass -d /var/lib/apsigner
sudo systemctl start apsigner
```

The rest of this guide explains each step in detail.

---

## Prerequisites

1. **systemd** — verify with:
   ```bash
   systemctl --version
   ```
   For auto-unlock mode, systemd 250+ is required.

2. **TPM2 support** (auto-unlock only, recommended but optional — systemd-creds falls back to the host key):
   ```bash
   systemd-creds has-tpm2
   # "yes" means TPM2 is available; "no" means host-key-only fallback
   ```

3. **Build tools** — Go 1.27+ and musl-tools. See [DEV_BUILD.md](DEV_BUILD.md) for full build prerequisites.

---

## Step 1: Build

```bash
make all
```

This produces statically linked binaries in `bin/`:

| Binary | Purpose |
|--------|---------|
| `apsigner` | Signing server |
| `appass-systemd-creds` | Passphrase encryption helper (TPM2/host key) |
| `apstore` | Offline keystore bootstrap, verification, and rescue |
| `apadmin` | Live administration over local IPC, in the TUI or batch mode |
| `apconsole` | Unified secure-machine console for shell, signer TUI, and daemon status |
| `apapprover` | Signing and client enrollment approval interface |
| `appass` | Offline passphrase auto-unlock configuration TUI |
| `aplocalnet` | LocalNet setup TUI/CLI for apshell default network, signer config, plugin activation, and KMD override persistence |
| `appass-file` | Development-only plaintext passphrase helper |
| `approbe` | Installer/helper liveness probe and canonical signer IPC-path resolver |
| `appolicy` | Offline policy file check, format, explain, try, and test |
| `apshell` | Transaction shell (client) |
| `apdeploy` | Deployment client (builds signer and cosigner networks over SSH; MCP tools) |

`applugin-checksum` is built by `make all` through the bundled-plugin build
path and is included in release tarballs. Use `make applugin-checksum` only when
you need to rebuild that helper by itself.

---

## Step 2: Install Binaries

Copy the server-side binaries to a system path:

```bash
sudo cp bin/apsigner bin/apadmin bin/apconsole bin/apapprover bin/apstore bin/appass bin/aplocalnet \
        bin/appass-file bin/appass-systemd-creds bin/approbe bin/appolicy bin/apdeploy bin/applugin-checksum /usr/local/bin/
sudo chmod 755 /usr/local/bin/appass-systemd-creds
```

Or keep them in a custom directory — `systemd-setup.sh` accepts a `bindir` argument (see Step 4).

---

## Step 3: Create Service User

Create a dedicated system user with no login shell:

```bash
sudo useradd -r -m -d /var/lib/apsigner -s /usr/sbin/nologin aplane
sudo chown aplane:aplane /var/lib/apsigner
sudo chmod 700 /var/lib/apsigner
```

This creates the `aplane` user and group with home directory `/var/lib/apsigner`.
The `0700` mode makes the signer service user the only normal filesystem
principal. Operators use the group-accessible runtime socket, not the store.

To use an existing user instead, skip this step and substitute your username in the following steps.

---

## Step 4: Install the systemd Service

The setup script installs a systemd service (`apsigner.service`) configured for a specific data directory.

```bash
sudo ./installer/scripts/systemd-setup.sh <username> <group> [bindir] [--data-dir <path>] [--memory-lock]
```

**Arguments:**

| Argument | Description | Default |
|----------|-------------|---------|
| `username` | User to run apsigner as | (required) |
| `group` | Group to run apsigner as | (required) |
| `bindir` | Directory containing the apsigner binary | `../../bin` relative to the script |
| `--data-dir` | Data directory for apsigner | `/var/lib/apsigner` |
| `--memory-lock` | Grant `CAP_IPC_LOCK` and `LimitMEMLOCK=infinity` in the systemd unit | disabled |

The systemd `bindir` must be outside `--data-dir`. The setup script rejects a
data root containing a local-install `bin/` subtree before writing the managed
marker or changing store permissions. To convert a same-UID local install,
first install the service binaries in an external system path and remove the
old store-local `bin/` subtree while the local signer is stopped.

**Example — locked-start (default):**

```bash
sudo ./installer/scripts/systemd-setup.sh aplane aplane /usr/local/bin --data-dir /var/lib/apsigner
```

This installs the service unit file, `/etc/systemd/system/apsigner.service`.

---

## Step 5: Initialize the Keystore

Initialize the keystore before first use. The systemd installer does this
for you; for a manual systemd setup, run `sudo apstore -d /var/lib/apsigner initialize`.

### Auto-unlock setup

Initialize the keystore first:

```bash
sudo apstore -d /var/lib/apsigner initialize
```

This creates:
- `/var/lib/apsigner/identities/default/` — private product directory with keystore, credentials, policy, and settings

Then configure auto-unlock offline:

```bash
sudo systemctl stop apsigner
sudo appass -d /var/lib/apsigner
sudo systemctl start apsigner
```

For `systemd-creds` mode, `appass` writes product-local unlock settings,
creates `identities/default/passphrase.cred`, adds the matching
`LoadCredentialEncrypted` line to the systemd unit, and reloads systemd.
The resulting unit gains a line of the form:

```ini
LoadCredentialEncrypted=aplane-passphrase:/var/lib/apsigner/identities/default/passphrase.cred
```

At service start, systemd decrypts `passphrase.cred` and places the
plaintext in a tmpfs at `$CREDENTIALS_DIRECTORY/aplane-passphrase`. apsigner
invokes `appass-systemd-creds read`, which reads directly from that path —
no root access required, no shell wrapper. The credential name
`aplane-passphrase` is constant and must match between
`LoadCredentialEncrypted=` and `appass-systemd-creds`; `appass` keeps the
two in sync. Encrypting the credential the first time requires root because
`systemd-creds encrypt` accesses the TPM2 or host key directly, which is why
`appass` is run with `sudo`.

`apadmin changepass` runs through the daemon. Store rotation can succeed even
if the passphrase helper cannot rewrite the systemd credential; the command
then reports a helper-update warning. The new store passphrase is already
active. Repair auto-unlock with the new passphrase before relying on a service
restart. See [Changing the Passphrase](#changing-the-passphrase) below.

### Locked-start setup

Create `/var/lib/apsigner/config.yaml`:

```yaml
lock_on_disconnect: true
user_auto_approve: false
```

Ensure systemd ownership and permissions:

```bash
sudo chown aplane:aplane /var/lib/apsigner/config.yaml
sudo chmod 600 /var/lib/apsigner/config.yaml
```

Then initialize the keystore and start the service:

```bash
sudo apstore -d /var/lib/apsigner initialize
# For a dedicated cosigner node:
sudo apstore -d /var/lib/apsigner initialize --role cosigner
sudo systemctl start apsigner
apadmin
```

For auto-unlock, stop the daemon after initialization and run `sudo appass -d /var/lib/apsigner`.

See [USER_CONFIG.md](USER_CONFIG.md#headless-operation) for additional configuration options (`user_auto_approve:true`, network settings, etc.).
Turning `user_auto_approve` on satisfies all signer review requirements without
a prompt. Hard rejection rules still apply.

Use hard rejection rules in the node default or per-key policies to set
limits for unattended signing; see
[USER_POLICY.md](USER_POLICY.md).

---

## Step 6: Enable and Start

```bash
# Enable on boot
sudo systemctl enable apsigner

# Start now
sudo systemctl start apsigner
```

If you skipped Step 5, stop the service and initialize before unlocking:

```bash
sudo systemctl stop apsigner
sudo apstore -d /var/lib/apsigner initialize
# For a dedicated cosigner node:
sudo apstore -d /var/lib/apsigner initialize --role cosigner
sudo systemctl start apsigner
apadmin
```

Check status:

```bash
systemctl status apsigner
```

View logs:

```bash
journalctl -u apsigner -f
```

---

## Managing the Service

Manage the service with `systemctl` as an administrator:

```bash
systemctl status apsigner
sudo systemctl restart apsigner
sudo systemctl stop apsigner
```

### Granting apadmin Access

Users who need to run `apadmin` (to unlock, generate keys, approve requests, etc.) must be members of the `aplane` group:

```bash
sudo usermod -aG aplane <username>
```

Log out and back in for the group change to take effect. Group members can then run `apadmin` directly:

```bash
apadmin
```

### Generate Keys

Use the apadmin TUI to generate signing keys:

```bash
apadmin
```

Press `g` and select an enabled key type to generate. The daemon publishes
and reloads the new credential as part of the operation; no restart is needed.

### Backup Keys

```bash
apadmin backup create all
apadmin backup list
apadmin backup export <backup-name> /mnt/usb
```

Replace `<backup-name>` with the exact archive name reported by create/list,
including its fractional-second timestamp.

See [USER_STORE_MGMT.md](USER_STORE_MGMT.md) for full backup/restore documentation.

---

## Multiple Instances

The supported installer owns one systemd-managed instance and the singleton
`/run/apsigner/aplane.sock`. Multiple instances are an advanced manual
deployment: each service needs a distinct private data directory, a distinct
`RuntimeDirectory`, and an absolute external `ipc_path` within that runtime
directory. Its store also needs its own root-controlled
`install/service-principal.json`, `.prod` marker, permission migration, and
audit before startup. Do not create a second instance by only copying the
default unit: two units that share `/run/apsigner/aplane.sock` can displace or
misdirect their admin clients. Select a non-default instance explicitly with
`--ipc-path`.

Only one `apsigner` runs on a data directory. A second one exits with `another
apsigner is already using <directory>; stop it first`, so a deployment that
replaces a signer waits for the old one to exit before it starts the new one. A
directory on storage shared between machines is covered only if its file system
honors file locks between them.

---

## Product Runtime Layout

The installer creates the sole supported product runtime at
`identities/default/`. As the signer runs, it populates that directory with
additional runtime files:

```
$APSIGNER_DATA/identities/default/
├── store-root.enc    # Sole cryptographic-root and generation-selection record
├── .keystore         # Store format marker (version and layout only)
├── config.yaml       # Product-local runtime setting overrides
├── unlock.yaml       # Product-local passphrase helper settings
├── .ssh/
│   ├── authorized_keys  # Product-local enrolled client public keys
│   └── agent_keys       # Product-local enrolled agent public keys
├── cosigners/         # Product-local public cosigner references
├── generations/<gen-id>/
│   ├── manifest.json
│   ├── seal.json
│   ├── default.json  # Node default policy: every key without a policy of its own
│   ├── default.json.hmac
│   ├── policies/     # Per-key policies: <key>.json(.hmac), replacing the default for that key
│   ├── node.yaml.hmac
│   ├── keytypes/     # State records and encrypted installed templates
│   ├── keys/         # Encrypted credentials and public witness metadata
│   └── deleted/      # Bounded deleted credential/template/key-policy archive
├── quarantine/generations/<gen-id>/ # Non-authoritative abandoned publications
└── passphrase.cred   # systemd-creds-encrypted passphrase (auto-unlock only)
```

`apstore initialize` seeds the selected generation's `default.json` and
`default.json.hmac` from the shipped default for the node role. The signer
default rejects foreign rekeys and reviews warning-level findings; the
cosigner default rejects everything, so a cosigner key signs nothing until it
is given a file of its own under `policies/` with `apadmin policy apply`.
`<key>` is a signing address on a signer node and a Witness Key ID on a
cosigner node. Every policy apply that changes the policy set commits a new
generation.
`config.yaml` and `unlock.yaml` are created on first edit through `apadmin` or
`appass`. `identities/default/.ssh/authorized_keys` is the daemon-owned
registry of enrolled client SSH keys, `agent_keys` beside it the registry of
enrolled agent keys, and `pending_enrollments.json` holds the `enroll` and
`enroll-agent` requests waiting for approval; do not hand-edit any of them. `passphrase.cred` exists only when `appass` configures auto-unlock with
`systemd-creds`.

Treat `identities/default/` as one filesystem restore unit. Restoring
`store-root.enc` without the generation and quarantine directories it governed,
or restoring those directories without the matching root, is undefined and may
leave the signer recovery-blocked. Use managed credential backups for portable
restore instead of copying selected files from the identity directory.

At the production store root, `install/service-principal.json` is the
root-controlled numeric UID/GID authority used by permission audit, migration,
startup validation, and offline repair tools. Other `install/` entries include
root-controlled release metadata and operator recovery artifacts.

The client data directory grows over time as well:

```
$APCLIENT_DATA/
├── config.yaml           # Network and UI defaults
├── endpoints.yaml        # Signer endpoint routing
├── .mcp.json             # Installer-written MCP client config for apshell --mcp
├── .codex/config.toml    # Installer-written Codex project MCP config
├── .ssh/
│   ├── id_ed25519        # SSH private key: the client's credential
│   ├── id_ed25519.pub    # SSH public key
│   └── known_hosts       # Trusted server host keys
├── plugins.yaml          # Enabled plugin names
├── plugins.available/    # Installed plugin catalog entries
└── scripts/              # Saved JavaScript/MCP snippets
```

---

## Installer Files Reference

The `installer/` directory contains service files and installer helper scripts for different deployment scenarios:

| File | Use Case |
|------|----------|
| `installer/apsigner.service` | Pre-built service unit. Hardcoded for `/var/lib/apsigner` as user `aplane` with binaries in `/usr/local/bin/`. Copy directly to `/etc/systemd/system/` for the simplest possible setup. |
| `installer/apsigner.service.template` | Service template with `@@BINDIR@@`, `@@USER@@`, `@@GROUP@@`, `@@DATA_DIR@@`, and `@@MEMORY_LOCK_SERVICE_LINES@@` placeholders. Used by `installer/scripts/systemd-setup.sh` for customizable installs. |
| `installer/scripts/aplane-env-audit.sh` | Read-only environment audit for local configuration, ports, listeners, IPC socket state, SSH key permissions, and partial installs. |
| `installer/scripts/config-mcp.sh` | Helper that writes `$APCLIENT_DATA/.mcp.json` and `$APCLIENT_DATA/.codex/config.toml` for `apshell --mcp`. Installers call the same configuration logic automatically. |

### Manual Installation (Without the Setup Script)

The pre-built unit enables `CAP_IPC_LOCK` and an unlimited memory-lock limit,
matching `require_memory_protection: true`. Stop any existing
`apsigner.service` before replacing its unit or migrating its store.

If you prefer not to use `systemd-setup.sh`, you can install the pre-built service file directly:

```bash
sudo cp installer/apsigner.service /etc/systemd/system/apsigner.service
sudo systemctl daemon-reload
sudo systemctl enable apsigner
sudo systemctl start apsigner
```

---

## How Passphrase Encryption Works

This section applies to **auto-unlock mode** only.

The passphrase flow uses three components working together:

```
One-time setup:
  sudo appass -d /var/lib/apsigner
    -> select Systemd credentials
    -> prompts for passphrase
    -> writes identities/default/unlock.yaml
    -> runs appass-systemd-creds write identities/default/passphrase.cred
    -> adds LoadCredentialEncrypted to the systemd unit

Every service start:
  systemd decrypts identities/default/passphrase.cred
    -> plaintext appears in $CREDENTIALS_DIRECTORY/aplane-passphrase
  apsigner invokes appass-systemd-creds read
    -> helper reads the systemd credential directory
  apsigner unlocks the keystore and is ready to sign
```

**Key security properties:**

- The passphrase is encrypted at rest on disk (bound to this machine's TPM2/host key)
- systemd decrypts it into a tmpfs that the service process and root can read
- apsigner runs as an unprivileged user — never needs root
- TPM2-bound credentials require the original TPM; host-key-only credentials
  can be decrypted wherever the matching host key is copied

---

## Changing the Passphrase

To rotate the keystore passphrase (auto-unlock mode):

```bash
apadmin changepass
```

This asks you to manually enter the current passphrase, appends a fresh store
key term, and synchronously completes the durable rewrap of mutable store
content before returning. It re-signs every policy and node-role integrity
sidecar, then attempts to update the configured helper. Retained prior
generations remain readable under pre-change terms until pruned.

If a helper-update warning appears, the store passphrase has already changed.
Stop the service, run `sudo appass -d /var/lib/apsigner` with the **new**
passphrase to repair auto-unlock, then start the service. Otherwise, restart
normally to load the updated credential:

Systemd data directories contain a `.prod` marker. Daemon-backed commands use
the public admin socket and do not require filesystem access. Offline commands
such as `initialize`, `rebuild`, policy rescue applies, `apstore policy sign`, generation pruning, and
permission migration require root and a stopped service. Local data
directories reject root instead.

```bash
sudo systemctl restart apsigner
```

---

## Migrating to a New Machine

A `passphrase.cred` encrypted by `systemd-creds` is bound to the original machine (its TPM2 and/or host key) and cannot be decrypted elsewhere, so the passphrase helper must be set up again on the new machine. To migrate:

1. **On the old machine** — create a backup:
   ```bash
   apadmin backup create all
   apadmin backup list
   apadmin backup export <backup-name> /mnt/usb
   ```
   Use the exact archive name from create/list for `<backup-name>` in both
   steps. Copy that exported file to the new machine.

2. **On the new machine** — install apsigner, initialize a fresh destination
   store, start apsigner, then restore:
   ```bash
   apadmin backup import /mnt/usb/<backup-name>
   apadmin restore preview <imported-backup-id-or-name>
   apadmin restore apply <imported-backup-id-or-name>
   ```

   Use the managed ID or name reported by `backup import` for the preview
   and apply commands. `restore apply` authenticates and validates the complete
   credential set, then commits it in one generation transaction. A restored key brings its own
   per-key policy if it has one; otherwise the new machine's default policy and
   configuration govern it. If the signer enters
   recovery mode, use `restore reconcile`, `restore rollback`, or a direct
   repair restore with `--replace-existing` as appropriate.

3. **On the new machine** — if using auto-unlock, stop the service and create a
   new machine-bound credential:
   ```bash
   sudo systemctl stop apsigner
   sudo appass -d /var/lib/apsigner
   ```

4. Enable and start the service (Step 6).

---

## Uninstalling

```bash
sudo /var/lib/apsigner/install/uninstall.sh
sudo /var/lib/apsigner/install/uninstall.sh --systemd /srv/operator/aplane
```

On Linux, when no mode flag is provided, `uninstall.sh` prompts for a
production (`--systemd`) or a local uninstall. When it finds a production
install, the prompt names it and defaults to production; it still asks rather
than choosing for you. Systemd data discovery selects the signer data directory
after you choose production.
`--systemd` remains available as an explicit mode flag on Linux. On non-Linux
platforms, local uninstall is the default and `--systemd` is rejected.
Systemd uninstall stops and disables `apsigner`, removes the systemd unit,
installed binaries, and the invoking user's operator workspace
under the install-recorded operator root. Pass `[operator-root]` to override
that recorded value. If no operator root is recorded and no `[operator-root]`
is provided, systemd uninstall leaves user client directories untouched
instead of guessing at `$SUDO_USER_HOME/aplane`. It preserves
`/var/lib/apsigner` and the `aplane:aplane` account so the signer keystore,
configuration, audit log, and ownership remain available for backup.

Local uninstall follows the same preservation principle: it removes generated
local binaries and launcher/env files, but keeps `apsigner/` and `apclient/`
state unless you manually run the printed destructive cleanup commands.

### What is preserved and why it matters

The "Left behind" output at the end of `uninstall.sh --systemd` enumerates
every retained path with a one-line label. Security-relevant entries:

- **`identities/default/generations/`** -- encrypted private keys, templates,
  policy authority, and retained history. Treat as sensitive at
  rest; back up before disposing of the host.
- **`identities/default/passphrase.cred`** -- the keystore passphrase encrypted
  using TPM2 and/or the host key by `systemd-creds`. TPM2 binding requires the
  original TPM and its configured state; host-key-only encryption depends on
  the host key, which can be copied along with the credential. Losing the
  required TPM state or host key makes the credential unreadable.
  See "Migrating to a New Machine" for the safe relocation path.
- **`identities/default/store-root.enc`** -- the store's cryptographic root and
  active-generation selector; without it no generation has current authority.
- **`identities/default/.keystore`** -- store format marker.
- **`identities/default/.ssh/authorized_keys`** and **`agent_keys`** --
  registries of enrolled client and agent SSH keys; whoever holds a listed
  private key can reach the signer in that role.
- **`audit.log`** -- the signer's audit trail. Retain for compliance and
  forensics unless you have already exported it.
- **`backups/`** -- encrypted backup tarballs (same protections as keys).
- **`config.yaml`** -- operator-edited process configuration (algod and
  Indexer endpoints, and ports). Preserved so uninstall does not silently discard operator state;
  product policy remains in the selected generation.

What `uninstall.sh` *removes*: the `apsigner` systemd unit, the installed
APlane binaries under the configured binary directory, and the operator
workspace under the operator root.

The systemd `LoadCredentialEncrypted=` binding lives in the unit file and is
removed along with it, but the underlying `passphrase.cred` is preserved. On a
fresh systemd install, use `sudo appass -d /var/lib/apsigner` to configure
auto-unlock explicitly.

To delete everything manually, `uninstall.sh` prints the exact command
sequence at the end of its output. **`sudo rm -rf /var/lib/apsigner` is
irreversible and destroys keys.** Only run it after exporting any backups or
audit trails you need.

---

## Troubleshooting

### Service fails to start

Check the journal:

```bash
journalctl -u apsigner --no-pager -n 50
```

### "LoadCredentialEncrypted failed"

This only applies to auto-unlock mode. Common causes:

- The product-local `passphrase.cred` file is missing or corrupted:

  ```bash
  ls -la /var/lib/apsigner/identities/default/passphrase.cred
  ```

- The unit file is missing the `LoadCredentialEncrypted=` directive, for
  example after a hand-edited unit:

  ```bash
  grep LoadCredentialEncrypted /etc/systemd/system/apsigner.service
  ```

  Re-running `sudo ./install.sh --systemd` re-adds the directive
  automatically when `passphrase.cred` is present. See
  "Re-running systemd install" and "What is preserved and why it matters".

Reconfigure auto-unlock if needed:

```bash
sudo systemctl stop apsigner
sudo appass -d /var/lib/apsigner
sudo systemctl start apsigner
```

### "AssertPathExists failed"

The data directory doesn't exist. Create it:

```bash
sudo mkdir -p /var/lib/apsigner
sudo chown aplane:aplane /var/lib/apsigner
```

### Permission denied on IPC socket

Production IPC is `/run/apsigner/aplane.sock`. Confirm that the service created
the protected runtime directory and that the operator is in the `aplane`
group:

```bash
stat -c '%U:%G %a' /run/apsigner /run/apsigner/aplane.sock
id -nG
```

Expected modes are `0750` for `/run/apsigner` and `0660` for the socket. Do
not widen `/var/lib/apsigner`; it must remain `0700`.

### systemd-creds not found

This is only needed for auto-unlock mode. Check with `systemctl --version`. You need systemd 250+ for auto-unlock. Without auto-unlock, the service starts in locked state and can be unlocked via `apadmin`.

### No TPM2

`systemd-creds` will fall back to the host key automatically. The passphrase is still encrypted at rest, but the protection is weaker — anyone who can read the host key and the credential file can decrypt the passphrase. For stronger protection, use a machine with a TPM2 chip.

---

## Related Documentation

- [DEV_BUILD.md](DEV_BUILD.md) — Build instructions and prerequisites
- [USER_CONFIG.md](USER_CONFIG.md) — Full configuration reference (headless mode, approval policies)
- [USER_STORE_MGMT.md](USER_STORE_MGMT.md) — Key backup, restore, and passphrase management
- [ARCH_SECURITY.md](ARCH_SECURITY.md) — Security architecture (appass-systemd-creds protocol details)
