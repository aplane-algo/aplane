# Configuration Reference

This document describes the `config.yaml` files used by the APlane Shell suite.

## Overview

There are two distinct config.yaml formats:

| Tool | Purpose |
|------|---------|
| **apshell** | Client configuration (network defaults); endpoint routing lives in `endpoints.yaml` |
| **apsigner** | Process-global server configuration; product settings and unlock configuration are separate |
| **apadmin / apapprover** | Resolve local IPC and read live settings through the daemon; neither reads `config.yaml` |
| **apstore / appass** | Offline store/bootstrap and unlock setup; stopped-daemon ownership rules apply |

Both programs use a **data directory** for configuration and state:

**apshell (client):**
- Required: `-d <path>` flag or `APCLIENT_DATA` env var (no default)
- Installer convention: `~/aplane/apclient`

**apsigner / apstore (server and offline tools):**
- Required: `-d <path>` flag or `APSIGNER_DATA` env var (no default)
- Installer convention: `~/aplane/apsigner`

**apadmin / apapprover (live admin clients):**
- Local installs: use `-d <path>` or `APSIGNER_DATA` to locate the socket
- An explicit IPC path (`--ipc-path` or `APSIGNER_IPC_PATH`) can select the socket
- Without an explicit selection, use the systemd socket `/run/apsigner/aplane.sock`

SDK configuration is documented in the separate
[aplanesdk repository](https://github.com/aplane-algo/aplanesdk).

Config files are located at `<data_dir>/config.yaml`.
Unknown YAML fields are rejected at startup. This is intentional: misspelled
settings should fail visibly instead of being silently ignored. Neither
`config.yaml` carries a version: its field set is its format. A `config.yaml`
that is empty or holds only comments is refused as well (`config file <path>
is empty`), so a file truncated to nothing is not read as the defaults. Only
the first YAML document is read; a file that is just `---` or `null` reads as
`{}`. What an empty mapping means depends on the tool: the signer runs on its
defaults, while apshell still needs its network entries.

See [USER_INSTALL.md](USER_INSTALL.md) for the installation directory layout and what each install mode creates.

---

## apshell Configuration

The apshell CLI uses `config.yaml` for network and UI defaults. Signer endpoint
routing lives in `$APCLIENT_DATA/endpoints.yaml`. See
[USER_CONFIG_REFERENCE.md](USER_CONFIG_REFERENCE.md) for field-level reference.

### Example config.yaml

```yaml
network: testnet
signer_status_poll_interval: "10s"
```

### Example endpoints.yaml

```yaml
schema_version: 2
endpoints:
  primary:
    role: signer
    url: ssh://signer.example.com:1127
    identity_file: .ssh/id_ed25519
    known_hosts_path: .ssh/known_hosts
```

Note: endpoint SSH paths are relative to the data directory (installer default:
`~/aplane/apclient`). The `.ssh/` subdirectory is created automatically when
needed. The client's enrolled SSH key is its only credential: the node
authenticates the key at the SSH handshake and hands the tunneled API
connection to its REST handler with that identity attached. There is no API
token and no HTTP authentication header. A `token_file`, `signer_port` or
`local_port` key in an endpoint record is an unknown field and is refused.
Default client keys and host trust live under `$APCLIENT_DATA/.ssh/`.
Explicit endpoint paths may select other operator-controlled files. A missing
identity file is created on first use; when it cannot be created, `connect`
and `enroll` fail with the reason and never use an SSH agent's keys in its
place.

`signer_status_poll_interval` controls interactive apshell's background
authenticated `/status` checks. The default is `"10s"`. Use a larger duration
to reduce background traffic, or `"0"` to disable automatic keyset refresh
polling; when disabled, apshell will not automatically notice signer key
additions/deletions made elsewhere.

### Algod Endpoints

Installer-written client and signer configs include `testnet`, `mainnet`, and
`localnet` under `networks` by default. `testnet` and `mainnet` use public
Nodely endpoints. The signer's config also names Nodely's public Indexer for
those two networks (see `networks.<network>.indexer` below). `localnet` uses the
standard AlgoKit LocalNet algod endpoint and token. Installer-written client
configs restrict `networks_allowed` to `mainnet` and `testnet` by
default. The default active network remains `testnet`. For AlgoKit LocalNet,
run `aplocalnet` to set `network: localnet`, refresh the signer genesis mapping,
enable the bundled LocalNet plugin, and add `localnet` to a non-empty
`networks_allowed` list. If you edit config manually, add `localnet` to
`networks_allowed` before switching apshell to that network.

Network names are context tokens: 1-64 lowercase letters, digits, `_`, or `-`,
starting with a letter or digit. Built-in Algorand tokens are `mainnet`,
`testnet`, and `betanet`; custom tokens such as `localnet` and `voi_mainnet`
are also valid. A built-in token must point at that network's own algod:
`apshell` won't switch to one whose algod serves a different chain, or plan,
sign or submit on it. Give that chain a token of its own.

```yaml
network: testnet
networks_allowed:
  - mainnet
  - testnet
networks:
  testnet:
    algod:
      server: https://testnet-api.4160.nodely.dev
      token: ""
  mainnet:
    algod:
      server: https://mainnet-api.4160.nodely.dev
      token: ""
  localnet:
    algod:
      server: http://localhost:4001
      token: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  voi_mainnet:
    algod:
      server: http://localhost:4002
      token: your-api-token
```

### Network Restriction

The `networks_allowed` field restricts which networks apshell can connect to. This is useful for:
- Preventing accidental mainnet transactions during development
- Restricting operators to specific networks

```yaml
network: testnet
networks_allowed:
  - mainnet
  - testnet
```

With this configuration:
- apshell starts on testnet
- The `network` command can only switch to mainnet or testnet
- Attempting to switch to localnet will fail unless `localnet` is added

If `networks_allowed` is empty or omitted, all networks are allowed. A client
`config.yaml` that exists but cannot be read (permissions, a disk error) is an
error, never the defaults, which would allow every network.

### Data Directory Setup

```bash
# Export APCLIENT_DATA (or pass -d every invocation)
export APCLIENT_DATA=~/aplane/apclient

# First-time setup: create config and SSH key
mkdir -p "$APCLIENT_DATA/.ssh"
ssh-keygen -t ed25519 -f "$APCLIENT_DATA/.ssh/id_ed25519" -N ""

# Create config.yaml (or start from examples/config/apclient/config.yaml)
cat > "$APCLIENT_DATA/config.yaml" << 'EOF'
network: testnet
signer_status_poll_interval: "10s"
EOF

# Create endpoints.yaml (or start from examples/config/apclient/endpoints.yaml)
cat > "$APCLIENT_DATA/endpoints.yaml" << 'EOF'
schema_version: 2
endpoints:
  primary:
    role: signer
    url: ssh://signer.example.com:1127
    identity_file: .ssh/id_ed25519
    known_hosts_path: .ssh/known_hosts
EOF

# Ask the signer to enroll this client's SSH key; the operator approves later
./apshell
> enroll
# Once the operator has approved it in apadmin:
> connect

# Or use custom directory
./apshell -d /custom/path
export APCLIENT_DATA=/custom/path
```

### Notes
- Ready-to-copy example configs live under [`examples/config/`](../examples/config/), including [`examples/config/apclient/`](../examples/config/apclient/) and [`examples/config/apsigner/`](../examples/config/apsigner/).

- All connections use SSH tunneling for uniform per-client identity
- Clients store signer routing in `endpoints.yaml`
- Top-level `ssh:` and `signer_port:` settings in client `config.yaml` are not
  supported; create a fresh apclient data directory or write signer routing in
  `endpoints.yaml`.
- Edit `endpoints.yaml` or use `endpoints import` to change signer
  endpoint routing

### Connect Command Behavior

The `connect` command with no arguments connects to the default signer. In the
normal endpoint-registry setup, it reads the default signer from
`endpoints.yaml` and that endpoint's SSH identity and known-hosts files:

```bash
connect
```

Client signer routing must be present in `endpoints.yaml`. Startup does not
rewrite client config or synthesize endpoint records from `config.yaml`.

For endpoint aliases, the preferred handoff is for the signer operator to
export a public endpoint envelope and for the client to import it:

`apadmin endpoint export` connects to the running daemon through authenticated
admin transport. It reads the configured endpoint defaults without requiring direct
access to the private signer store and writes `--out` as the invoking operator.

```bash
# signer side
apadmin -d "$APSIGNER_DATA" endpoint export \
  --host signer.example.com \
  --out signer.endpoint.json

# client side, inside apshell
endpoints import --alias main --role signer signer.endpoint.json
endpoints show main
enroll --endpoint main
connect main
```

The client can also create an endpoint profile from the client-reachable URL,
without an envelope, when it is known:

```bash
endpoints create --alias local-cosigner --role cosigner \
  --endpoint ssh://cosigner.example.com:1127
enroll --endpoint local-cosigner
endpoints discover-cosigners
```

Discovery is a read-only connectivity diagnostic. To make the cosigner key
available when generating cosigned accounts, export it on the cosigner node with
`apadmin cosigner export` and explicitly import it on the signer node with
`apadmin cosigner import`. Signing operations resolve the matching endpoint from
live authenticated `/keys` responses.

If the signer operator sets a client-reachable advertised URL, which must be
`ssh://host[:port]`, in `$APSIGNER_DATA/config.yaml`, `apadmin endpoint export`
can omit `--host`, and the cosigner key export screen shows it as the address
clients add with `endpoints add`. Cosigner installs prompt for this address
when they write a new config:

```yaml
endpoint:
  advertise_url: ssh://signer.example.com:1127
```

Without `--host`, `--url`, or `endpoint.advertise_url`, endpoint export fails
instead of guessing from local network interfaces.

The SSH bind host and advertised handoff URL are deployment settings managed in
`$APSIGNER_DATA/config.yaml`. `endpoint.ssh.listen_address` defaults to
`127.0.0.1`; change it in config and restart apsigner when the SSH listener
should bind somewhere else. If `endpoint.advertise_url` is empty, the admin
header derives a local URL from `endpoint.ssh.listen_address` and
`endpoint.ssh.port`; a wildcard bind such as `0.0.0.0` displays the signer
host's detected primary outbound IPv4 address when available, with `127.0.0.1`
as the fallback.

Importing an endpoint creates routing/configuration only. It does not copy SSH
host trust, private keys, or passphrases, and it does not enroll the client's
key at the node; that is still done with `enroll --endpoint <alias>`
(or automatically by `endpoints add`). Re-import with the same alias replaces
that alias's role and URL and keeps its `identity_file` and `known_hosts_path`.

The imported local registry is stored in `$APCLIENT_DATA/endpoints.yaml`:

```yaml
schema_version: 2
endpoints:
  main:
    role: signer
    url: ssh://signer.example.com:1127
```

Then:

```bash
connect                 # default endpoint
connect main
enroll --endpoint main
```

Useful local commands:

```bash
endpoints list
endpoints show main
endpoints import --alias main --role signer --dry-run signer.endpoint.json
endpoints create --alias local-cosigner --role cosigner --endpoint ssh://127.0.0.1:2223
endpoints delete old-signer
```

Enrollment is endpoint-only. Import or configure a signer endpoint before
running `enroll`; create or import a cosigner endpoint before
running `enroll --endpoint <alias>`.

---

## apsigner / apadmin / apapprover Configuration

The daemon owns server configuration. Admin clients target its IPC socket;
offline tools target the same store under stopped-daemon ownership rules.

### Live vs Offline Configuration

There are two configuration paths for the signer, and they cover different
moments:

- `apsigner` + `apadmin`: use these while the signer daemon is running.
- `appass`: use this while the signer daemon is stopped, to change how the
  passphrase is handled at startup.

Day-to-day:

- Use `apadmin` to unlock the signer, approve transactions, change runtime
  admin settings, and check and apply the node-role policy with
  `apadmin policy` while `apsigner` is running.
- Use `apadmin policy rescue` for offline or scriptable policy inspection,
  validation, and application of the node's policy documents: the node
  default `default.json` and the per-key files `policies/<key>.json` (a
  signing address on a signer node, a Witness Key ID on a cosigner node).
- Use `appass` only to switch passphrase auto-handling mode (`prompt`,
  `passfile`, `systemd-creds`).
- `appass` refuses to run while `apsigner` is active for the same data
  directory.
- Stop `apsigner` before changing `unlock.yaml`.

Keeping live admin and offline unlock setup in separate tools prevents the
running daemon's in-memory state from drifting out of sync with the signer
config files on disk.

apsigner reads `config.yaml` and `identities/default/config.yaml` when it
starts. Without a top-level `config.yaml` it starts on the defaults and
warns; one that exists but cannot be read (permissions, a disk error) stops
it, rather than starting it on defaults that would drop what the file sets.
An `identities/default/config.yaml` that is empty or holds only comments
is refused like an empty `config.yaml` (`config file <path> is empty`), at
start and by a setting's save, so an overlay truncated to nothing does not
drop the settings it saved; delete it or write `{}` for no overrides. A
missing one means no overrides, and so does one that is just `---` or
`null`, as for `config.yaml`; a setting saved through `apadmin` is then
written into it.
An edit to either file while it runs takes effect at the next restart. A setting changed through `apadmin` takes effect while the signer
runs and rewrites only its own key in `identities/default/config.yaml`, so
other keys keep their values, a hand edit included (comments and key order
are not kept there). apsigner never writes the top-level `config.yaml`.

### Fields

See [USER_CONFIG_REFERENCE.md](USER_CONFIG_REFERENCE.md) for field-level reference.

The top-level `config.yaml` provides defaults for `user_auto_approve`,
`lock_on_disconnect`, `passphrase_timeout`, and `approval_wait`. When you
change `user_auto_approve`, `lock_on_disconnect`, or `passphrase_timeout`
through admin IPC, the signer writes it as a product-local override at
`identities/default/config.yaml`. `approval_wait` is process/YAML-only; it is
not part of the admin settings payload and cannot be changed through admin IPC.

The color theme (`auto`, `dark` or `light`) chosen in the `apadmin` settings
panel is saved only in `identities/default/config.yaml` as `theme`; the
top-level `config.yaml` has no `theme` field and refuses one. If an earlier
`apadmin` wrote a `theme:` line there, delete it: the load error names the
field and says to remove it. `apadmin` and `apconsole` apply the saved theme
once they connect, and detect the terminal's background until then.

Node role is stored separately in the signer data root `node.yaml`. Standard
installations initialize as signer nodes; product config does not carry a role
or mode field.

In `apadmin`, the signer approval switch is shown as `User Auto-Approve`:
`ON` means `user_auto_approve: true`; `OFF` means `user_auto_approve: false`.
Turning it on asks first, saying what it does; turning it off does not.
When on, it satisfies all signer review requirements without a prompt and
approves unmatched requests. A key with no policy file of its own signs
whatever the node default does not reject.

`rotating.stage_horizon` (default 4096) sets how many stages past a rotating
account's live stage the signer derives ahead into its sparse stage cache,
subject to family limits (SLH-DSA: at most two). A zero horizon still prepares
the immediate successor required for a spend. Recovery hints can jump directly
to a stage without deriving its entire history; see
[USER_KEYTYPES.md](USER_KEYTYPES.md#rotating-accounts).
`rotating.recovery_max_stages` (default 1024) bounds automatic candidate probes
per account per unlock when the signer cannot place an authorizer. It is not
a ceiling on the stage number a hint may name; 0 turns automatic search off, leaving
`apadmin rotate recover` and the search a spend request runs for itself.
`rotating.recovery_timeout` (default 5m) caps one automatic search's
derivation time. The signer reads a rotating account's live stage from the
network's `networks.<network>.algod` node, which must therefore be
configured for that network.

The same node gives a sign request's review each account's ALGO balance,
read when the request is put to an operator, so apadmin and apapprover can
show it beside each address. Without a node for the
request's network the review says the balances are unavailable; the request
is unaffected, since nothing read there decides anything. The node sees which
accounts each reviewed request touches.

`networks.<network>.indexer` is optional. With it, a search for a rotating
account's stage first tries the stage the account's last confirmed spend
reads, so after a restore or on a new machine the account usually resolves
on the signer's next pass, one derivation later:

```yaml
networks:
  mainnet:
    algod:
      server: https://configured-algod.example
      token: ""
    indexer:
      server: https://configured-indexer.example
      token: ""
```

`indexer.server` is the Indexer's base URL; leave it out, or empty, for no
lookup on that network. `indexer.token` is sent as the Indexer API token. The
signer never derives an Indexer from the algod URL and has no built-in
provider: it asks only the Indexer its config file names.

The installer writes one for `mainnet` and `testnet`, beside the algod
endpoints it writes from the same provider, so a fresh install finds stages
with no further setup:

| Network | Indexer the installer writes |
|---|---|
| `mainnet` | `https://mainnet-idx.4160.nodely.dev` |
| `testnet` | `https://testnet-idx.4160.nodely.dev` |

These are [Nodely's public endpoints](https://nodely.io/docs/free/endpoints/),
used with no API token. That provider then learns which rotating accounts the
signer looks up. To stop that, delete the `indexer` entry for the network or
point it at an Indexer you run, and restart the signer: the file is read at
start. The example configs under `examples/config/apsigner/` carry the same
two entries, so a config copied from one has them too; a config written from
nothing has no Indexer until you add one. The installer never changes an
existing `config.yaml`: on a re-install the entries are only in
`config.yaml.aplane-installer.new`, to merge by hand. `localnet` gets an
Indexer only from `aplocalnet`. A URL that is not http or https with a host is a configuration
error naming the network. The token is never logged or shown in status. Like
the algod entry, the setting is read from the file at start and cannot be
changed through apadmin. The Indexer's answer is only a candidate: the signer
accepts a stage when the address it derives from the seed is the authorizer
its own algod reports, and when the Indexer is missing, slow or wrong it
searches as it would without one. apshell has no Indexer setting.

Like the signer's algod reads, the Indexer request goes through an HTTP
proxy if the signer's environment names one (`HTTPS_PROXY`, `HTTP_PROXY`,
`NO_PROXY`). Such a proxy sees which account is looked up and can answer as
the Indexer, and for an `http://` Indexer it also sees the token. Use an
`https://` Indexer when a proxy is in the path.

The passphrase helper is not a `config.yaml` setting. `appass` writes it to
`identities/default/unlock.yaml`, next to the store it unlocks.

### Genesis Hash Network Mapping

Signer policy derives transaction network identity from `GenesisHash`, not from `GenesisID`. The built-in Algorand mappings are compiled into the source:

| Network token | Genesis hash |
|---------------|--------------|
| `mainnet` | `wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=` |
| `testnet` | `SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=` |
| `betanet` | `mFgazF+2uRS1tMiL9dsj01hJGySEmPN28B/TjjvpVW0=` |

Custom networks are configured with `networks.<network>.genesis_hash`:

```yaml
teal_compile_network: voi_mainnet
networks:
  voi_mainnet:
    algod:
      server: http://localhost:4002
      token: your-api-token
    genesis_hash: "base64-or-hex-32-byte-genesis-hash"
```

`mainnet`, `testnet`, and `betanet` are reserved. Custom mappings cannot reuse
those tokens or override their built-in genesis hashes. Use the grouped
`networks` form; top-level `algod` and `genesis_hash_networks` are not part of
the config schema.

Each custom network token has one configured genesis hash. If you recreate an
AlgoKit LocalNet or switch to another private network with a different genesis
hash, update `networks.<network>.genesis_hash` or use a different network token.

### Passphrase Timeout Values

The `passphrase_timeout` setting controls how long `apadmin` stays connected
without local keyboard activity. When the timer fires, `apadmin` disconnects
from `apsigner`. The signer does not maintain a separate activity timer based
on admin input.

> **Naming note:** despite the name, `passphrase_timeout` is not a time-to-live
> on passphrase entry. It is the admin idle-session timeout — the runtime concept
> is `SessionTimeout` (admin idle disconnect). The configuration field remains
> `passphrase_timeout`.

In the default `prompt` passphrase mode, the signer effectively stays unlocked
only while an admin client remains connected when `lock_on_disconnect: true`.
With a nonzero `passphrase_timeout`, `apadmin` disconnects after local keyboard
inactivity. If `lock_on_disconnect` is `true`, that disconnect locks the signer.
If `lock_on_disconnect` is `false`, the signer remains unlocked until manual
lock, process stop, restart, or another explicit lock path. The time-based
disconnect can be disabled by setting `passphrase_timeout: "0"`. Any other
value must be a Go duration such as `"15m"` or `"1h"`. One that is not (for
example `15mins`) is refused when the file loads, so apsigner does not start;
it never turns the timeout off.

After an idle disconnect, `apadmin` shows the login screen in a disconnected
state and reconnects only when you press `c`. Separately, the signer closes any
admin connection that has not logged in within two minutes, so an `apadmin`
left at its login screen does not stop another `apadmin` from connecting. Press
`c` on that screen to reconnect.

When `apadmin` is connected, keyboard input in the TUI counts as user activity
for the admin session. Background screen refreshes, admin-panel polling, IPC
responses, window resize events, and mouse events do not keep the admin session
alive. If the TUI sees no local keyboard input for the effective
`passphrase_timeout`, it disconnects the admin session. A lock caused by that
disconnect is controlled by `lock_on_disconnect`.

When product-local `unlock.yaml` is configured by `appass`, the signer starts
the product runtime in headless mode and the effective runtime behavior is:

- passphrase timeout is disabled (`0`)
- lock-on-disconnect is disabled

The startup log's interactive or headless mode warnings, and its security
configuration summary, report the settings in effect: the
`identities/default/config.yaml` values, where `apadmin` saves a change,
over `config.yaml`, with the headless overrides applied.

#### Lock / Unlock Behavior Matrix

| Passphrase mode | `passphrase_timeout` | `lock_on_disconnect` | While Admin app is connected | When Admin app closes/disconnects |
|-----------------|----------------------|-----------------------|------------------------------|-----------------------------------|
| `prompt` | nonzero, e.g. `"15m"` | `true` | Admin app disconnects after local inactivity; signer locks through disconnect policy | Signer locks immediately |
| `prompt` | nonzero, e.g. `"15m"` | `false` | Admin app disconnects after local inactivity; signer remains unlocked | Signer stays unlocked |
| `prompt` | `"0"` | `true` | Admin app stays connected until closed | Signer locks immediately |
| `prompt` | `"0"` | `false` | Admin app stays connected until closed | Signer stays unlocked |
| `passfile` / `systemd-creds` | `"0"` | effectively `false` | Signer starts unlocked and stays unlocked until stopped | Signer stays unlocked |
| `passfile` / `systemd-creds` | nonzero | any | Ignored: the signer starts unlocked with no idle timeout and says so in its startup warnings | Signer stays unlocked |

In this table, "Admin app" means `apadmin` or the embedded signer-admin panel
inside `apconsole`. "Admin activity" means local keyboard interaction in the
TUI; background refreshes do not keep the admin session connected.

| Value | Behavior |
|-------|----------|
| `"0"` | Admin idle disconnect is disabled |
| `"15m"` | Admin app disconnects after 15 minutes of local keyboard inactivity |
| `"1h"` | Admin app disconnects after 1 hour of local keyboard inactivity |

### Admin Interface

apadmin uses local Unix socket IPC at `ipc_path`:
- systemd installs use `/run/apsigner/aplane.sock`: runtime directory `0750`,
  socket `0660`, and no operator-group access to persistent signer state
- same-UID local mode defaults to `$APSIGNER_DATA/aplane.sock`
- `APSIGNER_IPC_PATH` or an explicit `-ipc-path` client option can override
  discovery for custom deployments
- an explicit `-d` takes precedence over inherited `APSIGNER_IPC_PATH`; use
  `-ipc-path` as well when intentionally overriding the socket for that
  explicitly selected store
- `apconsole` only manages daemon startup when the client path matches the
  selected store's configured daemon path. Use `--no-start-daemon` for an
  intentional attach-only IPC override.
- cannot be snooped with tcpdump (no network stack)
- local apadmin and apapprover connect via this socket

`apadmin` does not read `APCLIENT_DATA`, endpoint registries, or client SSH identities.
For remote administration, SSH into the signer machine and run it there:

```bash
ssh -t user@signer 'apadmin -d /path/to/signer-data'
```

**Default IPC path**: `/run/apsigner/aplane.sock` for systemd;
`$APSIGNER_DATA/aplane.sock` for same-UID local mode.
### Data Directory Setup

```bash
# Create data directory (installer convention: ~/aplane/apsigner)
export APSIGNER_DATA=~/aplane/apsigner
mkdir -p "$APSIGNER_DATA"
chmod 700 "$HOME/aplane" "$APSIGNER_DATA"

# Start from the example config
cp examples/config/apsigner/config.yaml.example "$APSIGNER_DATA/config.yaml"

# Edit $APSIGNER_DATA/config.yaml to set ports, algod endpoints, and other options.
# The example names a public Indexer for mainnet and testnet: keep, replace or delete it.

# Initialize the local keystore before starting apsigner
./apstore initialize
# Or, for a dedicated cosigner node:
./apstore initialize --role cosigner
./apsigner
```

`apsigner` supports `-version`, `-print-manifest`, and `-d <data-dir>`.

**Note:** Run `apstore initialize` locally to create the store's atomic cryptographic root (`store-root.enc`), initial generation, and format marker (`.keystore`). `apsigner` can start without them — it enters a forced-locked state until the keystore is initialized — but no signing operations work until they exist.

### Example (Interactive Mode with SSH)

```yaml
endpoint:
  signer_port: 11270
  ssh:
    listen_address: 127.0.0.1
    port: 1127
    host_key_path: .ssh/ssh_host_key
  advertise_url: ssh://signer.example.com:1127
passphrase_timeout: "15m"
lock_on_disconnect: true
```

### Managing Passphrase Auto-Handling with `appass`

`appass` is the dedicated tool for switching between these startup modes:

- `Prompt` — normal manual unlock via `apadmin`
- `Passfile` — development-only plaintext file helper
- `Systemd` — Systemd helper using `systemd-creds`

Important:

- `appass` is an offline configuration tool
- the data directory sets the mode: one with the `.prod` marker that the systemd installer writes is systemd-managed and needs `sudo appass`; any other is local and refuses root. `Systemd` is offered only in systemd mode, and only then does `appass` edit the `apsigner` unit, whatever units the host has
- `apsigner` must be stopped before running `appass`
- if `apsigner` is running, `appass` exits with a warning instead of editing auto-unlock configuration

Typical workflow:

```bash
# Stop the signer first
sudo systemctl stop apsigner

# Or for a local/manual process: stop the running apsigner instance

# Then run appass against the systemd signer data directory
sudo appass -d /var/lib/apsigner
```

Inside the `appass` TUI, choose the desired passphrase handling mode and follow the prompts.
While a mode change runs, `appass` shows a working screen and ignores keys
until it finishes. Each external step (`appass-systemd-creds write`,
`systemctl daemon-reload`) is stopped if it runs longer than a minute, and
the change then ends on the result screen with that error.

Use `appass` when you want to change startup unlock behavior. Use `apadmin` when the daemon is already running and you want to manage the live signer session.

If `appass` reports a warning after a successful mode change, the new mode is already active and stored in product-local `unlock.yaml`. The warning means cleanup of the previous mode's leftover files or service settings needs manual follow-up.

Note: SSH paths are relative to the data directory (`$APSIGNER_DATA`). The `.ssh/` subdirectory is created automatically when needed. `apsigner` always enables SSH using these defaults unless you override them, and keeps its REST API bound to loopback.

### Notes

- Relative paths in config are resolved from the data directory
- apadmin and apapprover connect via the IPC socket
- `user_auto_approve` is the `User Auto-Approve` runtime admin setting persisted with product config
- `require_contained` and `require_cosigner` set a minimum for new plain host accounts (`aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`, `aplane.leansphincs-beta.v1`). See [USER_KEYTYPES.md](USER_KEYTYPES.md#restricting-new-accounts)
- `agent_changes` (`review`, the default, or `direct`) says how a change an enrolled agent files takes effect: held for your review, or at once. It is an admin setting persisted with product config; apadmin's Settings panel says what the switch delegates (every agent enrolled now or later; the node default and the keys it governs; assets; cosigner references; a policy check an agent removes, or an external lookup it adds that sends transaction facts to a server it names, while a source token goes only where you set it for) and lists the enrolled agents and the keys following the node default before it switches to `direct`. A restore that gives keys to agents confirms the mode with them (see [USER_STORE_MGMT.md](USER_STORE_MGMT.md#keys-a-restore-gives-to-agents)), and so does every agent's enrollment approval, with or without keys: an approval confirmed under one mode is refused after a switch to the other (see [USER_COMMANDS.md](USER_COMMANDS.md#apadmin-clients)). Under `direct` an agent's change applies when it files it, recorded as decided by its agent; changes filed before the switch stay pending for you. Each policy or asset change an agent applies this way mints a store generation that copies the whole store, and generations are pruned only offline (`apstore generations prune`), so each agent may file at most 60 of them an hour, a failed one included; past that its filings are refused until its hour is over. The count is kept in the daemon's memory, so a restart resets it. A switch to `direct` takes effect only once it is saved. While the mode in effect is not saved (a switch to `review` whose save failed, reported unsaved in Settings), the node acts only on the mode a restart keeps: an agent's enrollment approval, and a restore or rollback that gives keys to agents, are refused until you set the mode again to save it
- signer safety guards live in the product-local v1 JSON policy documents
- See [Headless Operation](#headless-operation) for unattended deployment

---

## Policy

For the full current policy model and phase ordering, see
[ARCH_POLICY.md](ARCH_POLICY.md). The v1 JSON document format is specified in
[ARCH_POLICY.md](ARCH_POLICY.md#the-boundary).

Signer safety policy is product-local and stored in the selected store
generation. Every node holds one default document, which governs every key
without a policy of its own, and a file per key that has one; a key's file
replaces the default for that key wholesale, with no inheritance. On a signer
node a key is a signing address; on a cosigner node it is a cosigner Witness
Key ID:

```text
$APSIGNER_DATA/identities/default/generations/<selected-generation>/default.json
$APSIGNER_DATA/identities/default/generations/<selected-generation>/policies/<key>.json
```

Each document has a sibling `.hmac` sidecar that authenticates its exact bytes.
`apstore initialize` and `apstore rebuild` seed `default.json` from the
shipped default for the node role. The shipped signer default rejects a rekey
to an address the node does not hold, forces operator review of
warning-level findings, allows every transaction type, caps no fee, and
leaves transfers that match no route to the operator default, with one route
that lets any account send any asset to itself. The shipped cosigner default
rejects every transaction type and has no routes, so a cosigner key signs
nothing until it is given a file of its own. The signer verifies every policy
document on unlock/reload before it loads keys. A missing or mismatched
sidecar, a document that does not decode, or a generation with no
`default.json` makes the node refuse to load instead of falling back to
anything else.

The policy controls hard-reject, forced-review, and explicit auto-approval
rules for signing. It is separate from:

- process/product runtime settings like `signer_port`, `user_auto_approve`, and SSH
- approval UI state such as which pending request an operator is viewing

For the operator-facing policy guide, including commands, transfer routing,
and a worked key policy, see [USER_POLICY.md](USER_POLICY.md). This section
is a configuration reference for the policy fields.

Write or edit policy files outside the node, run `apadmin policy check FILE...`,
then `apadmin policy apply FILE...` while `apsigner` is running; the signer
validates each file for its node role, commits the exact bytes plus fresh
sidecars as a new store generation, and activates the result immediately.
Each file names its document in its `"key"` field (`"default"` or the key it
governs), several files apply in one commit, and `apadmin policy remove K...`
deletes keys' own files so they follow the default. `apadmin policy template
--key K` writes the node's current default with the key filled in as the
starting point for a key file. Use
`apadmin policy rescue status|export|check|diff|apply|remove|template` while
the daemon is stopped; rescue applies use the same rules and also commit a new
generation. For documents placed or edited by hand in the selected
generation, run `apstore policy check`, review the change, then run `apstore
policy sign`; `apstore policy verify` confirms every signed policy document
with the store passphrase. `apstore policy sign` and `apadmin policy rescue
apply` are offline store mutations, so run them while `apsigner` is stopped.
Hand edits are active only after the next successful signer start, reload, or
unlock.

Hard rejections always win. User Auto-Approve satisfies review requirements
without a prompt. Among policy verdicts, the most restrictive matching verdict
wins:

```text
Always Deny > Always Review > Always Approve > Operator Default
```

The `transaction_types` verdict is evaluated first within Always Deny and
Always Review; a rejected type never reaches the other rules.

### Supported Fields

One format serves both roles (`"format": "aplane.policy.v1"`); the `role`
field says which, and a field the role does not support is rejected. Every
verdict-bearing field is required: the node fills in no defaults, and an
unknown field is rejected. Amounts are decimal strings in base units.

| Field | Role | Type | Meaning |
|-------|------|------|---------|
| `format` | both | string | Required; `aplane.policy.v1` |
| `role` | both | string | Required; `signer` or `cosigner`, matching the node |
| `key` | both | string | Required; `default`, or the key the file governs (a signing address or a Witness Key ID), matching the file name |
| `description` | both | string | Notes for reviewers |
| `rekeys` | signer | string | `reject_all_rekeys`, `reject_foreign_rekey` (default), or `allow_rekeys`: reject every rekey, a rekey whose target this node does not hold and the signing account does not list, or none. What passes goes on to review and User Auto-Approve |
| `reject_rekey` | cosigner | bool | Reject every txn with non-zero `RekeyTo` this cosigner is asked to sign; with `false`, a rekey still fails unless `rekey_policy.allowed` authorizes the sender-to-target edge. A bounded account's listed rekey never asks the cosigner |
| `reject_close_remainder` | both | bool | Reject payment txns with non-zero `CloseRemainderTo` |
| `reject_asset_close` | both | bool | Reject ASA transfer txns with non-zero `AssetCloseTo` |
| `reject_clawback` | both | bool | Reject ASA clawback txns using `AssetSender` |
| `always_review_warnings` | signer | bool | Require operator review for warning-level findings unless User Auto-Approve is on |
| `auto_approve_self_noop_transfer` | signer | bool | Auto-approve a single 0 ALGO payment to self or 0-unit ASA transfer to self with no caller-provided group, no passthrough/foreign slots, no rekey, no close remainder, no asset close, no clawback sender, no note, no lease, and normalized fee at most 1000 microAlgos. Signer-generated LogicSig-budget dummies are allowed when they exactly match APlane's dummy transaction shape. |
| `max_fee_microalgos` | both | amount | Reject txns whose fee exceeds this raw microAlgo ceiling; `"0"` means no limit |
| `transaction_types` | both | map | Transaction type (`pay`, `axfer`, `acfg`, `afrz`, `appl`, `keyreg`, `stpf`, `hb`) or `*` to `allow`, `review`, or `reject`; `*` is required in a signer document. A cosigner document may `allow` any type, `*` included, may not use `review`, and may omit `*`, which rejects every type not named |
| `limits` | both | map | Per-network, per-asset (`algo` or `asa:<id>`) `review_above` / `reject_above` thresholds in base units; cosigner documents take `reject_above` only |
| `address_sets` | both | map | Named address sets for routes, local to the document |
| `asset_sets` | both | map | Named per-network asset sets for routes, local to the document |
| `transfer_policy` | both | map | Required direct transfer route table; see [Transfer routing](#transfer-routing) |
| `rekey_policy` | cosigner | map | Allow-list for pure 0 ALGO self-payment rekeys by sender and rekey target |

`auto_approve_self_noop_transfer` treats the transaction shape as low risk; a
0-unit ASA self-transfer can still opt the account into an asset if the account
does not already hold it. Transfer routing judges the transaction first, so
under `"on_no_route": "reject"` it needs a route to `self` for its asset, such
as the shipped default's `self-transfer` route. For Falcon and other large LogicSig keys, APlane may
add dummy transactions to provide LogicSig budget; this rule only approves those
dummies when they are generated by the signer and the real transaction's fee
increase exactly matches the required dummy fees.

`rekey_policy` applies to every cosigned rekey of a cosigned account, a plain or
bounded host (`spending_key` with a cosigner, or a target off the list under
`plus_cosigned`). A listed rekey takes the spending
key alone and never asks the cosigner, so neither `reject_rekey` nor
`rekey_policy` stops it; a Corridor account takes only listed rekeys, so cosigner
policy never sees one.

### Shipped Defaults

Documents carry no implicit defaults; the node's `default.json` is the
default. The shipped signer default is:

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

The shipped cosigner default is deny-all:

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

`apadmin policy template --embedded signer|cosigner [--key K]` prints these
without a node.

### Example

A signer default with review and reject ceilings:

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
  "limits": {
    "mainnet": {
      "algo": { "review_above": "1000000", "reject_above": "5000000" },
      "asa:31566704": { "reject_above": "1000000" }
    },
    "testnet": {
      "algo": { "review_above": "5000000", "reject_above": "10000000" },
      "asa:10458941": { "review_above": "500000000" },
      "asa:123456": { "reject_above": "500" }
    },
    "voi_mainnet": {
      "asa:987654": { "reject_above": "250" }
    }
  },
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

This reviews mainnet ALGO payments over 1 ALGO and rejects them over 5 ALGO
(amounts are raw microAlgos), and sets per-asset thresholds in raw ASA units;
`"500000000"` for testnet ASA `10458941` is 500 USDC, assuming 6 decimals.

### Transfer Routing

`transfer_policy` is the route table for direct `pay` and `axfer`
transactions. Edit routes in the policy file outside the node, then run
`apadmin policy check FILE` and `apadmin policy apply FILE` while the signer is
running, or the `apadmin -d "$APSIGNER_DATA" policy rescue` forms while it is
stopped.

For the broader operator policy guide, see [USER_POLICY.md](USER_POLICY.md).
For the transfer routing deep dive with worked examples, validation rules, and
troubleshooting, see [USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md).

Routes constrain signer-controlled transfer movements by network, source,
asset, and destination. A matching route means the movement may continue
through the normal policy pipeline; it is not an auto-approval. Routing can
produce Always Deny or Always Review verdicts, never Always Approve.

Minimal signer `transfer_policy` (the document's other required fields
omitted):

```json
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "blocked_destinations": [],
    "routes": []
  }
```

`transfer_policy` and `routes` are required in every document. In a signer
document `on_no_route`, `close_on_no_route`, and `clawback_on_no_route` are
required too; they accept the same values and control the movement, close-out,
or clawback that matches no route:

| Value | Meaning |
|-------|---------|
| `reject` | route misses are Always Deny |
| `review` | route misses are Always Review |
| `operator_default` | route misses produce no routing verdict |

A cosigner document's `transfer_policy` has only `blocked_destinations` and
`routes`: its route misses are always rejected. Routing cannot be switched
off; `operator_default` for all three actions with a `*` to `*` route is the
nearest equivalent.

Route fields:

| Field | Meaning |
|-------|---------|
| `id` | Stable lowercase identifier used in audit/policy rule IDs |
| `description` | Optional operator-facing note |
| `networks` | `["*"]` for all resolved networks, or concrete tokens such as `["mainnet"]` |
| `sources` | Sender addresses, `@address_set` references, or `*` |
| `assets` | `algo`, `asa:<id>`, `@asset_set`, or `*` |
| `destinations` | Receiver addresses, `@address_set` references, `self`, or `*` |
| `limits` | Optional per-network, per-asset raw amount thresholds |
| `allow_close` | Optional; permits matching close-out movements when `true` |
| `allow_clawback` | Optional; permits matching clawback movements when `true` |
| `asset_sources` | Clawback-only ASA source terms; requires `"allow_clawback": true` |

`transfer_policy.blocked_destinations` is a flat concrete-address deny list
checked before route matching. It is useful for recipients that must always be
denied even when a broad wildcard route would otherwise match.

`self` is valid only in `destinations` and means "the same address as the
transaction sender." `"networks": ["*"]` means all networks whose genesis
hashes the signer can resolve; it is not limited to localnet.

#### Address And Asset Sets

Address sets and asset sets are top-level document fields, local to the
document that defines them. A flat address list applies on every network; a
map applies only on named network context tokens. Asset sets are always
network maps because ASA IDs are network-local.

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
  "address_sets": {
    "treasury": {
      "mainnet": ["TREASURYMAINNET..."],
      "testnet": ["TREASURYTESTNET..."]
    },
    "payroll": ["PAYROLL1...", "PAYROLL2..."]
  },
  "asset_sets": {
    "stablecoins": {
      "mainnet": ["asa:31566704"],
      "testnet": ["asa:10458941"]
    }
  },
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "routes": [
      {
        "id": "treasury_algo_payroll",
        "networks": ["mainnet", "testnet"],
        "sources": ["@treasury"],
        "assets": ["algo"],
        "destinations": ["@payroll"]
      },
      {
        "id": "treasury_stablecoins_payroll",
        "networks": ["mainnet", "testnet"],
        "sources": ["@treasury"],
        "assets": ["@stablecoins"],
        "destinations": ["@payroll"]
      }
    ]
  }
}
```

#### Amount Thresholds

Amount thresholds use raw on-chain units: microAlgos for ALGO and raw ASA units
for assets. Threshold comparison is strict greater-than. For example,
`"review_above": "250000000"` reviews ALGO payments above 250 ALGO, not exactly
250 ALGO. Route `limits` are keyed by network, then by asset, and may name only
networks and assets the route covers:

```json
"limits": {
  "mainnet": {
    "algo": { "review_above": "250000000", "reject_above": "1000000000" }
  }
}
```

`reject_above` must be greater than or equal to `review_above` when both are
set. Deny is evaluated before review, so equal thresholds reject matching
amounts above that value.

#### Close-Out And Clawback

Close-out and clawback are denied by routing unless a matching route explicitly
sets `"allow_close": true` or `"allow_clawback": true`. The
`reject_close_remainder`, `reject_asset_close`, and `reject_clawback` guards
still apply independently and can reject even when a route permits the
movement; `apadmin policy check` warns about that overlap. See
[USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md#close-out-and-clawback) for
route examples.

#### Route-Miss Actions

Use `"on_no_route": "review"` when route misses should reach an operator prompt
instead of hard rejection. Use `"on_no_route": "operator_default"` only when
route misses should behave as if routing had no opinion; matching route
thresholds and the close-out and clawback actions still apply.

For normative implementation details, see
[ARCH_POLICY.md#transfer-routing](ARCH_POLICY.md#transfer-routing).

### Per-Key Policies

A key that needs different rules from the rest gets a file of its own,
`policies/<key>.json`, named in its `"key"` field. The file is a complete
document for that key and replaces the default wholesale: nothing is
inherited, a later change to the default does not reach the key, and
`apadmin policy remove <key>` returns the key to the default. The policy is
selected by the key that signs, so an account rekeyed to another key this
node holds is governed by that key's policy.

Start a key file from the default with the key filled in:

```bash
apadmin policy template --key SIGNINGADDRESS... > key.json
```

Then change what differs. A key file that tightens the fee cap and reviews
application calls:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "SIGNINGADDRESS...",
  "description": "Needs a tight fee cap; app calls are reviewed.",
  "rekeys": "reject_foreign_rekey",
  "reject_close_remainder": false,
  "reject_asset_close": true,
  "reject_clawback": false,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "5000",
  "transaction_types": { "*": "allow", "appl": "review" },
  "transfer_policy": {
    "on_no_route": "operator_default",
    "close_on_no_route": "operator_default",
    "clawback_on_no_route": "operator_default",
    "routes": [
      {
        "id": "self-transfer",
        "networks": ["*"],
        "sources": ["*"],
        "assets": ["*"],
        "destinations": ["self"]
      }
    ]
  }
}
```

`apadmin policy status` lists every held key as `own policy` or `default`,
and `apadmin policy diff` compares a new key file with the default the key
followed. A node holds at most 8,192 key files.

### Approval vs Policy

Policy and approval are separate:

- safety policy rejects matching requests before approval
- transfer review guards require approval for matching requests that were not rejected; User Auto-Approve satisfies it without a prompt
- `always_review_warnings:true` requires review for warning-level findings; User Auto-Approve satisfies it without a prompt
- warnings still appear for dangerous fields even when not configured to force review
- `User Auto-Approve` ON (`user_auto_approve: true`) skips human approval for all non-rejected requests, including policy review requirements

In short:

```text
Hard rejections first; User Auto-Approve satisfies review requirements.
```

### Example (User Auto-Approve On - Testing Only)

```yaml
user_auto_approve: true
```

⚠️ **Warning**: Only use this in controlled testing environments.

---

## Authentication

A client authenticates with its SSH key and nothing else. There is no API
token, no `Authorization` header, and no credential file to copy.

### How It Works

1. **Enrollment**: the client runs `enroll`, which queues a
   request and returns; the signer operator approves the client's SSH key
   fingerprint in `apadmin` (or `apapprover`) whenever convenient, or imports
   the public key directly
2. **Registry**: the signer records the key in
   `identities/default/.ssh/authorized_keys`, which the daemon owns; do not
   hand-edit it
3. **Connection**: `connect` opens an SSH tunnel authenticated by that key.
   The signer's SSH server verifies the key, then hands each tunneled API
   channel to its REST handler with the client identity (`client:<SHA256
   fingerprint>`) attached
4. **Loopback**: the daemon's loopback REST port carries no identity and
   answers only `GET /health`

apadmin authenticates over local IPC independently of client keys.

### Enrollment

```bash
# In apshell - queues a request; the operator approves it later in apadmin
> enroll

# For a named endpoint in endpoints.yaml (signer or cosigner)
> enroll --endpoint main

# With a display label shown in the apadmin client list
> enroll --label laptop
```

The command creates the client SSH key if it is missing, performs first-use
host trust interactively, and returns as soon as the signer has queued the
request: `Enrollment request for client key <fingerprint> is waiting for the
operator at endpoint <alias>`. The operator sees the client's full SSH
fingerprint in apadmin, immediately if connected or at the next login and on
the **Enrolled Clients** screen, and compares it with the fingerprint apshell
prints before approving. `Esc` on the prompt leaves the request waiting
instead of rejecting it; it stays on the Enrolled Clients screen and is shown
again at the next login. Run `connect` once it is approved; until then the
signer refuses the key. A request for a key that is already enrolled is
answered as such and, for the default signer, `apshell` connects at once.

The signer keeps at most 16 waiting requests, one per key, and drops a
request after 7 days without an answer; a refused or lapsed request is simply
made again.

Guided cosigner setup (`endpoints add`) requests enrollment automatically:
when the cosigner refuses the client's key, apshell submits the request and
stops with the connection configured; rerun `endpoints add` once the cosigner
operator has approved it.

The operator can also pre-enroll a client without a request from it, by
importing the client's public key file (`i` on the Enrolled Clients screen,
or `apadmin clients import <file>`).

### Client Keys

| Property | Value |
|----------|-------|
| Private key | `$APCLIENT_DATA/.ssh/id_ed25519` (mode `0600`) |
| Accepted types | Ed25519, ECDSA (P-256/384/521), unencrypted (the node also accepts hardware-backed `sk-` keys, which apshell cannot use) |
| Host trust | `$APCLIENT_DATA/.ssh/known_hosts` |

### Revocation

The operator opens **Enrolled Clients** from the apadmin key list (press
`c`). It lists the enrollment requests waiting for approval (`a` approves,
`x` rejects) and then each enrolled key's fingerprint, label, key type, and
whether it is connected, with `r` to revoke a key, `A` to revoke all keys, and
`i` to import a public-key file. The same operations are available
non-interactively as `apadmin clients list|approve|reject|revoke|import`.
Revoking a key:

1. Removes it from the registry
2. Closes that client's live SSH connections immediately
3. Requires the client to run `enroll` again, for the operator to
   approve later (or the operator to re-import the key)

Use **revoke all keys** as the emergency lever when a client machine may be
compromised.

### Endpoints

| Endpoint | Authentication |
|----------|----------------|
| `POST /sign` | Required |
| `POST /sign/rotating/prepare` | Required |
| `POST /sign/rotating/sign` | Required |
| `POST /sign/component` | Required |
| `POST /sign/assemble` | Required |
| `POST /sign/cancel` | Required |
| `POST /plan` | Required |
| `GET /status` | Required |
| `GET /keys` | Required |
| `GET /keytypes` | Required |
| `GET /cosigners` | Required (agents only) |
| `GET /policy/context` | Required (agents only) |
| `GET /policy/default` | Required (agents only) |
| `GET /policy/keys/{selector}` | Required (agents only) |
| `POST /assets/lookup` | Required (agents only) |
| `POST /accounts/authorizers` | Required (agents only) |
| `POST /changes` | Required (agents only) |
| `GET /changes` | Required (agents only) |
| `GET /changes/{id}` | Required (agents only) |
| `DELETE /changes/{id}` | Required (agents only) |
| `POST /admin/generate` | Required |
| `POST /admin/generate/prepare` | Required |
| `POST /admin/generate/compare` | Required (agents only) |
| `DELETE /admin/keys` | Required (only a key the same connection generated) |
| `GET /health` | Not required (public health check) |

"Required" means the request must arrive over an SSH tunnel authenticated by
an enrolled client key.

### Security Notes

- The client's private key never leaves the client; the signer holds only its
  public key
- All API traffic travels through the SSH tunnel (encrypted and authenticated)
- Keep `.ssh/id_ed25519` secure with `chmod 600`
- Revoke a lost or compromised client key from the apadmin **Enrolled
  Clients** panel

---

## Environment Variables

See [USER_CONFIG_REFERENCE.md](USER_CONFIG_REFERENCE.md) for the full list of environment variables and data directory configuration.

---

## Security Recommendations

1. **Prefer local IPC when you are on the signer host** (Unix socket provides file-permission-based access control)
2. **Set restrictive permissions** on config.yaml: `chmod 600 config.yaml`
3. **Avoid `user_auto_approve: true`** unless in a controlled environment
4. **Use restrictive policy safety guards** for rekey, close-out, and transfer ceilings
5. **Use `passphrase_timeout` with `lock_on_disconnect:true`** for additional security in shared environments

---

## Headless Operation

Headless operation allows Signer to run unattended without interactive prompts, enabling automated signing for use cases like scheduled transactions, CI/CD pipelines, or always-on services.

### What is Headless Mode?

In normal (interactive) operation:
1. Signer starts locked and waits for passphrase via apadmin
2. By default, signing requests require manual approval via apadmin or apapprover; client enrollment requests always wait in a queue for the operator
3. In default prompt mode, apadmin can disconnect after local keyboard inactivity
4. When apadmin disconnects, the signer locks

In headless mode:
1. Signer starts unlocked using a configured passphrase helper
2. Signing requests can skip manual review when `User Auto-Approve` is ON (`user_auto_approve: true`)
3. The signer remains unlocked even without an admin connection

Headless mode is intentionally long-lived: the signer stays unlocked in memory until you stop it or lock it manually. At startup it ignores a nonzero `passphrase_timeout` and `lock_on_disconnect: true`, from either config file, and says so in its headless mode warnings. While it runs, `apadmin` refuses to set either one.

### Use Cases

| Scenario | Description |
|----------|-------------|
| **Scheduled transactions** | Cron jobs that send periodic payments |
| **CI/CD pipelines** | Automated testing with real transactions |
| **Always-on services** | Backend services that sign on demand |
| **Systemd services** | Signer as a system service |

### Required Configuration

Use `appass` to configure headless unlock for the product store. It writes
`identities/default/unlock.yaml`, the only place a passphrase helper is configured.

Three effective settings work together to enable headless operation:

#### 1. `passphrase_command_argv` (`unlock.yaml`)

Specifies a helper command that can read and store the passphrase. The helper
receives a **verb** (`read` or `write`) as its first argument,
following the `git credential.helper` pattern.

**Protocol:**

| Verb | stdin | stdout | Required |
|------|-------|--------|----------|
| `read` | nothing | passphrase | yes |
| `write` | passphrase | passphrase (read-back) | optional (exit non-zero = unsupported) |

The command is invoked as: `argv[0] <verb> argv[1] argv[2] ...`

For example, `passphrase_command_argv: ["/usr/local/bin/appass-file", "/etc/aplane/passphrase"]` invokes:
- Read: `/usr/local/bin/appass-file read /etc/aplane/passphrase`
- Write: `/usr/local/bin/appass-file write /etc/aplane/passphrase` (with passphrase on stdin)

**Requirements:**
- `argv[0]` must be an absolute path; `unlock.yaml` paths are used as written
- The binary must not be group/world-writable
- `read` must exit 0 and produce non-empty stdout
- A background process the helper starts must not keep its stdout open:
  redirect it (for example `agent >/dev/null &`). The helper fails if its
  stdout is still open one second after it exits
- Exactly one trailing newline is stripped from output
- Output may use `base64:` or `hex:` prefix for binary data
- `write` is optional — helpers that only support `read` should exit non-zero on `write`

**Built-in helper — appass-file (INSECURE / DEV ONLY):**

`appass-file` is a simple file-based helper included with APlane. It reads/writes the passphrase from a plaintext file. Useful for development and testing, but not for production.

```yaml
# INSECURE / DEV ONLY: Passphrase stored in plaintext file
# identities/default/unlock.yaml (appass writes absolute paths)
passphrase_command_argv: ["/path/to/apsigner/bin/appass-file", "/path/to/apsigner/identities/default/passphrase"]
```

Use `appass`, not manual line editing, if you want to switch between prompt mode and passfile mode on an existing signer data directory.

**Built-in helper — appass-systemd-creds (systemd / Linux):**

`appass-systemd-creds` encrypts the passphrase via `systemd-creds`, binding it to the machine's TPM2 chip and/or host key. Recommended for Systemd deployments. Requires systemd 250+ (Ubuntu 24.04+, Debian 12+, RHEL/Rocky 9+). Stop `apsigner`, then run `sudo appass -d <data-dir>` and select `Systemd` to set it up.

See [USER_INSTALL.md: Auto-unlock setup after install](USER_INSTALL.md#auto-unlock-setup-after-install-requires-systemd-250) for full setup instructions, and [ARCH_SECURITY.md: Passphrase Command Helper Protocol](ARCH_SECURITY.md#passphrase-command-helper-protocol) for how the helper reads and writes the credential.

**Writing a custom helper:**

Your helper must accept a verb (`read` or `write`) as its first argument. A minimal shell wrapper around an existing tool:

```bash
#!/bin/sh
# /usr/local/bin/aplane-keychain-helper
# Wraps macOS Keychain for the passphrase command protocol
case "$1" in
  read)  security find-generic-password -s aplane-signer -w ;;
  write) read -r pass; security add-generic-password -U -s aplane-signer -w "$pass"
         security find-generic-password -s aplane-signer -w ;;
  *)     exit 2 ;;
esac
```

```yaml
# macOS Keychain via custom helper
passphrase_command_argv: ["/usr/local/bin/aplane-keychain-helper"]
```

**More examples:**

```yaml
# systemd credential via custom helper
passphrase_command_argv: ["/usr/local/bin/aplane-systemd-helper"]

# HashiCorp Vault via custom helper
passphrase_command_argv: ["/usr/local/bin/aplane-vault-helper"]
passphrase_command_env:
  VAULT_ADDR: "http://127.0.0.1:8200"
  VAULT_TOKEN: "s.xxxx"
```

**Controlled environment:** By default, the passphrase command runs with no inherited process environment. Use `passphrase_command_env` to declare specific variables. The only automatic passthrough is `CREDENTIALS_DIRECTORY`, which systemd sets for decrypted credentials:

```yaml
passphrase_command_env:
  AWS_REGION: "us-west-2"
  HOME: "/var/lib/apsigner"
```

#### 2. Lock-on-disconnect

Headless mode keeps the signer unlocked when no admin is connected.

```yaml
lock_on_disconnect: false
```

- Default is `true` (signer locks when apadmin disconnects)
- A passphrase helper in `unlock.yaml` forces the effective value to `false`

#### 3. User Auto-Approve

This is the same setting shown in `apadmin` as `User Auto-Approve`. Set it to
`true` to sign non-rejected requests without an operator approval prompt,
including requests matching warning, transaction-type, routing, or bounded
rekey review rules. No connected apadmin is required for signing.
Hard policy rejections, authentication, key unlock, and signing validation
still apply. Use rejection rules in `default.json` or per-key policies to
set limits for unattended agents.

```yaml
# User Auto-Approve: ON (use with caution)
user_auto_approve: true
```

This can be a process-global default in `config.yaml` or a product-local
override in `identities/default/config.yaml`.

### Complete Example

**identities/default/unlock.yaml:**
```yaml
passphrase_command_argv: ["/usr/local/bin/aplane-keychain-helper"]
```

**identities/default/config.yaml:**
```yaml
lock_on_disconnect: false
user_auto_approve: true
```

### Changing Modes Safely

If you want to move between interactive and headless operation:

1. Stop `apsigner`
2. Run `appass -d <data-dir>`
3. Select the desired mode in the TUI
4. Start `apsigner` again

Do not edit passphrase auto-handling settings with `appass` while the daemon is running. For live administration of an already-running signer, use `apadmin` instead.

If `appass` shows a warning after switching modes, treat it as a completed switch with cleanup still required.

### Security Considerations

| Risk | Mitigation |
|------|------------|
| Passphrase command compromise | Use absolute paths, verify binary is not writable by group/other |
| Unauthorized signing | Restrictive policy (avoid `user_auto_approve:true` in production) |
| Physical access | Run on secured/isolated hardware |

**Recommendations:**

1. **Audit logging**: Keep the audit logger healthy and retain its files.
   Normal successful signatures are audited, but the signer can continue when
   the audit logger is unavailable; see [USER_LOGGING.md](USER_LOGGING.md).
2. **Network isolation**: Run headless Signer on a private network segment.

### Interactive vs Headless Comparison

| Aspect | Interactive | Headless |
|--------|-------------|----------|
| Startup | Waits for passphrase | Reads from configured helper |
| Admin connection | Required (apadmin) | Optional |
| Unlock lifetime | Connected and active admin session by default | Long-lived until stopped |
| Signing approval | Manual (`apadmin` or `apapprover`) | `User Auto-Approve` ON (`user_auto_approve:true`) or manual admin client |
| Disconnect behavior | Signer locks | Signer stays unlocked |
| Use case | High-value, manual ops | Automated, scheduled ops |
