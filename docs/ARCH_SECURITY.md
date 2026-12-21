# Security Architecture

This document describes APlane's security architecture: authentication channels,
SSH transport security, the closed single-product authorization model
(principals, stable actions, resources, and enforcement points), passphrase and
key handling, audit, cache integrity, and defense-in-depth controls.

## Contents

- [Overview](#overview)
- [Authentication Channels](#authentication-channels)
- [Connection Models Compared](#connection-models-compared)
- [SSH Tunnel (Transport Layer)](#ssh-tunnel-transport-layer)
- [Authorization](#authorization)
- [Interface Architecture](#interface-architecture)
- [Security Properties](#security-properties)
- [Summary](#summary)
- [Source of Truth](#source-of-truth)

## Overview

APlane uses a multi-layer security model designed for distinct use cases.

**Authorization:** Runtime code uses the `auth.Authorizer` path. Product
credentials map to the reserved `system:product-admin` principal, and the
closed product authorizer requires exact membership in its explicit action
allowlist. See
[Authorization](#authorization) for the detailed model.

**Policy enforcement:** Operator approval and warning surfacing are active. A narrow signer safety policy layer is implemented for product-scoped policy stored as a node default (`default.json`) plus optional per-key documents (`policies/<selector>.json`) on both node roles, with guards such as a per-type allow/review/reject gate, rekey rejection, close-out rejection, clawback rejection, amount/fee ceilings, transfer review thresholds, forced review for warning-level findings (including application update, asset reconfigure/destroy, and asset freeze), and a narrow auto-approval rule for single 0-value ALGO/ASA self-transfer requests. User Auto-Approve satisfies signer review requirements without a human prompt; hard rejection rules still apply. A key with no document of its own follows the default; the shipped cosigner default is deny-all.

**Deployment scope:** the fixed product store and runtime are described in [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md#fixed-product-store-and-runtime).

| Channel | Tool | User Type | Auth Method | Connection Model |
|---------|------|-----------|-------------|------------------|
| SSH Tunnel + HTTP | apshell | Agents or users | Enrolled SSH public key | Persistent (transport) |
| Admin protocol over IPC | apadmin / apapprover | Human operator | Passphrase | Persistent (session) |

## Authentication Channels

### 1. HTTP REST API (Connection-Authenticated)

Used by apshell and other HTTP clients for signing requests. The REST API is
reachable only through the node's SSH server: the client authenticates the
SSH connection with its enrolled key, and each `direct-tcpip` channel it opens
is handed off in-process to the HTTP server as an API connection that carries
the verified key fingerprint. A request carries no credential of its own.

```
┌─────────────────────────────────────────────────────────────────┐
│  SSH connection authenticated by enrolled key SHA256:...        │
│  └── direct-tcpip channel handed off as an API connection       │
│      (sshtunnel.APIConn, fingerprint attached to the context)   │
│  Request: POST /sign                                            │
│  Body: { "requests": [{ "auth_address": "...",                  │
│                        "txn_bytes_hex": "..." }] }              │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 1: Authentication (who is this?)                          │
│  Authenticator.Authenticate(ctx, request)                       │
│  └── reads the connection identity from the request context     │
│  └── looks the fingerprint up in the enrolled-key registry      │
│  └── Returns Identity client:<fingerprint> or 401 Unauthorized  │
│  └── node fail-closed: 503 before any enrolled-key lookup       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 2: Authorization (are they allowed?)                      │
│  Authorizer.Authorize(identity, action, resource)               │
│  └── Product authorizer checks its explicit action allowlist    │
│  └── Returns nil (allowed) or 403 Forbidden                     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  Step 3: Handler processes request                              │
└─────────────────────────────────────────────────────────────────┘
```

**Characteristics:**
- **Connection-scoped identity**: Every request on a tunneled connection is
  attributed to the key that authenticated that connection; nothing in a
  request can supply or override it
- **No login step and no shared secret**: There is no API token, no
  `Authorization` header, and no credential file on either side. The client's
  SSH private key is its only credential
- **Loopback carries no identity**: The loopback TCP listener on
  `endpoint.signer_port` answers only `/health`; every other path on it gets
  `401` with `Authentication required: connect through an enrolled SSH key`
- **Unauthenticated responses close the connection**: `Connection: close` is
  set on auth failures, `/health`, and unknown routes, so an unauthenticated
  client cannot hold a connection slot with keep-alive requests

**Client Credential Details:**
- An unencrypted Ed25519 or ECDSA (P-256/384/521) key at the endpoint's
  `identity_file` (default `$APCLIENT_DATA/.ssh/id_ed25519`, mode 0600). The
  node also accepts hardware-backed `sk-` Ed25519/ECDSA keys, but apshell's
  tunnel client cannot use one: it signs with the key file, and
  `ssh.ParsePrivateKey` does not read `sk-` key files. A missing identity
  file is created on first use; when it cannot be created, connecting and
  enrolling fail with the reason and never offer an SSH agent's keys in its
  place, which could enroll a key never meant for aplane. The tunnel client
  uses an SSH agent only when it is given no identity file, which a
  configured endpoint always has
- `install.sh` makes the default client identity with `ssh-keygen`. An
  identity file the tunnel client creates on first use, and a host key the
  signer creates at start, are written by the same code
  (`sshtunnel.CreateIdentityKey`): a new Ed25519 key, mode 0600 (its
  directory made 0700 when missing), created with `O_EXCL` so an existing
  file (perhaps a key a node enrolled) is never replaced, synced before it is
  closed and removed if the write fails, and the PEM zeroed once written. A
  leading `~` in a client's identity path is the home directory, for creating,
  reading and connecting alike; the host key path is used as written
- A client may require its identity file (`sshtunnel.Client.RequireIdentityFile`),
  for a key that an explicit step creates and enrolls in one role. Then a
  missing file, or none configured, fails connecting and enrolling with
  `sshtunnel.ErrNoIdentityKey`, and a file that is there but unreadable,
  unparsable or encrypted (`sshtunnel.ErrIdentityKeyEncrypted`) fails with its
  own error: nothing is created and no SSH agent is consulted, so the client
  never offers, or asks to enroll, a key it did not make for that purpose
- Enrolled once per node, either by an operator approving the client's
  `enroll` request or by the operator importing the public key;
  the node records it in `identities/default/.ssh/authorized_keys`
- Identified everywhere by its SHA256 fingerprint; the principal is
  `client:<fingerprint>`

**Credential Lifecycle:**

| Aspect | Behavior |
|--------|----------|
| Scope | One enrollment per client key per node; the same key may be enrolled at a signer and at cosigners |
| Revocation | Operator revokes one key, or every key, from the `apadmin` Enrolled Clients screen (one key also with `apadmin clients revoke <fingerprint>`); the key's live SSH connections are closed and its next handshake is refused |
| Per-client differentiation | Each client is a distinct key, so audit and revocation are per client |
| Compromise impact | A stolen private key authenticates as that client until it is revoked; it grants no admin capability, because the admin protocol is reachable only over local IPC |

**Client Key Handling:**

Clients should:
- Keep the private key owner-only (mode `0600`)
- Never copy one key to several machines; enroll each machine's own key
- Report a suspected key compromise so the operator can revoke it

**Protected Endpoints:**
- `POST /sign` - Submit signing requests
- `POST /sign/component` - Produce kind-tagged base and cosigner components
- `POST /sign/assemble` - Assemble bounded-cosigner signed groups
- `POST /sign/cancel` - Cancel a live synchronous signing request by request ID
- `POST /sign/rotating/prepare` - Prepare a rotating-key signing stage
- `POST /sign/rotating/sign` - Sign with a prepared rotating-key stage
- `POST /plan` - Preview group building (dummies, fees, group ID) without signing
- `GET /status` - Return signer status, keyset revision, and approval timing metadata
- `GET /keys` - List available signing keys
- `GET /keytypes` - List available key types and creation parameters
- `GET /cosigners` - List the imported cosigner references (agents only)
- `GET /policy/context` - The node's policy context and digests (agents only)
- `GET /policy/default` - The node default policy document (agents only)
- `GET /policy/keys/{selector}` - The document governing a key the agent generated (agents only)
- `POST /assets/lookup` - Observe an asset the node's ASA set could add, rate-bounded (agents only)
- `POST /accounts/authorizers` - Read accounts' authorizers, naming a key the agent generated, rate-bounded (agents only)
- `POST /changes` - File a policy change, an asset or a cosigner reference for the operator's review (agents only)
- `GET /changes` - List the agent's own changes (agents only)
- `GET /changes/{id}` - Read one of the agent's own changes (agents only)
- `DELETE /changes/{id}` - Withdraw one of the agent's own open changes (agents only)
- `POST /admin/generate` - Generate new keys
- `POST /admin/generate/prepare` - Preview a generation without generating
- `POST /admin/generate/compare` - Compare a key the agent generated with a generation request, without generating (agents only)
- `DELETE /admin/keys` - Delete a key the same connection generated (clients only)

**Request Size Limits:**
- JSON POST endpoints (`/sign`, `/sign/component`, `/sign/assemble`,
  `/sign/cancel`, `/sign/rotating/prepare`, `/sign/rotating/sign`, `/plan`,
  `/admin/generate`, `/admin/generate/prepare`, `/admin/generate/compare`,
  `/assets/lookup`, `/accounts/authorizers` and `/changes`) enforce a 5 MB
  request body limit
- Oversized requests receive HTTP 413 (Payload Too Large)
- All authentication error responses use JSON format (not text/plain)

See [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract) for the authoritative route and wire
contracts.

Simulation is client-owned after ordinary signing. Apsigner exposes no
simulation route and does not contact algod for simulation. It applies the
same policy, approval, signing, and audit behavior as submission, releases an
executable group, and cannot know whether the client later simulates or submits
it.

> **Note on admin endpoints:** The `/admin/*` endpoints are authenticated like `/sign` and `/keys`: by the enrolled client key on the connection. An enrolled client may generate keys, and delete one only over the connection that generated it ([Client Key Deletion](#client-key-deletion)); an agent deletes none. Neither receives administrative actions (unlock, policy, settings, enrollment, revocation), which exist only on the admin protocol over local IPC.

**Unprotected Endpoints:**
- `GET /health` - Health check (no sensitive data)

### 2. Admin Protocol (Passphrase-Based Session)

Used by apadmin for interactive key management and signer control over the
local IPC Unix socket. SSH does not carry the admin protocol: it refuses
session channels, so a client holding an enrolled key still cannot reach the
passphrase prompt remotely.

```
┌──────────────┐                              ┌──────────────┐
│ apadmin      │                              │  apsigner    │
└──────┬───────┘                              └──────┬───────┘
       │                                             │
       │  1. Connect to aplane.sock                  │
       │────────────────────────────────────────────>│
       │                                             │
       │  2. MsgTypeAuthRequired                     │
       │<────────────────────────────────────────────│
       │                                             │
       │  3. AuthMessage { passphrase,               │
       │                   protocol_version }        │
       │────────────────────────────────────────────>│
       │                                             │
       │  4. Bind product runtime (default)          │
       │     Open product store-root.enc             │
       │     (Argon2id KEK + AES-256-GCM unwrap)     │
       │                                             │
       │  5. AuthResultMessage { success: true }     │
       │<────────────────────────────────────────────│
       │                                             │
       │     Session bound to product runtime        │
       │ (Session.bound = productruntime.Runtime)    │
       │                                             │
       │  ══════ SESSION AUTHENTICATED ══════════════│
       │                                             │
       │  6. Commands (no re-auth needed)            │
       │<───────────────────────────────────────────>│
       │     generate, import, delete, sign...       │
       │                                             │
```

**Characteristics:**
- **Persistent session**: Authenticate once, connection stays trusted
- **Interactive login**: Human enters passphrase
- **Dual-purpose passphrase**: Authentication + unwrapping the store's keyring
- **Single active admin**: Only one admin client connection is allowed at a time

**Passphrase Verification (Keyring):**
1. The store root (`store-root.enc`) carries the Argon2id parameters and salt in
   the clear, and the term keys sealed under a key-encryption key
2. Server derives the KEK from passphrase + salt using Argon2id (memory-hard)
3. Attempts the AEAD unwrap of the sealed term set
4. If the unwrap authenticates, the passphrase is valid — there is no separate
   check value to compare
5. The term keys are retained in memory for decrypting key files; the KEK is
   zeroed immediately (see [Keyring Encryption](#keyring-encryption))

**Session Lifecycle:**
```
Connect → Authenticate → [Commands...] → Disconnect
                                              │
                                              ▼
                                    lock_on_disconnect: true
                                    └── Signer locks, keys cleared
```

## Connection Models Compared

### Stateless (HTTP)

```
Request 1: POST /sign ──► Authenticate (connection key) ──► Handle ──► Response
Request 2: POST /sign ──► Authenticate (connection key) ──► Handle ──► Response
Request 3: GET /keys  ──► Authenticate (connection key) ──► Handle ──► Response
```

- No server-side session state beyond the SSH connection itself
- Every request is re-attributed to the key that authenticated its connection
- Scalable (no session storage)
- Suitable for automation/scripting

### Persistent (Admin Session)

```
Connect ──► Authenticate ──┬── Command 1 ──► Response
                          ├── Command 2 ──► Response
                          ├── Command 3 ──► Response
                          └── Disconnect
```

- Server tracks authenticated connection
- Passphrase entered once per session
- Human-friendly (interactive prompts)
- Suitable for key management operations

## SSH Tunnel (Transport Layer)

Every apshell connection to an apsigner, local or remote, is an SSH tunnel:

```
┌──────────┐                                          ┌────────────┐
│  apshell │◄═══════ SSH Tunnel (persistent) ════════►│  apsigner  │
└──────────┘                                          └────────────┘
     │                                                       │
     │    HTTP requests ride direct-tcpip channels that      │
     │    carry the connection's enrolled-key identity       │
     │                                                       │
```

### SSH Authentication Model

SSH public-key authentication is the whole client authentication model. The
normal SSH username is the fixed non-secret value `aplane`; the server accepts
the connection only if the presented key is enrolled in one of the node's
registries, one per role: `authorized_keys` for clients and `agent_keys` for
agents. A key holds at most one role, and the registry that holds it decides
it; nothing the client sends names a role.

**Authentication flow:**

```
Client                                               Server
  │                                                       │
  │  1. SSH connect (username=aplane, pubkey=KEY)         │
  │──────────────────────────────────────────────────────>│
  │                                                       │
  │  2. Key type accepted? Enrolled, and in which role?   │
  │     Enrollment in that role re-checked after the      │
  │     handshake                                         │
  │<──────────────────────────────────────────────────────│
  │                                                       │
  │  3. SSH session established; the server records the   │
  │     connection under the key's fingerprint and role   │
  │                                                       │
  │  4. direct-tcpip channels -> API connections carrying │
  │     that fingerprint, role and the connection's       │
  │     revocation flag and generated keys -> HTTP        │
  │     handlers                                          │
```

Keys are enrolled only by the operator: by approving a queued `enroll` or
`enroll-agent` request, or by importing a client's public key directly.

**Key points:**
- A key that is not enrolled fails the handshake with the standard SSH
  "unable to authenticate" error; the client surfaces this as
  `sshtunnel.ErrKeyNotEnrolled` and apshell tells the user to run
  `enroll`
- The role is bound to the connection at the handshake, and enrollment in
  that role is re-checked against the installed registries after it, under
  the lock revocation finds connections under, so a key revoked or moved to
  another role while its handshake was in flight is refused
- Every request on the connection is authenticated again against the
  registry of the connection's role, and refused once the connection's
  revocation flag is set (see [Client Key Revocation](#client-key-revocation))
- The server never carries session channels for `aplane`: port forwarding
  (`direct-tcpip` channels to loopback destinations) is the only service, so
  the key grants API access and nothing else
- The accepted key algorithms are Ed25519, ECDSA (P-256/384/521), and
  hardware-backed `sk-` variants; the server's algorithm list refuses other
  keys before any signature is verified

### Client-Side Host Key Verification (TOFU)

The client verifies the server's identity using Trust On First Use (TOFU):

```
Client                                              Server
  │                                                      │
  │  1. SSH connect                                      │
  │─────────────────────────────────────────────────────>│
  │                                                      │
  │  2. Server sends host key                            │
  │<─────────────────────────────────────────────────────│
  │                                                      │
  │  3. Client checks endpoint known_hosts_path          │
  │     - Key found and matches → Continue               │
  │     - Key found but differs → REJECT (MITM warning)  │
  │     - Key not found → Prompt user to accept (TOFU)   │
  │                                                      │
```

The check runs at every key exchange, rekeys included. A key the user accepts
is saved and remembered for the rest of that connection: a later exchange
accepts that key without a second prompt and refuses any other as a mismatch.

**Configuration:**
- Client: the endpoint record's `known_hosts_path` in `$APCLIENT_DATA/endpoints.yaml` - where to store/verify server keys (default: `.ssh/known_hosts`, relative to `$APCLIENT_DATA`)
- Server: `endpoint.ssh.host_key_path` - persistent host key (default: `.ssh/ssh_host_key`, relative to `$APSIGNER_DATA`)

A wrongly trusted first endpoint learns nothing reusable: SSH public-key
authentication signs a session-bound challenge, so an impostor cannot replay
the client's signature against the real signer, and the client sends no
secret of any kind.

### SSH Security Properties

| Property | Implementation |
|----------|----------------|
| Client authentication | Enrolled SSH public key; the registry is `identities/default/.ssh/authorized_keys` |
| Key enrollment | Operator approval of a queued `enroll` request, or operator import of the public key |
| Host key verification | TOFU model with persistent known_hosts |
| Credential confidentiality | The private key never leaves the client; no shared secret exists on either side |
| Replay resistance | Standard SSH public-key authentication over a session-bound exchange |
| Key revocation | Operator-initiated via apadmin; closes the key's active SSH connections and refuses its next handshake |
| Transport encryption | SSH protocol (Ed25519 host keys) |

### SSH Audit Logging

SSH connections are logged for audit purposes: every one an enrolled key opens,
and `enroll` connections up to a rate limit:

```json
{"timestamp":"2026-01-18T10:30:00Z","event":"SESSION_CONNECTED","principal":"client:SHA256:Vb3x...","requester_principal":"client:SHA256:Vb3x...","transport":"ssh","outcome":"connected","remote_addr":"192.168.1.5:54321","reason":"ssh","ssh_fingerprint":"SHA256:Vb3x..."}
{"timestamp":"2026-01-18T11:45:00Z","event":"SESSION_DISCONNECTED","principal":"client:SHA256:Vb3x...","requester_principal":"client:SHA256:Vb3x...","transport":"ssh","outcome":"disconnected","remote_addr":"192.168.1.5:54321","reason":"ssh","ssh_fingerprint":"SHA256:Vb3x..."}
```

Logged information:
- Remote IP address and port, with `transport: "ssh"`
- Connect/disconnect events, in pairs. An `enroll` connection beyond the rate
  limit writes neither (see [Audit Logger](#audit-logger), "Denial behavior")
- `reason`: `ssh` for a connection an enrolled key opened, `ssh-enroll` for
  an `enroll` connection. Anyone who can reach the SSH port can open an
  `enroll` connection, so an `ssh-enroll` entry identifies no authenticated
  client and leaves `principal` and `requester_principal` empty
- `ssh_fingerprint`: the SHA256 fingerprint of the client key that opened the
  connection, the same form `client:<fingerprint>` and `agent:<fingerprint>`
  principals and the enrollment and revocation events use. Enrolled
  connections carry their role's principal, `client:<fingerprint>` or
  `agent:<fingerprint>`, in `principal` and `requester_principal`, and the
  role in `role`; `enroll` connections record only `ssh_fingerprint` and
  omit the principal fields (`CLIENT_ENROLLMENT_REQUESTED` still names the
  key's principal for the role it asks for when a new request is queued)

**Note:** The SSH username is the fixed non-secret value `aplane`. The SSH auth-log
callback records only remote address, authentication method, and outcome; it
does not log the username, interactive responses, or authentication errors.

### SSH Configuration Reference

Server SSH settings live under `endpoint.ssh:`. If the block or individual
fields are omitted, apsigner fills in defaults and still starts the SSH server.

| Option                        | Default             | Description                                |
|-------------------------------|---------------------|--------------------------------------------|
| `endpoint.signer_port`        | `11270`             | Loopback REST API port behind the endpoint |
| `endpoint.ssh.listen_address` | `127.0.0.1`         | SSH listener bind address                  |
| `endpoint.ssh.port`           | `1127`              | SSH listener port                          |
| `endpoint.ssh.host_key_path`  | `.ssh/ssh_host_key` | Server host key (auto-generated if missing)|

The enrolled-client registry is not configurable: it is always
`identities/default/.ssh/authorized_keys` inside the product store, and the
daemon is its only writer.

**Example config.yaml with SSH:**
```yaml
endpoint:
  signer_port: 11270
  ssh:
    listen_address: 127.0.0.1
    port: 1127
```

**Important distinction:**
- SSH tunnel provides **transport security** and **client authentication**
- HTTP requests carry no credential; the HTTP server authenticates each request
  by the identity of the API connection it arrived on
- Authorization is still evaluated per request, against the explicit action
  allowlist of the connection's role

### SSH Server Limits and Lifecycle

The SSH server allows at most 64 concurrent pending handshakes and closes
excess arrivals; one remote address may hold at most 8 of them. Authentication
has a 60-second socket deadline, cleared after successful authentication.
Accepted sockets are tracked before authentication so shutdown also closes
stalled handshakes.

Established enrolled-client connections are capped separately: at most 8
concurrent authenticated connections per enrolled key fingerprint and at most
64 authenticated connections in total across all enrolled keys. Connections
beyond either cap are closed after authentication without registering the
session: the server logs the refusal and sends a `connection-limit@aplane`
global request before closing so clients can report the reason instead of
seeing only `EOF`. Enrollment connections have their own separate cap (at most
8 concurrent `enroll` connections) so unauthenticated enrollment traffic cannot
consume enrolled-client slots.

Each authenticated SSH connection may keep at most 16 concurrent `direct-tcpip`
API channels open. This is a hard limit on concurrent in-flight HTTP requests
(plus open idle keep-alive channels) per connection: a 17th concurrent channel
is rejected immediately with SSH `ResourceShortage` (`too many open channels`)
before a channel handler or API handoff is started, with no server-side
queueing, and the slot is freed when the channel closes. (`apshell` and the Go,
Python, and TypeScript SDKs each pool at most 2 idle HTTP/1.1 keep-alive
channels per tunnel, and `apshell` and cosigned submission stay well below 16
concurrent requests; 16 holds a single connection to at most a quarter of the
daemon's 64 HTTP connection slots, while one enrolled key with 8 connections
may hold up to 128 channels across them, bounded in memory and file descriptors
and capped at 64 concurrent HTTP handlers by the daemon.)

Client TCP dialing and SSH authentication share one setup timeout (60 seconds
by default). Setup cancellation closes the socket to interrupt blocked I/O.
Successful connections detach from that setup timeout; their established
connection lifecycle remains separately owned.
The setup timeout also covers interactive first-use host-key approval, giving
the operator time to compare the displayed fingerprint.

SSH server callbacks are startup-only. Key checking, key enrollment,
operator checks, enrollment approval and audit, session notifications, and the
API channel handoff must be configured before `Start`; setters fail fast after
the server has started.

### Client Enrollment via SSH

A key that is not yet enrolled asks the node to enroll it, in a role: the
`enroll` command asks for the client role (apshell's `enroll`), and
`enroll-agent` for the agent role. The request is queued for the operator and
answered at once; the key learns the outcome by connecting. Together with
operator import of a client's public key (below), this is the whole
bootstrap.

The client side is `sshtunnel.Client.RequestEnrollment`, which takes the role
to ask for and sends that role's verb from the table the server reads the
command with (`enrollVerbs`, one verb per role), so client and server cannot
disagree on a verb. A role with no verb is refused before anything is
connected or created. apshell always asks for the client role.

```
┌──────────┐                                          ┌────────────┐
│  apshell │                                          │  apsigner  │
└────┬─────┘                                          └─────┬──────┘
     │                                                      │
     │  1. SSH connect (username=enroll,                    │
     │     any supported key)                               │
     │─────────────────────────────────────────────────────>│
     │                                                      │
     │  2. exec "enroll [<label>]" (client role) or         │
     │     "enroll-agent [<label>]" (agent role)            │
     │─────────────────────────────────────────────────────>│
     │                                                      │
     │  3. Request written to the pending queue             │
     │     (identities/default/.ssh/pending_enrollments.json)│
     │     reply "pending <fingerprint>", exit 0            │
     │<─────────────────────────────────────────────────────│
     │                                                      │
     │  4. Operator (apadmin) sees the request: at once if  │
     │     connected, otherwise at the next login or in     │
     │     the Enrolled Clients screen                      │
     │                                                      │
     │  5. Operator approves in the role asked: key written │
     │     to that role's registry, request removed from    │
     │     the queue; or rejects: request removed           │
     │                                                      │
     │  6. Client connects as "aplane" with the same key    │
     │     (refused until the approval)                     │
     │                                                      │
```

**Key points:**
- Enrollment requires operator approval (human in the loop), but the client
  does not wait for it: the request is persisted and the operator answers it
  whenever convenient, from the live popup, the Enrolled Clients screen, or
  `apadmin clients approve`
- The SSH public key identifies the requesting client; the label is display
  information the client asked for, never authority. The operator may
  replace it when approving
- The operator still recognises who asks by the label, and a key that asks
  again may change it, so an approval of either role names the label it was
  shown and is refused with `enrollment_label_changed` unless the request
  carries it at that moment, whether or not the operator replaces it. The
  refusal reports the request as it waits, to decide again. It is compared
  where the key is enrolled, whatever admin client or transport the
  approval came through. The request's address and time, which every repeat
  changes, are not bound
- The role is what the key asked for, and the operator approves that role
  by name: an approval naming another role is refused, so an approval made
  against a request that has since been replaced by one for another role is
  never applied to it. A key holds one role at a time: a key another role's
  registry holds is refused until the operator revokes it, and a key whose
  request for one role waits cannot ask for another until that request is
  answered or lapses
- While the signer is unlocked, a request shows how many aplane keys on the
  node the key generated in the role it asks for (`generated_by`), so an
  operator approving a returning key sees what it made before; for an
  agent, these are the keys its approval gives, listed below
- Approving an agent enrolls it under the `agent_changes` mode, which decides
  whether its changes wait for the operator's review, and gives it management
  of every aplane key on the node that records it as the generator. The
  approval is bound to what the operator saw: an agent's request lists those
  keys, none included, and the mode with their delegation digest, and its
  approval must send that digest back. Under the store mutation lock, before
  it writes anything, the server reads the generation the store root selects
  and refuses any other digest with `enrollment_delegation_mismatch`,
  reporting what the approval gives now; a key generated or restored, or the
  mode changed, after the listing therefore needs a fresh confirmation. The
  enrolled agent's management is read from the published key index, so while
  that index lists other keys than the store (after a failed reload) the
  approval is refused with `key_index_stale` and gives neither. An agent that
  no key records still has a digest, over the mode and an empty key list, so
  its approval is refused too if the mode changed since the listing, either
  way; a switch to `direct` would otherwise let changes from an agent the
  operator approved under `review` apply without review. In the same hold
  an agent's approval is refused while the mode in effect is not saved
  (`agent_changes_unsaved`): a restart would load the saved mode, under
  which no approval was confirmed, so the operator saves the setting first.
  A client's approval gives nothing, needs no digest, and is not refused
  for the mode. A restore or rollback that gives keys to enrolled agents
  is refused the same way, after its digest check
  ([ARCH_STORE.md](ARCH_STORE.md#restore-delegation)). An agent's approval is refused while the
  signer is locked or in recovery, since its keys cannot then be read; a
  client's is not
- The reply names the fingerprint of the key the server recorded; the client
  checks it against the key it authenticated with. `enrolled <fingerprint>`
  (exit 0) is answered instead when the key is already in the registry
- Key enrollment is product-scoped under `identities/default/.ssh/`:
  `authorized_keys` for clients and `agent_keys` for agents; the queue sits
  beside them in `pending_enrollments.json`, and all three are written only
  by the daemon
- Audit: `CLIENT_ENROLLMENT_REQUESTED` when a new request is queued,
  `CLIENT_ENROLLED` or `CLIENT_ENROLLMENT_REJECTED` with the admin session's
  attribution when the operator answers; each names the role in `role`
- Refusals are reported as `ERROR: ...` lines on the session's standard
  output, as every reply is (nothing is written to stderr), with exit status 1:
  `enrollment queue is full; ask the operator to clear it and try again`,
  `a request for another role is waiting for this key; ask the operator to
  reject it, or wait for it to lapse`, `this key is enrolled in another role;
  ask the operator to revoke it first`, or `failed to record enrollment
  request` when the queue cannot be written
- apapprover answers client requests only. It shows an agent's request as a
  line saying it waits in apadmin, where the operator sees the role and the
  key's generated count
- Nothing is stored on the client: its key is its credential, and the node
  records the request and then the enrollment. A rejected or lapsed request
  is simply gone; the client's next `connect` is refused and it may request
  again

**Protocol steps:**

1. client connects as `enroll` with any supported key
2. server rejects every other username before SSH auth succeeds
3. the exec request `enroll`, `enroll <label>`, `enroll-agent` or
   `enroll-agent <label>` is accepted on that connection, the verb naming
   the role, and any other command is refused: the exec request is
   answered false and `ERROR: unknown command` is written, with no exit
   status. The label is optional; a label given must be, once trimmed, 1 to
   64 bytes of printable ASCII, 0x20 to 0x7E (`termsafe.PrintableASCII`).
   An unenrolled client chooses this text and the operator reads it on an
   approval screen, so its width has to be exact on every terminal, which
   only ASCII is. A request with any other label, whitespace alone included,
   is answered
   `ERROR: enrollment label must be printable ASCII text of 1 to 64 bytes`
   with exit 1, and nothing is queued; `apshell enroll --label` refuses it the
   same way before it sends it. The same rule holds for a label an admin
   session gives (`approve_enrollment`, `import_client_key`). Every screen
   shows a label as an ASCII Go string literal, so one stored or queued
   before the rule shows its other characters as `\u` escapes
4. a key the asked role's registry already holds is answered
   `enrolled <fingerprint>` with exit 0 and nothing is queued; like every
   success answer read from a registry, it is given only once that registry
   is durable (a registry left by an earlier failed write is re-published
   first, and the request fails with `ERROR: failed to record enrollment
   request` if that fails). A key another role's registry holds, or whose
   waiting request asks for another role, is refused (above) and nothing is
   queued
5. otherwise the server records the request (public key, role, label,
   remote address, time) in `identities/default/.ssh/pending_enrollments.json`,
   written atomically and durably like the registry, and under the same
   rule for a write that fails after its rename: a request the file then
   holds is a queued request for the operator (audited, announced) and the
   queue is re-published before its next write, but the client is answered
   `ERROR: enrollment request recorded but not yet durable; retry the
   request`, exit 1, so it retries and is answered `pending` only once the
   queue is durable (the retry refreshes the entry and is not audited or
   announced again); a new request is audited as
   `CLIENT_ENROLLMENT_REQUESTED` and announced to a connected admin session
   as `client_enrollment_request`; a repeat for a waiting key refreshes its
   entry. Refusals are `ERROR: enrollment queue is full; ask the operator to
   clear it and try again` and `ERROR: failed to record enrollment request`,
   exit 1
6. server replies `pending <fingerprint>` with exit 0; the client checks the
   fingerprint against the key it authenticated with and disconnects. Nothing
   is stored on the client
7. later, an admin session approves (`approve_enrollment`, which names the
   role and is refused with `invalid_request` unless it is the request's,
   names the label the operator was shown and is refused with
   `enrollment_label_changed` unless it is the request's,
   and for an agent carries the delegation digest of the keys it gives,
   refused with `enrollment_delegation_mismatch` unless it is theirs:
   the key and label are added to that role's registry under the
   publication rule, the entry is removed, `CLIENT_ENROLLED` is audited) or
   rejects (`reject_enrollment`:
   the entry is removed, `CLIENT_ENROLLMENT_REJECTED` is audited). The audit
   event follows the change that took effect, not the command's outcome: a
   key that entered the live registry is audited as enrolled even when the
   approval then reports a durability failure or could not clear the entry
   (a repeat approval clears it without a second `CLIENT_ENROLLED`; rejecting
   such a request is refused so the queue and the registry never disagree
   about the key), and a request dropped by a write that is not yet durable
   is audited as rejected. Labels written by the admin protocol follow the
   same rule as client-supplied ones: printable ASCII text of 1 to 64 bytes
   once trimmed. An import with no label given takes the key line's comment
   when it meets the rule and enrolls the key without a label, saying so,
   when it does not. Every
   waiting request is announced again when an admin session authenticates
8. the client learns the outcome by connecting: an enrolled key is accepted,
   anything else is refused at the handshake

**One role per key.** No key is in two registries. A publish that adds a
key to one role's registry, an approval or an import, first makes every other
registry durable and then refuses a key another registry holds. Making the
others durable first matters after a revocation from another role that
applied but did not sync: a crash could bring that key back there, and the
restart, which refuses registries that share a key, would not serve. A
revocation adds no key and so waits on no other registry. This and the
publication rule are machine-checked in
[`formal/enrollment_queue.tla`](formal/enrollment_queue.tla) (EQ7, EQ8).

**Pre-enrollment.** The operator can also enroll a client key without a
request from the client: the Enrolled Clients screen's import form and
`apadmin clients import <public-key-file|-> [--label <text>]` take one
OpenSSH public-key line (its comment is the label unless one is given). The
operator must verify the key's fingerprint with the client's owner through a
channel they trust; the public key itself is not secret. A waiting request
for the same key, for either role, is cleared by the import. Agents have no
import: an agent key is enrolled only by approving its `enroll-agent`
request.

During enrollment, apshell displays the complete SHA256 fingerprint
of the key that signed SSH authentication, including agent-selected keys.
The admin enrollment request already carries that fingerprint; this adds no wire
field. It identifies the requesting client key, not an individual request,
the server host key, or a Witness Key ID.

The admin protocol message is `import_client_key` (one OpenSSH
public-key line; its comment is the label unless one is given). Imports reject
authorized_keys options, including reserved `aplane-` options, and trailing key
lines with `invalid_request`; unsupported restrictions are never silently
discarded. The key type check is the same as for `enroll`, the
write follows the publication rule and the one-role rule, a waiting request
for the same key is cleared, and `CLIENT_ENROLLED` is audited with an empty
remote address and the client role.

The publication rule both files follow (a write that fails after its rename
is applied and audited but not acknowledged to the client until a sync
succeeds, and a crash can only take back what was never acknowledged) is
modeled in [`formal/enrollment_queue.tla`](formal/enrollment_queue.tla); see
[FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md](FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md).

**Queue file.** The queue is loaded once at startup, like the registry, and a
queue file the daemon cannot read completely refuses to serve. Waiting requests
survive a daemon restart.
The queue document has `schema_version: 2` and a `requests` array. Each request
stores `public_key` (an OpenSSH line), `role` (`client` or `agent`), optional
`label` and `remote_addr`, and `requested_at` (a JSON timestamp). The parser and publication owner is
`internal/signerapp/enrollqueue`; the product runtime serializes queue and
registry mutations under the same lock.

**Limits.** `enroll` accepts any supported client key, so the
flow is reachable without credentials, and the queue it writes to is bounded:
- One queue entry per key: a repeated request for the same role refreshes
  the entry's timestamp, remote address, and label (when given) rather than
  adding one, and does not count against the cap; a request for another role
  is refused while the entry waits
- At most 16 keys may be waiting (`enrollqueue.MaxPending`); a further key is
  refused with `enrollment queue is full` until the operator approves or
  rejects an entry
- An entry lapses after 7 days (`enrollqueue.TTL`); the client requests again
- Each `enroll` connection may make one enrollment request, and the
  connection closes when that request ends, whatever the outcome
- An `enroll` connection that has not started enrollment within 30
  seconds is closed
- At most 8 `enroll` connections are open at once
- The client key must be Ed25519, ECDSA (P-256/384/521), or a
  hardware-backed `sk-` Ed25519/ECDSA key. This applies to every SSH client,
  not only `enroll`: the server's public-key algorithm list refuses
  other keys (RSA, DSA, certificates) before the key is parsed or any
  signature is verified. RSA is excluded because its verification cost grows
  with a modulus size the client chooses, and a key refused only in the
  public-key callback is still verified when the client sends a signed
  request without a preliminary query
- Independent of the username, one remote IP may hold at most 8 of the 64
  pending SSH handshake slots, so a single host cannot keep every slot busy
  for the 60-second handshake timeout
- The server sends each SSH client a keepalive every 15 seconds and closes a
  connection that does not reply within 30 seconds, so a client that keeps
  TCP open but stops answering does not hold its connection indefinitely.
  The client does the same in the other direction: a node that stops
  answering (a network partition, a suspended VM) is reported disconnected
  within about 45 seconds, not when TCP gives up
- Each `enroll` connection may have at most 2 open session channels;
  further channels are rejected before they are accepted
- A client must accept the enrollment response within 10 seconds; a client
  that stops reading (for example by advertising a zero receive window) is
  disconnected
- Enrollment never holds up signing: a request is answered without waiting
  for the operator, so the approval coordinator's single delivery turn is
  used by signing requests only. An enrollment request pops up in apadmin
  when an operator is connected, but the signer does not wait on it
- Client-supplied text (for example an unknown exec command) is quoted and
  truncated before it is logged, so it cannot inject terminal escapes into an
  operator console

### Client Key Deletion

A client may delete a key only over the SSH connection it generated it on. Each
connection has a set of the keys generated over it (`auth.SessionKeys`), beside
its revocation flag and carried to every request the same way. The set is in
memory alone, and it ends with the connection: after a reconnection or a signer
restart, the operator deletes those keys.

The set names the key, not only its address. A key with random material of its
own is one no other connection can make, so its address names it. A generic
LogicSig's address follows from its parameters: once the operator deletes it,
another connection can make it again. For one of those the set also holds a
digest of the encrypted file as this connection wrote it, which differs on every
write because each has a fresh nonce. A file written again is refused, even where
it holds the same key: after a restore of the key, a restore rollback, or a
passphrase change, only the operator can delete a generic LogicSig made before
it. A new generation copies the files as they are and changes nothing.

`keyadmin.Service.DeleteSessionKey`, the HTTP route's entry, checks under one
hold of the store mutation lock that the request is admitted, the key is held,
the key is in the connection's set and the store records this client as its
`generated_by` (a key the operator deleted and imported again is not the
client's), a generic LogicSig's file is the one the connection wrote, the key has
no policy document or source token file of its own, and
the deleted archive keeps its reserve for the operator. Generation records the
key, and policy applies, token writes, restores and imports commit, under the
same lock, so nothing lands between the checks and the deletion. The
administrator's `DeleteKey` is a separate entry: a request that lost its identity
or its set is refused, never taken for the administrator's.

**Limits.** A session is as long as the connection, so a client that stays
connected for weeks can delete everything it generated in those weeks. A key that
follows the node default may still matter: it can be another account's authorizer,
or the witness of a cosigned account. The signer reads no chain and refuses
neither. The key is archived, but no command takes it back out of the archive.

### Client Key Revocation

The operator revokes an enrolled key, client or agent, from the apadmin TUI
Enrolled Clients screen (opened with `c` from the key list) or with
`apadmin clients revoke`. The screen lists every enrolled key under a heading
for its role, with its fingerprint, label, key type, and whether it is
connected right now, and offers per-key revocation or, as the emergency
lever, revocation of every key of every role.

```
┌──────────┐      ┌──────────┐                     ┌────────────┐
│ apadmin  │      │  apshell │                     │  apsigner  │
└────┬─────┘      └────┬─────┘                     └─────┬──────┘
     │                  │                                 │
     │  1. Operator revokes key SHA256:...                │
     │───────────────────────────────────────────────────>│
     │                  │                                 │
     │                  │  2. Server removes the key from │
     │                  │     its role's registry         │
     │                  │     (validated, atomically      │
     │                  │     published), then flags the  │
     │                  │     key's connections           │
     │                  │                                 │
     │                  │  3. Server sends key-revoked@   │
     │                  │     aplane and closes the key's │
     │                  │     SSH connections             │
     │                  │<────────────── [disconnected] ──│
     │                  │                                 │
     │                  │  4. Client must request-        │
     │                  │     enrollment again; the       │
     │                  │     operator approves it later  │
     │                  │                                 │
```

**What happens on revocation** (`revoke_enrolled_key`, `revoke_all_enrolled_keys`):
1. The registry that holds the key is rewritten without it, under the
   publication rule (validate the full candidate, write atomically, install
   under one lock); revoke-all empties every role's registry
2. Under the store mutation lock, the revocation flag of every SSH
   connection authenticated with that key is set (revoke-all: every
   connection). The flag is never cleared
3. Every such connection then receives the `key-revoked@aplane` global
   request and is closed; the result reports how many connections were
   closed
4. A handshake that completed against the previous registry is re-checked
   against the installed one, in the role it was bound to, and refused
5. The `CLIENT_KEY_REVOKED` audit entry records the fingerprint, role,
   label, and closed-connection count with the admin session's attribution;
   revoke-all writes one entry per key with no count

A request already on a revoked connection meets the flag twice: the
authenticator refuses a flagged connection, or one whose key its role's
registry no longer holds, when the request arrives; and a store mutation
(generation, deletion) checks the flag again under the store mutation lock
before it changes anything (`keyadmin.Service.lockAdmittedMutation`). A
mutation admitted before the flag was set commits before the revocation is
answered; one after it is refused with HTTP 401 `unauthorized`, even if the
key has been enrolled again since, because the flag belongs to the
connection, not the key. A request can outlive its connection, since its
handler runs on after the client goes, so the server sets a connection's
flag as it stops tracking it: a mutation still in flight on a connection
that has gone is refused at admission, revoked or not, rather than escape a
later revocation's pass. A read authenticated just before the flag was set
may still complete. The handshake re-check, the publish before the flag
pass and the admission under the lock are machine-checked in
[`formal/connection_revocation.tla`](formal/connection_revocation.tla); see
[FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md](FORMAL_TLA_CONNECTION_REVOCATION_MODEL.md).

`sshtunnel.Server.RevokeConnectionsForFingerprint(fingerprint)` and
`RevokeAllConnections()` set the flags; `CloseConnectionsForFingerprint(fingerprint, reason)`
and `CloseAllClientConnections(reason)` close connections by key.

**Client re-authorization:**
- The client must run `enroll` again (same flow as initial enrollment), or the operator re-imports its public key; an agent runs `enroll-agent` again. A revoked key may ask for either role
- The operator approves the new request from the apadmin TUI or `apadmin clients approve`, at any later time
- If a client runs `enroll` while still connected to that node, the session is disconnected first
- Once re-enrolled, the client can `connect` normally with the same key

**Use cases:**
- Compromised or lost client machine
- Decommissioning a device
- Revoking every client at once after an incident, then selectively re-approving only trusted clients

### Uniform SSH Tunneling

All apshell connections to the signer use SSH tunneling, regardless of whether the signer is on localhost or a remote host. This provides uniform per-client identity via SSH public keys.

```
┌──────────┐                                          ┌────────────┐
│  apshell │◄═══════ SSH Tunnel (encrypted) ═════════►│  apsigner  │
│          │ in-process ── direct-tcpip channels ────►│ API conns  │
└──────────┘                                          └────────────┘
     │
     └── HTTP through the tunnel; each request attributed to the connection's key
```

**Why uniform SSH:**
- Every client has a unique SSH key identity, even on localhost
- The signer distinguishes clients by key for authentication, audit, and revocation
- Consistent security model regardless of network topology

**Connection properties:**
- SSH provides transport encryption and client authentication
- Host key verification prevents MITM (TOFU via known_hosts)
- No port is opened on the client machine: the signer client opens a
  channel for each HTTP connection from inside apshell, so no other process
  can use apshell's connection. A process that can read the identity file
  can still open a connection of its own with that key; the identity file's
  permissions guard that
- Authorization is evaluated per HTTP request against the client role

**Configuration:**
- Client connection profiles live in `$APCLIENT_DATA/endpoints.yaml`
- An endpoint URL is `ssh://host[:port]`; a node is reachable only this way
- Endpoint records carry the SSH identity file and `known_hosts` path;
  relative paths resolve against the client data directory
- Server SSH listener settings live in signer `config.yaml` under
  `endpoint.ssh:`
- `enroll [--endpoint <alias>] [--label <text>]` uses the same
  endpoint record to reach the node it enrolls with

**Bootstrap requirement:**
Non-interactive modes (scripts, the JS runner, MCP) reject unknown SSH hosts: the host key must already be in `known_hosts`, put there by an interactive `apshell` (`connect` or `enroll`), which prompts for TOFU host key approval and saves it. A script alone may instead be given fingerprints with `apshell -script FILE -trust-host-key SHA256:...` (repeatable): a host key not yet known is trusted and pinned only if its fingerprint is one listed, and refused otherwise, so there is no trust on first use. The fingerprints come from the nodes' operators (apadmin's Settings shows "SSH host key", and `apadmin settings show` prints it); the refusal shows the one presented, for comparison, never as a flag to paste. A listed fingerprint is not bound to a host, so any listed key is accepted for any host the script contacts. The flag is a usage error in any other mode. Once a key is pinned, scripts and automation connect without prompts.

The `enroll` flow (or an operator import of the public key) is the only bootstrap path: one operator decision enrolls the client's key, and that key is the client's whole credential. This is a single trust decision that fully onboards the client; the client does not wait for it, and connects once it has been made.

## Authorization

This section defines APlane's product authorization model: the reserved admin
principal, explicit allowed actions, resources, and the enforcement points that
protect signer operations.

Product-store model: see [ARCH_OVERVIEW.md](ARCH_OVERVIEW.md) (Fixed Product Store and Runtime). The
product surface exposes one reserved administrator principal and no mutable
principal, group, grant, or runtime-selection management.

### Purpose

Authorization answers this question:

```text
May this principal perform this action on this resource?
```

It is separate from:

- **Authentication:** Which credential was presented, and did it verify?
- **Product-store ownership:** Which process owns keys, config, the enrolled
  client registry, runtime state, and approval state?
- **Signing policy:** Is a specific transaction safe enough to sign?
- **Encryption and key handling:** How passphrases, term keys, and key files
  are protected.

For wire and storage compatibility contracts, see
[ARCH_CONTRACTS.md](ARCH_CONTRACTS.md).

### Core Concepts

#### Credential

A credential is proof presented at an authentication boundary.

Credential types include:

- an enrolled client SSH key, presented at the SSH handshake; the HTTP API is
  reachable only through that tunnel, and each request is attributed to the
  key that authenticated its connection
- admin passphrase over local IPC

Credentials authenticate access. They are not themselves the authorization
subject.

#### Principal

A principal is the actor used for authorization decisions.

The admin passphrase authenticates the reserved system principal:

```text
system:product-admin
```

An enrolled key authenticates a principal named by its role and the key's
SHA256 fingerprint, with the role of the registry that holds it:

```text
client:SHA256:<fingerprint>   (authorized_keys, role client)
agent:SHA256:<fingerprint>    (agent_keys, role agent)
```

The role table (`internal/auth/roles.go`) lists each role with its principal
prefix; a further role is a row there and one in each table keyed by role:
the registries, the enroll verbs and the authorizer's allowlists.

An agent is a delegate acting for the node's operator. Its authority is
delegated and bounded: it reads public inventory, generates keys under the
agent rules and files changes. Every change it files waits for the operator's
review, unless the operator sets the node's `agent_changes` to `direct`. It
never signs or administers. A person or a program may hold the role;
`apdeploy` is the client built for it.

`default` is not a principal. It names the product signing store directory in
durable paths.

#### Product Store and Target Attribution

The one product store owns signer state:

- encrypted key files
- keystore metadata
- product runtime config
- enrolled-key registries, one per role (`.ssh/authorized_keys` for
  clients, `.ssh/agent_keys` for agents)
- pending enrollment queue (`.ssh/pending_enrollments.json`)
- approval coordinator
- runtime lock/unlock state
- watcher and reload ownership

Its durable namespace is `identities/default/`. The directory name is not an
authorization principal or request value.

#### Action

An action is a stable operation name used for authorization checks and audit.

Examples:

```text
sign.request
keys.generate
policy.update
clients.revoke
```

#### Resource

`auth.Resource` describes the concrete thing being accessed:

```go
type Resource struct {
    Type string
    ID   string
}
```

Conventions:

- `Type` is the resource family, such as `key`, `keys`, `policy`,
  `transaction`, or `client`.
- `ID` is the concrete resource identifier when one exists, such as a key
  address, request ID, or template key type.

### Product Authorization

The product mode is:

```text
mode: product_single
admin principal: system:product-admin
enrolled-key principals: client:<fingerprint> (role client),
                         agent:<fingerprint> (role agent)
authorization source: closed action allowlists (product admin, one per role)
identity/principal/group/grant management: no mutable management graph
enrollment UI: pending/enrolled lists by role, approve, reject, import
               (clients), revoke
```

The authorization path is:

```text
credential
  -> authenticated product session or tunneled API connection
  -> system:product-admin, or <role>:<fingerprint> with the role of the
     registry that holds the key
  -> explicit ProductAllowedActions, ClientAllowedActions or
     AgentAllowedActions membership (resource type and ID are recorded for
     attribution only)
```

Important implications:

- Logging in with `apadmin` authenticates against the product store, and the admin
  session authorizes as `system:product-admin`.
- A tunneled HTTP request authorizes as the principal of its connection,
  whose role the registry holding its key assigned at the handshake; the
  authorizer grants nothing unless the principal's prefix and the assigned
  role agree. `ClientAllowedActions` (`internal/authz`) grants only what the
  authenticated HTTP routes expose: `identity.view`, `sign.request` (which
  also covers `/sign/rotating/prepare` and `/sign/rotating/sign`),
  `sign.component`, `sign.assemble`, `keys.view`, `keys.generate`,
  `keys.delete`, and `keytypes.view`. Clients never receive administrative
  actions, and `keys.delete` reaches only the keys a client's
  own connection generated ([Client Key Deletion](#client-key-deletion)).
  A client sees a rotating account's stage recovery in `/status` but cannot
  start or cancel one: `keys.recover` is the operator's.
- `AgentAllowedActions` grants `identity.view`, `keys.view`,
  `keytypes.view`, `cosigners.view`, `keys.generate`, `keys.compare`,
  `policy.view` and `changes.propose`: an
  agent reads public inventory, the cosigner references by name included
  (`/cosigners`, which a client is refused; a client still sees Witness Key
  IDs among a cosigned key type's `/keytypes` choices), generates aplane
  keys, recorded as its own (`generated_by`), compares a key it generated
  with a generation request (`/admin/generate/compare`, which a client is
  refused; the answer names facts, never the key's values, though it tells
  the agent whether each value its own key records, a rekey-to list's
  entries as one list included, equals the request's, and any other key is
  refused before the request is prepared), and reads policy: the node's
  policy context, the default, and the governing document of each key it
  generated (`/policy/...`), observes assets the ASA set could add
  (`/assets/lookup`), and reads who authorizes accounts, naming a key it
  generated, which admits it but does not scope the accounts: an
  authorizer is public chain data (`/accounts/authorizers`, up to 16
  accounts, no balance). The two chain reads share a budget of 20 a minute
  per principal, an asset lookup counting one and an authorizer read one
  for each account, since each may read the network. A key read or an authorizer read checks the
  key's recorded `generated_by` against the agent's principal
  (`internal/signerapp/rest`, `policy.go`); a client holds no
  `policy.view` over HTTP. It proposes policy changes for the
  default and the keys it generated, assets for the ASA set, and, on a
  signer node, cosigner references (`/changes`), which under
  `agent_changes: review` take effect only when the operator approves them
  over the admin protocol (`approve_change`, which for a reference also
  takes `cosigners.manage`), and under `direct` when the agent files them,
  the filing standing in for the approval; filing admits the connection under the store
  mutation lock, so a revocation's flags and its retirement of the agent's
  pending changes land under the same hold, and a change never outlives
  its agent's enrollment (see the agent change review messages in
  [ARCH_ADMIN.md](ARCH_ADMIN.md)).
  An agent never signs, deletes, starts a recovery, decides another's
  change or any enrollment, or administers; under `direct` its filing is
  the approval of its own change, and nothing more. Every other route
  answers an agent 403.
- An agent's generation and its preparation follow the agent rules
  (`internal/signerapp/keyadmin`, `agent.go`), read from the role the
  trusted authentication path assigned, not from the transport: it gives a
  label, and it names a cosigner only by the Witness Key ID of a reference
  on the node, never by a public key or a reference name. Under
  the mutation lock the ID resolves to the reference, and the account
  resolution chose must embed that reference's key and type and no other
  cosigner, whatever the provider did with the parameters. A cosigner named
  on a key type that takes none is refused, not ignored, and an agent is not
  told which reference files are not valid. Under `agent_changes: review` a
  reference enters the node only by the operator's import or approval, so
  the operator's reference review covers every cosigner an agent's account
  embeds. Under `direct` an agent's reference change is imported by its
  filing, with no review, and the agent can then generate an account naming
  that Witness Key ID; the reference stays after a switch back to `review`.
  The switch to `direct` delegates cosigner references, as its confirmation
  says.
- A restore or rollback gives an enrolled agent a key only with the
  operator's confirmation: one that writes a credential recording an
  enrolled agent, over none recording it, needs the delegation digest of
  what it gives, which covers those keys and the `agent_changes` mode; a
  restore takes it from its preview, a rollback from its own refusal.
  Keys that come to record an agent while it is not enrolled need no
  restore digest; its enrollment approval gives them, and is bound to them
  in turn: its request lists them with the `agent_changes` mode and their
  delegation digest, and the approval is refused unless it sends that
  digest, which the server checks against the generation the store root
  selects, under the store mutation lock
  ([ARCH_STORE.md](ARCH_STORE.md#restore-delegation)). `agent_changes`
  (`review` by default, or `direct`) says how a change an agent files takes
  effect; switching to `direct` is a permissive setting change, audited
  before it is saved and in effect only once saved, and apadmin shows the
  enrolled agents and the keys following the node default before it sends
  it. Under `direct` the agent's filing is the approval: the filing reads
  the mode under the store mutation lock, which every `agent_changes`
  update takes, in the same hold that admits the agent, judges the change
  and reserves it, so a change applies without review only under a mode
  the operator set and saved, and an asset filing, which reads the network
  between two holds, is refused if the mode differs between them. The
  decider recorded is the connection's principal, the filer; the change's
  audit events name it (`approver_principal`) and the mode
  (`agent_changes`). A direct filing is not authorized for a reference's
  `cosigners.manage`, which the operator's approval of a reference change
  asks: the switch to `direct` delegates cosigner references, as its
  confirmation says. Each policy or asset change applied this way copies
  the store into a new generation, so each agent may file at most 60 an
  hour, counted in the daemon's memory, a restart resetting it: a resource
  limit beside the change-write budget, not a limit on its authority.
- A known action is not automatically allowed. It must also appear in the
  explicit allowlist for that principal kind.

### Authorization Flow

#### HTTP

HTTP requests are authenticated by their connection, then authorized:

```text
SSH handshake with enrolled key
  -> direct-tcpip channel handed off as an API connection (sshtunnel.APIConn)
  -> auth.ConnIdentity{KeyFingerprint, Role, Revocation, SessionKeys}
     attached to the connection context
  -> productAuthenticator looks the fingerprint up in the registry of the
     connection's role and refuses a flagged connection
  -> <role>:<fingerprint> (role client or agent)
  -> ProductAuthorizer (ClientAllowedActions or AgentAllowedActions)
  -> process-owned product runtime
  -> handler
```

A request carries no credential: nothing in it can supply or override the
connection identity. The loopback REST listener attaches no identity, so on it
only `/health` answers and every other route fails authentication with `401`.
Authentication and authorization never select a runtime or store.

#### Admin IPC

Local admin sessions use the product passphrase and bind to the product runtime:

```text
admin auth message
  -> passphrase verification
  -> system:product-admin principal
  -> default runtime binding
  -> ProductAuthorizer
  -> admin operation
```

Membership in the operating-system `aplane` group grants only the ability to
traverse `/run/apsigner` and connect to `aplane.sock`. It grants no access to
the private signer store. The admin passphrase, principal mapping, product
runtime binding, and explicit action authorization are still required after
socket connection.

Auth-time unlock is authorization-gated before the runtime is unlocked.
Explicit admin lock requests retain the stable `identity.lock` action name.
Admin disconnect cleanup applies the product runtime's `lock_on_disconnect`
setting. When the signer shuts down with an admin session open, the session's
end records its disconnect and leaves the keys to the shutdown, which ends key
uses and clears them with deadlines of its own (Shutdown Path). Local admin
idle timeout is enforced by `apadmin` as a disconnect, not by a signer-side
activity grant.

#### No Remote Admin Transport

The admin protocol is carried only over the local IPC socket. SSH carries
API port forwarding and `enroll` bootstrap. API-authenticated
connections refuse session channels; enrollment connections accept only the
enrollment exec flow, so no admin subsystem is reachable over SSH. Remote
administration means logging in to the signer host and running `apadmin`
there.

Recovery-material operations are narrower than normal admin
operations: `keys.import` is accepted only on local IPC admin sessions,
`keys.export` is accepted only on local IPC for native Ed25519 and native Falcon-1024
credentials, requires fresh passphrase verification and an unlocked healthy
store, and emits an audit event without recovery material. All other credential
classes remain non-exportable. `keys.generate` never
returns generated recovery material over the admin protocol.

### Action Vocabulary

Stable action names live in `internal/auth/authorizer.go`. A known-action guard
makes action typos such as `keys.veiw` fail before allowlist matching.

| Action | Meaning | Typical Resource | Unlock Required |
|--------|---------|------------------|-----------------|
| `identity.view` | View identity state | `identity` | No |
| `identity.unlock` | Unlock signer identity | `identity` | No |
| `identity.lock` | Lock signer identity | `identity` | No |
| `identity.backup` | Create, export/read back, and delete signer-managed encrypted backup archives for the product store | `identity`, `backup` | Yes for create/delete; export/read is available in unlocked or recovery state |
| `identity.restore` | List, import, preview, and directly restore managed credential archives, roll back the latest eligible restore, and reconcile product-store recovery state | `identity`, `backup`, `backup_upload` | Yes; recovery-mode inventory, repair, and resolution are allowed while signing remains blocked |
| `identity.passphrase` | Rotate the identity keystore passphrase | `identity` | Yes |
| `sign.request` | Request transaction signing, signing plan, or sign-request cancellation | `transaction` | Yes for signing/cancel |
| `sign.component` | Request cosigner or base authorization components over a frozen group | `transaction` | Yes |
| `sign.assemble` | Assemble verified base and cosigner component signatures into signed cosigned transactions | `transaction` | Yes |
| `sign.approve` | Approve or reject signing request | `sign_request` | No |
| `keys.view` | List keys or view key details | `keys`, `key` | Yes for key list/details |
| `keys.generate` | Generate a key | `key` | Yes |
| `keys.compare` | Over HTTP only, an agent's comparison of a key it generated with a generation request (`POST /admin/generate/compare`); it creates nothing | `key` | Yes |
| `keys.import` | Import a key | `key` | Yes |
| `keys.export` | Explicitly reveal a native key's mnemonic over local IPC | `key` | Yes |
| `keys.delete` | Delete a key, in the TUI or with `apadmin key delete`; over HTTP, only a key the same connection generated (see [Client Key Deletion](#client-key-deletion)) | `key` | Yes |
| `keys.recover` | Start or cancel a rotating account's stage recovery: a bounded search that derives stage addresses into the signer's own cache and never signs. Over IPC only, as `apadmin rotate recover`; its own action because, unlike a view of the status, a start schedules seed-derived computation | `key` | Yes to start; a cancel answers while locked |
| `cosigners.view` | List/show public cosigner references and export public witness metadata, and see the references an agent's reference change's review names; over HTTP, an agent's `GET /cosigners` | `cosigner_references`, `cosigner_reference`, `cosigner_public`, `cosigners` | No |
| `cosigners.manage` | Import or remove signer-owned public cosigner references, and, with `policy.update`, approve an agent's reference change | `cosigner_reference` | Yes |
| `generations.view` | Inspect current/retained generations, quarantine, and selected deleted-archive usage | `generations`, `deleted_archive` | No; runtime must be unlocked or authenticated recovery |
| `identity.generation.quarantine.prune` | Irreversibly delete explicitly selected non-authoritative quarantined generation publications after durable audit | `generation_quarantine` | Yes; recovery-admin state is allowed |
| `identity.generation.abandoned.discard` | Irreversibly delete explicitly selected in-place abandoned publications that reconciliation cannot safely quarantine | `generation_abandoned` | Yes; recovery-admin state is allowed |
| `identity.archive.prune` | Irreversibly delete explicitly selected canonical entries from the selected generation's deleted credential/template archive after durable intent audit | `deleted_archive` | Yes; recovery-admin state is allowed |
| `keytypes.view` | List available key types | `keytypes` | No |
| `keytypes.activate` | Activate a key type | `keytype` | Yes |
| `keytypes.deactivate` | Deactivate a key type | `keytype` | Yes |
| `templates.view` | List template library | `templates` | Yes |
| `templates.install` | Install a template | `template` | Yes |
| `templates.remove` | Remove an installed template | `template` | Yes |
| `policy.view` | View signer policy and the changes agents filed, and, with `keys.view`, inspect what the node enforces for its keys (`inspect_deployment`); over HTTP, an agent's `/policy/...` reads, `POST /assets/lookup` and `POST /accounts/authorizers` | `policy`, `asa_set`, `policy_presets`, `asset`, `account`, `change` | No |
| `policy.update` | Update signer policy, the ASA set and the policy presets, and approve or reject an agent's change; also read which sources have a source token (`source_token_list`, and the missing-token warnings of `check_policy` and `get_change_review`) | `policy`, `asa_set`, `policy_presets`, `source_tokens`, `change` | No |
| `changes.propose` | Over HTTP only, an agent's own changes: file one for review, or under `agent_changes: direct` apply it at once, list and read its own, withdraw a pending one (`/changes`) | `change` | Yes |
| `settings.view` | View admin settings | `settings` | No |
| `settings.update` | Update admin settings | `settings` | No |
| `clients.view` | List enrolled client keys and their live connections, and the enrollment requests waiting for approval; also, with `keys.view` and `policy.view`, list the agents a deployment inspection can name and inspect one's keys | `clients`, `client_enrollment` | No |
| `clients.enroll` | Approve or reject a queued client enrollment request, or import a client public key directly | `client_enrollment`, `client` | No |
| `clients.revoke` | Revoke one enrolled client key, or every key, closing its connections | `client`, `clients` | No |
| `health.get` | Reserved action name; `/health` is unauthenticated and does not call the authorizer | `system` | No |

New sensitive operations must either use an existing action with the same
meaning or define a new stable action before implementation.

### Product Action Allowlist

`ProductAllowedActions` and `ClientAllowedActions` are closed, explicit sets
populated in code. The product authorizer grants an operation only when all of
these conditions hold:

- the principal is exactly `system:product-admin`, or is a `client:` principal
  whose role is `client`;
- the action is in the closed known-action vocabulary;
- the action is independently present in the allowlist for that principal
  kind.

Callsites supply a concrete resource type and, where applicable, ID for target
attribution and audit. The current product authorizer decides on principal,
role, and action membership; it does not match resource-specific grants.

Adding a known action does not add it to the product allowlist. This preserves
a deliberate review point for new sensitive operations. There is no runtime
principal, group, grant, wildcard-target, membership, or disabled-node graph in
the single-product authorizer.

### Enforcement Points

Authorization checks must run before private-key access, mutation, approval
response handling, client enrollment or revocation, or policy/settings changes.

Enforced callsites:

- `internal/signerapp/daemon/http_runtime.go` wraps HTTP `/sign`,
  `/sign/component`, `/sign/assemble`, `/sign/rotating/prepare`, `/sign/rotating/sign`, `/sign/cancel`, `/plan`,
  `/status`, `/keys`, `/keytypes`, `/cosigners`, `/policy/context`,
  `/policy/default`, `/policy/keys/{selector}`, `/assets/lookup`,
  `/accounts/authorizers`, `/changes`, `/changes/{id}`, `/admin/generate`,
  `/admin/generate/prepare`, `/admin/generate/compare`, and `/admin/keys`
  with `requireAuth`.
- `internal/signerapp/daemon/http_auth.go` calls `Authorizer.Authorize` after
  authentication and before the handler executes.
- `internal/signerapp/adminserver/session.go` gates auth-time unlock through
  `authorizeIdentity`.
- `internal/signerapp/adminserver/handlers.go` gates admin `unlock`, key
  list/details/generate/import/export/delete, key type list/activate/deactivate,
  template list/install/remove, policy view/update, settings view/update,
  signer-managed backup creation/list, credential restore preview/apply,
  restore rollback/reconciliation,
  passphrase rotation, signing approval response, queued-enrollment
  approve/reject, public client-key import, pending/enrolled-key listing,
  key revocation, cosigner-reference view/manage,
  generation inspection, quarantine prune, abandoned-generation discard, and
  deleted-archive prune through `s.authorize`. `lock_identity` is gated with
  the same `authorizationRefusal` for `identity.lock`, after a check that the
  session is still authenticated.

`/health` is intentionally absent from the enforcement list. It is an
unauthenticated health endpoint in [ARCH_SIGNING.md](ARCH_SIGNING.md#http-api-contract);
`health.get` is reserved.

### Denial Semantics

Authorization is fail-closed:

- nil or unknown principal is forbidden
- unknown action is forbidden before allowlist matching
- known but unlisted action is forbidden

Wire behavior:

- HTTP authentication failure returns `401`
- When the node is in fail-closed state, authenticated HTTP routes return `503`
  before any enrolled-key lookup; the attempt is still audited as `AUTH_FAILED`
- HTTP authorization failure returns `403`
- IPC/admin authorization failure returns an `error` message with code
  `authorization_denied`
- HTTP authorization denials are written to the audit log as auth failures with
  an authorization reason
- IPC/admin authorization denials are written to the audit log as
  `AUTHORIZATION_DENIED`

### Audit Attribution

Audit records identify the actors and request context for sensitive operations.

The attribution fields are listed under [Audit Logger](#audit-logger).

Target invariant:

```text
Every sensitive operation should be attributable to its principal and relevant
operation-specific resource evidence.
```

Authorization denials must also be attributable. Admin denials record the
session, principal, action, resource, and denial reason. HTTP
denials record the authenticated principal and remote address at the HTTP auth
boundary.

### Security Invariants

- Runtime code must not use an allow-all authorizer.
- Product authorization must use an explicit action allowlist.
- Every private-key operation must have an authorization check.
- Every key, policy, settings, template, client-registry, identity, or
  lifecycle mutation must have an authorization check.
- Auth-time unlock must be authorization-gated.
- Approval responses must be authorization-gated.
- Authorization resources must not grow a runtime or store selector.
- Unknown actions must fail closed.
- Unknown actions must fail before allowlist matching so callsite typos do
  not create ad hoc permissions.
- Unknown principals must fail closed.
- `system:product-admin` is reserved.
- An enrolled key's role is assigned by the trusted authentication path,
  from the registry that holds the key, never read from a request.

## Interface Architecture

Authentication, authorization, and audit logging are abstracted behind
interfaces for extensibility. This section summarizes the interfaces; the
authorization architecture and invariants live in
[Authorization](#authorization).

### Authenticator Interface

```go
// internal/auth/authenticator.go
type Authenticator interface {
    Authenticate(ctx context.Context, r *http.Request) (*Identity, error)
}

type Identity struct {
    ID             string            // "client:<fingerprint>", "agent:<fingerprint>" or "system:product-admin"
    Type           string            // "client", "agent" or "system"
    Method         string            // "ssh-key" or "ipc-passphrase"
    Role           Role              // assigned by the trusted auth path; selects permissions
    KeyFingerprint string            // SHA256 fingerprint of the enrolled key
    Label          string            // enrolled key's display label; never authority
    Revocation     *Revocation       // the connection's revocation flag
    SessionKeys    *SessionKeys      // the keys generated over the connection
    Metadata       map[string]string // Additional claims
}
```

**Implementation:**
- `productAuthenticator` (`internal/signerapp/daemon/product_authenticator.go`)
  reads the `auth.ConnIdentity` the HTTP server attached to the connection
  context, looks the fingerprint up in the registry of the connection's role,
  and returns `<role>:<fingerprint>` with that role. A loopback connection
  carries no identity and fails with `ErrNoCredentials`; a fingerprint that
  registry no longer holds, or a connection whose revocation flag is set,
  fails with `ErrInvalidCredentials`

### Authorizer Interface

The authorization model separates the actor principal from the resource being
acted on. Admin sessions over IPC authenticate the reserved
`system:product-admin` principal; tunneled HTTP connections authenticate a
`client:<fingerprint>` or `agent:<fingerprint>` principal whose role grants
only that role's action set.

```go
// internal/auth/authorizer.go
type Authorizer interface {
    Authorize(ctx context.Context, identity *Identity, action Action, resource Resource) error
}

type Action string  // "sign.request", "keys.view", "keys.generate"
type Resource struct {
    Type string     // "transaction", "keys", "system"
    ID   string     // Resource identifier (e.g., key address)
}
```

**Implementation:**
- `internal/authz.ProductAuthorizer` - exact principal/role and action-allowlist checks with no mutable principal/group/grant graph; resource fields are call-site attribution, not a resource-grant condition
- `authz.NewProductSingleAuthorizer()` - maps product credentials to the reserved `system:product-admin` principal and a copied explicit action allowlist

See [Action Vocabulary](#action-vocabulary), [Principal](#principal),
[Denial Semantics](#denial-semantics), and [Enforcement Points](#enforcement-points).

### Audit Logger

```go
// internal/signerapp/audit/audit.go
type AuditLogger struct {
    file    *os.File
    mu      sync.Mutex
    path    string
    written uint64

    authFailures       entryLimiter
    cosignerRejections entryLimiter
}

type AuditEntry struct {
    Timestamp          time.Time
    Event              AuditEventType
    Principal          string
    RequesterPrincipal string
    ApproverPrincipal  string
    AdminSessionID     string
    Transport          string
    Outcome            string
    TxnAuth            string
    TxnSender          string
    TxnType            string
    TxnDetails         string
    TxID               string
    Fee                *uint64
    GroupID            string
    GroupTxIDs         []string
    DummyCount         int
    RemoteAddr         string
    Reason             string
    PolicyRuleID       string
    WitnessKeyID       string
    KeyCount           int
    SuppressedCount    int
    ClientLabel        string
    ClosedConnections  int
    RotatingStage      *uint64
    RotatingLastValid  uint64
    // abridged: backup, restore, and generation fields such as
    // ArchiveSHA256, OperationID, GenerationIDs, GenerationID,
    // ManifestSHA256, and the Term* counters are omitted here
}
```

The current implementation is a concrete append-only JSONL logger in
`internal/signerapp/audit/audit.go`, not a generic cross-application
`internal/audit` sink package.
`NewAuditLogger(path)` opens the audit log (`audit.log`) with mode `0600`,
appends one JSON object per line with a UTC timestamp, and syncs each write.

Audit entries carry attribution fields:

- `principal`: principal field
- `requester_principal`: principal requesting the action; for tunneled
  HTTP signing requests this is the connection's `client:<fingerprint>`
- `approver_principal`: principal approving or rejecting the action
- `admin_session_id`: admin protocol session ID when available
- `transport`: `ipc`, `ssh`, `http`, or empty for process-level events
- `outcome`: requested, approved, rejected, failed, denied, connected, disconnected, or similar
- `txn_auth`, `txn_sender`, `txn_type`, `txn_details`, `txid`: transaction/key attribution for signing and key events
- `fee`, `group_id`, `group_txids`, `dummy_count`: on `SIGN_APPROVED`, the
  signed transaction's final fee and the group it was signed in; on a
  `SIGN_REJECTED` for a signer-invariant refusal, the same fields for the
  entry's transaction as planned
  (see Signing-audit semantics below)
- `operation_id`: on signing and planning entries, the request's ID: the
  client's `request_id` when it sent one, else a random ID the signer
  minted for it
- `remote_addr`: remote address when available
- `reason`: rejection, failure, or denial detail when available
- `policy_rule_id`: matched policy rule for a rejection, forced review (satisfied by a human or User Auto-Approve), or explicit auto-approval, when present
- `approval_source`: on client-signing `SIGN_APPROVED`, which authorization path approved the signature: `human`, `user_auto_approve`, or `always_approve`
- `key_count`: key count for startup and reload events, the keys a restore
  restored, and the keys a restore preview would admit
- `skipped_keys`: the archived keys a restore, its preview, or an import
  names as skipped because the node cannot admit them, selectors only and
  bounded like the other lists (`skipped_keys_omitted` counts the rest)
- `delegated_keys`: on a credential restore or `CREDENTIAL_RESTORE_ROLLBACK`
  outcome, each key it gives to an agent enrolled on the node, as
  `<selector> agent:<fingerprint>`
  ([ARCH_STORE.md](ARCH_STORE.md#restore-delegation)): given on success
  and on `result_code` `recovery_blocked`, perhaps given on
  `restore_rollback_failed` (the commit is uncertain, or landed and its
  reload failed), not given on any other refusal. On `CLIENT_ENROLLED`,
  each key the agent's enrollment gives it. Bounded the same way
  (`delegated_keys_omitted`)
- `agent_changes`: on an agent's `CLIENT_ENROLLED`, the `agent_changes`
  mode the approval's delegation digest confirmed and the agent was
  enrolled under, with or without keys; on an entry of a decided agent
  change (`CHANGE_REJECTED`, `CHANGE_APPLY_INTENT`, `CHANGE_APPLIED`,
  `CHANGE_APPLY_FAILED`, `CHANGE_APPLY_UNKNOWN`), the
  mode it was decided under, as the change queue records it with the
  change (its entry's `direct` mark, set when a filing under `direct`
  files it): `direct` for a change its agent's filing applied, `review` for
  one the operator decided. Such an entry's `approver_principal` is the
  decider, the agent's own principal for a direct change. A direct change
  is filed already reserved, so it has no `CHANGE_FILED`: its entries are
  `CHANGE_APPLY_INTENT` and then its outcome; `CHANGE_APPLY_FAILED` alone
  when the node refused it before the intent was written (the audit write
  failed, or its reservation was not durable). When the queue cannot
  record its outcome, that entry, or for a refusal before the intent the
  change's only entry, is written once a later filing, approval or unlock
  records the outcome. A failed direct
  change's detail, which its agent does not read, is also written to the
  daemon log, which still has it when the audit log is what failed
- `witness_key_id`: public witness authority affected by a cosigner-reference mutation
- `client_label`: display label of the key in enrollment and revocation events
- `closed_connections`: live connections closed by a key revocation
- `ssh_fingerprint`: on an SSH client's `SESSION_CONNECTED` and
  `SESSION_DISCONNECTED`, the fingerprint of the client key that opened the
  connection (with `reason` `ssh-enroll`, an unenrolled key asking to be
  enrolled)
- `suppressed_count`: failures or rejections counted by a suppression summary entry
- `rotating_stage`, `rotating_last_valid`: stage revealed and last valid round
  for `ROTATING_RELEASE`

Requester and approver remain distinct principal fields in the log shape.

Rotation:

- size-based at 10 MB
- rotate to `audit.log.1`
- previous `audit.log.1` rotates to `audit.log.2`
- two rotated generations retained

Denial behavior:

- HTTP authentication failures and HTTP authorization denials are recorded as
  `AUTH_FAILED` with a reason such as `missing_credentials`,
  `invalid_credentials`, or `unauthorized: <action>`.
- Unauthenticated `AUTH_FAILED` entries are rate limited, because audit
  retention is a few rotated 10 MB files and any local process can reach the
  loopback REST API: a burst of 20 is logged individually, then one per 6
  seconds, and the rest are counted in an `AUTH_FAILURES_SUPPRESSED` entry
  (`suppressed_count`) written within a minute of the first suppressed
  failure, and on shutdown. A flood stays visible without rotating earlier
  entries out of the log in minutes; the limit is on the rate, so one kept up
  for days still does, though not the rotating releases, which every rotation
  carries forward (below). Authorization denials of an authenticated
  principal are not rate limited.
- An admin login the passphrase check refuses writes `ADMIN_LOGIN_FAILED`,
  for a wrong passphrase or a store root that could not be opened, with the
  session ID and no principal. It is rate limited the same way, with a
  separate budget and an `ADMIN_LOGIN_FAILURES_SUPPRESSED` summary, so a flood
  of client authentication failures cannot hide it. No entry carries the
  passphrase or its length.
- `enroll` connections, which any key that reaches the SSH port can open, are
  rate limited the same way, with a budget and a summary of their own
  (`ENROLL_SESSIONS_SUPPRESSED`). A connection's `SESSION_CONNECTED` takes the
  budget, and its `SESSION_DISCONNECTED` is written exactly when that was. An
  enrolled key's connections are not limited. The enrollment queue, of 16,
  bounds `CLIENT_ENROLLMENT_REQUESTED`.
- What the SSH server prints to the signer's log for connections without an
  enrolled key (a refused authentication attempt, an unknown key, and every
  line of an `enroll` connection, its connect, keepalive and disconnect
  included) is limited too: the first 20 lines, then one every 3 seconds, and
  the count of the rest a minute after the first of them and at shutdown, as
  `[SSH] N more lines about connections without an enrolled key were not
  printed` (`internal/sshtunnel/unenrolled_log.go`). An enrolled key's lines
  are not limited. The `none` method every SSH client tries before its key is
  not printed, since it says nothing and would spend that budget, and a key
  already waiting in the enrollment queue that asks again is printed only by
  the limited server line.
- Cosigner rejections (`SIGN_REJECTED` for a cosigner component: a policy
  rejection, `cosigner_policy_rejected:`, or a signer-invariant refusal,
  `signer_invariant:`) are rate limited the same way, with a separate budget
  and a `COSIGNER_REJECTIONS_SUPPRESSED` summary. The caller is authenticated, but
  a compromised signer side enrolled at the cosigner can provoke
  rejections at will; without the limit it could rotate the record of what
  the cosigner signed out of the log. Cosigner signatures (`SIGN_APPROVED`)
  are never rate limited.
- Admin protocol authorization denials are recorded as
  `AUTHORIZATION_DENIED` with the admin session context, action/resource details,
  principal attribution, transport, and denial reason.

Events:

- `SERVER_START`
- `SERVER_STOP`
- `SERVER_STOP_INCOMPLETE`
- `SIGN_REQUEST`
- `PLAN_REQUEST`
- `SIGN_APPROVED`
- `SIGN_REJECTED`
- `SIGN_FAILED`
- `ROTATING_RELEASE`
- `AUTH_FAILED`
- `AUTH_FAILURES_SUPPRESSED`
- `ADMIN_LOGIN_FAILED`
- `ADMIN_LOGIN_FAILURES_SUPPRESSED`
- `ENROLL_SESSIONS_SUPPRESSED`
- `COSIGNER_REJECTIONS_SUPPRESSED`
- `AUTHORIZATION_DENIED`
- `KEY_RELOAD`
- `KEY_GENERATED`
- `KEY_DELETED`
- `KEY_IMPORTED`
- `KEY_REJECTED`
- `BACKUP_CREATED`
- `BACKUP_IMPORTED`
- `BACKUP_EXPORT_STARTED`
- `BACKUP_FAILED`
- `BACKUP_DELETED`
- `BACKUP_RESTORE_PREVIEWED`
- `BACKUP_RESTORE_PREVIEW_FAILED`
- `CREDENTIAL_RESTORE_INTENT`
- `CREDENTIAL_RESTORE_SUCCEEDED`
- `CREDENTIAL_RESTORE_FAILED`
- `CREDENTIAL_RESTORE_COMMIT_UNCERTAIN`
- `CREDENTIAL_RESTORE_ROLLBACK`
- `STORE_RECONCILED`
- `PASSPHRASE_CHANGED`
- `PASSPHRASE_CHANGE_FAILED`
- `COSIGNER_REFERENCE_CHANGED`
- `KEY_TYPE_CHANGED`
- `GENERATION_QUARANTINE_INTENT`
- `GENERATION_QUARANTINED`
- `GENERATION_QUARANTINE_PRUNE_INTENT`
- `GENERATION_QUARANTINE_PRUNED`
- `GENERATION_ABANDONED_DISCARD_INTENT`
- `GENERATION_ABANDONED_DISCARDED`
- `DELETED_ARCHIVE_PRUNE_INTENT`
- `DELETED_ARCHIVE_PRUNED`
- `POLICY_APPLY_INTENT`
- `POLICY_APPLY_SUCCEEDED`
- `POLICY_APPLY_FAILED`
- `POLICY_APPLY_COMMIT_UNCERTAIN`
- `ASA_SET_UPDATE_INTENT`
- `ASA_SET_UPDATE_SUCCEEDED`
- `ASA_SET_UPDATE_FAILED`
- `ASA_SET_UPDATE_COMMIT_UNCERTAIN`
- `POLICY_PRESET_UPDATE_INTENT`
- `POLICY_PRESET_UPDATE_SUCCEEDED`
- `POLICY_PRESET_UPDATE_FAILED`
- `POLICY_PRESET_UPDATE_COMMIT_UNCERTAIN`
- `SOURCE_TOKEN_CHANGE_INTENT`
- `SOURCE_TOKEN_SET`
- `SOURCE_TOKEN_REMOVED`
- `SOURCE_TOKEN_CHANGE_FAILED`
- `CHANGE_FILED`
- `CHANGE_WITHDRAWN`
- `CHANGE_REJECTED`
- `CHANGE_EXPIRED`
- `CHANGE_STALE`
- `CHANGE_REVOKED`
- `CHANGE_APPLY_INTENT`
- `CHANGE_APPLIED`
- `CHANGE_APPLY_FAILED`
- `CHANGE_APPLY_UNKNOWN`
- `CHANGE_RELEASED`
- `SESSION_CONNECTED`
- `SESSION_DISCONNECTED`
- `IDENTITY_LOCKED`
- `IDENTITY_UNLOCKED`
- `SETTING_CHANGE_INTENT`
- `SETTING_CHANGED`
- `SETTING_SAVE_ERROR`
- `CLIENT_ENROLLMENT_REQUESTED`
- `CLIENT_ENROLLED`
- `CLIENT_ENROLLMENT_REJECTED`
- `CLIENT_KEY_REVOKED`

Signing-audit semantics:

- a request is recorded twice: as it arrived, and as signed. `SIGN_REQUEST`
  is one entry per slot of a request to sign (`/sign`, and a bounded
  account's base component on `/sign/component`), written after decoding
  and before planning: `txn_details` describes the
  slot's transaction as the client sent it, and it carries no `txid`.
  `SIGN_APPROVED` is one entry per transaction the signer signed with a key,
  written after signing, and records the transaction as signed, after
  planning raised its fee, set its group ID and added dummies: `txid` is the
  signed transaction's ID, `fee` its final fee in microAlgos (`0` is
  written), and, when it was signed in a group, `group_id` is the final
  group ID (base64), `group_txids` every transaction ID of that group in
  group order (passthrough and foreign positions included), and
  `dummy_count` how many of them, at the end, are dummies this request
  added and signed. `txn_details` names the position (`txn 1/2 signed`).
  These are the IDs of the transactions returned to the client, which
  differ from the request's whenever planning changed them
- every entry a signing or planning request writes carries its ID as
  `operation_id`. When the request sent a `request_id`, that is the
  client's ID: the client chooses it, may send it twice or send one that
  looks like a minted ID, and entries sharing it then belong to more than
  one request, so keeping it unique is the client's responsibility. For a
  request sent without one, the signer mints a random ID, `req-` and 16 hex
  digits from `crypto/rand` (64 random bits, so two minted IDs do not
  repeat in practice; 20 characters, so the console shows it whole). One
  function mints it (`signing.RequestID`). The HTTP handlers of `/sign`, `/plan`,
  `/sign/component`, `/sign/assemble` and the rotating sign settle the ID
  through one helper (`signingRequest` in the daemon), which also gives the
  handler the audit logger attributed to that ID, and set it on the request
  before anything is logged. The same value is the ID the approval prompt is
  held under (the signer console shows its first 20 characters), the live
  request's `/sign/cancel` handle, and the `request_id` `/sign/component`
  and `/sign/assemble` return. The signing service settles the ID again
  through the same function wherever a request reaches the approval
  coordinator or a response that returns an ID, so a direct caller that
  supplies none still gets one; for a request a handler settled this changes
  nothing. Rotating prepare and recovery are not signing requests and carry
  no ID
- `/plan` signs nothing: its slots are `PLAN_REQUEST` entries (the same
  fields as `SIGN_REQUEST`), and it writes no `SIGN_*` entry
- no signing entry carries key material, signatures, passphrases or LogicSig
  argument values
- a request that was not signed has no `SIGN_APPROVED`, except a rotating
  sign refused at its last check, which says so (below). A refusal by a
  signer invariant, policy or the operator, or an approval timeout, is
  `SIGN_REJECTED`, and the entries a refusal writes depend on its kind:
  - a refusal by a signer invariant (`rekey_target_not_valid`, the rotating
    check, a nonparticipating `keyreg`) names one position of the group. It
    writes one entry for each position the signer signs and one for the
    named position, whatever its kind (a passthrough, foreign, contextual or
    trailing position, or the only position of a request that signs
    nothing); a named position the signer signs gets one entry, not two.
    Every one of these entries identifies its transaction the way a
    `SIGN_APPROVED` does, built from the same record: `txid` is the ID of the
    transaction as planned in the group the signer was asked to sign, which
    the signer did not sign (for a cosigned component or a rotating sign, the
    ID of the presented bytes); `fee` is its fee as planned; and, when it is
    in a group, `group_id`, `group_txids` and `dummy_count` describe that
    group as a `SIGN_APPROVED` for it would (`dummy_count` counts the trailing
    dummies the signer added and signs itself, none for a cosigned
    component). So the entries of one refusal join by `group_id`, and a
    search on the planned group's ID, or on any of its transaction IDs, from
    a `/plan` answer for instance, finds them. An entry for a position the
    signer does not sign has no `txn_auth` field. Every entry's `reason`
    names the position and, for a rekey, the target
  - a policy rejection writes one entry per position the signer signs, with
    `txn_auth`, `txn_sender`, `reason`, and `policy_rule_id` (the first
    violated rule ID when present), and no `txid`
  - an operator rejection, a reviewability block or an approval timeout
    writes one entry per position of the request, with no `txn_auth` for a
    position whose request entry names no auth address (passthrough and
    foreign positions)

  A request refused before the signer's gates run, for example a cosigned
  account sent to `/sign` (`cosigner_required`) or a planning
  error, is refused for that reason and writes no `SIGN_REJECTED`, whatever
  its other positions hold; nothing was signed. A technical failure while
  signing a position is `SIGN_FAILED`. On `/sign` and base
  `/sign/component`, an approved request stopped by a lock or recovery before
  `SIGN_APPROVED` is written records `SIGN_REJECTED` with reason
  `session_ended_after_approval`. A request cancelled by the client, or
  stopped before any of those (no apadmin connected, a lock before approval
  completed), leaves only what it wrote before it stopped: on `/sign`, its
  `SIGN_REQUEST` entries. The rotating sign writes no `SIGN_REQUEST`
- `SIGN_APPROVED` is emitted only for transactions the signer actually signs
- foreign and passthrough entries may appear in `SIGN_REQUEST`/planning context, but are not recorded as `SIGN_APPROVED`
- signing audit over HTTP records `transport:"http"` and the connection's `client:<fingerprint>` principal as requester
- cosigner-role component signing currently records approvals and policy
  rejections through `SIGN_APPROVED`/`SIGN_REJECTED`; `txn_auth` is the
  Witness Key ID, `txn_sender` is the decoded target sender, and
  `policy_rule_id` carries the rule ID of the first policy violation when present.
  The cosigner signs once per target sender, and its signature reaches each of
  that sender's transactions in the group, so each gets a `SIGN_APPROVED` with
  its own `txid`: a named target's says `target <i> signed`, and one the request
  did not name says `covers position <i>`, both by group position from 0.
  A bounded account's base component is `SIGN_APPROVED` with the target's
  `txid` the same way. Both sign into a frozen group whose dummies the
  signer never signs: the client signs them itself and sends them as foreign
  positions to `/sign` and as passthrough to `/sign/assemble`. So no
  `SIGN_APPROVED` of a cosigned group carries a `dummy_count` for them,
  neither a component's nor one `/sign` writes for the group's other
  positions. `/sign/assemble` makes no new signature (it joins the
  components' signatures into the LogicSig) and writes no entry: the
  transaction it assembles is the one whose `txid` the components recorded
- `ROTATING_RELEASE` is written durably before a rotating account's stage
  signature leaves the signer; it records the account, `txid`,
  `rotating_stage`, and `rotating_last_valid`, and the signer rebuilds its
  release memory from these entries at unlock (see
  [ARCH_SIGNING.md](ARCH_SIGNING.md#rotating-accounts-rotating1)). Each
  rotation of the log first copies every account's releases of its newest
  stage into the file it rotates out, with `outcome` `carried`, and
  `carried_latest` for the newest, so only two rotations running that fail to
  copy them lose them (see
  [KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md) 8.2).
  Audited signing paths (`/sign`, base and cosigner `/sign/component`,
  and rotating sign) release their key use before writing `SIGN_APPROVED` and
  then make a final check of the request's session and context. If that check
  refuses the release (the signer locked, entered recovery, the request was
  cancelled, or for rotating sign the key was removed), the signer writes a
  `SIGN_FAILED` whose `reason` begins
  `signature withheld after it was recorded as signed`, with the `txid` and
  `group_id` of each `SIGN_APPROVED`: the signatures never left. Rotating
  prepare signs nothing and writes no entry
- approval audit enriches approved/rejected records with the admin session approver principal when an admin response supplies it
- client-signing `SIGN_APPROVED` records carry `approval_source` (`human`, `user_auto_approve`, or `always_approve`), and `policy_rule_id` whenever a review rule or Always Approve rule matched (including when User Auto-Approve satisfied a review rule without a human decision); policy rejections (`SIGN_REJECTED`) carry the first violated rule ID in `policy_rule_id`
- admin authorization-denial audit records event `AUTHORIZATION_DENIED`, outcome `denied`, admin session ID, transport, principal attribution, the action and resource in `authorization_action`, `resource_type` and `resource_id`, the denial reason in `reason`, and remote address when available
- IPC admin session connected/disconnected audit records the admin session ID, transport, principal, and remote address; SSH connect/disconnect entries record `transport:"ssh"`, the remote address, the outcome, `ssh_fingerprint` (the fingerprint of the client key that opened the connection), and `reason`: `ssh` for an enrolled key's connection (attributed to `client:<ssh_fingerprint>`), `ssh-enroll` for an `enroll` connection (whose key is not enrolled, so `principal` and `requester_principal` are omitted)
- key-management audit events are recorded once the key file is written or archived, before the reload that follows, so a change whose reload fails, and which therefore still happened, is audited too. They are emitted for both REST and authenticated IPC admin operations and name the requester: REST `KEY_GENERATED`/`KEY_DELETED` entries carry the enrolled client's `client:<fingerprint>` principal with `transport: http` and its remote address, and IPC entries (including `KEY_IMPORTED` and `PASSPHRASE_CHANGED`) carry the admin session's principal, session ID, and transport
- `KEY_REJECTED` is emitted when signer key scanning skips a key file that
  violates a load-time LogicSig invariant (an on-curve address, or missing or
  undecodable bytecode); `key_file` names the file and `reason` gives the
  rejection reason

Backup-audit semantics:

- `BACKUP_CREATED` is emitted when an authenticated admin backup operation
  writes a managed archive; `archive` contains the archive path
- `BACKUP_IMPORTED` is emitted after an uploaded archive passes deep
  verification and is published into the managed backup set; `archive`
  contains the file name, `byte_count` its size, and `skipped_keys` the keys
  in it a restore would skip
- `BACKUP_EXPORT_STARTED` is emitted on the first successful chunk read for a
  managed archive transfer, which `archive` names, including when a client
  starts at a non-zero offset; reaching EOF closes the inferred transfer for subsequent auditing
- `BACKUP_FAILED` is emitted when backup creation, import commit, or export
  streaming fails; `reason` contains the failure reason
- `BACKUP_DELETED` is emitted for every request to delete a managed archive,
  with `outcome` `deleted` or `failed`; `archive` contains the path as
  requested and, on failure, `reason` the error
- `BACKUP_RESTORE_PREVIEWED` is emitted when an authenticated preview operation successfully decrypts and inspects a managed archive; `archive` contains the resolved archive path, `key_count` the keys a restore would admit, and `skipped_keys` the ones it would skip
- `BACKUP_RESTORE_PREVIEW_FAILED` is emitted when an authenticated preview request fails; `reason` contains the failure reason
- `CREDENTIAL_RESTORE_INTENT` is durably audited before restore can make its
  first generation-store write. It records the operation ID, the archive
  (`archive`) and `replace_existing`; durable-write failure aborts with no store mutation.
- `CREDENTIAL_RESTORE_SUCCEEDED` and `CREDENTIAL_RESTORE_FAILED` carry the
  available archive SHA-256, operation ID, replacement option, and key count,
  and name the keys the restore gives to enrolled agents (`delegated_keys`);
  a failure carries its `result_code`.
- `CREDENTIAL_RESTORE_COMMIT_UNCERTAIN` distinguishes a store-root
  replacement that may have landed but could not be confirmed (visible but
  not confirmed durable, or not readable back); signing stays
  recovery-blocked until reconciliation confirms the root and reloads the
  visible generation.
- `CREDENTIAL_RESTORE_ROLLBACK` records explicit rollback success or failure.
  Failed attempts use `outcome:"failed"`, `result_code` and `reason`, with `generation_id`
  when the rollback committed one; a rollback whose root commit could not be
  confirmed uses `outcome:"commit_uncertain"`.

Store-management audit semantics:

- `PASSPHRASE_CHANGED` is emitted when authenticated local IPC passphrase rotation succeeds; re-encrypted key, template, policy-sidecar, and source-token-file counts are recorded in `migrated`
- `PASSPHRASE_CHANGE_FAILED` is emitted when authenticated local IPC passphrase rotation fails
- `COSIGNER_REFERENCE_CHANGED` is emitted when an admin session imports or
  removes a cosigner-reference record; `outcome` is the action (or
  `failed`), `cosigner_action` the action in either case, `cosigner_name`
  the reference's name, and `witness_key_id` identifies the authority, with
  no public-key material in the entry
- `KEY_TYPE_CHANGED` is emitted for every admin command that changes the key
  types the node offers: `key_type_action` is `install`, `import`, `remove`,
  `activate` or `deactivate`, and `key_type` names the type. `changed` says
  whether the store changed: on a success always, and on a failure only when
  it did and stayed (a removal whose reload then failed). A failed install,
  import or activation leaves `changed` out, because its answer does not say
  whether the store changed
- `IDENTITY_UNLOCKED` is emitted for every unlock: an admin login's, the
  `unlock` command's and the startup's. `outcome` is
  `unlocked`, `recovery` (with `result_code` `recovery_blocked` and the cause)
  or `failed` (with the code and cause). The startup's is the product
  principal's; a startup passphrase the store refuses is
  recorded before the daemon exits, and a helper that returns none is not. An
  unlock that finds the signer unlocked changes nothing, so only a refusal of
  its passphrase is recorded. The entry is the request's outcome, not the state
  after it: a lock from another session can come first in the log. A lock
  request writes `IDENTITY_LOCKED` with its reason, and so does the end of the
  session responsible for the signer with no owner left, when
  `lock_on_disconnect` is set and the signer was not locked already, with
  reason `lock_on_disconnect`
- An `auth_only` session, which reads, may start or cancel a rotating
  recovery grant, may lock the signer, and never owns the signer, writes
  `SESSION_CONNECTED` and `SESSION_DISCONNECTED` with reason `auth_only`. An
  owner another session displaces writes `SESSION_DISCONNECTED` with reason
  `displaced`. On shutdown the IPC server ends every admin session, owner,
  observer and one still logging in, and waits for each within the shutdown
  deadline, so their entries are written before the audit log closes; a
  session that has not ended by then is reported, and the audit log is kept
  open until the process exits
- `STORE_RECONCILED` is emitted for every explicit reconcile, with `outcome`
  `succeeded` or `failed`; what it quarantined has entries of its own
- `IDENTITY_UNLOCKED`, `STORE_RECONCILED`, `BACKUP_DELETED`, `KEY_TYPE_CHANGED`
  and `ADMIN_LOGIN_FAILED` are best effort, as the key-management events are. An
  audit failure never refuses what they record: a full disk must not stop the
  operator from unlocking, or from deleting a backup to make room. Policy, ASA
  set and source token changes are the ones that need a record first (below)
- admin setting changes (`update_admin_setting`) are audited according to
  their direction (see [Writable Settings](ARCH_ADMIN.md#writable-settings)):
  - a non-restrictive update (turning `user_auto_approve` on, turning
    `require_contained`, `require_cosigner`, or `lock_on_disconnect` off,
    setting `agent_changes` to `direct`, changing `passphrase_timeout` or
    `theme`, or re-saving an unchanged value) writes a durable `SETTING_CHANGE_INTENT` (`outcome:"requested"`,
    with `setting`, `old_value` and `new_value`) after validation and before
    touching the file or memory. A missing audit log refuses the update with
    `audit_unavailable` and a failed write refuses it with
    `audit_write_failed`
  - a restrictive update (`user_auto_approve` turned off,
    `require_contained`, `require_cosigner`, or `lock_on_disconnect` turned
    on, `agent_changes` set to `review`, or retrying an unsaved restrictive
    value) publishes and saves without
    waiting on the audit log, so an audit failure never blocks locking down
  - every saved update, either direction, emits a best-effort
    `SETTING_CHANGED` (`outcome:"changed"`, with `setting`, `old_value` and
    `new_value`) with admin session attribution and
    `operation_id` (including when the post-rename directory flush failed,
    which is a success)
  - every save that fails before the rename writes `SETTING_SAVE_ERROR`, with
    the admin session's attribution, `setting`, the value in `new_value`,
    `in_effect`, and the cause in `reason`. `in_effect:true`
    (`outcome:"applied"`) is a restrictive value left in effect but not saved
    (`applied_not_saved`), which a restart reverts and nothing else durable
    records; `in_effect:false` (`outcome:"failed"`) is a change that took no
    effect. A request refused before any audit or save (a bad value, a
    headless-mode refusal, an unknown setting) writes none
- generation maintenance is audited in intent/result pairs: each `*_INTENT`
  entry is written durably before the store changes, and a durable-write
  failure refuses the operation. `GENERATION_QUARANTINE_INTENT` and
  `GENERATION_QUARANTINED` come from reconciliation and carry the generation
  and manifest identifiers; the quarantine prune, abandoned-generation
  discard, and deleted-archive prune pairs come from admin sessions and carry
  the operation ID, the affected generation IDs or archive entries, and
  `byte_count` (see [Reconciliation and quarantine](ARCH_STORE.md#reconciliation-and-quarantine)
  and [Deleted archive capacity](ARCH_STORE.md#deleted-archive-capacity))
- live policy, ASA set and policy preset changes (`apply_policy`,
  `add_asa`, `remove_asa`, `save_policy_preset`, `delete_policy_preset`)
  are audited in intent/outcome pairs at the admin session boundary, for
  both node roles and every admin client. After authorization, the intent
  is written durably before the service runs; a missing audit log refuses
  the change with `audit_unavailable` and a failed write with
  `audit_write_failed`, and the service is never called. This deliberately
  trades availability for the record: an urgent policy tightening can be
  blocked by an audit failure, and the refusal names `apadmin policy
  rescue` (a stopped daemon, and space for a new generation) as the offline
  alternative. Exactly one outcome follows: `*_SUCCEEDED` (a policy apply
  records `changed`, `false` for one that minted nothing), `*_FAILED`, or
  `*_COMMIT_UNCERTAIN`. Outcome evidence (generation ID, the base and
  resulting policy-set digests, the chain a removal resolved to) is
  captured where the commit ran, under the store mutation lock, never read
  back from the runtime afterwards. The outcome write is best effort: its
  failure is reported on stderr and never rolls back, repeats, or
  misreports the change. An intent without an outcome is not proof of
  failure; generation records are the evidence. The actor is the session's
  principal, never a request field. Intents record what the request names
  and expects, labelled as expectations; no entry carries document
  contents. Intents are written before validation, so every string from a
  request or echoed in an error is bounded (128 bytes per selector,
  digest, network, genesis hash or code, 1024 bytes of error text, with
  the original length noted), and selector lists are capped at 64 with the
  omitted count: an entry stays small whatever was sent. An
  `operation_id` over 128 bytes, in any audit entry, is replaced by a
  32-byte prefix and the SHA-256 of the whole ID, so it stays small and an
  intent still correlates with its outcome.
- source token changes (`source_token_set`, `source_token_remove`) follow
  the same rule: a durable `SOURCE_TOKEN_CHANGE_INTENT` after
  authorization, then one outcome, `SOURCE_TOKEN_SET`,
  `SOURCE_TOKEN_REMOVED` or `SOURCE_TOKEN_CHANGE_FAILED`. Each records
  `source_token_action`, `policy_selector` and `external_source`. A set's
  entries also record `token_binding`, the binding of the destination the
  request confirmed (only a well-formed one, since the request supplies it),
  and `SOURCE_TOKEN_SET` the destination's `external_base_url`, so the log
  says where each token was authorized to go without the policy of the
  time; a set succeeds only for the live binding, so there it is the stored
  one too. No audit method takes the token, so no entry can carry it. The refusal for a
  missing audit log does not name rescue, which has no token commands.
- every audit entry is normalized before it is written (`normalizeEntry`,
  in `Log` and `logDurable`): `reason` and `txn_details` are cut to 8 KiB,
  a name or path (`archive`, `key_file`, `resource_id`, `cosigner_name`,
  `external_base_url`) to
  4096 bytes, every other string field to 128 bytes, and every list to 64 members of
  128 bytes, with `*_omitted` counts. This covers paths that log before
  validating, such as signing requests (`SIGN_REQUEST` and `PLAN_REQUEST`
  carry the client's `auth_address` and transaction details); real identifiers are
  shorter and pass unchanged, so rotating-release entries stay exact. A
  test sets every string field of `AuditEntry` to an oversized value, so a
  field added later cannot be left unbounded. A cut list is a sample; the omitted names are
  not recorded. Normalization changes only the log copy: the request and
  result it describes are untouched, and the service acts on the whole
  selection. With JSON escaping, no entry exceeds 128 KiB. This bounds what
  one request can write, not the number of requests, so retention (three
  10 MB files) can still be exhausted by volume: quickly by a caller who has
  authenticated, and over days within the rate limits above. The release-history reader
  skips lines over 1 MiB, so logs from earlier releases still load.
- the older durable intents (restore, quarantine prune, abandoned-generation
  discard, deleted-archive prune) keep their result codes but share the
  policy changes' advice: with no audit log the intent returns
  `ErrAuditUnavailable` and the refusal says to repair and restart; a
  failed write says to repair and retry. The release
  history reader skips any audit line over 1 MiB rather than failing, so
  one oversized entry cannot hide rotating releases at unlock.
  Offline rescue, `apstore policy sign` and `apstore template repair` are
  not audited.
- `CLIENT_ENROLLMENT_REQUESTED` is emitted when a new `enroll` or `enroll-agent` request is queued (a repeat that refreshes an existing entry is not audited again); its principal and requester are the key's principal for the role asked, `client:<fingerprint>` or `agent:<fingerprint>`, and it carries the `role`, the remote address and `client_label`
- `CLIENT_ENROLLED` is emitted when an admin session enrolls a key, by approving its queued request or by importing the public key; it carries the key fingerprint, the `role`, the `client_label` recorded, the request's remote address (empty for an import), the admin session attribution, and for an agent `agent_changes`, the mode the operator confirmed it is enrolled under, and `delegated_keys`, the keys its enrollment gives it, if any
- `CLIENT_ENROLLMENT_REJECTED` is emitted when an admin session rejects a queued request; it carries the fingerprint, the request's `role`, `client_label`, and admin session attribution
- `CLIENT_KEY_REVOKED` is emitted when an admin session revokes one enrolled key or every key; it carries the fingerprint, the `role` it held, `client_label`, closed-connection count (single-key revocation only; revoke-all entries carry no count), and admin session attribution

### Auth Pipeline in Server

All sensitive handlers run through both authentication and authorization:

```go
// internal/signerapp/daemon/run.go composes the Signer; internal/signerapp/daemon/http_runtime.go
// registers handlers. Product authentication is bound directly to the one runtime.
authorizer := authz.NewProductSingleAuthorizer()

server := &Signer{
    nodeFailState: &productruntime.NodeFailState{},
    authorizer:    authorizer,
}
server.httpAuth = newProductAuthenticator(server.nodeFailState, productRuntime)

// Handler registration with action and resource (internal/signerapp/daemon/http_runtime.go)
mux.HandleFunc("/sign", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleSign))
mux.HandleFunc("/sign/component", server.requireAuth(auth.ActionSignComponent, auth.Resource{Type: "transaction"}, server.handleSignComponent))
mux.HandleFunc("/sign/assemble", server.requireAuth(auth.ActionSignAssemble, auth.Resource{Type: "transaction"}, server.handleSignAssemble))
mux.HandleFunc("/sign/rotating/prepare", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleRotatingPrepare))
mux.HandleFunc("/sign/rotating/sign", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleRotatingSign))
mux.HandleFunc("/sign/cancel", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleSignCancel))
mux.HandleFunc("/plan", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handlePlan))
mux.HandleFunc("/status", server.requireAuth(auth.ActionIdentityView, auth.Resource{Type: "identity"}, server.handleStatus))
mux.HandleFunc("/keys", server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, server.handleKeys))
mux.HandleFunc("/keytypes", server.requireAuth(auth.ActionKeyTypesView, auth.Resource{Type: "keytypes"}, server.handleKeyTypes))
mux.HandleFunc("/cosigners", server.requireAuth(auth.ActionCosignersView, auth.Resource{Type: "cosigners"}, server.handleCosigners))
mux.HandleFunc("/policy/context", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyContext))
mux.HandleFunc("/policy/default", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyDefault))
mux.HandleFunc("/policy/keys/{selector}", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyKey))
mux.HandleFunc("/assets/lookup", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "asset"}, server.handleAssetLookup))
mux.HandleFunc("/accounts/authorizers", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "account"}, server.handleAccountAuthorizers))
mux.HandleFunc("/changes", server.requireAuth(auth.ActionChangesPropose, auth.Resource{Type: "change"}, server.handleChanges))
mux.HandleFunc("/changes/{id}", server.requireAuth(auth.ActionChangesPropose, auth.Resource{Type: "change"}, server.handleChange))
mux.HandleFunc("/admin/generate", server.requireAuth(auth.ActionKeysGenerate, auth.Resource{Type: "key"}, server.handleAdminGenerate))
mux.HandleFunc("/admin/generate/prepare", server.requireAuth(auth.ActionKeysGenerate, auth.Resource{Type: "key"}, server.handleAdminGeneratePrepare))
mux.HandleFunc("/admin/generate/compare", server.requireAuth(auth.ActionKeysCompare, auth.Resource{Type: "key"}, server.handleAdminGenerateCompare))
mux.HandleFunc("/admin/keys", server.requireAuth(auth.ActionKeysDelete, auth.Resource{Type: "key"}, server.handleAdminDelete))
```

HTTP authentication resolves the connection's enrolled key against the
registry bound to the one product runtime. Node failure is checked first and
fails closed.

```go
// internal/signerapp/daemon/http_auth.go
func (fs *Signer) requireAuth(action auth.Action, resource auth.Resource, next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        ctx := r.Context()

        // Step 1: Authentication - who is this?
        identity, err := fs.httpAuth.Authenticate(ctx, r)
        if err != nil {
            // Return 401 Unauthorized
            return
        }

        // Step 2: Authorization - are they allowed?
        if err := fs.authorizer.Authorize(ctx, identity, action, resource); err != nil {
            // Return 403 Forbidden
            return
        }

        // Step 3: Inject identity into request context
        ctx = auth.ContextWithIdentity(ctx, identity)
        next(w, r.WithContext(ctx))
    }
}
```

Handlers may extract the authenticated principal identity with
`auth.IdentityFromContext(r.Context())` for attribution. They do not use it to
select storage: key lookups, policy, approvals, and mutation all use the
process-owned product runtime. Boundary adapters stamp the fixed `default`
value into compatibility-bearing audit and status fields.

This pipeline keeps handler code behind the `Authorizer` interface.

## Security Properties

### Client Key Authentication (HTTP over SSH)

| Property | Implementation |
|----------|----------------|
| Credential | Client SSH private key (Ed25519 or ECDSA for apshell; the node also accepts hardware-backed `sk-`); never transmitted |
| Identity | SHA256 key fingerprint, attached to the API connection by the SSH server |
| Registry | `identities/default/.ssh/authorized_keys` (clients) and `agent_keys` (agents), daemon-written, strict parser, atomic publication, no key in two |
| Transport security | Loopback REST listener answers only `/health`; every authenticated request arrives through an SSH tunnel |

### Passphrase Authentication (Admin Protocol)

| Property | Implementation |
|----------|----------------|
| Key derivation | Argon2id (memory-hard, GPU-resistant) |
| Encryption | AES-256-GCM (authenticated encryption) |
| Socket security | `/run/apsigner` mode 0750, Unix socket mode 0660, strict non-writable parent validation |
| Memory protection | `mlockall()` prevents swap when enabled successfully, core dumps disabled, secrets zeroed after use (see Process Memory Threat Model below) |
| Single active admin session | Only one apadmin/apapprover admin connection at a time over IPC |

### Keyring Encryption

The store keeps its data keys in a keyring (the arrangement HashiCorp Vault's
barrier uses): the passphrase unwraps a stored key rather than becoming one.

```
┌──────────────────────────────────────────────────────────────────┐
│  Unlock Flow                                                     │
│                                                                  │
│  Passphrase ──── Argon2id (memory-hard) ────► KEK                │
│                       ▲                        │                 │
│                       │                        ▼                 │
│            store-root.enc (salt)         Unwrap term keys        │
│                                                │                 │
│                                                ▼                 │
│                                          Decrypt key files       │
└──────────────────────────────────────────────────────────────────┘
```

**Benefits:**
- Single Argon2id derivation at unlock time instead of per-file
- One KDF operation to open the keyring; full unlock also validates and scans
  the selected generation, so its cost grows with store contents. An unlock
  request on a signer already unlocked only verifies the passphrase
- Term keys held in signer memory during session and covered by process memory
  locking when that protection is enabled successfully
- The KEK never outlives the unwrap, so a memory disclosure yields term keys but
  not the ability to unwrap a future keyring

**Store Root (`store-root.enc`), schema `aplane.store-root.v1`:**

```json
{
  "schema": "aplane.store-root.v1",
  "format_version": 1,
  "keyring": {
    "schema": "aplane.keyring.v3",
    "envelope_version": 3,
    "kdf_time": 2,
    "kdf_memory": 65536,
    "kdf_threads": 4,
    "salt": "<base64 KEK salt>",
    "nonce": "<base64 nonce>",
    "sealed_keyring": "<base64 sealed term set>"
  },
  "current_generation_id": "gen-1700000000-0123abcd",
  "selection_term": 4,
  "selection_mac": "<64 lowercase hex: current-term HMAC-SHA256>"
}
```

The KDF parameters and salt are in the clear because they are inputs to the
unwrap, not secrets. Readers validate the KDF parameters against the bounded
ranges defined in `docs/ARCH_CRYPTO.md` before running Argon2id and derive from
the stored parameters. The selection MAC binds the generation selector to the
exact wrapped keyring, making authority and content selection one commit.

**Keystore Marker (`.keystore`):**

```json
{
  "version": 6,
  "layout": "store-root/v1",
  "created": "2026-07-27T07:35:34Z"
}
```

The marker exists only so an older binary rejects the store before touching
anything. It carries no salt, no verifier, and no KDF parameters, so nothing in
it can disagree with the keyring.

**Key File Envelope Versions:**

| Version | Use | Description |
|---------|-----|-------------|
| 2 | Standalone backup/export | Self-contained passphrase-based encryption with an embedded salt; used by `apstore` `.apb` files, not by in-keystore `.key` or `.cos` files |
| 3 | In-keystore managed objects | Term envelope for account `.key`, cosigner witness `.cos`, and templates; records the term that sealed it and binds the term plus the object's class and canonical selector into the AEAD's authenticated data |

**Memory Protection:**

Memory protection consists of two measures that prevent private key material from being written to disk:
1. **Disable core dumps** (`setrlimit(RLIMIT_CORE, 0)`) - prevents memory dump on crash
2. **Lock memory** (`mlockall()`) - prevents memory pages from being swapped to disk

Core-dump disabling is usually available to the process. Memory locking may
require root, `CAP_IPC_LOCK`, or a raised `RLIMIT_MEMLOCK`. When `mlockall()`
is active, `RLIMIT_MEMLOCK` needs headroom above the signer's baseline
footprint for about twice the largest accepted Argon2id memory setting (and
more if multiple unlocks or backup operations overlap), because consecutive
derivations overlap before GC reclaims the previous arena.

| Config | Behavior |
|--------|----------|
| `require_memory_protection: false` (default) | Warn if protection cannot be enabled, continue startup |
| `require_memory_protection: true` | Fail startup if either protection measure fails |

Set `require_memory_protection: true` in production environments where key security is critical. The server will refuse to start without full memory protection.

**Note:** apshell keeps account signing authority on apsigner, but it does handle
its client SSH authentication key. External plugins may also hold their own
private signing material in their own plugin processes.

### Term Key Lifecycle and Concurrency

#### Lifecycle Overview

Term keys follow a strict lifecycle:

1. **Unwrap** — at unlock the passphrase is fed to Argon2id to produce a KEK, which `crypto.OpenStoreRootStore` uses to unwrap the term keys and authenticate generation selection.
2. **Held in signer memory** — the term keys are stored in `FileKeyStore.keyring` and are protected from swap when process memory locking is enabled successfully.
3. **Zeroed on lock or shutdown** — `ClearKeys()` overwrites every term key with zeros and drops the keyring, the generation binding and the key cache together (`FileKeyStore.Install`).

`WithKeyring` is the only accessor. `Unlock` returns no key material, and
nothing hands out a term key's bytes: callers receive the keyring and ask it to
seal or open.

#### WithKeyring Callback

Every operation that needs to seal or open (signing, export, key scan, store)
calls:

```go
keyStore.WithKeyring(func(kr *crypto.Keyring) error {
    // kr is open for the duration of this callback
    plaintext, err := kr.Open(sealed, crypto.AccountKeyContext(address))
})
```

`WithKeyring` takes a counted reference to the keyring under
`cacheLock.RLock()` and releases the lock before it runs the callback, so
`ClearKeys()` cannot zero the keyring while a caller is using it. If the
keystore is locked (`keyring == nil`) it returns an error immediately.

The callback runs without the cache lock because it is the caller's code and
it reads the store again: an admin service's key paths are the store's active
paths, read under `cacheLock.RLock()`. A Go `RWMutex` read lock taken a second
time by a goroutine that already holds one waits behind any writer queued
between the two, so a lock's `ClearKeys` arriving during an admin operation
used to deadlock the store, and with it signing, lock and shutdown.

`Get` calls no outside code, and it keeps the lock through its cryptographic
operation. Because no copy of a term key
is ever handed out, there is nothing to outlive either guard.

#### Keyring Lifetime and the Cache Lock

`FileKeyStore.cacheLock` is a single `sync.RWMutex` guarding the key cache,
the active generation and the keyring pointer with its count of callbacks:

| Operation | Guard | Can overlap with |
|-----------|-------|------------------|
| `Get`, `Scan` (decrypt under the lock) | `RLock` held throughout | Other `RLock` holders, and `WithKeyring` callbacks |
| `WithKeyring` callback | Counted reference, no lock held | Everything except the zeroing of its keyring |
| `ClearKeys()` | `WLock` to detach the keyring, then a wait for its callbacks | `WithKeyring` callbacks already running, until they return |
| `Unlock()` (open the keyring) | `WLock` to install the new keyring, then the same wait for the old one | Callbacks still using the old keyring |

Multiple keyring-backed operations proceed concurrently. When the signer
locks, `ClearKeys()` takes the `WLock` (waiting only for the short `RLock`
holders), detaches the keyring so the store reads as locked, releases the
lock, waits for every `WithKeyring` callback still using that keyring, and
then zeroes it. A new `WithKeyring` meanwhile is refused with
`ErrStoreLocked` rather than queued. A callback may read the store or call
`WithKeyring` again, but must not, on its own goroutine, call `ClearKeys`,
`Unlock`, or anything that reaches them (a lock, a reload with a
passphrase): they wait for the callback. A store mutation that a lock
overtakes leaves the signer locked: an entry into recovery does nothing on a locked
signer, whose next unlock reconciles the store. `Unlock` of a store already unlocked
publishes the new keyring at once and zeroes the old one the same way; an
unlock request on an unlocked signer does not reach it, since it verifies the
passphrase and answers from the session in service without reloading. This
prevents term-key use after zeroing. Decrypted request-owned `KeyMaterial`
can continue beyond key retrieval and is separately zeroed by the signing
executor.

#### Lock Path

Callers (the admin `lock_identity` handler and IPC disconnect cleanup) call
`productruntime.Runtime.Lock()` directly, which conceptually executes the following steps in order:

1. Set the lock runtime state to `Locked`; if it was already locked, return without side effects.
2. Run the identity lock callback (`performLockCleanup`). The key watcher stays running; while locked it marks the identity dirty instead of reloading keys.
3. Drain key users: cancel their contexts and wait for them to finish, before `passphraseLock` is taken.
   The key users are the holders that register with `KeyUseContext`: the
   rotating stage-table worker, rotating prepare and sign, ordinary `/sign`,
   base and cosigner-role `/sign/component`, `/sign/assemble`, cosigner
   external checks, and mnemonic export. For signing paths that require
   approval, the key use begins only after policy gates and operator approval
   (never spanning approval wait) and releases once loaded key material is
   zeroed and before blocking audit or console writes. Any signing or assembly
   request still before its final check sees its key use canceled (or its
   post-release check fail), zeroes its loaded key material, releases the key
   use, and withholds its signatures as `locked` (a request already past its
   final check returns, and one its client canceled answers 503). While this
   step waits for a registered key user, the keyring stays intact until the
   user releases; once step 4 clears the key session, any subsequent load fails
   as `locked`.
4. Acquire `passphraseLock.WLock`:
   - `keySession.Destroy()` — blocks until in-flight `GetKeyWithContext` calls release the
     session; request-wide draining is owned by the request server lifecycle.
   - Reinitialize the key session with the same `keyStore`.
   - `keyStore.ClearKeys()` — detaches the keyring under `cacheLock.WLock`,
     waits for the `WithKeyring` callbacks still using it, and zeros every
     term key.
5. Release `passphraseLock`.
6. Acquire `keysLock.WLock`, clear all identity key maps, release.
7. Notify the admin hub that the signer identity is locked.

The locks are never held simultaneously — each is acquired and released sequentially, avoiding deadlock.

Authenticated admin clients may request the same lock path explicitly with
`lock_identity`. The request is authorized with `identity.lock` for the bound
identity, whichever session sends it: the owner, or an `auth_only` observer
(`apadmin lock`), which locks without first unlocking a locked signer as an
owning login would, and without displacing the owner. `apadmin` handles local inactivity by disconnecting; the signer then
applies `lock_on_disconnect` in the normal disconnect cleanup path.

#### Shutdown Path

On `SIGINT` / `SIGTERM` / `SIGHUP` (a closed terminal or SSH session; a
`SIGHUP` ignored at start, as under `nohup`, stays ignored), or when a service
fails to start or serve, `internal/signerapp/startup.RunLifecycle` first ends
the context every service was started with, so the change queue notifier and
the rotating stage-table worker stop at once, then stops started services in
reverse start order.
It destroys the one product runtime and closes audit logging only when no stop
reports that a request handler may still be running:

All service stops share one 5 s shutdown deadline.

1. Close the API listener, cancel every in-flight request context, then
   `httpServer.Shutdown(ctx)` — drain in-flight HTTP requests. Every request
   context descends from one server base context, so a `/sign` parked on
   operator approval is rejected at once instead of holding shutdown until the
   deadline (and cannot be approved after the stop began).
2. Cancel and stop the SSH server.
3. `ipcServer.Stop(ctx)`: stop accepting new IPC connections, close every
   admin session (the owner, observers, one still logging in) and wait for
   their handlers until the deadline, so each writes its session entries
   first. The owner's end fails its pending approvals but does not lock: step
   6 ends the key uses instead. A handler still running at the deadline is a
   deadline error.
4. Stop the change queue notifier, which sends `changes_changed` to the
   owner's session off the change queue's writers: wait for it to exit until
   the deadline. A notifier still running then is in a write to a session
   step 3 closed; it uses neither the audit log nor key material, so its
   stop reports `ErrStillRunning`: the stop is incomplete, but teardown goes
   on and the notifier is left to the process exit.
5. Stop the rotating stage-table worker: wait for it to exit until the
   deadline. A worker still running then, in a stage table write that no
   cancellation reaches, writes no audit entries and holds no key material
   outside a key use, so its stop reports `ErrStillRunning`: the stop is
   incomplete, but teardown goes on and the worker is left to the process
   exit.
6. Call `EndKeyUses(ctx)` on the product runtime, with a 5 s deadline of its
   own:
   - stop the key watcher, for good: none starts again.
   - refuse every new key use (`KeyUseContext` returns a cancelled context, as
     while locked; the signer is not locked, which would run the lock cleanup
     and its unbounded drain).
   - drain the registered key users, as a lock does, but only until the
     deadline.
7. Write `SERVER_STOP`, or `SERVER_STOP_INCOMPLETE` naming every incomplete
   stop, and close the audit log. Everything up to here is bounded, so the
   record is written before the step that is not.
8. Call `Destroy()` on the product runtime:
   - stop the key watcher, refuse new key uses and cancel the contexts of
     the key uses already registered itself, as `EndKeyUses` does (all
     idempotent), so `Destroy` is safe on its own; it does not wait for
     registered key users, which is `EndKeyUses`'s bounded wait.
   - take the passphrase lock, so a lock cleanup racing shutdown cannot
     interleave.
   - `keySession.Destroy()` — drain in-flight key retrieval operations.
   - `keyStore.ClearKeys()` — zero every term key.
   The passphrase, session and keystore cache locks are taken without a
   bound, so a key operation stalled inside one (a hung filesystem) still
   holds shutdown, after its stop record.

A key user that still holds key material at the drain deadline decrypted its
own copy under the keystore's read lock (`Get`) or a counted reference
(`WithKeyring`), both of which `keySession.Destroy()` and `ClearKeys()` wait
for, so the session and keyring are cleared under it without disturbing it, and any load it starts afterward fails as locked. Its copy is zeroed when
it releases or is reclaimed by the operating system at the exit that follows.
`EndKeyUses` reports it, and lifecycle writes `SERVER_STOP_INCOMPLETE` instead of
`SERVER_STOP` and leaves the audit log open for that user's final record (a
key export writes one), after flushing its pending rate-limited summaries,
which a close would have written.

If any service stop fails, lifecycle writes a synced
`SERVER_STOP_INCOMPLETE` record with the service error. A deadline error means
a handler may still be executing, so lifecycle retains the audit logger and
runtime state until process exit; this avoids tearing dependencies down under
that handler and leaves the logger open for its final records, its pending
summaries flushed. The keyring is then not zeroed in process. A non-deadline
error is reported only after handlers have drained, so the logger is closed and
runtime key state is destroyed normally. The SSH server applies the lifecycle
deadline to its accept loop and connection handlers, and the IPC server to its
admin sessions' handlers, and each returns the deadline error rather than
treating an incomplete drain as success. The clean shutdown
destroy path stops watcher dispatch before draining key operations and zeroing
the keyring.

#### Process Memory Threat Model

While it runs, the signer holds decrypted key material, term keys and
passphrases in its memory. Reading the memory of a running signer is outside
aplane's threat model. Anyone who can do that can read its keys, and aplane
does not try to prevent it. That includes root on the host, a debugger
attached to the process, and a hypervisor with access to the guest's memory.

What aplane does defend is the boundary of that memory, so secrets never
leave the process:

- **Swap.** `mlockall()` locks every current and future page, so no page is
  written to swap.
- **Core dumps.** `RLIMIT_CORE` is set to 0, so a crash writes no memory image
  to disk.
- **Startup check.** `require_memory_protection: true` refuses to start unless
  both measures took effect (see Memory Protection under Keyring Encryption).
- **Process isolation.** The shipped systemd unit runs the signer as its own
  `aplane` user, with `CAP_IPC_LOCK` and `LimitMEMLOCK=infinity` for the lock
  and `NoNewPrivileges`. So only root and that user's own processes can read
  its memory. Run the signer under a dedicated user wherever it is deployed.

Within that boundary, aplane zeroes the secrets in buffers it owns once they
are no longer needed. This is defence in depth, not a guarantee. It shortens
how long a secret stays in memory, so a later leak finds less, but Go cannot
promise that no copy remains:

- **Strings.** Strings are immutable and cannot be wiped. Any API that takes
  or returns a secret as a string leaves a copy behind.
- **Library buffers.** Libraries keep buffers of their own that callers cannot
  reach. Examples are encoding/json's pooled encoder buffer and a
  `json.Decoder`'s input buffer.
- **The runtime.** It copies a goroutine's stack when the stack grows, and it
  does not clear memory it frees.

Code follows four rules:

- Hold secrets in buffers aplane owns: `[]byte`, `protocol.SensitiveBytes`,
  or `internal/secretbuf` for input that grows. Zero them on every exit path,
  refusals and early returns included.
- Where an API comes in both forms, use the one that takes bytes. Do not turn
  a secret into a string to call a function aplane owns; change the function
  to take bytes.
- Do not replace a library, or write a parser or encoder, only to avoid a copy
  the library makes. Record the copy under Residual Copies instead.
- A missed zeroing of a buffer aplane owns is a defect. A copy in a string a
  library forces, or in a library's own buffer, is not, provided Residual
  Copies lists it.

#### Passphrase Zeroing Discipline

Code that handles a passphrase holds it as bytes and zeroes them on every exit
path:

```go
defer crypto.ZeroBytes(passphrase)
```

This applies to:

- **IPC auth** — passphrase verified by unwrapping the keyring, then zeroed.
- **Unlock** — passphrase used to unwrap the keyring, zeroed immediately after `passphraseLock` is released.
- **Export request**: the passphrase is zeroed after verification on every exit path; mutable mnemonic buffers and serialized responses are zeroed after delivery. Admin streams are read with `protocol.FrameReader` rather than `bufio.Reader`: it refills only when empty (bufio slides partial frames and leaves the originals behind), clears every consumed byte and outgrown line buffer, and so leaves the decoded frame as its only mutable copy. Dropped notifications are cleared, closing a transport stream client clears raw frames still queued for a consumer that has stopped reading, and apadmin zeroes the secrets of a reply whose decode fails after filling them (`protocol.ZeroSensitive`). apadmin clears the display on dismissal, timeout, lock, disconnect, and program shutdown (whatever ends it), clears recovery-phrase replies still queued when its session ends, and rejects stale replies. Go rendering/encoding can create transient immutable strings; cleanup does not promise erasure of terminal captures or every runtime copy.
- **Startup auto-unlock** — `startPassphrase` from `TEST_PASSPHRASE` or `passphrase_command_argv` is zeroed once the startup unlock (`unlockAtStartup`) has used it, and on every startup failure before that.
- **Import request**: `import_key.mnemonic` is a JSON string decoded as `protocol.SensitiveBytes`, like every other secret on the admin wire. The handler zeroes it on every exit path, including a refusal before the import runs.
- **apadmin passphrase fields**: the login, unlock, backup export and confirm, restore, backup import and mnemonic export passphrases are byte buffers, never strings. `internal/secretbuf` grows them and zeroes every allocation they outgrow, and backspace zeroes the removed bytes. Each is zeroed once submitted, except that a login or unlock passphrase stays for another try until an attempt succeeds or ends in a serious error. Each is also zeroed when its form is left, when the signer locks or enters recovery, when the admin session ends and at program shutdown, except that a recovery keeps the passphrase of a backup import under way, whose commit sends it. A typed source token is zeroed at the same points. The recovery phrase typed into the import form is text the input component keeps, so it is dropped rather than zeroed, at each of those points but program shutdown. Each send works on its own copy, which belongs to the send command and is zeroed once that command has run, even when no client is connected and nothing is sent.
- **appass**: its passphrase and confirmation entries are byte buffers grown through `internal/secretbuf`. A mismatched confirmation zeroes that entry, and leaving the form or ending the program zeroes both; the confirmed passphrase moves to the action, which zeroes it once done, along with the copy read back from `appass-systemd-creds` for the round-trip check.
- **Key file payloads**: the payload's wire struct holds the hex text of a key's `private_key` and `recovery_entropy` in zeroable buffers, zeroed once it is used, on save and on load. A load still reads each value as a string in its canonical-JSON check (see Residual Copies for that and for what encoding/json keeps).
- **Admin frames**: the signer zeroes each frame read before login once it is handled, a login frame with a wrong passphrase before the next attempt is read, and each frame of an authenticated admin session once its message is handled. A request whose decode fails after some fields were filled has every `SensitiveBytes` value it already decoded zeroed (`protocol.ZeroSensitive`). Every handler whose request carries a `SensitiveBytes` field (unlock, backup, backup import commit, store passphrase change, restore preview, restore, installed template import, key export and key import) zeroes it on every exit path, including a refusal before the work runs. On the client, both transports zero each frame they encode, the auth and unlock passphrase copies are zeroed after the send, and a request is encoded once (its ID is read from the envelope, not from a second encoding). The IPC transport's `Authenticate`, `AuthenticateOnly` and `Unlock` take the passphrase as bytes, so apadmin's batch workflows, `apadmin policy` and apapprover hand over the buffer they read and zero it, with no string copy on the way; apapprover zeroes its passphrase once the login is done.

#### Residual Copies

Zeroing covers the buffers aplane owns. The copies below are made by code that
takes or returns strings, or keeps its own buffers. aplane cannot clear them,
and accepts them under the Process Memory Threat Model above. They stay in
process memory, which is excluded from core dumps and locked against swap
when memory protection is enabled, until the runtime reuses or frees it.

- **Imported recovery phrase.** apadmin's import form keeps the phrase in a
  `bubbles/textarea` model, which holds runes and makes a new string on every
  render; the sender converts that string once more. On the signer,
  `keyadmin.Service.ImportKey` turns the zeroed-after-use bytes into one string
  once the request passes its checks, because the key generators and
  algosdk's mnemonic functions take the phrase as a string and split it into
  word strings. Removing these copies would mean a zeroable text input in
  apadmin and a byte-based generator interface and mnemonic codec.
- **Store-root term keys.** `internal/crypto/store_root.go` encodes the
  keyring payload with `json.Marshal` and decodes it with a strict
  `json.Decoder` (`decodeJSONStrict`), because unknown fields must be refused.
  The marshal leaves the base64 text of every term key in encoding/json's
  pooled encoder buffer, which goes back to its pool uncleared, and the decoder
  copies the decrypted payload into an internal buffer that is never zeroed.
  The returned plaintext and the decoded term keys are zeroed; those two
  buffers are not. Hand-encoding and hand-decoding the fixed payload would
  remove them, at the cost of a second strict parser in modeled crypto code.
- **Key file payloads.** A key file's payload is JSON, so the private key and
  recovery entropy pass through encoding/json as hex text:
  `json.MarshalIndent` on save, and a strict `json.Decoder` on load. Those
  buffers keep copies, as for the store root, and the canonical-JSON check
  before the decode (`validateCanonicalJSONObject`) reads each value as a
  `json.Decoder` token, a string. The wire struct in
  `internal/keys/payload_codec.go` (`payloadWire`) holds both fields' hex text
  in buffers aplane owns (`secretHex`), zeroed once the wire struct is used,
  and decodes it in place; only a value written with JSON escapes or holding
  non-ASCII text, which no payload aplane writes contains, is decoded through
  a string. The decoded
  `Payload` holds the key as bytes, zeroed when the payload is released.
- **Hash state in the hash-based signers.** The SLH-DSA and leanSPHINCS
  primitives (`internal/crypto/slhdsa`, `internal/crypto/leansphincs`) hash
  SK.seed in PRF and SK.prf in PRF_msg, through Go's SHA-256 and HMAC and
  x/crypto's legacy Keccak-256. Each `Sum` finishes on a copy of the hash state,
  which holds the last block absorbed, and HMAC keeps its key-derived pads in
  its own state. The primitives clear their hash instances when an operation
  ends (leanSPHINCS after every call) and zero their own buffers; the copies
  inside the libraries remain. A hash written to clear its own finalization copy would
  remove them.
- **Exported recovery phrase.** The word encoders that turn a key into its
  recovery phrase return strings: algosdk's `mnemonic` package for Algorand
  keys, and `falcon-signatures/mnemonic` for BIP-39 words. The export copies
  the words into a byte buffer that is zeroed after delivery, but the
  encoder's strings remain. apadmin then draws the phrase on screen as a
  string, as it does every rendered value.
- **Admin request frames.** The signer decodes every strict admin request
  (`auth`, `auth_only`, and every post-auth request in `dispatchTable`) through `decodeRequest`, which uses a strict `json.Decoder`
  (`DisallowUnknownFields`) so unexpected fields are refused. The decoder
  copies the frame into an internal buffer that cannot be zeroed, so every
  request carrying a `SensitiveBytes` field (`auth`, `auth_only`,
  `unlock`, `change_store_passphrase`, `backup`,
  `commit_backup_import`, `preview_restore`, `restore_backup`, `export_key`,
  `import_key`, `import_installed_template`, and `source_token_set`) leaves a
  copy of its secret in that buffer, both on success and on decode refusal.
  The frame itself and the decoded `SensitiveBytes` fields are zeroed
  (including partial decodes on error); avoiding the decoder copy would mean a
  hand-written strict parser, which was declined for the same reason as for the
  store root.
- **Typed keys.** bubbletea reads every key press, and a paste whole, into
  buffers aplane does not own, and the key handlers name each key as a
  string. A login or appass passphrase, when the operator unmasks it, is
  rendered as a string. appass also hands the passphrase to `appass-systemd-creds` through a
  pipe, so that child process holds its own copy.
- **Other admin messages.** encoding/json's pooled buffers likewise keep
  copies of passphrases and exported phrases that admin messages carry, and
  `SensitiveBytes.MarshalJSON` returns its encoding to the encoder, which drops
  it unzeroed. Writing each value straight into one exact-size buffer without
  HTML escaping keeps this to one copy per value.
- **SSH private keys.** The client identity and the signer's host key are
  OpenSSH key files. aplane zeroes the bytes it reads from them once parsed,
  and, when it creates one, the raw Ed25519 key, the marshalled block and the
  PEM it writes. `x/crypto/ssh` keeps its own copy of the key in the
  `ssh.Signer` for as long as the signer lives, and its decoding and
  `encoding/pem`'s growing encode buffer leave further copies. apconsole
  reads the signer's host key only to derive its public half: no public key
  file is stored, and reading the public key from the private key file's
  header would need a hand-written parser.
- **Passphrase helper output.** os/exec copies a helper's stdout from its
  pipe into aplane's buffer through `io.Copy`, whose 32 KiB buffer holds the
  passphrase and is dropped unzeroed. aplane's own buffer is fixed-size and
  zeroed after use.
- **Source tokens.** The external check puts a token in a request header
  as a Go string, and the HTTP transport copies it again; see
  [External Source Tokens](#external-source-tokens). apadmin's batch prompt
  reads a token typed without a terminal as a line string, as it reads a
  passphrase.
- **Generated LogicSig and rotating keys.** Their seed is derived from a fresh
  mnemonic, so generation makes the words as strings; they go no further than
  the generator. Native key generation no longer makes words at all: an export
  derives them from the stored key when asked.

### Passphrase Command Helper Protocol

The signer supports an external command protocol for passphrase storage and retrieval, following the same pattern as Git credential helpers. This enables headless operation (auto-unlock at startup) and automated keystore management without human interaction.

**Configuration:**

```yaml
# identities/default/unlock.yaml, normally written by appass
passphrase_command_argv: ["/usr/local/bin/appass-file", "/var/lib/apsigner/identities/default/passphrase"]
passphrase_command_env:          # optional, process env is never inherited
```

Path resolution: the helper is configured in `identities/default/unlock.yaml`,
and its `passphrase_command_argv` elements are used as written; `argv[0]` must
be an absolute path. `config.yaml` has no passphrase helper field.

**Protocol contract:**

The verb is injected as `argv[1]` before the user's arguments. For example, `["/usr/local/bin/appass-file", "/var/lib/apsigner/identities/default/passphrase"]` with verb `read` executes `/usr/local/bin/appass-file read /var/lib/apsigner/identities/default/passphrase`.

| Verb | stdin | stdout | Required |
|------|-------|--------|----------|
| `read` | nothing | passphrase bytes | yes |
| `write` | passphrase bytes | passphrase bytes (read-back) | optional |

- **`read`**: Returns the stored passphrase on stdout. Exit 0 on success, non-zero on failure.
- **`write`**: Receives the new passphrase on stdin, stores it, then echoes the stored value back on stdout for round-trip verification. Exit non-zero if the write verb is unsupported — callers fall back to displaying the passphrase for manual storage.

**Output handling:**

- Exactly one trailing newline is stripped (not `TrimSpace` — leading/trailing spaces in passphrases are preserved)
- Output prefixed with `base64:` or `hex:` is decoded accordingly
- NUL bytes are rejected
- stdout is capped at 8 KB and collected in one buffer of that size, allocated once and zeroed after use, so it never grows and leaves no outgrown copy; stderr is discarded (a misbehaving helper could leak secrets to stderr)
- stdout must close within one second of the helper exiting; a process the helper left holding it fails the run, whatever the exit status, since it could still write

**Callers:**

| Caller | Verb | Purpose |
|--------|------|---------|
| `apsigner` startup (headless) | `read` | Auto-unlock signer at boot |
| `apstore initialize` | `write` | Store the chosen passphrase when a helper is already configured |
| `apadmin changepass` | `write` | Require manual entry of the old passphrase, then store the new passphrase after atomic key re-encryption |

`appass` setup does not go through `WritePassphrase`: for `appass-file` it
writes the passphrase file directly, and for `appass-systemd-creds` it invokes
the helper's `write` verb itself and runs its own round-trip check before
writing `unlock.yaml`.

**Round-trip verification (`write`):**

`WritePassphrase` sends the passphrase on stdin, captures the read-back from stdout, and compares using `subtle.ConstantTimeCompare`. A mismatch aborts the operation. For `changepass`, the current passphrase is always entered manually even when a helper is configured for startup auto-unlock. Key re-encryption is authoritative once committed; a later helper-write failure is reported as a warning and requires the operator to repair auto-unlock using the new passphrase.

**Security properties:**

| Property | Implementation |
|----------|----------------|
| Environment isolation | Process environment is never inherited; only `passphrase_command_env` entries and `CREDENTIALS_DIRECTORY` (systemd credential path) are passed |
| Binary validation | Must be executable, must not be group/world-writable |
| Path restriction | `argv[0]` must be absolute; `unlock.yaml` argv is used as written (only the legacy `config.yaml` field is resolved against the data directory) |
| Timeout | 5-second deadline with process-group kill (child processes included) |
| Output limit | 8 KB max stdout to prevent memory exhaustion |
| Constant-time comparison | Write round-trip uses `crypto/subtle` |

**Bundled helpers:**

- **`appass-file`** (dev-only) — Plaintext file helper. Stores the passphrase unencrypted on disk. Implements both `read` and `write`; `write` echoes stdin without re-reading the file, so the read-back comparison does not cover it. **Not for production** — the passphrase is readable by anyone with access to the file.

- **`appass-systemd-creds`** (production, Linux) — Encrypts the passphrase using `systemd-creds`, which binds the encrypted blob to the machine's TPM2 chip and/or host key. The credential file persists on disk across reboots but can only be decrypted on the same machine. Implements both `read` and `write` with round-trip verification. Requires **systemd 250+** (Ubuntu 24.04+, Debian 12+, RHEL/Rocky 9+). Not available on Ubuntu 22.04 or earlier.

  ```yaml
  # identities/default/unlock.yaml, normally written by appass
  passphrase_command_argv:
    - /usr/local/bin/appass-systemd-creds
    - /var/lib/apsigner/identities/default/passphrase.cred
  ```

  **How `read` works:**

  `appass-systemd-creds read` uses a two-tier strategy:

  1. **Preferred: `CREDENTIALS_DIRECTORY`** — When running under a systemd unit with `LoadCredentialEncrypted`, systemd (PID 1, running as root) decrypts the credential at service start and places the plaintext in a tmpfs at `$CREDENTIALS_DIRECTORY/aplane-passphrase`. `appass-systemd-creds` reads directly from this path. No root access required. The `CREDENTIALS_DIRECTORY` environment variable is automatically passed through to passphrase command helpers (the only exception to the env-isolation policy).

  2. **Fallback: `systemd-creds decrypt`** — When `CREDENTIALS_DIRECTORY` is not set (e.g., manual invocation outside a systemd unit), `appass-systemd-creds` calls `systemd-creds decrypt --name=aplane-passphrase <file> -` directly. This requires root or polkit authorization because `systemd-creds` must access the TPM2 device or host key.

  **How `write` works:**

  `appass-systemd-creds write` reads the passphrase from stdin, calls `systemd-creds encrypt --name=aplane-passphrase - <file>` to create the encrypted credential, verifies the round-trip by decrypting and comparing, then echoes the passphrase to stdout. Always requires root since `systemd-creds encrypt` accesses the TPM2/host key directly. This is a one-time operation for `appass` setup or passphrase change.

  **Credential naming:**

  The `--name=aplane-passphrase` flag binds the credential to that specific name. The encrypted blob cannot be decrypted under a different name, preventing it from being repurposed by other services. The same name must appear in both `systemd-creds encrypt` and the `LoadCredentialEncrypted` directive.

  **Key material selection:**

  `systemd-creds` automatically selects the best available key material:

  | Available | Encryption binding | Security level |
  |-----------|-------------------|----------------|
  | TPM2 + host key | Hardware chip + file on disk | Strongest — disk theft alone is insufficient |
  | TPM2 only | Hardware chip | Strong — requires physical machine |
  | Host key only | File at `/var/lib/systemd/credential.secret` | Weaker — disk clone is sufficient to decrypt |

  Check what your machine supports:
  ```bash
  systemd-creds has-tpm2
  ```

  If the machine lacks a TPM2 chip, the credential is bound only to the host key (a symmetric key file on disk, readable only by root). This protects against casual file reads but **not** against an attacker who can clone the entire disk. For stronger protection on non-TPM2 machines, a custom helper integrating a secrets manager (HashiCorp Vault, cloud KMS, etc.) is recommended.

  **Persistence across reboots:**

  The encrypted `.cred` file is a regular file on disk — it survives reboots. On each service start, systemd re-decrypts it using the same TPM2/host key. The decrypted plaintext in `$CREDENTIALS_DIRECTORY` is ephemeral (tmpfs) and disappears when the service stops or the machine powers off.

  **What it protects against:**

  | Threat | Protected? | Notes |
  |--------|-----------|-------|
  | Disk theft (machine off) | Yes (with TPM2) | Credential bound to hardware chip |
  | Disk cloning | Yes (with TPM2) | TPM2 state cannot be cloned |
  | Unauthorized file read | Yes | `.cred` file is encrypted; plaintext only in root-owned tmpfs |
  | Root on running machine | No | Root can read `$CREDENTIALS_DIRECTORY` or dump process memory |
  | Disk theft (no TPM2) | No | Host key is on the same disk |

See [USER_INSTALL.md](USER_INSTALL.md#systemd-install) for the operator setup steps (verifying TPM2, initializing the keystore, configuring `appass`, rotating the passphrase, and migrating to a new machine).

**Writing a custom helper:**

A helper is any executable that accepts a verb as its first argument. Minimal shell example:

```sh
#!/bin/sh
case "$1" in
  read)  security find-generic-password -s apsigner -w ;;
  write) security delete-generic-password -s apsigner 2>/dev/null
         read -r pass
         security add-generic-password -s apsigner -w "$pass"
         echo "$pass" ;;
  *)     exit 2 ;;
esac
```

Helpers that only support `read` should exit non-zero on `write`. The caller will fall back to displaying the passphrase for manual storage.

### Bounded Authorization

Bounded1 requires the base spending signature on every accepted transaction.
Composer-owned checks reject rekey-plus-transfer, close, clawback, unsupported
types, and over-ceiling fees before signing. The only rekey authority is the
spending key, and an account may declare no rekey operation at all. See
[ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md).

### Outbound Chain Reads

The signer reads the chain itself in two places, both through
`internal/signerapp/chainread`: its own algod, for a rotating account's
authorizer, for an asset an operator confirms into the ASA set, and for the
accounts' authorizers an agent reads (`/accounts/authorizers`); and, only
when `networks.<token>.indexer` is configured, an Indexer, for the stage a
rotating recovery search tries first. Both are chosen from the key's genesis
hash and are file settings, not admin settings.

The signer has no built-in Indexer. The installer's generated config names
Nodely's public Indexer for MainNet and TestNet, with no API token, beside
the algod endpoints it names from the same provider. Whoever runs the
configured Indexer learns which rotating accounts the worker looks up, as
whoever runs the configured algod learns which accounts it reads. Deleting
`networks.<token>.indexer` and restarting the signer ends that outbound read
for the network; the setting is read at start. The installer never rewrites
an existing `config.yaml`, so only a fresh install carries the entry.

The Indexer read proposes and never decides. The candidate is derived from
the seed and accepted only when its address equals the authorizer the
signer read from its own algod, the check every search probe makes. What a
wrong or hostile Indexer can do:

| It does | Effect |
|---|---|
| Supplies a well-formed spend with a false stage | One derivation and its time charged to the grant, a miss, then the normal search with one stage less to spend; with one stage left, the search does not run |
| Supplies an old spend | Rejected: its rekey target must be the authorizer algod reports |
| An HTTP proxy from the environment sits in the path | It sees the account looked up and can answer as the Indexer, with the same effects as a hostile Indexer; for an `http://` Indexer it also sees the token. An `https://` Indexer keeps the token from it |
| Answers slowly or not at all, or fails to answer | At most 10 seconds of the worker; then that network's Indexer is not asked for 60 seconds, and the lookups of other accounts in that time ask nothing, come back `unavailable` at once and search without it. Lookups run inline in the worker's one pass, so a stalling Indexer costs a pass at most one timeout a minute, not one per account. Only failures to reach the Indexer or be answered pause it; an answer refused for its body is `unavailable` for that account alone |
| Puts a result the account did not send first, or anyone on chain sends a zero-amount clawback naming the account | No outgoing rekey, and the search runs as without an Indexer. Any clawback address of any asset can do this for one minimum fee, so the shortcut can be suppressed, never turned into a wrong stage |
| Sends a huge or malformed body, or redirects | Refused past 128 KiB, on any syntax error, repeated key or second result, or the redirect itself; the lookup is `unavailable` |
| Supplies false candidates on every grant | One derivation per grant, from that grant's budget; a grant starts per authorizer per unlock, or by an operator |

For `aplane.rotating-triple-xmss.v1` that one derivation is dearer: a
stage's address needs the public tree of its run of 1,024 stages, so a false
stage in a tree the signer has not built costs a full tree build at a tree
index the Indexer chose (seconds of CPU and about 4 MiB), and the built tree
takes one of the account's three slots in the tree cache (16 across
accounts), evicting the least recently used. An evicted live or next tree is
built again when it is next needed. The cost stays bounded: once per grant,
charged to the grant's active time like any probe, so within
`rotating.recovery_timeout` for an automatic grant.

It cannot make the signer accept a stage, change what is signed, write a hint
into the stage table, or widen a search. At the edge of an automatic
allowance it can end a search one stage early. Nothing it sends reaches a log
line, status field or error except a transaction ID of the right form; the
Indexer's token is in none of them. The lookup opens no seed and is not a key
use.

Configuring one exposes two things: the Indexer provider learns which
accounts the signer asks about (the algod provider already learns that from
the authorizer reads), and the signer parses one more provider's responses.
A lookup is one request for one result (`lookupLimit`), the account's
newest outgoing rekey, and never a further page: `next-token` is ignored. The
result is used only if its top-level sender is the account; otherwise the
outcome is `no_outgoing_rekey` and the search runs without the lookup. It can
be another sender's because the Indexer's sender role also matches a
clawback's asset sender, and a zero-amount clawback needs no opt-in by the
account it names: any address that is the clawback address of any asset can
send one naming any account as asset sender, rekeying its own sender, at one
minimum fee, and so suppress the lookup after the account's spend.
Suppressing it gains nothing but the search the signer would have run
anyway. A larger limit would only multiply that negligible cost, not prevent
it, so the lookup asks for one result: the simplest rule, and the lightest
query for the Indexer, whose database stops at the account's newest
matching transaction instead of walking back through older ones. The signer
decodes the response itself, into only the fields the lookup checks
(`internal/signerapp/chainread/lookup_decode.go`), under one set of rules:
the whole body is read first, and one longer than 128 KiB is refused before
anything is decoded, and only a clean end of the body makes it complete, so
one the transport reports cut short (a Content-Length longer than the body,
a chunked stream without its end) is refused too; the body must be a single JSON object followed only by
whitespace, checked whole, so trailing data, truncation or a syntax error
anywhere refuses it even after a matching result; `transactions` may appear
once, every element is read, and a second element refuses the answer, the
result being used only after the whole document is read; keys are compared byte for byte, without case or
Unicode folding, a key written with an escape sequence is refused, and a key
the lookup reads appearing twice in one object refuses the answer; every
kept field has a fixed bound and form (a transaction ID or address its
length, a program 16,000 bytes, the largest a group's pooled LogicSig size
allows, all written without escape sequences); everything else is scanned
past without being kept. So a lookup allocates at most the 128 KiB body
buffer, one program of at most 16,000 bytes, and the syntax check's nesting
stack, about 340 KB measured at worst, whatever the response holds;
the SDK's models would have decoded a 1 MiB body of empty results into
gigabytes. The request goes over the lookup's own HTTP transport, not the
process default: keep-alives are off, so each lookup opens one connection
and its token-bearing GET is never replayed on a reused one that died;
response headers are capped at 16 KiB; the dial, TLS handshake and wait for
headers each have a timeout within the 10-second deadline; no compression is
asked for; and any response outside 2xx, redirects included, is refused
unread. Like the signer's algod client (a clone of the process default
transport), it takes an HTTP proxy from the environment (`HTTPS_PROXY`,
`HTTP_PROXY`, `NO_PROXY`). A configured proxy sees which account is looked up
and can answer as the Indexer, and for an `http://` Indexer it also sees the
token in clear; use an `https://` Indexer when a proxy is in the path.

### External Source Tokens

A cosigner whose policy document has external checks makes REST lookups
before it signs (see
[ARCH_POLICY.md](ARCH_POLICY.md#external-sources-and-checks)). Each lookup is
one `GET` of the source's `base_url` with the check's rendered path and query,
which carry the facts the check names (an address, an asset, an amount), and
these headers: `Accept: application/json`, `Cache-Control: no-store`,
`User-Agent: apsigner/<version>`, `X-Aplane-Request-Id` (16 random bytes in
hex, fresh per lookup), and, when the source declares a `token`, the token
in the header the source names, after its prefix. Nothing is sent for a
request the policy or the invariants refuse. An `https://` source takes the
environment's proxy and the system roots, or its pins instead; an `http://`
source takes no proxy and is reached only on a loopback address.

A token's custody:

- **At rest.** It is kept in the store, never in a policy document: one
  term-encrypted file per policy selector under the store keyring, as a key
  file is ([ARCH_STORE.md](ARCH_STORE.md#source-token-files)). It is
  re-encrypted with the store on a passphrase change, and sealed again under
  the current term when restore, rollback or rebuild writes it.
- **Where it is sent.** A token is bound to the destination its set
  confirmed: the source's `base_url` as written, its `tls_pins`, its token
  `header` and its `prefix`, digested into a binding
  (`policy.ExternalSourceV1.TokenBinding`) that the token file keeps beside
  the token. A lookup sends the token only when that binding matches the
  source the request's captured document defines; otherwise it refuses with
  `token_not_set` and sends nothing. So a policy change that points a source
  elsewhere does not take its token along, and an admin session, which can
  replace a token but never read one, cannot read one out by sending it to a
  server of its own either: the token goes only where a set put it. A set
  carries the binding the operator was shown, and the signer compares it
  with the live policy's under the store mutation lock, so a policy apply
  between the look and the set is refused
  (`source_token_destination_changed`). apadmin shows the destination and
  asks before it reads the token; the TUI shows it beside the token field; a
  token read from stdin needs `--binding`, which `apadmin source token list
  SELECTOR` prints. The binding is no secret and does not authenticate the
  source: TLS and the pins do that.
- **In memory.** Only while the keyring is open, in an immutable token
  index a reload decrypts. The node holds it while it is unlocked; an unlock
  request on a node already unlocked reloads nothing, so it neither replaces
  nor clears the index. An entry into recovery outside an unlock drops the
  index with the key maps, though the keyring that decrypts the token files
  stays open, and the reconcile that lifts recovery publishes it again; an
  unlock begun in recovery whose load fails after reading the token files
  leaves the index it published. No lookup runs in recovery, since a lookup
  runs only inside a key use, which recovery refuses. Lock cleanup zeroes the index once every lookup
  has been canceled and released, and a replaced index is zeroed when its
  last reader releases it.
- **Over the admin protocol.** It travels in one message,
  `source_token_set`, as a sensitive value the server zeroes after use. No
  admin message returns it, and no response, audit entry, log line or error
  carries it; `source_token_list` reports names, set times, bindings and
  states, and where each source sends its token. The
  three messages require `policy.update` and are not open to `auth_only`
  sessions. apadmin reads it from a no-echo prompt or stdin, never from the
  command line.
- **Which sources have a token** is itself readable only at
  `policy.update`, on every path: `source_token_list` requires it,
  `get_policy_document` names no token source, and `check_policy`, which
  needs only `policy.view`, gives its missing-token warnings
  (`external_check:token_not_set`) only to a session that also has
  `policy.update`. For any other session the names are not known: no
  names and no missing-token warning, as on a locked node. The server asks
  the authorizer about `policy.update` for this without making it a request,
  so a session without it is not audited as denied. An export of a cosigner
  records which sources have a token, and each one's binding, only when its
  session could read them.
- **In backups.** A backup carries each cosigner key's tokens with the key,
  encrypted under the export passphrase the requesting session supplies
  ([ARCH_STORE.md](ARCH_STORE.md#export-and-archive-shape)); the node
  default's tokens are not carried. Creating a backup (`backup`) and exporting
  it (`read_backup_chunk`) need `identity.backup`, as they do for the key
  records in the same archive. An admin session able to create and export a
  backup can therefore carry a key's tokens off the node, encrypted under a
  passphrase it chose. That is the same exposure as the key records, and no
  wider. Backup create and export are not limited by session origin, as key
  import and export are; the admin protocol is carried only over the local
  IPC socket, so every admin session is a local one. Restore preview, the
  restore result and `apstore verify` name the sources a key has tokens for,
  never a token.
- **Removal.** Removing a token deletes it from the selected generation.
  Generations minted while it was set keep a copy, encrypted, until they are
  pruned, and every backup made while it was set keeps one under its export
  passphrase, so revoking a token means revoking it at the service.
- **Damage.** `apstore source token discard`, run with the daemon stopped
  and the store passphrase, deletes a token file that no longer decrypts
  without reading it. It is an offline tool and writes no audit record.

The limit: a token placed in a request header is a Go string, which cannot
be zeroed. That copy, and those the HTTP transport makes, live until the
request is garbage collected. Zeroing covers the index and the admin
buffers, not them. A source that is sent a token learns it, as any service
that issues one does; whoever runs a proxy in the path of an `https://`
source sees the destination but not the token.

### Model Provider Payer

An ask's own boundary is in [ARCH_SHELL.md](ARCH_SHELL.md#embedded-agent-ask):
who may start one, the consent, the tools, and the watch that stops it at
the first failed submission. The model acts with the person's signer
connection, so the signer's policy and approvals decide everything it
signs, as they do for the person; a policy that needs review is how to keep
a person in each transfer. This section covers the money a model provider
holds itself.

The bundled `zerosignal` plugin pays for each model turn in USDC from a
payer account of its own:

- **The seed at rest** is `plugin-state/zerosignal/payer.key`, not
  encrypted, so a turn needs no unlock. The plugin requires 0600 in a 0700
  directory, owned by the user and not a link, and runs only under the
  host's lock and the platform sandbox. Whoever can read the client data
  directory as that user can spend the payer: it should hold only what is
  meant for inference, and its seed is backed up with the ledger.
- **What it signs** is checked by the plugin before the seed is read
  (`plugins/zerosignal/README.md`, "Payer signing policy"): during a turn,
  only the escrow operations of tickets the spend ledger reserved, at their
  ceilings, from the payer on mainnet to the pinned escrow app or of USDC,
  with no rekey or close-out. Deposits, refunds, closing the deposit and
  transfers out are signed only for a typed `zs` command, after the person
  confirms, each by a signer made for that one transaction or group.
- **Moving funds out** takes `zs withdraw`, typed by the person; neither the
  model nor a script can run a provider's commands (`ErrProviderCommand`).
  apshell shows the transfer in its own words from the provider's re-read
  status, and accepts a destination only if the command named it and the
  host resolved it to an account the signer holds, never the payer itself
  (`CheckProviderTransfer`).
- **Spending** is bounded by the per-ask and per-UTC-day caps in
  `settings.json`, against a ledger that counts each ticket at its ceiling
  until chain evidence resolves it. ALGO fees are bounded per transaction.
- **Outbound reads.** The plugin reads the payer, its pool and its tickets'
  escrow boxes from the SDK's mainnet algod (Nodely's public endpoint),
  whose operator learns the payer's address. It never asks an Indexer, so
  recovery does not look up the payer's history. Questions, tool results and
  answers go to ZeroSignal nodes under the plugin's TEE setting.

### Defense in Depth

| Attack Vector | Mitigation |
|---------------|------------|
| Credential guessing | No shared secret exists; SSH public-key authentication only |
| SSH key compromise | Per-key revocation closes the key's connections and refuses its next handshake; the key grants no admin capability |
| Timing attacks | SSH signature verification; no secret comparison on the HTTP path |
| Secrets leaving process memory | `mlockall()` keeps pages out of swap, core dumps disabled, zeroing shortens how long secrets stay in memory. Reading a running signer's memory is outside the threat model (see Process Memory Threat Model) |
| Swap file leakage | Memory locking prevents swap (`require_memory_protection: true` enforces this) |
| Socket hijacking | Permissions check, symlink rejection |
| Blind signing | TxnBytesHex required, transaction verification |
| Foreign LSig resource manipulation | `lsig_resources` is advisory; incorrect hints cause submission failure, not security bypass |
| Hostile Indexer | Its stage is a candidate the seed derivation must confirm against algod's authorizer; one bounded lookup per grant (see Outbound Chain Reads) |
| LogicSig delegation | "Program" prefix blocked (prevents standing spend authorization) |
| MITM on SSH | TOFU host key verification via known_hosts |
| Cache tampering | HMAC-signed cache files (see below) |
| Policy tampering | Each policy document in the selected generation (`default.json` and every `policies/<selector>.json`) has a `.hmac` sidecar that authenticates its exact bytes with a key derived from the product store's current term key; missing or mismatched policy integrity on any document fails the whole policy load |
| Plugin filesystem access | External plugins require OS sandboxing and checksum verification |
| Manual production startup | `.prod` signer data marker blocks startup unless systemd-managed |

Production-managed signer data directories contain `.prod`. When this marker is
present, `apsigner` refuses manual startup unless `APLANE_SYSTEMD_MANAGED=1`
or parent PID is 1, so operators use the managed service path with the expected
passphrase helper and memory-protection settings.

### Cache Integrity Protection

apshell uses local cache files to store aliases, sets, signer addresses, and other user data. These caches are protected against tampering using HMAC-SHA256 signatures.

**Why cache integrity matters:**
- An attacker who modifies `alias_cache.json` could redirect payments to malicious addresses
- Modified `signer_cache.json` could cause transactions to be signed by wrong keys
- Cache tampering is a local attack vector that bypasses network security

**Implementation:**

```
┌──────────────────────────────────────────────────────────────────┐
│  Signed Cache Format                                             │
│                                                                  │
│  {                                                               │
│    "version": 1,                                                 │
│    "data": "<base64-encoded cache JSON>",                        │
│    "hmac": "<hex-encoded HMAC-SHA256 signature>"                 │
│  }                                                               │
└──────────────────────────────────────────────────────────────────┘

On save:  data → JSON serialize → base64 encode → HMAC sign → write
On load:  read → verify HMAC → base64 decode → JSON deserialize → data
```

**Key management:**
- A 256-bit random signing key is generated on first use
- Stored in `cache/.cache_key` with mode 0600
- Key is unique per installation (different key per machine/user)

**Protected caches:**
| Cache File | Contents |
|------------|----------|
| `cache/alias_cache.json` | User-defined address aliases |
| `cache/set_cache.json` | User-defined address sets |
| `cache/signer_cache.json` | Signer address → key mappings |
| `cache/<network>_asa_cache.json` | ASA metadata by network context token |
| `cache/<network>_auth_cache.json` | Rekeyed account auth addresses by network context token |

**Failure behavior:**
- If HMAC verification fails, a security warning is displayed
- The cache is not loaded (starts fresh)
- User is alerted to potential tampering

## Summary

| Aspect | HTTP (apshell) | IPC (apadmin) | SSH Tunnel |
|--------|-------------|-------------------|------------|
| Auth credential | Enrolled SSH key of the connection | Passphrase | Enrolled SSH key |
| Auth frequency | Every request | Once per connection | Once per tunnel |
| Authorization | Authorizer interface | Authorizer interface | Transport only; tunneled HTTP requests authorize separately |
| Connection model | Stateless | Persistent session | Persistent transport |
| Security boundary | Possession of the enrolled private key | Knowledge of passphrase | Possession of the enrolled private key |
| Target user | Scripts/automation | Human operator | Remote agents/users |
| Key management | Yes (admin endpoints) | Yes | No |
| Signing approval | Via policy or TUI | Direct approve/reject | Via policy or TUI |
| Audit logging | Per-request | Session and action attribution | Connect/disconnect plus tunneled request/admin audit |

The multi-channel design separates concerns:
- **HTTP**: Optimized for automation, scriptability, stateless operation
- **IPC**: Optimized for human interaction, key security, session management
- **SSH**: Secure transport and the single client authentication step (enrolled public key)

**Admin endpoint separation:** `/admin/generate` and `/admin/keys` use
separate stable actions (`keys.generate`, `keys.delete`) from signing
(`sign.request`). The closed product allowlist names each action explicitly, so
adding a known action does not accidentally expose it; an enrolled client key
holds the `client` role and never an administrative action.

## Source of Truth

Primary implementation files:

- `internal/auth/authorizer.go`
- `internal/authz/authorizer.go`
- `internal/signerapp/adminserver/session.go`
- `internal/signerapp/adminserver/handlers.go`
- `internal/signerapp/daemon/http_auth.go`
- `internal/signerapp/daemon/product_authenticator.go`
- `internal/signerapp/daemon/http_runtime.go`
- `internal/signerapp/daemon/admin_services.go`
- `internal/signerapp/daemon/audit_attribution.go`
- `internal/signerapp/audit/audit.go`
- `internal/signerapp/chainread/reader.go`, `lookup.go`
- `internal/security/memory.go` (memory locking and core dumps), `internal/secretbuf/`, `internal/protocol/sensitive.go`

Compatibility-bearing references:

- `internal/protocol/error_codes.go`
- `internal/protocol/messages.go`
- `docs/ARCH_CONTRACTS.md`
