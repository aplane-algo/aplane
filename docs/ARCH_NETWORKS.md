# Network Context Architecture

This document explains how APlane names networks, selects node endpoints,
partitions client state, and maps signer policy to transaction chain identity.
Compatibility-bearing field names, wire shapes, and validation rules remain in
[ARCH_CONTRACTS.md](ARCH_CONTRACTS.md).

## Core Model

APlane uses a **network context token** as a local namespace. The token is a
human-chosen string such as:

- `mainnet`
- `testnet`
- `betanet`
- `voi_mainnet`
- `localnet`
- `private-dev`

The token is not a cryptographic chain identity. It is used to select local
configuration and state:

- client default network selection,
- client network allow-list checks,
- client algod endpoint lookup,
- client cache partitioning,
- signer TEAL compilation endpoint lookup,
- signer ASA transfer guard buckets,
- plugin execution context,
- SDK config behavior.

This network context token is a configuration key, not a credential: client
authentication is the enrolled SSH key. SSH authentication
completes before transaction network context is evaluated and does not bind a
connection to one network token.

Cryptographic chain identity comes from transaction `GenesisHash`. `GenesisID`
is display and diagnostic data only in signer policy and planning paths.

## Token Syntax

Network context tokens are intentionally filesystem-safe because they are used
in cache filenames and config map keys.

Valid tokens:

- are 1-64 characters,
- start with a lowercase ASCII letter or digit,
- contain only lowercase ASCII letters, digits, `_`, or `-`.

Invalid examples:

- `VoiMainnet` - uppercase characters,
- `_voi` - starts with `_`,
- `voi/mainnet` - contains `/`,
- empty string.

The source of truth is `internal/config/networkid.go`.

## Built-In Algorand Tokens

The tokens `mainnet`, `testnet`, and `betanet` are reserved for the canonical
Algorand networks. Their genesis-hash mappings are compiled into the source:

| Token | Genesis hash |
|-------|--------------|
| `mainnet` | `wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=` |
| `testnet` | `SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=` |
| `betanet` | `mFgazF+2uRS1tMiL9dsj01hJGySEmPN28B/TjjvpVW0=` |

Custom config cannot remap those built-in hashes and cannot assign custom
hashes to the reserved token names.

A client may point any token at any algod, so `apshell` also refuses a reserved
token whose algod reports another genesis hash: `network` does not switch to
it, and nothing is planned, signed or submitted on it. Any other token,
`localnet` included, may stand for any chain.

The source of truth is `internal/config/genesishash.go`.

## Client Behavior

`apshell` loads client config from `config.yaml` in `APCLIENT_DATA` or the
directory passed with `-d`.

Relevant fields:

```yaml
network: voi_mainnet
networks_allowed:
  - voi_mainnet
networks:
  voi_mainnet:
    algod:
      server: http://localhost:4001
      token: your-token
```

`network` is the startup context token. `networks_allowed` is an optional
allow-list; an empty list means every syntactically valid token is allowed.
`networks` is keyed by network context token. `networks.<token>.algod` selects
the algod endpoint. Top-level `algod` is not part of the current client config
schema.

The `network <token>` command switches the active client context after syntax
and allow-list validation, and only once the token's algod reports a supported
consensus version and, for a reserved token, that network's genesis hash
(`engine.ValidateAlgodNetwork`). The token then drives endpoint lookup and local
client state selection. Cache paths are token-scoped, so `voi_mainnet` has a
different client cache namespace than `testnet`.

## Signer Behavior

`apsigner` process config also uses network context tokens:

```yaml
teal_compile_network: voi_mainnet
networks:
  voi_mainnet:
    algod:
      server: http://localhost:4001
      token: your-token
    genesis_hash: "base64-or-hex-32-byte-genesis-hash"
```

`teal_compile_network` selects the algod endpoint used for TEAL compilation.
`networks` is keyed by token. `networks.<token>.genesis_hash` maps a custom
transaction genesis hash to that token for signer policy and signing-plan
validation. Top-level `algod` and `genesis_hash_networks` maps are not part of
the current config schema; use `networks.<token>.algod` and
`networks.<token>.genesis_hash`.

Each custom network token has at most one configured genesis hash. If two
private or local networks have different genesis hashes, they must use distinct
network tokens or the token's config must be updated when switching instances.

At startup, the signer builds an effective resolver by merging built-in
Algorand mappings with configured custom mappings. Config load fails closed on:

- invalid token syntax,
- invalid genesis hash encoding or length,
- attempts to use reserved tokens for custom hashes,
- attempts to remap built-in genesis hashes,
- duplicate hashes mapped to different tokens,
- duplicate custom tokens mapped to different hashes.

Backups carry no network mappings or connection configuration; a restored
key resolves networks with the destination's resolver.

## Transaction Planning

Every signing path validates every transaction against the genesis-hash
resolver before any policy runs: the signer planner for `/sign`, the
bounded-cosigner and cosigned user-component paths, a cosigner's component
requests, and both rotating paths (`/sign/rotating/prepare` and
`/sign/rotating/sign`, in addition to matching the key's bound network). The
gate exists so that asset references, whose IDs
differ per network, are never evaluated without a known network; it applies to
every transaction so that no path has to prove it carries no asset reference.

Rules:

- unknown transaction genesis hashes are rejected,
- all transactions in a group must have the same `GenesisHash`,
- `GenesisID` differences do not reject an otherwise same-hash group,
- `GenesisID` may still appear in descriptions and diagnostics.

This prevents a display string from becoming the trust anchor for policy.

This APlane release accepts exactly consensus v42 and v43, which share one
compiled authorization/resource contract. Client transaction construction validates
algod's reported consensus identifier before using suggested parameters. First-party planning and executable
workflows refresh that validation before asking apsigner to plan, requesting
signatures, or submitting/simulating pre-signed bytes, so prebuilt and
plugin-produced groups cannot bypass it. A successful SuggestedParams check is
reused for at most 30 seconds by the same algod client, avoiding a redundant
round trip inside one interactive workflow; changing the active network or
algod client invalidates it. Other identifiers fail closed. The signer itself
remains network-independent: during `/plan` or `/sign` it validates the
transaction genesis hash for policy context, then applies the shared v42/v43
LogicSig and native-PQ rules.

The same read gives the client the active algod's genesis hash and genesis ID.
Before anything is sent to `/plan` or `/sign`, the client refuses an active
token reserved for a network with another genesis hash, and any transaction
that is not for the algod's network (`internal/engine/active_network.go`,
`checkActiveNetwork`). The signer's gate refuses only a genesis hash it does not
recognize; a transaction for another network it knows would be signed under
that network's policy and then sent to the active algod, whose operator would
hold a transaction valid on the other network. The check compares each
transaction's genesis hash, and its genesis ID when it sets one, and names the
position by zero-based index. Transactions apshell builds take their genesis
from the active algod and pass that comparison; it matters for those that carry
their own: a plugin draft (default and `presign-plan` group modes), a plugin's
`pregrouped-signed` group, which is refused before it is sent to algod, a
transaction file given to `sign` or JS `sign()`, and the requests JS `plan()`
sends, passthrough entries by their inner transaction. A `plan()` request whose
bytes are not a canonical transaction is refused before `/plan`, as the signer
would refuse it. The check runs in four places: `checkReadyToSign`, before
every `/sign` route; `SignAndSubmitWithPluginSigners`, on a `presign-plan`
draft before its plan requests are built, after which its `/plan` request goes to
the signer connection directly; `RequestGroupPlanWithContext`, on the decoded
requests before `/plan`, for JS `plan()`; and
`SubmitPregroupedSigned`, before a plugin-signed group is sent to algod. An algod
that reports no 32-byte genesis hash is refused. The check reuses the consensus
read, so it adds no algod call; that read is kept per algod client for up to 30
seconds, so an algod whose URL is pointed at another network within that time
passes on the network it served when it was read.

V43 adds the requirement that an account's minimum balance must equal the base
minimum before closing. Algod 5.0.4 also enforces this at admission and simulation
on v42. Client single-payment close-out preparation checks algod's aggregate
`min-balance`, including application size sponsorship. The ledger remains
authoritative for resource changes within atomic groups and after preflight.

Rotating accounts (`signing_flow: rotating1`) are the one exception. Their
prepare and sign endpoints, and the background stage table fill, read the
account's authorizer, and the round of that read, from the signer's own
node, because the signer must never trust a client's claim about which
stage is live. The rules for that read (`internal/signerapp/chainread`):

- the node is chosen from the key file's genesis hash through the same
  genesis-hash resolver, then `networks.<net>.algod`,
- the node's own `/versions` genesis hash must equal the key's, so a
  misconfigured network entry cannot supply another network's state,
- a missing mapping, a missing algod entry, an unreachable node, or a
  malformed answer refuses the request; the signer never falls back to a
  client-supplied value,
- every read is bounded (20 s), so a stalled node cannot hold the signer.

Signing never involves an Indexer: the signer needs only the account's
current authorizer, never its history. Ordinary `/plan` and `/sign` remain
network-independent.

The one optional Indexer read is the stage table worker's. When a recovery
search for a rotating account starts, the worker may look up the account's
last rekey to choose the stage it tries first
([ARCH_SIGNING.md](ARCH_SIGNING.md#rotating-accounts-rotating1)). The
Indexer is configured per network on the signer only, beside its algod:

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

- it is chosen as algod is: the key file's genesis hash, through the same
  resolver, to a network token, then `networks.<net>.indexer`. Without one the
  worker searches as it would anyway; it is never derived from the algod URL
  and no public provider is built in. The installer's generated config names
  Nodely's public Indexer for `mainnet` and `testnet`, beside the algod
  endpoints it names from the same provider; that is configuration an
  operator can read and remove, not a default in the signer,
- every transaction it returns must carry the account's genesis hash, or the
  answer is treated as another network's (`wrong_network`) and ignored,
- its answer is a candidate only: a stage is accepted when the address
  derived from the seed equals the authorizer read from the signer's own
  algod,
- a lookup is bounded: 10 s, one request for one result (a response that
  holds a second is refused, and no further page is asked for), a 128 KiB
  body read whole and checked as one JSON document, 16 KiB of headers, its
  own connection with no keep-alive, no redirects, one attempt per grant,
  and only the fields it checks are decoded. The result is used only if the
  account sent it: the Indexer's sender role also matches a clawback's asset
  sender, and any clawback address of any asset can name the account in a
  zero-amount clawback, with no opt-in, at one minimum fee, which leaves the
  search as without an Indexer. A larger limit would only multiply that
  cost, so one result is asked for, the lightest query for the Indexer,
- the setting is a file setting, read at start like algod's, and not an admin
  setting. The client (apshell) has no Indexer setting.

## ASA Transfer Guards

Signer safety policy stores transfer guard thresholds in `limits` as raw units:

```json
"limits": {
  "voi_mainnet": {
    "asa:123456": { "review_above": "1000000", "reject_above": "5000000" }
  }
}
```

The first map key is the network context token. The second key is the asset,
`algo` or `asa:<id>`. Each value is a raw on-chain unit threshold written as a
decimal string. `review_above` requires operator review above the configured
value; `reject_above` rejects above the configured value.

At enforcement time:

```text
txn.GenesisHash -> resolver -> network token -> limits[token][asset]
```

Unknown genesis hashes are refused by the known-network gate (see
[Transaction Planning](#transaction-planning)) before a transaction can use the
wrong policy bucket.

## Admin Protocol

Admin IPC reads, checks, and applies whole policy documents through
`get_policy`, `check_policy`, and `apply_policy`. Network context tokens remain
opaque JSON object keys; the admin surfaces must not hard-code `mainnet`,
`testnet`, or `betanet`.

The exact message contracts are documented in
[ARCH_ADMIN.md](ARCH_ADMIN.md#admin-protocol-contract).

## Plugins And SDKs

Plugins receive the active network context token in execution context and in
initialize. Plugins must treat it as an opaque string and use the execution
context network, not only the initialization network.

A model provider receives only the token, in `initialize` and in each
command's minimal context. A provider that charges may pay on a network of
its own: `zerosignal` pays on Algorand mainnet whatever network apshell is
on, so `ask` shows both networks, the one the tools act on and the one the
provider pays on. The plugin reads mainnet through the ZeroSignal SDK's
default algod, after checking its genesis hash, not through apshell's
configured endpoints, and its `zs` commands that move the payer's funds run
only when the token is `mainnet`, so the accounts they name are mainnet
accounts.

The Go SDK config loader follows the same free-form token syntax as the client
config loader.

## Source Of Truth

Primary files:

- `internal/config/networkid.go` - token syntax validation,
- `internal/config/genesishash.go` - built-in and custom genesis-hash resolver,
- `internal/config/config.go` - client config validation,
- `internal/serverconfig/serverconfig.go` - signer config validation,
- `internal/signerapp/chainread` - the signer's algod reads and its optional Indexer lookup,
- `internal/engine/engine.go` - client network switching,
- `internal/apshellapp/network.go` - shell-facing network switching workflow,
- `internal/signerapp/signing/planner.go` - signer transaction network validation,
- `internal/policy/lint.go` - policy lookup by transaction genesis hash,
- `internal/policycontext`, `internal/asaset` - the node's network map and ASA set, and the asset display formatting signer reviews, limit messages and approval prompts share,
- `internal/signerapp/admin/policy.go` - admin policy read/check/apply service,
- `internal/protocol/messages.go` - whole-policy admin IPC wire fields,
- external `aplane-algo/aplanesdk/go/config.go` - Go SDK config token validation.

Contract and user-facing docs:

- [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md)
- [USER_CONFIG.md](USER_CONFIG.md)
- [USER_CONFIG_REFERENCE.md](USER_CONFIG_REFERENCE.md)
- [ARCH_PLUGINS.md](ARCH_PLUGINS.md)

## Operational Example

For a Voi mainnet deployment:

```yaml
# apshell config.yaml
network: voi_mainnet
networks:
  voi_mainnet:
    algod:
      server: http://voi-node.example:4001
      token: your-token
```

```yaml
# apsigner config.yaml
teal_compile_network: voi_mainnet
networks:
  voi_mainnet:
    algod:
      server: http://voi-node.example:4001
      token: your-token
    genesis_hash: "base64-or-hex-32-byte-voi-mainnet-genesis-hash"
```

With that configuration:

- apshell uses `voi_mainnet` for endpoint lookup and cache context,
- signer TEAL compilation uses `networks.voi_mainnet.algod`,
- signer policy maps Voi transactions to `limits.voi_mainnet`,
- review and rejection messages show ASA amounts in display units when the Voi
  algod endpoint can resolve metadata for those assets.
