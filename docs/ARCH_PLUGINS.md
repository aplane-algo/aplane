# APlane Shell Plugin Architecture

## Overview

APlane Shell supports **external plugins** — standalone executables that run as separate processes and communicate via JSON-RPC over stdin/stdout. Plugins can be written in any language (Go, TypeScript, Python, etc.) and are discovered at runtime.

| Feature | Detail |
|---|---|
| **Language** | Any (Go, Node.js, Python, etc.) |
| **Loading** | At runtime from the filesystem |
| **Communication** | JSON-RPC over stdin/stdout |
| **Security** | Mandatory OS sandboxing, process isolation, no direct key access |
| **Use Case** | DeFi integrations, custom workflows, third-party extensions |

---

## Plugins

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Plugin Ecosystem                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐     │
│  │ Echo     │  │ Custom   │  │ Custom   │  │  Custom  │     │
│  │ Plugin   │  │ Plugin A │  │ Plugin B │  │  Plugin  │     │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘     │
│       │              │              │              │        │
│       └──────────────┴──────────────┴──────────────┘        │
│                           │ JSON-RPC                        │
└───────────────────────────┼─────────────────────────────────┘
                            ▼
        ┌─────────────────────────────────────┐
        │            apshell                  │
        │  • Plugin discovery & lifecycle     │
        │  • JSON-RPC communication           │
        │  • Transaction intent processing    │
        │  • Parameter resolution             │
        │  • Transaction signing & submission │
        └──────────────┬──────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────┐
        │           apsigner                 │
        │  • Key management                   │
        │  • Transaction signing              │
        └─────────────────────────────────────┘
```

### Plugin Lifecycle

1. **Discovery**: APlane Shell scans plugin directories at startup
2. **Validation**: Manifests are validated, checksums are verified, executables checked
3. **Lazy Loading**: Plugin process spawned when first command is invoked
4. **Initialization**: Plugin receives `initialize` call with network config
5. **Execution**: Plugin processes `execute` calls for commands
6. **Idle**: Plugin remains running between commands
7. **Cleanup**: Plugin receives `shutdown` call when APlane Shell exits, then
   has its stdin closed. The call is skipped if an earlier request is still
   being written to its stdin after a brief wait. The host reads the plugin's
   output until it ends, so a plugin can still write while it exits. A plugin
   that has not exited, or whose output has not ended, five seconds after its
   stdin closed is killed. Where the sandbox lets a child process outlive the
   plugin, as on macOS, one that keeps the plugin's stdout or stderr open uses
   up those five seconds

### Plugin Stderr

The host reads each plugin's stderr for as long as the plugin runs, whether or
not the output is shown, so a plugin never blocks on a full pipe. A long line
arrives in pieces.

Each line goes through the client logging pipeline (see "Client Output and
Logging" in [ARCH_SHELL.md](ARCH_SHELL.md)) at `info`, whatever it says: nothing
a plugin prints can raise its own level. It appears under the fixed prefix
`[plugin name stderr]`, and the whole line, name included, is escaped for the
terminal. A plugin's name is its own choice, so it is never used as a log
component, where a plugin called `cache` could pass as the host.

| Host | Output | Default |
|------|--------|---------|
| Interactive `apshell`, `--script` | Host stderr | Hidden; shown with `loglevel info` |
| apconsole shell pane | The pane | Hidden; shown with `loglevel info` |
| `apshell --mcp` | Host stderr | Shown; this is the host's log, not a display |

While `info` is off, the host keeps the last 20 lines of each plugin. If an
`initialize`, `execute`, `signTransactions`, or `complete` call fails, it stops the plugin
and logs those lines as warnings before returning the error, because a crashed
plugin's stderr is often the only record of why. Promoting them is the host's
decision, and they keep the plugin prefix. With `info` on, the lines were
already logged and aren't repeated.
A result with `success: false` is a normal outcome and reports nothing extra, so
put anything the user must see in `message`.

### Plugin Discovery

Plugins are discovered from the client plugin catalog:

1. `$APCLIENT_DATA/plugins.yaml` lists enabled plugin directory names.
2. `$APCLIENT_DATA/plugins.available/<name>/` stores the corresponding plugin payload.

Each plugin must reside in its own subdirectory containing:
- `manifest.json` - Plugin manifest
- `checksums.sha256` - Integrity file listing plugin files
- Executable file (as specified in manifest)
- Any supporting files (libraries, scripts, etc.)

Symlinked plugin directories are ignored. If multiple enabled catalog
directories declare the same manifest `name`, the first enabled entry wins.

Missing, integrity-failing, or invalid-manifest enabled plugin directories are
skipped with a warning that gives the reason. Invalid `plugins.yaml` syntax or unsafe plugin names fail discovery.
If `plugins.yaml` is missing, no plugins are loaded.

apshell reads `plugins.yaml` once, when it starts, whether or not it enables
any plugin, so a change takes effect at the next start. In apshell,
`plugins enable <name>` adds a catalog plugin to the file once the plugin
loads and passes its integrity check, and `plugins disable <name>` removes it,
installed or not. Both keep the file's comments and other entries
(`discovery.Enable`, `discovery.Disable`). Neither runs through MCP or `ask`:
which plugins run, and may ask the signer to sign, is for a person to decide.
`plugins` lists, after the loaded plugins, the catalog plugins not enabled,
the enabled ones not loaded, and the loaded ones no longer enabled.

Activation file format:

```yaml
enabled_plugins: []
```

On first install, installers create an empty activation list. `algokit-localnet`
is staged under `plugins.available/` but never enabled by default; `aplocalnet`
activates it for LocalNet setups, through the same `discovery.Enable`, and
`plugins enable algokit-localnet` does too.

### The Manifest (`manifest.json`)

This file is the entry point for any external plugin.

**Example:**
```json
{
  "name": "my-plugin",
  "version": "1.0.0",
  "description": "My awesome plugin.",
  "author": "Author Name",

  "executable": "./my-plugin-executable",
  "args": [],

  "commands": [
    {
      "name": "my-command",
      "description": "Does something awesome.",
      "usage": "my-command <action> <amount> <asset>",
      "examples": ["my-command deposit 100 algo"],
      "arg_specs": [
        {"type": "keyword", "values": ["deposit", "withdraw"]},
        {"type": "number"},
        {"type": "asset"}
      ]
    }
  ],

  "networks": ["testnet", "mainnet", "betanet"],
  "timeout": 30,
  "manifest_format": "2.0"
}
```

**Manifest Fields:**

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `name` | Yes | - | Unique plugin identifier |
| `version` | Yes | - | Semantic version (e.g., "1.0.0") |
| `description` | Yes | - | Brief description of the plugin |
| `author` | No | - | Plugin author |
| `executable` | Yes | - | Path to executable (relative to plugin dir, or system command) |
| `args` | No | `[]` | Command-line arguments to pass to the executable |
| `commands` | Yes | - | Array of commands the plugin provides (for CLI and tab completion); at least one is required |
| `networks` | No | all | Networks the plugin supports (empty = all networks) |
| `env` | No | `[]` | Host environment variable names the plugin reads as configuration (still subject to credential filtering) |
| `model_provider` | No | `false` | Marks a [model provider](#model-providers) for `ask`: it answers `complete`, and its commands run only when typed at the prompt |
| `timeout` | No | 30 | Execution timeout in seconds |
| `manifest_format` | No | "2.0" | Plugin manifest schema format; only `2.0` is accepted |

`manifest_format` describes the manifest file schema. It is separate from the
JSON-RPC envelope version, which is always the `jsonrpc: "2.0"` field in
runtime request and response frames, and from the APlane plugin protocol
version exchanged in the `initialize` method.

The manifest is decoded strictly: a field the schema does not have, at any
level, refuses the plugin, as does content after the manifest object.
Commands are the sole executable and discoverable manifest surface.

**Note:** The `executable` field can reference:
- A local file: `"./plugin-binary"` or `"./dist/plugin.js"`
- A system command: `"node"` with `"args": ["dist/plugin.js"]`

The manifest does not define a per-plugin network permission. APlane
starts external plugins with network access enabled so they can reach the
configured algod, KMD, or indexer services they need.

**Command Fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | Command name (what user types) |
| `description` | Yes | Brief description shown in help |
| `usage` | No | Usage string showing arguments |
| `examples` | No | Array of example invocations |
| `arg_specs` | No | Array of argument completion specs |

**ArgSpec Fields (for `arg_specs` array):**

| Field | Required | Description |
|-------|----------|-------------|
| `type` | Conditional | One of: `address`, `asset`, `set`, `keyword`, `number`, `file`, `custom`. Required if no `branches`. |
| `values` | No | For `keyword`: array of valid values. For `custom`: completer identifier |
| `branches` | No | Array of conditional branches for context-dependent completion |

**ArgSpec Types:**

| Type | Description | Completion Source |
|------|-------------|-------------------|
| `address` | Algorand address | Signer addresses + alias addresses |
| `asset` | ASA unit name | "algo" + registered ASAs |
| `set` | Address set | Set names with @ prefix |
| `keyword` | Fixed keyword | Values from `values` field |
| `number` | Numeric value | No completion |
| `file` | File path | Filesystem |
| `custom` | Reserved for plugin-provided completion | No completions available |

**Conditional Branching:**

For commands with subcommands that have different argument patterns, use `branches`:

```json
{
  "arg_specs": [
    {"type": "keyword", "values": ["deposit", "withdraw", "balance"]},
    {
      "branches": [
        {
          "when": {"arg": 0, "matches": "^deposit$"},
          "specs": [
            {"type": "number"},
            {"type": "keyword", "values": ["into"]},
            {"type": "custom", "values": ["validator_id"]}
          ]
        },
        {
          "when": {"arg": 0, "matches": "^withdraw$"},
          "specs": [
            {"type": "number"},
            {"type": "keyword", "values": ["from"]},
            {"type": "custom", "values": ["pool_id"]}
          ]
        },
        {
          "when": {"arg": 0, "matches": "^balance$"},
          "specs": [
            {"type": "address"}
          ]
        }
      ]
    }
  ]
}
```

**Branch Fields:**

| Field | Description |
|-------|-------------|
| `when.arg` | Argument index to check (0-based); must not be negative |
| `when.matches` | Regex pattern (Go RE2 syntax) to match against the argument value; must compile |
| `specs` | ArgSpecs to use when condition matches; at least one is required, and they may branch again |

Argument normalization (uppercasing `address` arguments before the plugin
runs) and tab completion read branches with one resolver, `cmdspec.ArgSpecAt`,
so they select the same spec at every position:

- Specs apply by position. A spec with `branches` stands for the first branch
  whose `when.matches` matches the argument at `when.arg`. That branch's
  `specs` then apply from the branching spec's position on, in place of the
  rest of the list it was in, so specs after a branching spec are never used.
  The first of them may itself branch, at any depth.
- When no branch matches, no spec applies at that position or after it:
  completion offers nothing there, and normalization passes those arguments
  as typed.

Discovery checks every branch, nested ones included, for the three rules in
the table (`cmdspec.ValidateArgSpecs`); a manifest that breaks one is
invalid, so the plugin is not loaded and discovery warns with the field's
path, for example `command[0] "my-command": arg_specs[1].branches[0]: when.arg
is -1; an argument index must not be negative`. The resolver checks the
branches it reads by the same rules, for specs that did not come through
discovery: at a branch that breaks one, completion offers nothing, and
normalization passes the arguments from there on as typed and logs the reason
at `debug`. The command still runs.

### JSON-RPC Protocol

Plugins communicate with APlane Shell using JSON-RPC 2.0 over stdin/stdout.
The JSON-RPC envelope version (`jsonrpc: "2.0"`), the plugin manifest schema
version (`manifest_format`), and the APlane plugin protocol version are
separate contracts. The host does not send the accepted plugin protocol token.
Each plugin must independently return the hard-coded declaration
`"aplane-plugin/2"` in `initialize.result.protocol`, or startup fails closed.
This one-way declaration cannot be satisfied by echoing host input. A plugin's
semantic package version lives in its manifest `version` field, not in the
initialize handshake.

A response is a line with a `result` member or an `error` member. A
`"result": null` is a response and completes the call at once. Every method
below that documents a result object needs that object, so a null result
fails the call with `null result in response`; the host ignores the result of
`shutdown`, so a plugin may answer it with null.

#### initialize

Called once after the plugin starts.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "network": "testnet",
    "algodUrl": "https://testnet-api.4160.nodely.dev",
    "algodToken": ""
  }
}
```

apshell gives a plugin no indexer; a plugin that needs one uses its own. A
[model provider](#model-providers) gets `network` alone, with `algodUrl` and
`algodToken` empty.

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "success": true,
    "message": "Plugin initialized",
    "protocol": "aplane-plugin/2"
  }
}
```

#### execute

Called to run a specific command.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "execute",
  "params": {
    "command": "command-name",
    "args": ["arg1", "arg2"],
    "context": {
      "accounts": ["ADDR1...", "ADDR2..."],
      "assets": [{"assetId": 10458941, "name": "USDC", "unitName": "USDC", "decimals": 6}],
      "addressMap": {"alice": "ADDR1...", "bob": "ADDR2..."},
      "network": "testnet",
      "continuation": {}
    }
  }
}
```

**Response (informational):**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "success": true,
    "message": "Validator list loaded",
    "data": {"validators": [{"id": 1, "stakers": 20}]},
    "presentation": {
      "title": "Reti Validators",
      "summary": "Showing 1 validator",
      "sections": [
        {
          "kind": "table",
          "columns": ["ID", "Stakers"],
          "rows": [{"cells": ["1", "20"]}]
        }
      ]
    }
  }
}
```

**Response (with transactions):**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "success": true,
    "message": "Swap quote: 1.5 USDC for 10 ALGO",
    "transactions": [
      {
        "type": "raw",
        "encoded": "gqNzaWfEQE..."
      }
    ],
    "requiresApproval": true,
    "data": {
      "pool_address": "POOL...",
      "amount_in": "10000000",
      "amount_out_expected": "1500000"
    },
    "presentation": {
      "title": "Swap Quote",
      "summary": "Review before approval",
      "sections": [
        {
          "kind": "key_value",
          "items": [
            {"label": "Input", "value": "10.000000 ALGO"},
            {"label": "Expected Out", "value": "1.500000 USDC"}
          ]
        }
      ]
    }
  }
}
```

**Execute result fields:**

- `success`
- optional `message`
- optional `transactions`: transaction intents, unsigned `raw` msgpack by
  default and `signed` only under `groupMode: "pregrouped-signed"` (see
  [Transaction Intents](#transaction-intents))
- optional `data`
- optional `presentation`
- optional `requiresApproval`
- optional `continuation`
- optional `groupMode` with `pregrouped-signed` or `presign-plan` for
  plugin-owned signing material
- optional `pluginSigners`, required for every plugin-owned slot under
  `presign-plan`
- optional `confirm`, from a model provider's command only: a settings
  change or a transfer from its payer (see
  [Provider confirmations](#provider-confirmations))

A result with `success: false` ends the run. It may carry `message`, `data`
and `presentation`, but not `transactions` or a `continuation`: apshell refuses
such a result, the first or a continuation's, before its review
(`apshellapp/plugincmds.go::validatePluginResult`), so nothing it carries is
reviewed or submitted and no further step runs. The refusal ends with the
plugin's `message` ("...; it reported: <message>"), so the user still sees
why the plugin failed.

**Presentation Notes:**

- `data` is the canonical machine-readable result payload.
- `presentation` is optional human-oriented display metadata for apshell text mode.
- `message` should be a concise summary or fallback, not a second full copy of `data`.
- If `presentation` is absent, apshell falls back to `message` and transaction status output.
- When the result carries transactions, apshell draws its `presentation` before
  its review of the group, under a line that labels it as the plugin's
  description and not checked by APlane. The reviewer then sees what the plugin
  says the group does, such as a swap's minimum output, beside the group itself.
  A presentation drawn there is not drawn again when the command ends.
- apshell escapes every presentation string for the terminal, so a plugin cannot
  move the cursor, clear the screen, or set the title.
- Raw `data` is not part of the default human CLI rendering contract.

#### shutdown

Notifies the plugin to exit gracefully.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "shutdown",
  "params": {}
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "success": true,
    "message": "Plugin shutdown"
  }
}
```

#### signTransactions

A host→plugin callback used in the `presign-plan` group flow (see
[Plugin Transaction Flows](#plugin-transaction-flows-group-modes)). After APlane
canonicalizes the group, it calls this method to have the plugin sign the slots it
declared in `pluginSigners`, over the canonical bytes. The plugin's signing material is
never exported to APlane: the plugin locates each key from the opaque `signerRef` it
supplied and signs by reference. A plugin that never returns `groupMode: "presign-plan"`
does not handle this method.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "signTransactions",
  "params": {
    "requests": [
      {
        "index": 0,
        "address": "PLUGIN_OWNED_ADDR...",
        "signerRef": "opaque-plugin-key-id",
        "encoded": "base64-canonical-unsigned-txn-msgpack"
      }
    ]
  }
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "result": {
    "signed": [
      {
        "index": 0,
        "encoded": "base64-signed-txn-msgpack"
      }
    ]
  }
}
```

**Request fields** (`requests[]`):

| Field | Type | Description |
|-------|------|-------------|
| `index` | int | Position of the slot in the canonical group |
| `address` | string | Sender of the slot |
| `signerRef` | string | Opaque identifier echoed from the slot's `pluginSigners` entry; the plugin uses it to locate its key |
| `encoded` | string | Base64 canonical unsigned transaction msgpack — the exact bytes the plugin signs |

**Response fields** (`signed[]`):

| Field | Type | Description |
|-------|------|-------------|
| `index` | int | Matches the request `index` |
| `encoded` | string | Base64 signed transaction msgpack for that slot, in canonical form: fields in sorted order, no empty field written out, nothing after the transaction. The Algorand SDKs' own encoders produce this. apshell refuses a slot in any other encoding, because the signer forwards the bytes as given and refuses non-canonical ones |

The plugin returns one `signed` entry per request and signs the bytes exactly as
received. APlane submits the group as the union of these plugin-signed slots and its own
apsigner-signed slots; altering a slot's fields would break the shared group ID.

The core JSON-RPC surface every plugin handles (host→plugin) is:

- `initialize`
- `execute`
- `shutdown`

Plugins that use the `presign-plan` group flow also handle one additional host→plugin
method:

- `signTransactions`

A [model provider](#model-providers) also handles:

- `providerStatus`
- `complete`
- `cancelComplete`

There is intentionally no plugin→host signing callback. In particular,
`signTransaction` is not a supported method: a plugin may not ask apshell to
sign arbitrary bytes on its behalf. Plugins that own signing material use
`groupMode:"presign-plan"` and implement the host→plugin `signTransactions`
method above; plugins that need fully self-signed groups use
`groupMode:"pregrouped-signed"` with the mandatory decoded review path. Any
future plugin→host signing mechanism must be designed around mandatory decoded
review and fail-closed non-interactive behavior before it is added to the wire
protocol.

apshell serves no plugin-initiated methods. It answers a request from the
plugin that has an `id` with a JSON-RPC error: `-32600` for a `jsonrpc` other
than `"2.0"` or an `id` that is neither a number nor a string, and otherwise
`-32601` with the message `method not found: <method>`. A notification, with
no `id`, gets no reply. At most 16 replies wait for the plugin to read them;
while that many are waiting, its further requests get no reply.

#### providerStatus

A host→plugin call to a [model provider](#model-providers), with empty
params, before each ask: the settings the provider would answer under. The
person allows asks only for the settings shown; any change asks them again.
It receives no conversation, and is bounded by the manifest's `timeout`.

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "result": {
    "model": "qwen-tools",
    "settings_revision": "4",
    "relay_required": false,
    "tee_required": true,
    "payer": {
      "network": "mainnet",
      "address": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
      "asset": "USDC",
      "decimals": 6,
      "per_ask_limit": "500000",
      "daily_limit": "5000000",
      "status_command": "zs status",
      "recover_command": "zs recover"
    }
  }
}
```

| Field | Description |
|-------|-------------|
| `model` | The model the provider answers with; required |
| `settings_revision` | Changes whenever any setting does; required, and sent back on every `complete` |
| `relay_required`, `tee_required` | The provider's routing and attestation requirements |
| `payer` | For a metered provider: the account that pays for inference on its own `network`, in `asset` (the unit name the person sees, such as `USDC`) with `decimals` places, the provider's spending limits in base units, and `status_command` and `recover_command`, the provider's commands as a person types them that show what the payer spent and recover its unfinished payments, which the host shows when it asks the person to allow asks |
| `payer.balance`, `payer.spent_today` | Optional: what the payer can still spend on asks, and what today's asks count against `daily_limit`, in base units, as far as the provider knows; left out when it does not. The host shows them and does not bind consent to them: they change with every turn. ZeroSignal reports the payer's USDC, read from mainnet at most once a minute, and its spend ledger's figure for the UTC day |

Money amounts here and in `complete` are unsigned base-10 integer strings in
base units that fit in 64 bits. The host refuses an ask on a status it cannot
check: no model or revision, or a payer with a bad address, asset, decimals
(at most 19), limit, balance or spend today, or a status or recovery command
that is empty or over 64 bytes.

#### complete

A host→plugin call to a [model provider](#model-providers): one model turn of
an `ask`. The body is the OpenAI chat-completions shape: the conversation so
far and the functions the model may call. The provider chooses the model and
its routing; the host sends neither, nor any endpoint, header or retention
setting.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "complete",
  "params": {
    "ask_id": "89354d71279b469fa52e51f271df68f2",
    "round": 1,
    "settings_revision": "4",
    "request": {
      "messages": [
        {"role": "system", "content": "You are the assistant inside apshell..."},
        {"role": "user", "content": "How much ALGO does alice have?"}
      ],
      "tools": [{
        "type": "function",
        "function": {
          "name": "execute",
          "description": "Execute an apshell command...",
          "parameters": {
            "type": "object",
            "properties": {"command": {"type": "string", "description": "The apshell command to execute"}},
            "required": ["command"]
          }
        }
      }]
    }
  }
}
```

**Response** with tool calls:
```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "response": {
      "choices": [{
        "index": 0,
        "finish_reason": "tool_calls",
        "message": {
          "role": "assistant",
          "content": null,
          "tool_calls": [{
            "id": "call_1",
            "type": "function",
            "function": {"name": "execute", "arguments": "{\"command\":\"balance alice algo\"}"}
          }]
        }
      }],
      "usage": {"prompt_tokens": 84, "completion_tokens": 7}
    },
    "billing": {
      "asset": "USDC",
      "decimals": 6,
      "reserved": "12000",
      "operator_charge": "2310",
      "receipt": "verified",
      "settlement": "pending",
      "network_fee": {"asset": "ALGO", "decimals": 6, "amount": "2000"}
    }
  }
}
```

| Field | Description |
|-------|-------------|
| `ask_id` | The ask's 128-bit random ID, as hex; the same for every round of one ask |
| `round` | The turn within the ask, from 1, increasing by one; a metered provider refuses a repeated or skipped round, and any round of an ask it did not start, after a restart included (ZeroSignal: `refused`, `out_of_order`) |
| `settings_revision` | The revision from `providerStatus` the person agreed to; the provider refuses a turn under any other |
| `request.messages` | `system`, `user`, `assistant` and `tool` messages; a `tool` message carries `tool_call_id` |
| `request.tools` | The functions offered; absent in the round where the model must answer |
| `result.response` | One choice: an answer (`finish_reason` `stop`, text content) or calls (`finish_reason` `tool_calls`) |
| `result.billing` | What the turn cost, as far as the provider knows: `reserved`, `operator_charge`, `total_debit` (the whole debit, protocol fee included: with `settlement` `confirmed`, what was taken; with `pending`, what the payer's settle at the receipt takes once it lands), `receipt`, `settlement` and `network_fee`; an amount not yet known is omitted. A host counts a pending turn at the larger of `reserved` and the charge, since until the settle lands the escrow can still pay the operator's own claim or an arbiter's award up to the reserve, and shows the charge beside it |
| `result.failure` | In place of `response`: `{kind, code, message, billing}` for an expected failure |

A result carries exactly one of `response` or `failure`. Failure kinds are
`unfunded`, `unavailable`, `refused`, `cancelled`, `unverified`,
`recovery_required` and `failed`; `code` tells failures of one kind apart,
such as a cap refusal from a model's, and `message` is shown to the user,
escaped. An expected failure is a result, not a JSON-RPC error, because an
error stops the plugin. The host checks the reply as [ARCH_SHELL.md](ARCH_SHELL.md#embedded-agent-ask)
describes and never retries a turn. The call is bounded by ten minutes, not
the manifest's `timeout`; a turn that runs past them, or whose ask the user
cancels, is cancelled with [`cancelComplete`](#cancelcomplete).

`billing` is optional for an unmetered provider, one whose status has no
`payer`. A metered provider's response is used only
with billing in the payer's asset, `receipt` `verified` and `settlement`
`pending` or `confirmed`; otherwise no tool runs and no answer counts, and
the turn may have been charged with nothing reported. A metered provider's
failure carries billing whenever the turn may have cost anything; one
without it says the turn was refused before it spent. The host shows no
charges; the provider's own commands show what it spent. The encoded params
of a request and
the encoded result of a reply are each bounded by 512 KiB
(`jsonrpc.MaxCompleteBytes`); the host does not read a larger reply
(`manager.ErrCompleteTooLarge`).

#### cancelComplete

A host→plugin call, on the connection of a `complete` call still running,
that cancels that turn: the user cancelled the ask, or the turn ran past its
ten minutes. It has its own 20 seconds (`manager.cancelGrace`), from a fresh
context.

```json
{"jsonrpc": "2.0", "id": 8, "method": "cancelComplete", "params": {"ask_id": "89354d71279b469fa52e51f271df68f2", "round": 3}}
{"jsonrpc": "2.0", "id": 8, "result": {"status": "cancelled"}}
```

The provider keeps reading its input while it generates, so the cancel
reaches it. It cancels only that turn's work, and answers `cancelled` once it
has stopped starting new work for the turn and recorded what may still be
charged, or `already_finished` for a turn it had finished or never started; a
duplicate or late cancel is harmless. A provider that confirms keeps
running. One that does not answer in time, answers anything else, or cannot
be written to is stopped, and the ask says so
(`manager.CompleteCancelledError`, `Unconfirmed`). The turn's own answer,
when the provider wrote it before the cancel's (`jsonrpc.Client.CallCancelling`
takes it from the same connection, whose replies arrive in order), is kept
as `CompleteCancelledError.Reply`, and its billing counts; ZeroSignal writes
a turn's answer before confirming its cancel. An answer written after the
cancel's is dropped. A cancelled turn with no answer has no billing, since
a confirmed cancel says the provider stopped the turn, not what it had cost
by then: the host counts such a turn of a metered provider at the payer's
per-ask limit, as an estimate (see [ARCH_SHELL.md](ARCH_SHELL.md#embedded-agent-ask)).
Other plugins' calls keep the one-second abandonment.

### Model Providers

A plugin whose manifest sets `model_provider` supplies the model for
apshell's `ask` and `apdeploy chat`. Each host uses the first provider
`plugins.yaml` enables (`modelask.SelectProvider`) and warns once, naming
the others, when there are several; one that fails to load is skipped, as
discovery skips any plugin, so the next is used. Beyond the core methods a
provider answers [`providerStatus`](#providerstatus), [`complete`](#complete)
and [`cancelComplete`](#cancelcomplete).

The two hosts share the client data root (`plugins.yaml`,
`plugins.available/`, `plugin-state/`), so one payer serves both, and the
state lock lets one of them run a provider at a time. They offer it
differently:

| | apshell | apdeploy |
|---|---|---|
| Plugins it starts | Every enabled plugin, on use | The provider alone |
| Methods it calls | All of them | `providerStatus`, `complete` and `cancelComplete` |
| The provider's commands | Typed at the prompt, by the person only | None: funding, settings and recovery stay in apshell |
| Tools the model is offered | apshell's, with the other plugins' commands through `execute` | apdeploy's, and no plugin's |
| Conversation | One ask, with a fresh conversation | A chat of the person's turns, the history kept between them |

A provider learns nothing of which host runs it; the consent each host asks
for binds the provider's name with its settings, so a different provider
is always agreed to again.

A provider gets a minimal context from its first start, whatever the first
command is: `initialize` carries the network but no algod URL or token, and
`execute` a context with only `network`, no accounts, assets or aliases.
apshell resolves the command's address operands itself, as its `arg_specs`
declare them: each alias or address becomes the address of an account the
signer can sign for, with a key it holds or through a rekey to one, and
any other is refused (`apshellapp.ProviderOperandError`). A spec apshell
cannot read refuses the command, since it could not check the operands.
Each operand is checked live (`engine.Engine.SignableNow`), from a key list
the signer gives for the check and the account's auth address read from
algod on the shell's network, the one the context names, never from the
caches: a provider's payer sends to an operand itself, so no signer sees
that transfer to check it again. A rotating account's stages are in no
cache, so the shell's signing rule calls it signable whatever its
authorizer, leaving a spend to the signer's own check; as an operand it
passes only when the signer's `/status` classifies the authorizer algod
reports now as one of its stages. An authorizer classified unknown, or as
another key the signer holds, is refused. A check that cannot be made (no
signer, a locked signer, an unreadable account, a rotating account whose
status has not seen its live authorizer) refuses the command. A confirmed
command's operands are checked again before it is sent
(`ConfirmPluginCommand`). A provider acts on an address operand only on
the network its payer uses: ZeroSignal refuses a fund or withdrawal off
mainnet.

A provider's commands administer the provider, so neither an agent nor a
script may run them. They run only from a line a person typed at the top of
an interactive prompt; `execute` from MCP or an ask, JavaScript's `plugin()`
under the command's name or the plugin's, and a script are refused
(`apshellapp.ErrProviderCommand`) once the command resolves to the
provider, before the plugin is sent anything. So is a continuation, except
the one follow-up step a typed command's confirmed group may ask for (see
[Provider groups](#provider-groups)). A provider's commands and its
`mcp.md` are left out of `mcp_reference` and the `execute` description, for
MCP clients and the ask alike.

#### Provider confirmations

A provider's command that would change its settings answers with a
`confirm` instead of making the change:

```json
{
  "success": true,
  "confirm": {
    "operationId": "op-7f3a",
    "settings": {"model": "...", "settings_revision": "4", "relay_required": true, "tee_required": true,
                 "payer": {"network": "mainnet", "address": "...", "asset": "USDC", "decimals": 6,
                           "per_ask_limit": "1000000", "daily_limit": "10000000",
                           "status_command": "zs status", "recover_command": "zs recover"}}
  }
}
```

`settings` is the [`providerStatus`](#providerstatus) the change would leave.
apshell reads the provider's status again, refuses a proposal that fails the
checks a status gets before an ask, changes the payer's account, asset,
decimals or network, or changes nothing, and otherwise shows each setting
that changes, old and new, in its own words, and asks to apply it. On yes it
sends the same `execute` again, the same command and resolved operands, with
`context.confirmed = {"operationId": "op-7f3a"}`, which only apshell writes.
On no it sends nothing and the command fails as cancelled.

A transfer from the provider's payer, which the provider makes itself,
answers with a `transfer` in place of `settings`:

```json
{"success": true,
 "confirm": {"operationId": "op-9c1e",
             "transfer": {"kind": "withdraw", "to": "...", "asset": "2500000", "fees": "1000"}}}
```

Amounts are base-10 strings in base units: `algo` in microAlgos, `asset`
in the payer asset's units, and `fees`, the microAlgos the payer pays. The
kinds, and the fields each takes:

| Kind | Fields | Shown as |
|---|---|---|
| `withdraw` | `to`, and `algo`, `asset` or `closeAll` | a transfer to `to`; with `closeAll`, everything, closing the payer's ticket pool, asset holding and account, with `algo` and `asset` what it holds now |
| `refund` | `tickets` (at least 1), `asset` | expired tickets' asset back to the payer |
| `deposit` | `algo` (above 0) | payer ALGO into its ticket pool |

apshell reads the provider's status again for the payer, and refuses a
kind it does not know, a field the kind does not take, an amount that is
not in base units, and a withdrawal to the payer itself or to any account
that is not one of the command's address operands, which apshell resolved
to accounts the signer signs for (`apshellapp.App.CheckProviderTransfer`).
It shows the transfer in its own words and asks to make it; on yes it sends
the command again with the operation, as for a settings change. A confirm
may carry a `presentation`, which apshell shows above its own text,
labelled as the plugin's and unchecked, as it does above a group's review.

The provider binds the operation to the terms it proposed and makes the
change only if they still hold; otherwise it answers another `confirm`,
which apshell shows and asks about again, at most three times in one
command. An operation ID is 1 to 128 letters, digits, `.`, `_` or `-`.
A `confirm` must come with `success: true` and with no transactions or
continuation, and only from a model provider: apshell refuses any other
(`apshellapp.validatePluginResult`). Since a provider's commands run only
when typed at an interactive prompt, there is always a person to ask.

#### Provider groups

A provider's command may return a group, as any plugin's may: for example
one that moves the person's funds to the account the provider pays from,
with that account's own slots signed by the provider in `presign-plan`.
apshell reviews and submits it in the same loop, and asks the person about
it whatever its `requiresApproval` (`apshellapp.PluginCheckOptions.Provider`),
since it moves their funds to the provider.

The result may ask for one `continuation`. apshell runs it
(`apshellapp.App.ContinueProviderCommand`) only as the command's first
continuation, naming the command the person typed, after that result's group
was submitted live and confirmed. After no group, a simulated one, or one
not seen confirmed, the command ends with an error and the step is never
sent. The step gets the provider's minimal context, the network and the
continuation's `context`, and returns only its result: one with
transactions, another continuation or a `confirm` is refused
(`apshellapp.ErrProviderContinuation`). What it does with the provider's own
account, such as a deposit into an escrow, the provider submits itself.

### Execution Context

APlane Shell provides execution context to plugins via the `context` field. The
runtime populates account, asset, alias, network, and continuation fields. The
protocol struct also reserves round/genesis/suggested-params fields; plugins
should not depend on those values unless the runtime explicitly populates them.

| Field | Type | Description |
|-------|------|-------------|
| `accounts` | `[]string` | List of all available account addresses (addresses that can sign) |
| `assets` | `[]object` | Structured known ASA metadata: `assetId`, `name`, `unitName`, `decimals` |
| `addressMap` | `map[string]string` | Alias → address mapping, passed unfiltered; see [Address Resolution](#address-resolution) |
| `network` | `string` | Current network context token |
| `round` | `uint64` | Reserved; omitted unless explicitly populated by the runtime |
| `genesisId` | `string` | Reserved; omitted unless explicitly populated by the runtime |
| `genesisHash` | `string` | Reserved; omitted unless explicitly populated by the runtime |
| `suggestedParams` | `object` | Reserved; omitted unless explicitly populated by the runtime |
| `continuation` | `map[string]any` | Continuation context for multi-step workflows |
| `confirmed` | `object` | `{"operationId": ...}` on the follow-up of a [provider confirmation](#provider-confirmations); only apshell writes it |

**Parameter Resolution (Priority Order):**

1. **ASA Names → Asset IDs**: Plugin receives structured `assets` metadata
   - Example: `assets: [{assetId: 10458941, name: "USDC", unitName: "USDC", decimals: 6}]`

2. **Aliases → Addresses**: Plugin receives `addressMap` with alias → address mappings
   - Example: `{"alice": "ALICE_ADDRESS...", "bob": "BOB_ADDRESS..."}`
   - The map is passed unfiltered. Try the input as an Algorand address first,
     case-insensitively, and consult `addressMap` only when it isn't one (see
     [Address Resolution](#address-resolution)).

### Transaction Intents

Plugins propose transactions by returning transaction intents in the execute response.
A `raw` (unsigned) intent is the default: APlane plans, signs, and submits it. A
`signed` intent carries an already-signed transaction and is valid only inside a plugin
group flow (`groupMode: "pregrouped-signed"`); see
[Plugin Transaction Flows](#plugin-transaction-flows-group-modes) below.

**TransactionIntent Fields:**

```go
type TransactionIntent struct {
    Type    string `json:"type"`    // "raw" (unsigned) or "signed" (pregrouped-signed)
    Encoded string `json:"encoded"` // Base64-encoded transaction msgpack
}
```

**Transaction Intent Types:**

| Type | Description | Required Fields |
|------|-------------|-----------------|
| `raw` | Fully formed unsigned transaction msgpack, base64-encoded | `encoded` |
| `signed` | Already-signed transaction msgpack, base64-encoded (only under `groupMode: "pregrouped-signed"`) | `encoded` |

### Multi-Step Workflows (Continuations)

For complex protocols that require multiple transaction submissions with confirmations between steps, plugins can use the continuation mechanism.

**Example Response with Continuation:**
```json
{
  "success": true,
  "message": "STEP 1: Create deposit escrow",
  "transactions": [
    {"type": "raw", "encoded": "..."}
  ],
  "requiresApproval": true,
  "continuation": {
    "command": "my-plugin",
    "args": ["_internal_step2", "arg1"],
    "context": {
      "escrowAddress": "ESCROW_ADDR...",
      "step2Data": "..."
    },
    "message": "Step 1 completed. Proceeding to Step 2..."
  }
}
```

**Continuation Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `command` | string | The plugin command to execute next |
| `args` | []string | Arguments for the next step |
| `context` | map | State to pass to the next step via `params.context.continuation` |
| `message` | string | Reserved; decoded but currently ignored (apshell does not display it) |

**Execution Flow:**
1. Plugin returns Step 1 transactions + continuation
2. APlane Shell submits Step 1, waits for confirmation
3. APlane Shell automatically calls the continuation command
4. Continuation context is available in `params.context.continuation`
5. Plugin returns Step 2 transactions + continuation (or final result)
6. Process repeats until no continuation is returned

A run follows at most 64 continuations, and at most 8 steps in a row that have
no transactions. A step that asks for more fails the run; every step up to and
including it stays submitted. The total is meant to stop a plugin that never ends, not to
limit a workflow.

The REPL, MCP and JavaScript `plugin()` follow continuations through one loop
(`internal/apshellcli/external_plugins.go::processPluginResultStructured`),
which reviews and submits each step before running the next. The transaction
IDs a step reports are those of every transaction in the submitted group,
including the budget dummies the signer appended. `plugin()` returns after the
last step. Once the run has produced transaction IDs (from the steps it
submitted, and from a failing step whose submission returned IDs with its
error), a step's error, cancel or reported failure is an error from `plugin()`
that lists them and says to look them up before running the plugin again; in
simulate mode it names the simulated ones as not sent and leaves out a failed
simulation's own IDs (see [USER_JSAPI.md](USER_JSAPI.md#plugins)).

When a step's submission fails at or after algod's submit call, the plugin's
machine result (what MCP returns) carries that step's outcome in
`submissions`: its state (`submitted`, `unknown`, `rejected` or `not_sent`) and
every ID of its group (see
[ARCH_SHELL.md](ARCH_SHELL.md#submission-outcomes)); the REPL prints what it
printed before. `plugin()`'s error carries the step's `txids` and
`submission`, and the MCP `js` tool reports the outcome. Its message still
lists the IDs it has, completed steps' and the failing step's (those the
submission returned) together, and the caller looks them up.

Continuation argument normalization follows the same manifest-driven rules as the initial command.
If a continuation command is not declared in the plugin manifest, APlane Shell has no `arg_specs`
metadata for it and will pass continuation args through unchanged.

### LogicSig Arguments (`arg:`)

apshell takes a plugin command's `arg:` words out of its arguments before the
plugin runs; the plugin never sees them. They are placed on the transactions
of the plugin's result as on any command (see
[USER_COMMANDS.md](USER_COMMANDS.md#logicsig-arguments)): `arg:<name>=<value>`
goes to every transaction, and `arg:<account>:<name>=<value>` only to the
transactions that account sends. To name an account, the user must know which
accounts the plugin's transactions send from.

- **First result only.** The words apply to the plugin's first result; a
  continuation's results get none. A first result that succeeds with no
  transactions has nothing to give them to, so the command is refused there
  and its continuation is not run (`apshellapp.ErrLsigArgsWithoutTransactions`,
  in `processPluginResultStructured`), rather than the words being dropped. A
  first result that fails is reported as the plugin's own failure, as without
  the words.
- **Resolved at the check.** `apshellapp.CheckPluginGroup` resolves the words
  against the senders of the result's transactions, before the review: an
  account that sends none of them, or a name given twice to one transaction,
  is refused before anything is shown or sent. The group keeps the resolved
  arguments, and submission places them by sender.
- **Plugin-signed positions take none.** In `presign-plan`, apshell asks the
  plugin to sign its slots with no arguments (`signTransactions` requests
  carry none), so an argument that reaches a plugin-signed slot, given for
  every transaction or naming its account, is refused by the same check,
  before anything is shown or sent. Name the managed accounts instead.
- **`pregrouped-signed` takes none.** The plugin signs every transaction, so
  any `arg:` word is refused once the result is decoded.
- In the default flow and for `presign-plan`'s managed slots, the signer
  judges each argument against the key that signs, and refuses one a key does
  not take, a native key's included.

### Plugin Transaction Flows (Group Modes)

The default transaction intent flow covers plugins that propose transactions for
APlane-managed keys. Some protocols, however, need to take part in **building
and signing atomic groups that involve cryptography or signing
material APlane does not hold** — a LogicSig the plugin compiled, a key in an HSM, a
threshold quorum, or a counterparty's signature. The `ExecuteResult.groupMode` field
selects the flow:

| `groupMode` | Who signs each slot | APlane's role |
|---|---|---|
| _(empty)_ | apsigner | sign and submit APlane-managed raw transaction intents |
| `pregrouped-signed` | the plugin (every slot) | validate self-consistency and **submit verbatim**; apsigner signs nothing |
| `presign-plan` | plugin-owned slots **and** APlane-managed slots | canonicalize the group, call the plugin back to sign its slots, sign the managed slots, submit |

A plugin runs as an external process that holds its own keys; it can already build, sign,
and submit its own groups (the sandbox always shares the host network). These
flows therefore add two things, and it is worth being precise about which is which.

**1. A governed submission path (`pregrouped-signed`) — not a new capability.** The plugin
returns a complete, already-signed atomic group (every intent `type: "signed"`). APlane
checks the group is internally consistent and submits it without modification — apsigner is
never involved. The plugin could have signed and broadcast these exact bytes itself; what
APlane adds is governance, not signing power: a **mandatory client-side review** is the
human-acceptance gate, it **fails closed** when run non-interactively (it will not
broadcast a group the operator never saw). For each slot the review says who the
signed envelope names as authorizing it and with what kind of signature (a single
signature by the sender or by a named authorizer, a multisig, a LogicSig account or
a delegated LogicSig), as the signer's prompt names a passthrough slot's authorizer,
and the rounds the slot is valid in. Nothing here checks the signature; the network
does. A group that rekeys an account to a held
aplane key that is not a valid rekey target is refused before the review, and a
group with any rekey needs a signer connection, so that apshell can check it against
the signer's key list (see [Rekeys to held aplane keys](#rekeys-to-held-aplane-keys)).

**2. Co-signing with managed accounts (`presign-plan`) — the one genuinely new capability.**
Only apsigner can produce a signature for an apsigner-held account, so atomically combining
the plugin's own signatures with apsigner's — under apsigner's policy and approval — is the
single thing a plugin cannot do on its own. The plugin returns an *unsigned*
draft (every intent `type: "raw"`) plus a `pluginSigners` list declaring the
slots it will sign itself — each with an address, an opaque `signerRef`, and
either structured `lsigResources` for the LogicSig path it will attach or a
`pqScheme` for native-PQ authorization. APlane
canonicalizes the group: it adds resource dummies from the declared argument
and opcode ceilings, prices program bytes, fixes the aggregate fee, and
recomputes the group ID, while a guard asserts every original slot's
transaction fields are preserved (only a canonical group ID may change, and the
fee increases the mutation report lists, on APlane-managed slots only; see
below). APlane then
calls the plugin's `signTransactions` method to sign its owned slots over the *canonical*
bytes. APlane verifies that each returned signed envelope preserves the planned
transaction and matches its declared authorization class. For LogicSig slots,
the observable program and argument byte counts must match `lsigResources`,
and the same declaration is retained on the final passthrough `/sign` request.
Apsigner then signs the APlane-managed slots under its normal policy and approval.
Before any of this, apshell refuses a draft in which a slot, plugin-owned or managed,
rekeys an account to a held aplane key that is not a valid rekey target.
**The plugin's signing keys are never exported** — it signs by reference, via the
callback.

The plugin declares its owned slots via a top-level `pluginSigners` array in the execute
result, alongside the unsigned `raw` intents:

```json
{
  "success": true,
  "message": "Shielded deposit",
  "groupMode": "presign-plan",
  "transactions": [
    {"type": "raw", "encoded": "..."},
    {"type": "raw", "encoded": "..."}
  ],
  "requiresApproval": true,
  "pluginSigners": [
    {
      "address": "PLUGIN_OWNED_ADDR...",
      "kind": "plugin-callback",
      "signerRef": "opaque-plugin-key-id",
      "lsigResources": {
        "programBytes": 2048,
        "argumentBytes": 1423,
        "maxOpcodeCost": 20000
      }
    }
  ]
}
```

**`pluginSigners` fields:**

| Field | Type | Description |
|-------|------|-------------|
| `address` | string | Sender of the slot the plugin signs |
| `kind` | string | Signer kind; `plugin-callback` |
| `signerRef` | string | Opaque plugin-owned identifier echoed back in the `signTransactions` request so the plugin can locate its key |
| `lsigResources` | object | Selected-path LogicSig resource declaration: `programBytes`, `argumentBytes`, and reviewed worst-case `maxOpcodeCost`. Omit only when the slot carries no LogicSig. |
| `pqScheme` | string | Native-PQ authorization scheme attached by the plugin; currently `f1` for Falcon-1024. Mutually exclusive with `lsigResources`. |

The `groupMode` field is the top-level selector for the flow; `presign-plan` requires a
`pluginSigners` entry for every plugin-owned slot, and `pregrouped-signed` uses no
`pluginSigners`.

Supporting machinery: a **per-plugin state directory** (`APLANE_PLUGIN_STATE_DIR`) for
persisting keys, cursors, or watermarks across invocations, and a role-aware review
renderer that shows, per slot, which party signs it, its valid rounds and who
authorizes a slot handed over signed, and the fees APlane-managed accounts pay.
Apsigner plans every group with an APlane-managed slot after the review, in the
default flow and in `presign-plan` (a `pregrouped-signed` group has none), so the
review always names those fees as the fees before planning, since planning may
raise them; a sum too large for 64 bits is shown as such, never wrapped. A slot the plugin signs carries two independent marks. `THIS SIGNER
HOLDS THE APLANE KEY FOR THE SENDER; apsigner does not sign this slot` is shown
when the signer holds the sender's aplane key, whoever the envelope names as
authorizing the slot. `THIS SIGNER HOLDS THE APLANE KEY FOR <address>, NAMED IN
THIS SLOT'S AUTHORIZATION; apsigner does not sign this slot` is shown for each
other address the signed envelope names that the signer holds: its auth address
and every multisig subsignature key, the envelope's own multisig and its
LogicSig's (`txnreview.AuthorizationAddresses`). A `presign-plan` slot is
unsigned at the review, so only its sender is judged; apshell does not look up
an account's auth address on chain.

**Trust boundary.** In `presign-plan`, apsigner still owns its slots — it applies its
full policy and approval to the managed transactions, exactly as for a direct `/sign`.
A plugin can *add* signers to a group; it cannot bypass apsigner's authority over
apsigner's keys. Before `/plan`, the managed slots meet the preconditions the
default flow gives every transaction it signs: each sender's auth address is
looked up when the client has none cached, so a rekeyed account is planned under
its authorizer; the key list is refreshed when a slot's signer is not in it; and a
slot is refused, by its position, when its sender is a rotating account (which
signs alone), when the slot's path needs the cosigned flow (or an unknown flow,
which `presign-plan` does not run), or when its LogicSig arguments do not match
what its signer declares. APlane validates the live client algod against the v42/v43 allowlist before
invoking a `presign-plan` callback. It performs the same check before broadcasting
or simulating a `pregrouped-signed` group verbatim.

APlane also checks apsigner's work in `presign-plan`, as it does for ordinary and
cosigned signing. The `/plan` result may only assign the group ID over the final
group, raise the fees the mutation report lists, and append the planner's canonical
budget dummies; any other change to a slot is rejected before the plugin is called.
Only an APlane-managed slot's fee may rise. Apsigner does not sign a
plugin-owned slot, so it never raises that slot's fee: the authorization cost
the plugin declares for it (`lsigResources` or `pqScheme`) is charged to the
managed slots. The plugin then signs its slot with no approval of apsigner's,
so a plan that changes a plugin-owned slot's fee is refused, even when the
report lists the change, as `plan changed the fee of plugin-owned slot at
index <n> from <old> to <new> microAlgos`.
The `/sign` result must sign exactly the planned transactions and return every
plugin-signed and dummy slot byte-for-byte as sent, or nothing is broadcast.
Once the plan has passed these checks, apshell records what it changed, as the
cosigned path does: `[PLUGIN] Signer added <n> dummy transaction(s) for
LogicSig arguments/opcode budget` when the plan appended dummies, and
`[PLUGIN] Signer raised fees by <n> microAlgos for authorization, on
transaction(s) [<positions>]` when it raised fees. These lines are part of the
command's output, shown when the command ends: after the group is submitted or
simulated, or with the error when a later step fails (the plugin's
`signTransactions` callback, apsigner's `/sign`, or the checks of what either
returns). They are not shown before the plugin signs or apsigner approves, and
not at all when the plan itself is refused. The review before planning
therefore names the APlane-managed slots' fees as `Fees paid by
APlane-managed accounts before planning`, and says that a raise is reported
when the command ends. Apsigner's prompt, when it asks, shows the planned
group.

Signed bytes are submitted as given, so in both modes every signed transaction
must be the canonical encoding of what it decodes to: a plugin-signed slot, a
`pregrouped-signed` member and a managed slot apsigner returns are refused when
encoding the decoded transaction again gives different bytes: for example
trailing data, a second transaction, a repeated or explicit empty field, or a
different key order or integer encoding. The transactions a `/plan` answer
returns are held to the same rule, and so is every unsigned `raw` intent, in
`presign-plan` and in the default flow, where a fixed-size field of the wrong
length is refused as well. What is reviewed and checked is then exactly what is
broadcast, and what is planned is what the plugin's bytes say.

#### Rekeys to held aplane keys

In every mode, the default flow included, apshell refuses a group in which a
transaction, at any position and whoever signs it, rekeys an account to an
address the signer holds an aplane key for whose recorded `valid_rekey_target`
is false, or that is a rotating account whatever its record says, the
account's own address included. This is the rule the signer applies at every
position of a group it signs into (`rekey_target_not_valid`), with the same
wording at its core; a `pregrouped-signed` group never reaches the signer, so
apshell applies the rule itself, in every mode. The group is refused before
it is shown or prompted for, before `/plan` or `/sign`, and before anything is
submitted, with an error naming the position, counted from 1, the target and
its key type:

```text
transaction 2: cannot rekey to <address>: this signer holds its aplane key (aplane.htlc.v1), which is not a valid rekey target
```

A rekey to a foreign address, one the signer holds no aplane key for, remains
a warning in the review, as does a rekey to an account the client signs for
only through its auth address.

A group in which any transaction rekeys is judged twice: when it is checked,
before it is shown, and again when it is submitted, so a key created on the
signer while the group waits at the review is seen. The second judgment comes,
in the default flow, before the group goes to the signer, which then applies
the same rule at every position; for `pregrouped-signed`, before the group is
broadcast; and for `presign-plan`, at the start of submission, before `/plan`,
the plugin's signing callback and the signer's approval. A key created after
the second judgment is not seen by apshell; in the default flow and
`presign-plan` the signer still judges every position, plugin-signed ones
included, while a `pregrouped-signed` group is not judged again. Each time
apshell fetches the signer's `/keys` list for that judgment and builds what it
holds, and which of those keys are not valid rekey targets, from the records
the fetch returned; it does not read or rewrite its signer cache for this.
The review shows the facts the check judged from. When apshell cannot get a
current list, the group is refused:

```text
plugin group rekeys an account (transaction 2): connect to the signer so apshell can check the rekey target against its aplane keys
plugin group rekeys an account (transaction 2): the signer is locked; unlock it so apshell can check the rekey target against its aplane keys
plugin group rekeys an account (transaction 2): apshell could not get the signer's aplane keys to check the rekey target: <reason>
```

This applies to a `pregrouped-signed` group too, which otherwise needs no
signer connection; a `pregrouped-signed` group under AutoConfirm is refused
first, because it cannot be reviewed, before any key list is fetched. A group
with no rekey fetches nothing and needs no connection. The check is `CheckPluginGroup` in `internal/apshellapp`: it
decodes the result for its mode and applies the rule, the review of every
mode starts with it, and submission, which the REPL, MCP and JavaScript
share, takes only the group it returns, with what the review and submission
read copied into it at the check.

#### What these flows enable

A plugin could always compose groups with keys held anywhere — its own LogicSig, an HSM
key, an MPC quorum, a counterparty's signature — and submit them itself. What these flows
add is narrower and more precise: the ability to **atomically include apsigner's
managed-key signatures in such a group, under apsigner's policy and approval**, plus a
**uniform operator conduit** — honest review, approval, and audit — over plugin-built
groups, including ones APlane never
signs. That is a general extension point, not a one-off; it is the substrate for whole
classes of plugin:

| Plugin class | Examples | Mode used |
|---|---|---|
| **External / non-exportable custody** | HSM/KMS bridge, MPC or threshold-signature coordinator, hardware-wallet bridge | `presign-plan` (plugin signs its slot via the callback) |
| **Smart-signature / composed-LogicSig auth** | multisig, allowlist, hashlock/HTLC escrows, atomic swaps, fee sponsors (paymaster: managed account pays, plugin LogicSig authorizes) | `presign-plan` (budget and surcharge planned from `lsigResources`) |
| **Counterparty / relayer flows** | RFQ or order-book fills (maker pre-signs, taker submits), gasless meta-transactions, signed-voucher redemption | `pregrouped-signed` (submit the counterparty-signed group verbatim) |
| **Privacy / shielded pools** | mixers, confidential transfers, private voting | `presign-plan` (fund a shielded deposit) + `pregrouped-signed` (self-authorizing spend) |

The common thread is a plugin that **brings its own cryptography or signing material and
composes it into transaction groups**, with apsigner retaining authority over its own
slots. Notably, the `presign-plan` budget mechanism keys on each slot's
structured *LogicSig resources* (`programBytes`, `argumentBytes`, and
`maxOpcodeCost`), not on any key-type label. It therefore serves the entire
composed-LogicSig family uniformly, including schemes that already exist as
APlane key types (Falcon multisig, allowlist, cosigned, composed DSAs), with no
per-scheme code. If a plain key type later gains a
native on-chain signature (so it no longer needs a LogicSig), it simply drops out of the
budget-sizing path automatically; the flow does not change.

For the signer-side substrate beneath these flows — the `/plan` and `/sign` pipeline, the
LogicSig pool-capacity formula, and the passthrough/foreign signing modes — see
[TXN_MIXED_GROUPS.md](TXN_MIXED_GROUPS.md).

### Error Codes

**Standard JSON-RPC Error Codes:**

| Code | Name | Description |
|------|------|-------------|
| -32700 | ParseError | Invalid JSON |
| -32600 | InvalidRequest | Invalid request object |
| -32601 | MethodNotFound | Method not found |
| -32602 | InvalidParams | Invalid parameters |
| -32603 | InternalError | Internal error |

**Custom APlane Shell Error Codes:**

| Code | Name | Description |
|------|------|-------------|
| -32000 | PluginError | Generic plugin error |
| -32001 | NetworkError | Network request failed |
| -32002 | AuthenticationError | Authentication failed |
| -32003 | InsufficientFunds | Not enough balance |
| -32004 | InvalidAddress | Invalid Algorand address |
| -32005 | TransactionFailed | Transaction submission failed |

### Transaction Processing Flow

The default (`groupMode` empty) flow:

1. Plugin returns transaction intents in execute response
2. APlane Shell processes intents:
   - Decodes `raw` unsigned transactions from base64 → msgpack, refusing any
     intent that is not exactly the canonical encoding of one transaction. An
     intent that is not msgpack at all is reported as `failed to decode
     msgpack: invalid msgpack`; the decoder's own detail is logged at `debug`
     level (`loglevel debug`, or `APSHELL_DEBUG`) for the plugin's author
   - Discards a group ID the plugin set (SDK composers set one on every
     multi-transaction group) and says so in the review: apsigner computes the
     group ID over the final group, after the fees and dummies it adds. The
     `presign-plan` draft is read the same way, by the same function, and its
     review says so too
   - Shows the decoded draft through the same describer and warnings as the
     group modes' review, as information
   - Refuses a result whose `groupMode` it does not know, with the error
     submission gives (`unsupported plugin groupMode "<mode>"`), before
     anything is shown
   - Refuses a draft in which a transaction rekeys an account to an address
     the signer holds an aplane key for that is not a valid rekey target, the
     account's own address included, before anything is shown and again
     before the draft goes to the signer, each time judged against the
     signer's key list fetched for it; a draft with a rekey is refused when
     that list cannot be had (see
     [Rekeys to held aplane keys](#rekeys-to-held-aplane-keys)). A rekey to a
     foreign address is not refused; the review warns about it
3. User approval (if `requiresApproval: true`)
4. APlane Shell signs transactions via Signer
5. APlane Shell submits transactions to network
6. Transaction IDs displayed to user

When the result sets `groupMode`, APlane Shell dispatches to the corresponding plugin
group flow instead — see [Plugin Transaction Flows](#plugin-transaction-flows-group-modes).

### Creating an External Plugin

1. **Choose a Language:** Any language that can read from stdin, write to stdout, and handle JSON.

2. **Implement the JSON-RPC Server:** Listen for JSON-RPC requests on stdin and send responses to stdout.

3. **Implement Required Methods:** `initialize`, `execute`, `shutdown` (and `signTransactions` if the plugin uses the `presign-plan` group flow)

4. **Create a Manifest:** Write a `manifest.json` file.

5. **Install the Plugin:** Copy your plugin directory under `$APCLIENT_DATA/plugins.available/`, run `plugins enable <name>` in apshell (or list its directory name in `$APCLIENT_DATA/plugins.yaml`), and restart apshell.

**Example: Simple Echo Plugin (Go)**

```go
package main

import (
    "bufio"
    "encoding/json"
    "os"
    "strings"
)

type Request struct {
    JSONRPC string                 `json:"jsonrpc"`
    ID      interface{}            `json:"id"`
    Method  string                 `json:"method"`
    Params  map[string]interface{} `json:"params"`
}

type Response struct {
    JSONRPC string      `json:"jsonrpc"`
    ID      interface{} `json:"id"`
    Result  interface{} `json:"result"`
}

func main() {
    scanner := bufio.NewScanner(os.Stdin)
    encoder := json.NewEncoder(os.Stdout)

    for scanner.Scan() {
        var req Request
        if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
            continue
        }

        var result interface{}
        switch req.Method {
        case "initialize":
            result = map[string]interface{}{
                "success": true,
                "message": "Echo plugin initialized",
                "protocol": "aplane-plugin/2",
            }
        case "execute":
            args := req.Params["args"].([]interface{})
            message := ""
            for _, arg := range args {
                message += arg.(string) + " "
            }
            result = map[string]interface{}{
                "success": true,
                "message": "Echo command completed",
                "data": map[string]interface{}{
                    "echoed": strings.TrimSpace(message),
                },
                "presentation": map[string]interface{}{
                    "title": "Echo",
                    "summary": "Echoed user input",
                    "sections": []map[string]interface{}{
                        {
                            "kind": "text",
                            "text": "Echo: " + strings.TrimSpace(message),
                        },
                    },
                },
            }
        case "shutdown":
            result = map[string]interface{}{
                "success": true,
                "message": "Shutdown",
            }
            encoder.Encode(Response{JSONRPC: "2.0", ID: req.ID, Result: result})
            os.Exit(0)
        }

        encoder.Encode(Response{JSONRPC: "2.0", ID: req.ID, Result: result})
    }
}
```

### Environment Variables

A plugin starts with the host environment, filtered as "Environment
filtering" below describes, plus one variable APlane sets:

| Variable | Description |
|----------|-------------|
| `APLANE_PLUGIN_STATE_DIR` | Private persistent state directory for this plugin, under `$APCLIENT_DATA/plugin-state/<name>`, where `<name>` is the manifest `name` |

The network and algod settings arrive in `initialize`, not in the environment.
Algod settings are read from the `networks.<network>.algod` section of `config.yaml`. If algod is not configured for the current network, `algodUrl` and `algodToken` are empty strings and the plugin must handle this gracefully. A model provider always gets them empty.

`APLANE_PLUGIN_STATE_DIR` is writable by the plugin and is preserved by
default. APlane takes a non-blocking advisory lock on a lockfile in that
directory before starting the plugin; if another host (apshell or apdeploy) already has the same
plugin state open, startup fails clearly instead of allowing concurrent
mutation. The state directory may contain plugin-owned signing material or
protocol state. Removing a plugin from `plugins.yaml` or deleting its executable
directory does not purge this state. To purge it intentionally, stop all shells
using the plugin and delete `$APCLIENT_DATA/plugin-state/<name>` manually.

### Development Guidelines

**Manifest Best Practices:**
1. Use semantic versioning
2. Declare minimum required networks
3. Set appropriate timeouts (network operations need more time)
4. Provide detailed command descriptions and examples

**Protocol Implementation:**
1. Implement all four required methods
2. Always respond with matching request ID
3. Use `jsonrpc: "2.0"` in all responses
4. Flush stdout after each response
5. Log to stderr, not stdout, and keep it for diagnostics: users see it only at `loglevel info` or after a failure

**Parameter Resolution:**
1. Prefer `assets` for ASA metadata and resolve symbols case-insensitively against `unitName` or `name`
2. Try the input as an Algorand address first, case-insensitively; check `addressMap` only when it isn't one
3. Validate addresses before use
4. Return clear error messages for unknown aliases/assets

**Transaction Generation:**
1. Use `type: "raw"` with base64-encoded msgpack transactions
2. Set `requiresApproval: true` for transactions requiring user confirmation
3. Include metadata in `data` field for user information
4. Ensure transactions use the genesis hash of `context.network`, obtained from algod.
   apshell compares every plugin transaction's genesis hash, and its genesis ID
   when set, with the active algod's before anything is planned, signed or
   submitted, in every group mode, and refuses a mismatch naming the
   transaction's zero-based index (see
   [ARCH_NETWORKS.md](ARCH_NETWORKS.md#transaction-planning)).

### Plugin Directory Layout

```
plugins.available/my-plugin/
├── manifest.json          # Plugin manifest
├── checksums.sha256       # Mandatory integrity file
├── my-plugin              # Executable (compiled binary)
├── package.json           # If Node.js plugin
├── node_modules/          # Dependencies (if needed)
└── README.md              # Plugin documentation
```

### Example Plugins

Example plugins are available in `examples/external_plugins/`:

| Plugin | Language | Description |
|--------|----------|-------------|
| **echo-plugin** | Go | Development-only protocol illustration; not bundled into release archives |
| **reti** | TypeScript / Node.js, built with Node SEA | Réti staking-protocol example; source-only, not bundled into production release archives |
| **haystack** | Go | Haystack Router swap example over its HTTP API, using `presign-plan` with a plugin-signed router account; mainnet only; source-only, not bundled into production release archives |
| **tinymanswap** | Go | Tinyman v2 swap example speaking to Tinyman's contracts directly, through one pool or, on mainnet, Tinyman's router; checks a route from Tinyman's API against pinned router programs before making its transactions; source-only, not bundled into production release archives |
| **folks** | Go | Folks Finance lending example speaking to the pool apps directly: deposits, withdrawals and balances, with the fAssets held in the account; source-only, not bundled into production release archives |

The examples expose commands only.

For a dev environment, install every example plugin in one step:
```bash
make example-plugins
```
This builds the TypeScript examples (those with a `tsconfig.json`), copies every
example whose payload is complete (`manifest.json`, `checksums.sha256`, and a
binary named after its directory) into `$APCLIENT_DATA/plugins.available/`, and
writes `plugins.yaml` enabling them.
The target is destructive on those two paths and is intended for dev client
data directories only. To build the examples without modifying `$APCLIENT_DATA`,
use `make build-example-plugins` instead and copy/enable manually.

Use `echo-plugin` only as a source-level illustration of the plugin protocol.
It is not bundled into release archives and is not built by
`make example-plugins`; the install helper copies and enables it only if it was
built manually (binary and `checksums.sha256` present).

### Bundled Plugins

Production bundled plugins live under the repository top-level `plugins/`
directory.

Use `algokit-localnet` when you want the supported LocalNet operations plugin
that talks to a running AlgoKit LocalNet through localhost algod/KMD APIs. It
does not shell out to `algokit`, `ak`, or `goal`. Release/install payloads stage
it under `plugins.available/algokit-localnet`; it becomes active when
`algokit-localnet` is listed in `$APCLIENT_DATA/plugins.yaml`; `aplocalnet`
can activate the plugin and persist a KMD URL override into `apenv.sh`.

The bundled `algokit-localnet` plugin is scoped to the `localnet` execution
network and implements `localnet status`, `localnet genesis`, `localnet
accounts`, and `localnet fund`. It uses algod and the Algorand Key Management
Daemon (KMD), not indexer. During initialization it accepts the generic
`network`, `algodUrl`, and `algodToken` fields, but the following environment
variables take precedence for LocalNet operation:

- `APLANE_LOCALNET_ALGOD_URL` (default `http://localhost:4001`)
- `APLANE_LOCALNET_KMD_URL` (default `http://localhost:4002`)
- `APLANE_LOCALNET_TOKEN` (default AlgoKit LocalNet token)
- `APLANE_LOCALNET_WALLET` (default `unencrypted-default-wallet`)
- `APLANE_LOCALNET_WALLET_PASSWORD` (default empty)

`zerosignal` is the model provider for `ask`: private inference on
ZeroSignal, paid in USDC from a dedicated Algorand mainnet payer the plugin
holds. It is its own Go module (`plugins/zerosignal/go.mod`), checked by
`make zerosignal-check` and its own CI job, and staged into release archives
like `algokit-localnet`, disabled until named in `plugins.yaml`. It answers
`providerStatus` from its `settings.json` and runs each `complete` as one
paid turn through the ZeroSignal SDK, on its own goroutine so
`cancelComplete` can stop it. Its `zs` commands manage the payer: `address`,
`status`, `fund`, `recover`, `withdraw`, `cap` and `tee`. Each runs only from
a typed line (`ErrProviderCommand`), and each that moves the payer's funds
or changes a setting goes through a [provider
confirmation](#provider-confirmations); `zs fund` sends a reviewed group and
then the deposit as its one [follow-up](#provider-groups). Its state (the
payer seed, settings and spend ledger), the checks it makes on them, the
spend guard's rules, what the payer will sign, how a settled turn's debit is
proved, and how `zs recover` resolves tickets from chain evidence are in
`plugins/zerosignal/README.md`; the user guide is
[USER_ZEROSIGNAL.md](USER_ZEROSIGNAL.md).

Use `reti` when you want a concrete example that:

- tracks network changes at execute time
- talks to the current Réti contracts through the TypeScript/Algokit client stack
- builds a standalone executable so Node.js and npm are build-time dependencies
- owns the Réti command surface without importing APlane `internal/` packages
- exposes one command-first executable surface

Reti's source lives under `examples/external_plugins/reti/`. The release
workflow does not build or stage it into production archives; build it only
through the explicit example-plugin workflow when you want to evaluate it
locally.

Use `haystack` when you want a concrete example of the `presign-plan` group
mode: a third party returns a group whose other-party transactions it has
already signed, and the plugin re-signs them over the final group. The plugin
checks the group against the request before returning it. It names the
single-use router account in `pluginSigners`, and in `signTransactions` it
signs only the slots it verified, unchanged but for the group ID. Its source
and checks are in `examples/external_plugins/haystack/`. Like `reti`, it is
not built or staged into release archives.

Use `tinymanswap` or `folks` when you want an example that speaks to a
protocol's contracts directly in Go, with no SDK of the protocol's, in the
default flow: every transaction is the account's own, so apsigner signs the
whole group. Each README records the on-chain interface the plugin uses (app
IDs, state layout, call arguments and arithmetic), read from the protocol's own
SDK. `tinymanswap` also shows a plugin checking a group shaped by a third
party's API before returning it. A Tinyman router route must call a router app
still running its pinned program, be read in that program's own call layout
with every argument the plugin reads exactly eight bytes, send exactly the
requested input, and keep the minimum output within the slippage. Their
sources are in `examples/external_plugins/tinymanswap/` and
`examples/external_plugins/folks/`; neither is built or staged into release
archives.

Release archives stage runtime plugin payloads at
`dist/bundled-plugins/<os>-<arch>/<plugin>` for every directory under
`plugins/` (`algokit-localnet` and `zerosignal`, each on Linux and macOS
amd64/arm64), and installers copy them into
`$APCLIENT_DATA/plugins.available/`. The release's minisign-signed checksums
authenticate a replacement payload; the checksum file beside an executable
only detects corruption. A plugin's state directory,
`$APCLIENT_DATA/plugin-state/<plugin>`, lies outside the catalog, so a
reinstall or upgrade keeps it.
Catalog entries are not loaded by `apshell` unless their directory names are
listed in `$APCLIENT_DATA/plugins.yaml`; installer runs refresh staged catalog
entries and preserve existing activation choices.

### Security Model

**OS-Level Sandboxing:**

External plugins run in OS-level sandboxes that restrict filesystem access. This prevents malicious or compromised plugins from accessing sensitive data.

| Platform | Technology | Status |
|----------|------------|--------|
| Linux | [bubblewrap](https://github.com/containers/bubblewrap) | Required (`apt install bubblewrap`) |
| macOS | sandbox-exec (Seatbelt) | Built-in |
| Windows | Not supported | Use WSL2 (runs Linux sandbox) |

**Sandboxing is mandatory.** If the sandbox is unavailable (e.g., bubblewrap not installed on Linux), plugins will not run.

**What plugins CAN access (Linux, bubblewrap):**
- `/usr`, `/lib`, `/bin` (read-only), plus `/lib64` and `/sbin` when present - system binaries and libraries
- `/etc/ssl`, `/etc/ca-certificates` (read-only, when present) - TLS certificates
- `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` (read-only, when present) - DNS resolution
- Plugin directory (read-only) - the plugin's own files
- Plugin state directory (read-write), when `APLANE_PLUGIN_STATE_DIR` is set
- `/tmp` (read-write) - a private tmpfs, not the host `/tmp`
- `/proc` and `/dev` - fresh mounts for the sandbox
- Network - enabled for all external plugins for algod, KMD, or indexer API calls

**What plugins CAN access (macOS, Seatbelt):**
- `/` (the root directory entry itself only), `/usr/lib`, `/usr/share`,
  `/System/Library`, `/Library/Frameworks`, and the dyld shared cache (read-only)
- `/etc/ssl` (read-only) - TLS certificates
- `/etc/resolv.conf`, `/etc/hosts` (read-only) - DNS resolution
- Plugin directory (read-only) - the plugin's own files
- Plugin state directory (read-write), when `APLANE_PLUGIN_STATE_DIR` is set
- `/tmp`, `/private/tmp`, and `/var/folders` (read-write) - temporary files
- File metadata (stat) on any path; file contents stay behind the allowlist
- Allowlisted Mach lookup services required by Go/Node.js DNS, TLS, and runtime
  startup (`mDNSResponder`, `dnssd.service`, `opendirectoryd.libinfo`,
  `SecurityServer`, `trustd.agent`, `ocspd`, `SystemConfiguration.DNSConfiguration`,
  `configd`, `coreservicesd`, `dirhelper`, `system.logger`,
  `system.notification_center`); wildcard `mach-lookup` and `mach-register` are
  denied
- Network - enabled for all external plugins for algod, KMD, or indexer API calls

**What plugins CANNOT access:**
- `~/.ssh` - SSH keys
- `~/.aws` - AWS credentials
- `~/.gnupg` - GPG keys
- `~/.config` - application configs
- User home directory (except plugin dir if located there)
- Any path not explicitly mounted

**Environment filtering:**

Plugins start from an explicit allowlist rather than inheriting the host
environment. Only these variables pass from the host into the sandbox:
- Base runtime variables: `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`,
  `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`,
  `APLANE_PLUGIN_STATE_DIR`, `__CF_USER_TEXT_ENCODING`, and `PATH` (rewritten
  to keep only entries under `/usr/`, `/bin/`, `/lib/`, `/lib64/`, and `/sbin/`)
- Additional variable names explicitly declared in the plugin manifest's `env`
  array. A manifest's `env` list is its consent surface: operators reviewing or
  installing a plugin should check declared names, because any variable that is
  not credential-shaped (for example `SLACK_WEBHOOK_URL`) passes through when
  declared

Even when a variable is declared in `env`, host credential names are always
refused:
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
- `DATABASE_URL`, `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`
- `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `GPG_AGENT_INFO`
- any variable whose name ends (case-insensitively) in `_TOKEN`, `_SECRET`,
  `_API_KEY`, `_PASSWORD`, `_PASSPHRASE`, `_MNEMONIC`, `_PRIVATE_KEY`, `_SEED`,
  or `_PROXY` (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `APSIGNER_PASSPHRASE`,
  test mnemonics). As a deliberate trade-off, `_PROXY` variables are stripped
  even when declared (because proxy URLs routinely embed credentials), so a
  plugin that needs an unauthenticated proxy cannot inherit one via `HTTP_PROXY`
  or `HTTPS_PROXY`

The two LocalNet overrides `APLANE_LOCALNET_TOKEN` and
`APLANE_LOCALNET_WALLET_PASSWORD` are exempt only for the plugin whose manifest
name is `algokit-localnet` (which declares them in its manifest `env`); every
other plugin has them stripped, since all plugins run with network access.
Undeclared host variables (including `DATABASE_URL`, proxy credentials, and
arbitrary shell environment variables) never reach a plugin.

**Linux Sandbox Details (bubblewrap):**

Plugins run in isolated namespaces:
- User namespace (`--unshare-user`)
- PID namespace (`--unshare-pid`)
- IPC namespace (`--unshare-ipc`)
- UTS namespace (`--unshare-uts`)
- Cgroup namespace (`--unshare-cgroup`)
- Network is shared (plugins need algod, KMD, or indexer access)

The sandbox dies with the parent process (`--die-with-parent`), preventing orphaned sandboxed processes.

**macOS Sandbox Details (Seatbelt):**

Uses dynamically generated Seatbelt profiles with `sandbox-exec`. The profile:
- Denies all access by default (`(deny default)`)
- Explicitly allows required paths and operations
- Blocks sensitive home directory paths
- Allows filesystem metadata reads needed by Node.js/TLS/DNS startup while
  keeping file contents behind the explicit read allowlist

**Verifying Sandbox Status:**

When a plugin starts at `loglevel info`, you'll see:
```
[plugin plugin-name] Running in sandbox (bubblewrap (Linux))
```
or
```
[plugin plugin-name] Running in sandbox (sandbox-exec (macOS))
```

**Process Isolation:**
- Plugins run as separate subprocesses
- Cannot access APlane Shell memory or keys
- Communication only via stdin/stdout

**No Access to APlane-Managed Keys:**
- Plugins cannot access or invoke signer-managed keys outside the reviewed host flows
- The default flow only accepts proposed unsigned transaction intents
- APlane Shell/Signer performs signing for APlane-managed slots
- Plugins may hold and use their own signing material only through
  `pregrouped-signed` or `presign-plan`; apshell never accepts plugin-supplied
  secret keys.

**User Approval:**
- In the default flow, apshell shows the decoded draft (each transaction's
  description and the findings the signer would warn about, under a title
  saying apsigner sets the final fees and group ID and that its policy and
  approval apply to the final group) and, for `requiresApproval: true`, asks
  for confirmation; AutoConfirm skips this client prompt. The draft is
  information, not a gate
- What gates default-flow transactions is apsigner's policy and approval over
  the final group; its operator prompt shows them decoded, unless policy or
  `user_auto_approve` approves without one. `pregrouped-signed` and
  `presign-plan` get a decoded client-side review in apshell
- In every client review, a rekey finding uses two facts it shares with the
  signer's prompt, from the signer's key list fetched when the group is
  checked: which addresses the signer holds an aplane key for, of any key
  type, a generic LogicSig included, and which of those are not valid rekey
  targets. A rekey
  to a held aplane key that is a valid rekey target keeps control, and the
  review shows it as a note, not a `!!` finding. A rekey to
  a held aplane key that is not a valid rekey target is refused before the
  review is shown (see
  [Rekeys to held aplane keys](#rekeys-to-held-aplane-keys)). An account the
  client signs for only through its auth address, or an address the signer
  holds no aplane key for, is not held: a rekey to it warns of losing control
  and is not refused
- A slot the plugin signs is marked when the signer holds the aplane key for
  its sender, and, separately, for each other address its signed envelope
  names in its authorization (auth address and multisig subsignature keys).
  A `presign-plan` slot is unsigned at the review, so only its sender is
  judged. The held
  addresses are the key list fetched for the check when the group rekeys, and
  otherwise apshell's signer cache, the list the plugin's context was built
  from, which can be out of date; the cache is read for this mark only, never
  for the rekey rule, and an address it lacks is not called foreign. The mark
  is advice and gates nothing
- The review does not know an account's rekey-to list, which the signer's
  prompt reads. A rekey to an address on that list that the signer does not
  hold reads in the review as losing control, where the signer's prompt says
  the account goes to an address on its rekey-to list and leaves the signer's
  custody

**Resource Limits:**
- Timeout enforcement (default 30s). The timeout covers writing the request to
  the plugin's stdin as well as waiting for the answer, so a plugin that stops
  reading its stdin fails the call on time, and is stopped
- Process cleanup on timeout or error
- A command or signing call ends when the shell command that made it is
  cancelled (Ctrl+C at the shell, or apconsole quitting); the plugin, still
  working on the abandoned request, has its stdin closed and one second to
  exit, so it can finish writing its own state, before it is killed. The same
  holds while the command is starting the plugin. A call whose command is
  cancelled before it starts runs no plugin

**Integrity Verification:**
- All plugins must include `checksums.sha256` with SHA256 hashes
- Executable must be listed in checksums
- Entries use sha256sum-style `<64-hex-sha256><one-or-two-spaces><relative-file>` lines
- Paths listed in `checksums.sha256` must stay inside the plugin directory
- If `executable` names a system command, the first manifest arg is treated as
  the plugin-owned executable/script for checksum verification
- `manifest.json` must be listed and is hash-verified before any manifest
  field is read
- Every listed file is hashed; blank lines and `#` comment lines are ignored
- A checksums file with no entries is rejected
- Checksums verified at discovery time

---

## Plugin Development Guidelines

This section outlines best practices for developing robust external plugins.

### Handle Network Changes

Users can switch network context tokens at any time during a session.

The network is provided in two places:
1. **Initialization** (`initialize` method): `params.network` - the network when the plugin started
2. **Execution** (`execute` method): `context.network` - the current network for this command

**Behavior:** A network switch stops every running plugin; the next command re-initializes it with the new network, so `initialize.network` and `context.network` agree. Checking `context.network` in execute is defensive and costs little.

**Recommended:** Check `context.network` in your execute handler and update if changed:

```javascript
// JavaScript example
async function handleExecute(params) {
    const context = params.context || {};

    // Check if network changed since initialization
    if (context.network && context.network !== pluginState.network) {
        logInfo(`Network changed: ${pluginState.network} -> ${context.network}`);
        pluginState.network = context.network;
        // Reinitialize network-specific resources if needed (API clients, app IDs, etc.)
    }

    // ... rest of execute logic
}
```

```go
// Go example
func handleExecute(params ExecuteParams) (*ExecuteResult, error) {
    if params.Context.Network != "" && params.Context.Network != pluginState.Network {
        log.Printf("Network changed: %s -> %s", pluginState.Network, params.Context.Network)
        pluginState.Network = params.Context.Network
        // Reinitialize network-specific resources
    }

    // ... rest of execute logic
}
```

### Asset Resolution

The `context.assets` array provides structured ASA metadata. Note:
- **ALGO is NOT in `assets`** - it's the native currency, not an ASA
- Plugins should handle "ALGO" or "algo" natively (typically asset ID 0)
- Asset IDs are network-specific (e.g., USDC is 31566704 on mainnet, 10458941 on testnet)

```javascript
// Handle ALGO specially
function resolveAssetId(assetIdentifier, assets) {
    if (assetIdentifier.toLowerCase() === 'algo') {
        return 0; // ALGO is always asset ID 0
    }

    const normalized = assetIdentifier.toLowerCase();
    const match = (assets || []).find(asset =>
        asset.unitName?.toLowerCase() === normalized ||
        asset.name?.toLowerCase() === normalized
    );
    if (match) {
        return match.assetId;
    }

    // Try parsing as numeric asset ID
    const parsed = parseInt(assetIdentifier);
    if (!isNaN(parsed)) {
        return parsed;
    }

    throw new Error(`Unknown asset: ${assetIdentifier}`);
}
```

### Address Resolution

The `context.addressMap` provides alias → address mappings, and APlane passes
it unfiltered: a plugin must not assume every key is a valid alias name. Try the
input as an Algorand address first, case-insensitively, and consult
`addressMap` only when the input isn't one. An address then always means
itself, so no entry in the map, whatever its name, can redirect it. The bundled
`algokit-localnet` plugin (`resolveAddress` in
`plugins/algokit-localnet/algokit-localnet.go`, which decodes the address with
its checksum) and the reti example (`resolveAddress` in
`examples/external_plugins/reti/src/reti-plugin.ts`) show the pattern:

```javascript
function resolveAddress(input, addressMap) {
    // An address, in either case, means itself; aliases come second.
    const normalized = input.toUpperCase();
    if (/^[A-Z2-7]{58}$/.test(normalized)) {
        return normalized;
    }

    if (addressMap && addressMap[input]) {
        return addressMap[input];
    }

    throw new Error(`Unknown account: ${input}`);
}
```

### Error Handling

- Return clear error messages that help users understand what went wrong
- Include the operation that failed and any relevant IDs (asset IDs, addresses)
- For network errors, indicate if it might be a network mismatch issue

### Testing Across Networks

Always test your plugin on multiple networks:
1. Start on testnet, run commands
2. Switch to mainnet (`network mainnet`), run the same commands
3. Switch back to testnet, verify it still works

---

## See Also

- [Plugin Transaction Flows](#plugin-transaction-flows-group-modes) - The `pregrouped-signed` / `presign-plan` group modes and the plugin classes they enable
- [TXN_MIXED_GROUPS.md](TXN_MIXED_GROUPS.md) - LogicSig pool capacity and mixed-group signing on the signer side
- [plugins/README.md](../plugins/README.md) - Bundled production plugins
- [examples/external_plugins/README.md](../examples/external_plugins/README.md) - Plugin examples
- [Makefile](../Makefile) - All available build targets
