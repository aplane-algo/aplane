# apshell MCP Manual

The operating manual for driving **apshell** through its MCP interface
(`apshell --mcp`), written for an LLM or SDK client that issues tool calls.
`mcp_reference` gives the command grammar and `js_reference` the JavaScript
API; this manual is how the system works, what can block a call, and how to
get from nothing to a confirmed transaction. Where it and a live result
disagree (`status`, `keytypes`, `mcp_reference`), trust the live result.

---

## 1. How it fits together

1. **You** call MCP tools over stdio.
2. **apshell**, the client, parses commands, resolves aliases, builds
   transactions, reads and submits through algod, and sends signing requests
   to the signer over an SSH tunnel. It holds no account keys, only its own
   SSH key.
3. **apsigner**, the signer, is a separate daemon that holds the keys,
   applies policy, and signs.

**Signing returns authorization, never keys.** The client builds and submits;
the signer signs. So scripts have no key access, signing is a request the
signer may hold for a person's approval, and `generate` returns only an
address. `status` shows the wiring: `network`, `signer_connected`,
`ssh_tunnel`, `write_mode`, `signer_key_count`.

---

## 2. Tools

| Tool | Use it for |
|------|-----------|
| `execute` | One shell command. Best for one-off actions and reads. |
| `js` | JavaScript in the Goja runtime, for loops, computed arguments and typed results. Returns `{value, output}`. |
| `mcp_reference` | The full shell command grammar (live `help`). |
| `js_reference` | The JavaScript API reference. |
| `mcp_manual` | This manual. |
| `doc` | The bundled reference docs: list them, read a long one's outline, or fetch one section. |
| `jssave` / `jslist` | Save a JS snippet to `scripts/` (or an absolute path); list saved scripts. |

**`execute`** takes one command in shell grammar
(`send 5 algo from treasury to alice`) and returns that command's structured
JSON result. A result's `warnings`, when present, is a list of `{code,
message}`; match on `code` (for example `recipient_lookalike`,
`auth_cache_refresh_failed`, `balance_query_failed`, or `signer_advice` on an
account `generate` created). **`js`** returns the last expression as `value`
and `print()` output as `output`.

**Reading the docs.** A *Full detail* line below is a `doc` call you can make
as written. `doc` alone lists the docs with their sizes. A name returns a
short doc whole and a long one, such as `doc name=USER_KEYTYPES`, as its
outline; add `section="Heading"` to fetch one section. Whatever you fetch is
sent again on every later turn, so fetch sections, not whole docs.

### Commands blocked from `execute`

| Blocked | Use instead |
|---------|-------------|
| `js`, `jssave`, `jslist` | the dedicated tools |
| `help` | `mcp_reference` |
| `enroll`, `cosigner` (all subcommands), `endpoints add` | the person, at an interactive apshell |
| `plugins enable`, `plugins disable` | the person at an interactive apshell; which plugins run is theirs to choose |
| `config` | `status`; configuration is edited outside MCP |
| `script` | separate `execute` calls, or `js` |
| `keyreg` with no arguments | arguments on the command (`keyreg alice online`) |
| `clear`, `quit`, `exit`, `q` | nothing; disconnect to end |

---

## 3. Addresses, assets, amounts, bytes

| Address form | Meaning |
|--------------|---------|
| 58-character address | itself |
| `alice` | an alias (stored lowercase; letters, digits, `-`, `_`) |
| `@setname` | a set you defined |
| `@all` | every known account (aliases and signer keys) |
| `@signers` | every account the connected signer can sign for |
| `@holders(<asset>)` | holders of an asset; fails if a known account can't be queried |
| `[ a b c ]` | an inline list (shell only) |

In JS, pass addresses and aliases as strings and sets as arrays; `@name` is
shell syntax.

**Assets:** `algo` (ID 0), a cached unit name (`usdc`), or a numeric ID. Names
resolve **per network** (`usdc` is 31566704 on mainnet, 10458941 on testnet);
cache one with `asa add` or `cacheAsset()`.

**Amounts:** display units in the shell (`send 1.5 algo`, `100 usdc`); raw
units in JS (`algo(1.25)` is 1250000, `microalgos(1000)`). `fee=` is always
microAlgos.

**Bytes** (LogicSig `arg:` values, app arguments, box names): `hex:abcd` or
`0xabcd`, `b64:q83v`, `text:hello` or a bare value (UTF-8), `[104, 105]` in JS.
Box names also take `<app-id>:<name>`.

> Full detail: `doc name=USER_COMMANDS section="Byte Encodings"`

---

## 4. Accounts and key types

| Key type | What it is |
|----------|-----------|
| `native.ed25519` | Ed25519 account. Enabled by default. |
| `native.falcon1024` | Protocol-native post-quantum Falcon account. Enabled by default. |
| `aplane.falcon1024.v1` | Falcon-1024 LogicSig **plain host**: plain, or with bounds and overlays (below). Enabled by default on signer nodes. |
| `aplane.ed25519.v1`, `aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2` | Plain hosts over Ed25519, SLH-DSA-SHA2-128s and leanSPHINCS (beta), the same parameters. The hash-based ones sign once per group per account. |
| `aplane.slhdsa128s.v1`, `aplane.leansphincs-beta.v1` | **Deprecated** for new accounts; existing ones still sign. Use the v2 types. |
| `aplane.htlc.v1` | Hash time-locked contract template, no key: ALGO only; closes to the recipient with the 32-byte preimage before the timeout, or to the refund address after. |
| `aplane.rotating-triple-{xmss,slhdsa,wotsc}.v1` | Rotating accounts: each spend rekeys to the next stage. Stages bind to one network's genesis hash. |

**`keytypes` is the source of truth.** Its result lists what the connected
signer offers, with each type's `creation_params` (name, type, required,
options, default, description) and `runtime_args`; `deprecated: true` marks a
type not to use for new accounts. A type not listed must be enabled by an
operator, which an agent cannot do: write the template or boundary file and
hand it to the person.

### Generating a plain host account

`generate <keyType> [param=value ...]`, or `generateKey(keyType, params)` in
JS. With no parameters a plain host makes a plain account. Any parameter below
makes it bounded, cosigned or limited in its rekeys, and then
`rekey_authority` must be given:

| Parameter | Values and rules |
|-----------|------------------|
| `spend_effects` | **Bounds.** Comma-separated transfer kinds the account may make: `pay`, `axfer`, `asset_opt_in`, `keyreg` (key registration). Required with any other bound. The presets take all four; with `keyreg` the account is `bounded3`, without it `bounded2`. |
| `recipients` | Bounds. The addresses it may pay (up to 65,536; aliases and sets resolve). Required unless `recipient_scope=any`. |
| `recipient_scope` | Bounds. `listed` (default) or `any`: transfer kinds and fee limits only, no list. |
| `max_fee` | Bounds. Most it pays in fees per transaction, in microAlgos; with `keyreg`, per transaction but a key registration. With `keyreg`, none unless given; without, default per key type (10,000 for Falcon and Ed25519). |
| `keyreg_max_fee` | Bounds, with `keyreg`. Most it pays in fees per key registration, in microAlgos. None unless given; an incentive-eligible registration pays at least 2,000,000. |
| `list_encoding` | Bounds. `auto` (default: inline up to 10, Merkle above), `inline`, `merkle`. |
| `rekey_authority` | `refused` (never), `spending_key`, `only_these` (spending key alone, only to a `rekey_to` address), `plus_cosigned` (listed addresses with the spending key alone, any other with the cosigner too; needs `cosigner`). |
| `rekey_to` | 1 to 16 addresses; required with `only_these` or `plus_cosigned`, refused otherwise. Each can take the account over. |
| `cosigner` | A cosigner reference name or Witness Key ID; makes the account cosigned. |
| `cosigner_scope` | `all` (default) or `rekey_only` (the cosigner guards only spending-key rekeys; needs `spending_key` or `plus_cosigned`). |

```text
generate native.falcon1024
generate aplane.falcon1024.v1 spend_effects=pay recipients=ADDR1,ADDR2 rekey_authority=only_these rekey_to=COLD1
generate aplane.ed25519.v1 spend_effects=pay,axfer recipient_scope=any rekey_authority=refused
generate aplane.falcon1024.v1 cosigner=<witness-key-id> rekey_authority=spending_key
generate aplane.htlc.v1 hash=SHA256_HEX recipient=ADDR1 refund_address=ADDR2 timeout_round=50000000
```

`--boundary <file>` sets all of these from a boundary file instead, and
`--result <file>` saves what the signer stored. A bounded account rejects
close, clawback, and every transaction type outside its transfer kinds. On an
account that takes only listed rekeys, a rekey to any other address fails with
`rekey_target_not_listed`. The Allowlist, Guarded Allowlist, Locked Allowlist
and Corridor arrangements are presets of these parameters, each with every
transfer kind and no fee limit. Corridor is a
bounded Falcon account whose every spend also needs the cosigner, and which
can be rekeyed only to a listed address, by the spending key alone, so a lost
cosigner doesn't strand it. To put an existing account under a new LogicSig account's
rules, rekey it to that account (`rekey <acct> to <lsig-account>`); its
address stays the same.

> Full detail: `doc name=USER_KEYTYPES section="Bounded Accounts"`,
> `doc name=ARCH_COSIGNED section="Corridor v2"`

### Creation parameters and runtime arguments

Creation parameters are fixed in the address at generation (an allowlist's
`recipients`, an HTLC's hash). Runtime arguments are given per transaction at
signing (an HTLC preimage): `arg:preimage=0x...` for every transaction the
command builds, or `arg:<account>:preimage=0x...` for one sender's when a
group mixes accounts. In JS, the `lsigArgs` option.

### Lifecycle

| Operation | Shell | JS |
|-----------|-------|-----|
| Generate | `generate <keyType> [param=value ...]` | `generateKey(keyType, params)` |
| Delete a key made here | `delete <address>` | `deleteKey(addr)` |
| Rekey | `rekey <acct> to <signer>` | `rekey(from, to)` |
| Unrekey | `unrekey <acct>` | `unrekey(acct)` |

**Temporary keys.** The signer lets you delete only a key created over this
server's own connection, and only while the key has no policy or source tokens of its own
(`key_delete_refused` otherwise). One server process is one session, unless it
disconnects. So empty a temporary key's account (`close <acct> to <addr>`) and
delete the key before you `disconnect` or the server stops; afterwards only an
operator can. Deleting moves no funds and checks nothing on chain, and no
command takes the key back out of the deleted archive: never delete one whose
account, or an account rekeyed to it, still holds funds, nor a witness key that a
cosigned account names.

Mnemonic import and export are apadmin operations, outside MCP, and for native
accounts only. A confirmed rekey refreshes apshell's auth cache by itself; a
refresh that fails leaves the transaction confirmed and warns
`auth_cache_refresh_failed` (in `warnings` on `rekey` and `unrekey`,
`authCacheWarning` in JS). Run `rekey refresh <addr>` after that, after an
unconfirmed submission, or after a rekey made outside apshell.

---

## 5. What can happen to a signing request

**The signer builds the final group.** It sets the group ID, adds dummy
transactions for LogicSig capacity, checks that your fees cover your
transactions, and adds its own authorization charge on top. Pre-grouped
transactions are never changed: if they need more capacity than they carry,
the request is **rejected**, so submit them ungrouped. A request whose entries
are all foreign (another party signs them) is rejected.

**Before the signer:** `send` checks the sender's balance and opt-ins and the
receiver's opt-in, refuses sends under 0.1 ALGO to an apparently new account,
and warns when the sender would drop below its minimum balance. These checks
are per sender and don't see funding within a group; plugin-built groups skip
them.

**Policy**, chosen by the `auth_address` that signs (which matters for rekeyed
accounts), decides each request. The most restrictive verdict wins:

| Verdict | What you see |
|---------|--------------|
| Always Deny | Rejected; no person can override it. |
| Always Review | The call **waits** for a person, possibly a long time, and may be rejected. With user auto-approve on, it signs without a prompt. |
| Always Approve | Signed. |
| Operator Default | Signed with user auto-approve on, otherwise reviewed. |

- **A locked signer fails closed**, and the client cannot unlock it.
- **Transfer routing** in the policy is an allowlist of destinations: a match
  means "may continue", not "approved", and it never picks a sender for you.
- **Cosigned accounts** need a second signer, the cosigner. apshell runs that
  flow by itself, finding the cosigner in `endpoints.yaml`. A cosigner signs or
  rejects, with no person; locked, unreachable or wrong, it fails closed
  before anything is submitted. Rekeys to a listed address, and spends from
  an account whose `cosigner_scope` is `rekey_only`, don't involve it.
- **`keyreg ... eligible=true` costs 2 ALGO** unless the account is eligible
  already; `incentive_requested` and `already_incentive_eligible` in the result
  say which.

> Full detail: `doc name=USER_POLICY section="What Policy Controls"`,
> `doc name=TXN_MIXED_GROUPS`, `doc name=FEE_HANDLING`

### Rehearse before anything irreversible

| Lever | Shell | JS | Effect |
|-------|-------|-----|--------|
| Plan | — | `plan(requests)` | The signer's final group (dummies, fees, group ID), unsigned, no approval |
| Simulate | `simulate on`, `simulate <cmd>` | `setSimulate(true)` | Real signing and approval, then algod simulation, not submitted |
| Write | `write on` | `setWriteMode(true)` | Saves transaction JSON to `txnjson/` |
| Verbose | `verbose on` | `setVerbose(true)` | `log()` output and extra diagnostics |
| No wait | `nowait` | `{ wait: false }` | Don't wait for confirmation |

Simulation still produces valid signed transactions; apshell just doesn't
submit them.

### When a submission fails

An error result with `submissions` names each group's `txids` and `state`:
`submitted` (algod took them; waiting for confirmation then failed), `unknown`
(no answer from algod, or an HTTP status other than 400), `rejected` (HTTP 400;
read the reason, since a transaction already in the ledger is answered this way
too) or `not_sent`. **Look the IDs up before retrying; nothing retries for
you.** A plugin result reports them in its own `submissions`, and a successful
result as `submission` on each `send`, `validate` or `sweep` item; `validate`
succeeds even when every item failed, so read `failure_count` and each
`error`. The `js` tool lists every submission failure of the run in
`submissions`, caught ones too. When every item of a `send` or `sweep` failed,
those that never reached algod (a balance check, the signer refusing) are
listed in `unsubmitted` as `<from> -> <to>: <reason>`.

---

## 6. Connection, networks, plugins, data

- **`connect [endpoint]`** opens the tunnel to the signer; **`disconnect`**
  closes it. **`endpoints`** lists and manages signer and cosigner endpoints
  (`endpoints.yaml`: one `role: signer`, any other signers
  `role: other-signer`, and `role: cosigner`).
  This client's SSH key is enrolled once, at an interactive apshell; until
  then the signer refuses the tunnel.
- **Networks** are tokens (`mainnet`, `testnet`, `betanet`, `localnet`, or a
  custom one); `network <token>` switches algod, caches and asset names.
- **Plugins** add commands. The person enables one with `plugins enable <name>`
  and a restart; `plugins` reports installed plugins whose activation differs
  from what is loaded (`installed_not_enabled`, `enabled_not_loaded`,
  `loaded_not_enabled`). A plugin's `mcp.md` is appended to the `execute` tool
  description. From JS, `plugin(name, ...args)` returns
  `{success, message, data, presentation}`; check `success`. The bundled
  `algokit-localnet` plugin's `localnet fund <address>` funds an account from
  LocalNet's KMD wallet. The bundled `zerosignal` is `ask`'s model provider;
  its `zs` commands run only when a person types them.
- **The data directory** (`$APCLIENT_DATA` or `-d`) holds `config.yaml`,
  `endpoints.yaml`, `plugins.yaml`, `plugins.available/`, `scripts/`,
  `txnjson/`, `.ssh/` and the caches.

> Full detail: `doc name=ARCH_NETWORKS`, `doc name=USER_ZEROSIGNAL`

---

## 7. Workflows

```text
status                                   # signer_connected, network
keytypes                                 # what you can generate, with parameters
generate native.falcon1024               # returns the new address
localnet fund <address>                  # LocalNet only; on TestNet use https://lora.algokit.io/testnet/fund
balance <address> algo
send 1 algo from <address> to <other>    # may wait for approval
optin usdc for alice
send 100 usdc from alice to bob note="rent"
rekey hot to cold
rekey refresh hot
```

```javascript
send("treasury", "alice", algo(5), { note: "rent" })
let usdc = getAsaId("usdc")
optIn("alice", usdc)
sendAsset("alice", "bob", usdc, 100_000000)
atomicSendAsset([
  { from: "treasury", to: "alice", assetId: usdc, amount: 1_000000 },
  { from: "treasury", to: "bob",   assetId: usdc, amount: 1_000000 },
], { wait: true })
appCall(123, "deposit(uint64)void", "artifacts/app.arc32.json", "alice", [100], {
  pay: algo(1),
  boxes: ["text:deposit"],
})
```

> Full detail: `doc name=USER_QUICKSTART_LOCALNET`
