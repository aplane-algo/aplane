# JavaScript API Reference

`apshell` exposes JavaScript automation through the `js` command (with a
`-help` flag that prints this reference). MCP clients fetch the same reference
by calling the `js_reference` tool. This document is the user-facing API
reference for scripts.

For architecture and implementation boundaries, see
[ARCH_SHELL.md](ARCH_SHELL.md#repl-surface) (REPL and MCP surfaces).

## Running JavaScript

Inside `apshell`:

```text
js scripts/batch-send.js
js { print(network()) }
js
  print(status().network)

js -help
```

From the command line:

```bash
apshell -js script.js
apshell -js -
apshell -e 'print(network())'
```

`js` runs files, inline snippets, or multi-line input. `js -help` prints this
API reference. MCP clients invoke the `js` tool with a `code` argument to run
JavaScript (receiving a `{value, output}` JSON object) and use `js_reference`
to fetch this reference. Use `jssave` to persist snippets and `jslist` to
enumerate them.

### Stopping a Script

Ctrl-C in the `apshell` prompt or the apconsole shell pane stops the script at
its next JavaScript instruction, a loop such as `while (true) {}` included;
`try`/`catch` does not catch the stop. The shell prints `Interrupted`, and the
next script runs normally. `apshell -js` and `apshell -e` do not trap Ctrl-C,
so it ends the process. An MCP `js` call cannot be stopped this way: apshell's
MCP server does not act on a client's cancel, so the call runs until its
script ends.

A function the script called that is still running is not cut short. It ends
on its own terms under the cancelled command, so a wait for signer approval or
for confirmation ends at once with the function's own error. The script never
sees what the function returns or throws, so apshell prints it before
`Interrupted`, a returned value as one line of JSON cut at 256 bytes with a
note of its full size:

```text
send() ended after the script was interrupted, failing with: send() error submitting transaction: failed to sign and submit: confirmation failed: context canceled
```

A function the script calls after Ctrl-C, in the moment before the stop
reaches the script, does not run and prints nothing.

In an `ask`, each `js` call the model makes has 30 seconds of script time.
Time spent waiting for the signer, the network, a plugin or a prompt does not
count, so a script can wait out several approvals. A script that uses its time
is stopped the same way, with `the script ran out of time`, and a function
still running at that moment ends on its own terms, its outcome printed as
`<fn>() ended after the script ran out of time, ...`. Scripts you run
yourself have no time limit.

A transaction already submitted stays submitted. An error from a wait for
confirmation does not name the transaction ID, so look the account up before
running the script again. `plugin()` lists the IDs its run produced in its
error (see [Plugins](#plugins)).

## Conventions

Amounts are integer microAlgos unless otherwise stated. Use:

```javascript
algo(1.25)        // 1250000
microalgos(1000)  // 1000
```

Most transaction functions accept a final options object:

```javascript
{
  wait: true,          // default true
  fee: 1000,           // optional client base fee in microAlgos
  note: "memo text",   // optional transaction note, where the function takes one
  lsigArgs: { preimage: "text:secret" }  // optional LogicSig arguments
}
```

`note` is read by `send()`, `sendAsset()`, `appDeploy()`, `appCallRaw()` and
`appCall()`. `optIn()`, `optOut()`, `rekey()`, `unrekey()` and `close()`
build their transaction without a note and refuse the option. `atomicSend()`
and `atomicSendAsset()` take a note on each payment or transfer object, not in
the group options.

`lsigArgs` is read by every function that sends from one account: `send()`,
`sendAsset()`, `validate()`, `sweep()`, `close()`, `optIn()`, `optOut()`,
`keyreg()`, `rekey()`, `unrekey()`, `appDeploy()`, `appCallRaw()` and
`appCall()`. It goes to every transaction the call builds, the payment that
`pay` adds to an app call included (see
[LogicSig arguments](#logicsig-arguments)). `atomicSend()` and
`atomicSendAsset()` take it on each payment or transfer object instead.

When `fee` is supplied, the client uses it as a flat base fee. If omitted,
normal client fee calculation is used. The signer adds its authorization
charge on top; this option is not a cap on the final fee. Caller-supplied
excess for purposes such as inner transactions is preserved. See
[FEE_HANDLING.md](FEE_HANDLING.md#fee-ownership).

Amounts, fees and IDs must be a number, a `BigInt`, or a string of plain
decimal digits. Nothing is coerced: `null`, `undefined`, `''`, a boolean, and
strings such as `'0x10'` or `'1e6'` are errors, and so is a whole number past
`Number.MAX_SAFE_INTEGER`, which JavaScript has already rounded; pass a
`BigInt` or a decimal string for those.

Whole numbers come back by the same rule. One past `Number.MAX_SAFE_INTEGER`,
such as the balance of a token with a large supply (`balance().assets`,
`assetInfo().total`) or a large `uint` in app state, is returned as a
`BigInt`, so it keeps its value and can be passed back as an amount, ID or
ABI argument. Smaller numbers are ordinary numbers, so the type of a field
can differ between two calls. A `BigInt` does not mix with numbers in
arithmetic (`v + 1n`, not `v + 1`; `Number(v)` rounds it), and
`JSON.stringify()` refuses one; use `String(v)` to print it.

Where a name is expected (an address, alias, asset or method), `undefined`
and `null` are errors, not the words "undefined" and "null". A list of
addresses must hold only strings. An option of the wrong type, such as
`{ wait: "false" }`, is an error, not an option left out, and so is an option
the function does not read, such as `{ nowait: true }`. `algo()` takes a
number only. `setSimulate()`, `setWriteMode()` and `setVerbose()` take `true`
or `false` only.

Address arguments can be full Algorand addresses or aliases known to `apshell`.
Set names use arrays in JavaScript API calls; the `@setname` shell syntax is for
the REPL command language, not JS function arguments.

Byte arguments used by application calls, box names and LogicSig runtime args
accept a byte array such as `[104, 105]`, or a string with a prefix: `hex:`,
`b64:`, `text:` or `str:`, `int:` (a decimal number, sent as 8 big-endian
bytes), `addr:` (an address, sent as its 32-byte public key), or `0x`. A
string with no prefix is sent as text, unless it contains a colon: then it is
refused, so `"int:5"` or a mistyped prefix is never sent as text by accident.
Write literal text with a colon as `"text:user:alice"`. See
[USER_COMMANDS.md](USER_COMMANDS.md) (Byte Encodings).

Errors throw JavaScript exceptions. Use `try` / `catch` for recoverable flows:

```javascript
try {
  send("alice", "bob", algo(1))
} catch (e) {
  print("send failed: " + e)
}
```

A function that submits transactions throws a failure of its signing and
submission step as an `Error` object, not a string. These functions are
`send()`, `sendAsset()`, `validate()`, `close()`, `optIn()`, `optOut()`,
`keyreg()`, `rekey()`, `unrekey()`, `sign()`, `atomicSend()`,
`atomicSendAsset()`, `appDeploy()`, `appCallRaw()` and `appCall()`. For
`sweep()` and `plugin()`, any failure of the run is thrown this way. The
text is the same as before: an uncaught error, `"failed: " + e`, `String(e)`
and `e.message` all give it. Two things differ from a thrown string:
`typeof e` is `"object"`, and `print(e)` prints the object's properties
(`map[... value:<text>]`), because `print()` does not convert an `Error` to
its text. Use `print(String(e))`. These functions still throw their other
failures, such as a bad argument or a failed preparation, as strings.

When the failure came at or after algod's submit call, the error says which
transactions it concerns and how far they got:

- `e.txids`: the IDs of the transactions whose submission failed, in group
  order. Look them up before retrying: some may be on the network.
- `e.submission`: how far their submission got: `"submitted"` (algod
  accepted them; the wait for their confirmation then failed), `"unknown"`
  (algod gave no answer, or answered with an HTTP status other than 400),
  `"rejected"` (algod answered with HTTP 400; read the reason in the
  message, since a transaction already in the ledger is answered this way
  too) or `"not_sent"` (nothing was sent).

A `sweep()` in which several transactions failed this way has every one of
their IDs in `e.txids` and no `e.submission`; its message gives each
account's reason. A failure before the submit call has neither property.

```javascript
try {
  send("alice", "bob", algo(1))
} catch (e) {
  if (e.txids) {
    print("submission " + e.submission + ": check " + e.txids.join(", ") + " before retrying")
  }
}
```

The MCP `js` tool reports the outcome of every such failure of the run, the
caught ones too, in its result's `submissions` (see
[ARCH_SHELL.md](ARCH_SHELL.md#submission-outcomes)). Nothing retries.

Scripts do not have direct filesystem, network, process, or private-key access.
They operate through the exported shell functions, and signing still routes
through normal signer approval and policy boundaries.

## Output And Runtime State

| Function | Returns |
|---|---|
| `print(...values)` | Prints concatenated values; returns `undefined` |
| `log(...values)` | Prints only when verbose mode is enabled (the shell's `verbose on`, or `setVerbose(true)`); returns `undefined` |
| `network()` | Current network name |
| `status()` | `{ network, connected, target, signingMode, writeMode, simulate }` |
| `connected()` | Boolean signer connection state |
| `setWriteMode(enabled)` | Sets transaction JSON write mode (debugging tool) |
| `writeMode()` | Boolean write mode state |
| `setVerbose(enabled)` | Sets verbose output mode |
| `setSimulate(enabled)` | Sets simulation mode |
| `simulate()` | Boolean simulation mode state |
| `waitForTx(txid, rounds = 5)` | Checks up to `rounds` times, about once a ledger round, for confirmation; a failed status check does not end the wait; returns `true` |

Write, verbose and simulation mode are the shell's own modes: a script starts
with the shell's settings, and any change it makes with `setWriteMode()`,
`setVerbose()` or `setSimulate()` is undone when the script ends.

Simulation mode requests ordinary executable signatures and normal signer
approval, then routes the exact signed group from the client to algod
simulation instead of submission. Use `plan(requests)` when inspection without
signing or approval is required.

Example:

```javascript
setVerbose(true)
log("network: ", network())
print(JSON.stringify(status()))
```

## Accounts, Aliases, And Sets

| Function | Returns |
|---|---|
| `balance(addressOrAlias)` | `{ address, alias, algo, minBalance, authAddr, assets }` |
| `accounts()` | `[{ address, alias, isSignable, keyType }]` |
| `resolve(addressOrAlias)` | `{ address, alias }` |
| `alias(name)` | Address string, or `null` |
| `aliases()` | Object mapping alias name to address |
| `addAlias(name, address)` | `{ name, address, created }` |
| `removeAlias(name)` | Removed address string |
| `set(name)` | Address array, or `null` |
| `sets()` | Set name array |
| `createSet(name, addresses)` | `{ name, count, updated }` |
| `addToSet(name, addresses)` | `{ name, count, added, oldCount }` |
| `removeFromSet(name, addresses)` | `{ name, count, removed }` |
| `deleteSet(name)` | `{ name, deleted }`, where `deleted` is the number of removed members |

`balance().assets` is an object keyed by asset ID:

```javascript
{
  "10458941": {
    amount: 123,
    unitName: "USDC",
    decimals: 6,
    frozen: false
  }
}
```

Examples:

```javascript
addAlias("treasury", "<ALGORAND_ADDRESS>")
createSet("payroll", ["alice", "bob", "charlie"])

for (const account of accounts()) {
  print(account.alias || account.address, " ", account.keyType || "")
}
```

Alias and set names may contain only ASCII letters, numbers, `-`, and `_`, and
are stored in lowercase. Reserved alias/set command words cannot be used as
persisted alias or set names, and `addAlias()` refuses a name that is itself an
Algorand address. An address argument always means that address; no alias can
redirect it.

## Signer And Key Management

| Function | Returns |
|---|---|
| `signers()` | Object mapping signer address to key type |
| `signers(addresses)` | Filtered array containing only addresses that are signer keys |
| `keys()` | `[{ address, keyType }]` from the connected signer |
| `signableAddresses()` | Address array |
| `canSignFor(addressOrAlias)` | `{ canSign, authorizationKind }` where the kind is `ed25519`, `native_pq`, or `logic_sig` |
| `keyTypes()` | Available key type metadata from the signer |
| `generateKey(keyType, params = {})` | `{ address, keyType, warnings }`. `warnings` is an array of the signer's notes about the account, empty when there are none. The account is created either way, so check it. |
| `deleteKey(addressOrAlias)` | `{ address, deleted: true }`. Only for a key this session created; see below. |

`deleteKey()` deletes a temporary key. The signer allows it only over the SSH
connection that created the key, which lasts until apshell disconnects or exits,
and only while the key has no policy or source tokens of its own. A generic
LogicSig such as an HTLC must also be the one the session made, not made again or
restored since, nor re-encrypted by a passphrase change. Otherwise it
throws with the signer's message, and an operator can delete the key with
`apadmin key delete`. Deleting a key does not move its funds, and nothing checks
the chain:

1. Close the account out first. Funds left in it, or in an account rekeyed to it,
   can't be spent without the key.
2. Never delete a witness key that a cosigned account still names. Nothing
   refuses it.
3. Delete before the session ends. Afterwards only an operator can.

No command takes a key back out of the deleted archive.

`keyTypes()` returns objects like:

```javascript
{
  keyType: "native.falcon1024",
  family: "native.falcon1024",
  displayName: "Native Falcon-1024",
  description: "...",
  authorizationKind: "native_pq",
  mnemonicWordCount: 25,
  mnemonicImport: true,
  mnemonicScheme: "algorand",
  creationParams: [
    { name, label, description, type, required, example, placeholder, default }
  ],
  runtimeArgs: [
    { name, label, description, type, required, byteLength }
  ]
}
```

Examples (the operator must install `aplane.htlc.v1` before generating from
it; substitute real addresses and a SHA-256 hash):

```javascript
for (const kt of keyTypes()) {
  print(kt.keyType, " ", kt.displayName)
}

let generated = generateKey("aplane.htlc.v1", {
  hash: "SHA256_HEX",
  recipient: "ADDR1",
  refund_address: "ADDR2",
  timeout_round: "50000000"
})
print(generated.address)
```

## Asset Queries And Cache

| Function | Returns |
|---|---|
| `assetInfo(assetId)` | Full ASA metadata, read from the network |
| `cachedAssets()` | `[{ assetId, unitName, name, decimals }]` |
| `cacheAsset(assetId)` | `{ assetId, unitName, name, decimals }` |
| `uncacheAsset(assetId)` | `true` |
| `clearAssetCache()` | Number of removed cache entries |
| `getAsaId(name, network = currentNetwork)` | Asset ID, or `null` |
| `holders(asset = "algo")` | Addresses with non-zero ALGO or ASA balance |
| `holders(addresses, asset = "algo")` | Filtered subset of `addresses` |

`holders()` throws, naming each account it could not query, rather than leave
out an account that may hold the asset. In the filter form only the failures
of the addresses passed count.

`getAsaId()` uses the same ASA resolver as shell commands. On the current
network it checks cached asset unit/name metadata first, then built-in metadata
and explicit convenience aliases. With an explicit non-current network argument,
only built-ins and aliases are available. Unknown or ambiguous references return
`null`.

`assetInfo(assetId)` returns:

```javascript
{
  assetId, unitName, name, decimals, total,
  creator, manager, reserve, freeze, clawback,
  defaultFrozen, url
}
```

Examples:

```javascript
let usdc = getAsaId("usdc")
if (usdc !== null) {
  cacheAsset(usdc)
  print(assetInfo(usdc).unitName)
}

let signersWithAlgo = holders(signableAddresses(), "algo")
```

## Transaction Functions

Most transaction functions return:

```javascript
{ txid, confirmed }
```

Group functions return:

```javascript
{ txids, confirmed }
```

### ALGO

| Function | Description |
|---|---|
| `send(from, to, amount, options = {})` | Send ALGO |
| `validate(addressOrAlias, options = {})` | Send 0 ALGO to self to validate signing. Its only option is `lsigArgs` |
| `sweep(from, to, options = {})` | Send each account's balance, less `leaving`, to `to`. The accounts stay open. `from` is one account or an array |
| `close(from, to, options = {})` | Close account |

Examples:

```javascript
send("alice", "bob", algo(2), { note: "rent" })
sweep("hot-wallet", "treasury", { leaving: algo(1) })        // keep 1 ALGO
sweep("hot-wallet", "treasury")                              // keep only the minimum balance
sweep(["a", "b"], "treasury", { asset: 31566704 })           // an ASA, all of it

close("htlc-lsig", "treasury", {
  lsigArgs: {
    preimage: "hex:" + secretHex    // the HTLC's 32-byte secret
  }
})
```

#### LogicSig arguments

`lsigArgs: { name: value }` in a function's options is the shell's
`arg:<name>=<value>` with no account: each name goes to every transaction the
call builds. The JS API has no form that names an account, as
`arg:<account>:<name>=<value>` does in the shell, except on an atomic payment
(see [Atomic Groups](#atomic-groups)); a `sweep()` over accounts that take
different arguments is written as one `sweep()` per account, or run as the
shell's `sweep` command. A name a key does not take is refused, and a native
account (ed25519, native Falcon-1024) takes none, so `lsigArgs` on a `sweep()` that
includes one fails that account's transaction. A name is passed on as given:
the shell's rule that a name may not contain `:` keeps its two `arg:` forms
apart and does not apply to an object key, and a name the signing key does not
declare is refused. See
[USER_COMMANDS.md](USER_COMMANDS.md#logicsig-arguments).

`sweep()` is the shell's `sweep` command. It does not close the account; that
is `close()`. Its options are `asset` (an asset ID; absent or 0 is ALGO),
`leaving` (what to keep in each account, in microAlgos or the asset's base
units), `fee`, `wait` and `lsigArgs` (see [LogicSig arguments](#logicsig-arguments)). It takes
no `note`. An option that is present must have a value: `{leaving: undefined}`
is an error, not "leave nothing".

It returns `{asset, to, simulated, succeeded, failed, items}`, where each item
is `{from, amount, txid, confirmed, skipped, error}`. `amount` is what was to
be sent from that account, whether or not it was: count only items with no
`error` and no `skipped`. `simulated` is true when simulate mode was on, in
which case nothing was sent. An account with nothing
above `leaving`, or one not opted into the asset, is skipped: `skipped` gives
the reason and nothing is sent. When some transactions fail, read `failed` and
each item's `error`. When every transaction fails, `sweep()` throws, with each
account's reason.

A failed item can still have a `txid`: the transaction was sent and waiting
for its confirmation failed, because it timed out or the network dropped it.
The thrown message names such a transaction ("sent as ..."). Check whether it
confirmed before retrying.

Without `leaving`, an ALGO sweep leaves each account its own minimum balance,
which is the most an open account can send, and an ASA sweep leaves nothing.
`leaving: 0` on an ALGO sweep is taken as written: it tries to send the whole
balance less fees, and the network refuses that. Use `close()` to empty an
account.

### ASA

| Function | Description |
|---|---|
| `sendAsset(from, to, assetId, amount, options = {})` | Send ASA units |
| `optIn(account, assetId, options = {})` | Opt into an ASA |
| `optOut(account, assetId, closeToOrOptions?, options?)` | Opt out of an ASA |

`optOut` accepts these forms:

```javascript
optOut(account, assetId)
optOut(account, assetId, closeTo)
optOut(account, assetId, options)
optOut(account, assetId, closeTo, options)
optOut(account, assetId, null, options)
```

Examples:

```javascript
let usdc = getAsaId("usdc")
optIn("alice", usdc)
sendAsset("alice", "bob", usdc, 10_000_000)
optOut("alice", usdc, "treasury")
```

### Atomic Groups

| Function | Description |
|---|---|
| `atomicSend(payments, options = {})` | Send multiple ALGO payments atomically |
| `atomicSendAsset(transfers, options = {})` | Send multiple ASA transfers atomically |

Payment object:

```javascript
{ from, to, amount, note, lsigArgs }
```

ASA transfer object:

```javascript
{ from, to, assetId, amount, note, lsigArgs }
```

`lsigArgs` on a payment or transfer is for its sender, as the shell's
`arg:<account>:<name>=<value>` is, so one group can mix a hashlock account with
a native one, which takes no arguments. A sender's transactions all get the
same arguments, so two payments from one sender that give different
`lsigArgs` are refused, and one that gives none beside one that gives some
differs. In the group options, where it would reach every sender, `lsigArgs`
is refused.

Examples:

```javascript
atomicSend([
  { from: "treasury", to: "alice", amount: algo(1) },
  { from: "treasury", to: "bob", amount: algo(1) }
])

atomicSendAsset([
  { from: "treasury", to: "alice", assetId: getAsaId("usdc"), amount: 1000000 },
  { from: "treasury", to: "bob", assetId: getAsaId("usdc"), amount: 1000000 }
])
```

### Rekey

| Function | Returns |
|---|---|
| `rekey(from, to, options = {})` | `{ txid, confirmed, authCacheWarning? }` |
| `unrekey(account, options = {})` | `{ txid, confirmed, authCacheWarning? }` |
| `isRekeyed(addressOrAlias)` | `{ rekeyed, authAddr }` |

A confirmed rekey updates the client's auth cache, so later calls sign with
the new authorizer. When that update fails, the rekey still stands and the
result carries `authCacheWarning`; run `rekey refresh` in the shell to mend
the cache.

Examples:

```javascript
rekey("hot", "cold")
print(isRekeyed("hot").authAddr)
unrekey("hot")
```

### Key Registration And Participation

| Function | Returns |
|---|---|
| `keyreg(account, "offline", options = {})` | `{ txid, confirmed }` |
| `keyreg(account, "online", options)` | `{ txid, confirmed }` |
| `participation(addressOrAlias)` | Participation key/status object |
| `incentiveEligible(addressOrAlias)` | Boolean |

Online `keyreg` options:

```javascript
{
  votekey,
  selkey,
  sproofkey,
  votefirst,
  votelast,
  keydilution,
  eligible,
  lsigArgs
}
```

Offline, the only option is `lsigArgs`.

`votekey`, `selkey`, `sproofkey`, `votefirst`, `votelast` and `keydilution`
are all required to go online. They belong to the participation key, so there
are no defaults: a registration with the wrong window or dilution goes through
but can't vote.

`eligible: true` asks for incentive eligibility. `keyreg()` then reads the
account's eligibility from algod and sets the 2 ALGO fee only when the account
is not eligible yet; an eligible account keeps its eligibility at the ordinary
fee, as on the command line. A failed read refuses the registration. Without
`eligible` there is no read. The read is algod's current view, so two eligible
registrations sent before the first confirms each pay the fee. The result
does not say which fee was paid; `incentiveEligible()` tells a script before
it registers.

`participation()` returns:

```javascript
{
  address,
  status,
  isOnline,
  voteKey,
  selectionKey,
  stateProofKey,
  voteFirstValid,
  voteLastValid,
  voteKeyDilution,
  incentiveEligible
}
```

### External Transaction Files And Group Planning

| Function | Returns |
|---|---|
| `sign(filepath, { wait = true } = {})` | `{ txids, confirmed, authCacheWarning? }` |
| `plan(signRequests)` | `{ transactions, mutations? }` |

A confirmed file that rekeys an account updates the auth cache as `rekey()`
does, with the same `authCacheWarning` when that fails.

`sign()` reads an external transaction file by the rules of the shell's
[`sign`](USER_COMMANDS.md#sign), which takes no LogicSig arguments: the
file's transactions are already built. It verifies the live algod is
running supported consensus v42 or v43, signs, submits, and optionally waits.
Each transaction must be for the active algod's network: a genesis hash, or a
set genesis ID, that differs from the algod's is refused before signing, as
`transaction at index N is for another network`. On `mainnet`, `testnet` or
`betanet`, the algod must itself serve that network.

`plan()` sends transaction sign requests to the signer group planner without
signing or triggering approval. As with `sign()`, each request's transaction,
and a passthrough entry's inner transaction, must be for the active algod's
network, and bytes that are not a canonical transaction are refused before
anything is sent. The planned fees include the signer's
authorization charge, added on top of the fees you set (see
[FEE_HANDLING.md](FEE_HANDLING.md#fee-ownership)). To sign a single
transaction, submit its original draft rather than the transaction `plan()`
returned: a single transaction has no group ID, so planning the planned
transaction again adds the charge again. `txnBytesHex` is the hex of the
letters `TX` followed by the transaction's canonical msgpack encoding, and
`signedTxnHex` the hex of a signed transaction's canonical encoding; the
signer refuses bytes without the `TX` prefix or in any other encoding. Request
fields:

```javascript
{
  authAddress,
  txnBytesHex,
  signedTxnHex,
  lsigArgs: { name: "hex-string" }
}
```

An unsigned foreign slot may declare exactly one authorization hint:

```javascript
{ txnBytesHex, pqScheme: "f1" }

// or
{
  txnBytesHex,
  lsigResources: {
    programBytes,
    argumentBytes,
    maxOpcodeCost
  }
}
```

`pqScheme` declares native-PQ authorization for an unsigned foreign slot and
currently accepts `"f1"` (Falcon-1024). It is mutually exclusive with
`lsigResources`, which declares LogicSig authorization. A passthrough request
whose `signedTxnHex` carries a LogicSig must also include `lsigResources`; the
signer checks the program and argument byte counts against the signed envelope
and uses the declared reviewed opcode ceiling. `plan()` validates that the live
client algod is running supported consensus v42 or v43, and that it serves the
active network when that is `mainnet`, `testnet` or `betanet`, before contacting
apsigner.

`plan()` checks the signer's answer before it returns it, as the
`presign-plan` plugin flow checks its plan. Each returned transaction must be
the canonical encoding of what it decodes to. The group may differ from what
was sent only in the group ID, in a fee raise the mutation report lists, and
in canonical resource dummies appended after the originals, and the report's
counts must match the group. The group ID changes only as the planner changes
it. A single transaction comes back with the group ID it was sent with, none
or its own. A group whose transactions all carry one may come back regrouped
only with a fee raise or dummies. Only a position sent with `authAddress` may have
its fee raised: the signer does not sign a foreign position, so it never
raises that position's fee. A group with a passthrough position must come back
exactly as it was sent, with nothing appended. Any change would void the
passthrough signature, so the signer changes nothing in such a group. A
passthrough position is compared with the transaction inside its
`signedTxnHex`. A plan that fails the check throws
`plan() error: invalid group plan: <reason>`, and the script gets no plan.
A plan that passes is returned as the signer sent it.

## Application Interaction

### Reads

| Function | Description |
|---|---|
| `appInfo(appId)` | Application metadata |
| `appGlobal(appId)` | Global state |
| `appLocal(appId, account)` | Local state for an account |
| `appBox(appId, boxName)` | Single box value |
| `appBoxes(appId)` | Box list |

`boxName` accepts the byte formats described in [Conventions](#conventions).

### Deploy

```javascript
appDeploy(from, approvalPath, clearPath, options = {})
```

Options:

```javascript
{
  approvalCompiled: false,
  clearCompiled: false,
  globalUint,
  globalBytes,
  localUint,
  localBytes,
  extraPages,
  wait,
  fee,
  note,
  lsigArgs
}
```

Returns:

```javascript
{
  tx_id,
  confirmed,
  app_id,           // present when wait=true and creation is confirmed
  app_address,      // present when wait=true and creation is confirmed
  app_lookup_error  // present instead when the deploy is confirmed but the app it created could not be looked up
}
```

A confirmed deploy is never thrown: when the created app cannot be looked up,
the result has `tx_id` and `confirmed: true` but no `app_id`, and
`app_lookup_error` says why. Find the app from `tx_id` rather than deploying
again.

Note: `appDeploy` uses snake_case field names (`tx_id`, `app_id`, `app_address`),
unlike the camelCase `txid` returned by other transaction functions.

### Raw App Calls

```javascript
appCallRaw(appId, from, appArgs, options = {})
```

`appArgs` is an array of byte values. Options:

```javascript
{
  pay,              // optional companion payment to the app address
  accounts: [],
  apps: [],
  assets: [],
  boxes: [],
  onCompletion: "noop",
  wait,
  fee,
  note,
  lsigArgs
}
```

`accounts`, `apps`, `assets` and `boxes` must each be an array when given;
any other value, `null` and `undefined` included, is refused. An empty array
is an empty list.

`apps` is sent exactly as listed: in that order, with any repeats, and with
the called app if you list it. A program reads the list by position, so it is
never tidied. A box reference to another app adds that app at the end only
when the list doesn't already have it. Each entry uses one of the call's
reference slots, so a call near the network's limit can be rejected by the
node. A zero app ID is refused.

A box given as a name, or as `{ name }` with no `appId`, belongs to the called
app and always points at position 0. `{ appId, name }` points at that app's
position in `apps`.

Use `noop`, `optin`, `closeout`, `clear`, or `delete` for `onCompletion`.
The parser also recognizes `update`, but these JavaScript options do not
accept replacement approval/clear programs, so an update fails validation.
For updates, use the shell's [`app call`](USER_COMMANDS.md#app) with
`oncomp=update`, `approval=<path>`, and `clear=<path>` (through the MCP
`execute` tool or an interactive terminal).

Box references can be strings for boxes in the current app, or objects:

```javascript
[
  "text:box-name",
  { appId: 123, name: "hex:626f78" }
]
```

Returns `{ txid, txids, confirmed }` for a single app call, or
`{ txids, confirmed, grouped: true }` when a companion payment is used.

Example:

```javascript
appCallRaw(123, "alice", ["text:deposit"], {
  pay: algo(1),
  boxes: ["text:balance:alice"]
})
```

### ABI App Calls

```javascript
appCall(appId, method, abiPath, from, args, options = {})
```

`args` is an array with one entry per method argument, converted by the
argument's ABI type; anything other than an array is refused. Options are the
same as `appCallRaw`.

A method with an ARC-4 transaction argument (`txn`, `pay`, `axfer` and the
other transaction types), a reference argument (`account`, `asset`,
`application`), or more than 15 arguments is refused, with an error that
names which of these it has.

`appCallRaw()` can build some of those calls by hand: a method whose only
transaction argument is one `pay` from the caller to the app address (the
`pay` option is that payment), reference arguments, and more than 15
arguments. It cannot build any other transaction argument (`txn`, `axfer`,
`appl`, `acfg`, `keyreg`, `afrz`), a `pay` to another receiver or from
another sender, or more than one transaction argument, because it adds at
most that one payment. `appArgs` then holds, in order: the method's 4-byte
selector, then each argument in its ABI encoding, with the extra arguments
packed into one tuple; a reference argument is a one-byte index into
`accounts` (0 is the sender), `apps` (0 is the called app) or `assets`
(from 0). How to compute the selector, write each encoding and pack the
arguments is in the shell's [`app call raw`](USER_COMMANDS.md#app) notes;
the same byte forms work here.

| JavaScript value | Accepted for |
|------------------|--------------|
| number, `BigInt`, or a decimal string | `uintN`, `byte`, `ufixedNxM` |
| `true` / `false` | `bool` |
| `Uint8Array`, an array of byte numbers, or a byte-encoded string (`hex:`, `b64:`, `text:`) | `byte[]`, `byte[N]` |
| string | `string`, `address`; nothing else is accepted for `string` |
| array | arrays and tuples; each element is converted by its own type, so a `byte[]` inside a tuple takes the same forms as one at the top level |

A string given for a `string` argument is sent exactly as written, including
one that starts with `json:`; a string holding a lone surrogate or the
replacement character U+FFFD is refused. A decimal string is accepted for a
number inside an array or tuple as well as at the top level. A whole number past `Number.MAX_SAFE_INTEGER`
is refused, because JavaScript has already rounded it: pass a `BigInt` or a
decimal string. `null` and `undefined` are refused. A numeric string must be plain decimal:
`"0100"`, `"0x10"` and `"1_000"` are refused, not read as octal, hex or a
grouped number.

An array or tuple passed as one JSON string, such as `'[7,"text:abcd"]'`,
follows the shell's [`--arg`](USER_COMMANDS.md#app) rule: a byte array inside
it needs an encoding prefix, and a bare string there is refused. The array
form `[7, "abcd"]` is unchanged and reads the bare string as text.

Returns `{ txid, txids, confirmed, method }` for a single call, or
`{ txids, confirmed, grouped: true, method }` when a companion payment is used.

Example:

```javascript
appCall(123, "deposit(uint64)void", "artifacts/app.arc32.json", "alice", [100], {
  pay: algo(1),
  boxes: ["text:deposit"]
})
```

## Plugins

```javascript
plugin(name, ...args)
```

Returns:

```javascript
{
  success,
  message,
  data,          // optional plugin data
  presentation   // optional presentation payload
}
```

`plugin()` runs the plugin as the `apshell` command does. `name` is a plugin
command, as typed at the prompt, or the manifest name of a plugin that
declares one command, which runs that command: `plugin("algokit-localnet",
"status")` runs `localnet status`. The name of a plugin with several commands
is refused; name one of its commands instead. A model provider's commands,
such as ZeroSignal's `zs`, are refused: they run only when typed at the
prompt. An argument that is
an `arg:` word, such as `"arg:preimage=text:x"` or
`"arg:alice:preimage=text:x"`, is a LogicSig argument for the first step's
transactions, as on the command line (see
[ARCH_PLUGINS.md](ARCH_PLUGINS.md#logicsig-arguments-arg)); it is not passed
to the plugin. Each step's transactions are reviewed and submitted, and a step that returns a
`continuation` is followed, up to a limit (see
[ARCH_PLUGINS.md](ARCH_PLUGINS.md#multi-step-workflows-continuations)), so the
call returns only after the last step:
`success`, `message`, `data` and `presentation` are the last step's. When any
step submitted transactions, `data.txids` lists every transaction ID it
submitted, in order (in simulate mode, the IDs of the simulated transactions;
apshell's record, so a plugin's own `txids` field is replaced), and a run of
more than one such step adds `data.steps`, one `{ message, txids }` per step.
The IDs include any budget dummy transactions the signer added. In such a run
a plugin's own `steps` field is replaced as `txids` is, and when a run
submitted transactions, plugin data that is not an object is not returned.

Before the run has produced any transaction IDs, a cancelled review or the
plugin's own failure returns `{ success: false, message }`. Once it has, from
the steps it submitted or from a failing step whose submission returned IDs
with its error, a step that errors, is cancelled or reports failure throws,
because the workflow may be half done. The error lists those IDs in one list:
"this run produced transaction(s) …: look them up before running it again".
The list does not say which of them confirmed: the step output printed for
each completed step does, and what became of a failing step's transactions
(confirmed, rejected, or no answer) is not reported, so look each one up
before running the plugin again. In simulate mode nothing
is sent: the error says "this run simulated transaction(s) …, which were not
sent", and a failed simulation's own IDs are not listed.

Example:

```javascript
let r = plugin("workflow", "status", "alice")
if (!r.success) {
  throw new Error(r.message)
}
print(JSON.stringify(r.data))
```

## Complete Example

```javascript
setVerbose(true)

let usdc = getAsaId("usdc")
if (usdc === null) {
  throw new Error("USDC is not known on " + network())
}

cacheAsset(usdc)

let recipients = set("payroll")
if (recipients === null || recipients.length === 0) {
  throw new Error("payroll set is empty")
}

let transfers = recipients.map(addr => ({
  from: "treasury",
  to: addr,
  assetId: usdc,
  amount: 1000000,
  note: "payroll"
}))

let result = atomicSendAsset(transfers, { wait: true })
print("submitted: ", result.txids.join(", "))
```
