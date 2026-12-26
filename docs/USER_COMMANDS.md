# apshell Command Reference

Complete command reference for the APlane shell (`apshell`).

---

## Quick Reference

| Category | Commands |
|----------|----------|
| **Transactions** | `send`, `sweep`, `close`, `rotate`, `optin`, `optout`, `keyreg`, `sign`, `validate`, `app` |
| **Information** | `balance`, `holders`, `participation`, `accounts`, `keys`, `status`, `info` |
| **Keys** | `keytypes`, `generate`, `delete` |
| **Aliases & Sets** | `alias`, `sets` |
| **Rekeying** | `rekey list`, `rekey`, `unrekey` |
| **ASA Management** | `asa list`, `asa add`, `asa remove`, `asa clear` |
| **Configuration** | `network`, `connect`, `disconnect`, `enroll`, `endpoints`, `cosigner status`, `write`, `verbose`, `loglevel`, `simulate`, `config` |
| **Deployments** | `deploy edit`, `deploy show`, `deploy plan`, `deploy apply`, `deploy status`, `deploy finish` |
| **Automation** | `js`, `jssave`, `jslist`, `script`, `ask`, `chat` |
| **Plugins** | `plugins` |
| **Session** | `help`, `clear`, `quit` |

---

## Transaction Commands

### send

Send ALGO or ASA tokens to one or more recipients.

```
send <amount> <asset> from <sender> to <receiver> [options]
```

**Arguments:**
| Argument | Description |
|----------|-------------|
| `<amount>` | Amount to send (e.g., `1.5`, `100`) |
| `<asset>` | `algo` or ASA reference (unit name or ID) |
| `<sender>` | Address, alias, or `@setname` |
| `<receiver>` | Address, alias, or `@setname` |

Each account in a set of senders or receivers gets its own transaction, so a
set that names an account more than once (an alias and its address, or a set
and one of its members listed again) is refused, naming the account, before
anything is sent.

A receiver typed as an address apshell does not know, but that looks like one
it does (an account the signer holds an aplane key for, or an address-book
entry), sharing six or more characters at its two ends, is the mark of
address poisoning: an address made to match the ends a shortened address
shows. At the prompt apshell names both addresses in full and asks
`Send anyway? [y/N]` before anything is signed. Without a prompt (MCP,
scripts) the send goes on and its result carries the warning. A receiver
named by alias or set is not checked: it names its account exactly.

The check is advice for a person at the prompt, not a control. It compares
only against held accounts and the address book, so a fake of anyone else
passes; an address added to the address book is known and not checked; and
the JavaScript API's transaction builders do not check at all. To limit
where an automated sender (an MCP agent, a script, an SDK program) can send,
use the signer's [transfer routing](USER_TRANSFER_ROUTING.md), which holds
whatever built the transaction: a payment to an address no route's
`destinations` list is held for review or refused, as `on_no_route` says,
and one to a [blocked destination](USER_TRANSFER_ROUTING.md#blocked-destinations)
is refused.

**Options:**
| Option | Description |
|--------|-------------|
| `note=<text>` | Attach a note to the transaction. Written with `=`; the spaced form `note <text>` is not accepted |
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `atomic` | Send as atomic group (with sets): one request and one approval for all of them. Without it, each transaction is its own request and approval, and the signer's prompt says which of them it is (`Single transaction · 1 of 3`) |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every transaction the command builds, or, with `<account>:`, for the transactions that account sends. See [LogicSig Arguments](#logicsig-arguments) |

A word a command does not take is refused, on this and every transaction
command, so a mistyped option can't be ignored. A line may end with a
comment: a `#` standing alone, followed by a space, starts one. A word that
begins with `#` is an argument.

**Examples:**
```
send 1.5 algo from alice to bob
send 100 usdc from alice to bob note="Payment for services"
send 1 algo from alice to @friends atomic
send 1 algo from [alice bob charlie] to treasury atomic
send 0.5 algo from lsig-account to bob arg:preimage=hello
send 0.5 algo from lsig-account to bob arg:preimage=hex:abcdef
send 0.5 algo from [hashlock-a hashlock-b] to bob atomic arg:hashlock-a:preimage=text:one arg:hashlock-b:preimage=text:two
```

---

### sweep

Sweep assets from multiple accounts to a single destination.

```
sweep <asset> [from [accounts...]] to <dest> [leaving <amount>] [options]
```

For `algo`, each account sends its balance less the amount to leave, its
transaction's fee, and the fee the signer adds for its authorization, so it is
left with exactly that amount. The fee is the network's suggested fee, or
`fee=`. An account with nothing left to send after those three is skipped.

A destination typed as an address that looks like a known account is asked
about, or warned of, as a [send](#send)'s receiver is.

**Arguments:**
| Argument | Description |
|----------|-------------|
| `<asset>` | `algo` or ASA reference |
| `<accounts>` | Optional: `[addr1 addr2 ...]` or `@setname` (default: all signable) |
| `<dest>` | Destination address or alias |
| `<amount>` | Amount to leave in each source account. Default: for `algo`, each account's own minimum balance, the most an open account can send; for an ASA, nothing. `leaving 0` on `algo` is taken as written and the network refuses it |

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every sweep transaction, or, with `<account>:`, for that source account's only. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
sweep algo to treasury                              # All signable accounts, each left its minimum balance
sweep usdc from [alice bob charlie] to treasury
sweep algo from @team to main leaving 1             # Leave 1 ALGO in each
sweep usdc from @validators to cold leaving 100
sweep algo from @lsigs to treasury arg:preimage=text:secret
sweep algo from @team to treasury arg:carol:preimage=text:secret   # Only carol's transaction gets it
```

---

### close

Close an account and send all ALGO to a destination.

```
close <account> to <destination> [options]
```

**Restrictions:** Fails if the account is online for consensus, holds any ASAs,
or its minimum balance requirement differs from the base 100,000 microAlgos.
Release outstanding application resources and application size sponsorship
before closing, even if the account has no created or opted-in applications.

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every transaction the command builds, or, with `<account>:`, for the transactions that account sends. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
close alice to bob
close temp-account to treasury nowait
```

---

### rotate

Rotate a rotating account (`aplane.rotating-triple-xmss.v1`,
`aplane.rotating-triple-slhdsa.v1`, or
`aplane.rotating-triple-wotsc.v1`)
to its next stage, or show rotating accounts.

```
rotate <account> [nowait]
rotate status [<account>]
```

`rotate <account>` sends a 0-ALGO payment from the account to itself. Like
every spend from a rotating account, it rekeys the account to a fresh stage
that has never revealed its keys. Use it when the signer reports that a
revealed stage still controls an account, for example after a signed
transaction expired without confirming. It needs the usual minimum fee plus
the LogicSig fees for the stage program.

`rotate status` shows each rotating account's current on-chain authorizer,
the signer's own view of it (its live stage and how many stages it has
cached, whether it is locating the stage, preparing its successor, or ready
at the last observation, and any search running
or why the last one stopped), any signer alerts that name it, and notes such
as a release still in flight. When the signer has an Indexer
(`networks.<network>.indexer`), a search begins by reading the stage of the
account's last spend, and one more line says what that found, for example
`lookup: stage 418 was read from the last spend (TXID, round R) and
confirmed`, or, while the search is still running,
`lookup: stage 418 read from the last spend (TXID) did not match; searching`.

Other lookups say the Indexer could not be read, showed no rekey sent by the
account, had a newest rekey that is not the current one, saw a rekey not
signed by a stage program, or answered for another network; each ends in
"searching" only while the search is still running. With no account it lists every signable
rotating account. The signer refreshes its view about every 30 seconds
while unlocked (longer when chain reads or stage derivation for other
accounts are slow), so an alert can briefly outlive the rotation that
resolved it.

The `authorizer` line is read from apshell's algod when you run the command.
The `signer` line is from the signer's last finished background pass, which
read the signer's own algod when it began. The two can name different
authorizers. Most often a spend has confirmed since the signer's read: for up
to about 30 seconds, and for longer while a signer is still building its
stage table. The line then names what the signer saw, does not call that
stage live, and leaves out its readiness:

```
  authorizer: N4JWUR...
  signer: sees another authorizer; at round 66970977 it saw PMGZ6Y..., stage 6, 4103 cached entries
    this view, and any alert or note below, is from that read; the signer reads again on its next pass
    if the two still differ after that, apshell and the signer are reading different nodes or networks
```

The output does not say which read is the older one. apshell's node can be
the one that is behind, and an apshell set to another network than the key's
shows the same difference for as long as it stays there. The stage a spend is
signed with is read from the chain at that moment and does not depend on this
view. When the signer's status has no entry for the account, the line reads
`signer: no view of this account in its status; it reports the keys it holds
after a background pass, while unlocked`.

The note "authorizer … is not among the N stage addresses this signer has
cached" means the signer searched for the live stage on its own as far as its
automatic allowance goes and stopped. The rest is the operator's, on the
signer's own machine: a further search with
[`apadmin rotate recover`](#apadmin-rotate-recover) if the account was advanced
elsewhere, or, once it is confirmed independently that the account was handed
to another key, [`apadmin key delete`](#apadmin-key-delete).

Ordinary single-transaction commands from a rotating account, such as `send`,
also rotate it. The account must be the only transaction sent, and its
validity window is capped at 100 rounds. If the signer finds the window no
longer current when it signs, for example because approval took long, it
releases no signature, and the command rebuilds the window from the current
round at the full 100 rounds, says so, and asks for approval again; if the
account moved between preparing and signing, it prepares the same
transaction again. It makes at most three attempts. `close` is refused: the stage
program forbids close-out. There is no exit command: to leave the scheme,
move the funds out.

**Examples:**
```
rotate vault
rotate status
rotate status vault
```

---

### optin

Opt into an ASA (required before receiving tokens).

```
optin <asset> for <account> [options]
```

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every transaction the command builds, or, with `<account>:`, for the transactions that account sends. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
optin usdc for alice
optin 31566704 for bob
optin usdc for lsig-account arg:preimage=text:secret
```

---

### optout

Opt out of an ASA and reclaim minimum balance.

```
optout <asset> from <account> [to <dest>] [options]
```

**Note:** If account holds a non-zero balance, you must specify `to <dest>` to transfer the remaining tokens.

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every transaction the command builds, or, with `<account>:`, for the transactions that account sends. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
optout usdc from alice                    # Must have 0 balance
optout usdc from alice to bob             # Transfer remaining to bob
optout usdc from lsig-account arg:preimage=text:secret
```

---

### keyreg

Register or deregister account for consensus participation.

```
keyreg <account> <online|offline> [options]
keyreg
```

**Online Registration Options:**
| Option | Description |
|--------|-------------|
| `votekey=<base64>` | Voting key (required for online) |
| `selkey=<base64>` | Selection key (required for online) |
| `sproofkey=<base64>` | State proof key (required for online) |
| `votefirst=<round>` | First round the participation key is valid for (required for `online`; no default) |
| `votelast=<round>` | Last round the participation key is valid for (required for `online`; no default) |
| `keydilution=<n>` | Key dilution, as reported for the participation key (required for `online`; no default) |
| `eligible=true` | Mark as incentive-eligible, which sets a 2 ALGO fee unless the account is eligible already. Only when going online; refused with `offline`. The value must be `true` or `false` |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every transaction the command builds, or, with `<account>:`, for the transactions that account sends. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
keyreg alice offline
keyreg alice online votekey=ABC... selkey=DEF... sproofkey=GHI...
keyreg lsig-account offline arg:preimage=text:secret
keyreg alice online votekey=ABC... selkey=DEF... sproofkey=GHI... eligible=true
```

**Incentive fee:** with `eligible=true` the command reads the account's eligibility from algod, and refuses the registration if algod can't answer. After the submission it prints `Incentive eligibility requested: 2 ALGO fee`, or `Already incentive eligible: no incentive fee paid` when the account was eligible already. The read is algod's current view, so two eligible registrations sent before the first confirms each pay the fee.

**Paste Mode:** Running `keyreg` with no arguments enters interactive paste mode for the output of `goal account partkeyinfo`. It asks whether to request incentive eligibility, and the same fee rules apply. It always waits for confirmation, up to 9 rounds, and prints what the argument form prints, the simulation under `simulate` included. If the wait fails after the node accepted the registration, the command fails but still prints `Key registration submitted: <txid>` first: the registration may yet confirm, so look that ID up before registering again.

**Tip:** Copy-paste participation keys from `goal account partkeyinfo` output.

---

### sign

Sign and submit transaction(s) from an external file.

```
sign <file> [nowait]
```

**Supported formats:**
- Base64-encoded unsigned transaction msgpack: a single transaction, several written one after another, or a transaction array
- JSON transaction object or JSON transaction array
- JSON object with `txn` array containing base64-encoded msgpack transactions

Several transactions in one file, in any of these formats, are signed and
submitted together as one group.

Only `nowait` may follow the file. The transactions are already built, so a
`fee=`, `note=` or `arg:` word has nothing to apply to, and any other word is
refused.

Every byte of the file has to belong to a transaction. A file with leftover
data, a msgpack transaction that isn't in canonical form, a JSON object that
names the same key twice, a JSON `null`, a transaction with no type, or a
`{"txn": [...]}` file holding any other key is refused, so what is signed is
what the file shows.

A JSON transaction object must state exactly the transaction decoded from
it. Each one is compared, field by field, with the SDK's JSON encoding of
that transaction, and any difference is refused, naming the transaction and
the field: an unknown key, a fixed-size byte field such as `votekey` or
`am` of the wrong length, a number that is not plain digits (`1e3`, `2.0`),
a number written as a string, or bytes written as a list of numbers.
Base64 must be spelled as the SDK spells it: padded, with no line breaks and
no stray bits after the data. Addresses may be base32 or base64, so a file
from [`write`](#write) mode reads back as the same transaction. A field at its zero value (`0`,
`false`, `""`, an empty list or object, a zero address or hash) must be left
out, as the encoding leaves it out: `"amt": ""` and `"fee": 0` are refused.
Inside a list an entry keeps its place, so an empty entry is written as the
SDK writes it (`""`, `0` or `{}`). A JSON file that is not valid UTF-8, or
that holds a `\u` escape for half a surrogate pair (such as `\ud800` alone),
is refused: a decoder would sign other text than the file shows.

Each transaction must be for the network apshell is on: its genesis hash, and
its genesis ID when it has one, must be the active algod's. A file written on
mainnet and signed while apshell is on testnet is refused before the signer
sees it, naming the transaction's zero-based index. Plugin transactions are
checked the same way. On `mainnet`, `testnet` or `betanet`, the algod must
itself serve that network.

**Examples:**
```
sign transaction.txn
sign group.json nowait
```

---

### validate

Validate signing capability by sending 0 ALGO to self.

```
validate <account|@setname> [arg:[<account>:]<name>=<value>]
```

**Options:**
| Option | Description |
|--------|-------------|
| `arg:[<account>:]<name>=<value>` | LogicSig argument: for every validation transaction, or, with `<account>:`, for that account's only. See [LogicSig Arguments](#logicsig-arguments) |

Each account's validation is reported on its own. When every one failed,
the command fails after reporting them, which stops a script; when some
passed, it succeeds. Through MCP the result lists each account's outcome
either way.

**Examples:**
```
validate alice
validate @signers
validate lsig-account arg:preimage=text:secret
```

---

## Information Commands

### balance

Show balances for one or more accounts.

```
balance [account|@all|@signers|@setname] [asset]
```

**Arguments:**
| Argument | Description |
|----------|-------------|
| `<account>` | Optional address, alias, `@all`, `@signers`, or `@setname` (default: `@all`) |
| `[asset]` | Optional: `algo`, `asa`, or specific ASA reference |

`algo` may be written in any case (`ALGO`, `Algo`), here and in `holders`. An
asset that does not resolve is refused, in the shell and through MCP. Through
MCP, the balance of one account with no asset lists every holding in
`assets`, as the shell shows them; with an ASA, only that asset's entry.

For a set (`@all`, `@signers`, `@setname`), an account whose balance query
fails (a rate-limited or unreachable node) is a warning naming the account and
the error, and the total says how many accounts it leaves out. Through MCP the
result is `{ balances, warnings }`: `balances` lists the accounts that
answered, and each failed account is a `balance_query_failed` warning. When no
account of the set can be queried, or the set has no accounts, the command
fails, in the shell and through MCP. `@holders(<asset>)` is an exception: a
set that drives sends and sweeps must be complete, so it fails, naming each
account it could not query.

**Aliases:** `bal`

**Examples:**
```
balance alice
balance @signers algo
balance @validators usdc
bal alice
```

---

### holders

Show accounts with non-zero balance for an asset.

```
holders [asset]
```

An account whose query fails is a warning, as in `balance @all`, and the
total leaves it out; through MCP each is a `balance_query_failed` warning in
`warnings`. When no known account can be queried, the command fails.

**Examples:**
```
holders              # ALGO balances
holders usdc         # USDC holders
```

---

### participation

Show detailed consensus participation status for an account.

```
participation <address|alias>
```

**Examples:**
```
participation alice
participation ABCD1234...
```

---

### accounts

List all known accounts (aliases + signer accounts).

```
accounts
```

---

### keys

List accounts available for signing from the connected Signer.

```
keys
```

---

### status

Show current configuration and connection status.

```
status
```

---

### info

Show detailed information about an ASA: name, unit name, decimals, total
supply, URL and creator. It is read from the network each time, and the
machine result (MCP) also carries the manager, reserve, freeze and clawback
addresses and whether holdings start frozen.

```
info <asa-id>
```

**Examples:**
```
info 31566704
```

---

### plugins

List external plugins, show details for one, or enable or disable a plugin
installed in `$APCLIENT_DATA/plugins.available`.

```
plugins [name]
plugins enable <name>
plugins disable <name>
```

**Examples:**
```
plugins                    # List loaded plugins, then what is installed but not enabled
plugins my-plugin          # Show details
plugins enable zerosignal  # Enable it in plugins.yaml
plugins disable zerosignal # Disable it in plugins.yaml
```

`<name>` is the plugin's directory in `plugins.available`. `plugins enable`
first checks that the plugin loads and passes its integrity check. Both edit
`$APCLIENT_DATA/plugins.yaml` and keep its comments and other entries.
apshell reads that file only when it starts, so restart apshell for a change
to take effect. Neither runs through MCP or `ask`: a person chooses which
plugins run.

---

## Alias & Set Commands

### alias

Manage address aliases for easier reference.

```
alias                           # Show alias command forms
alias list                      # List all aliases
alias <name> <address>          # Create alias
alias <name>                    # Show specific alias
alias delete <name>             # Delete alias
```

**Examples:**
```
alias
alias list
alias alice ABCD1234...
alias delete alice
```

Alias names may contain only ASCII letters, numbers, `-`, and `_`, and are
stored in lowercase. The command words `list`, `delete`, and `remove` are
reserved, and a name that is itself an Algorand address (in either case) is
refused. An address always means itself wherever an address is accepted; no
alias can redirect it.

---

### sets

Manage address sets (collections of addresses).

```
sets                                      # Show sets command forms
sets list                                 # List all sets
sets <name>                               # Show set members
sets <name> <addr1> <addr2> ...           # Create set
sets add <addr>... to <name>              # Add to set
sets remove <addr>... from <name>         # Remove from set
sets delete <name>                        # Delete set
```

**Usage:** Reference sets with `@setname` in commands.

**Examples:**
```
sets
sets list
sets validators alice bob charlie
sets validators [ alice bob charlie ]         # Bracket notation (equivalent)
sets add david to validators
sets remove charlie from validators
sets delete validators
send 1 algo from alice to @validators atomic
```

Set names may contain only ASCII letters, numbers, `-`, and `_`, and are stored
in lowercase. The command words `list`, `add`, `remove`, and `delete` are
reserved, and dynamic set names such as `all` and `signers` are not valid
user-defined sets.

### Bracket Notation

Addresses can be grouped inline using bracket notation `[ addr1 addr2 ... ]`. Brackets can be attached (`[addr1 addr2]`) or standalone (`[ addr1 addr2 ]`). Tab completion works inside bracket groups — press Tab to complete partial addresses.

```
send 1 algo from [alice bob charlie] to treasury atomic
sweep usdc from [ alice bob ] to cold
sets team [ alice bob charlie ]
```

---

## Rekeying Commands

### rekey

Query rekeying status or rekey an account to a new signing authority.

```
rekey                           # Show rekey command forms
rekey list                      # Show all rekeyed accounts
rekey refresh                   # Rebuild auth cache
rekey refresh <address|alias>   # Refresh one auth-cache entry
rekey <account> to <signer> [arg:[<account>:]<name>=<value>]  # Rekey account
```

The target must sign for itself: the command queries the target on chain and
refuses with `cannot rekey to <target> because it is itself rekeyed to <auth>`
when the target's authority has been moved elsewhere.
Algorand does not follow that chain, so such a rekey would hand the account to
a key the target no longer uses.

A bounded account's program decides which rekeys it takes (see
[Rekey-to lists](USER_KEYTYPES.md#rekey-to-lists)). On a cosigned bounded account,
a rekey to an address on the account's rekey-to list takes the spending key
alone and never asks the cosigner; any other rekey the account allows asks the
cosigner too, whose policy decides the target.

A rekey of any account, its own included, to a generic LogicSig account this
signer holds, such as an `aplane.htlc.v1` account, is refused even though the
signer holds its aplane key: its key type is not a
[valid rekey target](USER_KEYTYPES.md#valid-rekey-targets), because its program
decides what can be signed and anyone who can satisfy it could spend from the
account. The refusal names its reason, `rekey_target_not_valid`, and no policy
setting lifts it, `rekeys: allow_rekeys` and the account's rekey-to list
included. A rekey to a foreign address, one the signer holds no aplane key for,
is decided by the `rekeys` setting as before (see
[USER_POLICY.md](USER_POLICY.md)).

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument, used when the account's current auth address is a LogicSig. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
rekey
rekey list
rekey refresh
rekey alice to bob
rekey alice to multisig-addr fee=2000
rekey alice to makman-lsig arg:rekey_preimage=text:secret
```

---

### unrekey

Rekey an account back to itself (restore self-signing).

```
unrekey <account> [options]
```

A rekey back to the account's own address meets the same
`rekey_target_not_valid` refusal as any other rekey: when the signer holds the
account's own aplane key and that key recorded that it is not a valid rekey
target, such as a rotating or `aplane.htlc.v1` account, `unrekey` is refused.
When the signer holds the current authorizer but not the account's own aplane
key, the target is foreign, and the `rekeys` setting decides it.

**Options:**
| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Custom transaction fee |
| `nowait` | Don't wait for confirmation |
| `arg:[<account>:]<name>=<value>` | LogicSig argument, used when the account's current auth address is a LogicSig. See [LogicSig Arguments](#logicsig-arguments) |

**Examples:**
```
unrekey alice
unrekey alice arg:preimage=text:secret
```

---

## ASA Management Commands

### asa list

List all ASAs in the local cache.

```
asa list
```

---

### asa add

Add an ASA to the local cache (fetches info from network).

```
asa add <asset-id>
```

**Examples:**
```
asa add 31566704
```

---

### asa remove

Remove an ASA from the local cache.

```
asa remove <asset-id>
```

---

### asa clear

Clear all ASAs from the local cache.

```
asa clear
```

The cache is kept per network name. An asset's ID, name, unit name and decimals
never change on a chain, so a cached entry stays right for as long as the
network name means the same chain. Run `asa clear` after a LocalNet reset, or
after pointing a custom network at another chain: the same asset ID can then be
a different asset with other decimals, and an amount typed for it would be
converted with the old ones.

## Configuration Commands

### network

Switch the active network context token.

```
network <network>
```

**Note:** May be restricted by `config.yaml` `networks_allowed` settings.
`mainnet`, `testnet` and `betanet` are refused when the configured algod serves
a different chain.

---

### connect

Connect to `apsigner` for transaction signing.

```
connect [endpoint-alias]
```

With no arguments, `connect` opens the default signer endpoint from
`$APCLIENT_DATA/endpoints.yaml`. Passing an endpoint alias connects to that
named profile. This release does not support top-level `ssh:` or
`signer_port:` routing in client `config.yaml`; write signer routing in
`endpoints.yaml`.

**Examples:**
```
connect
connect primary
```

**Required config:**
- `endpoints.yaml` default signer endpoint with `role: signer`
- endpoint `url: ssh://host[:port]`
- endpoint `identity_file` (defaults to `.ssh/id_ed25519` if omitted)

`known_hosts_path` is optional; if omitted, apshell uses the default client-data known-hosts path.

**Setup:** Enroll this client's SSH key at the signer with `enroll` after the endpoint has been created or imported.

---

### disconnect

Close the active signer SSH tunnel.

```
disconnect
```

This is useful before connecting to a different endpoint in scripts.

---

### enroll

Ask the Signer to enroll this client's SSH key, over SSH.

```
enroll
enroll --endpoint <alias>
enroll --label <text>
```

The command always uses the client SSH key and known-hosts path from the
selected endpoint profile. With no arguments, it uses the default signer
endpoint. With `--endpoint`, it enrolls the key at that signer or cosigner
endpoint. `--label` is a display name the operator sees next to the key in
apadmin.

**Examples:**
```
enroll
enroll --endpoint main
enroll --label laptop
```

The command returns at once. The node queues the request for its operator and
apshell prints `Enrollment request for client key <fingerprint> is waiting for
the operator at endpoint <alias>`; nothing is stored on the client, and the
shell does not wait. An operator using local `apadmin` (or `apapprover`)
approves or rejects the request whenever convenient: it pops up if they are
connected, is shown again when they log in, and is listed under **Waiting for
approval** on the **Enrolled Clients** screen. They compare the full client
fingerprint printed by apshell with the request before approving. Once
approved, run `connect`; until then the signer refuses the key.

If the key is already enrolled, apshell prints `Client key <fingerprint> is
already enrolled at endpoint <alias>` and, when the endpoint is the default
signer, connects immediately. Enrolling at a cosigner never touches the
primary signer connection. For normal cosigner setup, use
[endpoints add](#endpoints-add), which requests enrollment as part of setup.

A request can also be refused: `enrollment queue is full` means the node
already has 16 keys waiting and the operator must clear some first;
`failed to record enrollment request` means the node could not write its
queue. A request that waits 7 days without an answer lapses; just request
again. Repeating a request before it is answered refreshes the same entry.

The operator can also enroll a key without a request from the client, by
importing its public key file in apadmin (`i` on Enrolled Clients) or with
`apadmin clients import`. `endpoints public-key` prints the client's key in the
form the operator needs, as often as you like, and never creates a key.

The client SSH key must be an unencrypted Ed25519 or ECDSA (P-256/384/521)
key file. The node also accepts hardware-backed `sk-` Ed25519/ECDSA keys from
SSH clients that can use them, which apshell cannot. The default generated key
is Ed25519. RSA and DSA keys fail SSH authentication, for `enroll`
and `connect` alike, before any approval prompt.

The positional one-off host form is no longer supported. Import or configure
the endpoint first, then enroll with it:

```text
endpoints import --alias main --role signer signer.endpoint.json
enroll
```

apadmin uses local IPC independently of apshell endpoints and client keys. For
remote administration, log in to the signer host:

```bash
ssh -t user@signer 'apadmin -d /path/to/signer-data'
```

---

### Guided cosigner setup

Creating an account protected by a cosigner takes three actions. The
cosigner's **key file** goes to the signer; each client is given the
cosigner's address:

1. **On the cosigner:** generate a cosigner key and choose **Export Cosigner
   Key**. The file is the key's public reference and nothing else: no
   endpoint or host trust. Use **SHOW JSON** to copy the document
   instead of saving a file. The result screen shows the address clients
   should use, taken from `endpoint.advertise_url` when it is configured.
2. **On the primary signer:** choose a key type that takes a cosigner: a
   plain host, `aplane.falcon1024.v1` (enabled by default, with the Corridor
   preset), `aplane.ed25519.v1`, `aplane.slhdsa128s.v2` or
   `aplane.leansphincs-beta.v2` (enable it first). In apadmin, **Generate
   account**, select that type and **Standard Cosigned** (or a preset), open
   **Cosigner** (**Optional cosigner** under a preset that doesn't require
   one, such as Allowlist), and choose **Use key file...** (or **Paste public
   JSON...**). Compare the complete Witness Key ID with the cosigner, then
   import. The account form returns with the cosigner filled in and the other
   parameters kept. A key that is already imported is offered under its
   existing name instead of being imported again.
3. **In apshell:** run `endpoints add <cosigner-url>`. Accept or edit the
   suggested connection name, then approve the **Client Access Request** in
   apadmin on the cosigner after comparing the full client SSH key fingerprint
   with the one apshell shows.

`endpoints add` ends by reporting the connection, how many keys the cosigner
advertises, and the cosigner routes of the accounts on the connected signer.
Run `cosigner status` at any time for the same route view. The client never
handles the cosigner's key: it keeps the list of cosigner connections and
discovers their keys when signing.

Later tasks:

| Task | What to do |
|---|---|
| Another key on a cosigner that is already connected | Generate and export the new key, then choose its file during account creation. No client change is needed |
| Another client machine | Run `endpoints add <cosigner-url>` there |
| Setup was interrupted | Rerun the same command; it resumes |
| The cosigner changed address | `endpoints add <new-url> --alias <existing> --replace` |

The signer reference name and the client connection name are independent.
apadmin stores the public key; apshell configures and checks the connection.
The **Cosigners** manager in apadmin remains available for managing imported
keys directly.

---

### endpoints add

Set up a client connection to a cosigner: write the route, confirm host trust,
obtain access when needed, confirm the node is a cosigner, and report routes.

```text
endpoints add
endpoints add [<cosigner-url>] [--alias <alias>] [--replace] [--dry-run]
```

The URL must be `ssh://host[:port]`. Without
one, an interactive shell prompts for it. For an `ssh://` cosigner the port is
the SSH port; the cosigner's REST port is never given to the client, because
the cosigner's SSH server forwards every channel to its own listener. `--endpoint <url>` is accepted as an
alternative spelling. The command takes no file: the cosigner's key file is
imported on the signer, and giving it to `endpoints add` is refused with that
guidance.

**Connection name.** apshell resolves the destination before asking anything.
If a cosigner connection already exists for that URL it is reused, with no name
prompt and no confirmation:

```text
Already configured as cosigner-example. Checking access...
```

Otherwise the prompt offers a name derived from the endpoint host; press Enter
to accept it. Naming an already configured cosigner differently is refused with
the existing name, because two connections to one cosigner make its keys
ambiguous at signing time.

**The node must be a cosigner.** After access is established, apshell reads the
node role and stops if the endpoint is a signer, or if the role is missing,
unrecognized, or cannot be read. For a signer it prints the signer setup
commands (`endpoints import --role signer`, `enroll`, `connect`).

**Replacing a destination.** Changing the URL of an existing connection
requires interactive replacement consent. The client's enrollment at the old
node is not affected; revoke it there if it is no longer wanted.

**The key is the credential.** Nothing is stored on the client for access:
the node keeps the registry of enrolled keys. `endpoints add`,
`endpoints import`, and `endpoints create` write routing only.

| Situation | Behavior |
|---|---|
| Same URL | The connection is reused with its custom key and known-hosts paths |
| Key not enrolled, `ssh://` | An enrollment request is queued at the cosigner and setup stops with the connection configured; the cosigner's operator approves it later, then run the same `endpoints add` again |
| Key revoked, `ssh://` | Enrollment is requested again the same way |
| Cosigner locked | Configuration is kept; unlock it in apadmin and rerun |
| Cancelled midway | Completed effects are reported and kept for the rerun |

**Results.** Two outcomes are reported separately:

1. *Connection:* reached, authenticated, and reporting the cosigner role, with
   the number of cosigner keys it advertises.
2. *Account routes:* for accounts on the connected signer that require a
   cosigner, how many have exactly one route.

```text
Connection cosigner-example ready; this client's key was enrolled.
2 cosigner key(s) advertised.
Cosigner routes available for 2 of 2 accounts on the connected signer.
```

The command fails only for problems with the connection being added: no access,
a node that is not a cosigner, or a key that this connection and another one
both advertise. Everything else is information, so cosigners can be added one
at a time:

- Accounts that need a different cosigner are listed with their route state.
- A primary signer that is disconnected or locked is reported as "Account
  routes not checked", which is distinct from having no such accounts.
- Another connection that could not be read is named ("Could not read"); routes
  observed through the others still stand, but duplicates there cannot be
  ruled out.
- If the route check stops early, for example on another connection's SSH
  host-key mismatch, the output says "Route check stopped", names that
  connection as a mismatch and the ones never contacted, and makes no route
  claim.

When this run created the connection and it turns out to be a signer or a
duplicate route, apshell offers to remove it. Connections that already existed
are never offered for removal.

`--dry-run` validates the input and reports the proposed route without writing
files, changing host trust, requesting enrollment, or contacting the cosigner.
Script use requires the URL, `--alias` for a new connection, and an already
trusted SSH host, or its fingerprint given with `-trust-host-key` (see
[script](#script)). If enrollment is pending, the command returns at once, so
the operator can approve later; then run the same `endpoints add` again.
Conflicting replacements require an interactive shell.
`endpoints add` is not available through MCP, nor is `endpoints create` with
`--role signer` or `other-signer`: through MCP a signer endpoint comes only from the operator's
envelope, by `endpoints import`. The other `endpoints` subcommands are.

**Examples:**

```text
endpoints add ssh://cosigner.example:1127
endpoints add ssh://cosigner.example:1127 --alias cosigner-lab
endpoints add ssh://cosigner.example:1127 --alias cosigner-lab --dry-run
```

---

### cosigner status

Run `cosigner status` in apshell to inspect current cosigner connections and the
primary signer's cosigned-account requirements. It queries configured endpoints
without changing client configuration, credentials, SSH trust, or cached keys.
Unknown SSH hosts require separate interactive setup with `endpoints add`.

Connections show authenticated reachability, advertised Witness Key IDs, and
individual errors. Account requirements show available, missing, or duplicate
routes. If the primary signer is disconnected, locked, or inaccessible, its
account requirements are explicitly unavailable; endpoint observations still
appear. An incomplete sweep or host-key mismatch prevents a positive route
conclusion. Duplicate advertisements are also shown without a connected signer.

This is a point-in-time route check. It does not confirm transaction policy,
operator approval, private-key possession, or on-chain validity. It does not
perform signing. The command uses the normal structured command-result output;
like `endpoints add`, it is not exposed through MCP.

---

### endpoints

Manage client-local signer and cosigner endpoint profiles. For guided cosigner
setup use [endpoints add](#endpoints-add); for route checks use `cosigner status`.

#### Advanced: manual endpoint configuration and discovery

```
endpoints list
endpoints show <alias>
endpoints public-key [<alias>]
endpoints add [<cosigner-url>] [--alias <alias>] [--replace] [--dry-run]
endpoints create --alias <alias> --role signer|other-signer|cosigner --endpoint <url> [--dry-run]
endpoints import --alias <alias> --role signer|other-signer|cosigner [--dry-run] <endpoint-json>
endpoints discover-cosigners
endpoints delete <alias>
```

`endpoints import` reads a public `aplane.endpoint.v1` envelope produced by
`apadmin endpoint export`. Import writes local endpoint routing only:
`endpoints.yaml`. Use `role: signer` for the one primary client signer endpoint,
which `connect` and `enroll` use when no alias is given, `role: other-signer`
for any further signer, reached by its alias, and `role: cosigner`
for cosigner endpoints. [`deploy`](#deploy) uses the same endpoints as its nodes. Import does not enroll the
client's key or copy SSH host trust. On the signer side, `apadmin endpoint export` can derive the URL
from `--host`, use explicit `--url`, or use the running daemon's configured
`endpoint.advertise_url`; it reads endpoint defaults through authenticated
admin IPC rather than traversing the private signer store. Without one of
those inputs, export fails instead of guessing a client-reachable address.
Re-importing with the same alias replaces that alias's role and URL; its
`identity_file` and `known_hosts_path` are kept. The
signer endpoint keeps `role: signer`: importing or creating its alias with
another role is refused.

`endpoints create` writes the same endpoint profile as `endpoints import`,
from the URL instead of an exported envelope, with the same roles and the same
rules for replacing an alias. `--endpoint` is the client-reachable endpoint URL,
usually `ssh://host[:ssh-port]`. The node's REST port is not part of the
profile: an `ssh://` node forwards every client channel to its own listener.
It writes routing only. The client's key is still enrolled with
`enroll --endpoint <alias>`, and SSH host trust still uses the
known-hosts flow.

`endpoints discover-cosigners` is a read-only diagnostic. It queries configured
cosigner endpoints over SSH with the client's enrolled key, validates the advertised
Witness Key IDs, and prints live results. An endpoint that is unavailable, locked,
or has not enrolled this client's key is reported and skipped. It does not update `endpoints.yaml`
or the connected signer's generation catalog. Cosigned and bounded-cosigner
operations perform this discovery automatically for the keys they require.

**Examples:**
```
endpoints import --alias main --role signer signer.endpoint.json
endpoints import --alias local-cosigner --role cosigner cosigner.endpoint.json
endpoints import --alias main --role signer --dry-run signer.endpoint.json
endpoints create --alias main --role signer --endpoint ssh://127.0.0.1:2222
endpoints create --alias local-cosigner --role cosigner --endpoint ssh://127.0.0.1:2223
enroll --endpoint main
enroll --endpoint local-cosigner
connect main
endpoints discover-cosigners
endpoints list
endpoints show main
endpoints delete old-signer
```

`endpoints delete` refuses to remove the signer endpoint. Cosigner routing has no
persisted key inventory to retain. SSH host trust is left as it is, and the
client's enrollment at that node is not revoked; do that from the node's
apadmin if it is no longer wanted.

---

### deploy

Build accounts, their policies and their cosigners' policies from a network
file, a text file whose name ends in `.net`. [USER_DEPLOY.md](USER_DEPLOY.md)
is the guide, with the statements a file takes.

```
deploy edit <file.net>
deploy show <file.net>
deploy plan <file.net>
deploy apply <file.net>
deploy status <file.net>
deploy finish <file.net>
```

| Command | Does |
|---|---|
| `edit` | Opens the file, new or not, in an editor that says what is wrong or missing as you type. `ctrl+s` saves, finished or not, `ctrl+x` leaves, and `ctrl+g` shows the statements. In `apconsole` it opens in the shell pane |
| `show` | Says what the file means, account by account, and what holds each rule. It reads no node |
| `plan` | Reads the file's signer and cosigners, and says what `apply` would do. It writes nothing |
| `apply` | Shows the file and the plan, and asks. On `y` it creates the accounts and files the policies, assets and cosigner keys for the operators to approve. Run it again after they do. With nothing to write it asks nothing |
| `status` | Says where the deployment stands, what each node holds, and what is left for people to do. An account that left for an address the file allows is `recovered`, and counts as done |
| `finish` | Makes the rekeys that put the accounts' rules in force, once everything else is in place. It skips the ones the chain shows, says which accounts lack ALGO, with the `send` line for each, and asks before each rekey. It ends at the first you do not agree to, or that is not confirmed. Run it again to go on |

`deploy` uses the endpoints of `endpoints list`, each over a connection of its
own, so it needs no `connect` first. The rekeys of `finish` are the exception:
they need `apshell` connected to the file's signer and on a network of the file,
and `simulate` off. In a file for several networks, `finish` makes the rekeys of
the network `apshell` is on, and says where others are left. Each node must have
your key enrolled (`enroll`) and "may deploy" turned on for it by its operator, with
[`apadmin clients deploy on`](#apadmin-clients). `plan` and `status` name each
node that lacks either.

`apply` asks twice at most: for the plan, and then whether to save aliases for
the accounts it made. If the file, a name it uses or an endpoint changed after
you were shown it, nothing is written. No `deploy` command sends money. `Ctrl-C`
ends a plan, an apply or a finish; what was written or rekeyed stays, and the
next run goes on from there.

It runs only from a line you type at the prompt: not from `ask`, `chat`, MCP,
`js`, `script` or a plugin, nor where apshell has no terminal.

### apadmin clients

Manage enrolled client keys, which of them may deploy, and the enrollment
requests waiting for approval:

```text
apadmin clients list
apadmin clients approve <fingerprint> [--shown-label=<text>] [--label <text>]
apadmin clients reject <fingerprint>
apadmin clients revoke <fingerprint>
apadmin clients deploy <on|off> <fingerprint>
apadmin clients import <public-key-file|-> [--label <text>]
```

`list` prints the requests waiting for approval (role, fingerprint, key
type, origin, and time, and how many aplane keys the key has
generated on this node, unknown while the signer is locked) followed by the
enrolled keys, each marked `(may deploy)` when it is, with each key's label on
a line of its own under it, quoted in ASCII and cut to fit 80 columns; it
needs only a read-only session. The other verbs
take an unlocked session. `approve` enrolls the key of a waiting request.
A request that has a label needs `--shown-label=<text>` with that label, and
one without takes none; `list` prints the argument to add, quoted for a POSIX
shell. (Give it with the `=`: a label can begin with a dash.) The same key
can ask again under another label, so if the label has changed since, the
approval is refused with `enrollment_label_changed`, printing the label and
origin the request has now and the argument for it; check it and approve
again. For a label `list` can't give as an argument on one line, it says to
approve on apadmin's Enrolled Clients screen instead.
`--label` replaces the label the key asked for, beside `--shown-label`. `reject` drops a waiting
request; `revoke` removes an enrolled key and ends its
connections. `import` pre-enrolls a client's key from a file holding one
OpenSSH public-key line (such as `id_ed25519.pub`); the line's comment is the
label unless `--label` is given, and a comment that is not printable ASCII of
at most 64 bytes is left out, the key enrolled without a label. A label is
printable ASCII of at most 64 bytes. A line carrying authorized_keys options
(`from=`, `restrict`, ...) is refused: import the bare key instead. With `-` the line is read from stdin, which
then requires `APSIGNER_PASSPHRASE` or a controlling terminal for the
passphrase, as with `cosigner import`.

`deploy on` lets an enrolled key deploy: build networks with this node, which
takes more than signing and generating keys. The key may then read this node's
policies, assets and cosigner references, compare the keys the node holds with
what it asks for, and file changes to policies, assets and references, each of
which waits for your review ([apadmin changes](#apadmin-changes)). It says so and asks on the terminal;
stdin cannot answer, and it does not ask when the key may deploy already. A key
that only signs never needs it. It is off for every key you enroll, import or
enroll again, and holds on this node only. `deploy off` does not ask: it takes
effect on open connections at once and ends the changes the key has waiting.

When either fails, the message says whether the key may deploy now. A change can
also be in effect but not yet saved for certain, so that a restart could undo
it. Repair the cause and run the command again until it succeeds.

Fingerprints are the `SHA256:` form
apshell prints.

---

### apadmin changes

Review the changes filed by clients that may deploy: policy documents, an
asset to add to the node's ASA set, or a cosigner reference to import. A change
takes effect only when you approve it:

```text
apadmin changes list
apadmin changes show <change-id>
apadmin changes approve <change-id> --sha256 <content-sha256>
apadmin changes reject <change-id> [--reason <text>]
```

`list` prints every change, newest first, with its state, the client that
filed it (its label, or its principal once its key is gone), the keys it
names, the asset it proposes (network, ID and unit), or the reference
(name and Witness Key ID), `decided by the operator` for one that was
applied or rejected, and the generation it was applied as
or the reason it ended. `show`
renders one change against the node's policy now, as `policy apply`
previews a file: each proposed document's changes against the document
governing its key, marked tightened, loosened or changed (a new default
names the held keys it would govern; a route added or removed is listed
with its networks, sources, assets, destinations and limits, and a set a
route names with its members; a change marked tightened allows no more,
and one that may allow more is marked loosened), the external sources the documents
send requests to, and what the node says of them (errors, advisories, and
the coverage they leave). For an asset change it shows the asset as the
node's algod reported it when the client filed it (chain, numeric ID, name,
unit, decimals, total in base units, URL, and the creator, manager,
reserve, freeze and clawback addresses, `none` when empty), with a warning
for each asset whose name or unit reads the same on any chain: a built-in,
one in the ASA set, or one another change proposes. It ends with the
`approve` line to run, naming the change's content digest, when the change
can be approved; when the documents cannot be compared with the node's
policy it fails, saying why, and prints no `approve` line. `approve` applies
the change as one generation commit, only if its content is still the
digest named and the node's policy has not moved since the client filed it; a
change whose base moved is marked stale, and the client files it again. It
refuses a change whose client was revoked or may no longer deploy. An
asset change is read again from the node's algod first: if any field has
changed since the client filed it, or the asset is gone, the change is
marked stale and `approve` names what changed; if the read fails, the
change stays pending to approve again. An approved asset changes the
policy context every pending policy change was filed on, so those become
stale; approve policy changes first. For a reference change `show` prints
the name, Witness Key ID and key type, what the name holds now (nothing, a
reference, or an entry that is not one), and any names already holding the
same Witness Key ID. Approving one also needs the cosigner reference
permission `apadmin cosigner import` takes; it imports the reference under
its name, mints no generation, and stales no other change. A change whose
name has been used, or whose key is now under another name, is marked
stale. While an approved reference change's outcome is being recorded,
`apadmin cosigner import` and `remove` refuse its name
(`reference_name_held`); retry shortly.
`reject` ends a pending change; the client reads the reason, at most 256
bytes. All four take an unlocked session. `show` prints ASCII, and the
diff's arrow: any other character, a lookalike letter in a URL's host for
one, is printed escaped (`\u0430`). In the TUI, `a` on the key list opens
the Changes pane, which shows the same review and can approve up to two
marked changes in turn, policy changes first, then reference changes,
then asset changes.

---

### apadmin inspect

Show what this node serves and enforces now for the keys one client made, or
for the keys you name. Read-only:

```text
apadmin inspect
apadmin inspect <client-fingerprint>
apadmin inspect <address|witness-key-id>...
```

With no argument it lists the clients to choose from, each with its
fingerprint, its label, whether it is enrolled, how many keys here record it
and how many of its changes are open. With a client's fingerprint
(`SHA256:...`) it shows every key here that records that client as its
generator, also after the client was revoked. With addresses or Witness Key
IDs, at most 1,024, it shows those keys, whoever made them.

It prints the node's role, generation and default policy
digest, how many other keys the node serves and how many of those are on the
default policy, then for each key its label and key type, what its signing
contract limits (the transfer kinds and fee, how many recipients and the
digest of their list, and who can rekey it), its cosigner with the whole
Witness Key ID and the names your reference library holds that ID under, and
the SHA-256 of the policy that governs it: `Own policy`, or `On default`. An
account with no signing contract has a `Program` line instead, which says what
its program authorizes or that only its own code tells. The recipients are
those of the list the program enforces, whatever its template calls it; where
the node can't tell which parameter that is, because the template isn't
registered here as it was, it says the list is unknown. It says so too when
the change queue or the reference
library can't be read. A label is text its maker chose; it locates a key and
proves nothing.

It describes this node only. Compare an account's Witness Key ID with the one
`apadmin inspect` prints on the cosigner's node. It does not read the chain,
so it does not show that an account was rekeyed elsewhere; `rekey list` in
apshell shows that. It does not say who wrote a policy or imported a
reference, which the node does not record. A revoked client that made no keys
leaves the list at most 7 days after its last change ended.

Like the other online commands it takes the store passphrase and unlocks the
signer. It prints ASCII, any other character escaped. It exits with 1 and the
reason on stderr when a key you named is not served, or the client is not
enrolled and no key or change here names it, after printing what the node
said, and when it can't read the node in one state. In the TUI, `v` on the key
list opens the same view, where `enter` opens a key's details and `p` the
policy that governs it.

---

### apadmin cosigner

Manage public cosigner witness references used by cosigned-account generation:

```text
apadmin cosigner export <witness-key-id> [output-json]
apadmin cosigner import <public-json|-> <name>
apadmin cosigner list
apadmin cosigner show <name>
apadmin cosigner remove <name>
```

Run `export` against the cosigner node. It asks the daemon to verify and return
the canonical `aplane.witness-key-public.v1` document: the key's public
reference and nothing else, with no endpoint, host trust, policy, or
private material. With an output path, the `apadmin` process writes the public
file on the machine where it runs. Without a path, the JSON is written to
stdout. This file is what the interactive **Export Cosigner Key** screen
writes too.

Run `import` against the primary signer and choose a local alias such as
`lab-cosigner`. The signer validates the key type, public key, and derived
Witness Key ID before storing the public reference. Compare the complete
Witness Key ID displayed by the cosigner and signer before accepting it. A
file that carries anything beyond the public key is refused.

When the source is `-`, stdin is reserved for the bounded JSON document:

```bash
cat lab-cosigner.cos.json | \
  APSIGNER_PASSPHRASE="$APSIGNER_PASSPHRASE" \
  apadmin -d "$SIGNER_DATA" cosigner import - lab-cosigner
```

`stdin` import obtains the store passphrase from `APSIGNER_PASSPHRASE` or a
controlling terminal. Headless combinations that cannot keep the document and
passphrase separate fail before authentication.

The interactive signer-side `apadmin` TUI provides the same public-reference
catalog under `e: Cosigners`. It uses aliases for navigation, shows the complete
grouped Witness Key ID on trust screens, and can start generation of a
compatible cosigned or bounded-cosigner account without exposing a raw Falcon
public-key input. A reference file that is not a valid reference is listed
after the references; choose it to remove it, as `apadmin cosigner remove`
would, or to be told to delete the file when remove does not reach it. The account-generation cosigner field (**Optional cosigner**,
or **Cosigner** where a preset requires one) also offers **Use key file...** and
**Paste public JSON...**, which import a key in place and return to the form
with it selected; a key that is already imported is offered under its existing
name.

On a cosigner node, open a witness key and choose `e: Export cosigner key`,
then select **SHOW JSON** for full JSON in the terminal: the console
temporarily suspends and prints the complete document without inserting line
breaks into long values. Select the JSON using the terminal's normal copy
controls and scrollback, then press Enter to return to the export screen.
File export and batch stdout also preserve the original JSON bytes. The
result screen names the address to give clients, from `endpoint.advertise_url`
when it is configured.

To import copied JSON, press `p: Paste JSON` in the Cosigner References manager.
Use your terminal's paste shortcut in the JSON field, then Tab to review or
edit the reference name suggested from the file or Witness Key ID. Continue
to review. The field accepts a complete multiline public witness document, up
to 64 KiB. Pasting again replaces the document; Backspace/Delete clears it.
Compare the full Witness Key ID on the shared import review screen before
importing.

#### Batch export and import

```bash
apadmin -d "$COSIGNER_DATA" cosigner export "$WITNESS_KEY_ID" lab-cosigner.cos.json
apadmin -d "$SIGNER_DATA" cosigner import lab-cosigner.cos.json lab-cosigner
```

Then configure and verify the transaction client in apshell with the
cosigner's address:

```text
endpoints add ssh://cosigner.example:1127
```

Approve any **Client Access Request** in apadmin on the cosigner node. Compare the complete client
SSH key fingerprint shown by apshell with the fingerprint in that request.
This identifies the client key, not a unique request; concurrent requests using
the same key have the same fingerprint. The command verifies the node role
and reports which accounts the advertised witnesses route; trust in a witness
comes from the public key imported on the signer. `endpoints discover-cosigners` remains
available as a read-only diagnostic across every configured cosigner route.
apadmin does not configure or verify client routes.

---

### apadmin source token

Keep the tokens a cosigner node sends to the external sources its policy
documents name:

```text
apadmin source token set <selector> <source>
apadmin source token set <selector> <source> --binding <hex> [--token-stdin]
apadmin source token remove <selector> <source>
apadmin source token list [<selector>]
```

Run these against a cosigner node; each takes an unlocked session. The
selector is the policy document the token serves: `default` for the node
default, or a cosigner key's Witness Key ID for a key with a document of its
own. A key that follows the node default uses the tokens of `default`.

A token is bound to its destination: the source's base URL, TLS pins, token
header and prefix, as the selector's document defines them when the token is
set. The cosigner sends it only there. If the document later moves the
source anywhere else, the token is not sent, and the source's checks refuse
with `token_not_set` until you set the token again for the new destination
(or the document moves back).

`set` shows where the source sends its token and asks you to confirm before
it prompts for the token, on the terminal without echoing it. It replaces
any token the source had. Every field is shown whole and in ASCII: any other
character is escaped, so a host with a letter that only looks like the one
you expect, such as a Cyrillic `а`, reads `\u0430`:

```text
Source screening of default sends its token to:
  base URL  https://screen.example.com/api
  TLS pins  none (the system's trust roots)
  header    Authorization
  prefix    "Bearer "
  binding   9f2e8d5973cff5f52185bcae6b4049a9703cc19e470ecc61661627c3aab73bb7
Set a token for this destination? [y/N]:
```

`--binding` names the destination instead of confirming it at the prompt:
the binding `apadmin source token list <selector>` prints for the source,
64 lowercase hex characters; anything else is a usage error, before a token
is read. `--token-stdin` reads the token from stdin, with one trailing line break
removed, and needs `--binding`, since a token on stdin leaves no prompt to
confirm the destination at; the store passphrase then comes from
`APSIGNER_PASSPHRASE` or a controlling terminal, as with
`cosigner import -`. A token is never a command-line argument. It is 1 to
1024 bytes of visible ASCII, and a selector holds at most eight (fewer when
they are long: a selector's file is at most 4 KiB). The source must be one
the selector's own document defines with a token; a key that follows the
node default has no tokens of its own to set. If the document moved the
source between the listing (or the prompt) and the set, the set is refused
with `source_token_destination_changed`: look again and set it for the new
destination.

```bash
binding=9f2e8d5973cff5f52185bcae6b4049a9703cc19e470ecc61661627c3aab73bb7
printf '%s' "$SCREENING_TOKEN" | \
  APSIGNER_PASSPHRASE="$APSIGNER_PASSPHRASE" \
  apadmin -d "$COSIGNER_DATA" source token set default screening --binding "$binding" --token-stdin
```

`remove` deletes the source's token. Removing a token does not revoke it:
generations made while it was set keep a copy until they are pruned, and
backups made while it was set keep one, so revoke the token at the service
as well.

`list` prints one row per token, and one per token a source needs:

```text
SELECTOR  SOURCE     SET                   STATE
default   screening  2026-11-21T01:12:46Z  in use
default   treasury   -                     needed
```

`in use` is a token a source of the selector's document takes, set for where
it sends it; `set for another destination` is a token set for the source
before the document moved it, which is not sent; `unused` is a token no
source of it takes; `needed` is a source that takes a token none is set for.
A source whose token is needed or set for another destination refuses every
lookup with `token_not_set`. With a selector that follows the node default,
the list also shows the rows of `default`. With a selector, the list then
prints where each source that takes a token sends it, `default`'s too for a
key that follows it, shown as `set` shows it, with the binding `--binding`
takes:

```text
default screening:
  base URL  https://screen.example.com/api
  TLS pins  none (the system's trust roots)
  header    Authorization
  prefix    "Bearer "
  binding   9f2e8d5973cff5f52185bcae6b4049a9703cc19e470ecc61661627c3aab73bb7
```

No command shows a token's value.

Exit status is 0 on success, 2 for a usage error, and 1 or higher when the
signer refuses or the command fails.

In the apadmin TUI, Key Details for a cosigner key shows its sources with
their token state, and any stored token that belongs to none of them; `o` sets
or removes a token, and shows where the selected source sends it, as `set`
does. A destination too long to show whole there (more than five lines: a
long base URL, or more than two pins) can't be set from the TUI; set it with
`apadmin source token set`, which shows all of it.

---

### apadmin key delete

Delete keys without the TUI. The operator can delete any key; a client deletes
only one it created over the same connection (see [`delete`](#delete)). Nothing
on chain is checked: close the account out first, as described there.

```text
apadmin key delete [--confirm] <address> [address...]
```

Each key moves into the selected generation's deleted archive, as a deletion
in the TUI does; `apadmin archive list` shows it there. Without `--confirm`,
apadmin asks once for all the addresses. It deletes them in order and stops at
the first refusal, saying how many it deleted before it. A refusal can come
after its key was archived, when the reload that follows fails, so check
`apadmin archive list` for the address it stopped at.

---

### apadmin rotate recover

Ask the signer to search for a rotating account's live stage:

```text
apadmin rotate recover <address> [--stage N] [--window W] [--max-stages M] [--timeout SECONDS]
apadmin rotate recover <address> cancel
```

It is for the note "authorizer … is not among the N stage addresses this
signer has cached": the signer searched on its own as far as its automatic
allowance goes and stopped. Without options it searches forward from its
last observation, interleaving lower gaps, up to `--max-stages` (default 4096)
more stages; when the signer has an Indexer, it first tries the stage the
account's last spend reads, so `apadmin rotate recover <address>` is also how
to retry that lookup after the Indexer was down. A candidate that does not
match costs the search one of its stages. With `--stage N` it derives stage N
directly, probes `--window` (default 64, at most 4096) stages either side of
it, and once one matches prepares the successor without rebuilding the
preceding history; a wrong hint costs time, never a wrong stage. `--timeout`
caps the search's derivation time in seconds (default 300).

The command returns at once and the signer searches in the background. It
prints the grant it started or cancelled and the account's recovery status;
`rotate status` in apshell shows the search's progress, and `cancel` stops it.
No transaction is sent and nothing on chain changes. If the account was not
advanced but handed to another key, the search cannot succeed; after confirming
that independently, delete the key with [`apadmin key delete`](#apadmin-key-delete).
Each request is audited as `ROTATING_RECOVERY` under the apadmin session.

It neither unlocks nor locks the signer. A start needs a signer that is already
unlocked: by unlock.yaml, or by an apadmin TUI or apapprover, which must stay
open, since a lock ends the search. A cancel works whatever the lock state.

---

### apadmin settings

Read and change the settings of apadmin's Settings screen without the TUI:

```text
apadmin settings show
apadmin settings set <setting> <value>
```

`show` prints one setting a line: the ones `set` takes (`user_auto_approve`,
`lock_on_disconnect`, `passphrase_timeout`, `theme`, and on a
signer node `require_contained` and `require_cosigner`), then what the node
runs with, its endpoint and SSH host key among them:

```text
theme                 auto
endpoint              ssh://10.0.0.5:1127
ssh_host_key          SHA256:Abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG
```

`ssh_host_key` is the fingerprint apshell shows a client when it
asks whether to trust the node: give it to the client's operator to compare. It
needs the passphrase but never unlocks the signer. A setting in effect but not
saved is named on stderr.

`set` makes the change the Settings screen makes; the signer checks the value.
It logs in as the TUI does, owning the signer: it unlocks a locked signer,
displaces an apadmin TUI that owns it, and on exit locks the signer again
when `lock_on_disconnect` is on, whether the change was made, refused or
declined. When it had to unlock the signer it says so first, on stderr:

```text
warning: the signer was locked and was unlocked to make this change; it locks again when apadmin exits unless lock_on_disconnect is false
```

`user_auto_approve true` hands approval away, and apadmin shows what it does
on the terminal and asks there before it sends it, as the Settings screen
does. Only an answer typed on the terminal counts, not stdin, so a script
cannot make that change. Any y/N answer, there or on stdin, counts only once it ends in
a newline; one cut off at the end of input is a no. A value already in effect
is left as it is.

A restrictive value the signer could not save, such as `lock_on_disconnect
true` on a full disk, is still in effect: apadmin prints the signer's reason
and exits 1, and a restart reverts it until a later save succeeds.

---

### apadmin lock

```text
apadmin lock
```

Locks the signer, as `l` does in the TUI: every signing request waiting is
withdrawn, and an apadmin on screen goes to its login. It needs the passphrase,
but on a locked signer it does not unlock it first, and it leaves an apadmin
that owns the signer in place. While another apadmin is logging in, at its
passphrase screen, the signer lets no other in; `apadmin lock` says so on
stderr and tries again for up to 30 seconds before it gives up. The lock is audited as `IDENTITY_LOCKED`, reason
`apadmin lock command`.

---

### app

Read application state, deploy applications, and submit application calls.

```
app read info <app-id>
app read global <app-id>
app read local <app-id> <account>
app read box <app-id> <box-name>
app read boxes <app-id>
app deploy from <account> approval=<path>|approval-teal=<path>|approval-bin=<path> clear=<path>|clear-teal=<path>|clear-bin=<path> global-uint=<n> global-bytes=<n> local-uint=<n> local-bytes=<n> [extra-pages=<n>] [note=<text>] [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]
app call <app-id> <method> --abi <path>|abi=<path> from <account> [--arg <value>|arg=<value> ...] [--pay <microalgos>|pay=<microalgos>] [account=<account> ...] [app=<app-id> ...] [asset=<asset> ...] [box=<name>|<app-id>:<name> ...] [oncomp=<noop|optin|closeout|clear|update|delete>] [approval=<path>|approval-teal=<path>|approval-bin=<path>] [clear=<path>|clear-teal=<path>|clear-bin=<path>] [note=<text>] [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]
app call raw <app-id> from <account> [arg-raw=<bytes> ...] [--pay <microalgos>|pay=<microalgos>] [account=<account> ...] [app=<app-id> ...] [asset=<asset> ...] [box=<name>|<app-id>:<name> ...] [oncomp=<noop|optin|closeout|clear|update|delete>] [approval=<path>|approval-teal=<path>|approval-bin=<path>] [clear=<path>|clear-teal=<path>|clear-bin=<path>] [note=<text>] [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]
```

Byte-oriented values such as app boxes, raw app args, and LogicSig `arg:`
values accept the forms listed in [Byte Encodings](#byte-encodings). A
`--pay` companion payment is sent by the same account as the call, so the
call's [LogicSig arguments](#logicsig-arguments) reach both.

`app call` builds a method's call from its value arguments only. A method
with an ARC-4 transaction argument (`txn`, `pay`, `axfer` and the other
transaction types), a reference argument (`account`, `asset`,
`application`), or more than 15 arguments is refused when it is looked up,
and the error names which of these it has.

Some of those calls can be built by hand with `app call raw`, which sends
its app arguments (`arg-raw=`) and references (`account=`, `app=`,
`asset=`) exactly as given, and adds at most one transaction: a `--pay`
payment from the caller to the app address, just before the call.

| The method has | With `app call raw` |
|---|---|
| One `pay` argument, paid by the caller to the app address | Can be built: `--pay <microalgos>` is that payment |
| `account`, `asset` or `application` arguments | Can be built |
| More than 15 arguments | Can be built, packing the extra arguments by hand |
| Any other transaction argument (`txn`, `axfer`, `appl`, `acfg`, `keyreg`, `afrz`), a `pay` to another receiver or from another sender, or more than one transaction argument | Cannot be built |

For a call that can be built, the app arguments are, in order:

- The method's 4-byte selector: the first 4 bytes of the SHA-512/256 hash of
  the method's full signature, such as `transfer(account,uint64)void`. No
  apshell command prints it. Compute it, for example with
  `printf '%s' 'transfer(account,uint64)void' | openssl dgst -sha512-256 -r | cut -c1-8`,
  which prints `8b4357d2`, and pass it as `arg-raw=hex:8b4357d2`.
- Then one app argument for each method argument, in the method's order,
  except the `pay` argument, which takes none: the `--pay` payment stands
  for it.
  - A value argument is its ABI encoding. `int:<n>` writes a `uint64` and
    `addr:<address>` an `address`; write any other type in its ABI encoding
    with `hex:`. A `string` or `byte[]` starts with its 2-byte length, so
    `text:` is not its encoding.
  - A reference argument is one byte, a `uint8` index into the call's
    lists. For `account`, 0 is the sender and 1 is the first `account=`;
    for `application`, 0 is the called app and 1 is the first `app=`; for
    `asset`, 0 is the first `asset=`. Write it as `hex:00`, `hex:01`, and
    so on.
- With more than 15 such arguments, arguments 1 to 14 are app arguments 2
  to 15, and arguments 15 and later go, ABI-encoded as one tuple, in the
  16th app argument.

For example, `transfer(account,uint64)void` sending 5000 to `bob`:
`app call raw 123 from alice account=bob arg-raw=hex:8b4357d2 arg-raw=hex:01 arg-raw=int:5000`.

An ABI argument (`--arg`) for a `uintN`, `byte` or `ufixedNxM` type must be a
plain decimal number, and for `bool` exactly `true` or `false`. `0100`, `0x10`,
`1_000` and `null` are refused: they are not read as octal, hex, a grouped
number or zero.

An ABI argument for an array or tuple type is a JSON array, such as
`[100,"text:alice"]`, and must start with `[`. A `json:` prefix in front of it
is allowed and changes nothing; the same holds for number, `bool` and
`address` arguments. For a `string` argument, `json:` changes the reading:
bare text is sent as typed, and `json:` reads the rest as JSON. The shell
removes double quotes, so put a JSON value in single quotes.

A `byte[]` or `byte[N]` argument at the top level takes only the
[Byte Encodings](#byte-encodings) forms and reads bare text as text. It has no
number-list form: `--arg '[104,105]'` sends the nine characters `[104,105]`,
so write `hex:6869` for those two bytes. A byte array inside an array or tuple
is a list of byte numbers or a string with an encoding prefix: `hex:`, `b64:`,
`text:`, `str:`, `int:`, `addr:` or `0x`. A bare string there is refused,
because other ABI tools read it as base64. Text that holds the replacement
character U+FFFD is refused too, since invalid UTF-8 and a lone surrogate
escape have already become U+FFFD by then; write those bytes with `hex:` or
`b64:`.

The apps you list with `app=` are sent exactly as typed: in that order, with
any repeats, and with the called app if you list it. A program reads them by
position, so the list is never tidied. A box reference to another app
(`box=<app-id>:<name>`) adds that app at the end only when your list doesn't
already have it.

Each entry uses one of the call's reference slots, repeats and the called app
included, so a call near the network's limit can be rejected by the node.
`app=0` is refused.

A box written without an app ID (`box=<name>`) belongs to the called app and
always points at position 0, whether or not you also list the called app.
A box written with an app ID (`box=<app-id>:<name>`) points at that app's
position in your list, the called app's included; write it that way only when
a program expects the box under the listed position.

Application update calls (`oncomp=update`) require both approval and clear
program paths. Approval and clear program options are rejected for other
on-completion modes.

`app deploy` waits for confirmation (unless `nowait`) and then prints the
created app's ID and address. If that lookup fails after the deploy
confirmed, the command still succeeds: it warns and prints the deploy's
transaction ID, and its MCP result has `app_lookup_error` in place of
`app_id`. Find the app from the transaction ID rather than deploying again.

**Examples:**
```
app read info 123
app deploy from alice approval=approval.teal clear=clear.teal global-uint=2 global-bytes=2 local-uint=1 local-bytes=0
app deploy from lsig-account approval=approval.teal clear=clear.teal global-uint=2 global-bytes=2 local-uint=1 local-bytes=0 arg:preimage=text:secret
app call 123 deposit --abi ./contract.json from alice --pay 100000
app call 123 register --abi ./contract.json from alice --arg '[100,"text:alice"]'
app call raw 123 from alice arg-raw=hex:010203 box=text:counter
```

---

### keytypes

List the key types exposed by the connected Signer. While the Signer is
locked, only the built-in key types are listed, and `keytypes` says so above
the list; key types enabled in its store appear once it is unlocked.

```
keytypes
```

---

### generate

Generate a new key on the connected Signer.

```
generate <key_type> [param=value ...]
```

**Examples:**
```
generate native.ed25519
generate native.falcon1024
generate aplane.htlc.v1 hash=SHA256_HEX recipient=ADDR1 refund_address=ADDR2 timeout_round=50000000
generate aplane.falcon1024.v1 spend_effects=pay rekey_authority=spending_key recipients="@validators"   # address[] params resolve aliases and sets
generate aplane.falcon1024.v1 --boundary rules.yaml --result account.json
generate aplane.falcon1024.v1 cosigner=<witness-key-id> rekey_authority=spending_key   # a cosigned account without bounds
generate aplane.ed25519.v1 rekey_authority=only_these rekey_to=ADDR1   # enable aplane.ed25519.v1 first
```

Run `keytypes` to see available key types and required generation parameters.
Use the full key type shown by `keytypes`.
For installing or activating optional key types, and for boundary files, see
[USER_KEYTYPES.md](USER_KEYTYPES.md). `--boundary <file>` and `--result <file>` are
apshell's own flags, written `--flag file` or `--flag=file`; every `param=value` goes to
the signer. A flag never takes a `param=value` as its file, so a forgotten file name stops
the command instead of dropping a parameter; write `--flag=file` for a file name with `=`. `--boundary` needs a type whose requests take the boundary grammar, which
today means the plain hosts (`aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2`, and the deprecated v1 of the last two), and sets every
parameter, so it takes no others. Without it, a plain host takes the same bounds and
overlay parameters directly; a file without `spend` asks for an account without bounds.
With `--boundary`, apshell reads the signer's key types first; if it can't, or the type
takes no boundary file, it stops and generates nothing. `--result` saves what the signer
stored, for any key type. Any other `--` argument is refused.

---

### delete

Delete a key this session created on the connected Signer. It is for temporary
keys; any other key is the operator's to delete, with
[`apadmin key delete`](#apadmin-key-delete).

```
delete <address>
```

**Example:**
```
delete ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ2345
```

The signer deletes a key only over the SSH connection that created it, and only
while the key has no policy or source tokens of its own. apshell holds one
connection, from `connect` until `disconnect`, exit or a lost connection, and
everything created over it can be deleted until then, however long that is.
After a reconnection or a signer restart, the signer refuses
(`key_delete_refused`). Two `apshell -script` runs are two connections, so
`generate` and `delete` must be in one script.

A generic LogicSig, such as an HTLC, can be made again at the same address. The
session can delete it only while the node holds the one the session made: after
it was made again or restored, or the store's passphrase changed, only an
operator can.

Deleting a key does not move the account's funds, and the signer does not read
the chain to check. Before you delete one:

1. Close the account out. Funds left in it, or in an account rekeyed to it, can't
   be spent without the key.
2. Make sure no cosigned account names it, if it is a witness key. Nothing on the
   node knows about that account, so nothing refuses the deletion.
3. Do it before you disconnect. Afterwards only an operator can.

The signer keeps a deleted key in its deleted archive, from which no command
takes it back, until `apadmin archive prune`. The last part of that archive is kept for
the operator: once only that is left, a deletion here is refused
(`deleted_archive_full`) until the operator prunes it.

---

### write

Toggle transaction write mode. When enabled, transaction JSON files are saved to `txnjson/`.

```
write                           # Show current state
write on                        # Enable write mode
write off                       # Disable write mode
```

When write mode is active, the prompt shows a `w` flag (e.g., `testnet w>`).

A file is written only if it reads back, by the rules of [`sign`](#sign), as
the transaction it is named after. One that would not (an asset name that is
not UTF-8, a missing app argument the SDK writes as `null`, a state proof
with reveals) is not written, and the command shows `Warning: failed to
write transaction JSON: transaction <txid> cannot be written exactly as
JSON: <reason>`. The transaction has already been submitted by then; the
warning does not change that.

---

### verbose

Toggle detailed signing output. When enabled, shows additional details after signing:
- Passthrough transaction count (pre-signed transactions included as-is)
- Foreign transaction count (transactions not signed by this signer)
- Dummy transaction count (budget transactions added for LogicSig)

A fee the signer raised is shown whether or not verbose is on, once the client
has checked it against the signed bytes.

```
verbose [on|off]
```

To see plugin output, use `loglevel info`.

---

### loglevel

Show or set which diagnostics appear, in `apshell` and in the apconsole shell
pane. Results, prompts, and progress always appear; this only filters logs. The
setting lasts until the program exits.

```
loglevel                        # Show the current level
loglevel error                  # Failures only
loglevel warn                   # Also warnings (default)
loglevel info                   # Also routine detail, including plugin output
loglevel debug                  # Also the client's internal detail
```

Plugin output appears at `info`, as `[plugin name stderr]` lines, with a line
when each plugin starts. Plugins start on first use, so set the level before a
plugin's first command to see its startup output.

At `warn`, plugin output stays hidden unless a plugin fails: its last 20 hidden
lines are then shown as warnings above the error. At `info` the lines were
already shown, so they aren't repeated, and if a very fast burst of output
overflows apconsole's queue, some can be lost.

`apshell --mcp` starts at `info`, so plugin output stays in the MCP host's log.
Setting `APSHELL_DEBUG` to any value starts every mode at `debug`.

---

### simulate

Toggle transaction simulation mode (dry-run) or simulate a single transaction
command. In simulate mode, apshell requests ordinary executable signatures from
apsigner, including the normal policy and operator approval path, then sends the
exact signed group to the client-configured algod simulation endpoint instead
of submitting it.

Simulation does not submit the group, but it is not a non-signing preview.
Apshell temporarily holds network-submittable signed bytes, and those bytes
remain valid until the transaction validity window expires. Use the JS
`plan()` operation when canonical group inspection without signing or approval
is required.

```
simulate                        # Show current state
simulate on                     # Enable simulate mode
simulate off                    # Disable simulate mode
simulate <transaction-command>  # One-shot: simulate a single transaction command
```

When simulate mode is active, the prompt shows an `s` flag (e.g., `testnet s>`).

If write mode is also enabled, transaction JSON files are saved with a `.sim.json` suffix.

One-shot `simulate <transaction-command>` accepts registered transaction commands such as `send`, `sweep`, `close`, `optin`, `optout`, `keyreg`, `rekey`, `unrekey`, `validate`, `sign`, and `app`.

**Examples:**
```
simulate on
send 5 algo from alice to bob
simulate off

simulate send 5 algo from alice to bob     # One-shot, no toggle needed
simulate keyreg alice offline
simulate validate @signers
```

**Output format:**

Simulate returns structured output for every transaction:

| Section | When shown | Description |
|---------|-----------|-------------|
| Pass/fail | Always | `✓ Simulation successful` or `✗ Simulation FAILED` with round number |
| Reason | On failure | The rejection reason (e.g., overspend, logic eval error) |
| Failed at | On failure | Path to the failing transaction (e.g., `transaction 0 → inner 1`) |
| Transaction IDs | Always | Computed transaction IDs for the group |
| App budget | App calls | Consumed vs. added opcode budget for the group |
| Logs | App calls | Application log entries (printable text or hex) |
| Global state changes | App calls | Global state writes/deletes from the transaction result |
| Local state changes | App calls | Per-account local state writes/deletes |
| Inner transactions | App calls | Summary of inner transactions with type and amounts |
| Exec trace | App calls / LogicSig | Opcode count per program, state changes from the trace |

Example output for a payment that would fail:
```
Simulating transaction...

✗ Simulation FAILED (round 48320125)
  Reason: overspend (account ALICE...WXYZ, tried to spend 10000000 but only has 5000000)
  Failed at: transaction 0

Transaction IDs:
  1. TXID1234...
```

Example output for an app call:
```
Simulating transaction...

✓ Simulation successful (round 48320125)

Transaction IDs:
  1. TXID1234...

App budget: 150 consumed / 700 added

  Txn 1:
    App budget consumed: 150
    Logs (2):
      [0] "counter updated"
      [1] (8 bytes) 0x0000000000000064
    Global state changes:
      set "counter" = 100
    Approval program: 47 opcodes executed
      State changes:
        global write "counter" = 100
```

Execution traces require algod to support the simulate trace endpoint (AVM v9+). If the node does not support traces, the trace sections are omitted and all other sections still display normally.

Cosigned simulation follows the same user and cosigner component approval flow as
cosigned submission. Without user auto-approval, a connected admin client must
approve the request.

---

### config

Display current configuration from `config.yaml`.

```
config
```

---

## Automation Commands

### js

Execute JavaScript code for transaction automation.

```
js <file.js>                    # Run file
js { <code> }                   # Inline code
js                              # Multi-line mode (end with blank line)
js -help                        # Print the JavaScript API reference
```

**Examples:**
```
js scripts/batch-send.js
js { send("alice", "bob", algo(1)) }
js -help
js
  const recipients = ["bob", "charlie"];
  for (const r of recipients) {
    send("alice", r, algo(1));
  }

```

See `docs/USER_JSAPI.md` for the full JavaScript API, or run `js -help` from the shell.

---

### jssave

Save JavaScript code to a file for later execution with `js <file.js>`.

```
jssave [-f] <filename|/absolute/path.js> <javascript code>
jssave [-f] <filename|/absolute/path.js> -last
```

**Examples:**
```
jssave rebalance.js const addresses = keys(); print(addresses)
jssave -f workflow.js -last
jssave /abs/path/to/exports/workflow.js -last
```

If the target is a single filename with no `/`, it is saved under the data
directory's `scripts/` directory. Otherwise, the path must be absolute, so `/`
must be the first character. Use `-f` to overwrite an existing file. Use
`-last` to save the most recently executed JavaScript code instead of providing
a new code payload.

---

### jslist

List saved JavaScript scripts in the data directory's `scripts/` folder.

```
jslist                          # Human table: filename, size, mtime
```

**Examples:**
```
jslist
```

---

### script

Execute REPL commands from a file (one command per line). Empty lines and
lines starting with `#` are skipped. The script stops at the first line that
fails, that names no command or plugin, or that starts with `!`: shell
commands run only at the interactive prompt. `apshell --script <file>` then
exits with status 1.

```
script <file>
```

A script has nobody to ask whether to trust an SSH host key it has not seen,
so it refuses one, unless `apshell --script <file>` was given its fingerprint
with `-trust-host-key SHA256:...` (repeatable). Get the fingerprint from the
node's operator, who reads it in apadmin's Settings ("SSH host key") or
from `apadmin settings show`; a refusal shows
the fingerprint the host presented, to compare with theirs. The key is then
pinned as an interactive `y` pins it. A fingerprint is not tied to a host:
any listed key is accepted for any host the script contacts, so list only the
keys of the nodes it uses. `-trust-host-key` is for `--script` only, and is a
usage error with `-mcp`, `-e` or `-js`, which run instead of the script.

**Examples:**
```
script setup.txt
```

---

### ask

Ask a model a question and let it work through apshell's tools: the same
`execute`, `js`, `jssave`, `jslist` and reference tools an MCP client has.
The model runs in the first model provider plugin (a plugin whose manifest
sets `model_provider`) that `plugins.yaml` enables. With several enabled,
the first ask of a session says which it uses and which it passes over.

```
ask <question>
```

The question is the rest of the line, taken as typed: apostrophes and `#`
are part of it. Each command or script the model runs is shown before it
runs, with its output after, and commands keep their usual prompts, which
only you can answer; the documents it reads are not shown. The ask ends with
the model's answer, or with why it stopped. You can't reply to the answer:
the next ask starts afresh, without this one. So the model doesn't ask you
to confirm a clear request, it carries it out, with commands' prompts and
your signer's policy as the checks. When something it needs is missing or
ambiguous, it changes nothing and says what's missing, so you can ask again
with it. Ctrl-C cancels it. The ask shows
no charges: the provider's own commands (for ZeroSignal, `zs status` and
`zs recover`) show what it spent and recover unfinished payments, including
for a paid model turn that was cancelled or failed.

The first ask in a session shows the provider and its model, network, signer
and plugins, what is sent to the provider, and what the model can do, then
asks you to allow it. A provider that charges for inference also shows the
account it pays from, the network it pays on (whatever network apshell is
on), its per-ask and daily limits, which bound what asks spend, and what
the account holds as the provider last read it, or unknown, which stops
nothing. A change of network, signer
connection, plugins or the provider's settings asks again, and a tool call
that changes the network, signer connection or plugins ends the ask. A
provider that charges is used only when it reports a verified receipt for
each turn.

**The model acts with your authority.** A transfer your signer's policy
allows needs no further approval, and text the model reads, such as chain
data or plugin output, can steer it. Keep signer policies that require
review where you need one.

**Every transaction waits, and anything uncertain stops the ask.** In an ask,
each transaction waits for its confirmation, even if the model asks for
`nowait`. The ask stops, without retrying anything, when a submission fails or
its outcome is not known, when the signer refuses to sign (a locked signer
excepted), when you decline a confirmation, and when a command fails partway,
after some of its transactions went through. A command shows its
transactions in its output, and after a script the ask lists the
transactions it submitted with their state; check any not `confirmed` on
the network before trying again.

Limits: 20 model turns and 32 tool calls; a turn may make any number of
calls up to what is left of the 32. A reply that asks for more runs none of
them, and the model is asked to make fewer; a reply cut off at the
provider's output limit runs nothing, and the model is asked to write less
at a time. Two such replies in a row end the ask. Each `js` call
has 30 seconds of script time; waiting for the signer, the network, a plugin
or you does not count, and a script that runs out is stopped. `jssave` from an
ask takes only a single filename in `scripts/` and never writes through a
link. `ask` runs only from a line typed at the interactive `apshell` prompt or
in apconsole's shell pane: not in a script, through MCP, or from the model
itself. In the pane, each tool call shows as it runs, and what a command
printed shows before its prompt. Ask lines are not saved in the command
history.

**Examples:**
```
ask summarize ALGO balances for my accounts and flag any below 10 ALGO
ask write a script that lists my ALGO balances and save it as balances.js
```

The bundled model provider is ZeroSignal: enable it, fund its payer and
manage it with its `zs` commands as described in
[USER_ZEROSIGNAL.md](USER_ZEROSIGNAL.md).

---

### chat

Talk with a model in a chat window, with the tools an [`ask`](#ask) gives
it. The model runs in the first model provider plugin `plugins.yaml`
enables, as an ask's does.

```
chat
```

Each message you send is a turn: the model may run commands and scripts,
under an ask's limits for each turn (20 model turns and 32 tool calls),
until it answers. The conversation is kept until you `/clear` it or leave, and each turn
gives the model all of it, so you can reply to an answer and build on what
came before. Each call is one line; Tab moves to the conversation, where Up
and Down pick a call and Enter shows its arguments, what the command
printed, and its result. Every transaction waits for its confirmation, and
the turn stops as an ask does: when a submission fails or its outcome is
not known, when the signer refuses, when a command fails partway, and when
you decline a confirmation.

**Confirmations are asked in the window.** A command's `[y/N]` prompt,
such as `send`'s for an address that looks like one you know or a plugin's
review of its transactions, opens a question below all the command
printed, however long, with the end in view: scroll up with Page Up to
read the rest; while some of it is out of view, the question says how many
lines and which key shows them. Wait a moment, press `y` or `n`, then
Enter once the status line shows your answer. The window takes a key as
an answer only after a quiet moment: any key before then, or between your
answer and Enter, is dropped and starts the moment again, and pasted text
or a word typed in one go is not an answer, so nothing you type ahead,
even a message with a `y` in it and an Enter at its end, answers it. Right
after you have been typing a message, the moment is a second and a half. Esc
declines it, and declining ends the
turn. A chat asks only yes or no: a command that would read a line from
you, such as `keyreg` with no arguments, is refused, so no answer you give
in a chat is a secret. Run those at the shell prompt. So is a question
below more than 1 MiB of output, which the window cannot show whole.

While a sign request waits for the signer's decision, which its operator
may have to approve, the status line says so. The consent and the
question Ctrl-D asks while a turn runs are answered the same way: `y` or
`n`, then Enter. Ctrl-C cancels the turn, and
a sign request still waiting with it, which apshell withdraws from the
signer.

Before your first message the window shows what leaves the machine and
asks to allow it, as an ask does: the provider, its model and whether it
requires TEE attestation, the network, the signer and the plugins, and a
payer with its limits. Account details the model reads in one turn are sent
to the provider again with every later turn. A change of network, signer
connection, plugins or the provider's settings asks again before the next
turn, and a call that makes one ends its turn. The header shows the
network, the signer connection, the provider and TEE.

| Command | Does |
|---|---|
| `/balance` | Shows the provider's payer, what it holds as the provider last read it, and its limits |
| `/save` | Writes the conversation to a new `chats/chat-TIME.md` in the data directory, mode 0600 |
| `/clear` | Empties the chat and starts a new conversation; `/save` first to keep the old one |
| `/help` | Lists the commands |
| `/exit` | Returns to the shell prompt; so does Ctrl-D |

The status line shows how much of a request the conversation takes. At
100% the chat is full and takes no more messages: `/save` it if you want to
keep it, then `/clear` it to go on. The model then remembers nothing of the
old conversation, and the variables its scripts set are gone.

`chat` runs only from a line typed at the interactive `apshell` prompt, on
a terminal: not in a script, through MCP, in apconsole's shell pane, or
from the model itself. The provider's own commands, such as `zs`, are typed
at the shell prompt, never in a chat. `ask` stays the one-shot form.

---

## Session Commands

### help

Show help for commands.

```
help              # List all commands, plugin commands included
help <command>    # Show command details, for a plugin command too
```

**Aliases:** `h`

---

### quit

Exit apshell.

```
quit
```

**Aliases:** `exit`, `q`

---

### clear

Clear the terminal screen.

```
clear
```

**Aliases:** `cls`

---

## Shell Commands

At the interactive prompt, execute shell commands by prefixing with `!`. A
script refuses them (see [script](#script)). In apconsole's shell pane, whose
output the pane captures, Ctrl+C stops a shell command and every process it
started; such a command cannot read the terminal:

```
!ls
!pwd
!cat file.txt
```

---

## Special References

### Address References

| Reference | Description |
|-----------|-------------|
| `alice` | Alias (defined via `alias` command) |
| `ABCD1234...` | Full Algorand address |
| `@setname` | Address set (defined via `sets` command) |
| `@all` | All known accounts (aliases + signers) |
| `@signers` | All accounts from connected Signer |

### Asset References

| Reference | Description |
|-----------|-------------|
| `algo` | Native ALGO currency |
| `usdc` | ASA by unit name (from cache) |
| `31566704` | ASA by ID |

### LogicSig Arguments

A LogicSig account's program can read values given when a transaction is
signed: a hashlock account, for example, pays only when given the
`preimage` of its stored hash. A command takes them as `arg:` words, in one
of two forms:

| Form | Goes to |
|------|---------|
| `arg:<name>=<value>` | Every transaction the command builds |
| `arg:<account>:<name>=<value>` | Only the transactions sent by `<account>`, an address or an alias |

The value takes any of the [Byte Encodings](#byte-encodings) and may hold
`:` and `=`; the word is split at its first `=`. Before it, no `:` means no
account, and one `:` separates the account from the name. An argument name
may not contain `:`, and a set (`@name`) cannot be the account.

A command with one sending account needs no account in the word. Name the
account when a command sends from several accounts that take different
arguments, or the same name with different values:

```
send 1 algo from [alice dave] to bob atomic arg:alice:preimage=text:x arg:dave:secret=text:y
send 1 algo from [alice dave] to bob atomic arg:alice:preimage=text:x arg:dave:preimage=text:y
sweep algo from @team to treasury arg:carol:preimage=text:x
myplugin swap arg:alice:preimage=hex:abcd
```

The rules:

- A transaction gets the arguments given with no account and those for its
  sender, and no others. The account is the sender, not the key it is
  rekeyed to; the signer finds the key that signs for it.
- An account that is not one of the accounts the command was asked to send
  from is refused before anything is sent. For a set, the set is expanded
  first, and a `sweep` source that is then skipped (nothing to sweep, not
  opted in, or the destination itself) still counts: its line in the sweep's
  results says why nothing was sent from it.
- A name may be given once for each transaction. The same name twice with no
  account, or twice for one account however it is written (an alias and its
  address, or two aliases), is refused, and so is a name given both with no
  account and for an account. No form overrides another.
- apshell does not look up which names a key takes in order to place an
  argument. Before asking the signer it checks each transaction's arguments
  against the names the key that signs for the sender declares, as far as
  the cached key list says (a plugin's `presign-plan` group skips this
  check), and the signer refuses any argument a key does not take. A native
  key (ed25519, native Falcon-1024) takes none, so an argument given with no
  account over a group or set that includes a native account is refused on
  that account's position: name the LogicSig account instead.
- An atomic `send` to or from a set carries arguments like any other send,
  each position getting its own sender's.
- In a plugin command, the arguments go to the plugin's first result only,
  and the accounts are the senders of the transactions it returns. A first
  result that succeeds with no transactions, an argument that reaches a
  transaction the plugin signs itself (a `presign-plan` slot), and any
  argument for a `pregrouped-signed` result are refused before anything is
  shown or sent. A plugin that fails is reported by its own message.
- Two transactions from the same sender in one command get the same
  arguments.

In scripts, `lsigArgs: { name: value }` in a function's options is the form
with no account: every transaction the call builds. On an `atomicSend()` or
`atomicSendAsset()` payment it is for that payment's sender. See
[USER_JSAPI.md](USER_JSAPI.md#logicsig-arguments).

### Byte Encodings

Byte-oriented values — LogicSig `arg:` values, raw app args, app box names,
and similar fields — accept these forms:

| Form | Meaning |
|------|---------|
| `hex:<hex>` | Hex-encoded bytes |
| `b64:<base64>` | Base64-encoded bytes |
| `text:<string>` or `str:<string>` | UTF-8 text bytes |
| `int:<number>` | A decimal unsigned 64-bit number, as 8 big-endian bytes |
| `addr:<address>` | An Algorand address, as its 32-byte public key |
| `0x<hex>` | Hex-encoded bytes (alternate prefix) |
| bare value | UTF-8 text bytes |

A bare value that contains a colon, such as `key:value`, is refused, so a
mistyped or unknown prefix can't be sent as text. Write it as
`text:key:value`.

Examples:

```
arg:preimage=hex:abcdef
arg:preimage=b64:q83v
arg:preimage=text:hello
arg:preimage=0xabcdef
box=text:counter
```

---

## Common Options

`fee=` sets the client base fee. The signer adds its authorization charge on
top and preserves caller-supplied excess, such as fees for inner transactions;
it is not a final-fee cap. See [FEE_HANDLING.md](FEE_HANDLING.md#fee-ownership).

Many transaction commands support these options:

| Option | Description |
|--------|-------------|
| `fee=<microalgos>` | Override the client base fee in microAlgos |
| `nowait` | Submit without waiting for confirmation |
| `note=<text>` | Attach a note to supported transaction commands, such as `send` and `app` |

An option that takes one value may be given once. A second value is refused
with `<option> given more than once` rather than replacing the first, so
`app call ... --pay 100000 ... pay=10000000` and `... from alice ... from treasury`
are errors. This covers `fee=`, `note=`, an `arg:` name given twice with no
account or twice for one account (see
[LogicSig Arguments](#logicsig-arguments)), the
app call options `from`, `--abi`/`abi=`, `--pay`/`pay=` (one option in either
spelling), `oncomp=`, the approval and clear programs in any of their
spellings, `app deploy`'s schema options and `extra-pages=`, sweep's
`leaving`, keyreg's `key=value` options, `generate` parameters, and the value
flags of `enroll` and `endpoints add`. Options that build a
list still repeat: `--arg`/`arg=`, `arg-raw=`, `account=`, `app=`, `asset=`,
`box=`, and `arg:` with different names, or one name for different accounts. Flags without a value, such as
`nowait` and `atomic`, may be repeated and mean the same once or twice.

---

## Configuration File

Create `config.yaml` in your data directory (`$APCLIENT_DATA`):

```yaml
network: testnet

# Optional: restrict allowed networks
networks_allowed:
  - mainnet
  - testnet
```

Create `endpoints.yaml` for signer routing:

```yaml
schema_version: 2
endpoints:
  primary:
    role: signer
    url: ssh://192.168.1.100:1127
    identity_file: .ssh/id_ed25519
    known_hosts_path: .ssh/known_hosts
  local-cosigner:
    role: cosigner
    url: ssh://192.168.1.101:1127
    identity_file: .ssh/id_ed25519
    known_hosts_path: .ssh/known_hosts
```

See `docs/USER_CONFIG.md` for full configuration options.
