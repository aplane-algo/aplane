# Building a network with `deploy`

`deploy` builds a small network of accounts from a file that says, one line at a
time, what each account may do. It makes the accounts on your signer, writes
their policies, and gives a cosigner its rules. This guide builds two on
LocalNet, start to finish: a mesh, whose accounts pay only each other, and a
treasury whose payments a cosigner must sign too.

You type `deploy` at `apshell`'s prompt:

| Command | Does |
|---|---|
| `deploy edit FILE.net` | Opens the file in an editor, new or not, and checks it as you type |
| `deploy show FILE.net` | Says what the whole file means, account by account |
| `deploy plan FILE.net` | Compares the file with the nodes, and says what `apply` would do |
| `deploy apply FILE.net` | Shows the file and the plan, asks, and carries it out |
| `deploy status FILE.net` | Says where it stands, and what is left for people to do |
| `deploy finish FILE.net` | Makes the rekeys that put the rules in force, asking before each |

Only `apply` changes anything on a node, and it asks first. It creates accounts,
and it files policies, assets and cosigner keys as changes, each of which the
node's operator approves. `finish` signs a rekey only after you say yes to it.
No `deploy` command sends money: you do that with `send`. No model, script or
plugin can run `deploy`.

Three kinds of people take part. One person may be all of them.

| Who | Does |
|---|---|
| You, in `apshell` | Write the file, apply it, fund the accounts, finish, then spend |
| The signer's operator, in `apadmin` | Lets you deploy, reviews your changes, approves signings |
| The cosigner's operator, in `apadmin` | Lets you deploy and reviews your changes, on the cosigner's machine. The cosigner then signs what its policy allows, and asks nobody |

Words in capitals, such as `CHANGE_ID`, stand for what the tools print.

- [1. Set up](#1-set-up)
- [2. A mesh](#2-a-mesh)
- [3. A cosigned treasury](#3-a-cosigned-treasury)
- [4. The language](#4-the-language)
- [5. When something stops you](#5-when-something-stops-you)

## 1. Set up

You need a running signer and an `apshell` that reaches it, and for the treasury
a running cosigner too. [USER_INSTALL.md](USER_INSTALL.md) installs them, and
[USER_QUICKSTART_LOCALNET.md](USER_QUICKSTART_LOCALNET.md) sets them up on
LocalNet. Do the two steps below for the signer, and again for each cosigner.

### Enroll

`endpoints list` shows the nodes your `apshell` knows. Add one that is missing:

```text
endpoints create --alias vault --role signer --endpoint ssh://signer.example.com:1127
endpoints create --alias control --role cosigner --endpoint ssh://cosigner.example.com:1127
```

The names are yours to choose. This guide calls the signer `vault` and the
cosigner `control`; use your own names in the files.

Then ask each node to enroll your key:

```text
enroll
enroll --endpoint control
```

`enroll` shows the node's host key the first time. Say yes only when it is the
one the operator reads on the node, on `apadmin`'s Settings screen or with
`apadmin settings show`. It then prints your key's fingerprint, `FINGERPRINT`
below, and the request waits for the operator:

```bash
apadmin clients list
apadmin clients approve FINGERPRINT
```

If you gave the request a label, with `enroll --label`, `list` also prints the
`--shown-label` argument that `approve` then needs.

### Turn on "may deploy"

An enrolled key can spend, but it cannot deploy. Each node's operator turns that
on for your key, with `d` on `apadmin`'s Enrolled Clients screen or with:

```bash
apadmin clients deploy on FINGERPRINT
```

`apadmin` says what this allows and asks before it turns it on. Nothing you file
takes effect until the operator approves it. The operator can turn it off when
you are done, with `apadmin clients deploy off FINGERPRINT`. See
[apadmin clients](USER_COMMANDS.md#apadmin-clients) for what the key may then do.

A cosigner keeps its own list. Turning it on at the signer does nothing at the
cosigner.

### Keep the nodes unlocked

`deploy` can do nothing on a locked node, and a payment or a rekey waits for an
operator at `apadmin`. The simplest way is to leave `apadmin` open and unlocked
on each node while you work, and do the operator's part there: requests to enroll
and to sign appear by themselves, `c` lists the clients, and `a` the changes.

The `apadmin` commands in this guide do the same. Most of them take over from an
open `apadmin`, where `c` connects again, and the node locks when they end. To
keep it unlocked:

```bash
apadmin settings set lock_on_disconnect false
```

## 2. A mesh

Three accounts, `a`, `b` and `c`, pay each other and nobody else. If something
goes wrong they can move to a fourth account, `d`.

### Describe it

```text
deploy edit mesh.net
```

This opens an editor, in `apconsole`'s shell pane too. A new file starts with
the language's version. Type the rest:

```text
aplane network v1
network localnet
signer vault

account a, b, c : ed25519 anchor, guarded by falcon
account d       : falcon, unrestricted

a, b, c may send algo to each other
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
```

Under the text the editor says what is wrong, by line, and what is still
missing, until it says `The network is complete.`

| Key | Does |
|---|---|
| `ctrl+s` | Saves the file, finished or not |
| `ctrl+x` | Leaves. It asks first if there are changes to save |
| `ctrl+g` | Shows the statements a file can have |
| Arrows, `PgUp`, `PgDn` | Move by a character, a line or a page |
| `Home`, `End` | Go to the start or end of the line |
| `alt+←`, `alt+→` | Move by a word |
| `ctrl+Home`, `ctrl+End` | Go to the start or end of the file |
| `ctrl+w`, `ctrl+k` | Delete the word before the cursor, or the rest of the line |

There is no undo: to drop your changes, leave and answer `n`. The mouse does not
move the cursor. Tabs become spaces.

In `apconsole`, `F4` gives the pane the whole window, and `F1` goes to the signer
and `F2` back to the editor. You can also write the file with any other editor.

`ed25519 anchor, guarded by falcon` makes two keys for each account: an ordinary
key, the anchor, whose address people pay, and a guard, whose program holds the
rules. A rekey then hands the anchor to its guard. Accounts that name each other
need this, since the address of an account with rules of its own depends on
those rules.

Save, leave, and read back what the file means:

```text
deploy show mesh.net

Network localnet, signer vault

a: ed25519 anchor, guarded by falcon
  may pay only b and c                                       on chain, permanent
  sends algo to b and c, and nothing else                    signer policy, can be changed
  may be rekeyed only to d                                   on chain, permanent
  pays at most 0.01 ALGO in fees on a transaction            on chain, permanent
  makes no close-out, clawback or other type of transaction  on chain, permanent
...
```

The right-hand side says what holds each rule. `on chain, permanent` is in the
account's program: nobody can change it once the account exists.
`signer policy, can be changed` is held by the signer, whose operator can change
it.

### Apply it

```text
deploy apply mesh.net
```

`apply` prints the file and the plan, and asks `Apply this? [y/N]`. If you say
yes, it makes the seven keys and files their policies. The end of its output says
who acts next:

```text
Next
  vault's operator reviews CHANGE_ID in apadmin. Then run deploy apply again.
```

It then offers names for the new accounts, such as `mesh-a`. Say yes, and you can
type them wherever `apshell` takes an address.

The signer's operator reads the change, in `apadmin` or with these commands, and
approves it:

```bash
apadmin changes show CHANGE_ID
apadmin changes approve CHANGE_ID --sha256 CONTENT_SHA256
```

`show` ends with the exact line to approve with. Then run `apply` again. It goes
on from where the nodes stand, so you can run it as often as you like. When it
has nothing left to write it asks nothing.

### Check and back up

```text
deploy status mesh.net
```

The status now begins `PENDING ... 0 of 3 rekeys made`. It lists what each node
holds, for its operator to compare with `apadmin`, and ends with the steps that
only people can do.

The keys exist only on the signer. Its operator backs them up before the first
rekey ([USER_STORE_MGMT.md](USER_STORE_MGMT.md)):

```bash
apadmin backup create all
apadmin backup export BACKUP_NAME /mnt/usb
```

### Finish

**Until an account is rekeyed to its guard, its rules are not in force.**
`finish` makes the rekeys, over `apshell`'s own connection and network:

```text
connect
network localnet
deploy finish mesh.net
```

The accounts are still empty, so it says that each lacks ALGO, with the line that
sends it some:

```text
Fund those that lack ALGO from an account of yours, PAYER here:
    send 1 algo from PAYER to A_ADDRESS
```

Send no more than that before the rekeys. If the signer holds no account of yours
with ALGO, fund them from LocalNet's own, one that `algokit goal account list`
shows:

```bash
algokit goal clerk send -a 1000000 -f FUNDER_ADDRESS -t A_ADDRESS
```

Run `deploy finish mesh.net` again. For each account it says which key it goes to
and what will then bind it, and asks:

```text
Rekey vault.a? [y/N]:
```

Say yes, and the signer's operator approves the rekey in an open `apadmin`.
`finish` waits until the chain confirms it, then asks about the next. Any other
answer ends the run. So does a rekey that is refused or not confirmed. Run
`finish` again to go on: it reads the chain first, and skips what is done.

If the file covers several networks, `finish` then names the next one to go to
with `network`. The accounts need ALGO there too.

`deploy status mesh.net` now begins `CONVERGED ... 3 of 3 rekeys made`. In any
other `apshell` that spends from these accounts, type `rekey refresh`.

### Use it

```text
send 0.1 algo from mesh-a to mesh-b
```

The signer's operator approves the payment, unless the signer is set to approve
by itself. A payment to anyone else is refused:

```text
send 0.1 algo from mesh-a to SOMEONE_ELSE
```

### If you need the way out

`rekey mesh-a to mesh-d` hands `a` to `d`. From then on `d`'s key spends from
`a`, under `d`'s rules, and `a`'s own rules no longer apply.

The file allows this, so `deploy status` still begins `CONVERGED`, now with
`2 of 3 rekeys made, 1 recovered`. It lists `a` as `recovered`, with the `rekey`
that would bring it back, and `deploy finish` leaves `a` alone. `b` and `c` can
still pay `a`, since their programs name it for good: that money is then `d`'s
to spend.

## 3. A cosigned treasury

A treasury pays only a hot wallet. A second machine, the cosigner, must sign
each payment too, and it refuses any over 0.5 ALGO. Someone who takes over the
signer alone cannot pay from the treasury.

Do [the setup](#1-set-up) for `control` as well as `vault`, then connect the
cosigner to your `apshell`, which asks it for signatures when you spend:

```text
connect
endpoints add ssh://cosigner.example.com:1127 --alias control
```

### Describe it

Write this with `deploy edit treasury.net`:

```text
aplane network v1

network  localnet
signer   vault
cosigner control

account hot      : ed25519, unrestricted
account treasury : falcon, bounded

treasury may send algo to hot
treasury needs control for payments
control refuses over 0.5 algo from treasury
treasury may never be rekeyed
treasury fee at most 0.02 algo
```

```text
deploy show treasury.net
deploy plan treasury.net
```

Read `show` with care before you apply. `needs control for payments` and
`may never be rekeyed` are permanent. If the cosigner's key is lost, nothing can
move the treasury's money. To keep a way out, write
`treasury may be rekeyed only to cold` instead, where `cold` is an address you
have saved as an alias: that rekey needs no cosigner.

### Apply it, in three rounds

The treasury's program holds the cosigner's key, so it cannot be made before the
signer has that key. Each round ends with a change to review:

| Run | `deploy apply treasury.net` | Then |
|---|---|---|
| 1 | Makes the hot wallet, and a key on the cosigner for the treasury. Files that key's public half at the signer | The signer's operator approves it |
| 2 | Makes the treasury. Files a policy at each node | Each node's operator approves theirs |
| 3 | Finds everything in place, and writes nothing | |

For the cosigner's key, the signer's operator compares the Witness Key ID that
`apadmin changes show CHANGE_ID` prints with the one `apadmin inspect
FINGERPRINT` prints on the cosigner.

For the cosigner's policy, its operator should check the limit and the hot
wallet's address. That policy is the only thing that says how much the cosigner
signs for.

### Back up, fund and use it

`deploy finish treasury.net` says that the file asks for no rekey, since the
treasury's own program holds its rules, and `deploy status treasury.net` begins
`CONVERGED`. Have both operators back up their nodes, then send the treasury
2 ALGO:

```bash
algokit goal clerk send -a 2000000 -f FUNDER_ADDRESS -t TREASURY_ADDRESS
```

This goes through, signed by both nodes:

```text
send 0.5 algo from treasury-treasury to treasury-hot
```

The names are the file's and the account's. This is refused by the cosigner:

```text
send 0.6 algo from treasury-treasury to treasury-hot
```

The limit is for one payment. Several payments can add up to more.

### Change it later

Edit the file and run `deploy apply` again. What a policy holds can change, such
as the limit: the cosigner's operator reviews the new one. What a program holds
cannot. If you add a second recipient for the treasury, `plan` reports a
conflict and `apply` writes nothing. To get different permanent rules, describe a
new account under another name and move the money.

### A mesh that leaves only with the cosigner

The two can be combined. In the mesh, replace `may be rekeyed only to d` with:

```text
cosigner control
a, b, c may be rekeyed anywhere with control
```

Apply it, and make the rekeys to the guards with `deploy finish` as before. The
accounts then pay each other without the cosigner. The cosigner signs no rekey
until a line allows one:

```text
control allows a to be rekeyed to cold
```

Apply again, and only the cosigner's policy changes. Its operator sees exactly
what opens. To close the exit, remove the line and apply.

Once `a` has gone to `cold`, `status` shows it as `recovered`. Keep the line for
as long as `a` stays there: without it, `status` takes `a` for an account that
someone else rekeyed.

## 4. The language

### Statements

One statement a line, in any order after the first. `#` starts a comment, and a
list has commas between its names.

| Statement | Says |
|---|---|
| `aplane network v1` | The language's version. It comes first; `deploy edit` starts a new file with it |
| `network NAMES` | The networks the accounts are on: public ones, or ones in `apshell`'s `config.yaml`. `network *` is every network `apshell` uses. See [Several networks](#several-networks) |
| `signer NODE` | The signer that holds the keys, by its endpoint's name in `apshell` |
| `cosigner NODE` | A cosigner, by its endpoint's name in `apshell`. A file may have several |
| `account NAMES : KIND` | Accounts to make, and what each is made of |
| `NAMES may send ASSETS to WHO` | What they may send, to `each other`, `anyone`, or names. Several lines add up. With `on NETWORKS` at the end, a line is for those networks only |
| `NAMES may be rekeyed only to WHO` | The only addresses they can move to, at most 16 |
| `NAMES may never be rekeyed` | No way to change their key |
| `NAMES may be rekeyed anywhere with COSIGNER` | Any address, but only with the cosigner's signature, and it signs none until a line allows it |
| `NAMES fee at most N algo` | The most each pays in fees on a transaction. One by a Falcon key costs 0.002 ALGO or more, and one a cosigner signs too up to 0.004 |
| `NAMES needs COSIGNER for payments` | No payment or opt-in without the cosigner's signature too |
| `COSIGNER refuses over N ASSET from NAMES` | The most the cosigner signs for in one payment. It takes `on NETWORKS` at the end too |
| `COSIGNER allows NAMES to be rekeyed to NAMES` | Where the cosigner lets them move to |

| Kind | Is |
|---|---|
| `ed25519 anchor, guarded by falcon` | An ordinary account, rekeyed to a second key named `NAME-guard` whose program enforces the rules. Use it for accounts that name each other |
| `falcon, bounded` | An account whose own program enforces the rules, from the start |
| `falcon, unrestricted`, `ed25519, unrestricted` | A key no rule here limits: the signer's default policy decides |

Every anchor and bounded account needs a line on what it may send, one on
rekeying and one on fees. `deploy` names what is missing and guesses nothing.
What the lines do not allow is refused, close-outs and clawbacks included. An
account may opt in to the ASAs it sends or that the file has another send it.

### Names

A recipient or recovery address is an account of the file, an `apshell` alias, a
set such as `@suppliers`, or an address. An asset is `algo`, or an ASA by its ID,
name or unit name as `apshell` knows it.

`show` and `plan` list each alias and set with its addresses in full. Compare
them before you apply, since a program holds them for good. If an alias or a set
changes later, the file means something else: `plan` then reports a conflict
where a program would differ.

### Several networks

An account's address is the same on every network, and so is its program. One file
can cover several networks, and its rules and limits then hold on each:

```text
network mainnet, testnet, localnet
```

`network *` stands for every network `apshell` uses: those `networks_allowed` lists
in its `config.yaml`, or without that list, those under `networks`. `show` names
them. Each node must know them all.

To add a network later, name it in the `network` line, or in `config.yaml` where the
file says `*`, and apply again. That alone changes no account, and the operators
approve the new policies.

On a network the file does not cover, the signer signs nothing for a bounded
account, and a cosigner no payment. An `unrestricted` account follows its signer's default policy on every
network the signer knows. So does an anchor on a network where it is not rekeyed:
send it nothing there.

- **An asset has another ID on each network.** Name it as `apshell` knows it
  there, such as `usdc`, and each network gets its own. End the line with `on`
  when only some have it, or to give an ID:

  ```text
  treasury may send usdc to @suppliers on mainnet, testnet
  treasury may send 1234 to @suppliers on localnet
  ```

- **A limit follows the same rule**, and may differ by network:

  ```text
  control refuses over 100 usdc from treasury on mainnet
  control refuses over 5000 usdc from treasury on testnet
  ```

  What no line limits on a network has no limit there: `show` says which each is
  for.
- **An anchor is rekeyed on each network.** `finish` makes the rekeys of the
  network `apshell` is on, and says where others are left. A file with anchors
  names its networks, since `*` could add one where they are not rekeyed. It makes
  at most 20 rekeys, and an anchor counts once for each network.

### Cosigners

- **A listed address needs no cosigner.** An account that `needs` a cosigner for
  payments and `may be rekeyed only to d` moves to `d` with its own key alone.
- **Each account has a cosigner key of its own**, named after the signer and the
  account. Keep the signer's endpoint name once the accounts exist: under
  another, the file asks for new cosigner keys, which their programs do not hold.
- **An account's program holds one cosigner.**
- **A cosigner knows the assets it signs for.** For an ASA that is not built in,
  `plan` says that its operator adds it first, with `apadmin asa add`.
- **A cosigner allows a rekey on every network.** Where a line lets it sign one, its
  policy can't say on which network. The signer still refuses it on a network the
  file does not cover.
- **Back up the cosigner.** `show` names the accounts that can move nothing
  without it.

## 5. When something stops you

| `deploy` says | Do this |
|---|---|
| No host key is pinned, or the key is not enrolled | Type the `enroll` it names, and have the operator approve it |
| The node's operator turns on "may deploy" | [Turn on "may deploy"](#turn-on-may-deploy), on each node it lists |
| The host key is not the one pinned | Ask the operator for the node's host key. Only if it did change, remove the old line from the `known_hosts` file it names, and `enroll` again |
| The node is locked | Its operator unlocks it in `apadmin` |
| A change was rejected | `apply` files it again when you run it again. Ask the operator why first, or change the file |
| An open change the file does not ask for | It may come from another file. If it does not, its operator rejects it |
| A conflict | A key with that name exists and is not what the file describes. Use another name, or put the file back |
| `finish` can't make the rekeys yet | Type what it names: `connect`, `disconnect` or `network` |
| An account answers to a key the file does not name | Someone rekeyed it. Find out why first. `finish` leaves it alone, and `status` says how to rekey it by hand |
| A rekey was not confirmed | Run `finish` again. It reads the chain first, and skips a rekey that went through |
| The file changed after it was shown | Nothing was written. Run `apply` again and read the new plan |

Keep the `.net` file. It holds no secret, and `deploy status` on it shows at any
time whether the nodes still match it.

See also [USER_COMMANDS.md](USER_COMMANDS.md#deploy) for the command reference,
[USER_POLICY.md](USER_POLICY.md) for policies, and
[ARCH_SHELL.md](ARCH_SHELL.md#deployments-deploy) for how `deploy` works.
