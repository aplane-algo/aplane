# Building networks with apdeploy

`apdeploy` builds signer and cosigner nodes from a deployment file: one YAML
file that says which keys, cosigner references, assets and policies each node
should hold. For accounts on one signer, cosigned or not, it can write that file from
[a short description](#2-describe-a-network). This guide is for a person who works with `apdeploy` at a
terminal, without an assistant. It sets up the tools, then builds two networks
on LocalNet. [USER_APDEPLOY_MCP_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md) is the
reference for every field, status and code; it is written to an assistant, but
it is the same tool. `apdeploy` is experimental.

`apdeploy` works at each node in the agent role. An agent is a delegate acting
for the node's operator. Its authority is delegated and bounded: it reads
public inventory, generates keys under the agent rules and files changes.
Every change it files waits for the operator's review, unless the operator
sets the node to take an agent's changes directly. It never signs or
administers. A person or a program may hold the role.

Three kinds of people take part. One person may be all of them.

| Who | Does |
|---|---|
| You, with `apdeploy` | Write the files, plan, apply, read the status |
| A node's operator, with `apadmin` | Enrolls your agent key, reviews your changes, approves signings |
| An account's holder, with `apshell` | Funds, rekeys and spends |

Placeholders are in capitals, such as `TREASURY_ADDRESS` or `CHANGE_ID`.
Replace each with the value the tools print.

## 1. Setup

### Install

`apdeploy` and `apshell` come with every client install, and `apadmin` and
`appolicy` with every signer install. See [USER_INSTALL.md](USER_INSTALL.md).
The walkthroughs use two running nodes: a signer and a cosigner. On LocalNet,
configure them and `apshell` as
[USER_QUICKSTART_LOCALNET.md](USER_QUICKSTART_LOCALNET.md) says.

`apadmin` runs on the node's own machine, with `APSIGNER_DATA` set to its data
directory. It asks for the store passphrase.

### The agent's key

```bash
apdeploy init
```

`apdeploy` uses the same data directory as `apshell`: the one in
`APCLIENT_DATA`, which the installer's `apenv.sh` sets, or the one you give
with `-d`. `init` makes the agent's SSH key in its `apdeploy` directory and
prints its fingerprint. That key is your credential at every node, apart from
the key `apshell` connects with. Keep the directory to yourself.

### Nodes

A node is one of `apshell`'s endpoints: the two tools share the list. In
`apshell`, add each node under a name of your choosing:

```text
endpoints create --alias finance-signer --role signer --endpoint ssh://signer.example.com:1127
endpoints create --alias finance-cosigner --role cosigner --endpoint ssh://cosigner.example.com:1127
```

`signer` is the one `apshell` connects to by default. Give any other signer,
such as one that holds a recovery key, the role `other-signer`. Skip a node
that `endpoints list` already shows, and use its name there.

### Enrollment

```bash
apdeploy enroll finance-signer
apdeploy enroll finance-cosigner
```

For a node neither tool has trusted before, `enroll` first shows the node's host
key. Answer `y` only when it is the same as the one the operator reads on the
node's machine, on apadmin's Settings screen (`SSH host key`) or in the
`ssh_host_key` line of:

```bash
apadmin settings show
```

`apdeploy` pins the key, and neither tool then trusts another. If a node's host
key changes, check with its operator, remove the old line from
`.ssh/known_hosts` in the data directory, and run `enroll` again.

Each `enroll` prints `pending` and the agent's fingerprint, and returns: the
request waits at the node for its operator, who lists it:

```bash
apadmin clients list
```

The operator compares the whole fingerprint with the one `init` printed, and
reads what approving gives the agent: on a new node, no key. `list` prints the
arguments to approve with:

```bash
apadmin clients approve AGENT_FINGERPRINT --role agent --shown-label='LABEL' --delegation-digest DIGEST
```

### Status, review and direct

```bash
apdeploy nodes
```

```text
NODE              STATUS  NODE ROLE  STATE     AGENT ROLE  CHANGES
finance-cosigner  ok      cosigner   unlocked  agent       review
finance-signer    ok      signer     unlocked  agent       review
```

`CHANGES` says how your changes take effect on the node:

- `review`, the default: each change waits until the operator approves it in
  `apadmin`. Keys you generate exist at once.
- `direct`: the node applies a change as soon as you file it, with nobody's
  review. The operator sets this in `apadmin`'s Settings screen, or with
  `apadmin settings set agent_changes direct`, which asks on the terminal
  first.

Keep a cosigner on `review`. Its policy is the only thing that stops what it
signs, so a second person should read every change to it.

### Reading a node

These read a node and change nothing; `--json` prints what the assistant's
tool of the same name answers:

```bash
apdeploy keytypes finance-signer          # what it can generate, and the parameters
apdeploy keys finance-signer              # what it holds, and who generated each
apdeploy references finance-signer        # the cosigner keys its accounts can embed
apdeploy change list finance-signer       # your changes, open and lately ended
apdeploy policy context finance-signer    # its networks and ASA set
apdeploy policy template finance-signer   # its default policy, to start from
```

### Signing approvals

A signer asks its operator to approve each transaction that its policy does not
reject, on `apadmin`'s screen, or in `apapprover`, which shows the request in a
terminal and takes the answer there. If the operator turns on User Auto-Approve,
in the Settings screen or with `apadmin settings set user_auto_approve true`,
the signer signs such transactions without asking. That
covers every key on the node, keys that follow the node default included. The
walkthroughs work either way; the run that proved them had it on. A cosigner
never asks: it signs what its policy allows and refuses the rest.

## 2. Describe a network

For accounts on one signer, with or without a cosigner, write what each may do
and let `apdeploy` make the deployment and its policies. The
description is a text file whose name ends in `.net`:

```text
aplane network v1

network mainnet
signer  finance-signer

account a, b, c : ed25519 anchor, guarded by falcon
account d       : falcon, unrestricted

a, b, c may send algo, usdc to each other
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
```

```bash
apdeploy show mesh.net
apdeploy plan mesh.net
apdeploy apply mesh.net
apdeploy status mesh.net
```

`show` says what the file means, account by account, and what holds each rule:
the account's program, on chain and for good, or the signer's or a cosigner's
policy, which its operator can change. It reads no node. `plan`, `apply` and `status` work on the
file as they do on a deployment file, which the rest of this guide uses.

### Write it at a prompt

```bash
apdeploy edit mesh.net
```

opens a prompt that takes the same statements one at a time, for a new file or
one you have. Tab shows what may come next: the words of the language, your
accounts, and `apshell`'s signers, cosigners, aliases, sets and assets.

```text
mesh> a, b, c may <Tab>
may send                may be rekeyed only to  may never be rekeyed

mesh> a, b, c may be rekeyed only to d

a, b, c: ed25519 anchor, guarded by falcon
  may be rekeyed only to d  on chain, permanent

d: falcon, unrestricted
  a, b and c may be rekeyed to it, and then follow its rules, not their own

Still needed for a, b, c: a fee limit
```

A line that is right is written to the file at once, and one that is wrong is
not. `list` numbers the lines and `remove N` takes one out, to give it again
another way. `show`, `plan` and `apply` are the commands above for this file;
`apply` shows the plan and asks first, and nothing else at the prompt reaches a
node. A yes is to the plan shown: if the file or an alias it uses changes
meanwhile, nothing is applied. Declare an account before you name it.

### Statements

One statement a line, in any order after the first. `#` starts a comment, and a
list has commas between its names.

| Statement | Says |
|---|---|
| `aplane network v1` | The language's version. It comes first |
| `network NAME` | The network the accounts are on: a public one, or one in `apshell`'s `config.yaml` |
| `signer NODE` | The signer that holds the keys, by its endpoint's name in `apshell` |
| `account NAMES : KIND` | Accounts to make, and what each is made of |
| `NAMES may send ASSETS to WHO` | What they may send, to `each other`, `anyone`, or names. Several lines add up |
| `NAMES may be rekeyed only to WHO` | The only addresses they can move to, at most 16 |
| `NAMES may never be rekeyed` | No way to change their key |
| `NAMES fee at most N algo` | The most each pays in fees on a transaction. One by a Falcon key costs 0.002 ALGO or more, and one a cosigner signs too up to 0.004 |
| `cosigner NODE` | A cosigner, by its endpoint's name in `apshell`. A file may have several |
| `NAMES needs COSIGNER for payments` | No payment or opt-in without the cosigner's signature too |
| `COSIGNER refuses over N ASSET from NAMES` | The most the cosigner signs for in one payment. Several payments can add up to more |
| `NAMES may be rekeyed anywhere with COSIGNER` | Any address, but only with the cosigner's signature, and it signs none until a line allows it |
| `COSIGNER allows NAMES to be rekeyed to NAMES` | Where the cosigner lets them move to |

| Kind | Is |
|---|---|
| `ed25519 anchor, guarded by falcon` | An ordinary account, rekeyed to a second key named `NAME-guard` whose program enforces the rules. Use it for accounts that name each other |
| `falcon, bounded` | An account whose own program enforces the rules, from the start |
| `falcon, unrestricted`, `ed25519, unrestricted` | A key no rule here limits: the signer's default policy decides |

Every anchor and bounded account needs a line on what it may send, one on
rekeying and one on fees: `apdeploy` names what is missing and guesses nothing.
What the lines do not allow is refused, close-outs and clawbacks included. An
account may opt in to the ASAs it sends or that the file has another send it.

### Cosigners

A treasury that pays one account, each payment signed by the cosigner too and
none of them over 0.5 ALGO, is walkthrough 1 below:

```text
aplane network v1
network  mainnet
signer   finance-signer
cosigner finance-cosigner

account hot      : ed25519, unrestricted
account treasury : falcon, bounded

treasury may send algo to hot
treasury needs finance-cosigner for payments
finance-cosigner refuses over 0.5 algo from treasury
treasury may never be rekeyed
treasury fee at most 0.02 algo
```

Accounts that pay each other freely and leave only with the cosigner are
walkthrough 2. In place of `may be rekeyed only to`, their file has:

```text
a, b, c may be rekeyed anywhere with finance-cosigner
```

To open one exit, add a line and apply again; only the cosigner's policy
changes. To close it, take the line out and apply:

```text
finance-cosigner allows a to be rekeyed to cold
```

- **A listed address needs no cosigner.** An account that `needs` a cosigner
  for payments and `may be rekeyed only to d` moves to `d` with its own key
  alone, and then follows `d`'s rules.
- **The program holds the signature, the policy the rest.** That a cosigner
  must sign is on chain for good. How much it signs for and where it lets an
  account go is its policy, which its operator can change.
- **Each account has a cosigner key of its own**, named after the signer and the
  account, so a change for one touches no other. The signer's operator approves
  one reference for each. Keep the signer's endpoint name once the accounts
  exist: under another, the file asks for new cosigner keys, which their
  programs do not hold.
- **Back up the cosigner.** `show` names the accounts that can move nothing
  without it, and those that could only go on paying each other.

An account's program holds one cosigner. The nodes need your agent key as any
node does ([Enrollment](#enrollment)), and the client that spends enrolls at
both: see [The client](#the-client).

### Names

A recipient or recovery address is an account of the file, an `apshell` alias,
an `apshell` set such as `@suppliers`, or an address. An asset is `algo`, or an
ASA by its ID, name or unit name as `apshell` knows it. `show` and `plan` list
each alias and set with its addresses in full. Compare them before you
apply: a program holds its recipients and recovery addresses for good. If an
alias or a set changes later, the file means something else: `plan` reports a
conflict where a program would differ, and `apply` files a new policy where
only the policy does.

### Names for the new accounts

Once `apply` has made the accounts, it offers to save each as an `apshell`
alias after the file and the account: `mesh-a` for `a` of `mesh.net`. Answer `y`
and `send 1 algo from mesh-a to mesh-b` works in `apshell`. It replaces no
alias, skips an account that has one, and asks only at a terminal.

### Going further by hand

```bash
apdeploy export mesh.net mesh/
```

writes the `deployment.yaml` and policy files the description stands for, and
replaces no file. Go on from them for what the language does not say, such as
amounts the signer reviews or refuses, or accounts on several signers.

## 3. Walkthrough 1: a cosigned treasury

A treasury account on the signer may pay only a hot wallet, an ordinary
account on the same signer. Every treasury payment needs the cosigner's
signature too, and the cosigner refuses more than 0.5 ALGO.

### Files

Make a directory for the deployment. Paths in the file are relative to it.

File `treasury/deployment.yaml`:

```yaml
schema: aplane.deployment.v1
nodes:
  vault:   {endpoint: finance-signer, role: signer}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  control.treasury-witness: {key_type: aplane.witness-falcon1024.v1, policy: policies/witness.json}
  vault.hot: {key_type: native.ed25519, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters:
      spend_effects: pay
      recipients: ["@vault.hot"]
      rekey_authority: refused
      cosigner: "@control.treasury-witness"
    policy: policies/treasury.json
references:
  - {node: vault, name: treasury-witness, witness: "@control.treasury-witness"}
```

- `vault` and `control` are this file's names for the nodes `finance-signer`
  and `finance-cosigner`.
- `@vault.hot` stands for the hot wallet's address, which nobody knows until
  the key exists.
- The treasury's parameters are fixed for good when the key is made: it pays
  only the hot wallet, can never be rekeyed, and needs the cosigner's key.
- The reference brings the cosigner's public key to the signer, which needs it
  to make the treasury. You never copy a key file.
- The hot wallet follows the signer's default policy (`inherit`).

File `treasury/policies/treasury.json`, the signer's policy for the treasury:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "@vault.treasury",
  "rekeys": "reject_all_rekeys",
  "reject_close_remainder": true,
  "reject_asset_close": true,
  "reject_clawback": true,
  "always_review_warnings": true,
  "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "on_no_route": "reject",
    "close_on_no_route": "reject",
    "clawback_on_no_route": "reject",
    "routes": [
      {"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"]}
    ]
  }
}
```

File `treasury/policies/witness.json`, the cosigner's policy for its key:

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "@control.treasury-witness",
  "reject_close_remainder": true,
  "reject_asset_close": true,
  "reject_clawback": true,
  "reject_rekey": true,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "routes": [
      {"id": "treasury-to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"],
       "limits": {"localnet": {"algo": {"reject_above": "500000"}}}}
    ]
  }
}
```

Amounts are strings of microAlgos: `500000` is 0.5 ALGO. On another network,
write its name where these files say `localnet`.

### Check

`appolicy` reads documents whose keys and addresses are real, so it cannot
read these files while they say `@vault.treasury`. `apdeploy policy` checks,
explains and tries them offline, as the deployment file names them, each
`@node.label` standing for its key:

```bash
cd treasury
apdeploy policy check deployment.yaml policies/witness.json
apdeploy policy explain deployment.yaml policies/witness.json
apdeploy policy try deployment.yaml policies/witness.json --from @vault.treasury --to @vault.hot --amount 500001 --network localnet
```

`check` knows only the built-in networks and assets, so it warns that
`localnet` is not one it knows: the node maps it. The try `rejects` the
payment, citing `reject_above`. `apdeploy plan` then checks the documents
as each node would, with stand-ins for keys that do not exist yet:

```bash
apdeploy plan deployment.yaml
```

It writes nothing. It lists each operation: keys to create, the reference and
the policies to propose, and what waits on what. An error in a document blocks
its operation, with the problem under it. After the apply, `appolicy` tries
the documents as the node holds them (below).

### Apply, and the operators' reviews

```bash
apdeploy apply deployment.yaml
```

The first apply creates the witness and the hot wallet, and files the
reference as a change. Its `Next` section says who acts: here, the signer's
operator reviews the change it names, `CHANGE_ID`, and then you apply again.

The operator reads the change and approves it with the line `show` prints:

```bash
apadmin changes list
apadmin changes show CHANGE_ID
apadmin changes approve CHANGE_ID --sha256 CONTENT_SHA256
```

For the reference, `show` prints the Witness Key ID; the signer's operator
compares it with the one `apadmin inspect` prints on the cosigner. For a
policy, it prints what each document tightens or loosens: a route it adds or
removes with its networks, sources, assets, destinations and limits, and each
setting it changes as before → after.

Run `apply` again after each round. The second creates the treasury and files
both policies; after their approval, a third says that the deployment is in
place.

### Status

```bash
apdeploy status deployment.yaml
```

It reads the nodes again and starts with `CONVERGED`. Its handoff lists, for
each node, the host key, each key's selector, program and policy digest. Its
human steps follow:

- **Inspect.** Each operator compares the handoff with
  `apadmin inspect AGENT_FINGERPRINT`.
- **Back up.** Each operator runs `apadmin backup create all`, then
  `apadmin backup export BACKUP_NAME DIRECTORY`
  ([USER_STORE_MGMT.md](USER_STORE_MGMT.md)). The keys exist only on the nodes.
- **Spender.** The commands that enroll the client at each node, at the
  addresses `apdeploy` uses for them: below.
- **Test**: below.

### Try the cosigner's document

Anyone with an export of the cosigner's policies can try them with `appolicy`.
The cosigner's operator exports them:

```bash
apadmin policy export --all cosigner-policies
```

Then try a payment of 0.5 ALGO and one of 0.500001 ALGO:

```bash
appolicy try cosigner-policies/WITNESS_KEY_ID.json --from TREASURY_ADDRESS --to HOT_ADDRESS --amount 500000 --network localnet
appolicy try cosigner-policies/WITNESS_KEY_ID.json --from TREASURY_ADDRESS --to HOT_ADDRESS --amount 500001 --network localnet
```

The first `permits the supplied transaction`; the second `rejects` it, citing
`reject_above`.

### The client

The client is the `apshell` that spends. It needs the signer's address, and
enrollment at both nodes. The status's `Spender` step gives these commands,
at the addresses `apdeploy` uses: if the client reaches a node at another
address, use that one. In the `apshell` whose directory `apdeploy` uses, the
endpoints and their trusted host keys are there already, so ask the signer to
enroll the client:

```text
enroll --label treasury-client
```

An `apshell` with a directory of its own, on another machine perhaps, needs the
signer's endpoint first:

```text
endpoints create --alias finance-signer --role signer --endpoint ssh://signer.example.com:1127
```

That `apshell` asks whether to trust the node's host key: compare it as for
`apdeploy`.
A script has nobody to ask, so it trusts only a host key it is given:
`apshell -script FILE -trust-host-key SIGNER_HOST_KEY -trust-host-key COSIGNER_HOST_KEY`,
each fingerprint as its operator read it with `ssh-keygen -lf`. Any listed key
is accepted for any host the script contacts, so list only these two.
`enroll` prints the client's fingerprint and returns. The signer's operator
approves it:

```bash
apadmin clients list
apadmin clients approve CLIENT_FINGERPRINT --shown-label='treasury-client'
```

Then, in `apshell`, connect and set the cosigner up by its address, with the
name its endpoint has if there is one:

```text
connect
endpoints add ssh://cosigner.example.com:1127 --alias finance-cosigner
```

`endpoints add` shows the connection it will make and asks to go on, then
asks you to trust the cosigner's host key if it is not trusted yet, requests
enrollment there, and returns, saying that setup waits for the cosigner's
operator. They approve it the same way; then run the same `endpoints add` again. It ends with:

```text
Connection finance-cosigner ready.
1 cosigner key(s) advertised.
Cosigner routes available for 1 of 1 accounts on the connected signer.
```

The client is given no cosigner key file: it asks the cosigner for the key
when it signs.

### Fund and pay

Send the treasury 2 ALGO from any wallet. On LocalNet, from an account of the
LocalNet wallet that `algokit goal account list` shows:

```bash
algokit goal clerk send -a 2000000 -f FUNDER_ADDRESS -t TREASURY_ADDRESS
```

In `apshell`, a payment within the limit goes through:

```text
send 0.5 algo from TREASURY_ADDRESS to HOT_ADDRESS
```

One above it is refused by the cosigner:

```text
send 0.6 algo from TREASURY_ADDRESS to HOT_ADDRESS
```

```text
... signer error (403): cosigner policy rejected request: txn 1:
[transfer_policy:treasury-to-hot:reject_above] transfer routing amount 0.6 ALGO
exceeds reject threshold 0.5 ALGO on localnet
```

## 4. Walkthrough 2: a mesh with a cosigner-gated exit

Three accounts on the signer, `a`, `b` and `c`, may pay only each other, and
those payments need no cosigner. An account leaves only by a rekey to an
address chosen when the time comes, which the cosigner must sign too. The
cosigner signs none until its operator approves one.

### Anchor accounts

Each account's program has to name the other two as recipients. A program's
address is derived from its contents, so two programs cannot name each other:
the deployment is refused as a `cycle`. Anchor accounts solve this. Each
account is an ordinary key, the *anchor*, whose address never changes. Each
anchor gets a *guard*: a key whose program names the other anchors, never the
other guards. Then each anchor is rekeyed to its guard. Its address stays the
same, and its guard decides what it can do.

Until those rekeys are made, nothing restricts the anchors.

### Files

File `mesh/deployment.yaml`:

```yaml
schema: aplane.deployment.v1
nodes:
  vault:   {endpoint: finance-signer, role: signer}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  control.exits: {key_type: aplane.witness-falcon1024.v1, policy: policies/exits.json}
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.c: {key_type: native.ed25519, policy: inherit}
  vault.a-guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: pay, recipients: ["@vault.b", "@vault.c"], rekey_authority: spending_key, cosigner: "@control.exits", cosigner_scope: rekey_only}
    policy: policies/a-guard.json
  vault.b-guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: pay, recipients: ["@vault.a", "@vault.c"], rekey_authority: spending_key, cosigner: "@control.exits", cosigner_scope: rekey_only}
    policy: policies/b-guard.json
  vault.c-guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: pay, recipients: ["@vault.a", "@vault.b"], rekey_authority: spending_key, cosigner: "@control.exits", cosigner_scope: rekey_only}
    policy: policies/c-guard.json
references:
  - {node: vault, name: exits, witness: "@control.exits"}
rekeys:
  - {network: localnet, account: "@vault.a", to: "@vault.a-guard"}
  - {network: localnet, account: "@vault.b", to: "@vault.b-guard"}
  - {network: localnet, account: "@vault.c", to: "@vault.c-guard"}
```

Each guard's program:

- pays only the other two anchors (`recipients`);
- may be rekeyed by its spending key to any address, but only with the
  cosigner's signature (`rekey_authority: spending_key` with a cosigner);
- asks the cosigner for rekeys only, not payments (`cosigner_scope:
  rekey_only`).

The table in
[ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md#purpose-and-authority) lists these
combinations. The `rekeys` list says which accounts are to answer to which
guard. A person makes each rekey; `apdeploy` never does.

File `mesh/policies/a-guard.json`:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "@vault.a-guard",
  "rekeys": "allow_rekeys",
  "reject_close_remainder": true, "reject_asset_close": true, "reject_clawback": true,
  "always_review_warnings": true, "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "on_no_route": "reject", "close_on_no_route": "reject", "clawback_on_no_route": "reject",
    "routes": [
      {"id": "mesh", "networks": ["localnet"], "sources": ["@vault.a"], "assets": ["algo"], "destinations": ["@vault.b", "@vault.c", "self"]}
    ]
  }
}
```

File `mesh/policies/b-guard.json`:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "@vault.b-guard",
  "rekeys": "allow_rekeys",
  "reject_close_remainder": true, "reject_asset_close": true, "reject_clawback": true,
  "always_review_warnings": true, "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "on_no_route": "reject", "close_on_no_route": "reject", "clawback_on_no_route": "reject",
    "routes": [
      {"id": "mesh", "networks": ["localnet"], "sources": ["@vault.b"], "assets": ["algo"], "destinations": ["@vault.a", "@vault.c", "self"]}
    ]
  }
}
```

File `mesh/policies/c-guard.json`:

```json
{
  "format": "aplane.policy.v1",
  "role": "signer",
  "key": "@vault.c-guard",
  "rekeys": "allow_rekeys",
  "reject_close_remainder": true, "reject_asset_close": true, "reject_clawback": true,
  "always_review_warnings": true, "auto_approve_self_noop_transfer": false,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "on_no_route": "reject", "close_on_no_route": "reject", "clawback_on_no_route": "reject",
    "routes": [
      {"id": "mesh", "networks": ["localnet"], "sources": ["@vault.c"], "assets": ["algo"], "destinations": ["@vault.a", "@vault.b", "self"]}
    ]
  }
}
```

- The sender is the anchor, so `sources` names the anchor, not the guard.
- **The `self` route.** A rekey is a payment of 0 ALGO from the account to
  itself. Without a route to `self`, the signer refuses every rekey, the exit
  included.
- **`rekeys: allow_rekeys`.** The default, `reject_foreign_rekey`, refuses a
  rekey to an address this signer does not hold. The exit goes to such an
  address, so the guard's policy must let it through. The cosigner decides.

File `mesh/policies/exits.json`, the cosigner's policy at rest:

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "@control.exits",
  "reject_close_remainder": true,
  "reject_asset_close": true,
  "reject_clawback": true,
  "reject_rekey": true,
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "routes": [
      {"id": "handover", "networks": ["localnet"], "sources": ["@vault.a", "@vault.b", "@vault.c"], "assets": ["algo"], "destinations": ["self"]}
    ]
  }
}
```

`reject_rekey: true` refuses every rekey, so no account can leave. The route
to `self` lets a rekey through once a rule allows it.

### Plan, apply, and the operators' reviews

As in walkthrough 1:

```bash
cd mesh
apdeploy plan deployment.yaml
apdeploy apply deployment.yaml
```

Then the operators approve what `Next` names, and you apply again, until the
status lists only the rekeys:

```bash
apdeploy status deployment.yaml
```

It starts with `PENDING ... 0 of 3 rekeys made`, and its human steps say, for
each anchor, how much to fund it with and the commands that rekey it:

```text
 4  Fund        Send 1 ALGO to A_ADDRESS on localnet (genesis ...)
 ...
 7  Rekey       A_ADDRESS on localnet (genesis ...) to A_GUARD_ADDRESS (vault.a-guard)
    First       In an apshell connected to vault, check that its keys command lists A_ADDRESS and A_GUARD_ADDRESS.
    ...
    Then, in that apshell:
        network localnet
        rekey A_ADDRESS to A_GUARD_ADDRESS
```

### Fund and rekey

The client from walkthrough 1 is enrolled at both nodes already; otherwise set
one up as it says. Fund each anchor as the steps say, then type each step's
commands into `apshell`:

```text
keys
network localnet
rekey A_ADDRESS to A_GUARD_ADDRESS
rekey B_ADDRESS to B_GUARD_ADDRESS
rekey C_ADDRESS to C_GUARD_ADDRESS
```

`apdeploy status` then reports `CONVERGED ... 3 of 3 rekeys made`.

### Pay within the mesh

```text
send 0.1 algo from A_ADDRESS to B_ADDRESS
send 0.1 algo from B_ADDRESS to C_ADDRESS
```

These go through, and the cosigner is not asked: they confirm with the
cosigner locked. A payment to any other address is refused:

```text
send 0.1 algo from A_ADDRESS to OTHER_ADDRESS
```

```text
... policy engine rejected request: txn 1: [transfer_policy:route_miss]
```

Each guard's program lists only the other two anchors, as the status's
handoff shows, so the chain would refuse such a payment whatever a policy
said.

### Open one exit

The holder of `a` wants it handed to a key of their own, `EXIT_ADDRESS`. Until
the cosigner's policy allows it, the rekey is refused:

```text
rekey A_ADDRESS to EXIT_ADDRESS
```

```text
... cosigner policy rejected request: txn 1: [cosigner_policy:reject_rekey]
rekey transactions are rejected by cosigner policy
```

To open the exit for this one account and this one address, change
`policies/exits.json` to:

File `mesh/policies/exits.json` (open):

```json
{
  "format": "aplane.policy.v1",
  "role": "cosigner",
  "key": "@control.exits",
  "reject_close_remainder": true,
  "reject_asset_close": true,
  "reject_clawback": true,
  "reject_rekey": false,
  "rekey_policy": {
    "allowed": [
      {"sender": "@vault.a", "targets": ["EXIT_ADDRESS"]}
    ]
  },
  "max_fee_microalgos": "20000",
  "transaction_types": {"*": "reject", "pay": "allow"},
  "transfer_policy": {
    "routes": [
      {"id": "handover", "networks": ["localnet"], "sources": ["@vault.a", "@vault.b", "@vault.c"], "assets": ["algo"], "destinations": ["self"]}
    ]
  }
}
```

Apply it. The cosigner's operator sees exactly what opens, and approves:

```bash
apdeploy apply deployment.yaml
```

```text
  loosened   /reject_rekey: true → false
  loosened   /rekey_policy/allowed: added A_ADDRESS → EXIT_ADDRESS
```

Now the same command in `apshell` goes through, signed by `a`'s guard and the
cosigner:

```text
rekey A_ADDRESS to EXIT_ADDRESS
```

Any other rekey is still refused, of another account or to another address:
`... is not allowed by cosigner rekey_policy`. The holder spends from `a` with
the key of `EXIT_ADDRESS`, in their own wallet.

### Close it again

Put back the policy at rest, the first `mesh/policies/exits.json` above, and
apply. Once the cosigner's operator approves, every rekey is refused again:

```text
  tightened  /reject_rekey: false → true
  tightened  /rekey_policy/allowed: removed A_ADDRESS → EXIT_ADDRESS
```

## 5. After an exit

`apdeploy status` now says `PENDING ... 2 of 3 rekeys made`, and lists
steps to fund `a` and rekey it to its guard. Do not follow them, as both
steps say: that rekey would undo the exit, and it can only be signed by whoever holds
`EXIT_ADDRESS`'s key. The status cannot tell an exit that was meant from a
takeover, so its warnings say what to do if it was meant:

```text
Warnings
  rekey:localnet/@vault.a  rekey_from_other_address  @vault.a answers to EXIT_ADDRESS, neither its own key nor vault.a-guard: whoever holds that key signs the rekey. If the account left on purpose, leave it as it is, and take its rekey out of a deployment file written by hand
  rekey:localnet/@vault.a  still_payable             @vault.a is still named by the programs of vault.b-guard, vault.c-guard and the policies in policies/b-guard.json, policies/c-guard.json, so accounts can still pay it, and whoever holds EXIT_ADDRESS's key then has the money. A program cannot change. If the account left on purpose, take it out of those policies if they are written by hand.
```

Take the account's rekey out of the deployment file:

```yaml
rekeys:
  - {network: localnet, account: "@vault.b", to: "@vault.b-guard"}
  - {network: localnet, account: "@vault.c", to: "@vault.c-guard"}
```

The file then says what you want: `a` no longer answers to `a-guard`. The
status is `CONVERGED` again, and lists no step that would undo the exit. Keep
the keys `vault.a` and `vault.a-guard` in the file: the other guards'
parameters name `@vault.a`, and both keys stay on the node either way.

With the rekey gone the status no longer reads `a`, and gives the second
warning no more, but it still holds: the other guards' programs list `a`'s
address, so `b` and `c` can still pay it. A program cannot change, but the
policies can. Remove `"@vault.a"` from the `destinations` of `b-guard.json`
and `c-guard.json`, and apply:

```json
      {"id": "mesh", "networks": ["localnet"], "sources": ["@vault.b"], "assets": ["algo"], "destinations": ["@vault.c", "self"]}
```

```json
      {"id": "mesh", "networks": ["localnet"], "sources": ["@vault.c"], "assets": ["algo"], "destinations": ["@vault.b", "self"]}
```

After the operator's approval the signer refuses those payments
(`route_miss`).

## 6. What apdeploy never does

`apdeploy` never signs or sends a transaction, never funds or rekeys an
account, and never deletes a key. It never approves its own changes, and it is
no admin: it reaches a node only over SSH with its agent key. People do the
rest, as the status says.

While a node enrolls the agent, it can propose policies for the keys it made.
When the work is over, each operator revokes it:

```bash
apadmin clients revoke AGENT_FINGERPRINT
```

## 7. Read the status in your own terminal

Before anyone funds or rekeys an account, run `apdeploy status` in
your own terminal and follow what it prints. It reads the nodes and the chain
again. A copy, in a chat, a message, an assistant's answer or an old
terminal, is only as good as whoever passed it on. Some rekeys cannot be
undone.

## 8. Talking to a model

`apdeploy chat` lets you say in your own words what the accounts should do. A
model writes the [network file](#2-describe-a-network) for you, in a workspace,
and applies it once you agree. It has the tools `apdeploy --mcp` serves and acts
with the agent's authority. It never signs, and it cannot run any plugin's
commands. The operators still approve what it files, in `apadmin`, as in the
walkthroughs.

**You see the file before it is applied.** A network file the model writes is
printed whole, beside the call that wrote it. When the model asks to apply one,
`apdeploy` stops it and shows you:

1. the file as it is on disk, every line of it with its number;
2. what it means, account by account, as `apdeploy show` says;
3. the plan, as `apdeploy plan` prints it.

The question opens at the file's first line. PgDn shows the rest.

None of that is the model's account of the file: `apdeploy` reads it and works it
out itself. It goes on only at your `y`. With a no, nothing is written and the
model is told so, and you can say what to change. If the file, an alias it uses
or a node's endpoint changes while you read, nothing is applied either. A
deployment written by hand is shown the same way, with every policy file it names
and what each says.

It asks again at each apply that has something to write, so twice or more where
operators review changes, and before anything else the model would write on a
node: a key or a change outside any file, or withdrawing a change. Once accounts
exist, it asks whether to save their names in `apshell`, as `apdeploy apply`
does, once for each.

The model runs in a model provider plugin from the data directory you share
with apshell, such as [ZeroSignal](USER_ZEROSIGNAL.md). Enable it there, and
fund it from apshell if it has a payer. Then:

```bash
apdeploy chat --workspace ~/finance
```

When several model provider plugins are enabled, the chat
uses the first in `plugins.yaml` and says which it passes over.

Before your first message leaves the machine, the chat shows what you agree
to: the provider, its model and whether it requires TEE attestation, the
payer and its limits, what the payer holds as the provider last read it
(or unknown, which stops nothing), the workspace, and each node with its
role.
Everything the model reads goes to the provider. That is what you type, the
workspace's files, `apshell`'s aliases and sets with their addresses, and each
node's inventory, policies and status. The chat asks again when the provider's settings or the nodes change. In the
window, wait a moment, press `y` or `n`, then Enter once the status line
shows your answer; Esc leaves. The window takes a key as an answer only
after a quiet moment: a key before then, or between your answer and Enter,
is dropped and starts the moment again, and pasted text and a word typed
in one go are not an answer. Right after you have been typing a message,
the moment is a second and a half.

The chat is a window: the nodes and the provider at the top, the
conversation, a status line, and the box you type in. Enter sends,
Alt+Enter or Ctrl+J starts a new line, and Up recalls what you sent. Each
tool call is one line. Tab moves to the conversation, where Up and Down
pick a call and Enter shows its arguments and result. What a call leaves to
an operator or to you is shown beside it. Ctrl-C cancels the turn that is
running. Ctrl-D, `exit` or `/exit` leaves; Ctrl-D while a turn runs asks
first, answered the same way.

With a payer, each of your messages is paid as one ask. What the turns
spend is bounded by the provider's own caps: its per-ask and daily limits,
shown at consent (for ZeroSignal, `zs cap` sets them). The chat counts no
spend of its own, and the status line shows only how much of a request the
conversation takes. `/balance` shows what the payer holds. These commands
ask no model and cost nothing:

| Command | Does |
|---|---|
| `/status [FILE]` | Shows where the deployment of `FILE` stands, as `apdeploy status` prints it. Without `FILE`, that of the workspace's network file, or `deployment.yaml` if it has none |
| `/balance` | Asks the provider for the payer's balance, and shows it as the provider last read it, with the payer's limits; a balance it could not read is unknown |
| `/save` | Writes the conversation to a new `chat-TIME.md` in the workspace, mode 0600: every turn, one the model was never given again included. Your messages, the model's and each call are in fenced blocks or code spans, and the chat's own notes under `## Host` |
| `/clear` | Empties the chat and starts a new conversation; `/save` first to keep the old one |
| `/help` | Lists the commands |

`/balance` and `/save` still work once a provider failure has ended the
session: the window stays open until you leave, and `--plain` offers them
once before it does.

When the model calls a tool with arguments that do not fit it, the call
does not run, and the model is told why and may call it again; the line
says "arguments refused". A reply may make any number of calls, up to
what is left of the turn's 48; one that asks for more runs none of them,
the chat says so, the model is told to make fewer, and the turn goes on. A
reply cut off at the provider's output limit runs none of its calls: the
chat says so, the model is told to write less at a time, for example by
splitting a file across calls, and the turn goes on. Two such replies in a
row end the turn. When the model never answers a message, or every reply
it gave was one of these, the turn ends and the conversation sent to the model keeps
nothing of that message, though `/save` does: send it again to ask again.
A message too large to send is not sent, and the chat goes on.

The conversation is kept in memory only. Once it fills what a request may
carry, the chat takes no more messages: `/save` it if you want to keep it,
then `/clear` it to go on. The model then remembers nothing of the old
conversation, but what was done is in the workspace and on the nodes, and
it reads it again from there.

`--plain`, or a stdin or stdout that is not a terminal, talks line by line
instead of in the window. This is for scripts. A question then takes the next
line as its answer, one typed before the question included, and only `y` or `yes`
agrees. The end of the input ends the turn.

A provider runs for one program at a time. Close the apshell or the other
chat that uses it before you start a chat. Before anyone funds or rekeys,
run the status in your own terminal, as section 7 says: the model's account
of it is a copy.

## 9. Where to look next

- [USER_APDEPLOY_MCP_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md): every field of a deployment
  file, every status and code, boundary files, and `apdeploy --mcp`
- [USER_POLICY.md](USER_POLICY.md) and
  [USER_TRANSFER_ROUTING.md](USER_TRANSFER_ROUTING.md): policy documents
- [WP_BOUNDED_ACCOUNTS.md](WP_BOUNDED_ACCOUNTS.md): why rekeys build networks
  with stable addresses
- [USER_COMMANDS.md](USER_COMMANDS.md): `apadmin clients`, `apadmin changes`,
  `apadmin inspect`, and `apshell`'s `endpoints add`
