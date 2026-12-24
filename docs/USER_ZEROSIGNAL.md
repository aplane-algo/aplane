# ZeroSignal for `ask`, `chat` and `apdeploy chat`

[`ask`](USER_COMMANDS.md#ask) lets a model answer a question by working
through apshell's tools, [`chat`](USER_COMMANDS.md#chat) lets you talk with
it over the same tools, and [`apdeploy chat`](USER_APDEPLOY.md#8-talking-to-a-model)
lets one build a deployment through apdeploy's. The model runs in a model provider plugin, and the
one APlane bundles is `zerosignal`: inference on
[ZeroSignal](https://zerosignal.ai)'s network of independent nodes, paid
for each model turn in USDC on Algorand mainnet from a payer account the
plugin creates and holds.

This guide covers turning it on, funding it, using it, and getting the money
back out. How the plugin keeps its accounts is in its
[README](../plugins/zerosignal/README.md), installed beside it as
`plugins.available/zerosignal/README.md`.

## What you need

- apshell connected to your signer.
- A mainnet account the signer signs for, holding the USDC you want to
  spend and about 0.75 ALGO for the payer's first setup.

## What it costs, and what leaves your machine

Each model turn reserves a ticket at a ceiling, locked in ZeroSignal's
escrow, and pays the node operator's charge plus a 10% protocol fee out of
it; the rest comes back. The payer counts every ticket at its ceiling until
it is settled, against two limits: per ask (0.50 USDC to start) and per UTC
day (5 USDC). These limits are what bound your spend: neither apshell nor
apdeploy counts it. `zs status` shows what today's asks count against the
daily cap. `ask`, when it asks you to allow asks, and `apdeploy chat`, at
consent and in `/balance`, show the payer's USDC as the plugin last read it
from mainnet, at most once a minute and again after each turn; frozen USDC
counts as 0, and a balance that could not be read is shown as unknown.

What the model sees goes to a ZeroSignal node: your question, the tool
descriptions, and every tool result the model asks for, such as balances
and transaction details. A turn can require the node to prove it runs in
a trusted execution environment (TEE), but that is off to start with, so a
node without attestation may serve you and could read what you send;
`zs tee on` turns the requirement on. The plugin reads the
payer's balances and tickets from a public mainnet algod endpoint, whose
operator learns the payer's address.

**The model acts with your authority.** It works through your signer, so
anything your signer's policy signs without review, it can sign too. Keep
policies that require review where you want to approve each transfer. The
model cannot run the `zs` commands below: only you can, at the prompt.

## Turn it on

The plugin comes with every Linux and macOS install, in
`$APCLIENT_DATA/plugins.available/zerosignal/`, and with the client-only
release archives for Linux and macOS, in `plugins.available/zerosignal/`
beside `bin/apshell`. The Windows client has no build of it.

At the apshell prompt, enable the plugin, then restart apshell:

```
plugins enable zerosignal
```

This adds `zerosignal` to `$APCLIENT_DATA/plugins.yaml`, which you can also
edit by hand.

On its first start the plugin creates the payer. `zs address` shows its
address and where its key is: `$APCLIENT_DATA/plugin-state/zerosignal/`.

**Back up the whole directory, with apshell stopped.** It holds the payer's
key (`payer.key`), its settings, the spend ledger (`spend.json`) and the
ticket journal, which belong together. The key is not encrypted: anyone who
can read it can spend the payer, so keep the backup encrypted and offline,
and keep in the payer only what you mean to spend on inference. The ledger
is how the plugin knows what the payer has committed, and an older copy
misses the tickets opened and closed since, so back the directory up again
after using the payer.

To restore it, stop every apshell that uses another copy of the directory,
put the whole backup in place, start apshell, and run `zs recover restored`
before anything else. It holds spending until the end of the UTC day, since
what was spent today after the copy was made is unknown, and then recovers
as `zs recover` does. Neither a restart nor a clean recovery ends the hold
sooner. Status, recovery and withdrawals still work under it.

## Fund the payer

Switch apshell to mainnet (`network mainnet`), then:

```
zs status
zs fund 5 usdc from myaccount
```

`zs status` shows what the payer holds and how much ALGO it lacks. `zs fund`
builds one group: the ALGO the payer lacks, its USDC opt-in, and the USDC.
apshell always asks you to review it, and your signer's policy applies. The
review says what comes next: once the group is confirmed, the payer deposits
ALGO into its ticket pool on ZeroSignal's escrow, which it can withdraw
later. Asks need that deposit; if it failed, `zs recover` offers it again.

## Ask

```
ask what is the ALGO balance of myaccount?
```

The first ask in a session shows what is sent, what the model can do, the
payer and its limits, and asks you to allow it. apshell can be on any
network for an ask: the tools act on that network, and the payer always
pays on mainnet.

Change the limits, the TEE requirement or the model with:

```
zs cap 0.25 2
zs tee on
zs model qwen3-coder
```

Each asks you to confirm the change, and asks need your consent again
after it. With the TEE requirement on, only nodes that prove they run in a
TEE serve you; `zs tee off` turns it off again.

`zs model` alone lists the models ZeroSignal's nodes serve now that answer
in text: for each, how many nodes serve it and, when they say, its context
window and the most output it gives, with the model in use marked. Models
that answer only in other forms, such as images, cannot serve an ask; the
list says how many there are, and marks a model whose nodes do not say
what it answers in. It shows at most 30; `zs model --find <text>` lists
those whose names contain the text. To find them it reads the operators
from the escrow through the mainnet algod endpoint, and asks each node for
its details through another node, a relay, so the node asked doesn't see
your address, though each relay does, and learns which node was asked;
this takes up to 30 seconds and spends nothing, and it is refused while
an ask's turn runs. `zs model <name>` takes only a model a
node serves now that answers in text; add `--any` to choose one that is
offline for the moment, and asks fail until a node serves it. Each turn asks the
model for at most 8192 tokens of output; a reply cut off there is not used,
and the model is asked to write less at a time.

## Chat

```
chat
```

`chat` opens a window in apshell where you talk with the model over the
same tools. Each message you send is one ask, against the same per-ask and
daily limits, which alone bound what the chat spends; `/balance` shows what
the payer holds. Each turn sends the conversation so far again, so what the
model read earlier, account details among them, reaches the node again with
every later turn. The `zs` commands are typed at the shell prompt, not in
the chat.

## Chat with apdeploy

`apdeploy chat` uses the same plugin, from the same client data directory:
the same `plugins.yaml`, payer and limits, so there is one payer to fund.
Funding, recovering and withdrawing stay in apshell, and so do `zs cap`,
`zs tee` and `zs model`: apdeploy runs no `zs` command, and its model can
run none.

```bash
apdeploy chat --workspace ~/finance
```

Each message you send there is one ask, against the same per-ask and
daily limits, which alone bound what the chat spends; `/balance` there
shows what the payer holds. What the model sees goes to a ZeroSignal node as with
`ask`: your words, the workspace's files, `apshell`'s aliases and sets, and each
node's inventory, policies and status. The model there acts as apdeploy's agent:
once you agree to what apdeploy shows you, it generates keys and files changes
for the operators to approve. It never signs.

The plugin runs for one program at a time, since its payer's records are
kept in one place. While apshell has used it, `apdeploy chat` says it is in
use; close that apshell, or the other chat, first.

When several model provider plugins are enabled, apshell and apdeploy both
use the first in `plugins.yaml`, and say which they pass over.

## When something goes wrong

Run `zs recover` after an ask was interrupted or apshell stopped during one,
or when `zs status` shows tickets "at their ceiling until settled", an
`Accounting:` line, which means spending is blocked, or a `Hold:` line.
It reads each unsettled ticket from the chain and settles the ledger where
the outcome is final, so their reservations stop counting against your
limits. It then offers, each after you confirm, to refund tickets that
expired without being claimed, and to make the ticket pool deposit a funding
left undone.

A ticket whose outcome the chain cannot show counts at its full ceiling,
for the day it was opened only. Tickets the ZeroSignal SDK recorded in its
journal are refunded by the SDK itself: `zs recover` starts it for that and
shows them until it has, so run it again to see them done.

Before the first ask of a session spends, the plugin checks the ticket
pool against its ledger. When the pool holds tickets the ledger cannot
account for, spending is held, through restarts, until `zs recover` finds
each of them. A ticket that closed before it was found holds spending until
the end of the UTC day, since what it spent is unknown.

## Take the money out

```
zs withdraw 2 usdc to myaccount
zs withdraw all to myaccount
```

Both need apshell on mainnet, and the account named must be one your signer
signs for that can receive USDC; apshell checks that with your signer and
mainnet as you type the command and again when you confirm it. apshell
shows the transfer in its own words and asks you to confirm it. If its
amounts or fees change before it is made, you are shown the new transfer to
confirm instead.

`zs withdraw all` closes the payer: the ticket pool, which returns its
ALGO, then the USDC holding, then the account, sending everything to the
account named, one confirmed step at a time. It refuses while tickets are
still open; run `zs recover` first. After each step it checks the payer's
ALGO against what the confirmed amounts and the fees paid leave, and stops
before sending anything more if ALGO was paid in or out meanwhile. If a step
fails or the ALGO changed, it stops with the transaction IDs of the steps
done, and running it again shows what is left to confirm. The last step
closes the account, which also sends any ALGO that reaches it after the
final check. The payer's key stays, so `zs fund` can fund it again. On a
closed payer `zs status` says the account is closed, and that tickets the
ledger still holds are kept there until their rounds pass.
