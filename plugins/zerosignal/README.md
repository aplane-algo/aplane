# zerosignal

apshell's model provider for `ask`: private inference on
[ZeroSignal](https://zerosignal.ai), paid in USDC from a dedicated Algorand
mainnet payer that the plugin holds. The provider contract it answers is
"Model Providers" in `docs/ARCH_PLUGINS.md`; how to use it is in
`docs/USER_ZEROSIGNAL.md`.

Release archives install it in `plugins.available/zerosignal`, disabled
until `zerosignal` is listed in `plugins.yaml`: run `plugins enable zerosignal`
in apshell, then restart it.

The plugin is its own Go module, so the ZeroSignal SDK's dependencies stay
out of the root module. It pins the SDK at `go/v0.29.0` (TxnLab/zerosignal
commit `00b5e598`). The SDK lists the node releases it trusts, so with `zs tee
on` a plugin older than the nodes' release finds no attested node. Check it with
`make zerosignal-check` from the repository root.

## Commands

- `zs address`: the payer's address, where its key is, and how to back up
  and restore the directory that holds it.
- `zs status`: the deployment, payer, model, routing, spend caps, what
  counts against today's cap, whether accounting has blocked spending, and
  each hold on it (see "Holds");
  then, read from mainnet through the SDK's default algod endpoint after
  checking its genesis hash, the payer's ALGO and USDC, its ticket pool,
  and how much ALGO it lacks for one ticket slot. A part that could not be
  read shows as unknown, never as zero. Frozen USDC is shown as frozen:
  none of it can be spent on asks. A payer `zs withdraw all` closed, or
  never funded, shows its account as closed, and its tickets as kept in
  the ledger until their rounds pass.

One ticket slot needs, in the payer's account, the minimum balance with
the USDC and escrow opt-ins (0.471 ALGO), and a fee reserve of 0.1 ALGO;
and in its pool one ticket box (0.1153 ALGO) plus the escrow's one-time
quota term while it is due (0.0225 ALGO). A pool short of the quota term
makes the SDK top it up during a turn, which the payer signer refuses, so
funding sizes the pool to both. The payer's spendable ALGO is only that
fee reserve: the signer refuses deposits and withdrawals in a turn, so
fees can spend no more.

- `zs fund <amount> usdc from <account>`: fund the payer from an account
  the signer signs for, on mainnet. The group sends the ALGO the payer
  lacks for one ticket slot and the USDC named, and opts the payer in to
  USDC first when it is not: that slot alone the plugin signs, in
  `presign-plan`, and only the opt-in it built, changed by nothing but its
  group ID, once. The account's first transaction pays the opt-in's fee.
  The plugin describes the group and its deposit above the host's review,
  and the host always asks. Once the group is confirmed, the host runs the
  command's one follow-up, `zs deposit`, which deposits into the ticket
  pool what it still lacks, at most what the funding planned, through the
  SDK's `depositMbr` group, opting the payer in to the escrow with it; its
  signer signs only that two-transaction group. The funding operation is
  kept in memory for 15 minutes, and `zs deposit` refuses without it.
- `zs recover`: settle the ledger with the chain (see "Recovery"), and
  offer what the payer can do itself: refund expired tickets, then deposit
  into the ticket pool what it lacks, when the payer's ALGO covers it, as
  when a funding's deposit never ran.
- `zs recover restored`: after restoring the state directory from a copy,
  hold spending until the next UTC midnight, written before anything is
  read, then recover as `zs recover` does.
- `zs withdraw <amount> usdc to <account>`: send USDC from the payer to an
  account the signer signs for, if it holds the USDC, the ALGO for the fee,
  and the account can receive USDC.
- `zs withdraw all to <account>`: close the payer: its ticket pool, which
  returns the pool's ALGO, then its USDC holding, sending all its USDC,
  then its account, sending all its ALGO, all to the account named, each
  step confirmed on chain before the next. It refuses while tickets are
  open, which keep the pool from closing. A failed step stops it; running
  it again finishes. The payer's key stays, and `zs fund` funds it again.
- `zs cap <per-ask> <per-day>`: change the spend caps, in USDC with at most
  six decimals; the per-ask cap may not exceed the daily one.
- `zs tee on|off`: require TEE attestation for each turn, or not. A new
  payer starts with it off.
- `zs model [--find <text>]`: the models the nodes serve now that answer
  in text, from one run of the SDK's node discovery, each with how many
  non-staging nodes serve it and the context window and largest output the
  nodes declare, if they do, the one set marked. The discovery reads the
  escrow's operator boxes from the mainnet algod endpoint, then asks each
  node for its details through a relay, another node, so the node asked
  doesn't see this machine's address, though the relay does, and learns which
  node was asked; it dials only public addresses; it is bounded to 30
  seconds, opens no client, so nothing refunds or refreshes, and runs only
  while no turn does. A model answers in text when its declared
  outputs include text or it declares none, the SDK's own rule; one whose
  outputs are undeclared is marked so, and those that answer only in other
  forms, such as images, are counted, not listed. At most 30 are listed,
  with how many more there are; `--find` lists those whose names contain
  the text, in any case. Operators name the models, so a name no setting
  takes is shown quoted, its unprintable characters escaped.
- `zs model <name> [--any]`: use another model, a settings change like
  `zs cap`. A name no setting takes is refused first. It takes only a
  model a node serves now that answers in text, by the same discovery, unless `--any` is given
  for one that is offline for the moment; the confirmation says how many
  nodes serve it, or that none does.

The host runs a provider's commands only for a person at the prompt. A
settings command answers with a `confirm`: the status the change would
leave, under a random single-use operation ID kept in memory for five
minutes. The host shows the change and, on yes, sends the command again
with the operation; the plugin applies it only if the operation is known
and unexpired and the same change still applies to the same settings
revision, and otherwise proposes again. A change bumps the revision, so
asks need consent again. Settings do not change while a turn runs.

Refunds, deposits and withdrawals answer with a `confirm` naming the
transfer, which the host checks and shows in its own words, with the
plugin's report above it; a withdrawal goes only to an account the command
named. The plugin makes the transfer on the follow-up, under the same
operation rules, only if the transfer it would show now is the one shown:
the same command, amounts, fees, refundable tickets and closing steps.
Otherwise it shows the new transfer to confirm. Every transaction it signs
for the transfer pays at most the network minimum fee the shown fees were
counted at, or twice that for an escrow call, which pays for its inner
transfer, whatever fee the SDK composed. `withdraw all` sends the USDC
amount shown, and after each step checks that the account holds the ALGO
the shown amounts and the fees paid so far leave it: ALGO paid in or out
since the confirmation stops it before anything more is sent, with the
steps done listed by transaction ID, and running it again shows what is
left. Its last step closes the account to the destination, which also
takes any ALGO arriving after that last check; the confirmation says so.
None of them run during a turn.

## State

The host gives the plugin `$APCLIENT_DATA/plugin-state/zerosignal/` and
holds a lock on it while the plugin runs. The plugin requires the directory
to be 0700 and its files 0600, owned by the user and not links, and refuses
to start when nothing holds the lock.

| File | Contents |
|---|---|
| `payer.key` | The payer's 32-byte Ed25519 seed, made with `crypto/rand` on first start and never replaced. It is not encrypted: back up an encrypted copy of the whole stopped directory, which `zs recover restored` follows on restore, and keep in the payer only what you mean to spend. |
| `settings.json` | Schema version, payer address, deployment, model, TEE requirement, spend caps in microUSDC, and the revision an ask's consent is bound to. |
| `spend.json` | The spend ledger: every ticket the SDK reserved, with its ask, round, UTC day and ceiling, and what the SDK and its journal reported of it; and the holds on spending (see "Holds"). |
| `journal` | The SDK's ticket journal, which its reconciler reads after a restart. |
| `collateral/` | The SDK's cache of TEE attestation collateral. |

Settings without `payer.key` or `spend.json` stop the plugin: a lost seed
or ledger is restored from backup, never silently replaced.

## Spend guard

The ledger is the SDK's `SpendGuard`. A ticket counts at its ceiling, its
`MaxPrice`, which is the USDC its escrow locks and from which the operator's
charge and the protocol fee are paid. It counts against the ask's cap on
any day, and against its UTC day's cap, and against every later day's
until it is resolved. `Reserve` records the ticket durably before the SDK
may open its escrow, and refuses a repeated ticket ID, a cap it would pass,
and a clock set back behind the latest reservation.

`Settle`, `Release` and the journal's writes are recorded but free nothing:
the SDK releases after an open that may still land and after a receipt that
failed its checks, and its journal forgets frozen tickets. A ticket drops
to its real debit only on evidence of it (see "Settlement"). A failed
ledger or journal write, or a journal row for a ticket the ledger never
reserved, blocks spending until the plugin restarts.

## Holds

A hold stops new spending, durably: holds are in `spend.json`, so a
restart keeps them, and recovery, status and withdrawals work under each.

| Hold | Set | Ends |
|---|---|---|
| Restored | By `zs recover restored`, before anything is read. | At the next UTC midnight, and only then: a coherent old copy scans clean, yet what was spent after it was taken is unknown. |
| Unexplained | When the ticket pool counts more occupied slots than the ledger's verified boxes. | When a count finds every slot explained, if a ticket accounted for each slot that went missing: one recovery took in, or a known ticket whose box a second read found. |
| Vanished | When an unexplained hold ends with fewer tickets taken in than went missing: the rest closed before they were found. | At the next UTC midnight, as what they spent is unknown. |

Before a process's first paid turn the plugin compares the ledger with the
chain, lazily, so that starting apshell reads nothing. It takes in the
tickets the SDK's journal holds that the ledger lacks, at their `MaxPrice`
and counted from today: their reservation was lost to a failed write, or
the ledger was restored from an older copy than the journal. It then reads
each unresolved ticket's box by ID, and the pool after them, so that a box
closing between the reads lowers both counts. A short count sets the
unexplained hold at once and is read again. A known ticket whose box the
second read finds, its open having landed between the reads, accounts for
its slot; a slot that closed instead spent an unknown amount and holds
spending until midnight; a second read that fails keeps the hold. A failed
read refuses the turn, and the next turn tries again. A box that is not the ledger's ticket
blocks spending, and slots that no verified box explains set the
unexplained hold. A check that passes is not run again in that process. A
hold or a block refuses a turn before anything is read.

## Provider status

The host asks for `providerStatus` before each ask or chat turn, and for
`apdeploy chat`'s `/balance`. Besides the settings, it reports `balance`,
the payer's USDC (0 when frozen or not opted in), which the host only
shows. The balance is read from mainnet through the SDK's default algod
endpoint, bounded to 5 seconds, once a minute at most and again after any
turn; a read that fails leaves it out, and the host shows it as unknown. So
a status costs no network read when the last one is recent. The status
reports nothing of what asks spent: the spend caps bound it, and
`zs status` shows the ledger.

A turn's billing says only that it was paid in USDC, its receipt verified,
and whether its settle was seen to land (`confirmed`) or not yet
(`pending`); a failure carries none. Until the settle is seen to land the
ledger keeps the ticket at its ceiling: on chain only the ceiling bounds
the debit until then, as the operator's own claim can lapse into payment
and a frozen ticket goes to arbitration. Once it lands, the ledger lowers
the ticket to what the settle kept of the ceiling: see
[Settlement](#settlement).

## Model turns

Each `complete` call is one turn of the SDK's stream on
`/v1/chat/completions`, under relay-required routing and the TEE setting.
The body is re-encoded from the host's typed messages and tools, with the
selected model, `stream: true`, `store: false` and `max_tokens` 8192, so
nothing else the host sent is forwarded. The answer goes back only after
the stream ends with a verified receipt for the ticket the turn paid and a
settle the SDK submitted; the host checks the reply's shape. A violated or
missing receipt fails the turn as `unverified`. A protest, a settle that
failed, a settle the SDK chose not to send because the operator's claim
disagrees with the receipt, and a settle that froze the ticket fail it as
`recovery_required`. Every failure reports what the turn cost.

The SDK decodes each sealed frame into events that drop what they cannot
carry: choices past the first, a tool call's index, and a refusal. So the
plugin reads each sealed frame itself, before its events, and requires one
choice at index 0, streamed calls that name their index, each index tied to
one ID and one function from the chunk that begins it (continuation chunks
may omit both, and usage-only chunks pass), and decoded calls that are
exactly the frames' calls. A reply that breaks any of these, or that
refuses beside its tool calls, even in another frame, fails as `failed`,
`invalid_reply`, after the stream is read to its end. A refusal with no
call ends the turn as `refused`, `model_refusal`, quoting the first 200
characters escaped. Both come only after the receipt checks above pass,
and a verified receipt is paid for whatever the reply says and however the
stream ends, as the SDK settles it: for a refused, invalid, unfinished or
interrupted answer the settle is waited for, checked and confirmed as for a
usable answer, and the failure carries the full billing. A settle that
needs recovery is reported in place of the reply's failure, and a protest
in place of a stream error. A turn cancelled before its settle is seen
fails as `cancelled`, `settle_unseen`, billed without the settle.

A turn runs on its own goroutine, one at a time, and is marked finished
before its answer is written. `cancelComplete` cancels it, and from then on
the spend guard admits no reservation or transfer for it; every ticket it
reserved is already in the ledger. The host stops the plugin five seconds
after answering shutdown, so shutdown waits a second for a running turn and
three for the SDK's escrow work. A settle left unsubmitted is in the SDK's
journal, which its reconciler sends at the next start.

## Payer signing policy

The plugin is the SDK's `zs.Signer`. It reads `payer.key` for each
signature and wipes it after. It signs:

- the reserve digest, 32 bytes, only while a turn runs, and never "Program"
  followed by a 25-byte program, which would delegate the account to it;
- the USDC transfer of an open group. The node signs the open itself, so
  the payer cannot see which ticket a group opens: each new transfer
  instead uses up one ticket reserved in the running turn and not yet
  funded, at exactly its ceiling, recorded in the ledger by transaction ID
  before the signature exists. Only that same transfer may be signed again.
  However the node pairs transfers with opens, the USDC they move is
  counted;
- the payer's `settle` of a recorded ticket, only at the verified charge the
  SDK reported for it, or at zero before one (accepting an operator's zero
  claim, or freezing an over-claim), which debits nothing; `settleLapsed`,
  `refundInactive`, and a `protest` that publishes no part of the response.
  A `refundInactive` is signed only once a read of the payer's USDC holding,
  just before signing, finds it present and not frozen: the escrow sends a
  refund the payer cannot receive to its treasury. A holding that cannot be
  read refuses it. `zs recover`'s refunds are checked the same way, each
  one just before it is signed.

Every transaction must be from the payer on mainnet, to the pinned escrow
app (3628061142) or of USDC (31566704), with no rekey or close-out; with no
fee in a group, where the node pays, and at most 0.1 ALGO alone; and every
ABI argument must decode exactly, a `byte[]` to the length its prefix
names. It refuses deposits and withdrawals, and anything else: `zs fund`,
`zs recover` and `zs withdraw` sign their own transactions after the
person confirms them, each through a signer that signs only the one
transaction or group it built, once. The ledger
counts USDC only: ALGO fees are bounded per transaction, not per day.

## Settlement

Once the stream ends, the plugin waits up to 20 seconds for the turn's
settle to be confirmed and reads its inner transactions. A settle that
finalizes the ticket pays out of the escrow in that transaction: the
operator's charge, the protocol fee and the payer's refund, those that are
not zero. What the payer was debited is the ticket's ceiling, which its
open locked, less the USDC refunded to the payer. The ledger drops the
ticket to that debit and the turn reports it as confirmed. The debit comes
from the chain, not from the fee rates, so it does not matter when the
open or the settle landed during the turn. A settle that pays no one only
recorded its half, and that, a settle not seen confirmed, or a refund
above the ceiling leaves the ticket at its ceiling and reports the
settlement as pending; so do tickets reserved but never funded, until
`zs recover` resolves them. The reads trust the algod endpoint.

## Recovery

`zs recover` reads the box of each ticket the ledger still counts at its
ceiling, through the algod endpoint only: an indexer lookup would tie the
payer to the person's IP.

| Found | What happens |
|---|---|
| A box within its settlement window | Shown with its deadline; it keeps its ceiling. |
| A box past its deadline with no operator claim | If the SDK's journal holds the ticket, its reconciler refunds it (see below). Otherwise refunded with `refundInactive` once the person confirms, if the payer can receive USDC (otherwise the escrow pays its treasury, and no refund is offered). The holding is read again just before each refund is signed; one that became unable to receive, or cannot be read, stops the refunds left. The confirmed call's inner transfers show what came back; the ticket resolves to what did not. |
| A box past its deadline with an operator claim | Shown with the claim, which the operator may take with `settleLapsed`; it keeps its ceiling. |
| A frozen box | Shown as held for the escrow's admin, with its pool slot, which keeps the pool from closing. |
| No box, never funded | Resolved at nothing: each open moves exactly its `MaxPrice` by a transfer the payer signs, and the signer records each one it signs on a ticket of the turn at that ceiling, so the funded tickets' ceilings cover every open. |
| No box, funded | Once the chain is 20 rounds past the funding transfer's last valid round, the outcome is final but unknown without an indexer: resolved at its ceiling, counted on its own day only. Before that it waits. |
| A box that does not match the ledger, or one not read | Shown; a mismatch blocks spending. |

Recover first takes in the journal's tickets the ledger lacks, as the
check before a turn does. Its read of the payer, which reads the pool
before any box, counts too: slots beyond every ticket the ledger has
unresolved are unexplained whatever the boxes show, and set the unexplained
hold, so a slot seen there and gone by the count holds spending until
midnight. When the pool then counts more occupied slots
than the ledger's verified boxes, as after restoring an older ledger,
recover sets the unexplained hold before anything else, lists the escrow's
tickets, and takes in the payer's it lacks at their `MaxPrice`; what it
does with each rests on its own box, read by ID, not on the listing, and
once their boxes are gone they resolve at that ceiling. It then counts again: slots
still unexplained keep the hold, and so does a listing that fails. What a
restored ledger cannot see is the tickets that opened and closed after its
copy was made: it undercounts what they spent, and a ticket it shows as
never funded may have been funded since. Hence `zs recover restored`.

Each ticket has one refunder. The SDK's reconciler refunds the tickets its
journal holds, sweeping the journal as its client starts and every minute
after: recover refunds none of them by hand, and starts the client for
them unless one is live. Recover refunds the rest, but the SDK's refund
watchdog may also watch one of them: it is armed before the journal row is
written and keeps going after a failed write. So before refunding by hand,
recover closes a live client, which hands its tickets over and waits out a
refund the watchdog already sent, and then reads the journal and the boxes
again. A turn that starts meanwhile keeps its client, and recover leaves
the refund to a later run.

Refunds the SDK's own watchdog makes are not seen as refunds: once such a
ticket's funding can no longer land, recover counts it at its ceiling.
