# zerosignal

apshell's model provider for `ask`: private inference on
[ZeroSignal](https://zerosignal.ai), paid in USDC from a dedicated Algorand
mainnet payer that the plugin holds. The design is in
`temp/zerosignal-design-v3.md`; the provider contract it answers is
"Model Providers" in `docs/ARCH_PLUGINS.md`.

**Status: in development.** This build creates and shows its payer, keeps
its spend ledger and answers `providerStatus`, but refuses every model turn.
It is not staged into release archives.

The plugin is its own Go module, so the ZeroSignal SDK's dependencies stay
out of the root module. It pins the SDK at `go/v0.27.1` (TxnLab/zerosignal
commit `e751103c`), the version reviewed for the design. Check it with
`make zerosignal-check` from the repository root.

## Commands

- `zs address`: the payer's address, and where its key is.
- `zs status`: the deployment, payer, model, routing, spend caps, what
  counts against today's cap, and whether accounting has blocked spending.

The host runs a provider's commands only for a person at the prompt.

## State

The host gives the plugin `$APCLIENT_DATA/plugin-state/zerosignal/` and
holds a lock on it while the plugin runs. The plugin requires the directory
to be 0700 and its files 0600, owned by the user and not links, and refuses
to start when nothing holds the lock.

| File | Contents |
|---|---|
| `payer.key` | The payer's 32-byte Ed25519 seed, made with `crypto/rand` on first start and never replaced. It is not encrypted: back it up, and keep in the payer only what you mean to spend. |
| `settings.json` | Schema version, payer address, deployment, model, TEE requirement, spend caps in microUSDC, and the revision an ask's consent is bound to. |
| `spend.json` | The spend ledger: every ticket the SDK reserved, with its ask, round, UTC day and ceiling, and what the SDK and its journal reported of it. |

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
to its real debit only on evidence of it, which later stages add. A failed
ledger or journal write, or a journal row for a ticket the ledger never
reserved, blocks spending until the plugin restarts.
