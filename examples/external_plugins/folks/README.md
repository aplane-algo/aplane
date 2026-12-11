# Folks Finance Plugin

APlane external plugin, in Go, that deposits into and withdraws from Folks
Finance lending pools on testnet and mainnet. It speaks to Folks' contracts
directly, from the on-chain interface below, which was read from Folks' SDK
(`@folks-finance/algorand-sdk` 0.3.0). The account holds the fAssets a deposit
mints, so every transaction is the account's own: the plugin returns an
unsigned group and apsigner signs it under its policy and approval.

## Commands

- `folks deposit <amount> <pool> for <account>`
- `folks withdraw <amount|all> <pool> for <account>`
- `folks balance <account>`

**Naming a pool.** A pool is named by its Folks name, in any case (`algo`,
`usdc`, `gobtc`, `isolated_algo`). It can also be named by an asset that
exactly one pool holds: by ID, which means itself, or by apshell's name for it. ALGO and USDC each
have a main and an isolated pool, so an asset that fits both is refused with
the pool names to choose from.

**Asset IDs in the review.** The review names assets with their IDs. On mainnet
the WBTC and WBTC_NTT pools' assets share a unit name, as do WETH and
WETH_NTT's.

## Deposits

The deposit sends the amount to the pool, which mints fAssets to the account.

- **Opt-in:** when the account has not opted into the pool's fAsset, the group
  opts it in first.
- **Index update:** a call that brings the pool's interest indexes up to date
  goes ahead of the deposit. The deposit call runs past one app call's opcode
  budget, and the update adds a second call's.
- **Refusals:** an account depositing an ASA must hold the amount, and a pool
  Folks has deprecated takes no deposits.

## Withdrawals

**`all`** sends every fAsset the account holds and takes what they are worth
when the group runs.

**An amount** sends the fAssets it needs at the pool's interest index, rounded
up, plus one basis point, within the balance. The plugin projects the index to
the wall clock, as the SDK does, while the pool applies it at its last block,
which can trail. The pool returns the fAssets it does not use.

**Opt-in:** when the account has not opted into the pool's asset, the group
opts it in first.

## Balance

`folks balance` lists the fAssets the account holds, what each is worth at the
pool's interest index now, and the pool's deposit yield.

## Not covered

Folks' own app keeps deposits in deposit escrows, separate accounts rekeyed to
its deposits app. This plugin neither creates nor uses them, so `folks balance`
does not show positions held there. It does not cover loans either.

## Fees

Each transaction pays the minimum fee for itself and the inner transactions it
causes:

| Transaction | Inner transactions | Fee |
|---|---|---|
| index update | 1 | 2 minimum fees |
| deposit transfer | 0 | 1 |
| deposit call | 2 | 3 |
| withdrawal transfer | 0 | 1 |
| withdrawal call, for an amount | 3 | 4 |
| withdrawal call, `all` | 2 | 3 |
| opt-in | 0 | 1 |

Folks' SDK adds a flat 2,000 µALGO to every user transaction, which it labels
as extra for Falcon-signed transactions. apsigner adds whatever its own
signatures cost on top of a plugin's fees, so the plugin leaves that out. A
deposit with an opt-in pays 7,000 µALGO rather than the SDK's 13,000.

## On-chain interface

**Pools.** `pools.go` lists each network's pools, copied from the SDK's
constants. Each entry gives the pool app, the asset it lends (0 for ALGO) and
its fAsset, plus each network's pool manager app: 147157634 on testnet,
971350278 on mainnet.

**Pool state.** The plugin reads two of the pool app's global-state entries:

- `i`: the interest state, as packed uint64s. The plugin reads three of them:
  - position 4, the deposit interest rate, at 16 decimals a year;
  - position 5, the deposit interest index, at 14 decimals;
  - position 6, the unix time of its latest update.
- `co`: the pool's flags, as the last byte's bits with the highest first. The
  highest bit means deprecated.

**Interest.**

- The index now is
  `index * (1e16 + rate * (now - latest) / 31536000) / 1e16`.
- The deposit yield is the rate compounded hourly for a year, `(1e16 + rate /
  8760)^8760 - 1e16` at 16 decimals, with each product truncated as the SDK
  truncates it.
- A deposit mints `amount * 1e14 / index` fAssets, and fAssets redeem for
  `fAssets * index / 1e14`.

**Methods.** The pool app's ABI methods, with their selectors:

| Method | Selector |
|---|---|
| `update_pool_interest_indexes(application)void` | `ecd1da38` |
| `deposit(txn,account,asset,asset,application)uint64` | `b9d542fb` |
| `withdraw(axfer,uint64,account,asset,asset,application)uint64` | `eabe829d` |

**Arguments.** Each reference argument is a one-byte index into the call's
references, as an ABI composer builds it:

- the receiver is the sender, so its index is 0 with no account listed;
- the asset and fAsset are 0 and 1 in the asset list, which holds the asset
  (0 for ALGO) and then the fAsset;
- the pool manager is 1 in the app list, because 0 is the pool app itself.

**Calls and transfers.**

- The update call lists only the pool manager.
- The deposit's transfer sends the asset to the pool app's address.
- The withdrawal's transfer sends fAssets there. Its uint64 argument is the
  amount of the asset to receive, 0 for whatever the fAssets are worth.

## Build

```bash
cd examples/external_plugins/folks
make build   # or: CGO_ENABLED=0 go build -o folks .
make test
```

The plugin is part of this repository's Go module and uses the module's
`go-algorand-sdk`. The runtime payload is `manifest.json`, `checksums.sha256`
and `folks`.
