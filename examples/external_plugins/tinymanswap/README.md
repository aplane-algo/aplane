# Tinyman Swap Plugin

APlane external plugin, in Go, that swaps assets on Tinyman v2 on testnet and
mainnet. It speaks to Tinyman's contracts directly, from the on-chain interface
below, which was read from Tinyman's JS SDK (`@tinymanorg/tinyman-js-sdk`
5.1.5). Every transaction is the swapping account's own, so the plugin returns
an unsigned group and apsigner signs it under its policy and approval.

## Command

```
tinymanswap <amount> <from> to <to> for <account> [via direct|router] [slippage <pct> [high-slippage]]
```

- `tinymanswap 10 algo to usdc for alice`
- `tinymanswap 25 usdc to algo for alice slippage 1`
- `tinymanswap 100 algo to usdc for alice via router`

The command reads its inputs as follows:

- **Amount:** in units of the input asset, read exactly to the asset's
  decimals.
- **Asset:** `algo`, an asset ID, or a name from apshell's asset list. An ID
  means itself, so no asset's name can redirect it.
- **Slippage:** 0.5% by default, with at most two decimal places. Above 5% it
  needs the `high-slippage` word as well.
- **Opt-in:** when the account has not opted into the output asset, the group
  opts it in first.
- **Balance:** an account swapping an ASA must hold the amount, or the command
  stops before the review.

## Direct and router swaps

`via direct`, the default, swaps through the one Tinyman v2 pool for the pair.
The plugin derives the pool's address, reads its reserves and fee from algod,
and quotes from them with the pool's own arithmetic. The minimum output is the
quote less the slippage, rounded down. Nothing comes from Tinyman's API.

`via router` asks Tinyman's router API for a route. A route may hop through
other assets or split the input over several paths, and the API answers with
the transactions that make it. Tinyman runs no router API for testnet, so
router swaps are mainnet only. The plugin makes each transaction itself, from
the account, with no rekey or close fields, after checking the answer:

- every call goes to one router app from `routerPrograms` in `router.go`, and
  that app still runs the program pinned for it there;
- the calls are read in that program's own layout, and use only its swap
  methods, `asset_opt_in` or `noop`;
- every argument the plugin reads is exactly eight bytes. The programs read
  them with `btoi`, which also takes shorter ones and reads an empty one as 0,
  so a minimum output in any other form would be one the plugin never checked;
- the only transfer sends exactly the requested input to that app's address;
- the swap calls carry the requested input, each path runs from the input
  asset to the output asset, and split paths add up to the input;
- the minimum output in the calls is at least the quote less the slippage,
  and no more than the quote;
- the fees are at most 64 minimum fees.

A route through an app not in `routerPrograms`, or through an app whose manager
has updated its program, is refused. When Tinyman deploys or updates a router,
read its program's call layout, then add its ID, program hash and layout to
`routerPrograms`.

## What the review shows

apshell draws the plugin's presentation before its review of the group, under a
line that labels it as the plugin's description.

- **"Checked in the group by this plugin":** what the plugin put in or checked
  in the transactions it returns. That is the account, the input, the minimum
  output (with the asset's ID, since unit names are not unique), the slippage,
  the pool or router app, the fees, the last valid round and any opt-in.
- **The quote section:** the expected output, the price impact and, for a
  route, its paths.

## On-chain interface

### v2 pools

Tinyman's v2 AMM is one validator app: 148607000 on testnet, 1002541853 on
mainnet.

**Pool account.** Each pair's pool is a LogicSig account. Its program is a
47-byte template (`poolProgramTemplate` in `tinyman.go`). Bytes 3 to 27 hold
the validator app ID and the pair's two asset IDs, the larger first, each eight
bytes big-endian. The program authorizes only the pool's opt-in to the
validator, so the pair alone fixes the pool's address.

**Pool state.** The pool keeps its state as its local state in the validator
app:

- `asset_1_id`, `asset_2_id`: the pair, larger ID first. An ALGO pool may omit
  `asset_2_id`, which is 0.
- `asset_1_reserves`, `asset_2_reserves`: what the pool holds of each.
- `total_fee_share`: the swap fee, in basis points.

**Fixed-input swap.** The fee is `input * total_fee_share / 10000`, rounded
down, and the pool asserts it is not zero. The output is
`out_reserves - in_reserves * out_reserves / (in_reserves + input - fee) - 1`,
with integer division. A 333 µALGO swap at 0.3% fails in simulation, and 334
passes.

**Swap group.**

1. The input, a payment or asset transfer to the pool, at one minimum fee.
2. A NoOp call to the validator with these fields:
   - args: `swap`, `fixed-input`, and the minimum output as a uint64;
   - accounts: the pool;
   - assets: the pair, larger ID first;
   - fee: two minimum fees, which pay for the pool's inner transfer of the
     output;
   - note: `tinyman/v2:j{"origin":"aplane-tinymanswap"}`, which is how Tinyman
     marks a swap call.

### Router

**Quote request.** `POST https://mainnet.analytics.tinyman.org/api/v1/swap-router/quotes-v3/`,
with `input_asset_id`, `output_asset_id`, `swap_type` (`fixed-input`),
`input_amount` and `slippage` (a fraction, `0.005`), all strings.

**Answer.** The answer carries:

- the quote: `output_amount`, `price_impact` and `transaction_fee`;
- `transactions`: recipes of type `pay`, `axfer` or `appl`, with receiver,
  amount, asset, app, base64 args, and account, asset and app references.

The first transaction pays the route's whole fee, and the rest pay none.

**Router apps.** Tinyman's API routes through three mainnet apps, on two
programs:

| App | Creator | Layout | Approval program SHA-256 |
|---|---|---|---|
| 2614712672 | `RIKLQ5…` | single swap | `985a99ac58b6faeeb14841f9636d567cf64c7f6cb14ed455a652028237bc4511` |
| 3119560942 | `6YE7R3…` (the SDK's constant) | swap group | `ae3f71d74ed1bf965473b4cdc6f4601ce4e6fc018625cf5e8aec91a91cbcd3df` |
| 3422861405 | `RIKLQ5…` | swap group | `ae3f71d74ed1bf965473b4cdc6f4601ce4e6fc018625cf5e8aec91a91cbcd3df` |

**Single swap (the older program).** It makes one swap call: `swap`, the input
amount, the minimum output, the path as up to eight uint64 asset IDs, the
pools, and the hop count.

**Swap group (the newer program).** It brackets one `swap` call per path
between `start_swap_group` and `end_swap_group`:

- each `swap` call carries `swap`, that path's share of the input, the path,
  the pools and the hop count. It swaps into the router and pays nothing
  out, so a single-swap call sent to this program would keep the input;
- `start_swap_group` carries the input asset, the output asset, the total
  input, and the offset from it to `end_swap_group` (the swap and noop calls
  between them, plus one);
- `end_swap_group` carries the input asset, the output asset, the total
  input, the minimum output, and the same offset. It pays the output to the
  caller after asserting the minimum.

**Other calls.** Either program may also take an `asset_opt_in` call, for the
router's own opt-ins, and a `noop` call that carries only references.

## Build

```bash
cd examples/external_plugins/tinymanswap
make build   # or: CGO_ENABLED=0 go build -o tinymanswap .
make test
```

The plugin is part of this repository's Go module and uses the module's
`go-algorand-sdk`. The runtime payload is `manifest.json`, `checksums.sha256`
and `tinymanswap`. Its tests use two router answers recorded from mainnet,
under `testdata/`.
