# haystack

An apshell plugin that swaps mainnet assets through
[Haystack Router](https://txnlab.gitbook.io/haystack-dev), written in Go
against Haystack's documented HTTP API. It is example code: source only, not
part of release archives.

```text
haystack quote <amount> <from> to <to> [for <account>] [exact-out] [max-group <n>]
haystack swap  <amount> <from> to <to> for <account> [slippage <pct> [high-slippage]] [exact-out] [max-group <n>]
```

- `<from>` and `<to>` are `algo`, a unit name or name from the node's ASA set, or
  an asset ID.
- `<amount>` is in whole units of `<from>`, or of `<to>` with `exact-out`.
- `<account>` is an address or an alias. A swap's account must be one the signer
  holds.
- `slippage` defaults to 0.5%. Above 5% the plugin refuses unless you add
  `high-slippage`.
- `max-group` (3 to 16, default 12) bounds Haystack's group. The default leaves
  room for the budget transactions apsigner adds for a LogicSig account.

```text
haystack quote 10 algo to usdc
haystack swap 10 algo to usdc for alice
haystack swap 50 usdc to goBTC for alice slippage 1
haystack swap 5 usdc to algo for alice exact-out
```

`quote` and `swap` both show the route. For `swap`, the approval view shows the
limits the plugin verified in the group: the minimum you receive, or the most
you send for `exact-out`. After submission, apshell runs the plugin's follow-up
step, which reads the route call's `Swap` event from algod and reports what was
delivered.

## How it works

Haystack returns an atomic group of two kinds of transaction:

- **Router app calls.** Haystack signs these with a single-use account it
  generates for the swap, and it returns that account's Ed25519 key.
- **The swapper's transactions.** These are unsigned: an opt-in to the output
  asset if one is needed, route-cost payments, and the input transfer, which
  carries the whole group's fee.

The plugin returns the group under the `presign-plan` group mode and names the
router account in `pluginSigners`. apshell plans the final group, and apsigner
signs the swapper's transactions under the node's policy and approval. The
planner may add budget transactions and raise the fees of the swapper's
transactions. apshell then calls back the plugin's `signTransactions`, and the
plugin re-signs the router's calls over the final group ID.

The plugin never sees the swapper's key, and it holds the router key only in
memory. It zeroes that key once it has signed, once signing has failed, when a
newer swap replaces it, and at shutdown.

### What the plugin checks before offering a group

Every check runs on Haystack's response before apshell sees it. A failed check
refuses the swap and names the check that failed.

| Check | Refuses |
|-------|---------|
| shape | a group that is empty, holds more than 16 transactions, or splits across group IDs; a non-canonical encoding; a router version other than V4 |
| network | any transaction that is not for mainnet |
| control | any rekey, close-out, asset close or clawback |
| senders | a sender other than the swapper and one router account; a swapper transaction Haystack signed; a router transaction it did not; a router account the signer holds |
| router-slots | a router transaction that is anything but a plain NoOp call to the V4 app's `route`, `refs` or `opt_in` methods, or that pays a fee |
| router-key | a router key that is not a 64-byte Ed25519 key, or not the router account's |
| input | an input transfer that is not directly before the route call, or does not send the requested asset and amount to the V4 app |
| swapper-slots | any other swapper transaction besides one opt-in to the output asset, ALGO payments to the V4 app or Haystack's treasury, and the treasury's escrow opt-in call |
| settlement | a route call whose settlement swaps other assets, pays a beneficiary other than the swapper, sends the fee share anywhere but Haystack's protocol treasury, charges a fee other than 0.10%, or allows less out than the quote minus slippage (or, for `exact-out`, delivers other than the requested amount) |
| fees | a group fee above 0.2 ALGO, or more than 1 ALGO of route costs |
| validity | transactions with different validity windows, or fewer than 300 rounds left |

When the callback comes, the plugin signs a router transaction only if it is
the verified one with nothing changed but its group ID.

## API key

The plugin uses Haystack's public free-tier key, which allows 30 requests a
minute and 2,500 quotes a day per IP. To use your own key, put it in a file
named `api-key` in the plugin's state directory (`APSHELL_PLUGIN_STATE_DIR`,
which apshell sets).

The key can't come from an environment variable: the plugin sandbox strips
variable names ending in `_API_KEY`.

## What leaves the machine

The plugin sends Haystack these things only:

- the API key;
- the assets, the amount and the swap type;
- whether an opt-in is needed;
- the group size limit;
- the swapper's address;
- the slippage.

It reads algod (apshell's network settings) for three things: the opt-in, the
current round and the settlement. It never sends algod's URL or token to
Haystack. The swap makes no referrer: no part of Haystack's fee goes to a
third party.

## Policy for the swapping account

A swap is ordinary transactions to the signer, so the account's policy
document governs it. The relevant fields:

- `max_fee_microalgos`: the input transfer carries the whole group's fee.
  Recorded groups paid 0.012 to 0.091 ALGO. A cap below the group's fee
  rejects the swap.
- `transfer_policy`: the input and the route-cost payments go to the V4 app's
  address, `3IMNKFHT7BIUBIV57Y4VYQJM4BLXXWPKWY3CUN4QOIQ33CYJAVWKUDQF3Q`. The
  treasury's escrow opt-in pays its app address,
  `TLSRWHDWDMKYNHFKJNHIMSV6ZFV5PEQ5CFV7XUJ2EMA2ZZU2E5APMUDECY`. Under an
  allowlist, add a route to these. The opt-in to the output asset is a
  self-transfer, which the shipped `self-transfer` route covers.
- `transaction_types`: `appl` is needed only when Haystack includes the
  treasury's escrow opt-in call; `pay` and `axfer` always are.

A route for an account swapping ALGO and USDC:

```json
{
  "id": "haystack-v4",
  "description": "Swap inputs and route costs to Haystack Router V4",
  "networks": ["mainnet"],
  "sources": ["ALICE..."],
  "assets": ["algo", "asa:31566704"],
  "destinations": [
    "3IMNKFHT7BIUBIV57Y4VYQJM4BLXXWPKWY3CUN4QOIQ33CYJAVWKUDQF3Q",
    "TLSRWHDWDMKYNHFKJNHIMSV6ZFV5PEQ5CFV7XUJ2EMA2ZZU2E5APMUDECY"
  ]
}
```

apshell refuses `presign-plan` groups for rotating and cosigned senders, so
those accounts can't swap through this plugin.

## Build and install

```bash
make build      # builds ./haystack
make test       # unit tests against recorded Haystack responses
```

From the repo root, `make example-plugins` builds and installs every example,
this one included, into a dev client data directory. See
[../README.md](../README.md).

The tests replay four recorded mainnet responses in `testdata/`:

- ALGO to USDC, fixed input;
- USDC to ALGO;
- a twelve-transaction USDC to goBTC route;
- ALGO to USDC, fixed output.

Each was recorded for the fee sink's address and never signed or submitted, so
the router keys in them are throwaway keys of accounts that never held funds.
