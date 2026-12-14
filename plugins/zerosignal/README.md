# zerosignal

apshell's model provider for `ask`: private inference on
[ZeroSignal](https://zerosignal.ai), paid in USDC from a dedicated Algorand
mainnet payer that the plugin holds. The design is in
`temp/zerosignal-design-v3.md`; the provider contract it answers is
"Model Providers" in `docs/ARCH_PLUGINS.md`.

**Status: in development.** This build creates and shows its payer and
answers `providerStatus`, but refuses every model turn. It is not staged into
release archives.

The plugin is its own Go module, so the ZeroSignal SDK's dependencies stay
out of the root module. Check it with `make zerosignal-check` from the
repository root.

## Commands

- `zs address`: the payer's address, and where its key is.
- `zs status`: the deployment, payer, model, routing and spend caps.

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

Settings without `payer.key` stop the plugin: a lost seed is restored from
backup, never silently replaced.
