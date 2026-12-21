# Key Type Capability Matrix

This matrix summarizes the account operations each APlane key type can authorize
at the key-type or LogicSig layer.

Assume DSA signatures and cosigner signatures, if applicable, have been produced
and verify successfully. For example, `Y` for `aplane.falcon1024.v1` means the
operation is allowed by the key type after the Falcon signature verifies over
the transaction ID; it does not mean an unsigned transaction can pass. For a
cosigned account, the table describes the program after both the spending and
the cosigner signatures are present.
Composed templates add their own suffix checks after base DSA verification.
Generic TEAL-only templates have no base DSA gate, so their entries describe
the TEAL policy directly.

Legend:

- `Y`: allowed by the key type shape.
- `N`: denied by the key type shape.
- `C`: conditionally allowed by key-type parameters, runtime arguments,
  timelocks, allowlists, or cosigner transfer policy.

Signer policy, cosigner policy, operator approval, transaction validity, network
rules, fees, and account state can still reject a transaction that is marked
`Y` or `C` here.

State proof transactions (`stpf`) are protocol/system transactions and are not
included as normal user-account operations.

| Key type | Pay | ALGO close | ASA transfer | ASA opt-in | ASA close | ASA clawback | ASA config | ASA freeze | App ops | Keyreg | Rekey |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `native.ed25519` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| `native.falcon1024` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2`, `aplane.leansphincs-beta.v1`/`.v2`, no parameters | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2`, `aplane.leansphincs-beta.v1`/`.v2`, overlays only (`plain1`) | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | C |
| `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2`, `aplane.leansphincs-beta.v1`/`.v2`, with bounds and `keyreg` (`bounded3`, the presets) | C | N | C | C | N | N | N | N | N | C | C |
| `aplane.falcon1024.v1`, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2`, `aplane.leansphincs-beta.v1`/`.v2`, with bounds and no `keyreg` (`bounded2`) | C | N | C | C | N | N | N | N | N | N | C |
| `aplane.htlc.v1` | C | C | N | N | N | N | N | N | N | N | N |
| `aplane.rotating-triple-xmss.v1` | C | N | C | C | C | C | C | C | C | C | C |
| `aplane.rotating-triple-slhdsa.v1` | C | N | C | C | C | C | C | C | C | C | C |
| `aplane.rotating-triple-wotsc.v1` | C | N | C | C | C | C | C | C | C | C | C |

## Capability Columns

- `Pay`: ALGO payment transaction (`pay`).
- `ALGO close`: payment with non-zero `CloseRemainderTo`.
- `ASA transfer`: normal asset transfer (`axfer`) without clawback source.
- `ASA opt-in`: zero-amount self `axfer`.
- `ASA close`: asset transfer with non-zero `AssetCloseTo`.
- `ASA clawback`: asset transfer with non-zero `AssetSender` not equal to
  `Sender`.
- `ASA config`: asset create, reconfigure, or destroy (`acfg`).
- `ASA freeze`: asset freeze or unfreeze (`afrz`).
- `App ops`: app create, call, opt-in, close-out, clear-state, update, or delete
  (`appl`).
- `Keyreg`: participation key registration (`keyreg`).
- `Rekey`: any transaction with non-zero `RekeyTo`.

## Condition Notes

- `native.ed25519`, `native.falcon1024`, and the plain programs of `aplane.falcon1024.v1`,
  `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2` and `aplane.leansphincs-beta.v1`/`.v2` (no
  parameters) do not restrict transaction type or special
  transaction fields at the key-type layer. Local signer policy remains the safety
  boundary.
- A plain host account with overlays only (`aplane.falcon1024.v1`,
  `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`/`.v2` or `aplane.leansphincs-beta.v1`/`.v2` with a
  rekey setting and no bounds, contract `plain1`) admits
  every transaction that doesn't rekey, of any type, closes and clawback included,
  with no fee ceiling. Rekey is the pure self-payment form only, on the paths its
  setting gives: none (`refused`), the spending key (with the cosigner on a cosigned
  account), a listed address (`only_these`), or both (`plus_cosigned`). On a
  spend-cosigned plain host (`cosigner_scope: all`, the default) the cosigner
  signs every spend and cosigned rekey, and its policy is what restricts them:
  a `pay` or `axfer` needs a transfer route, a rekey needs an allowed pure rekey
  edge, and any other type is signed only if the cosigner's `transaction_types`
  allows it, on that verdict alone. With `cosigner_scope: rekey_only`, spends
  use the spending key alone through `/sign` and only spending-key rekeys ask
  the cosigner.
- A plain host account with bounds (`aplane.falcon1024.v1`, `aplane.ed25519.v1`,
  `aplane.slhdsa128s.v1`/`.v2` or `aplane.leansphincs-beta.v1`/`.v2` with any bounds parameter,
  contract `bounded3` with `keyreg` among its transfer kinds, as every preset
  has, or `bounded2` without) is a bounded account. Each
  account's shape decides which of `pay`, `axfer`, `asset_opt_in` and `keyreg` it admits,
  whether a recipient list (inline or Merkle) limits non-self destinations, and
  whether a cosigner signs spends and rekeys (`cosigner_scope: all`) or
  spending-key rekeys only (`cosigner_scope: rekey_only`, as in Guarded
  Allowlist). A limits-only account has no list, so any destination is
  a `Y`. A key registration may take the account online, rotate its
  participation keys or take it offline, never give up participation for good,
  and is capped only by `keyreg_max_fee` when the account has one. It rejects
  close, clawback, and every other non-transfer transaction type. Rekey
  is the bounded pure self-payment form authorized by the spending key, which no
  recipient list gates: never (`refused`), to any address
  (`spending_key`; on a cosigned account the cosigner must sign too), only to an
  address on the account's rekey-to list (`only_these`, with a signer-built list
  proof and no cosigner, which is every Corridor account), or both (`plus_cosigned`,
  cosigned accounts only: a listed target with the spending key alone, any other
  with the cosigner too). A Merkle list needs a
  signer-generated 512-byte proof for a non-self destination; self-send and asset
  opt-in need none.
- `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` admit what their v1
  admits, shape for shape, and sign once per group per account, so up to 16 of
  an account's transactions fit one group (see
  [USER_KEYTYPES.md](USER_KEYTYPES.md#group-signing-accounts)).
- `aplane.slhdsa128s.v1` (deprecated for new accounts) admits what the other plain hosts admit, shape for shape,
  but every spend and rekey is one group of 8 to 10 transactions, as its arguments
  need, and a 16-transaction group holds at most two such plain spends (see
  [USER_KEYTYPES.md](USER_KEYTYPES.md#slh-dsa-sha2-128s-accounts)).
- `aplane.leansphincs-beta.v1` (deprecated for new accounts) admits what the other plain hosts admit, shape for
  shape. Every spend and rekey is one group of 8 to 10 transactions, as its
  arguments need, and a 16-transaction group holds at most two such plain spends
  (see [USER_KEYTYPES.md](USER_KEYTYPES.md#leansphincs-accounts-beta)).
- `aplane.rotating-triple-wotsc.v1` admits any transaction type, but every transaction must rekey to an address other
  than the sender, must not close out ALGO, and must have a validity window
  of at most 100 rounds; that is the condition behind every `C`. The signer
  sets the rekey itself, always to the account's next stage, and signs only
  through the `rotating1` flow, one transaction at a time.
- `aplane.rotating-triple-xmss.v1` admits the same transactions under the
  same conditions. Its program additionally requires the XMSS signature's
  leaf index to lie in the stage's 64-leaf range of the shared tree, which
  the signer satisfies by choosing the leaf. See
  [KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md) for the
  full specification of the rotating key types.
- `aplane.htlc.v1` admits only an ALGO payment that closes the account: to the
  configured recipient with the 32-byte preimage of the configured hash, in a
  transaction that expires before timeout, or to the configured refund address
  after timeout.

The SLH-DSA rotating triple admits the same transactions and rotation guards as
XMSS. Its stateless hash scheme has no leaf range or leaf-reuse restriction.
