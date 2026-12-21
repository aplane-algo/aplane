# Agent API Contract Fixtures

These JSON files are committed golden fixtures for the signer HTTP routes only
an agent may call: `/cosigners`, `/policy/context`, `/policy/default`,
`/policy/keys/{selector}`, `/assets/lookup`, `/accounts/authorizers`,
`/changes` and `/admin/generate/compare`. Their one consumer is apdeploy, which
ships from this repository and uses `pkg/signerapi` directly. They are tested
in this repository only and are never copied to the SDK repository.

The public SDKs cover spender clients: transaction signing and account
inventory. Their contract is `../signerapi/`, which the external
`aplane-algo/aplanesdk` repository mirrors byte for byte
(`scripts/check-signerapi-contracts-sync.sh` diffs the whole directory). Keep
agent-only fixtures and error codes out of it.

`fixture_manifest.json` is the committed list of payload fixtures that
round-trip through `pkg/signerapi`. A filing under `agent_changes` direct
answers `201` with the change as the queue holds it, its state saying what
became of it: `change_response_applied_policies.json`,
`change_response_failed.json` and `change_response_applying.json` pin those
answers. `error_codes.json` and
`error_code_classifications.json` pin the codes only these routes answer and
their classification buckets. A client never meets them: it is refused `403
forbidden` at these routes first. The codes any route may answer are in
`../signerapi/`, and every code constant in `pkg/signerapi/error_codes.go` is in
exactly one of the two sets. `SHA256SUMS` pins the complete directory contents
except itself.

They are intentionally static. Do not regenerate them automatically during test
runs. If a wire field of an agent route changes, update these fixtures in the
same review as the code and documentation change, and run:

```bash
make contract-test
```

The payloads use stable dummy addresses and hex strings; they only pin JSON
wire shapes. As with the signer API fixtures, leave out zero values for fields
tagged `omitempty`: Go strips them when encoding, which fails the round-trip
comparison.
