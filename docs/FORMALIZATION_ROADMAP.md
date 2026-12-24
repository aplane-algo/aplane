# Formalization Roadmap

Status: active assurance inventory. Architecture documents remain the product
contracts; these models cover narrower security-critical transitions.

## Current machine-checked inventory

| Module | Primary subject |
|---|---|
| `sign_boundary.tla` | request modes, planning, signing output, and the reach of a group-signing key's signature |
| `policy_precedence.tla` | deny/review/approve precedence |
| `composition.tla` | policy-to-signing composition |
| `approval_coordinator.tla` | delivery, cancellation, timeout, fail-all, displacement, and progress |
| `approval_composition.tla` | approval outcome to signer output |
| `session_ownership.tla` | scalar pending/active admin ownership |
| `plugin_signing.tla` | plugin signing trust boundary |
| `bounded_cosigner.tla` | cosigned2 composition: spends, cosigned rekeys and listed rekeys, the cosigner once per group (leader and follower, and the cosigner judging every same-sender transaction), and passthrough binding (A8), on a bounded or a plain host |
| `store_root_commit.tla` | atomic generation/key-authority commit, exact-input promotion, crash classification, and quarantine |
| `enrollment_queue.tla` | enrollment registries, one per role, and the queue under the applied-vs-durable publication rule; one role per key, across crashes |
| `connection_revocation.tla` | what revoking an enrolled key does to its live connections: the role bound at the handshake, the re-check before tracking, the flag pass after the registry publish, and admission under the store mutation lock |
| `change_queue.tla` | the clients' change queue, of policy changes, asset changes and reference changes: filing on the current base of the change's kind and its durable answer, the operator's approval (a durable reservation and audit intent before a commit carrying the change's operation ID, or a reference change's import into the reference library, a release to pending when the node refuses before any commit), resolution of an interrupted approval from the store's lineage or the library's file, the reference name's hold until a receipt is durable, the operator's grant to deploy, given and taken away, and retirement at revocation, when the grant is taken away, and before a grant, across failed writes and crashes |
| `recovery_binding.tla` | which generation the runtime binds, serves, and maintains after a failed post-commit reload |
| `rotating_leaf_release.tla` | one-time leaf choice for a rotating leaf-family stage: release memory, audit restore after unlock, and the status-pass clear |
| `key_use_lock.tla` | how a lock ends every key use outside a session: registration, drain, session clear, and what a signing or assembly request or mnemonic export may still release; what an unlock may publish, load and clear beside a lock, a recovery and a session in service |
| `setting_publish.tla` | when a writable setting's change takes effect relative to its durable audit intent and its save: restrictive before without blocking on audit, anything else audited first and published after |
| `signer_invariants.tla` | the network check and the same-sender rule of group signing ahead of the gates, the signer invariants ahead of the policy verdict, the positions each one judges, and a cosigner document's external checks after the verdict |
| `group_coverage.tla` | the follower mask on both node roles, whatever the gates report: a group signature binds only positions every gate judged under its key, and none is released unless every later transaction from its sender was judged |
| [sender-group-sig](https://github.com/makman568/sender-group-sig/tree/55851e01c437bf4eedbd2b2e949093eff0d43b8e) (Lean 4, built by its own CI; aplane tests against its vectors in `internal/groupauth/spec_vectors_test.go`) | a transaction the chain accepts under a key's per-transaction or group program, plain or composed, is one the signer judged under that key: the program's scan loop and uint64 follower mask, each transcribed from the TEAL, and its whole decision at a position, which the vectors record, the leader's size check, the authorizer rules group signing needs beyond per-transaction signing, and, for an account under the program when the group starts, every top-level transaction from it from the program's own address assumptions alone, and that one signing approved them all from premises about one execution, with negative controls for the mask clause, `auth_stable`, the group ID on larger groups (the chain's rule and the signer's clause apart), the leader's clear bit where a transaction may appear twice, and the size check |

The single-product runtime has no decommission state or operation lease, so the
formal inventory contains no lifecycle model for those concepts. Runtime
reload order is tracked as RL1 in `FORMAL_TRACEABILITY.md` and its Go regression
tests.

## Working rules

Every model change must update, in the same commit:

- its prose companion and `FORMAL_TRACEABILITY.md` anchors;
- normal and deep configurations where the model has scalable bounds; a model
  whose normal configuration already exhausts its full finite state space
  needs no deep configuration and records that fact in its prose companion;
- `formal/metrics.json` and `formal/metrics_deep.json` state counts, or
  `completion_only` for a run whose count one worker cannot reproduce;
- copied-operator drift checks when operators are duplicated; and
- mutation rationale for history flags or other load-bearing guards.

Safety and liveness inventories are distinct. Request symmetry may be used for
safety, but never for TLC temporal checking. Liveness assumptions must describe
runtime mechanisms (for example delivery retry and approval timeout), not
operator choices.

## Next priorities

1. Promote reload-during-request snapshot stability from Go tests into a small
   temporal model if that race changes materially.
2. Extend `key_use_lock.tla` to shutdown if `Runtime.Destroy` ever runs while a
   service can still start a key use, or if request-drain ordering changes
   again.
3. Extend key-generation crash models only when new durable transitions are
   introduced.
4. Keep native signing authority and bounded-cosigner refinements aligned with
   their architecture contracts.
5. Model-extension candidates from `ask` and its model provider (design v3,
   stage 5), none modeled yet: the ask's stop on failure (`AskWatch`: after
   any halt, from a failed submission to an acceptance never seen confirmed,
   nothing more is signed, sent or dispatched under the ask); the forced
   wait (`submitwatch.Wait`: every path that takes a wait option waits under
   a watch); a provider's confirmations and its one follow-up after a
   confirmed group (`CheckProviderTransfer`, `ContinueProviderCommand`),
   beside `plugin_signing.tla`'s group path, which covers the group but not
   the confirmation or the follow-up's single use; and the ZeroSignal
   payer's accounting (`plugins/zerosignal/spend.go`: a ticket counts at its
   ceiling until chain evidence resolves it, against the per-ask and daily
   caps), which lives in the plugin, outside every host model.

## Gates

```bash
make formal-copy-sync-check
make formal-test
make formal-test-deep
```

The metrics JSON files are the authoritative run inventories. Expected-failure
negative controls, such as the store-root exact-input mutation, must remain explicitly
marked rather than being treated as successful safety runs.

## Drift reviews

Drift review (2026-08-19, HEAD `ea4f0347`): first recorded review; baseline
established. `make formal-test` (13 runs) and `make formal-test-deep` (7 runs)
passed with all metrics matched. Anchor sweep over `FORMAL_TRACEABILITY.md`:
all 128 file anchors exist; three stale test anchors fixed in the same commit
(I5 `TestCalculateDummies_PreGroupedImmutability` →
`TestCalculateLogicSigResourcesRejectsUnderprovisionedImmutablePassthrough`
after the legacy LogicSig size plumbing removal — I5 enforcement is now
reject-on-underprovision rather than no-mutation; S7
`TestPayloadV1AlgodAutoSaltRoundTrip` →
`TestAutoSaltedLogicSigPayloadContract`; S13 restore-side contradictory-class
test → `internal/keys/managed_files_test.go::TestManagedCredentialDestinationRejectsContradictoryClass`
after the backup/restore simplification). Code movement in modeled areas since
`docs/formal/` was last touched (92f6b598): three commits — an apshellcli
rendering refactor (plugin review dispatch untouched; PS3/PS6/PS7 hold),
adminserver doc-comment and test-only changes. Spot-checked transcriptions
hold: SO2 disconnect-cleanup condition and ClearActive ordering, AP7
fail-all-before-displacement, PS3 fail-closed AutoConfirm review, guarded
assembly abort-on-first-failure. Bookkeeping consistent: `metrics.json` state
counts match the model-doc status headers and traceability prose. No new
unmodeled surface found in the range.

Drift review (2026-08-27, HEAD `92940382`): range `ea4f0347..92940382` (~40
commits: single-tenant/fixed-runtime cleanup, atomic store root #50, FNet
removal). `make formal-test` (12 runs) and `make formal-test-deep` (7 runs)
passed with all metrics matched; the run count moved 13→12 with the
lifecycle-model retirement and `store_root_commit` addition. Every modeled
guard verified against current code and HOLDS: approval fail-all triggers
(disconnect/displacement/lock; no shutdown or decommission caller remains),
delivery-turn release and post-turn rechecks, ApprovalWait defaulting (three
independent floors), SO2 disconnect-cleanup condition, PromoteToActive atomic
swap, displacement-after-promotion ordering, guarded assembly check order and
abort-on-first-failure, bounded-cosigner gate order, sign-boundary mode
trichotomy and foreign/passthrough output rules, policy verdict precedence
ladder, plugin digest recomputation / fail-closed pregrouped review / plan
preservation / mode-dispatch totality, and the full `store_root_commit`
protocol transcription against `genstore` (stage→validate→sync→publish→seal→
single root rename; recovery-block on unconfirmed replacement; quarantine of
complete ambiguous publications). The in-range identity-locator removal was
parameter-threading only; no modeled guard changed. New-surface scan clean
(`auth_only`, the maintenance fence, and `recovery_blocked` all predate the
range; the only wire change is `StatusResponse.IdentityID` removal plus
optional `warnings`). Fixed in this commit: traceability anchors
A1/A4/BS4/BS5/BS7 (component/assembly symbols unexported or unified into
`AssembleWithContext`/`assembleBoundedTarget`), AP6 stale "and shutdown",
PS6/I8/S2 line numbers, store-root positive state count (12@d7 → 14@d9),
`assembleDecodedGuarded` → `assembleDecoded` in `guarded_assembly.tla` and
its model doc, the `session_ownership.tla` `cleanupRuntime` comment, and the
plugin model's `external_plugins_test.go` test anchor. Flagged, not fixed
(model-extension / bookkeeping candidates, out of scope here): (1) the
bounded assembly receipt is a real acceptance guard in code but unmodeled in
`bounded_cosigner.tla` — a limits note was added to its model doc; (2)
`store_root_commit` is missing its prose companion doc, header code anchors,
and a deep configuration/`metrics_deep.json` entry required by the working
rules; (3) `FORMAL_TLA_APPROVAL_COORDINATOR_MODEL.md` lacks the status-header
convention the other TLA docs use. Behavioral wart noted (sound under SO1/SO2):
displacement is offered before auth reveals a newcomer is `auth_only`, so an
owner can confirm displacement and never be displaced.

Follow-up (2026-08-27, same day): flagged items (1)-(3) addressed. The
bounded assembly receipt is now modeled in `bounded_cosigner.tla` as an
abstract `receipt` input consumed by `AssembleStep` and required by
`BS3_SpendAuthoritiesVerified` (199,168 distinct states at depth 4, metrics
updated; removing the receipt check from assembly now violates BS3).
`store_root_commit.tla` gained header code anchors and its prose companion
`FORMAL_TLA_STORE_ROOT_COMMIT_MODEL.md`. The working rules now state that a
model whose normal configuration exhausts its full finite state space needs
no deep configuration and records that in its prose companion, which
resolves the deep-config gap for `store_root_commit` and `bounded_cosigner`
truthfully rather than with duplicate runs.
`FORMAL_TLA_APPROVAL_COORDINATOR_MODEL.md` gained the standard status
header quoting its four recorded runs.

Drift review (2026-10-07, HEAD `09e24050`): range `92940382..09e24050` (184
commits: v1 JSON policy documents and the YAML model's removal, the
sentry→cosigner rename, shared guarded/bounded client flow steps, keys-only
client auth with the asynchronous enrollment queue, SSH admin subsystem
removal, recovery-binding and generation-validation fixes). `make formal-test`
(12 runs) and `make formal-test-deep` (7 runs) passed with all metrics
matched; the negative control still fails on `S5_NoUnpinnedPromotion`. Every
modeled guard re-read against current code HOLDS: coordinator cancel/ctx/
hasClient rechecks after the delivery turn, turn release on every terminal
path, fail-all callers (disconnect, displacement, lock; still no shutdown or
decommission caller); SO2 cleanup condition with `cleanupRuntime` set at
auth, `PromoteToActive` before `DisplaceSession`; staged mint order (Mint now
refuses a request without candidate validation, a strengthening), single
durable root rename, non-destructive quarantine; `assembleDecoded` check order
and abort-on-first-failure (rename only, plus one added fail-closed check on
unsupported witness key types); bounded base gate order
(frozen-context → plan → policy/approval → sign) and the client choreography
(base components, then non-guarded positions, then the cosigner, then
assembly with receipt); plugin files changed by import path only; sign modes
unchanged, verdict ladder in `gate.go` unchanged, ApprovalWait floors intact.
Bookkeeping consistent (ten modules in the table, `metrics.json` matches every
status header). Fixed in this commit: AP4 traceability row cited the removed
`TestCoordinatorSerializesAcrossApprovalTypes` and described FIFO across
token requests; `FORMAL_TLA_APPROVAL_COORDINATOR_MODEL.md` gained a drift
pointer. REPORTED, not fixed: `approval_coordinator.tla` still models token
requests, `Preempt`, and AP8 (added in `0e05c41d`), which `a7ccb7eb` removed
from the coordinator; the signing half of the model still matches, so no
guard is lost, but the spec over-approximates. Options: reduce the model to
signing-only (drop `TokenRequests`/`Preempt`/AP8, re-record four runs) or keep
the historical second kind with the drift notes. Flagged for model extension:
(1) the persisted enrollment queue (`enrollqueue`: request → pending →
approved/rejected/expired/removed, durable publish with the
applied-not-durable rule, `MaxPending`, 7-day TTL) is a new approval-adjacent
lifecycle no spec covers; (2) `b0e51275` binds recovery maintenance to the
authenticated store-root selection even when that generation fails
validation, a selection-authority property outside `store_root_commit.tla`;
(3) per-witness-key cosigner policies with a missing entry rejecting every
request are a fail-closed refinement of A4 covered by tests only. Code tidy
noted (not formal drift): `deliveryWaiter.signing` and the non-signing
queue branch are vestigial, and `SessionManager.RegisterPending` has no
production caller.

Follow-up (2026-10-07, same day): the reported divergence is resolved by
reducing `approval_coordinator.tla` to signing-only, the shape it had before
`0e05c41d`: `TokenRequests`, `Preempted`, `Preempt`, `SigningQueued`,
`tokenOvertookSigning`, and AP8 are gone, the four configurations declare
`SignRequests` only, and the recorded runs return to 112 (depth 10) and 294
(depth 13) for `Safety` and 490 (depth 10) and 3,773 (depth 13) for
`Progress`; both suites match. Both model docs lost their drift notes and
token prose and now say that enrollment never takes the delivery turn. The
enrollment queue remains flagged above as a model-extension candidate.

Follow-up (2026-10-07, same day): flagged item (1), the enrollment queue, is
now modeled. `enrollment_queue.tla` covers the enrolled-key registry and the
pending-enrollment queue under the applied-vs-durable publication rule:
three publish outcomes (synced, failed before the rename, failed after it),
the view following the file, resync before the next operation, crash
reverting to the durable content, request/refresh with the cap, approve
(registry before queue), reject (refused for an enrolled key), import, revoke,
and lapse. EQ1-EQ6 hold over 2,340 states (depth 11; deep 12,168 at depth
15), and the negative control `RequireDurableAck = FALSE` violates EQ2 after
175 states at depth 3 (167 once import followed the approval rule). Prose companion
`FORMAL_TLA_ENROLLMENT_QUEUE_MODEL.md`; traceability rows and module section
added. Items (2) and (3) remain flagged.

Follow-up (2026-10-07, same day): flagged items (2) and (3) closed.
`recovery_binding.tla` models the post-commit reload: the keystore binding,
the key cache, and recovery maintenance against the root selection, with the
three code guards as constants (bind before validate, maintenance reads the
root, recovery before lock release). RB1-RB4 hold over 45 states at depth
10; the negative control disables the first two guards, the shape before
`b0e51275`, and reproduces that bug as an RB1 violation in five steps. Each
guard is load-bearing for a different invariant (recorded in the prose
companion `FORMAL_TLA_RECOVERY_BINDING_MODEL.md`). The per-witness-key
cosigner policy selection stays a test-level contract by decision, recorded
on the A4 traceability row. No flagged items remain from this review.

Drift review (2026-10-14, branch `feat/per-key-policy` on HEAD `cdfa8055`,
scoped to the per-key policy redesign): both node roles now store a node
default (`default.json`) plus optional per-key documents
(`policies/<selector>.json`), each with its own `.hmac` sidecar; a key's own
document replaces the default wholesale (`PolicyFor(key) = own[key] if
present else default`); `key_overrides`, the signer `policy.json`, and the
cosigner-only rule ids (`cosigner:non_transfer`,
`cosigner:deterministic_routing`, `cosigner:transfer_policy_required`,
`cosigner_key_has_no_policy`) are gone; every document carries a
`transaction_types` verdict map whose `reject` and `review` entries are
evaluated first inside Always Deny and Always Review (`transaction_type:
<type>`). `policy_precedence.tla` abstracts the rule inventory as deny,
review, and approve families and models neither document selection nor
individual rules, so selection and the type rule add members to existing
families without touching the spec; no module, configuration, or metrics
change. Prose updated: `FORMAL_POLICY_MODEL.md` (snapshot as one
`NodePolicy`, per-file sidecars failing the whole load closed, selection
section and P10 restated over `PolicyFor`, Transaction Type Rule section,
anchors), `FORMAL_GUARDED_SIGNING_MODEL.md` (`CosignerPolicyFor` resolves to
the key's own document or the deny-all cosigner default; `NoPolicy` only when
no snapshot is loaded, an internal error; rejections expressed as
`transaction_type:<type>`, `cosigner_policy:reject_rekey`, and
`transfer_policy:route_miss`), `FORMAL_SIGNING_AUTHORITY_MODEL.md` (S12
restated over document selection). The 2026-10-07 closing note that a missing
per-witness-key entry rejects every request is superseded: a cosigner key
with no document of its own follows the node default, which is deny-all as
shipped but operator-replaceable. The P10 and S12 rows in
`FORMAL_TRACEABILITY.md` were not refreshed on the reviewed branch, which
still cited `policy.Config.ForKey`,
`TestEvaluateAlwaysReviewRulesUsesKeyOverride`, and
`TestEvaluateAutoRejectionRulesAppliesKeyOverrides`; they were refreshed when
the redesign merged (`407db644`). Both rows now cite
`policyruntime.NodePolicy.PolicyFor` and
`signing.authPolicyKeysFromRequest`, and anchor tests that exist:
`always_review_test.go::TestEvaluateAlwaysReviewRulesResolvesPolicyPerKey`
and `service_test.go::TestEvaluateAutoRejectionRulesResolvesPolicyPerKey` in
`internal/signerapp/signing`, with P10 also citing
`test/integration/policy_per_key_test.go`.

Drift review (2026-10-16, HEAD `9fbbb5a6`): range `09e24050..9fbbb5a6` (110
commits; the 2026-10-14 review was scoped to per-key policy, so this one
covers the whole range since the last full review). `make formal-test` (16
runs) and `make formal-test-deep` (8 runs) match their recorded outcomes and
metrics; metrics, the roadmap table, and every model header agree. The
approval coordinator, session ownership, store-root commit, enrollment queue,
guarded assembly, bounded cosigner, sign boundary, policy precedence, and
composition transcriptions hold. Notable range commits checked: shutdown now
cancels every HTTP request context (`41fdf774`), so parked approvals end
through `Cancel`, not a new fail-all caller; prompts carry server-generated IDs
(`fd176e8f`, AP3 wording updated); the signer refuses to sign anything other
than the approved plan (`ea4a9ec3`, a fail-closed conjunct inside the approval
and base gates); import clears a waiting request on an applied-not-durable
registry write (`9a46af3f`, modeled in the same commit); per-key policy
documents sit in existing generation leaf namespaces and are re-signed inside
the passphrase-change mint; rotating stage tables are a derivable cache
outside the generation; `rejectRekeyToRotating` is an unconfigurable Always
Deny member ahead of the policy document. Fixed here: two stale
`FORMAL_TRACEABILITY.md` test anchors (P2, A4 and its selection note), the
P10/S12 rows flagged on 2026-10-14 (already corrected), PS4 plan-preservation
wording (`validatePluginPlan`: canonical group ID, reported fee increases
only, canonical dummies) in `plugin_signing.tla` comments,
`FORMAL_PLUGIN_SIGNING_MODEL.md`, and `ARCH_PLUGINS.md`, AP3 and shutdown
notes, the enrollment notification scope note, the deny-source list in
`FORMAL_POLICY_MODEL.md`, rotating-key scope in
`FORMAL_SIGNING_AUTHORITY_MODEL.md`, planning anchors, the bounded base-gate
binding note, and the `CommitRoot` operation list (policy apply refused in
recovery; changepass leaves the runtime locked, not in recovery).

Open divergences (reported, not fixed; both predate or sit outside the
modeled guards and no signature is produced):
(1) RB4 on policy apply's uncertain commit: `policyapply.Commit` returning
`policy_commit_uncertain` makes `ApplyPolicy` enter recovery, but
`commitAndReload` returns before `ir.Reload()`, so the keystore stays bound to
the old generation while the root may select the new one; restore reloads in
the same case (`direct_restore.go`). RB1-RB3 hold. Options: reload whenever a
generation ID was minted (code), or model an uncertain commit that enters
recovery without binding and weaken RB4 to `~recovery => bound = root`.
Related edge: `ErrStoreRootCommitStateUnknown` is classified as a pre-commit
failure on apply and restore, so a root that did land would not enter
recovery.
(2) I10 on the rotating flow: `/sign/rotating/*` never calls
`validateKnownNetwork`; genesis must equal the key's bound network, and the
configured-network check happens only at the chain read, which on sign runs
after the approval gates, so an unconfigured network reaches policy and the
operator prompt before failing unavailable. Options: call
`validateKnownNetwork` before the gates in both rotating paths (code), or
document key-bound genesis plus the chain read as the rotating network
authority and scope I10.
Both resolved in code on branch `fix/drift-rb4-i10`: `commitAndReload` now
enters recovery and then reloads after an uncertain commit, as restore does
(`TestPolicyApplyUncertainCommitReloadsAndEntersRecovery`,
`TestUncertainPolicyCommitBlocksExecutionBeforeReload`), and both rotating
paths call `validateKnownNetwork` before any gate or chain read
(`TestRotatingRefusesANetworkThisNodeIsNotConfiguredFor`). The
`ErrStoreRootCommitStateUnknown` edge remains open.

Drift review (2026-10-31, HEAD `343fdd36`): range `9fbbb5a6..343fdd36` (100
commits). `make formal-test` (16 runs) and `make formal-test-deep` (8 runs)
match their recorded outcomes and metrics; both negative controls still fail
on their named properties. The traceability anchor sweep found every cited
file and named test present. The range did not touch the approval coordinator,
session ownership, store-root commit, enrollment queue, recovery binding, or
guarded assembly code (`approval/`, `adminserver/`, `genstore/`, `storepass/`,
`enrollqueue/`, `enrollment/`, `templates/`, `backupadmin/`, `keystore/file.go`
are unchanged); `productruntime/runtime.go` and `daemon/server.go` gained only
rotating status and recovery state, not queue or registry publication. The
`d2bd5ea5` uncertain-commit recovery order was resolved in the previous
review. Checked in modeled signing areas: `04291e8c` makes `user_auto_approve`
satisfy every forced review requirement (`requestGroupApprovalWithContext`,
single-transaction and component gates) while hard rejections still run first,
which `policy_precedence.tla` and `composition.tla` already express
(`Decide`: deny, then review satisfied by auto-approve) and the spec comment
was updated in that commit; protocol rekeys to a signer-proved rotation stage
are excluded from warning analysis, which only removes a review trigger inside
the review family. `655349ae`/`30fc4766`/`edfa993d` add a bounded-admin rekey
target refusal before policy and again at release; it is an extra fail-closed
conjunct on the admin path and does not change the base-gate order or the
sentry-bypass property in `bounded_cosigner.tla`. `76769767` hardens the
rotating single-transaction planner and approval binding; rotating remains
outside the models. No divergence found; nothing to fix.

New-surface candidates (no spec covers them): the rotating flow has grown
since the last review (`rotate recover` with per-unlock recovery grants keyed
by the lock generation, one-time leaf choice and release memory with
leaf-family spend holds during restore, SLH-DSA stateless stages), adding to
the already listed rotating model-extension candidate; the release-memory
rebuild from the audit log at unlock and the recovery allowance reset on
lock-generation change are the durable and runtime transitions a rotating
model would need first.

Follow-up (2026-10-31): `rotating_leaf_release.tla` models the rotating
leaf-family release memory, the first rotating-flow model (it narrows the
rotating model-extension candidate below to the leaf choice; the prepare-time
`rekey_to` mutation, stage-proof, timing, and open-test refusals, and the
stage-table recovery grants remain unmodeled). LF1-LF3 hold over 6,868,682
states (depth 34; deep 46,925,814 at depth 38) with the stated loss sources
(failed audit write, lost log entries, failed restore) tagged and excluded from the
claim. Two negative controls each violate LF1: `WaitForRestore = FALSE`
(sign before the post-unlock restore) in 259 states at depth 6, and
`SeqGuard = FALSE` (a stale status observation erases a newer release) in
1,918 states at depth 9. Prose companion
`FORMAL_TLA_ROTATING_LEAF_RELEASE_MODEL.md`; traceability section added. The
gap found while writing it, that no Go test drove `SignRotatingWithContext`
through the restore wait, is closed by
`TestRotatingLeafSignWaitsForTheReleaseRestore` (verified to fail with the
`AwaitRestored` call removed). The check at leaf choice later made that test
pass without the wait, so `TestRotatingSignWaitsForARestoreAndThenSigns` now
detects the removal.

Model-extension candidates: the rotating flow (`/sign/rotating/prepare` and
`/sign/rotating/sign`: same slot classes and gates, but a prepare-time
`rekey_to` mutation and post-approval stage-proof, timing, and open-test
refusals that no model represents); plugin presign-plan's post-sign
`verifySignedAgainstPlan` check (no conjunct or dummy slot class in
`plugin_signing.tla`); the approval-binding refusal after Approve in
`approval_composition.tla` (currently a sound over-approximation); and the
coordinator's Queued-to-failed path when the post-turn client recheck or the
send fails (folded into Cancel/Failed today).

Drift review (2026-11-03, HEAD `c6ffc6b7`): range `343fdd36..c6ffc6b7` (168
commits, 137 non-merge). `make formal-test` (19 runs) and `make
formal-test-deep` (9 runs) match their recorded outcomes and metrics; all four
negative controls still fail on their named properties. `metrics.json` matches
every model status header. The range did not touch the approval coordinator,
guarded assembly, bounded cosigner, or plugin signing code. Checked: `23b494e2`
adds a two-minute pre-auth login deadline (`AuthOutcomeTimedOut`); it fires
only on a read, so always before a passphrase verifies, and leaves through the
same disconnect defer as a failed auth with `cleanupRuntime` false, which
`session_ownership.tla`'s `Exit` already covers (comment updated). `62ca8e6e`
makes `asa_set.json` and its sidecar optional generation authority, pinned in
the inventory and seal like `default.json` and re-signed inside the staged
generation on passphrase rotation; the mint order, exact-input pinning, and
single root rename in `store_root_commit.tla` are unchanged. `22e65243` adds a
new store-commit caller, `admin/asaset.go::mutateASASet` (ASA confirm/remove):
it refuses in recovery and calls `SetRecovery` inside `WithStoreMutation` on an
uncertain commit (then reloads) and on a failed reload, matching
`recovery_binding.tla`'s `CommitRoot`/`ReloadFail`; added as a stand-in in the
model doc and the RB2 anchors. No Go test pins its recovery-before-release
order the way `TestPolicyApplyEntersRecoveryBeforeReleasingTheLock` does for
policy apply; that is a test gap, not a divergence. `productruntime/runtime.go`
gained ASA set, policy alert, and stage-work wake state only; queue and
registry publication are unchanged. `44156763`/`84e8c055` move client and
cosigner verdicts into `policyeval.Evaluate` (Deny, then `ReviewRule`, then
`ApprovalRule`, then the operator default; cosigner Approve/Reject only),
which is `policy_precedence.tla`'s `Decide`; `ec685803` drops the self no-op
routing exemption so routing (deny tier) judges it before auto-approval, which
only removes a bypass of the deny tier. The rotating sparse-recovery commits
(`0ae80999`, `31389c1a`, `934e20b1`) do not change the leaf-release guards:
`ObservedSeq` is still read before the chain read, the sign path still calls
`AwaitRestored`, and release memory feeds stage search only as a candidate,
never as an observation. The audit bounding commits (`1aa80b46`, `c13a7e56`,
`d4729f33`) bound string fields only (transaction IDs and addresses fit), so
`ROTATING_RELEASE` entries keep their leaf fields and still load at unlock, and
oversized refused requests can no longer rotate release history out of the log
(one of `rotating_leaf_release.tla`'s tagged loss sources). Anchor sweep: one
stale anchor fixed: PS6 cited `signing/approval.go::EvaluateAutoApprovalRules`,
removed by `44156763`; it now cites `policyeval/policyeval.go::ApprovalRule`
fed by `approval.go::planFacts`. Every other cited file and named test exists.
No divergence found.

Drift review (2026-11-07, HEAD `f6385272`): range `c6ffc6b7..f6385272` (142
commits, 103 non-merge). `make formal-test` (21 runs) and `make
formal-test-deep` (9 runs) match their recorded outcomes and metrics; all seven
negative controls still fail on their named properties. `metrics.json` matches
the model status headers. Call sites of the store-root commit, `storemut`,
`BindStoreRootSelection`, session displacement and promotion, approval fail-all,
assembly, and `PublishSnapshot` are unchanged, and the range did not touch the
approval coordinator or plugin signing code. Checked: `49a60365` routes guarded
and bounded verification through `sigconstruction`; check order and failure
outcomes are unchanged, an unsupported base is refused where a failed
verification was, and bounded classification did not change, so
`guarded_assembly.tla` and `bounded_cosigner.tla` hold. `56eefed1` touched
session code only to zero serialized responses, and its `ParseStoredPayload`
keeps every strict decode check (S9 anchor updated). The rotating restore and
reset changes (`236cf13e`, `cad57882`, `e6a6e982`, `11504a8a`) updated
`rotating_leaf_release.tla` in the same commits, and `2651c553`'s
`!StatelessHash` test selects the same families as the model's leaf family.
`prepare_generate_key` (`3ed5a757`) is read-only and grants nothing, because
generation repeats every check. #209 and #210 changed filenames and client file
guards, outside every model apart from the anchors they updated.

Model-extension candidates: (1) the rotating sign path's lock gate (`0ece719a`):
`keyUse` cancels on lock, lock waits for holders, and `releaseRefused` runs again
after the seed closes and after the last audit write. `rotating_leaf_release.tla`
checks leaf reuse and models `Lock` only through release memory, so "no rotating
signature leaves after a lock" is covered by `rotating_lifecycle_gate_test.go`
alone. Recommended: extend that spec with this property. (2) Mnemonic export
(`56eefed1`), a new secret release ordered as fresh passphrase, mutation lock,
key-use window, full `ParsePayload`, delivery, then audit: record as out of
model unless the key-use property lands, which would cover its lock step.
(3) `rebuildPreparedRotatingGroup` (`2fa04553`) and the bounded templates, general
provider, and timelocks (`cbd0ed0b`, `b5cc35b4`, `4c4cfeb7`, `864520ac`): out of
model. The first is a deterministic pre-release check, and the others are
on-chain program properties that the golden and AVM tests own. Follow-up (same
day): candidate (1) is modeled in `key_use_lock.tla` rather than as an
extension of `rotating_leaf_release.tla`, whose state space is already in the
millions; the lock path is shared with mnemonic export and the stage table
worker, so the new module covers candidate (2) too.

New-surface candidates: the policy apply reviewed-snapshot precondition
(`1f6fde35`, `policy_snapshot_changed`) is a pre-commit compare-and-swap that
only refuses, outside every model's scope. The rotating stage tables are now
sparse and recover a live stage without rebuilding history, and restore
publishes rotating stage hints after a successful mutation; both extend the
already listed rotating stage-table recovery candidate rather than adding a
new one.

2026-11-08, account overlays phase 5: the dedicated cosigned account type
(flow `cosigner1`) retired, and
`guarded_assembly.tla` with it, along with its cfg, its metrics row and both
companions (`FORMAL_TLA_GUARDED_ASSEMBLY_MODEL.md` and the English
`FORMAL_GUARDED_SIGNING_MODEL.md`). A8, the one assembly check the cosigned
flow keeps, moved into `bounded_cosigner.tla` as `A8_PassthroughTxidBound`:
the abstract `passthrough` input became the code's three checks (decoded
txid, signature present, no locally held cosigned signer). TLC: 2,127,872
distinct states, depth 4; dropping any one of the three conjuncts violates
`Safety`. A1, A3, A6, A7 and A14 described the dedicated account's user
component and its assembly and retired with it. A2, A4, A5, A9-A13 and A15
moved to the Bounded Cosigner section of `FORMAL_TRACEABILITY.md`, their prose
to the bounded cosigner companion; A2 now covers cosigned accounts on a plain
or bounded host, with a new test (`TestPlainSignRefusesACosignedAccount`). The
plain host (`plain1`) and the lifted product restrictions change no model: the
cosigned flow's paths and gates are the same on either host, which differs only
in which transactions classify onto the spend path, abstracted as `classified`.

Drift review (2026-11-09, HEAD `b27b250e`): range `f6385272..b27b250e` (69
commits, 63 non-merge: the account-overlays stack, phases 2 to 6.5, PRs
#217-#224, and `key_use_lock.tla`). `make formal-test` (26 runs) and `make
formal-test-deep` (10 runs) match their recorded outcomes and metrics; all
twelve negative controls still fail on their named properties. The range did
not touch the approval coordinator, store-root commit, enrollment queue,
plugin signing, or rotating leaf-release code. Session ownership code
(`ipc.go`, `session.go`, `displacement.go`, `manager.go`) is unchanged; the
admin protocol major version moved to 8, rejected before the passphrase as
before. `keystore/file.go`, `PublishSnapshot` and the planner snapshot gained
only a `BaseKeyType` field, and `admin/service.go` renamed the generation
settings, which write `config.yaml`, not the store root, so
`recovery_binding.tla` holds. `ApprovalWait` wiring is unchanged.
`key_use_lock.tla` landed in the range (`6e2b5d2e`) and holds against
`KeyUseContext` (refuses while locked, under `keyUseMu`), `drainKeyUsers`
(cancel, then wait), `performLockCleanup` (drain before the session clear),
`SignRotatingWithContext` (lock generation captured, `releaseRefused` before
the seed is used, seed closed and key use ended before the audit write, a
final `releaseRefused`) and `ExportKey` (a context check on each side of the
read, delivery inside the key use). `bounded_cosigner.tla` changed in the
range with its bookkeeping (`5b44df67` admin key removed, `61c00b9c` and
`74e8f042` cosigned and listed rekeys, `0a68bbcc` A8) and holds against the
code after phases 6 and 6.5: the base gate runs `ValidateFrozenComponentContext`,
`validateBoundedComponentPlan`, `approveGroupWithPlanContext` and
`checkApprovalBinding` before `signBoundedBaseComponent`; the client asks the
cosigner only after every base component and context position, and only for
paths that need it; assembly decides the path again through
`boundedAccountPath`, requires the receipt, the base signature and on a
cosigned path the cosigner signature, refuses a presented cosigner signature
on a listed rekey, and `validateCosignedPassthrough` keeps the three A8
conjuncts; any failure returns no group. Phase 6.5's Ed25519 bounded2 account
with a cosigner (`bounded_construction.go`, `composeddsa/bounded_support.go`)
adds a base to the same flow, verified through the base's construction, which
`receipt` and `baseSig` abstract. The sign boundary, policy precedence and
composition models see removals only (the bounded admin route and
`PrepareBoundedAdminWithContext` in `5b44df67`, the user component role and
`cosigner1` in `23550e0d`); the three-way `rekeys` setting (`efd15370`, where
an unset value rejects every rekey), the listed-rekey warning scope
(`dfe5408d`) and `bounded_rekey_requires_review` (every bounded rekey,
satisfied by user auto-approve) change members of the deny and review
families, not their order. Anchor sweep: every cited file, named function and
named test in `FORMAL_TRACEABILITY.md` exists. Fixed here: the bounded cosigner
companion's status header still gave phase 4's 531,968 states (now 2,127,872,
as `metrics.json` and its own body say), and it and a `bounded_cosigner.tla`
comment described a Falcon-signed receipt minted during spend signing (it is
signed by the account's base, Falcon or Ed25519, on all three paths since
phase 5); the companion no longer calls the retired assembly model a
complement; `FORMAL_TEST_GAPS.md`'s user-component gating entry, which cited
the deleted `component_gate.go` and the retired `cosigner1` choreography,
moved to the closed notes; `FORMAL_SIGNING_AUTHORITY_MODEL.md` no longer says
no model covers the rotating flow; `FORMAL_TXN_PLANNING_MODEL.md` names the
one cosigned flow. No divergence found.

New-surface candidates: none needs a model. Recorded as out of model, each a
single fail-closed check pinned by Go tests: a listed rekey on ordinary
`/sign` (`c9ac91db`) is refused at classification before policy when its
target is not listed, and at release the list is rebuilt from the spending key
and its root compared again; the signer's completed-workflow table is kept
apart from generation admission (`ba635f3a`) and refuses at release, through
`boundedSpendingProofVerifies`, a base its workflow cannot complete; a key
record whose rekey-to list root disagrees with its metadata is refused at
load (`74e8f042`). apadmin's archive and generations discard routing
(`c2386189`) reaches the existing RB1-anchored handlers and adds no daemon
caller.

Follow-up (2026-11-15): `rotating_leaf_release.tla` gained a lagging node. A
status pass's chain read may now show any stage the account has already left
(`NodeMayLag`), and the clear is guarded by `NextStageGuard`: the memory is
forgotten only when the read shows the stage the remembered release hands the
account to (`RotatingStatus`, `rec.NextAddr`). An external audit found the gap
the old model could not show, because its `Observe` always read the true
chain: a read made after a release, from a node that was behind, showed an
earlier stage, cleared the live stage's history, and the next transaction
reused a leaf. LF1-LF3 hold over 7,871,090 states (depth 34; deep 54,796,612
at depth 38). The new negative control `rotating_leaf_release_negative_lag.cfg`
(`NextStageGuard = FALSE` with a lagging node) violates LF1 in 9,542 states at
depth 12. `_negative_seq.cfg` now turns `NextStageGuard` off as well and has
no lagging node (9,273 states at depth 12, unchanged): with `NextStageGuard`
on, a read made before a release never shows the stage that release hands the
account to, so the sequence guard decides nothing in this model; the code
keeps it. The other controls moved with the larger state space (`_wait` 813,
`_recheck` 493, `_cut` 6,629). Out of model, pinned by Go tests:
`ReleaseMemory.record` never lets an earlier stage's release replace a later
stage's history (a sign on a lagging read is not modeled), and the stage table
worker publishes a pass's status only in the lock generation the pass ran in
(`lockRuntime.WhileGeneration`, a read-side check that adds no transition to
`key_use_lock.tla`).

Follow-up (2026-11-15, recovery): entering recovery from the unlocked state
now ends the unlocked session (`runtime.Runtime.SetRecovery` and
`TryRecovery` advance the session generation, a counter kept apart from the
one the unlock fence compares, and `productruntime` cancels the key uses the
session handed out; nothing is cleared, since recovery keeps the keyring). Before, an
unlocked, recovery, unlocked round trip left no trace: a rotating signature
was returned across it during the audit write, where the equivalent lock
round trip withheld it, and an account the session's restore had skipped
could come back through the reconcile and sign with its leaf history missing.
`key_use_lock.tla` gained `EnterRecovery`, `LeaveRecovery`, a ghost `ended`
and the guard `RecoveryEndsSession`; KU1 now covers a recovery as well as a
lock: 587 states at depth 13 (deep 886 at depth 15), and
`key_use_lock_negative_recovery.cfg` violates KU1 in 270 states at depth 8.
The depths fell although the model grew, because a recovery and its
reconcile are two steps where a lock and an unlock are four, so the bound on
transitions is reached sooner. Its other controls
moved with the state space (`_recheck` 165, `_generation` 267, `_drain` 105,
`_register` 137, `_register_export` 479). `rotating_leaf_release.tla` gained
an account that may be absent at an unlock (`absent`), a `Recover` round trip
and the same guard, standing there for the generation advance together with
the memory serving only the session it was restored for
(`ReleaseMemory.ServeSession`): 14,592,306 states at depth 31 (deep
100,666,564 at depth 35), and `rotating_leaf_release_negative_recovery.cfg`
violates LF1 in 12,942 states at depth 12 (`_wait` 605, `_recheck` 468, `_cut`
3,085, `_seq` 14,863, `_lag` 15,008). Out of model, by the user's decision a
documented operator step and not a guard: an account that returns by a plain
reload in the same session (a restore that commits cleanly, or an import,
after the session's restore skipped the account) has no hold;
`USER_STORE_MGMT.md` says to lock and unlock after it. Also out of model: the
sign reads its session before its approval, so a recovery during a pending
approval withholds the signature (a Go test pins it), and the rotating
recovery memory's grants and allowances, keyed by the same generation, begin
afresh after a recovery. `AGENTS.md` names `SetRecovery` in
the `key_use_lock.tla` row.

Drift review (2026-11-16, HEAD `e2377660`): range `b27b250e..e2377660` (386
commits, 285 non-merge: the restrictions work, the transaction and Codex
audit fixes, LogicSig argument targets, the rotating stage constant and
Indexer lookup, and PRs #292-#294). `make formal-test` (29 runs) and `make
formal-test-deep` (10 runs) match their recorded outcomes and metrics; all
fifteen negative controls still fail on their named properties. The range did
not touch the approval coordinator, session ownership, store-root commit or
enrollment queue code (`productruntime/runtime.go` changed only outside the
registry and queue publication; `ErrAppliedNotDurable` is still the queue's
own, apart from the settings' `fsutil.ErrPublishedNotDurable`). `ApprovalWait`
is still always set (60 seconds when unset, 30 seconds to 30 minutes when
configured, not writable from apadmin). `bounded_cosigner.tla` holds: the base
gate order, the cosigner asked only after the base components, assembly's
receipt, base and cosigner requirements, the refused cosigner signature on a
listed rekey, atomic output and the three A8 conjuncts are in place; the
passthrough decode moved to `canonical.DecodeSignedTxn` with the checks in the
same order, and `signedTxnHasSignature` now refuses a multisig with no signed
subsignature. `plugin_signing.tla` changed in the range with its bookkeeping
(PS8, the rekey target rule) and holds; the non-interactive refusal for a
pregrouped-signed group moved from `reviewPregroupedSigned` into
`CheckPluginGroup`, before rendering, and the plan check moved into
`clientsign.ValidateOriginalPositions`. The sign boundary, policy precedence
and composition specs are unchanged and hold: three request modes with unknown
JSON fields now refused by the handler's decoder, the deny, review, approve,
default order in `policyeval`, and reject before any approval in `gate.go`;
the signer invariants (`rejectSignerInvariants`) run before policy as members
of the always-deny class. `recovery_binding.tla` has no code movement in the
range. `rotating_leaf_release.tla` and `key_use_lock.tla` hold against the
code after #292 and #293, guard by guard; the Indexer lookup adds no source of
an observed stage (its candidate is derived from the seed and accepted only
when it equals the authorizer the worker read from algod, and the sign path
never calls it); the `KeyUseContext` callers are the export and
`RotatingDeps.keyUse`, the latter reached from the sign, the stage deriver and
`treeFrontier`. Anchor sweep: every cited file, named function and named test
in `FORMAL_TRACEABILITY.md` and the companions exists. Fixed here: row KU1
named `lockGen` for `Lock` and `SetRecovery` (the session counter since #293,
advanced by `TryRecovery` too); row KU2 and the key-use companion did not name
`treeFrontier`, a registered key use; row I2 placed the mixed-mode refusal in
`planner.go` (it is in `GroupSignRequest.Validate`); row RB2 did not name
`direct_rollback.go`; `plugin_signing.tla` and its companion still listed
non-canonical encoding as a gap (it is checked, and not modeled) and the spec
comment placed the fail-closed refusal in `reviewPregroupedSigned`;
`rotating_leaf_release.tla`'s comment on `RecoveryEndsSession` now names
`TryRecovery`.

Open, older than this range, reported and not changed here:

- RB4 does not hold for one path. A restore rollback whose commit is
  uncertain and whose root is visibly the new generation enters recovery
  without reloading (`backupadmin/direct_rollback.go`), so the binding stays
  on the old generation until a reconcile. Restore and policy apply reload
  first. Signing is refused in recovery and maintenance authenticates the
  root itself, so RB1 to RB3 are unaffected.
- `rotating_leaf_release.tla` starts with the memory held. In the code a
  zero-value `ReleaseMemory` is open until the stage table worker's goroutine
  runs its first `Reset`, and a signer with a passphrase helper is unlocked
  before that goroutine is started. The HTTP listeners start after it, so a
  sign would have to arrive before the goroutine's first statement runs.
- `ReconcileStore` enters recovery on a failed reconcile after the store
  mutation lock is released; whether a stale cache can be served in that
  interval was not established.
- `key_use_lock.tla`'s `Unlock` needs `Wipe` done; nothing found in the lock
  runtime stops an unlock that begins after `Lock` moved the state while
  `performLockCleanup` is still running. Not established either way.

New-surface candidates, none modeled here: the settings rule that a
restrictive boolean is published before its save and reported unsaved
(`admin/service.go::updateAdminSettingLocked`), a publish-then-save ordering
no formal document mentions (new small model: the value in effect is never
more permissive than the file's); the signer invariants before policy, of
which the valid rekey target one judges every position, passthrough, foreign,
contextual and dummy included (`policy_precedence.tla` or `sign_boundary.tla`:
no group is released with a rekey to a held invalid target at any position).
Recorded as out of model, each a single fail-closed check pinned by Go tests:
a contextual position naming a held account is sized from the signer's
records on `/sign/component` and stays foreign to that request
(`ValidateFrozenComponentContext`); a transaction the network never accepts is
refused before key lookup (`validateTransactionBounds`); the Indexer stage
candidate, as above; the stage number is checked before any key signs
(`stagesign.CheckStage`). The default plugin flow is still not enumerated in
`plugin_signing.tla`, though it now shares `CheckPluginGroup` and PS8.

Follow-up to the 2026-11-16 review, decided the same day. Fixed in the code:
a restore rollback whose commit is uncertain now reloads after entering
recovery, as restore and policy apply do, so RB4 holds on that path
(`TestDirectRollbackReportsVisibleDurabilityUnknownAndEntersRecovery` counts
the reload); the stage table worker's service holds the release memory in
its `Start`, before the worker goroutine exists, so the memory is never open
ahead of the worker's first step
(`TestStageTableWorkerServiceHoldsTheMemoryBeforeTheWorkerRuns`), and `Run`
holds it when it creates the signer, so the hold does not depend on the order
the services start in. Settled
without a change: a failed `ReconcileStore` on an unlocked signer serves
nothing stale in the interval before it enters recovery, because a reconcile
never moves the root (it quarantines non-authoritative generations and
discards staging residue), every failure path of the reload either leaves the
cache of the still-selected generation or publishes an empty one, and the
late `SetRecovery` only adds a refusal. Both candidates are now models:
`setting_publish.tla` (SP1 to SP4, two negative controls) and
`signer_invariants.tla` (SI1 to SI4, two negative controls, with a deep
configuration). They are separate modules because `sign_boundary.tla` and
`policy_precedence.tla` each say to add one rather than grow, and
`composition.tla` copies their operators. `make formal-test` now has 35 runs
and `make formal-test-deep` 11; nineteen negative controls.

Established by this follow-up and fixed on 2026-11-17 (below): `key_use_lock.tla`'s
`Unlock` is enabled only once `Wipe` is done, and the code does not enforce
that. `runtime.Lock` advances `lockGen` and releases the state mutex before
its cleanup runs, and `TryUnlock` reads `lockGen` when it starts, so an unlock
that begins during the cleanup's drain passes the fence and publishes the
unlocked state. `KeyUseContext` refuses only by that state, so a key use then
registers during the drain with a context the lock never cancels, the lock
waits for it as well, and the cleanup then clears the session and the
keystore of a signer that reports unlocked (KU2's register guard does not
hold on this path). The entry is a lock on disconnect with a new admin
session authenticating before the drain ends. No key material outlives a
session it was not loaded in, since the late key use belongs to an
authenticated unlock, but the signer is left unlocked with no keys until a
lock and unlock. Options: make `TryUnlock` and `TryRecovery` wait for a
cleanup in progress before they read `lockGen`, or refuse while one runs;
then add the mutation to the spec (`Unlock` from `draining`) as a negative
control.

Fixed 2026-11-17: `TryUnlock`, `TryRecovery` and `FinishMaintenance` now wait
for every on-lock cleanup already decided to return before they read
`lockGen` (`awaitCleanups`), so an unlock can no longer begin between a
lock's state change and its session clear. A cleanup is counted in the same
critical section that moves `lockGen`, including the one an unlock runs when
it loses to a racing lock. `key_use_lock.tla` gained the guard
`UnlockWaitsForCleanup`, the property KU4 (the session is never cleared while
the signer is unlocked) and the negative control
`key_use_lock_negative_unlock.cfg` (111 states at depth 5); its positive runs
are unchanged at 587 and 886 states. `make formal-test` now has 36 runs,
twenty of them negative controls.

Drift review (2026-11-17, HEAD `6265bbf5`): range `e2377660..6265bbf5` (53
non-merge commits: the signing request review, the Ed25519 cosigner key type,
and the three follow-ups above). `make formal-test` (36 runs) and `make
formal-test-deep` (11 runs) match their recorded metrics. The anchor sweep is
clean, and `metrics.json` agrees with the module table and the status
headers.

Hold against the range: `approval_coordinator.tla` and
`approval_composition.tla` (the prompt gained a typed review as data; the
rechecks, the turn release and the three fail-all callers are unchanged, and
the approval wait still cannot be zero through `ParseApprovalWait`,
`NewRuntimeConfig` and `approvalWait`); `sign_boundary.tla`,
`policy_precedence.tla` and `composition.tla` (`gate.go`, `execution.go` and
`policyeval/` have no change; the notice severity is display only, since
policy counts findings and never reads severity); `bounded_cosigner.tla` (an
Ed25519 cosigner takes the same component, gate and assembly path, and the
receipt binds the cosigner key type); `plugin_signing.tla` (the lookalike
lines are printed, not decided on); `rotating_leaf_release.tla` (the order in
`SignRotatingWithContext` is intact and the memory is held from the signer's
creation); `recovery_binding.tla`; `signer_invariants.tla`;
`setting_publish.tla`. `session_ownership.tla`, `store_root_commit.tla` and
`enrollment_queue.tla` had no code movement.

Fixed here: the signer invariants companion and `ARCH_SIGNING.md` said a
cosigner has nothing for the valid-target invariant to refuse. Since
`b5c1d834` and `7a80e62a` it reads the addresses of the node's own Ed25519
cosigner keys and refuses a request whose set it cannot build; both passages
now say so, and SI1's row names `runCosignerGates`, `cosignerKeyAddresses`
and the cosigner test. The spec is unchanged: it takes the invalid-target
flag as given.

Divergence, open: KU4 does not hold on two paths `fcd3f2b7` left, and the
note above overstates that fix. Both were reproduced against the lock
runtime alone; neither releases a signature, and both end with the signer
reporting unlocked over a cleared session, as before the fix.

- A losing unlock's cleanup. `TryUnlock` and `TryRecovery`, on finding that
  `lockGen` moved, run the on-lock cleanup without moving `lockGen`
  themselves. A `Lock` on an already locked signer moves `lockGen` with no
  cleanup, so a second unlock that starts after it finds no cleanup to wait
  for, reads the same `lockGen` the first unlock is about to lose to, and
  publishes unlocked; the first unlock's cleanup then clears that session, or
  already has. `awaitCleanups`' comment, that a cleanup beginning after it
  returns moves `lockGen` first, is false for this cleanup. The spec has no
  action for it. Options: make the losing unlock a full lock (state, `lockGen`
  and session move in the critical section that decides its cleanup), which
  the spec's `LockState` already describes; or downgrade KU4 to the path the
  spec models and say so.
- Recovery during a cleanup. `SetRecovery` moves a locked signer to recovery,
  a cleanup in progress included, and `PromoteRecoveryToUnlocked` then
  publishes unlocked without waiting. The spec's `EnterRecovery` is enabled
  only from the unlocked state. Whether an admin session can reach a
  store-commit failure and then a reconcile while a lock drains is not
  established. Options: `SetRecovery` acts only on an unlocked or recovering
  signer, with `EnterRecovery`'s guard as its transcription; or the promotion
  waits for cleanups and the spec gains `EnterRecovery` from the locking
  states with a negative control.

New surface, none needing a model: the review an operator sees and the
approval digest are computed from one plan in one function
(`approveGroupWithPlanContext`) and each signer rechecks the binding before
it signs, a Go-level contract no spec states; lookalike findings are shown
and never force a review; the review's chain read runs after every gate and
decides nothing; the Ed25519 cosigner's other rules run at generation or key
decode. Out of model by design: a listed rekey to the account's own Ed25519
cosigner address is warned about at generation and never reaches the
cosigner. Not established: whether every cosigner key's public key reaches
the planner snapshot; if one does not, a cosigned rekey is refused, not
passed. Stale and harmless: `signing/approval.go`'s fallback
`defaultApprovalWait` is still 60 seconds.

Fixed 2026-11-18: a losing unlock's cleanup (the first open divergence
above). A `TryUnlock` or `TryRecovery` that finds `lockGen` moved now locks
the runtime as `Lock` does, moving `lockGen` and the session in the critical
section that decides its cleanup (`lockForCleanupLocked`), so a session
another attempt published ends, and an attempt still in flight loses too.
`FinishMaintenance` now publishes unlocked only if the signer was unlocked
when the maintenance began, so a lock that landed just before it stays in
force, and a maintenance that ends locked clears what it reloaded the same
way, since no later `Lock` of a locked signer would. `key_use_lock.tla`
splits `Unlock` into `UnlockStart` and `UnlockFinish` over two attempts,
which may start from any state with no cleanup running, lets `LockState`
start from locked (`BeginMaintenance`, and a maintenance that ends locked),
adds `LockInactive` (a `Lock` on a signer already locked) and the guard
`LoserLocks`, and gains the negative control
`key_use_lock_negative_loser.cfg` (2700 states at depth 10). The positive
runs grow to 3616 states at depth 18 and, deep, 5588 at depth 19, and every
other key-use negative control still fails on its own property.
Republication is not modeled; three Go tests pin it. `make formal-test` now
has 37 runs, twenty-one of them negative controls.

Aligned 2026-11-18: the recovery reconcile now enters recovery before it
releases the store mutation lock, the order `BeginReload` and `ReloadFail`
with `RecoveryBeforeRelease` transcribe. `ReconcileStore` used to call
`SetRecovery` after `reconcileReloadAndPromote` had returned. The 2026-11-16
review above settled that interval as harmless (a reconcile never moves the
root, and every failed reload leaves the selected generation's cache or an
empty one), and that still holds: this is a transcription alignment, not a
safety fix. `reconcileLocked`, the locked work, enters recovery itself. The
recovery-exit rescan after a restore or rollback passes
`enterRecoveryOnFailure=false`: it starts in recovery, so a failure leaves
it there, and a lock that came in meanwhile stands, as it does anyway now
that `SetRecovery` leaves a locked signer locked (the "Recovery during a
cleanup" fix below). A promotion refused after a clean reload enters no
recovery. The spec is unchanged; RB2's row names `reconcileLocked`,
`TestAFailedReconcileEntersRecoveryBeforeReleasingTheLock` and
`TestARecoveryExitRescanKeepsALockThatCameFirst`.

Fixed 2026-11-18: recovery during a cleanup (the second open divergence
above). `SetRecovery` now does nothing on a locked signer, a lock's cleanup
in progress included, since `Lock` sets the state first; that is
`EnterRecovery`'s guard, so the spec is unchanged. A store mutation that a
lock overtook leaves the signer locked, which refuses signing and key writes
as recovery does (RB2, RB3).
`TestALockDuringAnAdminOperationUnderTheKeyringCompletes` pins it.

Fixed 2026-11-18: the `ErrStoreRootCommitStateUnknown` edge (open since the
RB4 and I10 divergences above). Policy apply, the ASA set, restore and
rollback classified a root commit whose root could not be read back, or
matched neither the old record nor the candidate, as a failure before
commit, so a root that had landed was served from the old generation
without recovery. They now treat it as uncertain
(`genstore.RootCommitUncertain`), as for unconfirmed durability: recovery,
and a reload where the caller already reloads. A passphrase change in that
state still ends locked, and its error now says the new passphrase may be in
effect. The spec is unchanged: `CommitRoot` already stands for every commit
that may have moved the root. RB2's row names the four new tests.

Changed 2026-11-18: `enrollment_queue.tla`'s `Reject` now requires the
registry synced, as `RejectEnrollment` re-publishes a registry left unsynced
before its already-enrolled check (`ensureRegistryDurableLocked`). The check
read the runtime's registry, which after a failed publish whose file could
not be read back was an empty placeholder, so the request of an enrolled key
could be dropped (EQ6). That unreadable state stays outside the model; the
companion describes how the code now handles it. The positive runs drop to
2216 states at depth 11 and, deep, 11581 at depth 15; the negative control
is unchanged.

Fixed 2026-11-21: an unlock in flight published over a recovery entered
after it began. `TryUnlock` fenced its publish on `lockGen` only, and
entering recovery moves the session, not `lockGen`, so a second unlock of
an unlocked signer, or one begun in recovery, published unlocked over the
recovery an uncertain policy, ASA set or rollback commit entered while it ran
its passphrase checks and reload. `TryUnlock` now reads the session with
`lockGen` and, when only the session moved, publishes nothing, runs no
cleanup, and answers `RecoveryDuringUnlockMessage`, which `UnlockIdentity`
reports as `recovery_blocked`; `enterRecoveryLocked` moves the session on
every entry, one from recovery included. `commitAndReload`'s second
`SetRecovery` is gone. `key_use_lock.tla` gains `ulRecov`, a ghost
`overRecovery`, `EnterRecovery` from recovery, the guard
`UnlockFencesRecovery` in `UnlockFinish`, the property KU5 and the negative
control `key_use_lock_negative_publish.cfg` (88 states at depth 4). The
companion's note that a winning `TryUnlock` publishes over any state is
replaced. The positive runs grow to 6748 states at depth 18 and, deep, 10957
at depth 19; KU1 to KU4 still hold, and every other key-use negative control
still fails on its own property (counts in `metrics.json`).
`recovery_binding.tla` is unchanged. Model-extension candidate: an unlock
that begins in recovery reconciles under the store mutation lock, then
reloads and publishes outside it, a way out of recovery no model has.
`make formal-test` now has 38 runs, twenty-two of them negative controls.

Changed 2026-11-21: KU5's ghost read the flag its guard reads, so a mutation
of `EnterRecovery` that moved the session only from the unlocked state (the
old `enterRecoveryLocked`) still passed `Safety` at the same 6748 states.
`key_use_lock.tla` now gives KU5 its own history, `ulSawRecov` (recovery was
entered since the attempt began, whatever moved), splits the guard into
`UnlockFencesRecovery` (the fence) and `RecoveryReentryMovesSession` (an
entry from recovery moves the session), and gains the negative control
`key_use_lock_negative_reentry.cfg` (243 states at depth 5). The positive
runs are unchanged at 6748 states at depth 18 and, deep, 10957 at depth 19;
`key_use_lock_negative_recovery.cfg` grows to 1366 states at depth 8, where
the ghost and the fence's flag now differ, and still fails KU1. `make
formal-test` now has 39 runs, twenty-three of them negative controls.

Changed 2026-11-21: an unlock request on a signer already unlocked ran a
full reload under the session in service. The reload replaced the keyring,
and one that failed after opening it closed it again, so the signer said
unlocked and could not sign; it also republished the policy, the key maps
and the source token index over changes made since it read them.
`UnlockIdentity` now answers such a request from the session
(`AnswerIfUnlocked`, which holds the store mutation lock across the check and
the request's reconcile, and `AnswerFromSession`, which answers only for a
session the signer stays unlocked in from before the passphrase check to
after it; nothing is reconciled, loaded or published), and a request whose
reconcile or load fails asks the session again before it enters recovery.
`productruntime.TryUnlock` runs attempts one at a time (`unlockMu`), asks
the session again under the store mutation lock before it loads, and holds
that lock to the end of the load; an attempt the session answers ends
there, before the fence (`errAnsweredFromSession`). `UnlockCheck` is the
confirmation that the session still holds. The recovery reconcile's locked
work (`reconcileLocked`) now refuses a signer neither unlocked nor in
recovery, as restore and rollback do.
`key_use_lock.tla` splits the unlock into `UnlockStart`, `UnlockCheck`,
`UnlockLoaded` and `UnlockFinish`, gives `TryRecovery` actions of its own
(`RecoveryStart`, `RecoveryFinish`, the branch from the locked state
included), which run outside `unlockMu`, and gains the guards
`AnswersFromSession`, `AnswerEndsAtCheck`, `UnlocksOneAtATime` and
`LoadHoldsStoreLock`, the properties KU6 (no load runs under a session in
service) and KU7 (an unlock that answered from the session never locks or
clears), and four negative controls: `key_use_lock_negative_answer.cfg`
(KU6, 35 states at depth 3), `key_use_lock_negative_serial.cfg` (KU6, 6247
at depth 8), `key_use_lock_negative_storelock.cfg` (KU6, 423 at depth 5) and
`key_use_lock_negative_answer_fence.cfg` (KU7, 498 at depth 5). The header's
"Two unlocks may run at once" is gone: two unlocks no longer overlap, and the
`LoserLocks` and `UnlockWaitsForCleanup` controls now fail through recovery
unlocks. The positive runs grow to 25296 states at depth 22 and, deep, 43105
at depth 22; KU1 to KU5 still hold, and every earlier negative control still
fails on its own property (counts in `metrics.json`). `recovery_binding.tla`
is unchanged; its companion now says that a second unlock of an unlocked
signer rebinds nothing, and that an unlock begun in recovery reloads under
the store mutation lock and publishes after releasing it. `make formal-test`
now has 44 runs, twenty-eight of them negative controls.

Changed 2026-11-20: `signer_invariants.tla` gains a cosigner document's
external checks, the last gate of `runCosignerGates`
(`external_checks.go::runExternalChecks`). A second free oracle, `external`
(none, pass or refuse), sits beside `would_sign`; none stands for a
signer-role request and for a cosigner document without checks. The guard
`ExternalAfterPolicy` makes a lookup only for a request the invariants and
the policy would sign. SI5 (the external answer can refuse a signature,
never add one) and SI6 (a request an earlier gate refuses makes no lookup)
join SI1 to SI4, which are unchanged. The negative control
`signer_invariants_negative_external.cfg` violates SI6 after 50522 states
at depth 2. The positive runs grow to 101040 states and, deep, 2021040, both
at depth 2, and the two earlier negative controls still fail on SI1, now
after 50536 and 50560 states. `make formal-test` now has 38 runs,
twenty-two of them negative controls.

Changed 2026-11-22: `recovery_binding.tla` follows the reload that builds
first and publishes last, for the commit callers and the reconcile
(`productruntime.Runtime.reloadView`). `ReloadBind` became `Build`, which
reads and authenticates the root and installs nothing; the binding now
moves only when a view is published. `ReloadFail` publishes recovery's view
bound to the build's selection (`RecoveryBindsSelection`, the old
`BindBeforeValidate`), and the new `ReloadKeep` keeps the view in service
only while the root still selects its generation (`KeepNeedsBoundSelection`).
The negative control `recovery_binding_negative_keep.cfg` keeps the view
whatever the root selects and violates RB4 after 10 states at depth 4 (RB2
and RB3 too). The positive run grows to 52 states at depth 11; the RB1
control is unchanged at 15 states. `make formal-test` now has 46 runs. The
reloads not yet built this way (the watcher's, an in-place write's) keep the
view when the root stops authenticating, with the binding cleared, where the
model takes `ReloadFail`: a model-extension candidate until they follow the
failure rule.

Changed 2026-11-23: the watcher's and an in-place write's reloads build and
publish as the commit callers' do (`productruntime.Runtime.Reload` over
`reloadView`), so `BeginReload` followed by `Build` and `ReloadFail` or
`ReloadKeep` now transcribes them exactly. The candidate in the previous
note is closed: a root that stops authenticating fails them into recovery
bound to nothing, as the model has it. No spec change; the anchors in RB2,
RB4, RL1 and A13 and the companion follow.

Changed 2026-11-23: an unlock attempt builds the whole view on a keyring it
opened and installs it, keyring included (`productruntime/view.go`
`buildOpened`, `publishUnlock`, `unlockIntoRecovery`), and opens the store
root once: the keyring that reconciles is the one it builds and installs
with. In `key_use_lock.tla` only the comments change: `Load` and
`RecoveryOpen` stand for the build and the install, and KU6 keeps its
predicate with its reason restated (an install under a session in service
would replace what concurrent changes had moved on, where a failed load once
closed the keyring). The guard order is step 2b's. The companion, KU6, KU8
and KU9 follow.

Changed 2026-11-23: `cosigner_policy.go::runCosignerGates` adds
`validateNetworkParams` beside `validateTransactionBounds`, matching the
planner and frozen-component validation so a mixed-genesis or
non-overlapping-window group never reaches signer invariants, policy
evaluation, external checks, or signing. `signer_invariants.tla` gains
`valid_network_params`, the guard `NetworkParamsBeforeGates`, and
`SI7_NoReleaseOrLookupWithInvalidNetworkParams`. The negative control
`signer_invariants_negative_network.cfg` violates SI7 after 101,041 states
at depth 2. The positive runs grow to 202,080 states and, deep, 4,042,080,
both at depth 2; the three earlier negative controls still fail on SI1 and
SI6, now after 101,074, 101,122, and 101,048 states. `make formal-test` now
has 47 runs.

Changed 2026-11-23: `internal/signerapp/admin/service.go::updateAdminSettingLocked`
now requires a durable `SETTING_CHANGE_INTENT` audit record before saving any
non-restrictive setting update (including `passphrase_timeout` and `theme`)
while never blocking a restrictive update on audit availability or writes, and
records best-effort `SETTING_CHANGED` on save success. `setting_publish.tla`
adds `"auditing"`, `audited`, `"audit_failed"`, the constant
`AuditPermissiveBeforeSave`, `AuditDurable`/`AuditFail`, and
`SP5_AuditDirectionRule` (positive run: 31 distinct states at depth 6;
`setting_publish_negative_audit.cfg` violates SP5 after 3 distinct states at
depth 2; existing negative controls keep violating SP1 at 5 states and SP3 at
4 states, depth 2). `make formal-test` now has 48 runs.

Changed 2026-11-24: ordinary `/sign`, bounded-base and cosigner-role
`/sign/component`, and `/sign/assemble` now register `Runtime.KeyUseContext`
through `Service.openKeyUse` (which refuses nil `KeyUse`), release their key
use after zeroing loaded key material and before any blocking audit or console
write, and run a final post-release `keyUseRefused(ctx, nil)` check (withholding
signatures and recording `LogSignWithheld` on audited routes); the no-op
`Service.BeforeExecute` hook is removed, and `external_checks.go` also releases
its key use before auditing a refusal. In `key_use_lock.tla` only comments and
anchors change because all four routes follow the modeled
`SStart` → `SRegister` → `SMake` → `SRelease` → `SReturn` lifecycle (positive
run unchanged at 3,537 distinct states at depth 15; deep run unchanged at 5,682
at depth 16; all 15 negative controls unchanged). The companion, KU1, KU2, and
`AGENTS.md` follow.

Changed 2026-11-30: `bounded_cosigner.tla` generalizes cosigner path
requirements over `input.spendCosigned \in BOOLEAN` (`CosignedPath(i)`),
renames `BS2_ListedRekeyWithoutCosigner` to `BS2_UncosignedPathWithoutCosigner`,
and narrows A8's passthrough guard to `~input.ptLocalCosignedPath` (modeling
`rejectLocalCosignedPassthrough`, which admits locally held uncosigned paths
such as rekey-only spends and listed rekeys while failing closed on cosigned
paths and unclassifiable transactions). The positive run grows to 4,255,744
distinct states at depth 4, and three negative controls are added:
`bounded_cosigner_negative_cosigned.cfg` (violates
`BS3_CosignedAuthoritiesVerified` at 4,208,750 states, depth 3),
`bounded_cosigner_negative_uncosigned.cfg` (violates
`BS2_UncosignedPathWithoutCosigner` at 4,245,374 states, depth 4), and
`bounded_cosigner_negative_passthrough.cfg` (violates `A8_PassthroughTxidBound`
at 4,200,576 states, depth 3). `FORMAL_TRACEABILITY.md` rows A2, A8, A15, and
PS7, `FORMAL_TLA_BOUNDED_COSIGNER_MODEL.md`, `FORMAL_SIGNING_AUTHORITY_MODEL.md`,
and `FORMAL_PLUGIN_SIGNING_MODEL.md` follow. `make formal-test` now has 51 runs.

Changed 2026-12-03: group-signing keys (`aplane.slhdsa128s.v2`,
`aplane.leansphincs-beta.v2`) sign once per group per account, and
`internal/signerapp/signing/group_auth.go::planGroupAuthorization`, run by
`planner.go::finalizeGroup` and `frozen_component.go::ValidateFrozenComponentContext`,
refuses a group in which a transaction from such a key's sender isn't a sign
slot naming the same key, or the sender rekeys or closes before its last
transaction. `sign_boundary.tla` gains `senders`, `keys`, `group_out`, the
guard `SameSenderRule` and `GA1_GroupSignatureReachesOnlyItsOwnSlots` (I11),
beside the operators `composition.tla` and `approval_composition.tla` copy,
which are unchanged. Its positive run grows to 31,428 distinct states at depth
1 and, deep, 511,056; the negative control
`sign_boundary_negative_same_sender.cfg` violates GA1 in an initial state,
where TLC prints no state count, so `scripts/run-formal-tests.py` now accepts
such an entry without one. `signer_invariants.tla` gains `same_sender_ok`, the
guard `GroupRuleBeforeGates` and `SI8_NoReleaseOrLookupWithBrokenSameSenderRule`:
positive 404,160 and, deep, 8,084,160, both at depth 2; the new negative control
`signer_invariants_negative_group.cfg` violates SI8 after 202,093 states, and
the earlier four now fail after 202,150, 202,246, 202,100 and 202,087.
`FORMAL_TXN_PLANNING_MODEL.md` (I11), `FORMAL_TRACEABILITY.md` (I11, SI8), both
companions and `AGENTS.md` follow. `make formal-test` now has 53 runs.

Changed 2026-12-04: the cosigner signs once per group per account (contract
`cosigner2`, docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md section 5). Its
signature binds the group and the sender and rides on the account's first
transaction only. `component.go::prepareComponentSigning` gives the cosigner
every transaction from a target's sender to judge (`Covered`), and
`host_cosigner.go::assembleAccountTargets` places the signature on the leader
and refuses a cosigned follower when spends don't need the cosigner.
`bounded_cosigner.tla` gains the target's `role`, whether the client `named` it,
the `judged` variable, and the guards `CoverSameSender` and
`RefuseUnledFollower`, both in BS3. Its positive run grows to 17,022,976
distinct states at depth 4; the earlier negative controls now fail after
16,822,382, 16,977,278 and 16,789,632 states, and the new
`bounded_cosigner_negative_coverage.cfg` and
`bounded_cosigner_negative_follower.cfg` violate BS3 after 16,991,470 and
16,989,678 states. The planning models are unchanged: their group-signing key
now also stands for a cosigned account, whose planning takes the same
same-sender rule (`group_auth.go::leadsGroups`), as their comments and
companions say. `FORMAL_TRACEABILITY.md` (BS3, I11, SI8, anchors renamed to
`assembleAccountTargets`), the companion and `AGENTS.md` follow. `make
formal-test` now has 55 runs.

Changed 2026-12-06, before release: the cosigner's signature binds its leader's
transaction ID in place of the group and the sender
(docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md section 5).
`component.go::prepareComponentSigning` takes each sender's leader from the
request's first named target and refuses a request that leaves out an earlier
transaction from the sender, before any gate. No guard the model transcribes
changed: `CoverSameSender` and `RefuseUnledFollower` stand, and the specs are
unchanged. The refusal is a model-extension candidate: `bounded_cosigner.tla`
models one target, so it has no earlier unnamed position to refuse.
`FORMAL_TRACEABILITY.md` (BS3) and the companion name it.

Changed 2026-12-06, before release: both leaders' messages bind a follower
mask, the later positions from the sender, which the leader computes on chain
(docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md sections 3.4 and 5.3). The signer
builds it from the positions its gates report judging:
`invariant_gate.go::rejectSignerInvariants` returns the positions it was run
over, `policyeval.Deny` records the slots it evaluated,
`gate.go::runApprovalGates` maps the positions both report to their keys
(`judgedAuthorizers`), and the approval binding keeps them.
`follower_mask.go::approvedFollowerMasks` builds every leader's mask,
refusing a leader not judged under its key and, layered, a mask that leaves
out a later transaction from the sender, with a `coverage_fault:`
`SIGN_FAILED`. `service.go::signGroupWithPlanContext` and
`host_cosigner.go::PrepareHostComponentWithContext` call it after
`checkApprovalBinding` and before `openKeyUse`: a refusal there opens no key
use, like the binding check's, so the key-use guards `key_use_lock.tla`
transcribes are unchanged. `execution.go::executeGroupSigning` and
`host_cosigner.go::signBaseComponents` take the masks and refuse a leader
without one (`leaderFollowerMask`). The cosigner sets its messages
only once every gate passes (`cosigner_policy.go::bindCosignerMessages`, from
the positions the invariants, the policy verdict and
`external_checks.go::runExternalChecks` all report, building every message
before it sets any), and `component_sign.go::signPreparedCosignerComponents`
refuses a plan whose messages were never set. Every guard the models
transcribe stands: the invariants run the same checks in the same order, the
new checks run after the gates and before key use, and they only add
refusals. The specs are unchanged.
Two model-extension candidates: in `signer_invariants.tla`, beside SI8, no
group signature is released unless every transaction from its sender in the
group was judged under its authorizer; in `bounded_cosigner.tla`, no cosigner
signature unless every position after the leader from its sender was judged
by every gate. Each takes a gate that skips a follower as its negative control.
`FORMAL_TRACEABILITY.md` (I11, BS3) and both companions name them.

Changed 2026-12-09: the two candidates above are one model,
`group_coverage.tla`, on both node roles. No code changed. It transcribes
`gate.go::judgedAuthorizers` and `follower_mask.go::approvedFollowerMask`
(run by `approvedFollowerMasks`) on the signer role, and
`cosigner_policy.go::judgedByAll`, `cosignerMessages` and
`bindCosignerMessages` on the cosigner role. Each position's gate reports are
free, so the claim holds whatever the gates report. It states
`GC1_SignedOnlyWhatTheGatesJudged`, the mask clause the Lean proof assumes
(`V2Signer.signs_judged`), and `GC2_EveryFollowerJudged`, the layered check.
It is a separate module because a sender, a key and the gates' reports give
each position 24 times the choices, which would multiply
`signer_invariants.tla`'s states over ten-thousandfold at three positions.
Positive 96,496 distinct states and, deep, 2,857,200, both at depth 2; five
negative controls, one per guard:
`group_coverage_negative_leader.cfg`, `_mask.cfg`, `_key.cfg` and `_gates.cfg`
violate GC1 after 48,249, 48,705, 48,817 and 48,255 states, and
`group_coverage_negative_coverage.cfg` violates GC2 after 48,705.
`FORMAL_TRACEABILITY.md` (GC1, GC2, and the notes of I11, BS3 and GL3), the
signer-invariants and bounded-cosigner companions, the Lean README, the
design doc and `AGENTS.md` follow. `make formal-test` now has 61 runs.

Changed 2026-12-09: the group program's Lean proof moved out of aplane, to the
[algorand-group-auth](https://github.com/makman568/algorand-group-auth/tree/v1.0.0)
specification at `v1.0.0`, whose CI builds it and checks its axiom pins; its
`V2Signer.signs_approved` is the clause cited above as `signs_judged`.
`docs/formal/lean/` and `make formal-lean` are gone. The Go copies of the scan
and mask transcriptions (`scan_lean_test.go`, `mask_lean_test.go`) gave way to
`internal/groupauth/spec_vectors_test.go::TestProgramMatchesSpecVectors`,
which CI runs: the rendered program against the spec's vectors, the proof's
decision at every position of 5,393 groups, with the vectors pinned by tag and
sha256. It catches four TEAL mutants: no close-out check, the scan reaching
the current position, no follower flag, and no size check. The traceability
rows GL1 to GL6 now cite the spec, and GL5 cites go-algorand's
`ledger/eval/eval.go::TransactionGroup` for the group ID, in place of a
function that doesn't exist.

Changed 2026-12-10: the spec named its two schemes `perTxn` and
`perSenderGroup` in place of v1 and v2, which read as versions; a key type that
signs once per sender per group may itself be a `.v1`. Its proof's names
follow (`perSenderGroup_sound`, `PerSenderGroupSigner`,
`PerSenderGroupChain`), and its vectors are `vectors/perSenderGroup.json`, with
format `group-auth-perSenderGroup-vectors/1`. The protocol is unchanged, still
version 1.0.0, and a spec tag now marks only a protocol version, so
`internal/groupauth/spec_vectors_test.go` pins the version and the commit,
[05a877a](https://github.com/makman568/algorand-group-auth/tree/05a877acccf4903f43e0619c139001d515b57dcf),
in place of a tag. Its vectors were copied again from that commit; only their
format line changed. The anchors above follow, and aplane's prose says
group-signing and per-transaction where it meant the scheme; it keeps v2 where
it names the `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` key types.
The entries before this one keep the names of their day.

Changed 2026-12-11: a review of the spec found its signer prose weaker than
the Lean hypotheses in places, and its conformance procedure short of one
case. The spec now says a lone transaction carrying a group ID is checked like
any other (S2), and its proof gains `group_id_clause_needed`, the control that
drops the signer's group-ID clause alone. Section 8.1 runs every position with
no arguments as well, since a follower is attached on chain with none, and the
vectors gain 190 groups (5,583 in all) covering every size up to 17, leaders
up to position 15 and up to 17 senders. The protocol is unchanged, still
version 1.0.0; `internal/groupauth/spec_vectors_test.go` pins
[b726438](https://github.com/makman568/algorand-group-auth/tree/b726438a4689883650425d193374e5dd75d7275c),
its vectors were copied from there, and `TestProgramMatchesSpecVectors` adds
the run with no arguments.

Changed 2026-12-12: an outside review of the spec led to two stronger
results, the protocol and vectors unchanged. The proof's signer premise now
carries S1's clear leader bit, which S1 always required, and with it the
group theorem no longer needs the chain's rule against a transaction twice;
`distinct_needed` gave way to `clear_bit_needed_without_distinct`. A second
theorem, `protected_at_entry`, covers an account the program authorizes when
the group starts, every transaction from it included, from the address
assumptions of the program's own address alone. The spec also gained
`test/avm_test.go`, the reference program against the vectors on
go-algorand's AVM. `internal/groupauth/spec_vectors_test.go` pins
[f23b13a](https://github.com/makman568/sender-group-sig/tree/f23b13abfe76696f78478ef54c8807553c0bc9f4);
the vectors are byte-identical, so its sha256 is unchanged.

Changed 2026-12-12, later: a second round of that review, agreed over three
exchanges, added `one_signing_at_entry`. For an account under the program
when the group starts, it concludes that one signing approved every
transaction from the account, from premises about one execution instead of
the idealized ones: the digests its leaders compare, the signings actually
made with the key, each meeting S1 and S2's consequences, and the ledger
before the account's first transaction. The spec also defines a group's
transactions as its top-level ones, requires a composed program to accept
only where its check accepts, which `GenerateTEAL` meets by asserting the
group check before any host rule, and its AVM test now runs all 65,535
placements of one sender in a group of 16. The protocol and vectors are
unchanged. `internal/groupauth/spec_vectors_test.go` pins
[55851e0](https://github.com/makman568/sender-group-sig/tree/55851e01c437bf4eedbd2b2e949093eff0d43b8e).
A LocalNet test of the ledger premises was agreed as a medium-priority
follow-up and is `test/integration/group_auth_ledger_test.go`: an application
without authority over an account under the program, one that holds an
account moving it onto the program by an inner transaction, an intermediate
rekey to another authority, and a close-and-recreate. Each refusal names its
position and the stage that refuses it: the program, the application or the
ledger's authorizer check.

Changed 2026-12-17: `enrollment_queue.tla` gained roles, for the agent role
(`agent_keys` beside `authorized_keys`). Each role has its own registry,
with its in-memory, durable and synced copies, and a queued request carries
the role it asks for. Two invariants are new: EQ7, no key in two registries
at once, in memory or on disk, through any crash; and EQ8, an approval
enrolls a key in the role its request asked for. Checking EQ7 found a bug in
the code: an enrollment checked the other registry as it stood in memory, so
a revocation from that registry that applied but did not sync could be
followed by an enrollment of the same key in the other role, and a crash
then restored the revoked line beside the new one. `publishRegistryLocked`
now makes every other registry durable before a publish that adds a key
(`ensureRegistryDurableLocked`), and the model's `AddableTo` requires the
same; `TestEnrollmentWaitsForOtherRegistriesToBeDurable` holds the code to
it. The model with connections and revocation flags as well ran to millions
of states, so what a revocation does to live connections is a new module,
`connection_revocation.tla`: CR1, no store mutation admitted after a
revocation on that connection, and CR2, a live connection's key is enrolled
in the connection's role or its flag is set. Its first two negative controls
drop the re-check before a connection is tracked (CR2 fails) and the flag
check at admission (CR1 fails). Review then found the model stronger than
the code: it admitted mutations only on tracked connections, but a request
can outlive its connection, and once the server stopped tracking the
connection no flag pass could reach the request. The code now sets a
connection's flag as it unregisters it, the model's `Unregister` step does
the same, and a third negative control
(`connection_revocation_negative_unregister.cfg`, CR1 at depth 7) drops it.
Normal runs: `enrollment_queue` 383,740 states at depth 19 (was 2,216 at
depth 11), `connection_revocation` 23,124 at depth 18; deep: 10,662,778 at
depth 25 (was 11,581 at depth 15) and 250,265 at depth 22. The request guard
against a key another role holds is defence in depth: approval and import
check it too, so removing it alone breaks no invariant, as the model
document records. Review also found that a retried revocation answered "not
enrolled" without re-publishing a registry its first attempt left unsynced,
against the rule the model takes, that every operation first re-publishes;
the answer now waits for every registry to be durable
(`TestRevokeRetryWaitsForTheRegistryToBeDurable`).

Changed 2026-12-18: a new module, `change_queue.tla`, for the agents' change
queue (step D2). It models filing on the current base and the replay of a
retried filing; the operator's approval under the store mutation lock (a
durable reservation, then a durable audit intent, then a commit carrying
the change's operation ID with the active generation as parent, then the
outcome, or a release to pending when the node refuses before any commit:
a reservation not durable, an intent not written, or the signer locked
since the approval was admitted); resolution of a change an
interrupted approval left applying from the store's lineage
(`genstore.FindOperation`) at unlock, at the recovery reconcile and before
each approval; the store root's uncertain commits and recovery; offline
pruning; and the agent registry's revocation (registry first, then a
best-effort retirement under the lock) and re-enrollment (a durable
retirement first, refused on a damaged queue). The queue, the root and the
registry are each written applied-vs-durable, with a crash anywhere. Eight
invariants: one generation per operation ID (CQ1), a commit only after a
durable reservation and intent (CQ2), on the filed base (CQ3), applied
only if the lineage holds the operation (CQ4), failed only if the commit
did not land (CQ5), a reservation only under the filer's enrollment (CQ6,
over a ghost enrollment epoch), an unlocked signer's root durable (CQ7),
and a filing answered as filed only once durable (CQ8). Eight negative
controls each turn one guard off. Writing the model found that the code
did not keep CQ4: after an uncertain commit, `finishApprovalLocked` read
the lineage of a root whose durability is unknown and recorded the change
applied, and a crash could then take the root back (OQ1 in the
companion). The code now leaves the change applying for the reconcile,
which syncs the root first, as the positive configuration models, and
`change_queue_negative_uncertain.cfg` keeps the earlier code as a
negative control.
The approval's enrollment check, documented as layered, is load-bearing:
the revocation's retirement is best effort, and the filer control fails
without the check. The release control shows why `refusedBeforeCommit`
releases only a refusal with nothing minted. Under mutation the filing's filer check, revocation's retirement, the
walk's order and the commit's own unlocked check are not load-bearing for
the queue; the enrollment's durable retirement, the reconcile's root sync,
recovery after an uncertain commit, and the durable reservation are. Normal
run: 3,033,738 states at depth 26 (one agent, two changes, two
generations after the first); deep: 15,869,409 at depth 31 (two agents
under symmetry). The approval is a new store-commit caller of
`recovery_binding.tla` through the unchanged `commitAndReload`, and
`admin.Service.admitAgentLocked` a second admission site of
`connection_revocation.tla`'s `Admit`; both are anchored, with no guard
order changed. Negative-control counts depend on the worker count, unlike
a full run's: record them from the runner's single worker.

Changed 2026-12-18: `change_queue.tla` gained asset changes (step D3a). A
change now has a kind, fixed at `File`: a policy change, or an asset change
naming one of `Assets`. Each kind has its own base (`OffBase`, as the
code's `nodeBase.stale`). A policy change's is the policy base as before, a
generation index: every change's commit mints a new one, an asset change's
too (the snapshot digests the ASA set), and so does the operator's ASA set
change, a new action, `OperatorASA`, that adds an asset to the set or
removes it; the operator's policy apply mints one or keeps its parent's, as
before. The code's snapshot is a content digest, which can come back to an
earlier value (an add then a remove, the removal of a confirmation a
built-in shadows); the model counts each as a new base, as it did for a
policy set back as it was, which only removes behaviours in which a pending
change becomes approvable again. An asset change's base is its asset's
absence from the ASA set, judged, as in the code, by the set as it stands:
a commit adding the asset takes the change off its base, and the operator's
later removal puts it back on, if nothing marked it stale in between; no
recorded configuration commits a change after that, which needs a third
generation (`MaxGen` is 2). `File` takes the kind and refuses an asset the
set holds; the approval's and the commit's base checks are per kind
(`ChecksOwnBase`: `ChecksBase` for a policy change, the new
`ChecksAssetBase` for an asset change); an asset change's commit adds its
asset; and `ApproveDrift` is the approval whose second read found the asset
changed or gone, which ends the change stale and marks every other pending
change off its base in one publish (`assetBaseLocked`, `endStaleLocked`).
CQ3 now reads per kind, every policy check as strong as before. The normal
configuration and its negative controls have one asset, the deep
configuration two: changes for two different assets that both apply are
explored only in the deep run. With two assets the normal run reached
32,426,880 states under symmetry and took about 30 minutes on the runner's
single worker, which would make the formal job CI's longest, and no
invariant depends on that case, which shows only that one asset's commit
leaves a change for another approvable. The new negative control
`change_queue_negative_assetbase.cfg` turns off both checks of an asset
change's base and violates CQ3 after 10,374 states at depth 6: an agent
files a change for the asset, the operator adds the asset, and the change
is approved and committed. Every earlier negative control still fails on
its property at its earlier depth, with more states: reserve 300 (was 108),
base 15,553 (was 2,958), filer 398 (was 185), reenroll 2,425 (was 882),
resolve 94,755 (was 18,872), uncertain 31,726 (was 6,743), release 256,455
(was 48,378) and replay 102 (was 44). Normal run: 17,852,207 states at
depth 26 (was 3,033,738 at depth 26), about 15 minutes with the negatives
on the runner's single worker. Deep run, two agents and two assets under
`Symmetry`: 170,421,774 states at depth 30 (was 15,869,409 at depth 31),
about 47 minutes on eight workers, run by hand rather than through a whole
`make formal-test-deep`. In the code, dropping the asset's own base check
in `assetBaseLocked` fails
`TestAnAssetTheOperatorAddedMakesItsProposalStale`, and dropping the
commit's addability check in `addASAEntry` fails
`TestAddASAMintsAndReloads`, which now adds a confirmation read before the
first add. The mutation table in the companion was recorded on the model
before asset changes.

Changed 2026-12-18: `change_queue.tla` gained reference changes (step D3b),
a restart of the process alone, and the D3a spec review's finding as an
invariant. A reference change names one of `Envelopes`, all for one name in
the product's cosigner reference library; its base is the name's file
(`lib`, with `libDurable` what a crash cannot take back), which no commit
touches. `File` requires the name absent; `OffBase` is the name holding
anything; the approval refuses a name another change's record holds
(`ApprovalRespectsHold`; its own record never holds it, as
`ReferenceNameHeld(name, rec.ID)` excludes it), syncs the library's
directory (`ReserveSyncsLibrary`), and ends the change stale or reserves it
with no generation (`ChecksRefBase`); `ImportRef` stands in for `Commit`
and `RefFinish` reads the file back after the sync (`ResolveSyncsLibrary`)
to record applied, failed or unknown; `ResolveRef` resolves applying
reference changes from the file, needing no keyring, whenever the store
mutation lock is free; `AdminImportRef` and `AdminRemoveRef` are the
operator's direct import and removal on an unlocked signer, as their
handlers require, which refuse a held name (`HoldsReferenceName`);
`SyncLib` is any later sync of the directory, a retried removal's included.
The name is held (`NameHeld`, the code's `ReferenceNameHeld`) while a
reference change is applying or the queue's last write is not durable and a
reference record names it. `Crash` is a power loss: it restores the file as
last durable and keeps a reference record's kind. `Restart`, new, is a
restart of the process alone: every file stays as the page cache holds it,
the approval in flight and any revocation pass are lost, and the signer
starts locked; the queue it loads counts as durable only once
`LoadChangeQueue` has synced its directory (`LoadSyncsQueue`), else it
stays not durable and the hold stands. The D3b review found the gap (a
restart loaded a queue whose last write was late as durable, so the hold's
second clause was gone; only every unlock's `ReconcileStoreRoot` sync of
the same directory covered it, unrecorded), and the code now syncs at load.
`Restart` runs only where references are on (`Restarts`), so the normal and
deep runs keep their recorded state spaces; the normal configuration with
`Restarts = TRUE`, run once by hand in the D3b review, holds `Safety` at
43,899,472 states, depth 24, so asset changes are covered across a
restart too. The lineage resolution,
`Commit` and `CommitRefused` exclude reference changes, and so do CQ4 and
CQ5; the new CQ9 (`CQ9_ReferenceReceiptMatchesImport`) says a reference
receipt, live or durable, is applied only if the change's own import
reached the durable library and failed only if it never did, over a new
history flag, `refWrote`. CQ3 now also requires a reference import over an
absent name. CQ10 (`CQ10_PolicyBaseFixesASASet`, Q8 of the D3 design,
carried from the D3a spec review) says generations that serve one policy
base hold one ASA set; its guard, `AssetCommitMovesPolicyBase`, is what
`Commit` did before, so the normal and deep runs are unchanged. References
are checked in a new configuration, `change_queue_refs.cfg` (one agent, two
changes, each a policy change or a reference change with one of two
envelopes, one generation after the first, one enrollment, no assets,
agents and envelopes under `RefSymmetry`, restarts on): 2,771,528 states at
depth 23, about six minutes on one worker, over the two million first
budgeted, since the restart doubles it (1,384,038 at depth 24 without it).
The normal and deep configurations have no envelopes and the refs
configuration no assets, since each kind is judged by its own base and the
kinds meet only in the queue's shared steps, which both explore; the
companion records why. Every existing configuration keeps its count and
depth: normal 17,852,207 at depth 26, reserve 300 at 4, base 15,553 at 6,
assetbase 10,374 at 6, filer 398 at 4, reenroll 2,425 at 5, resolve 94,755
at 8, uncertain 31,726 at 7, release 256,455 at 9, replay 102 at 3, and
deep 170,421,774, run by hand on eight workers in about 55 minutes before
the restart was added (the deep configuration's state space did not change
with it). That run reported depth 31 against the recorded 30: a run on
several workers can reach a state first by a longer path, so the depth it
reports is never below the graph's and varies from run to run, and the
graph's depth is at most 30; the entry keeps 30. New negative controls (one
worker): assetpolicy, on the normal configuration, violates CQ10 after
2,015 states at depth 5 (an asset change's commit keeping its parent's
policy base, the review's mutation, which `Safety` as it stood did not
observe); on the refs configuration, refbase violates CQ3 after 9,566 at
depth 6 (CQ9 alone after 9,580 at depth 6), hold CQ9 after 31,412 at depth
7, approvalhold CQ9 after 465,986 at depth 11, refreserve CQ9 after 31,501
at depth 7, refsync CQ9 after 8,582 at depth 6, and loadsync CQ9 after
396,252 at depth 10 (CQ8 alone after 4,319 at depth 5). A new deep
configuration, `change_queue_refs_deep.cfg` (metrics_deep.json), has two
agents filing a change each, the form of two reference changes for one name
the code allows: 5,868,756 states at depth 25, about twelve minutes on one
worker, as the deep runner uses; the approval-hold control on its bounds
fails the same way (662,945 states at depth 11). With re-enrollment as well
(`MaxEpoch` 2) it had not finished after ten minutes on eight workers,
before restarts were added, and a reference change's retirement is the same
step as any other kind's. Under mutation on the refs configuration, a crash
that forgets a reference record's kind breaks CQ4; a hold without its
clause for a queue that is not durable, or one counting only open records
under it, breaks CQ9; a load whose failed sync is ignored breaks CQ8; the
unlock's reconcile syncing the queue in place of the load holds, so that
sync would also cover a restart, but only while the operator's import waits
for the unlock (with both gone CQ9 fails), and it is not relied on; the
operator's import and removal in any runtime state, and the approval's hold
counting its own record, hold with the positive run's count; resolution
only on an unlocked signer, a filing that does not check the name, and a
stale ending that ignores the hold are not load-bearing; and with every
removal durable the approval's library sync is not either, so it guards
only a removal whose own sync failed, which `fsutil.RemoveDurable` still
allows until a retry syncs it. No guard the spec needs is missing from the
code: each of the six reference guards is a code check (`ReferenceNameHeld`
in `referenceNameHeldLocked` and `referenceBaseLocked`, the
`fsutil.SyncDir` before the fresh read, the sync in `referenceOutcome`, the
fresh read itself, `LoadChangeQueue`'s directory sync), and
`AssetCommitMovesPolicyBase` is the snapshot's digest of the ASA set
(`TestApprovingAnAssetStalesPendingPolicyChanges`).

Changed 2026-12-19: `recovery_binding.tla` binds an agent's enrollment
approval to the `agent_changes` mode when it gives no key (decision 7 of the
direct-mode design). Before, an approval that gave an agent no key took no
digest, and RB6 flagged only an approval that gave a key: a switch to
`direct` between the listing and the approval enrolled the agent under a
mode the operator never confirmed, which RB6 did not observe. An enrollment
digest is now the pair of whether the node holds the key and the mode
(`EnrollDigestOf`), the code's `adminproto.ModeAndKeysDigest` over the
mode and the keys, an empty list included, and `PublishEnroll` flags any
approval sent another pair, so RB6 now covers every agent approval. The new
guard is a constant, `NoKeyApprovalBindsMode` (TRUE in the code), and its
negative control, `recovery_binding_negative_nokey.cfg`, the code before
this change, violates RB6 in three steps (36 states at depth 3), with no
listing and the mode still `review`: `Init`, where no key records the
agent; `CheckEnroll`, accepting an approval sent no digest; `PublishEnroll`.
An approval with no digest confirms no mode, which is what RB6 now asks.
`recovery_binding_negative_enrollment.cfg`, written for the keyed case,
now reports that no-key trace first; with `Init` restricted to
`held = TRUE` it gives the keyed violation, at depth 3, while the no-key
control holds there, so the two controls are independent. Normal run: 54,176 states
at depth 29 (was 29,168 at depth 27); the larger digest set also moved every
earlier control's counts, now recorded in `metrics.json`, each failing on
the same invariant as before. Under mutation, with each control's other
invariants checked alone: `NoKeyApprovalBindsMode` and
`ApprovalChecksDelegation` off each break RB6 only; `RestoreChecksDelegation`
off breaks RB5 only; `ApprovalUnderLock` and `ModeChangeUnderLock` off break
RB5 and RB6 (RB6 sooner, at depth 5). `CheckEnroll`'s `~recovery`,
`~approving` and `~enrolled` remain not load-bearing for any invariant, as
before. No deep configuration: the normal one exhausts the space.

Changed 2026-12-19: `change_queue.tla` gained `agent_changes` direct (step
D4b): an agent's filing judged and applied at once under the store
mutation lock, its agent the decider. `DirectFile` transcribes
`admin.Service.applyDirectLocked` over `fileJudgedLocked`: the filer
admitted, the queue durable after the replay, the mode read in that hold,
the filing's judgment (an asset absent from the set; a reference name not
held, the library synced and the name absent), then one publish that marks
the others stale, files the change and reserves it at the current
generation, after which the approval's tail runs unchanged (intent,
commit or import, finish), except that a refusal before any commit ends
the change failed, not pending (`failReservedLocked`), as no review
follows. An asset filing reads the asset between two holds: `FileBegin` is
the first hold's read of the mode (`seen`), and `DirectFile` takes the
direct path only where the second hold reads direct and agrees with the
first (`agent_changes_changed` otherwise). `SetMode` is the `agent_changes`
update, under the store lock. New history flag `undelegated` and
invariant `CQ11_DirectOnlyUnderDirectMode`; three new guards as constants,
each with its negative control on `change_queue_direct.cfg`'s bounds:
`ReadsModeUnderLock` (`change_queue_negative_modeentry.cfg`, 3,275 states
at depth 5), `RefusesModeChange` (`change_queue_negative_modeupgrade.cfg`,
776 at depth 4) and `SettingTakesStoreLock`
(`change_queue_negative_modelock.cfg`, 9,564 at depth 6). The direct path
sits behind a fourth constant, `DirectMode`, `FALSE` in every earlier
configuration, which keep their recorded counts (normal 17,852,207 at depth
26, refs 2,771,528 at 23, every control as before). New configurations:
`change_queue_direct.cfg` (one agent, two changes, one asset, one
generation after the first; 641,842 states at depth 22),
`change_queue_refs_direct.cfg` (the refs bounds without restarts;
2,748,278 at depth 24), and in `metrics_deep.json`
`change_queue_direct_deep.cfg` (two generations; 10,185,438 at depth 26)
and `change_queue_refs_direct_deep.cfg` (with restarts; 6,064,614 at depth 23).
The mode the model reads is the one in effect, which is the saved one
whenever it is direct: `setting_publish.tla`'s SP2 makes only `review`
ever unsaved, and `setting_publish.tla` is unchanged. Not modeled: the
direct answer (`directResult`) and the hourly direct-change budget, whose
refusal files nothing and so is no step. Under mutation, each invariant
checked alone on one worker: a direct filing without the filer check
breaks CQ6 (709 states, depth 4); on `change_queue_refs_direct.cfg`, one
without the name's hold breaks CQ9 (545,544, depth 10), one without the
library's sync CQ9 (61,842, depth 7), one without the name absent CQ3
(22,891, depth 6). A direct filing without the asset's addability check
(657,196 states), without marking the others stale (647,826), without the
unlocked check (715,240) or without the durable queue (659,804;
2,774,254 on `change_queue_refs_direct.cfg`, without restarts) held under
these invariants, which observe the commit, not the reservation: the
asset commit's addability check, the approval's base check and the
reservation's durable publish covered the first, second and fourth. The
commit's refusal did not cover the third for a reference change, whose
import checks no lock; the next entry's CQ13 and CQ14 observe the
reservation and catch the first and the third.

Changed 2026-12-19: `recovery_binding.tla` refuses an agent's enrollment
approval while `agent_changes` is not saved (the user's decision during
step D4b: while the mode is unsaved, the node acts only on the mode a
restart keeps). `saved` is the mode the product config file holds;
`SetMode(m, ok)` follows `setting_publish.tla`: `review` is in effect
before its save and stays, reported unsaved, if the save fails, and
`direct` is in effect only once saved. New guard `ApprovalNeedsSavedMode`
in `CheckEnroll` (`givesLocked`'s `IsUnsaved` refusal,
`agent_changes_unsaved`, in the hold that reads the mode), history flag
`enrolledUnsaved` and invariant `RB7_EnrollmentUnderSavedMode`. Its
negative control, `recovery_binding_negative_unsaved.cfg`, violates RB7 in
six steps (465 states at depth 6): a listing under review, a switch to
direct, a switch back whose save fails, the approval checked and
published; with the guard off RB1 to RB6 hold (142,112 states at depth
31). Normal run: 80,912 states at depth 30 (was 54,176 at 29); the free
save outcome moved every earlier control's counts, now recorded in
`metrics.json` (negative 154 at 5, keep 61 at 4, delegation 435 at 6,
approval 410 at 6, mode 1,873 at 8, enrollment 38 at 3, nokey 36 at 3),
each failing on the same invariant as before. A restore that gives a key
to an enrolled agent was not yet refused while unsaved, RB5 binding it
only to the mode in effect; the next entry adds that refusal. No deep
configuration: the normal one exhausts the space.

Changed 2026-12-19, later: the second review round of step D4b.
`change_queue.tla` gains two guards as constants: `DirectRefusalEndsFailed`
(`Release` ends a direct filing's change failed, `failReservedLocked`,
rather than returning it to pending) and `AdmitsOnlyUnlocked` (`File`,
`FileBegin` and `DirectFile` admitted only on an unlocked signer out of
recovery, `admitAgentLocked`: the only gate for a direct reference filing,
whose import checks no lock). Three history flags: `waitedDirect` (a
change filed pending while a mode read said direct, or a direct change
returned to pending), `reservedLocked` (a reservation while the signer is
not unlocked) and `reservedOffBase` (a reservation off its kind's base),
each set by `ApproveReserve` and `DirectFile` alike, and three invariants:
`CQ12_DirectChangesNeverWaitForReview`, `CQ13_ReservedOnlyWhileUnlocked`
and `CQ14_ReservedOnItsBase`. The direct filing now files through
`Queue.FileDirect`, already reserved and marked `direct`; every filing
hold resolves the changes left applying before its replay
(`resolveApplyingLocked`); a direct reference filing makes the approval's
hold-and-sync check (`referenceReadyLocked`); the budget is charged
before the publish and refunded when nothing is filed
(`ChargeDirectChange`). New configuration `change_queue_direct_gen2.cfg`
(`Slots = {1}`, `MaxGen = 2`): 206,766 states at depth 19. With one
generation after the first, `change_queue_direct.cfg` cannot reach a
direct commit beside the operator's, so CQ1 and CQ3 are out of its reach;
gen2 reaches them. New negative controls:
`change_queue_negative_directrelease.cfg` (`DirectRefusalEndsFailed =
FALSE`, on the direct bounds) violates CQ12 after 3,157 states at depth 5,
and `change_queue_negative_admitlocked.cfg` (`AdmitsOnlyUnlocked = FALSE`,
on the refs-direct bounds) violates CQ13 after 1,274 at depth 4. The
positive counts are unchanged: direct 641,842 at depth 22, refs direct
2,748,278 at depth 24, and every earlier configuration as recorded. The
history flags move four negative controls, whose counterexamples now pass
through states where a flag is set, each at its recorded depth: base
15,553 to 15,574, assetbase 10,374 to 10,382 and refbase 9,566 to 9,581
(each reserves a change off its base, setting `reservedOffBase`), and
modeentry 3,275 to 3,358 (setting `waitedDirect`); with that flag
frozen, each returns to its old count. On refbase, CQ9 alone now fails
after 9,595 (was 9,580), at depth 6. Deep, rerun:
`change_queue_direct_deep.cfg` 10,185,438 at depth 26 and
`change_queue_refs_direct_deep.cfg` 6,064,614 at depth 23, both
unchanged; the runner uses one worker, and on four workers the same run
reports depth 24. The review-mode deep runs are unchanged too:
`change_queue_deep.cfg` 170,421,774 at depth 30 (on eight workers) and
`change_queue_refs_deep.cfg` 5,868,756 at depth 25.

Spec mutants, each run with `Safety`: `DirectFile` without the asset's
addability check (m2) breaks CQ14 on direct (2,712 states, depth 5); a
direct refusal released to pending (a4) breaks CQ12 (3,157, depth 5); a
review filing that does not compare an asset filing's two holds (a7)
breaks CQ12 (3,275, depth 5), and one that does not read the mode (a8)
CQ12 (164, depth 3); `DirectFile` without the unlocked admission (m4)
breaks CQ13 on refs direct (1,203, depth 4), and the approval without its
unlocked check (m4approval) CQ13 on refs (335, depth 4). With the commit's
base check also dropped for a direct change, m2 (m2c) breaks CQ3 on gen2
(14,921, depth 7) and CQ14 on direct (2,712, depth 5); a policy change
filed directly with no base recorded and that commit check dropped
(a15cc) breaks CQ3 on gen2 (5,307, depth 6) and CQ14 on direct (636,
depth 4). `DirectFile` without marking the others stale (m3) survives
every configuration, the deep run's included (10,374,038 states at depth
26): marking stale is hygiene, not safety, as `ApproveStale` refuses a
change off its base at its approval; the Go mutant that skips it (14a)
is caught by the tests.

Third round, comments only, no count changed: the spec's anchor for
`DirectFile` names `Queue.FileDirect` (one publish files the change already
reserved) and the budget's charge before it, and the count of the
name-absent mutant is 22,891 at depth 6 on one worker (it was recorded as
22,882), CQ3 as before. Some uses of two guards no invariant protects:
`AdmitsOnlyUnlocked` in `File` and `FileBegin` (removed from both: holds,
696,870 states on direct, 2,909,818 on refs direct), since neither reserves
and CQ13 observes reservations; and `qSynced` in the fourteen steps that
update the queue (removed from all at once: holds, 1,262,660 on direct,
3,965,442 on refs direct, 271,000 on gen2, 3,868,142 on refs, 34,549,492 on the
normal configuration), since each publish writes the whole queue.
`qSynced` is needed in `Replay` (CQ8) and in the name hold (CQ9). The
companion's table records both.

`recovery_binding.tla`: RB7 is renamed from `RB7_EnrollmentUnderSavedMode`
to `RB7_AgentsGivenOnlyUnderSavedMode`, and its history flag from
`enrolledUnsaved` to `givenUnsaved`. New guard `RestoreNeedsSavedMode` in
`CheckRestore`, `enrolled => mode = saved` (`delegationUnsaved` in
`backupadmin/direct_restore.go` and `direct_rollback.go`, after the digest
check, `agent_changes_unsaved`); `CommitRestore` sets `givenUnsaved` when
it gives the key to an enrolled agent under a mode not saved. New negative
control `recovery_binding_negative_restoreunsaved.cfg` violates RB7 after
2,617 states at depth 9. Normal run: 80,400 states at depth 30 (was 80,912
at 30), the restores refused while unsaved removing states; every control
keeps its count. A save whose directory sync failed counts as saved
(`fsutil.ErrPublishedNotDurable`), so RB7's "a restart keeps it" does not
cover a power loss before the rename reaches the disk; the companion
records it.

Changed 2026-12-20: no spec. A client now deletes only a key generated over the
same SSH connection, with no policy or source tokens of its own (step F1:
`keyadmin.Service.DeleteSessionKey`, `auth.SessionKeys`). The check runs after
`connection_revocation.tla`'s `Admit` and under the same hold of the store
mutation lock, and only refuses more, so CR1 and CR2 are untouched; the
companion says so. No model covers which keys a client may delete, and no
property is traced to it: the set is written and read under the one lock,
and its Go tests cover the check and its order.

Changed 2026-12-24: the signer's agent role is folded into the client role,
and `agent_changes` and what a restore or an enrollment gives an agent are
gone, so what modeled them is removed with its negative controls.

`change_queue.tla`: the direct path (`SetMode`, `FileBegin`, `FileAbandon`,
`DirectFile`, its ghosts and five constants), its two invariants, its five
configurations and four negative controls are removed: every change waits
for the operator, and no action applies one without `ApproveReserve`. The
two invariants added beside it still have a subject, a reservation, and
stay: `CQ11_ReservedOnlyWhileUnlocked` and `CQ12_ReservedOnItsBase`
(recorded above as CQ13 and CQ14). The admission control found a direct
filing's import on a locked signer; `AdmitsOnlyUnlocked` now guards the
approval as well as the filing, and with it off an approval reserves on a
locked signer (372 states at depth 4, on the refs bounds). `Enroll` stands
for an import as well as an approval.

The grant to deploy ("may deploy", an option on a key's line of the client
registry) is modeled in the same change. `may` and `mayDurable` hold the
keys whose line has it, published with the registry; `Grant` gives it after
retiring the key's earlier changes durably, `GrantOff` takes it away and
retires best effort after, as a revocation does, and `Enroll` starts without
it. A key files only under it and only its changes are reserved, so `epoch`
now counts grants, and CQ6 is `CQ6_ReservedOnlyUnderTheFilersGrant` (was
`CQ6_ReservedOnlyUnderTheFilersEnrollment`). `CQ13_FiledOnlyUnderTheGrant`
is new, with the guards `ApprovalChecksGrant`, `FilingChecksGrant`,
`GrantRetiresFirst` and `EnrollGivesNoGrant` and a negative control for each
(`approvalgrant` CQ6, 484 states at depth 4; `filinggrant` CQ13, 244 at
depth 3; `grant` CQ6, 3,298 at depth 5; `enrollgrant` CQ6, 3,339 at depth
5). `EnrollRetiresFirst`
and its control `reenroll` are removed: an enrollment ends no earlier change
any more, in the code or here, so that a damaged queue keeps no client out,
and takes no store mutation lock. CQ6 carries what it guarded, that a change
filed before a revocation is never approved: a grant retires first and an
enrollment gives none.

The grant doubled the normal run, to 40,155,959 states, too many for a run
CI makes on every push on one worker. The positive configurations now use
`VIEW UsedView`, which leaves out what an ended change no longer uses; the
companion says why that is sound. Recorded with it, on one worker as the
runner uses: normal 13,561,720 at depth 24 (was 17,852,207 at 26), refs
3,204,312 at depth 24 (was 2,771,528 at 23) and refs deep 13,029,761 at
depth 26 (was 5,868,756 at 25). On six workers the normal run reported depth
25 for the same states, and refs deep 13,029,776 states: under both
`SYMMETRY` and `VIEW` the count depends a little on the order of exploration
(the companion says why). The deep run completed with about 206 million
states on seventeen workers (was 170,421,774). It is too large to record on
the runner's one worker, so its entry in `metrics_deep.json` is
`completion_only`: `make formal-test-deep` checks that it completes without
a counterexample, and not its count. Every other negative control's count
moved with the new state, each on the invariant it had: `metrics.json` has
them.

`recovery_binding.tla`: the restore's and the enrollment's delegation, the
mode, RB5 to RB7, seven guards and seven negative controls are removed. A
restore is a `CommitRoot` again, as before 2026-12-17, with the counts the
model had then: 52 states at depth 11, and its two controls 15 at depth 5
and 10 at depth 4.

`enrollment_queue.tla` and `connection_revocation.tla` keep two roles in
every configuration: `client`, and `other`, a stand-in for a further role.
The role table has one row now, but the guards between roles (the overlap
check, the other registries' sync, the approval's role check, the re-check
of the connection's own role) are kept in the code for the next one, and
with a single role the properties they carry hold trivially. Counts
unchanged. `setting_publish.tla` loses `agent_changes` from the settings it
stands for; nothing in the spec changes.
