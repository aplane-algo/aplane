# Audit Logging

apsigner maintains an append-only audit log that records security-relevant events. The log provides a structured trail for compliance and incident investigation.

This page covers the signer's audit log. To see more or less diagnostic output from `apshell` or apconsole, use [`loglevel`](USER_COMMANDS.md#loglevel).

## Log Location

The audit log is written to `audit.log` in the apsigner data directory:

```
$APSIGNER_DATA/audit.log
```

- File permissions: `0600` (owner read/write only)
- Created automatically on server startup
- If the log cannot be opened, apsigner prints a warning and continues without audit logging

## Log Format

Each line is a JSON object with the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | UTC timestamp (RFC 3339) |
| `event` | string | Event type (see below) |
| `principal` | string | Principal performing the action |
| `requester_principal` | string | Principal requesting the action |
| `approver_principal` | string | Principal approving or rejecting the action |
| `admin_session_id` | string | Admin protocol session ID |
| `transport` | string | Admin or signing transport, such as `ipc`, `ssh`, or `http` |
| `role` | string | On an enrolled key's SSH session and enrollment events: the role, `client` or `agent`, the key holds or asks for |
| `outcome` | string | Event outcome, such as `requested`, `approved`, `rejected`, `failed`, or `connected` |
| `txn_auth` | string | Signing key address (auth addr). Omitted on an entry for a position the signer does not sign: a passthrough or foreign position in a `SIGN_REJECTED`, for example |
| `txn_sender` | string | Transaction sender (if different from auth addr) |
| `txn_type` | string | Transaction type (`pay`, `axfer`, etc.) |
| `txn_details` | string | Human-readable transaction summary |
| `txid` | string | On `SIGN_APPROVED`, `ROTATING_RELEASE` and a withheld signature's `SIGN_FAILED`: the ID of the transaction as signed, after the signer's planning. On a `SIGN_REJECTED` for a signer-invariant refusal: the ID of the entry's transaction as planned in the group the signer was asked to sign, which the signer did not sign (for a cosigned component or a rotating sign, the ID of the bytes the client presented) |
| `fee` | int | `SIGN_APPROVED`: the signed transaction's final fee in microAlgos; `0` is written. A `SIGN_REJECTED` for a signer-invariant refusal: that transaction's fee as planned |
| `group_id` | string | `SIGN_APPROVED` and a withheld signature's `SIGN_FAILED`: the final group ID (base64), when the transaction was signed in a group. A `SIGN_REJECTED` for a signer-invariant refusal: the planned group's ID, when the transaction is in a group, so that refusal's entries join by it |
| `group_txids` | string[] | `SIGN_APPROVED`, and a `SIGN_REJECTED` for a signer-invariant refusal: every transaction ID of that group, in group order |
| `dummy_count` | int | `SIGN_APPROVED`, and a `SIGN_REJECTED` for a signer-invariant refusal: how many of `group_txids`, at the end, are dummies the request added that the signer signs itself (on a `SIGN_REJECTED`, would have signed); none for a cosigned component, whose dummies the client signs |
| `remote_addr` | string | Client IP address (for auth failures, sessions) |
| `reason` | string | Event-specific free text, such as why a request was refused or failed, or a recovery grant's budget. A key type, key file, client fingerprint, setting, backup, authorization resource or recovery grant is written in its own field |
| `policy_rule_id` | string | Matching policy rule for a rejection, forced review, or explicit auto-approval |
| `approval_source` | string | On client-signing `SIGN_APPROVED`: how the signature was authorized (`human`, `user_auto_approve`, or `always_approve`) |
| `witness_key_id` | string | Public witness authority affected by a cosigner-reference mutation, or that an agent's reference change names |
| `ssh_fingerprint` | string | On an SSH client's `SESSION_CONNECTED` and `SESSION_DISCONNECTED`: the SHA256 fingerprint of the client key that opened the connection (for an `enroll` connection, the key asking to be enrolled). On the `CLIENT_*` events: the client key asked for, enrolled, rejected or revoked |
| `key_count` | int | Number of keys: loaded, on start, reload, unlock and reconcile events; restored, on a restore outcome; that a restore would admit, on a restore preview |
| `archive_sha256` | string | SHA-256 digest of a backup/restore archive |
| `skipped_keys` | string[] | On a restore outcome, a restore preview or a backup import: the archived keys the node cannot admit, which the restore skipped (or would skip, or, on a refusal for them, would have skipped), selectors only, at most 64 |
| `skipped_keys_omitted` | int | Keys left out of `skipped_keys` |
| `delegated_keys` | string[] | On a restore or rollback outcome: each key it gives to an agent enrolled on the node, as `<selector> agent:<fingerprint>`, at most 64. Given on success and on `result_code` `recovery_blocked`, perhaps given on `restore_rollback_failed`, not given on any other refusal. On `CLIENT_ENROLLED`, each key an agent's enrollment gives it |
| `delegated_keys_omitted` | int | Keys left out of `delegated_keys` |
| `agent_changes` | string | On an agent's `CLIENT_ENROLLED`: the `agent_changes` mode, `review` or `direct`, that the approval's delegation digest confirmed and the agent was enrolled under, with or without keys. On an entry of a decided agent change: the mode it was decided under, as the change queue records it, `direct` for a change its agent's filing applied under `agent_changes: direct`, `review` for one the operator approved or rejected (see [Agent Changes](#agent-changes)) |
| `replace_existing` | bool | Whether a credential restore was authorized to replace existing entries |
| `operation_id` | string | Durable restore operation identifier, or the request ID of a policy, ASA set or policy preset change, or the ID of a signing or planning request (the client's `request_id` when it sent one, else a random ID the signer minted; see [Signing](#signing)) |
| `result_code` | string | Result code of a failed or uncertain policy, ASA set or policy preset change, and of a failed unlock, reconcile, backup deletion, key type change, credential restore or restore rollback |
| `changed` | bool | On a succeeded policy, ASA set or policy preset change: whether it minted a generation (`false` is written, for a policy apply that changed nothing, a preset saved again unchanged, or a clear of no presets). On a `KEY_TYPE_CHANGED`: whether the store changed, left out of a failure that does not say |
| `key_type_action`, `key_type` | string | On a `KEY_TYPE_CHANGED`: `install`, `import`, `remove`, `activate` or `deactivate`, and the key type. `key_type` is also the key's type on `KEY_GENERATED`, `KEY_IMPORTED` and `KEY_EXPORTED` |
| `setting`, `old_value`, `new_value` | string | On `SETTING_CHANGE_INTENT` and `SETTING_CHANGED`: the setting, the value it had and the value it was given. On `SETTING_SAVE_ERROR`: the setting and, in `new_value`, the value that could not be saved |
| `in_effect` | bool | On `SETTING_SAVE_ERROR`: `true` (`outcome` `applied`) for a restrictive value left in effect, which a restart reverts; `false` (`outcome` `failed`, and written) when nothing changed |
| `archive` | string | The backup an entry is about: its path on `BACKUP_CREATED`, `BACKUP_DELETED` (as requested), `BACKUP_RESTORE_PREVIEWED` (resolved) and `CREDENTIAL_RESTORE_INTENT` (as requested); its file name on `BACKUP_IMPORTED` and `BACKUP_EXPORT_STARTED` |
| `byte_count` | int | On `BACKUP_IMPORTED`: the archive's size. On the generation quarantine, quarantine prune, abandoned-generation discard and deleted-archive prune entries: the encoded bytes of what they name |
| `key_file` | string | On `KEY_REJECTED` and `KEY_DELETED`: the name of the key file skipped or deleted |
| `authorization_action`, `resource_type`, `resource_id` | string | On `AUTHORIZATION_DENIED`: the action refused, and the resource it was asked on (`resource_id` when the resource has one) |
| `cosigner_action`, `cosigner_name` | string | On `COSIGNER_REFERENCE_CHANGED`: `import` or `remove`, also when `outcome` is `failed`, and the reference's name. On an agent's reference change entries, `cosigner_name` alone: the name it proposes |
| `grant_id` | int | On `ROTATING_RECOVERY`: the recovery grant started or cancelled; left out of a cancel that found none |
| `migrated` | object | On `PASSPHRASE_CHANGED`: the counts of what the change rewrapped, `keys`, `templates`, `policy_sidecars` and `source_token_files`, each written also when `0`. The entry's only nested object |
| `generation_id` | string | Generation a change minted, also when its commit is uncertain |
| `policy_updates`, `policy_removals` | string[] | Selectors a policy apply submits or removes, at most 64 each |
| `policy_updates_omitted`, `policy_removals_omitted` | int | Selectors left out of those lists |
| `expected_policy_set_sha256`, `expected_snapshot_sha256` | string | The digests an apply request expects: the request's claim, not verified state |
| `base_policy_set_sha256`, `policy_set_sha256` | string | The verified policy set an apply changed, and the set it left |
| `asa_action` | string | `add` or `remove` |
| `network`, `genesis_hash`, `asset_id` | | The asset an ASA set change, or an agent's asset change, names; on an ASA set outcome, the chain it was resolved to |
| `policy_preset_action` | string | `save`, `delete`, or `delete-all` (`apadmin policy preset clear`) |
| `policy_preset` | string | The preset a save or delete names |
| `expected_policy_preset_sha256` | string | The document a replace or delete expects: the request's claim, not verified state |
| `policy_preset_sha256` | string | On a save's outcome: the document stored, or on `POLICY_PRESET_UPDATE_COMMIT_UNCERTAIN` the one that may have been. Never the document itself |
| `suppressed_count` | int | On a `*_SUPPRESSED` event: how many were not logged individually |

Fields are omitted when empty.

### Example Entries

```json
{"timestamp":"2026-02-28T16:00:00Z","event":"SERVER_START","key_count":3}
{"timestamp":"2026-02-28T16:00:05Z","event":"SESSION_CONNECTED","principal":"system:product-admin","requester_principal":"system:product-admin","admin_session_id":"admin-1","transport":"ipc","outcome":"connected","remote_addr":"local"}
{"timestamp":"2026-02-28T16:01:10Z","event":"PLAN_REQUEST","principal":"client:SHA256:example","requester_principal":"client:SHA256:example","transport":"http","outcome":"requested","txn_auth":"ABC...XYZ","txn_sender":"ABC...XYZ","txn_details":"pay 1.5 ALGO to DEF...UVW","operation_id":"plan-1"}
{"timestamp":"2026-02-28T16:01:12Z","event":"SIGN_REQUEST","principal":"client:SHA256:example","requester_principal":"client:SHA256:example","transport":"http","outcome":"requested","txn_auth":"ABC...XYZ","txn_sender":"ABC...XYZ","txn_details":"pay 1.5 ALGO to DEF...UVW","operation_id":"sign-1"}
{"timestamp":"2026-02-28T16:01:12Z","event":"SIGN_APPROVED","principal":"client:SHA256:example","requester_principal":"client:SHA256:example","approver_principal":"system:product-admin","transport":"http","outcome":"approved","txn_auth":"ABC...XYZ","txn_sender":"ABC...XYZ","txn_details":"txn 1/1 signed","txid":"TXA...","operation_id":"sign-1","fee":3000,"group_id":"Gk1...=","group_txids":["TXA...","TXD..."],"dummy_count":1}
{"timestamp":"2026-02-28T16:05:00Z","event":"SERVER_STOP"}
```

## Event Types

### Server Lifecycle

| Event | Description |
|-------|-------------|
| `SERVER_START` | Server started; `key_count` shows loaded keys |
| `SERVER_STOP` | Server shut down gracefully |
| `SERVER_STOP_INCOMPLETE` | A service failed to drain, or a key use still held key material at the shutdown deadline; `outcome` is `failed` and `reason` names the service error or the key use |
| `KEY_RELOAD` | Keys reloaded from keystore; `key_count` shows new count |

### Key Management

| Event | Description |
|-------|-------------|
| `KEY_GENERATED` | A new key was generated through the authenticated admin surface |
| `KEY_DELETED` | A key was deleted through the authenticated admin surface |
| `KEY_IMPORTED` | A key was imported through the authenticated admin surface |
| `KEY_EXPORTED` | A recovery-material export attempt was recorded; `outcome` identifies the result |
| `KEY_REJECTED` | A key file was skipped during signer scan because it violated a load-time key-file invariant |
| `BACKUP_CREATED` | A key backup was created through the authenticated admin surface |
| `BACKUP_IMPORTED` | A deeply verified uploaded backup was published into managed storage; `skipped_keys` names the keys in it a restore would skip |
| `BACKUP_EXPORT_STARTED` | An authenticated client began reading a managed backup archive; a non-zero initial offset is still audited |
| `BACKUP_FAILED` | A key backup failed through the authenticated admin surface |
| `BACKUP_DELETED` | A managed backup was deleted, or could not be (`outcome` `failed`, and `reason` the error); `archive` is the path requested |
| `BACKUP_RESTORE_PREVIEWED` | A managed backup restore preview succeeded through the authenticated admin surface; `key_count` counts the keys a restore would admit and `skipped_keys` names the ones it would skip |
| `BACKUP_RESTORE_PREVIEW_FAILED` | A managed backup restore preview failed through the authenticated admin surface |
| `CREDENTIAL_RESTORE_INTENT` | A direct restore was requested; written and fsynced before active-store mutation |
| `CREDENTIAL_RESTORE_SUCCEEDED` | Credential restore committed and reloaded successfully |
| `CREDENTIAL_RESTORE_FAILED` | Credential restore failed; a reload failure after commit enters recovery mode and requires explicit reconciliation or eligible rollback |
| `CREDENTIAL_RESTORE_COMMIT_UNCERTAIN` | A restore's replacement `store-root.enc` may have landed but could not be confirmed (visible but not confirmed durable, or not readable back); signing remains recovery-blocked pending reconciliation |
| `CREDENTIAL_RESTORE_ROLLBACK` | Explicit restore rollback succeeded, failed, or may have committed (`commit_uncertain`, with the generation) |
| `STORE_RECONCILED` | An explicit store reconcile succeeded or failed (`outcome`) |
| `PASSPHRASE_CHANGED` | Store passphrase rotation succeeded through authenticated local IPC |
| `PASSPHRASE_CHANGE_FAILED` | Store passphrase rotation failed through authenticated local IPC |
| `COSIGNER_REFERENCE_CHANGED` | A product cosigner-reference catalog record was imported or removed (`cosigner_action`), or could not be (`outcome` `failed`) |
| `KEY_TYPE_CHANGED` | A template was installed, imported or removed, or a key type activated or deactivated (`key_type_action`), or could not be (`outcome` `failed`) |

Credential restore entries may include `archive_sha256`, `operation_id`,
`replace_existing`, `key_count` (the keys restored), `skipped_keys`, and
`delegated_keys`, in addition to normal session/principal/transport
attribution. A `CREDENTIAL_RESTORE_ROLLBACK` entry carries `delegated_keys`
too. The intent also
names the archive as requested, in `archive`.

### Generation and Deleted-Archive Maintenance

Maintenance records intent before destructive work and records its outcome:

| Event pair | Operation |
|------------|-----------|
| `GENERATION_QUARANTINE_INTENT` / `GENERATION_QUARANTINED` | Quarantine a non-authoritative generation |
| `GENERATION_QUARANTINE_PRUNE_INTENT` / `GENERATION_QUARANTINE_PRUNED` | Prune a quarantined generation |
| `GENERATION_ABANDONED_DISCARD_INTENT` / `GENERATION_ABANDONED_DISCARDED` | Discard an abandoned, unvalidatable generation |
| `DELETED_ARCHIVE_PRUNE_INTENT` / `DELETED_ARCHIVE_PRUNED` | Prune selected deleted-archive entries through the admin protocol |

See [store maintenance](USER_STORE_MGMT.md) for restrictions and the current
CLI limitation on deleted-archive pruning.

### Policy, ASA Set and Source Token Changes

| Event | Description |
|-------|-------------|
| `POLICY_APPLY_INTENT` | An `apply_policy` request was received; written and fsynced before the change runs |
| `POLICY_APPLY_SUCCEEDED` | The apply succeeded; `changed` says whether it minted a generation |
| `POLICY_APPLY_FAILED` | The apply was refused or failed before committing |
| `POLICY_APPLY_COMMIT_UNCERTAIN` | The apply's generation may be committed but is unconfirmed, or the runtime did not reload it; signing is blocked pending recovery |
| `ASA_SET_UPDATE_INTENT` | An `add_asa` or `remove_asa` request was received; written and fsynced before the change runs |
| `ASA_SET_UPDATE_SUCCEEDED` | The ASA set change committed |
| `ASA_SET_UPDATE_FAILED` | The change was refused or failed before committing |
| `ASA_SET_UPDATE_COMMIT_UNCERTAIN` | As for a policy apply |
| `POLICY_PRESET_UPDATE_INTENT` | A `save_policy_preset` or `delete_policy_preset` request was received; written and fsynced before the change runs |
| `POLICY_PRESET_UPDATE_SUCCEEDED` | The preset change committed, or changed nothing (`changed: false`) |
| `POLICY_PRESET_UPDATE_FAILED` | The change was refused or failed before committing |
| `POLICY_PRESET_UPDATE_COMMIT_UNCERTAIN` | As for a policy apply |
| `SOURCE_TOKEN_CHANGE_INTENT` | A `source_token_set` or `source_token_remove` request was received; written and fsynced before the change runs, with `source_token_action`, `policy_selector` and `external_source`, and for a set `token_binding`, the binding of the destination it confirmed |
| `SOURCE_TOKEN_SET` | A source's token was set, with `token_binding` and `external_base_url`: where the token was set to go |
| `SOURCE_TOKEN_REMOVED` | A source's token was removed |
| `SOURCE_TOKEN_CHANGE_FAILED` | The token change was refused or failed; a set's carries the `token_binding` it confirmed |

Each change writes one intent and then one outcome, both with the admin
session's attribution and the request ID as `operation_id`. Entries name
documents by selector, assets by chain and ID, and tokens by selector and
source name, never document contents or a token.
Every string taken from the request or an error is cut to 128 bytes (1024
for `reason`), with its original length noted, so a malformed request
cannot write a large entry. An `operation_id` longer than 128 bytes, in any
entry, is written as its first 32 bytes followed by `…sha256:` and the
digest of the whole ID, the same in the intent and the outcome.
If the intent cannot be written, the change is refused before it runs: with
`audit_unavailable` when the daemon has no audit log (it could not be opened
at startup; repair it and restart the daemon), or `audit_write_failed` when
the write failed (repair the cause and retry). The daemon still starts and
signs without an audit log; only these changes, restores and generation
maintenance require one. Restores and generation maintenance keep their own
result codes (`restore_audit_failed`, `quarantine_audit_failed`,
`abandoned_discard_audit_failed`, `archive_audit_failed`), with the same
advice: restart when the daemon has no audit log, retry after a failed
write. A failure to write the outcome is reported on the
daemon's stderr and never undoes or repeats the change. An intent with no
outcome, after a crash, is not proof that the change failed: the store's
generation records say what committed. Offline `apadmin policy rescue` and
`apstore policy sign` run without the daemon and write no audit entries.

### Agent Changes

An enrolled agent's change, policy documents, an asset to add to the ASA
set, or a cosigner reference to import, moves through the change queue;
each transition is one entry naming the change by `change_id`, the agent as
`requester_principal`, its target (the selectors a policies change names
as `policy_updates`, an asset change's `network`, `genesis_hash` and
`asset_id`, or a reference change's `cosigner_name` and `witness_key_id`),
and its `content_sha256`, never a document, what the node observed of an
asset, or a public key. Once a change is decided, its entries name the
decider as `approver_principal` and the mode it was decided under as
`agent_changes`: `review` for the operator's approval or rejection,
`direct` for a change its agent applied under `agent_changes: direct`,
whose `approver_principal` is the agent's own principal; the mode is the
one the change queue recorded with the change when it was filed, not the
node's mode when the entry is written. A direct change is filed already
decided, so it has no `CHANGE_FILED`: its entries are
`CHANGE_APPLY_INTENT` and then its outcome, and a refusal before its
commit is `CHANGE_APPLY_FAILED`, not `CHANGE_RELEASED`. A refusal before
the intent is written (the audit write failed, or the change's
reservation was not durable) is `CHANGE_APPLY_FAILED` alone. When the
queue cannot record a direct change's outcome, the outcome's entry, or for
a refusal before the intent the change's only entry, is written when a
later filing, approval or unlock records the outcome. The detail of a
failed direct change, which its agent does not read, is also written to the
daemon's log, so it survives a failure of the audit log itself, and of the
queue: that later entry does not have the detail of a refusal the queue
could not record, and the daemon's log has both. An approved asset change
writes no ASA set entry of its own, and an approved reference change no
`COSIGNER_REFERENCE_CHANGED`: their change entries are their record. A
reference change mints no generation, so its entries carry no
`generation_id` or `parent_generation_id`.

| Event | Description |
|-------|-------------|
| `CHANGE_FILED` | An agent filed a change for review, with its base as `base_policy_set_sha256` and `expected_snapshot_sha256` |
| `CHANGE_WITHDRAWN` | Its agent withdrew a pending change |
| `CHANGE_REJECTED` | The operator rejected it, with the reason the agent reads |
| `CHANGE_EXPIRED` | A pending change lapsed after 7 days; the node's entry |
| `CHANGE_STALE` | No approval can apply the change: the node moved from its base, an approval found its asset changed or gone, or its reference's name used or its key under another name. The change an approval was refused for is the operator's entry, under the approving session, with `result_code` (`policy_snapshot_changed`, `confirmation_stale` for an asset, or `reference_in_use` for a reference) and a `reason` naming what moved, the fields that changed, or that the asset is gone; every other change it, or a filing, marks stale is the node's entry |
| `CHANGE_REVOKED` | Its agent's key was revoked, or is being enrolled again |
| `CHANGE_APPLY_INTENT` | The operator approved it, or under `direct` its agent filed it; written and fsynced before the commit, with `operation_id` (`change-<id>`, which the generation it mints records) and `parent_generation_id`, the generation it was reserved at |
| `CHANGE_APPLIED` | It was committed as `generation_id`, or, for a reference, imported |
| `CHANGE_APPLY_FAILED` | It was not committed, with `result_code` and `reason` |
| `CHANGE_APPLY_UNKNOWN` | The store's lineage cannot tell whether an interrupted approval's commit landed, or a reference's name holds another key or an entry that is not a valid reference |
| `CHANGE_RELEASED` | The node refused an approval for its own state before committing (no durable reservation or intent, or a lock since it was admitted), with `result_code` and `reason`; the change is pending again |

An approval the daemon stopped inside leaves an intent with no outcome; the
next unlock reads the outcome from the store's lineage and writes it then,
or, for a reference change, the next start reads it from the name's file.

### Signing

| Event | Description |
|-------|-------------|
| `SIGN_REQUEST` | Transaction submitted for signing, as the client sent it, before the signer's planning |
| `PLAN_REQUEST` | Transaction submitted to `/plan`, which signs nothing; the same fields as `SIGN_REQUEST`. `/plan` writes no other signing entry |
| `SIGN_APPROVED` | Transaction signed by the signer, one entry per transaction signed with a key (not emitted for passthrough or foreign entries). It records the transaction as signed: planning may have raised its fee, set its group ID and added dummies, so `txid`, `fee`, `group_id` and `group_txids` are those of the transactions returned to the client, not of the request |
| `SIGN_REJECTED` | Transaction rejected. A refusal before the operator names its source in the reason: `signer_invariant:` (a refusal no policy can allow, such as a nonparticipating `keyreg`, on either node role, or a rekey to a held aplane key that is not a valid rekey target), `policy_engine_rejected:` (the signer's policy) or `cosigner_policy_rejected:` (a cosigner's policy). Other reasons record the operator's decision. A signer-invariant refusal on the signer names one position: it writes an entry for each position the signer signs and one for the named position, even a passthrough or foreign one, and every one of them identifies its transaction as planned with the `txid`, `fee`, `group_id`, `group_txids` and `dummy_count` a `SIGN_APPROVED` for it would have had. A policy refusal writes an entry per position the signer signs, with no `txid`. A request refused before the signer's gates, for example `cosigner_required`, writes none |
| `SIGN_FAILED` | Signing failed due to a technical error (key not found, assembly error, etc.). A group signature refused because the gates judged fewer of its sender's transactions than it would reach is a `SIGN_FAILED` whose `reason` begins `coverage_fault:`, on either node role: an internal fault, never a decision, written before key use opens and not rate limited. A signature refused at the last check after it was recorded as signed (on `/sign`, base or cosigner `/sign/component`, or rotating sign) is a `SIGN_FAILED` whose `reason` begins `signature withheld after it was recorded as signed`. It has the `txid` and `group_id` of that `SIGN_APPROVED`, so a search on either finds both: the signature never left the signer |
| `ROTATING_RELEASE` | A rotating-account signature was released; retained records rebuild release and leaf-use history after unlock. A log rotation copies each account's current stage forward, with `outcome` `carried`, and `carried_latest` for its newest release; a copy is not a new signature |
| `ROTATING_RECOVERY` | A rotating-account recovery action or outcome was recorded |

Every entry a signing or planning request writes carries the request's ID
as `operation_id`. For a request that sent a `request_id`, that is the
client's ID, and the client chooses it: it can send the same ID twice or
one that looks like the signer's, and entries sharing it then belong to
more than one request, so keeping it unique is the client's job. For a
request sent without one, the signer mints a random ID, `req-` and 16 hex
digits (64 random bits, so two minted IDs do not repeat in practice).
`/sign/component` and
`/sign/assemble` return the ID as `request_id`, and while a request waits
for approval the signer's console shows the first 20 characters of its
ID, all of a minted one. So one request reads as a sequence: its
`SIGN_REQUEST` entries (what was asked), then either a `SIGN_APPROVED` per
transaction signed or the `SIGN_REJECTED` or `SIGN_FAILED` entries that
stopped it. A request with no outcome entry was not signed: it was
cancelled, found no apadmin connected to approve it, was stopped by a
lock, or was refused before the signer's gates ran (a planning error, or
`cosigner_required`, for example). To find what was signed in a group on chain, search for `group_id` or
any of `group_txids`. No signing entry records key material, signatures or
LogicSig argument values.

### Authentication

| Event | Description |
|-------|-------------|
| `AUTH_FAILED` | Authentication attempt failed; `remote_addr` identifies the client |
| `ADMIN_LOGIN_FAILED` | An admin login was refused: a wrong passphrase, or a store root that could not be opened (`reason`) |
| `ADMIN_LOGIN_FAILURES_SUPPRESSED` | Admin login failures beyond the same rate limit, counted separately, were counted instead of logged individually; `suppressed_count` is the number |
| `ENROLL_SESSIONS_SUPPRESSED` | `enroll` connections beyond the same rate limit, counted separately, wrote no session entries; `suppressed_count` is the number of connections |
| `AUTH_FAILURES_SUPPRESSED` | Unauthenticated failures beyond the rate limit (a burst of 20, then one per 6 seconds) were counted instead of logged individually; `suppressed_count` is the number |
| `COSIGNER_REJECTIONS_SUPPRESSED` | Cosigner rejections (policy rejections and signer-invariant refusals) beyond the same rate limit were counted instead of logged individually; `suppressed_count` is the number. Cosigner signatures are always logged individually |
| `AUTHORIZATION_DENIED` | Authenticated admin principal lacked authorization for the requested action/resource |

### Sessions

| Event | Description |
|-------|-------------|
| `SESSION_CONNECTED` | IPC admin session established, or SSH client connection opened (`transport` `ssh`). On IPC, `reason` is empty for the session that owns the signer and `auth_only` for an observer (apadmin's read-only batch commands, `apadmin rotate recover`, which starts or cancels a recovery grant, and `apadmin lock`), which never owns it. On SSH, `reason` is `ssh` for an enrolled key (principal `client:<ssh_fingerprint>` or `agent:<ssh_fingerprint>`, with its `role`), `ssh-enroll` for an `enroll` connection, whichever role it asks for (unenrolled key; no principal; rate limited, see [Authentication](#authentication)), and `ssh_fingerprint` names the key |
| `SESSION_DISCONNECTED` | Session or SSH client connection ended, with its `SESSION_CONNECTED`'s `reason`, or `displaced` for an owner another admin session took the signer over from; written for an `enroll` connection exactly when its `SESSION_CONNECTED` was |
| `IDENTITY_LOCKED` | Signing authority locked by a request from an authenticated admin session, with that request's `reason`, or, when `lock_on_disconnect` is set, by the end of the session responsible for the signer with no owner left (the owner, or one whose login unlocked the signer and was never promoted), with `reason` `lock_on_disconnect` and that session's principal. The second is written only when the signer was unlocked or in recovery: a session that locked before it ended has its own entry |
| `IDENTITY_UNLOCKED` | How an unlock ended (`outcome` `unlocked`, `recovery` or `failed`), whether an admin login, an `unlock` command or the startup asked for it |
| `SETTING_CHANGE_INTENT` | Durable intent written before saving a non-restrictive admin setting change (`setting`, `old_value`, `new_value`); failure refuses the update |
| `SETTING_CHANGED` | Admin setting change saved (`setting`, `old_value`, `new_value`) |
| `SETTING_SAVE_ERROR` | An admin setting change could not be saved: `setting`, the value in `new_value`, `in_effect` (`true` with `outcome` `applied`: a restrictive value left in effect, which a restart reverts; `false` with `outcome` `failed`: nothing changed), and the cause in `reason` |
| `CLIENT_ENROLLMENT_REQUESTED` | A key asked to be enrolled, as a client (`enroll`) or an agent (`enroll-agent`); the request waits for the operator (`role` is the role asked for, principal `client:<fingerprint>` or `agent:<fingerprint>` to match, `client_label` carries the requested label) |
| `CLIENT_ENROLLED` | SSH key enrolled by the operator in `role`, by approving its request or importing the key (imports are always `client`; `client_label` carries its display label; `remote_addr` is empty for an import). An agent's carries `agent_changes`, the mode the operator confirmed it is enrolled under, and `delegated_keys`, the aplane keys recording it as their generator that the operator confirmed it would manage, if any |
| `CLIENT_ENROLLMENT_REJECTED` | The operator rejected a waiting enrollment request (`role` is the role it asked for) |
| `CLIENT_KEY_REVOKED` | Enrolled SSH key, of either `role`, revoked by the operator; its connections were flagged and closed |

## Log Rotation

The audit log rotates automatically when it reaches **10 MB**:

1. Any existing `audit.log.1` is moved to `audit.log.2`
2. The current `audit.log` is renamed to `audit.log.1`
3. A new `audit.log` is created

Up to two rotated backups are retained (`audit.log.1` and `audit.log.2`).

If rotation fails, logging continues to the current file, which keeps
growing, and the next entry tries again. A rotation that cannot move
`audit.log.1` aside stops there rather than renaming the current file over it,
so no rotated history is lost to a failed step. If a write stops partway (a
full disk), the next entry starts on a line of its own, so the fragment does
not take that entry with it; a line an earlier run left torn by a crash or a
full disk is detected when the log is opened, with the same effect.

### Entry size

Every entry is bounded, whatever a request sent, so one request cannot push
the retained history out of the log:

- `reason` and `txn_details` are at most 8 KiB, which holds a signing
  rejection's violations for a full group; a longer one keeps its start and
  notes its original length.
- A name or path (`archive`, `key_file`, `resource_id`, `cosigner_name`,
  `external_base_url`) is at most 4096 bytes, so a real one is kept whole.
- Every other text field (addresses, transaction IDs, principals, digests,
  network names and so on) is at most 128 bytes. Real values are far
  shorter and are logged exactly; this only cuts what a malformed request
  sent, such as an oversized `auth_address` in a signing request that is
  then refused.
- `operation_id` over 128 bytes becomes its first 32 bytes, `…sha256:` and
  the digest of the whole ID.
- `generation_ids` and `archive_entries` list at most 64 members of at most
  128 bytes each. A longer list is a **sample**: `generation_ids_omitted` or
  `archive_entries_omitted` counts the members left out, and their names are
  not recorded anywhere in the log. The operation itself still receives and
  acts on the whole selection. `group_txids` has the same bound
  (`group_txids_omitted`), which a group of at most 16 transactions never
  reaches.
- The policy and ASA set fields have their own, tighter bounds in
  [Policy, ASA Set and Source Token Changes](#policy-asa-set-and-source-token-changes).

This keeps any one request from flushing the log, but not many requests:
enough of them can still rotate older entries out of the 30 MB retained.
Copy the log elsewhere if you need longer retention.

## Durability

Each log entry is flushed to disk immediately (`fsync`) after writing, which
may have a minor performance cost under high signing throughput. Write and sync
failures are reported rather than silent; an entry whose flush failed is not
guaranteed to survive a crash.

## Inspecting the Log

Since each line is a JSON object, standard tools work well:

```bash
# View all events
cat $APSIGNER_DATA/audit.log | jq .

# Filter signing events
grep SIGN_ $APSIGNER_DATA/audit.log | jq .

# Show auth failures
grep AUTH_FAILED $APSIGNER_DATA/audit.log | jq .

# Count events by type
jq -r .event $APSIGNER_DATA/audit.log | sort | uniq -c | sort -rn
```
