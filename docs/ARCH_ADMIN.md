# Signer Administration

> The apsigner admin RPC carried over local IPC and the `apadmin` TUI that drives it.
> The [Admin Protocol Contract](#admin-protocol-contract) is compatibility-bearing;
> the [Signer Admin TUI](#signer-admin-tui) section describes one client of it and is not.

Every live administrative action reaches the signer through the admin protocol:
the TUI, `apadmin` test mode, and `apapprover` are clients of the same
message catalog, and the signer remains responsible for authorization, lock-state
enforcement, store serialization, and audit emission.

## Contents

- [Admin Protocol Contract](#admin-protocol-contract)
  - [Envelope](#envelope)
  - [Transport and Handshake](#transport-and-handshake)
  - [Implementation Boundary](#implementation-boundary)
  - [Message Catalog](#message-catalog)
  - [Key Payload Shapes](#key-payload-shapes)
  - [Writable Settings](#writable-settings)
  - [Admin Lock Semantics](#admin-lock-semantics)
  - [Error Codes and Semantics](#error-codes-and-semantics)
  - [Admin Client Capabilities](#admin-client-capabilities)
- [Signer Admin TUI](#signer-admin-tui)
  - [Model / View / Update](#model--view--update)
  - [View States](#view-states)
  - [Cosigner Reference Manager](#cosigner-reference-manager)
  - [Admin Panel](#admin-panel)
  - [Policy Defaults View](#policy-defaults-view)
  - [Local Activity And Idle Locking](#local-activity-and-idle-locking)
  - [Error Handling](#error-handling)
  - [Key Files](#key-files)
- [Related Documentation](#related-documentation)

## Admin Protocol Contract

> Compatibility-bearing wire shapes for the apsigner admin RPC carried over local IPC.
> For overall compatibility scope, see [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md).
> For the principal/action authorization model that gates these messages, see [ARCH_SECURITY.md](ARCH_SECURITY.md#authorization).

This contract is consumed by `apadmin` (TUI, batch commands, and test mode), `apapprover`, and any other process that drives signer administration over the admin transport. It documents the envelope, transport handshake, message catalog, payload shapes, writable settings, lock semantics, error codes, and per-client capabilities.

### Envelope

Line-delimited JSON over the admin transport stream. Messages carry:

- `kind`: `request`, `response`, or `notification`
- `type`
- `id` for requests/responses

This envelope applies to the IPC admin protocol only, not the HTTP API.
`kind` is mandatory on admin-protocol messages; missing `kind` is a protocol error.

### Transport and Handshake

Generic clients normally see `auth_required` first. The server may instead send
a protocol `error` before auth when it rejects the session before the handshake
can begin, for example while another pre-auth admin client is already pending.
The `apadmin` TUI may see `client_exists` before auth for displacement
negotiation. `client_exists`, `displace_confirm`, and `displaced` are not part
of the generic transport contract.

Admin sessions bind directly to the one product runtime. The auth shape has
no runtime selector. Every admin request except the bodyless
`displace_confirm` displacement reply (`auth`, `auth_only`, and every post-auth
request in the dispatch table) uses strict known-field JSON decoding: unknown
fields at any depth are rejected before passphrase verification or handler work
(`invalid_auth_message` during auth, and `invalid_request` for dispatched
requests), trailing
data after the JSON value is rejected with `invalid_message_format`, and any
sensitive fields decoded before a decode failure are zeroed.

Admin sessions share one process-wide authenticated-pending slot and one
active admin slot, plus one pre-auth pending slot until a session's passphrase
has been verified. A connection may hold the pre-auth slot for at most two
minutes, counted from accept and including any displacement prompt; wrong
passphrases do not extend it. When the deadline passes the server sends a
failed `auth_result` with code `login_timeout` and closes the connection, so an
`apadmin` left at its login screen cannot lock out every other admin client.
A connection that finds the slot held gets an `error` with code `login_busy`
and is closed.
`apadmin` does not reconnect automatically after `login_timeout`; it shows the
reason and waits for the operator to press `c`. A login the signer ends with
`authentication_failed` or `unlock_failed` also closes the connection;
`apadmin` reconnects, but keeps the error up over the new login until the
operator dismisses it, so it is not mistaken for a passphrase to retype.
When another session owns the signer, the reconnect is offered displacement
first; the error stays up over that prompt as well, and dismissing it shows
the displacement prompt, whose confirmation leads to the new login.

Transport notes:

- the line-delimited JSON admin protocol is carried only over local IPC; SSH does not carry it,
- local client discovery precedence is explicit `--ipc-path`, explicit `-d`
  discovery, `APSIGNER_IPC_PATH`, environment/profile-selected data-directory
  discovery, then the system runtime path; an inherited socket override cannot
  retarget a command whose store was explicitly selected with `-d`,
- systemd local IPC is discovered at `/run/apsigner/aplane.sock` without
  reading the conventional private `/var/lib/apsigner` configuration;
  same-UID local mode may use `<data_dir>/aplane.sock`, and custom private
  managed stores require an explicit IPC path so an unreadable selected root
  cannot silently retarget a client to the singleton system signer,
- the admin protocol version is the single integer 18
  (`protocol.AdminProtocolVersion`); clients send it in
  `auth.protocol_version`, and the server refuses any other value, a
  missing one included, during authentication; apadmin, apapprover and
  apsigner ship together, so there is no skew tolerance and `auth_required`
  carries no version,
- the version is bumped by any change to what is already on the wire: a message
  type, field, value or code that is removed, renamed, retyped or given another
  meaning, or a request field that becomes required. An addition does not bump
  it: the other side refuses a new request or request field, ignores a new
  notification or result field, and shows a new code's text. In doubt, bump. A
  mixed pair is unsupported either way; the bump only makes it fail at login
  instead of partway through an operation,
- post-auth admin connections use one dispatcher-owned reader in `internal/transport`,
- the dispatcher routes by envelope semantics (`kind` + `id`) rather than message-type allowlists,
- the generic client helpers in `internal/transport` expect `auth_required` for
  a normal handshake and preserve pre-auth protocol `error` messages as
  formatted server rejections,
- displacement negotiation is process-wide; TUI and batch clients handle the
  pre-auth `client_exists`/`displace_confirm` exchange, but a later successful
  `auth_only` handshake remains non-owning and does not replace the owner,
- generic clients observe some auth/displacement failures as formatted protocol errors rather than stable typed transport errors.
- admin frames are bounded to 4 MiB (`protocol.MaxAdminMessageBytes`) before JSON
  decoding; both the server and client readers enforce it, and an oversized frame
  closes the connection.

### Implementation Boundary

`internal/protocol` is the compatibility-bearing IPC wire contract. It
owns protocol versions, message types and IDs, JSON field names, envelopes,
framing primitives, sensitive wire values, and stable error codes.

`internal/adminproto` is the transport-neutral service vocabulary used behind
that boundary, plus the framed server connection abstraction. Its requests and
results are internal domain values, not a second JSON schema. The authenticated
session in `internal/signerapp/adminserver` explicitly adapts between the two.
Domain services must not construct `protocol.BaseMessage` values or serialize
their results directly: projections intentionally omit internal state, signer
paths, and recovery material while emitting only the documented wire fields.

### Message Catalog

Source: `internal/protocol/messages.go`. Unsupported client messages yield a generic `error` response.

#### Session and Store Lifecycle

Client to Server:

- `auth` (pre-auth handshake response to `auth_required`; verifies, binds, and unlocks before authenticated dispatch)
- `auth_only` (pre-auth handshake response for work that must not own the
  signer; verifies and binds without unlocking, creates a non-owning
  observer session, and is restricted by a server-enforced request
  allowlist: public reads, `rotating_recover` and `lock_identity`)
- `unlock`
- `lock_identity`
- `change_store_passphrase`
- `displace_confirm` (pre-auth confirmation that permits a later controlling
  `auth` session to replace the active owner; ignored for `auth_only` ownership)

Server to Client:

- `auth_required`
- `auth_result`
- `unlock_result`
- `lock_identity_result`
- `change_store_passphrase_result`
- `status`
- `error`
- `signer_locked`
- `client_exists`
- `displaced`

#### Key Management

Client to Server:

- `list_keys`
- `prepare_generate_key`
- `generate_key`
- `delete_key`
- `export_key`
- `import_key`
- `get_key_details`
- `rotating_recover`

Server to Client:

- `keys_list`
- `prepare_generate_result`
- `generate_result`
- `delete_result`
- `export_result`
- `import_result`
- `key_details`
- `keys_changed`
- `rotating_recover_result`

#### Key Type Templates

Client to Server:

- `list_library_templates`
- `show_library_template`
- `install_library_template`
- `activate_key_type`
- `deactivate_key_type`
- `list_key_types`
- `list_installed_templates`
- `show_installed_template`
- `import_installed_template`
- `remove_installed_template`

Server to Client:

- `library_templates`
- `show_library_template_result`
- `install_library_template_result`
- `installed_templates`
- `show_installed_template_result`
- `import_installed_template_result`
- `remove_installed_template_result`
- `activate_key_type_result`
- `deactivate_key_type_result`
- `key_types`

#### Signing Approval and Client Enrollment

Client to Server:

- `sign_response`
- `list_pending_enrollments`
- `approve_enrollment`
- `reject_enrollment`
- `import_client_key`
- `list_enrolled_keys`
- `revoke_enrolled_key`
- `revoke_all_enrolled_keys`

Server to Client:

- `sign_request`
- `sign_request_canceled`
- `client_enrollment_request`
- `enrollment_changed`
- `pending_enrollments_list`
- `approve_enrollment_result`
- `reject_enrollment_result`
- `import_client_key_result`
- `enrolled_keys_list`
- `revoke_enrolled_key_result`
- `revoke_all_enrolled_keys_result`

#### Backup and Restore

Client to Server:

- `backup`
- `list_backups`
- `delete_backup`
- `begin_backup_import`
- `append_backup_import`
- `commit_backup_import`
- `abort_backup_import`
- `read_backup_chunk`
- `preview_restore`
- `restore_backup`
- `rollback_restore`
- `reconcile_store`

Server to Client:

- `backup_result`
- `backups_list`
- `delete_backup_result`
- `begin_backup_import_result`
- `append_backup_import_result`
- `commit_backup_import_result`
- `abort_backup_import_result`
- `backup_chunk`
- `restore_preview`
- `restore_backup_result`
- `rollback_restore_result`
- `reconcile_store_result`

#### Admin and Policy Settings

Client to Server:

- `get_admin_settings`
- `update_admin_setting`
- `get_policy`
- `get_policy_document`
- `get_policy_context`
- `check_policy`
- `apply_policy`
- `list_asa_set`
- `lookup_asa`
- `add_asa`
- `remove_asa`
- `list_policy_presets`
- `get_policy_preset`
- `save_policy_preset`
- `delete_policy_preset`
- `source_token_set`
- `source_token_remove`
- `source_token_list`

Server to Client:

- `admin_settings`
- `update_admin_setting_result`
- `policy`
- `policy_document`
- `policy_context`
- `check_policy_result`
- `apply_policy_result`
- `asa_set`
- `lookup_asa_result`
- `add_asa_result`
- `remove_asa_result`
- `policy_presets`
- `policy_preset`
- `save_policy_preset_result`
- `delete_policy_preset_result`
- `source_token_set_result`
- `source_token_remove_result`
- `source_token_list_result`

#### Deployment Inspection

Client to Server:

- `list_deployment_agents`
- `inspect_deployment`

Server to Client:

- `deployment_agents`
- `deployment_inspection`

#### Agent Change Review

Client to Server:

- `list_changes`
- `get_change_review`
- `get_change_document`
- `approve_change`
- `reject_change`

Server to Client:

- `changes_list`
- `change_review`
- `change_document`
- `approve_change_result`
- `reject_change_result`
- `changes_changed`

#### Cosigner References And Store Inventory

Client to Server:

- `list_cosigner_references`
- `get_cosigner_reference`
- `import_cosigner_reference`
- `remove_cosigner_reference`
- `export_cosigner_public`
- `list_generations`
- `prune_generation_quarantine`
- `discard_abandoned_generations`
- `list_deleted_archive`
- `prune_deleted_archive`

Server to Client:

- `cosigner_references_list`
- `cosigner_reference`
- `import_cosigner_reference_result`
- `remove_cosigner_reference_result`
- `export_cosigner_public_result`
- `generations_list`
- `prune_generation_quarantine_result`
- `discard_abandoned_generations_result`
- `deleted_archive_list`
- `prune_deleted_archive_result`

### Key Payload Shapes

#### Session and Store Lifecycle

- `auth` / `auth_only`: `passphrase`, required `protocol_version`; unknown
  fields are rejected after the protocol version is checked
- `auth_result`: `success`, optional `unlocked_at_login`, optional `code`, optional `error`; `unlocked_at_login` is true on a successful `auth` that unlocked a locked signer within the login, whose session's end then locks it again under `lock_on_disconnect`, and absent otherwise (an `auth_only` login never unlocks); `apadmin settings set` warns from it. An added result field, so the protocol version stays 18
- `unlock` / `unlock_result`: `passphrase` -> `success`, optional `key_count`, `code`, `error`
- `lock_identity`: optional `reason` -> `lock_identity_result`: `success`, optional `code`, `error`; authorizes `identity.lock`, calls the server-side lock path, and normal `signer_locked` notifications remain the state-change signal; open to `auth_only` sessions (apadmin's TUI sends reason `apadmin manual lock`, `apadmin lock` sends `apadmin lock command`)
- `change_store_passphrase`: `current_passphrase`, `new_passphrase` -> `change_store_passphrase_result`: `success`, optional `keys_migrated`, optional `templates_migrated`, optional `policy_sidecars_migrated`, optional `source_token_files_migrated` (the active and archived source token files re-encrypted under the new term), optional `prior_generations`, optional `helper_warning`, optional `root_committed`, `code`, `error`; local IPC only, rejects identical current/new passphrases, seals the current generation, builds a successor generation re-encrypted under a fresh key term (live encrypted artifacts and integrity sidecars), and makes the new passphrase, term, and generation authoritative in one store-root replacement; `root_committed` reports whether that replacement became visible (it can be true alongside an error when root durability needs recovery confirmation); reports retained historical generations, preserves post-commit progress fields on failures, and treats passphrase-helper failure as a post-commit warning; `code` is `invalid_passphrase` when a passphrase is missing, the new one equals the current one, or the current one does not open the store root, `passphrase_helper_error` when the unlock.yaml passphrase helper configuration cannot be loaded, and `passphrase_change_failed` when the change itself fails, including a store root or selected generation that cannot be opened (`internal/protocol` defines both result codes)
- `status`: `state`, `key_count`, optional `warnings[]` (operator alerts the
  signer raised on its own, currently rotating account alerts; each `status`
  message replaces the previous set, and the signer pushes a new `status`
  whenever the set changes). The signer also pushes one when it leaves
  recovery after a clean rescan, and when a reload without the passphrase (a
  watcher event, or the reload after a key, template or key type change)
  enters recovery for a content defect, which no reply reports to a client
  that did not ask
- `error`: optional `code`, `error`
- `signer_locked`: `reason`
- `displaced`: `reason`

The pre-auth `auth` request verifies the passphrase and, when the bound
runtime is not yet unlocked, also unlocks and reloads it. Therefore `auth_result{success:false}` does not
always mean a bad passphrase. Only a passphrase that does not open the store
root (`crypto.ErrInvalidPassphrase`: empty, or the sealed keyring fails
authentication under it) is `code:"invalid_passphrase"`, and only then does
the signer read another login frame. A store root the signer cannot open for
any other reason (unreadable, unparsable or unsupported, a failed selection
MAC) fails every passphrase, so the signer answers
`code:"authentication_failed"` with a fixed `error` that names the store root,
logs the cause, and ends the login; the pre-auth reply carries no cause.
`authentication_failed` also answers a login with no product runtime bound.
If passphrase verification succeeds but unlock or
reload fails, the signer returns `auth_result` with `code:"unlock_failed"` and
an `error` prefixed with `auth ok but unlock failed:`. Clients should surface
`authentication_failed` and `unlock_failed` as a serious store or post-auth
load/integrity failure, not as ordinary credential rejection, and must not
prompt for the passphrase again as if it were wrong. A direct authenticated
`unlock` request reports a store root it cannot open, and failed unlock/reload
after passphrase verification, through
`unlock_result{success:false, code:"unlock_failed"}` with the cause in `error`;
`invalid_passphrase` again means only a passphrase that does not open the
root.

An `unlock` request on a signer that is already unlocked verifies the
passphrase and answers `unlock_result{success:true}` with the session's key
count; it reconciles, reloads and publishes nothing, so the session in
service keeps its keyring, policy, key indexes and source token index. A
wrong passphrase is refused with `invalid_passphrase` and changes nothing.

An unlock request runs wholly under the store mutation lock, from its state
read to its publish, as every store change, reconcile and passphrase change
does, so none of them lands inside an unlock. A request that arrives while
another unlock, a store change or a passphrase change holds the lock waits
for it: after another unlock it answers from the session that one
published, and after a passphrase change it meets the new store root, so the
old passphrase is refused and the new one answers. A lock wins at any point
of a request: a request that a lock overtook answers `unlock_failed` with
`signer locked during unlock`, and leaves the signer locked whichever way it
would have ended, into the unlocked state or into recovery.

An unlock can also succeed into recovery mode: when the passphrase verifies
but generation reconciliation or validation of the selected generation fails
or it holds two key files for one signing address, the result reports
`success:true` with a zero key count and `code:"recovery_blocked"`. An unlock
that published answers `recovery_blocked` the same way when the reload its
publish runs for filesystem changes seen while locked finds a content
defect and enters recovery, or when a store change on another connection
ends in doubt just after the request and before its answer; the signer has
pushed a `status` in recovery before the reply. The signer store is unlocked
for administration only; signing stays blocked until the operator resolves
the store from recovery mode. Clients must treat `recovery_blocked` as a
store-integrity state distinct from both `unlock_failed` and credential
rejection.

The pre-auth `auth_only` request performs the same passphrase verification and
runtime binding but never authorizes or invokes `identity.unlock`. It is a
distinct message type so an older server rejects it before processing instead
of ignoring a new flag and unlocking. First-party clients use it only for
operations whose handlers require an authenticated bound runtime. It does not
occupy or replace the active admin-owner slot and cannot receive approval
notifications, fail pending approvals, or trigger disconnect cleanup. Its
start and end are audited, as `SESSION_CONNECTED` and `SESSION_DISCONNECTED`
with reason `auth_only`. The server permits only
`get_admin_settings`, cosigner-reference list/get/public-export, generation
inventory, and enrolled-client inventory (`list_enrolled_keys`,
`list_pending_enrollments`) requests, `rotating_recover`, whose grant must
outlive the session (see its entry below), and `lock_identity`, which only
takes away: `apadmin lock` locks from an observer, as an owning login would
first unlock a locked signer and displace the owner; those requests still pass
through their ordinary principal/action authorization checks and
locked/unlocked/recovery-state interlocks. An observer's lock locks the signer
for its owner too, who sees it as `signer_locked`.

#### Key Management

- `prepare_generate_key`: `key_type`, optional `parameters`, optional `label` -> `prepare_generate_result`: `success`, optional `key_type`, `base_key_type`, `parameters`, `fingerprint`, `review_fingerprint`, `boundary_digest`, `host`, `cosigner_key_id`, `warnings`, `code`, `error`. `base_key_type` names the spending key's signature base when the key type composes over one (a plain host is its own; a composed template names one), so the review can say whether that key is post-quantum. Local IPC only, under `keys.generate`. It runs generation's checks, the label's included, and reports the resolved request so apadmin can review it. It creates no key, changes no store state, and has no address, because the spending key does not exist yet. A reference name resolves to its public key in `parameters`, and `host` carries `rekey` (`refused` or `spending_key`), optional `rekey_list` (true when the account has a rekey-to list, whose entries are `parameters.rekey_to`: *only these* under `rekey: refused`, a rekey only to a listed address; *plus cosigned* under `rekey: spending_key` with `cosigner_required`, a listed address with the spending key alone and any other with the cosigner too; there is no root yet, because it depends on the spending key), `cosigner_required`, optional `cosigner_key_type` (the cosigner's key type, when there is one, so the review can say whether it is post-quantum), optional `cosigner_required_on` (the host paths guarded by the cosigner: `["spend"]`, `["spend", "spending_rekey"]`, or `["spending_rekey"]`), and `bounds` (present for a bounded host and absent for a plain one, which has no host rules: `spend_effects`, `max_fee`, `layer3_policy` and optional `recipients_parameter`, the parameter holding the recipient list that policy enforces: a template names it and may use `recipients` for something else, so no client goes by that name, and it is absent where the list can't be told). A reference name resolves to its type too: `parameters.cosigner_key_type` when the type is not the default, Falcon-1024. `warnings` is an optional list of strings, the signer's notes for the reviewer (today, a rekey-only cosigned account without a recipient list, a bounded fee limit below what the account's own transactions cost, a cosigner key this signer also holds as an account's key, and a rekey-to list that names the account's own Ed25519 cosigner's address); a warning refuses nothing and `success` stays true
- `generate_key`: `key_type`, optional `label`, optional `expected_fingerprint`, optional `expected_boundary_digest`, optional `parameters`; accepted over IPC, but generated recovery material is not returned over the admin protocol. the rotating key types (such as `aplane.rotating-triple-wotsc.v1`) require the parameter `network` (a network the signer knows, or a base64 genesis hash). A LogicSig generation that cannot compile its TEAL answers `internal_error`: with no algod for TEAL compilation, the error says what to configure (a valid `networks.<network>.algod.server` for the network `teal_compile_network` names, then a restart); when algod does not answer within the signer's 15-second compile timer, it says so; the caller's deadline or cancellation, algod failing the compile, and any other failure say `key generation failed`. Over HTTP the first two are `503` `unavailable`
- `generate_result`: `success`, optional `address`, `key_type`, `parameters`, `warnings`, `code`, `error`. `code` is `recovery_blocked` when the key was written but the reload after it entered recovery, for a content defect in the selected generation or a store root that no longer authenticates; `error` then names the cause, `address` and `key_type` name the key that was written, and the signer has pushed a `status` in recovery before the reply. `delete_result` and `import_result` answer the same way, `import_result` naming the imported key. Any key change whose reload fails was still written: its audit event is recorded before the reload, and a deletion removes the account's stage table either way. `warnings` is an optional list of strings, the signer's notes about the account it created, left out when there are none. They are the same kinds as `prepare_generate_result.warnings`, computed again at generation, so the list can differ from the review's when the signer's keys changed in between. A warning refused nothing and `success` stays true
- `delete_key`: `address` -> `delete_result`: `success`, optional `code`, `error`
- `rotating_recover`: `account`, `action` (`start` or `cancel`), and for a start optional `stage`, `window`, `max_stages`, `timeout_seconds` -> `rotating_recover_result`: `success`, optional `account`, `action`, `grant_id`, `recovery`, `code`, `error`. It starts or cancels an operator's search for a rotating account's live stage, with the defaults and limits in [Rotating accounts](ARCH_SIGNING.md#rotating-accounts-rotating1), authorized as `keys.recover` on the account. No HTTP route does this. An `auth_only` session may send it, as it may `lock_identity`: a grant lives only while the signer stays unlocked, and the end of an owning session locks the signer under `lock_on_disconnect`, so apadmin sends it from an `auth_only` session, which never unlocks the signer and whose end never locks it. `recovery` is the account's `signerapi.RotatingRecoveryStatus` after the request, left out of a refusal. A start while the signer is locked or in recovery answers `signer_locked`, one that a lock or unlock overtook `internal_error` with a message to retry, and a request the grant rules refuse `invalid_request`, as does a node role that refuses recovery; a cancel runs whatever the lock state. `ROTATING_RECOVERY` names the admin session
- `export_key`: `address`, `passphrase` -> `export_result`: `success`, `address`, `key_type`, `mnemonic`, `word_count`, optional `code` and `error`. `native.ed25519` and `native.falcon1024` only, on authenticated local IPC with an unlocked healthy store and fresh passphrase verification. A session not on the local IPC socket gets `authorization_denied`, as for `import_key` and `prepare_generate_key`: the server that accepts a connection states its origin, and these run only for a local one. Other key classes return `forbidden`. Every native key is eligible, since every native Falcon-1024 credential keeps its recovery entropy. Successful responses contain 25 words. The signer sends a successful `export_result` while it still holds the key for use and audits `KEY_EXPORTED` with outcome `released` only once that write succeeded; a failed write is audited as a failure. apadmin key details offers `m` for a native key type (`native.ed25519`, `native.falcon1024`) and no other; the phrase stays visible for two minutes from reveal and clears on dismissal, lock, or session end. This is an explicit export operation; generate responses still omit recovery material.
- `import_key`: `key_type`, `mnemonic`, optional `label`, optional `parameters` -> `import_result`: `success`, optional `address`, `key_type`, `code`, `error`; accepted only over local IPC because it carries recovery material
- `get_key_details`: `address` -> `key_details`: `success`, optional `address`, `key_type`, `parameters`, optional `public_key_hex`, `display_teal`, `policy_label`, `recipients_parameter` (the parameter holding the recipient list the program enforces; `policy_label` says when there is a list that can't be told), `code`, `error`
- `key_details` may include optional `template_provenance_status` and `template_provenance_note`; these are informational comparisons between the key's stored template fingerprint provenance and the registered local definition, and do not gate signing. The fingerprint covers behavior and a YAML template's `valid_rekey_target`. A stored fingerprint that is not byte-identical to the registered one, another version prefix or no prefix included, is a `conflict`; `unavailable` means no registered definition or fingerprint could be resolved to compare it with
- `keys_list`: `keys`, where each key has `address`, `key_type`, optional `label`, optional `generated_by`, optional `template_provenance_status`, optional `template_provenance_note`
- Key provenance: `generate_key` and `import_key` take an optional `label`
  (`[a-z][a-z0-9_-]{0,63}`; anything else is `invalid_request`), and a label
  another key on the node holds is refused with `label_in_use`, naming the
  holders, under the store mutation lock and before anything is written. The
  new key records `generated_by`, the principal of the admin session that
  asked: the server fills it from the session's authenticated principal, never
  from the message, so the logic holds for any admin transport. A key is
  written once: importing a key the node holds, or generating a LogicSig
  instance it holds, is refused with `invalid_request`, and the key keeps its
  record; delete it first to write it again. A label locates a key and grants
  nothing. See [ARCH_DATA_MODEL.md](ARCH_DATA_MODEL.md#key-files).
  `prepare_generate_key` refuses the label generation would, so apadmin
  learns of a held label before its review rather than after it. In the
  apadmin TUI, Tab on the Generate form moves to a label field whose label
  goes with whichever request the form leads to, the review shows it, and
  the import form has a label stop before its button. The Generate form
  refuses a malformed label, or one a key on its list holds, before any
  parameter or preset screen, which has no label field; the signer still
  decides. Key Details show the label and `generated_by`, and the key list
  filter matches labels. The cosigner reference shortcut to a new account
  skips the Generate form and sends no label.
- `keys_changed`: `key_count`

Mnemonic import permits `native.ed25519` and `native.falcon1024` only. The plain
LogicSig types are [plain hosts](ARCH_KEYTYPES.md#plain-hosts) (`aplane.falcon1024.v1`
enabled by default, `aplane.ed25519.v1`, `aplane.slhdsa128s.v1` and
`aplane.leansphincs-beta.v1` enabled per node), generated with or without overlays
and bounds; none takes mnemonic import.

> **Boundary note — admin `keys_list` is not the HTTP key inventory.** The admin
> transport entry is `protocol.AdminKeyInfo` (thin: address, key type, name,
> template provenance), projected from the admin service DTO `adminproto.KeyInfo`.
> It is deliberately *not* `pkg/signerapi.KeyInfo`, the richer HTTP `/keys` shape
> that also carries `signing_flow`, `logic_sig_resources`, `signing_args`, and capability
> flags for SDK clients. The two are distinct wire surfaces that happen to share a
> concept; do not add HTTP-only fields to the admin type, and do not assume a
> client-facing field exists on the admin list. Extend the HTTP `KeyInfo` for
> client needs and the admin `AdminKeyInfo`/`adminproto.KeyInfo` pair for TUI needs.

#### Key Type Templates

- `list_library_templates` -> `library_templates`: `templates[]`, optional `code`, `error`; each template has optional `key_type`, `template_type`, `display_name`, `description`, basename-only `source_path` and `file_name`, `parameters[]`, `runtime_args[]`, plus `installed`, optional `enabled`, optional `conflict`, optional `invalid`, optional `deprecated` (true for a key type new accounts should not use; apadmin labels the entry deprecated). In this catalog response, `runtime_args[]` is live template metadata for keys created in the future; key-file and `/keys` `signing_args[]` is the durable signing-argument schema captured when an existing key was created.
- `show_library_template`: `key_type`, `template_type` -> `show_library_template_result`: `success`, optional `key_type`, `template_type`, basename-only `source_path`, `source_sha256`, `source_mtime`, `template_yaml`, `code`, `error`; available to any authenticated controlling (non-`auth_only`) session with an unlocked runtime and the `templates.view` action; it needs no stronger action because it returns plaintext reference library YAML, not decrypted installed-template source. `source_sha256` is the exact-byte SHA-256 of `template_yaml`; `source_mtime` is the source file's Unix modification time and is informational rather than tamper-proof.
- `install_library_template`: `key_type`, `template_type` -> `install_library_template_result`: `success`, optional `key_type`, `template_type`, `already_exists`, `code`, `error`
- `list_installed_templates` -> `installed_templates`: `templates[]`, optional `code`, `error`; each template has `key_type`, `template_type`, optional `size`, and `enabled`
- `show_installed_template`: `key_type` -> `show_installed_template_result`: `success`, optional `key_type`, `template_type`, sensitive `template_yaml`, `code`, `error`; available through authenticated IPC admin sessions
- `import_installed_template`: sensitive `template_yaml` -> `import_installed_template_result`: `success`, optional `key_type`, `template_type`, `already_exists`, `code`, `error`; available through authenticated IPC admin sessions
- `remove_installed_template`: `key_type` -> `remove_installed_template_result`: `success`, optional `key_type`, `template_type`, `removed`, `code`, `error`; available through authenticated IPC admin sessions
- `activate_key_type`: `key_type` -> `activate_key_type_result`: `success`, optional `key_type`, `already_exists`, `code`, `error`; this wire message activates compiled providers and enables installed YAML templates. The `apadmin` CLI exposes this as `keytype enable`. For installed YAML templates, `already_exists:true` means the template was already enabled.
- `deactivate_key_type`: `key_type` -> `deactivate_key_type_result`: `success`, optional `key_type`, `removed`, `code`, `error`; this wire message deactivates compiled providers and disables installed YAML templates. The `apadmin` CLI exposes this as `keytype disable`. `removed:true` means the enabled/disabled state changed, and in-use rejection returns `code:"key_type_in_use"` when installed-template disable or compiled-provider disable is blocked.
- A template or key type change whose reload fails answers `code` `reload_failed`, or `recovery_blocked` when the reload entered recovery, for a content defect in the selected generation or a store root that no longer authenticates; `error` is the reload's failure, and in the second case the signer has pushed a `status` in recovery before the reply. An install or import has rolled its own files back by then.
- `list_key_types` -> `key_types`: `key_types[]`, optional `code`, `error`; entries mirror the HTTP `/keytypes` schema except that they omit `signing_flow` and `host`, and while the signer is locked list the same built-in key types only; both surfaces carry optional `cosigner_component_key_types`, the cosigner key types an account of the type can take, which `apadmin` uses to filter enrolled public cosigner references for cosigned-account generation, and optional `deprecated`, which `apadmin` shows as a deprecated label in its generate list

#### Signing Approval and Client Enrollment

- `sign_request`: `address`, `txn_sender`, `description`, `timestamp`, `first_valid`, `last_valid`, optional `violations` (each a `field`, `value`, `message` and `severity`: `critical`, `warning`, or `notice`, a finding shown without alarm and not counted among the warnings, such as a rekey to an account the signer holds a valid aplane key for). The message `id` is a fresh, single-use prompt ID that apsigner generates for each prompt; it is never the HTTP client's `request_id`, so a `sign_response` can approve only the prompt the operator was shown. `first_valid` and `last_valid` are the rounds the request can be submitted in (for a group, the rounds every member is valid), or 0 when unknown; apadmin and apapprover both show them beside the description. Optional `review` (`aplane.review.v1`) is the same request as data, for a client that draws it; see "Sign Request Review" below.
- `sign_request_canceled`: optional `reason`; server-originated notification that a delivered `sign_request` is no longer actionable. Reasons are `client_canceled`, `timeout`, `session_ended` (the signer locked, entered recovery, or began store maintenance, so no request from the ended session can sign), and `approver_disconnected` or `approver_displaced` (the session the prompt was shown to ended before answering; a displacement sends the notice to the replacement session, which ignores an ID it never showed, and dismisses a prompt it was shown in the moment before the displacement completed). Admin clients must remove a matching active or queued signing prompt and must not send a later `sign_response` for that request.
- `sign_response`: `approved`, optional `reason`; server-side handling attaches the admin session's approver principal for audit attribution
- `client_enrollment_request`: `ssh_fingerprint`, `role`, optional `label`, `remote_addr`, `timestamp`, optional `generated_keys`, and for an agent's request the delegation fields `delegated[]`, `delegated_omitted`, `agent_changes`, optional `agent_changes_unsaved` and `delegation_digest`; a key asked over SSH (`enroll` username; `enroll [<label>]` for the client role, `enroll-agent [<label>]` for the agent role) to be enrolled in `role` (`client` or `agent`), and the request now waits in the signer's queue. `generated_keys` and the delegation fields are as in `pending_enrollments_list`. Its ID is `enroll-<fingerprint>`. It is sent when a new request is queued and, for every request still waiting, when an admin session authenticates, so a client may see the same request announced more than once. The label is the client's requested display text, bounded printable ASCII, and carries no authority. The admin client answers with `approve_enrollment` or `reject_enrollment` by fingerprint; there is no response to this notification itself, and the SSH client is not waiting on it.
- `enrollment_changed`: `reason`, optional `fingerprint`; server-originated notification that what `list_pending_enrollments` or `list_enrolled_keys` would return has changed, whatever made the change: a request arriving over SSH, an answer or import from this admin session or from another admin client, or an enrolled key's client connection opening or closing (the `connected` flag). `reason` is one of `requested`, `approved`, `rejected`, `imported`, `revoked`, `revoked_all`, `connected`, `disconnected`; `fingerprint` names the key concerned and is absent for `revoked_all`. It is sent once the change has taken effect in the live state, before the result of the request that made it, and is sent even when the write behind the change is not yet durable (the result reports that). A repeat request refreshes the waiting entry's label, address, and time, and an approval or import that only clears the request of a key already enrolled (the retry after a failed queue write) changes the queue, so both are announced. A refused operation, or one that changed nothing (an import of an enrolled key with no request waiting), is not announced, and neither is an enrollment-request connection, whose request is announced instead. It carries no list: an admin client showing the queue or the registry re-fetches it with `list_pending_enrollments` and `list_enrolled_keys`. There is no response to this notification.
- `list_pending_enrollments` -> `pending_enrollments_list`: `requests[]`, oldest first, of the queue the signer stands committed to (while the queue file cannot be read after a failed write, the queue that write intended, which the next answer publishes), each with `fingerprint`, `role` (the role the key asks for), optional `label`, `key_type`, optional `remote_addr`, `requested_at` (Unix seconds), and `generated_keys`: how many aplane keys on the node were generated by the principal the approval would create (`generated_by`), so an operator approving a returning key sees what it made before. It is absent while the signer is locked, when the keys can't be counted. An agent's request also carries what approving it gives the agent: `delegated[]`, the aplane keys that record the agent as their generator, each with `selector`, `key_type` and optional `label`, at most 64 in selector order, with `delegated_omitted` counting the rest; `agent_changes`, the node's mode, under which the approval enrolls the agent; optional `agent_changes_unsaved`, true while that mode is in effect but not saved, when the approval is refused until it is saved; and `delegation_digest`, the digest of both the keys and the mode, not of whether it is saved (as for a restore, below), which the approval sends back. An agent's request carries `agent_changes` and `delegation_digest` whether or not any key records it: with none, `delegated[]` and `delegated_omitted` are absent and the digest is over the mode and an empty key list. They are read from the published key index, not the store, and are all absent for a client's request and while the signer is locked. A key label is set by whoever generated the key, the agent included, so a client escapes it for display as it does the request's label.
- `approve_enrollment`: `fingerprint`, `role`, `shown_label` (the request's label as the operator was shown it, required when it had one), optional `label`, `delegation_digest` (required to approve an agent, omitted for a client) -> `approve_enrollment_result`: `success`, optional `code`, `error`, `fingerprint`, `label`, optional `waiting`, and the delegation fields of `pending_enrollments_list`; enrolls the waiting request's key in the registry of `role` (`identities/default/.ssh/authorized_keys` for `client`, `agent_keys` for `agent`) with the request's label (or `label`, which replaces it), removes the request, and audits `CLIENT_ENROLLED` with the role and the admin session's attribution, and for an agent the `agent_changes` mode its digest confirmed and the keys it gives (`agent_changes`, `delegated_keys`). No credential is issued, because the key is its credential. `role` is required and names the role the operator approved: an approval whose `role` is not the request's fails with `code:"invalid_request"`, so an approval made against a request that has since been replaced by one for another role is never applied to it. An approval of either role whose `shown_label` is not the label the request carries now fails with `code:"enrollment_label_changed"`, enrolling nothing and leaving the request waiting, whether or not `label` replaces it: a key that asks again may change its label, and the operator recognises who asks by it. The result's `waiting` then carries the request as it waits, `label` (absent when it has none), `remote_addr` and `requested_at` (Unix seconds), for the operator to decide again. The label is compared with the request once before anything is read for the approval, and again as the key is enrolled, under the lock a repeated request takes, so no repeat lands between the comparison and the enrollment. A refusal there can come after the server ended the changes an unenrolled agent key had left pending, which no approval of them could apply. A rejection names no label: it enrolls nothing. A fingerprint with no waiting request, a key another role's registry holds, an unknown `role`, and a `label` that is not printable ASCII text of at most 64 bytes (the rule in ARCH_SECURITY.md, "Client Enrollment via SSH") fail with `invalid_request` too. A registry write that took effect but is not yet durable still clears the request and audits the enrollment; the result then carries the durability failure. An agent's approval enrolls the agent under the node's `agent_changes` mode, which decides whether the changes it files wait for the operator's review, and gives it management of every aplane key on the node that records it as the generator (`generated_by` is `agent:<fingerprint>`): a re-enrolled agent's own keys, and any a restore wrote while the request waited, which may be none. Under the store mutation lock, before it ends the key's earlier changes or writes the registry, the server first looks the request up, reading nothing else: a fingerprint with no waiting request, or a request for another role, fails with `invalid_request` whatever the digest and the signer's state. It looks in the queue the signer stands committed to, as `list_pending_enrollments` lists it: after a queue write that failed and left the file unreadable, the queue that write intended, which the approval publishes before it enrolls the key, failing with the file named until the file reads again. It then reads the generation the store root selects, lists those keys, reads the `agent_changes` mode, and refuses a `delegation_digest` other than theirs, an omitted one included, with `enrollment_delegation_mismatch`; the refusal carries the keys, the mode and the digest that confirms both, for the operator to send back. In the same hold it refuses an agent's approval while the mode in effect is not saved, with `agent_changes_unsaved`, whatever digest it was sent and having done nothing: a restart would load the saved mode, not the one the approval confirms. Setting the mode again saves it, and the approval can then be sent again with the same digest. An agent that no key records needs the digest of the mode and an empty key list, which its listing reports, so its approval too is bound to the mode the operator saw, and refused if the mode changed since, either way. A client's approval gives nothing, needs no digest and refuses one. The enrolled agent's management of the keys is read from the published key index, so the approval lists them from that index too and fails with `key_index_stale`, giving neither list and carrying none, while the two name different keys (a reload that failed after a key write or deletion leaves the index behind the store); approving again once a reload has caught up proceeds (locking and unlocking the signer reloads). It is refused with `signer_locked` while the signer is locked, a lock that lands while it reads included, and with `recovery_blocked` in recovery mode, and fails with `internal_error` when a key file in the selected generation does not read, since what that key records is then not known. Every outcome after the check lists the keys in `delegated[]`: given on success, and on a registry write that took effect but is not durable. A client's approval reads no key and is unchanged by the signer's state.
- `reject_enrollment`: `fingerprint` -> `reject_enrollment_result`: `success`, optional `code`, `error`, `fingerprint`; removes the waiting request without enrolling its key and audits `CLIENT_ENROLLMENT_REJECTED`. A fingerprint with no waiting request fails with `code:"invalid_request"`, as does a request whose key is already enrolled (an approval that enrolled the key but could not clear its request): approving again clears it, or the key is revoked.
- `import_client_key`: `public_key` (one OpenSSH public-key line), optional `label` -> `import_client_key_result`: `success`, optional `code`, `error`, `fingerprint`, `label`, `added`, optional `comment_refused`; enrolls the key directly as a client (pre-enrollment), using the line's comment as the label when none is given, and clears a waiting request for the same key, whatever role it asks for. A key the agent registry holds fails with `code:"invalid_request"`. `added` is false when the key was already enrolled. A comment that is not printable ASCII text of at most 64 bytes is not the label: the key is enrolled without one and `comment_refused` is true, since the operator typed no label to refuse. A malformed line, a line carrying authorized_keys options (`from=`, `restrict`, ...; this version implements none, so the key would otherwise be enrolled without the restriction asked for), more than one line, an unsupported key type, or a `label` given that is not printable ASCII text of at most 64 bytes (the rule in ARCH_SECURITY.md, "Client Enrollment via SSH") fails with `code:"invalid_request"`.
- `list_enrolled_keys` -> `enrolled_keys_list`: `keys[]`, every role's in role-table order (clients, then agents), each with `fingerprint`, `role` (the registry that holds it), optional `label`, `key_type`, and `connected` (the key has at least one live SSH connection); waiting requests are listed by `list_pending_enrollments`
- `revoke_enrolled_key`: `fingerprint` -> `revoke_enrolled_key_result`: `success`, optional `code`, `error`, `closed_connections`; removes the key from the registry that holds it, whatever its role, sets the revocation flag of every SSH connection it authenticated, and closes them (ARCH_SECURITY.md, "Client Key Revocation"). An empty or unknown fingerprint fails with `code:"invalid_request"`.
- `revoke_all_enrolled_keys` -> `revoke_all_enrolled_keys_result`: `success`, optional `code`, `error`, `revoked_count`, `closed_connections`; the emergency lever: empties every role's registry, flags every connection, and closes every client connection

#### Sign Request Review

`review` on a `sign_request` is the request as data. The signer builds it
first and prints `description` from it (`internal/txnreview`,
`buildReview` in `internal/signerapp/signing/approval.go`), so the two cannot
say different things: every banner, change line, note, claim, title and field
of the review is a line of the description. A client that ignores `review`
loses nothing but the structure.

- `version`: `aplane.review.v1`.
- `group`: set when the request has more than one transaction.
- `banners`: lines that say how a group is made up (how many transactions
  are signed here, passthrough, or foreign).
- `changes`: what planning did. `heading` and `lines` are the text;
  `frozen`, `dummies` and `fee_added` (microAlgos) say the same as numbers.
- `items`: one per requested transaction, in order. Dummy transactions the
  signer added are counted in `changes`, not listed.
  - `position`: `sign`, `passthrough`, `held` (not signed in this request,
    of an account or authorizer the signer holds an aplane key for) or
    `foreign`.
  - `label`: the heading's word for a transaction the request does not sign.
  - `notes`: fields under the heading, such as the signing key or a
    passthrough's authorizer.
  - `claims`: the client's own words about an app call, not verified.
  - `title`, `sender`, and `fields`: what the transaction does. A field has
    an optional `label`, a `value`, the `party` address when the field names
    one account (an app call's referenced accounts included), `alert` on a line the review warns of (the rekey target's
    line only where its finding is critical or a warning, not a notice), and `depth` 1 for an
    entry of the list the field above it opens. A field with no label is a
    remark.
  - `effects`: a short summary of the fields for a picture: `kind`
    (`transfer`, `self_send`, `opt_in`, `close`, `clawback`, `freeze`,
    `rekey`, `app_call`, `keyreg`, `asset_create`, `asset_config`,
    `asset_destroy`), `from`, optional `to`, `authority` (a clawback's
    sender), `app` or `new_app`, `text`, and `severity` (absent, `caution`
    or `danger`). Severity is taken from the transaction's findings, never
    decided apart from them; a notice leaves it absent. A client that meets a kind it does not know
    shows the fields.
  - `findings`: the transaction's warnings, in the shape of `violations`.
    The message's `violations` carry the same findings for the whole
    request.
- `parties`: the accounts the request touches, in order of first appearance:
  `address`, `held` (the signer holds an aplane key for it), `signs` (this
  request signs a transaction it sends), `key_type` of the key that signs
  for it, and `lookalike` when a finding of the review says another account
  in the request looks like it. `signable` is set when the signer can sign
  for the account, by the rule apshell's account list uses: a rotating
  account it holds, or an account whose authorizer it holds an aplane key
  for that is not a rotating account's. Once the signer has read the
  account that is the chain's authorizer;
  until then it is set for an account the signer holds or the request signs
  for. Once the signer has read the account from its node, `micro_algos`,
  its balance.
- `findings`: warnings about the request as a whole, in the shape of
  `violations`: two different accounts in the request that look alike. The
  message's `violations` carry them after the transactions' own.
- `chain`: present once the signer has tried to read the parties from its
  node, just before the prompt: `round`, the earliest round the node
  reported them at, or `unavailable`, why nothing was read. What it says is
  shown and decides nothing; see "Chain State in the Review" in
  [ARCH_SIGNING.md](ARCH_SIGNING.md). The description ends with the same
  accounts.
- `batch`: present when the client labeled the request as one of several it
  sends one at a time, each approved on its own: `position` of `count`. It is
  the client's label and the signer cannot check it; the description opens
  with the same line. apadmin shows it after the summary (`Single
  transaction · 1 of 3`).

The fields are the review. Effects and parties only arrange them, and
`chain` is the description's account list as data: a new field on a
transaction type is one more entry in `fields` and needs no client change.

#### Backup and Restore

- `backup`: `export_passphrase`, optional `addresses[]` ->
  `backup_result`: `success`, optional `archive_path`,
  `archive_checksum`, `archive_size`, `key_count`, `addresses[]`,
  `verified`, optional `warning`, `code`, `error`. Backup is all-or-nothing;
  a selected credential that fails canonical validation fails the request,
  and so does an address named twice in `addresses[]`, before anything is
  written (restore likewise refuses a duplicate selector).
  `verified` means the archive itself was extracted and every payload and
  the manifest opened. `warning` reports an archive published without a
  durable directory entry, as `commit_backup_import_result` does.
- `list_backups` -> `backups_list`: `backups[]`, optional `code`,
  `error`; each item has a basename-only `file_name`, packaging metadata,
  checksum, and size; `created_at` is the archive file's
  modification time. Items are ordered newest first by the time in a managed
  archive's name (`aplane-backup-<UTC time>.tar.gz`), falling back to that
  file time. Successful backup-create, import, and restore-preview
  responses likewise expose only archive basenames, never the signer store
  root. A successful checksum read is not a claim that encrypted archive
  contents were authenticated. This read-only operation is available to
  authenticated sessions in either unlocked or recovery state so the TUI can
  select repair material while signing remains blocked.
- `delete_backup`: `archive_path` -> `delete_backup_result`.
- backup import is a bounded transfer: `begin_backup_import` carries
  `file_name`, removes any incomplete prior upload for the product store, allocates
  one daemon-owned temporary archive, and returns an opaque `upload_id`;
  `append_backup_import` accepts at most 256 KiB at the exact next `offset`;
  cumulative uploaded bytes are capped at 1 GiB;
  `commit_backup_import` carries the sensitive `export_passphrase`, verifies
  the declared size and SHA-256, authenticates the sealed manifest, admits
  every credential payload for this node's role, and only then atomically
  publishes the archive. Archive-level damage refuses the import as
  `invalid backup contents`, as it refuses a restore. An archive in which
  nothing would restore on this node is refused too: a backup of another
  node role as `this is a <role> backup; a <role> node cannot restore it`,
  any other as `nothing to restore`, with `skipped[]`. A credential a
  restore would skip does not refuse the import, and
  `commit_backup_import_result` lists it in `skipped[]` (`selector`,
  `reason`), with `skipped_omitted`. Commit first renames the writable upload into a reserved immutable
  claim while holding the store mutation lock. Hashing, extraction, and
  memory-hard credential verification run outside that lock; the lock is
  reacquired only to publish the validated claim. Validation extraction uses a
  reserved owner-private directory on the signer store filesystem rather than
  process-global temporary storage. The final rename is the commit point. A
  directory-sync failure after that point returns `success:true` with a
  `warning`, because reporting failure would invite a retry after the archive
  is already visible under its final name.
  Commit is a synchronous, potentially long-running request; first-party
  clients use a dedicated bounded timeout rather than the ordinary 30-second
  admin-request timeout. The daemon zeros the passphrase after the request and
  never persists it; `abort_backup_import`
  durably removes an incomplete upload. Daemon startup also removes incomplete
  uploads left by a prior process. Abort remains available to an authenticated,
  authorized bound session while the signer store is locked because it can only
  remove unpublished transfer residue.
- `read_backup_chunk`: `file_name`, `offset` -> `backup_chunk`: `file_name`,
  `offset`, at most 256 KiB of `data`, `eof`, `success`, optional `code`, and
  `error`. This lets an operator export
  a managed archive without filesystem access to the private signer store.
  It requires the signer store to be unlocked or recovery-blocked.
- `preview_restore`: `archive_path`, sensitive `export_passphrase` ->
  `restore_preview`: basename-only `archive_path`, optional `archive_created_at`
  (the creation time sealed in the authenticated manifest), `keys[]`,
  `skipped[]`, `skipped_omitted`, optional `code`, `error`. It classifies the whole archive as a
  whole-archive restore would. Each key in `keys[]` is one the restore would
  admit and reports address, key type, destination presence,
  `has_policy`, and, for a cosigner key whose archive carries source tokens,
  `source_tokens[]`: the source names it has a token for, sorted, never a
  token. A preview lists the names of at most 4,096 tokens across its keys;
  a key whose names it leaves out reports how many in
  `source_tokens_omitted` instead. A key with a label reports it in
  `label`; when another key holds that label, on the node or among the
  previewed keys, `label_held_by` names the first in address order and
  `label_held_by_omitted` counts the rest. A key at the previewed key's own
  address does not count. The marks are conservative: a preview with no
  `label_held_by` is followed by no `label_in_use` for any selection unless
  the node's keys change in between (the restore checks again), while a
  marked key can still restore with its label's holder replaced. One holder
  is named so a preview of the largest cosigner store (8,192 keys) fits one
  admin frame. A key the restore would give to an agent enrolled on the node
  reports the agent's fingerprint in `delegates_to`, by the rule in
  [ARCH_STORE.md](ARCH_STORE.md#restore-delegation), and the preview reports
  the node's `agent_changes` mode, which a restore of such keys confirms with
  them, and `agent_changes_unsaved`, true while that mode is in effect but
  not saved, when such a restore is refused until it is saved. Each entry
  of `skipped[]` is one it would skip, with `selector` and `reason`. A
  preview whose keys are all skipped still succeeds, so every reason is
  shown; restore refuses it. Preview never mutates the store and, like
  `list_backups`, is available in unlocked or recovery state.
- `restore_backup`: `archive_path`, optional `addresses[]`, sensitive
  `export_passphrase`, optional `replace_existing`, optional
  `delegation_digest` -> `restore_backup_result`: `success`, operation ID,
  archive SHA-256, generation ID, `restored[]`, `restored_omitted`,
  `identical[]`, `identical_omitted`, `conflicts[]`, `conflicts_omitted`,
  `skipped[]`, `skipped_omitted`, `delegated[]` (`selector`, `fingerprint`),
  `delegated_omitted`, `key_count`, optional `policies_restored[]`, optional
  `source_tokens_restored[]` (the cosigner keys whose archived source tokens
  were installed), `code`, `error`. A restore that gives keys to agents
  enrolled on the node carries `delegation_digest`, the digest of those
  keys, each with its agent, and of the node's `agent_changes` mode, as a
  preview of the same selection reported them. Under the store mutation
  lock, after its conflict and label checks, the server computes the digest
  of what the restore gives now and refuses any other value, an omitted one
  included, with `restore_delegation_mismatch` before it writes anything.
  A restore whose digest matches but that gives keys to agents while the
  `agent_changes` mode is in effect but not saved is then refused with
  `agent_changes_unsaved`, also before it writes anything: a restart would
  put the keys under the saved mode, not the one the digest confirmed.
  Setting the mode again saves it, and the restore can be sent again with
  the same digest. In recovery apadmin opens no Settings, so the refusal
  says what works there instead: restart the daemon, which starts under
  the saved mode, then preview and restore again, confirming that mode; or
  leave the agents' keys out of the selection, if the repair does not need
  them. A restore that gives no key to an agent needs no digest; one that
  would still write keys refuses a digest it was sent, which confirmed
  keys it no longer gives, while one that leaves every key as it is
  succeeds without looking. Every outcome after the check lists the keys
  in `delegated[]`: given on success and on `recovery_blocked` (the commit
  landed, but the signer stayed in recovery), perhaps given on
  `restore_rollback_failed` (the commit landed, or its outcome is
  unknown), and not given on any other refusal.
  The digest
  (`adminproto.DelegationDigest` over `adminproto.ModeAndKeysDigest`,
  which `approve_enrollment`'s digest is too) is the
  lowercase hex SHA-256 of the
  JSON `{"version":"aplane.delegation.v1","agent_changes":MODE,"delegations":[[SELECTOR,FINGERPRINT],...]}`,
  the pairs sorted by selector, then fingerprint. An agent's enrollment
  approval that gives no key still has one, with `"delegations":[]`; a
  restore or rollback that gives no key has none. The server
  admits each selected credential, skips one it cannot admit (with its
  archived policy and source tokens) and lists it in `skipped[]` with
  `selector` and `reason`, then publishes the admitted ones as one
  `credential-restore` generation. A destination token file that differs
  from the archive's, or does not decrypt, is listed in `conflicts[]` and
  needs `replace_existing`, as a differing per-key policy does. A selection in `addresses[]` that names a skipped credential
  is refused, never narrowed, and so is a restore with nothing left to
  restore (`restore_failed`); `skipped[]` then lists what was or would have
  been skipped. A restore that would leave a label on two keys, one on the
  node or two in the archive, is refused with `label_in_use`, naming the
  label and its holders; a key the restore replaces does not count. The
  preview marks such keys (`label_held_by`). Archive-level failures (authentication, manifest and
  structure, size limits, a member that does not read or decrypt, a
  duplicate selector, an address the archive lacks) refuse the whole
  restore, as in [ARCH_STORE.md](ARCH_STORE.md#live-direct-restore). When a
  restore commits (or completes as a recovery no-op) and the post-restore
  recovery-exit rescan still leaves the signer in recovery mode, the reply
  answers `success: false` with `code: "recovery_blocked"` (with any committed
  generation still selected, matching the existing failure convention for a
  recovery no-op whose in-lock reload fails).
- A reply's credential lists are bounded so it fits one admin frame
  whatever the archive holds: `skipped[]` in a preview, restore or import
  result, and `restored[]`, `identical[]`, `conflicts[]` and `delegated[]`
  in a restore result, each list at most 64, and the matching `*_omitted` field counts
  the rest. A skipped `selector` is cut at 128 bytes, and a skip or conflict
  `reason`, and the skip reason a refusal quotes, at 1 KiB; an archive entry
  name a refusal quotes is cut at 512 bytes. A cut ends `…(N bytes)`. A
  preview's `keys[]`, `policies_restored[]` and `source_tokens_restored[]`
  are not cut; they hold at most one short entry per archived key, and a
  preview's source names are bounded as above. A failure's text names an archive
  member by its path in the archive, never by where the daemon extracted
  it, on preview, restore and import alike.
- `rollback_restore`: optional `delegation_digest` ->
  `rollback_restore_result`: `success`, operation ID, generation ID, key
  count, `delegated[]`, `delegated_omitted`, `agent_changes`,
  `delegation_digest`, `code`, `error`. It applies only to the current clean
  rollback-eligible `credential-restore` generation; a rollback generation
  is not eligible for another rollback. A rollback writes the source
  generation's credentials, so it gives keys to enrolled agents by the same
  rule as a restore and is checked the same way, under the store mutation
  lock before it mints. With no preview to take the digest from, a refused
  rollback reports it: `restore_delegation_mismatch` with the keys in
  `delegated[]`, the mode in `agent_changes`, and the digest that confirms
  both in `delegation_digest`, for the operator to send back, with
  `agent_changes_unsaved` while the rollback gives keys to agents and the
  mode is in effect but not saved. A rollback whose digest matches is then
  refused with `agent_changes_unsaved` in that case, as a restore is, with
  `agent_changes` and `agent_changes_unsaved`; in recovery too a restart
  of the daemon clears it, and a rollback has no selection to leave keys
  out of. `delegated[]` lists the keys on every outcome after the check,
  as a restore's does. If the rollback committed and the post-rollback
  recovery-exit rescan still leaves the signer in recovery mode, it
  answers `success: false` with `code: "recovery_blocked"` and the
  committed rollback generation stays selected.
- `reconcile_store` -> `reconcile_store_result`: `success`, current
  generation ID, signer state, `code`, `error`. It exits recovery mode only
  after the visible store validates cleanly.
- restore passphrases are JSON strings on the wire but enter mutable byte
  buffers at the protocol boundary so handlers can zero them after use.
- all restore operations retain the stable authorization action
  `identity.restore`. Import admission, list, preview, restore, rollback, and
  reconciliation are available to an authenticated recovery-mode session so
  repair material can be admitted and inspected, damaged credentials replaced,
  and the clean generation promoted. A locked session remains rejected with
  `signer_locked`. `restore_backup`, `rollback_restore` and
  `reconcile_store` check the state again under the store mutation lock,
  since a lock and a new unlock can come between the handler's check and the
  lock: a signer that is then neither unlocked nor in recovery, one whose
  unlock is still in flight included, is refused with `signer is locked:
  keystore is locked`, and nothing is committed, reloaded or put into
  recovery. A restore answers `restore_failed` and a rollback
  `restore_rollback_refused`; a reconcile answers `signer_locked` with
  `state: locked`, the state the refusal found, as the handler answers a
  locked session.

#### Admin and Policy Settings

- `admin_settings`: `user_auto_approve`, optional `require_contained` and `require_cosigner`, `lock_on_disconnect`, `passphrase_timeout`, `passphrase_method`, optional `node_role`, optional `ssh_listen_address`, optional `ssh_port`, `ssh_fingerprint`, `ssh_clients`, `signer_port`, `teal_compile_network`, optional `endpoint_advertise_url`, optional `endpoint_display_url`, `theme`, `agent_changes`, optional `unsaved_settings` (the settings in effect but not saved, which a restart reverts, in key order; see Writable Settings)
- `update_admin_setting`: `key`, `value` (string-typed on wire)
- `update_admin_setting_result`: `success`, `key`, optional `value`, `code`, `error`; `success:false` with `code:"applied_not_saved"` means a restrictive value is in effect but was not saved, so a restart loads the old value; `code:"audit_unavailable"` or `code:"audit_write_failed"` means a non-restrictive update was refused because its durable `SETTING_CHANGE_INTENT` audit entry could not be recorded (see Writable Settings)

#### Policy Messages

Policy documents are the v1 JSON documents (`aplane.policy.v1`) specified in
[ARCH_POLICY.md](ARCH_POLICY.md#the-boundary). There is no `target` field;
the node role selects the field set a document may carry, and every document
is addressed by its `key`: `default` for the node default, or the selector of
the key it governs (an Algorand address on a signer node, a Witness Key ID on
a cosigner node). Every `document` value carries the exact document bytes as
a string, and every `sha256` is the SHA-256 of those exact bytes; the server
never re-serializes a document.

Shared shapes:

- request document (check and apply): `key` (`default` or a selector; must equal the document's signed `key` field), `document`
- document summary: `key`, `sha256`, `size`, optional `signed_at_unix` (diagnostic sidecar timestamp)
- key status: `key`, `status`: `own` (key held, document of its own), `default` (key held, follows the node default), or `key_not_held` (document for a key the node does not hold); constants `adminproto.PolicyKeyOwn`, `PolicyKeyDefault`, `PolicyKeyNotHeld`
- policy problem: optional `key`, optional `pointer` (JSON Pointer into that document), `message`

Messages:

- `get_policy` -> `policy`: `success`, `node_role`, `documents[]` (document summaries without bytes: the default first, then per-key documents sorted by key), `keys[]` (one entry per held key and per stored document for a key not held, sorted by key; the default is not a key and is not listed), `policy_set_sha256`, optional `generation_id`, optional `code`, optional `error`. `policy_set_sha256` is the lowercase hex SHA-256 over the sorted lines `<key> <document sha256>\n`, one per document, where `<key>` is `default` or the selector. Returns `policy_unavailable` when no policy is loaded.
- `get_policy_document`: `key` (`default` or a selector), optional `expected_snapshot_sha256` -> `policy_document`: `success`, `key`, `document` (exact bytes), `sha256`, optional `signed_at_unix`, optional `code`, optional `error`. Returns `policy_document_not_found` when `key` is empty or names a key with no document of its own (it follows the node default). With `expected_snapshot_sha256`, the read is refused with `policy_snapshot_changed` unless the node's composite snapshot (below) still equals it, so documents fetched one at a time for a review or an export all come from the state the review or export started from. The reply names no source token: an export reads token names with `source_token_list`, below.
- `get_policy_context` -> `policy_context`: `success`, `node_role`, `rules_version`, `networks[]` (`network`, `genesis_hash`: every token the node resolves, built-in and custom), `assets[]` (the effective ASA set: asset info as for `asa_set`, without shadowed confirmations), `context_sha256`, `policy_set_sha256`, `snapshot_sha256`, optional `code`, optional `error`. The policy and the ASA set are read under one lock, so the three digests describe one state. `context_sha256` digests the role, the admission rules version, every network with its chain, and every asset with its origin, decimals, unit name and name; `snapshot_sha256` digests it with `policy_set_sha256`. Both encodings are pinned by `test/contracts/policycontext/v1/`. A client pairs this reply with a `get_policy` summary and uses the snapshot only when the two name the same `policy_set_sha256`. Returns `policy_unavailable` when no policy is loaded. With the ASA set file at its 1 MiB bound the reply stays far inside one admin frame.
- `check_policy`: `documents[]`, optional `remove[]` (keys whose own documents the candidate change would delete) -> `check_policy_result`: `success`, `valid`, optional `errors[]`, optional `warnings[]`, optional `code`, optional `error`. Validates the candidate change for the node role without writing. `valid` is true when `errors` is empty. Warnings never block an apply; they report document advisories (such as a `reject_*` setting that overrides a route's `allow_close` or `allow_clawback`, a route for a transaction type the document rejects, or a cosigner document with routes but no fee cap), documents in the resulting state for keys the node does not hold (`key_not_held`), and, on an unlocked cosigner and only for a session with `policy.update`, each source a document takes a token for that its selector has none of (`external_check:token_not_set`, from the live token index); a session with `policy.view` alone gets no such warning, since it would name which sources have a token. Errors include the admission problems of each submitted document against the node's networks and ASA set: a network the node does not know, an asset outside the set, a direct `asa:<id>` route term over several networks or `*`, and a route with no asset on one of its networks. Only submitted documents are checked for admission: a stored document the change leaves alone is never checked and never blocks the change, a document submitted again must pass even when unchanged, and a removal needs no repair; `apply_policy` checks the same rules, against the verified ASA set its snapshot check read. A response carries at most 256 errors and warnings together, errors first, with a final warning counting the ones left out, and each message and pointer is cut at 512 bytes, so it always fits one admin frame. A key on the default is covered, not a gap.
- `apply_policy`: `documents[]`, optional `remove[]`, `expected_policy_set_sha256`, `expected_snapshot_sha256` -> `apply_policy_result`: `success`, optional `errors[]`, optional `policy` (the new `policy` view, including the committed `generation_id`), optional `commit_uncertain`, optional `code`, optional `error`.

Apply rules, the same on both node roles:

- The change adds or replaces each listed document and deletes each key in `remove`; unlisted documents are kept. Each document's `key` must equal its signed `key` field, and its signed `role` must equal the node role. A key may appear only once across `documents` and `remove`; removing a key with no document of its own is rejected; removing `default` is rejected (apply a new one instead). The resulting set must hold a default.
- `expected_policy_set_sha256` is required and must equal the active `policy_set_sha256`.
- `expected_snapshot_sha256` is required and must equal the node's composite snapshot at commit, recomputed under the mutation lock from the active generation's policy and ASA set and the network mapping the runtime uses. It is the snapshot the operator's review was built against, so a change to the policy, the ASA set or the network mapping between review and commit refuses the apply with `policy_snapshot_changed`. Clients take it from the `get_policy_context` paired with the summary the review used, never from a later read.
- A node holds at most 8,192 per-key policy documents (`policyapply.MaxPolicies`), on either role; a change past the cap is rejected with `policy_set_too_large` before anything is written. The default does not count. Key generation, import, and restore refuse an 8,193rd cosigner credential (`keys.MaxCosignerCredentials`).
- Response sizes are bounded: `policy` and `apply_policy_result` carry document summaries, never bytes, so with both caps full and every field at its longest they encode to about 3 MB, inside the 4 MiB admin frame. `policy_document` carries one document of at most 1 MiB; admin messages are encoded without HTML escaping, so a document string at most doubles (only quotes, backslashes, JSON whitespace, and U+2028/U+2029 are escaped) and the response stays near 2 MiB.
- The server verifies the active policy, checks the concurrency base, validates the change, and mints one new generation (operation `policy-apply`) carrying the documents and fresh sidecars, then reloads the bound product runtime without a restart. A change that leaves the policy set unchanged commits nothing.
- Failure is fail-closed: request, validation, stale-base, locked-store, or current-policy verification errors leave the active generation unchanged.
- A runtime in recovery mode refuses `apply_policy` with `recovery_blocked`: recovery admits only reconcile, rollback, restore, and prune, and no policy generation is minted on top of a store that failed validation.
- Any other runtime that is not unlocked refuses `apply_policy` with `signer_locked` (`identity is locked; unlock the signer before applying policy`), checked under the store mutation lock. That includes one a lock reached while the request waited for the store mutation lock, whose keyring stays open until the lock's cleanup has run: a commit there whose reload failed would call `SetRecovery` on a locked signer, which does nothing. Offline `apadmin policy rescue` works on a stopped store and is unaffected.
- `apply_policy`, `approve_change`, `add_asa`, `remove_asa`, `save_policy_preset`, `delete_policy_preset`, `source_token_set`, `source_token_remove`, and non-restrictive `update_admin_setting` changes each write a durable audit intent before applying, and refuse the change when they cannot: `audit_unavailable` when the daemon has no audit log (it could not be opened at startup; only a restart opens it again, so the error says to repair it and restart rather than retry), and `audit_write_failed` when the append or sync failed (repair and retry). A policy refusal also names `apadmin policy rescue` as the offline alternative. See [ARCH_SECURITY.md](ARCH_SECURITY.md) for the event contract.
- Restore, quarantine prune, abandoned-generation discard and deleted-archive prune keep their own audit result codes (`restore_audit_failed`, `quarantine_audit_failed`, `abandoned_discard_audit_failed`, `archive_audit_failed`) and give the same restart-or-retry advice.
- `commit_uncertain` means the generation may be visible but its durability or the runtime reload is unconfirmed, or the root could not be read back after a failed write; signing is blocked pending reconciliation or recovery.

Result codes include `expected_policy_set_sha256_required`,
`expected_snapshot_sha256_required`, `policy_snapshot_changed`, `policy_validation_failed` (with `errors[]`),
`invalid_policy_request`, `policy_set_too_large`, `policy_unavailable`, `policy_document_not_found`, `policy_verify_failed`,
`signer_locked`, `recovery_blocked`, `policy_commit_uncertain`,
`policy_reload_failed`, and `policy_save_failed`.

`get_policy`, `get_policy_document`, `get_policy_context`, and `check_policy` require `policy.view`; `apply_policy` requires
`policy.update`. Which sources have a token is readable only at `policy.update`: `source_token_list` requires it, no
policy message names a token source to a session without it, and `check_policy` gives such a session no missing-token
warning (the server asks the authorizer whether the session has `policy.update` without treating a no as a refused
request, so it is not audited as a denial). Policy messages are not exposed through apshell or MCP.

ASA set messages. The ASA set is the built-in asset table plus the assets the
operator confirmed; it labels assets and decides which specific assets
submitted policy documents may name, and never changes what a transaction may
do. An asset is identified by its chain's genesis hash and its ID. The set is
policy context, so `list_asa_set` and `lookup_asa` require `policy.view` and
`add_asa` and `remove_asa` require `policy.update`; none is open to
`auth_only` sessions.

- asset info: optional `network` (the token naming the asset's chain now;
  absent for an inactive entry), `genesis_hash`, `asset_id`, `name`,
  `unit_name`, `decimals`, `origin` (`builtin` or `operator`), optional
  `shadowed` (an operator entry a later release made built-in; the built-in
  entry is used), and for operator entries `creator`, `confirmed_at` and
  `network_at_confirmation`.
- asset observation: `network`, `genesis_hash`, `asset_id`, `name`,
  `unit_name`, `decimals`, `total`, `default_frozen`, optional `url`,
  `creator`, and optional `manager`, `reserve`, `freeze`, `clawback`. The
  issuer's addresses can change after confirmation and are not stored.
- `list_asa_set` -> `asa_set`: `assets[]` (built-ins, then confirmations),
  optional `code`, optional `error`.
- `lookup_asa`: `network`, `asset_id` -> `lookup_asa_result`: `success`,
  `asset` (an observation), optional `code`, optional `error`. The daemon
  reads the asset from the network's configured algod after checking that
  node's genesis hash, for at most 15 seconds and no longer than the session
  lasts; nothing is stored. An asset that node answers it does not have is
  `not_found`; any other failed read is `lookup_failed`.
- `add_asa`: `confirmed` (the observation the operator confirmed) ->
  `add_asa_result`: `success`, `asset` (asset info), optional
  `generation_id`, optional `commit_uncertain`, optional `code`, optional
  `error`. The daemon reads the asset again before taking the store lock and
  adds it only if every confirmed value, the issuer's addresses included,
  still matches; it then mints a generation (operation `asa-set-update`) and
  reloads the runtime.
- `remove_asa`: `network` or, for an inactive entry, `genesis_hash`, and
  `asset_id` -> `remove_asa_result`: `success`, optional `generation_id`,
  optional `commit_uncertain`, optional `blocking[]` (`document`, `pointer`:
  the stored references that keep the entry, at most 256), optional
  `blocking_omitted` (how many more there are), optional `code`, optional
  `error`. Removal is refused while any stored document explicitly names
  the asset; a direct route term over several networks counts on each of
  them.
- `add_asa` and `remove_asa` are refused with `recovery_blocked` in
  recovery and with `signer_locked` (`identity is locked; unlock the
  signer before changing the ASA set`) on any other runtime that is not
  unlocked, an unlock still in flight included, both checked under the store
  mutation lock, as for `apply_policy`.

ASA set result codes include `policy_unavailable`, `unknown_network`,
`asa_builtin`, `asa_already_confirmed`, `lookup_failed`,
`confirmation_stale`, `asa_referenced`, `not_found`, `signer_locked`,
`recovery_blocked`, `asa_commit_uncertain`, and `asa_reload_failed`.

Policy preset messages. A node's own presets are starting text its operator
saved beside the presets apadmin is built with (see
[ARCH_POLICY.md](ARCH_POLICY.md#presets)); signing never reads them. Reading
them takes `policy.view` and changing them `policy.update`, on resource
`policy_presets`; none is open to `auth_only` sessions. Each request that
gets past its request checks (a save's, get's or delete's name) reads the
active generation under the store mutation lock, refused with
`recovery_blocked` in recovery and with `signer_locked` on a runtime that is
not unlocked. Reads are store inspections: during a store change they
answer retryable `store_busy` instead of waiting.

- preset info: `name`, optional `summary` (the document's description, cut
  at 512 bytes), `sha256` and `size` of its compact document, `valid`
  (whether it still decodes as the node's default), optional `problem` (why
  not).
- `list_policy_presets` -> `policy_presets`: `success`, `presets[]` (preset
  info, by name), optional `code`, optional `error`. Documents are not
  listed: at most 32 presets of at most 256 KiB each.
- `get_policy_preset`: `name` -> `policy_preset`: `success`, `preset`,
  `document` (the compact JSON document), optional `code`, optional `error`.
- `save_policy_preset`: `name`, `document`, optional `expected_sha256` ->
  `save_policy_preset_result`: `success`, `preset`, optional `errors[]`,
  optional `warnings[]`, optional `generation_id`, optional
  `commit_uncertain`, optional `code`, optional `error`. Without
  `expected_sha256` it creates and refuses a name in use; with it, it
  replaces the preset whose current document has that digest, so a change
  made since the client read it is never overwritten. Saving the document a
  preset already holds mints nothing (`generation_id` empty). With
  `commit_uncertain`, `preset` names the document the generation may hold,
  for its audit outcome. A file over 1
  MiB (indentation counts) is refused with `policy_preset_limit` before any
  generation is staged. The document is checked once the signer is known
  unlocked, under the store lock, so a refusal before that (`signer_locked`,
  `recovery_blocked`) carries no warnings. It must decode as the node's
  default (`errors`, `policy_preset_invalid`); admission problems against
  the ASA set the signer loaded, and advisories, are `warnings` and never
  block it.
  It mints a generation (operation `policy-preset-update`) and reloads the
  runtime, as every commit does.
- `delete_policy_preset`: `name`, optional `expected_sha256`, or `all`
  with neither -> `delete_policy_preset_result`: `success`, optional
  `generation_id`, optional `commit_uncertain`, optional `code`, optional
  `error`. Documents started from the preset are unchanged. `all` writes
  no presets in place of the stored ones without reading them: the repair
  for a presets file that no longer authenticates, which every other
  preset request refuses, as a passphrase change does (no other commit
  reads the presets). Clearing none mints nothing.

Policy preset result codes include `policy_preset_name_invalid` (not the
format's name, a built-in preset's of either role, or a name or digest
beside `all`),
`policy_preset_invalid`, `policy_preset_exists`, `policy_preset_changed`,
`policy_preset_limit`, `not_found`, `store_busy`, `signer_locked`,
`recovery_blocked`, `policy_context_unavailable`, `audit_unavailable`,
`audit_write_failed`, `policy_preset_commit_uncertain`,
`policy_preset_reload_failed` and `policy_preset_failed`.

Source token messages. A cosigner node keeps the tokens of the external
sources its policy documents name, one encrypted file per policy selector (a
Witness Key ID, or `default`), as [ARCH_STORE.md](ARCH_STORE.md) describes. A
selector's tokens serve the document keyed by it: a key with a document of
its own uses its own tokens, and a key that follows the node default uses the
tokens of `default`. The three messages require `policy.update`, the
authorization of `apply_policy`, reading as well as changing, and none is
open to `auth_only` sessions. No message returns a token: an admin session
can replace a token but never read one.

A token is bound to its destination: the source's `base_url` as written, its
`tls_pins`, its token `header` and its `prefix`, which the binding digests
(`policy.ExternalSourceV1.TokenBinding`, SHA-256 over
`aplane.source-token-binding.v1` and those fields, the pins sorted). A set
names the binding it was shown, and the signer stores it beside the token. A
check sends a token only where its binding matches the source the request's
captured document defines, so a document that moves a source's
`base_url`, pins, header or prefix stops its token being sent, and a lookup
refuses with `token_not_set` until the token is set again for the new
destination or the document moves back.

- token info: `source`, optional `set_at` (RFC 3339 UTC) and `binding` (the
  binding the token was set with), both absent for a needed token; optional
  `destination`, where a source of the selector's document that takes a
  token sends it: `base_url`, `tls_pins[]` (standard base64, sorted),
  `header`, `prefix` and `binding`; and `state`: `in_use` (a source of the
  selector's document takes a token, and one is set for its destination),
  `bound_elsewhere` (a token is set for the source, but for another
  destination: it is not sent), `unused` (a token is set that no source of
  the selector's document takes), or `needed` (a source takes a token, and
  none is set; every lookup to it refuses with `token_not_set`).
- `source_token_set`: `selector`, `source`, `binding`, `token` ->
  `source_token_set_result`: `success`, `selector`, `source`, `tokens[]` (the
  selector's token info after the change), optional `code`, optional
  `error`. The token is 1 to 1024 bytes of visible ASCII and replaces any the
  source had; the selector must be `default` or a cosigner key the node
  holds that has a document of its own, and the source one that document
  defines with a token. `binding` is the destination the operator was shown,
  64 lowercase hex characters; it is compared, under the store mutation lock,
  with the binding of the source the live policy defines, and a set whose
  source has moved since is refused with
  `source_token_destination_changed`. A set that would leave the selector's
  file over its eight tokens or its size cap is refused with
  `source_token_file_full`. The request carries the token as a sensitive
  value: the server zeroes its copy once the service has taken it, whether
  or not the change runs, and puts it in no response, audit entry, log line
  or error.
- `source_token_remove`: `selector`, `source` -> `source_token_remove_result`:
  the same fields. Removing the last token deletes the selector's file;
  nothing is archived. Generations minted while the token was set keep their
  copy until they are pruned, and backups made while it was set keep theirs,
  so a removed token is revoked at the service, not here.
- `source_token_list`: optional `selector`, optional `after` -> `source_token_list_result`:
  `success`, `selectors[]`, optional `omitted`, optional `code`, optional
  `error`. Each selector carries `selector`, `policy` (`own` when the node has
  a document keyed by it, always so for `default`, or `default` when it is a
  key that follows the node default), `sources[]` (the source names of its
  own document) and `tokens[]`. With a `selector`, the list holds it, and then
  `default` when it follows the node default. Without one, it holds every
  selector with a token or with a source that needs one, `default` first and
  then the keys in order, at most 128, and `omitted` counts the rest.
  `after`, which only a listing without a `selector` takes, pages it: the
  list starts with the first selector that comes after `after` in that order
  (it need not be listed itself), so a client that passes the last selector
  of each page until `omitted` is absent reads every selector, at most 17
  pages at the 8,192-key cap. A page's selectors are chosen before anything
  is decrypted, and only their token files are read. `apadmin source token
  list` without a selector reads the whole listing this way, and so does an
  export of a cosigner, to record which sources every selector, a key with
  no document of its own included, has a token for.

Set and remove are in-place writes of the selected generation under the
store mutation lock, as key generation is; they mint nothing, and the runtime
token index is published once the write is durable. List reads the token
files under the same lock and zeroes every token it decrypts. All three
need an unlocked cosigner node: a signer node refuses them with
`invalid_request`, a locked node with `signer_locked`, a key the node does
not hold with `key_not_found`, a set for a key without a document of its own
or for a source its document does not send a token to with
`invalid_request`, and a source with no token to remove with
`source_token_not_set`.

Policy selection semantics:

- every key is governed by exactly one document: its own `policies/<selector>.json` when it has one, otherwise the node default `default.json`; a key's own document replaces the default wholesale and inherits nothing (see [ARCH_POLICY.md](ARCH_POLICY.md#policy-selection))
- normal signing selects the document by signing auth address, not by transaction sender, so rekeyed accounts use the auth address; base component signing selects by the cosigned account; cosigner component signing selects by the request `component_key`
- admin settings do not expose or mutate policy fields; documents change only through a whole-document `apply_policy`
- documents placed by hand in a stopped store apply only after `apstore policy sign` and the next unlock

#### Deployment inspection messages

What an agent built here, or the keys named, as the node serves and enforces
it now. The service (`internal/signerapp/admin`, `InspectDeployment`) is
read-only and knows nothing of its transport. Each request is one read under
the store mutation lock, taken without waiting (`store_busy`, retryable), of
an unlocked signer: `signer_locked` while it is locked or if a lock lands
during the read, `recovery_blocked` in recovery. Both take `keys.view` on
resource `keys` and `policy.view` on `policy`; the list of agents, and an
inspection that names one, also take `clients.view` on `clients`, as they say
who is enrolled. Neither is open to `auth_only` sessions. Neither writes an
audit entry, as no other listing does.

- `list_deployment_agents` -> `deployment_agents`: `success`, `agents[]`
  (`fingerprint`, optional `label`, an enrolled key's, `enrolled`,
  `keys`, the served keys that record it as their generator, and
  `open_changes`), optional `omitted` (agents past the 256 listed),
  optional `changes_unknown` (the change queue can't be read), optional
  `code`, optional `error`. An agent is listed while it is enrolled, while
  a served key records it, or while the queue holds a change it filed: one
  revoked that made no key leaves the list when its last receipt lapses, at
  most 7 days after the change ended. Any agent can be inspected by its
  fingerprint.
- `inspect_deployment`: either `agent` (a key fingerprint) or `selectors[]`
  (1 to 1,024 account addresses or Witness Key IDs), optional `cursor` and
  `state` -> `deployment_inspection`: `success`, `node_role`,
  `generation_id`, `agent_changes`, `agent_changes_unsaved`,
  `agent_enrolled`, `agent_label`, `open_changes`, `changes_unknown`,
  `agent_unknown` (the agent is not enrolled and no key or change the node
  could read names it), `default_policy_sha256`, `policy_snapshot_sha256`,
  `state`, `selected`,
  `other_keys` and `other_keys_on_default` (the served keys not selected),
  `policies_not_held` (policy documents for keys the node does not serve),
  `references` (what could be said of the cosigner reference library:
  `read`, `unknown` when it can't be read, `not_shown` to a session without
  `cosigners.view`; absent on a cosigner node, which keeps none),
  `invalid_references`, `keys[]`, optional `next_cursor`, optional `code`, optional `error`.
  Each key has `selector`, `served`, `key_type`, `category`,
  `base_key_type` (a DSA LogicSig's, the same as `key_type` unless its
  program is a template's), `label`, `template_provenance_status`, `host` (the signing contract, as
  `generate_key`'s preparation shows it), `recipients` and
  `recipients_digest` (the count and digest of the list in the parameter
  `host.bounds.recipients_parameter` names; absent when it names none),
  `recipient_list[]` (the list's first 8 addresses, `adminproto.MaxInspectedRecipients`,
  each `address` with the `label` of the key the node holds there, if any),
  `rekey_targets`, `cosigner_key_id` (the whole Witness Key ID), `reference_names[]` (at most 8, with
  `reference_names_omitted`), `own_policy`, and `policy_sha256`, the digest
  of the document that governs it: its own, or the node default.
- A reply describes at most 256 keys, in selector order. A client sends the
  `next_cursor` and `state` of one page for the next. `state` digests the
  key set's revision, the facts above and the library, so a page asked of a
  node that has changed since is refused with `inspection_moved` and the
  client begins again: the pages it joins describe one state. apadmin
  begins at most four times, then says the node is changing.

What an inspection does not say: who wrote a policy or imported a reference,
which the store does not record; what an agent did, beyond the keys that
record it; anything on chain, so an account rekeyed elsewhere is not shown as
such; or whether the cosigner holds the Witness Key ID, which its own
inspection shows. It describes what the node serves, which can lag its store
after a reload that failed.

#### Agent Change Review

Enrolled agents file changes over HTTP (`POST /changes`, see
[ARCH_SIGNING.md](ARCH_SIGNING.md)): policy documents (kind `policies`), an
asset to add to the ASA set (kind `asset`), or a cosigner reference to
import, on a signer node (kind `reference`). Under `agent_changes: review`
none takes effect until the operator approves it here; under `direct` the
filing applies it at once, its agent the decider (below). The queue is
`identities/default/pending_changes.json` (`internal/signerapp/changequeue`):
outside the generation tree, never in a backup, at most 16 changes and 8 MiB
of content open per agent, 64 and 32 MiB per node, each pending change
lapsing after 7 days, and receipts kept 7 days, at most 128 per agent and
1,024 per node. Reading takes
`policy.view` and deciding `policy.update`, on resource `change`; approving
a reference change also takes `cosigners.manage` on resource
`cosigner_reference` with the reference's name, as the operator's own import
does, asked by the approval under the store mutation lock of the record it
applies (a refusal is an `approve_change_result` with `authorization_denied`,
and the denial is audited), and rejecting one takes only `policy.update`.
A review shows a reference change's `name_key_id` and `same_key_names` only
to a session with `cosigners.view`. None is open to
`auth_only` sessions. A queue the daemon cannot read at startup refuses
every change request with `change_queue_unavailable` until `apstore changes
discard` deletes it with the daemon stopped, and while it is unreadable an
agent key is not enrolled again (see the last item below).

- change summary: `id`, `filer` (the agent's principal), optional
  `filer_label` (its enrolled label, empty once the key is gone),
  `request_id`, `kind` (`policies`, `asset` or `reference`), `state`,
  `keys` (a policies change's; empty for an asset or a reference),
  optional `asset` (an asset change's `network`, `genesis_hash` and
  `asset_id`, receipts included, and while it is open the `unit_name` the
  node observed), optional `reference` (a reference change's `name`,
  `key_type` and `witness_key_id`, receipts included), `content_sha256`,
  `base_policy_set_sha256`, `base_snapshot_sha256` (a policies change's),
  `created_at`, `expires_at`, `state_changed_at`, optional `generation_id`
  (once applied), optional `decided_by` (who decided the change, from
  `applying` on, or rejected: `agent` for a change its filer applied under
  `agent_changes: direct`, `operator` for one an admin principal approved
  or rejected, whatever its role; absent while no one has, as for a change
  pending, withdrawn, expired, stale or revoked; the node reads it from the
  queue entry: `agent` for an entry marked `direct`, which a filing under
  `direct` files, `operator` for any other the queue records a deciding
  principal for), `reason`
  (a rejection's, or why an application failed, which the agent reads: a
  fixed text naming the code, never the node's error) and `stale` (a pending change whose base the node has moved from:
  for a policies change the policy set or snapshot it was filed on, for an
  asset change its network's chain, or an asset the set can no longer add
  because it is built in or confirmed now, for a reference change a name
  the node now uses or its Witness Key ID under another name). States are
  those of the HTTP
  contract: `pending`, `applying`, `applied`, `failed`, `unknown`,
  `rejected`, `withdrawn`, `expired`, `stale`, `revoked`.
- `list_changes`: optional `cursor`, optional `limit` (1 to 100, 50 by
  default) -> `changes_list`: `success`, `changes[]` (summaries, newest
  first), optional `next_cursor`, optional `code`, optional `error`.
- `get_change_review`: `change_id` -> `change_review`: `success`, `change`,
  `current_policy_set_sha256`, `current_snapshot_sha256`, `documents[]`,
  `errors[]`, `warnings[]`, `external_sources[]`, optional `code`,
  optional `error`: what the node says of the change now. Each document
  has `key`, optional `key_label` (the key's recorded label), `sha256` and
  `size`. `errors` and `warnings` are what `check_policy` would say of the
  documents now: their problems, their advisories, the coverage they
  leave, and on a cosigner whose session may read token names, the tokens
  they would leave unsent. Each external source names `key`, `name`,
  `base_url`, `takes_token`, `token_header`, `token_prefix` and
  `tls_pins[]`. An open asset change has no documents; its review has
  `asset`: `network` (the token naming its chain now, empty when none
  does), `genesis_hash`, `asset_id`, `observed_at` and `observation` (what
  the node's algod reported at filing: name, unit, decimals, total in base
  units, default_frozen, URL, and the creator, manager, reserve, freeze and
  clawback addresses), and `collisions[]`: each asset whose name or unit
  (`field`) reads the same, trimmed and without regard to case, on any
  chain, with its `origin` (`builtin`, `operator`, or `proposed` by another
  open change, named in `change`), `network`, `genesis_hash` and
  `asset_id`. The review reads no chain: the approval's read decides. An
  asset change whose base moved has an error, so it reads as not
  approvable. An open reference change's review has `reference`: `name`,
  `key_type`, `witness_key_id`, `name_state` (`unused`, `reference` for a
  valid reference under the name, with its `name_key_id`, or `invalid` for
  an entry that is not one) and `same_key_names[]`, the names already
  holding the Witness Key ID, those two for a session with
  `cosigners.view` only; a used name or the ID under another name is an
  error, which names no other reference, and a library the node cannot
  read fails the review with `policy_unavailable`. An ended change has no content and is summarized
  only.
  The daemon renders no comparison: the admin client reads each document
  with `get_change_document` and compares it with the document governing
  its key (`get_policy`, `get_policy_context`, `get_policy_document`
  against the snapshot), as it does a file before `apply_policy`, so the
  review code stays in the client: `policyreview` renders it for both
  `apadmin changes show` (`internal/signerapp/policycmd`) and the TUI's
  Changes pane.
- `get_change_document`: `change_id`, `key` -> `change_document`:
  `success`, `key`, `document` (the exact text the agent filed), `sha256`,
  optional `code`, optional `error`; only while the change is open.
- `approve_change`: `change_id`, `content_sha256` (the digest the review
  showed) -> `approve_change_result`: `success`, `change`, optional
  `generation_id`, optional `policy_set_sha256`, optional
  `commit_uncertain`, optional `receipt_error`, optional `code`, optional
  `error`. Under the store mutation lock it first resolves the changes an
  interrupted approval left `applying`. The change must be pending
  (`change_not_pending`), its content the digest named
  (`change_content_mismatch`), its agent still enrolled
  (`change_filer_not_enrolled`) and still the generator of every key it
  names (`change_key_not_owned`), and its base the node's current one: a
  policies change whose base moved is marked `stale` and refused with
  `policy_snapshot_changed`. An asset change is read again first, from the
  node's algod and before the store mutation lock, and every observed field
  compared with what the filing observed: a moved network, an asset no
  longer addable, an asset the algod no longer has, or a changed field marks
  it `stale`, refused with `confirmation_stale` naming the fields (the agent
  reads only the state); a read that fails refuses the approval with
  `lookup_failed`, nothing reserved, and the change stays pending. A
  reference change whose name another reference change holds (below; the
  change's own record never holds it) is refused with
  `reference_name_held` and stays pending; otherwise the
  approval syncs the reference directory, so an absence it reads is
  durable before the change is applying, reads the library afresh, and
  marks the change `stale` with `reference_in_use` when the name is used or
  its Witness Key ID is under another name. A daemon without an audit log
  refuses it with `audit_unavailable`. It is
  then reserved durably as `applying`, with the generation current now (a
  reference change mints none and reserves none), and a durable audit
  intent names it; only then is it committed, a policies change as
  `apply_policy` commits and an asset change as `add_asa` does
  (`asa_commit_uncertain` and `asa_reload_failed` as there), with operation
  ID `change-<id>` in the generation it mints, and its outcome recorded:
  `applied` with `generation_id`, or `failed` with the code and the
  operator's reason. A reference change is committed as
  `import_cosigner_reference` imports, and its outcome is read back from
  the name's file after syncing the product and reference directories:
  the change's key under the name is `applied`, no file `failed`
  (`import_failed`), and another key or an entry that is not a valid
  reference `unknown`. An outcome that cannot be read leaves the change
  `applying` with `reference_import_uncertain` (no `commit_uncertain`: the
  store was not touched), read again at the next approval, direct filing,
  cosigner reference import or removal, unlock or restart. An approval the node refuses for its own state before
  anything is committed returns the change to `pending` (`CHANGE_RELEASED`)
  for the operator to approve again: a reservation not durable
  (`change_queue_unavailable`), an intent not written
  (`audit_write_failed`), or a lock that landed after the approval was
  admitted (`signer_locked`; recovery cannot begin while the approval holds
  the store mutation lock). An outcome the commit cannot report
  (`commit_uncertain`) stays `applying`: the root it wrote may not be
  durable yet, so the store's reconcile, which syncs the root first, reads
  it from the lineage. The generation carrying the operation ID, under the
  operation the change's kind commits (`policy-apply`, or `asa-set-update`
  for an asset), means applied, a lineage that reaches the reserved
  generation without one means failed, and one the lineage cannot tell means
  `unknown`. `receipt_error` says the queue could not record the outcome (or
  the return to pending) at all: the change stays `applying`, the commit
  stands if it landed, and the next approval, direct filing or unlock records the outcome
  from the lineage, or for a reference change from the reference's file
  (also at the next cosigner reference import or removal, or restart). Recovery is refused with `recovery_blocked` and a
  runtime that is not unlocked with `signer_locked`.
- `reject_change`: `change_id`, optional `reason` (at most 256 bytes, which
  the agent reads) -> `reject_change_result`: `success`, `change`, optional
  `code`, optional `error`. `change_not_durable` reports a rejection the
  queue recorded but could not yet make durable; the daemon writes it again
  before its next change.
- `changes_changed`: no payload; server-originated notification that the
  change queue changed: a filing, a direct filing's reservation and
  outcome, a withdrawal, an approval's reservation,
  return to pending or outcome, an approval refused because the change's
  base moved (which marks it `stale`), a rejection, a retirement with its
  agent's key, or an outcome an unlock or reconcile resolved. The runtime
  reports each different queue it installs, whatever made the change and
  whether or not its write is durable yet, including the queue a read
  installs when it republishes one whose durable write failed. A replayed
  filing, a refused decision, or anything else that leaves the queue as it
  was reports nothing; a change whose time runs out ends lazily, and is
  announced with the next update that records it. A pending change's
  staleness (`pending (stale)` in a list) is computed when the queue is
  read, so a policy or ASA set change that moves the node's base sends no
  notification; a client sees it when it reads the queue again (`r` in the
  Changes pane). The runtime reports a change with the store mutation lock
  held, so the report only marks the notification due; a goroutine tied to
  the daemon's lifecycle sends it, and marks made before it sends coalesce
  into one notification. No socket is written under the store lock, and
  the notification may arrive after the result of the request that made
  the change. It goes to the active admin session, the owner, which may
  read the queue; an `auth_only` observer is never the active session.
  Like every notification to the active session it also reaches
  `apapprover`, which the signer cannot tell from apadmin and which drops
  it with a warning, as it does `keys_changed` and `enrollment_changed`. It
  carries no list: a client showing the queue re-fetches it with
  `list_changes`. There is no response to this notification.
- Every unlock, and every reconcile, resolves the changes left `applying`
  from the lineage after the store root is authenticated, and never fails
  the unlock over the queue. A reference change left `applying` is
  resolved from its name's file instead, which needs no keyring: the
  daemon does so at startup, before the unlock, and the operator's
  `import_cosigner_reference` and `remove_cosigner_reference` do so first.
  While a reference change for a name is `applying`, or the queue holds any
  reference change for it and is not durable (its receipt may not be what
  a restart would load), the name is held: those two requests refuse it
  with `reference_name_held` and another change's approval for it waits,
  so the name's file stays the change's outcome until the receipt is
  durable. A queue the daemon loads at startup counts as durable only once
  its directory is synced (a write whose sync failed before a restart may
  still be in the page cache only); a store with no product directory has
  nothing to sync. A failed sync is logged; until a sync succeeds the
  queue holds its names, and the next write or check of a hold writes it
  again, refused while the sync still fails. A queue the daemon could not
  read at startup holds no name and is not synced; the unlock's sync of
  the same directory, which the operator's import and removal wait for,
  covers it. Revoking an agent's key retires its pending
  changes (`revoked`); approving an agent key's enrollment first retires,
  durably, any pending change it filed before a revocation whose retirement
  was lost, and refuses the approval if it cannot, a queue the daemon
  cannot read included: a repaired file would hold those changes again.
  Only agents file changes, so other roles' enrollment never depends on the
  queue.
- Under `agent_changes: direct` an agent's filing is its own approval
  (`internal/signerapp/admin/changes_direct.go`). The filing reads the mode
  under the store mutation lock, after admitting its agent and answering a
  retried request ID, in the hold it files in; every `agent_changes`
  update takes the same lock, so the mode stays as read until the change
  is applied. An asset filing reads the asset between two holds, and reads
  the mode in both: a second read that differs from the first, either way,
  refuses the filing with `agent_changes_changed`, nothing filed. The
  setting publishes `direct` only once saved (only the restrictive `review`
  is ever in effect unsaved), so a filing never acts on a `direct` a
  restart would not keep. Every hold that files a change first resolves
  the changes left `applying` (as an approval does), before it answers a
  retried request ID. Under `direct` the filing does what an approval
  does, but for the reference authorization, which the delegation stands
  in for, and for an asset's second read, which it does not make: the
  filing's own read, seconds old, is the only one. A daemon without an
  audit log refuses it (`audit_unavailable`); it is judged as the filing
  and the approval judge it (for a reference change the name's hold and the
  library's sync before the read, as `approve_change`), and it is filed
  already `applying` (`Queue.FileDirect`), reserved at the current
  generation with its agent as the decider and the entry marked `direct`,
  in one publish that marks stale the pending changes whose base moved;
  then the intent, the commit or import and the outcome follow as for an
  approval. A refusal before that publish files nothing; one
  after it, before any commit, ends the change `failed`, not `pending`, as
  no review follows. A change that mints a generation (a policies or asset
  change) is charged to its agent's direct-change budget, 60 an hour,
  before that publish and refunded when the queue files nothing (a
  conflict, or a publish that fails outright), so each change the queue
  filed counts, whatever became of it: each copies the node's store into a
  new generation, which only `apstore` prunes, offline, so the budget
  bounds a resource, not the agent's authority; over it the filing is
  refused with `direct_change_limit`, nothing filed. The budget is held in
  the daemon's memory, in a fixed hour per agent from its first charge,
  and a restart resets it. The change-write budget, 30 a minute, counts the
  filing as well. A change that failed, or that is left `applying` (an
  uncertain commit, an outcome the queue could not record), is reported in
  the daemon log, as no operator saw it applied: with the code and cause of
  its refusal, failure or uncertainty, and when the queue could not record
  the outcome, with that too, since the resolution that later records a
  refusal `failed` no longer knows its cause. One left `applying` is resolved
  as an approval's is. Changes filed under `review` stay pending after a
  switch to `direct`. The audit log's change events name the decider
  (`approver_principal`, the agent's own principal) and the mode
  (`agent_changes`, read from the entry's `direct` mark).

#### Cosigner References And Generation Inventory

- `list_cosigner_references` -> `cosigner_references_list`: `references[]`, optional `code`, `error`; returns product-store public cosigner-reference records, and optional `invalid[]` (basename-only `path`, `name`, `reason`, `removable`) for each `.json` entry in the reference directory that is not a valid reference, an unreadable file, a directory and a dangling symlink included; `removable` says whether `remove_cosigner_reference` of `name` clears it, otherwise the entry has to be deleted by hand. Only a reference directory that cannot be read fails the list with `list_failed`. Read-only store inspection does not wait behind a store mutation; it returns retryable `store_busy` instead.
- `get_cosigner_reference`: `name` -> `cosigner_reference`: `success`, optional `reference`, `code`, `error`
- `import_cosigner_reference`: `name`, `envelope_json` -> `import_cosigner_reference_result`: `success`, optional `reference`, `code`, `error`; the server parses, validates, and durably publishes the public reference under the store mutation lock, syncing the product directory that holds `cosigners/` before it writes; an import of the reference the name already holds writes nothing but syncs `cosigners/`, so a retry after an import whose sync failed makes it durable; a name an agent's reference change holds is refused with `reference_name_held` (see Agent Change Review)
- `remove_cosigner_reference`: `name` -> `remove_cosigner_reference_result`: `success`, `name`, `removed`, optional basename-only `path` (the file removed), `code`, `error`; `name` must be a reference name exactly as listed, so a near miss such as `Foo` is refused rather than removing `foo`; a record that does not parse is removed too; the removal is durable (the directory is synced, also when the name holds nothing, so a retry after a removal whose sync failed makes it durable), and a held name is refused with `reference_name_held`
- `export_cosigner_public`: `witness_key_id` -> `export_cosigner_public_result`: `success`, `witness_key_id`, `envelope_json`, `code`, `error`; only public witness metadata crosses the protocol
- `list_generations` -> `generations_list`: current generation, sealed priors,
  bounded non-authoritative `quarantined[]` metadata, pending staging, retained
  unsealed parent, `code`, `error`; this is read-only inspection and never
  reconciles or prunes. Each quarantine record includes the generation and
  parent IDs, manifest and live-inventory digests, at-mint inventory-match
  classification, entry count and encoded byte count (every file and
  directory in the generation tree, and every regular file's bytes, as the
  quarantine candidate limits count them), and `term_verified`,
  `term_unavailable`, and `term_failed` counts. If a store mutation is
  active, the request returns retryable `store_busy` rather than waiting for
  the ordinary IPC timeout.
- `prune_generation_quarantine`: `generation_ids[]`, `confirm` ->
  `prune_generation_quarantine_result`: `success`, `pruned[]`, optional `code`,
  `error`; deletion is restricted to explicitly selected quarantine IDs,
  requires `confirm:true`, and records a durable audit intent before mutation.
  An already-absent selected ID is successful and reported as such, making an
  interrupted multi-ID request safely retryable.
- `discard_abandoned_generations`: `generation_ids[]`, `confirm` ->
  `discard_abandoned_generations_result`: `success`, `discarded[]`, optional
  `code`, `error`.
- `list_deleted_archive` -> `deleted_archive_list`: canonical `entries[]` with
  `path` and `encoded_bytes`, aggregate `entry_count`, `encoded_bytes`, and a
  `warning` when one more key file of the largest size would use the operator's reserve; optional `code`, `error`.
  It is read-only inspection: if a store mutation is active, the request
  returns retryable `store_busy` rather than reading the archive mid-mutation.
- `prune_deleted_archive`: canonical `entries[]`, `confirm` ->
  `prune_deleted_archive_result`: `success`, `pruned[]`, optional `code`,
  `error`. Each result carries `path`, `encoded_bytes`, and optional
  `already_absent`, so interrupted explicit selections are safely retryable.

Cosigner-reference reads/exports require `cosigners.view`; imports/removals require
`cosigners.manage`, an unlocked signer store, and emit mutation audit events. A
reference alias selects the witness public key embedded during cosigned-key
generation, so public visibility does not make catalog mutation
security-neutral. Import is idempotent for an identical reference and rejects
a name already bound to a different Witness Key ID; replacement requires an
explicit remove followed by import. Import and removal audit events include
the affected Witness Key ID, and the store mutation lock serializes
publication. Generation inventory requires `generations.view`. Live quarantine
deletion requires `identity.generation.quarantine.prune`, an unlocked or
recovery-admin runtime, explicit confirmation, and durable audit. Retained
authoritative generation pruning remains a distinct offline
`apstore generations prune` recovery/maintenance operation.
In-place unvalidatable abandoned publications use
`discard_abandoned_generations` with explicit IDs and confirmation, the
separate `identity.generation.abandoned.discard` action, and a durable intent
audit before mutation.

Deleted-archive inspection requires `generations.view`. Live archive pruning
requires `identity.archive.prune`, an unlocked or recovery-admin runtime,
explicit confirmation, and a durable audit intent written before any removal.
Only selected-generation `deleted/keys/`, `deleted/keytypes/`, and
`deleted/policies/` canonical paths are accepted. An archived policy document
and its `.hmac` sidecar must be selected together; arbitrary filesystem paths
are not an admin-protocol surface.

### Writable Settings

Writable admin settings:

- `user_auto_approve` (`User Auto-Approve`; approval switch). When on, it satisfies all signer review requirements without an operator prompt, including Always Review, and approves unmatched requests. Hard policy rejections and signer validation still apply. No connected approval client is required.
- `lock_on_disconnect`
- `passphrase_timeout`
- `require_contained` and `require_cosigner`: restrict new
  accounts of the per-key types only, the plain hosts (`aplane.falcon1024.v1`,
  `aplane.ed25519.v1`, `aplane.slhdsa128s.v1`, `aplane.leansphincs-beta.v1`), the plain program included (`require_cosigner` requires
  a cosigner on spends, refusing accounts without a cosigner or with
  `cosigner_scope: rekey_only`)
- `theme` (`auto`, `dark` or `light`; `auto` when none is saved): the
  signer-admin UI theme. apadmin and apconsole apply it once connected and
  detect the terminal's background before that.
- `agent_changes` (`review` or `direct`; `review` when none is saved): how a
  change an enrolled agent files takes effect, held for the operator's
  review or at once. A restore that gives keys to agents confirms the mode
  with them ([ARCH_STORE.md](ARCH_STORE.md#restore-delegation)), and every
  agent's enrollment approval confirms it, with or without keys
  (`approve_enrollment`); the update publishes under the store mutation
  lock, so no restore's or approval's check and commit, and no direct
  filing, straddle it. Under `direct` an agent's filing applies its change
  at once, its agent the decider (see Agent Change Review); changes filed
  before the switch stay pending. `review` is the restrictive value, in
  effect before its save; `direct` is in effect only once saved. While the
  mode in effect is not saved (a switch to `review` whose save failed), the
  node acts only on the mode a restart keeps: an agent's enrollment
  approval, and a restore or rollback that gives keys to enrolled agents,
  are refused with `agent_changes_unsaved` (set the mode again to save it,
  or in recovery restart the daemon, which starts under the saved mode).
  apadmin asks before it switches to `direct`, saying what the
  switch delegates and listing the enrolled agents and the keys that follow
  the node default policy; `apadmin settings set agent_changes direct` asks
  the same on the controlling terminal.

`update_admin_setting` validates the value before anything changes. The
boolean settings (`user_auto_approve`, `lock_on_disconnect`,
`require_contained`, `require_cosigner`) accept exactly `true` or `false`,
and `agent_changes` exactly `review` or `direct`; any other value is refused
with `code:"invalid_request"`. A valid value is
saved durably to `identities/default/config.yaml`, `theme` included. The
signer never writes the process-global root `config.yaml`, so its comments
and key order stay as the operator wrote them.

`apadmin settings set SETTING VALUE` sends the same `update_admin_setting`
from a session that owns the signer, as the Settings screen does, and
`apadmin settings show` reads `get_admin_settings` from an `auth_only`
session. The two changes that hand approval away, `agent_changes` to `direct`
and `user_auto_approve` to `true`, are first shown on the controlling
terminal with what they do, `direct` with the screen's whole confirmation
(what it delegates, every enrolled agent, every key following the node
default), and are sent only if the answer there is yes: stdin cannot answer,
and no flag skips it. The Settings screen asks the same before it turns
`user_auto_approve` on, in the same words (`apadminapp.UserAutoApproveEffect`);
turning it off, there or in batch, is sent at once. Either value already in
effect is not sent again. Because the session owns the signer, a `set` on a
locked signer unlocks it at login, and the end of the session locks it
again under `lock_on_disconnect`, whatever became of the change; apadmin
then warns on stderr, once, that the signer was locked and was unlocked to
make the change and that it locks again on exit unless `lock_on_disconnect`
is false. apadmin reads that from the login's `auth_result`
(`unlocked_at_login`), since the signer unlocks within the login and its
status already says unlocked. No other change asks: a warning, not a block.

The file is read when apsigner starts. A setting changed through
`update_admin_setting` takes effect while the signer runs and rewrites only
its own key in the file: the file's other keys keep their values (comments
and key order are not kept). An edit to the file made while apsigner runs,
by hand or by another tool, takes effect at the next start; the running
signer does not re-read it, and an update of another key leaves the edit in
the file.

When an update takes effect depends on the change's direction:

- Restrictive: `user_auto_approve` turned off, `require_contained`,
  `require_cosigner` or `lock_on_disconnect` turned on, or `agent_changes`
  set to `review`, from the value in effect; or a request for the value in effect while that value is unsaved
  (below), which tries the save again. The value takes effect before the
  save, so a hung or slow disk cannot keep the old, more permissive value in
  effect, and it stays in effect whatever the save does. It never blocks on
  the audit log, so an unavailable or failing audit log cannot prevent
  locking down. It still waits for the store mutation lock the update runs
  under, so an update queued behind another store mutation takes effect when
  that one finishes.
- Permissive: every other request, `theme`, `passphrase_timeout` and a
  request for the value already saved included. After validation, the signer
  writes a durable `SETTING_CHANGE_INTENT` audit record before touching the
  file or memory; a missing audit log refuses the update with
  `code:"audit_unavailable"` and a failed write refuses it with
  `code:"audit_write_failed"`, leaving both file and memory unchanged. Once
  audited, the value takes effect only once its file has replaced the old
  one, so no reader, a signing request included, ever sees a permissive
  value that was not audited and saved. Until then readers keep the old
  value. A failed save of the value already saved answers the plain
  "unchanged" failure, not `applied_not_saved`, since nothing in effect
  would be undone by a restart; like every failed save it writes a
  `SETTING_SAVE_ERROR` entry, with `in_effect` false.

The rule covers only the four boolean settings the signer itself enforces.
`passphrase_timeout` is not one of them: only the admin client enforces it
(it disconnects after the timeout), so publishing a shorter timeout early
would change nothing in the signer.

| Outcome | Restrictive change | Permissive change |
|---|---|---|
| Saved | `success:true`; in effect from before the save | `success:true`; in effect once the save returns |
| Save fails before the new file replaces the old one | `success:false`, `code:"applied_not_saved"`: in effect now, never reset to the old value, but not saved, so a restart loads the old value | `success:false`, no result-local code: nothing changed, the setting keeps the value in effect |

Once the new file has replaced the old one the save has succeeded. The
directory flush that follows the rename is best effort: a failed flush does
not show that the change missed the disk, so the signer claims neither way.
It writes one warning to its log, naming the setting and the flush error
(it points at a failing disk), and answers success; nothing is sent to the
client or written to the audit log.

A restrictive value is unsaved from the moment it takes effect, before its
save: the signer holds that, in memory only, and reports it in
`admin_settings` as `unsaved_settings` (a read that takes no lock the update
holds, so another admin session sees it while the save is still running or
hung) until a save of that setting succeeds, with any value, after which
memory and file agree again. A setting answered `applied_not_saved` is
therefore still listed. Nothing else clears it: a refused request, a
permissive change whose save fails (memory keeps the restrictive value), and
a retry whose save fails again (answered `applied_not_saved` once more) all
leave it. A restart loads the saved value, so the set starts empty.

Every saved setting update, either direction, writes one best-effort
`SETTING_CHANGED` audit entry naming the setting, previous value, and new
value. Every save that fails, either kind, writes one `SETTING_SAVE_ERROR`
audit entry (see [ARCH_SECURITY.md](ARCH_SECURITY.md)) with the setting, the
value and the cause, and whether the value is in effect anyway: for
`applied_not_saved` it is the only durable trace of a change a restart
undoes. A request refused before any audit or save is attempted (a bad
value, a headless-mode refusal, an unknown setting) writes none.

An admin client re-reads `get_admin_settings` after any
`update_admin_setting_result`, a failed one included, to show the state the
signer holds.

Node role is not a writable admin setting. It is initialized once in root
`node.yaml`, integrity-bound to the store, and changed only by creating a
separate signer data root.

YAML-only runtime settings:

- `endpoint.signer_port`: loopback REST API port behind the signer endpoint.
  Admin settings may report it as `signer_port` but do not mutate it.
- `endpoint.ssh.listen_address`: SSH listener bind host/address. It defaults
  to `127.0.0.1`; admin settings may report it as `ssh_listen_address` but do
  not mutate it.
- `endpoint.ssh.port`: SSH listener port. Admin settings may report it as
  `ssh_port` but do not mutate it.
- `endpoint.advertise_url`: optional operator-declared endpoint handoff URL
  used by endpoint export when `--host`/`--url` are omitted. Admin settings may
  report it but do not mutate it.
- `approval_wait`: product-runtime manual signing approval timeout. It is
  not projected through admin IPC.

Policy has no scalar admin setting surface. Read, validation, and mutation use
`get_policy`, `check_policy`, and `apply_policy` with complete v1 JSON
documents.

### Admin Lock Semantics

- `list_key_types` requires an authenticated, runtime-bound admin session but
  does not require the product runtime to be unlocked. Template-backed key
  types are visible only after the product runtime loads them into the process
  registry. Like HTTP `/keytypes`, this is a metadata surface; internal
  registration may be split between client-visible metadata and signer-side
  execution registries, but the response schema remains the same key-type
  metadata schema.
- `list_library_templates` requires the product runtime to be unlocked because it reports product-store
  installed state against the encrypted template store.
- `show_library_template` requires the product runtime to be unlocked for the same runtime-bound
  template administration surface, even though the returned library YAML is plaintext reference material.
- `install_library_template` requires the product runtime to be unlocked because it writes into the encrypted `default` template store and immediately reloads that runtime.

### Error Codes and Semantics

Failure messages carry optional `code` alongside `error`. Central protocol
error-message codes are defined in `internal/protocol/error_codes.go`:

- `invalid_message_format`
- `expected_auth_message`
- `invalid_auth_message`
- `authentication_failed`
- `invalid_passphrase`
- `unlock_failed`
- `signer_locked`
- `no_runtime_bound`
- `authorization_denied`
- `invalid_request`
- `unknown_message_type`
- `key_not_found`
- `source_token_not_set`
- `source_token_destination_changed`
- `source_token_file_full`
- `label_in_use`
- `node_fail_closed`
- `login_timeout`
- `login_busy`: the connection is turned away while another holds the one
  login slot; `apadmin lock` waits for it, trying again with backoff for up
  to 30 seconds
- `internal_error`

Consumers should branch on message `type` and `code` first, and use `error` for display or fallback handling. The
signer attaches each code where the error starts; an error that has none is
sent as `internal_error`, never classified from its text.

Specific admin result messages may define additional stable result-local codes,
including `key_type_in_use` for template disable/removal or compiled-provider disable,
`restore_rate_limited` for managed restore preview/restore throttling,
`restore_delegation_mismatch` for a restore or rollback whose
`delegation_digest` does not confirm what it gives to enrolled agents,
`enrollment_label_changed` for an enrollment approval of either role whose
`shown_label` is not the label the request carries now,
`enrollment_delegation_mismatch` for an agent's enrollment approval whose
`delegation_digest` does not confirm the keys it gives the agent, none
included, and the `agent_changes` mode it enrolls it under,
`agent_changes_unsaved` for an agent's enrollment approval, or a restore or
rollback that gives keys to enrolled agents, while the `agent_changes` mode
is in effect but not saved,
`key_index_stale` for an agent's enrollment approval while the key index the
signer serves is not yet the store's (retry once a reload has caught up),
`change_not_pending`, `change_content_mismatch`, `change_filer_not_enrolled`
and `change_queue_unavailable` for change review, `reference_in_use`,
`reference_name_held` and `reference_import_uncertain` for reference changes
and the cosigner references they hold, and
`applied_not_saved` for a restrictive setting change that is in effect but
whose save failed before its file replaced the old one. The Go
source of truth for these result-local codes is `internal/protocol`, the policy
and ASA set codes included; producers and CLI consumers must share those
constants instead of maintaining parallel
string lists. See the corresponding payload sections and contract tests before
treating the central protocol list as exhaustive. Consumers should dispatch on
`code` when present and treat prose `error` as display text or untyped fallback,
not as an authoritative result-code source.

IPC failure semantics:

- protocol-level failures are reported through `error` messages or result messages with `success:false`,
- `code` is additive and optional on the wire,
- the transport does not provide a complete typed error taxonomy end-to-end.

`node_fail_closed` rejects both new authentication and every request from an
already-authenticated admin session after a process-wide invariant failure.
The operator must repair the underlying store/role conflict and restart the
signer; the session cannot resume administrative work in-process.

### Admin Client Capabilities

| Capability | `apadmin` TUI | `apadmin` batch commands | `apadmin` test mode | `apapprover` | `appass` |
|-----------|----------------|--------------------------|------------------|--------------|----------|
| Auth handshake | yes | yes | yes | yes | no |
| Displacement negotiation | yes | automatic | automatic | automatic | no |
| Unlock | yes | no | yes | no | no |
| Key management | yes | deletion (`key delete`) | generate, import | no | no |
| Lock | yes | yes (`lock`, from an `auth_only` session) | no | no | no |
| Rotating stage recovery | no | yes (`rotate recover`) | no | no | no |
| Managed backup/restore | yes | yes (`backup`, `restore`, `changepass`) | no | no | no |
| Signing approval | yes | no | no | yes | no |
| Client enrollment approval | yes | yes (`clients`, `--shown-label`) | no | client requests only | no |
| Agent enrollment approval | yes (a confirmation showing what it gives) | yes (`clients approve --role agent`, `--shown-label`, `--delegation-digest`) | no | no | no |
| Enrolled-client list, revocation, and import | yes | yes (`clients`) | no | no | no |
| Key-type, template, cosigner-reference, generation, and endpoint administration | yes | yes (`keytype`, `template`, `cosigner`, `generations`, `endpoint`) | no | no | no |
| Policy view and apply | yes | yes (`policy`) | no | no | no |
| Source tokens | yes (Key Details) | yes (`source token`) | no | no | no |
| Admin settings | yes | yes (`settings show`, `settings set`) | no | no | no |
| Async notifications | yes | no | limited | limited | no |

`automatic` means the client confirms displacement through the generic
`internal/transport` handshake, which answers `client_exists` with
`displace_confirm` without asking the operator; only the TUI asks first.
`apadmin` batch commands are the production subcommands defined in
`cmd/apadmin/command_catalog.go` and implemented in `internal/apadminapp`; they
are distinct from test mode. Key generate/import and unlock are available
non-interactively only in test mode.
`appass` edits config offline; it is outside the live IPC surface.

These client capabilities describe the one product surface. Backend admin
operations use the one process-owned runtime; `apadmin`, `apapprover`, and
`appass` expose no runtime-selection UI.

`apadmin` test mode details:

- test mode is only present in builds compiled with `-tags testmode`,
- default builds keep the `-test` flag surface but reject it with a stub error instead of exposing the non-interactive path.

The `apadmin` TUI's policy workflow is described in
[Policy Defaults View](#policy-defaults-view).

## Signer Admin TUI

`apadmin` is the signer admin TUI. It is built on
[Bubble Tea](https://github.com/charmbracelet/bubbletea) and communicates with
`apsigner` over the [admin protocol](#admin-protocol-contract) through a local Unix socket. For remote
administration, SSH into the signer machine and run `apadmin` there. The TUI is a separate
admin-protocol client and does **not** route through `internal/engine` or the
`apshell` REPL/MCP pipeline (see [ARCH_SHELL.md](ARCH_SHELL.md#repl-surface) and
[ARCH_SHELL.md](ARCH_SHELL.md#mcp-surface) for those).

The implementation lives in `internal/signerapp/signertui/`.

### Showing outside text

Much of what the TUI shows was written by someone else: template YAML in the
KeyType Library and, once a template is enabled, its names and labels on the
Generate forms and Key Details; a boundary file's load error, which can quote the
file; an imported archive's file name and entries; a policy file's name, the check's
problems and the stored policy documents; and the daemon's errors. Any of it can hold
terminal control sequences or bidirectional controls. A view escapes such text with
`internal/termsafe` before it styles and lays it out (`terminalSafe` for one line,
`terminalSafeLines` for a pager such as the library YAML, the TEAL viewer or a policy
document, which keeps the lines), so each control character shows as its Go escape
(`\x1b`, `\u202e`) and widths are measured as shown. `Model.View` then passes the whole
screen through `termsafe.Screen`, which escapes the same characters but keeps the SGR
styling sequences the TUI writes itself, so text a new screen forgets to escape still
cannot clear the screen, move the cursor or set the title. It cannot tell SGR in such
text from the TUI's own, which is why the views escape first.

### Choosing a generate flow

The Generate form classifies the selected key type from the signer's inventory. A type
with `per_key_contract` and `boundary_schema` `aplane.boundary.v1` opens the preset
screen, and the form records it in `boundaryKeyType`, so later preset and boundary-file
steps use that value rather than a constant. Every plain host reports the schema. The
preset screen, titled "New <type> Account", lists titles only, with the selected row's
description under it: **Standard**, **Standard Cosigned**, the presets (**Allowlist**,
**Guarded Allowlist**, **Locked Allowlist**, **Corridor**), **Custom bounds**, then **Load
boundary file**. Standard generates the plain program at once: it sends no parameters,
so there is no form and no review, and a refusal returns to the Generate form. Standard
Cosigned opens the overlay form without bounds and with the cosigner required; Custom
bounds opens it with every bounds field the type declares, the transfer kinds required
and starting as every kind, `pay,axfer,asset_opt_in,keyreg`, as the presets fix them;
a preset opens it with the preset's fields. So a new bounded account is `bounded3`
unless the operator takes `keyreg` out of Custom bounds, which gives `bounded2`. A per-key type with no `boundary_schema`
would use the parameter form. Nothing here depends on the key type's name.

On a per-key type that offers a cosigner (`cosigner_component_key_types`) and declares
`rekey_authority` (with options) and `rekey_to`, the parameter form is the overlay form
(`overlay_form.go`): the bounds as one group first (a preset's fields, every bounds
field under Custom bounds, none under Standard Cosigned), then controls over `cosigner`,
`cosigner_scope` (shown as **Cosigner on** when a cosigner is selected or required by a
preset: "Spends and rekeys" for `all`, "Rekeys only" for `rekey_only`), `rekey_to` and
`rekey_authority`: Optional cosigner (Cosigner, marked required, under a preset that
needs one), Cosigner on (when cosigned), Add rekey-to addresses, and Allow rekeys
(Rekey-to option once the list has addresses). On a plain host the Cosigners manager
opens Standard Cosigned with its cosigner chosen. An optional bounds choice (the
recipient scope and the list encoding under Custom bounds) starts as "Not set" and is
left out of the request until the operator picks one. Custom bounds also has a Fee Limit field
(`max_fee`) and a Key Registration Fee Limit field (`keyreg_max_fee`); left empty, each is
left out of the request. With `keyreg` in the transfer kinds the account then has no such
limit; without it, the signer applies the key type's default `max_fee`, 10,000 microAlgos
on Falcon-1024 and Ed25519 and 50,000 on SLH-DSA-SHA2-128s and leanSPHINCS. The cosigner is the picker,
optional unless a preset needs it, and Backspace clears it (along with `cosigner_scope`);
its label names the algorithm of the cosigner key type. The rekey control offers the
type's declared settings that fit: `refused` ("No, never") and `spending_key` ("Yes,
spending key alone", or "Yes, spending key and cosigner") without a list, on a bounded
form as on any other, `only_these` with one, and `plus_cosigned` with one and a
cosigner; when **Cosigner on** is "Rekeys only", choices narrow to `spending_key`
without a list or `plus_cosigned` with one. The control starts at the preset's fixed
setting (`spending_key` under Standard Cosigned), or at its first, `refused`, under
Custom bounds. A setting the control no longer offers moves to its first. Empty fields
and default `cosigner_scope=all` are left out of the request,
and a preset's fixed values never override a field the form shows, so the operator's
rekey and cosigner-scope choices win over the preset's. The raw cosigner key and list
root are never fields. Nothing in the form refuses a combination the type declares; the
review states what it means and the signer checks it.

A compiled list stands in until the signer's list arrives, so a type can be selected before
it can be classified. That isn't read as an ordinary type: the form shows an error and
requests the list again instead of opening the plain form, because the plain form would
build the wrong request for a per-key type.

The review (`generate_review.go`) reads `prepare_generate_result.host` (including
`cosigner_required_on`). On a rekey-only cosigned account (`spend` absent from
`cosigner_required_on`), the Cosigner row reads "Rekeys only, <keyID>" instead of
"Required, <keyID>", the consequence text and Details (`Cosigner scope`) state that
spends use the spending key alone while rekeys require the cosigner, and a `plain1`
review states that the spending key alone decides spends. With
`rekey_list` set, its Rekey row names the number of listed addresses and says the
spending key alone can hand the account to any of them. Under *plus cosigned* it reads "These N,
spending key alone; others need the cosigner" and says any other rekey needs both
online keys. A cosigned `spending_key` account reads "Spending key and cosigner":
together they can rekey out of the boundary, to any target the cosigner's policy
allows. The details list every `rekey_to` address and
flag those in this signer's key list, and Ed25519 ones among them, and say the list is
in the key's backup. Below the summary the review shows
`prepare_generate_result.warnings` on one "Warning:" line, whatever their number, and
the details show each in full. A warning refuses nothing: GENERATE stays available.

- No warnings: no line.
- One warning: its first sentence, then "See details.", for example "Warning: Fee limit
  0 is too low to pay alone. See details."
- Several warnings: "Warning: N things to read before generating. See details.", with
  N the count. A line each would push the buttons out of the 80x24 window on the longest
  review.

There are four warning families today, and one account can have more than one:

- a rekey-only cosigned account without a recipient list (`plain1` + `rekey_only`, or
  `bounded2` limits-only + `rekey_only`; see
  [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#the-bounds));
- a bounded account's fee limit below what its own transactions cost (see
  [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#the-bounds));
- a cosigner key this signer also holds as an account's key (see
  [ARCH_KEYTYPES.md](ARCH_KEYTYPES.md#account-generation));
- a rekey-to list that names the account's own Ed25519 cosigner's address (a listed
  rekey would hand the account to a key that signs only cosigner messages).

The generated-account screen (`renderGenerateDisplay` in `view_forms.go`) shows
`generate_result.warnings` again, between the account's type and the recovery note:

- One or two warnings (`generatedWarningRows`) are each named by their first
  sentence, which the signer writes to stand alone, under their own "Warning:" label
  and in the signer's order. The full text doesn't fit the smallest window beside the
  receipt prompt.
- More than two show as one line, "Warning: N things to read about this account.
  Press w.", so the screen's height doesn't grow with them.
- `w` replaces the screen with the warnings in full (`renderGeneratedWarnings`), in
  the signer's order, under the account's address. `w`, Esc, Enter, Space or `q` goes
  back to the account. The footer offers `w` only when there are warnings.
- An account without warnings shows none.
- They come from the generation, not from the review. Generation reads the signer's
  key list again under the mutation lock, so a warning can be new since the review:
  a cosigner key the signer came to hold in between. The reviewed fingerprint and
  digest cover the request, not the warnings, so such a generation still succeeds.

### Model / View / Update

The TUI follows the standard Bubble Tea pattern:

| Aspect | Detail |
|--------|--------|
| Input | Key events, forms, async IPC messages |
| Output | Rendered screen with layouts and borders |
| State | `Model` owns view state, IPC connection, caches, and pending requests |

| Phase | Files |
|-------|-------|
| Model definition | `model.go` (Model struct, ViewState, initialization) |
| Async messages | `messages.go` |
| IPC / transport | `ipc_client.go`, `connector.go` |
| Update dispatch | `update.go` plus per-view `update_*.go` files |
| View dispatch | `view.go` plus per-view `view_*.go` files |
| Activity tracking | `activity.go` |
| Restore helpers | `restore_helpers.go` |

Per-view `update_*.go` and `view_*.go` files cover authentication, the key list,
admin panel, KeyType Library, signing approval, client enrollment
approval, the enrolled-client list with revocation, generate / import /
delete forms, cosigner public-key export, and managed backup restore. The `view.go` dispatcher selects the renderer by current
`ViewState`; the `update.go` dispatcher selects the handler the same way.

Popup panels use a shared overflow viewport instead of truncating content.
`Ctrl+Up` / `Ctrl+Down` scroll that outer panel incrementally,
`Ctrl+PgUp` / `Ctrl+PgDn` move by larger steps, and `Ctrl+Home` / `Ctrl+End`
jump to its boundaries. The popup displays its visible line range whenever it
overflows. Views with an existing purpose-built list, editor, or approval
viewport retain that viewport so nested scroll handlers do not compete.

The signing popup draws a request from its `review` (see "Sign Request
Review"; `internal/signerapp/signertui/review_screen.go`) in the whole window
between the admin header and the status bar, with no popup frame: the
title and summary, a risk line when there are warnings, the list or picture,
a rule, the pane, and one keys line with the two buttons. The validity window
goes at the right of the summary or risk line where it fits, and on a line of
its own otherwise; the rule counts the rows hidden below the list and says
which lines of the pane show. A group shows a
list, one row per transaction with how the request treats it and its title,
the first selected, and under the list a pane with the selected transaction
in full: every field, then its own warnings, naming the signing key only
where it is not the sender. The pane ends with what is about the request as a
whole: its warnings and notes, each account's whole address, signable or not
signable (and, once the signer has read its node, the round and each
balance), and what planning changed. Signable is apshell's word and rule
(`cache.IsAccountSignable`): an account rekeyed to a held key is signable,
unless that key is a rotating account's, and one the signer holds that was
rekeyed to another key is not. A lone
transaction has no list: one
pane holds all of it, in the same order, under its lanes when it moves something between two
parties (a payment, a close, a rekey, an app call) and with no picture when
it touches one account alone. The list can also be drawn as a picture
(`review_picture.go`), from the review's effects and parties: lanes, one
column per account or app with an arrow for each movement (a filled dot where
this request signs, a dashed line for a rekey, a double line for a close), or
a table of movements. Left alone, the shape of the request picks: a table for
one account paying three or more others, lanes when every lane fits the
window, a table when they do not, and the plain list when nothing moves
between two parties. `v` goes round the three. A picture names an account by
its address cut to its ends, as many characters of each end as its column
holds: ten where there is room, as the key list shows, and never fewer than
four. Every lane is as wide as the others, so every name in one picture shows
the same number of characters; the table keeps the room its What column needs
first. A column or table row of an account the review marks as a lookalike
says so in words.
The picture selects the same rows as the list, and the pane under it is the
same. A selected row keeps its own colours over a tint, so a rekey's arrow
stays red while it is selected. `up`/`down` select a row (or scroll a lone
transaction's pane), `pgup`/`pgdown` scroll the pane, and `t` puts the
request's `description`, the text apapprover prints, in the pane in place of
the drawn review, and brings the drawn review back. The drawn review adds nothing to the text: it arranges the same
fields. A two-cell colour mark beside each full address in the account list is
worked out from the whole address, so two addresses that share their ends
look different; it never stands in for the address. A request that carries no
`review` is shown as its description.

Signing and client-enrollment approval popups, and the agent enrollment
confirmation, stay in front of every other screen until the operator
answers, apsigner withdraws the request, the operator defers an enrollment
popup with Esc, or the confirmation closes.
Results that arrive meanwhile update the screen underneath, and answering, a
withdrawal or closing returns to that screen; a second pending approval shows
next. Nothing is raised over an open confirmation.
apsigner rejects pending signing approvals when the admin session ends or the
signer locks. Disconnect, reconnect, reauthentication, displacement, and lock
clear local popups too; persisted enrollment requests remain queued and are
announced again on a later login.

The TUI handles the signer's messages one at a time, in the order the signer
sent them, so a `sign_request_canceled` never overtakes the `sign_request` it
cancels. Exactly one wait on the session's message queue is in flight:
`Model.Update` starts it when a connection is made and starts the next only
after it has handled the message the last one delivered (a `listenerMsg`).
Screens and handlers never start one. A displacement or login timeout leaves
none, and the next connection starts afresh. A host that embeds the TUI, as
`apconsole` does, forwards the wrapped message unchanged and reads its content
with `signertui.Unwrap`.

Each in-progress generate, import, delete, key-type install, backup, or
cosigner key import, removal, or export records its request ID. An untyped
failure (an authorization denial, a send error, or a signer message the TUI
cannot decode) whose ID names that request returns the operation to the screen
it started from, as its own failure result would. The operation's reply (its
result, or for a generation also the `prepare_generate_key` reply) changes the
screen only when it carries the request ID its progress screen still shows, so
a reply arriving after a lock leaves the unlock screen in place and sends
nothing further. A generate, import, or backup that succeeded all the same is
not lost across a lock: its result is held and shown once the TUI is back on
the key list of the unlocked signer, so a bounded account's receipt can still
be saved. It is held only within its admin session: any session end (an idle
or other disconnect, a login timeout, a reconnect, a displacement) discards it.
It holds no secret: what its form held (the import's recovery phrase, the
backup's passphrases) was cleared at the lock. A late failure is dropped. The restore flow
records the ID of its latest preview, restore, rollback, or reconcile request
the same way: only a failure naming that request clears the restore passphrase
or leaves the restore progress screen, and a preview reply is shown only while
the passphrase screen still waits on that preview.
Progress screens ignore Esc, so nothing may strand them; `q` quits from
every one of them (`isOperationInProgressView`). An error for any other
request, such as a background refresh, leaves the operation waiting for its own
result, matching the policy-load flow.

In parameter forms, `j`, `k`, space, `<`, and `>` type into free-text fields;
they navigate or cycle only on choice fields and the submit button. Tab and the
arrow keys always navigate. Only typed or pasted text enters a field; a key
with no text, such as ctrl+a or f1, is ignored there. Parameter fields accept
ASCII only and refuse other input with an error rather than rewriting it.

Every other text field, in apadmin and in appass, reads keys through
`internal/keyinput`: a typed space, any script's characters, and a paste all
enter it, and control characters are dropped, so a newline or tab that a
password manager adds to a paste never reaches a passphrase. Backspace removes
a whole character. A masked field shows a star for each character, and a
visible one shows a format character, such as a bidirectional override,
escaped. What a field may hold is still its own check's to decide. The
cosigner manager's JSON paste field, below, captures a paste whole instead.

The key type lists of the generate, import, and cosigned-account forms fit the
window: when a list is too long, it shows the rows around the selection between
"more above" and "more below" lines (`fitSelectionList` in
`internal/signerapp/signertui/selection_list.go`), so the selection, its
description, and the form's buttons stay on screen. A window too short even for
that falls back to the shared popup viewport.

These lists are ordered in two clusters: the protocol-native key types, named
`native.<scheme>` (`native.ed25519`, `native.falcon1024`), first, then every published
`publisher.family.vN` key type, each cluster alphabetical. The generate and
import forms show one blank row between the clusters. The TUI sorts the
signer's `list_key_types` reply on receipt (`setServerKeyTypes`), so every
index into the list uses the same order.

The TUI lays out for a window of at least 80×24 (`MinWidth`, `MinHeight` in
`internal/signerapp/signertui/min_size.go`); `TestEveryViewFitsAtMinSize`
renders every view at that size and fails on one that needs the panel
scroller or cuts content off. Long data, such as key lists and transaction
details, still scrolls by its own controls. In a smaller window the TUI shows
only a "Window too small" screen, which says when an approval request is
waiting, and ignores every key but `ctrl+c`, so no key acts on a screen the
operator cannot see. A selection list that cannot show every row scrolls
around the selection and keeps the text and buttons below it on screen
(`fitSelectionList`). The status bar's parts share its line while they fit;
an alert, error, warning or notice too long for it goes under it, wrapped to
the window with a word wider than a line, such as a path, broken
(`wrapCutLines`), and the screen above gives up the rows it takes. Every
screen sizes itself from the window body under the bar as drawn
(`windowBodyHeight`), so a list keeps its selected row in view and a pager
its "more" markers. The bar takes at most three rows under its line. They go
to the alerts first, lost notifications among them since a lost notification
can be an approval request, then the error, the approval's "One moment..."
(why a key pressed too soon after a request came into view was not taken),
the warning and the notice, a row kept for each later part while rows last
and one always for the error. The parts left without a row are counted on
the line, which keeps room for the count ("+2 more: warning, notice"); on
the widest line of connection and signer state the count follows a space,
so it fits for up to 9999 parts. The bar leaves out a failed list that its screen, the cosigner
manager or the Backups page, already shows (`statusBarError`). A part longer than its rows is cut in the middle, at an ellipsis: it
keeps its start and the most of its end its last row holds, since a Go error
ends in its cause.

Every field that names a file on the machine running `apadmin` can also be
filled from a file browser (`internal/signerapp/signertui/file_browser.go`):
`ctrl+o` on the policy file and policy export forms, the cosigner key import
(file mode) and export forms, the client key import form, and the Backups
page's export directory
and import archive (`*.tar.gz`, `*.tgz`). The browser lists one directory at a
time, directories first, and starts in the directory the field already names,
else the newest `~/policy-export-*` for a policy file, `~/.ssh` for a client
key, or the home directory. It lists only the files the field expects
(`*.json`, `*.pub`, `*.cos.json`; `a` lists all), hides dot entries until `.`,
and fills the field with an absolute path; it reads no file contents, so the
field's own checks still decide. A symbolic link to a file is listed but
cannot be chosen, since every loader behind these fields takes regular files
only. The export forms choose a directory instead, through a "Save here" row,
and keep the file or directory name already in the field. File names, the
chosen path, and errors that name it are printed with control, formatting,
and invalid UTF-8 characters shown as escapes (`\x1b`, `\u202e`), so a name
cannot drive the terminal; the field keeps the real path. The browser belongs
to the view it was opened from: an approval popup raised over it leaves it in
place, and any other change of view closes it.

### View States

`ViewState` (defined in `internal/signerapp/signertui/model.go`) is an enum that
identifies the current screen. The enum has families for:

- Authentication and unlock (`ViewAuth`, `ViewUnlock`)
- Key list and details (`ViewKeyList`, `ViewKeyDetails`, `ViewTEALFullDisplay`).
  On a cosigner node, Key Details for a cosigner key asks `source_token_list`
  for the key and shows one `Sources:` line: each source of the document that
  governs the key (its own, or the node default it follows) with `token
  set`, `token elsewhere` (set for another destination, so not sent),
  `token needed` or `no token`. After them come the stored tokens that
  belong to none of those sources: `unused`, under that document's selector,
  and `unused (key)`, under the selector of a key that follows the node
  default. `o` opens `ViewSourceTokens`, which shows where the selected
  source sends its token (base URL, header, prefix and each TLS pin, whole,
  in ASCII with every other character escaped, wrapped to the popup), sets
  its token (typed masked, Enter) bound to that destination, or removes it
  (`ctrl+r`). A destination longer than five lines is shown in part, with
  `...`, and the form sets no token for it: it takes no typed token, Enter
  names `apadmin source token set`, which shows the destination whole, and
  the token field says so; a binding is never sent for a destination the
  operator could not see all of. A set the signer refuses with
  `source_token_destination_changed` says so and reads the sources again, so
  the new destination is on screen before the next Enter. A source that sends
  no token cannot be given one; an unused token can only be removed, and then
  nothing is selected until the operator moves to a row.
  Every printable key is part of the token, so the form's commands
  are Enter, `ctrl+r`, the arrows, Tab and `Esc`; the typed token is zeroed on
  every way out of the form, on lock, on recovery, on disconnect and when the
  sources are read again (it was typed for the destination shown before), and
  after a remove the form says that earlier generations and backups keep a copy.
- Approval popups (`ViewSigningPopup`, `ViewClientEnrollmentPopup`) and the
  agent enrollment confirmation (`ViewAgentEnrollmentConfirm`)
- Enrolled clients (`ViewEnrolledClients`, opened with `c` from the key
  list): the enrollment requests waiting for approval (`a` approve, `x`
  reject) followed by every enrolled key with fingerprint, label, key type,
  and live connection state (`r` revoke, `A` revoke all), each list under a
  heading per role (clients, then agents) since a role column does not fit
  the 80-column floor. Approving sends the role of the row approved. The
  details pane and the enrollment popup show a request's role and, while
  the signer is unlocked, how many aplane keys a client's key generated; an
  agent's popup is titled and explained as one, and its row says instead
  how many keys approving it gives (the keys it generated), none included,
  and the `agent_changes` mode, marked "(not saved)" while it is not
  saved. Every agent approval goes through a confirmation
  (`ViewAgentEnrollmentConfirm`), opened by the popup's APPROVE or by `a` on
  an agent's request: it shows the full fingerprint; the role with the
  `agent_changes` mode the approval enrolls the agent under and what it
  does with the agent's changes, on one row ("held for your review", or
  under `direct` "applied without your review", drawn as a warning; while
  the mode is not saved, "not saved; save it in Settings first" in place
  of the effect, drawn as a warning, as the signer refuses the approval
  with `agent_changes_unsaved` until it is saved); the
  label; and the keys the approval gives (selector, key type and label,
  scrolled with the arrows, with a count of any beyond the 64 listed), or
  that it gives none. It fits 80x24 under the tallest status bar with a
  label, a refusal's line and one key. It opens with Cancel focused. Its
  APPROVE (or `y`) sends the listing's `delegation_digest`, an agent given
  no key included, armed as the
  popups are: a key that confirms is ignored, with "One moment...", until
  a second has passed since what the confirmation shows came into view (it
  opened, or a refusal replaced what it gives), so nothing confirms what
  has not been on screen for that second. A refusal with
  `enrollment_delegation_mismatch` keeps the confirmation open with what
  the approval gives now, the mode included, for the operator to confirm
  again, and one with `enrollment_label_changed` with the label the
  request carries now; any other
  answer closes it, the daemon's untyped error and a send that failed
  included, reporting it, as do a lock, every way into recovery and the
  session's end. `Esc` cancels and leaves the request waiting; once the approval is
  sent ("Approving..."), `Esc` leaves the confirmation instead, as a popup's
  approval moves on at once: the answer stays in flight, its reply is
  reported on whatever screen is up, and what waited behind the
  confirmation, a signing request included, comes up. One
  confirmation is open at a time: while it is, no popup is raised over it,
  and signing requests and enrollment requests announced or waiting behind
  its popup stay queued, shown in turn once it closes, whether confirmed,
  cancelled or refused. A client's
  approval sends no digest and has no confirmation: `a` on a client's
  request opens its popup, with the request as the row had it, armed and
  on Reject as an announced one is. Nothing that arrives meanwhile changes
  or re-arms it: the list is fetched again under it, and other requests
  wait behind it. While an answer to the request is in flight, `a` opens
  nothing and the status line says so. Both approvals send the label on
  screen (`shown_label`). A client's popup refused with
  `enrollment_label_changed` comes back over the screen it was answered
  on, or waits behind the popup now up, with the label and address the
  request has now and "The signer refused: the request's label is now the
  one shown."; when the request was answered again meanwhile, the refusal
  is reported as any other is. A label shown after such a refusal, here
  and in the confirmation, is whole, on as many rows as it needs, since
  two labels cut to one row can look the same. `i` opens the client key import form
  (`ViewImportClientKey`: a public-key file on this machine plus an optional
  label). Labels and remote addresses come from the client, so
  this screen and its revoke dialog draw them escaped, as the enrollment
  popup does. The screen has no manual refresh: it re-fetches both
  lists on every `enrollment_changed` notification while it, one of its
  sub-views, or a popup raised over it is showing, so requests arriving over
  SSH, answers from another admin client, and clients connecting or
  disconnecting appear on their own. The enrollment popup queues requests announced while
  one is on screen and shows them in turn; a request announced again at
  login is shown once, unless its answer is in flight. Each answer, from
  the popup, the confirmation or the list, is sent under its own request
  ID, so the daemon's untyped error for it, or a send that failed, settles
  it as a refusal would and is reported where the operator is looking.
  Every reply settles only the answer its ID names, so a late reply to an
  earlier answer for the same request leaves a newer one in flight. An
  answer in flight when the admin session ends is forgotten, since no reply to it will
  come, so the next login's announcement shows the request again. `Esc` on the popup defers the request rather than
  rejecting it: nothing is sent, the request stays in the signer's queue and
  on the Enrolled Clients screen, the next waiting request takes the popup,
  and a later announcement at the next login shows it again. A repeated client
  request refreshes the queued entry (announced as `enrollment_changed`, which
  updates the Enrolled Clients lists) but does not raise the popup again. `Esc` on the signing popup still rejects, since a signing
  client is waiting on the answer. A signing popup refuses approval for one
  second after it comes into view (rejection is immediate): a requester can
  withdraw a request and send another in its place, and a key pressed for the
  first must not approve the second. The enrollment popup does the same, from
  when each request comes into view, the next queued one included, and each
  request opens with Reject focused whatever the focus was on the request
  before it. Text the client sent can never draw a line that reads like a
  field: every field row of the popup, the agent confirmation, the Enrolled
  Clients details, the revoke dialog and `apapprover`'s enrollment output is
  drawn by
  `termsafe.Field` or `termsafe.QuotedField` (or, for a label after
  `enrollment_label_changed`, `termsafe.QuotedRows`, which quotes each row
  of it and starts the later ones with `+`), exactly one line of printable
  ASCII no wider than the screen, every other character escaped as Go
  escapes it and a row too long cut with `...`, so its width is exact on
  every terminal and no value can wrap onto a line of its own. The label is
  an ASCII Go string literal (`strconv.QuoteToASCII`), cut in the middle by
  cutting the text and quoting each part (`"head"..."tail"`), so a cut never
  splits an escape; a label stored before labels were ASCII shows as `\u`
  escapes. The client list quotes it the same way in its column, a status
  line names it quoted and cut to 32 columns, and `apadmin clients list`
  prints it quoted on a line of its own under its key. In the signing review a value that wraps, an asset's URL or
  a note, marks each line it continues onto with `| ` (`reviewWrap`), and
  `apapprover` cuts a request line longer than its terminal into pieces
  marked the same way, so no value can start a line of its own. `apapprover` reads whole lines, which the
  terminal buffers until Enter, so instead of a delay it shows each request
  with a fresh four-digit code and approves only `y <code>` for the request on
  screen. It answers client enrollment requests only, approving them as
  clients; an agent's request is shown as one line saying it waits in
  apadmin, which shows the role and the key's generated count. Both clients
  authenticate with the same passphrase, so the signer cannot tell an
  apapprover session from an apadmin one and does not try: the limit is the
  client's
- Generate / import flows (form, params, loading, display)
- Signer-side public cosigner-reference management (`ViewCosignerReferences`,
  details, import, removal confirmation, and removal progress), the cosigner
  picker for cosigned generation (`ViewCosignerPicker`), cosigner generate-type
  selection (`ViewCosignerGenerateType`), and cosigner public export
  (`ViewCosignerExportPath`, `ViewCosignerExporting`, `ViewCosignerExportResult`,
  `ViewCosignerExportJSON`)
- Backups page (`ViewBackups`, `internal/signerapp/signertui/backups_*.go`),
  opened with `b` from the key list and from the store recovery screen: the
  signer's backup repository, newest first, each with its creation time (from
  the managed name, else the file time, marked), name, and size, under a
  logical "N backups on this signer" header (the TUI does not know the
  daemon's backups directory). Its actions:
  - `n` create (`ViewBackupConfirm`, `ViewBackingUp`, `ViewBackupDisplay`;
    returns to the page with the new backup selected);
  - `enter` view and restore (`ViewRestorePassphrase` through
    `ViewRestoreDisplay`): the view names the backup with its sealed creation
    time (`restore_preview`'s `archive_created_at`), warns when that differs
    from the time in its name by more than a minute, and marks a key the node
    already holds "exists", never "same". The keys the restore would skip
    are listed after the rest, counted in the header, never selectable, with
    the highlighted one's reason below the list; a preview with nothing left
    to restore says so on RESTORE. The result screen counts and lists the
    skipped keys after the restored ones;
  - `x` export (`ViewBackupExport`) and `i` import (`ViewBackupImport`),
    driving the same file-side helpers as `apadmin backup export|import`
    (`internal/apadminapp/backup_transfer.go`) from response-driven state
    machines, one request outstanding, matched by ID. The import form has two
    pages: the file page takes the path, typed or chosen with ctrl+o, and
    checks the file off the event loop; the passphrase page shows that file
    as text, not a field, and takes the passphrase. IMPORT checks the file
    again and refuses it if its size or checksum changed since it was chosen.
    An import gives on the page the count of keys in the archive a restore
    would skip and the first three, each on one line, and says how many more
    there are;
  - `d` delete (`ViewBackupDeleteConfirm`), focus on CANCEL, with a warning
    for the newest or the only backup;
  - `u` undo the latest restore (`ViewBackupUndoConfirm`), always offered:
    the daemon decides eligibility and a refusal returns to the page.
  Create and delete need the signer unlocked and are left out of the footer
  in recovery mode; the rest work in recovery.
  Import outcomes: esc before `begin_backup_import` replies keeps that
  request's ID and aborts the upload its late reply names; esc or a lock
  before commit aborts the upload on the live connection (allowed while
  locked); once commit is sent the outcome can be unknown. A commit whose
  reply the page stopped waiting for (esc while checking, a lock, or the
  page's `BackupCommitTimeout` wait, 30 minutes, which is not a limit on the
  daemon) keeps its request ID, and the late reply settles the outcome,
  success with any warning or definitive failure, as a status on the page
  without reopening the form. After a lost connection no reply can come: the
  next list settles it by name and SHA-256 (succeeded, or a name conflict);
  absence leaves it unknown, since validation may still be running. Every
  unresolved import is tracked, not just the latest.
  Late replies record their outcome but change the screen only when the
  operator is still on the screen that asked, so a reply arriving after a
  lock never dismisses the unlock screen. Rollback and reconcile replies,
  from this page or the store recovery screen, are only recorded once the
  signer has reported it is locked: a late rollback success then sends no
  reconcile, and the signer's state on the next unlock says whether one is
  needed. A restore's reply after the signer reported it is locked is
  recorded the same way and lets the lock stand. While the session is
  unlocked they are applied whatever screen the
  operator moved to: a reconcile failure moves the TUI into recovery and
  opens the blocking recovery screen; a reconcile success enters the unlocked
  state, loading what unlock loads, and shows the key list only from the
  progress or recovery screen, otherwise keeping the operator's screen. Replies from an ended session are never delivered. Hashing the import source and the
  export's final sync, checksum, and publication run as commands off the
  event loop, so slow storage cannot freeze input, approvals, or lock
  handling; a canceled check's result is ignored. The import passphrase is
  zeroed whenever the session ends, entered or not, and `Model.Shutdown`,
  which apadmin and apconsole call on the final model however the program
  ends, removes an export's staging file and releases an import's file and
  passphrase.
- Store recovery screen (`ViewStoreRecovery`): reconcile, direct credential restore, or rollback of the latest
  eligible restore. While the signer reports the `recovery` runtime state the
  screen is blocking — Escape does not leave it, ordinary administration stays
  unavailable, and the status bar shows "Signer Recovery (signing disabled)"
  until the visible store validates cleanly. The client preserves the server's three-way runtime state
  (`locked` / `recovery` / `unlocked`); recovery is never rendered as
  unlocked. A generate, delete or import, or a KeyType Library install,
  enable or disable, whose reply is `recovery_blocked` ends on this screen
  with the reply's error, which names the defect to
  repair before the reconcile, whether the pushed `status` opened the screen
  first (making the reply late) or not.
- Agent changes (`ViewChanges`, opened with `a` from the key list,
  `internal/signerapp/signertui/changes_*.go`): every change in the queue,
  under a heading per agent naming its key's whole fingerprint and its
  enrolled label, the agent with the newest change first. An agent's open
  changes come first and its ended ones after them, dimmed, as receipts;
  each row is a mark box (pending changes only), the change ID, its state
  (`pending (stale)` for a change whose base moved), its keys (the node
  default, a held key by its label, else a shortened address; the first and
  a count when they do not fit) or, for an asset change, `asset`, its ID
  whole, and the unit the node observed in what room is left, so two assets
  claiming one unit never share a row (an ID wider than the row, more digits
  than any asset a chain has made, keeps both its ends), or, for a
  reference change, `reference` and its name, escaped, and when a pending
  change expires or how long ago an ended one ended. The selected change's
  details sit under the list: its agent's whole fingerprint and label (the
  agent's heading scrolls away above a long list), filing and expiry or end
  times, with who decided an ended one on its end's row (`decided_by`:
  "decided by the operator", or "decided by its agent (direct)" for a
  change its agent applied under `agent_changes: direct`; a value apadmin
  does not know names no one),
  its first two keys whole with their labels, its asset's ID, network and
  unit, or its reference's name, Witness Key ID and key type, its
  generation and its reason. A label too long for its
  row takes a row of its own, so the fingerprint or address beside it is
  never cut. The pane reads the whole queue, page by page, when it opens, on
  `r`, and on a `changes_changed` notification while it, one of its
  sub-views or a popup raised over it is showing. A notification that
  arrives during a read lets the read finish and reads the queue once more
  after it, so a stream of notifications cannot keep a read of many pages
  from completing; `r` starts a new read at once. An open review follows its
  change's state from each read, including one that arrives while the
  review's own reads are out. `enter` opens the review (`ViewChangeReview`):
  the text `apadmin changes show` prints (`policyreview.PrintChange`,
  compared through the same reads), in printable ASCII with every other
  character escaped (`policyreview.EscapeChange`; only the diff's arrow is
  kept, and line breaks). An asset change's review shows the asset as the
  node observed it, the issuer's name, unit and URL quoted, and each
  collision as a warning. Text an agent or an asset's issuer wrote, or that
  may quote it, is written in ASCII before that, a diff's description or URL
  quoted (`%+q`), so the only arrow left is a diff's own separator. The
  review is shown in the policy apply review's pager, which breaks a word
  wider than the window, such as a long URL, across lines rather than cut
  it, never inside an escape, and starts each row a line wraps onto with `|
  ` after its indent, so a continuation cannot pass for a line of its own
  (the policy apply, view and edit pagers wrap the same way). `a` approves
  and `x` rejects while the change can take them; a review whose comparison
  could not be made offers no approval. `space` marks a pending change that
  is not stale, at most two, as many as the confirmation shows whole with
  its buttons in the smallest window, standalone, under the tallest status
  bar (a third mark is refused with a status line); `a` opens the approval
  (`ViewChangeApprove`) of the marked changes in the order shown, policy
  changes, then reference changes, then asset changes (an approved asset
  changes the snapshot every pending policy change was filed on, which makes
  those stale; a reference stales neither), or of the selected change when
  none is marked. The confirmation lists every change
  it approves, each with its ID and whole content digest, and fixes the list
  when it opens: a change filed or marked while it is open does not join.
  Confirmed, it sends one `approve_change` at a time, each its own commit,
  shows each outcome as it lands (`applied as <generation>`, `imported` for
  a reference, `failed`, `refused` or `returned to pending`, `outcome
  unknown` for a reference import that could not be read back, with the
  code, a `receipt_error`, or `not sent` for a request that never reached
  the node), and stops at the
  first that does not apply with its receipt recorded, leaving the rest `not
  approved`; its count includes a change applied whose receipt was not
  recorded. There is no way to approve every change at once. An approval
  whose commit is uncertain opens the store recovery screen naming the
  change. A status the unlocked signer pushes when its alerts change leaves
  the screen, and a run on it, where it is. `x` opens the rejection
  (`ViewChangeReject`): an optional reason, at most 256 bytes, which the
  agent reads, typed into a field that takes every printable key, then
  REJECT. Lock, recovery and the session's end close the pane and drop what
  it waits for, except the reply to an approval in flight, which still
  lands: after a lock or recovery the run is shown as it stood, with that
  reply, whatever it says, once the signer is unlocked again and the key
  list is showing, as a late generate is, so the changes it applied before
  are reported; a `commit_uncertain` reply is named on the recovery screen
  instead. After the session's end no reply arrives, and the queue, read
  again, shows whether the change applied.
- Deployment inspection (`ViewInspectPick` and `ViewInspection`, opened with
  `v` from the key list, `internal/signerapp/signertui/inspect_view.go`):
  read-only. The first screen offers the keys the key list shows now, so a
  filter chooses them, and each agent `list_deployment_agents` names, by its
  whole fingerprint. The second shows the agent, the node (role, generation,
  `agent_changes`, the default policy's digest, the counts of other keys), a
  notice for anything that could not be read or is not saved, the keys
  selected, each marked `own`, `default` or `not served`, and the selected
  key's facts: label, key type, what its signing contract limits (transfer
  kinds and fee, the count, first addresses (labelled where the node holds
  the key) and whole digest of its recipient list, who may
  rekey it) in the words of the generation review
  (`internal/signerapp/policyreview/account.go`) or, without a contract, what
  its program authorizes, its cosigner, the whole Witness Key ID, the library
  names holding that ID, and the digest of the policy governing it. `enter`
  opens Key Details and `p` that policy, read against the inspection's policy
  snapshot and without `e: Edit`; `esc` from either returns here and reads the
  inspection again. It is also read again on `r` and on `keys_changed`,
  `changes_changed` and `enrollment_changed`, saying so when the node's state
  is another than the one shown before. A policy or reference change the
  operator makes sends none of these: `r` shows it. The node sends a
  notification while it still holds the store, so the read after one is often
  answered `store_busy`: either screen asks again every 100 ms, at most 20
  times in all, before it shows the refusal. Where the window has no room for
  all the selected key's facts, `pgup` and `pgdn` scroll them, and the rest of
  the screen stays. Lock, recovery and the session's end close the screens
  and a policy opened from one. `apadmin inspect` prints the same text.
- Destructive confirmations (`ViewDeleteConfirm`, `ViewRevokeClientConfirm`, `ViewLockConfirm`, `ViewDisplaceConfirm`)
- Policies (`ViewPolicies`, `ViewPolicyDocument`, `ViewPolicyApplyForm`,
  `ViewPolicyApplyReview`, `ViewPolicyEdit`, `ViewPolicyPresetPick`,
  `ViewPolicyPresetSource`, `ViewPolicyPresetName`, `ViewPolicyExportForm`)
- Settings panel (`ViewAdminPanel`)
- KeyType Library (`ViewTemplateLibrary`, install confirm/loading, `ViewLibraryTemplateDetails`)
- `ViewError`

See `internal/signerapp/signertui/model.go` for the authoritative enum values and the
one-line comments that document each screen's purpose.

### Cosigner Reference Manager

On signer nodes, `e` from the key list opens the public cosigner-reference
manager. Rows are alias-first and show a compact Witness Key ID; the details
screen shows the complete grouped ID, witness key type, public-key digest,
import time, and all aliases for the same authority. It deliberately does not
render the raw public-key hex. Imports reuse the full-ID enrollment review and
return to the manager when they were started there. Removing a reference is an
explicit alias-scoped mutation whose confirmation defaults to Cancel. Reference
files that are not valid references are listed after the references, each with
why. Choosing one that `remove_cosigner_reference` clears (`removable`) asks the
same confirmation and removes it by its `name`; choosing any other says to
delete the file.

From reference details, `Generate account` filters the signer-advertised key
types to those whose `cosigner_component_key_types` include the reference's
type. A sole compatible type proceeds directly
to its parameter view with the stable Witness Key ID selected; multiple types
use a dedicated filtered chooser. Canceling returns to the reference details
instead of losing the manager context.

The manager is role-gated and is not offered on cosigner nodes. It communicates
through the existing list/import/remove cosigner-reference admin messages, so
the signer remains responsible for authorization, lock-state enforcement,
store serialization, and audit emission.

On cosigner nodes, witness-key details and the successful witness-generation
screen offer `Export cosigner key`. The cosigner returns the public witness
envelope over the admin protocol, and the operator-side `apadmin` process
validates it, lays it out canonically, and either writes it to the chosen local
path or displays full JSON directly in the terminal. The file is the key and
nothing else; the result screen names the address clients should add, from
`endpoint.advertise_url` when it is configured, so the address is handed over
by the operator rather than carried in the file. `SHOW JSON` releases the terminal through Bubble Tea's execution lifecycle and writes
the complete original JSON for manual selection using terminal soft wrapping
and scrollback. Enter restores the export screen. No clipboard commands or OSC 52
sequences are emitted. File export or batch stdout also preserves the original
JSON bytes. Files are written on the machine running `apadmin`. Ordinary account keys do not expose
this action. The output path is directly editable and does not rename the
witness credential or add an authority claim to the public envelope. Imports
recognize the `.cos.json` suffix and may prefill an editable alias
from its sanitized filename stem.

The import form accepts the public witness document only; a file that carries
an endpoint block or any other field is refused before review. apadmin never
reads or writes client endpoint registries, client SSH identities, host trust,
aliases, or caches.

The manager exposes `p: Paste JSON` alongside `i: Import file`. The paste field
captures a complete bracketed terminal paste without interpreting its contents
as navigation keys, replacing the previous document. Input over 64 KiB clears
the buffer and reports an error. Backspace/Delete clears the field. The
document goes through the same parser and import review as a file. Returning
from review
preserves the paste for correction; canceling or completing import clears it.

Endpoint creation, enrollment requests, and live route discovery belong to apshell.
The reference details screen shows signer-owned metadata only.

TEAL exports save to the working directory of the apadmin process. Address-list
generation inputs require full account addresses; client aliases and sets are
resolved only by apshell.

### Admin Panel

The admin panel (Settings) opens from the key list with `s` and exposes live
signer settings and status:

- `user_auto_approve`; turning it on opens a confirmation (CANCEL / TURN ON,
  focus on CANCEL) that says what it does, in the words `apadmin settings
  set` shows, and sends nothing until it is answered; turning it off, or
  re-sending an off in effect but not saved, is sent at once. At 80x24 the
  effect and both buttons fit under a two-row status bar
- `lock_on_disconnect`
- `passphrase_timeout`
- Color theme
- `agent_changes`; switching to `direct` opens a confirmation that says
  what the switch delegates (every agent enrolled now or later; the node
  default and the keys it governs; assets added to the ASA set; cosigner
  references imported; a policy check an agent removes, or an external
  lookup it adds that sends transaction facts to a server it names, while a
  source token goes only where the operator set it for), then lists the
  enrolled agents and the keys following the node default, read when it
  opens, and sends nothing until both reads have answered. Each list shows
  as many as the window leaves room for under the effects and above the
  buttons, at least one, with the rest counted ("and N more"), a list's
  last member taking the row its count would. At 80x24 under a status bar
  of one row the effects, the buttons and at least one member of each list
  fit without scrolling; under a taller status bar the popup scrolls, and
  each opening starts at its title and effects
- `require_contained` and `require_cosigner`, on signer nodes
- Admin transport, node role, passphrase unlock method, and TEAL compile network
- A `Policy defaults` row that opens Policy Defaults
- SSH port, the node's SSH host key (`SSH host key`, its SHA-256
  fingerprint as apdeploy and apshell show it when they ask whether to trust
  the node; at 80x24 the row shows it whole), and connected-client count
- Build information

After a setting change, success or failure, the panel re-reads the settings,
so it shows the value in effect. A change in effect without a completed save
is not shown as an update failure. For the settings the signer reports
unsaved (`unsaved_settings`) the panel shows a warning under its title: for
one it names the setting and says it is in effect but not saved, so a
restart reverts it; for several it is one line naming them all, in key
order. The warning is drawn only from the signer's settings, so a new login
or a second apadmin shows it, and nothing but settings that no longer list
the setting clears it. It takes the title's margin line and is cut to the
panel's width, so the panel is never taller with it. The row of an unsaved
setting adds "(unsaved; Enter retries the save)": Enter on it re-sends the
value in effect, which the signer takes as a retry of the save, instead of
toggling it. To turn the setting back, retry until the save succeeds, then
toggle. While the panel is shown, the status line also carries the signer's
reason for the last `applied_not_saved` result, cut to the room the line
leaves so it stays one row, and left out when that room is under 30 columns
(too narrow to name the setting). When the result answers a retry of a
setting already unsaved, the line starts with the way out instead, "restart
apsigner for the saved value; <setting> still not saved: <reason>", so the
cut keeps it. A later successful update of the same
setting, a new authenticated session, and a settings re-read that no longer
lists the setting unsaved clear it.

Backup creation and managed restore open directly from the key list with `b`
and `r`.

### Policy Defaults View

`p` on the key list or Settings, and the Settings `Policy defaults` row, open
Policy Defaults, loaded with the `get_policy` admin message
(`internal/signerapp/signertui/policy_view.go`). It lists what keys start
from, the same on both node roles, under headings:

- the node default first (`Node default`),
- then the role's built-in presets (`policytext.Presets`, `Built-in
  presets`), each with its summary,
- then the node's own presets (`Node presets`, read with
  `list_policy_presets` beside the summary), each with its summary, or
  `does not decode` and why; a list the node refuses is named below the rows,
- then stored documents for keys the node does not hold (`Policies for keys
  not held`).

Held keys are not listed: a held key's own document is edited from Key
Details (below). Instead the key list marks each held key whose summary
status is `own` with `own policy`. It reads `get_policy` itself, under request
IDs of its own, whenever it reads the keys and after an apply; a read the
next listing supersedes is dropped, answer or failure, and a refused or failed
read marks no key. A summary Policy Defaults or Key Details reads marks the
keys too, and a lock, recovery or the session's end clears the marks and the
read in flight. Replies on the admin connection arrive in request order, so
the last accepted summary is the newest.

Below the list, the selected row shows its full status (`node default (governs
every key without its own policy)`, `policy, key not held`) and its document's
size, SHA-256, and applied time from the sidecar's diagnostic `signed_at`, or
a preset's summary in full, with a node preset's size and SHA-256. The
`policy_set_sha256` follows those details. Enter on a document fetches it
with `get_policy_document` and opens a read-only scrollable view of its exact
bytes; enter on a preset opens the same view on `policytext.PresetTemplate`
for the default key, without a daemon request, and on a node preset on its
document from `get_policy_preset`. Once the document is shown, `x` there
switches to `policyauthor.Explain` of it and back. Esc returns.

A policy document changes only through one check, review, and apply workflow
(`internal/signerapp/signertui/policy_apply.go`), which follows the same steps
as `apadmin policy apply FILE`. It has two sources for the candidate document:
`a` loads one policy file, and `e` opens the in-place editor described below.
Policy Defaults reads the summary and `get_policy_context` together, and
holds the composite snapshot only once the context names the summary's
`policy_set_sha256` (otherwise it reads both again); export and review wait
until it has one.
`x` exports the active policy instead
(`internal/signerapp/signertui/policy_export.go`): it fetches every document
the summary lists with `get_policy_document` against that snapshot, one at a
time, and writes them in a command outside the event loop through
`apadminapp.WritePolicyExport`, the writer `apadmin policy export --all`
uses. That writer checks the context against its own digests, then
(`policyexport.Write`) creates a new directory, or uses an empty one, and
writes each document's exact bytes as `default.json` or `<key>.json` (the key
checked as a policy selector) and the node's context as
`.appolicy/node.json` (`aplane.policy-node-context.v2`), files mode 0600 and
directories 0700. When the node is a cosigner, the export then reads the
whole `source_token_list`, a page at a time (`apadminapp.SourceTokenBindings`),
and the context file records, beside its digests, the sources every
selector with a token has one for and the binding each was set with, a key
without a document of its own included, for appolicy's missing-token
warning, which also warns of a token set for another destination. When the listing is refused
(a session without `policy.update`) or fails, the context file records none
and the export says so. No reply tells a client its actions, so the export
asks regardless, and a refused listing is audited as one authorization
denial; the product authorizer grants `policy.update` to every session that
can read a policy, so only another authorizer leads there. It writes
nothing unless every fetched document matches the digest the summary listed,
together they are the summary's `policy_set_sha256`, and with the context they make the snapshot, so an
apply that lands during the export is refused rather than written as a mix.
An in-progress marker in `.appolicy` is written first and removed only after
the documents and then the context are durable, so an export that stops part
way is refused by every reader.
For a loaded file:

1. A path prompt reads the file with the shared reader in
   `internal/signerapp/policyreview`. The read happens inside the event loop,
   so the path must be a regular file: a symlink, FIFO, or device is refused
   rather than opened. The file's `"key"` field selects the document:
   `default` or one key. The TUI refuses a file for a key the node does not
   hold, which the batch command only warns about; pre-staging a policy for a
   key that is not yet held stays a batch operation. The file's export is
   selected as the batch command selects it (`policyexport.Discover`): an
   unfinished or damaged export is refused here, and once the check returns,
   a file from an export the node has moved on from is refused before review
   (`policyexport.Selected.Compare` against the paired context).
2. `check_policy` validates the exact bytes. Errors are shown on the prompt
   and stop the load; warnings carry into the review.
3. `get_policy_document`, against the snapshot, fetches the document that governs the key now: the
   key's own, or the node default it follows, and `policyreview.DiffCandidate`
   produces the same effective tightened/loosened/changed diff the batch
   command prints, rendered in the context of the reviewed snapshot (checked
   against its digests) so ASA thresholds show display units beside base
   units, so a first document for a key is shown as a change from
   the default. A file that decodes equal to the governing document reports
   `Policy unchanged` and cannot be applied.
4. Only `y` confirms. `apply_policy` carries, as its concurrency base, the
   `policy_set_sha256` of the summary the review was built from (the one that
   decided in step 3 whether the key has a document of its own) and the
   composite snapshot paired with it. Both are captured when the check
   returns and are never replaced by a later summary, so the daemon rejects
   the apply if the active policy, ASA set or network mapping changed after
   the review was built. On success the list reloads and
   shows the new generation ID; on failure the review shows the daemon's error
   and must be left and restarted. A `commit_uncertain` result opens the
   Store Recovery screen with the daemon's error. The daemon enters recovery,
   and pushes the `status` that ends the policy workflow and its pending
   apply, before it answers; an uncertain answer that matches no apply in
   flight is therefore still taken as this one's, and names the cause.

Request IDs tie each response to the pending step. An untyped failure such as
an authorization denial releases the pending step only when its request ID
names that step; an error for another request, such as a background key-list
refresh, leaves the step waiting for its own response. A request that cannot
be sent fails its own step the same way. `diff` without applying, `remove`, multi-file applies, and stdin
remain `apadmin policy` verbs; `apadmin policy rescue` covers a stopped daemon.
The `apadmin policy` verbs (`status`, `export`, `check`, `diff`, `apply`,
`remove`, `template`) cover the full surface. The editor adds no RPC: the TUI
uses the same `get_policy`, `get_policy_context`, `get_policy_document`,
`check_policy`, and `apply_policy` messages as the verbs.

#### Policy Editor

`e` on the node default, or on a stored document's view, opens `ViewPolicyEdit`
(`internal/signerapp/signertui/policy_edit.go`) on one document. The editor is
only another source for the workflow above: `s` or `ctrl+s` sends the
document through steps 2 to 4, and nothing is stored before the confirmed
apply.

`p` on Key Details opens the edit for that key (`openKeyPolicyEdit`): the
editor's loading screen waits for the summary, the context that confirms it
(or fails to be read), and the node's preset list (answered or failed), then
opens the key's policy as `e` opens the default. Every way out of the edit, an apply included, returns to Key
Details, which reads the key's source tokens again after an apply. A preset's
view has no `e`: a preset is only starting text. The lock, recovery and the
session's end clear the policy workflow, from Key Details or Policy Defaults,
so no reply still in flight opens a policy screen over theirs.

It has two views of the document, and `ctrl+g` switches between them:

- **The form** (`internal/signerapp/policyauthor/authortui`), where the editor
  opens whenever the document is JSON: an outline beside the selected
  section's fields, with Explain, Try, and undo. It edits the document
  through a `policyauthor.Session` over `policyauthor.NewInMemory`, checked
  against `policyauthor.LiveNodeContext`, the node's networks and ASA set from
  the `get_policy_context` answer Policy Defaults loaded (the built-in
  tables until it arrives). It writes nothing, and reads only the answer
  files a try names; keys it does not own come back to the TUI as an
  `Action` (submit, close, the JSON view),
  and `/format`, `/role`, and `/key` are read-only. `appolicy` has no editor;
  `test/arch/appolicy_boundary_test.go` keeps `policyauthor` and `authortui`
  off the store and the admin protocol, so the TUI, not the editor, talks to
  the node.
- **The JSON view**, a `bubbles/textarea` holding the document's JSON. A
  document that is not JSON opens there. `ctrl+g` takes it back to the form
  as one edit (`Session.ReplaceDraft`), unless it does not parse, is not an
  object, or changes `"key"` or `"role"`; then it stays, with the reason.

- **What it opens on.** The default row and a key with `own policy` open on
  that document, fetched with `get_policy_document`. A single-line document is
  indented for editing; whitespace does not change what a policy allows, so an
  unedited reformat still reports `Policy unchanged`. A key on `default` opens
  on the node's current default, fetched the same way and rendered by
  `policytext.Template` with the key filled in under a header comment; the
  editor marks it `No policy of its own yet`. Applying it unedited gives the key a
  document of its own that does what the default did, so a key's policy always
  starts from exactly what it was already doing; on a cosigner node that is
  the deny-all default. A key the node does not hold cannot be edited.
- **Presets.** On either role, `e` on the default or `p` on a held key's
  Key Details first opens a starting-text picker (`ViewPolicyPresetPick`,
  `policy_preset.go`) listing the role's presets, each with its one-line
  summary, then the node's presets that still decode, or, when their list
  failed, the node's error under the title. Its first choice is the path
  above; a built-in choice opens the editor on
  `policytext.PresetTemplate` for that key, without a daemon request, and a
  node preset on `policytext.NodePresetTemplate` of its document from
  `get_policy_preset`. For a key with `own policy` that is a
  reset: the review diffs the preset against the key's own document, and
  applying replaces it. See [ARCH_POLICY.md](ARCH_POLICY.md#admin-surface).
- **Comments.** The JSON view's text may carry `//` and `/* */` comments
  outside strings. Entering the form removes them, and says so;
  `policyreview.DocumentFromText` removes them before the check, so the
  daemon receives and stores strict JSON; the review's "stores the edited
  text exactly" is the text without its comments.
- **Local checks before the daemon's.** A JSON syntax error is reported with
  its line and column without a request; comments are blanked in place for
  that check so the position is the one in the text shown. The `"key"`
  field must stay the document being edited (`default` or the key); setting
  another key's policy is a file load. The node must hold the key, as for
  file loads.
- **The text is never lost to an error.** A rejected check keeps the editor
  open with the daemon's problems, kept with their JSON pointers until the
  next check: the form marks them at their fields, and the JSON view lists
  them under the text. Leaving the review, declined or failed, returns to the
  view the check was sent from with the document intact; after a failed apply
  the policy summary is reloaded so the next attempt names the current policy
  set. Esc on a changed document asks once before discarding; a document is
  changed when its canonical form differs from the one opened.
- **No check against a reloading summary.** `ctrl+s` is refused while the
  summary is reloading. Together with the captured concurrency base in step 4,
  this keeps a review from being built on one policy state and applied against
  another.
- **Nothing is silently shortened.** The text area drops inserted lines past
  10,000 without notice. The JSON view is opened only if it holds all of the
  document (compared as JSON, since the component normalizes whitespace):
  the form keeps a longer document, and one that is not JSON and does not
  fit is refused in favor of export, edit, and load. A paste that is cut
  off at that limit is reported; the check counts the line breaks the text
  adds (each carriage return and newline, as the component does), so an edit
  that removes a line, such as a backspace joining two, is not reported.
- **Keys.** In the form, every key goes to the editor; `s`, `ctrl+s`,
  `ctrl+g`, `J`, `q`, and `esc` at the outline come back as its actions. In
  the JSON view every key except `ctrl+s`, `ctrl+g`, and `esc` goes to the
  text area, so the list's single-letter shortcuts are inert while editing. Paste is the
  terminal's own paste, which arrives as key input. The component's `ctrl+v`
  binding is disabled: it would read the machine's clipboard through an
  external helper program and return a message the view does not receive.

#### Node Presets

The editor also edits a node preset (`policy_node_presets.go`), saving it
with `save_policy_preset` instead of the check, review, and apply workflow: a
preset is not the node's policy, so there is nothing to review against. Its
document is a node default, so its `"key"` stays `default`, and the form's
`s` says `Save`.

- **Edit.** `e` on a `Node presets` row, or on its document's view, opens
  the editor on the preset's document from `get_policy_preset`, indented. A
  save names that document's digest as `expected_sha256`, so a change made
  since it was read is refused (`policy_preset_changed`), not replaced.
- **New.** `n` opens `ViewPolicyPresetSource`, listing the node default, the
  built-in presets, the node's presets, and every stored key's own policy,
  with the selected row's chosen. The editor opens on
  `policytext.NodePresetDraft` of that document under a header naming it; a
  key's policy takes the key `default`. A built-in preset needs no daemon
  request; the others are read with `get_policy_document` or
  `get_policy_preset`. `s` opens `ViewPolicyPresetName`, which checks the
  name as the node does (`policypresets.ValidateName`, the built-in names of
  both roles, the listed presets) before it saves. A name the node refuses
  returns there; keys wait while the save is in flight.
- **Answers.** A save returns to Policy Defaults with its generation and
  how many warnings the node found, and reads the list again. A document
  that is not a valid default returns to the editor with the node's errors
  and warnings at their fields. A save or delete that may have committed
  (`commit_uncertain`) opens the Store Recovery screen with the node's error,
  whether it arrives before the daemon's pushed recovery `status` or, as the
  daemon sends them, after it, as for an apply.
- **Delete.** `d` on a `Node presets` row asks on the status line; only `y`
  sends `delete_policy_preset` with the listed digest. Policy Defaults then
  reads the list again, keeping the selection on its row; after a save it
  selects the preset saved.

The TUI has no `clear`: a presets file that no longer authenticates fails
the list, which names the error, and `apadmin policy preset clear` repairs
it.

### Local Activity And Idle Locking

`apadmin` treats only Bubble Tea `tea.KeyMsg` input as local user activity.
Window resizes, timers, IPC responses, server notifications, and background
polling do not count. The TUI does not report local activity to the signer;
keyboard activity only re-arms apadmin's own local idle-disconnect timer.

The signer remains authoritative for lock state and term-key zeroing. After
`apadmin` learns the effective passphrase timeout from admin settings, it
arms a local idle timer from the latest local activity baseline. If the UI is
still idle when that timer fires, it disconnects the admin session. Any signer
lock that follows that disconnect is decided by the signer-owned
`lock_on_disconnect` setting. Manual lock actions are separate explicit
`lock_identity` requests. After a local idle disconnect, `apadmin` returns to
the authentication view in the disconnected state, shows why, and reconnects
only when the operator presses `c`. It does not reconnect automatically: a
fresh connection would sit at the login screen holding the signer's single
pre-auth slot and lock out every other admin client. Only a connection that
dropped without the signer ending it (a signer restart) reconnects on its
own: `apadmin` retries from one second, doubling up to thirty, until a dial
succeeds or the operator disconnects, and a failed dial leaves the dropped
session's retry running.
Disconnect, reconnect, reauthentication, and server lock notifications clear
pending activity and idle state. Every end of an admin session (disconnect,
reconnect, reauthentication, local idle disconnect, or displacement by another
apadmin) also zeroes the restore passphrase and drops cosigner workflow state,
pending approvals, and a pending manual lock. Every path into the unlocked
state (signer status, unlock, or a completed recovery reconcile) loads the same
keys, key types, cosigner references, and settings.

### Lost Notifications

An admin client buffers up to 64 notifications. If it can't keep up, the
transport drops the excess and counts it, and an approval request can be among
what was dropped. The TUI totals these losses across reconnects, independently
of any log level, and shows the total in its status bar for the rest of the
session. `apapprover` prints a warning when the count rises. The total is
carried on a signal separate from the lifecycle events, which drive reconnect
and must not compete with it for buffer space.

### Error Handling

Errors surface in `ViewError` or inline in the active screen's status area,
allowing retry. The TUI never panics on IPC errors; it transitions back to a
recoverable view.

### Key Files

| File | Purpose |
|------|---------|
| `internal/signerapp/signertui/model.go` | `Model`, `ViewState`, initialization |
| `internal/signerapp/signertui/update.go` | Top-level Update dispatch |
| `internal/signerapp/signertui/view.go` | Top-level View dispatch |
| `internal/signerapp/signertui/activity.go` | Local keystroke activity tracking and idle-disconnect timers |
| `internal/signerapp/signertui/ipc_client.go` | IPC connection to the signer |
| `internal/signerapp/signertui/connector.go` | Local Unix socket admin connector |
| `internal/signerapp/signertui/update_*.go`, `view_*.go` | Per-view handlers and renderers |

## Related Documentation

- [ARCH_SHELL.md](ARCH_SHELL.md#repl-surface) — `apshell` REPL (separate UI surface)
- [ARCH_SHELL.md](ARCH_SHELL.md#mcp-surface) — `apshell` MCP server (separate UI surface)
- [ARCH_SECURITY.md](ARCH_SECURITY.md) — Admin protocol authentication
- [ARCH_SECURITY.md](ARCH_SECURITY.md#authorization) — Signer authorization model

Rotating backup preview rows may include `stage_hint` and `stage_hint_round`.
These are sealed recovery candidates, not observed live stages. The TUI labels
them as hints. Restoring them does not establish readiness; use `rotate status`
to follow stage discovery and successor preparation. Cache-only persistence
failures are logged without changing the credential restore commit outcome.
