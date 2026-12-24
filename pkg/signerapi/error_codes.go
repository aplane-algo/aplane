// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

// Machine-readable error codes carried in ErrorResponse.Code.
//
// These values are a stable wire contract: clients and SDKs branch on them
// instead of matching error message text. New codes may be added; existing
// values must not change meaning. An empty code means the failure had no
// specific classification.
const (
	// ErrCodeBadRequest covers malformed or invalid request input.
	ErrCodeBadRequest = "bad_request"
	// ErrCodeUnauthorized covers missing or invalid authentication.
	ErrCodeUnauthorized = "unauthorized"
	// ErrCodeForbidden covers authenticated requests the signer refuses,
	// including policy rejections and role/identity restrictions.
	ErrCodeForbidden = "forbidden"
	// ErrCodeLocked indicates the signer keystore is locked.
	ErrCodeLocked = "locked"
	// ErrCodeNotFound covers unknown keys or resources.
	ErrCodeNotFound = "not_found"
	// ErrCodeUnavailable covers temporary inability to serve the request.
	ErrCodeUnavailable = "unavailable"
	// ErrCodeCacheRefresh indicates the operation mutated the store but the
	// signer key cache failed to refresh afterward.
	ErrCodeCacheRefresh = "cache_refresh"
	// ErrCodeInternal covers unexpected server-side failures.
	ErrCodeInternal = "internal"
	// ErrCodeCosignerRequired directs a cosigned account's transactions to the
	// component and assembly flow.
	ErrCodeCosignerRequired = "cosigner_required"
	// ErrCodeRekeyTargetNotListed refuses a rekey on an account whose
	// rekey-to list does not hold the target: under "only these", every other
	// rekey is refused, so the signer says so before anything reaches the chain.
	ErrCodeRekeyTargetNotListed = "rekey_target_not_listed"
	// ErrCodeRotatingSigningRequired directs rotating accounts to the rotating
	// prepare and sign flow.
	ErrCodeRotatingSigningRequired = "rotating_signing_required"
	// ErrCodeRotatingStageUnproven reports that the signer has not yet found
	// the rotating account's live stage; its background scan continues and a
	// retry usually succeeds.
	ErrCodeRotatingStageUnproven = "rotating_stage_unproven"
	// ErrCodeRotatingStageChanged reports that the account's authorizer moved
	// between preparing and signing; no signature was released and the client
	// should rebuild the transaction and prepare again.
	ErrCodeRotatingStageChanged = "rotating_stage_changed"
	// ErrCodeRotatingWindowNotCurrent reports that the rotating spend's
	// validity window is not acceptable at the round the signer read: its
	// first valid round is too far ahead, or too few rounds remain before its
	// last valid round. This attempt released no signature; the client may
	// rebuild the validity rounds and prepare again.
	ErrCodeRotatingWindowNotCurrent = "rotating_window_not_current"
	// ErrCodeRekeyTargetNotValid refuses a request in which a transaction at
	// any position of the group, whether the signer signs it or not, rekeys an
	// account to an address the signer holds an aplane key for that records it
	// is not a valid rekey target, a held rotating account included. It is a
	// signer check under every rekeys policy setting; nothing was signed.
	ErrCodeRekeyTargetNotValid = "rekey_target_not_valid"

	// ErrCodeLabelInUse refuses a generation whose label another aplane key
	// on the node holds. A generation whose reply was lost may hold it: read
	// /keys before choosing another.
	ErrCodeLabelInUse = "label_in_use"

	// ErrCodeKeyDeleteRefused refuses a client's deletion of a key it did not
	// generate over the same SSH connection, or that has a policy or source
	// tokens of its own since. The message says which; an operator can delete
	// the key.
	ErrCodeKeyDeleteRefused = "key_delete_refused"

	// ErrCodeDeletedArchiveFull refuses a client's deletion the signer's
	// deleted archive has no room for, beside the part kept for the operator.
	// Nothing was deleted; it can succeed once an operator prunes the archive.
	ErrCodeDeletedArchiveFull = "deleted_archive_full"

	// ErrCodeDeployNotAllowed refuses a request to a deployment route from a
	// client key the operator has not allowed to deploy on this node. The
	// message names the key; the operator allows it in apadmin.
	ErrCodeDeployNotAllowed = "deploy_not_allowed"

	// ErrCodePolicySnapshotChanged refuses a policy read that named a
	// snapshot the node has moved on from: its policy, ASA set or network
	// mapping changed. Read the context again.
	ErrCodePolicySnapshotChanged = "policy_snapshot_changed"

	// ErrCodeAssetInSet refuses a lookup of an asset the node's ASA set
	// already has, built in or added: there is nothing to add.
	ErrCodeAssetInSet = "asset_in_set"

	// ErrCodeRateLimited refuses a request over the caller's budget for
	// that operation. Retry later.
	ErrCodeRateLimited = "rate_limited"

	// ErrCodePolicyInvalid refuses a change whose policy documents the node
	// would not accept; the message names the problems.
	ErrCodePolicyInvalid = "policy_invalid"

	// ErrCodeNoChange refuses a change that leaves the node's policy as it
	// is.
	ErrCodeNoChange = "no_change"

	// ErrCodeChangeConflict refuses a filing whose request ID was used for
	// other content, or that names a key one of the client's pending changes
	// names: withdraw that one first.
	ErrCodeChangeConflict = "change_conflict"

	// ErrCodeChangeQueueFull refuses a filing over the client's or the
	// node's limit of open changes. Retry after some are reviewed.
	ErrCodeChangeQueueFull = "change_queue_full"

	// ErrCodeChangeNotPending refuses the withdrawal of a change that is no
	// longer pending.
	ErrCodeChangeNotPending = "change_not_pending"

	// ErrCodeReferenceInUse refuses a reference change whose name the node
	// already uses, for another key or for an entry that is not a valid
	// reference.
	ErrCodeReferenceInUse = "reference_in_use"
)
