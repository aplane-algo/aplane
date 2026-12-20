// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package svcerr is the single kinded service-error model for signer-side
// application services. Kinds map one-to-one onto the stable wire codes in
// pkg/signerapi and onto HTTP status at the adapter edge, so error message
// wording never needs to carry machine meaning. KindInvalidPassphrase,
// KindRecoveryBlocked and KindSourceTokenNotSet are admin-only and carry IPC
// codes.
package svcerr

import (
	"net/http"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Kind classifies a service error. The string value is the wire code.
type Kind string

const (
	KindBadRequest               Kind = signerapi.ErrCodeBadRequest
	KindUnauthorized             Kind = signerapi.ErrCodeUnauthorized
	KindForbidden                Kind = signerapi.ErrCodeForbidden
	KindLocked                   Kind = signerapi.ErrCodeLocked
	KindNotFound                 Kind = signerapi.ErrCodeNotFound
	KindUnavailable              Kind = signerapi.ErrCodeUnavailable
	KindCacheRefresh             Kind = signerapi.ErrCodeCacheRefresh
	KindInternal                 Kind = signerapi.ErrCodeInternal
	KindCosignerRequired         Kind = signerapi.ErrCodeCosignerRequired
	KindRekeyTargetNotListed     Kind = signerapi.ErrCodeRekeyTargetNotListed
	KindRotatingSigningRequired  Kind = signerapi.ErrCodeRotatingSigningRequired
	KindRotatingStageUnproven    Kind = signerapi.ErrCodeRotatingStageUnproven
	KindRotatingStageChanged     Kind = signerapi.ErrCodeRotatingStageChanged
	KindRotatingWindowNotCurrent Kind = signerapi.ErrCodeRotatingWindowNotCurrent
	KindRekeyTargetNotValid      Kind = signerapi.ErrCodeRekeyTargetNotValid
	KindLabelInUse               Kind = signerapi.ErrCodeLabelInUse
	KindPolicySnapshotChanged    Kind = signerapi.ErrCodePolicySnapshotChanged
	KindAssetInSet               Kind = signerapi.ErrCodeAssetInSet
	KindRateLimited              Kind = signerapi.ErrCodeRateLimited
	KindPolicyInvalid            Kind = signerapi.ErrCodePolicyInvalid
	KindNoChange                 Kind = signerapi.ErrCodeNoChange
	KindChangeConflict           Kind = signerapi.ErrCodeChangeConflict
	KindChangeQueueFull          Kind = signerapi.ErrCodeChangeQueueFull
	KindChangeNotPending         Kind = signerapi.ErrCodeChangeNotPending
	KindReferenceInUse           Kind = signerapi.ErrCodeReferenceInUse
	KindAgentChangesChanged      Kind = signerapi.ErrCodeAgentChangesChanged
	KindKeyDeleteRefused         Kind = signerapi.ErrCodeKeyDeleteRefused
	KindDeletedArchiveFull       Kind = signerapi.ErrCodeDeletedArchiveFull

	// KindInvalidPassphrase is admin-only: no HTTP route takes a passphrase,
	// so it has no HTTP code or status, and its value is the IPC code.
	KindInvalidPassphrase Kind = protocol.ErrCodeInvalidPassphrase
	// KindRecoveryBlocked is admin-only: a key change was written and the
	// reload after it entered recovery. Its value is the IPC code; the REST
	// adapter answers it as KindCacheRefresh, the HTTP API's code for a
	// change written whose key cache did not refresh.
	KindRecoveryBlocked Kind = protocol.ResultCodeRecoveryBlocked
	// KindSourceTokenNotSet is admin-only: a source with no token, which is
	// not a missing key. Its value is the IPC code.
	KindSourceTokenNotSet Kind = protocol.ErrCodeSourceTokenNotSet
	// KindSourceTokenDestinationChanged is admin-only: a token set whose
	// confirmed destination the selector's document no longer sends the
	// source's token to. Its value is the IPC code.
	KindSourceTokenDestinationChanged Kind = protocol.ErrCodeSourceTokenDestinationChanged
	// KindSourceTokenFileFull is admin-only: a token set the selector's
	// token file has no room for. Its value is the IPC code.
	KindSourceTokenFileFull Kind = protocol.ErrCodeSourceTokenFileFull
)

// HTTPStatus maps a kind to its HTTP status. Unknown kinds map to 500.
func (k Kind) HTTPStatus() int {
	switch k {
	case KindBadRequest, KindCosignerRequired, KindRekeyTargetNotListed, KindRotatingSigningRequired:
		return http.StatusBadRequest
	case KindRotatingStageUnproven, KindRotatingStageChanged, KindRotatingWindowNotCurrent, KindLabelInUse,
		KindPolicySnapshotChanged, KindAssetInSet, KindNoChange, KindChangeConflict, KindChangeNotPending,
		KindReferenceInUse, KindAgentChangesChanged, KindDeletedArchiveFull:
		return http.StatusConflict
	case KindPolicyInvalid:
		return http.StatusUnprocessableEntity
	case KindRateLimited, KindChangeQueueFull:
		return http.StatusTooManyRequests
	case KindUnauthorized:
		return http.StatusUnauthorized
	case KindForbidden, KindLocked, KindRekeyTargetNotValid, KindKeyDeleteRefused:
		return http.StatusForbidden
	case KindNotFound:
		return http.StatusNotFound
	case KindUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// IPCCode maps a kind to its admin protocol code. An admin service's NotFound
// is a missing key. Kinds with no admin code of their own map to
// internal_error, Unavailable among them: its message says what to retry.
func (k Kind) IPCCode() string {
	switch k {
	case KindBadRequest:
		return protocol.ErrCodeInvalidRequest
	case KindInvalidPassphrase:
		return protocol.ErrCodeInvalidPassphrase
	case KindLocked:
		return protocol.ErrCodeSignerLocked
	case KindForbidden:
		// A node role that refuses the operation. authorization_denied is the
		// session's identity being denied, with an audit entry of its own; a
		// role refusal answers as the admin services' others do.
		return protocol.ErrCodeInvalidRequest
	case KindRecoveryBlocked:
		return protocol.ResultCodeRecoveryBlocked
	case KindNotFound:
		return protocol.ErrCodeKeyNotFound
	case KindSourceTokenNotSet:
		return protocol.ErrCodeSourceTokenNotSet
	case KindSourceTokenDestinationChanged:
		return protocol.ErrCodeSourceTokenDestinationChanged
	case KindSourceTokenFileFull:
		return protocol.ErrCodeSourceTokenFileFull
	case KindLabelInUse:
		return protocol.ErrCodeLabelInUse
	default:
		return protocol.ErrCodeInternal
	}
}

// Error is a kinded service error.
type Error struct {
	Kind    Kind
	Message string
	// RefusedPosition, when set, is the zero-based group position of the
	// transaction the error names, where the audit log records a refusal,
	// whatever the position's kind, including one the signer does not sign.
	// It never reaches the wire: Message names the position for people.
	RefusedPosition *int
	// PolicyRuleID, when set, is the first matched policy rule on a policy
	// rejection, for SIGN_REJECTED audit records. It never reaches the wire.
	PolicyRuleID string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// HTTPStatus returns the HTTP status for the error's kind.
func (e *Error) HTTPStatus() int {
	if e == nil {
		return 0
	}
	return e.Kind.HTTPStatus()
}

// Code returns the stable wire code for the error's kind.
func (e *Error) Code() string {
	if e == nil {
		return ""
	}
	return string(e.Kind)
}
