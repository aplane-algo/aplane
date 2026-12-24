// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"net/http"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// refusal is what a write a node did not carry out comes to, in a run that
// reads every node again after each round of writes. What the node then shows
// decides first: a write it carried out after all, or that nothing needs any
// more, is not refused. status and code are for an operation the next reading
// still finds undone.
type refusal struct {
	status OpStatus
	code   OpCode
	// retry: the write may be made once more in the run, after that reading.
	retry bool
	// stop: the node takes no other write in this round, nor, once the
	// refusal stands, in the run.
	stop bool
}

// refusals maps every error code of the node's API, since a code alone says
// what a refusal is: its message is text for a person. The last group answers
// only requests to sign or to delete a key, which this package never makes.
var refusals = map[string]refusal{
	signerapi.ErrCodeBadRequest: {status: StatusBlocked, code: CodeNodeRefused},
	signerapi.ErrCodeForbidden:  {status: StatusBlocked, code: CodeNodeRefused},
	signerapi.ErrCodeNotFound:   {status: StatusBlocked, code: CodeNodeRefused},
	// The reading names the key with the label, or the reference with the
	// name.
	signerapi.ErrCodeLabelInUse:     {status: StatusBlocked, code: CodeNodeRefused},
	signerapi.ErrCodeReferenceInUse: {status: StatusBlocked, code: CodeNodeRefused},
	signerapi.ErrCodePolicyInvalid:  {status: StatusBlocked, code: CodePolicyInvalid},
	signerapi.ErrCodeChangeConflict: {status: StatusBlocked, code: CodeChangeConflict},
	// A change that could not be withdrawn, having ended or being applied:
	// the reading shows which.
	signerapi.ErrCodeChangeNotPending: {status: StatusBlocked, code: CodeNodeUnsettled},

	// The node moved on since it was read. Nothing was written.
	signerapi.ErrCodePolicySnapshotChanged: {status: StatusBlocked, code: CodeNodeUnsettled, retry: true},
	signerapi.ErrCodeNoChange:              {status: StatusBlocked, code: CodeNodeUnsettled, retry: true},
	signerapi.ErrCodeAssetInSet:            {status: StatusBlocked, code: CodeNodeUnsettled, retry: true},

	signerapi.ErrCodeRateLimited:     {status: StatusWaiting, code: CodeRateLimited, stop: true},
	signerapi.ErrCodeChangeQueueFull: {status: StatusWaiting, code: CodeQueueFull, stop: true},
	// A filing answered so may stand, not yet durable. It may also be this
	// write alone the node cannot take, an asset its algod cannot read, so
	// the others go on.
	signerapi.ErrCodeUnavailable: {status: StatusBlocked, code: CodeNodeUnavailable, retry: true},
	// A key generated may stand, not yet listed.
	signerapi.ErrCodeCacheRefresh: {status: StatusBlocked, code: CodeNodeUnhealthy, stop: true},
	signerapi.ErrCodeInternal:     {status: StatusBlocked, code: CodeNodeUnhealthy, stop: true},
	signerapi.ErrCodeLocked:       {status: StatusBlocked, code: CodeNodeLocked, stop: true},
	signerapi.ErrCodeUnauthorized: {status: StatusBlocked, code: CodeKeyRevoked, stop: true},
	// The operator turned it off since the node was read, which ended this
	// client's pending changes there too.
	signerapi.ErrCodeDeployNotAllowed: {status: StatusBlocked, code: CodeDeployNotAllowed, stop: true},

	signerapi.ErrCodeCosignerRequired:         unexpectedRefusal,
	signerapi.ErrCodeRekeyTargetNotListed:     unexpectedRefusal,
	signerapi.ErrCodeRekeyTargetNotValid:      unexpectedRefusal,
	signerapi.ErrCodeRotatingSigningRequired:  unexpectedRefusal,
	signerapi.ErrCodeRotatingStageUnproven:    unexpectedRefusal,
	signerapi.ErrCodeRotatingStageChanged:     unexpectedRefusal,
	signerapi.ErrCodeRotatingWindowNotCurrent: unexpectedRefusal,
	signerapi.ErrCodeKeyDeleteRefused:         unexpectedRefusal,
	signerapi.ErrCodeDeletedArchiveFull:       unexpectedRefusal,
}

var (
	// unexpectedRefusal is an answer that is not known here, a newer
	// node's code among them.
	unexpectedRefusal = refusal{status: StatusBlocked, code: CodeNodeRefused, stop: true}
	// lostReply is a write with no answer: the node may have carried it out.
	// Making it again is safe: a node generates one key under a label, and
	// answers a request ID it knows with the change it filed.
	lostReply = refusal{status: StatusBlocked, code: CodeNodeUnavailable, retry: true, stop: true}
)

// refusalOf classifies the error of a write, by the node's code for it, never
// its message. uncertain reports that the node may have carried the write
// out: it did not answer, or failed while it acted.
func refusalOf(err error) (r refusal, uncertain bool) {
	var status *signerclient.HTTPStatusError
	if !errors.As(err, &status) {
		return lostReply, true
	}
	r, known := refusals[status.Code]
	if !known {
		r = unexpectedRefusal
	}
	return r, status.StatusCode >= http.StatusInternalServerError
}
