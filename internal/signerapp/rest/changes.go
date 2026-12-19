// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// maxInvalidProblems bounds the problems an invalid filing's message names.
const maxInvalidProblems = 8

// FileChange answers POST /changes: the agent's proposal, filed for the
// operator's review, or under agent_changes direct applied at once. It
// returns the HTTP status: 201 for a change the queue now holds, whatever
// its state (pending; under direct applied, failed, or applying until its
// outcome is recorded), 200 for a request ID that returned the change it
// filed before. Every filing that passes its request checks counts against
// the agent's change-write budget, one the node then refuses included; an
// asset filing, which may read the network, counts one against its
// chain-read budget as well. A direct change that mints a generation
// counts against the direct-change budget too, charged under the store
// mutation lock by the hold that decides it (directCharger), so only a
// change that hold judges and files to apply at once counts. A reference
// filing needs a signer node, as account signing does; a node's role never
// changes, so this is the only place it is checked.
func (s Service) FileChange(ctx context.Context, ir *productruntime.Runtime, req signerapi.FileChangeRequest) (*signerapi.ChangeResponse, int, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, 0, err
	}
	if err := req.Validate(); err != nil {
		return nil, 0, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: err.Error()}
	}
	if req.Kind == signerapi.ChangeKindReference {
		if err := requireAccountSigningRole(ir, "cosigner reference proposals"); err != nil {
			return nil, 0, err
		}
	}
	if err := s.chargeChangeWrite(ctx); err != nil {
		return nil, 0, err
	}
	filing := adminproto.FileChangeRequest{RequestID: req.RequestID, Kind: req.Kind}
	switch req.Kind {
	case signerapi.ChangeKindAsset:
		if err := s.chargeChainReads(ctx, 1); err != nil {
			return nil, 0, err
		}
		filing.Asset = adminproto.LookupASARequest{Network: req.Asset.Network, AssetID: req.Asset.AssetID}
	case signerapi.ChangeKindReference:
		// The envelope goes to the node as the operator's import takes it,
		// and is parsed there as that import parses it.
		envelope, err := json.Marshal(req.Reference.Envelope)
		if err != nil {
			return nil, 0, &svcerr.Error{Kind: svcerr.KindInternal, Message: "change request failed"}
		}
		filing.Reference = adminproto.ImportCosignerReferenceRequest{Name: req.Reference.Name, EnvelopeJSON: string(envelope)}
	default:
		filing.BasePolicySetSHA256, filing.BaseSnapshotSHA256 = req.Policies.BasePolicySetSHA256, req.Policies.BaseSnapshotSHA256
		for _, doc := range req.Policies.Documents {
			filing.Documents = append(filing.Documents, adminproto.PolicyDocument{Key: doc.Selector, Document: doc.Document})
		}
	}
	result := s.Deps.Policy.FileChange(ctx, filing, s.directCharger(ctx))
	if !result.Success {
		return nil, 0, changeError(result.Code, result.Error, result.Problems)
	}
	status := http.StatusCreated
	if result.Replayed {
		status = http.StatusOK
	}
	return &signerapi.ChangeResponse{Change: wireChange(result.Change, nil), Replayed: result.Replayed}, status, nil
}

// ListChanges answers GET /changes: a page of the agent's changes, newest
// first.
func (s Service) ListChanges(ctx context.Context, ir *productruntime.Runtime, cursor, limit string) (*signerapi.ChangeListResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	req := adminproto.ListChangesRequest{Cursor: cursor}
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n <= 0 {
			return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: "limit must be a positive number"}
		}
		req.Limit = n
	}
	result := s.Deps.Policy.ListOwnChanges(ctx, req)
	if !result.Success {
		return nil, changeError(result.Code, result.Error, nil)
	}
	response := &signerapi.ChangeListResponse{Changes: make([]signerapi.Change, 0, len(result.Changes)), NextCursor: result.NextCursor}
	for _, change := range result.Changes {
		response.Changes = append(response.Changes, wireChange(change, nil))
	}
	return response, nil
}

// GetChange answers GET /changes/{id}: one of the agent's changes, with
// its content while it is open.
func (s Service) GetChange(ctx context.Context, ir *productruntime.Runtime, id string) (*signerapi.ChangeResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	result := s.Deps.Policy.GetOwnChange(ctx, id)
	if !result.Success {
		return nil, changeError(result.Code, result.Error, nil)
	}
	change := wireChange(result.Change, result.Documents)
	if change.Asset != nil && result.Observation != nil {
		observation := wireAssetObservation(*result.Observation)
		change.Asset.ObservedAt, change.Asset.Observation = result.ObservedAt.UTC().Truncate(time.Second), &observation
	}
	if change.Reference != nil {
		change.Reference.PublicKeyHex = result.ReferencePublicKeyHex
	}
	return &signerapi.ChangeResponse{Change: change}, nil
}

// WithdrawChange answers DELETE /changes/{id}: the agent ends one of its
// pending changes, and gets its receipt. It counts against the agent's
// change-write budget.
func (s Service) WithdrawChange(ctx context.Context, ir *productruntime.Runtime, id string) (*signerapi.ChangeResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	if err := s.chargeChangeWrite(ctx); err != nil {
		return nil, err
	}
	result := s.Deps.Policy.WithdrawChange(ctx, id)
	if !result.Success {
		return nil, changeError(result.Code, result.Error, nil)
	}
	return &signerapi.ChangeResponse{Change: wireChange(result.Change, nil)}, nil
}

// chargeChangeWrite counts one change write against the caller's budget.
// A request without an identity is left to the admin service, which
// refuses it.
func (s Service) chargeChangeWrite(ctx context.Context) *svcerr.Error {
	identity := auth.IdentityFromContext(ctx)
	if identity != nil && !s.Deps.Budgets.AllowChangeWrite(identity.ID) {
		return &svcerr.Error{Kind: svcerr.KindRateLimited, Message: "too many change filings or withdrawals; try again in a minute"}
	}
	return nil
}

// directCharger counts one direct change that mints a generation against
// the caller's budget of them, when the filing calls it, and takes it back
// when the filing's refund does. A request without an identity gets none: a
// layered guard, as the admin service refuses such a request before it
// would charge anything.
func (s Service) directCharger(ctx context.Context) adminproto.DirectChangeCharger {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return nil
	}
	return func() (func(), error) { return s.Deps.Budgets.ChargeDirectChange(identity.ID) }
}

// chargeChainReads counts n reads of the node's algod against the caller's
// budget, as chargeChangeWrite does a change write.
func (s Service) chargeChainReads(ctx context.Context, n int) *svcerr.Error {
	identity := auth.IdentityFromContext(ctx)
	if identity != nil && !s.Deps.Budgets.AllowChainReads(identity.ID, n) {
		return &svcerr.Error{Kind: svcerr.KindRateLimited, Message: "too many chain reads (asset lookups and authorizer reads share one budget); try again in a minute"}
	}
	return nil
}

func wireChange(change adminproto.ChangeSummary, docs []adminproto.PolicyDocument) signerapi.Change {
	wire := signerapi.Change{
		ID: change.ID, RequestID: change.RequestID, Kind: change.Kind, State: change.State,
		Selectors: change.Keys, ContentSHA256: change.ContentSHA256,
		CreatedAt: change.CreatedAt.UTC().Truncate(time.Second), ExpiresAt: change.ExpiresAt.UTC().Truncate(time.Second),
		StateChangedAt: change.StateChangedAt.UTC().Truncate(time.Second),
		Stale:          change.Stale, GenerationID: change.GenerationID, Reason: change.Reason,
	}
	if wire.Selectors == nil {
		wire.Selectors = []string{}
	}
	if docs != nil {
		content := &signerapi.PolicyChangeContent{
			BasePolicySetSHA256: change.BasePolicySetSHA256, BaseSnapshotSHA256: change.BaseSnapshotSHA256,
			Documents: make([]signerapi.PolicyChangeDocument, len(docs)),
		}
		for i, doc := range docs {
			content.Documents[i] = signerapi.PolicyChangeDocument{Selector: doc.Key, Document: doc.Document}
		}
		wire.Policies = content
	}
	if a := change.Asset; a != nil {
		wire.Asset = &signerapi.AssetChange{Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID}
	}
	if r := change.Reference; r != nil {
		wire.Reference = &signerapi.ReferenceChange{Name: r.Name, KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID}
	}
	return wire
}

// changeError maps a change request's admin code to the HTTP error model.
// The messages written for agents pass through; a refusal whose detail can
// name store state gets a fixed one.
func changeError(code, message string, problems []adminproto.PolicyProblem) *svcerr.Error {
	switch code {
	case protocol.ResultCodeInvalidPolicyRequest, protocol.ErrCodeInvalidRequest:
		return &svcerr.Error{Kind: svcerr.KindBadRequest, Message: message}
	case protocol.ResultCodePolicySetTooLarge:
		return &svcerr.Error{Kind: svcerr.KindPolicyInvalid, Message: message}
	case protocol.ResultCodePolicyValidationFailed:
		return &svcerr.Error{Kind: svcerr.KindPolicyInvalid, Message: invalidPolicyMessage(problems)}
	case protocol.ResultCodePolicySnapshotChanged:
		return &svcerr.Error{Kind: svcerr.KindPolicySnapshotChanged, Message: message}
	case protocol.ResultCodeAgentChangesChanged:
		return &svcerr.Error{Kind: svcerr.KindAgentChangesChanged,
			Message: "the node's agent_changes mode changed while the change was being filed; nothing was filed. Read /status and submit again"}
	case protocol.ResultCodeDirectChangeLimit:
		return &svcerr.Error{Kind: svcerr.KindRateLimited, Message: message}
	case protocol.ResultCodeNoChange:
		return &svcerr.Error{Kind: svcerr.KindNoChange, Message: message}
	case protocol.ResultCodeChangeConflict:
		return &svcerr.Error{Kind: svcerr.KindChangeConflict, Message: message}
	case protocol.ResultCodeReferenceInUse:
		return &svcerr.Error{Kind: svcerr.KindReferenceInUse, Message: message}
	case protocol.ResultCodeChangeQueueFull:
		return &svcerr.Error{Kind: svcerr.KindChangeQueueFull, Message: message}
	case protocol.ResultCodeChangeNotPending:
		return &svcerr.Error{Kind: svcerr.KindChangeNotPending, Message: message}
	case protocol.ResultCodeNotFound:
		return &svcerr.Error{Kind: svcerr.KindNotFound, Message: message}
	case protocol.ResultCodeChangeKeyNotOwned:
		return &svcerr.Error{Kind: svcerr.KindForbidden, Message: message}
	case protocol.ResultCodeASAUnknownNetwork, protocol.ResultCodeASABuiltin, protocol.ResultCodeASAAlreadyConfirmed,
		protocol.ResultCodeASALookupFailed:
		return assetLookupError(code, message)
	case protocol.ErrCodeSignerLocked:
		return lockedError()
	case protocol.ErrCodeAuthorizationDenied:
		return &svcerr.Error{Kind: svcerr.KindUnauthorized, Message: "the connection's key was revoked"}
	case protocol.ResultCodeChangeNotDurable:
		return &svcerr.Error{Kind: svcerr.KindUnavailable, Message: message}
	case protocol.ResultCodeChangeQueueUnavailable, protocol.ResultCodeRecoveryBlocked,
		protocol.ResultCodePolicyUnavailable, protocol.ResultCodePolicyContextUnavailable,
		protocol.ResultCodeReferenceNameHeld, protocol.ResultCodeImportFailed, protocol.ResultCodeAuditUnavailable:
		return &svcerr.Error{Kind: svcerr.KindUnavailable, Message: "the node cannot take changes now; try again later"}
	default:
		return &svcerr.Error{Kind: svcerr.KindInternal, Message: "change request failed"}
	}
}

// invalidPolicyMessage names the first problems of an invalid filing.
func invalidPolicyMessage(problems []adminproto.PolicyProblem) string {
	var b strings.Builder
	b.WriteString("policy documents are invalid")
	for i, problem := range problems {
		if i == maxInvalidProblems {
			fmt.Fprintf(&b, "; and %d more", len(problems)-i)
			break
		}
		b.WriteString("; ")
		if problem.Key != "" {
			b.WriteString(problem.Key)
			if problem.Pointer != "" {
				b.WriteString(" " + problem.Pointer)
			}
			b.WriteString(": ")
		}
		b.WriteString(problem.Message)
	}
	return b.String()
}
