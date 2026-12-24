// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// The changes enrolled clients file are proposals to the node's policy, its
// ASA set, or its cosigner references, so reviewing them takes policy.view
// and deciding them policy.update, as the operator's own changes do;
// approving a reference change takes cosigners.manage too, as importing
// the reference does, and rejecting one imports nothing. A decision is recorded
// by the admin service, under the store mutation lock where the change's
// state moves: see signerapp/admin/changes_approve.go.

func (s *Session) HandleListChanges(msg *protocol.ListChangesMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "change"}) {
		return
	}
	result := s.settingsServices.ListChanges(adminproto.ListChangesRequest{Cursor: msg.Cursor, Limit: msg.Limit})
	out := protocol.ChangesListMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeChangesList, ID: msg.ID},
		Success:     result.Success,
		Changes:     []protocol.ChangeSummaryWire{},
		NextCursor:  result.NextCursor,
		Code:        result.Code,
		Error:       result.Error,
	}
	for _, c := range result.Changes {
		out.Changes = append(out.Changes, protocolChangeSummary(c))
	}
	_ = s.WriteJSON(out)
}

func (s *Session) HandleGetChangeReview(msg *protocol.GetChangeReviewMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "change", ID: msg.ChangeID}) {
		return
	}
	result := s.settingsServices.ReviewChange(adminproto.ChangeReviewRequest{
		ID: msg.ChangeID, SourceTokensReadable: s.mayReadSourceTokenNames(),
		ReferencesReadable: s.mayViewCosignerReferences(),
	})
	out := protocol.ChangeReviewMessage{
		BaseMessage:            protocol.BaseMessage{Type: protocol.MsgTypeChangeReview, ID: msg.ID},
		Success:                result.Success,
		Change:                 protocolChangeSummary(result.Change),
		CurrentPolicySetSHA256: result.CurrentPolicySetSHA256,
		CurrentSnapshotSHA256:  result.CurrentSnapshotSHA256,
		Errors:                 protocolPolicyProblems(result.Errors),
		Warnings:               protocolPolicyProblems(result.Warnings),
		Code:                   result.Code,
		Error:                  result.Error,
	}
	for _, d := range result.Documents {
		out.Documents = append(out.Documents, protocol.ChangeDocumentReviewWire{Key: d.Key, KeyLabel: d.KeyLabel, SHA256: d.SHA256, Size: d.Size})
	}
	for _, src := range result.ExternalSources {
		out.ExternalSources = append(out.ExternalSources, protocol.ChangeExternalSourceWire{
			Key: src.Key, Name: src.Name, BaseURL: src.BaseURL, TakesToken: src.TakesToken,
			TokenHeader: src.TokenHeader, TokenPrefix: src.TokenPrefix, TLSPins: src.TLSPins,
		})
	}
	if a := result.Asset; a != nil {
		out.Asset = &protocol.ChangeAssetReviewWire{
			Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID,
			ObservedAt: a.ObservedAt.UTC(), Observation: protocolASAObservation(a.Observation),
		}
		for _, c := range a.Collisions {
			out.Asset.Collisions = append(out.Asset.Collisions, protocol.ChangeAssetCollisionWire{
				Field: c.Field, Origin: c.Origin, Network: c.Network, GenesisHash: c.GenesisHash, AssetID: c.AssetID, Change: c.Change,
			})
		}
	}
	if r := result.Reference; r != nil {
		out.Reference = &protocol.ChangeReferenceReviewWire{
			Name: r.Name, KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID,
			NameState: r.NameState, NameKeyID: r.NameKeyID, SameKeyNames: r.SameKeyNames,
		}
	}
	_ = s.WriteJSON(out)
}

// mayViewCosignerReferences reports, without auditing a denial, whether
// the session may list the node's cosigner references, as a reference
// change's review would show some of them.
func (s *Session) mayViewCosignerReferences() bool {
	if s.BoundRuntime() == nil {
		return false
	}
	return s.authorizeIdentity(s.Identity(), auth.ActionCosignersView, auth.Resource{Type: "cosigner_references"}) == nil
}

func (s *Session) HandleGetChangeDocument(msg *protocol.GetChangeDocumentMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "change", ID: msg.ChangeID}) {
		return
	}
	result := s.settingsServices.ChangeDocument(adminproto.ChangeDocumentRequest{ID: msg.ChangeID, Key: msg.Key})
	_ = s.WriteJSON(protocol.ChangeDocumentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeChangeDocument, ID: msg.ID},
		Success:     result.Success,
		Key:         result.Key,
		Document:    result.Document,
		SHA256:      result.SHA256,
		Code:        result.Code,
		Error:       result.Error,
	})
}

// HandleApproveChange authorizes policy.update for every change. For a
// reference change the approval also asks cosigners.manage on its
// reference name, as the operator's own import requires; it asks under the
// store mutation lock, of the record it applies, so no read of the queue
// here can let a reference through unasked.
func (s *Session) HandleApproveChange(msg *protocol.ApproveChangeMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, auth.Resource{Type: "change", ID: msg.ChangeID}) {
		return
	}
	result := s.settingsServices.ApproveChange(s.auditContext(), adminproto.ApproveChangeRequest{
		ID: msg.ChangeID, ContentSHA256: msg.ContentSHA256, Principal: s.SessionContext().AdminPrincipal.ID,
	}, func(name string) bool {
		return s.authorizationRefusal(auth.ActionCosignersManage, auth.Resource{Type: "cosigner_reference", ID: name}) == nil
	})
	_ = s.WriteJSON(protocol.ApproveChangeResultMessage{
		BaseMessage:     protocol.BaseMessage{Type: protocol.MsgTypeApproveChangeResult, ID: msg.ID},
		Success:         result.Success,
		Change:          protocolChangeSummary(result.Change),
		GenerationID:    result.GenerationID,
		PolicySetSHA256: result.PolicySetSHA256,
		CommitUncertain: result.CommitUncertain,
		ReceiptError:    result.ReceiptError,
		Code:            result.Code,
		Error:           result.Error,
	})
}

func (s *Session) HandleRejectChange(msg *protocol.RejectChangeMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, auth.Resource{Type: "change", ID: msg.ChangeID}) {
		return
	}
	result := s.settingsServices.RejectChange(s.auditContext(), adminproto.RejectChangeRequest{
		ID: msg.ChangeID, Reason: msg.Reason, Principal: s.SessionContext().AdminPrincipal.ID,
	})
	_ = s.WriteJSON(protocol.RejectChangeResultMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRejectChangeResult, ID: msg.ID},
		Success:     result.Success,
		Change:      protocolChangeSummary(result.Change),
		Code:        result.Code,
		Error:       result.Error,
	})
}

func protocolChangeSummary(c adminproto.ChangeSummary) protocol.ChangeSummaryWire {
	keys := c.Keys
	if keys == nil {
		keys = []string{}
	}
	out := protocol.ChangeSummaryWire{
		ID: c.ID, Filer: c.Filer, FilerLabel: c.FilerLabel, RequestID: c.RequestID, Kind: c.Kind,
		State: c.State, Keys: keys, ContentSHA256: c.ContentSHA256,
		BasePolicySetSHA256: c.BasePolicySetSHA256, BaseSnapshotSHA256: c.BaseSnapshotSHA256,
		CreatedAt: c.CreatedAt.UTC(), ExpiresAt: c.ExpiresAt.UTC(), StateChangedAt: c.StateChangedAt.UTC(),
		GenerationID: c.GenerationID, DecidedBy: c.DecidedBy, Reason: c.Reason, Stale: c.Stale,
	}
	if a := c.Asset; a != nil {
		out.Asset = &protocol.ChangeAssetWire{Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID, UnitName: a.UnitName}
	}
	if r := c.Reference; r != nil {
		out.Reference = &protocol.ChangeReferenceWire{Name: r.Name, KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID}
	}
	return out
}
