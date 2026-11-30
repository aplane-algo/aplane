// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// The node's own policy presets are policy material, starting text for its
// documents, so reading them takes policy.view and changing them
// policy.update. A change is audited like a policy apply: see
// mutation_audit.go.

func (s *Session) HandleListPolicyPresets(msg *protocol.ListPolicyPresetsMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy_presets"}) {
		return
	}
	result := s.settingsServices.ListPolicyPresets()
	out := protocol.PolicyPresetsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPresets, ID: msg.ID},
		Success:     result.Success,
		Presets:     []protocol.PolicyPresetInfo{},
		Code:        result.Code,
		Error:       result.Error,
	}
	for _, p := range result.Presets {
		out.Presets = append(out.Presets, protocolPolicyPresetInfo(p))
	}
	_ = s.WriteJSON(out)
}

func (s *Session) HandleGetPolicyPreset(msg *protocol.GetPolicyPresetMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy_presets", ID: msg.Name}) {
		return
	}
	result := s.settingsServices.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: msg.Name})
	_ = s.WriteJSON(protocol.PolicyPresetMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPreset, ID: msg.ID},
		Success:     result.Success,
		Preset:      protocolPolicyPresetInfo(result.Info),
		Document:    result.Document,
		Code:        result.Code,
		Error:       result.Error,
	})
}

func (s *Session) HandleSavePolicyPreset(msg *protocol.SavePolicyPresetMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, auth.Resource{Type: "policy_presets", ID: msg.Name}) {
		return
	}
	req := adminproto.SavePolicyPresetRequest{Name: msg.Name, Document: msg.Document, ExpectedSHA256: msg.ExpectedSHA256}
	intent := s.audit.LogPolicyPresetUpdateIntentDurableContext(s.SessionContext(), msg.ID, "save", req.Name, req.ExpectedSHA256)
	if code, refusal := mutationIntentRefusal("policy preset change", intent, false); code != "" {
		_ = s.WriteJSON(protocol.SavePolicyPresetResultMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSavePolicyPresetResult, ID: msg.ID}, Code: code, Error: refusal})
		return
	}
	result := s.settingsServices.SavePolicyPreset(req)
	s.audit.LogPolicyPresetSaveResultContext(s.SessionContext(), msg.ID, req, result)
	_ = s.WriteJSON(protocol.SavePolicyPresetResultMessage{
		BaseMessage:     protocol.BaseMessage{Type: protocol.MsgTypeSavePolicyPresetResult, ID: msg.ID},
		Success:         result.Success,
		Preset:          protocolPolicyPresetInfo(result.Info),
		Errors:          protocolPolicyProblems(result.Errors),
		Warnings:        protocolPolicyProblems(result.Warnings),
		GenerationID:    result.GenerationID,
		CommitUncertain: result.CommitUncertain,
		Code:            result.Code,
		Error:           result.Error,
	})
}

func (s *Session) HandleDeletePolicyPreset(msg *protocol.DeletePolicyPresetMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, auth.Resource{Type: "policy_presets", ID: msg.Name}) {
		return
	}
	req := adminproto.DeletePolicyPresetRequest{Name: msg.Name, ExpectedSHA256: msg.ExpectedSHA256, All: msg.All}
	intent := s.audit.LogPolicyPresetUpdateIntentDurableContext(s.SessionContext(), msg.ID, PresetDeleteAction(req), req.Name, req.ExpectedSHA256)
	if code, refusal := mutationIntentRefusal("policy preset change", intent, false); code != "" {
		_ = s.WriteJSON(protocol.DeletePolicyPresetResultMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeDeletePolicyPresetResult, ID: msg.ID}, Code: code, Error: refusal})
		return
	}
	result := s.settingsServices.DeletePolicyPreset(req)
	s.audit.LogPolicyPresetDeleteResultContext(s.SessionContext(), msg.ID, req, result)
	_ = s.WriteJSON(protocol.DeletePolicyPresetResultMessage{
		BaseMessage:     protocol.BaseMessage{Type: protocol.MsgTypeDeletePolicyPresetResult, ID: msg.ID},
		Success:         result.Success,
		GenerationID:    result.GenerationID,
		CommitUncertain: result.CommitUncertain,
		Code:            result.Code,
		Error:           result.Error,
	})
}

// PresetDeleteAction is the audited action of a delete: of one preset, or
// of all.
func PresetDeleteAction(req adminproto.DeletePolicyPresetRequest) string {
	if req.All {
		return "delete-all"
	}
	return "delete"
}

func protocolPolicyPresetInfo(p adminproto.PolicyPresetInfo) protocol.PolicyPresetInfo {
	return protocol.PolicyPresetInfo{Name: p.Name, Summary: p.Summary, SHA256: p.SHA256, Size: p.Size, Valid: p.Valid, Problem: p.Problem}
}
