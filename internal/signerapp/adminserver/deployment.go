// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// HandleListDeploymentAgents lists the agents an inspection can select. Each
// comes from the node's keys, its change queue or its registry of clients,
// so the list takes the actions that read all three.
func (s *Session) HandleListDeploymentAgents(requestID string) {
	if !s.authorizeInspection(requestID, true) {
		return
	}
	result := s.settingsServices.ListDeploymentAgents()
	out := protocol.DeploymentAgentsMessage{
		BaseMessage:    protocol.BaseMessage{Type: protocol.MsgTypeDeploymentAgents, ID: requestID},
		Success:        result.Success,
		Agents:         []protocol.DeploymentAgentWire{},
		Omitted:        result.Omitted,
		ChangesUnknown: result.ChangesUnknown,
		Code:           result.Code,
		Error:          result.Error,
	}
	for _, agent := range result.Agents {
		out.Agents = append(out.Agents, protocol.DeploymentAgentWire{
			Fingerprint: agent.Fingerprint, Label: agent.Label, Enrolled: agent.Enrolled,
			Keys: agent.Keys, OpenChanges: agent.OpenChanges,
		})
	}
	_ = s.WriteJSON(out)
}

// HandleInspectDeployment inspects the keys msg selects. One that names an
// agent says whether it is enrolled, so it takes clients.view as well.
func (s *Session) HandleInspectDeployment(msg *protocol.InspectDeploymentMessage) {
	if !s.authorizeInspection(msg.ID, msg.Agent != "") {
		return
	}
	result := s.settingsServices.InspectDeployment(adminproto.InspectDeploymentRequest{
		Agent: msg.Agent, Selectors: msg.Selectors, Cursor: msg.Cursor, State: msg.State,
		ReferencesReadable: s.mayViewCosignerReferences(),
	})
	out := protocol.DeploymentInspectionMessage{
		BaseMessage:          protocol.BaseMessage{Type: protocol.MsgTypeDeploymentInspection, ID: msg.ID},
		Success:              result.Success,
		NodeRole:             result.NodeRole,
		GenerationID:         result.GenerationID,
		AgentChanges:         result.AgentChanges,
		AgentChangesUnsaved:  result.AgentChangesUnsaved,
		AgentEnrolled:        result.AgentEnrolled,
		AgentLabel:           result.AgentLabel,
		OpenChanges:          result.OpenChanges,
		ChangesUnknown:       result.ChangesUnknown,
		AgentUnknown:         result.AgentUnknown,
		DefaultPolicySHA256:  result.DefaultPolicySHA256,
		PolicySnapshotSHA256: result.PolicySnapshotSHA256,
		State:                result.State,
		Selected:             result.Selected,
		OtherKeys:            result.OtherKeys,
		OtherKeysOnDefault:   result.OtherKeysOnDefault,
		PoliciesNotHeld:      result.PoliciesNotHeld,
		References:           result.References,
		InvalidReferences:    result.InvalidReferences,
		Keys:                 []protocol.DeploymentKeyWire{},
		NextCursor:           result.NextCursor,
		Code:                 result.Code,
		Error:                result.Error,
	}
	for _, key := range result.Keys {
		var recipients []protocol.DeploymentRecipientWire
		for _, recipient := range key.RecipientList {
			recipients = append(recipients, protocol.DeploymentRecipientWire(recipient))
		}
		out.Keys = append(out.Keys, protocol.DeploymentKeyWire{
			Selector: key.Selector, Served: key.Served, KeyType: key.KeyType, Category: key.Category,
			BaseKeyType: key.BaseKeyType, Label: key.Label, TemplateProvenanceStatus: key.TemplateProvenanceStatus,
			Host: protocolHostProfile(key.Host), Recipients: key.Recipients, RecipientsDigest: key.RecipientsDigest,
			RecipientList: recipients, RekeyTargets: key.RekeyTargets, CosignerKeyID: key.CosignerKeyID,
			ReferenceNames: key.ReferenceNames, ReferenceNamesOmitted: key.ReferenceNamesOmitted,
			OwnPolicy: key.OwnPolicy, PolicySHA256: key.PolicySHA256,
		})
	}
	_ = s.WriteJSON(out)
}

// authorizeInspection authorizes a read of the node's keys with the policy
// governing them and, with clients, of its registry of clients.
func (s *Session) authorizeInspection(requestID string, clients bool) bool {
	return s.authorize(requestID, auth.ActionKeysView, auth.Resource{Type: "keys"}) &&
		s.authorize(requestID, auth.ActionPolicyView, auth.Resource{Type: "policy"}) &&
		(!clients || s.authorize(requestID, auth.ActionClientsView, auth.Resource{Type: "clients"}))
}
