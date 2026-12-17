// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// A cosigner's source tokens decide whether its external checks can run, so
// they take the authorization of a policy apply, policy.update, for reading
// as for changing, and a change is audited like one: see mutation_audit.go.
// None of them is open to an auth_only session. The token travels only in
// source_token_set, as a sensitive value the handler zeroes whatever
// happens; no result, audit entry or error carries it.

// mayReadSourceTokenNames reports whether the session may read which sources
// have a token, which source_token_list gives at policy.update. Every other
// path that would show token names, as check_policy's missing-token
// warnings do, gives them only then; without it the names are not known.
// The question is not a request, so a no is not audited as a denial.
func (s *Session) mayReadSourceTokenNames() bool {
	if s.BoundRuntime() == nil {
		return false
	}
	return s.authorizeIdentity(s.Identity(), auth.ActionPolicyUpdate, sourceTokenResource("")) == nil
}

// sourceTokenResource names a selector's tokens for authorization.
func sourceTokenResource(selector string) auth.Resource {
	return auth.Resource{Type: "source_tokens", ID: selector}
}

// HandleSetSourceToken sets one source's token, and zeroes the token in msg
// whether or not the change runs.
func (s *Session) HandleSetSourceToken(msg *protocol.SourceTokenSetMessage) {
	defer msg.Token.Zero()
	s.changeSourceToken(msg.ID, protocol.MsgTypeSourceTokenSetResult,
		SourceTokenChange{Action: "set", Selector: msg.Selector, Source: msg.Source, Binding: msg.Binding},
		func() adminproto.SourceTokenChangeResult {
			return s.keyServices.SetSourceToken(adminproto.SetSourceTokenRequest{
				Selector: msg.Selector, Source: msg.Source, Binding: msg.Binding, Token: msg.Token,
			})
		})
}

// HandleRemoveSourceToken removes one source's token.
func (s *Session) HandleRemoveSourceToken(msg *protocol.SourceTokenRemoveMessage) {
	s.changeSourceToken(msg.ID, protocol.MsgTypeSourceTokenRemoveResult,
		SourceTokenChange{Action: "remove", Selector: msg.Selector, Source: msg.Source},
		func() adminproto.SourceTokenChangeResult {
			return s.keyServices.RemoveSourceToken(adminproto.RemoveSourceTokenRequest{
				Selector: msg.Selector, Source: msg.Source,
			})
		})
}

// changeSourceToken authorizes a token change, records its intent durably,
// runs it, records its outcome and answers with resultType.
func (s *Session) changeSourceToken(id, resultType string, change SourceTokenChange, run func() adminproto.SourceTokenChangeResult) {
	if !s.authorize(id, auth.ActionPolicyUpdate, sourceTokenResource(change.Selector)) {
		return
	}
	intent := s.audit.LogSourceTokenChangeIntentDurableContext(s.SessionContext(), id, change)
	if code, refusal := mutationIntentRefusal("source token change", intent, false); code != "" {
		_ = s.WriteJSON(ProtocolSourceTokenChangeResultMessage(id, resultType, adminproto.SourceTokenChangeResult{
			Selector: change.Selector, Source: change.Source, Code: code, Error: refusal,
		}))
		return
	}
	result := run()
	s.audit.LogSourceTokenChangeResultContext(s.SessionContext(), id, change, result)
	_ = s.WriteJSON(ProtocolSourceTokenChangeResultMessage(id, resultType, result))
}

// HandleListSourceTokens lists token names, set times and states.
func (s *Session) HandleListSourceTokens(msg *protocol.SourceTokenListMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, sourceTokenResource(msg.Selector)) {
		return
	}
	result := s.keyServices.ListSourceTokens(adminproto.ListSourceTokensRequest{Selector: msg.Selector, After: msg.After})
	_ = s.WriteJSON(ProtocolSourceTokenListResultMessage(msg.ID, result))
}

// ProtocolSourceTokenChangeResultMessage projects a token change's result
// onto the wire as resultType.
func ProtocolSourceTokenChangeResultMessage(id, resultType string, result adminproto.SourceTokenChangeResult) protocol.SourceTokenChangeResultMessage {
	return protocol.SourceTokenChangeResultMessage{
		BaseMessage: protocol.BaseMessage{Type: resultType, ID: id},
		Success:     result.Success,
		Selector:    result.Selector,
		Source:      result.Source,
		Tokens:      protocolSourceTokens(result.Tokens),
		Code:        result.Code,
		Error:       result.Error,
	}
}

// ProtocolSourceTokenListResultMessage projects a token listing onto the
// wire.
func ProtocolSourceTokenListResultMessage(id string, result adminproto.ListSourceTokensResult) protocol.SourceTokenListResultMessage {
	msg := protocol.SourceTokenListResultMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenListResult, ID: id},
		Success:     result.Success,
		Selectors:   make([]protocol.SourceTokenSelector, 0, len(result.Selectors)),
		Omitted:     result.Omitted,
		Code:        result.Code,
		Error:       result.Error,
	}
	for _, listing := range result.Selectors {
		msg.Selectors = append(msg.Selectors, protocol.SourceTokenSelector{
			Selector: listing.Selector,
			Policy:   listing.Policy,
			Sources:  listing.Sources,
			Tokens:   protocolSourceTokens(listing.Tokens),
		})
	}
	return msg
}

func protocolSourceTokens(tokens []adminproto.SourceTokenInfo) []protocol.SourceTokenInfo {
	out := make([]protocol.SourceTokenInfo, 0, len(tokens))
	for _, token := range tokens {
		info := protocol.SourceTokenInfo{Source: token.Source, Binding: token.Binding, State: token.State}
		if !token.SetAt.IsZero() {
			info.SetAt = token.SetAt.UTC().Format(time.RFC3339)
		}
		if d := token.Destination; d != nil {
			info.Destination = &protocol.SourceTokenDestination{
				BaseURL: d.BaseURL, TLSPins: d.TLSPins, Header: d.Header, Prefix: d.Prefix, Binding: d.Binding,
			}
		}
		out = append(out, info)
	}
	return out
}
