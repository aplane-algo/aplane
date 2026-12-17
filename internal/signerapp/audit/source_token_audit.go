// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package audit

import (
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
)

// Source token changes are audited as policy and ASA set changes are: a
// durable SOURCE_TOKEN_CHANGE_INTENT before the change runs, then one
// outcome, SOURCE_TOKEN_SET or SOURCE_TOKEN_REMOVED on success and
// SOURCE_TOKEN_CHANGE_FAILED otherwise. Entries name the policy selector and
// the source; no method here takes a token, so none can record one.
//
// A set's entries also record the binding of the destination the operator
// confirmed, token_binding, so the log says where each token was authorized
// to go, and SOURCE_TOKEN_SET records that destination's base URL, which
// reads without the policy of the time. A set succeeds only when the
// confirmed binding is the live one, so on SOURCE_TOKEN_SET it is the
// stored binding too. The result's rows are read after the store lock is
// released, so a policy published since may name another destination; the
// base URL is recorded only from a row whose destination is the bound one.

// LogSourceTokenChangeIntentDurableContext records a source_token_set or
// source_token_remove request before it runs.
func (a *AuditLogger) LogSourceTokenChangeIntentDurableContext(ctx adminserver.SessionContext, operationID string, change adminserver.SourceTokenChange) error {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditSourceTokenChangeIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	sourceTokenChangeFields(&entry, change)
	return a.logDurable(entry)
}

// LogSourceTokenChangeResultContext records what a source token change did.
func (a *AuditLogger) LogSourceTokenChangeResultContext(ctx adminserver.SessionContext, operationID string, change adminserver.SourceTokenChange, result adminproto.SourceTokenChangeResult) {
	entry := sessionAuditFields(ctx)
	entry.OperationID = operationID
	sourceTokenChangeFields(&entry, change)
	switch {
	case result.Success && change.Action == "set":
		entry.Event, entry.Outcome = AuditSourceTokenSet, "succeeded"
		for _, token := range result.Tokens {
			if token.Source == change.Source && token.Destination != nil && token.Destination.Binding == entry.TokenBinding {
				entry.ExternalBaseURL = token.Destination.BaseURL
			}
		}
	case result.Success:
		entry.Event, entry.Outcome = AuditSourceTokenRemoved, "succeeded"
	default:
		entry.Event, entry.Outcome = AuditSourceTokenChangeFailed, "failed"
		entry.ResultCode, entry.Reason = result.Code, boundText(result.Error, maxAuditReason)
	}
	a.Log(entry)
}

// sourceTokenChangeFields names the change. The binding comes from the
// request, so only one that is a binding is recorded.
func sourceTokenChangeFields(entry *AuditEntry, change adminserver.SourceTokenChange) {
	entry.SourceTokenAction, entry.PolicySelector, entry.ExternalSource = change.Action, change.Selector, change.Source
	if binding, err := policy.ParseExternalTokenBinding(change.Binding); err == nil {
		entry.TokenBinding = binding.String()
	}
}
