// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/witness"
)

// agentCaller reports whether ctx's caller is an enrolled agent key, whose
// generation the agent rules restrict. The role comes from the trusted
// authentication path, as the revocation flag admission reads does; a
// caller of any other role, the product admin included, is not restricted.
func agentCaller(ctx context.Context) bool {
	identity := auth.IdentityFromContext(ctx)
	return identity != nil && identity.Role == auth.RoleAgent
}

// checkAgentRequest applies the agent rules that need nothing resolved: an
// agent's generation gives a label, and it names a cosigner only by the
// Witness Key ID of a reference on the node, never by a public key or a
// reference name. Under agent_changes review every reference came through
// the operator, so the reference review covers every cosigner an agent's
// account embeds; under direct an agent's reference change imports one with
// no review, which the switch to direct delegates. The ID binds the request
// to one key, where a name could be re-imported for another between a
// preview and a generation.
func checkAgentRequest(label string, params map[string]string) *Error {
	if label == "" {
		return &Error{Kind: ErrorInvalidInput, Message: "an agent's generation needs a label"}
	}
	if _, raw := params[hostmeta.CosignerPublicKeyParameter]; raw {
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
			"an agent names a cosigner by the Witness Key ID of an imported reference (%s), not by %s",
			cosignerrefs.ParamCosignerName, hostmeta.CosignerPublicKeyParameter)}
	}
	if selector, named := params[cosignerrefs.ParamCosignerName]; named {
		if _, err := witness.NormalizeID(selector); err != nil {
			return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
				"an agent names a cosigner by its Witness Key ID, not by a reference name: %v", err)}
		}
	}
	return nil
}

// checkAgentCosigner compares the cosigner of the instance resolution chose
// with the reference the agent's Witness Key ID resolved to, under the same
// mutation lock: the account must embed that reference's key and type, and
// no other cosigner. It holds whatever a provider does with its parameters:
// a host's contract is the only place an account embeds a cosigner, and a
// key type without one takes none (resolveCosignerReference).
func checkAgentCosigner(instance *lsigprovider.Instance, ref *cosignerrefs.Record) *Error {
	var cosigner *hostmeta.CosignerAuthorization
	if instance != nil && instance.Host != nil {
		cosigner = instance.Host.Cosigner
	}
	switch {
	case cosigner == nil && ref == nil:
		return nil
	case cosigner == nil:
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
			"the account would not use cosigner %s, which the request names", ref.ComponentKey)}
	case ref == nil:
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
			"the account would have a cosigner; an agent names it by Witness Key ID (%s)", cosignerrefs.ParamCosignerName)}
	}
	publicKey, err := hex.DecodeString(instance.Values[hostmeta.CosignerPublicKeyParameter])
	if err != nil {
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf("invalid %s: %v", hostmeta.CosignerPublicKeyParameter, err)}
	}
	id, err := witness.ID(cosigner.ComponentKeyType, publicKey)
	if err != nil || cosigner.ComponentKeyType != ref.KeyType || id != ref.ComponentKey {
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
			"the account would not embed cosigner %s (%s), which the request names", ref.ComponentKey, ref.KeyType)}
	}
	return nil
}
