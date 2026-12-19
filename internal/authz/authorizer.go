// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authz

import (
	"context"

	"github.com/aplane-algo/aplane/internal/auth"
)

// ProductAuthorizer is the complete authorization model for the
// single-operator product. It has no mutable principal, group, grant, or target
// graph: the product admin principal has one fixed action set, and each
// enrolled-key role has one fixed action set. The fingerprint identifies a
// credential and the role selects its permissions; neither is proof of
// authentication.
type ProductAuthorizer struct {
	allowed map[auth.Action]struct{}
	roles   map[auth.Role]map[auth.Action]struct{}
}

// NewProductSingleAuthorizer constructs the closed product authorization
// boundary.
func NewProductSingleAuthorizer() *ProductAuthorizer {
	return &ProductAuthorizer{
		allowed: actionSet(ProductAllowedActions()),
		roles: map[auth.Role]map[auth.Action]struct{}{
			auth.RoleClient: actionSet(ClientAllowedActions()),
			auth.RoleAgent:  actionSet(AgentAllowedActions()),
		},
	}
}

func actionSet(actions []auth.Action) map[auth.Action]struct{} {
	set := make(map[auth.Action]struct{}, len(actions))
	for _, action := range actions {
		set[action] = struct{}{}
	}
	return set
}

// ClientAllowedActions returns the explicit action vocabulary granted to an
// enrolled client key over HTTP. It names the actions the authenticated HTTP
// routes expose; a new route's action remains denied until it is deliberately
// added here. Clients never receive administrative actions.
func ClientAllowedActions() []auth.Action {
	return []auth.Action{
		auth.ActionIdentityView,
		auth.ActionSignRequest,
		auth.ActionSignComponent,
		auth.ActionSignAssemble,
		auth.ActionKeysView,
		auth.ActionKeysGenerate,
		auth.ActionKeysDelete,
		auth.ActionKeysRecover,
		auth.ActionKeyTypesView,
	}
}

// AgentAllowedActions returns the explicit action vocabulary granted to an
// enrolled agent key over HTTP: public inventory, cosigner references
// included, key generation and the comparison of its own keys with a
// generation request, the policy reads (the node's policy context, the
// default, the policies of its own keys, asset lookups, and accounts'
// authorizers), and its own changes: policies, assets and cosigner
// references, for the operator's review, or under agent_changes direct
// applied by the filing, which is the approval of that change alone. An
// agent never signs, deletes, recovers, imports or exports keys, decides
// another's change or an enrollment, or administers the node.
// Further actions join with their routes.
func AgentAllowedActions() []auth.Action {
	return []auth.Action{
		auth.ActionIdentityView,
		auth.ActionKeysView,
		auth.ActionKeyTypesView,
		auth.ActionCosignersView,
		auth.ActionKeysGenerate,
		auth.ActionKeysCompare,
		auth.ActionPolicyView,
		auth.ActionChangesPropose,
	}
}

// ProductAllowedActions returns the explicit action vocabulary granted to the
// product admin. A newly registered known action remains denied until it is
// deliberately added here.
func ProductAllowedActions() []auth.Action {
	return []auth.Action{
		auth.ActionIdentityView,
		auth.ActionIdentityUnlock,
		auth.ActionIdentityBackup,
		auth.ActionIdentityRestore,
		auth.ActionIdentityLock,
		auth.ActionIdentityPassphrase,
		auth.ActionSignRequest,
		auth.ActionSignApprove,
		auth.ActionSignComponent,
		auth.ActionSignAssemble,
		auth.ActionKeysView,
		auth.ActionKeysGenerate,
		auth.ActionKeysCompare,
		auth.ActionKeysImport,
		auth.ActionKeysExport,
		auth.ActionKeysDelete,
		auth.ActionKeysRecover,
		auth.ActionCosignersView,
		auth.ActionCosignersManage,
		auth.ActionGenerationsView,
		auth.ActionGenerationQuarantinePrune,
		auth.ActionGenerationAbandonedDiscard,
		auth.ActionArchivePrune,
		auth.ActionKeyTypesView,
		auth.ActionKeyTypesActivate,
		auth.ActionKeyTypesDeactivate,
		auth.ActionTemplatesView,
		auth.ActionTemplatesInstall,
		auth.ActionTemplatesRemove,
		auth.ActionPolicyView,
		auth.ActionPolicyUpdate,
		auth.ActionSettingsView,
		auth.ActionSettingsUpdate,
		auth.ActionClientsView,
		auth.ActionClientsEnroll,
		auth.ActionClientsRevoke,
	}
}

func (a *ProductAuthorizer) Authorize(_ context.Context, identity *auth.Identity, action auth.Action, resource auth.Resource) error {
	if identity == nil || identity.ID == "" {
		return auth.ErrUnauthorized
	}
	if !auth.IsKnownAction(action) {
		return auth.ErrForbidden
	}
	var allowed map[auth.Action]struct{}
	if identity.ID == auth.SystemProductAdminPrincipalID {
		allowed = a.allowed
	} else if role, _, ok := auth.EnrolledKeyPrincipal(identity.ID); ok && role == identity.Role {
		// The principal's prefix and the assigned role agree, or nothing is
		// allowed.
		allowed = a.roles[role]
	}
	if allowed == nil {
		return auth.ErrForbidden
	}
	if _, ok := allowed[action]; !ok {
		return auth.ErrForbidden
	}
	return nil
}

var _ auth.Authorizer = (*ProductAuthorizer)(nil)
