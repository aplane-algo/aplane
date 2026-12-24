// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authz

import (
	"context"

	"github.com/aplane-algo/aplane/internal/auth"
)

// ProductAuthorizer is the complete authorization model for the
// single-operator product. It has no principal, group or target graph: the
// product admin principal has one fixed action set, and each enrolled-key role
// has one fixed action set. The one grant is a client key's to deploy, which
// adds one more fixed set. The fingerprint identifies a credential and the role
// selects its permissions; neither is proof of authentication.
type ProductAuthorizer struct {
	allowed    map[auth.Action]struct{}
	roles      map[auth.Role]map[auth.Action]struct{}
	deployment map[auth.Action]struct{}
}

// NewProductSingleAuthorizer constructs the closed product authorization
// boundary.
func NewProductSingleAuthorizer() *ProductAuthorizer {
	return &ProductAuthorizer{
		allowed: actionSet(ProductAllowedActions()),
		roles: map[auth.Role]map[auth.Action]struct{}{
			auth.RoleClient: actionSet(ClientAllowedActions()),
		},
		deployment: actionSet(DeploymentActions()),
	}
}

func actionSet(actions []auth.Action) map[auth.Action]struct{} {
	set := make(map[auth.Action]struct{}, len(actions))
	for _, action := range actions {
		set[action] = struct{}{}
	}
	return set
}

// ClientAllowedActions returns the explicit action vocabulary granted to
// every enrolled client key over HTTP. It names the actions the authenticated HTTP
// routes expose; a new route's action remains denied until it is deliberately
// added here. Clients never receive administrative actions: a client decides
// no change, its own included.
func ClientAllowedActions() []auth.Action {
	return []auth.Action{
		auth.ActionIdentityView,
		auth.ActionSignRequest,
		auth.ActionSignComponent,
		auth.ActionSignAssemble,
		auth.ActionKeysView,
		auth.ActionKeysGenerate,
		auth.ActionKeysDelete,
		auth.ActionKeyTypesView,
	}
}

// DeploymentActions returns what a client key the operator lets deploy
// (auth.Identity.MayDeploy) may do besides ClientAllowedActions. It is what building a deployment on the node takes beyond
// signing and key generation: reading the cosigner references, comparing a
// held key with a generation request, reading every policy, asset and
// account authorizer the node can, and filing changes, which wait for the
// operator's review. A key has it whole or not at all.
func DeploymentActions() []auth.Action {
	return []auth.Action{
		auth.ActionCosignersView,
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
		auth.ActionClientsDeploy,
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
		if _, deployment := a.deployment[action]; deployment && role == auth.RoleClient {
			if !identity.MayDeploy {
				return auth.ErrDeployNotAllowed
			}
			return nil
		}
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
