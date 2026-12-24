// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"net/http"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// productAuthenticator identifies an HTTP request by the connection it
// arrived on. The SSH server verified an enrolled key, bound the connection
// to the role whose registry held it, and the HTTP server attached both,
// with the connection's revocation flag and the set of keys generated over
// it, to the connection context; nothing in the request itself is a
// credential. Enrollment in that role, and whether the key may deploy, are
// read again on every request, including keep-alive requests, so a key
// revoked while its connection is open, or moved to another role, stops
// authenticating at once, one that may no longer deploy stops deploying at
// once, and a flagged connection stays refused even once its key is enrolled
// again.
type productAuthenticator struct {
	nodeFailState *productruntime.NodeFailState
	runtime       *productruntime.Runtime
}

func newProductAuthenticator(nodeFailState *productruntime.NodeFailState, runtime *productruntime.Runtime) *productAuthenticator {
	return &productAuthenticator{nodeFailState: nodeFailState, runtime: runtime}
}

func (a *productAuthenticator) Authenticate(ctx context.Context, _ *http.Request) (*auth.Identity, error) {
	if a.nodeFailState != nil {
		if err := a.nodeFailState.Err(); err != nil {
			return nil, err
		}
	}
	if a.runtime == nil {
		return nil, auth.ErrInvalidCredentials
	}
	conn, ok := auth.ConnIdentityFromContext(ctx)
	if !ok {
		return nil, auth.ErrNoCredentials
	}
	entry, enrolled := a.runtime.EnrolledKey(conn.Role, conn.KeyFingerprint)
	if !enrolled || conn.Revocation.Revoked() {
		return nil, auth.ErrInvalidCredentials
	}
	identity := auth.NewEnrolledKeyIdentity(conn.Role, entry.Fingerprint, entry.Label, conn.Revocation)
	identity.SessionKeys = conn.SessionKeys
	identity.MayDeploy = entry.MayDeploy
	return identity, nil
}

var _ auth.Authenticator = (*productAuthenticator)(nil)
