// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"
	"fmt"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
)

// AuditRotatingRecoveryLogger is implemented by audit loggers that record
// an operator's recovery request.
type AuditRotatingRecoveryLogger interface {
	LogRotatingRecovery(ctx context.Context, account, action string, grantID uint64, detail string)
}

// RecoverRotatingWithContext starts or cancels an operator recovery grant
// for a rotating account. It touches no seed and derives nothing itself:
// the stage table worker executes the grant on its next pass. Start needs
// the signer unlocked, which rest.Service.RecoverRotating checks before it
// calls this; cancel works either way and is a no-op success when nothing is
// running.
func (s *Service) RecoverRotatingWithContext(ctx context.Context, req adminproto.RotatingRecoverRequest) (*adminproto.RotatingRecoverResponse, *ServiceError) {
	if err := req.Validate(); err != nil {
		return nil, badRequest(err.Error())
	}
	deps, depErr := s.rotatingDeps()
	if depErr != nil {
		return nil, depErr
	}
	if deps.Recovery == nil {
		return nil, internal("rotating recovery is not configured")
	}
	// Without a captured session this only reads the current one; the stale
	// session refusals come from StartOperator and Cancel.
	session, _ := deps.recoverySession(nil)
	// A cancel does not need the key: a locked signer holds no key files
	// and has already ended every grant, so the cancel finds nothing.
	if req.Action == adminproto.RotatingRecoverActionStart {
		if _, err := s.indexedRotatingKey(req.Account); err != nil {
			return nil, err
		}
	}
	resp := &adminproto.RotatingRecoverResponse{Account: req.Account, Action: req.Action}
	switch req.Action {
	case adminproto.RotatingRecoverActionStart:
		grant, err := deps.Recovery.StartOperator(session, req.Account, req.Stage, req.Window, req.MaxStages, time.Duration(req.TimeoutSeconds)*time.Second)
		if err != nil {
			return nil, err
		}
		resp.GrantID = grant.ID
		s.auditRotatingRecovery(ctx, req.Account, req.Action, grant.ID, describeGrant(grant))
	case adminproto.RotatingRecoverActionCancel:
		resp.GrantID = deps.Recovery.Cancel(session, req.Account)
		detail := "nothing to cancel"
		if resp.GrantID != 0 {
			detail = "cancelled" // the entry names the grant
		}
		s.auditRotatingRecovery(ctx, req.Account, req.Action, resp.GrantID, detail)
	}
	if st := recoveryStatus(deps.Recovery.State(req.Account)); st != nil {
		resp.Recovery = *st
	}
	if deps.Wake != nil {
		deps.Wake()
	}
	return resp, nil
}

func describeGrant(g *RecoveryGrant) string {
	d := fmt.Sprintf("max_stages %d, timeout %s", g.MaxStages, g.Timeout)
	if g.Hint != nil {
		d += fmt.Sprintf(", hint stage %d, window %d", *g.Hint, g.Window)
	}
	return d
}

func (s *Service) auditRotatingRecovery(ctx context.Context, account, action string, grantID uint64, detail string) {
	if logger, ok := s.AuditLog.(AuditRotatingRecoveryLogger); ok {
		logger.LogRotatingRecovery(ctx, account, action, grantID, detail)
	}
}
