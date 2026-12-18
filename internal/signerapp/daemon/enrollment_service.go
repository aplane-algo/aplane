// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollment"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// enrollmentService builds the service that queues the SSH server's
// enrollment requests on the product runtime, tells the connected operator
// at once, and carries out the operator's answers, ending a revoked key's
// connections on the running SSH server.
func (fs *Signer) enrollmentService() enrollment.Service {
	svc := enrollment.Service{
		Registry:     fs.productRuntime(),
		MutationLock: &fs.storeMutationLock,
		Changes:      fs.adminServices().adminApp(),
		Notify:       func(req enrollment.Request) { fs.notifyEnrollmentRequest(req, keysGeneratedBy(fs.productRuntime())) },
		Changed:      fs.notifyEnrollmentChanged,
		AuditLog:     optionalAuditLog[enrollment.AuditLogger](fs.auditLog),
		Logf:         logInfof,
		Warnf:        logWarnf,
	}
	// A nil server stays a nil interface.
	if sshServer := fs.currentSSHServer(); sshServer != nil {
		svc.Connections = sshServer
	}
	return svc
}

// notifyEnrollmentRequest tells the connected operator about a waiting
// request. Delivery is best effort: the request is in the queue whether or
// not an operator is connected, and the queue is shown again at login.
func (fs *Signer) notifyEnrollmentRequest(req enrollment.Request, generated map[string]int) {
	hub := fs.adminHub()
	if hub == nil {
		return
	}
	hub.SendClientEnrollmentRequest(&signerapproval.ClientEnrollmentRequest{
		ID:             req.ID,
		SSHFingerprint: req.Fingerprint,
		Role:           string(req.Role),
		Label:          req.Label,
		RemoteAddr:     req.RemoteAddr,
		Timestamp:      req.RequestedAt.Unix(),
		GeneratedKeys:  generatedKeyCount(generated, req.Role, req.Fingerprint),
	})
}

// keysGeneratedBy counts the aplane keys on the node by the principal that
// generated them, or returns nil while the signer is locked and its keys
// can't be counted.
func keysGeneratedBy(ir *productruntime.Runtime) map[string]int {
	if ir == nil {
		return nil
	}
	generation, unlocked := ir.UnlockedGeneration()
	if !unlocked {
		return nil
	}
	snapshot := ir.KeyIndexSnapshot()
	// A lock moves the generation on before it clears the keys, so a
	// snapshot taken while the same generation is unlocked is whole, not a
	// lock's empty maps read as no keys.
	if !ir.IsUnlockedIn(generation) {
		return nil
	}
	counts := map[string]int{}
	for _, metadata := range snapshot.KeyMetadata {
		if metadata.GeneratedBy != "" {
			counts[metadata.GeneratedBy]++
		}
	}
	return counts
}

// generatedKeyCount is how many of the counted keys the principal an
// approval of fingerprint as role would create generated: enrolling the same
// SSH key in the same role again restores its management of them. It is nil
// when the keys weren't counted.
func generatedKeyCount(counts map[string]int, role auth.Role, fingerprint string) *int {
	if counts == nil {
		return nil
	}
	count := counts[role.PrincipalID(fingerprint)]
	return &count
}

// notifyEnrollmentChanged tells the connected operator that the enrollment
// queue or the client registry changed, so a screen showing either list
// re-fetches it. Delivery is best effort, like every notification.
func (fs *Signer) notifyEnrollmentChanged(reason, fingerprint string) {
	if hub := fs.adminHub(); hub != nil {
		hub.NotifyEnrollmentChanged(adminproto.EnrollmentChangedNotification{Reason: reason, Fingerprint: fingerprint})
	}
}

// notifyPendingEnrollments tells the operator who just connected about every
// request still waiting, oldest first.
func (fs *Signer) notifyPendingEnrollments() {
	ir := fs.productRuntime()
	if ir == nil {
		return
	}
	generated := keysGeneratedBy(ir)
	for _, entry := range ir.PendingEnrollments() {
		fs.notifyEnrollmentRequest(enrollment.Request{
			ID:          enrollment.RequestID(entry.Fingerprint),
			Fingerprint: entry.Fingerprint,
			Role:        entry.Role,
			Label:       entry.Label,
			RemoteAddr:  entry.RemoteAddr,
			RequestedAt: entry.RequestedAt,
		}, generated)
	}
}
