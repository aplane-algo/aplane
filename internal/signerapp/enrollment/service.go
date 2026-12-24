// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package enrollment records SSH key enrollment requests and carries out the
// operator's answers. A key that asks to be enrolled is queued for the
// operator and answered at once; the operator
// approves or rejects the request later, imports a client key directly, or
// revokes an enrolled key. No credential is issued; the key itself is the
// credential, and the registry that holds it decides its role.
package enrollment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/clientregistry"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollqueue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// AuditLogger records enrollment changes; the answers record the admin
// session that gave them.
type AuditLogger interface {
	LogClientEnrollmentRequested(sshFingerprint string, role auth.Role, label, remoteAddr string)
	LogClientEnrolledContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label, remoteAddr string)
	LogClientEnrollmentRejectedContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label string)
	LogClientKeyRevokedContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label string, closedConnections int)
	LogClientDeployIntentDurable(ctx adminserver.SessionContext, sshFingerprint, label string) error
	LogClientDeployChangedContext(ctx adminserver.SessionContext, sshFingerprint, label string, mayDeploy bool)
}

// Registry is the product runtime's registries and enrollment queue.
type Registry interface {
	QueueEnrollment(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (pending, added bool, err error)
	ApproveEnrollment(fingerprint string, role auth.Role, shownLabel, label string) (entry enrollqueue.Entry, enrolled, cleared bool, err error)
	RejectEnrollment(fingerprint string) (entry enrollqueue.Entry, rejected bool, err error)
	PendingEnrollments() []enrollqueue.Entry
	ImportClientKey(key ssh.PublicKey, label string) (added, cleared bool, err error)
	RevokeAuthorizedKey(fingerprint string) (productruntime.Enrollment, bool, error)
	RevokeAllAuthorizedKeys() ([]productruntime.Enrollment, bool, error)
	EnrolledKey(role auth.Role, fingerprint string) (clientregistry.Entry, bool)
	DurableClient(fingerprint string) (clientregistry.Entry, error)
	SetClientDeploy(fingerprint string, mayDeploy bool) (applied bool, err error)
}

// ChangeRetirer ends the changes an enrolled key filed for review.
type ChangeRetirer interface {
	// RetireChangesLocked ends every pending change principal filed, unless
	// principal's key may deploy now, and reports an error unless the queue
	// is durable with them ended. The caller holds the store mutation lock.
	RetireChangesLocked(ctx context.Context, principal string) error
}

// Connections is the SSH server's hold on live connections. Revoking a
// connection sets its revocation flag; closing it tells the client why and
// ends it.
type Connections interface {
	RevokeConnectionsForFingerprint(fingerprint string)
	CloseConnectionsForFingerprint(fingerprint, reason string) int
	RevokeAllConnections()
	CloseAllClientConnections(reason string) int
}

// Request is a queued enrollment request as shown to the operator.
type Request struct {
	// ID identifies the notification; it is derived from the fingerprint so
	// the same key never shows as two requests.
	ID          string
	Fingerprint string
	Role        auth.Role
	Label       string
	RemoteAddr  string
	RequestedAt time.Time
}

// RequestID is the notification ID for a key's enrollment request.
func RequestID(fingerprint string) string {
	return "enroll-" + fingerprint
}

// Service queues enrollment requests, tells the operator about them, and
// carries out the operator's answers.
type Service struct {
	// Registry holds the registries and the queue, and is required.
	Registry Registry
	// Connections is the SSH server's, or nil when it isn't running.
	Connections Connections
	// MutationLock is the store mutation lock, and is required. A revocation
	// sets its connections' flags under it, the lock under which a
	// mutation's admission checks the flag of the connection its request
	// came on, and an enrollment, or a grant to deploy, ends the changes its
	// key filed before and publishes the registry under it.
	MutationLock sync.Locker
	// Changes ends the pending changes of a key that was revoked or may no
	// longer deploy, and those a key filed before it is enrolled or let
	// deploy again. It may be nil, in tests.
	Changes ChangeRetirer
	// Notify tells a connected operator about a new request. It may be nil
	// and must not block.
	Notify func(req Request)
	// Changed reports that the queue or a registry changed, with a
	// protocol.EnrollmentChange reason, so a screen listing either can
	// re-fetch it. It may be nil and must not block.
	Changed  func(reason, fingerprint string)
	AuditLog AuditLogger
	Logf     func(format string, args ...interface{})
	Warnf    func(format string, args ...interface{})
	Now      func() time.Time
}

// Request records a key's request to be enrolled in role and reports
// whether it is now waiting for the operator (as opposed to the key being
// enrolled in that role already). A full queue, a request for a role other
// than the one the key's waiting request asks for, and a key another role
// holds are reported as errors the client can read. A request that reached
// the live queue through a write that is not yet durable
// (productruntime.ErrAppliedNotDurable) is recorded and announced like any
// other, since the operator can act on it, but the client is answered with
// an error so it retries: the retry refreshes the entry and is acknowledged
// only once the queue is durable.
func (s Service) Request(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (pending bool, err error) {
	fingerprint := ssh.FingerprintSHA256(key)
	pending, added, err := s.Registry.QueueEnrollment(key, role, label, remoteAddr)
	notDurable := errors.Is(err, productruntime.ErrAppliedNotDurable)
	if err != nil && !notDurable {
		switch {
		case errors.Is(err, enrollqueue.ErrQueueFull):
			return false, fmt.Errorf("enrollment queue is full; ask the operator to clear it and try again")
		case errors.Is(err, enrollqueue.ErrRoleConflict):
			return false, fmt.Errorf("a request for another role is waiting for this key; ask the operator to reject it, or wait for it to lapse")
		case errors.Is(err, productruntime.ErrEnrolledInOtherRole):
			return false, fmt.Errorf("this key is enrolled in another role; ask the operator to revoke it first")
		}
		s.logf("failed to record enrollment request from %s (key: %s, role: %s): %v", remoteAddr, fingerprint, role, err)
		return false, fmt.Errorf("failed to record enrollment request")
	}
	switch {
	case !pending:
		s.logf("enrollment request from %s: key already enrolled as %s (key: %s)", remoteAddr, role, fingerprint)
	case added:
		if s.AuditLog != nil {
			s.AuditLog.LogClientEnrollmentRequested(fingerprint, role, label, remoteAddr)
		}
		s.logf("enrollment request queued from %s (key: %s, role: %s, label: %+q); approve it in apadmin", remoteAddr, fingerprint, role, label)
		if s.Notify != nil {
			s.Notify(Request{ID: RequestID(fingerprint), Fingerprint: fingerprint, Role: role, Label: label, RemoteAddr: remoteAddr, RequestedAt: s.now()})
		}
		s.changed(protocol.EnrollmentChangeRequested, fingerprint)
	default:
		// A key already waiting asks again. The SSH server prints that,
		// limited: anyone can repeat it, and the queue doesn't bound it.
		s.changed(protocol.EnrollmentChangeRequested, fingerprint)
	}
	if notDurable {
		s.logf("enrollment request from %s (key: %s) is queued but the queue write is not yet durable; the client is told to retry: %v", remoteAddr, fingerprint, err)
		return pending, fmt.Errorf("enrollment request recorded but not yet durable; retry the request")
	}
	return pending, nil
}

// Approve enrolls the key of a waiting request in the request's role, which
// must be the role the request asks for, so an approval made against a
// request that has since changed is refused rather than applied to it.
// req.ShownLabel must be the request's label too, whatever the role and
// whether or not req.Label replaces it: the operator recognises who asks by
// it, and a key that asks again may change it. A refusal for it
// (enrollment_label_changed) enrolls nothing, leaves the request waiting
// and carries it as it waits now. req.Label, when set, replaces the label
// the key asked for.
//
// A key that entered the live registry is audited as enrolled even when the
// write is not yet durable or the request could not be cleared; that
// failure is reported on top.
func (s Service) Approve(ctx adminserver.SessionContext, req adminproto.ApproveEnrollmentRequest) (adminproto.ApproveEnrollmentResult, error) {
	var result adminproto.ApproveEnrollmentResult
	fingerprint, role := req.Fingerprint, req.Role
	// Deliberately layered: the runtime refuses a role other than the
	// request's, but the role arrives from the wire here, and a value outside
	// the role table is refused where it enters, before any registry code
	// sees it.
	if !role.Known() {
		return result, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("unknown role %q", role))
	}
	label, err := clientregistry.NormalizeLabel(req.Label)
	if err != nil {
		return result, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("invalid label: %w", err))
	}
	s.MutationLock.Lock()
	if waiting, err := s.requireWaiting(fingerprint, role, req.ShownLabel); err != nil {
		s.MutationLock.Unlock()
		result.Waiting = waiting
		return result, err
	}
	if err := s.endEarlierChangesLocked(ctx, role.PrincipalID(fingerprint)); err != nil {
		s.MutationLock.Unlock()
		return result, err
	}
	entry, enrolled, cleared, err := s.Registry.ApproveEnrollment(fingerprint, role, req.ShownLabel, label)
	s.MutationLock.Unlock()
	if enrolled {
		s.audit(func(a AuditLogger) {
			a.LogClientEnrolledContext(ctx, fingerprint, role, entry.Label, entry.RemoteAddr)
		})
		if err != nil {
			s.warnf("%s key enrolled: %s (label %+q, requested from %s) but the approval did not complete: %v", role, fingerprint, entry.Label, entry.RemoteAddr, err)
		} else {
			s.logf("%s key enrolled: %s (label %+q, requested from %s)", role, fingerprint, entry.Label, entry.RemoteAddr)
		}
	}
	// A retry after a failed queue write enrolls nothing but clears the
	// request; the list changed either way.
	if enrolled || cleared {
		s.changed(protocol.EnrollmentChangeApproved, fingerprint)
	}
	switch {
	case err == nil:
		result.Label = entry.Label
		return result, nil
	case errors.Is(err, enrollqueue.ErrNotPending):
		return result, notWaiting(fingerprint)
	case errors.Is(err, productruntime.ErrRoleMismatch):
		return result, roleMismatch(fingerprint, entry.Role, role)
	case errors.Is(err, productruntime.ErrLabelChanged):
		result.Waiting, err = labelChanged(entry)
		return result, err
	case errors.Is(err, productruntime.ErrEnrolledInOtherRole):
		return result, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("key %s is enrolled in another role; revoke it first", fingerprint))
	}
	result.Label = entry.Label
	return result, err
}

// requireWaiting refuses an approval of fingerprint as role, shown to the
// operator under shownLabel, unless its request waits, asks for role and
// carries that label, before anything ends the key's earlier changes, so a
// refused approval changes nothing. It reads the queue the runtime
// stands committed to, which ApproveEnrollment republishes and acts on.
// Deliberately layered: ApproveEnrollment checks all three again as it
// publishes, under the registry's own lock, since a request can lapse, be
// repeated under another label or be answered from elsewhere meanwhile. A
// refusal for the label returns the request as it waits.
func (s Service) requireWaiting(fingerprint string, role auth.Role, shownLabel string) (*adminproto.WaitingEnrollment, error) {
	for _, entry := range s.Registry.PendingEnrollments() {
		if entry.Fingerprint != fingerprint {
			continue
		}
		if entry.Role != role {
			return nil, roleMismatch(fingerprint, entry.Role, role)
		}
		if entry.Label != shownLabel {
			return labelChanged(entry)
		}
		return nil, nil
	}
	return nil, notWaiting(fingerprint)
}

// labelChanged refuses an approval that names another label than the
// waiting request's, with the request as it waits.
func labelChanged(entry enrollqueue.Entry) (*adminproto.WaitingEnrollment, error) {
	now := "it has no label now"
	if entry.Label != "" {
		now = "its label is now " + termsafe.ResultLabel(entry.Label)
	}
	return &adminproto.WaitingEnrollment{Label: entry.Label, RemoteAddr: entry.RemoteAddr, RequestedAt: entry.RequestedAt},
		protocol.WithCode(protocol.ResultCodeEnrollmentLabelChanged,
			fmt.Errorf("the request of key %s does not carry the label the approval was shown: %s; review the request again", entry.Fingerprint, now))
}

func notWaiting(fingerprint string) error {
	return protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("no enrollment request is waiting for key %s", fingerprint))
}

func roleMismatch(fingerprint string, asked, approved auth.Role) error {
	return protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("key %s asks to be enrolled as %s, not %s; review the request again", fingerprint, asked, approved))
}

// Reject drops a waiting request without enrolling its key.
func (s Service) Reject(ctx adminserver.SessionContext, fingerprint string) error {
	entry, rejected, err := s.Registry.RejectEnrollment(fingerprint)
	if rejected {
		s.audit(func(a AuditLogger) { a.LogClientEnrollmentRejectedContext(ctx, fingerprint, entry.Role, entry.Label) })
		if err != nil {
			s.warnf("enrollment request rejected: %s (%s) but the queue write is not yet durable: %v", fingerprint, entry.Role, err)
		} else {
			s.logf("enrollment request rejected: %s (%s)", fingerprint, entry.Role)
		}
		s.changed(protocol.EnrollmentChangeRejected, fingerprint)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, enrollqueue.ErrNotPending):
		return protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("no enrollment request is waiting for key %s", fingerprint))
	case errors.Is(err, productruntime.ErrAlreadyEnrolled):
		return protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("%s key %s is already enrolled; approve the request again to clear it, or revoke the key", entry.Role, fingerprint))
	}
	return err
}

// ImportClient enrolls an OpenSSH public-key line the operator supplied as
// a client key, the pre-enrollment path. A label the operator gives must
// meet the label rule (clientregistry.NormalizeLabel); without one, the
// line's comment is the label when it meets the rule, and the key is
// enrolled without a label, the result saying so, when it does not: the
// operator typed no label to refuse. A waiting request for the same key is
// cleared, and a key another role holds is refused.
//
// A line with an authorized_keys option (from=, restrict, ...) is refused
// rather than enrolled without the restriction it asks for, and so is one with
// clientregistry.DeployOption: an imported key may not deploy until the
// operator allows it.
func (s Service) ImportClient(ctx adminserver.SessionContext, publicKey, label string) (adminserver.ImportedClientKey, error) {
	var imported adminserver.ImportedClientKey
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(publicKey)))
	if err != nil {
		return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("invalid public key: %w", err))
	}
	if len(options) != 0 {
		return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("invalid public key: option %q is not accepted; import the key without options", options[0]))
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, errors.New("invalid public key: expected one OpenSSH public-key line"))
	}
	if err := sshtunnel.CheckClientKey(key); err != nil {
		return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, err)
	}
	if strings.TrimSpace(label) != "" {
		if label, err = clientregistry.NormalizeLabel(label); err != nil {
			return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("invalid label: %w", err))
		}
	} else if label, err = clientregistry.NormalizeLabel(comment); err != nil {
		label, imported.CommentRefused = "", true
	}
	fingerprint := ssh.FingerprintSHA256(key)
	s.MutationLock.Lock()
	if err := s.endEarlierChangesLocked(ctx, auth.RoleClient.PrincipalID(fingerprint)); err != nil {
		s.MutationLock.Unlock()
		return imported, err
	}
	added, cleared, err := s.Registry.ImportClientKey(key, label)
	s.MutationLock.Unlock()
	if added {
		s.audit(func(a AuditLogger) { a.LogClientEnrolledContext(ctx, fingerprint, auth.RoleClient, label, "") })
		if err != nil {
			s.warnf("client key imported: %s (label %+q) but the import did not complete: %v", fingerprint, label, err)
		} else {
			s.logf("client key imported: %s (label %+q)", fingerprint, label)
		}
	} else if err == nil {
		s.logf("client key import: %s is already enrolled", fingerprint)
	}
	// Importing a key that is already enrolled still clears its waiting
	// request, if any; the list changed either way.
	if added || cleared {
		s.changed(protocol.EnrollmentChangeImported, fingerprint)
	}
	if errors.Is(err, productruntime.ErrEnrolledInOtherRole) {
		return imported, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("key %s is enrolled in another role; revoke it first", fingerprint))
	}
	imported.Fingerprint, imported.Label, imported.Added = fingerprint, label, added
	return imported, err
}

// Revoke removes an enrolled key, of any role, and ends its connections.
// The registry is published and installed before any connection is
// touched, and the SSH server re-checks enrollment after every handshake,
// so a connection authenticating during the revocation is refused rather
// than registered after the pass. A revocation that took effect but is not
// yet durable still ends the connections and is audited; the durability
// failure is reported after that.
func (s Service) Revoke(ctx adminserver.SessionContext, fingerprint string) (int, error) {
	enrollment, revoked, err := s.Registry.RevokeAuthorizedKey(fingerprint)
	if !revoked {
		if errors.Is(err, clientregistry.ErrNotEnrolled) {
			return 0, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("key %s is not enrolled", fingerprint))
		}
		return 0, err
	}
	closed := s.endConnections(ctx, []string{enrollment.Role.PrincipalID(fingerprint)},
		func(c Connections) { c.RevokeConnectionsForFingerprint(fingerprint) },
		func(c Connections) int { return c.CloseConnectionsForFingerprint(fingerprint, "key revoked") })
	s.audit(func(a AuditLogger) {
		a.LogClientKeyRevokedContext(ctx, fingerprint, enrollment.Role, enrollment.Label, closed)
	})
	s.changed(protocol.EnrollmentChangeRevoked, fingerprint)
	if err != nil {
		s.warnf("%s key revoked: %s (closed %d connection(s)) but the registry write is not yet durable: %v", enrollment.Role, fingerprint, closed, err)
		return closed, err
	}
	s.logf("%s key revoked: %s (closed %d connection(s))", enrollment.Role, fingerprint, closed)
	return closed, nil
}

// RevokeAll removes every enrolled key, of every role, and ends every
// connection: the emergency lever.
func (s Service) RevokeAll(ctx adminserver.SessionContext) (int, int, error) {
	removed, revoked, err := s.Registry.RevokeAllAuthorizedKeys()
	if !revoked {
		return 0, 0, err
	}
	principals := make([]string, 0, len(removed))
	for _, enrollment := range removed {
		principals = append(principals, enrollment.Role.PrincipalID(enrollment.Fingerprint))
	}
	closed := s.endConnections(ctx, principals, func(c Connections) { c.RevokeAllConnections() },
		func(c Connections) int { return c.CloseAllClientConnections("all enrolled keys revoked") })
	for _, enrollment := range removed {
		s.audit(func(a AuditLogger) {
			a.LogClientKeyRevokedContext(ctx, enrollment.Fingerprint, enrollment.Role, enrollment.Label, 0)
		})
	}
	s.changed(protocol.EnrollmentChangeRevokedAll, "")
	if err != nil {
		// A registry whose write failed before its rename still holds its
		// keys, and one not yet durable can bring them back at a restart.
		s.warnf("revoke-all removed %d key(s) and closed %d connection(s), but a registry write did not complete, so keys may still be enrolled or come back after a restart: %v", len(removed), closed, err)
		return len(removed), closed, fmt.Errorf("revoked %d key(s), but a registry write did not complete, so keys may still be enrolled or come back after a restart: %w", len(removed), err)
	}
	s.logf("all enrolled keys revoked: %d key(s), closed %d connection(s)", len(removed), closed)
	return len(removed), closed, nil
}

// SetDeploy lets the client key with the given fingerprint deploy, or stops
// it, and reports whether it may deploy now, whatever the error: an answer
// that is not durable (productruntime.ErrAppliedNotDurable) is in effect.
func (s Service) SetDeploy(ctx adminserver.SessionContext, fingerprint string, mayDeploy bool) (bool, error) {
	set := s.denyDeploy
	if mayDeploy {
		set = s.allowDeploy
	}
	err := set(ctx, fingerprint)
	if errors.Is(err, clientregistry.ErrNotEnrolled) {
		return false, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("key %s is not enrolled", fingerprint))
	}
	entry, _ := s.Registry.EnrolledKey(auth.RoleClient, fingerprint)
	return entry.MayDeploy, err
}

// allowDeploy lets a key deploy. Under the store mutation lock, it first
// records the intent durably and ends durably the changes the key filed when
// it could deploy before, should their retirement then not have completed:
// the key must not find them pending. A key that may deploy already is left as
// it is.
func (s Service) allowDeploy(ctx adminserver.SessionContext, fingerprint string) error {
	s.MutationLock.Lock()
	entry, applied, err := s.allowDeployLocked(ctx, fingerprint)
	s.MutationLock.Unlock()
	if applied {
		s.deployChanged(ctx, entry, true, err)
	}
	return err
}

func (s Service) allowDeployLocked(ctx adminserver.SessionContext, fingerprint string) (entry clientregistry.Entry, applied bool, err error) {
	entry, err = s.Registry.DurableClient(fingerprint)
	if err != nil || entry.MayDeploy {
		return entry, false, err
	}
	if s.AuditLog == nil {
		return entry, false, protocol.WithCode(protocol.ResultCodeAuditUnavailable,
			errors.New("the key was not allowed to deploy: the daemon has no audit log, because it could not be opened at startup (see the daemon log). Repair the audit log's storage or permissions, then restart the daemon"))
	}
	if err := s.AuditLog.LogClientDeployIntentDurable(ctx, fingerprint, entry.Label); err != nil {
		return entry, false, protocol.WithCode(protocol.ResultCodeAuditWriteFailed,
			fmt.Errorf("the key was not allowed to deploy: the audit log could not record it: %w. Repair the cause, such as a full disk or wrong permissions, and try again", err))
	}
	if err := s.retireChangesLocked(ctx, auth.RoleClient.PrincipalID(fingerprint)); err != nil {
		return entry, false, fmt.Errorf("the key's earlier changes could not be ended, so it was not allowed to deploy; repair the cause and try again: %w", err)
	}
	applied, err = s.Registry.SetClientDeploy(fingerprint, true)
	if err != nil && !applied {
		err = fmt.Errorf("the key was not allowed to deploy: %w", err)
	}
	return entry, applied, err
}

// denyDeploy stops a key deploying. Like a revocation, it publishes the
// registry first, so open connections are refused at once, and then, under the
// store mutation lock, ends the key's pending changes: a filing admitted before
// has landed by then, and none is admitted after. It ends them for a key that
// could not deploy already too, so a retry completes a retirement that failed.
// Changes it could not end are refused at approval, and ended before the key
// may deploy again.
func (s Service) denyDeploy(ctx adminserver.SessionContext, fingerprint string) error {
	applied, err := s.Registry.SetClientDeploy(fingerprint, false)
	if err != nil && !applied {
		if entry, _ := s.Registry.EnrolledKey(auth.RoleClient, fingerprint); entry.MayDeploy {
			err = fmt.Errorf("the key may still deploy; repair the cause and try again: %w", err)
		}
		return err
	}
	s.MutationLock.Lock()
	retireErr := s.retireChangesLocked(ctx, auth.RoleClient.PrincipalID(fingerprint))
	s.MutationLock.Unlock()
	if applied {
		entry, _ := s.Registry.EnrolledKey(auth.RoleClient, fingerprint)
		s.deployChanged(ctx, clientregistry.Entry{Fingerprint: fingerprint, Label: entry.Label}, false, err)
	}
	if retireErr != nil {
		return errors.Join(err, fmt.Errorf("the key may no longer deploy, but its pending changes were not ended; they can't be approved, and are ended before it may deploy again: %w", retireErr))
	}
	return err
}

// deployChanged records and announces a key that may deploy now, or no longer.
func (s Service) deployChanged(ctx adminserver.SessionContext, entry clientregistry.Entry, mayDeploy bool, err error) {
	s.audit(func(a AuditLogger) { a.LogClientDeployChangedContext(ctx, entry.Fingerprint, entry.Label, mayDeploy) })
	s.changed(protocol.EnrollmentChangeDeploy, entry.Fingerprint)
	outcome := "may no longer deploy"
	if mayDeploy {
		outcome = "may deploy"
	}
	if err != nil {
		s.warnf("client key %s (label %+q) %s, but the registry write is not yet durable: %v", entry.Fingerprint, entry.Label, outcome, err)
		return
	}
	s.logf("client key %s (label %+q) %s", entry.Fingerprint, entry.Label, outcome)
}

// endConnections flags the revoked connections under the store mutation
// lock, so no mutation admitted after the revocation finds them unflagged
// and one admitted before it has committed, then closes them outside the
// lock: closing writes to the network. Under the same hold it ends the
// revoked principals' pending changes: a filing admitted before the flags
// has landed by then, and none is admitted after. A retirement that does
// not complete leaves changes an approval refuses, since their filer is
// not enrolled, and the key's next enrollment ends them first.
func (s Service) endConnections(ctx adminserver.SessionContext, principals []string, flag func(Connections), closeConns func(Connections) int) int {
	s.MutationLock.Lock()
	if s.Connections != nil {
		flag(s.Connections)
	}
	for _, principal := range principals {
		if err := s.retireChangesLocked(ctx, principal); err != nil {
			s.warnf("the pending changes of %s were not ended: %v", principal, err)
		}
	}
	s.MutationLock.Unlock()
	if s.Connections == nil {
		return 0
	}
	return closeConns(s.Connections)
}

// endEarlierChangesLocked ends the changes principal's key filed before it
// was revoked, as it is about to be enrolled again: it must not find them
// pending, should their retirement at the revocation not have become
// durable. They are ended durably first, or the key is not enrolled. The
// caller holds the store mutation lock and enrolls the key under it.
func (s Service) endEarlierChangesLocked(ctx adminserver.SessionContext, principal string) error {
	if err := s.retireChangesLocked(ctx, principal); err != nil {
		return fmt.Errorf("the key's earlier changes could not be ended, so it was not enrolled; repair the cause and try again: %w", err)
	}
	return nil
}

func (s Service) retireChangesLocked(ctx adminserver.SessionContext, principal string) error {
	if s.Changes == nil {
		return nil
	}
	return s.Changes.RetireChangesLocked(adminserver.WithSessionContext(context.Background(), ctx), principal)
}

func (s Service) audit(log func(AuditLogger)) {
	if s.AuditLog != nil {
		log(s.AuditLog)
	}
}

func (s Service) changed(reason, fingerprint string) {
	if s.Changed != nil {
		s.Changed(reason, fingerprint)
	}
}

func (s Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s Service) logf(format string, args ...interface{}) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s Service) warnf(format string, args ...interface{}) {
	if s.Warnf != nil {
		s.Warnf(format, args...)
	}
}
