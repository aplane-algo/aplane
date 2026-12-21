// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
)

const OnlineTimeout = 10 * time.Second

// OnlineRunner runs policy commands against a running daemon over admin IPC.
type OnlineRunner struct {
	Session OnlineSession
}

// Run runs a validated command that needs the node. apadmin validates the
// command and answers the forms that need none (Command.NeedsNoNode) itself.
func (r OnlineRunner) Run(ctx context.Context, command Command, streams Streams) error {
	streams = streams.normalized()
	return r.withBackend(streams, command.readsStdin(), func(backend onlineBackend) error {
		if command.Verb == VerbPreset {
			return runPreset(command, streams, backend)
		}
		return run(ctx, command, streams, backend)
	})
}

// withBackend opens an unlocked session, runs work on it and closes it.
// readsStdin says the command's own input is on stdin, so the passphrase
// cannot be.
func (r OnlineRunner) withBackend(streams Streams, readsStdin bool, work func(onlineBackend) error) error {
	if r.Session == nil {
		return fmt.Errorf("admin policy session is required")
	}
	streams = streams.normalized()
	passphrase, err := ReadPassphrase(streams.Stdin, streams.Stderr, readsStdin)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(passphrase)

	if err := r.Session.Dial(); err != nil {
		return err
	}
	defer r.Session.Close()
	if err := authenticateAndUnlock(r.Session, passphrase); err != nil {
		return err
	}
	return work(onlineBackend{session: r.Session})
}

// onlineBackend sends policy requests to the daemon.
type onlineBackend struct {
	session OnlineSession
}

var onlineRequestSeq atomic.Uint64

func onlineRequestID(prefix string) string {
	return fmt.Sprintf("apadmin-%s-%d", prefix, onlineRequestSeq.Add(1))
}

func (b onlineBackend) Get(context.Context) (adminproto.PolicyView, error) {
	var msg protocol.PolicyMessage
	err := b.roundTrip(protocol.GetPolicyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetPolicy, ID: onlineRequestID("policy")},
	}, protocol.MsgTypePolicy, &msg)
	return apadminapp.PolicyViewFromMessage(msg), err
}

func (b onlineBackend) Context(context.Context) (adminproto.PolicyContextView, error) {
	var msg protocol.PolicyContextMessage
	err := b.roundTrip(protocol.GetPolicyContextMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetPolicyContext, ID: onlineRequestID("policy-context")},
	}, protocol.MsgTypePolicyContext, &msg)
	return apadminapp.PolicyContextViewFromMessage(msg), err
}

func (b onlineBackend) Document(_ context.Context, key, expectedSnapshot string) (adminproto.PolicyDocumentResult, error) {
	var msg protocol.PolicyDocumentMessage
	err := b.roundTrip(protocol.GetPolicyDocumentMessage{
		BaseMessage:            protocol.BaseMessage{Type: protocol.MsgTypeGetPolicyDocument, ID: onlineRequestID("policy-document")},
		Key:                    key,
		ExpectedSnapshotSHA256: expectedSnapshot,
	}, protocol.MsgTypePolicyDocument, &msg)
	return adminproto.PolicyDocumentResult{
		Success: msg.Success, Key: msg.Key, Document: msg.Document, SHA256: msg.SHA256,
		SignedAtUnix: msg.SignedAtUnix, Code: msg.Code, Error: msg.Error,
	}, err
}

// SourceTokenBindings reads the node's whole source token listing, a page
// at a time. It needs policy.update; a session without it is refused, and
// then the tokens are not known.
func (b onlineBackend) SourceTokenBindings(context.Context) (policy.ExternalTokenBindings, error) {
	var gathered apadminapp.SourceTokenBindings
	after := ""
	for {
		var msg protocol.SourceTokenListResultMessage
		if err := b.roundTrip(protocol.SourceTokenListMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenList, ID: onlineRequestID("source-token-list")},
			After:       after,
		}, protocol.MsgTypeSourceTokenListResult, &msg); err != nil {
			return nil, err
		}
		next, done, err := gathered.Add(msg)
		if err != nil {
			return nil, err
		}
		if done {
			return gathered.Bindings(), nil
		}
		after = next
	}
}

func (b onlineBackend) Check(_ context.Context, req adminproto.CheckPolicyRequest) (adminproto.CheckPolicyResult, error) {
	var msg protocol.CheckPolicyResultMessage
	err := b.roundTrip(protocol.CheckPolicyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeCheckPolicy, ID: onlineRequestID("check-policy")},
		Documents:   documentsToWire(req.Documents),
		Remove:      req.Remove,
	}, protocol.MsgTypeCheckPolicyResult, &msg)
	return adminproto.CheckPolicyResult{
		Success: msg.Success, Valid: msg.Valid,
		Errors: policyreview.ProblemsFromWire(msg.Errors), Warnings: policyreview.ProblemsFromWire(msg.Warnings),
		Code: msg.Code, Error: msg.Error,
	}, err
}

func (b onlineBackend) Apply(_ context.Context, req adminproto.ApplyPolicyRequest) (adminproto.ApplyPolicyResult, error) {
	var msg protocol.ApplyPolicyResultMessage
	err := b.roundTrip(protocol.ApplyPolicyMessage{
		BaseMessage:             protocol.BaseMessage{Type: protocol.MsgTypeApplyPolicy, ID: onlineRequestID("apply-policy")},
		Documents:               documentsToWire(req.Documents),
		Remove:                  req.Remove,
		ExpectedPolicySetSHA256: req.ExpectedPolicySetSHA256,
		ExpectedSnapshotSHA256:  req.ExpectedSnapshotSHA256,
	}, protocol.MsgTypeApplyPolicyResult, &msg)
	result := adminproto.ApplyPolicyResult{
		Success: msg.Success, Errors: policyreview.ProblemsFromWire(msg.Errors),
		CommitUncertain: msg.CommitUncertain, Code: msg.Code, Error: msg.Error,
	}
	if msg.Policy != nil {
		view := apadminapp.PolicyViewFromMessage(*msg.Policy)
		result.Policy = &view
	}
	return result, err
}

func (b onlineBackend) roundTrip(request any, wantType string, response any) error {
	return b.roundTripWithin(request, wantType, response, OnlineTimeout)
}

// roundTripWithin is roundTrip with the wait for the answer bounded by
// timeout.
func (b onlineBackend) roundTripWithin(request any, wantType string, response any, timeout time.Duration) error {
	raw, err := b.session.SendAndReceive(request, timeout)
	if err != nil {
		return err
	}
	base, err := protocol.ParseAdminBaseMessage(raw)
	if err != nil {
		return err
	}
	if base.Type == protocol.MsgTypeError {
		var message protocol.ErrorMessage
		if err := json.Unmarshal(raw, &message); err != nil {
			return fmt.Errorf("decode admin error response: %w", err)
		}
		return protocol.WithCode(message.Code, fmt.Errorf("%s", strings.TrimSpace(message.Error)))
	}
	if base.Type != wantType {
		return fmt.Errorf("unexpected response type %q, want %q", base.Type, wantType)
	}
	return json.Unmarshal(raw, response)
}

// busyRetry is how long a store inspection waits before asking again while
// the node answers store_busy; inspectionTimeout bounds the whole read.
const busyRetry = 100 * time.Millisecond

var inspectionTimeout = OnlineTimeout

// inspectionRead sends a read the node makes as a store inspection, again
// while it answers store_busy, as every client of one does, each attempt
// bounded by the time left, until inspectionTimeout passes. Each answer is
// decoded afresh: a later one omits the code an earlier carried.
func inspectionRead[T any](backend onlineBackend, build func() any, wantType string, code func(*T) string) (T, error) {
	deadline := time.Now().Add(inspectionTimeout)
	for {
		var msg T
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return msg, protocol.WithCode(protocol.ResultCodeStoreBusy, fmt.Errorf("the store stayed busy; try again"))
		}
		if err := backend.roundTripWithin(build(), wantType, &msg, remaining); err != nil {
			return msg, err
		}
		if code(&msg) != protocol.ResultCodeStoreBusy {
			return msg, nil
		}
		if time.Until(deadline) < busyRetry {
			// Too little time left for another attempt to be answered.
			return msg, protocol.WithCode(protocol.ResultCodeStoreBusy, fmt.Errorf("the store stayed busy; try again"))
		}
		time.Sleep(busyRetry)
	}
}

func documentsToWire(docs []adminproto.PolicyDocument) []protocol.PolicyDocumentWire {
	out := make([]protocol.PolicyDocumentWire, 0, len(docs))
	for _, doc := range docs {
		out = append(out, protocol.PolicyDocumentWire{Key: doc.Key, Document: doc.Document})
	}
	return out
}

func authenticateAndUnlock(session OnlineSession, passphrase []byte) error {
	if _, err := session.Authenticate(passphrase, OnlineTimeout); err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	status, err := session.WaitForStatus(OnlineTimeout)
	if err != nil {
		return fmt.Errorf("read signer status: %w", err)
	}
	if status.State != "locked" {
		return nil
	}
	result, err := session.Unlock(passphrase, OnlineTimeout)
	if err != nil {
		return fmt.Errorf("unlock signer: %w", err)
	}
	if !result.Success {
		if result.Error != "" {
			return fmt.Errorf("unlock signer: %s", result.Error)
		}
		return fmt.Errorf("unlock signer failed")
	}
	return nil
}
