// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// GetPolicy returns the node's active policy documents.
func (s Service) GetPolicy() adminproto.PolicyView {
	return policyapply.View(s.Runtime.NodePolicy(), s.heldPolicyKeys(), "")
}

// GetPolicyDocumentAt returns one active policy document's exact bytes,
// refusing when ExpectedSnapshotSHA256 is set and the node's policy or
// context moved since that snapshot. It names no source token: an export
// reads token names with source_token_list, which needs policy.update.
func (s Service) GetPolicyDocumentAt(req adminproto.GetPolicyDocumentRequest) adminproto.PolicyDocumentResult {
	np, set := s.Runtime.PolicyState()
	// Without an expected snapshot the read neither computes the digest nor
	// fails when it can't be computed; snapshotAt compares only when one is
	// set.
	if req.ExpectedSnapshotSHA256 != "" && np != nil {
		if _, refused := s.snapshotAt(np, set, req); refused != nil {
			return *refused
		}
	}
	return policyapply.Document(np, req.Key)
}

// GetGoverningPolicyDocument returns the document that governs req.Key: its
// own, or else the node default, with the snapshot it was read at, from one
// read of the policy. It refuses as GetPolicyDocumentAt does when
// ExpectedSnapshotSHA256 names another snapshot.
func (s Service) GetGoverningPolicyDocument(req adminproto.GetPolicyDocumentRequest) adminproto.GoverningPolicyDocumentResult {
	np, set := s.Runtime.PolicyState()
	if np == nil {
		return adminproto.GoverningPolicyDocumentResult{PolicyDocumentResult: policyapply.Document(np, req.Key)}
	}
	snapshot, refused := s.snapshotAt(np, set, req)
	if refused != nil {
		return adminproto.GoverningPolicyDocumentResult{PolicyDocumentResult: *refused}
	}
	source := adminproto.PolicyKeyOwn
	doc := policyapply.Document(np, req.Key)
	if req.Key == policy.DefaultKey {
		source = adminproto.PolicyKeyDefault
	} else if doc.Code == protocol.ResultCodePolicyDocumentNotFound {
		source = adminproto.PolicyKeyDefault
		doc = policyapply.Document(np, policy.DefaultKey)
	}
	return adminproto.GoverningPolicyDocumentResult{PolicyDocumentResult: doc, Source: source, SnapshotSHA256: snapshot}
}

// snapshotAt returns np's snapshot digest with the ASA set it was read with,
// and a refusal when the digest can't be computed or req names another.
func (s Service) snapshotAt(np *policyruntime.NodePolicy, set *asaset.Set, req adminproto.GetPolicyDocumentRequest) (string, *adminproto.PolicyDocumentResult) {
	env := s.policyEnv(nil)
	env.ASASet = set
	_, snapshot, err := policyapply.Snapshot(env, np)
	if err != nil {
		return "", &adminproto.PolicyDocumentResult{Key: req.Key, Code: protocol.ResultCodePolicyContextUnavailable, Error: err.Error()}
	}
	if req.ExpectedSnapshotSHA256 != "" && !strings.EqualFold(snapshot, req.ExpectedSnapshotSHA256) {
		return "", &adminproto.PolicyDocumentResult{Key: req.Key, Code: protocol.ResultCodePolicySnapshotChanged, Error: "the node's policy or its context changed since the snapshot; read it again"}
	}
	return snapshot, nil
}

// GetPolicyContext returns the node's policy context with its digests,
// read with the policy under one lock.
func (s Service) GetPolicyContext() adminproto.PolicyContextView {
	np, set := s.Runtime.PolicyState()
	env := s.policyEnv(nil)
	env.ASASet = set
	return policyapply.ContextView(env, np)
}

// CheckPolicy validates candidate documents against the node's role and
// reports the key coverage the change would leave, without writing. On a
// cosigner, for a request whose session may read token names
// (req.SourceTokensReadable), it also warns of each source a document takes
// a token for that its selector has none of, from the live token index,
// one selector at a time.
func (s Service) CheckPolicy(req adminproto.CheckPolicyRequest) adminproto.CheckPolicyResult {
	current, set := s.Runtime.PolicyState()
	if current == nil {
		return adminproto.CheckPolicyResult{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	env := s.policyEnv(nil)
	env.ASASet = set
	if req.SourceTokensReadable && s.Runtime.NodeRole() == noderole.RoleCosigner {
		env.SourceTokens = s.Runtime.SourceTokenBindingsFor
	}
	return policyapply.Check(env, current, req)
}

// ApplyPolicy replaces policy documents in one generation commit and reloads
// the runtime from the committed generation.
func (s Service) ApplyPolicy(req adminproto.ApplyPolicyRequest) adminproto.ApplyPolicyResult {
	ir := s.Runtime
	var outcome policyapply.Outcome
	err := s.Deps.WithStoreMutation(func() error {
		return s.commitAndReload(ir, req, &outcome)
	})
	if err != nil {
		if errors.Is(err, keystore.ErrStoreLocked) {
			return adminproto.ApplyPolicyResult{Code: protocol.ErrCodeSignerLocked, Error: "identity is locked; unlock the signer before applying policy"}
		}
		return adminproto.ApplyPolicyResult{
			Code:                policyapply.Code(err, protocol.ResultCodePolicyApplyFailed),
			Error:               err.Error(),
			Errors:              outcome.Problems,
			CommitUncertain:     outcome.Uncertain,
			GenerationID:        outcome.GenerationID,
			BasePolicySetSHA256: outcome.BasePolicySetSHA256,
			PolicySetSHA256:     outcome.PolicySetSHA256,
		}
	}
	view := policyapply.View(ir.NodePolicy(), s.heldPolicyKeys(), outcome.GenerationID)
	return adminproto.ApplyPolicyResult{
		Success: true, Policy: &view,
		Changed:             outcome.GenerationID != "",
		GenerationID:        outcome.GenerationID,
		BasePolicySetSHA256: outcome.BasePolicySetSHA256,
		PolicySetSHA256:     outcome.PolicySetSHA256,
	}
}

// commitAndReload commits the change and reloads the runtime from the
// committed generation. outcome.Uncertain reports a commit that may have
// landed without the runtime following it; such a commit enters recovery
// here, before the caller releases the mutation lock, as restore does. Until
// a reload succeeds the runtime may still serve the superseded generation, so
// no key write or signing request may run in between.
func (s Service) commitAndReload(ir *productruntime.Runtime, req adminproto.ApplyPolicyRequest, outcome *policyapply.Outcome) error {
	// Recovery mode admits only the operations that resolve the store
	// (reconcile, rollback, restore, prune). Its keyring is open, but minting
	// a policy generation on top of a store that failed validation is not one
	// of them. Checked under the store mutation lock, so no state change races it.
	if ir.IsRecovery() {
		return policyapply.Error{Code: protocol.ResultCodeRecoveryBlocked, Msg: "the store is in recovery mode; reconcile, roll back, or restore it before applying policy"}
	}
	// The handler's state check ran before the request queued on this lock,
	// and a lock since then leaves the keyring open until its cleanup has
	// run, so an open keyring does not mean an unlocked signer. A commit there
	// whose reload failed would call SetRecovery on a locked signer, which
	// does nothing.
	if !ir.IsUnlocked() {
		return fmt.Errorf("signer is not unlocked: %w", keystore.ErrStoreLocked)
	}
	err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		var err error
		*outcome, err = policyapply.Commit(s.policyEnv(kr), req)
		return err
	})
	switch {
	case outcome.Uncertain:
		_, _ = ir.FollowCommit(genstore.Uncertain)
		return err
	case err != nil, outcome.GenerationID == "":
		return err
	}
	if _, err := ir.FollowCommit(genstore.Committed); err != nil {
		outcome.Uncertain = true
		return policyapply.Error{Code: protocol.ResultCodePolicyReloadFailed, Msg: "policy committed as generation " +
			outcome.GenerationID + " but runtime reload failed; signing is blocked pending recovery: " + err.Error()}
	}
	return nil
}

func (s Service) policyEnv(kr *crypto.Keyring) policyapply.Env {
	return policyapply.Env{
		Role:     s.Runtime.NodeRole(),
		DataDir:  s.Deps.DataDir(),
		Config:   s.Deps.Config(),
		KeyPaths: s.Deps.KeyPaths(),
		HeldKeys: s.heldPolicyKeys(),
		Keyring:  kr,
		Networks: s.networks(),
	}
}

func (s Service) heldPolicyKeys() map[string]bool {
	keyFiles, _ := s.Runtime.KeySnapshot()
	return policyapply.HeldPolicyKeys(s.Runtime.NodeRole(), keyFiles)
}
