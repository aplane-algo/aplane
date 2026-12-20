// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"errors"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/sourcetokens"
)

// DeleteSessionKey deletes a key for the enrolled client ctx names: one it
// generated over the connection this request arrived on, while the key has no
// policy or source tokens of its own. It is apart from DeleteKey, the
// administrator's, so that a request that lost its identity or its
// connection's set is refused, never taken for the administrator's.
func (s Service) DeleteSessionKey(ctx context.Context, address string) (*DeleteResult, *Error) {
	held, unlockMutation, err := s.lockHeldKey(ctx, address)
	if err != nil {
		return nil, err
	}
	defer unlockMutation()
	identity := auth.IdentityFromContext(ctx)
	if err := s.checkSessionDeletion(identity, held); err != nil {
		return nil, err
	}
	// A result beside an error is a key already archived, whose reload failed.
	result, err := s.deleteHeldKey(ctx, held)
	if result != nil {
		identity.SessionKeys.Remove(held.selector)
	}
	return result, err
}

// checkSessionDeletion decides whether identity's client may delete the key.
// The caller holds the mutation lock, which every key, policy and source token
// write takes, until the key is archived, so what it reads stays true.
func (s Service) checkSessionDeletion(identity *auth.Identity, held heldKey) *Error {
	const operatorCan = "; an operator can delete it with `apadmin key delete`"
	notCreatedHere := &Error{Kind: ErrorKeyDeleteRefused, Message: "this key was not created on this connection" + operatorCan}
	if identity == nil {
		return notCreatedHere
	}
	written, ok := identity.SessionKeys.Written(held.selector)
	if !ok {
		return notCreatedHere
	}
	if written != "" {
		now, err := keyFileDigest(held.keyFile)
		if err != nil {
			return deletionFailed(err)
		}
		if now != written {
			return &Error{Kind: ErrorKeyDeleteRefused, Message: "this key was written again since this connection created it" + operatorCan}
		}
	}
	// An operator may have deleted the key the client made and imported it
	// again. The store says whose the key is, not the published index, which
	// a failed reload leaves behind it.
	var info *keymgmt.KeyFileInfo
	if err := s.Runtime.WithKeyring(func(mk *crypto.Keyring) error {
		var infoErr error
		info, infoErr = keymgmt.DetectKeyInfoFromFileWithKeyring(held.keyFile, mk)
		return infoErr
	}); err != nil {
		return deletionFailed(err)
	}
	if info.GeneratedBy != identity.ID {
		return notCreatedHere
	}
	active, err := genstore.Resolve(held.paths)
	if err != nil {
		return deletionFailed(err)
	}
	hasPolicy, err := policy.HasKeyPolicy(active, held.selector)
	if err != nil {
		return deletionFailed(err)
	}
	if hasPolicy {
		return &Error{Kind: ErrorKeyDeleteRefused, Message: "this key has a policy of its own" + operatorCan}
	}
	_, hasTokens, err := sourcetokens.ArchivePath(active, held.selector)
	if err != nil {
		return deletionFailed(err)
	}
	if hasTokens {
		return &Error{Kind: ErrorKeyDeleteRefused, Message: "this key has source tokens of its own" + operatorCan}
	}
	usage, err := genstore.PreflightDeletedArchiveAppend(active, held.keyFile)
	if errors.Is(err, genstore.ErrDeletedArchiveFull) || (err == nil && !usage.LeavesReserve()) {
		return &Error{Kind: ErrorDeletedArchiveFull, Message: "the signer's deleted archive has no room for a client's deletion; an operator can make room with `apadmin archive prune`"}
	}
	if err != nil {
		return deletionFailed(err)
	}
	return nil
}
