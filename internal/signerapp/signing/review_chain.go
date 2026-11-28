// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/txnreview"
)

// ReviewChain reads a review's accounts from the signer's node.
type ReviewChain interface {
	ReadAccounts(ctx context.Context, genesisHash []byte, accounts []types.Address) (chainread.AccountsView, error)
}

// DefaultReviewChainTimeout bounds the read a review makes before its prompt.
const DefaultReviewChainTimeout = 2 * time.Second

func (s *ApprovalService) reviewChainTimeout() time.Duration {
	if s.ReviewChainTimeout > 0 {
		return s.ReviewChainTimeout
	}
	return DefaultReviewChainTimeout
}

// addChainState reads each of the review's accounts from the signer's node
// and adds its balance. The chain's authorizer settles whether the review
// calls an account signable, by apshell's rule (cache.IsAccountSignable)
// less its authorization-kind check, which every spending key the signer
// holds passes: a rotating account the signer holds is signable at any
// stage, and any other account only when the signer holds an aplane key for
// its authorizer that is not a rotating account's, since a rotating key
// signs for its own account alone. The authorizer is not shown. The read
// also settles how a close-out reads (closeTarget), by the accounts as they
// stand before the request runs: a group that rekeys a close-out's target
// elsewhere carries that rekey's own critical warning. The read runs only
// once a request is to be put to an operator, after every gate, and what it
// reads decides nothing. A read that fails or runs past its deadline leaves the
// review saying why, and the prompt goes ahead.
//
// known is the set of addresses this signer holds an aplane key for,
// rotating those of them that are rotating accounts, and invalid those whose
// key is not a valid rekey target.
func (s *ApprovalService) addChainState(ctx context.Context, review *txnreview.Review, genesisHash []byte, known, rotating map[string]bool, invalid map[string]txnreview.InvalidRekeyTarget) {
	if s == nil || s.Chain == nil || review == nil || len(review.Parties) == 0 {
		return
	}
	var addresses []types.Address
	for _, party := range review.Parties {
		if address, err := types.DecodeAddress(party.Address); err == nil {
			addresses = append(addresses, address)
		}
	}
	timeout := s.reviewChainTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	view, err := s.Chain.ReadAccounts(ctx, genesisHash, addresses)
	if err == nil && len(view.Accounts) == 0 {
		for _, failure := range view.Failed {
			err = failure
			break
		}
	}
	if err != nil {
		review.Chain = &txnreview.ChainRead{Unavailable: chainUnavailableReason(err, timeout)}
		return
	}
	review.Chain = &txnreview.ChainRead{Round: view.Round}
	targets := map[string]txnreview.CloseTarget{}
	for i := range review.Parties {
		party := &review.Parties[i]
		address, err := types.DecodeAddress(party.Address)
		if err != nil {
			continue
		}
		if account, ok := view.Accounts[address]; ok {
			balance := account.MicroAlgos
			party.MicroAlgos = &balance
			authorizer := account.Authorizer.String()
			party.Signable = rotating[party.Address] || (known[authorizer] && !rotating[authorizer])
			targets[party.Address] = closeTarget(*party, authorizer, rotating, invalid)
		}
	}
	review.MarkCloseTargets(targets)
}

// closeTarget is what a close-out to a party the node reported says of it.
// Signable asks more than the party's standing: its authorizer's key must be
// a valid rekey target, one that can authorize an account, which a generic
// LogicSig's program, say, may not. A rotating account the signer holds is
// unknown, since its key signs on one network the review does not know.
func closeTarget(party txnreview.Party, authorizer string, rotating map[string]bool, invalid map[string]txnreview.InvalidRekeyTarget) txnreview.CloseTarget {
	_, notValid := invalid[authorizer]
	switch {
	case !party.Signable:
		return txnreview.CloseTargetNotSignable
	case rotating[party.Address] || notValid:
		return txnreview.CloseTargetUnknown
	default:
		return txnreview.CloseTargetSignable
	}
}

// chainUnavailableReason says why the chain was not read, without the
// package's own prefix.
func chainUnavailableReason(err error, timeout time.Duration) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("the node did not answer within %s", timeout)
	}
	return strings.TrimPrefix(err.Error(), chainread.ErrUnavailable.Error()+": ")
}
