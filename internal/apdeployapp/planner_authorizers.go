// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// readAuthorizers asks, for each rekey, who authorizes its account now: the
// target's node, once for the accounts of a network it can take in one
// request. A rekey whose account was read has its op's Authorizer, and any
// other is settled.
func (p *planner) readAuthorizers(rekeys []readyRekey) {
	for len(rekeys) > 0 {
		node, network := rekeys[0].op.Node, rekeys[0].rekey.Network
		limit := min(signerapi.MaxAuthorizerAccounts, p.chainReads[node])
		var batch, rest []readyRekey
		for _, r := range rekeys {
			if r.op.Node == node && r.rekey.Network == network && len(batch) < max(limit, 1) {
				batch = append(batch, r)
			} else {
				rest = append(rest, r)
			}
		}
		if limit == 0 {
			p.authorizersSpent(batch)
		} else {
			p.readBatch(node, network, batch)
		}
		rekeys = rest
	}
}

// readBatch reads the authorizers of batch's accounts on network through
// node. The node answers for a key this agent generated there, so the first
// target is named. What its algod says is its word: no other is asked.
func (p *planner) readBatch(node, network string, batch []readyRekey) {
	req := signerapi.AccountAuthorizersRequest{Network: network, Key: batch[0].target}
	for _, r := range batch {
		req.Accounts = append(req.Accounts, r.account)
	}
	p.chainReads[node] -= len(batch)
	var answer *signerapi.AccountAuthorizersResponse
	err := p.ask(node, func(ctx context.Context) (err error) {
		answer, err = p.clients[node].AccountAuthorizers(ctx, req)
		return err
	})
	var status *signerclient.HTTPStatusError
	genesis, _ := contextNetwork(p.views[node].context, network)
	unread := func(r readyRekey, why string) {
		r.op.set(StatusWaiting, CodeAuthorizerUnread, "%s did not say who authorizes %s on %s: %s. Try again; if it goes on, its operator checks networks.%s.algod there", node, r.rekey.Account, network, why, network)
	}
	unverifiable := func(r readyRekey, why string) {
		r.op.set(StatusBlocked, CodeRekeyUnverifiable, "%s could not say who authorizes %s on %s: %s; its operator checks networks.%s.algod there", node, r.rekey.Account, network, why, network)
	}
	switch {
	case errors.As(err, &status) && status.Code == signerapi.ErrCodeRateLimited:
		p.chainReads[node] = 0
		p.authorizersSpent(batch)
		return
	case err != nil && p.patience[node] <= 0:
		for _, r := range batch {
			r.op.set(StatusWaiting, CodeNodeSlow, "its authorizer was not read: the time %s has to answer is spent", node)
		}
		p.authorizersUnread(node, node+" answered too slowly for the time one run gives it")
		return
	case err != nil:
		settle := unread
		if invalidAnswer(err) {
			settle = unverifiable
		}
		for _, r := range batch {
			settle(r, err.Error())
		}
		return
	case answer.GenesisHash != genesis:
		for _, r := range batch {
			unverifiable(r, "it read the chain "+answer.GenesisHash+", and maps the network to "+genesis)
		}
		return
	}
	for _, r := range batch {
		if slices.Contains(answer.Unread, r.account) {
			unread(r, "its algod did not answer for the account")
			continue
		}
		i := slices.IndexFunc(answer.Accounts, func(a signerapi.AccountAuthorizer) bool { return a.Address == r.account })
		if i < 0 {
			unverifiable(r, "it answered without the account")
			continue
		}
		// The address goes into the commands people are given.
		address := answer.Accounts[i].Authorizer
		if _, err := types.DecodeAddress(address); err == nil {
			r.op.Authorizer = &RekeyAuthorizer{Address: address, Round: answer.Round}
		} else {
			unverifiable(r, fmt.Sprintf("it answered %q, which is no address", address))
		}
	}
}

// invalidAnswer reports whether a node did answer a request, and no later
// answer to the same would differ: it refused it, or sent what is no answer. A
// node that is unavailable, or did not get its answer across, is asked again.
func invalidAnswer(err error) bool {
	var status *signerclient.HTTPStatusError
	if errors.As(err, &status) {
		return status.StatusCode != http.StatusServiceUnavailable
	}
	var syntax *json.SyntaxError
	var shape *json.UnmarshalTypeError
	return errors.As(err, &syntax) || errors.As(err, &shape)
}

// authorizersSpent settles rekeys that the node's chain reads do not reach
// this time.
func (p *planner) authorizersSpent(rekeys []readyRekey) {
	node := rekeys[0].op.Node
	for _, r := range rekeys {
		r.op.set(StatusWaiting, CodeRateLimited, "its authorizer was not read: %s's chain reads for this minute are spent", node)
	}
	p.authorizersUnread(node, fmt.Sprintf("%s answers at most %d chain reads a minute, asset lookups among them", node, maxChainReads))
}

func (p *planner) authorizersUnread(node, why string) {
	p.partial(node, why+", so not every rekeyed account's authorizer was read. Run apdeploy deployment status after a minute")
}
