// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"fmt"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/policyexport"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// WritePolicyExport writes an export of the documents a node returned, in
// the context view it sent with them, recording sourceTokens, the token
// bindings a SourceTokenBindings read gathered; nil records none
// (policyexport.Write).
func WritePolicyExport(dir string, docs []policyexport.Document, view adminproto.PolicyContextView, sourceTokens policy.ExternalTokenBindings, at time.Time) ([]string, error) {
	ctx, err := PolicyContextFromView(view)
	if err != nil {
		return nil, err
	}
	return policyexport.Write(dir, docs, ctx, view.PolicySetSHA256, view.SnapshotSHA256, sourceTokens, at)
}

// SourceTokenBindings gathers, a page at a time, the binding of every token
// a cosigner node holds, by selector and source, from its replies to
// source_token_list with no selector: what an export records. Each reply
// names the selector the next request starts after, until a reply leaves
// none out. The listing needs policy.update, as every read of token names
// does.
type SourceTokenBindings struct {
	bindings policy.ExternalTokenBindings
	pages    sourceTokenPages
}

// Add records one reply. It returns the after of the next request, and done
// once the listing is whole. A failed reply, or one that does not move the
// listing on, is an error, and then nothing gathered should be recorded.
func (c *SourceTokenBindings) Add(msg protocol.SourceTokenListResultMessage) (after string, done bool, err error) {
	if after, done, err = c.pages.next(msg); err != nil {
		return "", false, err
	}
	if c.bindings == nil {
		c.bindings = policy.ExternalTokenBindings{}
	}
	for _, listing := range msg.Selectors {
		for _, token := range listing.Tokens {
			if token.State == protocol.SourceTokenNeeded {
				continue
			}
			binding, err := policy.ParseExternalTokenBinding(token.Binding)
			if err != nil {
				return "", false, fmt.Errorf("source token list: %s token %s: %w", listing.Selector, token.Source, err)
			}
			if c.bindings[listing.Selector] == nil {
				c.bindings[listing.Selector] = map[string]policy.ExternalTokenBinding{}
			}
			c.bindings[listing.Selector][token.Source] = binding
		}
	}
	return after, done, nil
}

// sourceTokenPages follows a source_token_list read a page at a time: each
// reply names the selector the next request starts after, until a reply
// leaves none out.
type sourceTokenPages struct {
	after string
	pages int
}

// next takes one reply and returns the after of the next request, and done
// once the listing is whole. A failed reply, or one that does not move the
// listing on, is an error.
func (p *sourceTokenPages) next(msg protocol.SourceTokenListResultMessage) (after string, done bool, err error) {
	if !msg.Success {
		return "", false, protocol.WithCode(msg.Code, fmt.Errorf("source token list: %s", msg.Error))
	}
	if msg.Omitted == 0 {
		return "", true, nil
	}
	// A page lists at least one selector, so a whole listing takes at most
	// one page per selector a cosigner can have.
	p.pages++
	if len(msg.Selectors) == 0 || p.pages > policycontext.MaxSourceTokenSelectors {
		return "", false, errors.New("source token list: the node's listing does not move on")
	}
	after = msg.Selectors[len(msg.Selectors)-1].Selector
	if after == p.after {
		return "", false, errors.New("source token list: the node's listing does not move on")
	}
	p.after = after
	return after, false, nil
}

// Bindings is the binding of every token gathered so far, by selector and
// source.
func (c *SourceTokenBindings) Bindings() policy.ExternalTokenBindings {
	if c.bindings == nil {
		return policy.ExternalTokenBindings{}
	}
	return c.bindings
}

// PolicyContextFromView is the context a node described, checked against the
// digests it sent with it: a context whose contents do not produce its own
// digest, or a snapshot that is not the context's with its policy set, is
// refused rather than exported.
func PolicyContextFromView(view adminproto.PolicyContextView) (*policycontext.Context, error) {
	if !view.Success {
		return nil, fmt.Errorf("the node's policy context is unavailable: %s", view.Error)
	}
	networks := make(map[string]asaset.GenesisHash, len(view.Networks))
	for _, n := range view.Networks {
		genesis, err := asaset.ParseGenesisHash(n.GenesisHash)
		if err != nil {
			return nil, fmt.Errorf("network %q: %w", n.Network, err)
		}
		if _, dup := networks[n.Network]; dup {
			return nil, fmt.Errorf("network %q is listed twice", n.Network)
		}
		networks[n.Network] = genesis
	}
	assets := make([]asaset.Asset, 0, len(view.Assets))
	for _, a := range view.Assets {
		genesis, err := asaset.ParseGenesisHash(a.GenesisHash)
		if err != nil {
			return nil, fmt.Errorf("asset %d: %w", a.AssetID, err)
		}
		assets = append(assets, asaset.Asset{
			Identity: asaset.Identity{Genesis: genesis, AssetID: a.AssetID},
			Name:     a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: asaset.Origin(a.Origin),
		})
	}
	table, err := asaset.NewTable(assets)
	if err != nil {
		return nil, err
	}
	ctx, err := policycontext.FromParts(noderole.Role(view.NodeRole), networks, table, view.RulesVersion)
	if err != nil {
		return nil, err
	}
	if ctx.SHA256() != view.ContextSHA256 {
		return nil, errors.New("the node's policy context does not match its context_sha256")
	}
	if policycontext.SnapshotSHA256(view.ContextSHA256, view.PolicySetSHA256) != view.SnapshotSHA256 {
		return nil, errors.New("the node's snapshot_sha256 is not its context's with its policy set")
	}
	return ctx, nil
}

// PolicyViewFromMessage is the policy summary a get_policy reply carries,
// the inverse of adminproto.PolicyView.Wire.
func PolicyViewFromMessage(msg protocol.PolicyMessage) adminproto.PolicyView {
	view := adminproto.PolicyView{
		Success: msg.Success, NodeRole: msg.NodeRole, PolicySetSHA256: msg.PolicySetSHA256,
		GenerationID: msg.GenerationID, Code: msg.Code, Error: msg.Error,
	}
	for _, doc := range msg.Documents {
		view.Documents = append(view.Documents, adminproto.PolicyDocumentInfo{
			Key: doc.Key, SHA256: doc.SHA256, Size: doc.Size, SignedAtUnix: doc.SignedAtUnix,
		})
	}
	for _, key := range msg.Keys {
		view.Keys = append(view.Keys, adminproto.PolicyKeyStatus{Key: key.Key, Status: key.Status})
	}
	return view
}

// PolicyContextViewFromMessage is the policy context a get_policy_context reply carries,
// the inverse of the server's projection onto the wire.
func PolicyContextViewFromMessage(msg protocol.PolicyContextMessage) adminproto.PolicyContextView {
	view := adminproto.PolicyContextView{
		Success: msg.Success, NodeRole: msg.NodeRole, RulesVersion: msg.RulesVersion,
		ContextSHA256: msg.ContextSHA256, PolicySetSHA256: msg.PolicySetSHA256, SnapshotSHA256: msg.SnapshotSHA256,
		Code: msg.Code, Error: msg.Error,
	}
	for _, n := range msg.Networks {
		view.Networks = append(view.Networks, adminproto.PolicyNetwork{Network: n.Network, GenesisHash: n.GenesisHash})
	}
	for _, a := range msg.Assets {
		view.Assets = append(view.Assets, adminproto.ASAInfo{
			Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID, Name: a.Name,
			UnitName: a.UnitName, Decimals: a.Decimals, Origin: a.Origin,
		})
	}
	return view
}
