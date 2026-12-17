// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyauthor

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/asa"
	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policyadmission"
	"github.com/aplane-algo/aplane/internal/policycontext"
)

// NodeContext is the node a workspace's documents are for: its role, networks
// and ASA set. A workspace with one checks its documents against that node,
// and reports what the node would refuse to admit as errors. It is either an
// export of the node, an offline snapshot the node may have moved on from
// (which apadmin policy apply checks), or the live node apadmin is connected
// to.
type NodeContext struct {
	Context *policycontext.Context
	// Live reports that the context is the connected node's own, as apadmin
	// read it, not an export.
	Live       bool
	ExportedAt time.Time
	// Path is the context file it was read from.
	Path string
	// SourceTokens is, for every selector that had a token at the export,
	// the binding of each token it had, by source name: a selector it does
	// not list had none. nil when the export recorded no tokens, and then
	// nothing is said of tokens.
	SourceTokens policy.ExternalTokenBindings
}

// sourceTokenBindings returns the bindings of selector's tokens at the
// export, and known: false when the export recorded no tokens. A selector
// the recorded tokens do not list, with or without a document at the
// export, had none, known.
func (n *NodeContext) sourceTokenBindings(selector string) (map[string]policy.ExternalTokenBinding, bool) {
	if n == nil || n.SourceTokens == nil {
		return nil, false
	}
	return n.SourceTokens[selector], true
}

// LiveNodeContext is the context of the node apadmin is connected to.
func LiveNodeContext(ctx *policycontext.Context) *NodeContext {
	return &NodeContext{Context: ctx, Live: true}
}

// Describe says where the context comes from and how old it is, for a
// result or a status line.
func (n *NodeContext) Describe(now time.Time) string {
	if n == nil {
		return "built-in networks and assets only; no node context"
	}
	if n.Live {
		return fmt.Sprintf("the live %s node", n.Context.Role())
	}
	return fmt.Sprintf("the %s node exported to %s %s ago (an offline snapshot)",
		n.Context.Role(), n.Path, age(now.Sub(n.ExportedAt)))
}

func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d minute(s)", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hour(s)", int(d/time.Hour))
	default:
		return fmt.Sprintf("%d day(s)", int(d/(24*time.Hour)))
	}
}

// Networks is the node's network mapping, exactly as exported: the editor's
// own built-in networks are not merged in.
func (n *NodeContext) Networks(now time.Time) (Networks, error) {
	if n == nil {
		return BuiltinNetworks(), nil
	}
	byHash := map[string]string{}
	for token, genesis := range n.Context.Networks() {
		byHash[genesis.String()] = token
	}
	resolver, err := apconfig.GenesisHashNetworkResolverOf(byHash)
	if err != nil {
		return Networks{}, err
	}
	return Networks{Resolver: resolver, Source: "networks of " + n.Describe(now)}, nil
}

// Lookup is the node's ASA table, exactly as exported, for labels and
// amounts; without a node context, the built-in table.
func (n *NodeContext) Lookup() AssetLookup {
	if n == nil {
		return asa.BuiltinMetadata
	}
	ctx := n.Context
	return func(network string, assetID uint64) (asa.Metadata, bool) {
		a, ok := ctx.Asset(network, assetID)
		if !ok {
			return asa.Metadata{}, false
		}
		source := asa.SourceBuiltin
		if a.Origin == asaset.OriginOperator {
			source = "confirmed on the node"
		}
		return asa.Metadata{Network: network, AssetID: assetID, Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Source: source}, true
	}
}

// AssetNamed is the ID of the asset ref names on network: an asset whose
// unit name or name is ref, ASCII case and the ASCII spaces around the
// asset's aside, in the node's ASA table. Every other byte is compared
// exactly, so a lookalike letter never matches a plain name. The built-in
// assets are searched first, and only when none is named ref, those the
// node's operator confirmed; a name two assets at the same rank share is
// refused, as is one no asset has. Without a node context the built-in
// assets alone are searched.
func (n *NodeContext) AssetNamed(network, ref string) (uint64, error) {
	ctx := builtinContext(noderole.RoleSigner)
	if n != nil {
		ctx = n.Context
	}
	if ctx == nil {
		return 0, fmt.Errorf("no network mapping is available")
	}
	genesis, ok := ctx.Networks()[network]
	if !ok {
		if n == nil {
			return 0, fmt.Errorf("network %q is not a built-in network, and the node's own networks are not loaded", network)
		}
		return 0, fmt.Errorf("network %q is not one this node maps", network)
	}
	var builtin, confirmed []uint64
	for _, a := range ctx.Assets().Assets() {
		if a.Genesis != genesis || (!sameASCIIFold(strings.Trim(a.UnitName, " \t"), ref) && !sameASCIIFold(strings.Trim(a.Name, " \t"), ref)) {
			continue
		}
		if a.Origin == asaset.OriginBuiltin {
			builtin = append(builtin, a.AssetID)
		} else {
			confirmed = append(confirmed, a.AssetID)
		}
	}
	for _, ids := range [][]uint64{builtin, confirmed} {
		switch len(ids) {
		case 0:
			continue
		case 1:
			return ids[0], nil
		}
		slices.Sort(ids)
		names := make([]string, len(ids))
		for i, id := range ids {
			names[i] = strconv.FormatUint(id, 10)
		}
		return 0, fmt.Errorf("%q names %d assets on %s (%s); enter the asset's ID", ref, len(ids), network, strings.Join(names, ", "))
	}
	if n == nil {
		return 0, fmt.Errorf("no built-in asset on %s is named %q, and the node's own ASA set is not loaded; enter the asset's ID", network, ref)
	}
	return 0, fmt.Errorf("no asset on %s is named %q in this node's ASA set; enter the asset's ID", network, ref)
}

// plainAssetName reports whether ref can name an asset for AssetNamed: ASCII
// letters, digits, '.', '_' and '-', with a letter among them, so it is
// never an ID, a wildcard or a set reference.
func plainAssetName(ref string) bool {
	letter := false
	for i := 0; i < len(ref); i++ {
		switch c := ref[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
			letter = true
		case '0' <= c && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return letter
}

// sameASCIIFold reports whether a and b are equal but for ASCII case.
// Unlike strings.EqualFold it folds nothing outside ASCII.
func sameASCIIFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// builtinContext is what an editor knows of a role's node without its
// export: the built-in networks and assets.
func builtinContext(role noderole.Role) *policycontext.Context {
	ctx, err := policycontext.New(role, apconfig.DefaultGenesisHashNetworkResolver(), asaset.Empty())
	if err != nil {
		return nil
	}
	return ctx
}

// checkAdmission adds the problems a node would raise when admitting f's
// document. Against a node context they are errors, since the node refuses
// what they describe; against the built-in tables alone they are warnings,
// since the node may know a network or asset the editor does not.
func (w *Workspace) checkAdmission(f *File) {
	if f.Document == nil || f.Role == "" {
		return
	}
	severity, ctx, note := SeverityWarning, builtinContext(f.Role), " (checked against the built-in networks and assets only, without the node's own)"
	if w.Node != nil {
		if f.Role != w.Node.Context.Role() {
			return
		}
		severity, ctx, note = SeverityError, w.Node.Context, ""
	}
	if ctx == nil {
		return
	}
	for _, p := range policyadmission.Check(f.Document, ctx) {
		w.Problems = append(w.Problems, Problem{Path: f.Path, Pointer: p.Pointer, Severity: severity, RuleID: p.RuleID, Message: p.Message + note})
	}
	w.checkSourceTokens(f)
}

// checkSourceTokens warns of each source f's document declares a token for
// that its selector had none of at the export, or had one set for another
// destination. It says nothing unless the export positively knows the
// selector's tokens: which tokens are set is not in the files.
func (w *Workspace) checkSourceTokens(f *File) {
	if w.Node == nil || f.Role != w.Node.Context.Role() {
		return
	}
	bindings, known := w.Node.sourceTokenBindings(f.Document.Key)
	if !known {
		return
	}
	for _, a := range f.Document.MissingTokenAdvisories(bindings) {
		w.Problems = append(w.Problems, Problem{Path: f.Path, Pointer: a.Pointer, Severity: SeverityWarning, RuleID: a.RuleID, Message: a.Message})
	}
}
