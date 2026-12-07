// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"go/ast"
	"slices"
	"strconv"
	"testing"
)

// followerMaskMessages are the packages whose Message binds a leader's
// follower mask: group authorization (the v2 hash bases) and the cosigner's
// message (cosigner2).
var followerMaskMessages = map[string]string{
	"github.com/aplane-algo/aplane/internal/groupauth":        "groupauth",
	"github.com/aplane-algo/aplane/internal/cosigner/message": "message",
}

// followerMaskSites are the production functions reviewed to call them, keyed
// "file:function" with the package's short name. Signing takes the mask from
// the positions the gates judged: the executor (signCryptoKey, from
// approvedFollowerMasks), the base component path (signBaseComponents, the
// same), and the cosigner (cosignerMessages, from the gates' intersection,
// for bindCosignerMessages). Assembly (assembleCosignedTarget) only verifies signatures
// the client hands it, over masks from the named targets.
var followerMaskSites = map[string][]string{
	"internal/signerapp/signing/execution.go:signCryptoKey":              {"groupauth"},
	"internal/signerapp/signing/host_cosigner.go:signBaseComponents":     {"groupauth"},
	"internal/signerapp/signing/host_cosigner.go:assembleCosignedTarget": {"groupauth", "message"},
	"internal/signerapp/signing/cosigner_policy.go:cosignerMessages":     {"message"},
}

// TestFollowerMaskMessagesStayAtReviewedSites keeps every production
// reference to the two Message functions at a reviewed site: a call, or the
// function taken as a value, in a function or a package-level declaration. A
// follower mask built from the group's transactions matches the one the
// leader's program computes whatever the gates judged, which makes the
// chain's check decorative; the mask has to come from the gates. The mask is
// a required argument, so no path can sign without stating its coverage; this
// test makes a new path that does so a change to this list, which is where
// its provenance gets reviewed. It reads names, not data flow: a listed site
// is trusted as reviewed.
func TestFollowerMaskMessagesStayAtReviewedSites(t *testing.T) {
	found := map[string][]string{}
	forEachProductionFile(t, func(rel string, parsed *ast.File) {
		aliases := followerMaskAliases(t, rel, parsed)
		if len(aliases) == 0 {
			return
		}
		for _, decl := range parsed.Decls {
			site := rel + ":<package level>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				site = rel + ":" + fn.Name.Name
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != "Message" {
					return true
				}
				ident, ok := selector.X.(*ast.Ident)
				if !ok {
					return true
				}
				short, watched := aliases[ident.Name]
				if !watched {
					return true
				}
				if !slices.Contains(followerMaskSites[site], short) {
					t.Errorf("%s refers to %s.Message, which binds a follower mask; the mask must come from the gates' judged positions, so add the site to followerMaskSites once its provenance is reviewed", site, short)
				}
				if !slices.Contains(found[site], short) {
					found[site] = append(found[site], short)
				}
				return true
			})
		}
	})
	// A listed site that no longer refers to it is stale: drop it, or follow its
	// rename, so the list stays the reviewed set.
	for site, packages := range followerMaskSites {
		for _, short := range packages {
			if !slices.Contains(found[site], short) {
				t.Errorf("followerMaskSites lists %s for %s.Message, which it no longer refers to", site, short)
			}
		}
	}
	if len(found) == 0 {
		t.Fatal("no Message reference found; the scan is not reading the signing package")
	}
}

// followerMaskAliases maps the names a file imports the watched packages
// under to their short names. A blank or dot import hides its references
// from the scan, so it is refused.
func followerMaskAliases(t *testing.T, rel string, parsed *ast.File) map[string]string {
	t.Helper()
	aliases := map[string]string{}
	for _, spec := range parsed.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		short, watched := followerMaskMessages[path]
		if !watched {
			continue
		}
		name := short
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "_" || name == "." {
			t.Errorf("%s imports %s as %q; import it by name so its Message references can be checked", rel, path, name)
			continue
		}
		aliases[name] = short
	}
	return aliases
}
