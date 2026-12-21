// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package arch pins module-wide dependency direction. Per-binary link-set
// guards (e.g. the daemon not compiling its own HTTP client) live next to
// the binary in cmd/apsigner/deps_test.go; this package polices edges that
// span the whole tree.
package arch_test

import (
	"slices"
	"strings"
	"testing"
)

const modulePrefix = "github.com/aplane-algo/aplane"

// signerappExceptions are shared packages with a known, tracked dependency on
// internal/signerapp, and the packages of it each may import. Do not add
// entries here to make a build pass; either the new package belongs under
// internal/signerapp, or the type it needs belongs in a neutral leaf package.
var signerappExceptions = map[string][]string{
	// apdeploy checks a deployment's policy documents before it files them,
	// offline, as appolicy does: these are the packages of that check, and
	// the only signerapp packages the binary rule lets apdeploy link.
	modulePrefix + "/internal/apdeployapp": {
		modulePrefix + "/internal/signerapp/externalcheck",
		modulePrefix + "/internal/signerapp/policyauthor",
		modulePrefix + "/internal/signerapp/policyeval",
		modulePrefix + "/internal/signerapp/policytext",
	},
}

// TestSharedPackagesDoNotImportSignerapp pins the server boundary: packages
// under internal/signerapp are signer-daemon internals, and shared code in
// the internal/ root, lsig/, and pkg/ must not import them. Signer-owned
// packages live under internal/signerapp/ instead (storemut, policyeditor and
// signertui moved there for exactly this reason).
func TestSharedPackagesDoNotImportSignerapp(t *testing.T) {
	imports := moduleImports(t)

	for pkg, imps := range imports {
		if !policed(pkg) {
			continue
		}
		for _, imp := range imps {
			if strings.HasPrefix(imp, modulePrefix+"/internal/signerapp") && !slices.Contains(signerappExceptions[pkg], imp) {
				t.Errorf("%s imports %s: shared packages must not depend on signer-daemon internals; move the package under internal/signerapp/ or hoist the shared type into a neutral leaf package", pkg, imp)
			}
		}
	}
}

// TestSignerappExceptionsStayCurrent fails when a tracked exception no longer
// imports signerapp, so the allowlist shrinks as the remaining layering work
// lands instead of rotting.
func TestSignerappExceptionsStayCurrent(t *testing.T) {
	imports := moduleImports(t)

	stillImports := make(map[string]bool, len(signerappExceptions))
	for pkg, imps := range imports {
		if _, ok := signerappExceptions[pkg]; !ok {
			continue
		}
		for _, imp := range imps {
			if strings.HasPrefix(imp, modulePrefix+"/internal/signerapp") {
				stillImports[pkg] = true
			}
		}
	}
	for pkg := range signerappExceptions {
		if !stillImports[pkg] {
			t.Errorf("%s no longer imports internal/signerapp; remove its exception", pkg)
		}
	}
}

// templateInfraPackages are lsig packages that are template infrastructure
// rather than concrete DSA families; shared code may import them.
var templateInfraPackages = map[string]bool{
	modulePrefix + "/lsig/generictemplate": true,
	modulePrefix + "/lsig/composeddsa":     true,
}

// familyImportExceptions are shared packages with a known, tracked dependency
// on a concrete DSA-family package. Do not add entries to make a build pass;
// family-specific behavior belongs in the family's lsig tree, registered
// through the core registries.
var familyImportExceptions = map[string]string{
	// The cosigned component sign/assemble flow is Falcon-only by design until
	// family-neutral component ops exist.
	modulePrefix + "/internal/signerapp/signing": "cosigned component flow is falcon-only pending neutral component ops",
}

// isLsigImport reports whether imp is any package in the lsig tree,
// including the root package, so the rule cannot be bypassed by importing a
// parent package that happens not to carry the trailing slash.
func isLsigImport(imp string) bool {
	return imp == modulePrefix+"/lsig" || strings.HasPrefix(imp, modulePrefix+"/lsig/")
}

// TestSharedPackagesDoNotImportDSAFamilies pins the algorithm-family boundary:
// core code under internal/ and pkg/ must stay family-agnostic. Concrete
// family packages under lsig hook into core through
// registries (keygen, mnemonic, lsigprovider, component-pair validators), so
// the production edge points strictly lsig -> internal. Template
// infrastructure (generictemplate, composeddsa) is exempt; spec-frozen size
// literals with test-only cross-checks are the sanctioned pattern for
// vocabulary packages (see internal/cosigner/keytypes).
func TestSharedPackagesDoNotImportDSAFamilies(t *testing.T) {
	imports := moduleImports(t)

	for pkg, imps := range imports {
		if !strings.HasPrefix(pkg, modulePrefix+"/internal/") && !strings.HasPrefix(pkg, modulePrefix+"/pkg") {
			continue
		}
		if _, ok := familyImportExceptions[pkg]; ok {
			continue
		}
		for _, imp := range imps {
			if isLsigImport(imp) && !templateInfraPackages[imp] {
				t.Errorf("%s imports %s: core packages must stay algorithm-family-agnostic; register family behavior through the core registries instead", pkg, imp)
			}
		}
	}
}

// TestSignatureConstructionsStayClientSafe keeps the catalog a leaf. Clients link
// it, so it holds shapes and verification sequences only: no family package, no
// signing implementation, no composer.
func TestSignatureConstructionsStayClientSafe(t *testing.T) {
	allowed := map[string]bool{
		modulePrefix + "/internal/falcon1024params": true,
		modulePrefix + "/internal/witness":          true,
		// The shared key-type normalization. It imports no module package, so it
		// brings in no signing, verification or family code.
		modulePrefix + "/internal/keytypecatalog": true,
	}
	imports, ok := moduleImports(t)[modulePrefix+"/internal/sigconstruction"]
	if !ok {
		t.Fatal("internal/sigconstruction is missing from the module")
	}
	for _, imp := range imports {
		if strings.HasPrefix(imp, modulePrefix) && !allowed[imp] {
			t.Errorf("internal/sigconstruction imports %s", imp)
		}
	}
}

// TestSignatureVerificationHoldsNoAuthority keeps shared verification on public
// inputs: it can't reach the signer's signing paths, a credential, or a family
// package. A primitive library it verifies with may sign too.
func TestSignatureVerificationHoldsNoAuthority(t *testing.T) {
	allowed := map[string]bool{
		modulePrefix + "/internal/falcon1024params": true,
		modulePrefix + "/internal/sigconstruction":  true,
		// The SLH-DSA primitive, the module's own counterpart of the external
		// Falcon library. Like that library it can also sign, but it holds no
		// key: verification reaches it with public inputs only.
		modulePrefix + "/internal/crypto/slhdsa": true,
		// The leanSPHINCS primitive, likewise.
		modulePrefix + "/internal/crypto/leansphincs": true,
	}
	imports, ok := moduleImports(t)[modulePrefix+"/internal/sigconstruction/verify"]
	if !ok {
		t.Fatal("internal/sigconstruction/verify is missing from the module")
	}
	for _, imp := range imports {
		if strings.HasPrefix(imp, modulePrefix) && !allowed[imp] {
			t.Errorf("internal/sigconstruction/verify imports %s", imp)
		}
	}
}

// TestFamilyImportExceptionsStayCurrent fails when a tracked concrete-family
// import disappears, so the allowlist shrinks as family-neutral registries land.
func TestFamilyImportExceptionsStayCurrent(t *testing.T) {
	imports := moduleImports(t)

	stillImports := make(map[string]bool, len(familyImportExceptions))
	for pkg, imps := range imports {
		if _, ok := familyImportExceptions[pkg]; !ok {
			continue
		}
		for _, imp := range imps {
			if isLsigImport(imp) && !templateInfraPackages[imp] {
				stillImports[pkg] = true
			}
		}
	}
	for pkg := range familyImportExceptions {
		if !stillImports[pkg] {
			t.Errorf("%s no longer imports concrete DSA-family packages; remove its exception", pkg)
		}
	}
}

func policed(pkg string) bool {
	switch {
	case strings.HasPrefix(pkg, modulePrefix+"/internal/signerapp"):
		return false
	case strings.HasPrefix(pkg, modulePrefix+"/internal/"),
		strings.HasPrefix(pkg, modulePrefix+"/lsig"),
		strings.HasPrefix(pkg, modulePrefix+"/pkg"):
		return true
	default:
		return false
	}
}

// TestKeyFileFormatDoesNotImportTemplateRegistry keeps internal/keys a key
// file format package. Comparing a key's stored template fingerprint with the
// registered template is template provenance and lives in lsigprovider.
func TestKeyFileFormatDoesNotImportTemplateRegistry(t *testing.T) {
	for _, imp := range moduleImports(t)[modulePrefix+"/internal/keys"] {
		if imp == modulePrefix+"/internal/lsigprovider" {
			t.Errorf("internal/keys imports %s; template provenance belongs in lsigprovider", imp)
		}
	}
}
