// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"strings"
	"testing"
)

// deployForbiddenTransitive are packages the deploy commands' workflows must not
// reach by any chain of imports. A deployment reaches a node only over SSH with
// the client's own enrolled key, so it has no use for the admin protocol, its
// messages, its IPC and its transport, nor for the signer's store. It handles
// addresses, public keys and Witness Key IDs only, so it has no use for key
// generation, mnemonics or the signer's provider registrations either, the
// packages cmd/apshell/deps_test.go keeps from the shell. It dials each node for
// itself, so it stays off the shell's engine with its one signer connection, and
// it enrolls no key. It runs no plugin, and so asks no model.
var deployForbiddenTransitive = []string{
	modulePrefix + "/internal/protocol",
	modulePrefix + "/internal/adminproto",
	modulePrefix + "/internal/adminipc",
	modulePrefix + "/internal/transport",
	modulePrefix + "/internal/genstore",
	modulePrefix + "/internal/keystore",
	modulePrefix + "/internal/keygen",
	modulePrefix + "/internal/mnemonic",
	modulePrefix + "/internal/signing/ed25519/signerreg",
	modulePrefix + "/internal/signing/falcon1024/signerreg",
	modulePrefix + "/internal/signing/falcon1024/signerops",
	modulePrefix + "/lsig/dsafamily/signerreg",
	modulePrefix + "/lsig/signerreg",
	modulePrefix + "/internal/engine",
	modulePrefix + "/internal/engine/connect",
	modulePrefix + "/internal/clientenroll",
	modulePrefix + "/internal/plugin/manager",
}

// TestDeployStaysOffTheAdminProtocolAndTheStore is a layering constraint on
// internal/deployapp: it is an SSH client of nodes and never an admin. The binary
// rule in binary_dependencies_test.go keeps apshell off the store and off every
// signerapp package but the offline policy checks; this test adds the admin
// protocol, the signer-side registrations and the shell's engine, which are not
// under signerapp. It holds on every platform a release is built for.
func TestDeployStaysOffTheAdminProtocolAndTheStore(t *testing.T) {
	for _, goos := range releasePlatforms {
		t.Run(goos, func(t *testing.T) {
			imports := moduleImportsFor(t, goos)
			// A name that is no package would guard nothing.
			for _, pkg := range deployForbiddenTransitive {
				if _, ok := imports[pkg]; !ok {
					t.Errorf("%s is not a package", pkg)
				}
			}
			for _, pkg := range boundaryPackages(t, imports, []string{modulePrefix + "/internal/deployapp"}) {
				if path := dependencyPath(imports, pkg, deployForbiddenTransitive...); path != nil {
					t.Errorf("%s reaches %s", pkg, strings.Join(path, " -> "))
				}
			}
		})
	}
}
