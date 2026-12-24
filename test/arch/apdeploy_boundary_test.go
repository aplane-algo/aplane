// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package arch_test

import (
	"strings"
	"testing"
)

// apdeployPackagePrefixes are apdeploy's own packages, with any subpackage
// either gains: the command, an adapter, and its workflows.
var apdeployPackagePrefixes = []string{
	modulePrefix + "/cmd/apdeploy",
	modulePrefix + "/internal/apdeployapp",
}

// apdeployForbiddenTransitive are packages apdeploy must not reach by any chain
// of imports. apdeploy reaches a node only over SSH with its own enrolled agent
// key, so it has no use for the admin protocol, its messages, its IPC and its
// transport, nor for the signer's store. It handles addresses, public keys
// and Witness Key IDs only, so it has no use for key generation, mnemonics
// or the signer's provider registrations either, the packages
// cmd/apshell/deps_test.go keeps from the shell. It shares
// apshell's endpoints and pinned host keys, which are files, and nothing of its
// client: not its single signer connection, nor the enrollment of its key. It
// shares apshell's plugin manager only to host a model provider for its chat, which
// chat_boundary_test.go holds it to.
var apdeployForbiddenTransitive = []string{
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
	modulePrefix + "/internal/engine/connect",
	modulePrefix + "/internal/clientenroll",
}

// TestApdeployStaysOffTheAdminProtocolAndTheStore is a layering constraint on
// apdeploy: it is an SSH client of nodes and never an admin. The binary rule
// in binary_dependencies_test.go keeps it off the store and off every
// signerapp package but the offline policy checks; this test adds the admin
// protocol, the signer-side registrations and apshell's client, which are
// not under signerapp. It holds on every platform a release is built for.
func TestApdeployStaysOffTheAdminProtocolAndTheStore(t *testing.T) {
	for _, goos := range releasePlatforms {
		t.Run(goos, func(t *testing.T) {
			imports := moduleImportsFor(t, goos)
			// A name that is no package would guard nothing.
			for _, pkg := range apdeployForbiddenTransitive {
				if _, ok := imports[pkg]; !ok {
					t.Errorf("%s is not a package", pkg)
				}
			}
			for _, pkg := range boundaryPackages(t, imports, apdeployPackagePrefixes) {
				if path := dependencyPath(imports, pkg, apdeployForbiddenTransitive...); path != nil {
					t.Errorf("%s reaches %s", pkg, strings.Join(path, " -> "))
				}
			}
		})
	}
}
