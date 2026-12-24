// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fakenode

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// ServeEndpoint puts n behind SSH, as the endpoint name of the client whose
// data directory is dir, with that client's key enrolled. It returns its URL.
func (n *Node) ServeEndpoint(t testing.TB, dir, name string) string {
	t.Helper()
	role := config.ClientEndpointRoleSigner
	if n.role == noderole.RoleCosigner {
		role = config.ClientEndpointRoleCosigner
	}
	served := sshtest.Serve(t, n)
	plan, err := config.PlanStoredClientEndpointUpsert(dir, name, config.ClientEndpointConfig{
		Role: role, URL: served.URL, IdentityFile: served.IdentityFile, KnownHostsPath: served.KnownHostsPath,
	}, true)
	if err == nil {
		err = config.SaveStoredClientEndpointRegistry(dir, plan.Registry)
	}
	if err != nil {
		t.Fatal(err)
	}
	return served.URL
}

// AddMeshKeyTypes adds the key types of plain accounts and their guards.
func (n *Node) AddMeshKeyTypes() {
	n.AddKeyType(signerapi.KeyTypeInfo{KeyType: "native.ed25519", ValidRekeyTarget: true})
	n.AddKeyType(signerapi.KeyTypeInfo{KeyType: "aplane.falcon1024.v1", ValidRekeyTarget: true, CreationParams: []signerapi.CreationParamInfo{
		{Name: "spend_effects", Type: "string"}, {Name: "recipients", Type: "address[]"}, {Name: "max_fee", Type: "uint64"},
		{Name: "rekey_authority", Type: "string"}, {Name: "rekey_to", Type: "address[]"}, {Name: "cosigner", Type: "string"},
	}})
}
