// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package config

import (
	"strings"
	"testing"
)

// A client may have any number of other signers. None is its default, which
// stays the one signer endpoint, and each may be removed.
func TestOtherSignerEndpoints(t *testing.T) {
	dir := t.TempDir()
	add := func(alias, role, url string) error {
		plan, err := PlanStoredClientEndpointUpsert(dir, alias, ClientEndpointConfig{Role: role, URL: url}, true)
		if err != nil {
			return err
		}
		return SaveStoredClientEndpointRegistry(dir, plan.Registry)
	}
	for alias, url := range map[string]string{"recovery": "ssh://b:1127", "vault": "ssh://c:1127"} {
		if err := add(alias, ClientEndpointRoleOtherSigner, url); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := LoadClientEndpointRegistry(dir)
	if err != nil || len(registry.Endpoints) != 2 {
		t.Fatalf("registry = %+v, %v", registry, err)
	}
	if alias, _, ok := registry.SignerEndpoint(); ok {
		t.Fatalf("%s is the default without a signer endpoint", alias)
	}
	if err := add("main", ClientEndpointRoleSigner, "ssh://a:1127"); err != nil {
		t.Fatal(err)
	}
	if err := add("second", ClientEndpointRoleSigner, "ssh://d:1127"); err == nil || !strings.Contains(err.Error(), "at most one") {
		t.Fatalf("a second signer endpoint error = %v", err)
	}
	if err := add("main", ClientEndpointRoleOtherSigner, "ssh://a:1127"); err == nil || !strings.Contains(err.Error(), "is the signer endpoint") {
		t.Fatalf("making the signer endpoint another signer error = %v", err)
	}
	if err := add("recovery", ClientEndpointRoleCosigner, "ssh://e:1127"); err == nil || !strings.Contains(err.Error(), "it cannot become cosigner") {
		t.Fatalf("making another signer a cosigner error = %v", err)
	}
	if err := add("control", ClientEndpointRoleCosigner, "ssh://f:1127"); err != nil {
		t.Fatal(err)
	}
	if err := add("control", ClientEndpointRoleOtherSigner, "ssh://f:1127"); err == nil || !strings.Contains(err.Error(), "it cannot become other-signer") {
		t.Fatalf("making a cosigner another signer error = %v", err)
	}
	if registry, err = LoadClientEndpointRegistry(dir); err != nil {
		t.Fatal(err)
	}
	if alias, _, _ := registry.SignerEndpoint(); alias != "main" {
		t.Fatalf("the default is %q, want main", alias)
	}
	if err := RemoveStoredClientEndpoint(dir, "recovery"); err != nil {
		t.Fatal(err)
	}
}
