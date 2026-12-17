// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValidPrincipalID(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if !ValidKeyFingerprint(fingerprint) {
		t.Fatalf("ValidKeyFingerprint(%q) = false for ssh.FingerprintSHA256's output", fingerprint)
	}
	for id, want := range map[string]bool{
		SystemProductAdminPrincipalID:               true,
		ClientPrincipalPrefix + fingerprint:         true,
		NewClientIdentity(fingerprint, "laptop").ID: true,
		"":                                     false,
		"default":                              false,
		"system:other":                         false,
		ClientPrincipalPrefix:                  false,
		ClientPrincipalPrefix + "SHA256:short": false,
		ClientPrincipalPrefix + "MD5:" + fingerprint[7:]: false,
		ClientPrincipalPrefix + fingerprint + "=":        false,
		ClientPrincipalPrefix + fingerprint[:49] + "R":   false, // nonzero trailing bits
		"operator:" + fingerprint:                        false,
	} {
		if got := ValidPrincipalID(id); got != want {
			t.Errorf("ValidPrincipalID(%q) = %v, want %v", id, got, want)
		}
	}
}
