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
		SystemProductAdminPrincipalID:                                     true,
		"client:" + fingerprint:                                           true,
		"agent:" + fingerprint:                                            true,
		RoleAgent.PrincipalID(fingerprint):                                true,
		NewEnrolledKeyIdentity(RoleClient, fingerprint, "laptop", nil).ID: true,
		"":                                    false,
		"default":                             false,
		"system:other":                        false,
		"client:":                             false,
		"agent:":                              false,
		"client:SHA256:short":                 false,
		"agent:MD5:" + fingerprint[7:]:        false,
		"client:" + fingerprint + "=":         false,
		"agent:" + fingerprint[:49] + "R":     false, // nonzero trailing bits
		"operator:" + fingerprint:             false,
		RoleAgent.PrincipalID("SHA256:short"): false,
	} {
		if got := ValidPrincipalID(id); got != want {
			t.Errorf("ValidPrincipalID(%q) = %v, want %v", id, got, want)
		}
	}
}

// Every role's principal splits back into the role and the fingerprint, and
// no role's prefix is another's, so a principal names one role.
func TestEnrolledKeyPrincipalRoundTrips(t *testing.T) {
	const fingerprint = "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	for _, role := range Roles() {
		if !role.Known() {
			t.Fatalf("Roles() lists %q, which is not Known", role)
		}
		got, fp, ok := EnrolledKeyPrincipal(role.PrincipalID(fingerprint))
		if !ok || got != role || fp != fingerprint {
			t.Errorf("EnrolledKeyPrincipal(%q) = %q, %q, %v", role.PrincipalID(fingerprint), got, fp, ok)
		}
	}
	if Role("admin").Known() || Role("admin").PrincipalID(fingerprint) != "" {
		t.Error("a role outside the table is Known or has a principal")
	}
	if _, _, ok := EnrolledKeyPrincipal(SystemProductAdminPrincipalID); ok {
		t.Error("the admin principal parses as an enrolled key's")
	}
}

// A revocation flag, once set, stays set, and a nil flag or identity is
// never revoked.
func TestRevocationFlag(t *testing.T) {
	var nilFlag *Revocation
	var nilIdentity *Identity
	if nilFlag.Revoked() || nilIdentity.Revoked() || NewEnrolledKeyIdentity(RoleClient, "SHA256:x", "", nil).Revoked() {
		t.Fatal("a nil flag or identity reads as revoked")
	}
	flag := &Revocation{}
	identity := NewEnrolledKeyIdentity(RoleAgent, "SHA256:x", "", flag)
	if identity.Revoked() {
		t.Fatal("a fresh flag reads as revoked")
	}
	flag.Revoke()
	if !identity.Revoked() || !flag.Revoked() {
		t.Fatal("a set flag reads as not revoked")
	}
}
