// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerops

import (
	"testing"

	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
)

func TestSignStaysWithinMaxSignatureSize(t *testing.T) {
	// Generate keypair from test seed
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}

	_, privKey, err := New().GenerateKeypair(seed)
	if err != nil {
		t.Fatalf("GenerateKeypair() error: %v", err)
	}

	// Test signing
	message := []byte("test message to sign")
	signature, err := New().Sign(privKey, message)
	if err != nil {
		t.Fatalf("Sign() error: %v", err)
	}

	if len(signature) == 0 {
		t.Error("Sign() returned empty signature")
	}

	if len(signature) > family.MaxSignatureSize {
		t.Errorf("signature size %d exceeds max %d", len(signature), family.MaxSignatureSize)
	}

	t.Logf("Signature length: %d bytes", len(signature))
}
