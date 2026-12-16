// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/ed25519lsig"
	falcon1024 "github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s"
)

// TestTemplateArgsOverEachPlainBaseFollowTheStoredLayout signs as a DSA
// LogicSig template account over each registered plain base, with a declared
// runtime argument. The base provider packs the signature alone and refuses a
// runtime argument it does not declare; the signer takes the account's
// arguments from its stored layout and places them after the signature.
func TestTemplateArgsOverEachPlainBaseFollowTheStoredLayout(t *testing.T) {
	falcon1024.RegisterClient()
	ed25519lsig.RegisterClient()
	slhdsa128s.RegisterClient()
	leansphincsbeta.RegisterClient()
	preimage := []byte{0x0a, 0x0b}

	for _, base := range []string{
		"aplane.falcon1024.v1", "aplane.ed25519.v1",
		"aplane.slhdsa128s.v1", "aplane.slhdsa128s.v2",
		"aplane.leansphincs-beta.v1", "aplane.leansphincs-beta.v2",
	} {
		t.Run(base, func(t *testing.T) {
			host, ok := lsigprovider.Get(base).(*plainhost.Provider)
			if !ok {
				t.Fatalf("lsigprovider.Get(%q) = %T, want *plainhost.Provider", base, lsigprovider.Get(base))
			}
			signature := bytes.Repeat([]byte{0x5a}, host.CryptoSignatureSize())
			signatureArgs, err := host.BuildArgs(signature, nil)
			if err != nil {
				t.Fatalf("BuildArgs(signature, nil): %v", err)
			}
			if _, err := host.BuildArgs(signature, map[string][]byte{"preimage": preimage}); err == nil {
				t.Errorf("BuildArgs accepted a runtime argument the base does not declare")
			}

			keyType := "test.template-over." + base
			signed, gotKeyType, svcErr := (&Executor{}).assembleDSALogicSig(
				types.Transaction{},
				"AUTHADDR",
				"",
				map[string]string{"preimage": "0a0b"},
				nil,
				&coresigning.KeyMaterial{
					Type:        keyType,
					Category:    keys.CategoryDSALsig,
					BaseKeyType: base,
					Bytecode:    append([]byte(nil), testApprovalProgram...),
					SigningArgs: []lsigprovider.RuntimeArgDef{{Name: "preimage", Type: "bytes", Required: true}},
				},
				signature,
				keyType,
			)
			if svcErr != nil {
				t.Fatalf("assembleDSALogicSig() error = %v", svcErr)
			}
			if gotKeyType != keyType {
				t.Errorf("keyType = %q, want %q", gotKeyType, keyType)
			}
			assertLogicSigArgs(t, signed, append(signatureArgs, preimage))
		})
	}
}
