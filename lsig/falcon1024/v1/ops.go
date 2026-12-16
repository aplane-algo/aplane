// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
)

// Ops adapts the Falcon-1024 primitives to the generic ComposedDSA engine.
type Ops struct{}

// NewOps creates Falcon-1024 operations for generic composed DSA.
func NewOps() *Ops {
	return &Ops{}
}

func (o *Ops) PublicKeySize() int       { return family.PublicKeySize }
func (o *Ops) CryptoSignatureSize() int { return family.MaxSignatureSize }
func (o *Ops) MnemonicScheme() string   { return family.MnemonicScheme }
func (o *Ops) MnemonicWordCount() int   { return family.MnemonicWordCount }
func (o *Ops) DisplayColor() string     { return family.DisplayColor }

// Construction returns the signature construction these operations render.
func (o *Ops) Construction() sigconstruction.Construction { return sigconstruction.Falcon1024() }

// BuildVerifyTEAL emits the Falcon-1024 verification footer for a LogicSig program.
func (o *Ops) BuildVerifyTEAL(publicKey []byte) (string, error) {
	verify, err := sigconstruction.Falcon1024().VerifyTEAL(publicKey, "txn TxID", 0)
	if err != nil {
		return "", err
	}
	return "// === Falcon-1024 Signature Verification ===\n" + verify, nil
}

// TEALVersion returns the minimum TEAL version required for Falcon-1024 verification.
func (o *Ops) TEALVersion() int {
	return 13
}

// BuildSignatureArgs packs a Falcon-1024 signature into one LogicSig arg.
func (o *Ops) BuildSignatureArgs(signature []byte) ([][]byte, error) {
	return sigconstruction.Falcon1024().PackSignature(signature)
}

// SignatureArgLayout declares Falcon-1024's single variable-length signature arg.
func (o *Ops) SignatureArgLayout() composeddsa.SignatureArgLayout {
	layout := sigconstruction.Falcon1024().Layout()
	return composeddsa.SignatureArgLayout{Count: layout.Count(), MaxSizes: layout.MaxSizes()}
}

var _ composeddsa.HostCapableDSAOps = (*Ops)(nil)
