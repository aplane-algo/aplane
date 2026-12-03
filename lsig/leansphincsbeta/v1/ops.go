// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package v1 is the leanSPHINCS (beta) plain program and its signature
// operations.
package v1

import (
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
)

// Ops renders the leanSPHINCS verification and packs its signature.
type Ops struct{}

func NewOps() *Ops {
	return &Ops{}
}

func (o *Ops) PublicKeySize() int       { return family.PublicKeySize }
func (o *Ops) CryptoSignatureSize() int { return family.SignatureSize }
func (o *Ops) MnemonicScheme() string   { return family.MnemonicScheme }
func (o *Ops) MnemonicWordCount() int   { return family.MnemonicWordCount }
func (o *Ops) DisplayColor() string     { return family.DisplayColor }
func (o *Ops) TEALVersion() int         { return family.TEALVersion }

// Construction returns the signature construction these operations render.
func (o *Ops) Construction() sigconstruction.Construction {
	return sigconstruction.LeanSPHINCSKeccakBeta1()
}

func (o *Ops) BuildVerifyTEAL(publicKey []byte) (string, error) {
	verify, err := sigconstruction.LeanSPHINCSKeccakBeta1().VerifyTEAL(publicKey, "txn TxID", 0)
	if err != nil {
		return "", err
	}
	return "// === leanSPHINCS (beta) Signature Verification ===\n" + verify, nil
}

func (o *Ops) BuildSignatureArgs(signature []byte) ([][]byte, error) {
	return sigconstruction.LeanSPHINCSKeccakBeta1().PackSignature(signature)
}

func (o *Ops) SignatureArgLayout() composeddsa.SignatureArgLayout {
	layout := sigconstruction.LeanSPHINCSKeccakBeta1().Layout()
	return composeddsa.SignatureArgLayout{Count: layout.Count(), MaxSizes: layout.MaxSizes()}
}

var _ composeddsa.HostCapableDSAOps = (*Ops)(nil)
