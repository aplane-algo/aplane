// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/mnemonic"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
)

var registerSignerOnce sync.Once

// RegisterSigner registers all signer-owned native Falcon-1024 capabilities.
func RegisterSigner() {
	registerSignerOnce.Do(func() {
		nativefalcon1024.RegisterClient()
		RegisterKeyValidator()
		RegisterProvider()
		keygen.RegisterNativeFalcon1024Generator()
		mnemonic.RegisterNativeFalcon1024Handler()
	})
}
