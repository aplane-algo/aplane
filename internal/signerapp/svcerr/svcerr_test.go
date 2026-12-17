// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package svcerr

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// The admin protocol code each kind answers with is part of the admin
// contract (ARCH_ADMIN.md). A node role's refusal answers invalid_request, as
// the admin services' other role refusals do; authorization_denied belongs to
// a session whose identity was denied. A retryable Unavailable has no code of
// its own.
func TestIPCCodeIsTheAdminContract(t *testing.T) {
	for kind, want := range map[Kind]string{
		KindBadRequest:                    protocol.ErrCodeInvalidRequest,
		KindForbidden:                     protocol.ErrCodeInvalidRequest,
		KindInvalidPassphrase:             protocol.ErrCodeInvalidPassphrase,
		KindLocked:                        protocol.ErrCodeSignerLocked,
		KindRecoveryBlocked:               protocol.ResultCodeRecoveryBlocked,
		KindNotFound:                      protocol.ErrCodeKeyNotFound,
		KindSourceTokenNotSet:             protocol.ErrCodeSourceTokenNotSet,
		KindSourceTokenDestinationChanged: protocol.ErrCodeSourceTokenDestinationChanged,
		KindSourceTokenFileFull:           protocol.ErrCodeSourceTokenFileFull,
		KindUnavailable:                   protocol.ErrCodeInternal,
		KindCacheRefresh:                  protocol.ErrCodeInternal,
		KindInternal:                      protocol.ErrCodeInternal,
	} {
		if got := kind.IPCCode(); got != want {
			t.Errorf("%s.IPCCode() = %q, want %q", kind, got, want)
		}
	}
}
