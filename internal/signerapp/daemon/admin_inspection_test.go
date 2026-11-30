// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"errors"
	"testing"

	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
)

// The admin service's inspection lock is the daemon's store mutation lock:
// while it is held the service gets ErrStoreBusy without running anything,
// and once free, fn runs and its own error comes back as it is.
func TestAdminServiceInspectionLockIsTheStoreMutationLock(t *testing.T) {
	s := &Signer{}
	deps := signerAdminAppDeps{signer: s}
	ran := false
	s.storeMutationLock.Lock()
	err := deps.TryWithStoreInspection(func() error { ran = true; return nil })
	s.storeMutationLock.Unlock()
	if !errors.Is(err, signeradmin.ErrStoreBusy) || ran {
		t.Fatalf("while held: %v, ran %v; want ErrStoreBusy without running", err, ran)
	}
	own := errors.New("its own")
	if err := deps.TryWithStoreInspection(func() error { ran = true; return own }); !errors.Is(err, own) || errors.Is(err, signeradmin.ErrStoreBusy) || !ran {
		t.Fatalf("when free: %v, ran %v; want fn's own error", err, ran)
	}
}
