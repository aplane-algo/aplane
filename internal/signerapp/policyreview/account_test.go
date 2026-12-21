// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// A bounded3 row names the key registrations and both fee limits, transfers'
// then key registrations', each "none" when absent; a bounded2 row is
// unchanged. Every kind with the default limits fits the review's 52-column
// value.
func TestTransfersNamesEachFeeLimit(t *testing.T) {
	every := []string{"pay", "axfer", "asset_opt_in", "keyreg"}
	for _, tc := range []struct {
		bounds *protocol.PreparedHostBounds
		want   string
	}{
		{nil, "Any transaction, no fee limit"},
		{&protocol.PreparedHostBounds{SpendEffects: every[:3], MaxFee: new(uint64(10_000))}, "pay, axfer, asset opt-in, fee limit 10000"},
		{&protocol.PreparedHostBounds{SpendEffects: every}, "pay, axfer, opt-in, keyreg; no fee limit"},
		{&protocol.PreparedHostBounds{SpendEffects: every, MaxFee: new(uint64(50_000)), KeyregMaxFee: new(uint64(2_050_000))},
			"pay, axfer, opt-in, keyreg; fee limits 50000/2050000"},
		{&protocol.PreparedHostBounds{SpendEffects: every[3:], MaxFee: new(uint64(0))}, "keyreg; fee limits 0/none"},
		{&protocol.PreparedHostBounds{SpendEffects: []string{"pay", "keyreg"}, KeyregMaxFee: new(uint64(2_010_000))}, "pay, keyreg; fee limits none/2010000"},
	} {
		got := Transfers(&protocol.PreparedHostProfile{Bounds: tc.bounds})
		if got != tc.want {
			t.Errorf("Transfers = %q, want %q", got, tc.want)
		}
		if len(got) > 52 {
			t.Errorf("Transfers %q is %d columns, over 52", got, len(got))
		}
	}
}
