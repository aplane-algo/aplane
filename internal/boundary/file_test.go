// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package boundary

import (
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Addresses reaches every address the file names, recipients then the
// rekey-to list, and an entry rewritten through it is what
// CreationParameters joins. The cosigner is not among them.
func TestAddressesRewriteTheJoinedLists(t *testing.T) {
	a, b, c := types.Address{1}.String(), types.Address{2}.String(), types.Address{3}.String()
	f, err := ParseFile([]byte("schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@x\", " + a + "]\n" +
		"rekey: {authority: only_these, to: [\"@y\"]}\ncosigner: ops\n"))
	if err != nil {
		t.Fatal(err)
	}
	addresses := f.Addresses()
	if len(addresses) != 3 || *addresses[0] != "@x" || *addresses[1] != a || *addresses[2] != "@y" {
		t.Fatalf("Addresses = %d entries", len(addresses))
	}
	*addresses[0], *addresses[2] = b, c
	params := f.CreationParameters()
	if params[ParameterRecipients] != b+","+a || params[ParameterRekeyTo] != c || params[ParameterCosigner] != "ops" {
		t.Fatalf("CreationParameters = %v", params)
	}
}

// A boundary file names keyreg among its spend kinds, with either fee ceiling,
// both or neither; neither has a default when keyreg is there.
// keyreg_max_fee needs keyreg, and is a whole number in canonical decimal.
func TestKeyregFeeCeilings(t *testing.T) {
	const head = "schema: aplane.boundary.v1\nrecipient_scope: any\nrekey: {authority: refused}\n"
	for _, tc := range []struct {
		body, maxFee, keyregMaxFee, err string
	}{
		{body: "spend: [pay, keyreg]\n"},
		{body: "spend: [keyreg]\nkeyreg_max_fee: 2010000\n", keyregMaxFee: "2010000"},
		{body: "spend: [keyreg]\nkeyreg_max_fee: \"02010000\"\n", err: "keyreg_max_fee must be a whole number"},
		{body: "spend: [pay, keyreg]\nmax_fee: 0\nkeyreg_max_fee: 2010000\n", maxFee: "0", keyregMaxFee: "2010000"},
		{body: "spend: [pay]\nmax_fee: 1000\n", maxFee: "1000"},
		{body: "spend: [pay]\nkeyreg_max_fee: 2010000\n", err: "boundary file: keyreg_max_fee needs keyreg in spend"},
		{body: "spend: [keyreg]\nkeyreg_max_fee: 9007199254740992\n", err: "keyreg_max_fee"},
	} {
		f, err := ParseFile([]byte(head + tc.body))
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: error %v, want %q", tc.body, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", tc.body, err)
		}
		params := f.CreationParameters()
		if params[ParameterMaxFee] != tc.maxFee || params[ParameterKeyregMaxFee] != tc.keyregMaxFee {
			t.Errorf("%q: max_fee %q, keyreg_max_fee %q", tc.body, params[ParameterMaxFee], params[ParameterKeyregMaxFee])
		}
	}
}
