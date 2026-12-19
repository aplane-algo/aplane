// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package boundary

import (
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
