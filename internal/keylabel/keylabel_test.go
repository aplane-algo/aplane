// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keylabel

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	for label, want := range map[string]bool{
		"a":                                  true,
		"treasury-hot_1":                     true,
		strings.Repeat("a", 64):              true,
		strings.Repeat("a", 65):              false,
		"":                                   false,
		"1treasury":                          false,
		"-treasury":                          false,
		"Treasury":                           false,
		"treasury hot":                       false,
		"treasury.hot":                       false,
		"trеasury":                           false, // a Cyrillic letter
		"treasury\n":                         false,
		"treasury/" + "hot":                  false,
		strings.Repeat("z9_-", 16):           true,
		strings.Repeat("z9_-", 16)[1:] + "?": false,
	} {
		if got := Valid(label); got != want {
			t.Errorf("Valid(%q) = %v, want %v", label, got, want)
		}
	}
}
