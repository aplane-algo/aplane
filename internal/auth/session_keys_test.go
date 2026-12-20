// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package auth

import "testing"

func TestSessionKeys(t *testing.T) {
	expect := func(set *SessionKeys, selector, want string, wantOK bool) {
		t.Helper()
		if got, ok := set.Written(selector); got != want || ok != wantOK {
			t.Fatalf("Written(%q) = %q, %v; want %q, %v", selector, got, ok, want, wantOK)
		}
	}
	set := &SessionKeys{}
	set.Remove("A")
	expect(set, "A", "", false)
	set.Add("A", "")
	set.Add("B", "one")
	expect(set, "A", "", true)
	expect(set, "B", "one", true)
	set.Add("B", "two")
	expect(set, "B", "two", true)
	set.Remove("B")
	expect(set, "B", "", false)
	expect(set, "A", "", true)

	var none *SessionKeys
	none.Add("A", "one")
	none.Remove("A")
	expect(none, "A", "", false)
}
