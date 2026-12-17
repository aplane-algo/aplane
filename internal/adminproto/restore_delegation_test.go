// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import "testing"

// The digest covers the keys, each with its agent, and the mode, in no
// particular order; no delegation has none. The pinned value is the
// versioned canonical JSON's SHA-256, so a change to the encoding shows.
func TestRestoreDelegationDigest(t *testing.T) {
	pairs := []RestoreDelegation{{Selector: "BBBB", Fingerprint: "SHA256:two"}, {Selector: "AAAA", Fingerprint: "SHA256:one"}}
	const pinned = "63a2aae989741726d8710a24445b56338b39fad3c72de0f52072fd3fe0484b4b"
	if got := RestoreDelegationDigest("review", pairs); got != pinned {
		t.Fatalf("digest = %s, want %s", got, pinned)
	}
	reordered := []RestoreDelegation{pairs[1], pairs[0]}
	if RestoreDelegationDigest("review", reordered) != pinned {
		t.Fatal("the digest depends on the order the keys were listed in")
	}
	for name, digest := range map[string]string{
		"another mode":  RestoreDelegationDigest("direct", pairs),
		"another agent": RestoreDelegationDigest("review", []RestoreDelegation{pairs[0], {Selector: "AAAA", Fingerprint: "SHA256:two"}}),
		"one key fewer": RestoreDelegationDigest("review", pairs[:1]),
	} {
		if digest == pinned || digest == "" {
			t.Errorf("%s: digest = %q, want another digest", name, digest)
		}
	}
	for _, mode := range []string{"review", "direct"} {
		if got := RestoreDelegationDigest(mode, nil); got != "" {
			t.Errorf("no delegation with %s = %q, want no digest", mode, got)
		}
	}
}
