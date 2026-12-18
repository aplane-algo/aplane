// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import "testing"

// The digest covers the keys, each with its agent, and the mode, in no
// particular order; no delegation has none. The pinned value is the
// versioned canonical JSON's SHA-256, so a change to the encoding shows.
func TestDelegationDigest(t *testing.T) {
	pairs := []Delegation{{Selector: "BBBB", Fingerprint: "SHA256:two"}, {Selector: "AAAA", Fingerprint: "SHA256:one"}}
	// SHA-256 of {"version":"aplane.delegation.v1","agent_changes":"review",
	// "delegations":[["AAAA","SHA256:one"],["BBBB","SHA256:two"]]}.
	const pinned = "ad0418b5dbe1d503e79a5be44d9c50c384b00770294cbd9d9571bf4763f53e9b"
	if got := DelegationDigest("review", pairs); got != pinned {
		t.Fatalf("digest = %s, want %s", got, pinned)
	}
	reordered := []Delegation{pairs[1], pairs[0]}
	if DelegationDigest("review", reordered) != pinned {
		t.Fatal("the digest depends on the order the keys were listed in")
	}
	for name, digest := range map[string]string{
		"another mode":  DelegationDigest("direct", pairs),
		"another agent": DelegationDigest("review", []Delegation{pairs[0], {Selector: "AAAA", Fingerprint: "SHA256:two"}}),
		"one key fewer": DelegationDigest("review", pairs[:1]),
	} {
		if digest == pinned || digest == "" {
			t.Errorf("%s: digest = %q, want another digest", name, digest)
		}
	}
	for _, mode := range []string{"review", "direct"} {
		if got := DelegationDigest(mode, nil); got != "" {
			t.Errorf("no delegation with %s = %q, want no digest", mode, got)
		}
	}
}
