// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import "testing"

// The digest covers the keys, each with its agent, and the mode, in no
// particular order; a restore or rollback that gives no key has none. The
// pinned value is the versioned canonical JSON's SHA-256, so a change to the
// encoding shows.
func TestDelegationDigest(t *testing.T) {
	pairs := []Delegation{{Selector: "BBBB", Fingerprint: "SHA256:two"}, {Selector: "AAAA", Fingerprint: "SHA256:one"}}
	// SHA-256 of {"version":"aplane.delegation.v1","agent_changes":"review",
	// "delegations":[["AAAA","SHA256:one"],["BBBB","SHA256:two"]]}.
	const pinned = "ad0418b5dbe1d503e79a5be44d9c50c384b00770294cbd9d9571bf4763f53e9b"
	if got := DelegationDigest("review", pairs); got != pinned {
		t.Fatalf("digest = %s, want %s", got, pinned)
	}
	if got := ModeAndKeysDigest("review", pairs); got != pinned {
		t.Fatalf("an agent's approval giving the same keys = %s, want the restore's %s", got, pinned)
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

// An agent's approval that gives it no key is still bound to the mode it
// enrolls the agent under: its digest is over the mode and an empty list,
// one per mode, and differs from any that gives keys.
func TestModeAndKeysDigestBindsTheModeWithNoKey(t *testing.T) {
	// SHA-256 of {"version":"aplane.delegation.v1","agent_changes":MODE,
	// "delegations":[]}.
	pinned := map[string]string{
		"review": "779de785439cb11f2e1b579037dcf53557ebf1d2014399c7f543fa22410cb917",
		"direct": "15929fe4d0caf194e0489862acbaec47d9d294e4d9163c4ee3f1aee0abf91994",
	}
	for mode, want := range pinned {
		for name, delegations := range map[string][]Delegation{"nil": nil, "empty": {}} {
			if got := ModeAndKeysDigest(mode, delegations); got != want {
				t.Errorf("%s list under %s = %s, want %s", name, mode, got, want)
			}
		}
		if ModeAndKeysDigest(mode, []Delegation{{Selector: "AAAA", Fingerprint: "SHA256:one"}}) == want {
			t.Errorf("a key given under %s has the digest of none", mode)
		}
	}
}
