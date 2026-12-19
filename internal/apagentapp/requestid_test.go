// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The request IDs are golden: a derivation that moved would file open
// changes again, and file content an operator rejected.
func TestRequestIDGoldens(t *testing.T) {
	digestA, digestB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	docs := []policyDocumentDigest{{Selector: "default", SHA256: digestA}, {Selector: "SELECTOR", SHA256: digestB}}
	for name, tc := range map[string]struct{ got, want string }{
		"policies": {
			requestID(policiesIntent(docs), policiesBase(digestA, digestB), 1),
			"ag1:88498872d8bd762a90a33ae2a7a00080:2f49abe70df5ce15:1",
		},
		"asset":     {requestID(assetIntent("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", 1234567), noBase, 2), "ag1:6bdee5427d0cb89e98890d77e8da130a:-:2"},
		"reference": {requestID(referenceIntent("ops-cosigner", "WITNESS"), noBase, 1), "ag1:dbd2e4ff2f6dd922dac9ae952ed69b66:-:1"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s request ID = %s, want %s", name, tc.got, tc.want)
		}
		request := signerapi.FileChangeRequest{RequestID: tc.got, Kind: signerapi.ChangeKindAsset, Asset: &signerapi.AssetChangeRequest{Network: "mainnet", AssetID: 1}}
		if err := request.Validate(); err != nil {
			t.Errorf("a node refuses the %s request ID %s: %v", name, tc.got, err)
		}
	}
	if policiesIntent([]policyDocumentDigest{docs[1], docs[0]}) != policiesIntent(docs) {
		t.Error("the intent depends on the documents' order")
	}
	if policiesBase(digestA, digestB) == policiesBase(digestB, digestA) {
		t.Error("the base does not tell the policy set from the snapshot")
	}
}

func TestParseRequestID(t *testing.T) {
	for _, id := range []string{"", "other", "ag1:x:-", "ag2:x:-:1", "ag1:x:-:0", "ag1:x:-:one", "ag1:x:-:1:2"} {
		if parsed, ok := parseRequestID(id); ok {
			t.Errorf("parseRequestID(%q) = %+v", id, parsed)
		}
	}
	if parsed, ok := parseRequestID("ag1:abc:def:3"); !ok || parsed != (parsedRequestID{intent: "abc", base: "def", attempt: 3}) {
		t.Errorf("parsed = %+v, %v", parsed, ok)
	}
}

// What the agent's changes leave of one policies content, at base "now".
func TestStandingOf(t *testing.T) {
	const intent, now, before = "intent", "now", "before"
	change := func(id, requestIntent, base string, attempt int, state string) signerapi.Change {
		return signerapi.Change{ID: id, Kind: signerapi.ChangeKindPolicies, State: state, RequestID: requestID(requestIntent, base, attempt)}
	}
	stale := func(base string) []signerapi.Change {
		c := change("c", intent, base, 1, signerapi.ChangeStatePending)
		c.Stale = true
		return []signerapi.Change{c}
	}
	for name, tc := range map[string]struct {
		changes        []signerapi.Change
		open, rejected string
		attempt        int
	}{
		"none":               {nil, "", "", 1},
		"pending":            {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStatePending)}, "c", "", 2},
		"applying":           {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateApplying)}, "c", "", 2},
		"pending, old base":  {stale(before), "", "", 1},
		"pending, stale":     {stale(now), "", "", 2},
		"rejected":           {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateRejected)}, "", "c", 2},
		"rejected, old base": {[]signerapi.Change{change("c", intent, before, 1, signerapi.ChangeStateRejected)}, "", "c", 1},
		"withdrawn":          {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateWithdrawn)}, "", "", 2},
		"withdrawn, then rejected": {[]signerapi.Change{
			change("new", intent, now, 2, signerapi.ChangeStateRejected), change("old", intent, now, 1, signerapi.ChangeStateWithdrawn)}, "", "new", 3},
		"rejected, then withdrawn": {[]signerapi.Change{
			change("new", intent, now, 2, signerapi.ChangeStateWithdrawn), change("old", intent, before, 1, signerapi.ChangeStateRejected)}, "", "old", 3},
		"rejected twice, newest first": {[]signerapi.Change{
			change("new", intent, now, 2, signerapi.ChangeStateRejected), change("old", intent, now, 1, signerapi.ChangeStateRejected)}, "", "new", 3},
		"open and once rejected": {[]signerapi.Change{
			change("new", intent, now, 2, signerapi.ChangeStatePending), change("old", intent, before, 1, signerapi.ChangeStateRejected)}, "new", "old", 3},
		"expired":           {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateExpired)}, "", "", 2},
		"expired, old base": {[]signerapi.Change{change("c", intent, before, 4, signerapi.ChangeStateExpired)}, "", "", 1},
		// The node answers a used ID with the change it named, so content
		// no longer live needs a new one whatever ended the last.
		"applied, then removed": {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateApplied)}, "", "", 2},
		"stale receipt":         {[]signerapi.Change{change("c", intent, now, 1, signerapi.ChangeStateStale)}, "", "", 2},
		"the last attempt": {[]signerapi.Change{
			change("c", intent, now, 3, signerapi.ChangeStateFailed), change("b", intent, now, 1, signerapi.ChangeStateUnknown)}, "", "", 4},
		"other content": {[]signerapi.Change{change("c", "other", now, 1, signerapi.ChangeStatePending)}, "", "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := standingOf(tc.changes, signerapi.ChangeKindPolicies, intent, now, nil)
			id := func(c *signerapi.Change) string {
				if c == nil {
					return ""
				}
				return c.ID
			}
			if id(s.open) != tc.open || id(s.rejected) != tc.rejected || s.request != requestID(intent, now, tc.attempt) {
				t.Fatalf("open %q, rejected %q, request %s", id(s.open), id(s.rejected), s.request)
			}
		})
	}
}
