// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"fmt"
	"testing"

	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
)

func listingPage(omitted int, selectors ...protocol.SourceTokenSelector) protocol.SourceTokenListResultMessage {
	return protocol.SourceTokenListResultMessage{Success: true, Selectors: selectors, Omitted: omitted}
}

func listed(selector string, rows ...protocol.SourceTokenInfo) protocol.SourceTokenSelector {
	return protocol.SourceTokenSelector{Selector: selector, Tokens: rows}
}

// The bindings are those of the tokens set, in use, set elsewhere or unused,
// of every page; a needed token is not set. Each page names where the next
// starts, until one leaves none out.
func TestSourceTokenBindingsGathersEveryPage(t *testing.T) {
	b := func(n byte) string { return policy.ExternalTokenBinding{n}.String() }
	var c SourceTokenBindings
	after, done, err := c.Add(listingPage(1,
		listed("default", protocol.SourceTokenInfo{Source: "ops", Binding: b(1), State: protocol.SourceTokenUnused}),
		listed("KEY1", protocol.SourceTokenInfo{Source: "risk", State: protocol.SourceTokenNeeded},
			protocol.SourceTokenInfo{Source: "screening", Binding: b(2), State: protocol.SourceTokenInUse},
			protocol.SourceTokenInfo{Source: "treasury", Binding: b(3), State: protocol.SourceTokenBoundElsewhere}),
	))
	if err != nil || done || after != "KEY1" {
		t.Fatalf("first page: after %q, done %v, %v", after, done, err)
	}
	if _, done, err = c.Add(listingPage(0, listed("KEY2", protocol.SourceTokenInfo{Source: "risk", State: protocol.SourceTokenNeeded}))); err != nil || !done {
		t.Fatalf("last page: done %v, %v", done, err)
	}
	want := policy.ExternalTokenBindings{"default": {"ops": {1}}, "KEY1": {"screening": {2}, "treasury": {3}}}
	if got := fmt.Sprint(c.Bindings()); got != fmt.Sprint(want) {
		t.Fatalf("Bindings() = %s", got)
	}
	// A set token without a valid binding fails the listing.
	if _, _, err := (&SourceTokenBindings{}).Add(listingPage(0, listed("KEY1", protocol.SourceTokenInfo{Source: "ops", State: protocol.SourceTokenInUse}))); err == nil {
		t.Fatal("a set token without its binding was accepted")
	}
}

// A failed reply, and a listing that does not move on, are errors.
func TestSourceTokenBindingsRefusesAListingThatDoesNotEnd(t *testing.T) {
	if _, _, err := (&SourceTokenBindings{}).Add(protocol.SourceTokenListResultMessage{Code: protocol.ErrCodeSignerLocked, Error: "locked"}); err == nil ||
		protocol.CodeForError(err) != protocol.ErrCodeSignerLocked {
		t.Fatalf("a failed reply: %v", err)
	}
	if _, _, err := (&SourceTokenBindings{}).Add(listingPage(3)); err == nil {
		t.Fatal("an empty page with selectors left out was accepted")
	}
	var c SourceTokenBindings
	if _, _, err := c.Add(listingPage(1, listed("KEY1"))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Add(listingPage(1, listed("KEY1"))); err == nil {
		t.Fatal("a page that ends where the last one did was accepted")
	}
	if bindings := (&SourceTokenBindings{}).Bindings(); bindings == nil || len(bindings) != 0 {
		t.Fatalf("Bindings() before any page = %v, want an empty map", bindings)
	}
}
