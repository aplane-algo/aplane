// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/aplane-algo/aplane/internal/protocol"
)

const testToken = "tok-cli-5d2b"

// testDestination is where the tests' screening source sends its token.
var testDestination = &protocol.SourceTokenDestination{
	BaseURL: "https://screen.example.com/api",
	TLSPins: []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	Header:  "Authorization",
	Prefix:  "Bearer ",
	Binding: strings.Repeat("ab", 32),
}

func TestSourceTokenCommandsParse(t *testing.T) {
	binding := testDestination.Binding
	for _, tt := range []struct {
		args       []string
		want       sourceTokenCommand
		readsStdin bool
	}{
		{[]string{"token", "set", "default", "screening"}, sourceTokenCommand{verb: "set", selector: "default", source: "screening"}, false},
		{[]string{"token", "set", "default", "screening", "--binding", binding}, sourceTokenCommand{verb: "set", selector: "default", source: "screening", binding: binding}, false},
		{[]string{"token", "set", "default", "screening", "--binding", binding, "--token-stdin"}, sourceTokenCommand{verb: "set", selector: "default", source: "screening", binding: binding, tokenStdin: true}, true},
		{[]string{"token", "set", "--token-stdin", "--binding", binding, "default", "screening"}, sourceTokenCommand{verb: "set", selector: "default", source: "screening", binding: binding, tokenStdin: true}, true},
		{[]string{"token", "remove", "KEY1", "ops"}, sourceTokenCommand{verb: "remove", selector: "KEY1", source: "ops"}, false},
		{[]string{"token", "list"}, sourceTokenCommand{verb: "list"}, false},
		{[]string{"token", "list", "KEY1"}, sourceTokenCommand{verb: "list", selector: "KEY1"}, false},
	} {
		got, err := parseSourceTokenCommand(tt.args)
		if err != nil || got != tt.want {
			t.Errorf("parse(%v) = %+v, %v; want %+v", tt.args, got, err, tt.want)
		}
		mode, err := CatalogAuthMode("source", tt.args)
		if err != nil || mode != AuthUnlock {
			t.Errorf("CatalogAuthMode(source %v) = %v, %v; want unlock", tt.args, mode, err)
		}
		if CatalogReadsStdin("source", tt.args) != tt.readsStdin {
			t.Errorf("CatalogReadsStdin(source %v) = %v", tt.args, !tt.readsStdin)
		}
	}
	for _, bad := range [][]string{
		nil,
		{"token"},
		{"tokens", "list"},
		{"token", "show", "default"},
		{"token", "set", "default"},
		{"token", "set", "default", "screening", testToken},
		{"token", "set", "default", "screening", "--token", testToken},
		{"token", "set", "default", "screening", "--binding", binding, "--token-stdin", "--token-stdin"},
		{"token", "set", "default", "screening", "--binding"},
		{"token", "set", "default", "screening", "--binding", ""},
		{"token", "set", "default", "screening", "--binding", binding, "--binding", binding},
		{"token", "remove", "default"},
		{"token", "remove", "default", "screening", "--token-stdin"},
		{"token", "remove", "default", "screening", "--binding", binding},
		{"token", "list", "a", "b"},
	} {
		if _, err := CatalogAuthMode("source", bad); err == nil || !strings.Contains(err.Error(), "usage: apadmin source token") {
			t.Errorf("CatalogAuthMode(source %v) = %v, want the usage", bad, err)
		}
	}
	// A --binding that cannot be one, such as the next flag taken as its
	// value, is refused before any token is read.
	for _, bad := range [][]string{
		{"token", "set", "default", "screening", "--binding", "--token-stdin"},
		{"token", "set", "default", "screening", "--binding", strings.ToUpper(binding), "--token-stdin"},
		{"token", "set", "default", "screening", "--binding", binding[:62]},
	} {
		if _, err := CatalogAuthMode("source", bad); err == nil || !strings.Contains(err.Error(), "--binding: ") {
			t.Errorf("CatalogAuthMode(source %v) = %v, want a --binding refusal", bad, err)
		}
	}
	// A token on stdin leaves nothing to confirm the destination with.
	if _, err := CatalogAuthMode("source", []string{"token", "set", "default", "screening", "--token-stdin"}); err == nil || !strings.Contains(err.Error(), "--token-stdin needs --binding") {
		t.Errorf("--token-stdin without --binding = %v", err)
	}
}

// setRequester answers a listing of default with listing, and records the
// set it is then sent, answering it with result.
func setRequester(t *testing.T, listing protocol.SourceTokenSelector, sent *protocol.SourceTokenSetMessage, result protocol.SourceTokenChangeResultMessage) *fakeRequester {
	return &fakeRequester{handle: func(message, out any) error {
		switch request := message.(type) {
		case protocol.SourceTokenListMessage:
			if request.Selector != "default" {
				return fmt.Errorf("listing of %q", request.Selector)
			}
			*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true, Selectors: []protocol.SourceTokenSelector{listing}}
		case protocol.SourceTokenSetMessage:
			if request.Selector != "default" || request.Source != "screening" {
				return fmt.Errorf("request = %+v", request)
			}
			*sent = request
			sent.Token = append([]byte(nil), request.Token...)
			*out.(*protocol.SourceTokenChangeResultMessage) = result
		default:
			return fmt.Errorf("request = %T", message)
		}
		return nil
	}}
}

// screeningListing is default's listing, where screening sends its token to
// testDestination.
func screeningListing(state string) protocol.SourceTokenSelector {
	return protocol.SourceTokenSelector{Selector: "default", Policy: protocol.SourceTokenPolicyOwn, Sources: []string{"screening"},
		Tokens: []protocol.SourceTokenInfo{{Source: "screening", State: state, Destination: testDestination}}}
}

// An interactive set shows where the source sends its token, asks before
// reading the token, and sends it bound to that destination. The prompt's
// token is sent once and zeroed after; nothing printed carries it.
func TestSourceTokenSetConfirmsTheDestinationAndZeroes(t *testing.T) {
	var sent protocol.SourceTokenSetMessage
	var prompted []byte
	requester := setRequester(t, screeningListing(protocol.SourceTokenNeeded), &sent, protocol.SourceTokenChangeResultMessage{
		Success: true, Tokens: []protocol.SourceTokenInfo{{Source: "screening", SetAt: "2026-11-21T01:00:00Z", State: protocol.SourceTokenInUse}},
	})
	var stdout, stderr bytes.Buffer
	var asked []string
	err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr},
		Confirm: func(message string) bool { asked = append(asked, "confirm: "+message); return true },
		ReadSecret: func(message string) ([]byte, error) {
			asked = append(asked, "secret: "+message)
			prompted = []byte(testToken)
			return prompted, nil
		}}).Run("source", []string{"token", "set", "default", "screening"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"confirm: Set a token for this destination? [y/N]: ", "secret: Enter the token for source screening: "}; strings.Join(asked, "|") != strings.Join(want, "|") {
		t.Fatalf("asked %q, want %q", asked, want)
	}
	if string(sent.Token) != testToken || sent.Binding != testDestination.Binding {
		t.Fatalf("sent %q bound to %q", sent.Token, sent.Binding)
	}
	if !bytes.Equal(prompted, make([]byte, len(testToken))) {
		t.Fatal("the prompted token was not zeroed")
	}
	shown := "Source screening of default sends its token to:\n" +
		"  base URL  https://screen.example.com/api\n" +
		"  TLS pins  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"  header    Authorization\n" +
		"  prefix    \"Bearer \"\n" +
		"  binding   " + testDestination.Binding + "\n"
	if out := stdout.String() + stderr.String(); strings.Contains(out, testToken) || !strings.Contains(stderr.String(), shown) ||
		!strings.Contains(out, "token set for source screening on default") {
		t.Fatalf("output = %q", out)
	}
}

// Declined, a set reads no token and sends nothing.
func TestSourceTokenSetDeclinedSendsNothing(t *testing.T) {
	var sent protocol.SourceTokenSetMessage
	requester := setRequester(t, screeningListing(protocol.SourceTokenNeeded), &sent, protocol.SourceTokenChangeResultMessage{Success: true})
	err := (Catalog{Client: requester, Streams: Streams{Stderr: &bytes.Buffer{}},
		Confirm:    func(string) bool { return false },
		ReadSecret: func(string) ([]byte, error) { t.Fatal("the token was asked for"); return nil, nil },
	}).Run("source", []string{"token", "set", "default", "screening"})
	if err == nil || !strings.Contains(err.Error(), "cancelled") || len(requester.requests) != 1 {
		t.Fatalf("declined set = %v after %d requests", err, len(requester.requests))
	}
}

// A source the selector's document sends no token to, and a key that follows
// the node default, have nothing to bind a token to: the set stops before
// asking for one.
func TestSourceTokenSetRefusesASourceWithNoDestination(t *testing.T) {
	for name, tt := range map[string]struct {
		listing protocol.SourceTokenSelector
		want    string
	}{
		"no such source": {protocol.SourceTokenSelector{Selector: "default", Policy: protocol.SourceTokenPolicyOwn},
			"no source screening of the policy document for default takes a token"},
		"a source that takes no token": {protocol.SourceTokenSelector{Selector: "default", Policy: protocol.SourceTokenPolicyOwn, Sources: []string{"screening"},
			Tokens: []protocol.SourceTokenInfo{{Source: "screening", SetAt: "2026-11-21T01:00:00Z", State: protocol.SourceTokenUnused}}},
			"no source screening of the policy document for default takes a token"},
		"a key that follows the default": {protocol.SourceTokenSelector{Selector: "default", Policy: protocol.SourceTokenPolicyDefault},
			"default follows the node default"},
	} {
		var sent protocol.SourceTokenSetMessage
		requester := setRequester(t, tt.listing, &sent, protocol.SourceTokenChangeResultMessage{Success: true})
		err := (Catalog{Client: requester, Streams: Streams{Stderr: &bytes.Buffer{}},
			Confirm:    func(string) bool { t.Fatal("asked to confirm"); return false },
			ReadSecret: func(string) ([]byte, error) { t.Fatal("the token was asked for"); return nil, nil },
		}).Run("source", []string{"token", "set", "default", "screening"})
		if err == nil || !strings.Contains(err.Error(), tt.want) || len(requester.requests) != 1 {
			t.Fatalf("%s: %v after %d requests", name, err, len(requester.requests))
		}
	}
}

// With --binding the destination is the one named: no listing, no prompt,
// and the signer is left to refuse it if the source now sends its token
// elsewhere. A token on stdin needs it.
func TestSourceTokenSetWithABindingReadsStdin(t *testing.T) {
	binding := testDestination.Binding
	for _, tt := range []struct{ input, want string }{
		{testToken, testToken},
		{testToken + "\n", testToken},
		{testToken + "\r\n", testToken},
	} {
		var sent protocol.SourceTokenSetMessage
		requester := setRequester(t, protocol.SourceTokenSelector{}, &sent, protocol.SourceTokenChangeResultMessage{Success: true})
		err := (Catalog{Client: requester, Streams: Streams{Stdin: iotest.OneByteReader(strings.NewReader(tt.input)), Stderr: &bytes.Buffer{}}}).
			Run("source", []string{"token", "set", "default", "screening", "--binding", binding, "--token-stdin"})
		if err != nil || string(sent.Token) != tt.want || sent.Binding != binding || len(requester.requests) != 1 {
			t.Fatalf("stdin %q: sent %q bound to %q after %d requests, %v", tt.input, sent.Token, sent.Binding, len(requester.requests), err)
		}
	}
	for _, input := range []string{"", "\n", strings.Repeat("x", maxTokenInput+1)} {
		requester := &fakeRequester{}
		err := (Catalog{Client: requester, Streams: Streams{Stdin: strings.NewReader(input)}}).
			Run("source", []string{"token", "set", "default", "screening", "--binding", binding, "--token-stdin"})
		if err == nil || len(requester.requests) != 0 {
			t.Fatalf("stdin of %d bytes: %v, %d requests", len(input), err, len(requester.requests))
		}
	}
	requester := &fakeRequester{}
	err := (Catalog{Client: requester, Streams: Streams{Stdin: iotest.ErrReader(errors.New("broken pipe"))}}).
		Run("source", []string{"token", "set", "default", "screening", "--binding", binding, "--token-stdin"})
	if err == nil || !strings.Contains(err.Error(), "broken pipe") {
		t.Fatalf("a failed read = %v", err)
	}
}

func TestReadTokenInputZeroesTheBufferItDoesNotReturn(t *testing.T) {
	token, err := readTokenInput(strings.NewReader(testToken + "\r\n"))
	if err != nil || string(token) != testToken {
		t.Fatalf("readTokenInput = %q, %v", token, err)
	}
	whole := token[:cap(token)]
	if !bytes.Equal(whole[len(token):], make([]byte, len(whole)-len(token))) {
		t.Fatal("the buffer past the token is not zeroed")
	}
}

// The signer's refusal, a destination that changed among them, is the
// command's error, with its code.
func TestSourceTokenSetAndRemoveFailures(t *testing.T) {
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenChangeResultMessage) = protocol.SourceTokenChangeResultMessage{Code: protocol.ErrCodeSourceTokenNotSet, Error: "no token is set for this source"}
		return nil
	}}
	err := (Catalog{Client: requester}).Run("source", []string{"token", "remove", "default", "screening"})
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeSourceTokenNotSet || !strings.Contains(err.Error(), "source token remove failed: no token is set") {
		t.Fatalf("remove failure = %v", err)
	}
	if _, ok := requester.requests[0].(protocol.SourceTokenRemoveMessage); !ok {
		t.Fatalf("request = %T", requester.requests[0])
	}

	var sent protocol.SourceTokenSetMessage
	changed := setRequester(t, screeningListing(protocol.SourceTokenNeeded), &sent, protocol.SourceTokenChangeResultMessage{
		Code: protocol.ErrCodeSourceTokenDestinationChanged, Error: "the source's destination changed since it was confirmed",
	})
	err = (Catalog{Client: changed, Streams: Streams{Stderr: &bytes.Buffer{}}, Confirm: func(string) bool { return true },
		ReadSecret: func(string) ([]byte, error) { return []byte(testToken), nil }}).Run("source", []string{"token", "set", "default", "screening"})
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeSourceTokenDestinationChanged {
		t.Fatalf("a destination that changed = %v", err)
	}

	failed := setRequester(t, screeningListing(protocol.SourceTokenNeeded), &sent, protocol.SourceTokenChangeResultMessage{Success: true})
	err = (Catalog{Client: failed, Streams: Streams{Stderr: &bytes.Buffer{}}, Confirm: func(string) bool { return true },
		ReadSecret: func(string) ([]byte, error) { return nil, errors.New("token cannot be empty") }}).Run("source", []string{"token", "set", "default", "screening"})
	if err == nil || len(failed.requests) != 1 {
		t.Fatalf("a failed prompt = %v after %d requests", err, len(failed.requests))
	}
}

func TestSourceTokenRemoveSaysRemovingDoesNotRevoke(t *testing.T) {
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenChangeResultMessage) = protocol.SourceTokenChangeResultMessage{Success: true}
		return nil
	}}
	var stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run("source", []string{"token", "remove", "default", "screening"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "token removed for source screening on default\n"+sourceTokenRemoveNotice+"\n") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestSourceTokenListPrintsATable(t *testing.T) {
	requester := &fakeRequester{handle: func(message, out any) error {
		request := message.(protocol.SourceTokenListMessage)
		if request.Selector != "KEY1" {
			return fmt.Errorf("selector %q", request.Selector)
		}
		*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true, Omitted: 0, Selectors: []protocol.SourceTokenSelector{
			{Selector: "KEY1", Policy: protocol.SourceTokenPolicyDefault, Tokens: []protocol.SourceTokenInfo{
				{Source: "old\x1b[2J", SetAt: "2026-11-20T09:00:00Z", State: protocol.SourceTokenUnused},
			}},
			{Selector: "default", Policy: protocol.SourceTokenPolicyOwn, Tokens: []protocol.SourceTokenInfo{
				{Source: "screening", SetAt: "2026-11-21T01:00:00Z", State: protocol.SourceTokenInUse},
				{Source: "treasury", State: protocol.SourceTokenNeeded},
			}},
		}}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("source", []string{"token", "list", "KEY1"}); err != nil {
		t.Fatal(err)
	}
	want := "SELECTOR  SOURCE      SET                   STATE\n" +
		"KEY1      old\\x1b[2J  2026-11-20T09:00:00Z  unused\n" +
		"default   screening   2026-11-21T01:00:00Z  in use\n" +
		"default   treasury    -                     needed\n"
	if stdout.String() != want {
		t.Fatalf("table:\n%s\nwant:\n%s", stdout.String(), want)
	}
	if !strings.Contains(stderr.String(), "KEY1 follows the node default, whose checks use the tokens of default") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestSourceTokenListEmpty(t *testing.T) {
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("source", []string{"token", "list"}); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "no source tokens are set or needed") {
		t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
}

// A listing of every selector is read a page at a time, each request
// starting after the last selector the one before listed, until a page
// leaves none out.
func TestSourceTokenListReadsEveryPage(t *testing.T) {
	pages := map[string]protocol.SourceTokenListResultMessage{
		"":        {Success: true, Omitted: 2, Selectors: []protocol.SourceTokenSelector{{Selector: "default", Tokens: []protocol.SourceTokenInfo{{Source: "ops", State: protocol.SourceTokenNeeded}}}}},
		"default": {Success: true, Omitted: 1, Selectors: []protocol.SourceTokenSelector{{Selector: "KEY1", Tokens: []protocol.SourceTokenInfo{{Source: "screening", SetAt: "2026-11-21T01:00:00Z", State: protocol.SourceTokenInUse}}}}},
		"KEY1":    {Success: true, Selectors: []protocol.SourceTokenSelector{{Selector: "KEY2", Tokens: []protocol.SourceTokenInfo{{Source: "treasury", SetAt: "2026-11-21T02:00:00Z", State: protocol.SourceTokenUnused}}}}},
	}
	requester := &fakeRequester{handle: func(message, out any) error {
		page, ok := pages[message.(protocol.SourceTokenListMessage).After]
		if !ok {
			return fmt.Errorf("after %q", message.(protocol.SourceTokenListMessage).After)
		}
		*out.(*protocol.SourceTokenListResultMessage) = page
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("source", []string{"token", "list"}); err != nil {
		t.Fatal(err)
	}
	want := "SELECTOR  SOURCE     SET                   STATE\n" +
		"default   ops        -                     needed\n" +
		"KEY1      screening  2026-11-21T01:00:00Z  in use\n" +
		"KEY2      treasury   2026-11-21T02:00:00Z  unused\n"
	if stdout.String() != want || len(requester.requests) != 3 || strings.Contains(stderr.String(), "not listed") {
		t.Fatalf("%d requests, table:\n%s\nstderr %q", len(requester.requests), stdout.String(), stderr.String())
	}
}

// A node whose listing does not move on is refused after one page per
// selector a cosigner can have, as the export's read is.
func TestSourceTokenListRefusesAListingThatDoesNotMoveOn(t *testing.T) {
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true, Omitted: 1,
			Selectors: []protocol.SourceTokenSelector{{Selector: "default"}}}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("source", []string{"token", "list"})
	if err == nil || !strings.Contains(err.Error(), "does not move on") || len(requester.requests) != 2 || stdout.Len() != 0 {
		t.Fatalf("Run() error = %v after %d requests, stdout %q", err, len(requester.requests), stdout.String())
	}
}

// A listing of one selector also says where each of its sources sends its
// token, with the binding a set's --binding names, every field escaped for
// the terminal; a token set for another destination is labelled so.
func TestSourceTokenListOfASelectorShowsDestinations(t *testing.T) {
	hostile := *testDestination
	hostile.BaseURL = "https://screen.example.com/\x1b[2Japi"
	hostile.TLSPins = nil
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true, Selectors: []protocol.SourceTokenSelector{
			{Selector: "default", Policy: protocol.SourceTokenPolicyOwn, Sources: []string{"screening"}, Tokens: []protocol.SourceTokenInfo{
				{Source: "screening", SetAt: "2026-11-21T01:00:00Z", Binding: strings.Repeat("cd", 32), State: protocol.SourceTokenBoundElsewhere, Destination: &hostile},
			}},
		}}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("source", []string{"token", "list", "default"}); err != nil {
		t.Fatal(err)
	}
	want := "SELECTOR  SOURCE     SET                   STATE\n" +
		"default   screening  2026-11-21T01:00:00Z  set for another destination\n" +
		"\n" +
		"default screening:\n" +
		"  base URL  https://screen.example.com/\\x1b[2Japi\n" +
		"  TLS pins  none (the system's trust roots)\n" +
		"  header    Authorization\n" +
		"  prefix    \"Bearer \"\n" +
		"  binding   " + testDestination.Binding + "\n"
	if stdout.String() != want {
		t.Fatalf("listing:\n%s\nwant:\n%s", stdout.String(), want)
	}
}

// A host whose letters only look like the expected ones is shown with the
// odd letter escaped, before the operator is asked to confirm it.
func TestSourceTokenSetShowsALookalikeHostEscaped(t *testing.T) {
	lookalike := *testDestination
	lookalike.BaseURL = "https://screen.ex\u0430mple.com/api"
	listing := screeningListing(protocol.SourceTokenNeeded)
	listing.Tokens[0].Destination = &lookalike
	var sent protocol.SourceTokenSetMessage
	var stderr bytes.Buffer
	err := (Catalog{Client: setRequester(t, listing, &sent, protocol.SourceTokenChangeResultMessage{}), Streams: Streams{Stderr: &stderr},
		Confirm:    func(string) bool { return false },
		ReadSecret: func(string) ([]byte, error) { t.Fatal("a token was read"); return nil, nil }}).Run("source", []string{"token", "set", "default", "screening"})
	if err == nil {
		t.Fatal("a declined set succeeded")
	}
	if !strings.Contains(stderr.String(), "  base URL  https://screen.ex\\u0430mple.com/api\n") {
		t.Fatalf("shown:\n%s", stderr.String())
	}
}

// Listing a key that follows the node default shows where default's
// sources, which serve its checks, send their tokens.
func TestSourceTokenListOfAKeyOnTheDefaultShowsDefaultsDestinations(t *testing.T) {
	const key = "KEYONDEFAULT"
	requester := &fakeRequester{handle: func(message, out any) error {
		*out.(*protocol.SourceTokenListResultMessage) = protocol.SourceTokenListResultMessage{Success: true, Selectors: []protocol.SourceTokenSelector{
			{Selector: key, Policy: protocol.SourceTokenPolicyDefault},
			screeningListing(protocol.SourceTokenNeeded),
		}}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("source", []string{"token", "list", key}); err != nil {
		t.Fatal(err)
	}
	if want := "default screening:\n  base URL  https://screen.example.com/api\n"; !strings.Contains(stdout.String(), want) ||
		!strings.Contains(stdout.String(), "  binding   "+testDestination.Binding+"\n") {
		t.Fatalf("listing:\n%s", stdout.String())
	}
}
