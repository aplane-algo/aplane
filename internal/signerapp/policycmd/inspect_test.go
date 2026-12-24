// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
)

const inspectTestClient = "SHA256:uNiVztksCsDhcc0u9e8BrrJXVGDRy6FqM3bSF3UMxPk"

// inspectReply answers an inspection request with the next of the replies the
// test planted.
func (f *fakeOnlineSession) inspectReply(request any) ([]byte, error) {
	switch request := request.(type) {
	case protocol.ListDeploymentClientsMessage:
		reply := f.clients
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeDeploymentClients, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.InspectDeploymentMessage:
		f.inspections = append(f.inspections, request)
		reply := f.inspectionPages[min(len(f.inspections), len(f.inspectionPages))-1]
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeDeploymentInspection, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	}
	panic("not an inspection request")
}

func runInspectCommand(t *testing.T, session *fakeOnlineSession, args ...string) (string, error) {
	t.Helper()
	command, err := ParseInspectCommand(args)
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	err = (OnlineRunner{Session: session}).RunInspect(context.Background(), command, Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}})
	return stdout.String(), err
}

func TestParseInspectCommand(t *testing.T) {
	if got, err := ParseInspectCommand(nil); err != nil || got.Client != "" || len(got.Selectors) != 0 {
		t.Fatalf("no argument = %+v, %v", got, err)
	}
	if got, err := ParseInspectCommand([]string{inspectTestClient}); err != nil || got.Client != inspectTestClient || len(got.Selectors) != 0 {
		t.Fatalf("a client = %+v, %v", got, err)
	}
	if got, err := ParseInspectCommand([]string{testKeyA, "other"}); err != nil || got.Client != "" || strings.Join(got.Selectors, " ") != testKeyA+" other" {
		t.Fatalf("selectors = %+v, %v", got, err)
	}
	for _, args := range [][]string{{inspectTestClient, testKeyA}, {testKeyA, inspectTestClient}, {inspectTestClient, inspectTestClient}, {"--client"}, {"-h"}, {""}, {testKeyA, ""}} {
		if _, err := ParseInspectCommand(args); err == nil || err.Error() != InspectUsage {
			t.Errorf("%q: err = %v", args, err)
		}
	}
	most := slices.Repeat([]string{testKeyA}, adminproto.MaxInspectedSelectors+1)
	if _, err := ParseInspectCommand(most[1:]); err != nil {
		t.Errorf("the most selectors: %v", err)
	}
	if _, err := ParseInspectCommand(most); err == nil {
		t.Error("too many selectors were accepted")
	}
}

// Without an argument the command lists the clients, each by its whole
// fingerprint, its label escaped, and counts those it was not sent.
func TestInspectListsClients(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.clients = protocol.DeploymentClientsMessage{Success: true, Omitted: 2, ChangesUnknown: true, Clients: []protocol.DeploymentClientWire{
		{Fingerprint: inspectTestClient, Label: "bot\n\x1b[2J\u202e", Enrolled: true, Keys: 4},
		{Fingerprint: "SHA256:gone\x1b", Keys: 1},
	}}
	got, err := runInspectCommand(t, session)
	if err != nil {
		t.Fatal(err)
	}
	want := "4 client(s)\n  " + inspectTestClient + "\n" + `      Enrolled; keys here 4; open changes unknown  "bot\n\x1b[2J\u202e"` +
		"\n  SHA256:gone\\x1b\n      Not enrolled; keys here 1; open changes unknown\n2 more not listed; inspect one by its fingerprint\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	session.clients = protocol.DeploymentClientsMessage{Success: true}
	if got, err := runInspectCommand(t, session); err != nil || !strings.HasPrefix(got, "no client is enrolled") {
		t.Fatalf("no client = %q, %v", got, err)
	}
	session.clients = protocol.DeploymentClientsMessage{Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"}
	if got, err := runInspectCommand(t, session); err == nil || !strings.Contains(err.Error(), protocol.ErrCodeSignerLocked) || got != "" {
		t.Fatalf("a refusal = %q, %v", got, err)
	}
}

func inspectionPage(state, cursor string, selectors ...string) protocol.DeploymentInspectionMessage {
	page := protocol.DeploymentInspectionMessage{Success: true, NodeRole: "signer", GenerationID: "gen-" + state,
		DefaultPolicySHA256: "d", State: state, Selected: 2, NextCursor: cursor, References: adminproto.ReferencesRead}
	for _, selector := range selectors {
		page.Keys = append(page.Keys, protocol.DeploymentKeyWire{Selector: selector, Served: true, KeyType: "native.ed25519", Category: keys.CategoryEd25519, Label: "l\nX", PolicySHA256: "d"})
	}
	return page
}

// A client's inspection, or that of keys named, is read to its last page and
// printed whole, each page asked for with the cursor and state of the one
// before. When the node moves between pages, the read starts again, and only
// keys of the one state are printed.
func TestInspectJoinsPagesOfOneState(t *testing.T) {
	onlineEnv(t)
	moved := protocol.DeploymentInspectionMessage{Code: protocol.ResultCodeInspectionMoved, Error: "moved"}
	for name, args := range map[string][]string{"a client": {inspectTestClient}, "selectors": {"KEYA", "KEYB"}} {
		session := newFakeSession("signer")
		session.inspectionPages = []protocol.DeploymentInspectionMessage{
			inspectionPage("one", "KEYA", "KEYA"), moved,
			inspectionPage("two", "KEYA", "KEYA"), inspectionPage("two", "", "KEYB"),
		}
		got, err := runInspectCommand(t, session, args...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(got, "\nKEYA\n") != 1 || strings.Count(got, "\nKEYB\n") != 1 || strings.Contains(got, "gen-one") || !strings.Contains(got, "gen-two") ||
			strings.Count(got, `Label:      "l\nX" (locates only)`) != 2 {
			t.Fatalf("%s:\n%s", name, got)
		}
		var asked []string
		for _, request := range session.inspections {
			asked = append(asked, request.Cursor+"@"+request.State)
			if request.Client+strings.Join(request.Selectors, " ") != strings.Join(args, " ") {
				t.Fatalf("%s: request = %+v", name, request)
			}
		}
		if strings.Join(asked, ",") != "@,KEYA@one,@,KEYA@two" {
			t.Fatalf("%s: pages asked for = %q", name, asked)
		}
	}

	session := newFakeSession("signer")
	session.inspectionPages = []protocol.DeploymentInspectionMessage{moved}
	if got, err := runInspectCommand(t, session, "KEYA"); protocol.CodeForError(err) != protocol.ResultCodeInspectionMoved || got != "" || len(session.inspections) != 4 {
		t.Fatalf("a node that keeps changing = %q, %v after %d requests", got, err, len(session.inspections))
	}

	// A refusal of a later page fails the command, with nothing printed.
	session = newFakeSession("signer")
	session.inspectionPages = []protocol.DeploymentInspectionMessage{inspectionPage("one", "KEYA", "KEYA"), {Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"}}
	if got, err := runInspectCommand(t, session, "KEYA", "KEYB"); err == nil || !strings.Contains(err.Error(), protocol.ErrCodeSignerLocked) || got != "" {
		t.Fatalf("a lock between pages = %q, %v", got, err)
	}
}

// A busy store is asked again, and a read that stays refused ends at its
// bound.
func TestInspectWaitsForABusyStore(t *testing.T) {
	onlineEnv(t)
	busy := protocol.DeploymentInspectionMessage{Code: protocol.ResultCodeStoreBusy, Error: "busy"}
	session := newFakeSession("signer")
	session.inspectionPages = []protocol.DeploymentInspectionMessage{busy, inspectionPage("one", "", "KEYA")}
	if got, err := runInspectCommand(t, session, "KEYA"); err != nil || !strings.Contains(got, "\nKEYA\n") {
		t.Fatalf("after a busy answer = %q, %v", got, err)
	}
	defer func(saved time.Duration) { inspectionTimeout = saved }(inspectionTimeout)
	inspectionTimeout = 2 * busyRetry
	session.inspectionPages = []protocol.DeploymentInspectionMessage{busy}
	if _, err := runInspectCommand(t, session, "KEYA"); protocol.CodeForError(err) != protocol.ResultCodeStoreBusy {
		t.Fatalf("a store that stays busy = %v", err)
	}
}

// An inspection that names a client nothing here names, or a key the node
// does not serve, prints what the node said and fails with the reason, so a
// script can't take it for one in order.
func TestInspectFailsForWhatTheNodeDoesNotHave(t *testing.T) {
	onlineEnv(t)
	unserved := func(count int) protocol.DeploymentInspectionMessage {
		page := inspectionPage("one", "", "KEYA")
		for i := range count {
			page.Keys = append(page.Keys, protocol.DeploymentKeyWire{Selector: fmt.Sprintf("ABSENT%d", i)})
		}
		return page
	}
	client := inspectionPage("one", "")
	client.ClientUnknown = true
	blind := client
	blind.ChangesUnknown = true
	for _, tc := range []struct {
		page      protocol.DeploymentInspectionMessage
		arg, want string
		printed   string
	}{
		{inspectionPage("one", ""), inspectTestClient, "", "Client " + inspectTestClient},
		{client, inspectTestClient, inspectTestClient + " is not enrolled, and no key or change here names it", "Client " + inspectTestClient},
		{blind, inspectTestClient, inspectTestClient + " is not enrolled and no key here records it; whether it filed a change is unknown, as the change queue can't be read", "note: "},
		{unserved(0), "KEYA", "", "\nKEYA\n"},
		{unserved(2), "KEYA", "this node does not serve ABSENT0, ABSENT1", "\nABSENT1\n  Key:        not served by this node\n"},
		{unserved(8), "KEYA", "this node does not serve ABSENT0, ABSENT1, ABSENT2, ABSENT3, ABSENT4, ABSENT5, ABSENT6, ABSENT7", "\nKEYA\n"},
		{unserved(10), "KEYA", "this node does not serve 10 of the keys named: ABSENT0, ABSENT1, ABSENT2, ABSENT3, ABSENT4, ABSENT5, ABSENT6, ABSENT7 and 2 more", "\nABSENT9\n"},
	} {
		session := newFakeSession("signer")
		session.inspectionPages = []protocol.DeploymentInspectionMessage{tc.page}
		got, err := runInspectCommand(t, session, tc.arg)
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		if reason != tc.want || !strings.Contains(got, tc.printed) {
			t.Errorf("error %q, want %q; printed:\n%s", reason, tc.want, got)
		}
	}
}
