// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// changeReply answers a change request as the node's change queue does.
func (f *fakeOnlineSession) changeReply(request any) ([]byte, error) {
	switch request := request.(type) {
	case protocol.ListChangesMessage:
		reply := f.changePages[request.Cursor]
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeChangesList, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.GetChangeReviewMessage:
		reply := f.changeReview
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeChangeReview, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.GetChangeDocumentMessage:
		reply := protocol.ChangeDocumentMessage{Code: "policy_document_not_found", Error: "the change has no open document for that key"}
		if body, ok := f.changeDocs[request.Key]; ok {
			reply = protocol.ChangeDocumentMessage{Success: true, Key: request.Key, Document: body}
		}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeChangeDocument, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.ApproveChangeMessage:
		reply := f.approveResult
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeApproveChangeResult, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.RejectChangeMessage:
		reply := protocol.RejectChangeResultMessage{Success: true}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeRejectChangeResult, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	}
	panic("not a change request")
}

func runChangesCommand(t *testing.T, session *fakeOnlineSession, args ...string) (string, string, error) {
	t.Helper()
	command, err := ParseChangesCommand(args)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = (OnlineRunner{Session: session}).RunChanges(context.Background(), command, Streams{Stdout: &stdout, Stderr: &stderr})
	return stdout.String(), stderr.String(), err
}

func TestParseChangesCommand(t *testing.T) {
	for _, tc := range []struct {
		args  string
		want  ChangesCommand
		usage string
	}{
		{"list", ChangesCommand{Verb: "list"}, ""},
		{"show chg-1", ChangesCommand{Verb: "show", ID: "chg-1"}, ""},
		{"approve chg-1 --sha256 abc", ChangesCommand{Verb: "approve", ID: "chg-1", SHA256: "abc"}, ""},
		{"approve --sha256=abc chg-1", ChangesCommand{Verb: "approve", ID: "chg-1", SHA256: "abc"}, ""},
		{"reject chg-1 --reason no", ChangesCommand{Verb: "reject", ID: "chg-1", Reason: "no"}, ""},
		{"reject chg-1", ChangesCommand{Verb: "reject", ID: "chg-1"}, ""},
		{"", ChangesCommand{}, ChangesUsage},
		{"bogus", ChangesCommand{}, ChangesUsage},
		{"list extra", ChangesCommand{}, "usage: apadmin changes list"},
		{"show", ChangesCommand{}, "usage: apadmin changes show <change-id>"},
		{"approve chg-1", ChangesCommand{}, "usage: apadmin changes approve <change-id> --sha256 <content-sha256>"},
		{"approve chg-1 --reason x --sha256 abc", ChangesCommand{}, "usage: apadmin changes approve <change-id> --sha256 <content-sha256>"},
		{"reject", ChangesCommand{}, "usage: apadmin changes reject <change-id> [--reason <text>]"},
	} {
		got, err := ParseChangesCommand(strings.Fields(tc.args))
		if tc.usage != "" {
			if err == nil || err.Error() != tc.usage {
				t.Errorf("%q: err = %v, want %q", tc.args, err, tc.usage)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q = %+v, %v; want %+v", tc.args, got, err, tc.want)
		}
	}
}

// changes list reads every page, and prints a client's text escaped, each
// value on a line of its own.
func TestChangesListReadsEveryPageAndEscapes(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.changePages = map[string]protocol.ChangesListMessage{
		"": {Success: true, NextCursor: "chg-2", Changes: []protocol.ChangeSummaryWire{
			{ID: "chg-2", State: "pending", Stale: true, FilerLabel: "evil\x1b[2Jlabel", Keys: []string{"default"}},
		}},
		"chg-2": {Success: true, NextCursor: "chg-1", Changes: []protocol.ChangeSummaryWire{
			{ID: "chg-1", State: "rejected", Filer: "client:SHA256:x", Reason: "no\nchg-9  pending", Keys: []string{testKeyA}, DecidedBy: adminproto.ChangeDecidedByOperator},
		}},
		"chg-1": {Success: true, Changes: []protocol.ChangeSummaryWire{
			{ID: "chg-0", State: "applied", Filer: "client:SHA256:x", Keys: []string{testKeyA}, DecidedBy: adminproto.ChangeDecidedByOperator},
		}},
	}
	got, _, err := runChangesCommand(t, session, "list")
	if err != nil {
		t.Fatal(err)
	}
	var cursors []string
	for _, request := range session.changeRequests {
		cursors = append(cursors, request.(protocol.ListChangesMessage).Cursor)
	}
	if strings.Join(cursors, ",") != ",chg-2,chg-1" {
		t.Fatalf("cursors = %q", cursors)
	}
	for _, want := range []string{"3 change(s)", "  chg-2  pending (stale)", "  chg-1  rejected", "            key " + testKeyA, "client:SHA256:x",
		"            decided by the operator\n", "  chg-0  applied", "            decided by the operator\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("list lacks %q:\n%s", want, got)
		}
	}
	if strings.ContainsAny(got, "\x1b") || strings.Contains(got, "\nchg-9") {
		t.Fatalf("list prints a client's text raw:\n%q", got)
	}
	if strings.Count(got, "decided") != 2 {
		t.Fatalf("list names a decider for a change no one decided:\n%s", got)
	}
}

// longHost is a host longer than any terminal line.
var longHost = "api.example.com." + strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".evil.net/v1"

// changes show compares each proposed document with the document governing
// its key now, as policy apply compares a file, and prints what the node
// says of the change, escaped, with the approval line only for a pending
// change the node would apply.
func TestChangesShowComparesEachDocumentWithItsPolicy(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	session.policy.Keys = []protocol.PolicyKeyStatusWire{{Key: testAddress, Status: "default"}, {Key: testKeyB, Status: "default"}}
	session.changeDocs = map[string]string{
		testAddress: policytest.MustDocument(noderole.RoleSigner, testAddress, `{"max_fee_microalgos":"5000","transfer_policy":{"routes":[
			{"id":"pay-vendor","networks":["testnet"],"sources":["`+testAddress+`"],"assets":["algo"],"destinations":["`+testVendor+`"],
			 "limits":{"testnet":{"algo":{"reject_above":"500000"}}}}]}}`),
		policy.DefaultKey: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"1000"}`),
	}
	session.changeReview = protocol.ChangeReviewMessage{
		Success: true,
		Change:  protocol.ChangeSummaryWire{ID: "chg-1", State: "pending", ContentSHA256: "abc123", Keys: []string{policy.DefaultKey, testAddress}},
		Documents: []protocol.ChangeDocumentReviewWire{
			{Key: policy.DefaultKey, SHA256: "d0", Size: 9},
			{Key: testAddress, KeyLabel: "evil\x1b[2J", SHA256: "d1", Size: 10},
		},
		ExternalSources: []protocol.ChangeExternalSourceWire{
			{Key: testAddress, Name: "screen", BaseURL: "https://screen.example", TakesToken: true, TokenHeader: "Authorization"},
			{Key: testAddress, Name: "lookalike", BaseURL: "https://ex\u0430mple.com/" + longHost},
		},
		Warnings: []protocol.PolicyProblemWire{{Key: testAddress, Message: "a warning \x1b]0;title\x07"}},
	}
	got, _, err := runChangesCommand(t, session, "show", "chg-1")
	if err != nil {
		t.Fatal(err)
	}
	// A destination is printed whole and in ASCII: a lookalike letter shows
	// escaped, and only the diff's arrow is not ASCII.
	for _, r := range strings.ReplaceAll(got, "\u2192", "") {
		if r > 0x7e || (r < 0x20 && r != '\n') {
			t.Fatalf("show prints %U raw:\n%s", r, got)
		}
	}
	for _, want := range []string{
		`external source lookalike of ` + testAddress + `: "https://ex\u0430mple.com/` + longHost + `", sends no token`,
		"document for " + testAddress + ": sha256 d1 (10 bytes)",
		`  key label "evil\x1b[2J"`,
		"the node default (governs 1 held key(s): " + testKeyB + "):",
		testAddress + ":",
		"the key gets a policy of its own; compared with the node default it followed",
		// A route the change adds is shown with what it allows.
		"/transfer_policy/routes/pay-vendor: route added",
		"/transfer_policy/routes/pay-vendor/sources: added " + testAddress,
		"/transfer_policy/routes/pay-vendor/destinations: added " + testVendor,
		"/transfer_policy/routes/pay-vendor/networks: added testnet",
		"/transfer_policy/routes/pay-vendor/limits/testnet/algo/reject_above: none → 0.5 ALGO",
		"loosened",
		"tightened",
		"external source screen of " + testAddress + `: "https://screen.example", sends a token in Authorization`,
		"warning: " + testAddress + ": a warning",
		"approve with: apadmin changes approve chg-1 --sha256 abc123",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("show lacks %q:\n%s", want, got)
		}
	}
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("show prints a client's text raw:\n%q", got)
	}

	for name, mutate := range map[string]func(*protocol.ChangeReviewMessage){
		"stale":   func(r *protocol.ChangeReviewMessage) { r.Change.Stale = true },
		"invalid": func(r *protocol.ChangeReviewMessage) { r.Errors = []protocol.PolicyProblemWire{{Message: "bad"}} },
		"ended":   func(r *protocol.ChangeReviewMessage) { r.Change.State, r.Documents = "rejected", nil },
	} {
		review := session.changeReview
		mutate(&session.changeReview)
		got, _, err := runChangesCommand(t, session, "show", "chg-1")
		session.changeReview = review
		if err != nil || strings.Contains(got, "approve with") {
			t.Fatalf("%s change: %v\n%s", name, err, got)
		}
	}

	// A review whose comparison could not be shown is incomplete: it fails
	// and offers no approval.
	delete(session.changeDocs, testAddress)
	got, _, err = runChangesCommand(t, session, "show", "chg-1")
	if err == nil || !strings.Contains(err.Error(), "the review is incomplete") || strings.Contains(got, "approve with") {
		t.Fatalf("show without the comparison: %v\n%s", err, got)
	}
}

// approve names the digest the operator was shown, and reject its reason.
func TestChangesApproveAndRejectSendWhatTheOperatorGave(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.approveResult = protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1-00000000"}
	out, _, err := runChangesCommand(t, session, "approve", "chg-1", "--sha256", "abc123")
	if err != nil || !strings.Contains(out, "change chg-1 applied as generation gen-1-00000000") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	if _, _, err := runChangesCommand(t, session, "reject", "chg-2", "--reason", "keep the fee"); err != nil {
		t.Fatal(err)
	}
	approve := session.changeRequests[0].(protocol.ApproveChangeMessage)
	reject := session.changeRequests[1].(protocol.RejectChangeMessage)
	if approve.ChangeID != "chg-1" || approve.ContentSHA256 != "abc123" || reject.ChangeID != "chg-2" || reject.Reason != "keep the fee" {
		t.Fatalf("approve = %+v, reject = %+v", approve, reject)
	}

	session.approveResult = protocol.ApproveChangeResultMessage{
		Change: protocol.ChangeSummaryWire{State: "stale"}, Code: protocol.ResultCodePolicySnapshotChanged, Error: "moved",
	}
	_, stderr, err := runChangesCommand(t, session, "approve", "chg-1", "--sha256", "abc123")
	if err == nil || !strings.Contains(err.Error(), protocol.ResultCodePolicySnapshotChanged) || !strings.Contains(stderr, "change chg-1 is stale") {
		t.Fatalf("refused approval: %v\n%s", err, stderr)
	}
}

// changes show prints an asset change's review, escaped, with the command
// that approves it, and reads no document; approve names the asset added.
func TestChangesShowAndApproveAnAsset(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	change := protocol.ChangeSummaryWire{ID: "chg-1", Kind: "asset", State: "pending", ContentSHA256: "abc123",
		Asset: &protocol.ChangeAssetWire{Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 777, UnitName: "WDG\x1b[2J"}}
	session.changeReview = protocol.ChangeReviewMessage{Success: true, Change: change, Asset: &protocol.ChangeAssetReviewWire{
		Network: "testnet", GenesisHash: change.Asset.GenesisHash, AssetID: 777,
		Observation: protocol.ASAObservation{Name: "Widget\nINJECTED", UnitName: "WDG\x1b[2J", URL: "https://example.com"},
	}}
	out, _, err := runChangesCommand(t, session, "show", "chg-1")
	if err != nil {
		t.Fatalf("show: %v\n%s", err, out)
	}
	for _, want := range []string{"asset testnet 777 \"WDG\\x1b[2J\"", "asset 777 on testnet", `  name "Widget\nINJECTED"`,
		"approve with: apadmin changes approve chg-1 --sha256 abc123"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing from:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\nINJECTED") {
		t.Fatalf("show prints the issuer's text raw:\n%s", out)
	}
	for _, request := range session.changeRequests {
		if _, ok := request.(protocol.GetChangeDocumentMessage); ok {
			t.Fatal("show read a document of an asset change")
		}
	}

	session.approveResult = protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1-00000000", Change: change}
	out, _, err = runChangesCommand(t, session, "approve", "chg-1", "--sha256", "abc123")
	if err != nil || !strings.Contains(out, "change chg-1 applied as generation gen-1-00000000: asset 777 on testnet added to the ASA set") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
}

// changes show prints a reference change's review, escaped, with the
// command that approves it, and reads no document; approve names the
// reference imported, and no generation, since an import mints none.
func TestChangesShowAndApproveAReference(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	const id = "3MD3SK5FBFMBNDDGYU626MHSKJEIECTVACXLAKZRRIB2SGBSTYZQ"
	change := protocol.ChangeSummaryWire{ID: "chg-1", Kind: "reference", State: "pending", ContentSHA256: "abc123",
		Reference: &protocol.ChangeReferenceWire{Name: "ops\x1b[2J", KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: id}}
	session.changeReview = protocol.ChangeReviewMessage{Success: true, Change: change, Reference: &protocol.ChangeReferenceReviewWire{
		Name: "ops\x1b[2J", KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: id, NameState: "unused",
	}}
	out, _, err := runChangesCommand(t, session, "show", "chg-1")
	if err != nil {
		t.Fatalf("show: %v\n%s", err, out)
	}
	for _, want := range []string{"reference ops\\x1b[2J " + id, "  witness key id " + id, "  the name is unused now",
		"approve with: apadmin changes approve chg-1 --sha256 abc123"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing from:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("show prints the client's text raw:\n%s", out)
	}
	for _, request := range session.changeRequests {
		if _, ok := request.(protocol.GetChangeDocumentMessage); ok {
			t.Fatal("show read a document of a reference change")
		}
	}

	change.Reference.Name = "ops-cosigner"
	session.approveResult = protocol.ApproveChangeResultMessage{Success: true, Change: change}
	out, _, err = runChangesCommand(t, session, "approve", "chg-1", "--sha256", "abc123")
	if err != nil || !strings.Contains(out, "change chg-1 applied: reference ops-cosigner imported") || strings.Contains(out, "generation") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	// A lookalike letter is printable, so only ASCII escaping shows it.
	change.Reference.Name = "ops\u0430"
	session.approveResult = protocol.ApproveChangeResultMessage{Success: true, Change: change}
	out, _, err = runChangesCommand(t, session, "approve", "chg-1", "--sha256", "abc123")
	if err != nil || strings.Contains(out, "\u0430") || !strings.Contains(out, `reference ops\u0430 imported`) {
		t.Fatalf("approve of a lookalike name: %v\n%s", err, out)
	}
}
