// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storeinit"
	"github.com/aplane-algo/aplane/internal/storelock"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/lsig/clientreg"
)

const (
	testKeyA    = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	testKeyB    = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testAddress = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"
)

// testSignerDoc is a signer default with a fee cap.
var testSignerDoc = policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"2000"}`)

func testCosignerDoc(key string) string {
	return policytest.MustDocument(noderole.RoleCosigner, key, "")
}

func embeddedDefault(role string) string {
	data, err := policy.EmbeddedDefault(noderole.Role(role))
	if err != nil {
		panic(err)
	}
	return string(data)
}

// fakeOnlineSession plays the daemon side of the policy messages.
type fakeOnlineSession struct {
	status           string
	dialCalls        int
	closeCalls       int
	authPassphrase   string
	unlockPassphrase string
	// received keeps every passphrase slice the session was handed, uncopied.
	received    [][]byte
	authErr     error
	policy      protocol.PolicyMessage
	bodies      map[string]string
	checkResult *protocol.CheckPolicyResultMessage
	applyResult *protocol.ApplyPolicyResultMessage
	checks      []protocol.CheckPolicyMessage
	applies     []protocol.ApplyPolicyMessage
	// snapshot is the node's composite snapshot; contextSet, when set, is a
	// policy set digest the context reports instead of the summary's.
	snapshot   string
	contextSet string
	// context, when set, is the full context served instead of digests alone.
	context *protocol.PolicyContextMessage
	// tokens, when set, are the bindings of each selector's tokens by
	// source, served by source_token_list as an unlocked cosigner node
	// does, tokenPage selectors a page (all when 0); nil answers as a
	// locked node. tokensDenied refuses the listing as a session without
	// policy.update is refused. tokenLists counts the listing requests.
	tokens       policy.ExternalTokenBindings
	tokenPage    int
	tokensDenied bool
	tokenLists   int
	// presets are the node's own presets by name, compact; presetSaves and
	// presetDeletes record the requests that changed them.
	presets       map[string]string
	presetBusy    int // store_busy answers to give preset reads first
	presetSaves   []protocol.SavePolicyPresetMessage
	presetDeletes []protocol.DeletePolicyPresetMessage
	// The change queue: list pages by cursor, the one change's review, its
	// documents by key, and the approval's answer. changeRequests records
	// every change request received.
	changePages    map[string]protocol.ChangesListMessage
	changeReview   protocol.ChangeReviewMessage
	changeDocs     map[string]string
	approveResult  protocol.ApproveChangeResultMessage
	changeRequests []any
}

// builtinContext is the context of a node of role with the built-in
// networks and assets only.
func builtinContext(role string) *policycontext.Context {
	ctx, err := policycontext.New(noderole.Role(role), apconfig.DefaultGenesisHashNetworkResolver(), asaset.Empty())
	if err != nil {
		panic(err)
	}
	return ctx
}

// contextMessage is the policy context reply for ctx with the policy set
// and snapshot digests the node reports.
func contextMessage(ctx *policycontext.Context, set, snapshot string) protocol.PolicyContextMessage {
	msg := protocol.PolicyContextMessage{
		Success: true, NodeRole: string(ctx.Role()), RulesVersion: ctx.RulesVersion(), ContextSHA256: ctx.SHA256(),
		PolicySetSHA256: set, SnapshotSHA256: snapshot,
	}
	for token, genesis := range ctx.Networks() {
		msg.Networks = append(msg.Networks, protocol.PolicyNetwork{Network: token, GenesisHash: genesis.String()})
	}
	for _, a := range ctx.Assets().Assets() {
		msg.Assets = append(msg.Assets, protocol.ASAInfo{GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin)})
	}
	return msg
}

// makeReal gives the session true digests and a node's whole context: the
// built-in networks and assets, plus each of extraNetworks (token to
// genesis hash), so an export of it can be written and read back.
func (f *fakeOnlineSession) makeReal(t *testing.T, extraNetworks map[string]string) {
	t.Helper()
	var stored []policy.StoredDocument
	for _, info := range f.policy.Documents {
		stored = append(stored, policy.StoredDocument{Key: info.Key, Bytes: []byte(f.bodies[info.Key])})
	}
	f.policy.PolicySetSHA256 = policy.PolicySetSHA256(stored)
	byHash := map[string]string{}
	for token, hash := range extraNetworks {
		byHash[hash] = token
	}
	networks, err := apconfig.NewGenesisHashNetworkResolver(byHash)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := policycontext.New(noderole.Role(f.policy.NodeRole), networks, asaset.Empty())
	if err != nil {
		t.Fatal(err)
	}
	msg := contextMessage(ctx, f.policy.PolicySetSHA256, policycontext.SnapshotSHA256(ctx.SHA256(), f.policy.PolicySetSHA256))
	f.context, f.snapshot = &msg, msg.SnapshotSHA256
}

// newFakeSession returns a session for a node of role holding docs. A node
// always has a default; the shipped one stands in when docs carry none.
func newFakeSession(role string, docs ...protocol.PolicyDocumentWire) *fakeOnlineSession {
	f := &fakeOnlineSession{status: "unlocked", bodies: map[string]string{}, policy: protocol.PolicyMessage{
		Success: true, NodeRole: role, PolicySetSHA256: "active-set",
	}}
	f.snapshot = policycontext.SnapshotSHA256(builtinContext(role).SHA256(), "active-set")
	hasDefault := false
	for _, doc := range docs {
		hasDefault = hasDefault || doc.Key == policy.DefaultKey
	}
	if !hasDefault {
		docs = append([]protocol.PolicyDocumentWire{{Key: policy.DefaultKey, Document: embeddedDefault(role)}}, docs...)
	}
	for _, doc := range docs {
		f.bodies[doc.Key] = doc.Document
		f.policy.Documents = append(f.policy.Documents, protocol.PolicyDocumentInfoWire{
			Key: doc.Key, SHA256: policy.PolicySHA256([]byte(doc.Document)), Size: len(doc.Document),
		})
	}
	return f
}

// sourceTokenList answers a listing of every selector from f.tokens, a page
// after request.After at a time, "default" first and then the keys in order.
func (f *fakeOnlineSession) sourceTokenList(request protocol.SourceTokenListMessage) ([]byte, error) {
	base := protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenListResult, ID: request.ID}
	if f.tokensDenied {
		return protocol.MarshalAdminMessage(protocol.ErrorMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeError, ID: request.ID},
			Code:        protocol.ErrCodeAuthorizationDenied, Error: "authorization denied",
		})
	}
	if f.tokens == nil {
		return protocol.MarshalAdminMessage(protocol.SourceTokenListResultMessage{BaseMessage: base, Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"})
	}
	var order []string
	if _, ok := f.tokens[policy.DefaultKey]; ok {
		order = append(order, policy.DefaultKey)
	}
	for _, key := range slices.Sorted(maps.Keys(f.tokens)) {
		if key != policy.DefaultKey {
			order = append(order, key)
		}
	}
	if request.After != "" {
		for i, key := range order {
			if key == request.After {
				order = order[i+1:]
				break
			}
		}
	}
	reply := protocol.SourceTokenListResultMessage{BaseMessage: base, Success: true, Selectors: []protocol.SourceTokenSelector{}}
	for i, key := range order {
		if f.tokenPage > 0 && i == f.tokenPage {
			reply.Omitted = len(order) - i
			break
		}
		listing := protocol.SourceTokenSelector{Selector: key, Policy: protocol.SourceTokenPolicyOwn}
		for _, source := range slices.Sorted(maps.Keys(f.tokens[key])) {
			listing.Tokens = append(listing.Tokens, protocol.SourceTokenInfo{
				Source: source, SetAt: "2026-11-01T00:00:00Z", Binding: f.tokens[key][source].String(), State: protocol.SourceTokenInUse,
			})
		}
		reply.Selectors = append(reply.Selectors, listing)
	}
	return protocol.MarshalAdminMessage(reply)
}

func (f *fakeOnlineSession) Dial() error { f.dialCalls++; return nil }
func (f *fakeOnlineSession) Close()      { f.closeCalls++ }
func (f *fakeOnlineSession) Authenticate(passphrase []byte, _ time.Duration) error {
	f.authPassphrase = string(passphrase)
	f.received = append(f.received, passphrase)
	return f.authErr
}
func (f *fakeOnlineSession) WaitForStatus(time.Duration) (*protocol.StatusMessage, error) {
	return &protocol.StatusMessage{State: f.status}, nil
}
func (f *fakeOnlineSession) Unlock(passphrase []byte, _ time.Duration) (*protocol.UnlockResultMessage, error) {
	f.unlockPassphrase = string(passphrase)
	f.received = append(f.received, passphrase)
	return &protocol.UnlockResultMessage{Success: true}, nil
}
func (f *fakeOnlineSession) SendAndReceive(message interface{}, _ time.Duration) ([]byte, error) {
	switch request := message.(type) {
	case protocol.GetPolicyMessage:
		reply := f.policy
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypePolicy, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.GetPolicyContextMessage:
		set := f.policy.PolicySetSHA256
		if f.contextSet != "" {
			set = f.contextSet
		}
		reply := contextMessage(builtinContext(f.policy.NodeRole), set, f.snapshot)
		if f.context != nil {
			reply = *f.context
		}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypePolicyContext, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.GetPolicyDocumentMessage:
		reply := protocol.PolicyDocumentMessage{Code: "policy_document_not_found", Error: "no such policy"}
		if request.ExpectedSnapshotSHA256 != "" && request.ExpectedSnapshotSHA256 != f.snapshot {
			reply = protocol.PolicyDocumentMessage{Code: "policy_snapshot_changed", Error: "the node's policy or its context changed since the snapshot"}
		} else if body, ok := f.bodies[request.Key]; ok {
			reply = protocol.PolicyDocumentMessage{Success: true, Key: request.Key, Document: body}
		}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypePolicyDocument, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.SourceTokenListMessage:
		f.tokenLists++
		return f.sourceTokenList(request)
	case protocol.ListPolicyPresetsMessage, protocol.GetPolicyPresetMessage, protocol.SavePolicyPresetMessage, protocol.DeletePolicyPresetMessage:
		return f.presetReply(request)
	case protocol.CheckPolicyMessage:
		f.checks = append(f.checks, request)
		reply := protocol.CheckPolicyResultMessage{Success: true, Valid: true}
		if f.checkResult != nil {
			reply = *f.checkResult
		}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeCheckPolicyResult, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.ApplyPolicyMessage:
		f.applies = append(f.applies, request)
		reply := protocol.ApplyPolicyResultMessage{Success: true, Policy: &protocol.PolicyMessage{
			Success: true, GenerationID: "gen-new", PolicySetSHA256: "new-set",
		}}
		if f.applyResult != nil {
			reply = *f.applyResult
		}
		reply.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeApplyPolicyResult, ID: request.ID}
		return protocol.MarshalAdminMessage(reply)
	case protocol.ListChangesMessage, protocol.GetChangeReviewMessage, protocol.GetChangeDocumentMessage,
		protocol.ApproveChangeMessage, protocol.RejectChangeMessage:
		f.changeRequests = append(f.changeRequests, request)
		return f.changeReply(request)
	default:
		return nil, errors.New("unexpected request")
	}
}

func writePolicyFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func onlineEnv(t *testing.T) {
	t.Setenv(passphraseEnv, "secret")
}

func TestOnlineStatusListsTheDefaultAndKeyCoverage(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner", protocol.PolicyDocumentWire{Key: testKeyA, Document: testCosignerDoc(testKeyA)})
	session.policy.Keys = []protocol.PolicyKeyStatusWire{{Key: testKeyA, Status: "own"}, {Key: testKeyB, Status: "default"}}
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbStatus}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	for _, want := range []string{"cosigner policy", "  default       sha256", "keys (2)", testKeyA + "  own policy", testKeyB + "  default", "policy_set_sha256 active-set"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
	if session.unlockPassphrase != "" || len(session.applies) != 0 {
		t.Fatal("status unlocked or applied")
	}
}

func TestOnlineExportWritesExactDocument(t *testing.T) {
	onlineEnv(t)
	signer := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: signer}).Run(context.Background(), Command{Verb: VerbExport}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != testSignerDoc {
		t.Fatalf("export = %q", stdout.String())
	}

	cosigner := newFakeSession("cosigner", protocol.PolicyDocumentWire{Key: testKeyA, Document: testCosignerDoc(testKeyA)})
	stdout.Reset()
	if err := (OnlineRunner{Session: cosigner}).Run(context.Background(), Command{Verb: VerbExport}, Streams{Stdout: &stdout}); err != nil || stdout.String() != embeddedDefault("cosigner") {
		t.Fatalf("cosigner export without --key = %q, %v, want the node default", stdout.String(), err)
	}
	stdout.Reset()
	if err := (OnlineRunner{Session: cosigner}).Run(context.Background(), Command{Verb: VerbExport, Key: testKeyA}, Streams{Stdout: &stdout}); err != nil || stdout.String() != testCosignerDoc(testKeyA) {
		t.Fatalf("export --key = %q, %v", stdout.String(), err)
	}
	if err := (OnlineRunner{Session: cosigner}).Run(context.Background(), Command{Verb: VerbExport, Key: testKeyB}, Streams{}); err == nil {
		t.Fatal("export of a key without a policy of its own succeeded")
	}
}

func TestOnlineApplyChecksThenAppliesExactBytesAgainstActiveSet(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner")
	a := writePolicyFile(t, "a.json", testCosignerDoc(testKeyA))
	b := writePolicyFile(t, "b.json", testCosignerDoc(testKeyB))
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{a, b}, Yes: true}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if len(session.checks) != 1 || len(session.applies) != 1 {
		t.Fatalf("checks %d applies %d, want 1 each", len(session.checks), len(session.applies))
	}
	apply := session.applies[0]
	if apply.ExpectedPolicySetSHA256 != "active-set" || apply.ExpectedSnapshotSHA256 != session.snapshot || len(apply.Documents) != 2 ||
		apply.Documents[0].Key != testKeyA || apply.Documents[0].Document != testCosignerDoc(testKeyA) ||
		apply.Documents[1].Key != testKeyB {
		t.Fatalf("apply request = %+v", apply)
	}
	if !strings.Contains(stdout.String(), "policy applied as generation gen-new") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestOnlineCheckReportsProblemsByFileAndStopsApply(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner")
	session.checkResult = &protocol.CheckPolicyResultMessage{Success: true, Errors: []protocol.PolicyProblemWire{
		{Key: testKeyA, Pointer: "/limits", Message: "bad limit"},
	}}
	file := writePolicyFile(t, "a.json", testCosignerDoc(testKeyA))
	var stderr bytes.Buffer
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}}, Streams{Stderr: &stderr})
	if !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("Run() error = %v, want ErrPolicyInvalid", err)
	}
	if !strings.Contains(stderr.String(), "error: "+file+" /limits: bad limit") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if len(session.applies) != 0 {
		t.Fatal("an invalid policy was applied")
	}
}

func TestOnlineApplyReportsDaemonFailureCode(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	session.applyResult = &protocol.ApplyPolicyResultMessage{Code: "policy_snapshot_changed", Error: "active policy changed"}
	file := writePolicyFile(t, "default.json", policytest.Signer(t, policy.DefaultKey, ""))
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, Yes: true}, Streams{})
	if err == nil || !strings.Contains(err.Error(), "policy_snapshot_changed") {
		t.Fatalf("Run() error = %v", err)
	}
}

func TestOnlineAuthenticationFailureClosesSession(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.authErr = errors.New("denied")
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbStatus}, Streams{})
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("Run() error = %v", err)
	}
	if session.dialCalls != 1 || session.closeCalls != 1 {
		t.Fatalf("session lifecycle = dial %d close %d", session.dialCalls, session.closeCalls)
	}
}

func TestPolicyStatusAcceptsPipedPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	originalOpenTTY := OpenTTY
	t.Cleanup(func() { OpenTTY = originalOpenTTY })
	ttyCalls := 0
	OpenTTY = func() (*os.File, error) {
		ttyCalls++
		return nil, errors.New("no tty")
	}
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbStatus},
		Streams{Stdin: strings.NewReader("explicit-secret\n"), Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if session.authPassphrase != "explicit-secret" || ttyCalls != 0 {
		t.Fatalf("passphrase %q, tty opens %d", session.authPassphrase, ttyCalls)
	}
}

// The login and unlock get the passphrase Run read, not copies of it, so
// Run's zeroing clears every passphrase the session was handed.
func TestOnlineRunLeavesNoPassphraseCopyBehind(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	session.status = "locked"
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbStatus},
		Streams{Stdin: strings.NewReader("explicit-secret\n"), Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if session.authPassphrase != "explicit-secret" || session.unlockPassphrase != "explicit-secret" || len(session.received) != 2 {
		t.Fatalf("auth %q unlock %q, %d passphrases", session.authPassphrase, session.unlockPassphrase, len(session.received))
	}
	for i, got := range session.received {
		if len(got) == 0 || !bytes.Equal(got, make([]byte, len(got))) {
			t.Fatalf("passphrase %d the session got is %q after Run returned", i, got)
		}
	}
}

func TestLocalNonterminalPassphrasePreservesStdinAutomation(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	originalOpenTTY := OpenTTY
	t.Cleanup(func() { OpenTTY = originalOpenTTY })
	ttyCalls := 0
	OpenTTY = func() (*os.File, error) {
		ttyCalls++
		return nil, errors.New("unexpected tty open")
	}
	passphrase, err := ReadPassphrase(strings.NewReader("piped-secret\n"), io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(passphrase) != "piped-secret" || ttyCalls != 0 {
		t.Fatalf("passphrase = %q, tty opens %d", passphrase, ttyCalls)
	}
}

type countingReader struct{ calls int }

func (r *countingReader) Read([]byte) (int, error) { r.calls++; return 0, io.EOF }

func TestHeadlessApplyStdinFailsBeforeReadingDocument(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	originalOpenTTY := OpenTTY
	t.Cleanup(func() { OpenTTY = originalOpenTTY })
	OpenTTY = func() (*os.File, error) { return nil, errors.New("no tty") }
	stdin := &countingReader{}
	session := newFakeSession("signer")
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{"-"}},
		Streams{Stdin: stdin, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "controlling terminal") {
		t.Fatalf("Run(IPC apply -) error = %v", err)
	}
	if stdin.calls != 0 || session.dialCalls != 0 {
		t.Fatalf("stdin reads %d, dials %d before a passphrase was available", stdin.calls, session.dialCalls)
	}
}

func TestRescueApplyWithoutIndependentPassphraseDoesNotConsumeDocument(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	originalOpenTTY := OpenTTY
	t.Cleanup(func() { OpenTTY = originalOpenTTY })
	OpenTTY = func() (*os.File, error) { return nil, errors.New("no tty") }
	stdin := &countingReader{}
	err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{"-"}, DataDir: t.TempDir()},
		Streams{Stdin: stdin, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), passphraseEnv) {
		t.Fatalf("Run(rescue apply) error = %v", err)
	}
	if stdin.calls != 0 {
		t.Fatalf("stdin read %d times before authentication", stdin.calls)
	}
}

func TestProductionVerbCatalogIsUnique(t *testing.T) {
	seen := make(map[Verb]bool)
	for _, verb := range ProductionVerbs {
		if seen[verb] {
			t.Fatalf("duplicate production verb %q", verb)
		}
		seen[verb] = true
	}
	if !seen[VerbCheck] || !seen[VerbDiff] || !seen[VerbApply] || !seen[VerbTemplate] || !seen[VerbPreset] || len(seen) != 8 {
		t.Fatalf("production verbs = %#v", ProductionVerbs)
	}
}

// template --embedded writes the shipped default: it reaches no node, reads
// no passphrase, and needs no store. Every other template form prints the
// node's own default and fails without a node rather than falling back.
func TestTemplateEmbeddedNeedsNoNodeAndOnlinePrintsTheNodeDefault(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	var stdout bytes.Buffer
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, Embedded: "signer"}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	want, err := policytext.EmbeddedTemplate(noderole.RoleSigner, policy.DefaultKey)
	if err != nil || stdout.String() != want {
		t.Fatalf("embedded signer template = %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, Embedded: "cosigner", Key: testKeyA}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if want, err = policytext.EmbeddedTemplate(noderole.RoleCosigner, testKeyA); err != nil || stdout.String() != want {
		t.Fatalf("embedded cosigner template = %q, %v", stdout.String(), err)
	}
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate}, Streams{}); err == nil {
		t.Fatal("template without a node or --embedded succeeded")
	}
	if err := (OnlineRunner{}).Run(context.Background(), Command{Verb: VerbTemplate}, Streams{}); err == nil {
		t.Fatal("template without a node succeeded")
	}

	onlineEnv(t)
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	stdout.Reset()
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbTemplate, Key: testAddress}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if want, err = policytext.Template(noderole.RoleSigner, testAddress, []byte(testSignerDoc)); err != nil || stdout.String() != want {
		t.Fatalf("online template = %q, %v, want the node's default under the key", stdout.String(), err)
	}
	if !strings.Contains(stdout.String(), `"max_fee_microalgos": "2000"`) || !strings.Contains(stdout.String(), fmt.Sprintf(`"key": %q`, testAddress)) {
		t.Fatalf("online template does not carry the node default with the key filled in:\n%s", stdout.String())
	}

	for name, command := range map[string]Command{
		"unknown embedded role": {Verb: VerbTemplate, Embedded: "operator"},
		"arguments":             {Verb: VerbTemplate, Args: []string{"signer"}},
		"embedded for status":   {Verb: VerbStatus, Embedded: "signer"},
		"yes is for changes":    {Verb: VerbTemplate, Embedded: "signer", Yes: true},
		"remove default":        {Verb: VerbRemove, Args: []string{policy.DefaultKey}},
	} {
		if err := command.Validate(); err == nil {
			t.Fatalf("%s: command accepted", name)
		}
	}
}

// template --preset and --list-presets, like --embedded, print apadmin's own
// text with no node, store, or passphrase.
func TestTemplatePresetNeedsNoNode(t *testing.T) {
	t.Setenv(passphraseEnv, "")
	var stdout bytes.Buffer
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, Preset: "self-only", Key: testKeyA}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	want, err := policytext.PresetTemplate(noderole.RoleCosigner, "self-only", testKeyA)
	if err != nil || stdout.String() != want {
		t.Fatalf("preset template = %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, ListPresets: true}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	for _, preset := range policytext.Presets(noderole.RoleCosigner) {
		if !strings.Contains(stdout.String(), preset.Name) {
			t.Fatalf("preset list misses %s:\n%s", preset.Name, stdout.String())
		}
	}
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, Preset: "nope"}, Streams{Stdout: &stdout}); err == nil || !strings.Contains(err.Error(), "unknown cosigner policy preset") {
		t.Fatalf("unknown preset error = %v", err)
	}
}

// --role selects a catalog, never inferred: without it the presets are the
// cosigner's, as before, and a signer-only name says which flag to add.
func TestTemplatePresetRole(t *testing.T) {
	const testSignerKey = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"
	var stdout bytes.Buffer
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, Preset: "self-only", Key: testSignerKey, PresetRole: "signer"}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	want, err := policytext.PresetTemplate(noderole.RoleSigner, "self-only", testSignerKey)
	if err != nil || stdout.String() != want {
		t.Fatalf("signer preset = %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if err := WriteOfflineTemplate(Command{Verb: VerbTemplate, ListPresets: true, PresetRole: "signer"}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if out := stdout.String(); !strings.Contains(out, "transfers-only") || strings.Contains(out, "capped-any") || !strings.Contains(out, "User Auto-Approve") {
		t.Fatalf("signer preset list:\n%s", out)
	}
	err = WriteOfflineTemplate(Command{Verb: VerbTemplate, Preset: "transfers-only"}, Streams{Stdout: &stdout})
	if err == nil || !strings.Contains(err.Error(), "unknown cosigner policy preset") || !strings.Contains(err.Error(), "add --role signer") {
		t.Fatalf("a signer name without --role: %v", err)
	}
	err = WriteOfflineTemplate(Command{Verb: VerbTemplate, Preset: "capped-any", PresetRole: "signer"}, Streams{Stdout: &stdout})
	if err == nil || !strings.Contains(err.Error(), "add --role cosigner") {
		t.Fatalf("a cosigner name with --role signer: %v", err)
	}
}

func TestRescueSignerApplyPreservesExactBytesAndVerifies(t *testing.T) {
	root, passphrase := initializedPolicyStore(t, noderole.RoleSigner)
	t.Setenv(passphraseEnv, passphrase)
	want := testSignerDoc
	file := writePolicyFile(t, "default.json", want)
	var stdout, stderr bytes.Buffer
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, DataDir: root, Yes: true},
		Streams{Stdout: &stdout, Stderr: &stderr}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "policy applied as generation") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if strings.Contains(stderr.String(), "warning:") {
		t.Fatalf("default apply printed warnings: %q", stderr.String())
	}
	doc := verifiedDefault(t, root, passphrase)
	if string(doc.Bytes) != want {
		t.Fatalf("stored policy = %q, want exact bytes %q", doc.Bytes, want)
	}

	stdout.Reset()
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbExport, DataDir: root},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil || stdout.String() != want {
		t.Fatalf("rescue export = %q, %v", stdout.String(), err)
	}
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbRemove, Args: []string{testAddress}, DataDir: root},
		Streams{Stderr: io.Discard}); err == nil || !strings.Contains(err.Error(), "none of its own") {
		t.Fatalf("rescue remove of a key on the default error = %v", err)
	}
}

// A commented file applies as the document the comments annotate: the node
// stores strict JSON, and export returns it without the comments.
func TestRescueApplyStripsCommentsFromTheStoredDocument(t *testing.T) {
	root, passphrase := initializedPolicyStore(t, noderole.RoleSigner)
	t.Setenv(passphraseEnv, passphrase)
	want := testSignerDoc
	commented := strings.Replace(want, "{\n", "{\n  // what the node signs under\n", 1)
	commented = strings.Replace(commented, `"max_fee_microalgos": "2000",`, `"max_fee_microalgos": "2000", /* microAlgos */`, 1)
	if commented == want {
		t.Fatal("test did not add comments")
	}
	file := writePolicyFile(t, "default.json", commented)
	var stdout bytes.Buffer
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbCheck, Args: []string{file}, DataDir: root},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil || !strings.Contains(stdout.String(), "policy OK") {
		t.Fatalf("rescue check of a commented file = %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, DataDir: root, Yes: true},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if doc := verifiedDefault(t, root, passphrase); string(doc.Bytes) != want {
		t.Fatalf("stored policy = %q, want the stripped document %q", doc.Bytes, want)
	}
	stdout.Reset()
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbExport, DataDir: root},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil || stdout.String() != want {
		t.Fatalf("rescue export = %q, %v", stdout.String(), err)
	}
	// Applying the commented file again changes nothing.
	stdout.Reset()
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, DataDir: root, Yes: true},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil || !strings.Contains(stdout.String(), "policy unchanged") {
		t.Fatalf("second apply = %q, %v", stdout.String(), err)
	}
}

func TestRescueCosignerApplyAndRemovePerKey(t *testing.T) {
	root, passphrase := initializedPolicyStore(t, noderole.RoleCosigner)
	t.Setenv(passphraseEnv, passphrase)
	files := []string{writePolicyFile(t, "a.json", testCosignerDoc(testKeyA)), writePolicyFile(t, "b.json", testCosignerDoc(testKeyB))}
	var stderr bytes.Buffer
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: files, DataDir: root, Yes: true},
		Streams{Stdout: io.Discard, Stderr: &stderr}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "policy is for a key this node does not hold") {
		t.Fatalf("apply warnings = %q", stderr.String())
	}
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbRemove, Args: []string{testKeyB}, DataDir: root, Yes: true},
		Streams{Stdout: io.Discard, Stderr: io.Discard}); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbStatus, DataDir: root},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), testKeyA+"  key not held") || strings.Contains(stdout.String(), testKeyB) || !strings.Contains(stdout.String(), "  default       sha256") {
		t.Fatalf("status after remove:\n%s", stdout.String())
	}
	// The template for a key is the node's own default under that key.
	stdout.Reset()
	if err := (RescueRunner{}).Run(context.Background(), Command{Verb: VerbTemplate, Key: testKeyB, DataDir: root},
		Streams{Stdout: &stdout, Stderr: io.Discard}); err != nil {
		t.Fatal(err)
	}
	want, err := policytext.Template(noderole.RoleCosigner, testKeyB, []byte(embeddedDefault("cosigner")))
	if err != nil || stdout.String() != want {
		t.Fatalf("rescue template = %q, %v", stdout.String(), err)
	}
}

func TestRescueApplyRefusesBusyStoreBeforeReadingReplacement(t *testing.T) {
	root, passphrase := initializedPolicyStore(t, noderole.RoleSigner)
	t.Setenv(passphraseEnv, passphrase)
	before := verifiedDefault(t, root, passphrase)
	shared, err := storelock.AcquireShared(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shared.Close() }()
	err = (RescueRunner{}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{filepath.Join(t.TempDir(), "missing.json")}, DataDir: root},
		Streams{Stdout: io.Discard, Stderr: io.Discard})
	if !errors.Is(err, storelock.ErrBusy) {
		t.Fatalf("Run(rescue apply busy) error = %v, want ErrBusy", err)
	}
	_ = shared.Close()
	if after := verifiedDefault(t, root, passphrase); !bytes.Equal(before.Bytes, after.Bytes) {
		t.Fatal("busy rescue apply changed production policy")
	}
}

func initializedPolicyStore(t *testing.T, role noderole.Role) (string, string) {
	t.Helper()
	clientreg.RegisterClient()
	root := t.TempDir()
	passphrase := "policycmd-test-passphrase"
	_, err := storeinit.Initialize([]byte(passphrase), storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root, Paths: storepaths.NewPaths(root), Role: role,
	})
	if err != nil {
		t.Fatal(err)
	}
	return root, passphrase
}

func verifiedDefault(t *testing.T, root, passphrase string) policy.StoredDocument {
	t.Helper()
	active, kr, err := genstore.ResolveStoreRoot(storepaths.NewPaths(root), []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	doc, _, err := policy.LoadVerifiedDefault(active, noderole.RoleSigner, kr)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestOnlineDiffDescribesChangesWithoutApplying(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	session.policy.Keys = []protocol.PolicyKeyStatusWire{{Key: testAddress, Status: "default"}}
	file := writePolicyFile(t, "next.json", policytest.Signer(t, policy.DefaultKey, `{"max_fee_microalgos":"9000","reject_clawback":true}`))
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbDiff, Args: []string{file}}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	for _, want := range []string{file + " (governs 1 held key(s): " + testAddress + "):", "loosened   /max_fee_microalgos: 0.002 ALGO → 0.009 ALGO", "tightened  /reject_clawback: false → true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "changes;") || strings.Contains(out, "2 changes") {
		t.Fatalf("diff output repeats its changes in a closing count:\n%s", out)
	}
	if len(session.applies) != 0 || len(session.checks) != 0 {
		t.Fatal("diff checked or applied")
	}
}

func TestOnlineApplyAsksForConfirmation(t *testing.T) {
	onlineEnv(t)
	original := ConfirmApply
	t.Cleanup(func() { ConfirmApply = original })
	file := writePolicyFile(t, "next.json", policytest.Signer(t, policy.DefaultKey, `{"reject_clawback":true}`))

	asked := 0
	ConfirmApply = func() (bool, error) { asked++; return false, nil }
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	var stdout bytes.Buffer
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}}, Streams{Stdout: &stdout})
	if !errors.Is(err, ErrApplyNotConfirmed) || asked != 1 || len(session.applies) != 0 {
		t.Fatalf("declined apply: err %v, asked %d, applies %d", err, asked, len(session.applies))
	}
	if !strings.Contains(stdout.String(), "/reject_clawback: false → true") {
		t.Fatalf("diff not shown before confirmation:\n%s", stdout.String())
	}

	ConfirmApply = func() (bool, error) { asked++; return true, nil }
	session = newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}}, Streams{}); err != nil || len(session.applies) != 1 {
		t.Fatalf("confirmed apply: err %v, applies %d", err, len(session.applies))
	}

	// A reformatted copy of the active document changes nothing.
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(testSignerDoc)); err != nil {
		t.Fatal(err)
	}
	unchanged := writePolicyFile(t, "same.json", compact.String()+"\n")
	session = newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: testSignerDoc})
	asked = 0
	stdout.Reset()
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{unchanged}}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if asked != 0 || len(session.applies) != 0 || !strings.Contains(stdout.String(), "policy unchanged") {
		t.Fatalf("reformatted document: asked %d, applies %d, output %q", asked, len(session.applies), stdout.String())
	}
}

func TestOnlineRemoveShowsTheDefaultTheKeyFallsBackTo(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner", protocol.PolicyDocumentWire{Key: testKeyA, Document: testCosignerDoc(testKeyA)})
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbRemove, Args: []string{testKeyA}, Yes: true}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	// The minimal key document allows pay; the deny-all default does not,
	// so the removal is shown as what the key loses, not a bare removal.
	for _, want := range []string{testKeyA + ":", "policy of its own removed; the key follows the node default", "tightened  /transaction_types/pay: allow → reject"} {
		if !strings.Contains(out, want) {
			t.Fatalf("remove output missing %q:\n%s", want, out)
		}
	}

	file := writePolicyFile(t, "b.json", testCosignerDoc(testKeyB))
	stdout.Reset()
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbDiff, Args: []string{file}}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "the key gets a policy of its own") || !strings.Contains(stdout.String(), "loosened   /transaction_types/pay: reject → allow") {
		t.Fatalf("diff for a key on the default:\n%s", stdout.String())
	}
}

func TestConfirmApplyNeedsATerminal(t *testing.T) {
	original := OpenTTY
	t.Cleanup(func() { OpenTTY = original })
	OpenTTY = func() (*os.File, error) { return nil, errors.New("no tty") }
	if _, err := ConfirmApply(); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("ConfirmApply() without a terminal error = %v", err)
	}
}

func TestOnlineApplyKeepsChangesTheDiffCannotSee(t *testing.T) {
	onlineEnv(t)
	// Reordering route terms changes what is stored but not what is allowed.
	route := func(dests string) string {
		return policytest.Signer(t, policy.DefaultKey, fmt.Sprintf(`{"transfer_policy":{"routes":[
			{"id":"r","networks":["testnet"],"sources":["*"],"assets":["algo"],"destinations":[%s]}]}}`, dests))
	}
	a, b := fmt.Sprintf("%q", testAddress), fmt.Sprintf("%q", "GMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZ6LH5CFA")
	session := newFakeSession("signer", protocol.PolicyDocumentWire{Key: policy.DefaultKey, Document: route(a + "," + b)})
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{writePolicyFile(t, "r.json", route(b+","+a))}, Yes: true}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if len(session.applies) != 1 || !strings.Contains(stdout.String(), "effective permissions are unchanged") {
		t.Fatalf("reorder: applies %d, output:\n%s", len(session.applies), stdout.String())
	}
}

// A default applied together with other documents reports the keys it will
// govern after the whole change: not a key gaining its own document in the
// same apply, and a removed key only when the node holds it.
func TestOnlineDiffGovernedKeysReflectTheWholeChange(t *testing.T) {
	onlineEnv(t)
	notHeld := strings.Repeat("C", 52)
	session := newFakeSession("cosigner",
		protocol.PolicyDocumentWire{Key: testKeyB, Document: testCosignerDoc(testKeyB)},
		protocol.PolicyDocumentWire{Key: notHeld, Document: testCosignerDoc(notHeld)},
	)
	session.policy.Keys = []protocol.PolicyKeyStatusWire{
		{Key: testKeyA, Status: "default"},
		{Key: testKeyB, Status: "own"},
		{Key: notHeld, Status: "key_not_held"},
	}
	defaultFile := writePolicyFile(t, "default.json", policytest.Cosigner(t, policy.DefaultKey, `{"reject_clawback":true}`))
	ownFile := writePolicyFile(t, "own.json", testCosignerDoc(testKeyA))

	// The default's only key on it gains a document of its own: nothing governed.
	var stdout bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbDiff, Args: []string{defaultFile, ownFile}}, Streams{Stdout: &stdout}); err != nil {
		t.Fatal(err)
	}
	if out := stdout.String(); !strings.Contains(out, defaultFile+" (governs no held key; every held key has a policy of its own):") {
		t.Fatalf("combined diff reports the key gaining its own document as governed:\n%s", out)
	}

	// Removing a held key's document returns it to the default; removing a
	// stored document for a key the node does not hold governs nothing.
	view := adminproto.PolicyView{NodeRole: "cosigner", Keys: []adminproto.PolicyKeyStatus{
		{Key: testKeyA, Status: adminproto.PolicyKeyDefault},
		{Key: testKeyB, Status: adminproto.PolicyKeyOwn},
		{Key: notHeld, Status: adminproto.PolicyKeyNotHeld},
	}}
	if note := governedKeysNote(view, nil, []string{testKeyB, notHeld}); note != " (governs 2 held key(s): "+testKeyA+", "+testKeyB+")" {
		t.Fatalf("governed note with removals = %q", note)
	}
	docs := []adminproto.PolicyDocument{{Key: policy.DefaultKey}, {Key: testKeyA}}
	if note := governedKeysNote(view, docs, []string{testKeyB}); note != " (governs 1 held key(s): "+testKeyB+")" {
		t.Fatalf("governed note with a key gaining its own document = %q", note)
	}
}

// The review is made against one state: a summary and context that disagree
// stop the command before anything is applied.
func TestOnlineApplyRefusesASummaryAndContextFromDifferentStates(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner")
	session.contextSet = "moved-set"
	file := writePolicyFile(t, "a.json", testCosignerDoc(testKeyA))
	err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, Yes: true}, Streams{Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "changed while it was being read") || len(session.applies) != 0 {
		t.Fatalf("Run() = %v, applies %d", err, len(session.applies))
	}
}

// A node that moves between reading the summary and reading the documents
// for the diff stops the review: the diff never mixes two states.
func TestOnlineApplyStopsWhenTheNodeMovesDuringReview(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner", protocol.PolicyDocumentWire{Key: testKeyA, Document: testCosignerDoc(testKeyA)})
	file := writePolicyFile(t, "a.json", testCosignerDoc(testKeyA))
	// The context read reports the snapshot; the documents are then served
	// only for a newer one.
	moved := &movingSession{fakeOnlineSession: session}
	err := (OnlineRunner{Session: moved}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{file}, Yes: true}, Streams{Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "changed since the snapshot") || len(session.applies) != 0 {
		t.Fatalf("Run() = %v, applies %d", err, len(session.applies))
	}
}

// movingSession moves the node's snapshot right after the context is read.
type movingSession struct{ *fakeOnlineSession }

func (m *movingSession) SendAndReceive(message interface{}, timeout time.Duration) ([]byte, error) {
	raw, err := m.fakeOnlineSession.SendAndReceive(message, timeout)
	if _, ok := message.(protocol.GetPolicyContextMessage); ok {
		m.snapshot = "moved-snapshot"
	}
	return raw, err
}
