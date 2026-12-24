// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
)

const inspectOther = "YTMNTL7MR62BQBB4ZTBDCGZBOJZNBJEHB4XJH3TNFB7X55MYNFBPW3U4PU"

func inspectedClients(clients ...protocol.DeploymentClientWire) protocol.DeploymentClientsMessage {
	return protocol.DeploymentClientsMessage{Success: true, Clients: clients}
}

func builderClient() protocol.DeploymentClientWire {
	return protocol.DeploymentClientWire{Fingerprint: changeClient, Label: "build-bot", Enrolled: true, Keys: 2}
}

// cosignedWire is a cosigned account with a policy of its own.
func cosignedWire(selector string) protocol.DeploymentKeyWire {
	return protocol.DeploymentKeyWire{
		Selector: selector, Served: true, KeyType: "aplane.falcon1024.v1", Category: keys.CategoryDSALsig, Label: "treasury",
		Host: &protocol.PreparedHostProfile{
			Rekey: string(hostmeta.RekeyRefused), CosignerRequired: true, CosignerKeyType: "aplane.witness-falcon1024.v1", CosignerRequiredOn: []string{hostmeta.PathSpend},
			Bounds: &protocol.PreparedHostBounds{SpendEffects: []string{"pay", "axfer"}, MaxFee: new(uint64(2000)), Layer3Policy: hostmeta.Layer3PolicyFixedAllowlist},
		},
		Recipients: 3, RecipientsDigest: strings.Repeat("5c", 32), CosignerKeyID: strings.Repeat("9ab27e01", 8),
		ReferenceNames: []string{"vault-cosigner"}, OwnPolicy: true, PolicySHA256: strings.Repeat("7d20", 16),
	}
}

func nativeWire(selector string) protocol.DeploymentKeyWire {
	return protocol.DeploymentKeyWire{Selector: selector, Served: true, KeyType: "native.ed25519", Category: keys.CategoryEd25519, Label: "hot", PolicySHA256: strings.Repeat("4c1f", 16)}
}

func inspectionOf(state string, wires ...protocol.DeploymentKeyWire) protocol.DeploymentInspectionMessage {
	return protocol.DeploymentInspectionMessage{
		Success: true, NodeRole: "signer", GenerationID: "gen-1766102400-ab12cd34", ClientEnrolled: true, ClientLabel: "build-bot",
		DefaultPolicySHA256: strings.Repeat("4c1f", 16), PolicySnapshotSHA256: "snapshot-" + state, State: state, Selected: len(wires),
		OtherKeys: 2, OtherKeysOnDefault: 1, References: adminproto.ReferencesRead, Keys: wires,
	}
}

// deliverClients and deliverInspection answer the read m waits on.
func deliverClients(t *testing.T, m Model, clients protocol.DeploymentClientsMessage) (Model, tea.Cmd) {
	t.Helper()
	if m.inspect.readID == "" {
		t.Fatal("no read pending")
	}
	clients.ID = m.inspect.readID
	return updateForTest(t, m, DeploymentClientsMsg{Clients: clients})
}

func deliverInspection(t *testing.T, m Model, page protocol.DeploymentInspectionMessage) (Model, tea.Cmd) {
	t.Helper()
	if m.inspect.readID == "" {
		t.Fatal("no read pending")
	}
	page.ID = m.inspect.readID
	return updateForTest(t, m, DeploymentInspectionMsg{Inspection: page})
}

func inspectKeyList(t *testing.T) Model {
	t.Helper()
	return sizedForTest(t, Model{viewState: ViewKeyList, connectionState: ConnectionConnected, signerState: signerRuntimeUnlocked, signerStatusKnown: true, standalone: true,
		keylist: keyListState{keys: []KeyInfo{{Address: changeKey, Label: "treasury"}, {Address: inspectOther, Label: "hot"}}}}, MinWidth, MinHeight)
}

// inspectingClient is a model showing the inspection of changeClient.
func inspectingClient(t *testing.T, shown protocol.DeploymentInspectionMessage) Model {
	t.Helper()
	m, _ := pressKeys(t, inspectKeyList(t), "v")
	m, _ = deliverClients(t, m, inspectedClients(builderClient()))
	m, _ = pressKeys(t, m, "down", "enter")
	m, _ = deliverInspection(t, m, shown)
	if m.viewState != ViewInspection || m.inspect.readID != "" || !m.inspect.shown.Success {
		t.Fatalf("the inspection did not open: view %v, %+v", m.viewState, m.inspect)
	}
	return m
}

// v on the key list offers the keys the list shows and each client; choosing
// the first inspects the keys the filter leaves, by selector, and choosing
// a client inspects its keys by its fingerprint.
func TestInspectPickChoosesKeysOrAnClient(t *testing.T) {
	base := inspectKeyList(t)
	if !strings.Contains(stripANSI(base.View()), "v: Inspect") {
		t.Fatal("the key list does not name the inspection's key")
	}
	base.keylist.filterInput = "hot"
	m, rec := withRecordingClient(base)
	m, cmd := pressKeys(t, m, "v")
	sentOne(t, rec, cmd, protocol.MsgTypeListDeploymentClients)
	m, _ = deliverClients(t, m, inspectedClients(builderClient(), protocol.DeploymentClientWire{Fingerprint: changeOther, Keys: 1, OpenChanges: 2}))
	view := requireFits(t, m, MinWidth, MinHeight)
	t.Logf("\n%s", view)
	for _, want := range []string{`> Keys the key list shows now: 1, filter "hot"`, "  " + changeClient, `Enrolled; keys here 2; open changes 0  "build-bot"`,
		"  " + changeOther, "Not enrolled; keys here 1; open changes 2"} {
		if !strings.Contains(view, want) {
			t.Errorf("the choice lacks %q", want)
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(view), " "), "or for at most 7 days after their last change ended") {
		t.Error("the choice does not say when a client is listed")
	}
	late := inspectedClients(protocol.DeploymentClientWire{Fingerprint: "SHA256:late"})
	late.ID = "another"
	if same, _ := updateForTest(t, m, DeploymentClientsMsg{Clients: late}); len(same.inspect.clients.Clients) != 2 {
		t.Fatal("a reply to another read was listed")
	}
	byKeys, cmd := pressKeys(t, m, "enter")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); fmt.Sprint(sent["selectors"]) != "["+inspectOther+"]" || sent["client"] != nil || byKeys.viewState != ViewInspection {
		t.Fatalf("the keys shown = %v", sent)
	}
	_, cmd = pressKeys(t, m, "down", "enter")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); sent["client"] != changeClient || sent["selectors"] != nil {
		t.Fatalf("the client = %v", sent)
	}
	if sent := sentOne(t, rec, second(pressKeys(t, m, "down", "down", "enter")), protocol.MsgTypeInspectDeployment); sent["client"] != changeOther {
		t.Fatalf("the second client = %v", sent)
	}
	// A refresh keeps the choice on its client, whatever row it moves to.
	last, _ := pressKeys(t, m, "down", "down", "r")
	last, _ = deliverClients(t, last, inspectedClients(protocol.DeploymentClientWire{Fingerprint: changeOther}))
	if last.inspect.picked != 1 {
		t.Fatalf("the choice is on row %d", last.inspect.picked)
	}
	if gone, _ := pressKeys(t, last, "r"); true {
		if gone, _ = deliverClients(t, gone, inspectedClients()); gone.inspect.picked != 0 {
			t.Fatalf("a client that left keeps row %d", gone.inspect.picked)
		}
	}
	if back, _ := pressKeys(t, m, "esc"); back.viewState != ViewKeyList || back.inspect.clients.Success {
		t.Fatalf("esc went to view %v", back.viewState)
	}
}

// No key shown, or more than an inspection takes, is refused with a notice
// before anything is sent.
func TestInspectPickRefusesNoneAndTooMany(t *testing.T) {
	many := make([]KeyInfo, adminproto.MaxInspectedSelectors+1)
	for i := range many {
		many[i].Address = fmt.Sprintf("KEY%d", i)
	}
	for want, list := range map[string][]KeyInfo{"shows no key": nil, "At most 1024 keys": many} {
		m := inspectKeyList(t)
		m.keylist.keys = list
		m, _ = pressKeys(t, m, "v")
		m, _ = deliverClients(t, m, inspectedClients())
		m, cmd := pressKeys(t, m, "enter")
		if m.viewState != ViewInspectPick || cmd != nil || !strings.Contains(requireFits(t, m, MinWidth, MinHeight), want) {
			t.Fatalf("%d keys: view %v\n%s", len(list), m.viewState, stripANSI(m.View()))
		}
	}
}

// The inspection shows the node, the client and the selected key's facts
// whole: each ID and digest is on one row of the smallest
// window.
func TestInspectionShowsASignersDeployment(t *testing.T) {
	m := inspectingClient(t, inspectionOf("one", cosignedWire(changeKey), nativeWire(inspectOther)))
	view := requireFits(t, m, MinWidth, MinHeight)
	t.Logf("\n%s", view)
	for _, want := range []string{
		"Client " + changeClient + `  "build-bot"`, "Signer, gen-1766102400-ab12cd34; open changes 0",
		"Node default  " + strings.Repeat("4c1f", 16), "Enrolled; its recorded keys 2; others here 2, 1 on the default",
		"> " + changeKey, "  own", "  " + inspectOther, `Label:      "treasury" (locates only)`, "Transfers:  pay, axfer, fee limit 2000",
		"Recipients: 3, inline", "Digest:     " + strings.Repeat("5c", 32), "Cosigner:   Required, aplane.witness-falcon1024.v1", "Witness ID: " + strings.Repeat("9ab27e01", 8),
		`Library:    "vault-cosigner"`, "Own policy: " + strings.Repeat("7d20", 16),
	} {
		if !strings.Contains(view, want) {
			t.Errorf("the inspection lacks %q", want)
		}
	}
	m, _ = pressKeys(t, m, "down")
	view = requireFits(t, m, MinWidth, MinHeight)
	t.Logf("\n%s", view)
	if !strings.Contains(view, "On default: "+strings.Repeat("4c1f", 16)) || !strings.Contains(view, "> "+inspectOther) || strings.Contains(view, "Witness ID") {
		t.Fatalf("the second key:\n%s", view)
	}
	for _, claim := range []string{"verified", "matches", "OK"} {
		if strings.Contains(view, claim) {
			t.Errorf("the inspection judges what it shows: %q", claim)
		}
	}
}

func TestInspectionShowsACosigner(t *testing.T) {
	id := strings.Repeat("9ab27e01", 8)
	shown := inspectionOf("one", protocol.DeploymentKeyWire{Selector: id, Served: true, KeyType: "aplane.witness-falcon1024.v1", Category: keys.CategoryWitness, Label: "vault-cosigner",
		OwnPolicy: true, PolicySHA256: strings.Repeat("e51a", 16)})
	shown.NodeRole, shown.References = "cosigner", ""
	view := requireFits(t, inspectingClient(t, shown), MinWidth, MinHeight)
	t.Logf("\n%s", view)
	for _, want := range []string{"Cosigner, gen-", "> " + id + "  own", "Key type:   aplane.witness-falcon1024.v1", "Own policy: " + strings.Repeat("e51a", 16)} {
		if !strings.Contains(view, want) {
			t.Errorf("the inspection lacks %q", want)
		}
	}
}

// With many keys, every notice, a status, and the longest values, the
// selected key and all its facts stay on the smallest screen, every row
// within it, and no text someone chose reaches it raw.
func TestInspectionFitsWithTheLongestValues(t *testing.T) {
	hostile := strings.Repeat("\u202e", keylabel.MaxBytes/3)
	longest := cosignedWire(strings.Repeat("a", 64))
	longest.KeyType, longest.Label = "publisher."+strings.Repeat("k", 120)+".v1", hostile
	longest.TemplateProvenanceStatus = "conflict"
	longest.Host.CosignerKeyType = longest.KeyType
	longest.Host.RekeyList, longest.Host.Rekey, longest.RekeyTargets = true, string(hostmeta.RekeySpendingKey), 1000
	longest.Host.Bounds.SpendEffects, longest.Host.Bounds.MaxFee = []string{"pay", "axfer", "asset_opt_in"}, new(uint64(1<<63))
	longest.Host.Bounds.Layer3Policy, longest.Recipients = hostmeta.Layer3PolicyMerkleAllowlistCustom, 100000
	longest.ReferenceNames, longest.ReferenceNamesOmitted = []string{strings.Repeat("n", 250), "x\ny"}, 99
	var wires []protocol.DeploymentKeyWire
	for i := range 700 {
		key := longest
		key.Selector = fmt.Sprintf("%064d", i)
		wires = append(wires, key)
	}
	shown := inspectionOf("one", wires...)
	shown.ClientLabel, shown.ChangesUnknown, shown.InvalidReferences, shown.PoliciesNotHeld = hostile, true, 99, 99
	base := inspectingClient(t, shown)
	base.inspect.status = "The node changed; this is its state as of 14:02:11."
	failed := base
	failed.inspect.err = strings.Repeat("long ", 40)
	quiet := inspectionOf("one", wires[:3]...)
	for name, tc := range map[string]struct {
		m      Model
		shown  protocol.DeploymentInspectionMessage
		report string
		scroll bool
	}{
		"embedded":                   {m: base, report: "as of 14:02:11"},
		"standalone":                 {m: base, report: "as of 14:02:11"},
		"tall status bar":            {m: tallStatusBar(t, base), report: "as of 14:02:11", scroll: true},
		"tall status bar, an error":  {m: tallStatusBar(t, failed), report: "Could not read: long", scroll: true},
		"tall status bar, no notice": {m: tallStatusBar(t, failed), shown: quiet, report: "Could not read: long", scroll: true},
	} {
		m := tc.m
		if name == "embedded" {
			m.standalone = false
			m = sizedForTest(t, m, MinWidth, MinHeight)
		}
		if tc.shown.Success {
			m.inspect.shown = tc.shown
		}
		for _, at := range []int{0, 1, len(m.inspect.shown.Keys) - 1} {
			m.inspect.selected, m.inspect.factsOffset = at, 0
			want := []string{"Label:", "Key type:", "Transfers:", "Recipients:", "Digest:     " + longest.RecipientsDigest, "Rekey:", "Cosigner:",
				"Witness ID: " + longest.CosignerKeyID, "Library:", "Own policy: " + longest.PolicySHA256, ".v1 (template mismatch)", "and 100 more"}
			views := []string{requireFits(t, m, MinWidth, MinHeight)}
			if scrolls := strings.Contains(views[0], "pgup/pgdn shows the others"); scrolls != tc.scroll {
				t.Errorf("%s, key %d: scrolls %v:\n%s", name, at, scrolls, views[0])
			}
			end, _ := pressKeys(t, m, "pgdown")
			end, _ = pressKeys(t, end, "pgdown")
			views = append(views, requireFits(t, end, MinWidth, MinHeight))
			if at == 1 {
				t.Logf("%s\n%s", name, strings.Join(views, "\n"))
			}
			for _, view := range views {
				always := []string{"> " + m.inspect.shown.Keys[at].Selector + "  own", tc.report, "p: Policy"}
				if !tc.shown.Success {
					always = append(always, "queue can't be read", "Invalid library entries: 99")
				}
				for _, row := range always {
					if !strings.Contains(view, row) {
						t.Errorf("%s, key %d: the screen lacks %q:\n%s", name, at, row, view)
					}
				}
				if strings.ContainsAny(view, "\u202e\x1b") {
					t.Errorf("%s: a label reached the screen raw", name)
				}
			}
			for _, row := range want {
				if !strings.Contains(strings.Join(views, "\n"), row) {
					t.Errorf("%s, key %d: no scroll shows %q:\n%s", name, at, row, strings.Join(views, "\n"))
				}
			}
			if back, _ := pressKeys(t, end, "pgup", "pgup"); requireFits(t, back, MinWidth, MinHeight) != views[0] {
				t.Errorf("%s: pgup does not lead back", name)
			}
			for _, key := range []string{"up", "down"} {
				if other, _ := pressKeys(t, end, key); other.inspect.factsOffset != 0 {
					t.Errorf("%s: %s starts another key's facts at row %d", name, key, other.inspect.factsOffset)
				}
			}
		}
	}

	clients := inspectedClients()
	for i := range 256 {
		clients.Clients = append(clients.Clients, protocol.DeploymentClientWire{Fingerprint: fmt.Sprintf("SHA256:%043d", i), Label: hostile, Keys: 99999, OpenChanges: 64})
	}
	clients.Omitted, clients.ChangesUnknown = 12, true
	for _, at := range []int{0, 128, 256} {
		base := inspectKeyList(t)
		base.keylist.filterInput = hostile
		m, _ := pressKeys(t, base, "v")
		m, _ = deliverClients(t, m, clients)
		m.inspect.picked, m.inspect.err = at, strings.Repeat("long ", 40)
		view := requireFits(t, m, MinWidth, MinHeight)
		want := "> Keys the key list shows now"
		if at > 0 {
			want = "> " + clients.Clients[at-1].Fingerprint
		}
		if !strings.Contains(view, want) || !strings.Contains(view, "Could not read: long") || strings.Contains(view, "\u202e") {
			t.Errorf("row %d:\n%s", at, view)
		}
	}
}

// A key's recipients show on the smallest screen, each address whole with
// its label whole on the row under it, however many rows the facts then
// take: pgdown reaches them all.
func TestInspectionShowsRecipientsAndLabels(t *testing.T) {
	key := cosignedWire(strings.Repeat("a", 64))
	key.Recipients = 12
	for i := range 8 {
		recipient := protocol.DeploymentRecipientWire{Address: fmt.Sprintf("%058d", i)}
		if i%2 == 0 {
			recipient.Label = fmt.Sprintf("treasury-%03d", i)
		}
		key.RecipientList = append(key.RecipientList, recipient)
	}
	key.RecipientList[7].Label = strings.Repeat("\u202e", keylabel.MaxBytes/3)
	m := inspectingClient(t, inspectionOf("one", key))
	views := []string{requireFits(t, m, MinWidth, MinHeight)}
	for range 6 {
		m, _ = pressKeys(t, m, "pgdown")
		views = append(views, requireFits(t, m, MinWidth, MinHeight))
	}
	var lines []string
	for _, line := range strings.Split(strings.Join(views, "\n"), "\n") {
		lines = append(lines, strings.TrimRight(line, " "))
	}
	all := strings.Join(lines, "\n")
	for _, recipient := range key.RecipientList[:7] {
		want := "Recipient:  " + recipient.Address
		if recipient.Label != "" {
			want += "\n" + `  label:    "` + recipient.Label + `"`
		}
		if !strings.Contains(all, want) {
			t.Errorf("no view shows %q:\n%s", want, all)
		}
	}
	if !strings.Contains(all, "and 4 more; the digest covers them") || strings.Contains(all, "\u202e") {
		t.Errorf("views:\n%s", all)
	}
}

// A long inspection is read page by page, each with the cursor and state of
// the one before, and shown once whole. When the node moves meanwhile the
// read starts again from nothing, a bounded number of times, counted afresh
// for each read.
func TestInspectionPagesAndMoves(t *testing.T) {
	page := func(state, next, selector string) protocol.DeploymentInspectionMessage {
		p := inspectionOf(state, nativeWire(selector))
		p.NextCursor = next
		return p
	}
	start := func() Model {
		m, _ := pressKeys(t, inspectKeyList(t), "v")
		m, _ = deliverClients(t, m, inspectedClients(builderClient()))
		m, _ = pressKeys(t, m, "down", "enter")
		return m
	}
	m, rec := withRecordingClient(start())
	m, cmd := deliverInspection(t, m, page("one", "A", "A"))
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); sent["cursor"] != "A" || sent["state"] != "one" || m.inspect.shown.Success {
		t.Fatalf("the second page's read = %v", sent)
	}
	moved := protocol.DeploymentInspectionMessage{Code: protocol.ResultCodeInspectionMoved, Error: "moved"}
	m, cmd = deliverInspection(t, m, moved)
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); sent["cursor"] != nil || sent["state"] != nil {
		t.Fatalf("after a move the read = %v", sent)
	}
	m, _ = deliverInspection(t, m, page("two", "A", "A"))
	m, _ = deliverInspection(t, m, page("two", "", "B"))
	if len(m.inspect.shown.Keys) != 2 || m.inspect.shown.State != "two" || m.inspect.status != "" {
		t.Fatalf("shown = %+v, %q", m.inspect.shown, m.inspect.status)
	}

	m = start()
	for i := range policyreview.DeploymentAttempts {
		if m.inspect.err != "" {
			t.Fatalf("gave up after %d moves", i)
		}
		m, _ = deliverInspection(t, m, moved)
	}
	if m.inspect.readID != "" || !strings.Contains(requireFits(t, m, MinWidth, MinHeight), "the node is changing") {
		t.Fatalf("a node that keeps moving: %+v", m.inspect)
	}
	m, _ = deliverInspection(t, must(pressKeys(t, m, "r")), moved)
	if m, _ = deliverInspection(t, m, page("one", "", "A")); !m.inspect.shown.Success || m.inspect.err != "" {
		t.Fatalf("the read after it: %+v", m.inspect)
	}

	// A read given up halfway leaves nothing to the next one.
	m, _ = deliverInspection(t, start(), page("one", "A", "A"))
	m, _ = deliverInspection(t, m, protocol.DeploymentInspectionMessage{Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"})
	m, rec = withRecordingClient(m)
	m, cmd = pressKeys(t, m, "r")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); sent["cursor"] != nil || sent["state"] != nil {
		t.Fatalf("a new read continues the last one: %v", sent)
	}
	if m, _ = deliverInspection(t, m, page("two", "", "B")); len(m.inspect.shown.Keys) != 1 {
		t.Fatalf("the new read kept a page of the last one: %+v", m.inspect.shown.Keys)
	}

	// A page the node was busy for is asked for again, not the pages before
	// it, and each page may be refused afresh.
	m, rec = withRecordingClient(start())
	for _, next := range []string{"A", "B"} {
		for range inspectBusyTries - 1 {
			m, _ = deliverInspection(t, m, busyInspection)
		}
		var cmd tea.Cmd
		m, cmd = updateForTest(t, m, inspectRetryMsg{id: m.inspect.readID})
		if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); next == "B" && sent["cursor"] != "A" {
			t.Fatalf("the retry of the second page = %v", sent)
		}
		m, _ = deliverInspection(t, m, page("one", next, next))
	}
	if m, _ = deliverInspection(t, m, page("one", "", "C")); len(m.inspect.shown.Keys) != 3 || m.inspect.err != "" {
		t.Fatalf("after the refusals: %+v", m.inspect)
	}
}

var (
	busyInspection = protocol.DeploymentInspectionMessage{Code: protocol.ResultCodeStoreBusy, Error: "another store operation is in progress"}
	busyClients    = protocol.DeploymentClientsMessage{Code: protocol.ResultCodeStoreBusy, Error: "another store operation is in progress"}
)

// The node announces a change while it still holds the store, so the read
// that follows is refused as busy at first. Both screens ask again after a
// while, quietly, and show what the node then says.
func TestInspectionAsksABusyNodeAgain(t *testing.T) {
	inspecting := inspectingClient(t, inspectionOf("one", nativeWire("A")))
	choosing, _ := pressKeys(t, inspectKeyList(t), "v")
	choosing, _ = deliverClients(t, choosing, inspectedClients(builderClient()))
	for name, tc := range map[string]struct {
		at      Model
		request string
		refuse  func(Model) (Model, tea.Cmd)
		answer  func(Model) (Model, tea.Cmd)
		old     string
		new     string
	}{
		"the inspection": {inspecting, protocol.MsgTypeInspectDeployment,
			func(m Model) (Model, tea.Cmd) { return deliverInspection(t, m, busyInspection) },
			func(m Model) (Model, tea.Cmd) {
				return deliverInspection(t, m, inspectionOf("two", nativeWire("A"), nativeWire("NEW")))
			}, "> A ", "  NEW "},
		"the choice": {choosing, protocol.MsgTypeListDeploymentClients,
			func(m Model) (Model, tea.Cmd) { return deliverClients(t, m, busyClients) },
			func(m Model) (Model, tea.Cmd) {
				return deliverClients(t, m, inspectedClients(builderClient(), protocol.DeploymentClientWire{Fingerprint: "SHA256:NEW"}))
			}, changeClient, "SHA256:NEW"},
	} {
		t.Run(name, func(t *testing.T) {
			m, rec := withRecordingClient(tc.at)
			m, cmd := updateForTest(t, m, ChangesChangedMsg{})
			sentBy(t, rec, cmd)
			for range 3 {
				refused, wait := tc.refuse(m)
				if view := requireFits(t, refused, MinWidth, MinHeight); wait == nil || !strings.Contains(view, tc.old) || strings.Contains(view, "in progress") {
					t.Fatalf("a busy node:\n%s", view)
				}
				began := time.Now()
				retry := wait()
				if waited := time.Since(began); waited < inspectBusyDelay/2 || waited > time.Second {
					t.Fatalf("asked again after %s", waited)
				}
				m, cmd = updateForTest(t, refused, retry)
				sentOne(t, rec, cmd, tc.request)
				if _, cmd = updateForTest(t, m, retry); cmd != nil {
					t.Fatal("a retry already made was made again")
				}
			}
			if got, cmd := tc.answer(m); cmd != nil || got.inspect.err != "" || !strings.Contains(requireFits(t, got, MinWidth, MinHeight), tc.new) {
				t.Fatalf("after the node was free: %+v", got.inspect)
			}

			// A retry is dropped once its screen or its read has moved on.
			waiting, wait := tc.refuse(must(pressKeys(t, tc.at, "r")))
			retry := wait()
			for _, key := range []string{"esc", "r"} {
				left, _ := pressKeys(t, waiting, key)
				if same, cmd := updateForTest(t, left, retry); cmd != nil || same.inspect.readID != left.inspect.readID {
					t.Fatalf("after %s the retry was made", key)
				}
			}
			off := waiting
			off.viewState = ViewPolicyDocument
			if _, cmd := updateForTest(t, off, retry); cmd != nil {
				t.Fatal("the retry was made off its screen")
			}

			// The refusal shows once the tries are spent, and r tries afresh.
			spent, _ := pressKeys(t, tc.at, "r")
			for i := range inspectBusyTries {
				if spent.inspect.err != "" {
					t.Fatalf("gave up after %d refusals", i)
				}
				spent, cmd = tc.refuse(spent)
			}
			if cmd != nil || spent.inspect.readID != "" || !strings.Contains(requireFits(t, spent, MinWidth, MinHeight), "Could not read: ") {
				t.Fatalf("a node that stays busy: %+v", spent.inspect)
			}
			if spent, cmd = tc.refuse(must(pressKeys(t, spent, "r"))); cmd == nil || spent.inspect.readID == "" {
				t.Fatalf("after r: %+v", spent.inspect)
			}
		})
	}
}

// The inspection is read again on r and when the node says its keys, its
// queue or its clients changed, once more if that comes during a read, and says so when the
// state is another. The selection follows its key. A late or foreign reply
// changes nothing, and a read that fails leaves what was shown.
func TestInspectionFollowsTheNode(t *testing.T) {
	m, rec := withRecordingClient(inspectingClient(t, inspectionOf("one", nativeWire("A"), nativeWire("B"))))
	m, _ = pressKeys(t, m, "down")
	for _, notification := range []tea.Msg{KeysChangedMsg{}, ChangesChangedMsg{}, EnrollmentChangedMsg{}} {
		next, cmd := updateForTest(t, m, notification)
		if sent := sentBy(t, rec, cmd); !strings.Contains(fmt.Sprint(sent), protocol.MsgTypeInspectDeployment) {
			t.Fatalf("%T read %v", notification, sent)
		}
		if next, cmd = updateForTest(t, next, notification); strings.Contains(fmt.Sprint(sentBy(t, rec, cmd)), protocol.MsgTypeInspectDeployment) || !next.inspect.dirty {
			t.Fatalf("%T during a read was not left for after it", notification)
		}
		if next, cmd = deliverInspection(t, next, inspectionOf("one", nativeWire("A"), nativeWire("B"))); next.inspect.readID == "" || next.inspect.status != "" {
			t.Fatalf("%T: the read after it was not made, or an unchanged state was called changed: %q", notification, next.inspect.status)
		}
		sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment)
		next, _ = deliverInspection(t, next, inspectionOf("two", nativeWire("0"), nativeWire("A"), nativeWire("B")))
		if key, _ := next.inspectedKey(); key.Selector != "B" || !strings.Contains(requireFits(t, next, MinWidth, MinHeight), "The node changed; this is its state as of ") {
			t.Fatalf("%T: selected %q, status %q", notification, key.Selector, next.inspect.status)
		}
	}
	for _, view := range []ViewState{ViewKeyList, ViewKeyDetails, ViewPolicyDocument} {
		off := m
		off.viewState = view
		for _, notification := range []tea.Msg{ChangesChangedMsg{}, EnrollmentChangedMsg{}} {
			if _, cmd := updateForTest(t, off, notification); cmd != nil {
				t.Fatalf("view %v: %T read the inspection off its screen", view, notification)
			}
		}
	}

	m, _ = pressKeys(t, m, "r")
	late := inspectionOf("late", nativeWire("C"))
	late.ID = "another"
	if same, _ := updateForTest(t, m, DeploymentInspectionMsg{Inspection: late}); same.inspect.shown.State != "one" || same.inspect.readID == "" {
		t.Fatal("a reply to another read was shown")
	}
	failed, _ := m.handleFailure(m.inspect.readID, errors.New("authorization denied"))
	view := requireFits(t, failed, MinWidth, MinHeight)
	if failed.inspect.readID != "" || !strings.Contains(view, "Could not read: authorization denied") || !strings.Contains(view, "> B") {
		t.Fatalf("a failed read:\n%s", view)
	}
	refused, _ := deliverInspection(t, m, protocol.DeploymentInspectionMessage{Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"})
	if !strings.Contains(refused.inspect.err, "the signer is locked") || refused.inspect.shown.State != "one" {
		t.Fatalf("a refused read = %+v", refused.inspect)
	}
	refused.inspect.status = "an earlier report"
	refused, _ = deliverInspection(t, must(pressKeys(t, refused, "r")), inspectionOf("one", nativeWire("A")))
	if key, ok := refused.inspectedKey(); refused.inspect.err != "" || refused.inspect.status != "" || !ok || key.Selector != "A" {
		t.Fatalf("a read that succeeded = %+v", refused.inspect)
	}
}

func must(m Model, _ tea.Cmd) Model { return m }

func second(_ Model, cmd tea.Cmd) tea.Cmd { return cmd }

// Enter opens the selected key's details, and p the document that governs
// it, read-only and only if the node's policy is still the one inspected.
// Each returns to the inspection, which is read again. Neither opens for a
// key the node does not serve.
func TestInspectionOpensDetailsAndPolicy(t *testing.T) {
	start := inspectingClient(t, inspectionOf("one", cosignedWire(changeKey), nativeWire(inspectOther), protocol.DeploymentKeyWire{Selector: "Z"}))
	m, rec := withRecordingClient(start)

	details, cmd := pressKeys(t, m, "enter")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeGetKeyDetails); sent["address"] != changeKey {
		t.Fatalf("details read = %v", sent)
	}
	details = updateModel(t, details, KeyDetailsMsg{ID: details.details.requestID, Success: true, Address: changeKey, KeyType: "aplane.falcon1024.v1"})
	if details.viewState != ViewKeyDetails {
		t.Fatalf("enter opened view %v", details.viewState)
	}
	back, cmd := pressKeys(t, details, "esc")
	sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment)
	if back.viewState != ViewInspection || back.inspect.shown.State != "one" {
		t.Fatalf("esc from the details went to view %v", back.viewState)
	}

	other, cmd := pressKeys(t, m, "down", "enter")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeGetKeyDetails); sent["address"] != inspectOther {
		t.Fatalf("the second key's details read = %v", sent)
	}
	asked := other.details.requestID
	failed := updateModel(t, other, KeyDetailsMsg{ID: asked, Error: "key not\nfound"})
	if view := requireFits(t, failed, MinWidth, MinHeight); failed.viewState != ViewInspection || !strings.Contains(view, `Could not read its details: key not\nfound`) {
		t.Fatalf("failed details:\n%s", view)
	}
	// Details asked for here open over nothing the operator has gone on to.
	for name, keys := range map[string][]string{"the choice": {"esc"}, "the key list": {"esc", "esc"}, "a policy": {"p"}, "back from a policy": {"p", "esc"}} {
		left, _ := pressKeys(t, other, keys...)
		if late := updateModel(t, left, KeyDetailsMsg{ID: asked, Success: true, Address: inspectOther}); late.viewState != left.viewState {
			t.Fatalf("%s: the late details opened view %v", name, late.viewState)
		}
	}

	for key, want := range map[string]string{changeKey: changeKey, inspectOther: policy.DefaultKey} {
		at := m
		if key == inspectOther {
			at, _ = pressKeys(t, m, "down")
		}
		doc, cmd := pressKeys(t, at, "p")
		sent := fmt.Sprint(sentBy(t, rec, cmd))
		if !strings.Contains(sent, protocol.MsgTypeGetPolicyDocument) || !strings.Contains(sent, "key:"+want) || !strings.Contains(sent, "snapshot-one") || !strings.Contains(sent, protocol.MsgTypeGetPolicyContext) {
			t.Fatalf("p on %s read %s", key, sent)
		}
		doc = updateModel(t, doc, PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{
			BaseMessage: protocol.BaseMessage{ID: doc.policies.pendingDocumentID}, Success: true, Key: want, Document: cosignerDefaultDoc()}})
		view := requireFits(t, doc, MinWidth, MinHeight)
		if doc.viewState != ViewPolicyDocument || strings.Contains(view, "e: Edit") || !strings.Contains(view, "x: Explain") {
			t.Fatalf("the policy from an inspection:\n%s", view)
		}
		if edited, _ := pressKeys(t, doc, "e"); edited.viewState != ViewPolicyDocument {
			t.Fatalf("e opened view %v", edited.viewState)
		}
		back, cmd := pressKeys(t, doc, "esc")
		sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment)
		if selected, _ := back.inspectedKey(); back.viewState != ViewInspection || selected.Selector != key || back.policies.fromInspection {
			t.Fatalf("esc from the policy went to view %v, key %s", back.viewState, selected.Selector)
		}
	}

	absent, _ := pressKeys(t, m, "down", "down")
	for _, key := range []string{"enter", "p"} {
		if same, cmd := pressKeys(t, absent, key); cmd != nil || same.viewState != ViewInspection || !strings.Contains(stripANSI(same.View()), "This node does not serve that key.") {
			t.Fatalf("%s on a key not served opened view %v", key, same.viewState)
		}
	}
	back, cmd = pressKeys(t, m, "esc")
	sentOne(t, rec, cmd, protocol.MsgTypeListDeploymentClients)
	if back.viewState != ViewInspectPick || back.inspect.client != "" || back.inspect.picked != 1 {
		t.Fatalf("esc from the inspection = view %v, %+v", back.viewState, back.inspect)
	}
}

// Key details asked for on the key list do not open over an inspection, and
// a lock takes the inspection away: nothing read before it is shown after.
// esc leaves nothing of an inspection to the next one, which shows its own
// node's state or that it is being read.
func TestInspectionEndsWithEsc(t *testing.T) {
	m := inspectingClient(t, inspectionOf("one", nativeWire("OLD")))
	m.inspect.status, m.inspect.err, m.inspect.factsOffset = "an earlier report", "an earlier failure", 3
	m, _ = pressKeys(t, m, "esc")
	if view := requireFits(t, m, MinWidth, MinHeight); strings.Contains(view, "an earlier") || m.inspect.picked != 1 {
		t.Fatalf("the choice after esc:\n%s", view)
	}
	m, _ = deliverClients(t, m, inspectedClients(builderClient()))
	m, _ = pressKeys(t, m, "up", "enter")
	if view := requireFits(t, m, MinWidth, MinHeight); m.inspect.client != "" || !strings.Contains(view, "Reading...") || strings.Contains(view, "OLD") {
		t.Fatalf("the next inspection:\n%s", view)
	}
}

// The end of the session closes both screens and a policy opened from them;
// Key Details opened from one stays, and leads to the key list.
func TestInspectionEndsWithTheSession(t *testing.T) {
	inspecting := inspectingClient(t, inspectionOf("one", nativeWire(changeKey)))
	details, _ := pressKeys(t, inspecting, "enter")
	details = updateModel(t, details, KeyDetailsMsg{ID: details.details.requestID, Success: true, Address: changeKey, KeyType: "native.ed25519"})
	for name, m := range map[string]Model{
		"the choice": must(pressKeys(t, inspectKeyList(t), "v")), "the inspection": inspecting, "its policy": must(pressKeys(t, inspecting, "p")),
		"a popup over it": updateModel(t, inspecting, SignRequestReceivedMsg{Request: PendingSignRequest{ID: "sign"}}), "its key details": details,
	} {
		for _, end := range []tea.Msg{DisconnectedMsg{}, DisplacedMsg{Reason: "displaced"}} {
			closed := updateModel(t, m, end)
			if name == "its key details" {
				closed, _ = pressKeys(t, closed, "esc")
			}
			if closed.viewState != ViewKeyList || closed.inspect.readID != "" || closed.inspect.shown.Success {
				t.Errorf("%s after %T: view %v, %+v", name, end, closed.viewState, closed.inspect)
			}
		}
	}
}

func TestInspectionDropsWhatItDidNotAskForAndEndsWithALock(t *testing.T) {
	m, _ := pressKeys(t, inspectKeyList(t), "enter")
	asked := m.details.requestID
	m, _ = pressKeys(t, m, "v")
	m, _ = deliverClients(t, m, inspectedClients(builderClient()))
	m, _ = pressKeys(t, m, "down", "enter")
	m, _ = deliverInspection(t, m, inspectionOf("one", nativeWire(changeKey)))
	if late := updateModel(t, m, KeyDetailsMsg{ID: asked, Success: true, Address: inspectOther}); late.viewState != ViewInspection {
		t.Fatalf("the key list's details opened view %v", late.viewState)
	}
	m, _ = pressKeys(t, m, "r")
	pending := m.inspect.readID
	m.applySignerLockedState()
	if m.viewState == ViewInspection || m.inspect.shown.Success || m.inspect.readID != "" {
		t.Fatalf("after the lock: view %v, %+v", m.viewState, m.inspect)
	}
	late := inspectionOf("two", nativeWire(changeKey))
	late.ID = pending
	if m = updateModel(t, m, DeploymentInspectionMsg{Inspection: late}); m.inspect.shown.Success {
		t.Fatal("a reply from before the lock was kept")
	}
}

// The choice offers the keys the key list shows now, not when it opened, and
// says what its read of the clients gave: none, more than are listed, or a
// failure, which r reads again.
func TestInspectPickFollowsTheNode(t *testing.T) {
	m, rec := withRecordingClient(must(pressKeys(t, inspectKeyList(t), "v")))
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "Reading...") || strings.Contains(view, "None.") {
		t.Fatalf("before the clients are read:\n%s", view)
	}
	refused, cmd := deliverClients(t, m, protocol.DeploymentClientsMessage{Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked"})
	if view := requireFits(t, refused, MinWidth, MinHeight); cmd != nil || !strings.Contains(view, "Could not read: ") || !strings.Contains(view, "the signer is locked") || strings.Contains(view, "Reading...") {
		t.Fatalf("a failed read:\n%s", view)
	}
	again, cmd := pressKeys(t, refused, "r")
	sentOne(t, rec, cmd, protocol.MsgTypeListDeploymentClients)
	if again, _ = deliverClients(t, again, inspectedClients()); again.inspect.err != "" || !strings.Contains(requireFits(t, again, MinWidth, MinHeight), "  None.") {
		t.Fatalf("no client:\n%s", stripANSI(again.View()))
	}

	more := inspectedClients(builderClient())
	more.Omitted = 7
	m, _ = deliverClients(t, m, more)
	m, _ = updateForTest(t, m, KeysListMsg{Keys: []KeyInfo{{Address: changeKey}, {Address: inspectOther}, {Address: "NEW"}}})
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "Keys the key list shows now: 3") || !strings.Contains(view, "7 more: apadmin inspect names one by its fingerprint") {
		t.Fatalf("the choice:\n%s", view)
	}
	m.inspect.err, m.inspect.status = "an earlier failure", "an earlier report"
	opened, cmd := pressKeys(t, m, "enter")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeInspectDeployment); fmt.Sprint(sent["selectors"]) != fmt.Sprint([]string{"NEW", changeKey, inspectOther}) || opened.inspect.err+opened.inspect.status != "" {
		t.Fatalf("the keys inspected = %v, %+v", sent, opened.inspect)
	}
	for _, notification := range []tea.Msg{KeysChangedMsg{}, ChangesChangedMsg{}, EnrollmentChangedMsg{}} {
		_, cmd := updateForTest(t, m, notification)
		if sent := fmt.Sprint(sentBy(t, rec, cmd)); !strings.Contains(sent, protocol.MsgTypeListDeploymentClients) {
			t.Fatalf("%T read %s", notification, sent)
		}
	}
}

// The inspection passes on what the node said of its library, and its
// selection stays on a key when a read shows fewer.
func TestInspectionSelectionAndLibrary(t *testing.T) {
	shown := inspectionOf("one", nativeWire("A"), nativeWire("B"), cosignedWire(changeKey))
	shown.References = adminproto.ReferencesNotShown
	m, _ := pressKeys(t, inspectingClient(t, shown), "down", "down")
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "Library:    not shown to this session") {
		t.Fatalf("a hidden library:\n%s", view)
	}
	m, _ = deliverInspection(t, must(pressKeys(t, m, "r")), inspectionOf("two", nativeWire("A"), nativeWire("B")))
	if key, ok := m.inspectedKey(); !ok || key.Selector != "B" {
		t.Fatalf("after its key left the selection is on %q, %v", key.Selector, ok)
	}
	m, _ = deliverInspection(t, must(pressKeys(t, m, "r")), inspectionOf("three"))
	if _, ok := m.inspectedKey(); ok || !strings.Contains(requireFits(t, m, MinWidth, MinHeight), "No key.") {
		t.Fatalf("an empty inspection:\n%s", stripANSI(m.View()))
	}
}
