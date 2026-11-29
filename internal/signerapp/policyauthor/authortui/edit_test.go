// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// selectField moves the cursor onto the field at pointer.
func selectField(t *testing.T, m Model, pointer string) Model {
	t.Helper()
	for si, s := range m.sections {
		for fi, f := range s.Fields {
			if f.Pointer == pointer {
				m.sectionCursor, m.fieldCursor, m.focus = si, fi, paneForm
				return m
			}
		}
	}
	t.Fatalf("no field %s", pointer)
	return m
}

func typeText(t *testing.T, m Model, text string) Model {
	t.Helper()
	next, _, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)})
	return next
}

func clearInput(t *testing.T, m Model) Model {
	t.Helper()
	for i := 0; i < 200; i++ {
		m, _, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	}
	return m
}

// editModel opens a fixture with no ASA lookup, so amounts fall back to the
// built-in table.
func editModel(t *testing.T, name string) Model {
	t.Helper()
	ws := policyauthor.NewInMemory(policyauthor.ParseBytes("ops.json", fixture(t, name)), nil)
	m, err := New(ws, nil, policyauthor.BuiltinNetworks())
	if err != nil {
		t.Fatal(err)
	}
	return m.SetSize(140, 40)
}

func TestToggleAndChoiceEdits(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	m = selectField(t, m, "/reject_close_remainder")
	m, _ = press(t, m, " ")
	if node := m.session.Current().Draft.At("/reject_close_remainder"); !node.Bool() {
		t.Fatal("space did not toggle the guard on")
	}
	if !m.Modified() {
		t.Fatal("a toggled guard does not mark the document modified")
	}
	m = selectField(t, m, "/transfer_policy/on_no_route")
	m, _ = press(t, m, "enter")
	if m.prompt.kind != promptChoice || !strings.Contains(view(m), "operator_default") {
		t.Fatalf("enter on a choice: prompt %v\n%s", m.prompt.kind, view(m))
	}
	m, _ = press(t, m, "right", "enter")
	if got := m.session.Current().Draft.At("/transfer_policy/on_no_route").Text(); got != "review" {
		t.Fatalf("on_no_route = %q, want review", got)
	}
}

func TestTypedEditsAndValidation(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	m = selectField(t, m, "/max_fee_microalgos")
	m, _ = press(t, m, "enter")
	if m.prompt.kind != promptEdit || m.prompt.input.Value() != "0.01" || !strings.Contains(view(m), "6 decimals (builtin)") {
		t.Fatalf("fee editor: %q\n%s", m.prompt.input.Value(), view(m))
	}
	m = typeText(t, clearInput(t, m), "1.0000001")
	if !strings.Contains(view(m), "decimal places") {
		t.Fatalf("no live error for too many decimals:\n%s", view(m))
	}
	m, _ = press(t, m, "enter")
	if m.prompt.kind == promptNone {
		t.Fatal("an invalid amount was accepted")
	}
	m = typeText(t, clearInput(t, m), "0.5")
	m, _ = press(t, m, "enter")
	if got := m.session.Current().Document.MaxFeeMicroAlgos; got != 500000 {
		t.Fatalf("fee = %d, want 500000", got)
	}

	m = selectField(t, m, "/transfer_policy/routes/1/sources")
	m, _ = press(t, m, "enter")
	m = typeText(t, clearInput(t, m), "@treasury, NOTANADDRESS")
	if !strings.Contains(view(m), "not a valid address") {
		t.Fatalf("no live error for a bad term:\n%s", view(m))
	}
	m, _ = press(t, m, "esc")
	if m.prompt.kind != promptNone || m.session.Current().Draft.At("/transfer_policy/routes/1/sources/1").Exists() {
		t.Fatal("esc did not cancel the edit")
	}
}

func TestAddRemoveUndoRedo(t *testing.T) {
	m := editModel(t, "signer_key_minimal.json")
	for m.sections[m.sectionCursor].ID != "routes" {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "a")
	if m.prompt.kind != promptAdd || m.prompt.picking {
		t.Fatalf("a on routes: %+v", m.prompt)
	}
	m = typeText(t, m, "payouts")
	m, _ = press(t, m, "enter")
	if !m.session.Current().Draft.At("/transfer_policy/routes/0/id").Exists() {
		t.Fatal("route not added")
	}
	if out := view(m); !strings.Contains(out, "Route payouts") || !strings.Contains(out, "✗") {
		t.Fatalf("the new, empty route is not shown with its problems:\n%s", out)
	}

	// Remove the route from the outline, then undo and redo.
	for m.sections[m.sectionCursor].ID != "route:0" {
		m, _ = press(t, m, "down")
	}
	m.focus = paneOutline
	m, _ = press(t, m, "d")
	if m.prompt.kind != promptRemove {
		t.Fatal("d did not ask to confirm")
	}
	m, _ = press(t, m, "y")
	if m.session.Current().Draft.At("/transfer_policy/routes/0").Exists() {
		t.Fatal("route not removed")
	}
	m, _ = press(t, m, "u")
	if !m.session.Current().Draft.At("/transfer_policy/routes/0").Exists() {
		t.Fatal("undo did not restore the route")
	}
	m, _ = press(t, m, "ctrl+r")
	if m.session.Current().Draft.At("/transfer_policy/routes/0").Exists() {
		t.Fatal("redo did not remove the route again")
	}
	m, _ = press(t, m, "u", "u")
	if m.session.Modified() {
		t.Fatal("undoing every edit left the file modified")
	}

	// A section with several add actions offers a choice first.
	for m.sections[m.sectionCursor].ID != "address_sets" {
		m, _ = press(t, m, "up")
	}
	m, _ = press(t, m, "a")
	if m.prompt.kind != promptAdd || (len(m.prompt.adds) > 1) != m.prompt.picking {
		t.Fatalf("add picker: %+v", m.prompt)
	}
}

// TestEditBarFitsTheTerminal: with the edit bar open, the screen still fits.
func TestEditBarFitsTheTerminal(t *testing.T) {
	m := editModel(t, "signer_key_full.json").SetSize(70, 18)
	m = selectField(t, m, "/max_fee_microalgos")
	m, _ = press(t, m, "enter")
	m = typeText(t, clearInput(t, m), "x")
	if lines := strings.Count(m.View(), "\n") + 1; lines > 18 {
		t.Fatalf("%d lines in an 18-line window:\n%s", lines, view(m))
	}
}

func TestCopyInTheTUI(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	for m.sections[m.sectionCursor].ID != "route:1" {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "C")
	if m.prompt.kind != promptAdd || !strings.Contains(view(m), "id for the copy") {
		t.Fatalf("C on a route:\n%s", view(m))
	}
	m = typeText(t, m, "ops-topup-2")
	m, _ = press(t, m, "enter")
	if m.session.Current().Draft.At("/transfer_policy/routes/2/id").Text() != "ops-topup-2" || !strings.Contains(view(m), "Route ops-topup-2") {
		t.Fatalf("route copy:\n%s", view(m))
	}
	m = selectField(t, m, "/transfer_policy/blocked_destinations/0")
	m, _ = press(t, m, "C")
	if len(m.session.Current().Draft.At("/transfer_policy/blocked_destinations").Items()) != 2 {
		t.Fatal("C did not duplicate the address")
	}
	m = selectField(t, m, "/max_fee_microalgos")
	m, _ = press(t, m, "C")
	if !strings.Contains(view(m), "Nothing to copy here") {
		t.Fatal("C on a field with nothing to copy did not say so")
	}
}

// enter on the row naming an address list asks for an address and appends
// it, whether the list is empty or not, and the footer says enter adds there;
// on an address's row enter still edits that address.
func TestEnterOnAnAddressListsNameAddsAnAddress(t *testing.T) {
	const first, second = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", "KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE"
	m := editModel(t, "signer_key_empty_address_sets.json")
	for _, step := range []struct{ address, want string }{
		{first, `["` + first + `"]`},
		{second, `["` + first + `", "` + second + `"]`},
	} {
		m = selectField(t, m, "/address_sets/destinations")
		if !strings.Contains(m.FooterKeys(), " | enter: Add an address | ") {
			t.Fatalf("footer on the set's row: %q", m.FooterKeys())
		}
		m, _ = press(t, m, "enter")
		if m.prompt.kind != promptAdd || !strings.Contains(view(m), "Add an address to @destinations") {
			t.Fatalf("enter on the set's row:\n%s", view(m))
		}
		m = typeText(t, m, step.address)
		m, _ = press(t, m, "enter")
		if got := compact(m, "/address_sets/destinations"); got != step.want {
			t.Fatalf("destinations = %s, want %s", got, step.want)
		}
		if got := selected(m).Pointer; got != "/address_sets/destinations" {
			t.Fatalf("after the add the cursor is on %s, want the set's row", got)
		}
	}
	if !strings.Contains(view(m), "2 addresses") {
		t.Fatalf("the set's row does not count its addresses:\n%s", view(m))
	}

	m = selectField(t, m, "/address_sets/destinations/1")
	if !strings.Contains(m.FooterKeys(), " | enter: Edit | ") {
		t.Fatalf("footer on an address's row: %q", m.FooterKeys())
	}
	m, _ = press(t, m, "enter")
	if m.prompt.kind != promptEdit {
		t.Fatalf("enter on an address's row opened prompt %v, want its edit", m.prompt.kind)
	}
	m, _ = press(t, m, "esc")

	m = selectField(t, m, "/address_sets/per_network/testnet")
	m, _ = press(t, m, "enter")
	if m.prompt.kind != promptAdd || !strings.Contains(view(m), "Add an address to @per_network on testnet") {
		t.Fatalf("enter on a network's list:\n%s", view(m))
	}

	m = editModel(t, "signer_key_full.json")
	m = selectField(t, m, "/transfer_policy/blocked_destinations")
	m, _ = press(t, m, "enter")
	if m.prompt.kind != promptAdd || !strings.Contains(view(m), "Add a blocked destination") {
		t.Fatalf("enter on blocked destinations:\n%s", view(m))
	}
}

func selected(m Model) policyauthor.Field {
	return m.sections[m.sectionCursor].Fields[m.fieldCursor]
}

// Removing a list's last address leaves the cursor on that list's name row,
// not on the next list's, so a second d removes this list. d on a name row
// removes that list: a network's list while its set has other networks,
// then the whole set.
func TestRemovingFromAnAddressListStaysInIt(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	for _, step := range []struct{ at, then string }{
		{"/address_sets/treasury/0", "/address_sets/treasury"},
		{"/address_sets/treasury", ""},
		{"/address_sets/ops/mainnet/0", "/address_sets/ops/mainnet"},
		{"/address_sets/ops/mainnet", "/address_sets/ops/testnet"},
	} {
		m = selectField(t, m, step.at)
		m, _ = press(t, m, "d", "y")
		if m.session.Current().Draft.At(step.at).Exists() {
			t.Fatalf("d y on %s left it in place", step.at)
		}
		if step.then != "" && selected(m).Pointer != step.then {
			t.Fatalf("after removing %s the cursor is on %s, want %s", step.at, selected(m).Pointer, step.then)
		}
	}
	if keys := m.session.Current().Draft.At("/address_sets/ops").Keys(); len(keys) != 1 || keys[0] != "testnet" {
		t.Fatalf("@ops holds %v, want testnet only", keys)
	}
	m, _ = press(t, m, "d")
	if !strings.Contains(view(m), "Remove @ops?") {
		t.Fatalf("d on the last network's list:\n%s", view(m))
	}
	m, _ = press(t, m, "y")
	if m.session.Current().Draft.At("/address_sets/ops").Exists() {
		t.Fatal("removing the last network's list left @ops")
	}

	m = selectField(t, m, "/transfer_policy/blocked_destinations/0")
	m, _ = press(t, m, "d", "y")
	if got := selected(m).Pointer; got != "/transfer_policy/blocked_destinations" {
		t.Fatalf("after removing the last blocked destination the cursor is on %s", got)
	}
}

// An address list's addresses sit under its name row: each shows a mark
// where its label would be, and the name row keeps the label. Another list
// with the same label keeps its own.
func TestAnAddressListsAddressesSitUnderItsName(t *testing.T) {
	const addr = "KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE"
	doc := strings.Replace(string(fixture(t, "signer_key_full.json")), `"treasury": [`,
		`"a": {"b c": ["`+addr+`"]}, "a b": {"c": ["`+addr+`"]}, "treasury": [`, 1)
	m := sizedEditor(t, []byte(doc), 140, 40)
	m = selectField(t, m, "/address_sets/treasury")
	lines, _ := m.formLines(100)
	var names, marks int
	for _, line := range lines {
		line = ansi.Strip(line)
		switch {
		case strings.HasPrefix(line, "@a b c "):
			names++
		case strings.Contains(line, addr):
			if strings.TrimLeft(line, " ") != "·  "+addr {
				t.Errorf("address row %q, want the mark then the address", line)
			}
			marks++
		}
	}
	if names != 2 || marks != 2 {
		t.Fatalf("%d name rows labelled @a b c and %d marked addresses, want 2 and 2:\n%s", names, marks, ansi.Strip(strings.Join(lines, "\n")))
	}
}

func TestTabCyclesSuggestions(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	m = selectField(t, m, "/transfer_policy/routes/1/destinations")
	m, _ = press(t, m, "enter")
	if !strings.Contains(view(m), "tab: *, self") {
		t.Fatalf("the edit bar does not offer suggestions:\n%s", view(m))
	}
	start := m.prompt.input.Value()
	m, _ = press(t, m, "tab")
	if got := m.prompt.input.Value(); got != start+", *" {
		t.Fatalf("first tab: %q, want %q", got, start+", *")
	}
	m, _ = press(t, m, "tab")
	if got := m.prompt.input.Value(); got != start+", self" {
		t.Fatalf("second tab replaces the suggestion: %q", got)
	}
	m = typeText(t, m, "x")
	m, _ = press(t, m, "tab")
	if got := m.prompt.input.Value(); !strings.HasPrefix(got, start+", selfx, ") {
		t.Fatalf("typing ended the cycle, so tab appends: %q", got)
	}
	m = typeText(t, clearInput(t, m), "@ops")
	m, _ = press(t, m, "tab", "tab", "enter")
	if got := compact(m, "/transfer_policy/routes/1/destinations"); got != `["@ops", "self"]` {
		t.Fatalf("destinations = %s", got)
	}

	m = selectField(t, m, "/transfer_policy/blocked_destinations/0")
	m, _ = press(t, m, "enter", "tab")
	if got := m.prompt.input.Value(); strings.Contains(got, ",") {
		t.Fatalf("a single-term field got a list: %q", got)
	}
}

func compact(m Model, pointer string) string {
	n := m.session.Current().Draft.At(pointer)
	var parts []string
	for _, item := range n.Items() {
		parts = append(parts, `"`+item.Text()+`"`)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// Typing an asset ID shows what it is on the field's network before it is
// set, and stores it as asa:<id>.
func TestAssetEntryPreviewsAndNormalizes(t *testing.T) {
	m := editModel(t, "signer_key_full.json")
	m = selectField(t, m, "/asset_sets/usd/testnet")
	m, _ = press(t, m, "enter")
	m = typeText(t, clearInput(t, m), "10458941")
	if v := view(m); !strings.Contains(v, "asa:10458941 on testnet: USDC") || !strings.Contains(v, "unverified until its ASA set is loaded") {
		t.Fatalf("no preview for a built-in asset:\n%s", v)
	}
	m = typeText(t, clearInput(t, m), "10458941, 77, 88")
	if v := view(m); !strings.Contains(v, "asa:88 on testnet: unknown asset") || !strings.Contains(v, "3 asset term(s), 2 with a problem; first: asa:77") {
		t.Fatalf("no summary for a list:\n%s", v)
	}
	// The preview follows the cursor, not the end of the list.
	m = typeText(t, clearInput(t, m), "77, 10458941")
	if v := view(m); !strings.Contains(v, "asa:10458941 on testnet: USDC") {
		t.Fatalf("the cursor's term is not previewed:\n%s", v)
	}
	m, _ = press(t, m, "home")
	if v := view(m); !strings.Contains(v, "> 77, 10458941") || !strings.Contains(v, "\nasa:77 on testnet: unknown asset") {
		t.Fatalf("moving into the first term did not preview it:\n%s", v)
	}
	// An invalid term is counted, not dropped.
	m, _ = press(t, m, "end")
	m = typeText(t, clearInput(t, m), "10458941, 0, nope")
	if v := view(m); !strings.Contains(v, "3 asset term(s), 2 with a problem") {
		t.Fatalf("invalid terms are missing from the count:\n%s", v)
	}
	m = typeText(t, clearInput(t, m), "010458941")
	m, _ = press(t, m, "enter")
	if got := m.session.Current().Draft.At("/asset_sets/usd/testnet/0").Text(); got != "asa:10458941" {
		t.Fatalf("stored %q, want asa:10458941", got)
	}
	m, _ = press(t, m, "u", "ctrl+r")
	if got := m.session.Current().Draft.At("/asset_sets/usd/testnet/0").Text(); got != "asa:10458941" {
		t.Fatalf("after undo and redo: %q, want asa:10458941", got)
	}

	m = selectField(t, m, "/transfer_policy/routes/2/assets")
	m, _ = press(t, m, "enter")
	m = typeText(t, clearInput(t, m), "@usd, 31566704")
	if v := view(m); !strings.Contains(v, "asa:31566704: a direct asset needs a route with exactly one network") {
		t.Fatalf("a direct asset in a two-network route was not flagged:\n%s", v)
	}
	m, _ = press(t, m, "esc")
	if m.session.Current().Draft.At("/transfer_policy/routes/2/assets/1").Exists() {
		t.Fatal("esc kept the edit")
	}
}

// A limit's asset may be typed by name: the edit bar shows the asset it
// names before the limit is added, and the limit is stored under its ID.
func TestLimitAddTakesAnAssetByName(t *testing.T) {
	m := editModel(t, "signer_key_minimal.json")
	for m.sections[m.sectionCursor].ID != "limits" {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "a")
	if m.prompt.kind != promptAdd || !strings.Contains(view(m), "mainnet usdc") {
		t.Fatalf("the limit prompt does not offer a name:\n%s", view(m))
	}
	if v := view(m.SetSize(80, 24)); !strings.Contains(v, "mainnet 31566704 · enter: add · esc: cancel") {
		t.Fatalf("the limit prompt's keys are cut at 80 columns:\n%s", v)
	}
	m = typeText(t, m, "mainnet usdc")
	if v := view(m); !strings.Contains(v, "asa:31566704 on mainnet: USDC") {
		t.Fatalf("the edit bar does not show what usdc names:\n%s", v)
	}
	m, _ = press(t, m, "enter")
	if !m.session.Current().Draft.At("/limits/mainnet/asa:31566704/review_above").Exists() {
		t.Fatalf("the limit is not under the asset's ID: %s", compact(m, "/limits"))
	}
}

// liveMainnetNode is a live signer node whose operator confirmed asset 11,
// OPS, on mainnet.
func liveMainnetNode(t *testing.T) *policyauthor.NodeContext {
	t.Helper()
	var mainnet asaset.GenesisHash
	for hash, network := range apconfig.BuiltinGenesisHashNetworks() {
		if network == "mainnet" {
			g, err := asaset.ParseGenesisHash(hash)
			if err != nil {
				t.Fatal(err)
			}
			mainnet = g
		}
	}
	set, err := asaset.New([]asaset.Entry{{
		Identity: asaset.Identity{Genesis: mainnet, AssetID: 11}, Name: "OPS", UnitName: "OPS", Decimals: 6,
		Creator: "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", ConfirmedAt: time.Unix(1_700_000_000, 0), NetworkAtConfirmation: "mainnet",
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := policycontext.New(noderole.RoleSigner, apconfig.DefaultGenesisHashNetworkResolver(), set)
	if err != nil {
		t.Fatal(err)
	}
	return policyauthor.LiveNodeContext(ctx)
}

// An add prompt open when the node's context arrives previews and adds with
// that context, not the one the outline was built with.
func TestLimitAddTakesTheContextThatArrivesWhileItIsOpen(t *testing.T) {
	m := editModel(t, "signer_key_minimal.json")
	for m.sections[m.sectionCursor].ID != "limits" {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "a")
	m = m.SetNodeContext(liveMainnetNode(t), nil, policyauthor.BuiltinNetworks())
	m = typeText(t, m, "mainnet ops")
	if v := view(m); !strings.Contains(v, "asa:11 on mainnet: OPS") {
		t.Fatalf("the edit bar does not show the node's OPS:\n%s", v)
	}
	m, _ = press(t, m, "enter")
	if !m.session.Current().Draft.At("/limits/mainnet/asa:11/review_above").Exists() {
		t.Fatalf("the limit is not under the node's OPS: %s", compact(m, "/limits"))
	}
}
