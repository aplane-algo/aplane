// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
)

func TestBuildDetailsParameterLinesFormatsAddressList(t *testing.T) {
	defer setServerKeyTypes(nil)
	setServerKeyTypes([]protocol.KeyTypeInfo{{
		KeyType:     "allowlist-test-v1",
		DisplayName: "Allowlist Test",
		CreationParams: []protocol.TemplateParamInfo{{
			Name:  "recipients",
			Label: "Recipients",
			Type:  "address[]",
		}},
	}})

	got := buildDetailsParameterLines("allowlist-test-v1", map[string]string{
		"recipients": "ADDR1,ADDR2,ADDR3",
	}, "recipients")
	want := []string{"recipients:", "  ADDR1", "  ADDR2", "  ADDR3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildDetailsParameterLines() = %#v, want %#v", got, want)
	}
}

func TestRenderKeyDetailsShowsAddressListOnePerLine(t *testing.T) {
	defer setServerKeyTypes(nil)
	setServerKeyTypes([]protocol.KeyTypeInfo{{
		KeyType:     "allowlist-test-v1",
		DisplayName: "Allowlist Test",
		CreationParams: []protocol.TemplateParamInfo{{
			Name:  "recipients",
			Label: "Recipients",
			Type:  "address[]",
		}},
	}})

	rendered := Model{details: keyDetailsState{keyType: "allowlist-test-v1", parameters: map[string]string{
		"recipients": "ADDR1,ADDR2",
	}}, height: 30,
	}.renderKeyDetails()

	if strings.Contains(rendered, "ADDR1,ADDR2") ||
		!strings.Contains(rendered, "Recipients:") ||
		!strings.Contains(rendered, "ADDR1") ||
		!strings.Contains(rendered, "ADDR2") {
		t.Fatalf("renderKeyDetails() did not display address list as separate entries:\n%s", rendered)
	}
}

func TestRenderKeyListMiddleEllipsizesLongAddresses(t *testing.T) {
	const address = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	const shortened = "ABCDEFGHIJ...WXYZ234567"
	m := Model{
		width:  120,
		height: 20,
		keylist: keyListState{keys: []KeyInfo{{
			Address: address,
			KeyType: "native.ed25519",
		}}},
	}

	rendered := m.renderKeyListView()
	clean := stripANSI(rendered)
	if strings.Contains(clean, address) {
		t.Fatalf("renderKeyListView() rendered full address in narrow view:\n%s", clean)
	}
	if !strings.Contains(clean, "...") {
		t.Fatalf("renderKeyListView() did not middle-ellipsize long address:\n%s", clean)
	}
	if !strings.Contains(clean, shortened) {
		t.Fatalf("renderKeyListView() missing standard shortened address %q:\n%s", shortened, clean)
	}

	for _, line := range strings.Split(rendered, "\n") {
		if !strings.Contains(stripANSI(line), "[native.ed25519]") {
			continue
		}
		if width := visibleWidth(line); width > m.width {
			t.Fatalf("key list line width = %d, want <= %d\nline: %q\nview:\n%s", width, m.width, stripANSI(line), clean)
		}
	}
}

func TestRenderKeyListViewShowsTemplateConflictStatus(t *testing.T) {
	m := Model{
		width:  120,
		height: 20,
		keylist: keyListState{keys: []KeyInfo{{
			Address:                  "ADDR",
			KeyType:                  "mytemplate-v1",
			TemplateProvenanceStatus: "conflict",
		}}},
	}

	rendered := stripANSI(m.renderKeyListView())
	if !strings.Contains(rendered, "[mytemplate-v1] [template mismatch]") {
		t.Fatalf("renderKeyListView() missing template mismatch status:\n%s", rendered)
	}
}

func TestRenderKeyListViewUsesSignerNodeWithoutTabs(t *testing.T) {
	m := Model{
		width:  120,
		height: 24,
		admin:  adminPanelState{settings: &AdminSettings{NodeRole: "signer"}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	rendered := stripANSI(m.renderKeyListView())
	if strings.Contains(rendered, "Signing (1)") || strings.Contains(rendered, "Cosigner (1)") {
		t.Fatalf("signer node rendered tab controls:\n%s", rendered)
	}
	if !strings.Contains(rendered, "SIGNINGADDR") {
		t.Fatalf("signer node missing signing key:\n%s", rendered)
	}
	if strings.Contains(rendered, "COSIGNERKEY") {
		t.Fatalf("signer node showed cosigner key:\n%s", rendered)
	}
}

func TestRenderKeyListViewDefaultsToSignerNodeWithoutTabs(t *testing.T) {
	m := Model{
		viewState: ViewKeyList,
		width:     120,
		height:    24,
		admin:     adminPanelState{settings: &AdminSettings{}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	rendered := stripANSI(m.renderKeyListView())
	if strings.Contains(rendered, "Signing (1)") || strings.Contains(rendered, "Cosigner (1)") {
		t.Fatalf("signing mode rendered tab controls:\n%s", rendered)
	}
	if !strings.Contains(rendered, "SIGNINGADDR") {
		t.Fatalf("signing mode missing signing key:\n%s", rendered)
	}
	if strings.Contains(rendered, "COSIGNERKEY") {
		t.Fatalf("signing mode showed cosigner key:\n%s", rendered)
	}
	if strings.Contains(m.viewFooterText(), "Switch tab") {
		t.Fatalf("signing mode footer advertised tab switching: %q", m.viewFooterText())
	}
}

func TestRenderKeyListViewUsesCosignerNodeWithoutTabs(t *testing.T) {
	m := Model{
		viewState: ViewKeyList,
		width:     120,
		height:    24,
		admin:     adminPanelState{settings: &AdminSettings{NodeRole: "cosigner"}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	rendered := stripANSI(m.renderKeyListView())
	if strings.Contains(rendered, "Signing (1)") || strings.Contains(rendered, "Cosigner (1)") {
		t.Fatalf("cosigner node rendered tab controls:\n%s", rendered)
	}
	if !strings.Contains(rendered, "COSIGNERKEY") {
		t.Fatalf("cosigner node missing cosigner key:\n%s", rendered)
	}
	if strings.Contains(rendered, "SIGNINGADDR") {
		t.Fatalf("cosigner node showed signing key:\n%s", rendered)
	}
	if strings.Contains(m.viewFooterText(), "Switch tab") {
		t.Fatalf("cosigner node footer advertised tab switching: %q", m.viewFooterText())
	}
}

func TestHandleKeyListKeysIgnoresTabOnCosignerNode(t *testing.T) {
	m := Model{
		viewState: ViewKeyList,
		admin:     adminPanelState{settings: &AdminSettings{NodeRole: "cosigner"}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	nextModel, _ := m.handleKeyListKeys(tea.KeyMsg{Type: tea.KeyTab})
	next := nextModel.(Model)
	keys := next.filteredKeys()
	if len(keys) != 1 || keys[0].Address != "COSIGNERKEY" {
		t.Fatalf("cosigner filtered keys = %#v, want cosigner key", keys)
	}
}

func TestHandleKeyListKeysIgnoresTabsOnSignerNode(t *testing.T) {
	m := Model{
		viewState: ViewKeyList,
		admin:     adminPanelState{settings: &AdminSettings{NodeRole: "signer"}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	nextModel, _ := m.handleKeyListKeys(tea.KeyMsg{Type: tea.KeyTab})
	next := nextModel.(Model)
	keys := next.filteredKeys()
	if len(keys) != 1 || keys[0].Address != "SIGNINGADDR" {
		t.Fatalf("signing filtered keys = %#v, want signing key", keys)
	}
}

func TestSelectKeyByAddressSelectsInTheCosignerList(t *testing.T) {
	m := Model{admin: adminPanelState{settings: &AdminSettings{NodeRole: "cosigner"}},
		keylist: keyListState{keys: []KeyInfo{
			{Address: "SIGNINGADDR", KeyType: "native.ed25519"},
			{Address: "COSIGNERKEY", KeyType: witness.Falcon1024V1},
		}},
	}

	m.selectKeyByAddress("COSIGNERKEY")
	if !m.keylist.cosignerKeys {
		t.Fatal("the selection was not made in the cosigner list")
	}
	if m.keylist.selectedKey != 0 {
		t.Fatalf("selectedKey = %d, want the first cosigner row", m.keylist.selectedKey)
	}
}

func TestRenderKeyDetailsShowsPreciseTemplateProvenanceNote(t *testing.T) {
	rendered := stripANSI(Model{details: keyDetailsState{address: "ADDR", keyType: "mytemplate-v1", templateProvenanceStatus: "conflict", templateProvenanceNote: "creation template fingerprint differs"}, height: 30}.renderKeyDetails())

	if !strings.Contains(rendered, "Type:    [mytemplate-v1] [template mismatch]") {
		t.Fatalf("renderKeyDetails() missing projected template mismatch label:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Template mismatch: creation template fingerprint differs") {
		t.Fatalf("renderKeyDetails() missing precise template mismatch detail:\n%s", rendered)
	}
}

func TestRenderKeyDetailsShowsCosignerPublicKey(t *testing.T) {
	rendered := stripANSI(Model{details: keyDetailsState{address: "aabbccdd", keyType: witness.Falcon1024V1, publicKeyHex: "aabbccdd"}, height: 30}.renderKeyDetails())

	if !strings.Contains(rendered, "Cosigner public key: aabbccdd") {
		t.Fatalf("renderKeyDetails() missing cosigner public key:\n%s", rendered)
	}
}

func TestRenderKeyDetailsTruncatesLongPublicKey(t *testing.T) {
	const publicKey = "0123456789abcdef0123456789abcdef0123456789abcdef"
	rendered := stripANSI(Model{details: keyDetailsState{address: "COSIGNERKEY", keyType: witness.Falcon1024V1, publicKeyHex: publicKey}, height: 30}.renderKeyDetails())

	if !strings.Contains(rendered, "Cosigner public key: 0123456789abcdef0123...") {
		t.Fatalf("renderKeyDetails() missing truncated cosigner public key:\n%s", rendered)
	}
	if strings.Contains(rendered, publicKey) {
		t.Fatalf("renderKeyDetails() rendered full cosigner public key:\n%s", rendered)
	}
}

func TestRenderKeyDetailsLabelsCosignerKey(t *testing.T) {
	rendered := stripANSI(Model{
		initialNodeRole: "cosigner",
		details:         keyDetailsState{address: "COSIGNERKEY", keyType: witness.Falcon1024V1}, height: 30,
	}.renderKeyDetails())

	if !strings.Contains(rendered, "Cosigner Key: COSIGNERKEY") {
		t.Fatalf("renderKeyDetails() missing cosigner key label:\n%s", rendered)
	}
	if strings.Contains(rendered, "Address: COSIGNERKEY") {
		t.Fatalf("renderKeyDetails() used address label in cosigner mode:\n%s", rendered)
	}
}

func TestHandleKeyListKeysDoesNotDeleteFromMainScreen(t *testing.T) {
	m := Model{
		viewState: ViewKeyList,
		keylist: keyListState{keys: []KeyInfo{{
			Address: "ADDR",
			KeyType: "native.ed25519",
		}}},
	}

	nextModel, _ := m.handleKeyListKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	next := nextModel.(Model)
	if next.viewState != ViewKeyList {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewKeyList)
	}
	if next.del.address != "" {
		t.Fatalf("deleteAddress = %q, want empty", next.del.address)
	}
}

func TestHandleKeyDetailsKeysDoesNotExportFromDetailsScreen(t *testing.T) {
	m := Model{
		viewState: ViewKeyDetails,
		details:   keyDetailsState{address: "ADDR", keyType: "native.ed25519", teal: "int 1", status: "saved"},
	}

	nextModel, _ := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	next := nextModel.(Model)
	if next.viewState != ViewKeyDetails {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewKeyDetails)
	}
}

func TestHandleKeyDetailsSaveValidatesAddress(t *testing.T) {
	m := Model{
		viewState: ViewKeyDetails,
		details:   keyDetailsState{address: "ADDR", keyType: "generic", teal: "int 1"},
	}

	nextModel, cmd := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	next := nextModel.(Model)
	if !strings.Contains(next.details.status, "invalid account address") {
		t.Fatalf("status = %q, want invalid address error", next.details.status)
	}
}

func TestHandleKeyDetailsKeysDeletesFromDetailsScreen(t *testing.T) {
	m := Model{
		viewState: ViewKeyDetails,
		details:   keyDetailsState{address: "ADDR", keyType: "native.ed25519"},
	}

	nextModel, _ := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	next := nextModel.(Model)
	if next.viewState != ViewDeleteConfirm {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewDeleteConfirm)
	}
	if next.del.address != "ADDR" {
		t.Fatalf("deleteAddress = %q, want ADDR", next.del.address)
	}
	if next.del.keyType != "native.ed25519" {
		t.Fatalf("deleteKeyType = %q, want native.ed25519", next.del.keyType)
	}
	if next.del.focus != 0 {
		t.Fatalf("deleteConfirmFocus = %d, want 0", next.del.focus)
	}
}

func TestHandleKeyDetailsTKeyOpensInternalTEALDisplay(t *testing.T) {
	m := Model{
		viewState: ViewKeyDetails,
		details:   keyDetailsState{address: "ADDR", keyType: "generic", teal: "int 1"}, dataDir: "",
	}

	nextModel, cmd := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil internal viewer command", cmd)
	}
	next := nextModel.(Model)
	if next.viewState != ViewTEALFullDisplay {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewTEALFullDisplay)
	}
}

func TestHandleKeyDetailsVKeyDoesNotOpenTEALDisplay(t *testing.T) {
	m := Model{
		viewState: ViewKeyDetails,
		details:   keyDetailsState{address: "ADDR", keyType: "generic", teal: "int 1"},
	}

	nextModel, cmd := m.handleKeyDetailsKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	next := nextModel.(Model)
	if next.viewState != ViewKeyDetails {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewKeyDetails)
	}
}

func TestHandleTEALFullDisplayEscReturnsToKeyDetails(t *testing.T) {
	m := Model{
		viewState: ViewTEALFullDisplay,
		details:   keyDetailsState{scrollOffset: 2, teal: "int 1\nint 2\nint 3"},
	}

	nextModel, cmd := m.handleTEALFullDisplayKeys(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil {
		t.Fatalf("cmd = %v, want nil", cmd)
	}
	next := nextModel.(Model)
	if next.viewState != ViewKeyDetails {
		t.Fatalf("viewState = %v, want %v", next.viewState, ViewKeyDetails)
	}
	if next.details.scrollOffset != 0 {
		t.Fatalf("detailsScrollOffset = %d, want reset", next.details.scrollOffset)
	}
}

func TestHandleTEALFullDisplayPageKeysScrollByPage(t *testing.T) {
	m := Model{
		viewState: ViewTEALFullDisplay,
		details:   keyDetailsState{teal: strings.Repeat("int 1\n", 30)}, height: 17,
	}

	nextModel, _ := m.handleTEALFullDisplayKeys(tea.KeyMsg{Type: tea.KeyPgDown})
	next := nextModel.(Model)
	if next.details.scrollOffset != next.tealFullDisplayVisibleLines() {
		t.Fatalf("detailsScrollOffset after pgdown = %d, want %d",
			next.details.scrollOffset, next.tealFullDisplayVisibleLines())
	}

	nextModel, _ = next.handleTEALFullDisplayKeys(tea.KeyMsg{Type: tea.KeyPgUp})
	next = nextModel.(Model)
	if next.details.scrollOffset != 0 {
		t.Fatalf("detailsScrollOffset after pgup = %d, want 0", next.details.scrollOffset)
	}
}

// Key details name a cosigned account's cosigner by the Witness Key ID the
// server projects under "cosigner": under the type's own label when it
// declares that parameter (the plain hosts), and as Cosigner when it declares
// only the public key (a composed template).
func TestBuildDetailsParameterLinesShowsTheCosigner(t *testing.T) {
	defer setServerKeyTypes(nil)
	setServerKeyTypes([]protocol.KeyTypeInfo{
		{KeyType: "plain-test-v1", CreationParams: []protocol.TemplateParamInfo{
			{Name: "cosigner", Label: "Cosigner Reference", Type: "string"},
			{Name: "rekey_authority", Label: "Rekey Authority", Type: "string"},
		}},
		{KeyType: "template-test-v1", CreationParams: []protocol.TemplateParamInfo{
			{Name: "cosigner_public_key", Label: "Cosigner Public Key", Type: "string"},
			{Name: "rekey_authority", Label: "Rekey Authority", Type: "string"},
		}},
	})
	parameters := map[string]string{"cosigner": "WKID-1", "rekey_authority": "refused"}
	for keyType, want := range map[string][]string{
		"plain-test-v1":    {"Cosigner Reference: WKID-1", "", "Rekey Authority: refused"},
		"template-test-v1": {"Cosigner: WKID-1", "", "Rekey Authority: refused"},
	} {
		if got := buildDetailsParameterLines(keyType, parameters, ""); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: buildDetailsParameterLines() = %#v, want %#v", keyType, got, want)
		}
	}
}

// The key list keeps its selection until the node role it shows changes:
// the first settings to name a cosigner role reset it, also when the
// initial role was already cosigner, and settings naming the same role again
// leave it. The list's noun follows the role.
func TestKeyListSelectionResetsWhenTheShownRoleChanges(t *testing.T) {
	keys := []KeyInfo{
		{Address: "SIGNINGADDR1", KeyType: "native.ed25519"},
		{Address: "SIGNINGADDR2", KeyType: "native.ed25519"},
		{Address: "COSIGNERKEY1", KeyType: witness.Falcon1024V1},
		{Address: "COSIGNERKEY2", KeyType: witness.Falcon1024V1},
	}
	settings := func(m Model, role string) Model {
		t.Helper()
		next, _ := m.handleAdminSettingsMsg(AdminSettingsMsg{Settings: AdminSettings{NodeRole: role, Theme: "dark"}})
		return next.(Model)
	}
	scrolled := func(m Model) Model {
		m.keylist.selectedKey, m.keylist.scrollOffset = 1, 1
		return m
	}
	noun := func(m Model) string {
		rendered := stripANSI(m.renderKeyListView())
		for _, noun := range []string{"signing", "cosigner"} {
			if strings.Contains(rendered, "Total: 2 "+noun+" keys") {
				return noun
			}
		}
		t.Fatalf("key list names no noun:\n%s", rendered)
		return ""
	}
	for _, tt := range []struct {
		name        string
		initialRole string
		roles       []string
		resets      []bool
		nouns       []string
	}{
		{"initial cosigner", "cosigner", []string{"cosigner", "cosigner"}, []bool{true, false}, []string{"cosigner", "cosigner"}},
		{"signer then cosigner", "", []string{"signer", "signer", "cosigner", "signer"}, []bool{false, false, true, true}, []string{"signing", "signing", "cosigner", "signing"}},
		{"unknown role shows signing keys", "", []string{"", "cosigner"}, []bool{false, true}, []string{"signing", "cosigner"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := Model{viewState: ViewKeyList, width: 100, height: 40, initialNodeRole: tt.initialRole, keylist: keyListState{keys: keys}}
			for i, role := range tt.roles {
				m = settings(scrolled(m), role)
				reset := m.keylist.selectedKey == 0 && m.keylist.scrollOffset == 0
				if reset != tt.resets[i] {
					t.Fatalf("settings %d (role %q): selection reset %v, want %v", i, role, reset, tt.resets[i])
				}
				if got := noun(m); got != tt.nouns[i] {
					t.Fatalf("settings %d (role %q): list of %s keys, want %s", i, role, got, tt.nouns[i])
				}
			}
		})
	}
}

// The key list reads the policy summary whenever it reads the keys, and marks
// the keys with a policy of their own: a signer key by its address, a
// cosigner key by its Witness Key ID. A summary it cannot read marks none.
func TestKeyListMarksKeysWithTheirOwnPolicy(t *testing.T) {
	const own, onDefault = "OWNPOLICYADDR", "DEFAULTADDR"
	for _, role := range []string{"signer", "cosigner"} {
		keyType, ownKey := "native.ed25519", own
		if role == "cosigner" {
			keyType, ownKey = witness.Falcon1024V1, policyViewKeyA
		}
		m := Model{width: 120, height: 24, admin: adminPanelState{settings: &AdminSettings{NodeRole: role}}}
		next, cmd := m.handleKeysListMsg(KeysListMsg{Keys: []KeyInfo{{Address: ownKey, KeyType: keyType}, {Address: onDefault, KeyType: keyType}}})
		m = next.(Model)
		if cmd == nil || m.keylist.pendingPolicyID == "" {
			t.Fatalf("%s: listing the keys did not read the policy summary", role)
		}
		m = updateModel(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{
			BaseMessage: protocol.BaseMessage{ID: m.keylist.pendingPolicyID}, Success: true, NodeRole: role,
			Keys: []protocol.PolicyKeyStatusWire{{Key: ownKey, Status: adminproto.PolicyKeyOwn}, {Key: onDefault, Status: adminproto.PolicyKeyDefault}},
		}})
		var marked []string
		for _, line := range strings.Split(stripANSI(m.renderKeyListView()), "\n") {
			if strings.HasSuffix(line, "  own policy") {
				marked = append(marked, line)
			}
		}
		if m.keylist.pendingPolicyID != "" || len(marked) != 1 || !strings.Contains(marked[0], ownKey[:8]) {
			t.Fatalf("%s: marked %q, want only the key with its own policy", role, marked)
		}

		// A read superseded by the next listing answers to nothing, and its
		// failure reaches neither the marks nor the status bar.
		next, _ = m.handleKeysListMsg(KeysListMsg{Keys: m.keylist.keys})
		first := next.(Model).keylist.pendingPolicyID
		next, _ = next.(Model).handleKeysListMsg(KeysListMsg{Keys: m.keylist.keys})
		relisted := next.(Model)
		relisted = updateModel(t, relisted, PolicyLoadedMsg{Policy: protocol.PolicyMessage{
			BaseMessage: protocol.BaseMessage{ID: first}, Success: true, NodeRole: role,
		}})
		relisted, _ = relisted.handleFailure(first, errors.New("not authorized"))
		if relisted.keylist.pendingPolicyID == "" || relisted.lastError != "" || !relisted.keylist.ownPolicy[ownKey] {
			t.Fatalf("%s: a superseded read: pending %q, error %q, marks %v", role, relisted.keylist.pendingPolicyID, relisted.lastError, relisted.keylist.ownPolicy)
		}

		// A summary the node will not give (a locked signer) or the session
		// may not read leaves no mark.
		refused := updateModel(t, relisted, PolicyLoadedMsg{Policy: protocol.PolicyMessage{
			BaseMessage: protocol.BaseMessage{ID: relisted.keylist.pendingPolicyID}, Success: false, Error: "signer is locked",
		}})
		if refused.keylist.pendingPolicyID != "" || strings.Contains(stripANSI(refused.renderKeyListView()), "own policy") {
			t.Fatalf("%s: a refused read left marks", role)
		}
		failed, _ := relisted.handleFailure(relisted.keylist.pendingPolicyID, errors.New("not authorized"))
		if failed.keylist.pendingPolicyID != "" || failed.lastError != "" || strings.Contains(stripANSI(failed.renderKeyListView()), "own policy") {
			t.Fatalf("%s: a failed read left marks or an error", role)
		}
	}
}

// The mark fits beside a long key type at the narrowest window: the address
// gives way to it, brackets and all.
func TestKeyListMarkFitsAtMinWidth(t *testing.T) {
	const address = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQABCDEF"
	m := Model{width: MinWidth, height: MinHeight, admin: adminPanelState{settings: &AdminSettings{NodeRole: "signer"}},
		keylist: keyListState{keys: []KeyInfo{{Address: address, KeyType: "example.recurring-payments.v1", TemplateProvenanceStatus: "conflict"}},
			ownPolicy: map[string]bool{address: true}}}
	for _, line := range strings.Split(stripANSI(m.renderKeyListView()), "\n") {
		if strings.Contains(line, "[template mismatch]") {
			if !strings.HasSuffix(line, "[template mismatch]  own policy") || ansi.StringWidth(line) > MinWidth {
				t.Fatalf("row %q (%d wide)", line, ansi.StringWidth(line))
			}
			return
		}
	}
	t.Fatal("the key's row is not drawn")
}

// The key list's summary read is its own: it marks the keys and neither
// fills nor clears the summary an open Policy Defaults screen waits for.
func TestKeyListPolicyReadLeavesPolicyDefaultsAlone(t *testing.T) {
	m := Model{viewState: ViewKeyList}
	next, _ := m.openPolicies()
	m = next.(Model)
	_ = m.requestKeyListPolicy()
	m = updateModel(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: m.keylist.pendingPolicyID}, Success: true, NodeRole: "signer",
		Keys: []protocol.PolicyKeyStatusWire{{Key: "OWNPOLICYADDR", Status: adminproto.PolicyKeyOwn}},
	}})
	if m.keylist.pendingPolicyID != "" || !m.keylist.ownPolicy["OWNPOLICYADDR"] {
		t.Fatalf("the key list's read: pending %q marks %v", m.keylist.pendingPolicyID, m.keylist.ownPolicy)
	}
	if !m.policies.loading || m.policies.pendingPolicyID == "" || m.policies.policy.NodeRole != "" {
		t.Fatalf("the key list's summary reached Policy Defaults: %+v", m.policies)
	}
}

// A summary Policy Defaults or Key Details reads marks the key list too, so
// a change made elsewhere shows once either screen reads it.
func TestPolicyDefaultsSummaryMarksTheKeyList(t *testing.T) {
	m := loadedPoliciesModel(protocol.PolicyMessage{Success: true, NodeRole: "signer", PolicySetSHA256: "set",
		Keys: []protocol.PolicyKeyStatusWire{{Key: "OWNPOLICYADDR", Status: adminproto.PolicyKeyOwn}, {Key: "OTHER", Status: adminproto.PolicyKeyDefault}}})
	if !m.keylist.ownPolicy["OWNPOLICYADDR"] || m.keylist.ownPolicy["OTHER"] {
		t.Fatalf("marks after the Policy Defaults summary: %v", m.keylist.ownPolicy)
	}
}

// A summary that failed to read leaves the marks the last one made.
func TestAFailedSummaryLeavesTheMarks(t *testing.T) {
	m := Model{viewState: ViewKeyList}
	next, _ := m.openPolicies()
	m = next.(Model)
	m.keylist.ownPolicy = map[string]bool{"OWNPOLICYADDR": true}
	m = updateModel(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{BaseMessage: protocol.BaseMessage{ID: m.policies.pendingPolicyID}, Error: "busy"}})
	if !m.keylist.ownPolicy["OWNPOLICYADDR"] {
		t.Fatalf("a failed summary cleared the marks: %v", m.keylist.ownPolicy)
	}
}

// A lock, recovery and the session's end clear the marks and the read in
// flight: the next unlock reads them again, and a reply to a read made
// before cannot mark the keys.
func TestKeyListPolicyStateEndsWithTheSession(t *testing.T) {
	for name, end := range map[string]func(*Model){
		"lock":        (*Model).applySignerLockedState,
		"recovery":    (*Model).applySignerRecoveryState,
		"session end": (*Model).endAdminSession,
	} {
		m := Model{}
		_ = m.requestKeyListPolicy()
		id := m.keylist.pendingPolicyID
		m.keylist.ownPolicy = map[string]bool{"OWNPOLICYADDR": true}
		end(&m)
		if m.keylist.ownPolicy != nil || m.keylist.pendingPolicyID != "" {
			t.Fatalf("%s kept marks %v and read %q", name, m.keylist.ownPolicy, m.keylist.pendingPolicyID)
		}
		m = updateModel(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{BaseMessage: protocol.BaseMessage{ID: id}, Success: true,
			Keys: []protocol.PolicyKeyStatusWire{{Key: "OWNPOLICYADDR", Status: adminproto.PolicyKeyOwn}}}})
		if m.keylist.ownPolicy != nil {
			t.Fatalf("after %s, a reply to the read made before marked %v", name, m.keylist.ownPolicy)
		}
	}
}

// Key details show the list the program enforces first, under its parameter's
// name, and say so above the parameters: a template can give any parameter any
// label, so nothing a label says is taken for that. The same holds when the
// client doesn't know the key type.
func TestKeyDetailsMarkTheEnforcedList(t *testing.T) {
	defer setServerKeyTypes(nil)
	setServerKeyTypes([]protocol.KeyTypeInfo{{KeyType: "decoy-test-v1", CreationParams: []protocol.TemplateParamInfo{
		{Name: "recipients", Label: "Enforces: the recipient list shown first, parameter recipients", Type: "address[]"},
		{Name: "payees", Label: "Memo", Type: "address[]"},
	}}})
	parameters := map[string]string{"payees": "ADDR1", "recipients": "ADDR2"}
	for keyType, want := range map[string][]string{
		"decoy-test-v1":   {"payees:", "  ADDR1", "", "Enforces: the recipient list shown first, parameter recipients:", "  ADDR2"},
		"unknown-test-v1": {"payees:", "  ADDR1", "", "recipients: ADDR2"},
	} {
		raw, err := json.Marshal(protocol.KeyDetailsMessage{BaseMessage: protocol.BaseMessage{ID: "d"}, Success: true, KeyType: keyType, Parameters: parameters, RecipientsParameter: "payees"})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := signerMessageDecoders[MsgTypeKeyDetails](raw)
		if err != nil {
			t.Fatal(err)
		}
		m := updateModel(t, Model{viewState: ViewKeyList, details: keyDetailsState{requestID: "d"}}, msg)
		if got := buildDetailsParameterLines(m.details.keyType, m.details.parameters, m.details.recipientsParameter); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %#v, want %#v", keyType, got, want)
		}
		above, _, _ := strings.Cut(stripANSI(m.renderKeyDetails()), "Parameters")
		if !strings.Contains(above, "Enforces: the recipient list shown first, parameter") || !strings.Contains(above, "payees") {
			t.Errorf("%s: nothing above the parameters names the list:\n%s", keyType, above)
		}
	}
	if none := (Model{details: keyDetailsState{parameters: parameters}}).renderKeyDetails(); strings.Contains(none, "Enforces") {
		t.Errorf("a list that can't be told is named:\n%s", none)
	}
}
