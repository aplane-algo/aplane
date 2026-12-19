// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/protocol"
)

func runes(text string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)}
}

// On the Generate form Tab moves to the label, where every key types into
// it, list keys included; the label line appears only once used, and the
// request carries it.
func TestGenerateFormSendsItsLabel(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{{KeyType: "native.ed25519", DisplayName: "Ed25519"}})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	client, written := wireClient(t)
	m := Model{viewState: ViewGenerateForm, width: 80, height: 24, adminClient: client,
		forms: formsState{generateKeyType: generateIndexOf(t, "native.ed25519")}}
	if strings.Contains(stripANSI(m.renderGenerateForm()), labelFieldPrefix) {
		t.Fatal("the form shows a label line before Tab")
	}

	m, _ = pressGenerateKey(t, m, tea.KeyMsg{Type: tea.KeyTab})
	for _, key := range []tea.KeyMsg{runes("j"), runes("k"), runes("t"), {Type: tea.KeyBackspace}, runes("-cold")} {
		m, _ = pressGenerateKey(t, m, key)
	}
	if m.forms.generateLabel != "jk-cold" || m.viewState != ViewGenerateForm || m.forms.generateKeyType != generateIndexOf(t, "native.ed25519") {
		t.Fatalf("label %q on view %v type %d: list keys must type into the label", m.forms.generateLabel, m.viewState, m.forms.generateKeyType)
	}
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "> "+labelFieldPrefix+"jk-cold_") || strings.Contains(view, "Panel lines") {
		t.Fatalf("focused label not shown whole:\n%s", view)
	}
	m, _ = pressGenerateKey(t, m, tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.forms.generateLabelFocused || !strings.Contains(stripANSI(m.renderGenerateForm()), "  "+labelFieldPrefix+"jk-cold") {
		t.Fatal("a label left by Shift+Tab is no longer shown")
	}

	m, cmd := pressGenerateKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	var sent protocol.GenerateKeyMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.KeyType != "native.ed25519" || sent.Label != "jk-cold" {
		t.Fatalf("Enter sent %+v, %v; want native.ed25519 labeled jk-cold", sent, err)
	}
}

// Opening the Generate form starts it without a label, so one typed for an
// earlier key is not sent with the next.
func TestOpeningGenerateClearsTheLabel(t *testing.T) {
	m := Model{viewState: ViewKeyList, width: 80, height: 24, forms: formsState{generateLabel: "stale", generateLabelFocused: true}}
	m, _ = updateForTest(t, m, runes("g"))
	if m.viewState != ViewGenerateForm || m.forms.generateLabel != "" || m.forms.generateLabelFocused {
		t.Fatalf("view %v label %q focused %v", m.viewState, m.forms.generateLabel, m.forms.generateLabelFocused)
	}
}

// The import form's Tab order is type, phrase, label, button; Enter on the
// label imports, and the request carries it.
func TestImportFormSendsItsLabel(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{{KeyType: "native.ed25519", DisplayName: "Ed25519", MnemonicImport: true, MnemonicWordCount: 25}})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	client, written := wireClient(t)
	m := Model{viewState: ViewImportForm, width: 80, height: 24, adminClient: client, connectionState: ConnectionConnected,
		forms: formsState{importMnemonicInput: newImportMnemonicInput()}}
	m.forms.importMnemonicInput.SetValue(strings.TrimSpace(strings.Repeat("word ", 25)))
	press := func(key tea.KeyMsg) {
		t.Helper()
		next, _ := m.handleImportFormKeys(key)
		m = next.(Model)
	}
	for _, want := range []int{keyImportFocusMnemonic, keyImportFocusLabel, keyImportFocusButton, keyImportFocusType, keyImportFocusMnemonic, keyImportFocusLabel} {
		press(tea.KeyMsg{Type: tea.KeyTab})
		if m.forms.importFocus != want {
			t.Fatalf("Tab reached %d, want %d", m.forms.importFocus, want)
		}
	}
	press(runes("jk"))
	if m.forms.importLabel != "jk" || m.forms.importKeyType != 0 {
		t.Fatalf("label %q type %d: list keys must type into the label", m.forms.importLabel, m.forms.importKeyType)
	}
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "> "+labelFieldPrefix+"jk_") || strings.Contains(view, "Panel lines") {
		t.Fatalf("focused label not shown:\n%s", view)
	}

	next, cmd := m.handleImportFormKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if next.(Model).viewState != ViewImporting {
		t.Fatalf("Enter on the label left view %v, want importing", next.(Model).viewState)
	}
	var sent protocol.ImportKeyMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.Label != "jk" {
		t.Fatalf("Enter sent label %q, %v; want jk", sent.Label, err)
	}
}

// Key Details show a key's label and who generated it, from the key list,
// and the key list filter matches labels.
func TestKeyDetailsAndFilterUseProvenance(t *testing.T) {
	const address = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	m := Model{viewState: ViewKeyList, width: 80, height: 24}
	m.keylist.keys = []KeyInfo{
		{Address: address, KeyType: "native.ed25519", Label: "cold", GeneratedBy: auth.SystemProductAdminPrincipalID},
		{Address: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", KeyType: "native.ed25519"},
	}
	m.keylist.filterInput = "col"
	if got := m.filteredKeys(); len(got) != 1 || got[0].Address != address {
		t.Fatalf("filter %q matched %+v, want the labeled key", m.keylist.filterInput, got)
	}

	m.details.requestID = "details-1"
	m, _ = updateForTest(t, m, KeyDetailsMsg{ID: "details-1", Success: true, Address: address, KeyType: "native.ed25519"})
	view := requireFits(t, m, 80, 24)
	if !strings.Contains(view, "Label:   cold") || !strings.Contains(view, "Generated by: "+auth.SystemProductAdminPrincipalID) {
		t.Fatalf("details lack the provenance:\n%s", view)
	}
}

// A restore preview flags a key whose label another key holds and names
// that key under the list.
func TestRestorePreviewNamesTheLabelHolder(t *testing.T) {
	const held, holder = "HELDHELDHELDHELDHELDHELDHELDHELDHELDHELDHELDHELDHELDHELDHE", "HOLDERHOLDERHOLDERHOLDERHOLDERHOLDERHOLDERHOLDERHOLDERHOLDE"
	m := Model{viewState: ViewRestorePreview, width: 80, height: 24}
	m.restore.previewKeys = []RestoreKeyInfo{
		{Address: held, KeyType: "native.ed25519", Label: "cold", LabelHeldBy: holder, LabelHeldByOmitted: 1},
		{Address: holder, KeyType: "native.ed25519", Label: "spare"},
	}
	view := requireFits(t, m, 80, 24)
	// The line wraps before the 58-character address.
	if !strings.Contains(view, "label held") || !strings.Contains(view, "Label: cold, also held by") || !strings.Contains(view, holder+" and 1 more") {
		t.Fatalf("preview does not flag and name the holder:\n%s", view)
	}
	m.restore.selectedKey = 1
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Label: spare") || strings.Contains(view, "also held") {
		t.Fatalf("preview of a free label:\n%s", view)
	}
}

// sentLabel is the type and label of the request a command wrote.
func sentLabel(t *testing.T, written func(tea.Cmd) string, cmd tea.Cmd) (string, string) {
	t.Helper()
	if cmd == nil {
		t.Fatal("nothing was sent")
	}
	var sent struct {
		Type  string `json:"type"`
		Label string `json:"label"`
	}
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil {
		t.Fatal(err)
	}
	return sent.Type, sent.Label
}

// Every request the Generate form leads to carries its label: the
// preparation from the parameters form (a boundary file's is pinned with
// the classification tests), the generation a preparation with nothing to
// review sends, the reviewed generation, whose review showed the label, and
// the plain program from the preset screen; and an import from its
// parameters form.
func TestEveryGenerationFlowSendsTheLabel(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{{
		KeyType: "param.v1", DisplayName: "Param", MnemonicImport: true, MnemonicWordCount: 25,
		CreationParams: []protocol.TemplateParamInfo{{Name: "note", Label: "Note", Type: "string"}},
	}})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	onButton := func(m Model) Model {
		m = m.initGenericLSigParamsForKeyType("param.v1")
		m.forms.generateFocus = len(m.paramSpecFor("param.v1").Params)
		return m
	}
	for _, tt := range []struct {
		name     string
		send     func(t *testing.T, m Model) tea.Cmd
		wantType string
	}{
		{"parameters", func(t *testing.T, m Model) tea.Cmd {
			m.viewState = ViewGenerateParams
			m.forms.generateKeyType = generateIndexOf(t, "param.v1")
			_, cmd := onButton(m).handleGenerateParamsKeys(enter)
			return cmd
		}, protocol.MsgTypePrepareGenerateKey},
		{"nothing to review", func(t *testing.T, m Model) tea.Cmd {
			m.viewState, m.operation = ViewGenerating, preparingOperation
			_, cmd := m.handlePreparedGeneration(PrepareGenerateResultMessage{BaseMessage: preparingReply, Success: true, KeyType: "aplane.htlc.v1"})
			return cmd
		}, protocol.MsgTypeGenerateKey},
		{"reviewed", func(t *testing.T, m Model) tea.Cmd {
			m.viewState, m.operation = ViewGenerating, preparingOperation
			prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
			prepared.BaseMessage = preparingReply
			next, _ := m.handlePreparedGeneration(prepared)
			review := next.(Model)
			if title := stripANSI(review.renderGenerateReview()); !strings.Contains(title, "Review New Account: cold") {
				t.Fatalf("the review does not show the label:\n%s", title)
			}
			review.forms.reviewFocus = reviewFocusGenerate
			_, cmd := review.handleGenerateReviewKeys(enter)
			return cmd
		}, protocol.MsgTypeGenerateKey},
		{"plain program", func(t *testing.T, m Model) tea.Cmd {
			m.forms.boundaryKeyType = "plain.v1"
			_, cmd := m.generateStandard()
			return cmd
		}, protocol.MsgTypeGenerateKey},
		{"import parameters", func(t *testing.T, m Model) tea.Cmd {
			m.viewState = ViewImportParams
			m.forms.importLabel, m.forms.generateLabel = m.forms.generateLabel, ""
			m.forms.importMnemonicInput = newImportMnemonicInput()
			m.forms.importMnemonicInput.SetValue(strings.TrimSpace(strings.Repeat("word ", 25)))
			_, cmd := onButton(m).handleImportParamsKeys(enter)
			return cmd
		}, protocol.MsgTypeImportKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, written := wireClient(t)
			m := Model{width: 80, height: 24, adminClient: client, connectionState: ConnectionConnected,
				forms: formsState{generateLabel: "cold"}}
			if kind, label := sentLabel(t, written, tt.send(t, m)); kind != tt.wantType || label != "cold" {
				t.Fatalf("sent %s labeled %q, want %s labeled cold", kind, label, tt.wantType)
			}
		})
	}
}

// Enter on the Generate form refuses a malformed label, or one a key on the
// list holds, there, with the label focused, before any parameter or preset
// form; a free label goes on.
func TestGenerateFormRefusesALabelTheListHolds(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{{KeyType: "native.ed25519", DisplayName: "Ed25519"}})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	const holder = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for label, want := range map[string]string{"Cold": "a label is a lowercase letter", "cold": "is held by " + holder, "warm": ""} {
		client, written := wireClient(t)
		m := Model{viewState: ViewGenerateForm, width: 80, height: 24, adminClient: client,
			forms: formsState{generateKeyType: generateIndexOf(t, "native.ed25519"), generateLabel: label}}
		m.keylist.keys = []KeyInfo{{Address: holder, KeyType: "native.ed25519", Label: "cold"}}
		m, cmd := pressGenerateKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		if want == "" {
			if kind, sent := sentLabel(t, written, cmd); kind != protocol.MsgTypeGenerateKey || sent != label {
				t.Fatalf("label %q: sent %s labeled %q", label, kind, sent)
			}
			continue
		}
		if cmd != nil || m.viewState != ViewGenerateForm || !m.forms.generateLabelFocused || !strings.Contains(m.forms.generateError, want) {
			t.Fatalf("label %q: view %v focused %v error %q, want a refusal containing %q", label, m.viewState, m.forms.generateLabelFocused, m.forms.generateError, want)
		}
	}
}

// A two-line refusal on the import form, such as a held label naming its
// key, fits the smallest window wherever the refusal leaves the focus.
func TestImportFormShowsATwoLineRefusal(t *testing.T) {
	const holder = "SGCU7MLRXQ4H227YCRTTT6MHL2N64WGJPHH3OTPID2CK4JNGJU6DITLIUQ"
	longest := strings.Repeat("a", keylabel.MaxBytes)
	for _, types := range []int{1, 6, 20} {
		manyServerKeyTypes(t, types)
		for _, label := range []string{"a", longest} {
			refusal := fmt.Sprintf("label %q is held by %s", label, holder)
			for _, focus := range []int{keyImportFocusType, keyImportFocusLabel, keyImportFocusButton} {
				for _, standalone := range []bool{false, true} {
					m := sizedForTest(t, Model{viewState: ViewImportForm, standalone: standalone, forms: formsState{
						importMnemonicInput: newImportMnemonicInput(), importLabel: label, importFocus: focus, importError: refusal,
					}}, MinWidth, MinHeight)
					view := requireFits(t, m, MinWidth, MinHeight)
					if strings.Contains(view, "Panel lines") || !strings.Contains(view, holder[40:]) {
						t.Fatalf("%d types, label %d bytes, focus %d, standalone %v: the refusal is not on screen:\n%s",
							types, len(label), focus, standalone, view)
					}
				}
			}
		}
	}
}
