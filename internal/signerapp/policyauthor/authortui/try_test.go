// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

const (
	treasuryAddr = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"
	opsMainnet   = "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI"
)

func ctrl(t *testing.T, m Model, key tea.KeyType) Model {
	t.Helper()
	next, _, _ := m.Update(tea.KeyMsg{Type: key})
	return next
}

// tryEditor opens a fixture as the try tests expect: no ASA lookup and the
// built-in networks, at 100x30.
func tryEditor(t *testing.T, name string) Model {
	t.Helper()
	return editModel(t, name).SetSize(100, 30)
}

// tryTopUp fills the try form with a 150 ALGO mainnet top-up from treasury
// to ops, the From field already holding the document's key.
func tryTopUp(t *testing.T, m Model) Model {
	t.Helper()
	m, _ = press(t, m, "t")
	if m.screen != screenTry || m.try.inputs[tryFrom].Value() != treasuryAddr {
		t.Fatalf("t: screen %d, from %q; want the try form with the key as sender", m.screen, m.try.inputs[tryFrom].Value())
	}
	m, _ = press(t, m, "up")
	m = ctrl(t, m, tea.KeyCtrlU)
	m, _ = press(t, m, "mainnet", "down", "down", opsMainnet, "down", "150000000", "enter")
	return m
}

func TestTryFormAsksTheDocument(t *testing.T) {
	m := tryTopUp(t, tryEditor(t, "signer_key_full.json"))
	if m.try.err != "" || m.try.result == nil {
		t.Fatalf("try: err %q, result %+v", m.try.err, m.try.result)
	}
	if got := m.try.result.RuleID; got != "review_algo_payment_exceeded" {
		t.Fatalf("rule = %q", got)
	}
	out := view(m)
	for _, want := range []string{"Try a transaction", "this document requires review (rule review_algo_payment_exceeded)", "assumed:", "built-in networks only"} {
		if !strings.Contains(out, want) {
			t.Fatalf("view lacks %q:\n%s", want, out)
		}
	}

	// A bad amount is reported, not tried.
	m, _ = press(t, m, "x", "enter")
	if !strings.Contains(m.try.err, "is not a whole number") || m.try.result != nil {
		t.Fatalf("bad amount: err %q, result %+v", m.try.err, m.try.result)
	}
	m, _ = press(t, m, "esc")
	if m.screen != screenDocument {
		t.Fatalf("esc: screen %d, want the document", m.screen)
	}
}

func TestTryCosignerDocument(t *testing.T) {
	m := tryEditor(t, "cosigner_default.json")
	m, _ = press(t, m, "t", treasuryAddr, "down", opsMainnet, "down", "1", "enter")
	if m.try.result == nil || !strings.Contains(m.try.result.Summary, "this cosigner policy document rejects the supplied transaction") {
		t.Fatalf("cosigner try: %+v err %q", m.try.result, m.try.err)
	}
	if !strings.Contains(view(m), "the cosigner holds the witness key") {
		t.Fatalf("view lacks the cosigner assumption:\n%s", view(m))
	}
}

func TestTryEditsDropTheAnswer(t *testing.T) {
	m := tryTopUp(t, tryEditor(t, "signer_key_full.json"))
	if m.try.result == nil {
		t.Fatal("no answer to begin with")
	}
	// Change the amount the screen shows: the old answer goes.
	m = ctrl(t, m, tea.KeyCtrlU)
	m, _ = press(t, m, "1")
	if m.try.result != nil {
		t.Fatal("an edited amount kept the answer for the old one")
	}
	// Tried again, the answer is for the transaction on screen.
	m, _ = press(t, m, "enter")
	if m.try.result == nil || policyauthor.ExpectOf(*m.try.result).Outcome != "default" {
		t.Fatalf("answer = %+v; want the 1 microAlgo transaction's", m.try.result)
	}

	// The held-key toggle is an edit too.
	m, _ = press(t, m, "enter")
	for m.try.cursor != tryRekeyHeld {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, " ")
	if !m.try.held || m.try.result != nil {
		t.Fatalf("toggle: held %v, result %+v", m.try.held, m.try.result)
	}
	// Moving between fields is not.
	m, _ = press(t, m, "enter", "up")
	if m.try.result == nil {
		t.Fatal("moving the cursor dropped the answer")
	}
}

// pageThrough pages the try screen from the top to the end and back,
// returning every body line it showed, without styling.
func pageThrough(t *testing.T, m Model) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	record := func() {
		for _, l := range strings.Split(view(m), "\n") {
			seen[strings.TrimRight(l, " ")] = true
		}
	}
	m.try.offset = 0
	record()
	for i := 0; i < 50; i++ {
		before := m.try.offset
		m, _ = press(t, m, "pgdown")
		record()
		if m.try.offset == before {
			break
		}
	}
	for i := 0; i < 50 && m.try.offset > 0; i++ {
		m, _ = press(t, m, "pgup")
		record()
	}
	if m.try.offset != 0 {
		t.Fatalf("pgup did not return to the top: offset %d", m.try.offset)
	}
	return seen
}

func TestTryScreenPagingReachesEveryLine(t *testing.T) {
	// Heights where the form is pinned and the answer scrolls, and where the
	// form itself does not fit and everything scrolls.
	for _, height := range []int{14, 15, 16, 18, 19, 20, 21, 24} {
		t.Run(fmt.Sprint(height), func(t *testing.T) {
			m := tryEditor(t, "signer_key_full.json").SetSize(80, height)
			// A testnet transfer to ops misses every route: a rejection with
			// its violation, the summary and the assumptions.
			m, _ = press(t, m, "t", "down", opsMainnet, "down", "1", "enter")
			if m.try.result == nil {
				t.Fatalf("no answer: %q", m.try.err)
			}
			// The status line takes the last row.
			if lines := strings.Count(m.tryView(), "\n") + 1; lines > height-1 {
				t.Fatalf("try body is %d lines, over %d", lines, height-1)
			}
			seen := pageThrough(t, m)
			vp := m.tryViewport()
			for _, l := range append(append([]string(nil), vp.pinned...), vp.body...) {
				want := strings.TrimRight(ansi.Strip(ansi.Truncate(l, m.width, "…")), " ")
				if !seen[want] {
					t.Fatalf("paging never showed %q", want)
				}
			}
		})
	}
}

func TestTryShortTerminalKeepsTheFocusedFieldInView(t *testing.T) {
	m := tryEditor(t, "signer_key_full.json").SetSize(80, 10)
	m, _ = press(t, m, "t")
	for i := 0; i < tryFieldCount; i++ {
		m, _ = press(t, m, "down")
		label := tryLabels[m.try.cursor]
		if !strings.Contains(view(m), label) {
			t.Fatalf("focused field %q is not shown:\n%s", label, view(m))
		}
	}
	// Typing in a field low in the form keeps it in view.
	for m.try.cursor != tryRekeyTo {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "x")
	if !strings.Contains(view(m), tryLabels[tryRekeyTo]) {
		t.Fatalf("the field being typed in scrolled away:\n%s", view(m))
	}
}
