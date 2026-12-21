// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// preparedAccount is a prepared bounded generation with the given rekey setting.
func preparedAccount(policy, rekey string, cosigner bool, recipients int) PrepareGenerateResultMessage {
	list := make([]string, recipients)
	for i := range list {
		list[i] = fmt.Sprintf("RECIPIENT%048d", i)
	}
	prepared := PrepareGenerateResultMessage{
		Success:           true,
		KeyType:           boundedHostKeyType,
		Parameters:        map[string]string{boundary.ParameterRecipients: strings.Join(list, ",")},
		Fingerprint:       "1:" + strings.Repeat("c", 64),
		ReviewFingerprint: "1:" + strings.Repeat("d", 64),
		BoundaryDigest:    strings.Repeat("e", 64),
		Host: &protocol.PreparedHostProfile{
			Rekey:            rekey,
			CosignerRequired: cosigner,
			Bounds: &protocol.PreparedHostBounds{
				SpendEffects: []string{"pay", "axfer", "asset_opt_in"},
				MaxFee:       new(uint64(10_000)),
				Layer3Policy: policy,

				RecipientsParameter: boundary.ParameterRecipients,
			},
		},
	}
	if cosigner {
		prepared.CosignerKeyID = strings.Repeat("c3d4", 16)
		prepared.Host.CosignerRequiredOn = hostmeta.CosignerRequiredOn(hostmeta.RekeySetting(rekey))
	}
	return prepared
}

func TestReviewKeepsItsButtonsAt80x24(t *testing.T) {
	for _, test := range []struct {
		name          string
		policy, rekey string
		cosigner      bool
		recipients    int
	}{
		{"inline spending", hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2},
		{"merkle spending", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, false, 500},
		{"inline refused", hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, false, 2},
		{"merkle refused", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, false, 11},
		{"inline cosigner", hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, true, 2},
		{"merkle cosigner", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, 11},
		{"custom merkle cosigner", hostmeta.Layer3PolicyMerkleAllowlistCustom, boundary.RekeyRefused, true, 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared := preparedAccount(test.policy, test.rekey, test.cosigner, test.recipients)
			m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
			view := m.renderGenerateReview()
			for _, want := range []string{"CANCEL", "DETAILS", "GENERATE", "pay, axfer, asset opt-in", "fee limit 10000", fmt.Sprintf("Recipients: %d", test.recipients)} {
				if !strings.Contains(view, want) {
					t.Errorf("review lacks %q:\n%s", want, view)
				}
			}
			if strings.Contains(view, "Panel lines") {
				t.Errorf("review scrolls at 80x24:\n%s", view)
			}
		})
	}
}

// feeLimitWarning is the signer's warning for a fee limit below what the named
// paths cost, as lsig/plainhost words it.
func feeLimitWarning(limit uint64, paths string) string {
	return fmt.Sprintf("Fee limit %d is too low to pay alone. A transaction on its own costs more: %s. "+
		"Batch it with others that share the cost, or have another account in the group pay its fees.", limit, paths)
}

// flatReview is a rendered review as running text, without the frame.
func flatReview(view string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(view), "║", " ")), " ")
}

// cosignerHeldWarning is the signer's warning for a cosigner key it holds, as
// internal/signerapp/keyadmin words it.
func cosignerHeldWarning(selector string) string {
	return "The cosigner is a key this signer holds. It is the key of " + selector +
		", so the cosigner isn't independent of this signer: whoever controls this signer's keys can give both signatures."
}

// severalWarningsLine is the review's one line for count warnings.
func severalWarningsLine(count int) string {
	return fmt.Sprintf("Warning: %d things to read before generating. See details.", count)
}

// The signer's warnings take one "Warning:" line on the main review, above the
// buttons, whatever their number. One warning is its first sentence. Several
// are their count, because a line each would push the buttons out of the
// smallest window. Either way the details have every warning in full. A result
// without any shows no line.
func TestReviewShowsTheSignersWarnings(t *testing.T) {
	short := feeLimitWarning(0, "spend (at least 2000)")
	long := feeLimitWarning(0, "spend (at least 4000), spending_rekey (at least 3060), listed_rekey (at least 2160)")
	held := cosignerHeldWarning(testAddress(9))
	for _, test := range []struct {
		name     string
		warnings []string
		line     string
	}{
		{"none", nil, ""},
		{"empty", []string{}, ""},
		{"one path", []string{short}, "Warning: Fee limit 0 is too low to pay alone. See details."},
		{"every path", []string{long}, "Warning: Fee limit 0 is too low to pay alone. See details."},
		{"cosigner held", []string{held}, "Warning: The cosigner is a key this signer holds. See details."},
		{"two warnings", []string{short, held}, "Warning: 2 things to read before generating. See details."},
		{"two warnings, the other order", []string{held, long}, "Warning: 2 things to read before generating. See details."},
		{"three warnings", []string{short, held, "A third note from the signer."}, "Warning: 3 things to read before generating. See details."},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
			prepared.Host.Bounds.MaxFee = new(uint64(0))
			prepared.Warnings = test.warnings
			m := Model{viewState: ViewGenerateReview, width: 80, height: 400, standalone: true, forms: formsState{review: &prepared}}
			view := flatReview(m.renderGenerateReview())
			wantLines := 0
			if test.line != "" {
				wantLines = 1
			}
			if got := strings.Count(view, "Warning:"); got != wantLines {
				t.Fatalf("%d warning lines shown, want %d:\n%s", got, wantLines, view)
			}
			if got := strings.Count(view, "See details."); got != wantLines {
				t.Fatalf("%d pointers to the details, want %d:\n%s", got, wantLines, view)
			}
			position := 0
			if test.line != "" {
				if lipgloss.Width(test.line) > reviewBodyWidth {
					t.Fatalf("warning line %q does not fit one row of the review", test.line)
				}
				if position = strings.Index(view, test.line); position < 0 {
					t.Fatalf("review lacks %q:\n%s", test.line, view)
				}
			}
			switch len(test.warnings) {
			case 0:
			case 1:
				if got := reviewWarningLine(test.warnings[0]); got != test.line {
					t.Fatalf("reviewWarningLine() = %q, want %q", got, test.line)
				}
			default:
				if test.line != severalWarningsLine(len(test.warnings)) {
					t.Fatalf("the test's line %q is not the line for %d warnings", test.line, len(test.warnings))
				}
				// The count stands for all of them: no one warning's sentence is shown.
				for _, warning := range test.warnings {
					if first, _, _ := strings.Cut(warning, ". "); strings.Contains(view, first) {
						t.Fatalf("the review of %d warnings shows %q:\n%s", len(test.warnings), first, view)
					}
				}
			}
			// The details have every warning in full, in the order the signer gave.
			m.viewState = ViewGenerateReviewDetails
			details := flatReview(m.renderGenerateReviewDetails())
			at := 0
			for _, warning := range test.warnings {
				next := strings.Index(details[at:], warning)
				if next < 0 {
					t.Fatalf("details lack the full warning %q, or show it out of order:\n%s", warning, details)
				}
				at += next + len(warning)
			}
			if got := strings.Count(details, "Warning:"); got != len(test.warnings) {
				t.Fatalf("details show %d warnings, want %d:\n%s", got, len(test.warnings), details)
			}
			// A warning refuses nothing: the review still offers every button, after it.
			for _, button := range []string{"CANCEL", "DETAILS", "GENERATE"} {
				if at := strings.Index(view, button); at < position {
					t.Fatalf("%s is missing or above the warning:\n%s", button, view)
				}
			}
			if !strings.Contains(view, "fee limit 0") {
				t.Fatalf("review lacks the fee limit:\n%s", view)
			}
		})
	}
}

// The cosigner warning's first sentence is the whole of what the review shows
// of it, so it must fit the line as written, with nothing cut from its middle.
func TestCosignerHeldWarningFitsOneReviewLine(t *testing.T) {
	line := reviewWarningLine(cosignerHeldWarning(testAddress(9)))
	if line != "Warning: The cosigner is a key this signer holds. See details." {
		t.Fatalf("reviewWarningLine() = %q", line)
	}
	if lipgloss.Width(line) > reviewBodyWidth || strings.Contains(line, "…") || strings.Contains(line, "...") {
		t.Fatalf("the line is %d wide in a %d-wide review, or is shortened: %q", lipgloss.Width(line), reviewBodyWidth, line)
	}
	// The line for several warnings fits too, at any count a review could have.
	for _, count := range []int{2, 9, 10, 99} {
		if got := severalWarningsLine(count); lipgloss.Width(got) > reviewBodyWidth {
			t.Fatalf("%q is %d wide in a %d-wide review", got, lipgloss.Width(got), reviewBodyWidth)
		}
	}
}

// A review with a warning still fits the smallest window: every line of it and
// the buttons, without the panel scroller. So does a review with several, which
// take the same one line: a fee limit too low and a cosigner key the signer
// holds can come together.
func TestReviewWithAWarningFitsAt80x24(t *testing.T) {
	held := cosignerHeldWarning(testAddress(9))
	onePath := feeLimitWarning(0, "spend (at least 2000)")
	twoPaths := feeLimitWarning(999, "spend (at least 2000), spending_rekey (at least 2000)")
	everyPath := feeLimitWarning(1999, "spend (at least 4000), spending_rekey (at least 3060), listed_rekey (at least 2160)")
	for _, test := range []struct {
		name          string
		policy, rekey string
		cosigner      bool
		rekeyTo       int
		classical     bool
		warning       string
	}{
		{"limits only, refused", hostmeta.Layer3PolicyNone, boundary.RekeyRefused, false, 0, false, onePath},
		{"inline, spending key", hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 0, false, twoPaths},
		{"inline, spending key, classical", hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 0, true, twoPaths},
		{"merkle, refused, cosigned", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, 0, false, onePath},
		{"merkle, cosigned spending key", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, true, 0, false, twoPaths},
		{"merkle, only these, cosigned", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, 2, false, onePath},
		{"merkle, plus cosigned", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, true, 2, false, everyPath},
		{"merkle, plus cosigned, classical", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, true, 2, true, everyPath},
	} {
		for _, warned := range []struct {
			name     string
			warnings []string
			line     string
		}{
			{"one warning", []string{test.warning}, reviewWarningLine(test.warning)},
			{"cosigner held", []string{held}, reviewWarningLine(held)},
			{"two warnings", []string{test.warning, held}, severalWarningsLine(2)},
			{"three warnings", []string{test.warning, held, test.warning}, severalWarningsLine(3)},
		} {
			for _, standalone := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/standalone=%v", test.name, warned.name, standalone), func(t *testing.T) {
					prepared := preparedAccount(test.policy, test.rekey, test.cosigner, 2)
					prepared.Host.Bounds.MaxFee = new(uint64(0))
					if test.rekeyTo > 0 {
						targets := make([]string, test.rekeyTo)
						for i := range targets {
							targets[i] = testAddress(byte(i + 1))
						}
						prepared.Host.RekeyList = true
						prepared.Parameters[boundary.ParameterRekeyTo] = strings.Join(targets, ",")
					}
					if test.classical {
						prepared.KeyType = "aplane.ed25519.v1"
					}
					prepared.Warnings = warned.warnings

					base := Model{viewState: ViewGenerateReview, standalone: standalone, connectionState: ConnectionConnected, forms: formsState{review: &prepared}}
					m := sizedForTest(t, base, MinWidth, MinHeight)
					view := stripANSI(m.View())
					lines := strings.Split(view, "\n")
					if len(lines) > MinHeight {
						t.Errorf("%d lines in a %d-line window", len(lines), MinHeight)
					}
					for _, line := range lines {
						if lipgloss.Width(line) > MinWidth {
							t.Errorf("line wider than the window: %q", line)
						}
					}
					tall := sizedForTest(t, base, MinWidth, 400)
					need := strings.Count(strings.TrimRight(stripANSI(tall.renderViewContent()), "\n"), "\n") + 1
					if strings.Contains(view, "Panel lines") || need > m.windowBodyHeight() {
						t.Fatalf("the review needs %d rows and has %d, so it scrolls or is cut off:\n%s", need, m.windowBodyHeight(), view)
					}
					flat := flatReview(view)
					for _, want := range []string{warned.line, "CANCEL", "DETAILS", "GENERATE", "fee limit 0"} {
						if !strings.Contains(flat, want) {
							t.Errorf("review lacks %q:\n%s", want, view)
						}
					}
				})
			}
		}
	}
}

// The main review stays plain. A fingerprint there would invite an operator to
// treat it as the thing being approved.
// The details name a bounded host's Layer 3 policy. A plain host has none, and
// its details have no Policy line.
func TestReviewDetailsShowThePolicyOnlyWithBounds(t *testing.T) {
	bounded := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, false, 2)
	m := Model{viewState: ViewGenerateReviewDetails, width: 80, height: 40, standalone: true, forms: formsState{review: &bounded}}
	if details := stripANSI(m.renderGenerateReviewDetails()); !strings.Contains(details, "Policy:") || !strings.Contains(details, hostmeta.Layer3PolicyFixedAllowlist) {
		t.Errorf("a bounded host's details lack its policy:\n%s", details)
	}
	plain := bounded
	plain.Host = &protocol.PreparedHostProfile{Rekey: boundary.RekeySpendingKey}
	m.forms.review = &plain
	if details := stripANSI(m.renderGenerateReviewDetails()); strings.Contains(details, "Policy:") {
		t.Errorf("a plain host's details name a policy:\n%s", details)
	}
}

func TestReviewKeepsDigestsInDetails(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, 11)
	m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
	main := m.renderGenerateReview()
	for _, hidden := range []string{prepared.Fingerprint, prepared.ReviewFingerprint, prepared.BoundaryDigest} {
		if strings.Contains(main, hidden) {
			t.Errorf("main review shows %q", hidden)
		}
	}
	if !strings.Contains(main, "partly hidden") {
		t.Errorf("Merkle exposure is not stated:\n%s", main)
	}

	m.viewState = ViewGenerateReviewDetails
	m.height = 400
	details := m.renderGenerateReviewDetails()
	for _, want := range []string{prepared.Fingerprint, prepared.ReviewFingerprint, prepared.BoundaryDigest, prepared.CosignerKeyID, "RECIPIENT" + strings.Repeat("0", 47) + "9"} {
		if !strings.Contains(details, want) {
			t.Errorf("details lack %q:\n%s", want, details)
		}
	}
}

// Codex's reproduction: an imported template names its list beneficiaries. An
// account with a list must never be described as able to pay anyone.
func TestRestrictedAccountsNeverReadAsUnrestricted(t *testing.T) {
	for _, policy := range []string{
		hostmeta.Layer3PolicyFixedAllowlist, hostmeta.Layer3PolicyMerkleAllowlist,
		hostmeta.Layer3PolicyFixedAllowlistCustom, hostmeta.Layer3PolicyMerkleAllowlistCustom,
		// The framework timelock's stored names are gone: each is now a policy
		// this client does not know.
		"timelock", "fixed_allowlist_timelock", "merkle_allowlist_timelock",
		"a_policy_added_later",
	} {
		t.Run(policy, func(t *testing.T) {
			prepared := preparedAccount(policy, boundary.RekeyRefused, false, 0)
			prepared.Parameters = map[string]string{"beneficiaries": "A,B", "unlock_round": "50"}
			m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
			view := m.renderGenerateReview()
			if strings.Contains(view, "any, once unlocked") || strings.Contains(view, "Unlocks at") {
				t.Fatalf("a restricted account reads as unrestricted:\n%s", view)
			}
			// A policy this client does not know may pay anyone, so it is named
			// rather than called restricted.
			want := "restricted"
			if !hostmeta.IsRecipientListPolicy(policy) {
				want = policy
			}
			if !strings.Contains(view, want) || !strings.Contains(view, "see details") {
				t.Fatalf("review does not point to the details:\n%s", view)
			}
			if strings.Contains(view, "Panel lines") {
				t.Fatalf("review scrolls at 80x24:\n%s", view)
			}
			m.viewState = ViewGenerateReviewDetails
			m.height = 400
			if details := m.renderGenerateReviewDetails(); !strings.Contains(details, "beneficiaries") {
				t.Fatalf("details do not show the list:\n%s", details)
			}
		})
	}
}

func TestParameterNamesDoNotInventAList(t *testing.T) {
	row, note := reviewRecipients(&protocol.PreparedHostProfile{Bounds: &protocol.PreparedHostBounds{Layer3Policy: hostmeta.Layer3PolicyCustom}}, "A,B")
	if !strings.Contains(row, "Custom policy") || strings.Contains(row, "inline") || note != "" {
		t.Fatalf("row = %q, note = %q", row, note)
	}
	// The retired timelock policy is an unknown one: named, never "any".
	row, _ = reviewRecipients(&protocol.PreparedHostProfile{Bounds: &protocol.PreparedHostBounds{Layer3Policy: "timelock"}}, "")
	if strings.Contains(row, "any") || !strings.Contains(row, "timelock") {
		t.Fatalf("row = %q", row)
	}
}

// A limits-only account pays anyone, and the review says what still bounds it.
func TestLimitsOnlyReviewSaysAnyRecipient(t *testing.T) {
	for _, cosigner := range []bool{false, true} {
		rekey := boundary.RekeySpendingKey
		if cosigner {
			rekey = boundary.RekeyRefused
		}
		prepared := preparedAccount(hostmeta.Layer3PolicyNone, rekey, cosigner, 0)
		prepared.Parameters = map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny}
		m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
		view := m.renderGenerateReview()
		for _, want := range []string{"Recipients: any; only the transfer kinds and any fee limit apply", "fee limit 10000", "GENERATE"} {
			if !strings.Contains(view, want) {
				t.Errorf("review lacks %q:\n%s", want, view)
			}
		}
		if strings.Contains(view, "once unlocked") || strings.Contains(view, "Unlocks at") || strings.Contains(view, "Panel lines") {
			t.Errorf("limits-only review is wrong or scrolls at 80x24:\n%s", view)
		}
	}
}

func TestCustomPolicyIsLabelledAsCustom(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyCustom, boundary.RekeySpendingKey, false, 0)
	m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
	if view := m.renderGenerateReview(); !strings.Contains(view, "Custom policy") {
		t.Fatalf("review does not label custom code:\n%s", view)
	}
}

// A reference edited after review must not change what is generated, so the
// request carries the resolved values, and the comparison values go with it.
func TestReviewedRequestCarriesTheResolvedValues(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, 2)
	prepared.Parameters[hostmeta.CosignerPublicKeyParameter] = "resolved"
	message := reviewedGenerateMessage(prepared, "cold", "id")
	if message.Parameters[hostmeta.CosignerPublicKeyParameter] != "resolved" || message.Label != "cold" {
		t.Fatalf("parameters = %v", message.Parameters)
	}
	if message.ExpectedFingerprint != prepared.ReviewFingerprint || message.ExpectedBoundaryDigest != prepared.BoundaryDigest {
		t.Fatalf("expected values = %q, %q", message.ExpectedFingerprint, message.ExpectedBoundaryDigest)
	}
	if message.KeyType != prepared.KeyType || message.Type != MsgTypeGenerateKey {
		t.Fatalf("message = %+v", message)
	}
}

// preparingOperation is a preparation the generating screen waits on, and
// preparingReply the daemon's answer to it.
var (
	preparingOperation = pendingOperation{id: "gen-1", view: ViewGenerating}
	preparingReply     = protocol.BaseMessage{Type: protocol.MsgTypePrepareGenerateResult, ID: "gen-1"}
)

// A preparation reply is applied only while the generating screen still
// waits on that preparation. One that arrives after a lock showed the unlock
// screen, or that answers another request, neither takes over the screen nor
// sends generate_key to a signer that would refuse it.
func TestLatePreparationReplyChangesNothing(t *testing.T) {
	bounded := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	unbounded := PrepareGenerateResultMessage{Success: true, KeyType: "aplane.htlc.v1"}
	for name, result := range map[string]PrepareGenerateResultMessage{"bounded": bounded, "unbounded": unbounded} {
		t.Run(name, func(t *testing.T) {
			m := Model{viewState: ViewGenerateParams, connectionState: ConnectionConnected,
				forms: formsState{pendingGenerateParams: map[string]string{"a": "b"}}}
			result.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypePrepareGenerateResult, ID: m.beginOperation(ViewGenerating)}

			locked := updateModel(t, m, SignerStatusMsg{State: "locked"})
			next, cmd := locked.Update(PrepareGenerateResultMsg{Result: result})
			if got := next.(Model); got.viewState != ViewUnlock || got.forms.review != nil {
				t.Fatalf("late reply after a lock: view %v review %v, want the unlock screen kept", got.viewState, got.forms.review != nil)
			}
			if sent := sentRequest(cmd, "gen"); sent != "" {
				t.Fatalf("late reply after a lock sent generate request %q", sent)
			}

			other := result
			other.ID = "gen-other"
			next, cmd = m.Update(PrepareGenerateResultMsg{Result: other})
			if got := next.(Model); got.viewState != ViewGenerating || got.forms.review != nil || sentRequest(cmd, "gen") != "" {
				t.Fatalf("reply for another request: view %v review %v", got.viewState, got.forms.review != nil)
			}
		})
	}
}

func TestNonBoundedRequestSkipsReview(t *testing.T) {
	m := Model{viewState: ViewGenerating, operation: preparingOperation, forms: formsState{pendingGenerateParams: map[string]string{"a": "b"}}}
	next, cmd := m.handlePreparedGeneration(PrepareGenerateResultMessage{BaseMessage: preparingReply, Success: true, KeyType: "aplane.htlc.v1"})
	got := next.(Model)
	if got.viewState != ViewGenerating || got.forms.review != nil || cmd == nil {
		t.Fatalf("view = %v, review = %v", got.viewState, got.forms.review)
	}
}

func TestPreparationFailureReturnsToTheForm(t *testing.T) {
	m := Model{viewState: ViewGenerating, operation: preparingOperation, forms: formsState{genericLSigParams: map[string]string{}}}
	next, _ := m.handlePreparedGeneration(PrepareGenerateResultMessage{BaseMessage: preparingReply, Error: "needs approval"})
	got := next.(Model)
	if got.viewState != ViewGenerateParams || got.forms.generateError != "needs approval" {
		t.Fatalf("view = %v, error = %q", got.viewState, got.forms.generateError)
	}
}

func TestReviewStartsOnCancelAndGeneratesOnlyFromGenerate(t *testing.T) {
	m := Model{viewState: ViewGenerating, operation: preparingOperation}
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	prepared.BaseMessage = preparingReply
	next, _ := m.handlePreparedGeneration(prepared)
	got := next.(Model)
	if got.viewState != ViewGenerateReview || got.forms.reviewFocus != reviewFocusCancel {
		t.Fatalf("view = %v, focus = %d", got.viewState, got.forms.reviewFocus)
	}
	cancelled, _ := got.handleGenerateReviewKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if view := cancelled.(Model); view.viewState == ViewGenerating || view.forms.review != nil {
		t.Fatalf("Enter on Cancel: view = %v", view.viewState)
	}

	got.forms.reviewFocus = reviewFocusGenerate
	generating, cmd := got.handleGenerateReviewKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if view := generating.(Model); view.viewState != ViewGenerating || cmd == nil {
		t.Fatalf("Enter on Generate: view = %v", view.viewState)
	}
}

func reviewedResult(address string, prepared PrepareGenerateResultMessage) (Model, GenerateResultMsg) {
	m := awaitingGeneration(Model{width: 80, height: 23, standalone: true}, "reviewed")
	m.forms.review = &prepared
	m.forms.reviewedRequestID = "reviewed"
	return m, GenerateResultMsg{ID: "reviewed", Success: true, Address: address, KeyType: prepared.KeyType}
}

// awaitingGeneration puts m on the generating screen, waiting on request id.
func awaitingGeneration(m Model, id string) Model {
	m.viewState = ViewGenerating
	m.operation = pendingOperation{id: id, view: ViewGenerating}
	return m
}

func TestReceiptNamesTheSavedAccountAndNeverOverwrites(t *testing.T) {
	t.Chdir(t.TempDir())
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, true, 2)
	m, result := reviewedResult("ADDRESS", prepared)
	m = m.settleGenerateReview(result)
	m.forms.generatedAddress = result.Address
	m = m.saveGeneratedReceipt()
	if m.forms.receiptError != "" {
		t.Fatal(m.forms.receiptError)
	}
	data, err := os.ReadFile(filepath.Base(m.forms.receiptPath))
	if err != nil {
		t.Fatal(err)
	}
	var receipt boundary.Receipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != boundary.ReceiptSchemaV1 || receipt.Address != "ADDRESS" || receipt.KeyType != boundedHostKeyType ||
		receipt.GrammarFingerprint != prepared.ReviewFingerprint || receipt.ShapeFingerprint != prepared.Fingerprint ||
		receipt.BoundaryDigest != prepared.BoundaryDigest || receipt.CosignerKeyID != prepared.CosignerKeyID {
		t.Fatalf("receipt = %+v", receipt)
	}
	info, err := os.Stat(filepath.Base(m.forms.receiptPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("receipt mode = %v", info.Mode().Perm())
	}
	if again := m.saveGeneratedReceipt(); again.forms.receiptError == "" {
		t.Fatal("a second save overwrote the receipt")
	}
}

// Every way a review can fail to produce an account must leave nothing behind
// for a later account to inherit.
func TestReceiptNeverCrossesAccounts(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	for _, test := range []struct {
		name   string
		mutate func(*GenerateResultMsg)
	}{
		{"failed generation", func(r *GenerateResultMsg) { r.Success = false }},
		{"another request", func(r *GenerateResultMsg) { r.ID = "other" }},
		{"another key type", func(r *GenerateResultMsg) { r.KeyType = "native.ed25519" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, result := reviewedResult("ADDRESS", prepared)
			test.mutate(&result)
			m = m.settleGenerateReview(result)
			if m.forms.review != nil || m.forms.reviewedRequestID != "" {
				t.Fatal("the review outlived its generation")
			}
			m.forms.generatedAddress = result.Address
			if _, ok := m.generatedReceipt(); ok {
				t.Fatal("a receipt survived")
			}
		})
	}
}

// Codex's reproduction: a bounded generation fails, the operator backs out and
// generates a native account, and the save must offer nothing.
func TestFailedReviewCannotLabelALaterNativeAccount(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	m, failed := reviewedResult("", prepared)
	failed.Success, failed.Error = false, "signer refused"
	next, _ := m.Update(failed)
	m = next.(Model)
	next, _ = awaitingGeneration(m, "gen-2").Update(GenerateResultMsg{ID: "gen-2", Success: true, Address: "NATIVE", KeyType: "native.ed25519"})
	m = next.(Model)
	if m.forms.generatedAddress != "NATIVE" {
		t.Fatalf("address = %q", m.forms.generatedAddress)
	}
	if _, ok := m.generatedReceipt(); ok {
		t.Fatal("a native account inherited the failed review")
	}
	if footer := m.renderGenerateDisplay(); strings.Contains(footer, "save a resolved receipt") {
		t.Fatalf("the screen offers a receipt:\n%s", footer)
	}
}

// The whole path, through the same entry points the running program uses: the id
// the request goes out with is the one its result must come back with.
func TestReviewedGenerationEarnsAReceipt(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	m := Model{viewState: ViewGenerateReview, forms: formsState{review: &prepared, reviewFocus: reviewFocusGenerate}}
	next, _ := m.handleGenerateReviewKeys(tea.KeyMsg{Type: tea.KeyEnter})
	sent := next.(Model)
	if sent.forms.reviewedRequestID == "" || sent.forms.reviewedRequestID != sent.operation.id {
		t.Fatalf("request id = %q, operation = %q", sent.forms.reviewedRequestID, sent.operation.id)
	}
	done, _ := sent.Update(GenerateResultMsg{ID: sent.operation.id, Success: true, Address: "ADDRESS", KeyType: prepared.KeyType})
	got := done.(Model)
	receipt, ok := got.generatedReceipt()
	if !ok || receipt.Address != "ADDRESS" || receipt.BoundaryDigest != prepared.BoundaryDigest {
		t.Fatalf("receipt = %+v, %v", receipt, ok)
	}
	if got.forms.review != nil {
		t.Fatal("the review outlived its generation")
	}
}

func TestReceiptMustMatchTheAccountOnScreen(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, false, 2)
	m, result := reviewedResult("ADDRESS", prepared)
	m = m.settleGenerateReview(result)
	m.forms.generatedAddress = "OTHER"
	if _, ok := m.generatedReceipt(); ok {
		t.Fatal("a receipt for ADDRESS applied to OTHER")
	}
}

func TestDetailsShowEveryResolvedParameter(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyCustom, boundary.RekeySpendingKey, false, 2)
	prepared.Parameters["unlock_round"] = "50000000"
	prepared.Parameters["author_hash"] = strings.Repeat("ab", 64)
	prepared.Parameters[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("cd", 900)
	m := Model{viewState: ViewGenerateReviewDetails, width: 80, height: 400, forms: formsState{review: &prepared}}
	details := m.renderGenerateReviewDetails()
	for _, want := range []string{"unlock_round", "50000000", "author_hash"} {
		if !strings.Contains(details, want) {
			t.Errorf("details lack %q:\n%s", want, details)
		}
	}
	joined := strings.NewReplacer("\n", "", " ", "", "║", "").Replace(details)
	if !strings.Contains(joined, prepared.Parameters["author_hash"]) {
		t.Errorf("a long value was cut:\n%s", details)
	}
	if strings.Contains(details, "cdcdcdcd") {
		t.Error("an authority key repeats what its Witness Key ID says")
	}
}

// The framework timelock is gone, so the review has no unlock row and no lock to
// warn about. A template's own parameter of that name is a detail like any other.
func TestReviewHasNoUnlockRow(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyCustom, boundary.RekeySpendingKey, false, 0)
	prepared.Parameters["unlock_round"] = "50000000"
	m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
	view := strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReview()), "║", " ")), " ")
	for _, gone := range []string{"Unlocks at", "once unlocked", "round 50000000", "way around the lock"} {
		if strings.Contains(view, gone) {
			t.Errorf("review still says %q:\n%s", gone, view)
		}
	}
	if !strings.Contains(view, "GENERATE") || strings.Contains(view, "Panel lines") {
		t.Fatalf("review scrolls at 80x24:\n%s", view)
	}
	if _, note := reviewRekey(prepared); strings.Contains(note, "lock") {
		t.Fatalf("rekey note = %q", note)
	}
}

// No host rule gates a rekey, so a spending-key rekey is stated as the key alone,
// whatever the account's policy.
func TestRekeySummaryStatesTheSpendingKeyAlone(t *testing.T) {
	for _, policy := range []string{hostmeta.Layer3PolicyCustom, hostmeta.Layer3PolicyFixedAllowlist, hostmeta.Layer3PolicyMerkleAllowlist} {
		prepared := preparedAccount(policy, boundary.RekeySpendingKey, false, 0)
		label, note := reviewRekey(prepared)
		if label != "Spending key alone" || !strings.Contains(note, "out of this boundary") {
			t.Fatalf("%s: spending-key rekey = %q, %q", policy, label, note)
		}
		m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
		if view := m.renderGenerateReview(); !strings.Contains(view, "Spending key alone") || strings.Contains(view, "Panel lines") {
			t.Fatalf("%s review:\n%s", policy, view)
		}
	}
}

// A cosigned account's rekey row says who is asked: both keys for a declared
// rekey, the spending key alone for a listed one. Each still fits at 80x24.
func TestCosignedRekeySummariesFitAt80x24(t *testing.T) {
	targets := []string{fmt.Sprintf("TARGET%052d", 1), fmt.Sprintf("TARGET%052d", 2)}
	for _, test := range []struct {
		name, policy, rekey string
		list                bool
		label, note         string
	}{
		{"cosigned spending key", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, false, "Spending key and cosigner", "both nodes' policies allow"},
		{"cosigned only these", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeyRefused, true, "Only these 2 addresses, spending key alone", "at any time"},
		{"plus cosigned", hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, true, "These 2, spending key alone; others need the cosigner", "needs both online keys"},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared := preparedAccount(test.policy, test.rekey, true, 11)
			if test.list {
				prepared.Host.RekeyList = true
				prepared.Parameters[hostmeta.RekeyListEntriesParameter] = strings.Join(targets, ",")
			}
			label, note := reviewRekey(prepared)
			if label != test.label || !strings.Contains(note, test.note) {
				t.Fatalf("rekey = %q, %q", label, note)
			}
			m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
			view := m.renderGenerateReview()
			if !strings.Contains(view, test.label) || !strings.Contains(view, "GENERATE") || strings.Contains(view, "Panel lines") {
				t.Fatalf("review is wrong or scrolls at 80x24:\n%s", view)
			}
		})
	}
}

// A refused account and an authority this client doesn't know must each say so,
// never read as an ordinary spending-key rekey.
func TestRekeySummaryNamesRefusedAndUnknownAuthorities(t *testing.T) {
	refused := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, false, 2)
	if label, note := reviewRekey(refused); label != "None" || !strings.Contains(note, "No rekey path") {
		t.Fatalf("refused rekey = %q, %q", label, note)
	}
	unknown := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, "admin_key", false, 2)
	if label, note := reviewRekey(unknown); !strings.Contains(label, "Unknown authority admin_key") || strings.Contains(label, "Spending key") || !strings.Contains(note, "cannot describe") {
		t.Fatalf("unknown rekey = %q, %q", label, note)
	}
	// A profile with no setting is not a refused one.
	missing := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, "", false, 2)
	if label, note := reviewRekey(missing); !strings.HasPrefix(label, "Unknown authority") || !strings.Contains(note, "cannot describe") {
		t.Fatalf("missing rekey = %q, %q", label, note)
	}
}

func TestBoundaryPresetScreenFitsAt80x24(t *testing.T) {
	var descriptions []string // the start of each row's description
	for _, preset := range boundaryPresetChoices() {
		descriptions = append(descriptions, preset.Description[:min(20, len(preset.Description))])
	}
	descriptions = append(descriptions, "Rules from a boundary file")
	height, fileRow := -1, -1
	for index := 0; index < boundaryPresetRows(); index++ {
		m := Model{viewState: ViewBoundaryPreset, width: 80, height: 24, standalone: true, connectionState: ConnectionConnected,
			forms: formsState{boundaryKeyType: boundedHostKeyType, boundaryPresetIndex: index}}
		m = sizedForTest(t, m, MinWidth, MinHeight)
		view := stripANSI(assertFitsWindow(t, m))
		for _, want := range []string{"Standard", "Standard Cosigned", "Allowlist", "Guarded Allowlist", "Locked Allowlist", "Corridor", "Custom bounds", "Load boundary file"} {
			if !strings.Contains(view, want) {
				t.Errorf("row %d: preset screen lacks %q:\n%s", index, want, view)
			}
		}
		if strings.Contains(view, "Timelock") || strings.Contains(view, "unlock round") {
			t.Errorf("row %d: preset screen offers a timelock:\n%s", index, view)
		}
		if strings.Contains(view, "Panel lines") {
			t.Errorf("row %d: preset screen scrolls at 80x24:\n%s", index, view)
		}
		// Only the selected row's description is shown, in the box under
		// the list, and nothing moves as the selection does.
		if index == 0 && (!strings.Contains(view, "The spending key alone signs every") || strings.Contains(view, "No bounds on what")) {
			t.Errorf("row 0 shows the wrong description:\n%s", view)
		}
		lines := strings.Split(view, "\n")
		loadRow := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, "Load boundary file") })
		described := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, descriptions[index]) })
		if described <= loadRow+1 {
			t.Errorf("row %d: its description is not in a box under the list:\n%s", index, view)
		}
		if height < 0 {
			height, fileRow = len(lines), loadRow
		} else if len(lines) != height || loadRow != fileRow {
			t.Errorf("row %d: the screen moved: %d lines, list ends on line %d; row 0 had %d and %d:\n%s", index, len(lines), loadRow, height, fileRow, view)
		}
	}
}

func TestPresetAsksOnlyForWhatItLeavesOpen(t *testing.T) {
	falcon1024.RegisterClient()
	useRegistryKeyTypes(t)
	for _, test := range []struct {
		preset int
		want   []string
	}{
		{0, []string{"recipients"}},
		{1, []string{"recipients", boundary.ParameterCosigner}},
		{2, []string{"recipients", boundary.ParameterRekeyTo}},
		{3, []string{"recipients", boundary.ParameterRekeyTo, boundary.ParameterCosigner}},
	} {
		preset := boundary.Presets()[test.preset]
		m := Model{forms: formsState{boundaryKeyType: boundedHostKeyType, boundaryPreset: &preset}}
		spec := m.paramSpecFor(boundedHostKeyType)
		if spec == nil {
			t.Fatal("no form")
		}
		var got []string
		for _, param := range spec.Params {
			got = append(got, param.Name)
			if !param.Required {
				t.Errorf("%s: %s is optional", preset.Name, param.Name)
			}
		}
		if strings.Join(got, ",") != strings.Join(test.want, ",") {
			t.Errorf("%s fields = %v, want %v", preset.Name, got, test.want)
		}
	}
}

func TestPresetSubmissionCarriesItsFixedChoices(t *testing.T) {
	falcon1024.RegisterClient()
	useRegistryKeyTypes(t)
	preset := boundary.Presets()[0]
	m := Model{viewState: ViewGenerateParams, forms: formsState{boundaryKeyType: boundedHostKeyType, boundaryPreset: &preset}}
	m = m.initGenericLSigParamsForKeyType(boundedHostKeyType)
	m.forms.genericLSigParams[boundary.ParameterRecipients] = types.Address{31: 7}.String()
	got, _, errText := m.submitParamModal(boundedHostKeyType, m.paramSpecFor(boundedHostKeyType), ViewGenerating,
		func(string, map[string]string, string) tea.Cmd { return nil })
	if errText != "" {
		t.Fatal(errText)
	}
	for name, value := range preset.Fixed {
		if got.forms.pendingGenerateParams[name] != value {
			t.Errorf("%s = %q, want %q", name, got.forms.pendingGenerateParams[name], value)
		}
	}
}

// Importing a reference from the form must finish the field and keep what the
// operator already typed.
func TestImportedCosignerFillsThePresetField(t *testing.T) {
	falcon1024.RegisterClient()
	useRegistryKeyTypes(t)
	preset := boundary.Presets()[3]
	m := Model{viewState: ViewGenerateParams, forms: formsState{boundaryKeyType: boundedHostKeyType, boundaryPreset: &preset}}
	m = m.initGenericLSigParamsForKeyType(boundedHostKeyType)
	m.forms.genericLSigParams[boundary.ParameterRecipients] = "typed"
	m.cosigner.pendingKeyType = boundedHostKeyType
	m.cosigner.pendingWitnessID = "WITNESS"

	next, _ := m.Update(KeyTypesMsg{KeyTypes: []protocol.KeyTypeInfo{{
		KeyType:        boundedHostKeyType,
		PerKeyContract: true,
		BoundarySchema: boundary.SchemaV1,
		CreationParams: []protocol.TemplateParamInfo{{Name: boundary.ParameterRecipients, Type: "address[]", Required: true}},
	}}})
	got := next.(Model)
	if got.forms.genericLSigParams[boundary.ParameterCosigner] != "WITNESS" {
		t.Fatalf("cosigner = %q", got.forms.genericLSigParams[boundary.ParameterCosigner])
	}
	if got.forms.genericLSigParams[boundary.ParameterRecipients] != "typed" {
		t.Fatalf("recipients = %q", got.forms.genericLSigParams[boundary.ParameterRecipients])
	}
	if got.cosigner.pendingWitnessID != "" {
		t.Fatal("the pending import was not consumed")
	}
}

func TestBoundaryFileBrowserStartsWhereApadminRuns(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	if dirs := fileBrowserDefaultDirs(browseBoundaryFile); len(dirs) != 1 || dirs[0] != directory {
		t.Fatalf("default dirs = %v, want %s", dirs, directory)
	}
}

func TestBoundaryFileFailureStaysOnTheFileRow(t *testing.T) {
	m := Model{viewState: ViewBoundaryPreset, forms: formsState{boundaryFile: filepath.Join(t.TempDir(), "missing.yaml")}}
	m.forms.boundaryPresetIndex = boundaryPresetRows() - 1
	next, _ := m.handleBoundaryPresetKeys(tea.KeyMsg{Type: tea.KeyEnter})
	got := next.(Model)
	if got.viewState != ViewBoundaryPreset || got.forms.generateError == "" {
		t.Fatalf("view = %v, error = %q", got.viewState, got.forms.generateError)
	}
}

// useRegistryKeyTypes makes forms read the local provider, as they do before the
// daemon's list arrives.
func useRegistryKeyTypes(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { setServerKeyTypes(nil) })
	setServerKeyTypes(nil)
}

// A template without a rekey-to list may name a parameter rekey_to. It is shown
// as that template's parameter, never as addresses that can take the account.
func TestDetailsShowAnUnlistedRekeyToAsAParameter(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyCustom, boundary.RekeySpendingKey, false, 0)
	prepared.Parameters[hostmeta.RekeyListEntriesParameter] = "beneficiary-note"
	m := Model{viewState: ViewGenerateReviewDetails, width: 80, height: 400, forms: formsState{review: &prepared}}
	details := m.renderGenerateReviewDetails()
	if strings.Contains(details, "Rekey-to addresses") || !strings.Contains(details, "beneficiary-note") {
		t.Fatalf("details:\n%s", details)
	}
}

// A plain host's review says it has no host rules, who decides what it signs,
// and on Ed25519 that the spending key is classical. Each arrangement fits 80x24.
func TestPlainHostReviewFitsAndStatesWhatDecides(t *testing.T) {
	for _, keyType := range []string{"aplane.falcon1024.v1", "aplane.ed25519.v1"} {
		for _, arrangement := range []struct {
			rekey    string
			list     bool
			cosigned bool
			want     string
		}{
			{boundary.RekeyRefused, false, true, "closes included, needs the cosigner"},
			{boundary.RekeySpendingKey, false, true, "Spending key and cosigner"},
			{boundary.RekeyRefused, true, true, "Only this address, spending key alone"},
			{boundary.RekeySpendingKey, true, true, "others need the cosigner"},
			{boundary.RekeyRefused, false, false, "spending key alone can spend or close everything"},
			{boundary.RekeySpendingKey, false, false, "Spending key alone"},
			{boundary.RekeyRefused, true, false, "Only this address, spending key alone"},
		} {
			t.Run(fmt.Sprintf("%s/%s/cosigned=%v", keyType, arrangement.want, arrangement.cosigned), func(t *testing.T) {
				prepared := PrepareGenerateResultMessage{
					Success:           true,
					KeyType:           keyType,
					Parameters:        map[string]string{},
					Fingerprint:       "1:" + strings.Repeat("c", 64),
					ReviewFingerprint: "1:" + strings.Repeat("d", 64),
					BoundaryDigest:    strings.Repeat("e", 64),
					Host: &protocol.PreparedHostProfile{
						Rekey:            arrangement.rekey,
						RekeyList:        arrangement.list,
						CosignerRequired: arrangement.cosigned,
					},
				}
				if arrangement.list {
					prepared.Parameters[hostmeta.RekeyListEntriesParameter] = fmt.Sprintf("TARGET%052d", 1)
				}
				decides := "spending key alone decides"
				if arrangement.cosigned {
					prepared.CosignerKeyID = strings.Repeat("c3d4", 16)
					prepared.Host.CosignerRequiredOn = hostmeta.CosignerRequiredOn(hostmeta.RekeySetting(arrangement.rekey))
					decides = "cosigner's policy decides"
				}
				m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
				view := m.renderGenerateReview()
				wants := []string{"GENERATE", "Any transaction, no fee limit", decides, arrangement.want}
				if keyType == "aplane.ed25519.v1" {
					wants = append(wants, "classical")
				}
				for _, want := range wants {
					if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(view, "║", " ")), " "), want) {
						t.Errorf("review lacks %q:\n%s", want, view)
					}
				}
				if strings.Contains(view, "fee limit 1") || strings.Contains(view, "Panel lines") {
					t.Errorf("review is wrong or scrolls at 80x24:\n%s", view)
				}
			})
		}
	}
}

// On a post-quantum account the details name a held classical target, ask the
// operator to confirm targets this signer can't classify, and say the list is
// an exit in a mesh and in the backup. A classical account gets the held flag
// only. Statements, never refusals.
func TestReviewDetailsNameClassicalTargetsAndTheProtection(t *testing.T) {
	held := []KeyInfo{
		{Address: "HELDED25519", KeyType: "native.ed25519"},
		{Address: "HELDFALCON", KeyType: "aplane.falcon1024.v1"},
		{Address: "HELDTEMPLATE", KeyType: "aplane.htlc.v1"},
	}
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, true, 1)
	prepared.Host.RekeyList = true
	prepared.Parameters[hostmeta.RekeyListEntriesParameter] = "HELDED25519,HELDFALCON,HELDTEMPLATE,ELSEWHERE"
	m := Model{viewState: ViewGenerateReviewDetails, width: 80, height: 400, forms: formsState{review: &prepared}, keylist: keyListState{keys: held}}
	details := strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReviewDetails()), "║", " ")), " ")
	for _, want := range []string{
		"HELDED25519 held by this signer: a compromise of this signer can take the account through it; a classical key, so the account would be classical after a handover",
		"HELDFALCON held by this signer: a compromise of this signer can take the account through it HELDTEMPLATE",
		"HELDTEMPLATE held by this signer: a compromise of this signer can take the account through it; confirm it is a post-quantum key",
		"ELSEWHERE not held by this signer: confirm it is a post-quantum key",
		"in a mesh, each is an exit",
		"The list is in the key's backup",
		"Rekey protection: Independent of the online keys: rekeys go only to the listed addresses.",
	} {
		if !strings.Contains(details, want) {
			t.Errorf("details lack %q:\n%s", want, details)
		}
	}

	classical := prepared
	classical.KeyType = "aplane.ed25519.v1"
	classical.Host = &protocol.PreparedHostProfile{
		Rekey:              boundary.RekeySpendingKey,
		RekeyList:          true,
		CosignerRequired:   true,
		CosignerRequiredOn: []string{hostmeta.PathSpend, hostmeta.PathSpendingRekey},
	}
	m.forms.review = &classical
	details = strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReviewDetails()), "║", " ")), " ")
	if strings.Contains(details, "confirm it is a post-quantum key") || strings.Contains(details, "a classical key, so") {
		t.Errorf("a classical account's targets are judged as post-quantum ones:\n%s", details)
	}
	if !strings.Contains(details, "As strong as its two online keys") {
		t.Errorf("plus cosigned does not say it is as strong as its two online keys:\n%s", details)
	}

	// An expert template's base isn't in the inventory, and bounded2 admits an
	// Ed25519 base, so the review makes no post-quantum claim about its targets.
	template := prepared
	template.KeyType = "example.bounded-ed25519.v1"
	template.Host = &protocol.PreparedHostProfile{Rekey: boundary.RekeyRefused, RekeyList: true, Bounds: &protocol.PreparedHostBounds{Layer3Policy: hostmeta.Layer3PolicyFixedAllowlist}}
	m.forms.review = &template
	details = strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReviewDetails()), "║", " ")), " ")
	if strings.Contains(details, "confirm it is a post-quantum key") || strings.Contains(details, "a classical key, so") {
		t.Errorf("an unknown base's targets are judged as a post-quantum account's:\n%s", details)
	}
	if !strings.Contains(details, "can't tell whether this key type's spending key is post-quantum") {
		t.Errorf("an unknown base is not named as unknown:\n%s", details)
	}
}

func TestReviewRekeyProtectionNamesEachKind(t *testing.T) {
	for _, test := range []struct {
		rekey            string
		listed, cosigned bool
		want             string
	}{
		{boundary.RekeyRefused, false, false, "no key can rekey it"},
		{boundary.RekeyRefused, true, false, "rekeys go only to the listed addresses"},
		{boundary.RekeySpendingKey, true, true, "two online keys"},
		{boundary.RekeySpendingKey, false, true, "two online keys"},
		{boundary.RekeySpendingKey, false, false, "it alone can rekey it anywhere"},
		{"some_future_setting", false, false, "claims no protection"},
		{"some_future_setting", true, true, "claims no protection"},
	} {
		prepared := preparedAccount(hostmeta.Layer3PolicyNone, test.rekey, test.cosigned, 0)
		prepared.Host.RekeyList = test.listed
		if got := reviewRekeyProtection(prepared); !strings.Contains(got, test.want) {
			t.Errorf("%s listed=%v cosigned=%v: %q, want %q", test.rekey, test.listed, test.cosigned, got, test.want)
		}
	}
}

// An Ed25519 account's review says the spending key is classical with bounds
// too.
func TestBoundedReviewNamesTheClassicalKey(t *testing.T) {
	review := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, true, 1)
	review.KeyType = "aplane.ed25519.v1"
	m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &review}}
	view := strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReview()), "║", " ")), " ")
	if !strings.Contains(view, "spending key is classical") || !strings.Contains(view, "GENERATE") {
		t.Errorf("review lacks the classical-key note or scrolls:\n%s", view)
	}
}

// An Ed25519 cosigner is classical, and the review says so, on a Falcon
// account and beside a classical spending key alike; a Falcon-1024 cosigner
// gets no note. Each review still fits the window.
func TestReviewNamesAClassicalCosigner(t *testing.T) {
	for _, tc := range []struct {
		keyType, cosigner string
		classical         bool
	}{
		{"aplane.falcon1024.v1", witness.Ed25519V1, true},
		{"aplane.ed25519.v1", witness.Ed25519V1, true},
		{"aplane.falcon1024.v1", witness.Falcon1024V1, false},
	} {
		review := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, true, 1)
		review.KeyType = tc.keyType
		review.Host.CosignerKeyType = tc.cosigner
		m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &review}}
		view := strings.Join(strings.Fields(strings.ReplaceAll(stripANSI(m.renderGenerateReview()), "║", " ")), " ")
		want := "The cosigner is classical."
		if tc.keyType == "aplane.ed25519.v1" {
			want = "Both keys are classical."
		}
		if strings.Contains(view, want) != tc.classical || !strings.Contains(view, "GENERATE") {
			t.Errorf("%s with a %s cosigner: note %q %t, want %t, or the review scrolls:\n%s",
				tc.keyType, tc.cosigner, want, strings.Contains(view, want), tc.classical, view)
		}
	}
}

// An expert template on the Ed25519 base gets the classical-key note too: the
// signer names the template's base, which its key type does not.
func TestTemplateReviewNamesAClassicalBase(t *testing.T) {
	for base, classical := range map[string]bool{"aplane.ed25519.v1": true, "aplane.falcon1024.v1": false, "": false} {
		prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, false, 1)
		prepared.KeyType = "example.ed25519-allowlist.v1"
		prepared.BaseKeyType = base
		m := Model{viewState: ViewGenerateReview, width: 80, height: 24, forms: formsState{review: &prepared}}
		view := stripANSI(m.renderGenerateReview())
		text := strings.Join(strings.Fields(strings.ReplaceAll(view, "║", "")), " ")
		if got := strings.Contains(text, "The spending key is classical."); got != classical {
			t.Fatalf("base %q: classical note shown = %v, want %v:\n%s", base, got, classical, view)
		}
	}
}

// Rekey-only cosigned reviews state that spends use the spending key alone,
// show "Rekeys only" on the Cosigner row and Details view, render the signer's
// no-recipient-list warnings cleanly at 80x24 (alone and combined with other
// warnings), never claim spend cosigning, and fit at 80x24 across the full
// matrix of spending keys, cosigner key types, bounds policies, rekey modes,
// and warnings.
func TestRekeyOnlyReviewsAndWarningsFitAt80x24(t *testing.T) {
	// Exact warning text produced by lsig/plainhost.Provider.CreationWarnings.
	plainWarn := "Spends have no bounds or cosigner. On a plain host, the spending key alone can make any payment, asset transfer, app call, or close-out; the cosigner guards only rekeys."
	limitsWarn := "Spends can pay anyone without a cosigner. This account has no recipient list, so the spending key alone can send its allowed transfer kinds to any address; the cosigner guards only rekeys."
	feeWarn := feeLimitWarning(0, "spend (at least 2000), spending_rekey (at least 3060)")
	heldWarn := cosignerHeldWarning(testAddress(9))

	for _, tc := range []struct {
		name      string
		prepared  PrepareGenerateResultMessage
		wants     []string
		forbids   []string
		wantScope string
		warnings  []string
	}{
		{
			name: "plain1 rekey_only with warning",
			prepared: PrepareGenerateResultMessage{
				Success:           true,
				KeyType:           "aplane.falcon1024.v1",
				Parameters:        map[string]string{},
				Fingerprint:       "1:" + strings.Repeat("c", 64),
				ReviewFingerprint: "1:" + strings.Repeat("d", 64),
				BoundaryDigest:    strings.Repeat("e", 64),
				CosignerKeyID:     strings.Repeat("c3d4", 16),
				Host: &protocol.PreparedHostProfile{
					Rekey:              boundary.RekeySpendingKey,
					CosignerRequired:   true,
					CosignerRequiredOn: []string{hostmeta.PathSpendingRekey},
				},
			},
			wants:     []string{"spending key alone decides", "Rekeys only,", "Spends use the spending key alone; rekeying out needs both keys.", "Warning: Spends have no bounds or cosigner. See details."},
			forbids:   []string{"cosigner's policy decides", "Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends use the spending key alone; rekeys require the cosigner.",
			warnings:  []string{plainWarn},
		},
		{
			name: "plain1 rekey_only combined with cosigner-held warning",
			prepared: PrepareGenerateResultMessage{
				Success:           true,
				KeyType:           "aplane.ed25519.v1",
				Parameters:        map[string]string{},
				Fingerprint:       "1:" + strings.Repeat("c", 64),
				ReviewFingerprint: "1:" + strings.Repeat("d", 64),
				BoundaryDigest:    strings.Repeat("e", 64),
				CosignerKeyID:     strings.Repeat("c3d4", 16),
				Host: &protocol.PreparedHostProfile{
					Rekey:              boundary.RekeySpendingKey,
					CosignerRequired:   true,
					CosignerKeyType:    witness.Ed25519V1,
					CosignerRequiredOn: []string{hostmeta.PathSpendingRekey},
				},
			},
			wants:     []string{"spending key alone decides", "Rekeys only,", "Warning: 2 things to read before generating. See details."},
			forbids:   []string{"cosigner's policy decides", "Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends use the spending key alone; rekeys require the cosigner.",
			warnings:  []string{plainWarn, heldWarn},
		},
		{
			name: "bounded2 limits-only rekey_only with warning",
			prepared: func() PrepareGenerateResultMessage {
				p := preparedAccount(hostmeta.Layer3PolicyNone, boundary.RekeySpendingKey, true, 0)
				p.Parameters = map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny}
				p.Host.CosignerRequiredOn = []string{hostmeta.PathSpendingRekey}
				return p
			}(),
			wants:     []string{"Recipients: any; only the transfer kinds and any fee limit apply", "Rekeys only,", "Warning: Spends can pay anyone without a cosigner. See details."},
			forbids:   []string{"Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends use the spending key alone; rekeys require the cosigner.",
			warnings:  []string{limitsWarn},
		},
		{
			name: "bounded2 limits-only rekey_only combined with fee warning",
			prepared: func() PrepareGenerateResultMessage {
				p := preparedAccount(hostmeta.Layer3PolicyNone, boundary.RekeySpendingKey, true, 0)
				p.Parameters = map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny}
				p.Host.Bounds.MaxFee = new(uint64(0))
				p.Host.CosignerRequiredOn = []string{hostmeta.PathSpendingRekey}
				return p
			}(),
			wants:     []string{"Rekeys only,", "Warning: 2 things to read before generating. See details."},
			forbids:   []string{"Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends use the spending key alone; rekeys require the cosigner.",
			warnings:  []string{limitsWarn, feeWarn},
		},
		{
			name: "Guarded Allowlist has no warning row",
			prepared: func() PrepareGenerateResultMessage {
				p := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeySpendingKey, true, 2)
				p.Host.CosignerRequiredOn = []string{hostmeta.PathSpendingRekey}
				return p
			}(),
			wants:     []string{"Rekeys only,", "Spends use the spending key alone; rekeying out needs both keys.", "GENERATE"},
			forbids:   []string{"Warning:", "Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends use the spending key alone; rekeys require the cosigner.",
		},
		{
			name: "plus_cosigned rekey_only",
			prepared: func() PrepareGenerateResultMessage {
				p := preparedAccount(hostmeta.Layer3PolicyMerkleAllowlist, boundary.RekeySpendingKey, true, 11)
				p.Host.RekeyList = true
				p.Host.CosignerRequiredOn = []string{hostmeta.PathSpendingRekey}
				p.Parameters[hostmeta.RekeyListEntriesParameter] = testAddress(1) + "," + testAddress(2)
				return p
			}(),
			wants:     []string{"Rekeys only,", "These 2, spending key alone; others need the cosigner", "Spends and listed rekeys use the spending key alone; others need both."},
			forbids:   []string{"Warning:", "Required,"},
			wantScope: "Cosigner scope: Rekeys only: spends and listed rekeys use the spending key alone; other rekeys require the cosigner.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prepared := tc.prepared
			prepared.Warnings = tc.warnings
			base := Model{viewState: ViewGenerateReview, standalone: true, connectionState: ConnectionConnected, forms: formsState{review: &prepared}}
			m := sizedForTest(t, base, MinWidth, MinHeight)
			view := stripANSI(assertFitsWindow(t, m))
			if strings.Contains(view, "Panel lines") {
				t.Fatalf("review scrolls at 80x24:\n%s", view)
			}
			flat := flatReview(view)
			for _, want := range tc.wants {
				if !strings.Contains(flat, want) {
					t.Errorf("review lacks %q:\n%s", want, view)
				}
			}
			for _, forbid := range tc.forbids {
				if strings.Contains(flat, forbid) {
					t.Errorf("review should not contain %q:\n%s", forbid, view)
				}
			}
			m.viewState = ViewGenerateReviewDetails
			m.height = 400
			details := flatReview(m.renderGenerateReviewDetails())
			if !strings.Contains(details, tc.wantScope) {
				t.Errorf("details lack %q:\n%s", tc.wantScope, details)
			}
			for _, w := range tc.warnings {
				if !strings.Contains(details, w) {
					t.Errorf("details lack warning %q:\n%s", w, details)
				}
			}
		})
	}

	// Exhaustive 80x24 fit matrix across spending key type, cosigner key type,
	// bounds policy, rekey mode, and warnings (0, 1, 2).
	t.Run("matrix fits at 80x24 without scrolling", func(t *testing.T) {
		policies := []struct {
			name   string
			policy string
			plain  bool
		}{
			{"inline", hostmeta.Layer3PolicyFixedAllowlist, false},
			{"merkle", hostmeta.Layer3PolicyMerkleAllowlist, false},
			{"limits", hostmeta.Layer3PolicyNone, false},
			{"plain1", "", true},
		}
		warningSets := []struct {
			name     string
			warnings []string
		}{
			{"none", nil},
			{"one", []string{limitsWarn}},
			{"two", []string{limitsWarn, heldWarn}},
		}
		for _, keyType := range []string{"aplane.falcon1024.v1", "aplane.ed25519.v1"} {
			for _, cosignerType := range []string{witness.Falcon1024V1, witness.Ed25519V1} {
				for _, pol := range policies {
					for _, listed := range []bool{false, true} {
						for _, ws := range warningSets {
							p := preparedAccount(pol.policy, boundary.RekeySpendingKey, true, 11)
							p.KeyType = keyType
							p.Host.CosignerKeyType = cosignerType
							p.Host.CosignerRequiredOn = []string{hostmeta.PathSpendingRekey}
							p.Host.RekeyList = listed
							if listed {
								p.Parameters[hostmeta.RekeyListEntriesParameter] = testAddress(1) + "," + testAddress(2)
							}
							if pol.plain {
								p.Host.Bounds = nil
								p.Parameters = map[string]string{}
								if listed {
									p.Parameters[hostmeta.RekeyListEntriesParameter] = testAddress(1) + "," + testAddress(2)
								}
							} else if pol.policy == hostmeta.Layer3PolicyNone {
								p.Parameters[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
								delete(p.Parameters, boundary.ParameterRecipients)
							}
							p.Warnings = ws.warnings
							base := Model{viewState: ViewGenerateReview, standalone: true, connectionState: ConnectionConnected, forms: formsState{review: &p}}
							m := sizedForTest(t, base, MinWidth, MinHeight)
							view := stripANSI(assertFitsWindow(t, m))
							tall := sizedForTest(t, base, MinWidth, 400)
							need := strings.Count(strings.TrimRight(stripANSI(tall.renderViewContent()), "\n"), "\n") + 1
							if strings.Contains(view, "Panel lines") || need > m.windowBodyHeight() {
								t.Fatalf("%s/%s/%s/listed=%v/warn=%s needs %d rows (have %d):\n%s",
									keyType, cosignerType, pol.name, listed, ws.name, need, m.windowBodyHeight(), view)
							}
							flat := flatReview(view)
							for _, button := range []string{"CANCEL", "DETAILS", "GENERATE"} {
								if !strings.Contains(flat, button) {
									t.Fatalf("%s/%s/%s/listed=%v/warn=%s missing %s:\n%s",
										keyType, cosignerType, pol.name, listed, ws.name, button, view)
								}
							}
						}
					}
				}
			}
		}
	})
}

// The review counts the list in the parameter the node names as the enforced
// one, and the details show a parameter called recipients as any other.
func TestReviewShowsTheEnforcedList(t *testing.T) {
	prepared := preparedAccount(hostmeta.Layer3PolicyFixedAllowlist, boundary.RekeyRefused, false, 3)
	decoy := prepared.Parameters[boundary.ParameterRecipients]
	prepared.Parameters["payees"], prepared.Host.Bounds.RecipientsParameter = "PAYEE", "payees"
	_, digest := boundary.RecipientList("PAYEE")
	m := Model{viewState: ViewGenerateReview, width: 80, height: 23, standalone: true, forms: formsState{review: &prepared}}
	if view := stripANSI(m.renderGenerateReview()); !strings.Contains(flatReview(view), "Recipients: 1, inline, list "+digest[:12]) {
		t.Fatalf("the review counts another list:\n%s", view)
	}
	m.viewState, m.height = ViewGenerateReviewDetails, 400
	details := stripANSI(m.renderGenerateReviewDetails())
	if !strings.Contains(details, "Recipients, parameter payees (1):") || !strings.Contains(details, "recipients:") || !strings.Contains(strings.Join(strings.Fields(strings.NewReplacer("║", "").Replace(details)), ""), strings.Split(decoy, ",")[2]) || strings.Contains(details, "payees:") {
		t.Fatalf("details:\n%s", details)
	}
	prepared.Host.Bounds.RecipientsParameter = ""
	m.viewState, m.height = ViewGenerateReview, 23
	if view := flatReview(stripANSI(m.renderGenerateReview())); !strings.Contains(view, "Recipients: restricted, inline; list unknown, see details") {
		t.Fatalf("an unnamed list:\n%s", view)
	}
}
