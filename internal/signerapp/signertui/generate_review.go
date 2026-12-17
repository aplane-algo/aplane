// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/algorithm"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

const (
	reviewFocusCancel = iota
	reviewFocusDetails
	reviewFocusGenerate
	reviewFocusCount

	reviewBodyWidth = 64
	reviewIDWidth   = 44
)

// handlePreparedGeneration receives what a request would create. A bounded account
// goes to review. Anything else has nothing to review, so it generates from the
// request as entered. A reply that is not for the preparation the progress screen
// still waits on, such as one arriving after a lock showed the unlock screen,
// changes nothing.
func (m Model) handlePreparedGeneration(result PrepareGenerateResultMessage) (tea.Model, tea.Cmd) {
	if !m.takeOperationReply(result.ID) {
		return m, nil
	}
	if !result.Success {
		m.forms.generateError = result.Error
		m.viewState = m.generateErrorView()
		return m, nil
	}
	if result.Host == nil {
		id := m.beginOperation(ViewGenerating)
		return m, m.sendGenerateKeyCmd(result.KeyType, m.forms.pendingGenerateParams, m.forms.generateLabel, id)
	}
	m.forms.review = &result
	m.forms.reviewFocus = reviewFocusCancel
	m.viewState = ViewGenerateReview
	return m, nil
}

func (m Model) generateErrorView() ViewState {
	if m.forms.boundaryFileRequest {
		return ViewBoundaryPreset
	}
	if m.forms.genericLSigParams != nil {
		return ViewGenerateParams
	}
	return ViewGenerateForm
}

func (m Model) handleGenerateReviewKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.forms.review = nil
		m.viewState = m.generateErrorView()
	case "tab", "right", "l":
		m.forms.reviewFocus = (m.forms.reviewFocus + 1) % reviewFocusCount
	case "shift+tab", "left", "h":
		m.forms.reviewFocus = (m.forms.reviewFocus + reviewFocusCount - 1) % reviewFocusCount
	case "d", "D":
		m.viewState = ViewGenerateReviewDetails
	case "enter", " ":
		switch m.forms.reviewFocus {
		case reviewFocusCancel:
			m.forms.review = nil
			m.viewState = m.generateErrorView()
		case reviewFocusDetails:
			m.viewState = ViewGenerateReviewDetails
		case reviewFocusGenerate:
			return m.submitReviewedGeneration()
		}
	}
	return m, nil
}

// submitReviewedGeneration sends the exact resolved values the operator reviewed,
// not the original request, so a reference edited since cannot substitute a
// different authority. The expected values let the signer refuse if anything else
// changed. They are comparisons: the signer repeats every check regardless.
func (m Model) submitReviewedGeneration() (tea.Model, tea.Cmd) {
	review := m.forms.review
	if review == nil {
		m.viewState = m.generateErrorView()
		return m, nil
	}
	id := m.beginOperation(ViewGenerating)
	m.forms.reviewedRequestID = id
	return m, m.sendReviewedGenerateKeyCmd(*review, m.forms.generateLabel, id)
}

func (m Model) handleGenerateReviewDetailsKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q", "enter", "d", "D":
		m.viewState = ViewGenerateReview
	}
	return m, nil
}

func reviewRow(label, value string) string {
	return fmt.Sprintf("%-11s %s\n", label+":", value)
}

func spendEffectLabel(effect string) string {
	if effect == "asset_opt_in" {
		return "asset opt-in"
	}
	return effect
}

func spendEffectsLabel(effects []string) string {
	labels := make([]string, len(effects))
	for i, effect := range effects {
		labels[i] = spendEffectLabel(effect)
	}
	return strings.Join(labels, ", ")
}

// rekeyToList is the account's rekey-to list, under only these or plus
// cosigned. A template without a list may have a parameter of the same name,
// which is not one.
func rekeyToList(review PrepareGenerateResultMessage) []string {
	if review.Host == nil || !review.Host.RekeyList {
		return nil
	}
	value := strings.TrimSpace(review.Parameters[hostmeta.RekeyListEntriesParameter])
	if value == "" {
		return nil
	}
	return strings.Split(value, ",")
}

func recipientList(parameters map[string]string) []string {
	value := strings.TrimSpace(parameters[boundary.ParameterRecipients])
	if value == "" {
		return nil
	}
	return strings.Split(value, ",")
}

// reviewCosignerOnSpend reports whether the prepared host account requires the
// cosigner on spends.
func reviewCosignerOnSpend(profile *protocol.PreparedHostProfile) bool {
	if profile == nil || !profile.CosignerRequired {
		return false
	}
	return slices.Contains(profile.CosignerRequiredOn, hostmeta.PathSpend)
}

// reviewRekey states who can rekey the account and what that means, because the
// escape path is the most consequential choice on the screen.
func reviewRekey(review PrepareGenerateResultMessage) (label, consequence string) {
	setting := hostmeta.RekeySetting(review.Host.Rekey)
	cosigned := review.Host.CosignerRequired
	rekeyOnly := cosigned && !reviewCosignerOnSpend(review.Host)
	plain := review.Host.Bounds == nil
	if review.Host.RekeyList {
		count := len(rekeyToList(review))
		these, them := fmt.Sprintf("these %d addresses", count), "any of them"
		if count == 1 {
			these, them = "this address", "it"
		}
		consequence = "The spending key alone can hand the account to " + them + ", at any time."
		if setting == hostmeta.RekeySpendingKey {
			// Plus cosigned: the listed targets, and any other the cosigner allows.
			short := fmt.Sprintf("These %d", count)
			if count == 1 {
				short = "This one"
			}
			if rekeyOnly {
				return short + ", spending key alone; others need the cosigner",
					"Spends and listed rekeys use the spending key alone; others need both."
			}
			return short + ", spending key alone; others need the cosigner",
				"The spending key alone can hand the account to " + them + ". Any other rekey needs both online keys."
		}
		// On a cosigned account the label's "spending key alone" says the cosigner
		// is not asked; the screen has no room to say it twice.
		return "Only " + these + ", spending key alone", consequence
	}
	switch setting {
	case hostmeta.RekeyRefused:
		if plain && cosigned {
			// A plain host can always close out, with the cosigner.
			return "None", "No rekey path. Every spend, closes included, needs the cosigner."
		}
		if plain {
			return "None", "No rekey path. The spending key alone can spend or close everything."
		}
		return "None", "No rekey path. Losing a required authority cannot be repaired."
	case hostmeta.RekeySpendingKey:
		if rekeyOnly {
			return "Spending key and cosigner", "Spends use the spending key alone; rekeying out needs both keys."
		}
		if cosigned {
			return "Spending key and cosigner", "Together they can rekey out of this boundary, to a target both nodes' policies allow."
		}
		return "Spending key alone", "That key can rekey out of this boundary."
	default:
		return "Unknown authority " + review.Host.Rekey, "This client cannot describe that rekey path."
	}
}

// reviewRecipients describes who the account can pay, decided by its policy and never
// by a parameter's name: a template can call its list anything, or give a parameter
// called recipients to code the framework does not check. Overstating what an account
// can pay is the mistake to avoid, so only the policies with no list say "any". A
// policy this client does not know claims neither: it is named, with the details.
func reviewRecipients(bounds *protocol.PreparedHostBounds, cosignerOnSpend bool, recipients []string) (row, note string) {
	if bounds == nil {
		if cosignerOnSpend {
			return reviewRow("Recipients", "any; the cosigner's policy decides what it signs"), ""
		}
		return reviewRow("Recipients", "any; the spending key alone decides"), ""
	}
	policy := bounds.Layer3Policy
	switch {
	case policy == hostmeta.Layer3PolicyCustom:
		return reviewRow("Policy", "Custom policy, from the template author's code"), ""
	case policy == hostmeta.Layer3PolicyNone:
		return reviewRow("Recipients", "any; only the fee limit and transfer kinds apply"), ""
	case !hostmeta.IsRecipientListPolicy(policy):
		return reviewRow("Policy", fmt.Sprintf("%s, see details", policy)), ""
	}
	encoding := "inline"
	note = "The whole list is public once the program is published."
	if hostmeta.IsMerkleListPolicy(policy) {
		encoding = "Merkle"
		note = "A spend reveals its recipient and proof, so the list is only partly hidden."
	}
	if hostmeta.IsCustomPolicy(policy) {
		encoding += ", custom policy"
	}
	if len(recipients) == 0 {
		return reviewRow("Recipients", fmt.Sprintf("restricted, %s, see details", encoding)), note
	}
	digest := boundary.RecipientListDigest(strings.Join(recipients, ","))
	return reviewRow("Recipients", fmt.Sprintf("%d, %s, list %s", len(recipients), encoding, digest[:12])), note
}

func (m Model) renderGenerateReview() string {
	review := m.forms.review
	if review == nil {
		return m.renderPopup(70, errorStyle.Render("No request to review"))
	}
	profile := review.Host
	var sb strings.Builder
	// The label rides on the title, as every other row is spoken for in the
	// smallest window; the details show it whole.
	title := "Review New Account"
	if label := m.forms.generateLabel; label != "" {
		title += ": " + ellipsizeMiddle(terminalSafe(label), reviewBodyWidth-len(title)-2)
	}
	sb.WriteString(titleStyle.Render(title))
	sb.WriteString("\n\n")
	sb.WriteString(reviewRow("Key type", displayKeyType(review.KeyType)+", fixed once created"))
	sb.WriteString(reviewRow("Transfers", transfersLabel(profile)))
	cosignerOnSpend := reviewCosignerOnSpend(profile)
	row, note := reviewRecipients(profile.Bounds, cosignerOnSpend, recipientList(review.Parameters))
	// An account on a classical base, such as Ed25519, has a classical spending
	// key, with or without bounds; say so where it is chosen.
	// So is an Ed25519 cosigner: a second algorithm beside the spending key's,
	// but no defense against a quantum computer.
	postQuantum, known := reviewSpendingKeyPostQuantum(*review)
	classicalKey := known && !postQuantum
	classicalCosigner := profile.CosignerRequired && witness.IsKeyType(profile.CosignerKeyType) && !witness.PostQuantum(profile.CosignerKeyType)
	switch {
	case classicalKey && classicalCosigner:
		note = strings.TrimSpace(note + " Both keys are classical.")
	case classicalKey:
		note = strings.TrimSpace(note + " The spending key is classical.")
	case classicalCosigner:
		note = strings.TrimSpace(note + " The cosigner is classical.")
	}
	sb.WriteString(row)
	rekey, consequence := reviewRekey(*review)
	sb.WriteString(reviewRow("Rekey", rekey))
	cosigner := "None"
	switch {
	case profile.CosignerRequired && !cosignerOnSpend:
		cosigner = "Rekeys only, " + ellipsizeMiddle(review.CosignerKeyID, reviewIDWidth-13)
	case profile.CosignerRequired:
		cosigner = "Required, " + ellipsizeMiddle(review.CosignerKeyID, reviewIDWidth-10)
	}
	sb.WriteString(reviewRow("Cosigner", cosigner))
	// A warning takes the two blank rows, here and above the buttons, so the
	// longest review still fits the smallest window.
	if len(review.Warnings) == 0 {
		sb.WriteString("\n")
	}
	sb.WriteString(subtitleStyle.Render(wrapText(strings.TrimSpace(note+" "+consequence), reviewBodyWidth)))
	sb.WriteString("\n")
	// The signer's warnings refuse nothing; the reviewer decides. Each takes
	// one line here, its first sentence, and the details have it in full.
	// One row whatever the number: a second row would push the buttons out of
	// the smallest window on the longest review.
	switch len(review.Warnings) {
	case 0:
		sb.WriteString("\n")
	case 1:
		sb.WriteString(warningStyle.Render(reviewWarningLine(review.Warnings[0])))
		sb.WriteString("\n")
	default:
		sb.WriteString(warningStyle.Render(fmt.Sprintf("Warning: %d things to read before generating. See details.", len(review.Warnings))))
		sb.WriteString("\n")
	}

	buttons := []string{"CANCEL", "DETAILS", "GENERATE"}
	rendered := make([]string, len(buttons))
	for i, label := range buttons {
		if i == m.forms.reviewFocus {
			rendered[i] = buttonActiveStyle.Render(label)
		} else {
			rendered[i] = buttonInactiveStyle.Render(label)
		}
	}
	sb.WriteString(lipgloss.JoinHorizontal(lipgloss.Center, rendered[0], "  ", rendered[1], "  ", rendered[2]))
	return m.renderPopup(72, sb.String())
}

// reviewWarningLine is a warning's first sentence on one line, pointing at the
// details for the rest.
func reviewWarningLine(warning string) string {
	const suffix = " See details."
	return "Warning: " + ellipsizeMiddle(terminalSafe(firstSentence(warning)), reviewBodyWidth-len("Warning: ")-len(suffix)) + suffix
}

// firstSentence is a warning's first sentence, which the signer writes to stand
// alone.
func firstSentence(warning string) string {
	if end := strings.Index(warning, ". "); end >= 0 {
		return warning[:end+1]
	}
	return warning
}

// renderGenerateReviewDetails has everything the main review shortens, in full.
// It scrolls, so nothing here is truncated to fit.
func (m Model) renderGenerateReviewDetails() string {
	review := m.forms.review
	if review == nil {
		return m.renderPopup(70, errorStyle.Render("No request to review"))
	}
	var sb strings.Builder
	sb.WriteString(titleStyle.Render("Review Details"))
	sb.WriteString("\n\n")
	// The signer's warnings and the parameter values, which a boundary
	// file or the operator supplied, are escaped before they are wrapped.
	field := func(label, value string) {
		if value == "" {
			return
		}
		sb.WriteString(terminalSafe(label) + ":\n  " + terminalSafeLines(value) + "\n")
	}
	for _, warning := range review.Warnings {
		field("Warning", wrapText(terminalSafe(warning), 64))
	}
	field("Label", m.forms.generateLabel)
	if bounds := review.Host.Bounds; bounds != nil {
		field("Policy", bounds.Layer3Policy)
	}
	field("Rekey protection", wrapText(reviewRekeyProtection(*review), 64))
	field("Cosigner Witness Key ID", review.CosignerKeyID)
	if review.Host.CosignerRequired && !reviewCosignerOnSpend(review.Host) {
		scopeText := "Rekeys only: spends use the spending key alone; rekeys require the cosigner."
		if review.Host.RekeyList {
			scopeText = "Rekeys only: spends and listed rekeys use the spending key alone; other rekeys require the cosigner."
		}
		field("Cosigner scope", wrapText(scopeText, 64))
	}
	if review.BoundaryDigest != "" {
		field("Grammar fingerprint", review.ReviewFingerprint)
		field("Selected-shape fingerprint", review.Fingerprint)
		field("Boundary digest", review.BoundaryDigest)
	} else {
		field("Template fingerprint", review.ReviewFingerprint)
	}
	for _, name := range reviewDetailParameters(*review) {
		field(name, wrapLongValue(terminalSafe(review.Parameters[name])))
	}
	if recipients := recipientList(review.Parameters); len(recipients) > 0 {
		sb.WriteString(fmt.Sprintf("Recipients (%d):\n", len(recipients)))
		for _, recipient := range recipients {
			sb.WriteString("  " + terminalSafe(recipient) + "\n")
		}
	}
	if targets := rekeyToList(*review); len(targets) > 0 {
		postQuantum, known := reviewSpendingKeyPostQuantum(*review)
		sb.WriteString(fmt.Sprintf("Rekey-to addresses (%d):\n", len(targets)))
		for _, target := range targets {
			sb.WriteString("  " + terminalSafe(target) + "\n")
			if note := m.rekeyTargetNote(target, postQuantum && known); note != "" {
				sb.WriteString(indentLines(wrapText(note, 64), "    ") + "\n")
			}
		}
		cosigner := ""
		if review.Host.CosignerRequired {
			cosigner = ", without the cosigner and outside its policy"
		}
		unknown := ""
		if !known {
			unknown = " This client can't tell whether this key type's spending key is post-quantum; " +
				"if it is, list only post-quantum keys, since an address doesn't reveal its key type."
		}
		sb.WriteString(wrapText("Each listed address can take the account over with the spending key alone, "+
			"at any time"+cosigner+"; in a mesh, each is an exit. "+
			"The list is in the key's backup and can't be used without it."+unknown, 68) + "\n")
	}
	return m.renderPopup(72, sb.String())
}

// settleGenerateReview ends the review with the generation result. A receipt comes
// only from the request sent from review and only for the account it created, so
// no other result, before or after, can inherit these values.
func (m Model) settleGenerateReview(result GenerateResultMsg) Model {
	review := m.forms.review
	reviewed := review != nil && m.forms.reviewedRequestID != "" && result.ID == m.forms.reviewedRequestID
	m.forms.review = nil
	m.forms.reviewedRequestID = ""
	m.forms.receipt = nil
	m.forms.receiptPath = ""
	m.forms.receiptError = ""
	if !reviewed || !result.Success || review.BoundaryDigest == "" || result.KeyType != review.KeyType {
		return m
	}
	m.forms.receipt = &boundary.Receipt{
		Address:            result.Address,
		KeyType:            result.KeyType,
		Parameters:         review.Parameters,
		CosignerKeyID:      review.CosignerKeyID,
		GrammarFingerprint: review.ReviewFingerprint,
		ShapeFingerprint:   review.Fingerprint,
		BoundaryDigest:     review.BoundaryDigest,
	}
	return m
}

// reviewDetailParameters is every resolved parameter the details have not already
// shown, sorted so the screen is stable. Custom templates name their own, so this
// lists what is there rather than what is expected. The cosigner key is left out
// because its Witness Key ID above identifies it.
func reviewDetailParameters(review PrepareGenerateResultMessage) []string {
	names := make([]string, 0, len(review.Parameters))
	listed := rekeyToList(review) != nil
	for name := range review.Parameters {
		switch {
		case name == boundary.ParameterRecipients, name == hostmeta.CosignerPublicKeyParameter:
			continue
		case name == hostmeta.RekeyListEntriesParameter && listed:
			// Shown below as the rekey-to list.
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// wrapLongValue breaks a value with no spaces so all of it stays on screen.
func wrapLongValue(value string) string {
	const width = 64
	var sb strings.Builder
	for len(value) > width {
		sb.WriteString(value[:width] + "\n  ")
		value = value[width:]
	}
	sb.WriteString(value)
	return sb.String()
}

// generatedReceipt is the receipt for the account on screen, if it has one.
func (m Model) generatedReceipt() (boundary.Receipt, bool) {
	if m.forms.receipt == nil || m.forms.receipt.Address != m.forms.generatedAddress {
		return boundary.Receipt{}, false
	}
	return *m.forms.receipt, true
}

// saveGeneratedReceipt writes the receipt beside where apadmin runs. It refuses to
// overwrite, so a receipt on disk always names the account it was written for.
func (m Model) saveGeneratedReceipt() Model {
	receipt, ok := m.generatedReceipt()
	if !ok {
		return m
	}
	encoded, err := receipt.Encode()
	if err != nil {
		m.forms.receiptError = err.Error()
		return m
	}
	path, err := filepath.Abs(m.forms.generatedAddress + ".receipt.json")
	if err != nil {
		m.forms.receiptError = err.Error()
		return m
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		m.forms.receiptError = "save receipt: " + err.Error()
		return m
	}
	_, writeErr := file.Write(encoded)
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		m.forms.receiptError = "save receipt: " + writeErr.Error()
		return m
	}
	m.forms.receiptError = ""
	m.forms.receiptPath = path
	return m
}

// rekeyTargetNote flags a listed address this signer holds: a compromise of the
// signer could then take the account through it. On a post-quantum account it
// also says which held targets are classical, and asks the operator to confirm
// the rest: an address alone doesn't reveal its key type.
func (m Model) rekeyTargetNote(address string, postQuantum bool) string {
	for _, key := range m.keylist.keys {
		if key.Address != address {
			continue
		}
		note := "held by this signer: a compromise of this signer can take the account through it"
		if !postQuantum {
			return note
		}
		switch pq, known := keyTypePostQuantum(key.KeyType); {
		case known && !pq:
			note += "; a classical key, so the account would be classical after a handover"
		case !known:
			note += "; confirm it is a post-quantum key"
		}
		return note
	}
	if postQuantum {
		return "not held by this signer: confirm it is a post-quantum key"
	}
	return ""
}

// keyTypePostQuantum classifies a held key's spending authority, where this
// client knows it: the native types and the LogicSig bases, which host every
// overlay and bound.
func keyTypePostQuantum(keyType string) (postQuantum, known bool) {
	if construction, ok := sigconstruction.ForBaseKeyType(keyType); ok {
		return construction.PostQuantum(), true
	}
	switch strings.ToLower(strings.TrimSpace(keyType)) {
	case algorithm.Ed25519KeyType:
		return false, true
	case nativefalcon1024.KeyType:
		return true, true
	}
	return false, false
}

// reviewSpendingKeyPostQuantum reports whether the new account's spending key
// is post-quantum. The signer names the base: a plain host is its own, and an
// expert template may put bounded2 on an Ed25519 base. A signer that names none
// leaves the key type, which tells this client only for a plain host.
func reviewSpendingKeyPostQuantum(review PrepareGenerateResultMessage) (postQuantum, known bool) {
	if review.BaseKeyType != "" {
		return keyTypePostQuantum(review.BaseKeyType)
	}
	return keyTypePostQuantum(review.KeyType)
}

// reviewRekeyProtection says which kind of protection the rekey setting is: only
// a refused rekey and only these bound where authority can go independently of
// the online keys.
func reviewRekeyProtection(review PrepareGenerateResultMessage) string {
	profile := review.Host
	switch setting := hostmeta.RekeySetting(profile.Rekey); {
	case setting != hostmeta.RekeyRefused && setting != hostmeta.RekeySpendingKey:
		return "This client cannot describe that rekey setting, so it claims no protection for it."
	case profile.RekeyList && setting == hostmeta.RekeyRefused:
		return "Independent of the online keys: rekeys go only to the listed addresses."
	case profile.RekeyList:
		return "As strong as its two online keys: together they can rekey it anywhere their policies allow."
	case setting == hostmeta.RekeyRefused:
		return "Independent of the online keys: no key can rekey it."
	case profile.CosignerRequired:
		return "As strong as its two online keys: together they can rekey it anywhere their policies allow."
	default:
		return "As strong as the spending key: it alone can rekey it anywhere."
	}
}

// indentLines indents every line of text.
func indentLines(text, prefix string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}

// transfersLabel names what the account may spend and its fee limit. A plain
// host has neither rule: every transaction that doesn't rekey is a spend.
func transfersLabel(profile *protocol.PreparedHostProfile) string {
	if profile.Bounds == nil {
		return "Any transaction, no fee limit"
	}
	return fmt.Sprintf("%s, fee limit %d", spendEffectsLabel(profile.Bounds.SpendEffects), profile.Bounds.MaxFee)
}
