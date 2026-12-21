// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"

	"github.com/aplane-algo/aplane/internal/keytypefmt"
	"github.com/aplane-algo/aplane/internal/witness"
)

func (m Model) viewFooterText() string {
	if m.fileBrowserOpen() {
		return m.fileBrowserFooterText()
	}
	if isOperationInProgressView(m.viewState) {
		return "q: Quit"
	}
	switch m.viewState {
	case ViewAuth, ViewUnlock:
		return m.passphraseFooterText()
	case ViewKeyList:
		if m.keylist.filterActive {
			return "Enter: Apply | Esc: Clear"
		}
		return m.keyListFooterText()
	case ViewKeyDetails:
		parts := []string{"d=delete"}
		if keytypefmt.IsNative(m.details.keyType) {
			parts = append(parts, "m=recovery phrase")
		}
		if m.isCosignerNode() && witness.IsKeyType(m.details.keyType) {
			parts = append(parts, "e=export cosigner key")
		}
		if len(m.sourceTokens.rows) > 0 {
			parts = append(parts, "o=source tokens")
		}
		if _, ok := m.policySelector(m.details.keyType, m.details.address); ok {
			parts = append(parts, "p=policy")
		}
		if m.details.teal != "" {
			parts = append(parts, "t=TEAL", "s=save")
		}
		parts = append(parts, "esc/q: Back")
		return strings.Join(parts, " | ")
	case ViewMnemonicExport:
		return "Esc: close recovery phrase"
	case ViewSourceTokens:
		if m.sourceTokens.pendingAction != "" {
			return "Esc: Back"
		}
		return "up/down: Source | Enter: Set token | ctrl+r: Remove token | Esc: Back"
	case ViewTEALFullDisplay:
		return pagerFooter(len(m.tealLines()), m.tealFullDisplayVisibleLines())
	case ViewSigningPopup:
		if m.reviewAvailable() {
			// The review fills the window and draws its own keys line.
			return ""
		}
		return "enter/n/r/esc: Reject"
	case ViewClientEnrollmentPopup:
		return "left/right/tab: Focus | enter/space: Submit | y/a: Approve | n/r: Reject | esc: Defer"
	case ViewBackupConfirm:
		return "Tab: Next | Enter: Create backup | Esc: Back"
	case ViewGenerateDisplay:
		if m.forms.generatedWarningsOpen {
			return "w/Esc: Back"
		}
		if len(m.forms.generatedWarnings) > 0 {
			if _, ok := m.generatedReceipt(); ok {
				return "w: Warnings in full | s: Save receipt | Enter/Esc: Back"
			}
			return "w: Warnings in full | Enter/Esc: Back"
		}
		if m.isCosignerNode() && witness.IsKeyType(m.forms.generatedKeyType) {
			return "e: Export setup file | Enter/Esc: Back"
		}
		if _, ok := m.generatedReceipt(); ok {
			return "s: Save receipt | Enter/Esc: Back"
		}
		return "Enter/Esc: Back"
	case ViewBoundaryPreset:
		if m.boundaryFileRowSelected() {
			return "Enter: Load | ctrl+o: Browse | Esc: Back"
		}
		return "Up/Down: Choose | Enter: Select | ctrl+o: Boundary file | Esc: Back"
	case ViewGenerateReview:
		return "Tab: Focus | d: Details | Enter: Select | Esc: Back"
	case ViewGenerateReviewDetails:
		return "Ctrl+PgUp/PgDn: Scroll | Esc: Back"
	case ViewBackupDisplay, ViewImportDisplay:
		return "Enter/Esc: Back"
	case ViewBackups:
		return m.backupsFooterText()
	case ViewBackupDeleteConfirm:
		if m.backups.del.pendingID != "" {
			return ""
		}
		return "left/right/tab: Focus | enter/space: Select | y: Delete | n/esc: Cancel"
	case ViewBackupUndoConfirm, ViewRollbackDelegationConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Undo | n/esc: Cancel"
	case ViewAgentEnrollmentConfirm:
		if m.agentEnrollment.requestID != "" {
			return "esc: Leave (the reply is reported)"
		}
		return "tab: Focus | up/down: Scroll | enter: Select | y: Approve | n/esc: Cancel"
	case ViewBackupExport:
		return m.backupExportFooterText()
	case ViewBackupImport:
		return m.backupImportFooterText()
	case ViewRestorePassphrase:
		if m.restore.previewing {
			return "Previewing backup archive"
		}
		if m.restore.replaceExisting {
			return "Enter: Replace listed credentials | Esc: Back"
		}
		return "Enter: Preview | Esc: Back"
	case ViewRestorePreview:
		return "Space: Toggle | a: Select all | Tab: Restore button | Enter: Restore | Esc: Back"
	case ViewStoreRecovery:
		return "r: Reconcile | x: Roll back restore | b: Backups | l: Lock | q: Quit"
	case ViewRestoreDisplay:
		return "up/down: Select | Enter/Esc: Back"
	case ViewGenerateForm:
		if m.forms.generateLabelFocused {
			return "tab: Key type | enter: Generate | esc: Back"
		}
		return "up/down: Select | tab: Label | enter: Generate | t: Template | esc: Back"
	case ViewGenerateParams:
		return m.parameterModalFooterText(getKeyTypeByIndex(m.forms.generateKeyType), "Generate")
	case ViewCosignerPicker:
		return "up/down: Select | enter: Choose | esc: Back"
	case ViewCosignerImportForm:
		if m.cosigner.importPaste {
			return "Paste: Replace JSON | Tab: Next | Enter: Continue | Esc: Back"
		}
		return "Tab: Next | ctrl+o: Browse | Enter: Review | Esc: Back"
	case ViewCosignerImportReview:
		if len(m.cosigner.reuseAliases) > 0 {
			return "Enter/y: Use existing key | n/Esc: Back"
		}
		return "Enter/y: Enroll | n/Esc: Back"
	case ViewCosignerReferences:
		if _, ok := m.selectedInvalidCosignerReference(); ok {
			return "up/down: Select | enter: Clear | i: Import file | p: Paste JSON | r: Refresh | esc/q: Back"
		}
		return "up/down: Select | enter: Details | i: Import file | p: Paste JSON | r: Refresh | esc/q: Back"
	case ViewCosignerReferenceDetails:
		if _, ok := m.detailsCosignerReference(); !ok {
			return "esc/q: Back"
		}
		return "g: Generate account | d: Remove alias | esc/q: Back"
	case ViewCosignerRemoveConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Remove | n/esc: Cancel"
	case ViewCosignerGenerateType:
		return "up/down: Select | enter: Continue | esc/q: Back"
	case ViewCosignerExportPath:
		return "Tab: Next | ctrl+o: Browse | Enter: Select | Esc: Back"
	case ViewCosignerExportResult:
		return "Enter/Esc: Back"
	case ViewCosignerExportJSON:
		return "Enter: Return to export"
	case ViewImportForm:
		return "up/down: Select key type | tab: Next | enter: Import | esc: Back"
	case ViewImportParams:
		return m.parameterModalFooterText(getImportKeyTypeByIndex(m.forms.importKeyType), "Import")
	case ViewDeleteConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Delete | n/esc: Cancel"
	case ViewEnrolledClients:
		return "up/down: Select | r: Revoke selected | A: Revoke all | esc: Back"
	case ViewRevokeClientConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Revoke | n/esc: Cancel"
	case ViewImportClientKey:
		return "Tab: Next | ctrl+o: Browse | Enter: Continue | Esc: Cancel"
	case ViewLockConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Lock | n/esc: Cancel"
	case ViewDisplaceConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Proceed | n/esc: Cancel"
	case ViewAdminPanel:
		return "p: Policy defaults | k: KeyTypes | l: Lock | esc: Back"
	case ViewAgentChangesConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Switch | n/esc: Cancel"
	case ViewAutoApproveConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Turn on | n/esc: Cancel"
	case ViewChanges:
		return m.changesFooterText()
	case ViewChangeReview:
		return m.changeReviewFooterText()
	case ViewChangeApprove:
		return m.changeApproveFooterText()
	case ViewChangeReject:
		return m.changeRejectFooterText()
	case ViewInspectPick:
		return "up/down: Select | enter: Inspect | r: Refresh | esc/q: Back"
	case ViewInspection:
		return "up/down: Select | enter: Key details | p: Policy | r: Refresh | esc/q: Back"
	case ViewPolicies, ViewPolicyDocument:
		return m.policiesFooterText()
	case ViewPolicyApplyForm, ViewPolicyApplyReview:
		return m.policyApplyFooterText()
	case ViewPolicyEdit:
		return m.policyEditFooterText()
	case ViewPolicyPresetPick, ViewPolicyPresetSource:
		return "up/down: Select | enter: Open in editor | esc/q: Back"
	case ViewPolicyPresetName:
		if m.policies.apply.busy != "" {
			return "Saving..."
		}
		return "enter: Save | esc: Back to the editor"
	case ViewPolicyExportForm:
		if m.policies.export.busy != "" {
			return "esc: Cancel"
		}
		return "enter: Export | ctrl+o: Browse | esc: Cancel"
	case ViewTemplateLibrary:
		return "up/down: Select | enter: Toggle availability | t: Template | r: Refresh | esc: Back"
	case ViewTemplateInstallConfirm:
		return "left/right/tab: Focus | enter/space: Select | y: Confirm | n/esc: Cancel"
	case ViewLibraryTemplateDetails:
		return m.libraryTemplateDetailsFooterText()
	case ViewError:
		return "Esc: Close"
	default:
		return m.keyListFooterText()
	}
}

func (m Model) passphraseFooterText() string {
	switch {
	case m.connectionState == ConnectionDisconnected:
		return "c: Retry | Esc: Quit"
	case m.connectionState == ConnectionConnecting || m.auth.loggingIn:
		return "Esc: Quit"
	default:
		return "Enter: Submit | Tab: Toggle visibility | Esc: Quit"
	}
}

func (m Model) parameterModalFooterText(keyType, verb string) string {
	spec := m.paramSpecFor(keyType)
	if spec == nil {
		return "Esc: Back"
	}
	for _, param := range spec.Params {
		if isMultilineParamType(param.Type) {
			return ""
		}
	}
	return "Tab: Next | </> Switch mode | Enter: " + verb + " | Esc: Back"
}

func (m Model) libraryTemplateDetailsFooterText() string {
	if m.library.detailsContent == "" {
		return "Esc/q close"
	}
	return pagerFooter(len(m.libraryTemplateDetailsLines()), m.libraryTemplateDetailsVisibleLines())
}
