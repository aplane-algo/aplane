// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/keyinput"

	tea "github.com/charmbracelet/bubbletea"
)

// saveTEALToFile saves public TEAL source in the selected export directory,
// defaulting to the working directory.
func saveTEALToFile(dataDir, address, teal string) (string, error) {
	decoded, err := types.DecodeAddress(strings.ToUpper(strings.TrimSpace(address)))
	if err != nil {
		return "", fmt.Errorf("invalid account address for TEAL filename: %w", err)
	}
	address = decoded.String()
	filesDir := dataDir
	if filesDir == "" {
		filesDir = "."
	}
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create files directory: %w", err)
	}

	filePath := filepath.Join(filesDir, address+".teal")
	if err := fsutil.WriteFileDurable(filePath, []byte(teal)); err != nil {
		return "", fmt.Errorf("failed to write file: %w", err)
	}

	return filePath, nil
}

// handleKeyListKeys handles keyboard input on key list screen
func (m Model) handleKeyListKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// Handle filter mode input
	if m.keylist.filterActive {
		switch msg.String() {
		case "esc":
			// Clear filter and exit filter mode
			m.keylist.filterInput = ""
			m.keylist.filterActive = false
			m.resetKeyListSelection()
		case "enter":
			// Keep filter, exit filter mode
			m.keylist.filterActive = false
			m.resetKeyListSelection()
		case "backspace":
			if m.keylist.filterInput != "" {
				m.keylist.filterInput = trimLastRune(m.keylist.filterInput)
				m.resetKeyListSelection()
			}
		default:
			if text, ok := keyinput.Text(msg); ok {
				m.keylist.filterInput += text
				m.resetKeyListSelection()
			}
		}
		return m, nil
	}

	switch msg.String() {
	case "q":
		m.quitting = true
		return m, tea.Quit

	case "esc":
		// Clear filter if active, otherwise do nothing (only q quits)
		if m.keylist.filterInput != "" {
			m.keylist.filterInput = ""
			m.resetKeyListSelection()
		}
		return m, nil

	case "/":
		// Activate filter mode
		m.keylist.filterActive = true
		return m, nil

	}

	// Get filtered keys for navigation and operations
	displayKeys := m.filteredKeys()

	switch msg.String() {
	case "up", "k":
		if m.keylist.selectedKey > 0 {
			m.keylist.selectedKey--
			m.keylist.scrollOffset = m.keyListScrollOffset(len(displayKeys))
		}

	case "down", "j":
		if m.keylist.selectedKey < len(displayKeys)-1 {
			m.keylist.selectedKey++
			m.keylist.scrollOffset = m.keyListScrollOffset(len(displayKeys))
		}

	case "g":
		// Generate new key
		m.forms.generateFocus = 0 // Start on key type selection
		m.forms.generateKeyType = 0
		m.forms.generateError = ""
		m.forms.generateLabel = ""
		m.forms.generateLabelFocused = false
		m.forms.generateParamScrollOffset = 0 // Reset scroll
		m.viewState = ViewGenerateForm
		return m, tea.Batch(
			m.sendListKeyTypesCmd(),
			m.sendListCosignerReferencesCmd(),
			m.sendListLibraryTemplatesCmd(),
		)

	case "i":
		// Import key
		m.forms.importFocus = keyImportFocusType
		m.forms.importLabel = ""
		m.forms.importKeyType = 0
		m.clearImportMnemonic()
		m.forms.importError = ""
		m.viewState = ViewImportForm

	case "b", "B":
		return m.openBackups()

	case "p", "P":
		return m.openPolicies()

	case "l":
		return m.openManualLockConfirm()

	case "e", "E":
		return m.openCosignerReferenceManager()

	case "c", "C":
		return m.openEnrolledClients()

	case "a":
		return m.openChanges()

	case "v":
		return m.openInspectPick()

	case "s", "S":
		// Open settings panel
		m.admin.selectedRow = 0
		m.admin.editingRow = -1
		m.admin.editValue = ""
		m.viewState = ViewAdminPanel
		return m, tea.Batch(m.sendGetAdminSettingsCmd(), adminRefreshTickCmd())

	case "enter":
		// Show key details
		if len(displayKeys) > 0 && m.keylist.selectedKey < len(displayKeys) {
			m.details.requestID = newRequestID("details")
			return m, m.sendGetKeyDetailsCmd(displayKeys[m.keylist.selectedKey].Address, m.details.requestID)
		}
	}

	return m, nil
}

func (m *Model) resetKeyListSelection() {
	m.keylist.selectedKey = 0
	m.keylist.scrollOffset = 0
}

func (m Model) openBackupConfirm() (tea.Model, tea.Cmd) {
	m.clearBackupPassphrases()
	m.backup.confirmError = ""
	m.backup.confirmFocus = 0
	m.viewState = ViewBackupConfirm
	return m, nil
}

// handleKeyDetailsKeys handles keyboard input on key details screen
func (m Model) handleKeyDetailsKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "m":
		return m.openMnemonicExport()
	case "o":
		return m.openSourceTokens()
	case "p":
		return m.openKeyPolicyEdit()
	case "esc", "enter", " ", "q":
		m.viewState = ViewKeyList
		m.details.scrollOffset = 0 // Reset scroll on close
		m.details.status = ""
		m.clearSourceTokens()
		if m.details.fromInspection {
			return m.returnToInspection()
		}
		return m, nil

	case "s":
		// Save TEAL to file (only if TEAL is available)
		if m.details.teal != "" {
			savedPath, err := saveTEALToFile(m.dataDir, m.details.address, m.details.teal)
			if err != nil {
				m.details.status = fmt.Sprintf("Save failed: %v", err)
			} else {
				m.details.status = fmt.Sprintf("Saved to %s", savedPath)
			}
		}
		return m, nil

	case "t":
		if m.details.teal != "" {
			m.details.scrollOffset = 0
			m.viewState = ViewTEALFullDisplay
		}
		return m, nil

	case "e":
		return m.openCosignerExportFor(m.details.address, m.details.keyType, ViewKeyDetails)

	case "d":
		// Delete selected key - show confirmation dialog
		m.del.address = m.details.address
		m.del.keyType = m.details.keyType
		m.del.focus = 0 // Default to Cancel (safer)
		m.viewState = ViewDeleteConfirm
		return m, nil

	case "up", "k":
		// Scroll up from the row shown, which a resize may have moved.
		if offset := m.detailsScrollOffset(); offset > 0 {
			m.details.scrollOffset = offset - 1
		} else {
			m.details.scrollOffset = 0
		}
		return m, nil

	case "down", "j":
		// Scroll down - calculate max offset based on content
		maxVisibleLines := m.detailsVisibleLines()
		// Parameters: count the rows drawn, so address lists and wrapped
		// lines scroll correctly.
		itemCount := len(m.detailsParameterRows())
		visibleItems := maxVisibleLines

		maxOffset := itemCount - visibleItems
		if maxOffset < 0 {
			maxOffset = 0
		}
		if m.details.scrollOffset < maxOffset {
			m.details.scrollOffset++
		}
		return m, nil
	}
	return m, nil
}

func (m Model) handleTEALFullDisplayKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.viewState = ViewKeyDetails
		m.details.scrollOffset = 0
		return m, nil
	}
	scrollPager(&m.details.scrollOffset, msg.String(), len(m.tealLines()), m.tealFullDisplayVisibleLines())
	return m, nil
}
