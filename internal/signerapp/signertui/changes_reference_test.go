// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
)

const referenceID = "3MD3SK5FBFMBNDDGYU626MHSKJEIECTVACXLAKZRRIB2SGBSTYZQ"

// pendingReferenceChange is a pending reference change of the builder
// client's, naming the reference name.
func pendingReferenceChange(id, name string) protocol.ChangeSummaryWire {
	change := pendingChange(id)
	change.Kind, change.Keys = "reference", nil
	change.Reference = &protocol.ChangeReferenceWire{Name: name, KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: referenceID}
	return change
}

// The pane names a reference change by its name in its row, and by its
// name, full Witness Key ID and key type in its details, escaped, at the
// smallest size; approving it says what it does. Marked with an asset
// change, it is approved first, whatever the pane's order; an import that
// mints no generation reads as imported.
func TestChangesPaneShowsReferenceRows(t *testing.T) {
	reference := pendingReferenceChange("chg-1000000000000001", "ops\x1b[2J")
	asset := pendingAssetChange("chg-2000000000000002", 777, "WDG")
	asset.ContentSHA256 = changeDigest2
	m, rec := withRecordingClient(changesModel(t, asset, reference))
	m, _ = pressKeys(t, m, "down")
	view := requireFits(t, m, MinWidth, MinHeight)
	// The row cuts a name wider than its cell; the details show it whole.
	for _, want := range []string{`> [ ] chg-1000000000000001  pending          reference ops...  `, `Reference:  ops\x1b[2J`, "Witness ID: " + referenceID,
		"Key type:   aplane.witness-ed25519.v1"} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from:\n%s", want, view)
		}
	}
	if raw := m.renderViewContent(); strings.Contains(raw, "\x1b[2J") {
		t.Errorf("the pane draws the client's name raw:\n%s", stripANSI(raw))
	}

	m, _ = pressKeys(t, m, "up", " ", "down", " ", "a")
	if entries := m.changes.approve.entries; len(entries) != 2 || entries[0].id != reference.ID || entries[1].id != asset.ID {
		t.Fatalf("the approval runs %+v, want the reference first", entries)
	}
	m, cmd := pressKeys(t, m, "y")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeApproveChange); sent["change_id"] != reference.ID {
		t.Fatalf("first approval = %v", sent)
	}
	m, _ = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{Success: true, Change: reference}))
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, reference.ID+"  imported") {
		t.Fatalf("the import's outcome:\n%s", view)
	}

	single := changesModel(t, reference)
	next, _ := single.openChangeApprove([]protocol.ChangeSummaryWire{reference}, ViewChanges)
	if confirm := requireFits(t, next.(Model), MinWidth, MinHeight); !strings.Contains(confirm, "imports the reference under its name") {
		t.Fatalf("the confirmation does not say what approving a reference does:\n%s", confirm)
	}
}

// An import whose outcome the node cannot read stops the run, and says so,
// without opening recovery: the store is as it was.
func TestAnUncertainImportStopsTheRun(t *testing.T) {
	first, second := pendingReferenceChange("chg-1000000000000001", "ops"), pendingChange("chg-2000000000000002", changeKey)
	second.ContentSHA256 = changeDigest2
	m, rec := withRecordingClient(changesModel(t, first, second))
	m, _ = pressKeys(t, m, " ", "down", " ")
	m, _ = confirmApproval(t, m, rec)
	if m.changes.approve.entries[0].id != second.ID {
		t.Fatalf("the approval runs %+v, want the policy change first", m.changes.approve.entries)
	}
	m, cmd := updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1766000000-abcdef12"}))
	sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
	applying := first
	applying.State = "applying"
	m, cmd = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{
		Change: applying, Code: protocol.ResultCodeReferenceImportUncertain, Error: "the import's outcome cannot be read now"}))
	if cmd != nil || !m.changes.approve.ended || m.viewState != ViewChangeApprove {
		t.Fatalf("view %v, run %+v", m.viewState, m.changes.approve)
	}
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "outcome unknown ("+protocol.ResultCodeReferenceImportUncertain+")") {
		t.Fatalf("the uncertain import:\n%s", view)
	}
}
