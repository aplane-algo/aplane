// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// pendingAssetChange is a pending asset change of the builder client's,
// whose observed unit is unit.
func pendingAssetChange(id string, assetID uint64, unit string) protocol.ChangeSummaryWire {
	change := pendingChange(id)
	change.Kind, change.Keys = "asset", nil
	change.Asset = &protocol.ChangeAssetWire{Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: assetID, UnitName: unit}
	return change
}

// Two assets claiming one unit read differently in their rows at the
// smallest size: the ID comes first and is never cut, only the unit, which
// a row too narrow for it leaves out.
func TestAssetRowsKeepTheWholeID(t *testing.T) {
	m := changesModel(t,
		pendingAssetChange("chg-1000000000000001", 31566704, "USDC"),
		pendingAssetChange("chg-2000000000000002", 2999999999, "USDC"),
		pendingAssetChange("chg-3000000000000003", 7, "USDC"))
	view := requireFits(t, m, MinWidth, MinHeight)
	for _, want := range []string{"chg-1000000000000001  pending          asset 31566704  ",
		"chg-2000000000000002  pending          asset 2999999999  ", `chg-3000000000000003  pending          asset 7 "USDC"  `} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from:\n%s", want, view)
		}
	}
	m.width = 100
	if wide := m.renderViewContent(); !strings.Contains(stripANSI(wide), `asset 2999999999 "USDC"`) {
		t.Errorf("a wider row leaves out the unit:\n%s", stripANSI(wide))
	}
}

// The pane names an asset change by its asset and the unit the node
// observed, escaped, in its row and its details, at the smallest size; its
// review shows the asset and says what approving it does. Marked with a
// policy change, it is approved after it, whatever the pane's order.
func TestChangesPaneShowsAssetRows(t *testing.T) {
	asset := pendingAssetChange("chg-1000000000000001", 18446744073709551615, "US"+string(rune(0x0430))+"\x1b[2J")
	asset.ContentSHA256 = changeDigest2
	policies := pendingChange("chg-2000000000000002", changeKey)
	m, rec := withRecordingClient(changesModel(t, asset, policies))
	view := requireFits(t, m, MinWidth, MinHeight)
	// An ID wider than the row keeps both its ends, with no room left for
	// the unit; the details show both whole.
	for _, want := range []string{`> [ ] chg-1000000000000001  pending          asset 184...1615  `, "Asset:      18446744073709551615 on testnet",
		`Unit:       "US\u0430\x1b[2J"`} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from:\n%s", want, view)
		}
	}
	if raw := m.renderViewContent(); strings.ContainsRune(raw, 0x0430) || strings.Contains(raw, "\x1b[2J") {
		t.Errorf("the pane draws the issuer's unit raw:\n%s", stripANSI(raw))
	}

	m, _ = pressKeys(t, m, " ", "down", " ", "a")
	if entries := m.changes.approve.entries; len(entries) != 2 || entries[0].id != policies.ID || entries[1].id != asset.ID {
		t.Fatalf("the approval runs %+v, want the policy change first", entries)
	}
	m, cmd := pressKeys(t, m, "y")
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeApproveChange); sent["change_id"] != policies.ID {
		t.Fatalf("first approval = %v", sent)
	}

	single := changesModel(t, asset)
	next, _ := single.openChangeApprove([]protocol.ChangeSummaryWire{asset}, ViewChanges)
	if confirm := requireFits(t, next.(Model), MinWidth, MinHeight); !strings.Contains(confirm, "reads the asset again") {
		t.Fatalf("the confirmation does not say what approving an asset does:\n%s", confirm)
	}

	single, _ = pressKeys(t, single, "enter")
	single, _ = updateForTest(t, single, ChangeReviewMsg{Review: protocol.ChangeReviewMessage{
		BaseMessage: protocol.BaseMessage{ID: single.changes.review.reviewID}, Success: true, Change: asset,
		Asset: &protocol.ChangeAssetReviewWire{Network: "testnet", GenesisHash: asset.Asset.GenesisHash, AssetID: asset.Asset.AssetID,
			ObservedAt:  time.Now(),
			Observation: protocol.ASAObservation{Name: "Tether", UnitName: asset.Asset.UnitName, Total: 1}},
	}})
	if !single.changes.review.ready {
		t.Fatalf("review not ready: %+v", single.changes.review)
	}
	review := stripANSI(sizedForTest(t, single, MinWidth, 200).renderViewContent())
	for _, want := range []string{"asset 18446744073709551615 on testnet", `  name "Tether"`, `  unit "US\u0430\x1b[2J"`,
		"reserve none", "Approve this change? The node reads the asset again"} {
		if !strings.Contains(review, want) {
			t.Errorf("%q missing from the review:\n%s", want, review)
		}
	}
	requireFits(t, single, MinWidth, MinHeight)
}
