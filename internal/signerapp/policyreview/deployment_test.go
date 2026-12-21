// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const deploymentTestAgent = "SHA256:uNiVztksCsDhcc0u9e8BrrJXVGDRy6FqM3bSF3UMxPk"

func rowsOf(rows []DeploymentRow) string {
	var lines []string
	for _, row := range rows {
		lines = append(lines, row.Name+"="+row.Value)
	}
	return strings.Join(lines, "\n")
}

func cosignedKey() protocol.DeploymentKeyWire {
	return protocol.DeploymentKeyWire{
		Selector: strings.Repeat("A", 58), Served: true, KeyType: "aplane.falcon1024.v1", BaseKeyType: "aplane.falcon1024.v1", Category: keys.CategoryDSALsig, Label: "treasury",
		Host: &protocol.PreparedHostProfile{
			Rekey: string(hostmeta.RekeyRefused), CosignerRequired: true, CosignerKeyType: "aplane.witness-falcon1024.v1", CosignerRequiredOn: []string{hostmeta.PathSpend},
			Bounds: &protocol.PreparedHostBounds{SpendEffects: []string{"pay", "axfer", "asset_opt_in"}, MaxFee: new(uint64(2000)), Layer3Policy: hostmeta.Layer3PolicyFixedAllowlist},
		},
		Recipients: 3, RecipientsDigest: strings.Repeat("5", 64), CosignerKeyID: strings.Repeat("9", 64),
		ReferenceNames: []string{"vault"}, OwnPolicy: true, PolicySHA256: strings.Repeat("7", 64),
	}
}

// Each key says what its contract enforces, in the words the review of a new
// account uses, and which document governs it. What a key lacks is stated,
// never left out: a key with no contract, no cosigner or no label says so.
func TestDeploymentKeyRows(t *testing.T) {
	with := func(change func(*protocol.DeploymentKeyWire)) protocol.DeploymentKeyWire {
		key := cosignedKey()
		change(&key)
		return key
	}
	const digest = "7777777777777777777777777777777777777777777777777777777777777777"
	const id = "9999999999999999999999999999999999999999999999999999999999999999"
	for _, tc := range []struct {
		name       string
		key        protocol.DeploymentKeyWire
		references string
		want       []string
	}{
		{"cosigned", cosignedKey(), adminproto.ReferencesRead, []string{
			`Label="treasury" (locates only)`, "Key type=aplane.falcon1024.v1",
			"Transfers=pay, axfer, asset opt-in, fee limit 2000", "Recipients=3, inline", "Digest=" + strings.Repeat("5", 64), "Rekey=None",
			"Cosigner=Required, aplane.witness-falcon1024.v1", "Witness ID=" + id, `Library="vault"`, "Own policy=" + digest,
		}},
		{"rekeys only, on the default, in no library entry", with(func(k *protocol.DeploymentKeyWire) {
			k.OwnPolicy, k.Label, k.ReferenceNames, k.Recipients, k.RecipientsDigest = false, "", nil, 0, ""
			k.Host.Rekey, k.Host.CosignerRequiredOn, k.Host.Bounds = string(hostmeta.RekeySpendingKey), []string{hostmeta.PathSpendingRekey}, nil
		}), adminproto.ReferencesRead, []string{
			"Label=none", "Key type=aplane.falcon1024.v1", "Transfers=Any transaction, no fee limit", "Recipients=any; the spending key alone decides",
			"Rekey=Spending key and cosigner", "Cosigner=Rekeys only, aplane.witness-falcon1024.v1", "Witness ID=" + id,
			"Library=no reference here holds this ID", "On default=" + digest,
		}},
		{"two names and more", with(func(k *protocol.DeploymentKeyWire) {
			k.ReferenceNames, k.ReferenceNamesOmitted = []string{"a", "b"}, 5
		}), adminproto.ReferencesRead, []string{`Library=7 names: "a", "b" and 5 more`}},
		{"an unreadable library", cosignedKey(), adminproto.ReferencesUnknown, []string{"Library=unknown: the reference library can't be read"}},
		{"a hidden library", with(func(k *protocol.DeploymentKeyWire) { k.ReferenceNames = nil }), adminproto.ReferencesNotShown, []string{"Library=not shown to this session"}},
		{"no cosigner, a rekey-to list", with(func(k *protocol.DeploymentKeyWire) {
			k.Host.CosignerRequired, k.Host.RekeyList, k.RekeyTargets = false, true, 2
		}), adminproto.ReferencesRead, []string{"Rekey=Only these 2 addresses, spending key alone", "Cosigner=None"}},
		{"a template mismatch", with(func(k *protocol.DeploymentKeyWire) {
			k.TemplateProvenanceStatus = lsigprovider.TemplateProvenanceStatusConflict
		}), adminproto.ReferencesRead, []string{"Key type=aplane.falcon1024.v1 (template mismatch)"}},
		{"a native key", protocol.DeploymentKeyWire{Served: true, KeyType: "native.ed25519", Category: keys.CategoryEd25519, PolicySHA256: digest}, adminproto.ReferencesRead, []string{
			"Label=none", "Key type=native.ed25519", "Program=none; the key alone authorizes any transaction", "On default=" + digest,
		}},
		{"a native post-quantum key", protocol.DeploymentKeyWire{Served: true, KeyType: "native.falcon1024", Category: keys.CategoryNativePQ}, adminproto.ReferencesRead,
			[]string{"Program=none; the key alone authorizes any transaction"}},
		{"recipients listed, one held here", with(func(k *protocol.DeploymentKeyWire) {
			k.Recipients, k.RecipientList = 2, []protocol.DeploymentRecipientWire{{Address: strings.Repeat("B", 58), Label: "hot\x1b[2J"}, {Address: strings.Repeat("C", 58)}}
		}), adminproto.ReferencesRead, []string{
			"Recipients=2, inline\nRecipient=" + strings.Repeat("B", 58) + "\n  label=" + `"hot\x1b[2J"` + "\nRecipient=" + strings.Repeat("C", 58) + "\nDigest=" + strings.Repeat("5", 64)}},
		{"more recipients than listed", with(func(k *protocol.DeploymentKeyWire) {
			k.Recipients, k.RecipientList = 9, []protocol.DeploymentRecipientWire{{Address: strings.Repeat("B", 58)}}
		}), adminproto.ReferencesRead, []string{"Recipient=" + strings.Repeat("B", 58) + "\nRecipient=and 8 more; the digest covers them\nDigest=" + strings.Repeat("5", 64)}},
		{"a list the node can't name", with(func(k *protocol.DeploymentKeyWire) { k.Recipients, k.RecipientsDigest = 0, "" }), adminproto.ReferencesRead,
			[]string{"Recipients=restricted, inline; list unknown, see details\nRekey=None"}},
		{"a generic LogicSig", protocol.DeploymentKeyWire{Served: true, KeyType: "x.htlc.v1", Category: keys.CategoryGenericLsig}, adminproto.ReferencesRead,
			[]string{"Program=no key; its own code decides, see its key details"}},
		{"a plain DSA LogicSig", with(func(k *protocol.DeploymentKeyWire) { k.Host = nil }), adminproto.ReferencesRead,
			[]string{"Program=no host contract; the key alone authorizes any transaction"}},
		{"a template's DSA LogicSig without a contract", with(func(k *protocol.DeploymentKeyWire) { k.Host, k.KeyType = nil, "x.custom.v1" }), adminproto.ReferencesRead,
			[]string{"Program=no host contract; its own code decides, see its key details"}},
		{"a rotating account", protocol.DeploymentKeyWire{Served: true, KeyType: "x.rotating.v1", Category: keys.CategoryRotatingLsig}, adminproto.ReferencesRead,
			[]string{"Program=any transaction that rekeys to another address and closes no ALGO"}},
		{"a witness key", protocol.DeploymentKeyWire{Served: true, KeyType: "w.v1", Category: keys.CategoryWitness, OwnPolicy: true, PolicySHA256: digest}, "",
			[]string{"Label=none", "Key type=w.v1", "Own policy=" + digest}},
		{"a key not served", protocol.DeploymentKeyWire{Selector: "X"}, adminproto.ReferencesRead, []string{"Key=not served by this node"}},
	} {
		got := rowsOf(DeploymentKeyRows(tc.key, tc.references, 0))
		for _, want := range tc.want {
			if !strings.Contains("\n"+got+"\n", "\n"+want+"\n") {
				t.Errorf("%s lacks the row %q:\n%s", tc.name, want, got)
			}
		}
		if whole := strings.Contains(strings.Join(tc.want, "\n"), "Key type=") && strings.Contains(strings.Join(tc.want, "\n"), digest); whole && got != strings.Join(tc.want, "\n") {
			t.Errorf("%s:\n%s\nwant:\n%s", tc.name, got, strings.Join(tc.want, "\n"))
		}
	}
}

// A list of reference names too long for its row shows as many as fit, each
// quoted whole, and counts every other; only a name shown alone is cut, in
// the middle and still quoted.
func TestReferenceNamesAreCutOneByOne(t *testing.T) {
	long := "treasury-" + strings.Repeat("a", 60) + "-mainnet"
	for _, tc := range []struct {
		names   []string
		omitted int
		want    string
	}{
		{[]string{"ops"}, 0, `"ops"`},
		{[]string{"one", "two"}, 0, `2 names: "one", "two"`},
		{[]string{"ops-vault-primary-cosigner-2026-q1-mainnet", "ops-vault-primary-cosigner-2026-q1-testnet"}, 0,
			`2 names: "ops-vault-primary-cosigner-2026-q1-mainnet" and 1 more`},
		{[]string{"ops-vault-primary", "chosen-in-the-middle", "zz-backup-vault-cosigner-2026"}, 4,
			`7 names: "ops-vault-primary", "chosen-in-the-middle" and 5 more`},
		{[]string{long}, 0, termsafe.QuotedField("", long, 66)},
		{[]string{long, "b"}, 8, "10 names: " + termsafe.QuotedField("", long, 66-len("10 names:  and 9 more")) + " and 9 more"},
	} {
		key := cosignedKey()
		key.ReferenceNames, key.ReferenceNamesOmitted = tc.names, tc.omitted
		if got := libraryNames(key, adminproto.ReferencesRead, 66); got != tc.want || len(got) > 66 {
			t.Errorf("%d columns: %s\nwant %s", len(got), got, tc.want)
		}
		if whole := libraryNames(key, adminproto.ReferencesRead, 0); !strings.Contains(whole, `"`+strings.Join(tc.names, `", "`)+`"`) {
			t.Errorf("without a width, %s", whole)
		}
	}
}

// The output has each notice, and speaks of the library as the inspection
// does.
func TestPrintDeploymentSaysWhatItCouldNotTell(t *testing.T) {
	msg := protocol.DeploymentInspectionMessage{Success: true, AgentChangesUnsaved: true, ChangesUnknown: true, PoliciesNotHeld: 2,
		References: adminproto.ReferencesUnknown, Keys: []protocol.DeploymentKeyWire{cosignedKey()}}
	var out strings.Builder
	PrintDeployment(&out, deploymentTestAgent, msg)
	for _, want := range []string{"\nnote: agent_changes is NOT SAVED", "\nnote: The change queue can't be read", "\nnote: The reference library can't be read. Policies for keys not held: 2.\n",
		"Library:    unknown: the reference library can't be read\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
}

// Text someone chose, and any other value the node sends, stays on its own
// line and in ASCII: no label or name can add a row or reorder one.
func TestPrintDeploymentEscapes(t *testing.T) {
	const hostile = "x\nOwn policy: \x1b[2J\u202eevil\u0430"
	key := cosignedKey()
	key.Label, key.ReferenceNames, key.KeyType, key.Selector = hostile, []string{hostile}, hostile, hostile
	key.Host.CosignerKeyType, key.Host.Bounds.Layer3Policy, key.PolicySHA256 = hostile, hostile, hostile
	plain := cosignedKey()
	print := func(key protocol.DeploymentKeyWire, text string) string {
		var out strings.Builder
		PrintDeployment(&out, deploymentTestAgent, protocol.DeploymentInspectionMessage{
			Success: true, NodeRole: "signer", GenerationID: text, AgentChanges: text, AgentLabel: text, DefaultPolicySHA256: text,
			References: adminproto.ReferencesRead, Keys: []protocol.DeploymentKeyWire{key},
		})
		return out.String()
	}
	got := print(key, hostile)
	if lines, want := strings.Count(got, "\n"), strings.Count(print(plain, "x"), "\n"); lines != want {
		t.Fatalf("hostile text made %d lines, want %d:\n%s", lines, want, got)
	}
	if !termsafe.PrintableASCII(strings.ReplaceAll(got, "\n", "")) {
		t.Fatalf("the inspection is not ASCII: %q", got)
	}
	for _, row := range DeploymentKeyRows(key, adminproto.ReferencesRead, 40) {
		if row.Name == "Label" && len(row.Value) > 40 {
			t.Fatalf("the label is not cut to its width: %q", row.Value)
		}
	}
	if line := DeploymentAgentLine(protocol.DeploymentAgentWire{Label: strings.Repeat(hostile, 3)}, false); !termsafe.PrintableASCII(line) || len(line) > DeploymentWidth-6 {
		t.Fatalf("agent line = %q", line)
	}
}

// The header names the agent, the node and what else its default policy
// governs; the notices say what the inspection could not tell. Each line
// fits the smallest terminal with the longest values.
func TestDeploymentHeaderAndNotices(t *testing.T) {
	msg := protocol.DeploymentInspectionMessage{
		Success: true, NodeRole: "cosigner", GenerationID: "gen-1766102400-ab12cd34", AgentChanges: "review", DefaultPolicySHA256: strings.Repeat("b", 64),
		AgentEnrolled: true, AgentLabel: "build-bot", OpenChanges: 3, Selected: 2, OtherKeys: 5, OtherKeysOnDefault: 4,
	}
	want := "Agent " + deploymentTestAgent + `  "build-bot"
Cosigner, gen-1766102400-ab12cd34; agent_changes review; open changes 3
Node default  ` + strings.Repeat("b", 64) + `
Enrolled; its recorded keys 2; others here 5, 4 on the default`
	if got := strings.Join(DeploymentHeader(deploymentTestAgent, msg), "\n"); got != want {
		t.Fatalf("header:\n%s\nwant:\n%s", got, want)
	}
	if notices := DeploymentNotices(msg); len(notices) != 0 {
		t.Fatalf("notices = %q", notices)
	}
	msg.NodeRole = "signer"
	if got := DeploymentHeader("", msg); len(got) != 3 || got[0] != "Signer, gen-1766102400-ab12cd34; agent_changes review" ||
		got[2] != "Keys named 2; others here 5, 4 on the default" {
		t.Fatalf("the header of keys named = %q", got)
	}

	msg.AgentEnrolled, msg.AgentLabel, msg.OpenChanges = false, strings.Repeat("\u202e", 21), 64
	msg.Selected, msg.OtherKeys, msg.OtherKeysOnDefault = 99999, 99999, 99999
	msg.AgentChangesUnsaved, msg.ChangesUnknown, msg.References, msg.PoliciesNotHeld = true, true, adminproto.ReferencesUnknown, 99999
	notices := DeploymentNotices(msg)
	for i, want := range []string{"NOT SAVED", "open changes are unknown", "reference library can't be read. Policies for keys not held: 99999."} {
		if len(notices) != 3 || !strings.Contains(notices[i], want) {
			t.Fatalf("notices = %q, want %q", notices, want)
		}
	}
	header := DeploymentHeader(deploymentTestAgent, msg)
	if !strings.HasPrefix(header[3], "Not enrolled; ") || !strings.Contains(header[1], "open changes unknown") {
		t.Fatalf("header = %q", header)
	}
	msg.References, msg.InvalidReferences = adminproto.ReferencesRead, 99999
	for _, line := range append(append(header, notices...), DeploymentNotices(msg)...) {
		if len(line) > DeploymentWidth {
			t.Errorf("%d columns: %q", len(line), line)
		}
	}
	if line := fmt.Sprint(DeploymentNotices(msg)); !strings.Contains(line, "Invalid library entries: 99999.") {
		t.Fatalf("notices = %s", line)
	}
}

// A recipient's label has a row of its own, so at the value width of an
// 80-column screen a short one shows whole and a long one is cut, never the
// address.
func TestARecipientsLabelShowsWholeUnderItsAddress(t *testing.T) {
	const width = 80 - 12
	address := strings.Repeat("B", 58)
	for _, tc := range []struct {
		label string
		whole bool
	}{{"treasury-hot", true}, {strings.Repeat("l", 80), false}} {
		key := cosignedKey()
		key.Recipients, key.RecipientList = 1, []protocol.DeploymentRecipientWire{{Address: address, Label: tc.label}}
		got := rowsOf(DeploymentKeyRows(key, adminproto.ReferencesRead, width))
		if !strings.Contains(got, "\nRecipient="+address+"\n  label=") {
			t.Fatalf("rows:\n%s", got)
		}
		label := got[strings.Index(got, "  label=")+len("  label="):]
		label = label[:strings.Index(label, "\n")]
		if len(label) > width || (label == `"`+tc.label+`"`) != tc.whole {
			t.Errorf("label %q shown as %q", tc.label, label)
		}
	}
}
