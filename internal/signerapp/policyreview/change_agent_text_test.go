// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// eachString calls visit for every string value and member name in v, with
// a setter that changes it in place until the next call.
func eachString(v any, path string, visit func(path, value string, set func(string))) {
	switch node := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(node))
		for name := range node {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			child := node[name]
			if s, ok := child.(string); ok {
				visit(path+"/"+name, s, func(to string) { node[name] = to })
				node[name] = s
			} else {
				eachString(child, path+"/"+name, visit)
			}
			current := name
			visit(path+"/"+name+" (name)", name, func(to string) {
				delete(node, current)
				node[to] = child
				current = to
			})
			delete(node, current)
			node[name] = child
		}
	case []any:
		for i, child := range node {
			if s, ok := child.(string); ok {
				visit(fmt.Sprintf("%s/%d", path, i), s, func(to string) { node[i] = to })
				node[i] = s
			} else {
				eachString(child, fmt.Sprintf("%s/%d", path, i), visit)
			}
		}
	}
}

// Whatever text an agent puts in a document the node accepts, the review
// apadmin shows of it, once escaped, has no line the agent started and no
// arrow but the diff's own: at most one on a line, and never beside the
// agent's text.
func TestAgentTextCannotForgeAReviewRow(t *testing.T) {
	arrow := string(rune(0x2192))
	payloads := []string{"\nINJECTED", arrow + "INJECTED", " " + arrow + " INJECTED", "\n  tightened  /reject_rekey: false " + arrow + " INJECTED"}
	for _, fixture := range []string{"signer_key_full.json", "cosigner_key_full.json", "cosigner_key_external_checks.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", fixture))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		key, role := doc["key"].(string), noderole.Role(doc["role"].(string))
		accepted := 0
		for _, payload := range payloads {
			eachString(doc, "", func(path, value string, set func(string)) {
				for _, mutated := range []string{value + payload, payload + value} {
					set(mutated)
					next, _ := json.Marshal(doc)
					set(value)
					decoded, err := policy.DecodePolicyV1(next, key, role)
					if err != nil {
						continue
					}
					accepted++
					changes, _, err := DiffCandidate(role, key, string(data), string(next), true, nil)
					if err != nil {
						t.Fatalf("%s %s: %v", fixture, path, err)
					}
					review := protocol.ChangeReviewMessage{
						Change:    protocol.ChangeSummaryWire{ID: "chg-1", State: "pending", Keys: []string{key}},
						Documents: []protocol.ChangeDocumentReviewWire{{Key: key}},
						Warnings:  []protocol.PolicyProblemWire{{Key: key, Message: fmt.Sprintf("quotes %q", mutated)}},
					}
					for _, name := range decoded.ExternalSourceNames() {
						src := decoded.ExternalSources[name]
						entry := protocol.ChangeExternalSourceWire{Key: key, Name: name, BaseURL: src.BaseURL, TakesToken: src.Token != nil}
						if src.Token != nil {
							entry.TokenHeader, entry.TokenPrefix = src.Token.Header, src.Token.Prefix
						}
						review.ExternalSources = append(review.ExternalSources, entry)
					}
					var sb strings.Builder
					PrintChange(&sb, review, []DocumentDiff{{Label: key, Changes: changes}}, nil)
					for _, line := range strings.Split(EscapeChange(sb.String()), "\n") {
						if strings.HasPrefix(strings.TrimSpace(line), "INJECTED") || strings.HasPrefix(strings.TrimSpace(line), "tightened  /reject_rekey") ||
							strings.Count(line, arrow) > 1 || strings.Contains(line, arrow+"INJECTED") || strings.Contains(line, arrow+" INJECTED") {
							t.Errorf("%s %s (%q): the agent's text reaches the review raw: %s", fixture, path, payload, line)
						}
					}
				}
			})
		}
		if accepted == 0 {
			t.Fatalf("%s: the node accepted no mutated document, so this proves nothing", fixture)
		}
	}
}

// Text the review quotes from the node's check, a comparison that failed,
// or an external source is written in ASCII, arrows and line breaks
// included, quotes and backslashes as they are.
func TestTheReviewQuotesTheNodesTextInASCII(t *testing.T) {
	arrow := string(rune(0x2192))
	review := protocol.ChangeReviewMessage{
		Change:    protocol.ChangeSummaryWire{ID: "chg-1", State: "pending"},
		Documents: []protocol.ChangeDocumentReviewWire{{Key: testKeyA}},
		ExternalSources: []protocol.ChangeExternalSourceWire{{Key: testKeyA, Name: "screen", BaseURL: "https://a.example/x, sends no token" + arrow,
			TakesToken: true, TokenHeader: "Authorization", TokenPrefix: "Bearer "}},
		Errors: []protocol.PolicyProblemWire{{Key: testKeyA, Pointer: "/description", Message: `value "a` + arrow + "b\nc\\d\""}},
	}
	var sb strings.Builder
	PrintChange(&sb, review, nil, fmt.Errorf("the node's document %q was not read", "x"+arrow+"\ny"))
	got := sb.String()
	for _, want := range []string{
		`external source screen of ` + testKeyA + `: "https://a.example/x, sends no token\u2192", sends a token in Authorization after "Bearer "`,
		`error: ` + testKeyA + ` /description: value "a\u2192b\nc\d"`,
		`the documents could not be compared with the node's policy: the node's document "x\u2192\ny" was not read`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from:\n%s", want, got)
		}
	}
	if strings.Contains(got, arrow) {
		t.Fatalf("the review writes an arrow of the node's text raw:\n%s", got)
	}
}

// An asset change's review names its chain and full numeric ID, quotes the
// issuer's text, and lists the control addresses in full, none when
// empty. Whatever the issuer wrote, the escaped review has no line it
// started, and a lookalike letter shows as an escape.
func TestPrintChangeRendersAnAsset(t *testing.T) {
	arrow := string(rune(0x2192))
	cyrillicA := string(rune(0x0430))
	creator := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	review := protocol.ChangeReviewMessage{
		Change: protocol.ChangeSummaryWire{ID: "chg-1", Kind: "asset", State: "pending", Stale: true,
			Asset: &protocol.ChangeAssetWire{Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 18446744073709551615, UnitName: "US" + cyrillicA + "\nINJECTED"}},
		Asset: &protocol.ChangeAssetReviewWire{
			Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 18446744073709551615,
			Observation: protocol.ASAObservation{
				Name: "Tether\nINJECTED " + arrow, UnitName: "US" + cyrillicA + "\nINJECTED", Decimals: 6, Total: 18446744073709551615,
				URL: "https://ex" + cyrillicA + "mple.com/\x1b[2J\u202e", Creator: creator, Manager: creator,
			},
			Collisions: []protocol.ChangeAssetCollisionWire{
				{Field: "unit", Origin: "builtin", Network: "mainnet", GenesisHash: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", AssetID: 31566704},
				{Field: "name", Origin: "proposed", Network: "testnet", AssetID: 99, Change: "chg-2"},
			},
		},
	}
	var sb strings.Builder
	PrintChangeSummary(&sb, review.Change)
	PrintChange(&sb, review, nil, nil)
	got := sb.String()
	for _, want := range []string{
		`asset testnet 18446744073709551615 "US\u0430\nINJECTED"`,
		`asset 18446744073709551615 on testnet, genesis hash SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=`,
		`  name "Tether\nINJECTED \u2192"`,
		`  unit "US\u0430\nINJECTED"`,
		`  total 18446744073709551615 base units`,
		`  url "https://ex\u0430mple.com/\x1b[2J\u202e"`,
		"  creator " + creator,
		"  manager " + creator,
		"  reserve none",
		"  clawback none",
		"warning: its unit reads as that of built-in asset 31566704 on mainnet",
		"warning: its name reads as that of asset 99 on testnet, which change chg-2 proposes",
		staleAssetNote,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from:\n%s", want, got)
		}
	}
	for _, line := range strings.Split(EscapeChange(got), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "INJECTED") || strings.Contains(line, arrow) || strings.ContainsAny(line, "\x1b\u202e") {
			t.Errorf("the issuer's text reaches the review raw: %q", line)
		}
	}
	if StaleChangeNote("asset") == StaleChangeNote("policies") {
		t.Error("an asset change's stale note is a policy change's")
	}
}

// A reference change's review names the reference and its full Witness Key
// ID, what the name holds now and the other names holding the key. Every
// value is escaped, though the node checks the agent's text for shape, so
// even text no node would send starts no line of its own.
func TestPrintChangeRendersAReference(t *testing.T) {
	const id = "3MD3SK5FBFMBNDDGYU626MHSKJEIECTVACXLAKZRRIB2SGBSTYZQ"
	arrow := string(rune(0x2192))
	forged := "ops\nINJECTED " + arrow + "\x1b[2J\u202e"
	review := protocol.ChangeReviewMessage{
		Change: protocol.ChangeSummaryWire{ID: "chg-1", Kind: "reference", State: "pending", Stale: true,
			Reference: &protocol.ChangeReferenceWire{Name: "ops-cosigner", KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: id}},
		Reference: &protocol.ChangeReferenceReviewWire{
			Name: "ops-cosigner", KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: id,
			NameState: "reference", NameKeyID: "OTHER", SameKeyNames: []string{"lab", forged},
		},
	}
	var sb strings.Builder
	PrintChange(&sb, review, nil, nil)
	got := sb.String()
	for _, want := range []string{
		"reference ops-cosigner " + id,
		"cosigner reference ops-cosigner",
		"  witness key id " + id,
		"  key type aplane.witness-ed25519.v1",
		"  the name holds the reference OTHER now",
		"  the node holds this Witness Key ID as the reference lab",
		staleReferenceNote,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from:\n%s", want, got)
		}
	}
	for _, state := range []struct{ state, want string }{
		{"unused", "the name is unused now"},
		{"invalid", "the name holds an entry that is not a valid reference now"},
		{"reference", "the name holds a reference now"},
	} {
		var out strings.Builder
		printReference(&out, protocol.ChangeReferenceReviewWire{Name: "n", NameState: state.state})
		if !strings.Contains(out.String(), state.want) {
			t.Errorf("name state %s: %q missing from:\n%s", state.state, state.want, out.String())
		}
	}

	review.Change.Reference.Name, review.Reference.Name, review.Reference.KeyType = forged, forged, forged
	sb.Reset()
	PrintChange(&sb, review, nil, nil)
	for _, line := range strings.Split(EscapeChange(sb.String()), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "INJECTED") || strings.Contains(line, arrow) || strings.ContainsAny(line, "\x1b\u202e") {
			t.Errorf("an agent's text reaches the review raw: %q", line)
		}
	}
	if StaleChangeNote("reference") == StaleChangeNote("policies") || StaleChangeNote("reference") == StaleChangeNote("asset") {
		t.Error("a reference change's stale note is another kind's")
	}
}

// A change's summary says who decided it, as the Changes pane does, so
// apadmin changes list and show print it: the operator, or its agent under
// agent_changes direct. A change no one decided names no one, and so does
// a decider apadmin does not know, which is never read as either.
func TestAChangeNamesWhoDecidedIt(t *testing.T) {
	for decidedBy, want := range map[string]string{
		"":                                 "",
		adminproto.ChangeDecidedByOperator: changeIndent + "decided by the operator\n",
		adminproto.ChangeDecidedByAgent:    changeIndent + "decided by its agent (direct)\n",
		"someone":                          "",
	} {
		var sb strings.Builder
		PrintChange(&sb, protocol.ChangeReviewMessage{Change: protocol.ChangeSummaryWire{
			ID: "chg-1", Kind: "policies", State: "rejected", DecidedBy: decidedBy, Reason: "keep the fee ceiling",
		}}, nil, nil)
		got := sb.String()
		if (want == "" && strings.Contains(got, "decided")) || !strings.Contains(got, want) {
			t.Errorf("decided_by %q prints:\n%s", decidedBy, got)
		}
	}
}
