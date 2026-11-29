// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyauthor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/asa"
	"github.com/aplane-algo/aplane/internal/policy"
)

func outlineFixture(t *testing.T, name string) (*File, []Section) {
	t.Helper()
	f := LoadFile(writeFile(t, t.TempDir(), filepath.Base(name), fixture(t, name)))
	return f, Outline(f, f.Problems, asa.BuiltinMetadata)
}

// An address list leads with a row naming it, whose enter add appends to
// that list and which removes the whole list; its addresses' rows follow it
// at once, marked as members, and edit and carry no add.
func TestAnAddressListsNameRowAddsToIt(t *testing.T) {
	const added = "KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE"
	// noBlocked empties signer_key_full.json's blocked destinations.
	noBlocked := func(doc string) string {
		return regexp.MustCompile(`"blocked_destinations": \[[^\]]*\]`).ReplaceAllString(doc, `"blocked_destinations": []`)
	}
	for _, tc := range []struct {
		fixture, list, label, count, remove string
		edit                                func(string) string
	}{
		{"signer_key_empty_address_sets.json", "/address_sets/destinations", "Add an address to @destinations", "(none)", "/address_sets/destinations", nil},
		{"signer_key_empty_address_sets.json", "/address_sets/per_network/testnet", "Add an address to @per_network on testnet", "(none)", "/address_sets/per_network", nil},
		{"signer_key_full.json", "/address_sets/treasury", "Add an address to @treasury", "1 address", "/address_sets/treasury", nil},
		{"signer_key_full.json", "/address_sets/ops/mainnet", "Add an address to @ops on mainnet", "1 address", "/address_sets/ops/mainnet", nil},
		{"signer_key_full.json", "/transfer_policy/blocked_destinations", "Add a blocked destination", "1 address", "/transfer_policy/blocked_destinations", nil},
		{"signer_key_full.json", "/transfer_policy/blocked_destinations", "Add a blocked destination", "(none)", "/transfer_policy/blocked_destinations", noBlocked},
	} {
		data := fixture(t, tc.fixture)
		if tc.edit != nil {
			data = []byte(tc.edit(string(data)))
		}
		f := LoadFile(writeFile(t, t.TempDir(), "doc.json", data))
		var name *Field
		var members []Field
		for _, s := range Outline(f, f.Problems, asa.BuiltinMetadata) {
			for i := range s.Fields {
				if s.Fields[i].Pointer != tc.list {
					continue
				}
				name = &s.Fields[i]
				for _, m := range s.Fields[i+1:] {
					if !strings.HasPrefix(m.Pointer, tc.list+"/") {
						break
					}
					members = append(members, m)
				}
			}
		}
		if name == nil || name.Edit != nil || name.Add == nil || name.Add.Label != tc.label || name.Value != tc.count ||
			name.Remove == nil || name.Remove.Pointer != tc.remove || name.Member {
			t.Errorf("%s %s: name row %+v, want the add %q, %q, and removing %s", tc.fixture, tc.list, name, tc.label, tc.count, tc.remove)
			continue
		}
		if len(members) != len(f.Draft.At(tc.list).Items()) {
			t.Errorf("%s %s: %d address rows right after its name row, for %d addresses", tc.fixture, tc.list, len(members), len(f.Draft.At(tc.list).Items()))
		}
		for _, m := range members {
			if m.Edit == nil || m.Add != nil || !m.Member {
				t.Errorf("%s: address row %+v, want a member with an edit and no add", m.Pointer, m)
			}
		}
		before := len(f.Draft.At(tc.list).Items())
		d, err := name.Add.Apply(f.Draft, nil, added)
		if err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		items := d.At(tc.list).Items()
		if len(items) != before+1 || items[len(items)-1].Text() != added {
			t.Errorf("%s: %s holds %d items, want %d ending in the new address", tc.label, tc.list, len(items), before+1)
		}
	}
}

// A set whose network map names no network, which check refuses, is one row
// carrying the decoder's problem, and removing it removes the set and the
// problem with it: address and asset sets alike.
func TestASetWithNoNetworkHasARowToRemove(t *testing.T) {
	assets := strings.Replace(string(fixture(t, "signer_key_full.json")), `"usd": {`, `"empty": {}, "usd": {`, 1)
	for _, tc := range []struct {
		name, pointer, problem string
		data                   []byte
	}{
		{"address set", "/address_sets/no_networks", "an address set's network map must name at least one network", fixture(t, "invalid/address_set_network_map_empty.json")},
		{"asset set", "/asset_sets/empty", "asset set must not be empty", []byte(assets)},
	} {
		f := LoadFile(writeFile(t, t.TempDir(), "doc.json", tc.data))
		var rows []Field
		for _, s := range Outline(f, f.Problems, asa.BuiltinMetadata) {
			for _, field := range s.Fields {
				if field.Pointer == tc.pointer || strings.HasPrefix(field.Pointer, tc.pointer+"/") {
					rows = append(rows, field)
				}
			}
		}
		if len(rows) != 1 || rows[0].Pointer != tc.pointer || rows[0].Remove == nil || rows[0].Remove.Pointer != tc.pointer ||
			len(rows[0].Problems) != 1 || !strings.Contains(rows[0].Problems[0].Message, tc.problem) {
			t.Errorf("%s: rows %+v, want one that removes %s and carries %q", tc.name, rows, tc.pointer, tc.problem)
			continue
		}
		d, err := rows[0].Remove.Apply(f.Draft)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		data, err := d.Canonical()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		after := LoadFile(writeFile(t, t.TempDir(), "doc.json", data))
		if d.At(tc.pointer).Exists() {
			t.Errorf("%s: removing the row left %s", tc.name, tc.pointer)
		}
		for _, p := range after.Problems {
			if p.Pointer == tc.pointer {
				t.Errorf("%s: the problem stayed after the removal: %+v", tc.name, p)
			}
		}
	}
}

// withLimits is fixture name with its node limits replaced by limits.
func withLimits(t *testing.T, name, limits string) string {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
		t.Fatal(err)
	}
	doc["limits"] = json.RawMessage(limits)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Removing a limit never leaves a network naming no asset, which check
// refuses: a network's only limit takes the network with it, on the node and
// on a route. A network that names no asset, or a limit that sets none of the
// role's thresholds, has a row that removes it.
func TestRemovingALimitLeavesNoEmptyNetwork(t *testing.T) {
	const signer, cosigner = "signer_key_full.json", "cosigner_key_full.json"
	full := string(fixture(t, signer))
	for _, tc := range []struct {
		name, doc, row, removes, problem string
		// onRow: the problem is the row's own, at its pointer.
		onRow bool
	}{
		{name: "one of two limits on a network", doc: full, row: "/limits/mainnet/asa:31566704/reject_above", removes: "/limits/mainnet/asa:31566704"},
		{name: "a network's only limit", doc: withLimits(t, signer, `{"mainnet": {"algo": {"reject_above": "5"}}}`),
			row: "/limits/mainnet/algo/reject_above", removes: "/limits/mainnet"},
		{name: "a route network's only limit", doc: full, row: "/transfer_policy/routes/1/limits/mainnet/algo/review_above", removes: "/transfer_policy/routes/1/limits/mainnet"},
		{name: "one of two route networks", doc: full, row: "/transfer_policy/routes/2/limits/mainnet/asa:31566704/reject_above", removes: "/transfer_policy/routes/2/limits/mainnet"},
		{name: "a network naming no asset", doc: withLimits(t, signer, `{"testnet": {}, "mainnet": {"algo": {"reject_above": "5"}}}`),
			row: "/limits/testnet", removes: "/limits/testnet", problem: "network limits must name at least one asset", onRow: true},
		{name: "a limit setting no threshold", doc: withLimits(t, signer, `{"mainnet": {"algo": {}, "asa:31566704": {"reject_above": "5"}}}`),
			row: "/limits/mainnet/algo/reject_above", removes: "/limits/mainnet/algo", problem: "thresholds must set review_above or reject_above"},
		{name: "a network's only limit setting no threshold", doc: withLimits(t, signer, `{"mainnet": {"algo": {}}}`),
			row: "/limits/mainnet/algo/review_above", removes: "/limits/mainnet", problem: "thresholds must set review_above or reject_above"},
		{name: "a network's only limit that is not an object", doc: withLimits(t, signer, `{"mainnet": {"algo": 5}}`),
			row: "/limits/mainnet/algo", removes: "/limits/mainnet", problem: "must be an object", onRow: true},
		{name: "a cosigner limit holding only review_above", doc: withLimits(t, cosigner, `{"mainnet": {"algo": {"review_above": "5"}, "asa:31566704": {"reject_above": "5"}}}`),
			row: "/limits/mainnet/algo/reject_above", removes: "/limits/mainnet/algo", problem: "cosigner policy cannot produce review verdicts"},
	} {
		f := LoadFile(writeFile(t, t.TempDir(), "doc.json", []byte(tc.doc)))
		if tc.problem != "" && (len(f.Problems) == 0 || !strings.Contains(f.Problems[0].Message, tc.problem)) {
			t.Fatalf("%s: problems %+v, want %q", tc.name, f.Problems, tc.problem)
		}
		var row *Field
		for _, s := range Outline(f, f.Problems, asa.BuiltinMetadata) {
			for i := range s.Fields {
				if s.Fields[i].Pointer == tc.row {
					row = &s.Fields[i]
				}
			}
		}
		if row == nil || row.Remove == nil || row.Remove.Pointer != tc.removes {
			t.Errorf("%s: row %+v, want one removing %s", tc.name, row, tc.removes)
			continue
		}
		if tc.onRow && (len(row.Problems) != 1 || !strings.Contains(row.Problems[0].Message, tc.problem)) {
			t.Errorf("%s: the row carries %+v, want %q", tc.name, row.Problems, tc.problem)
		}
		d, err := row.Remove.Apply(f.Draft)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		data, err := d.Canonical()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, p := range LoadFile(writeFile(t, t.TempDir(), "doc.json", data)).Problems {
			if p.Severity == SeverityError {
				t.Errorf("%s: after the removal: %+v", tc.name, p)
			}
		}
	}

	// A threshold not set beside one that is has nothing to remove.
	f := LoadFile(writeFile(t, t.TempDir(), "doc.json", []byte(full)))
	for _, s := range Outline(f, f.Problems, asa.BuiltinMetadata) {
		for _, field := range s.Fields {
			if field.Pointer == "/limits/mainnet/asa:31566704/review_above" && (!field.Absent || field.Remove != nil) {
				t.Errorf("the unset threshold beside a set one: %+v", field)
			}
		}
	}
}

// TestOutlineShowsEveryValue: for every parsable fixture, every scalar in the
// document is inside some field's pointer, so nothing in a file is hidden.
func TestOutlineShowsEveryValue(t *testing.T) {
	names := []string{"signer_default.json", "signer_key_full.json", "signer_key_minimal.json", "signer_uint64_max.json",
		"cosigner_default.json", "cosigner_key_full.json", "cosigner_key_minimal.json", "cosigner_key_no_wildcard.json",
		"cosigner_key_external_checks.json"}
	for _, pattern := range []string{"semantic_invalid/*.json", "invalid/*.json"} {
		matches, _ := filepath.Glob(filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", pattern))
		for _, m := range matches {
			names = append(names, strings.TrimPrefix(filepath.ToSlash(m), "../../../test/contracts/policy/v1/"))
		}
	}
	for _, name := range names {
		f, sections := outlineFixture(t, name)
		if f.Draft == nil {
			continue
		}
		var pointers []string
		for _, s := range sections {
			for _, fl := range s.Fields {
				if fl.Pointer != "" || fl.Label == "document" {
					pointers = append(pointers, fl.Pointer)
				}
			}
		}
		var walk func(n policy.DraftNode)
		walk = func(n policy.DraftNode) {
			switch n.Kind() {
			case "object":
				for _, k := range n.Keys() {
					walk(n.Member(k))
				}
				return
			case "array":
				if len(n.Items()) == 0 {
					break
				}
				for _, item := range n.Items() {
					walk(item)
				}
				return
			}
			for _, p := range pointers {
				if covers(p, n.Pointer()) {
					return
				}
			}
			t.Errorf("%s: %s (%s) is shown by no field", name, n.Pointer(), n.Kind())
		}
		walk(f.Draft.Root())
	}
}

// TestOutlineAttachesEveryProblem: every problem lands somewhere, and on the
// most specific field whose pointer covers it when there is one.
func TestOutlineAttachesEveryProblem(t *testing.T) {
	matches, _ := filepath.Glob(filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", "semantic_invalid", "*.json"))
	for _, m := range append(matches, filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", "signer_key_full.json")) {
		name := strings.TrimPrefix(filepath.ToSlash(m), "../../../test/contracts/policy/v1/")
		f, sections := outlineFixture(t, name)
		attached := 0
		for _, s := range sections {
			attached += len(s.Problems)
			for _, fl := range s.Fields {
				for _, p := range fl.Problems {
					attached++
					if !covers(fl.Pointer, p.Pointer) && !fl.Missing {
						t.Errorf("%s: problem at %q attached to field %q", name, p.Pointer, fl.Pointer)
					}
				}
			}
		}
		if attached != len(f.Problems) {
			t.Errorf("%s: %d of %d problems attached", name, attached, len(f.Problems))
		}
	}
}

func outlineOf(t *testing.T, doc string) []Section {
	t.Helper()
	f := LoadFile(writeFile(t, t.TempDir(), "d.json", []byte(doc)))
	return Outline(f, f.Problems, asa.BuiltinMetadata)
}

func findField(sections []Section, pointer string) (Section, Field, bool) {
	for _, s := range sections {
		for _, f := range s.Fields {
			if f.Pointer == pointer {
				return s, f, true
			}
		}
	}
	return Section{}, Field{}, false
}

func TestOutlineMarksMissingAndUnknownFields(t *testing.T) {
	doc := regexp.MustCompile(`"reject_clawback": (true|false),`).ReplaceAllString(string(fixture(t, "signer_key_minimal.json")), `"zz_extra": [1, 2],`)
	if !strings.Contains(doc, "zz_extra") {
		t.Fatal("test did not edit the document")
	}
	sections := outlineOf(t, doc)
	_, missing, ok := findField(sections, "/reject_clawback")
	if !ok || !missing.Missing || missing.Value != "(missing)" || len(missing.Problems) != 1 || !strings.Contains(missing.Problems[0].Message, "reject_clawback") {
		t.Fatalf("missing field = %+v (found %v)", missing, ok)
	}
	s, unknown, ok := findField(sections, "/zz_extra")
	if !ok || !unknown.Unknown || s.Title != "Other fields" || unknown.Value != "1, 2" {
		t.Fatalf("unknown field = %+v in %q (found %v)", unknown, s.Title, ok)
	}
}

func TestOutlineDisplaysValues(t *testing.T) {
	sections := outlineOf(t, string(fixture(t, "signer_key_full.json")))
	for pointer, want := range map[string]string{
		"/reject_clawback":                          "yes",
		"/max_fee_microalgos":                       "0.01 ALGO (10000 microAlgos)",
		"/transfer_policy/close_on_no_route":        "review",
		"/limits/mainnet/asa:31566704/reject_above": "5000 USDC (5000000000 base units; 6 decimals, builtin)",
		"/transfer_policy/routes/1/sources":         "@treasury",
		"/address_sets/ops/mainnet/0":               "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI",
		"/transfer_policy/blocked_destinations/0":   "KVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVKVDNKFTE",
	} {
		_, f, ok := findField(sections, pointer)
		if !ok || f.Value != want {
			t.Errorf("%s = %q (found %v), want %q", pointer, f.Value, ok, want)
		}
	}
	var titles []string
	for _, s := range sections {
		titles = append(titles, strings.Repeat("  ", s.Depth)+s.Title)
	}
	got := strings.Join(titles, "\n")
	for _, want := range []string{"Summary", "Guards", "Fee cap", "Transaction types", "Limits", "Address sets (2)", "Asset sets (1)", "Transfers", "  Miss actions", "  Blocked destinations (1)", "  Routes (5)", "    Route treasury-to-ops"} {
		if !strings.Contains(got, want) {
			t.Errorf("outline lacks %q:\n%s", want, got)
		}
	}
}

func TestOutlineForACosignerDocument(t *testing.T) {
	sections := outlineOf(t, string(fixture(t, "cosigner_key_no_wildcard.json")))
	if _, _, ok := findField(sections, "/reject_rekey"); !ok {
		t.Fatal("cosigner guard reject_rekey missing")
	}
	for _, s := range sections {
		if s.ID == "miss" {
			t.Fatal("a cosigner outline has miss actions")
		}
		for _, f := range s.Fields {
			if f.Pointer == "/always_review_warnings" || f.Pointer == "/rekeys" {
				t.Fatalf("a cosigner outline shows signer field %s", f.Pointer)
			}
		}
	}
	wildcard := false
	for _, s := range sections {
		for _, f := range s.Fields {
			if strings.HasPrefix(f.Label, "*") && f.Value == "reject" && f.Pointer == "" {
				wildcard = true
			}
		}
	}
	if !wildcard {
		t.Fatal("an omitted cosigner * is not shown as reject")
	}
}

func TestOutlineOfAnUnparsableFile(t *testing.T) {
	f := LoadFile(writeFile(t, t.TempDir(), "bad.json", []byte("{")))
	sections := Outline(f, f.Problems, nil)
	if len(sections) != 1 || len(sections[0].Problems) != 1 || !strings.Contains(sections[0].Title, "unparsable") {
		t.Fatalf("sections = %+v", sections)
	}
	if all, errs := sections[0].ProblemCount(); all != 1 || errs != 1 {
		t.Fatalf("count = %d, %d", all, errs)
	}
}

// TestOutlineShowsAnUnknownMemberInEveryObject adds a member the format does
// not define to every object of the full signer and cosigner documents, and
// checks that each one is shown by a field. No fixture holds such members in
// every place, so this is what keeps "nothing in a file is hidden" true for
// objects the fixtures do not exercise.
func TestOutlineShowsAnUnknownMemberInEveryObject(t *testing.T) {
	for _, name := range []string{"signer_key_full.json", "cosigner_key_full.json", "cosigner_key_external_checks.json"} {
		dec := json.NewDecoder(bytes.NewReader(fixture(t, name)))
		dec.UseNumber()
		var doc any
		if err := dec.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		var probes []string
		var inject func(v any, pointer string)
		inject = func(v any, pointer string) {
			switch v := v.(type) {
			case map[string]any:
				for k, child := range v {
					inject(child, pointer+"/"+escapeToken(k))
				}
				v["zz_probe"] = "probe"
				probes = append(probes, pointer+"/zz_probe")
			case []any:
				for i, child := range v {
					inject(child, fmt.Sprintf("%s/%d", pointer, i))
				}
			}
		}
		inject(doc, "")
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		f := LoadFile(writeFile(t, t.TempDir(), name, data))
		var pointers []string
		for _, s := range Outline(f, f.Problems, nil) {
			for _, fl := range s.Fields {
				if fl.Pointer != "" {
					pointers = append(pointers, fl.Pointer)
				}
			}
		}
		for _, probe := range probes {
			shown := false
			for _, p := range pointers {
				if covers(p, probe) {
					shown = true
					break
				}
			}
			if !shown {
				t.Errorf("%s: unknown member %s is shown by no field", name, probe)
			}
		}
	}
}

// The transaction types section offers adding a type while transaction_types
// is an object or absent, and replacing it with a reject-all object whenever
// it is not an object.
func TestOutlineTransactionTypeAdds(t *testing.T) {
	const add, replace = "Add a transaction type", "Set transaction types to reject every type (\"*\": \"reject\")"
	for _, name := range []string{"signer_key_full.json", "cosigner_key_full.json"} {
		tests := []struct {
			value any
			drop  bool
			want  []string
		}{
			{want: []string{add}},
			{drop: true, want: []string{add, replace}},
			{value: "reject", want: []string{replace}},
			{value: []any{}, want: []string{replace}},
			{value: nil, want: []string{replace}},
		}
		for _, tt := range tests {
			var doc map[string]any
			if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
				t.Fatal(err)
			}
			switch {
			case tt.drop:
				delete(doc, "transaction_types")
			case tt.want[0] == replace:
				doc["transaction_types"] = tt.value
			}
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			f := LoadFile(writeFile(t, t.TempDir(), name, data))
			var got []string
			for _, s := range Outline(f, f.Problems, asa.BuiltinMetadata) {
				if s.ID != "types" {
					continue
				}
				for _, a := range s.Adds {
					got = append(got, a.Label)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("%s with transaction_types %v (dropped %v): adds %q, want %q", name, tt.value, tt.drop, got, tt.want)
			}
		}
	}
}
