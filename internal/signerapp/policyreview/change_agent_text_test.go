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
