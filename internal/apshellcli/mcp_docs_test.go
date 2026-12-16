// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/docassets"
)

// writeDiskDoc puts a doc in dataDir's docs overlay.
func writeDiskDoc(t *testing.T, dataDir, name, content string) {
	t.Helper()
	dir := filepath.Join(dataDir, docDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".md"), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func docText(t *testing.T, dataDir, name, section string, full bool) (string, bool) {
	t.Helper()
	result := mcpDocResult(dataDir, name, section, full)
	return mcpResultText(t, result), result.IsError
}

// longDoc is a doc past docFullLimit, with a heading repeated under two
// parents and a heading-like line in a code block.
func longDoc() string {
	filler := strings.Repeat("Filler text for size.\n", (docFullLimit/22)+10)
	return "# Long Doc\n\nIntro.\n\n" +
		"## Sending `send`\n\nHow to send.\n##hashtag, not a heading\n\n### Examples\n\nsend example\n\n" +
		"## Sweeping\n\n```sh\n# not a heading\n## nor this\n```\n\n### Examples\n\nsweep example\n\n" +
		"## Creating an account from apshell\n\ngenerate example\n\n" +
		"## Appendix\n\n" + filler
}

func TestDocIndexGivesEachDocsSize(t *testing.T) {
	dataDir := t.TempDir()
	writeDiskDoc(t, dataDir, "EXTRA", "# Extra Doc\n\n"+strings.Repeat("x", 3000))

	text, isError := docText(t, dataDir, "", "", false)
	if isError {
		t.Fatalf("doc index error: %s", text)
	}
	var entries []docEntry
	if err := json.Unmarshal([]byte(text), &entries); err != nil {
		t.Fatalf("doc index is not JSON: %v", err)
	}
	for _, e := range entries {
		if e.Name == "EXTRA" {
			if e.Description != "Extra Doc" || e.KB != 3 {
				t.Fatalf("EXTRA entry = %+v, want its heading and 3 KB", e)
			}
			return
		}
	}
	t.Fatal("the docs overlay's EXTRA is not listed")
}

func TestALongDocComesBackAsItsOutline(t *testing.T) {
	dataDir := t.TempDir()
	writeDiskDoc(t, dataDir, "LONG", longDoc())

	text, isError := docText(t, dataDir, "LONG", "", false)
	if isError {
		t.Fatalf("doc LONG error: %s", text)
	}
	if !strings.HasPrefix(text, "LONG is ") || !strings.Contains(text, "outline") {
		t.Fatalf("doc LONG = %q, want its outline", text[:min(len(text), 200)])
	}
	for _, line := range []string{"- Sending `send` (", "  - Examples (", "- Sweeping (", "- Creating an account from apshell (", "- Appendix ("} {
		if !strings.Contains(text, line) {
			t.Fatalf("outline lacks %q:\n%s", line, text)
		}
	}
	for _, absent := range []string{"not a heading", "nor this", "hashtag", "Long Doc", "Filler"} {
		if strings.Contains(text, absent) {
			t.Fatalf("outline holds %q:\n%s", absent, text)
		}
	}

	whole, _ := docText(t, dataDir, "LONG", "", true)
	if whole != longDoc() {
		t.Fatal("full=true did not return the whole doc")
	}
}

func TestAShortDocComesBackWhole(t *testing.T) {
	dataDir := t.TempDir()
	const short = "# Short\n\n## Part\n\nAll of it.\n"
	writeDiskDoc(t, dataDir, "SHORT", short)
	if text, _ := docText(t, dataDir, "SHORT", "", false); text != short {
		t.Fatalf("doc SHORT = %q, want it whole", text)
	}
}

func TestADocSectionComesWithItsSubsectionsOnly(t *testing.T) {
	dataDir := t.TempDir()
	writeDiskDoc(t, dataDir, "LONG", longDoc())

	text, isError := docText(t, dataDir, "LONG", "sending send", false)
	if isError {
		t.Fatalf("section error: %s", text)
	}
	if want := "## Sending `send`\n\nHow to send.\n##hashtag, not a heading\n\n### Examples\n\nsend example\n"; text != want {
		t.Fatalf("section = %q, want %q", text, want)
	}

	// The code block's lines stay inside their section.
	text, _ = docText(t, dataDir, "LONG", "Sweeping", false)
	if !strings.Contains(text, "## nor this") || !strings.Contains(text, "sweep example") || strings.Contains(text, "generate example") {
		t.Fatalf("section Sweeping = %q", text)
	}

	// A start of a heading picks it when no heading matches whole.
	text, _ = docText(t, dataDir, "LONG", "creating an account", false)
	if !strings.HasPrefix(text, "## Creating an account from apshell") {
		t.Fatalf("section by prefix = %q", text)
	}
}

func TestARepeatedHeadingNeedsItsParent(t *testing.T) {
	dataDir := t.TempDir()
	writeDiskDoc(t, dataDir, "LONG", longDoc())

	text, isError := docText(t, dataDir, "LONG", "Examples", false)
	if !isError || !strings.Contains(text, "Sending `send` > Examples") || !strings.Contains(text, "Sweeping > Examples") {
		t.Fatalf("ambiguous section = %q, %v; want both paths", text, isError)
	}
	for query, want := range map[string]string{
		"Sweeping > Examples":       "### Examples\n\nsweep example\n",
		"Sending `send` > Examples": "### Examples\n\nsend example\n",
	} {
		text, isError = docText(t, dataDir, "LONG", query, false)
		if isError || text != want {
			t.Fatalf("section %s = %q, %v; want %q", query, text, isError, want)
		}
	}
}

func TestDocRefusesWhatItCannotServe(t *testing.T) {
	dataDir := t.TempDir()
	writeDiskDoc(t, dataDir, "LONG", longDoc())

	for _, tc := range []struct{ name, section, want string }{
		{"LONG", "No Such Heading", `no section "No Such Heading" in LONG`},
		{"LONG", " > ", "names no heading"},
		{"", "Examples", "section needs a doc name"},
		{"ARCH_STORE", "", `doc "ARCH_STORE" is not one of the bundled docs`},
	} {
		text, isError := docText(t, dataDir, tc.name, tc.section, false)
		if !isError || !strings.Contains(text, tc.want) {
			t.Errorf("doc name=%q section=%q = %q, %v; want an error with %q", tc.name, tc.section, text, isError, tc.want)
		}
	}
}

// The bundled long docs each come back as an outline small enough to read
// first, and the section the Falcon-key ask needed is a few KB.
func TestBundledLongDocsHaveSmallOutlines(t *testing.T) {
	for _, e := range listDocs("") {
		text, isError := docText(t, "", e.Name, "", false)
		if isError {
			t.Fatalf("doc %s error: %s", e.Name, text)
		}
		if e.KB > docFullLimit>>10 && len(text) > 8<<10 {
			t.Errorf("doc %s (%d KB) returned %d bytes, want a short outline", e.Name, e.KB, len(text))
		}
	}
	text, isError := docText(t, "", "USER_KEYTYPES", "Creating an account from apshell", false)
	if isError || !strings.Contains(text, "spend_effects=") || len(text) > 4<<10 {
		t.Fatalf("USER_KEYTYPES section = %d bytes, %v; want the generate examples", len(text), isError)
	}
}

// manualDocCall is a doc call the manual tells the model to make.
var manualDocCall = regexp.MustCompile("`doc name=([A-Za-z0-9_]+)(?: section=\"([^\"]+)\")?`")

// Each doc call in the manual names a bundled doc and, when it has one, a
// section that resolves to exactly one heading, so a renamed doc or heading
// fails here rather than in a model's turn.
func TestManualDocCallsResolve(t *testing.T) {
	calls := manualDocCall.FindAllStringSubmatch(docassets.UserMCPManual, -1)
	if len(calls) < 5 {
		t.Fatalf("found %d doc calls in the manual, want its Full detail lines", len(calls))
	}
	for _, call := range calls {
		if text, isError := docText(t, "", call[1], call[2], false); isError {
			t.Errorf("%s: %s", call[0], text)
		}
	}
}
