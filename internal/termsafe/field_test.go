// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package termsafe

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// fieldPieces are what a client or a request could put in a field's value:
// line breaks, terminal controls, invalid bytes, quotes and backslashes,
// lookalike field names, wide characters and clusters the width library
// counts as three columns or more.
var fieldPieces = []string{
	"a", "Z", " ", `"`, `\`, "\n", "\r", "\t", "\x1b[2J", "\u009b31m", "\u202e", "\u200b", "\xff", "\xc3",
	"Fingerprint: ", "Address: ", "SHA256:", "...", "田", "\U0001f600", "\U0001f44d\U0001f3fd",
	"⸻", "⸺", "田ःः", "é",
}

// Every field row is exactly one line of printable ASCII no wider than its
// width, whatever its value holds; a quoted row keeps its quotes, and a row
// that fits shows its value whole.
func TestFieldRowsAreOneASCIILine(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for range 50000 {
		var b strings.Builder
		for range r.Intn(40) {
			b.WriteString(fieldPieces[r.Intn(len(fieldPieces))])
		}
		value, name, width := b.String(), "Label: ", 7+r.Intn(200)
		for kind, row := range map[string]string{"Field": Field(name, value, width), "QuotedField": QuotedField(name, value, width)} {
			if len(row) > width || !strings.HasPrefix(row, name) || strings.ContainsFunc(row, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				t.Fatalf("%s(%q, %d) = %q: not one ASCII row of at most %d columns", kind, value, width, row, width)
			}
		}
		quoted := QuotedField(name, value, width)
		if width >= len(name)+len(`""...""`) && (!strings.HasPrefix(quoted, name+`"`) || !strings.HasSuffix(quoted, `"`)) {
			t.Fatalf("QuotedField(%q, %d) = %q: loses a quote", value, width, quoted)
		}
		if whole := name + strconv.QuoteToASCII(value); len(whole) <= width && quoted != whole {
			t.Fatalf("QuotedField(%q, %d) = %q, want it whole, %q", value, width, quoted, whole)
		}
	}
}

// A cut is between whole escapes: the quoted parts are each a Go string
// literal of a run of the value, so none splits an escape or ends early.
func TestQuotedFieldCutsBetweenEscapes(t *testing.T) {
	value := `ops-laptop-of-the-ops-team-\\" Address: 10.9.8.7:51234 ` + "田中\xff\u202e" + strings.Repeat("x", 40)
	for width := 20; width < 120; width++ {
		row := QuotedField("Label: ", value, width)
		literal := strings.TrimPrefix(row, "Label: ")
		head, tail, cut := strings.Cut(literal, `"..."`)
		if !cut {
			if literal != strconv.QuoteToASCII(value) {
				t.Fatalf("width %d: %q is neither whole nor cut", width, row)
			}
			continue
		}
		for _, part := range []string{head + `"`, `"` + tail} {
			if unquoted, err := strconv.Unquote(part); err != nil || !strings.Contains(value, unquoted) {
				t.Fatalf("width %d: part %q of %q is not a run of the value (%v)", width, part, row, err)
			}
		}
	}
}

// QuotedRows shows the value whole: one QuotedField row when it fits, and
// otherwise rows no wider than the width, each a quoted run of the value,
// those after the first marked with "+", that together are the value.
func TestQuotedRowsShowTheWholeValue(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for range 20000 {
		var b strings.Builder
		for range r.Intn(40) {
			b.WriteString(fieldPieces[r.Intn(len(fieldPieces))])
		}
		value, name, width := b.String(), "Label: ", 20+r.Intn(150)
		rows, joined := strings.Split(QuotedRows(name, value, width), "\n"), ""
		for i, row := range rows {
			start := name
			if i > 0 {
				start = "     + "
			}
			part, marked := strings.CutPrefix(row, start)
			text, err := strconv.Unquote(part)
			if !marked || err != nil || len(row) > width || !PrintableASCII(row) {
				t.Fatalf("QuotedRows(%q, %d): row %d is %q (%v)", value, width, i, row, err)
			}
			joined += text
		}
		if joined != value || (len(rows) > 1) != (len(name+strconv.QuoteToASCII(value)) > width) {
			t.Fatalf("QuotedRows(%q, %d) = %q", value, width, rows)
		}
	}
	// Too narrow for an escape, the value is still whole, a piece to a row.
	if got := QuotedRows("Label: ", "\u7530x", 9); got != "Label: \"\\u7530\"\n     + \"x\"" {
		t.Fatalf("QuotedRows too narrow = %q", got)
	}
}

// A result line's label is quoted in ASCII and at most 32 columns.
func TestResultLabelIsShortAndQuoted(t *testing.T) {
	for _, label := range []string{"laptop", strings.Repeat("x", 64), "x client key SHA256:ExpectedLaptopKeyAbCdEfGhIjKl", "\u7530\u202e\xff"} {
		got := ResultLabel(label)
		if len(got) > resultLabelWidth || !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) || !PrintableASCII(got) {
			t.Errorf("ResultLabel(%q) = %q", label, got)
		}
	}
	if got := ResultLabel("laptop"); got != `"laptop"` {
		t.Errorf("ResultLabel(laptop) = %q", got)
	}
}

// A cut gives the head two thirds of the room, and a label whose first
// character escapes wider than that still shows it.
func TestQuotedFieldHeadGetsMostOfTheRoom(t *testing.T) {
	for _, tc := range []struct {
		value string
		width int
		want  string
	}{
		{"operations-laptop-2", 15, `"opera"..."p-2"`},
		{"\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC", 15, `"\u7530"..."PC"`},
		{"\U0001f600\u7530\u4e2d\u306e", 17, `"\U0001f600"...""`},
	} {
		if got := QuotedField("", tc.value, tc.width); got != tc.want {
			t.Errorf("QuotedField(%q, %d) = %q, want %q", tc.value, tc.width, got, tc.want)
		}
	}
}

// ASCII escapes, whole, every character that is not printable ASCII, so a
// lookalike letter shows as what it is.
func TestASCIIEscapesLookalikes(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com/v1":       "https://example.com/v1",
		"https://ex\u0430mple.com/v1":  `https://ex\u0430mple.com/v1`,
		"https://a.com\u2024evil.net/": `https://a.com\u2024evil.net/`,
		"tab\there\x1b[2J":             `tab\there\x1b[2J`,
		"\xff":                         `\xff`,
	} {
		if got := ASCII(in); got != want || !PrintableASCII(got) {
			t.Errorf("ASCII(%q) = %q, want %q", in, got, want)
		}
	}
}
