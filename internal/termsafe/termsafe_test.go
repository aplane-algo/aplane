// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package termsafe

import (
	"encoding/json"
	"testing"
)

func TestEscaping(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		line  string
		lines string
	}{
		{"plain text is unchanged", "héllo wörld", "héllo wörld", "héllo wörld"},
		{"escape sequence", "a\x1b[2Jb", `a\x1b[2Jb`, `a\x1b[2Jb`},
		{"bidirectional control", "a\u202eb", "a\\u202eb", "a\\u202eb"},
		{"invalid UTF-8", "a\xffb", `a\xffb`, `a\xffb`},
		{"carriage return", "a\rb", `a\rb`, `a\rb`},
		{"newline and tab", "a\n\tb", `a\n\tb`, "a\n\tb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Line(tt.in); got != tt.line {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.line)
			}
			if got := Lines(tt.in); got != tt.lines {
				t.Errorf("Lines(%q) = %q, want %q", tt.in, got, tt.lines)
			}
		})
	}
}

func TestScreenKeepsStylingOnly(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain text is unchanged", "a\n\tb", "a\n\tb"},
		{"SGR styling is kept", "\x1b[1;38;5;12mtitle\x1b[0m\n\x1b[38:2:1:2:3mx\x1b[m", "\x1b[1;38;5;12mtitle\x1b[0m\n\x1b[38:2:1:2:3mx\x1b[m"},
		{"clear screen", "a\x1b[2Jb", `a\x1b[2Jb`},
		{"window title", "a\x1b]0;x\x07b", `a\x1b]0;x\ab`},
		{"cursor movement", "\x1b[3;1H", `\x1b[3;1H`},
		{"unterminated SGR", "a\x1b[1", `a\x1b[1`},
		{"C1 control sequence introducer", "a\u009b2Jb", `a\u009b2Jb`},
		{"bidirectional and format controls", "a\u202eb\u200bc", `a\u202eb\u200bc`},
		{"carriage return", "a\rb", `a\rb`},
		{"invalid UTF-8", "a\xffb", `a\xffb`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Screen(tt.in); got != tt.want {
				t.Errorf("Screen(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// JSON leaves what encoding/json wrote readable, escapes what it left raw, and
// changes no value.
func TestJSON(t *testing.T) {
	for in, want := range map[string]string{
		"plain <b> \u7530\u4e2d \U0001f600": `"plain \u003cb\u003e ` + "\u7530\u4e2d \U0001f600" + `"`,
		"\x1b[2J\n":                         `"\u001b[2J\n"`,
		"\x7f\u009b2J\u202e\u200b\u00a0":    `"\u007f\u009b2J\u202e\u200b\u00a0"`,
		"\U000e0001\\\"":                    `"\udb40\udc01\\\""`,
	} {
		document, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		got := JSON(document)
		var back string
		if err := json.Unmarshal(got, &back); err != nil || back != in || string(got) != want {
			t.Errorf("JSON(%s) = %s, want %s; decodes to %q, %v", document, got, want, back, err)
		}
	}
	if indented := "{\n  \"a\": 1\n}"; string(JSON([]byte(indented))) != indented {
		t.Error("the whitespace between values changed")
	}
}

// PrintableASCII holds for printable ASCII only: no control, no character
// beyond ASCII however printable, and no invalid byte.
func TestPrintableASCII(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"", true}, {"ops laptop", true}, {` !"#~`, true},
		{"\u7530\u4e2d", false}, {"phone \U0001f600", false}, {"a\u2e3bb", false}, {"e\u0301", false},
		{"a\nb", false}, {"a\tb", false}, {"a\x1b[2Jb", false}, {"a\x7fb", false},
		{"a\u0085b", false}, {"a\u202eb", false}, {"a\u00a0b", false}, {"a\xffb", false},
	} {
		if got := PrintableASCII(tc.s); got != tc.want {
			t.Errorf("PrintableASCII(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}
