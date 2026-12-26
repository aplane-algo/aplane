// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package neteditor

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/netlang"
)

// names are a client's, with nothing saved but USDC.
type names struct{}

func (names) Networks() []string                   { return []string{"mainnet"} }
func (names) CheckNetwork(string) error            { return nil }
func (names) Alias(string) (string, bool)          { return "", false }
func (names) Set(name string) ([]string, error)    { return nil, fmt.Errorf("no set @%s", name) }
func (names) Asset(string, string) (uint64, error) { return 31566704, nil }
func (names) Decimals(uint64, string) (int, error) { return 6, nil }

type memoryFile struct {
	text   string
	saves  int
	refuse error
}

func (f *memoryFile) Name() string { return "mesh.net" }
func (f *memoryFile) Text() string { return f.text }
func (f *memoryFile) Check(text string) netlang.Problems {
	_, problems := netlang.Check([]byte(text), names{})
	return problems
}
func (f *memoryFile) Save(text string) error {
	if f.refuse != nil {
		return f.refuse
	}
	f.text = text
	f.saves++
	return nil
}

func open(t *testing.T, file *memoryFile) Model {
	t.Helper()
	m, err := New(file)
	if err != nil {
		t.Fatal(err)
	}
	return m.SetSize(80, 24)
}

// typed is m after text is typed, a line break as Enter.
func typed(m Model, text string) Model {
	for _, r := range text {
		if r == '\n' {
			m = press(m, tea.KeyEnter)
		} else {
			m = m.Key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		}
	}
	return m
}

func press(m Model, keys ...tea.KeyType) Model {
	for _, key := range keys {
		m = m.Key(tea.KeyMsg{Type: key})
	}
	return m
}

func pasted(m Model, text string) Model {
	return m.Key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text), Paste: true})
}

func screen(m Model) string { return ansi.Strip(m.View()) }

func requireShown(t *testing.T, m Model, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(screen(m), want) {
			t.Fatalf("no %q in:\n%s", want, screen(m))
		}
	}
}

const mesh = `aplane network v1
network mainnet
signer vault
account a, b : ed25519 anchor, guarded by falcon
account d : falcon, unrestricted
a, b may send algo to each other
a, b may be rekeyed only to d
a, b fee at most 0.01 algo
`

func TestNewFileIsWrittenAsTyped(t *testing.T) {
	file := &memoryFile{}
	m := open(t, file)
	requireShown(t, m, "  1 "+netlang.Header, "new file", "still needed: the network, the signer, an account")
	if m.Modified() || !press(m, tea.KeyCtrlX).Done() {
		t.Fatal("a new file with nothing typed asks before leaving")
	}
	m = typed(m, "network mainnet\nsigner vault\naccount a, b : ed25519 anchor, guarded by falcon\naccount c : falcon, bounded\nc fee at most 0.01 algo")
	requireShown(t, m, "modified", "still needed for a, b: what it may send, whether it may be rekeyed, a fee limit",
		"still needed for c: what it may send, whether it may be rekeyed")
	if file.saves != 0 {
		t.Fatal("typing wrote the file")
	}
	m = press(m, tea.KeyCtrlS)
	requireShown(t, m, "saved")
	if want := netlang.Header + "\nnetwork mainnet\nsigner vault\naccount a, b : ed25519 anchor, guarded by falcon\naccount c : falcon, bounded\nc fee at most 0.01 algo\n"; file.text != want {
		t.Fatalf("saved %q, want %q", file.text, want)
	}
	if m.Modified() || !press(m, tea.KeyCtrlX).Done() {
		t.Fatal("a saved file asks before leaving")
	}
}

// What is wrong is said by line, and is gone once it is put right.
func TestProblemsFollowTheText(t *testing.T) {
	m := open(t, &memoryFile{text: mesh})
	requireShown(t, m, "The network is complete.")
	m = typed(press(m, tea.KeyCtrlEnd), "a fee at mist 1 algo")
	requireShown(t, m, "line 9: not a statement of the language (ctrl+g lists them)")
	m = typed(press(m, tea.KeyCtrlU), "x may send algo to d")
	requireShown(t, m, "line 9: ")
	m = press(m, tea.KeyCtrlU)
	requireShown(t, m, "The network is complete.")
	if m.Modified() {
		t.Fatal("text put back as it was counts as modified")
	}
}

func TestLeavingAsksAboutChanges(t *testing.T) {
	for name, tt := range map[string]struct {
		answer      rune
		done, saved bool
	}{
		"yes":           {'y', true, true},
		"no":            {'n', true, false},
		"another key":   {'q', false, false},
		"a paste of ys": {0, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, leave := range []tea.KeyType{tea.KeyCtrlX, tea.KeyCtrlC} {
				file := &memoryFile{text: mesh}
				m := press(typed(open(t, file), "# "), leave)
				requireShown(t, m, "Save the changes to mesh.net?", "y: save · n: discard")
				if m.Done() {
					t.Fatal("left before the answer")
				}
				if tt.answer == 0 {
					m = pasted(m, "y")
				} else {
					m = typed(m, string(tt.answer))
				}
				if m.Done() != tt.done || (file.saves == 1) != tt.saved {
					t.Fatalf("done %v, %d saves", m.Done(), file.saves)
				}
				if !tt.done && m.input.Value() != "# "+mesh {
					t.Fatalf("the answer changed the text to %q", m.input.Value())
				}
			}
		})
	}
}

// A save that fails keeps the text and the editor, on the way out too.
func TestFailedSaveKeepsTheText(t *testing.T) {
	file := &memoryFile{text: mesh, refuse: errors.New("the disk is full")}
	m := press(typed(open(t, file), "# "), tea.KeyCtrlS)
	requireShown(t, m, "Not saved: the disk is full", "modified")
	m = typed(press(m, tea.KeyCtrlX), "y")
	requireShown(t, m, "Not saved: the disk is full")
	if m.Done() || !m.Modified() {
		t.Fatal("left without the changes being saved")
	}
	file.refuse = nil
	if m = typed(press(m, tea.KeyCtrlX), "y"); !m.Done() || file.text != "# "+mesh {
		t.Fatalf("saved %q", file.text)
	}
}

// The text the editor holds is the file's, or the file is not opened.
func TestFilesFromElsewhere(t *testing.T) {
	for name, tt := range map[string]struct {
		holds, saved string
	}{
		"CRLF":               {strings.ReplaceAll(mesh, "\n", "\r\n"), "x" + mesh},
		"tabs":               {"aplane network v1\n\tnetwork\tmainnet\n", "xaplane network v1\n    network    mainnet\n"},
		"no last newline":    {strings.TrimSuffix(mesh, "\n"), "x" + mesh},
		"other languages":    {"# réseau 田\n" + mesh, "x# réseau 田\n" + mesh},
		"an escape":          {"# \x1b[2J\n" + mesh, ""},
		"not UTF-8":          {"# \xff\n" + mesh, ""},
		"a line break of \r": {"# a\rb\n" + mesh, ""},
		"too many lines":     {strings.Repeat("\n", maxLines) + mesh, ""},
	} {
		t.Run(name, func(t *testing.T) {
			file := &memoryFile{text: tt.holds}
			m, err := New(file)
			if tt.saved == "" {
				if !errors.Is(err, ErrNotEditable) {
					t.Fatalf("New() error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if m.Modified() {
				t.Fatal("modified as it opens")
			}
			if press(typed(m, "x"), tea.KeyCtrlS); file.text != tt.saved {
				t.Fatalf("saved %q, want %q", file.text, tt.saved)
			}
		})
	}
}

func TestPaste(t *testing.T) {
	file := &memoryFile{}
	m := pasted(open(t, file), strings.ReplaceAll(strings.TrimPrefix(mesh, netlang.Header+"\n"), "\n", "\r"))
	requireShown(t, m, "The network is complete.")
	if press(m, tea.KeyCtrlS); file.text != mesh {
		t.Fatalf("saved %q", file.text)
	}
	before := m.input.Value()
	m = pasted(m, strings.Repeat("\r\n", maxLines))
	requireShown(t, m, "Not added: ")
	if m.input.Value() != before {
		t.Fatal("part of a refused paste is in the text")
	}
}

// The view is as large as the host gives it, whatever it shows, with the cursor
// in it.
func TestViewFitsItsSize(t *testing.T) {
	long := strings.Repeat("# a comment that is longer than any of these screens is wide, and so goes on in the next row of it 田田田\n", 120)
	wrong := strings.Repeat("wrong wrong wrong wrong wrong wrong wrong wrong wrong wrong\n", 30)
	for _, size := range [][2]int{{80, 24}, {48, 20}, {200, 60}, {20, 6}, {1, 1}} {
		for name, text := range map[string]string{"long": netlang.Header + "\n" + long, "wrong": netlang.Header + "\n" + wrong} {
			m := open(t, &memoryFile{text: text}).SetSize(size[0], size[1])
			for what, m := range map[string]Model{
				"top": m, "end": typed(press(m, tea.KeyCtrlEnd), "LAST"), "asking": press(typed(m, "x"), tea.KeyCtrlX), "syntax": press(m, tea.KeyCtrlG),
			} {
				lines := strings.Split(m.View(), "\n")
				if len(lines) != size[1] {
					t.Errorf("%s, %s at %v: %d rows", name, what, size, len(lines))
				}
				for _, line := range lines {
					if width := lipgloss.Width(line); width > size[0] {
						t.Errorf("%s, %s at %v: a row %d wide: %q", name, what, size, width, line)
					}
				}
				if what == "end" && size[1] >= 20 && !strings.Contains(screen(m), "LAST") {
					t.Errorf("%s at %v: the cursor is out of view:\n%s", name, size, screen(m))
				}
			}
		}
	}
	m := open(t, &memoryFile{text: netlang.Header + "\n" + wrong})
	requireShown(t, m, "line 2: not a statement", "… and 25 more")
}

func TestPagesMoveTheCursor(t *testing.T) {
	m := open(t, &memoryFile{text: netlang.Header + "\n" + strings.Repeat("# line\n", 100)})
	rows := m.input.Height()
	if m = press(m, tea.KeyPgDown, tea.KeyPgDown); m.input.Line() != 2*rows {
		t.Fatalf("two pages down is line %d, want %d", m.input.Line(), 2*rows)
	}
	requireShown(t, m, fmt.Sprintf("%3d # line", 2*rows+1))
	if m = press(m, tea.KeyPgUp); m.input.Line() != rows {
		t.Fatalf("a page up is line %d, want %d", m.input.Line(), rows)
	}
}

// A move back by a word stops at the start of the text, and a word that comes
// in one read is text though a key has its name.
func TestWordsAndKeys(t *testing.T) {
	m := open(t, &memoryFile{text: "\n" + mesh})
	m = m.Key(tea.KeyMsg{Type: tea.KeyLeft, Alt: true})
	for _, word := range []string{"home", "pgup", "ctrl+x"} {
		m = m.Key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(word)})
	}
	if got, want := m.text(), "homepgupctrl+x\n"+mesh; got != want || m.Done() {
		t.Fatalf("the text is %q", got)
	}
}

func TestEnterInALongFile(t *testing.T) {
	m := open(t, &memoryFile{text: mesh + strings.Repeat("\n", 1100)})
	before := m.input.LineCount()
	m = press(m, tea.KeyEnter, tea.KeyEnter)
	if got := m.input.LineCount(); got != before+2 {
		t.Fatalf("%d lines became %d", before, got)
	}
	if m = open(t, &memoryFile{text: "#" + strings.Repeat("\n", maxLines-1)}); m.input.LineCount() != maxLines {
		t.Fatalf("%d lines", m.input.LineCount())
	}
	requireShown(t, press(m, tea.KeyEnter), "Not added: ")
}

func TestSyntaxIsShownUntilAKey(t *testing.T) {
	m := press(open(t, &memoryFile{text: mesh}), tea.KeyCtrlG)
	requireShown(t, m, "NAMES may never be rekeyed", "any key: back")
	if m = typed(m, "x"); m.Modified() || strings.Contains(screen(m), "NAMES may") {
		t.Fatalf("the key that closes the syntax:\n%s", screen(m))
	}
}

// A character that would act on the terminal is shown as its code.
func TestViewEscapesWhatDoesNotPrint(t *testing.T) {
	hidden := "# " + string(rune(0x202e)) + "x"
	m := open(t, &memoryFile{text: mesh + hidden + "\n"})
	if view := m.View(); strings.ContainsRune(view, 0x202e) || !strings.Contains(ansi.Strip(view), `\u202e`) {
		t.Fatalf("the view is %q", view)
	}
}
