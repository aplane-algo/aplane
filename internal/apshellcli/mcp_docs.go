// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/docassets"

	"github.com/mark3labs/mcp-go/mcp"
)

// docDir is the on-disk location, relative to the client data directory, where
// an installation may ship or update bundled reference docs. Files here take
// precedence over the copies embedded in the binary, so docs can be refreshed
// without a rebuild.
const docDir = "docs"

// docFullLimit is the size up to which doc returns a document whole when no
// section is asked for. A longer one comes back as its outline, so a model
// fetches the part it needs instead of paying for the whole document on every
// later turn.
const docFullLimit = 16 << 10

// docEntry is one row in the bundled reference-doc index.
type docEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	KB          int    `json:"kb"`
}

// resolveDocName validates and normalizes a requested doc name: it strips a
// trailing ".md", rejects empty names and anything containing a path separator
// or "..", and returns the bare name plus its file form.
func resolveDocName(name string) (bare, file string, err error) {
	bare = strings.TrimSpace(name)
	bare = strings.TrimSuffix(bare, ".md")
	if bare == "" {
		return "", "", fmt.Errorf("doc name is required")
	}
	if strings.ContainsAny(bare, `/\`) || strings.Contains(bare, "..") {
		return "", "", fmt.Errorf("invalid doc name %q", name)
	}
	return bare, bare + ".md", nil
}

// readDoc returns the content of a bundled reference doc by name, preferring an
// on-disk copy under <dataDir>/docs and falling back to the embedded curated
// copy.
func readDoc(dataDir, name string) (string, error) {
	bare, file, err := resolveDocName(name)
	if err != nil {
		return "", err
	}
	if dataDir != "" {
		if data, err := os.ReadFile(filepath.Join(dataDir, docDir, file)); err == nil {
			return string(data), nil
		}
	}
	if data, err := fs.ReadFile(docassets.CuratedDocs(), file); err == nil {
		return string(data), nil
	}
	return "", fmt.Errorf("doc %q is not one of the bundled docs; call doc with no name to list them", bare)
}

// listDocs returns the available reference docs — the embedded curated set plus
// any extra .md files shipped under <dataDir>/docs — each with a one-line
// description taken from the document's first level-1 heading. Disk copies
// override embedded ones of the same name.
func listDocs(dataDir string) []docEntry {
	docs := map[string]docEntry{}
	add := func(file string, data []byte) {
		name := strings.TrimSuffix(file, ".md")
		docs[name] = docEntry{Name: name, Description: firstHeading(string(data)), KB: (len(data) + 1023) >> 10}
	}

	curated := docassets.CuratedDocs()
	_ = fs.WalkDir(curated, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return nil
		}
		data, _ := fs.ReadFile(curated, p)
		add(path.Base(p), data)
		return nil
	})
	if dataDir != "" {
		dir := filepath.Join(dataDir, docDir)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
					continue
				}
				data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
				add(e.Name(), data)
			}
		}
	}

	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]docEntry, 0, len(names))
	for _, n := range names {
		out = append(out, docs[n])
	}
	return out
}

// firstHeading returns the text of the first Markdown level-1 heading, or "".
func firstHeading(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "# ") {
			return strings.TrimSpace(line[2:])
		}
	}
	return ""
}

// mcpDocResult builds the MCP result for the "doc" tool: a JSON index of the
// available docs when name is empty; otherwise the named document's section
// when one is asked for, the whole document when it is short or full is set,
// and its outline when it is long.
func mcpDocResult(dataDir, name, section string, full bool) *mcp.CallToolResult {
	if strings.TrimSpace(name) == "" {
		if strings.TrimSpace(section) != "" {
			return mcp.NewToolResultError("section needs a doc name")
		}
		data, err := json.Marshal(listDocs(dataDir))
		if err != nil {
			return mcp.NewToolResultError(err.Error())
		}
		return mcp.NewToolResultText(string(data))
	}
	content, err := readDoc(dataDir, name)
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	bare, _, _ := resolveDocName(name)
	headings := docHeadings(strings.Split(content, "\n"))
	if strings.TrimSpace(section) != "" {
		text, err := docSection(bare, content, headings, section)
		if err != nil {
			return mcp.NewToolResultError(err.Error())
		}
		return mcp.NewToolResultText(text)
	}
	if full || len(content) <= docFullLimit || len(headings) == 0 {
		return mcp.NewToolResultText(content)
	}
	return mcp.NewToolResultText(docOutline(bare, content, headings))
}

// docHeading is one Markdown heading of a document and the section it starts,
// which runs to the next heading of the same level or higher.
type docHeading struct {
	level      int
	text       string
	start, end int // line range of the section, subsections included
	// path is the texts of the headings above it, below the title, then its
	// own.
	path []string
}

// docHeadings is the headings of lines, outside fenced code blocks, where a
// line beginning with # is code. The level-1 title is left out.
func docHeadings(lines []string) []docHeading {
	var headings []docHeading
	var stack []docHeading
	fence := ""
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fence = trimmed[:3]
			continue
		}
		level := len(line) - len(strings.TrimLeft(line, "#"))
		if level < 2 || level > 6 || !strings.HasPrefix(line[level:], " ") {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].level >= level {
			stack = stack[:len(stack)-1]
		}
		h := docHeading{level: level, text: strings.TrimSpace(strings.TrimRight(line[level:], "# ")), start: i}
		for _, above := range stack {
			h.path = append(h.path, above.text)
		}
		h.path = append(h.path, h.text)
		stack = append(stack, h)
		headings = append(headings, h)
	}
	for i := range headings {
		headings[i].end = len(lines)
		for _, next := range headings[i+1:] {
			if next.level <= headings[i].level {
				headings[i].end = next.start
				break
			}
		}
	}
	return headings
}

func sectionBytes(lines []string, h docHeading) int {
	n := 0
	for _, line := range lines[h.start:h.end] {
		n += len(line) + 1
	}
	return n
}

func kbText(n int) string {
	if n < 10<<10 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%d KB", (n+512)>>10)
}

// docOutline is a long document's headings, indented by level, each with the
// size of its section.
func docOutline(name, content string, headings []docHeading) string {
	lines := strings.Split(content, "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "%s is %s, so this is its outline. Fetch one section, with its subsections, by passing "+
		"section=\"<heading>\" (write \"Parent > Heading\" for a heading that appears more than once), "+
		"or the whole document with full=true.\n\n", name, kbText(len(content)))
	for _, h := range headings {
		fmt.Fprintf(&b, "%s- %s (%s)\n", strings.Repeat("  ", h.level-2), h.text, kbText(sectionBytes(lines, h)))
	}
	return b.String()
}

// docSection is the section of content that query names: a heading, or
// headings above it then it, joined by ">". A heading matches by its text,
// ignoring case, spacing and backticks, or else by the text's start.
func docSection(name, content string, headings []docHeading, query string) (string, error) {
	var want []string
	for _, part := range strings.Split(query, ">") {
		if part = normalizeHeading(part); part != "" {
			want = append(want, part)
		}
	}
	if len(want) == 0 {
		return "", fmt.Errorf("section %q names no heading", query)
	}
	matches := matchSections(headings, want, func(text, w string) bool { return text == w })
	if len(matches) == 0 {
		matches = matchSections(headings, want, strings.HasPrefix)
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no section %q in %s; doc name=%s without a section lists its headings", query, name, name)
	case 1:
		lines := strings.Split(content, "\n")
		return strings.Join(lines[matches[0].start:matches[0].end], "\n"), nil
	}
	paths := make([]string, len(matches))
	for i, h := range matches {
		paths[i] = strings.Join(h.path, " > ")
	}
	return "", fmt.Errorf("section %q matches %d sections in %s: %s. Pass one of these", query, len(matches), name, strings.Join(paths, "; "))
}

// matchSections is the headings whose own text matches the last of want and
// whose path above holds the rest of want in order.
func matchSections(headings []docHeading, want []string, match func(text, want string) bool) []docHeading {
	var out []docHeading
	for _, h := range headings {
		if !match(normalizeHeading(h.text), want[len(want)-1]) {
			continue
		}
		rest := want[:len(want)-1]
		for _, above := range h.path[:len(h.path)-1] {
			if len(rest) > 0 && match(normalizeHeading(above), rest[0]) {
				rest = rest[1:]
			}
		}
		if len(rest) == 0 {
			out = append(out, h)
		}
	}
	return out
}

func normalizeHeading(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " "))
}
