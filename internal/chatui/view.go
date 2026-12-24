// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

var (
	youStyle      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	modelStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	callStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	selectedStyle = lipgloss.NewStyle().Reverse(true)
	noticeStyle   = lipgloss.NewStyle().Italic(true).Foreground(lipgloss.Color("244"))
	blockStyle    = lipgloss.NewStyle().Border(lipgloss.NormalBorder(), false, false, false, true).BorderForeground(lipgloss.Color("244")).PaddingLeft(1)
	consentStyle  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("11")).Padding(0, 1)
	questionStyle = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("14")).Padding(0, 1)
	hintStyle     = lipgloss.NewStyle().Reverse(true)
	headingStyle  = lipgloss.NewStyle().Bold(true).Underline(true)
	boldStyle     = lipgloss.NewStyle().Bold(true)
	codeStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	ruleStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	statusStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("250"))
)

// gutter is the width of the column that names who speaks.
const gutter = 7

// maxDetail bounds what an expanded call shows.
const maxDetail = 16 << 10

func (w *window) View() string {
	if w.tooSmall() {
		return termsafe.Screen(lipgloss.NewStyle().MaxWidth(w.width).MaxHeight(w.height).Render(fmt.Sprintf(
			"Window too small\n\nThe chat needs at least %dx%d; this window is %dx%d.\nEnlarge the window to continue.\n\nctrl+c: cancel the turn · ctrl+d: leave",
			minWidth, minHeight, w.width, w.height)))
	}
	width := max(w.width, minWidth)
	rule := ruleStyle.Render(strings.Repeat("─", width))
	composer := strings.Repeat("\n", composerRows-1)
	if w.state != windowConsent && w.asked == nil {
		composer = w.composer.View()
	}
	return termsafe.Screen(strings.Join([]string{w.header(width), rule, w.viewport.View(), rule, w.statusLine(width), composer}, "\n"))
}

// header is the host's, its right side cut to half the width, then its
// left to the rest.
func (w *window) header(width int) string {
	left, right := w.session.Header()
	right = lipgloss.NewStyle().MaxWidth(width / 2).Render(right)
	left = lipgloss.NewStyle().MaxWidth(max(width-lipgloss.Width(right)-2, 1)).Render(" " + left)
	return left + strings.Repeat(" ", max(width-lipgloss.Width(left)-lipgloss.Width(right), 1)) + right
}

// statusLine is what the window is doing, then the host's account of the
// session.
func (w *window) statusLine(width int) string {
	activity := w.activity
	switch {
	case w.state == windowConsent:
		activity = "allow this chat? " + w.pickText() + " · esc: leave"
	case w.state == windowLeaving:
		activity = "leave while a turn runs? " + w.pickText() + " · esc: stay"
	case w.asked != nil:
		// Its prompt is its last line, so whether that is in view is said here.
		activity = "question below"
		if below := w.linesBelow(); below > 0 {
			activity = "pgdown: " + moreLines(below)
		}
		activity += " · " + w.pickText() + " · esc: no · ctrl+c: cancel"
	case w.hostActivity != "" && !w.cancelling:
		activity = w.hostActivity
	}
	parts := []string{activity}
	if status := w.session.StatusLine(); status != "" && w.state != windowConsent {
		parts = append(parts, status)
	}
	if w.transcriptKeys {
		parts = append(parts, "up/down enter: calls · tab: back")
	}
	return statusStyle.MaxWidth(width).Render(" " + strings.Join(parts, " · "))
}

// pickText is how to answer the yes-or-no question the window asks, or
// the answer picked and, once it has settled, that enter gives it.
func (w *window) pickText() string {
	switch {
	case w.picked == 0:
		return "y or n, then enter"
	case !w.settled:
		return string(w.picked)
	}
	return string(w.picked) + " · enter to answer"
}

// body is the transcript, or while the person is asked, the consent.
func (w *window) body() string {
	width := w.viewport.Width
	if w.state == windowConsent {
		text := strings.TrimRight(w.consent.Text, "\n") + "\n\ny, then enter: allow this chat with these settings · n, then enter, or esc: leave"
		return consentStyle.Width(width - 2).Render(text)
	}
	rendered := make([]string, len(w.entries), len(w.entries)+1)
	top := 0
	for i := range w.entries {
		rendered[i] = w.renderEntry(i, width)
		top += lipgloss.Height(rendered[i])
	}
	if w.asked != nil {
		rendered = append(rendered, w.renderQuestion(width, top))
	}
	return strings.Join(rendered, "\n")
}

// renderQuestion is the question the turn waits on, below the transcript
// at line top: what it is about, then the prompt, escaped, with a hint
// above the prompt while some of it is out of view.
func (w *window) renderQuestion(width, top int) string {
	q := w.asked
	text := strings.TrimRight(termsafe.Lines(q.Text), "\n")
	if text != "" {
		text += "\n\n"
	}
	prompt := boldStyle.Render(termsafe.Line(q.Prompt))
	if q.plain == "" || q.width != width {
		q.plain, q.width, q.rendered = questionStyle.Width(width-2).Render(text+prompt), width, ""
		q.height = lipgloss.Height(q.plain)
	}
	q.top = top
	hint := w.questionHint()
	if hint == "" {
		q.hint = ""
		return q.plain
	}
	if q.rendered == "" || q.hint != hint {
		q.rendered, q.hint = questionStyle.Width(width-2).Render(text+hintStyle.Render(hint)+"\n"+prompt), hint
	}
	return q.rendered
}

// scrollTo shows entry i when it is out of view.
func (w *window) scrollTo(i int) {
	line := 0
	for j := range i {
		line += lipgloss.Height(w.renderEntry(j, w.viewport.Width))
	}
	if line < w.viewport.YOffset || line >= w.viewport.YOffset+w.viewport.Height {
		w.viewport.SetYOffset(line)
	}
}

func (w *window) renderEntry(i, width int) string {
	item := w.entries[i]
	body := width - gutter
	switch item.kind {
	case entryYou:
		return speaker(youStyle.Render("you"), lipgloss.NewStyle().Width(body).Render(termsafe.Lines(item.text)))
	case entryModel:
		return speaker(modelStyle.Render("model"), markdown(modelText(item.text), body))
	case entryCall:
		return w.renderCall(i, item, body)
	case entryBlock:
		return indent(blockStyle.Width(body - 2).Render(item.text))
	}
	return indent(noticeStyle.Width(body).Render(item.text))
}

func (w *window) renderCall(i int, item *entry, body int) string {
	view := w.session.Call(item.call, item.finished)
	marker := "▸"
	if item.expanded {
		marker = "▾"
	}
	outcome := view.Outcome
	if item.finished == nil && outcome == "" {
		outcome = "running"
	}
	left := lipgloss.NewStyle().MaxWidth(max(body-lipgloss.Width(outcome)-2, 1)).Render(marker + " " + view.Line)
	line := left + strings.Repeat(" ", max(body-lipgloss.Width(left)-lipgloss.Width(outcome), 1)) + outcome
	if i == w.selected {
		line = selectedStyle.Render(line)
	} else {
		line = callStyle.Render(line)
	}
	parts := []string{indent(line)}
	if item.expanded && view.Detail != "" {
		detail := view.Detail
		if len(detail) > maxDetail {
			detail = strings.ToValidUTF8(detail[:maxDetail], "") + fmt.Sprintf("\n... %d KiB more", (len(view.Detail)-maxDetail)>>10)
		}
		parts = append(parts, indent("  "+strings.ReplaceAll(blockStyle.Width(body-4).Render(detail), "\n", "\n  ")))
	}
	return strings.Join(parts, "\n")
}

// speaker is text beside who said it, in the gutter.
func speaker(who, text string) string {
	lines := strings.Split(text, "\n")
	for i := range lines {
		if i == 0 {
			lines[i] = who + strings.Repeat(" ", max(gutter-lipgloss.Width(who), 1)) + lines[i]
		} else {
			lines[i] = strings.Repeat(" ", gutter) + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}

func indent(text string) string {
	return speaker("", text)
}

var (
	boldPattern = regexp.MustCompile(`\*\*([^*\n]+)\*\*`)
	codePattern = regexp.MustCompile("`([^`\n]+)`")
	listPattern = regexp.MustCompile(`^(\s*)([-*]|\d+\.) (.*)$`)
)

// markdown is the model's text, already escaped, lightly rendered to
// width: headings, bold, inline code, lists and fenced code.
func markdown(text string, width int) string {
	var out []string
	code := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			code = !code
			continue
		}
		if code {
			out = append(out, codeStyle.Width(width).Render(line))
			continue
		}
		if heading := strings.TrimLeft(line, "#"); heading != line && strings.HasPrefix(heading, " ") {
			out = append(out, headingStyle.Width(width).Render(strings.TrimSpace(heading)))
			continue
		}
		if item := listPattern.FindStringSubmatch(line); item != nil {
			bullet := item[1] + "• "
			if item[2] != "-" && item[2] != "*" {
				bullet = item[1] + item[2] + " "
			}
			wrapped := lipgloss.NewStyle().Width(max(width-lipgloss.Width(bullet), 1)).Render(inline(item[3]))
			out = append(out, bullet+strings.ReplaceAll(wrapped, "\n", "\n"+strings.Repeat(" ", lipgloss.Width(bullet))))
			continue
		}
		out = append(out, lipgloss.NewStyle().Width(width).Render(inline(line)))
	}
	return strings.Join(out, "\n")
}

func inline(line string) string {
	line = codePattern.ReplaceAllStringFunc(line, func(match string) string { return codeStyle.Render(match[1 : len(match)-1]) })
	return boldPattern.ReplaceAllStringFunc(line, func(match string) string { return boldStyle.Render(match[2 : len(match)-2]) })
}

// cutOffText is what the person is told of a reply cut off at the output
// limit.
func cutOffText(e modelask.CutOff) string {
	text := "The model's reply was cut off at the provider's output limit, so it was not kept"
	switch {
	case e.Calls == 1:
		text += " and its call did not run"
	case e.Calls > 1:
		text += fmt.Sprintf(" and none of its %d calls ran", e.Calls)
	}
	return text + ". The model was asked to write less in one reply."
}

// tooManyCallsText is what the person is told of a reply that asked for
// more calls than the turn had left.
func tooManyCallsText(e modelask.TooManyCalls) string {
	return fmt.Sprintf("The model's reply asked for %d tool calls with %d left in the turn, so it was not kept and none of them ran. The model was asked to make fewer.", e.Calls, e.Left)
}

// modelText is the model's text as it is shown: escaped, its Unicode
// spaces, such as the narrow no-break spaces some models put between
// numbers and units, as plain spaces, so they are not escaped too.
func modelText(text string) string {
	return termsafe.Lines(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Zs, r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(text)))
}
