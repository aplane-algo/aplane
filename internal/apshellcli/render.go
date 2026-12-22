// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/appresult"
	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/keytypeux"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

type toggleOutcome struct {
	appresult.Toggle
	Warning string
}

func renderKeys(r *REPLState, keys appresult.Keys) {
	if len(keys.Keys) == 0 {
		r.println("No signable accounts found")
		return
	}
	for _, k := range keys.Keys {
		r.printf("%s [%s]%s\n", r.app().FormatAddress(k.Address), r.app().FormatKeyTypeForDisplay(k.Address, k.KeyType), formatTemplateProvenanceStatusSuffix(k.TemplateProvenanceStatus))
		if k.PolicyLabel != "" {
			r.printf("  %s\n", k.PolicyLabel)
		}
	}
}

func formatTemplateProvenanceStatusSuffix(templateProvenanceStatus string) string {
	if provenanceLabel := keytypeux.TemplateProvenanceLabel(templateProvenanceStatus); provenanceLabel != "" {
		return " [" + provenanceLabel + "]"
	}
	return ""
}

func renderToggle(r *REPLState, tr toggleOutcome) {
	if tr.Warning != "" {
		r.printf("Warning: %s\n", tr.Warning)
	}
	if !tr.Changed {
		state := "off"
		if tr.Enabled {
			state = "on"
		}
		r.printf("%s mode: %s\n", capitalize(tr.Name), state)
		return
	}
	if tr.Enabled {
		r.printf("✓ %s mode enabled\n", capitalize(tr.Name))
	} else {
		r.printf("✓ %s mode disabled\n", capitalize(tr.Name))
	}
}

func toggleProjection(tr toggleOutcome) interface{} {
	return struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}{tr.Name, tr.Enabled}
}

func renderLogLevel(r *REPLState, result appresult.LogLevel) {
	if result.Changed {
		r.printf("✓ Log level set to %s\n", result.Level)
		return
	}
	r.printf("Log level: %s\n", result.Level)
}

func logLevelProjection(result appresult.LogLevel) interface{} {
	return struct {
		Level string `json:"level"`
	}{result.Level}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return string(s[0]-32) + s[1:]
}

// PluginResult holds the output of an external plugin execution.
type PluginResult struct {
	appresult.Plugin
	humanSteps []pluginHumanStep
	// failedStepTxIDs are the IDs a failing step's submission returned with
	// its error. Only JS plugin()'s error reads them; they are not rendered.
	// The machine projection reports that step through Submissions.
	failedStepTxIDs []string
	// presentationShown is whether Presentation was already drawn before the
	// review of its group, so the final rendering does not repeat it.
	presentationShown bool
}

type pluginHumanStep struct {
	Output   string
	Warnings []apshellapp.Warning
}

// renderPluginResult draws a plugin's result. simulated is whether it ran in
// simulate mode, read when it ran.
func renderPluginResult(r *REPLState, pr *PluginResult, simulated bool) {
	for _, step := range pr.humanSteps {
		r.renderSubmissionOutput(step.Output)
		r.renderWarnings(step.Warnings)
	}
	if !pr.Success {
		return
	}
	if pr.Presentation != nil {
		if !pr.presentationShown {
			renderPluginPresentation(r.Out, pr.Presentation)
		}
	} else if pr.Message != "" {
		r.println(pr.Message)
	}
	if len(pr.TxIDs) > 0 {
		if simulated {
			r.println("\n✓ Transaction(s) simulated successfully!")
		} else {
			r.println("\n✓ Transaction(s) submitted successfully!")
		}
		for i, txID := range pr.TxIDs {
			r.printf("  [%d] %s\n", i+1, txID)
		}
	}
	for _, step := range pr.Steps {
		if step.Message != "" {
			r.println(step.Message)
		}
		for i, txID := range step.TxIDs {
			r.printf("  [%d] %s\n", i+1, txID)
		}
	}
}

func projectKeys(keys appresult.Keys) interface{} {
	type mcpKey struct {
		Address                  string `json:"address"`
		KeyType                  string `json:"key_type"`
		TemplateProvenanceStatus string `json:"template_provenance_status,omitempty"`
		TemplateProvenanceNote   string `json:"template_provenance_note,omitempty"`
		PolicyLabel              string `json:"policy_label,omitempty"`
	}
	result := make([]mcpKey, len(keys.Keys))
	for i, k := range keys.Keys {
		result[i] = mcpKey{
			Address:                  k.Address,
			KeyType:                  k.KeyType,
			TemplateProvenanceStatus: k.TemplateProvenanceStatus,
			TemplateProvenanceNote:   k.TemplateProvenanceNote,
			PolicyLabel:              k.PolicyLabel,
		}
	}
	return result
}

func renderPluginPresentation(w io.Writer, plugin *jsonrpc.Presentation) {
	if plugin == nil {
		return
	}
	presentation := escapedPresentation(plugin)

	needsLeadingBlank := false
	if presentation.Title != "" {
		_, _ = fmt.Fprintln(w, presentation.Title)
		needsLeadingBlank = true
	}
	if presentation.Summary != "" {
		if needsLeadingBlank {
			_, _ = fmt.Fprintln(w)
		}
		_, _ = fmt.Fprintln(w, presentation.Summary)
		needsLeadingBlank = true
	}

	for i, section := range presentation.Sections {
		if needsLeadingBlank || i > 0 {
			_, _ = fmt.Fprintln(w)
		}
		if section.Title != "" {
			_, _ = fmt.Fprintln(w, section.Title)
		}

		switch section.Kind {
		case "text":
			if section.Text != "" {
				_, _ = fmt.Fprintln(w, section.Text)
			}
		case "key_value":
			renderPluginKeyValueSection(w, section.Items)
		case "table":
			renderPluginTableSection(w, section.Columns, section.Rows)
		default:
			if section.Text != "" {
				_, _ = fmt.Fprintln(w, section.Text)
			}
		}
		needsLeadingBlank = true
	}
}

// escapedPresentation copies a plugin's presentation with its text escaped for
// the terminal, so a plugin cannot move the cursor or clear the screen, which
// matters most when its presentation is drawn above a review prompt.
func escapedPresentation(p *jsonrpc.Presentation) *jsonrpc.Presentation {
	out := &jsonrpc.Presentation{
		Title:    termsafe.Lines(p.Title),
		Summary:  termsafe.Lines(p.Summary),
		Sections: make([]jsonrpc.PresentationSection, len(p.Sections)),
	}
	for i, sec := range p.Sections {
		e := jsonrpc.PresentationSection{
			Kind:    sec.Kind,
			Title:   termsafe.Lines(sec.Title),
			Text:    termsafe.Lines(sec.Text),
			Items:   make([]jsonrpc.PresentationItem, len(sec.Items)),
			Columns: make([]string, len(sec.Columns)),
			Rows:    make([]jsonrpc.PresentationTableRow, len(sec.Rows)),
		}
		for j, item := range sec.Items {
			e.Items[j] = jsonrpc.PresentationItem{Label: termsafe.Line(item.Label), Value: termsafe.Line(item.Value)}
		}
		for j, c := range sec.Columns {
			e.Columns[j] = termsafe.Line(c)
		}
		for j, row := range sec.Rows {
			cells := make([]string, len(row.Cells))
			for k, c := range row.Cells {
				cells[k] = termsafe.Line(c)
			}
			e.Rows[j] = jsonrpc.PresentationTableRow{Cells: cells}
		}
		out.Sections[i] = e
	}
	return out
}

func renderPluginKeyValueSection(w io.Writer, items []jsonrpc.PresentationItem) {
	if len(items) == 0 {
		return
	}

	maxLabel := 0
	for _, item := range items {
		if len(item.Label) > maxLabel {
			maxLabel = len(item.Label)
		}
	}

	for _, item := range items {
		label := item.Label
		if label == "" {
			_, _ = fmt.Fprintln(w, item.Value)
			continue
		}
		_, _ = fmt.Fprintf(w, "%-*s  %s\n", maxLabel+1, label+":", item.Value)
	}
}

func renderPluginTableSection(w io.Writer, columns []string, rows []jsonrpc.PresentationTableRow) {
	if len(columns) == 0 {
		return
	}

	widths := make([]int, len(columns))
	for i, column := range columns {
		widths[i] = len(column)
	}
	for _, row := range rows {
		for i, cell := range row.Cells {
			if i >= len(widths) {
				break
			}
			if len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	for i, column := range columns {
		if i > 0 {
			_, _ = fmt.Fprint(w, "  ")
		}
		_, _ = fmt.Fprintf(w, "%-*s", widths[i], column)
	}
	_, _ = fmt.Fprintln(w)

	for i := range columns {
		if i > 0 {
			_, _ = fmt.Fprint(w, "  ")
		}
		_, _ = fmt.Fprint(w, strings.Repeat("-", widths[i]))
	}
	_, _ = fmt.Fprintln(w)

	for _, row := range rows {
		for i := range columns {
			if i > 0 {
				_, _ = fmt.Fprint(w, "  ")
			}
			cell := ""
			if i < len(row.Cells) {
				cell = row.Cells[i]
			}
			_, _ = fmt.Fprintf(w, "%-*s", widths[i], cell)
		}
		_, _ = fmt.Fprintln(w)
	}
}
