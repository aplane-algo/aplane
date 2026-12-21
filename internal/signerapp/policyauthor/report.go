// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyauthor

import "time"

// The reports of check and try as JSON: appolicy prints them with --json, and
// apdeploy's check_policy and try_policy tools return them.

// CheckFile is one file of a check.
type CheckFile struct {
	Path        string `json:"path"`
	State       string `json:"state"`
	Key         string `json:"key,omitempty"`
	Role        string `json:"role,omitempty"`
	HadComments bool   `json:"had_comments,omitempty"`
}

// CheckReport is what checking a workspace found.
type CheckReport struct {
	Files    []CheckFile `json:"files"`
	Problems []Problem   `json:"problems"`
	Errors   int         `json:"errors"`
	Warnings int         `json:"warnings"`
	// Context says what the documents were checked against.
	Context string `json:"context"`
}

// NewCheckReport reports a checked workspace.
func NewCheckReport(w *Workspace, now time.Time) CheckReport {
	report := CheckReport{Files: []CheckFile{}, Problems: []Problem{}, Context: w.Node.Describe(now)}
	for _, f := range w.Files {
		report.Files = append(report.Files, CheckFile{Path: f.Path, State: f.State.String(), Key: f.Key, Role: string(f.Role), HadComments: f.HadComments})
	}
	for _, p := range w.AllProblems() {
		report.Problems = append(report.Problems, p)
		if p.Severity == SeverityError {
			report.Errors++
		} else {
			report.Warnings++
		}
	}
	return report
}

// TryViolation is one rule that rejects a tried transaction.
type TryViolation struct {
	RuleID  string `json:"rule_id"`
	Message string `json:"message"`
}

// ExternalChecksReport is what follows a cosigner policy that would sign
// under a document with external checks: the checks that apply, the lookups
// the cosigner would make, the units judged on the answers given and those
// still to decide, and the refusal the cosigner would report.
type ExternalChecksReport struct {
	Apply   []string         `json:"apply"`
	Lookups []LookupReport   `json:"lookups"`
	Judged  []JudgmentReport `json:"judged"`
	Pending []UnitReport     `json:"pending"`
	Refusal *RefusalReport   `json:"refusal,omitempty"`
}

// LookupReport is a TryLookup.
type LookupReport struct {
	Source string   `json:"source"`
	Path   string   `json:"path"`
	Checks []string `json:"checks"`
}

// UnitReport is a TryUnit.
type UnitReport struct {
	Check  string `json:"check"`
	Unit   string `json:"unit"`
	Source string `json:"source"`
	Path   string `json:"path"`
}

// JudgmentReport is a TryJudgment; its result is pass or fail.
type JudgmentReport struct {
	UnitReport
	Result         string `json:"result"`
	RuleID         string `json:"rule_id,omitempty"`
	Detail         string `json:"detail,omitempty"`
	EchoUnverified bool   `json:"echo_unverified,omitempty"`
}

// RefusalReport is the refusal the cosigner would report.
type RefusalReport struct {
	RuleID string `json:"rule_id"`
	Check  string `json:"check"`
	Unit   string `json:"unit"`
	Source string `json:"source"`
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail"`
}

// TryReport is what a document decides for a tried transaction.
type TryReport struct {
	File           string                `json:"file"`
	Role           string                `json:"role"`
	Key            string                `json:"key"`
	Outcome        string                `json:"outcome"`
	RuleID         string                `json:"rule_id,omitempty"`
	Violations     []TryViolation        `json:"violations,omitempty"`
	ExternalChecks *ExternalChecksReport `json:"external_checks,omitempty"`
	Summary        string                `json:"summary"`
	Assumes        []string              `json:"assumes"`
}

// NewTryReport reports result, what f's document decides.
func NewTryReport(f *File, result TryResult) TryReport {
	report := TryReport{
		File:           f.Path,
		Role:           string(result.Role),
		Key:            f.Key,
		Outcome:        result.OutcomeWord(),
		RuleID:         result.RuleID,
		ExternalChecks: externalReport(result.ExternalChecks),
		Summary:        result.Summary,
		Assumes:        result.Assumes,
	}
	for _, v := range result.Violations {
		report.Violations = append(report.Violations, TryViolation{RuleID: v.RuleID, Message: v.Message})
	}
	return report
}

func externalReport(x *TryExternalChecks) *ExternalChecksReport {
	if x == nil {
		return nil
	}
	out := &ExternalChecksReport{
		Apply:   append([]string{}, x.Apply...),
		Lookups: []LookupReport{}, Judged: []JudgmentReport{}, Pending: []UnitReport{},
	}
	for _, l := range x.Lookups {
		out.Lookups = append(out.Lookups, LookupReport{Source: l.Source, Path: l.Path, Checks: append([]string{}, l.Checks...)})
	}
	for _, j := range x.Judged {
		result := "fail"
		if j.Passed {
			result = "pass"
		}
		out.Judged = append(out.Judged, JudgmentReport{UnitReport: UnitReport(j.TryUnit), Result: result, RuleID: j.RuleID, Detail: j.Detail, EchoUnverified: j.EchoUnverified})
	}
	for _, u := range x.Pending {
		out.Pending = append(out.Pending, UnitReport(u))
	}
	if r := x.Refusal; r != nil {
		out.Refusal = &RefusalReport{RuleID: r.RuleID(), Check: r.CheckID, Unit: r.Unit, Source: r.Source, Path: r.Path, Detail: r.Detail}
	}
	return out
}
