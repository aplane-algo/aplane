// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/aplane-algo/aplane/internal/netlang"
)

// Proposal is a call a chat's model made that writes on a node, put to the
// person before anything is written. Nothing in it is the model's word for what
// the call does: the files are as they are in the workspace, and the rest is
// made from them, the nodes and the call's own arguments.
type Proposal struct {
	Tool string
	// File is the deployment to apply, first in Files, which has every file it
	// is made of. For file_change Files are the policy documents.
	File  string
	Files []ProposedFile
	// Network is what a network file means.
	Network *netlang.Description
	// Plan is what the apply would do.
	Plan *Plan
	// Arguments are those of a call that applies no file.
	Arguments any
	// Aliases are, once an apply is done, names to save in apshell.
	Aliases []SuggestedAlias
}

// ProposedFile is a file a proposal is made of.
type ProposedFile struct {
	Path, Content string
}

// AgreeFunc puts a proposal to the person and reports whether they said yes. An
// error is no answer.
type AgreeFunc func(ctx context.Context, proposal Proposal) (bool, error)

// setAgree makes the tools a chat's, whose person agree asks.
func (t *Toolset) setAgree(agree AgreeFunc) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.agree = agree
}

// agreed puts proposal to the person, if the tools are a chat's, and fails
// unless they say yes. An MCP client asks its own user before it calls a tool.
func (t *Toolset) agreed(ctx context.Context, proposal Proposal) error {
	if t.agree == nil {
		return nil
	}
	yes, err := t.agree(ctx, proposal)
	switch {
	case err != nil:
		return &toolFailure{code: ToolInterrupted, text: "the person was asked, and gave no answer: nothing was written"}
	case !yes:
		return &toolFailure{code: ToolDeclined, text: "the person was shown exactly what this call does, and said no: nothing was written. Ask them what to change"}
	}
	return nil
}

// agreedPlan is the plan of file that the person agreed to, or nil if the tools
// are no chat's.
func (t *Toolset) agreedPlan(ctx context.Context, file string) (*Plan, error) {
	if t.agree == nil {
		return nil, nil
	}
	ws := t.workspace.forTool()
	job, err := t.agent.openDeployment(ws, file)
	if err != nil {
		return nil, err
	}
	plan, err := job.plan(ctx)
	if err != nil {
		return nil, err
	}
	proposal := Proposal{Tool: "deployment_apply", File: file, Files: []ProposedFile{{file, string(ws.read[file])}}, Plan: &plan}
	for _, path := range slices.Sorted(maps.Keys(ws.read)) {
		if path != file {
			proposal.Files = append(proposal.Files, ProposedFile{path, string(ws.read[path])})
		}
	}
	if job.network != nil {
		description := job.network.Describe()
		proposal.Network = &description
	}
	return &plan, t.agreed(ctx, proposal)
}

// agreedChange has the person agree to a change's arguments and documents.
func (t *Toolset) agreedChange(ctx context.Context, p fileChangeParams, docs []desiredDocument) error {
	proposal := Proposal{Tool: "file_change", Arguments: p}
	for _, doc := range docs {
		var content bytes.Buffer
		if json.Indent(&content, doc.doc, "", "  ") != nil {
			content.Reset()
			content.Write(doc.doc)
		}
		proposal.Files = append(proposal.Files, ProposedFile{doc.path, content.String()})
	}
	return t.agreed(ctx, proposal)
}

// offerAliases saves the names an apply suggests for apshell, if the person
// says so. It leaves none for the model to bring up again once they answered.
func (t *Toolset) offerAliases(ctx context.Context, result *ApplyResult) error {
	if t.agree == nil || len(result.Aliases) == 0 {
		return nil
	}
	yes, err := t.agree(ctx, Proposal{Tool: "deployment_apply", Aliases: result.Aliases})
	if err != nil {
		return nil
	}
	offered := result.Aliases
	result.Aliases = nil
	if yes {
		_, err = t.agent.SaveAliases(offered)
	}
	return err
}
