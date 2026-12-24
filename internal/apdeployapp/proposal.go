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
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// Proposal is a call a chat's model made that writes on a node, put to the
// person before anything is written. Nothing in it is the model's word for what
// the call does: the files are as they are in the workspace, and the rest is
// made from them, the nodes and the call's own arguments.
type Proposal struct {
	Tool string
	// Node is the node a call that applies no file writes on.
	Node *Node
	// File is the deployment to apply, first in Files, which has every file it
	// is made of. For file_change Files are the policy documents.
	File  string
	Files []ProposedFile
	// Network is what a network file means, and Policies what each policy
	// document of any other says.
	Network  *netlang.Description
	Policies []PolicyExplanation
	// Plan is what the apply would do.
	Plan *Plan
	// Arguments are those of a call that applies no file, and Subject the change
	// it would withdraw.
	Arguments any
	Subject   string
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

// apply is Agent.apply of file. In a chat the person agrees to its plan first,
// if that has anything to write; if not, nothing is asked or written.
func (t *Toolset) apply(ctx context.Context, file string) (ApplyResult, error) {
	if t.agree == nil {
		return t.agent.apply(ctx, t.workspace.forTool(), file, nil)
	}
	ws := t.workspace.forTool()
	job, err := t.agent.openDeployment(ws, file)
	if err != nil {
		return ApplyResult{}, err
	}
	plan, err := job.plan(ctx)
	if err != nil {
		return ApplyResult{}, err
	}
	if !plan.writes() {
		return ApplyResult{Writes: []Write{}, Plan: &plan, Next: nextSteps(plan), Aliases: t.agent.suggestAliases(file, job.network, plan)}, nil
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
	} else {
		for _, path := range job.bundle.PolicyFiles() {
			var explanation PolicyExplanation
			// Why a document is refused is in the plan.
			if data, err := explainPolicy(ws, PolicyFileParams{Path: path, Deployment: file}); err == nil && json.Unmarshal(data, &explanation) == nil {
				proposal.Policies = append(proposal.Policies, explanation)
			}
		}
	}
	if err := t.agreed(ctx, proposal); err != nil {
		return ApplyResult{}, err
	}
	return t.agent.apply(ctx, t.workspace.forTool(), file, &plan)
}

// agreedChange has the person agree to a change's arguments and documents.
func (t *Toolset) agreedChange(ctx context.Context, node Node, p fileChangeParams, docs []desiredDocument) error {
	proposal := Proposal{Tool: "file_change", Node: &node, Arguments: p}
	var builtin *policyauthor.NodeContext
	for _, doc := range docs {
		var content bytes.Buffer
		if json.Indent(&content, doc.doc, "", "  ") != nil {
			content.Reset()
			content.Write(doc.doc)
		}
		proposal.Files = append(proposal.Files, ProposedFile{doc.path, content.String()})
		proposal.Policies = append(proposal.Policies, PolicyExplanation{Path: doc.path, Explanation: policyauthor.Explain(doc.file.Document, builtin.Lookup())})
	}
	return t.agreed(ctx, proposal)
}

// offerAliases saves the names an apply suggests for apshell, if the person
// says so. Each is offered once, and then neither the chat nor the model brings
// it up again.
func (t *Toolset) offerAliases(ctx context.Context, result *ApplyResult) error {
	if t.agree == nil {
		return nil
	}
	offered := slices.DeleteFunc(result.Aliases, func(alias SuggestedAlias) bool { return slices.Contains(t.offered, alias) })
	result.Aliases = nil
	if len(offered) == 0 {
		return nil
	}
	yes, err := t.agree(ctx, Proposal{Tool: "deployment_apply", Aliases: offered})
	if err != nil {
		return nil
	}
	t.offered = append(t.offered, offered...)
	if yes {
		_, err = t.agent.SaveAliases(offered)
	}
	return err
}
