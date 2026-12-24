// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/deployment"
)

// DeploymentState is where a deployment stands as a whole.
type DeploymentState string

const (
	// StateConverged: every operation is matched, the rekeys included, and
	// every check was made in full. No change of the agent's is open then:
	// each is an operation that is not matched.
	StateConverged DeploymentState = "converged"
	// StatePending: apply, an operator or an account's holder has something
	// left to do, or a check was not made in full.
	StatePending DeploymentState = "pending"
	// StateBlocked: an operator or the file must act first.
	StateBlocked DeploymentState = "blocked"
	// StateConflict: a node holds something the file contradicts.
	StateConflict DeploymentState = "conflict"
)

// resolvedSuffix ends a resolved manifest's name, and no other file's.
const resolvedSuffix = ".resolved.yaml"

// ErrNotConverged refuses a resolved manifest for a deployment that is not
// converged: it would pin what is not yet what the file asks for.
var ErrNotConverged = errors.New("the deployment is not converged, so no resolved manifest was written")

// ErrFilesChanged refuses a resolved manifest when the files read again for it
// are not those the nodes were compared with.
var ErrFilesChanged = errors.New("the deployment's files changed while its nodes were read, so no resolved manifest was written")

// DeploymentStatusRequest names a deployment file, as PlanRequest does, and
// where to write its resolved manifest, or "" to write none: a new file
// beside the deployment's, its name ending in .resolved.yaml.
type DeploymentStatusRequest struct {
	File          string
	WriteResolved string
}

// DeploymentStatus is where a deployment stands, and what it hands to the
// people who run it.
type DeploymentStatus struct {
	State DeploymentState `json:"state"`
	// Agent is the agent, as its nodes name it: agent:SHA256:<fingerprint>.
	Agent string `json:"agent"`
	Plan  Plan   `json:"plan"`
	// OpenChanges is how many changes of the agent's an operator can still
	// approve, or a node is applying.
	OpenChanges int `json:"open_changes"`
	// Next are what is to be done now, and by whom.
	Next []NextStep `json:"next,omitempty"`
	// Handoff is what each node that was read holds of the deployment.
	Handoff []NodeHandoff `json:"handoff"`
	// HumanSteps are what only people can do, in the order to do it. They
	// are given once everything but the rekeys is in place: an account
	// funded or rekeyed before then answers to a policy that is not.
	HumanSteps []HumanStep `json:"human_steps,omitempty"`
	// StepNotes are what people are told with the human steps, in words.
	StepNotes []string `json:"step_notes,omitempty"`
	// Resolved is the resolved manifest, when one was written.
	Resolved *ResolvedManifest `json:"resolved,omitempty"`
}

// FileDigest is a file of the workspace and its SHA-256.
type FileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ResolvedManifest is the deployment file written with every key pinned, and
// the files it and the deployment file are read with: whoever keeps the
// deployment keeps them all.
type ResolvedManifest struct {
	FileDigest
	Files []FileDigest `json:"files"`
}

// DeploymentStatus reads a deployment and every node it uses, as Plan does,
// and the authorizers of the accounts it rekeys, and says where it stands. It
// writes nothing on any node, looks no asset up, and writes no file but the
// resolved manifest it is asked for.
//
// An error with a State is the resolved manifest's alone: the rest of the
// result holds.
func (a *Agent) DeploymentStatus(ctx context.Context, req DeploymentStatusRequest) (DeploymentStatus, error) {
	ws, err := openWorkspace(filepath.Dir(req.File), a.dir)
	if err != nil {
		return DeploymentStatus{}, err
	}
	defer ws.close()
	resolved := ""
	if req.WriteResolved != "" {
		if isNetworkFile(req.File) {
			// A resolved manifest names the policy files beside it, and a
			// network file has none.
			return DeploymentStatus{}, invalidArgument("a network file has no resolved manifest: write its deployment with apdeploy export, and resolve that")
		}
		if resolved, err = besideFile(req.WriteResolved, req.File); err != nil {
			return DeploymentStatus{}, err
		}
	}
	return a.deploymentStatus(ctx, ws, filepath.Base(req.File), resolved)
}

// deploymentStatus is DeploymentStatus of the deployment file name in ws,
// whose resolved manifest is written to the file resolved there.
func (a *Agent) deploymentStatus(ctx context.Context, ws *workspace, name, resolved string) (DeploymentStatus, error) {
	if resolved != "" {
		if err := ws.checkResolvedName(resolved); err != nil {
			return DeploymentStatus{}, err
		}
	}
	job, err := a.openDeployment(ws, name)
	if err != nil {
		return DeploymentStatus{}, err
	}
	targets, closeConnections := job.connect(ctx, nil)
	defer closeConnections()
	p := planDeployment(ctx, job.bundle, job.principal, targets, nil, false)
	if err := ctx.Err(); err != nil {
		return DeploymentStatus{}, err
	}
	status := p.status()
	status.Plan.Names = job.names()
	for i := range status.Handoff {
		// A node whose pins cannot be read was not connected to either, and
		// the status says why.
		status.Handoff[i].HostKeys, _ = pinnedFingerprints(targets[i].node)
	}
	if resolved == "" {
		return status, nil
	}
	if status.State != StateConverged {
		return status, ErrNotConverged
	}
	status.Resolved, err = job.writeResolved(ws.readAgain(), name, resolved, p.resolve)
	return status, err
}

// besideFile is the name of path, refused unless it is in file's directory.
func besideFile(path, file string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if file, err = filepath.Abs(file); err != nil {
		return "", err
	}
	if filepath.Dir(path) != filepath.Dir(file) {
		return "", fmt.Errorf("%w: the resolved manifest is written beside the deployment file, in %s, where the paths in it hold", ErrWorkspace, filepath.Dir(file))
	}
	return filepath.Base(path), nil
}

// checkResolvedName refuses a name for the resolved manifest that is not a
// resolved manifest's, or is not in the workspace's own directory.
func (w *workspace) checkResolvedName(name string) error {
	refused, characters := !strings.HasSuffix(name, resolvedSuffix) || strings.HasPrefix(name, ".") || strings.Contains(name, "/"), ""
	if w.drafts {
		_, err := draftPath(name)
		refused = refused || err != nil
		characters = fmt.Sprintf("; it holds only A-Z a-z 0-9 . _ and -, starts with a letter, a digit or _, and has at most %d characters", maxWorkspacePath)
	}
	if refused {
		return fmt.Errorf("%w: %q is no name for a resolved manifest: a new file in the workspace itself, not in a subdirectory, whose name ends in %s, such as deployment%s%s",
			ErrWorkspace, name, resolvedSuffix, resolvedSuffix, characters)
	}
	return nil
}

// writeResolved writes the resolved manifest to the file resolved, provided
// the files of the deployment name, read again from ws, still are what the
// nodes were compared with.
func (j *deploymentJob) writeResolved(ws *workspace, name, resolved string, resolve deployment.Resolver) (*ResolvedManifest, error) {
	data, err := j.bundle.Resolved(resolve)
	if err != nil {
		return nil, err
	}
	if _, err := loadDeployment(ws, name); err != nil || !slices.Equal(ws.digests(), j.files) {
		return nil, ErrFilesChanged
	}
	if err := ws.createFile(resolved, data); err != nil {
		return nil, err
	}
	return &ResolvedManifest{FileDigest: FileDigest{Path: resolved, SHA256: sha256Hex(data)}, Files: j.files}, nil
}

// status is where the deployment stands by p's plan.
func (p *planner) status() DeploymentStatus {
	handoffs := p.handoff()
	steps := p.humanSteps(handoffs)
	status := DeploymentStatus{
		State: p.state(), Agent: p.principal, Plan: p.plan,
		Next: nextSteps(p.plan), Handoff: handoffs, HumanSteps: steps, StepNotes: stepNotes(steps, p.principal),
	}
	for _, view := range p.views {
		for _, c := range view.changes {
			if isOpen(c) {
				status.OpenChanges++
			}
		}
	}
	return status
}

func (p *planner) state() DeploymentState {
	has := func(status OpStatus) bool {
		return slices.ContainsFunc(p.plan.Ops, func(op Op) bool { return op.Status == status })
	}
	switch {
	case has(StatusConflict):
		return StateConflict
	case has(StatusBlocked):
		return StateBlocked
	case len(p.plan.Unresolved) > 0 || slices.ContainsFunc(p.plan.Ops, func(op Op) bool { return op.Status != StatusMatched }):
		return StatePending
	}
	return StateConverged
}
