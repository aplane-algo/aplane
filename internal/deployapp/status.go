// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"slices"
)

// DeploymentState is where a deployment stands as a whole.
type DeploymentState string

const (
	// StateConverged: every operation is matched, the rekeys included, and
	// every check was made in full. No change of this client's is open then:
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

// Status is where a deployment stands, and what it hands to the people who run
// it.
type Status struct {
	State DeploymentState
	Plan  Plan
	// OpenChanges is how many changes of this client's an operator can still
	// approve, or a node is applying.
	OpenChanges int
	// Next are what is to be done now, and by whom.
	Next []NextStep
	// Handoff is what each node that was read holds of the deployment.
	Handoff []NodeHandoff
	// HumanSteps are what only people can do, in the order to do it. They
	// are given once everything but the rekeys is in place: an account
	// funded or rekeyed before then answers to a policy that is not.
	HumanSteps []HumanStep
	// StepNotes are what people are told with the human steps, in words.
	StepNotes []string
}

// InPlace reports that the nodes hold everything the file asks for, with no
// change open, so that only its rekeys may be left.
func (s Status) InPlace() bool { return s.Plan.inPlace() }

// Status reads the network file at path and every node it uses, as Plan does,
// and the authorizers of the accounts it rekeys, and says where it stands. It
// writes nothing, and looks no asset up.
func (d *Deployer) Status(ctx context.Context, path string) (Status, error) {
	job, err := d.open(path)
	if err != nil {
		return Status{}, err
	}
	targets, closeConnections := job.connect(ctx, nil)
	defer closeConnections()
	p := planDeployment(ctx, job.bundle, targets, nil, false)
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	status := p.status()
	status.Plan.Names = job.network.Names
	for i := range status.Handoff {
		// A node whose pins cannot be read was not connected to either, and
		// the status says why.
		status.Handoff[i].HostKeys, _ = pinnedFingerprints(targets[i].node)
	}
	return status, nil
}

// status is where the deployment stands by p's plan.
func (p *planner) status() Status {
	handoffs := p.handoff()
	steps := p.humanSteps(handoffs)
	status := Status{
		State: p.state(), Plan: p.plan,
		Next: nextSteps(p.plan), Handoff: handoffs, HumanSteps: steps, StepNotes: stepNotes(steps),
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
