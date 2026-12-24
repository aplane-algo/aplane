// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

var (
	// ErrInvalidChangeID refuses text that no node gives a change as its ID.
	ErrInvalidChangeID = errors.New("invalid change ID")
	// ErrChangeNotPending means the change has ended already, or is being
	// applied, so there is nothing to withdraw.
	ErrChangeNotPending = errors.New("the change is not pending")
)

// WithdrawChangeRequest names one of the agent's changes on a node, by the
// node's name, an endpoint's alias.
type WithdrawChangeRequest struct {
	Node string
	ID   string
}

// WithdrawChangeResult is the change the node withdrew, and what it was for.
// The change is the node's text.
type WithdrawChangeResult struct {
	Node    string           `json:"node"`
	Subject string           `json:"subject"`
	Change  signerapi.Change `json:"change"`
}

// WithdrawChange ends one of the agent's own pending changes, of any kind. A
// node shows an agent no other change. Withdrawing one that is withdrawn
// already succeeds, so a run whose answer was lost can be repeated.
func (a *Agent) WithdrawChange(ctx context.Context, req WithdrawChangeRequest) (WithdrawChangeResult, error) {
	return a.withdrawChange(ctx, req, func(Node, *signerclient.Client) error { return nil })
}

// withdrawChange is WithdrawChange once agree, given the node, does not fail.
func (a *Agent) withdrawChange(ctx context.Context, req WithdrawChangeRequest, agree func(Node, *signerclient.Client) error) (WithdrawChangeResult, error) {
	if !changeID.MatchString(req.ID) {
		return WithdrawChangeResult{}, fmt.Errorf("%w: %q", ErrInvalidChangeID, req.ID)
	}
	node, err := a.node(req.Node)
	if err != nil {
		return WithdrawChangeResult{}, err
	}
	client, closeConnection, err := a.connect(ctx, node)
	if err != nil {
		return WithdrawChangeResult{}, a.connectError(node, err)
	}
	defer closeConnection()
	if err := agree(node, client); err != nil {
		return WithdrawChangeResult{}, err
	}
	answer, err := client.WithdrawChange(ctx, req.ID)
	var status *signerclient.HTTPStatusError
	if errors.As(err, &status) && status.Code == signerapi.ErrCodeChangeNotPending {
		if answer, err = client.GetChange(ctx, req.ID); err == nil && answer.Change.State != signerapi.ChangeStateWithdrawn {
			return WithdrawChangeResult{}, fmt.Errorf("%w: %s is %s", ErrChangeNotPending, req.ID, answer.Change.State)
		}
	}
	if err != nil {
		return WithdrawChangeResult{}, fmt.Errorf("withdraw %s on %s: %w", req.ID, node.Name, writeError(err))
	}
	subject, _ := describeChange(node.Name, answer.Change)
	return WithdrawChangeResult{Node: node.Name, Subject: subject, Change: answer.Change}, nil
}
