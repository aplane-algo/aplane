// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/signing"
)

var (
	// ErrFinishSimulated refuses a finish in simulate mode, which would show
	// rekeys that were never made.
	ErrFinishSimulated = errors.New("simulate mode is on, and a simulated rekey rekeys nothing: turn it off first")
	// ErrNotInPlace refuses a finish while a node does not hold what the file
	// asks for, or a change is open: an account rekeyed then would answer to a
	// policy that is not in force. The result's Status says what is missing.
	ErrNotInPlace = errors.New("the nodes do not hold everything the file asks for yet")
	// ErrFinishElsewhere refuses a finish by an apshell that is not connected to
	// the signer, or not on a network, that the rekeys are for.
	ErrFinishElsewhere = errors.New("this apshell can't make the rekeys yet")
	// ErrRekeyChanged stops a finish before a rekey that is no longer the one
	// the person was asked about.
	ErrRekeyChanged = errors.New("something changed since the question")
)

// DeployRekeyState is where a rekey that the file asks for stands.
type DeployRekeyState int

const (
	// DeployRekeyReady: it can be made, and the person has not been asked.
	DeployRekeyReady DeployRekeyState = iota
	// DeployRekeyDone: the chain shows it, or that the account left as the
	// file lets it.
	DeployRekeyDone
	// DeployRekeyLeft: finish does not make it, for the reason in Detail.
	DeployRekeyLeft
	// DeployRekeyElsewhere: it can be made, on a network this apshell is not on.
	DeployRekeyElsewhere
	// DeployRekeyUnfunded: the account can't pay for it. Send says how much to
	// send it.
	DeployRekeyUnfunded
	// DeployRekeyMade: this run made it, and saw it confirmed.
	DeployRekeyMade
	// DeployRekeyDeclined: the person did not agree to it.
	DeployRekeyDeclined
	// DeployRekeyFailed: it was refused, and is not made.
	DeployRekeyFailed
	// DeployRekeyUnconfirmed: it was sent, or may have been, and its
	// confirmation was not seen. It may still take effect.
	DeployRekeyUnconfirmed
)

// DeployRekey is one rekey that a network file asks for.
type DeployRekey struct {
	// Op is the rekey as the status has it.
	Op deployapp.Op
	// Step is its step of the status, when it is left to make.
	Step  deployapp.HumanStep
	State DeployRekeyState
	// Detail says why, when it is done or left.
	Detail string
	// Balance is what an unfunded account holds, and Send what to send it, in
	// microAlgos.
	Balance, Send uint64
}

// FinishDeploymentRequest is a network file to finish, and how the person takes
// part.
type FinishDeploymentRequest struct {
	Path string
	// Review is shown where every rekey stands, before the first question.
	Review func(FinishDeploymentResult)
	// Agree asks about one rekey. Only true is a yes.
	Agree func(DeployRekey) bool
	// BeforeSubmit is RekeyRequest.BeforeSubmit, for each rekey.
	BeforeSubmit func(*RekeyCommandResult)
	// Made is given each rekey once it is confirmed.
	Made func(*RekeyCommandResult)
}

// FinishDeploymentResult is where a finish left the file's rekeys.
type FinishDeploymentResult struct {
	Status deployapp.Status
	// Rekeys are every one the file asks for, in its order.
	Rekeys []DeployRekey
}

// Has reports whether any rekey is in state.
func (r FinishDeploymentResult) Has(state DeployRekeyState) bool {
	return slices.ContainsFunc(r.Rekeys, func(rekey DeployRekey) bool { return rekey.State == state })
}

// FinishDeployment makes the rekeys that put a network file's rules in force on
// the network apshell is on, each once the person agrees to it, through
// apshell's own connection. It keeps no state: what is left to make comes from
// the chain each time. It ends at the first that the person does not agree to,
// without an error, or that is not confirmed, with one. The result is as far as
// it got.
func (a *App) FinishDeployment(ctx context.Context, req FinishDeploymentRequest) (FinishDeploymentResult, error) {
	var result FinishDeploymentResult
	if a.eng.GetSimulate() {
		return result, ErrFinishSimulated
	}
	var err error
	if result.Status, err = a.Deployer().Status(ctx, req.Path); err != nil {
		return result, err
	}
	if !result.Status.InPlace() {
		return result, ErrNotInPlace
	}
	result.Rekeys = deployRekeys(result.Status)
	leaveOtherNetworks(result.Rekeys, a.eng.GetNetwork())
	if result.Has(DeployRekeyReady) {
		if err := a.readyToFinish(ctx, result); err != nil {
			return result, err
		}
		for i := range result.Rekeys {
			if result.Rekeys[i].State == DeployRekeyReady {
				a.readRekeyAccount(ctx, &result.Rekeys[i], result.Status.HumanSteps)
			}
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
	}
	req.Review(result)
	for i := range result.Rekeys {
		rekey := &result.Rekeys[i]
		if rekey.State != DeployRekeyReady {
			continue
		}
		if !req.Agree(*rekey) {
			rekey.State = DeployRekeyDeclined
			return result, nil
		}
		if err := a.makeDeployRekey(ctx, rekey, req); err != nil {
			return result, err
		}
	}
	return result, nil
}

// deployRekeys are the file's rekeys as its status, with everything else in
// place, has them: those left to make are its steps.
func deployRekeys(status deployapp.Status) []DeployRekey {
	var rekeys []DeployRekey
	for _, op := range status.Plan.Ops {
		if op.Kind != deployapp.OpRekey {
			continue
		}
		rekey := DeployRekey{Op: op, State: DeployRekeyLeft, Detail: op.Detail}
		switch {
		case op.Status == deployapp.StatusMatched:
			rekey.State = DeployRekeyDone
		case op.Code == deployapp.CodeRekeyPending:
			rekey.Detail = fmt.Sprintf("it answers to %s, and finish makes only the rekeys that an account's own key signs on %s", op.Authorizer.Address, op.Node)
		}
		i := slices.IndexFunc(status.HumanSteps, func(step deployapp.HumanStep) bool {
			return step.Code == deployapp.StepRekey && step.Finish && step.Op == op.ID
		})
		if i >= 0 {
			rekey.State, rekey.Step, rekey.Detail = DeployRekeyReady, status.HumanSteps[i], ""
		}
		rekeys = append(rekeys, rekey)
	}
	return rekeys
}

// leaveOtherNetworks leaves the ready rekeys on other networks than network while
// one there is not made, for whatever reason. With all of them made,
// readyToFinish says which network to go to.
func leaveOtherNetworks(rekeys []DeployRekey, network string) {
	if !slices.ContainsFunc(rekeys, func(rekey DeployRekey) bool {
		return rekey.Op.Network == network && rekey.State != DeployRekeyDone
	}) {
		return
	}
	for i := range rekeys {
		if rekeys[i].State == DeployRekeyReady && rekeys[i].Op.Network != network {
			rekeys[i].State = DeployRekeyElsewhere
		}
	}
}

// readyToFinish refuses, with what to type first, unless this apshell is
// connected to the signer, which a network file has one of, and on the network
// of the first rekey that is ready.
func (a *App) readyToFinish(ctx context.Context, result FinishDeploymentResult) error {
	step := result.Rekeys[slices.IndexFunc(result.Rekeys, func(rekey DeployRekey) bool { return rekey.State == DeployRekeyReady })].Step
	nodes := result.Status.Plan.Nodes
	node := nodes[slices.IndexFunc(nodes, func(node deployapp.NodeSummary) bool { return node.Name == step.Node })]
	host, port, err := config.ClientEndpointSSHHostPort(config.ClientEndpointConfig{URL: node.URL})
	if err != nil {
		return err
	}
	switch target := a.eng.GetConnectionTarget(); {
	case !a.eng.IsConnected():
		return fmt.Errorf("%w: it is not connected to %s, which signs them. Type %q, then deploy finish again", ErrFinishElsewhere, node.Name, node.ConnectCommand())
	case target != connectionTarget(host, port):
		return fmt.Errorf("%w: it is connected to %s, and %s signs them. Type \"disconnect\" and %q, then deploy finish again", ErrFinishElsewhere, target, node.Name, node.ConnectCommand())
	case a.eng.GetNetwork() != step.Network:
		return fmt.Errorf("%w: it is on %s, and there are rekeys to make on %s. Type \"network %s\", then deploy finish again", ErrFinishElsewhere, a.eng.GetNetwork(), step.Network, step.Network)
	}
	genesis, err := a.eng.ActiveGenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read %s: %w", step.Network, err)
	}
	if genesis != step.GenesisHash {
		return fmt.Errorf("%w: its algod for %s serves the chain %s, and %s maps %s to %s. Correct the one that is wrong", ErrFinishElsewhere, step.Network, genesis, node.Name, step.Network, step.GenesisHash)
	}
	// Keys made since apshell connected are not in its cache yet, and the fees
	// and a rekey's warnings are worked out from that.
	_, err = a.eng.RefreshKeys(ctx)
	return err
}

// readRekeyAccount settles whether rekey can be made from what algod says of
// its account now: who authorizes it, and what it holds.
func (a *App) readRekeyAccount(ctx context.Context, rekey *DeployRekey, steps []deployapp.HumanStep) {
	step := rekey.Step
	left := func(state DeployRekeyState, format string, args ...any) {
		rekey.State, rekey.Detail = state, fmt.Sprintf(format, args...)
	}
	account, err := a.eng.GetAccountBalanceRaw(ctx, step.Account)
	if err != nil {
		left(DeployRekeyLeft, "what %s holds could not be read: %v", step.Account, err)
		return
	}
	reserve, err := a.eng.AuthorizationFeeReserve(step.Account)
	if err != nil {
		left(DeployRekeyLeft, "the rekey's fee could not be worked out: %v", err)
		return
	}
	needs := account.MinBalance + signing.DefaultMinFee + reserve
	switch {
	case account.AuthAddr == step.TargetAddress:
		left(DeployRekeyDone, "this apshell's algod names %s as its authorizer", step.TargetAddress)
	case account.AuthAddr != "" && account.AuthAddr != step.Account:
		left(DeployRekeyLeft, "this apshell's algod names %s as its authorizer, and %s's its own key: see deploy status in a minute", account.AuthAddr, rekey.Op.Node)
	case account.AlgoBalance < needs:
		rekey.State, rekey.Balance = DeployRekeyUnfunded, account.AlgoBalance
		fund := slices.IndexFunc(steps, func(s deployapp.HumanStep) bool { return s.Code == deployapp.StepFund && s.Op == step.Op })
		rekey.Send = max(steps[fund].Amount, needs-account.AlgoBalance)
	}
}

// makeDeployRekey makes a rekey the person agreed to, if it is still what they
// were asked about, and settles it.
func (a *App) makeDeployRekey(ctx context.Context, rekey *DeployRekey, req FinishDeploymentRequest) error {
	rekey.State = DeployRekeyFailed
	if err := a.checkDeployRekey(ctx, rekey.Step); err != nil {
		return err
	}
	made, err := a.Rekey(ctx, RekeyRequest{Account: rekey.Step.Account, Target: rekey.Step.TargetAddress, Wait: true, BeforeSubmit: req.BeforeSubmit})
	if err != nil {
		var failure *signing.SubmissionError
		if errors.As(err, &failure) && (failure.Submitted() || failure.State == signing.SubmissionUnknown) {
			rekey.State = DeployRekeyUnconfirmed
		}
		return err
	}
	rekey.State = DeployRekeyMade
	req.Made(made)
	return nil
}

// checkDeployRekey requires, just before a rekey, that its account still
// answers to its own key, and that the signer still holds that key and the
// target, whose address came from the key the signer compared with the file.
// An account rekeyed to a key that is gone is lost.
func (a *App) checkDeployRekey(ctx context.Context, step deployapp.HumanStep) error {
	keys, err := a.eng.RefreshKeys(ctx)
	if err != nil {
		return err
	}
	for _, address := range []string{step.Account, step.TargetAddress} {
		if !slices.ContainsFunc(keys, func(key engine.KeyInfo) bool { return key.Address == address }) {
			return fmt.Errorf("%w: %s no longer holds %s", ErrRekeyChanged, step.Node, address)
		}
	}
	// This refreshes the cache the rekey is signed by, too.
	authorizer, err := a.eng.RefreshAuthAddressWithContext(ctx, step.Account)
	if err != nil {
		return err
	}
	if authorizer != "" {
		return fmt.Errorf("%w: %s answers to %s now", ErrRekeyChanged, step.Account, authorizer)
	}
	return nil
}
