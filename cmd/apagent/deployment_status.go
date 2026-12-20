// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

func runDeploymentStatus(ctx context.Context, dir, file, writeResolved string, asJSON bool, stdout, stderr io.Writer) int {
	ctx, stop := interruptible(ctx)
	defer stop()
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	status, err := agent.DeploymentStatus(ctx, apagentapp.DeploymentStatusRequest{File: file, WriteResolved: writeResolved})
	// A resolved manifest that was not written leaves the status to show.
	if status.State != "" {
		if asJSON {
			writeJSON(stdout, status)
		} else {
			renderDeploymentStatus(stdout, status)
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	if status.State == apagentapp.StateBlocked || status.State == apagentapp.StateConflict {
		return exitFailed
	}
	return exitOK
}

// renderDeploymentStatus writes where a deployment stands, what each node
// holds of it, and what is left to people. Everything a node or the files
// sent is escaped.
func renderDeploymentStatus(w io.Writer, status apagentapp.DeploymentStatus) {
	counts, rekeyed := map[apagentapp.OpKind]int{}, 0
	for _, op := range status.Plan.Ops {
		counts[op.Kind]++
		if op.Kind == apagentapp.OpRekey && op.Status == apagentapp.StatusMatched {
			rekeyed++
		}
	}
	writef(w, "%s    %s    %s    %s    %s    %s open    %d of %s made\n",
		strings.ToUpper(string(status.State)), count(len(status.Plan.Nodes), "node"), count(counts[apagentapp.OpGenerate], "key"),
		count(counts[apagentapp.OpReference], "reference"), count(counts[apagentapp.OpAsset], "asset"),
		count(status.OpenChanges, "change"), rekeyed, count(counts[apagentapp.OpRekey], "rekey"))
	renderNodes(w, status.Plan)
	renderOps(w, status.Plan.Ops)
	renderAdvice(w, status.Plan)
	if len(status.Next) > 0 {
		writeln(w, "\nNext")
		renderNext(w, status.Next)
	}
	renderHandoff(w, status)
	renderHumanSteps(w, status)
	if status.Resolved != nil {
		writef(w, "\nResolved manifest %s\n", termsafe.Line(status.Resolved.Path))
		writef(w, "  sha256 %s\n", status.Resolved.SHA256)
		writeln(w, "Keep it, and the files it was made from:")
		for _, file := range status.Resolved.Files {
			writef(w, "  %s  %s\n", file.SHA256, termsafe.Line(file.Path))
		}
	}
}

// renderHandoff writes what each node holds of the deployment, for its
// operator to compare with the node itself.
func renderHandoff(w io.Writer, status apagentapp.DeploymentStatus) {
	writeln(w, "\nHandoff, for each node's operator to compare in apadmin")
	for i, handoff := range status.Handoff {
		node := status.Plan.Nodes[i]
		writef(w, "\n%s  %s %s\n", node.Name, node.Endpoint, node.URL)
		writef(w, "  host key  %s\n", strings.Join(handoff.HostKeys, ", "))
		writef(w, "  role      %s, agent changes %s\n", node.Role, field(node.AgentChanges))
		writef(w, "  default   sha256 %s\n", field(node.DefaultSHA256))
		for _, key := range handoff.Keys {
			writef(w, "  %s  %s\n", key.Key, termsafe.Line(key.Selector))
			writef(w, "    type      %s\n", keyType(key.KeyType))
			if program := programText(key); program != "" {
				writef(w, "    program   %s\n", termsafe.Line(program))
			}
			if key.Cosigner != "" {
				writef(w, "    cosigner  %s, on %s\n", termsafe.Line(key.Cosigner), cosignerAt(key.CosignerNodes))
			}
			writef(w, "    policy    %s\n", policyText(key))
		}
		if node.Role == "cosigner" {
			writeln(w, "  A witness route limits transfer senders, but it can't identify who authorized a rekeyed sender. Review rekey rules and the allowed non-transfer types separately.")
		}
	}
}

func cosignerAt(nodes []string) string {
	if len(nodes) == 0 {
		return "no node of the deployment"
	}
	return strings.Join(nodes, " and ")
}

// programText is what an account's program allows, or "" for a key with no
// program of that kind.
func programText(key apagentapp.KeyHandoff) string {
	var parts []string
	if len(key.SpendEffects) > 0 {
		parts = append(parts, fmt.Sprintf("spends %s, fee at most %d microAlgos", strings.Join(key.SpendEffects, ", "), key.MaxFee))
	}
	switch {
	case len(key.Recipients) > 0:
		parts = append(parts, "recipients "+strings.Join(key.Recipients, ", "))
	case len(key.SpendEffects) > 0:
		parts = append(parts, "the node lists no recipients")
	}
	if key.Rekey != "" {
		parts = append(parts, "rekeys "+exitText(key))
	}
	return strings.Join(parts, "; ")
}

// exitText says where a key's program lets an account it authorizes be
// rekeyed to.
func exitText(key apagentapp.KeyHandoff) string {
	listed := fmt.Sprintf("to the %d on its rekey-to list (%s)", len(key.RekeyTo), strings.Join(key.RekeyTo, ", "))
	switch {
	case key.Rekey != boundary.RekeyRefused && len(key.RekeyTo) > 0:
		return listed + ", or to any address by its spending key, with the cosigner if it has one"
	case key.Rekey != boundary.RekeyRefused:
		return "by its spending key, with the cosigner if it has one, to any address"
	case len(key.RekeyTo) > 0:
		return "only " + listed
	}
	return "never"
}

// renderHumanSteps writes what is left to people, numbered in the order to
// do it.
func renderHumanSteps(w io.Writer, status apagentapp.DeploymentStatus) {
	if len(status.HumanSteps) == 0 {
		return
	}
	writeln(w, "\nHuman steps, in this order")
	keys := map[string]apagentapp.KeyHandoff{}
	for _, handoff := range status.Handoff {
		for _, key := range handoff.Keys {
			keys[key.Key] = key
		}
	}
	ops := map[string]apagentapp.Op{}
	for _, op := range status.Plan.Ops {
		ops[op.ID] = op
	}
	rekeys := false
	for i, step := range status.HumanSteps {
		var lines []string
		switch step.Code {
		case apagentapp.StepFund:
			lines = fundLines(step)
		case apagentapp.StepDecideRekey:
			lines = decideLines(step, ops[step.Op].Authorizer)
			rekeys = true
		case apagentapp.StepRekey:
			lines = rekeyLines(step, ops[step.Op], keys[step.Target])
			rekeys = true
		default:
			lines = stepLines(step)
		}
		writef(w, "%2d  %s\n", i+1, termsafe.Line(lines[0]))
		for _, line := range lines[1:] {
			writef(w, "    %s\n", termsafe.Line(line))
		}
	}
	if rekeys {
		writeln(w, "\napagent never rekeys. An authorizer above is what the node's own algod says, as of the round given.")
	}
	writef(w, "\n%s generated these keys. While a node enrolls it, it can propose their policies, or set them where agent changes are direct. Revoke it on each node when provisioning is over.\n", termsafe.Line(status.Agent))
	writeln(w, "apagent does not see access tokens, balances, or whether the accounts can spend.")
}

func stepLines(step apagentapp.HumanStep) []string {
	switch step.Code {
	case apagentapp.StepInspect:
		return []string{"Inspect     Each node's operator compares the keys, programs and policies in apadmin with the handoff above."}
	case apagentapp.StepBackUp:
		return []string{"Back up     Each node's operator creates a backup and exports it: the keys exist only on their nodes."}
	case apagentapp.StepSpender:
		lines := []string{"Spender     An apshell data directory enrolled as a client of " + strings.Join(append([]string{step.Node}, step.CosignerNodes...), ", ") + "."}
		if len(step.CosignerNodes) > config.MaxClientCosignerEndpoints {
			lines = append(lines, fmt.Sprintf("One holds a signer and at most %d cosigners, so the accounts take more than one.", config.MaxClientCosignerEndpoints))
		}
		return lines
	case apagentapp.StepTestSpend:
		return []string{"Test        Fund each account with a small amount, and spend from it, before anything larger.",
			"A key that other accounts are rekeyed to is their authorizer, not an account to fund."}
	case apagentapp.StepCheck:
		return []string{"Check       Run apagent deployment status again."}
	}
	return []string{string(step.Code)}
}

// chainOf names a step's network and its chain, which the holder's apshell or
// wallet must be on.
func chainOf(step apagentapp.HumanStep) string {
	return fmt.Sprintf("%s (genesis %s)", step.Network, termsafe.Field("", step.GenesisHash, 64))
}

// fundLines say what an account to be rekeyed is sent. apagent reads no
// balance, so whoever funds it decides whether it holds that already.
func fundLines(step apagentapp.HumanStep) []string {
	amount := asaset.FormatUnits(step.Amount, 6) + " ALGO"
	return []string{fmt.Sprintf("Fund        Send %s to %s on %s", amount, step.Account, chainOf(step)),
		"It covers a new account's 0.1 ALGO minimum balance and the rekey's fee for any key type, about 0.016 ALGO at most (a group of 16) at the normal minimum fee. What is left stays in the account.",
		fmt.Sprintf("Skip this if the account already holds %s above its minimum balance: apagent does not read balances.", amount),
		"Fund this account, never the key it is rekeyed to."}
}

// decideLines are for an account that was probably recovered: what rekeying it
// would undo, and no way to do it.
func decideLines(step apagentapp.HumanStep, auth *apagentapp.RekeyAuthorizer) []string {
	return []string{fmt.Sprintf("Decide      %s on %s", step.Account, chainOf(step)),
		fmt.Sprintf("It answers to %s, on %s's rekey-to list, as of round %d: it was probably recovered to that address.", auth.Address, step.Target, auth.Round),
		fmt.Sprintf("The file rekeys it to %s (%s), which would undo the recovery: that key would authorize the account again, and it may be lost, or in other hands.", step.TargetAddress, step.Target),
		"The account's holder must decide, so no commands are given here. To leave the account as it is, take its rekey out of the deployment file."}
}

// rekeyLines is one rekey for the account's holder: what to check first, the
// commands, and what is so afterwards.
func rekeyLines(step apagentapp.HumanStep, op apagentapp.Op, target apagentapp.KeyHandoff) []string {
	auth := op.Authorizer
	lines := []string{fmt.Sprintf("Rekey       %s on %s to %s (%s)", step.Account, chainOf(step), step.TargetAddress, step.Target)}
	if step.Warning == apagentapp.WarningRekeyFromOther {
		lines = append(lines, fmt.Sprintf("Careful     It answers to neither its own key nor %s: someone rekeyed it before. Know why before you rekey it.", step.Target))
	}
	signer := "its own key"
	if auth.Address != step.Account {
		signer = "its authorizer " + auth.Address
	}
	payment := fmt.Sprintf("a 0-ALGO payment from %s to itself, with rekey-to %s.", step.Account, step.TargetAddress)
	switch {
	case step.Node != "":
		at := step.Node
		if auth.Label != "" {
			at = auth.Label + " on " + step.Node
		}
		keys, meets := fmt.Sprintf("%s and %s", auth.Address, step.TargetAddress), `If it warns "Rekeying to Address You Cannot Sign For", it was connected to the wrong signer.`
		if step.Node != op.Node {
			keys = auth.Address
			meets = fmt.Sprintf(`It warns "Rekeying to Address You Cannot Sign For": %s is on %s, which spenders connect to afterwards.`, step.Target, op.Node)
		}
		lines = append(lines, fmt.Sprintf("First       In an apshell connected to %s, check that its keys command lists %s.", step.Node, keys),
			"apshell does not ask before it sends a rekey. "+meets, "Then, in that apshell:")
		for _, command := range step.Commands {
			lines = append(lines, "    "+command)
		}
		lines = append(lines, fmt.Sprintf("Signed by   %s, %s, as of round %d.", signer, at, auth.Round))
	case auth.Nodes != nil:
		lines = append(lines, fmt.Sprintf("Signed by   %s, as of round %d, which %s each hold and the file declares on none of them.", signer, auth.Round, strings.Join(auth.Nodes, " and ")),
			"Its holder decides which of them signs, and that node's policy then applies. It signs "+payment)
	default:
		lines = append(lines, fmt.Sprintf("Signed by   %s, which no node of the deployment is known to hold, as of round %d.", signer, auth.Round),
			"Its wallet signs "+payment)
	}
	// Only a program that allows no rekey at all is sure to keep the account.
	effect := "Effect      "
	if target.Rekey == boundary.RekeyRefused && len(target.RekeyTo) == 0 {
		effect = "One way     "
	}
	lines = append(lines, "Approval    "+op.Review+".", effect+fmt.Sprintf("After this, only %s authorizes the account.", step.Target))
	program := programText(target)
	switch {
	case target.ProgramUnlisted:
		program = "one whose terms the node does not list: find out whether it allows a rekey before you make this one"
	case program == "":
		program = "none: the key can rekey the account again, to any address its policy allows"
	}
	lines = append(lines, "    program  "+program, "    policy   "+policyText(target),
		"Afterwards  In any other apshell that spends from the account:")
	for _, command := range step.Refresh {
		lines = append(lines, "    "+command)
	}
	return lines
}

// keyType and policyText show a node's text cut to what the real values take,
// so that none can be padded to a row that reads as another.
func keyType(name string) string { return termsafe.Field("", name, 64) }

func policyText(key apagentapp.KeyHandoff) string {
	return termsafe.Field("", key.PolicySource, 16) + ", sha256 " + termsafe.Field("", key.PolicySHA256, 64)
}
