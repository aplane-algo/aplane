// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The words people read of a deployment's handoff and human steps. They are
// made here, once, so that the command line and an assistant give a person the
// same cautions.

// witnessRouteNote is what a cosigner's operator must know of its policy.
const witnessRouteNote = "A witness route limits transfer senders, but it can't identify who authorized a rekeyed sender. Review rekey rules and the allowed non-transfer types separately."

// stepNotes are what people are told with the human steps of agent's
// deployment, or nothing when there are none.
func stepNotes(steps []HumanStep, agent string) []string {
	if len(steps) == 0 {
		return nil
	}
	var notes []string
	for _, step := range steps {
		if step.Code == StepDecideRekey || step.Code == StepRekey {
			notes = []string{"apdeploy never rekeys. An authorizer above is what the node's own algod says, as of the round given."}
			break
		}
	}
	return append(notes,
		termsafe.Line(agent)+" generated these keys. While a node enrolls it, it can propose their policies, or set them where agent changes are direct. Revoke it on each node when provisioning is over.",
		"apdeploy does not see access tokens, balances, or whether the accounts can spend.")
}

// describeSteps sets the steps' Text, from the operations and the keys they
// name, and the endpoint of each node.
// Of what a node sent, a line holds only values of their kind (recognised)
// and an op's Review, which names at most a rule of its policy; and no control or
// invisible character.
func describeSteps(steps []HumanStep, ops map[string]*Op, handoffs []NodeHandoff, nodes map[string]*NodeSummary) {
	for i := range steps {
		step := &steps[i]
		var lines []string
		switch step.Code {
		case StepSpender:
			lines = spenderLines(*step, nodes)
		case StepFund:
			lines = fundLines(*step)
		case StepDecideRekey:
			lines = decideLines(*step, ops[step.Op].Authorizer)
		case StepRekey:
			lines = rekeyLines(*step, ops[step.Op], keyIn(handoffs, step.Target))
		default:
			lines = stepLines(*step)
		}
		for _, line := range lines {
			step.Text = append(step.Text, termsafe.Line(line))
		}
	}
}

// keyIn is the handoff of the key named, or an empty one.
func keyIn(handoffs []NodeHandoff, name string) KeyHandoff {
	for _, handoff := range handoffs {
		for _, key := range handoff.Keys {
			if key.Key == name {
				return key
			}
		}
	}
	return KeyHandoff{}
}

func stepLines(step HumanStep) []string {
	switch step.Code {
	case StepInspect:
		return []string{"Inspect     Each node's operator compares the keys, programs and policies in apadmin with the handoff above."}
	case StepBackUp:
		return []string{"Back up     Each node's operator creates a backup and exports it: the keys exist only on their nodes."}
	case StepTestSpend:
		return []string{"Test        Fund each account with a small amount, and spend from it, before anything larger.",
			"A key that other accounts are rekeyed to is their authorizer, not an account to fund."}
	}
	return []string{"Check       Run apdeploy status again."}
}

// spenderLines say how an apshell is enrolled as a client of the step's
// signer and its cosigners, each at the URL and under the endpoint alias and
// role apdeploy uses: the commands serve the apshell that shares them, which
// has the endpoints already, and one with a directory of its own. One apshell holds at most
// config.MaxClientCosignerEndpoints cosigners, so more are split among
// several, each enrolled with the signer.
func spenderLines(step HumanStep, nodes map[string]*NodeSummary) []string {
	signer := nodes[step.Node]
	role, enroll, connect := config.ClientEndpointRoleSigner, "enroll", "connect"
	if signer.endpointRole == config.ClientEndpointRoleOtherSigner {
		role, enroll, connect = signer.endpointRole, "enroll --endpoint "+signer.Endpoint, "connect "+signer.Endpoint
	}
	lines := []string{"Spender     An apshell data directory enrolled as a client of " + strings.Join(append([]string{step.Node}, step.CosignerNodes...), ", ") + "."}
	groups := slices.Collect(slices.Chunk(step.CosignerNodes, config.MaxClientCosignerEndpoints))
	in, client := "In apshell, with that file:", "the client"
	if len(groups) > 1 {
		lines = append(lines, fmt.Sprintf("One holds a signer and at most %d cosigners, so the accounts take %d, each enrolled with %s: spend from each account in one that holds all its cosigners.",
			config.MaxClientCosignerEndpoints, len(groups), step.Node))
		in, client = "In each apshell, with that file:", "each client"
	}
	file := step.Node + ".endpoint.json"
	lines = append(lines,
		step.Node+"'s operator exports its endpoint, at the URL apdeploy uses: give the client's own if it reaches the node otherwise.",
		"    apadmin endpoint export --url "+signer.URL+" --out "+file,
		in,
		"    endpoints import --alias "+signer.Endpoint+" --role "+role+" "+file,
		"    "+enroll,
		step.Node+"'s operator approves "+client+" in apadmin.")
	for i, group := range groups {
		then := "Then, in that apshell:"
		if len(groups) > 1 {
			then = fmt.Sprintf("Then, in apshell %d of %d:", i+1, len(groups))
		}
		lines = append(lines, then, "    "+connect)
		for _, node := range group {
			lines = append(lines, "    endpoints add "+nodes[node].URL+" --alias "+nodes[node].Endpoint)
		}
	}
	if len(groups) > 0 {
		lines = append(lines, "Each cosigner's operator approves "+client+" the same way; then run its endpoints add again.")
	}
	return lines
}

// chainOf names a step's network and its chain, which the holder's apshell or
// wallet must be on.
func chainOf(step HumanStep) string {
	_, err := asaset.ParseGenesisHash(step.GenesisHash)
	return fmt.Sprintf("%s (genesis %s)", step.Network, recognised(step.GenesisHash, err == nil))
}

// fundLines say what an account to be rekeyed is sent. apdeploy reads no
// balance, so whoever funds it decides whether it holds that already.
func fundLines(step HumanStep) []string {
	amount := asaset.FormatUnits(step.Amount, 6) + " ALGO"
	lines := []string{fmt.Sprintf("Fund        Send %s to %s on %s", amount, step.Account, chainOf(step))}
	if step.Warning == WarningRekeyFromOther {
		lines = append(lines, "Careful     It answers to neither its own key nor the key it is to be rekeyed to: whoever holds that authorizer can spend what you send. If it left on purpose, do not fund it: leave it as it is, and take its rekey out of a deployment file written by hand.")
	}
	return append(lines,
		"It covers a new account's 0.1 ALGO minimum balance and the rekey's fee for any key type, about 0.016 ALGO at most (a group of 16) at the normal minimum fee. What is left stays in the account.",
		fmt.Sprintf("Skip this if the account already holds %s above its minimum balance: apdeploy does not read balances.", amount),
		"Fund this account, never the key it is rekeyed to.")
}

// decideLines are for an account that was probably recovered: what rekeying it
// would undo, and no way to do it.
func decideLines(step HumanStep, auth *RekeyAuthorizer) []string {
	return []string{fmt.Sprintf("Decide      %s on %s", step.Account, chainOf(step)),
		fmt.Sprintf("It answers to %s, on %s's rekey-to list, as of round %d: it was probably recovered to that address.", auth.Address, step.Target, auth.Round),
		fmt.Sprintf("The file rekeys it to %s (%s), which would undo the recovery: that key would authorize the account again, and it may be lost, or in other hands.", step.TargetAddress, step.Target),
		"The account's holder must decide, so no commands are given here. To leave the account as it is, do nothing: a network file goes on showing this. In a deployment file written by hand, take its rekey out."}
}

// rekeyLines is one rekey for the account's holder: what to check first, the
// commands, and what is so afterwards.
func rekeyLines(step HumanStep, op *Op, target KeyHandoff) []string {
	auth := op.Authorizer
	lines := []string{fmt.Sprintf("Rekey       %s on %s to %s (%s)", step.Account, chainOf(step), step.TargetAddress, step.Target)}
	if step.Warning == WarningRekeyFromOther {
		lines = append(lines, fmt.Sprintf("Careful     It answers to neither its own key nor %s: someone rekeyed it before. Know why before you rekey it. If it left on purpose, do not: leave it as it is, and take its rekey out of a deployment file written by hand.", step.Target))
	}
	signer := "its own key"
	if auth.Address != step.Account {
		signer = "its authorizer " + auth.Address
	}
	payment := fmt.Sprintf("a 0-ALGO payment from %s to itself, with rekey-to %s.", step.Account, step.TargetAddress)
	switch {
	case step.Node != "":
		at := step.Node
		if keylabel.Valid(auth.Label) {
			at = auth.Label + " on " + step.Node
		} else if auth.Label != "" {
			at = "under a label not recognised on " + step.Node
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
	if target.Rekey == boundary.RekeyRefused {
		effect = "One way     "
	}
	lines = append(lines, "Approval    "+op.Review+".", effect+fmt.Sprintf("After this, only %s authorizes the account.", step.Target))
	program := target.ProgramText()
	switch {
	case target.ProgramUnlisted:
		program = "one whose terms the node does not list: find out whether it allows a rekey before you make this one"
	case program == "":
		program = "none: the key can rekey the account again, to any address its policy allows"
	}
	lines = append(lines, "    program  "+program, "    policy   "+target.PolicyText(),
		"Afterwards  In any other apshell that spends from the account:")
	for _, command := range step.Refresh {
		lines = append(lines, "    "+command)
	}
	return lines
}

// maxTextEntries bounds how many entries of a list a line names.
const maxTextEntries = 20

// recognised is a value a node sent as people are shown it: only when it is of
// its kind, since these lines are taken for apdeploy's own words, and any text
// of a node's in them would be too.
func recognised(value string, known bool) string {
	if !known {
		return "not recognised"
	}
	return value
}

// recognisedList is recognised for a list. It says how many entries it leaves
// out.
func recognisedList(entries []string, known func(string) bool) string {
	var shown []string
	for _, entry := range entries {
		if known(entry) {
			shown = append(shown, entry)
		}
	}
	unknown := len(entries) - len(shown)
	if more := len(shown) - maxTextEntries; more > 0 {
		shown = append(shown[:maxTextEntries], fmt.Sprintf("%d more that apdeploy status --json lists", more))
	}
	if unknown > 0 {
		shown = append(shown, fmt.Sprintf("%d left out as not recognised", unknown))
	}
	return strings.Join(shown, ", ")
}

// isSpendEffect reports a transfer kind of either bounded contract: bounded2's,
// or keyreg, bounded3's own.
func isSpendEffect(name string) bool {
	return hostmeta.ValidateSpendEffects(hostmeta.Bounded2Contract, []string{name}) == nil ||
		hostmeta.ValidateSpendEffects(hostmeta.Bounded3Contract, []string{name}) == nil
}

// feeText says what caps an account's fees: its one ceiling, a bounded3
// account's two, or nothing.
func feeText(key KeyHandoff) string {
	switch {
	case key.MaxFee != nil && key.KeyregMaxFee != nil:
		return fmt.Sprintf(", fee at most %d microAlgos, %d on a key registration", *key.MaxFee, *key.KeyregMaxFee)
	case key.MaxFee != nil && slices.Contains(key.SpendEffects, hostmeta.SpendEffectKeyreg):
		return fmt.Sprintf(", fee at most %d microAlgos, no limit on a key registration", *key.MaxFee)
	case key.MaxFee != nil:
		return fmt.Sprintf(", fee at most %d microAlgos", *key.MaxFee)
	case key.KeyregMaxFee != nil:
		return fmt.Sprintf(", no fee limit, %d microAlgos on a key registration", *key.KeyregMaxFee)
	default:
		return ", no fee limit"
	}
}

func validAddress(text string) bool {
	_, err := types.DecodeAddress(text)
	return err == nil
}

// PolicyText says which document governs the key.
func (key KeyHandoff) PolicyText() string {
	digest, err := hex.DecodeString(key.PolicySHA256)
	return recognised(key.PolicySource, key.PolicySource == signerapi.PolicySourceOwn || key.PolicySource == signerapi.PolicySourceDefault) +
		", sha256 " + recognised(key.PolicySHA256, err == nil && len(digest) == sha256.Size)
}

// CosignerText is the Witness Key ID of the cosigner the account embeds.
func (key KeyHandoff) CosignerText() string {
	id, err := witness.NormalizeID(key.Cosigner)
	return recognised(key.Cosigner, err == nil && id == key.Cosigner)
}

// ProgramText is what an account's program allows, or "" for a key with no
// program of that kind.
func (key KeyHandoff) ProgramText() string {
	var parts []string
	if len(key.SpendEffects) > 0 {
		parts = append(parts, "spends "+recognisedList(key.SpendEffects, isSpendEffect)+feeText(key))
	}
	switch {
	case len(key.Recipients) > 0:
		parts = append(parts, "recipients "+recognisedList(key.Recipients, validAddress))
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
func exitText(key KeyHandoff) string {
	listed := fmt.Sprintf("to the %d on its rekey-to list (%s)", len(key.RekeyTo), recognisedList(key.RekeyTo, validAddress))
	switch {
	case key.Rekey == boundary.RekeyRefused:
		return "never"
	case key.Rekey == boundary.RekeyOnlyThese && len(key.RekeyTo) > 0:
		return "only " + listed
	case key.Rekey == boundary.RekeySpendingKey:
		return "by its spending key, with the cosigner if it has one, to any address"
	case key.Rekey == boundary.RekeyPlusCosigned && len(key.RekeyTo) > 0:
		return listed + ", or to any address by its spending key, with the cosigner if it has one"
	}
	return "under a setting that is not recognised: take it that it may, to any address"
}
