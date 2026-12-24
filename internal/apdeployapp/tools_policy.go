// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// PolicyFileParams name a policy file: check_policy's and explain_policy's
// arguments.
type PolicyFileParams struct {
	Path       string `json:"path" doc:"the policy file's path in the workspace"`
	Deployment string `json:"deployment,omitempty" doc:"the deployment file that names the policy file; needed when the policy names keys as @node.label, which only a deployment file gives a meaning"`
}

// policyFile is a policy file of the workspace as an offline tool reads it.
// With a deployment file, each @<node>.<label> is the key's pinned selector,
// or a placeholder, which named turns back into the reference.
type policyFile struct {
	*policyauthor.File
	// address is an address argument: a reference as the document has it.
	address func(string) string
	named   *strings.Replacer
	// networks are those the deployment file names, in its rekeys and assets.
	networks []string
}

// readPolicyFile reads a policy file in its canonical form, comments removed,
// or as it is when it is no document, for its check to say why.
func readPolicyFile(ws *workspace, path string) ([]byte, error) {
	data, err := ws.readFile(path, policy.MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	if draft := policyauthor.ParseBytes(path, data).Draft; draft != nil {
		if canonical, err := draft.Canonical(); err == nil {
			return canonical, nil
		}
	}
	return data, nil
}

// openPolicy reads the policy file an offline tool is called for.
func openPolicy(ws *workspace, p PolicyFileParams) (policyFile, error) {
	if p.Deployment == "" {
		data, err := ws.readFile(p.Path, policy.MaxDocumentBytes)
		if err != nil {
			return policyFile{}, err
		}
		return policyFile{File: policyauthor.ParseBytes(p.Path, data), address: func(text string) string { return text }, named: strings.NewReplacer()}, nil
	}
	if isNetworkFile(p.Deployment) {
		return policyFile{}, invalidArgument("%s is a network file, whose policies are made from it: write them with apdeploy export, and give the deployment file", p.Deployment)
	}
	bundle, err := loadDeployment(ws, p.Deployment)
	if err != nil {
		return policyFile{}, err
	}
	if !slices.Contains(bundle.PolicyFiles(), p.Path) {
		return policyFile{}, invalidArgument("%s names no policy file %s", p.Deployment, p.Path)
	}
	pinned := func(id deployment.KeyID) (string, bool) {
		key, _ := bundle.Key(id)
		return key.ExpectedSelector, key.ExpectedSelector != ""
	}
	data, _, err := bundle.Policy(p.Path, pinned)
	if err != nil {
		return policyFile{}, err
	}
	var names []string
	for _, key := range bundle.Keys {
		if key.ExpectedSelector == "" {
			names = append(names, bundle.Placeholder(key.ID), key.ID.Ref())
		}
	}
	selector := func(id deployment.KeyID) string {
		if selector, ok := pinned(id); ok {
			return selector
		}
		return bundle.Placeholder(id)
	}
	// What the deployment uses the file for: its check says if the document
	// names another key.
	file := policyauthor.ParseBytes(p.Path, data)
	var uses []desiredDocument
	for _, node := range bundle.Nodes {
		if node.Default == p.Path {
			uses = append(uses, desiredDocument{selector: policy.DefaultKey, path: p.Path, file: file})
		}
	}
	for _, key := range bundle.Keys {
		if key.Policy == p.Path {
			uses = append(uses, desiredDocument{selector: selector(key.ID), path: p.Path, file: file})
		}
	}
	file.Problems = append(file.Problems, keyProblems(uses)...)
	var networks []string
	for _, rekey := range bundle.Rekeys {
		networks = append(networks, rekey.Network)
	}
	for _, asset := range bundle.Assets {
		networks = append(networks, asset.Network)
	}
	return policyFile{File: file, named: strings.NewReplacer(names...), networks: networks, address: func(text string) string {
		id, isRef := deployment.ParseRef(text)
		if _, declared := bundle.Key(id); !isRef || !declared {
			return text
		}
		return selector(id)
	}}, nil
}

// tryNetworks are the networks a try knows: the built-in ones, and network
// as if a node maps it when the document or the deployment file names it, or
// for a document that names no network but "*", any. Another name is refused,
// so that a misspelt one is not tried as a network the document says nothing
// of.
func (f policyFile) tryNetworks(network string) (policyauthor.Networks, error) {
	builtin := policyauthor.BuiltinNetworks()
	refs := f.Document.References().Networks
	named := slices.Clone(f.networks)
	for _, ref := range refs {
		named = append(named, ref.Network)
	}
	if _, known := builtin.Resolver.GenesisHashForNetwork(network); known || len(refs) == 0 || slices.Contains(named, network) {
		networks, err := builtin.Assuming(network)
		if err != nil {
			return policyauthor.Networks{}, invalidArgument("%s", err)
		}
		return networks, nil
	}
	for _, token := range builtin.Resolver.Map() {
		named = append(named, token)
	}
	slices.Sort(named)
	return policyauthor.Networks{}, invalidArgument("network %q is not built in, and neither the document nor the deployment file names it: one of %s", network, strings.Join(slices.Compact(named), ", "))
}

// report is an offline tool's result with the references in place of their
// placeholders.
func (f policyFile) report(result any) (json.RawMessage, error) {
	data, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(f.named.Replace(string(data))), nil
}

// refused is a tool's failure over the file, as report gives its result.
func (f policyFile) refused(code ToolErrorCode, text string, problems []policyauthor.Problem) error {
	failure := &toolFailure{code: code, text: f.named.Replace(text)}
	for _, problem := range problems {
		problem.Message = f.named.Replace(problem.Message)
		failure.problems = append(failure.problems, problem)
	}
	return failure
}

// offline runs an offline tool on one policy file of ws.
func offline(ws *workspace, p PolicyFileParams, run func(policyFile) (any, error)) (json.RawMessage, error) {
	file, err := openPolicy(ws, p)
	if err != nil {
		return nil, err
	}
	result, err := run(file)
	if err != nil {
		return nil, err
	}
	return file.report(result)
}

func (t *Toolset) checkPolicy(_ context.Context, p PolicyFileParams) (any, error) {
	return orNothing(checkPolicy(t.workspace.forTool(), p))
}

func checkPolicy(ws *workspace, p PolicyFileParams) (json.RawMessage, error) {
	return offline(ws, p, func(file policyFile) (any, error) {
		return policyauthor.NewCheckReport(policyauthor.NewInMemory(file.File, nil), time.Now()), nil
	})
}

// PolicyExplanation is a policy file in plain language.
type PolicyExplanation struct {
	Path        string `json:"path"`
	Explanation string `json:"explanation"`
}

func (t *Toolset) explainPolicy(_ context.Context, p PolicyFileParams) (any, error) {
	return orNothing(explainPolicy(t.workspace.forTool(), p))
}

func explainPolicy(ws *workspace, p PolicyFileParams) (json.RawMessage, error) {
	return offline(ws, p, func(file policyFile) (any, error) {
		if err := file.valid(); err != nil {
			return nil, err
		}
		var builtin *policyauthor.NodeContext
		return PolicyExplanation{Path: p.Path, Explanation: policyauthor.Explain(file.Document, builtin.Lookup())}, nil
	})
}

// valid refuses a file that is no policy document.
func (f policyFile) valid() error {
	if f.Document != nil {
		return nil
	}
	return f.refused(ToolPolicyInvalid, f.Path+" is no valid policy document", f.Problems)
}

// TryPolicyParams are try_policy's arguments.
type TryPolicyParams struct {
	Path         string            `json:"path" doc:"the policy file's path in the workspace"`
	Deployment   string            `json:"deployment,omitempty" doc:"the deployment file that names the policy file, as for check_policy; addresses here may then be @node.label too"`
	From         string            `json:"from" doc:"the sender: an address, or with deployment @node.label"`
	To           string            `json:"to" doc:"the receiver, as from, or self for the sender"`
	Amount       string            `json:"amount,omitempty" doc:"the amount in decimal digits, in base units: microAlgos, or the asset's raw units; 0 without one"`
	AssetID      uint64            `json:"asset_id,omitempty" doc:"the asset, for an asset transfer; a payment of ALGO without one"`
	Network      string            `json:"network" doc:"the network the transaction is on, as the node names it, such as mainnet or localnet: a policy can decide differently on each. One that is not built in is taken as one the node maps where the document or the deployment file names it, or the document names no network but *, and the answer says so"`
	Fee          *uint64           `json:"fee,omitempty" doc:"the fee in microAlgos: 1000 without one"`
	CloseTo      string            `json:"close_to,omitempty" doc:"close the sender's ALGO, or its holding of the asset, to this address"`
	ClawbackFrom string            `json:"clawback_from,omitempty" doc:"make an asset transfer a clawback from this holder"`
	RekeyTo      string            `json:"rekey_to,omitempty" doc:"rekey the sender to this address, which is not the zero address: Algorand reads that as no rekey"`
	RekeyHeld    bool              `json:"rekey_held,omitempty" doc:"whether the signer holds the rekey target's key: false without one"`
	Answers      map[string]string `json:"answers,omitempty" doc:"for a cosigner's external checks: by check ID, the JSON text its source would answer with"`
}

func (t *Toolset) tryPolicy(_ context.Context, p TryPolicyParams) (any, error) {
	return orNothing(tryPolicy(t.workspace.forTool(), p))
}

func tryPolicy(ws *workspace, p TryPolicyParams) (json.RawMessage, error) {
	txn := policyauthor.TryTxn{Asset: p.AssetID, Network: p.Network, Fee: 1000, RekeyTargetHeld: p.RekeyHeld}
	if p.Fee != nil {
		txn.Fee = *p.Fee
	}
	if p.RekeyHeld && p.RekeyTo == "" {
		return nil, invalidArgument("rekey_held needs rekey_to")
	}
	if p.Amount != "" {
		var err error
		if txn.Amount, err = strconv.ParseUint(p.Amount, 10, 64); err != nil {
			return nil, invalidArgument("amount is decimal digits below 2^64, not %q", p.Amount)
		}
	}
	answers := policyauthor.ExternalAnswers{}
	for check, answer := range p.Answers {
		if len(answer) > policy.MaxExternalResponseBytes {
			return nil, invalidArgument("the answer for %s is more than the %d bytes a cosigner reads", check, policy.MaxExternalResponseBytes)
		}
		answers[check] = policyauthor.CheckAnswer{Answer: []byte(answer)}
	}
	return offline(ws, PolicyFileParams{Path: p.Path, Deployment: p.Deployment}, func(file policyFile) (any, error) {
		if err := file.valid(); err != nil {
			return nil, err
		}
		if p.To == "self" {
			p.To = p.From
		}
		txn.Sender, txn.Receiver = file.address(p.From), file.address(p.To)
		txn.CloseTo, txn.ClawbackFrom, txn.RekeyTo = file.address(p.CloseTo), file.address(p.ClawbackFrom), file.address(p.RekeyTo)
		networks, err := file.tryNetworks(p.Network)
		if err != nil {
			return nil, err
		}
		result, err := policyauthor.TryWithAnswers(file.File, txn, answers, networks)
		if err != nil {
			return nil, file.refused(ToolInvalidArgument, err.Error(), nil)
		}
		return policyauthor.NewTryReport(file.File, result), nil
	})
}

// The offline policy tools for a person, on the command line: dir is the
// directory of the deployment file the arguments name, read as the tools read
// their workspace. No credential directory or node is read. A refusal of the
// arguments is ErrInvalidArgument, and of a file that is no policy document
// ErrPolicyInvalid, with PolicyProblems.

// CheckPolicy is check_policy.
func CheckPolicy(dir string, p PolicyFileParams) (policyauthor.CheckReport, error) {
	return inDirectory[policyauthor.CheckReport](dir, func(ws *workspace) (json.RawMessage, error) { return checkPolicy(ws, p) })
}

// ExplainPolicy is explain_policy.
func ExplainPolicy(dir string, p PolicyFileParams) (PolicyExplanation, error) {
	return inDirectory[PolicyExplanation](dir, func(ws *workspace) (json.RawMessage, error) { return explainPolicy(ws, p) })
}

// TryPolicy is try_policy.
func TryPolicy(dir string, p TryPolicyParams) (policyauthor.TryReport, error) {
	return inDirectory[policyauthor.TryReport](dir, func(ws *workspace) (json.RawMessage, error) { return tryPolicy(ws, p) })
}

// inDirectory runs an offline tool in dir, and gives its result as the
// struct it reports.
func inDirectory[R any](dir string, run func(*workspace) (json.RawMessage, error)) (R, error) {
	var result R
	ws, err := openDirectory(dir)
	if err != nil {
		return result, err
	}
	defer ws.close()
	data, err := run(ws)
	if err != nil {
		return result, err
	}
	return result, json.Unmarshal(data, &result)
}
