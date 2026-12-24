// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The results of the tools that read a node, which the command line's
// commands of the same names give too.
type (
	// NodesResult lists the nodes apdeploy knows.
	NodesResult struct {
		Nodes []Node `json:"nodes"`
	}
	// KeysResult lists a node's keys.
	KeysResult struct {
		Node string              `json:"node"`
		Keys []signerapi.KeyInfo `json:"keys"`
	}
	// KeyTypesResult lists a node's key types.
	KeyTypesResult struct {
		Node     string                  `json:"node"`
		KeyTypes []signerapi.KeyTypeInfo `json:"key_types"`
	}
	// ReferencesResult lists a signer's cosigner references.
	ReferencesResult struct {
		Node       string                            `json:"node"`
		References []signerapi.CosignerReferenceInfo `json:"references"`
	}
	// PolicyResult is a policy document in force on a node.
	PolicyResult struct {
		Node string `json:"node"`
		*signerapi.PolicyDocumentResponse
	}
	// PolicyContextResult is what a node evaluates policy with.
	PolicyContextResult struct {
		Node string `json:"node"`
		*signerapi.PolicyContextResponse
	}
	// GenerateKeyResult is the key a node generated.
	GenerateKeyResult struct {
		Node     string `json:"node"`
		Label    string `json:"label"`
		KeyType  string `json:"key_type"`
		Selector string `json:"selector"`
		// Warnings are the node's advice about the key.
		Warnings []string `json:"warnings,omitempty"`
	}
	// FileChangeResult is the change that stands for what was filed.
	FileChangeResult struct {
		Node   string           `json:"node"`
		Change signerapi.Change `json:"change"`
		// AlreadyFiled reports that the change was open before, and nothing
		// was filed.
		AlreadyFiled bool `json:"already_filed,omitempty"`
		// PolicyProblems are the check's advisories.
		PolicyProblems []policyauthor.Problem `json:"policy_problems,omitempty"`
		// Unchecked says why the documents were not checked against the
		// node's networks and assets.
		Unchecked string `json:"unchecked,omitempty"`
	}
	// ChangesResult is a page of the agent's changes on a node.
	ChangesResult struct {
		Node       string             `json:"node"`
		Changes    []signerapi.Change `json:"changes"`
		NextCursor string             `json:"next_cursor,omitempty"`
	}
)

type nodeParams struct {
	Node string `json:"node" doc:"the node's name, as nodes lists it"`
}

func (t *Toolset) nodes(context.Context, noParams) (any, error) {
	nodes, err := t.agent.Nodes()
	if err != nil {
		return nil, err
	}
	return NodesResult{Nodes: append([]Node{}, nodes...)}, nil
}

type nodeStatusParams struct {
	Node string `json:"node,omitempty" doc:"the node's name, as nodes lists it; every node without one"`
}

func (t *Toolset) nodeStatus(ctx context.Context, p nodeStatusParams) (any, error) {
	return orNothing(t.agent.Status(ctx, StatusRequest(p)))
}

// orNothing is a tool's result, or none beside an error that leaves nothing to
// tell.
func orNothing[R any](result R, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return result, nil
}

// onNode gives a client for a node to read, whose requests write nothing.
func onNode[R any](ctx context.Context, a *Agent, name string, read func(*signerclient.Client) (R, error)) (R, error) {
	var none R
	_, client, closeConnection, err := a.connectNamed(ctx, name)
	if err != nil {
		return none, err
	}
	defer closeConnection()
	result, err := read(client)
	if err != nil {
		return none, readError(err)
	}
	return result, nil
}

// connectNamed connects to the node of that name.
func (a *Agent) connectNamed(ctx context.Context, name string) (Node, *signerclient.Client, func(), error) {
	node, err := a.node(name)
	if err != nil {
		return Node{}, nil, nil, err
	}
	client, closeConnection, err := a.connect(ctx, node)
	if err != nil {
		return Node{}, nil, nil, a.connectError(node, err)
	}
	return node, client, closeConnection, nil
}

func (t *Toolset) listKeys(ctx context.Context, p nodeParams) (any, error) {
	return orNothing(t.agent.Keys(ctx, p.Node))
}

// Keys lists the keys the node of that name shows.
func (a *Agent) Keys(ctx context.Context, node string) (KeysResult, error) {
	keys, err := onNode(ctx, a, node, func(client *signerclient.Client) ([]signerapi.KeyInfo, error) { return readKeys(ctx, client) })
	return KeysResult{Node: node, Keys: append([]signerapi.KeyInfo{}, keys...)}, err
}

// readKeys reads a node's keys. A locked node answers with none.
func readKeys(ctx context.Context, client *signerclient.Client) ([]signerapi.KeyInfo, error) {
	answer, err := client.GetKeysWithContext(ctx)
	if err != nil {
		return nil, err
	}
	if answer.Locked {
		return nil, &signerclient.HTTPStatusError{StatusCode: http.StatusForbidden, Code: signerapi.ErrCodeLocked, Message: "the node is locked or in recovery"}
	}
	return answer.Keys, nil
}

func (t *Toolset) listKeyTypes(ctx context.Context, p nodeParams) (any, error) {
	return orNothing(t.agent.KeyTypes(ctx, p.Node))
}

// KeyTypes lists the key types the node of that name can generate.
func (a *Agent) KeyTypes(ctx context.Context, node string) (KeyTypesResult, error) {
	answer, err := onNode(ctx, a, node, func(client *signerclient.Client) (*signerapi.KeyTypesResponse, error) {
		return client.GetKeyTypesWithContext(ctx)
	})
	if err != nil {
		return KeyTypesResult{}, err
	}
	return KeyTypesResult{Node: node, KeyTypes: append([]signerapi.KeyTypeInfo{}, answer.KeyTypes...)}, nil
}

func (t *Toolset) listReferences(ctx context.Context, p nodeParams) (any, error) {
	return orNothing(t.agent.References(ctx, p.Node))
}

// References lists the cosigner references of the signer of that name.
func (a *Agent) References(ctx context.Context, node string) (ReferencesResult, error) {
	answer, err := onNode(ctx, a, node, func(client *signerclient.Client) (*signerapi.CosignersResponse, error) { return client.Cosigners(ctx) })
	if err != nil {
		return ReferencesResult{}, err
	}
	return ReferencesResult{Node: node, References: append([]signerapi.CosignerReferenceInfo{}, answer.Cosigners...)}, nil
}

type getPolicyParams struct {
	Node     string `json:"node" doc:"the node's name, as nodes lists it"`
	Selector string `json:"selector" doc:"the selector of a key this agent generated, or default for the node default"`
}

func (t *Toolset) getPolicy(ctx context.Context, p getPolicyParams) (any, error) {
	answer, err := t.agent.readPolicy(ctx, p.Node, p.Selector)
	if err != nil {
		return nil, err
	}
	return PolicyResult{Node: p.Node, PolicyDocumentResponse: answer}, nil
}

func (a *Agent) readPolicy(ctx context.Context, node, selector string) (*signerapi.PolicyDocumentResponse, error) {
	return onNode(ctx, a, node, func(client *signerclient.Client) (*signerapi.PolicyDocumentResponse, error) {
		if selector == policy.DefaultKey {
			return client.DefaultPolicy(ctx, "")
		}
		return client.KeyPolicy(ctx, selector, "")
	})
}

func (t *Toolset) policyContext(ctx context.Context, p nodeParams) (any, error) {
	return orNothing(t.agent.PolicyContext(ctx, p.Node))
}

// PolicyContext reads what the node of that name evaluates policy with.
func (a *Agent) PolicyContext(ctx context.Context, node string) (PolicyContextResult, error) {
	answer, err := onNode(ctx, a, node, func(client *signerclient.Client) (*signerapi.PolicyContextResponse, error) {
		return client.PolicyContext(ctx)
	})
	if err != nil {
		return PolicyContextResult{}, err
	}
	return PolicyContextResult{Node: node, PolicyContextResponse: answer}, nil
}

// PolicyTemplate is a document to start a policy draft from: Node's default,
// or the one APlane ships for Role.
type PolicyTemplate struct {
	Node     string `json:"node,omitempty"`
	Role     string `json:"role,omitempty"`
	Document string `json:"document"`
}

// PolicyTemplateRequest names a node, for its own default, or a role, for the
// default APlane ships; one of the two.
type PolicyTemplateRequest struct {
	Node string
	Role string
}

type policyTemplateParams struct {
	Node string `json:"node,omitempty" doc:"a node's name, for its own default; give this or role"`
	Role string `json:"role,omitempty" doc:"signer or cosigner, for the default APlane ships; give this or node"`
}

func (t *Toolset) policyTemplate(ctx context.Context, p policyTemplateParams) (any, error) {
	return orNothing(t.agent.PolicyTemplate(ctx, PolicyTemplateRequest(p)))
}

// PolicyTemplate gives a policy document to start a draft from.
func (a *Agent) PolicyTemplate(ctx context.Context, req PolicyTemplateRequest) (PolicyTemplate, error) {
	if (req.Node == "") == (req.Role == "") {
		return PolicyTemplate{}, invalidArgument("give one of node and role")
	}
	if req.Role != "" {
		return ShippedPolicyTemplate(req.Role)
	}
	answer, err := a.readPolicy(ctx, req.Node, policy.DefaultKey)
	if err != nil {
		return PolicyTemplate{}, err
	}
	return PolicyTemplate{Node: req.Node, Document: answer.Document}, nil
}

// ShippedPolicyTemplate is the default APlane ships for a role, which reads
// no node.
func ShippedPolicyTemplate(role string) (PolicyTemplate, error) {
	document, err := policy.EmbeddedDefault(noderole.Role(role))
	if err != nil {
		return PolicyTemplate{}, invalidArgument("role is signer or cosigner, not %q", role)
	}
	return PolicyTemplate{Role: role, Document: string(document)}, nil
}

type generateKeyParams struct {
	Node       string            `json:"node" doc:"the node's name, as nodes lists it"`
	KeyType    string            `json:"key_type" doc:"the key type, as list_keytypes gives it"`
	Label      string            `json:"label" doc:"the key's label, unique on the node: a lowercase letter, then up to 63 of a-z 0-9 _ and -"`
	Parameters map[string]string `json:"parameters,omitempty" doc:"the key type's parameters by name, a list's items joined with commas"`
}

// generateKey generates a key as an apply does: prepared first, and not while
// an apply runs, which may be about to generate one under the label.
func (t *Toolset) generateKey(ctx context.Context, p generateKeyParams) (any, error) {
	unlock, err := t.agent.lockApply()
	if err != nil {
		return nil, err
	}
	defer unlock()
	node, client, closeConnection, err := t.agent.connectNamed(ctx, p.Node)
	if err != nil {
		return nil, err
	}
	defer closeConnection()
	request := signerapi.AdminGenerateRequest{KeyType: p.KeyType, Parameters: p.Parameters, Label: p.Label}
	if _, err := client.AdminGeneratePrepare(ctx, request); err != nil {
		return nil, readError(err)
	}
	if err := t.agreed(ctx, Proposal{Tool: "generate_key", Node: &node, Arguments: p}); err != nil {
		return nil, err
	}
	answer, err := client.AdminGenerate(ctx, request)
	if err != nil {
		return nil, writeError(err)
	}
	return GenerateKeyResult{Node: p.Node, Label: p.Label, KeyType: p.KeyType, Selector: answer.Address, Warnings: answer.Warnings}, nil
}

type fileChangeParams struct {
	Node      string                   `json:"node" doc:"the node's name, as nodes lists it"`
	Policies  []policyParams           `json:"policies,omitempty" doc:"policy documents to put in place, in one change"`
	Asset     *assetParams             `json:"asset,omitempty" doc:"an asset to add to the node's ASA set"`
	Reference *cosignerReferenceParams `json:"reference,omitempty" doc:"a cosigner reference to import on a signer"`
}

type policyParams struct {
	Selector string `json:"selector" doc:"the selector of a key this agent generated, or default for the node default"`
	Path     string `json:"path" doc:"the document's file in the workspace; its key is the selector"`
}

type assetParams struct {
	Network string `json:"network" doc:"the network's name on the node"`
	AssetID uint64 `json:"asset_id" doc:"the asset's ID there"`
}

type cosignerReferenceParams struct {
	Name         string `json:"name" doc:"the reference's name on the signer: 1 to 64 of a-z 0-9 . _ and -"`
	WitnessNode  string `json:"witness_node" doc:"the cosigner node that holds the witness key, as nodes lists it"`
	WitnessKeyID string `json:"witness_key_id" doc:"the witness key's Witness Key ID"`
}

// fileChange files one change as an apply does: not while one runs, under the
// request ID its content gives, and not when the change is open already.
func (t *Toolset) fileChange(ctx context.Context, p fileChangeParams) (any, error) {
	given := 0
	for _, has := range []bool{len(p.Policies) != 0, p.Asset != nil, p.Reference != nil} {
		if has {
			given++
		}
	}
	if given != 1 {
		return nil, invalidArgument("give one of policies, asset and reference")
	}
	unlock, err := t.agent.lockApply()
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Read before the node is connected to, so that a file that is refused, or
	// a witness that is not there, ends the call first.
	var docs []desiredDocument
	var witness signerapi.KeyInfo
	switch {
	case len(p.Policies) != 0:
		docs, err = t.policyDocuments(p.Policies)
	case p.Reference != nil:
		witness, err = t.ownWitness(ctx, *p.Reference)
	}
	if err != nil {
		return nil, err
	}
	node, client, closeConnection, err := t.agent.connectNamed(ctx, p.Node)
	if err != nil {
		return nil, err
	}
	defer closeConnection()
	live, err := client.PolicyContext(ctx)
	if err != nil {
		return nil, readError(err)
	}
	changes, err := readChanges(ctx, client)
	if err != nil {
		return nil, readError(err)
	}

	result := FileChangeResult{Node: p.Node}
	var filing signerapi.FileChangeRequest
	var s standing
	switch {
	case len(p.Policies) != 0:
		var policyContext *policycontext.Context
		policyContext, result.Unchecked = rebuildContext(live)
		result.PolicyProblems = checkDocuments(policyContext, docs)
		if slices.ContainsFunc(result.PolicyProblems, func(problem policyauthor.Problem) bool { return problem.Severity == policyauthor.SeverityError }) {
			return nil, &toolFailure{code: ToolPolicyInvalid, text: p.Node + " would refuse the documents", problems: result.PolicyProblems}
		}
		filing = policiesFiling(live, docs)
		if why := tooLarge(filing); why != "" {
			return nil, &toolFailure{code: ToolChangeTooLarge, text: why}
		}
		s = policiesStanding(changes, docs, live)
	case p.Asset != nil:
		filing = signerapi.FileChangeRequest{Kind: signerapi.ChangeKindAsset, Asset: &signerapi.AssetChangeRequest{Network: p.Asset.Network, AssetID: p.Asset.AssetID}}
		genesis, _ := contextNetwork(live, p.Asset.Network)
		s = assetStanding(changes, genesis, p.Asset.AssetID)
	default:
		if filing, err = referenceFiling(p.Reference.Name, witness); err != nil {
			return nil, invalidArgument("%s's public key, as %s lists it, is no witness reference: %v", witness.Address, p.Reference.WitnessNode, err)
		}
		s = referenceStanding(changes, p.Reference.Name, witness.Address)
	}
	if s.open != nil {
		result.Change, result.AlreadyFiled = *s.open, true
		return result, nil
	}
	if err := t.agreedChange(ctx, node, p, docs); err != nil {
		return nil, err
	}
	filing.RequestID = s.request
	answer, err := client.FileChange(ctx, filing)
	if err != nil {
		return nil, writeError(err)
	}
	result.Change = answer.Change
	return result, nil
}

// policyDocuments reads the policy files of a change, each in the canonical
// form a node is sent.
func (t *Toolset) policyDocuments(policies []policyParams) ([]desiredDocument, error) {
	ws := t.workspace.forTool()
	docs := make([]desiredDocument, len(policies))
	for i, p := range policies {
		data, err := readPolicyFile(ws, p.Path)
		if err != nil {
			return nil, err
		}
		file := policyauthor.ParseBytes(p.Path, data)
		docs[i] = desiredDocument{selector: p.Selector, path: p.Path, doc: data, file: file, sha256: file.LoadedSHA256}
	}
	return docs, nil
}

// ownWitness is the witness key a reference change names, one this agent
// generated: an apply imports no other.
func (t *Toolset) ownWitness(ctx context.Context, p cosignerReferenceParams) (signerapi.KeyInfo, error) {
	principal, err := t.agent.principal()
	if err != nil {
		return signerapi.KeyInfo{}, err
	}
	keys, err := onNode(ctx, t.agent, p.WitnessNode, func(client *signerclient.Client) ([]signerapi.KeyInfo, error) { return readKeys(ctx, client) })
	if err != nil {
		return signerapi.KeyInfo{}, err
	}
	i := slices.IndexFunc(keys, func(key signerapi.KeyInfo) bool { return key.Address == p.WitnessKeyID })
	if i < 0 || keys[i].GeneratedBy != principal {
		return signerapi.KeyInfo{}, invalidArgument("%s lists no witness key %s that this agent generated", p.WitnessNode, p.WitnessKeyID)
	}
	return keys[i], nil
}

// ChangesRequest names a node, and the page of the agent's changes there to
// read: the first, or the one after the page whose NextCursor Cursor is.
type ChangesRequest struct {
	Node   string
	Cursor string
}

type listChangesParams struct {
	Node   string `json:"node" doc:"the node's name, as nodes lists it"`
	Cursor string `json:"cursor,omitempty" doc:"next_cursor of the page before, for the next page"`
}

func (t *Toolset) listChanges(ctx context.Context, p listChangesParams) (any, error) {
	return orNothing(t.agent.Changes(ctx, ChangesRequest(p)))
}

// Changes reads a page of the changes this agent filed on a node, newest
// first.
func (a *Agent) Changes(ctx context.Context, req ChangesRequest) (ChangesResult, error) {
	page, err := onNode(ctx, a, req.Node, func(client *signerclient.Client) (*signerapi.ChangeListResponse, error) {
		page, err := client.ListChanges(ctx, req.Cursor, changesPageSize)
		if err != nil {
			return nil, err
		}
		// The cursor is the last change's ID, and is shown for pasting into
		// the next command, so it is held to the same form.
		if page.NextCursor != "" && !changeID.MatchString(page.NextCursor) {
			return nil, fmt.Errorf("the node gives the next page's cursor as %q, which is no change ID", page.NextCursor)
		}
		return page, checkChangeIDs(page.Changes)
	})
	if err != nil {
		return ChangesResult{}, err
	}
	return ChangesResult{Node: req.Node, Changes: append([]signerapi.Change{}, page.Changes...), NextCursor: page.NextCursor}, nil
}

type withdrawChangeParams struct {
	Node string `json:"node" doc:"the node's name, as nodes lists it"`
	ID   string `json:"id" doc:"the change's ID, as list_changes or a plan gives it"`
}

func (t *Toolset) withdrawChange(ctx context.Context, p withdrawChangeParams) (any, error) {
	return orNothing(t.agent.withdrawChange(ctx, WithdrawChangeRequest(p), func(node Node, client *signerclient.Client) error {
		if t.agree == nil {
			return nil
		}
		answer, err := client.GetChange(ctx, p.ID)
		if err != nil {
			return readError(err)
		}
		if state := answer.Change.State; state != signerapi.ChangeStatePending && state != signerapi.ChangeStateApplying {
			// It has ended, as the node will answer.
			return nil
		}
		subject, _ := describeChange(node.Name, answer.Change)
		return t.agreed(ctx, Proposal{Tool: "withdraw_change", Node: &node, Arguments: p, Subject: subject})
	}))
}

type deploymentParams struct {
	File string `json:"file" doc:"the file's name in the workspace, such as network.net or deployment.yaml; it is not in a subdirectory, since the paths in it are relative to its own"`
}

func (t *Toolset) deploymentPlan(ctx context.Context, p deploymentParams) (any, error) {
	return orNothing(t.agent.plan(ctx, t.workspace.forTool(), p.File))
}

func (t *Toolset) deploymentApply(ctx context.Context, p deploymentParams) (any, error) {
	result, err := t.apply(ctx, p.File)
	if result.Writes == nil {
		return nil, err
	}
	if err == nil {
		if err = t.offerAliases(ctx, &result); err != nil {
			err = fmt.Errorf("the deployment is as the result says, but its aliases are not saved: %w", err)
		}
	}
	return result, err
}

type deploymentStatusParams struct {
	File          string `json:"file" doc:"the file's name in the workspace, such as network.net or deployment.yaml"`
	WriteResolved string `json:"write_resolved,omitempty" doc:"for a deployment file alone, the name of a new file to write the resolved manifest to: in the workspace itself, not in a subdirectory, ending in .resolved.yaml, such as deployment.resolved.yaml"`
}

func (t *Toolset) deploymentStatus(ctx context.Context, p deploymentStatusParams) (any, error) {
	status, err := t.agent.deploymentStatus(ctx, t.workspace.forTool(), p.File, p.WriteResolved)
	if status.State == "" {
		return nil, err
	}
	return status, err
}

type writeFilesParams struct {
	Files []DraftFile `json:"files" doc:"the files to write"`
}

func (t *Toolset) writeFiles(_ context.Context, p writeFilesParams) (any, error) {
	// An apply reads its files under the lock, so it reads this bundle whole
	// or not at all.
	unlock, err := t.agent.lockApply()
	if err != nil {
		return nil, err
	}
	defer unlock()
	result, err := t.workspace.forTool().writeFiles(p.Files)
	if err != nil && len(result.Written) == 0 {
		return nil, fmt.Errorf("no file was written: %w", err)
	}
	return result, err
}

type readFilesParams struct {
	Paths []string `json:"paths,omitempty" doc:"the files to read; without any, the files there are are listed"`
}

func (t *Toolset) readFiles(_ context.Context, p readFilesParams) (any, error) {
	ws := t.workspace.forTool()
	if len(p.Paths) == 0 {
		return orNothing(ws.list())
	}
	return orNothing(ws.readFiles(p.Paths))
}
