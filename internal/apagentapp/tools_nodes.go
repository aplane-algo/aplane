// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The results of the tools the command line has no command for.
type (
	// NodesResult lists the nodes apagent knows.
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
func onNode[R any](ctx context.Context, t *Toolset, name string, read func(*signerclient.Client) (R, error)) (R, error) {
	var none R
	client, closeConnection, err := t.connect(ctx, name)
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

func (t *Toolset) connect(ctx context.Context, name string) (*signerclient.Client, func(), error) {
	node, err := t.agent.node(name)
	if err != nil {
		return nil, nil, err
	}
	client, closeConnection, err := t.agent.connect(ctx, node)
	if err != nil {
		return nil, nil, t.agent.connectError(node, err)
	}
	return client, closeConnection, nil
}

func (t *Toolset) listKeys(ctx context.Context, p nodeParams) (any, error) {
	keys, err := onNode(ctx, t, p.Node, func(client *signerclient.Client) ([]signerapi.KeyInfo, error) { return readKeys(ctx, client) })
	return orNothing(KeysResult{Node: p.Node, Keys: append([]signerapi.KeyInfo{}, keys...)}, err)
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
	answer, err := onNode(ctx, t, p.Node, func(client *signerclient.Client) (*signerapi.KeyTypesResponse, error) {
		return client.GetKeyTypesWithContext(ctx)
	})
	if err != nil {
		return nil, err
	}
	return KeyTypesResult{Node: p.Node, KeyTypes: append([]signerapi.KeyTypeInfo{}, answer.KeyTypes...)}, nil
}

func (t *Toolset) listReferences(ctx context.Context, p nodeParams) (any, error) {
	answer, err := onNode(ctx, t, p.Node, func(client *signerclient.Client) (*signerapi.CosignersResponse, error) { return client.Cosigners(ctx) })
	if err != nil {
		return nil, err
	}
	return ReferencesResult{Node: p.Node, References: append([]signerapi.CosignerReferenceInfo{}, answer.Cosigners...)}, nil
}

type getPolicyParams struct {
	Node     string `json:"node" doc:"the node's name, as nodes lists it"`
	Selector string `json:"selector" doc:"the selector of a key this agent generated, or default for the node default"`
}

func (t *Toolset) getPolicy(ctx context.Context, p getPolicyParams) (any, error) {
	answer, err := t.readPolicy(ctx, p.Node, p.Selector)
	if err != nil {
		return nil, err
	}
	return PolicyResult{Node: p.Node, PolicyDocumentResponse: answer}, nil
}

func (t *Toolset) readPolicy(ctx context.Context, node, selector string) (*signerapi.PolicyDocumentResponse, error) {
	return onNode(ctx, t, node, func(client *signerclient.Client) (*signerapi.PolicyDocumentResponse, error) {
		if selector == policy.DefaultKey {
			return client.DefaultPolicy(ctx, "")
		}
		return client.KeyPolicy(ctx, selector, "")
	})
}

func (t *Toolset) policyContext(ctx context.Context, p nodeParams) (any, error) {
	answer, err := onNode(ctx, t, p.Node, func(client *signerclient.Client) (*signerapi.PolicyContextResponse, error) {
		return client.PolicyContext(ctx)
	})
	if err != nil {
		return nil, err
	}
	return PolicyContextResult{Node: p.Node, PolicyContextResponse: answer}, nil
}

// PolicyTemplate is a document to start a policy draft from: Node's default,
// or the one APlane ships for Role.
type PolicyTemplate struct {
	Node     string `json:"node,omitempty"`
	Role     string `json:"role,omitempty"`
	Document string `json:"document"`
}

type policyTemplateParams struct {
	Node string `json:"node,omitempty" doc:"a node's name, for its own default; give this or role"`
	Role string `json:"role,omitempty" doc:"signer or cosigner, for the default APlane ships; give this or node"`
}

func (t *Toolset) policyTemplate(ctx context.Context, p policyTemplateParams) (any, error) {
	if (p.Node == "") == (p.Role == "") {
		return nil, invalidArgument("give one of node and role")
	}
	if p.Role != "" {
		document, err := policy.EmbeddedDefault(noderole.Role(p.Role))
		if err != nil {
			return nil, invalidArgument("role is signer or cosigner, not %q", p.Role)
		}
		return PolicyTemplate{Role: p.Role, Document: string(document)}, nil
	}
	answer, err := t.readPolicy(ctx, p.Node, policy.DefaultKey)
	if err != nil {
		return nil, err
	}
	return PolicyTemplate{Node: p.Node, Document: answer.Document}, nil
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
	client, closeConnection, err := t.connect(ctx, p.Node)
	if err != nil {
		return nil, err
	}
	defer closeConnection()
	request := signerapi.AdminGenerateRequest{KeyType: p.KeyType, Parameters: p.Parameters, Label: p.Label}
	if _, err := client.AdminGeneratePrepare(ctx, request); err != nil {
		return nil, readError(err)
	}
	answer, err := client.AdminGenerate(ctx, request)
	if err != nil {
		return nil, writeError(err)
	}
	return GenerateKeyResult{Node: p.Node, Label: p.Label, KeyType: p.KeyType, Selector: answer.Address, Warnings: answer.Warnings}, nil
}

type fileChangeParams struct {
	Node      string           `json:"node" doc:"the node's name, as nodes lists it"`
	Policies  []policyParams   `json:"policies,omitempty" doc:"policy documents to put in place, in one change"`
	Asset     *assetParams     `json:"asset,omitempty" doc:"an asset to add to the node's ASA set"`
	Reference *referenceParams `json:"reference,omitempty" doc:"a cosigner reference to import on a signer"`
}

type policyParams struct {
	Selector string `json:"selector" doc:"the selector of a key this agent generated, or default for the node default"`
	Path     string `json:"path" doc:"the document's file in the workspace; its key is the selector"`
}

type assetParams struct {
	Network string `json:"network" doc:"the network's name on the node"`
	AssetID uint64 `json:"asset_id" doc:"the asset's ID there"`
}

type referenceParams struct {
	Name         string `json:"name" doc:"the reference's name on the signer: 1 to 64 of a-z 0-9 . _ and -"`
	WitnessNode  string `json:"witness_node" doc:"the cosigner node that holds the witness key, as nodes lists it"`
	WitnessKeyID string `json:"witness_key_id" doc:"the witness key's Witness Key ID"`
}

// fileChange files one change as an apply does: not while one runs, under the
// request ID its content gives, and not when the operator rejected the
// content or the change is open already.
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
	client, closeConnection, err := t.connect(ctx, p.Node)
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
	switch {
	case s.open != nil:
		result.Change, result.AlreadyFiled = *s.open, true
		return result, nil
	case s.rejected != nil:
		return nil, &toolFailure{code: ToolChangeRejected, text: fmt.Sprintf("the operator rejected this content in change %s: %s", s.rejected.ID, s.rejected.Reason)}
	}
	if err := rejectedBefore(changes, docs); err != nil {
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

// rejectedBefore refuses policy documents when an operator may have rejected
// one of them, in whatever company: a person said no to it, and a smaller or a
// larger change is no answer to that. A receipt keeps its selectors and, in its
// request ID, one digest of all it held. That tells whether a change of one
// document held the same one. Of a change of several, or one with an ID of
// another form, it does not say which of them is in docs again, so each key it
// names is refused.
func rejectedBefore(changes []signerapi.Change, docs []desiredDocument) error {
	for _, c := range changes {
		held := documentsFor(docs, c.Selectors)
		if c.Kind != signerapi.ChangeKindPolicies || c.State != signerapi.ChangeStateRejected || held == nil {
			continue
		}
		id, ours := parseRequestID(c.RequestID)
		same := policiesIntent(digestsOf(held)) == id.intent
		if ours && !same && len(c.Selectors) == 1 {
			continue
		}
		text := fmt.Sprintf("the operator rejected change %s, which held the documents for %s: %s", c.ID, strings.Join(c.Selectors, ", "), c.Reason)
		if !same {
			text = fmt.Sprintf("the operator rejected change %s, with documents for %s: %s. The node does not say whether a document is one of those, so this tool files none for these keys while the node lists that change. How to go on is for the person you work for to decide. Once they have, put the corrected documents in the deployment file and run deployment_apply, or wait until the node stops listing the change, 7 days after its rejection", c.ID, strings.Join(c.Selectors, ", "), c.Reason)
		}
		return &toolFailure{code: ToolChangeRejected, text: text}
	}
	return nil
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
func (t *Toolset) ownWitness(ctx context.Context, p referenceParams) (signerapi.KeyInfo, error) {
	principal, err := t.agent.principal()
	if err != nil {
		return signerapi.KeyInfo{}, err
	}
	keys, err := onNode(ctx, t, p.WitnessNode, func(client *signerclient.Client) ([]signerapi.KeyInfo, error) { return readKeys(ctx, client) })
	if err != nil {
		return signerapi.KeyInfo{}, err
	}
	i := slices.IndexFunc(keys, func(key signerapi.KeyInfo) bool { return key.Address == p.WitnessKeyID })
	if i < 0 || keys[i].GeneratedBy != principal {
		return signerapi.KeyInfo{}, invalidArgument("%s lists no witness key %s that this agent generated", p.WitnessNode, p.WitnessKeyID)
	}
	return keys[i], nil
}

type listChangesParams struct {
	Node   string `json:"node" doc:"the node's name, as nodes lists it"`
	Cursor string `json:"cursor,omitempty" doc:"next_cursor of the page before, for the next page"`
}

func (t *Toolset) listChanges(ctx context.Context, p listChangesParams) (any, error) {
	page, err := onNode(ctx, t, p.Node, func(client *signerclient.Client) (*signerapi.ChangeListResponse, error) {
		page, err := client.ListChanges(ctx, p.Cursor, changesPageSize)
		if err != nil {
			return nil, err
		}
		return page, checkChangeIDs(page.Changes)
	})
	if err != nil {
		return nil, err
	}
	return ChangesResult{Node: p.Node, Changes: append([]signerapi.Change{}, page.Changes...), NextCursor: page.NextCursor}, nil
}

type withdrawChangeParams struct {
	Node string `json:"node" doc:"the node's name, as nodes lists it"`
	ID   string `json:"id" doc:"the change's ID, as list_changes or a plan gives it"`
}

func (t *Toolset) withdrawChange(ctx context.Context, p withdrawChangeParams) (any, error) {
	return orNothing(t.agent.WithdrawChange(ctx, WithdrawChangeRequest(p)))
}

type deploymentParams struct {
	File string `json:"file" doc:"the deployment file's name in the workspace, such as deployment.yaml; it is not in a subdirectory, since the paths in it are relative to its own"`
}

func (t *Toolset) deploymentPlan(ctx context.Context, p deploymentParams) (any, error) {
	return orNothing(t.agent.plan(ctx, t.workspace.forTool(), p.File))
}

func (t *Toolset) deploymentApply(ctx context.Context, p deploymentParams) (any, error) {
	result, err := t.agent.apply(ctx, t.workspace.forTool(), p.File)
	if result.Writes == nil {
		return nil, err
	}
	return result, err
}

type deploymentStatusParams struct {
	File          string `json:"file" doc:"the deployment file's name in the workspace, such as deployment.yaml"`
	WriteResolved string `json:"write_resolved,omitempty" doc:"the name of a new file to write the resolved manifest to, beside the deployment file: <name>.resolved.yaml"`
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
