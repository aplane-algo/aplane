// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const (
	// maxOpenChanges is the most changes one agent may have open on a node.
	maxOpenChanges = 16
	// maxChangeDocuments is the most documents one policies change holds.
	maxChangeDocuments = 64
	// maxChangeBody bounds a filing's request body.
	maxChangeBody = 5 << 20
	// maxChainReads is the most chain reads a node answers one agent in a
	// minute, and so the most asset lookups and authorizer reads one plan
	// asks of it. A deployment file has no more rekeys for one node, so one
	// run reads them all.
	maxChainReads = deployment.MaxNodeRekeys
)

// planner computes a plan's operations from each node's read. Each
// operation is computed once, on first use, so one waits on others by
// computing them: the deployment's graph has no cycles.
type planner struct {
	ctx       context.Context
	bundle    *deployment.Bundle
	principal string
	nodes     map[string]*NodeSummary
	views     map[string]*nodeView
	clients   map[string]*signerclient.Client
	// patience is what is left of the time each node has to answer the
	// whole plan.
	patience map[string]time.Duration
	// chainReads is how many more chain reads each node answers.
	chainReads map[string]int
	ops        map[string]*Op
	// documents are the policy documents the file gives each node.
	documents map[string][]desiredDocument
	// provisional is each node's policy context with the assets the plan
	// adds to it, for local checks only.
	provisional map[string]*policycontext.Context
	networks    map[string]bool
	// run is the apply this plan is a step of, or nil.
	run *applyRun
	// lookUpAssets has the plan look up each asset it proposes.
	lookUpAssets bool
	plan         Plan
}

// planDeployment reads each node and computes the plan: what deployment plan
// shows, or status, or for an apply, run, its next step. It returns the
// planner, with the plan and what it was computed from. The plan of an apply
// says of an operation the run could not finish why not, in place of
// proposing it again. Only deployment plan looks assets up, for its reader:
// the node reads an asset when a change to add it is filed, from the same
// chain reads. Nor does an apply read the rekeyed accounts' authorizers, from
// those too: it writes nothing for a rekey, and the status that follows it
// has those reads to make.
func planDeployment(ctx context.Context, bundle *deployment.Bundle, principal string, targets []planTarget, run *applyRun, lookUpAssets bool) *planner {
	p := &planner{
		ctx: ctx, bundle: bundle, principal: principal, run: run, lookUpAssets: lookUpAssets,
		nodes: map[string]*NodeSummary{}, views: map[string]*nodeView{}, clients: map[string]*signerclient.Client{},
		patience: map[string]time.Duration{}, chainReads: map[string]int{},
		ops: map[string]*Op{}, documents: map[string][]desiredDocument{}, provisional: map[string]*policycontext.Context{}, networks: map[string]bool{},
	}
	for _, target := range targets {
		p.readTarget(target)
	}
	var ids []string
	for _, id := range bundle.Order {
		ids = append(ids, p.gen(id).ID)
	}
	for i := range bundle.References {
		ids = append(ids, p.reference(i).ID)
	}
	for i := range bundle.Assets {
		ids = append(ids, p.asset(i).ID)
	}
	for _, node := range bundle.Nodes {
		p.provisional[node.Name] = p.provisionalContext(node.Name)
	}
	for _, node := range bundle.Nodes {
		ids = append(ids, p.policies(node.Name).ID)
	}
	ids = append(ids, p.rekeys()...)
	p.plan.Ops = p.networkOps()
	for _, id := range ids {
		p.plan.Ops = append(p.plan.Ops, *p.ops[id])
	}
	for _, node := range bundle.Nodes {
		p.plan.Ops = append(p.plan.Ops, p.leftoverChanges(node.Name)...)
	}
	for _, node := range bundle.Nodes {
		summary := p.nodes[node.Name]
		summary.Rounds = p.rounds(node.Name)
		summary.DefaultEffect = p.defaultEffect(node.Name)
		p.plan.Nodes = append(p.plan.Nodes, *summary)
	}
	for _, w := range bundle.Warnings {
		p.warn(w.Path, WarningCode(w.Code), w.Detail)
	}
	return p
}

// readTarget reads one declared node into its summary and view.
func (p *planner) readTarget(target planTarget) {
	declared, _ := p.bundle.Node(target.name)
	summary := &NodeSummary{Name: target.name, Endpoint: declared.Endpoint, URL: target.node.URL, Role: string(declared.Role)}
	p.nodes[target.name] = summary
	p.patience[target.name], p.chainReads[target.name] = target.patience, maxChainReads
	if target.err != nil {
		summary.Read, summary.Detail = nodeErrorCode(target.err), target.err.Error()
		return
	}
	var view *nodeView
	var code NodeStatusCode
	err := p.ask(target.name, func(ctx context.Context) (err error) {
		view, code, err = readNode(ctx, target.client, func(key signerapi.KeyInfo) bool { return p.governs(target.name, key) })
		return err
	})
	summary.Read = code
	if view != nil && view.status != nil {
		summary.NodeRole, summary.State, summary.AgentChanges = view.status.NodeRole, view.status.State, view.status.AgentChanges
	}
	if err != nil {
		summary.Detail = err.Error()
		return
	}
	summary.DefaultSHA256 = view.defaultDoc.SHA256
	p.views[target.name] = view
	p.clients[target.name] = target.client
	if view.contextSkew != "" {
		p.unresolved("node:"+target.name, UnresolvedContextSkew, view.contextSkew)
	}
}

// ask runs one exchange with node within what is left of the time it has
// to answer the plan, so a node that answers slowly, or with no end, holds
// up the plan for that long at most, over all its answers.
func (p *planner) ask(node string, exchange func(context.Context) error) error {
	// Started before the timeout, so one that ran out leaves no time.
	start := time.Now()
	ctx, cancel := context.WithTimeout(p.ctx, p.patience[node])
	defer cancel()
	err := exchange(ctx)
	spent := time.Since(start)
	p.patience[node] -= spent
	if p.run != nil {
		p.run.left[node] -= spent
	}
	return err
}

// governs reports whether the plan reads the document governing a key on
// node: one of the agent's own, as a node shows no other, that the
// deployment declares. Any other that comes to matter, for a rekey, is read
// then.
func (p *planner) governs(node string, key signerapi.KeyInfo) bool {
	if key.GeneratedBy != p.principal {
		return false
	}
	_, declared := p.bundle.Key(deployment.KeyID{Node: node, Label: key.Label})
	return declared
}

// nodeBlocked settles op when its node cannot be planned on: not read, or
// not the role the file declares. It reports whether it did. A node that ran
// out of time is one to ask again later, whatever its last answer lacked.
func (p *planner) nodeBlocked(op *Op, node string) bool {
	summary := p.nodes[node]
	switch {
	case summary.Read == NodeOK:
	case summary.Read == NodeUnsettled:
		op.Status, op.Code, op.Detail = StatusBlocked, CodeNodeUnsettled, summary.Detail
		return true
	case summary.Read == NodeLocked:
		op.Status, op.Code, op.Detail = StatusBlocked, CodeNodeLocked, summary.Detail
		return true
	case p.patience[node] <= 0:
		op.Status, op.Code, op.Detail = StatusBlocked, CodeNodeSlow, node+": "+summary.Detail
		return true
	default:
		op.Status, op.Code, op.Detail = StatusBlocked, CodeNodeUnreadable, node+": "+summary.Detail
		return true
	}
	if summary.NodeRole != summary.Role {
		op.Status, op.Code = StatusConflict, CodeNodeRoleMismatch
		op.Detail = fmt.Sprintf("%s is a %s node; the file declares it %s", node, summary.NodeRole, summary.Role)
		return true
	}
	return false
}

// resolve is a declared key's selector, once its generation is matched.
func (p *planner) resolve(id deployment.KeyID) (string, bool) {
	op := p.gen(id)
	return op.Selector, op.Status == StatusMatched
}

// waitOn adds deps to op's dependencies and reports whether all are
// matched.
func waitOn(op *Op, deps ...*Op) bool {
	met := true
	for _, dep := range deps {
		if !slices.Contains(op.DependsOn, dep.ID) {
			op.DependsOn = append(op.DependsOn, dep.ID)
		}
		met = met && dep.Status == StatusMatched
	}
	return met
}

func (op *Op) set(status OpStatus, code OpCode, format string, args ...any) {
	op.Status, op.Code, op.Detail = status, code, fmt.Sprintf(format, args...)
}

// gen is the generation of a declared key.
func (p *planner) gen(id deployment.KeyID) *Op {
	opID := "gen:" + id.String()
	if op, ok := p.ops[opID]; ok {
		return op
	}
	op := &Op{ID: opID, Node: id.Node, Kind: OpGenerate}
	p.ops[opID] = op
	if !p.nodeBlocked(op, id.Node) {
		p.evalGen(op, id)
		p.run.hold(op, p.views[id.Node].changes)
	}
	return op
}

func (p *planner) evalGen(op *Op, id deployment.KeyID) {
	key, _ := p.bundle.Key(id)
	view := p.views[id.Node]
	held := view.labelled(id.Label)
	info, typeAvailable := view.keyTypes[key.KeyType]
	switch {
	case len(held) > 1:
		op.set(StatusConflict, CodeLabelAmbiguous, "%d keys on %s hold label %s", len(held), id.Node, id.Label)
		return
	case len(held) == 1 && held[0].GeneratedBy != p.principal:
		op.set(StatusConflict, CodeLabelHeldByOther, "%s holds label %s, generated by %s, not this agent", held[0].Address, id.Label, held[0].GeneratedBy)
		return
	case len(held) == 1 && key.ExpectedSelector != "" && held[0].Address != key.ExpectedSelector:
		op.set(StatusConflict, CodePinMismatch, "label %s is %s; the file pins %s", id.Label, held[0].Address, key.ExpectedSelector)
		return
	case len(held) == 0 && key.ExpectedSelector != "":
		op.set(StatusConflict, CodePinnedKeyMissing, "no key holds label %s; the file pins %s, which a new key would not be", id.Label, key.ExpectedSelector)
		return
	case !typeAvailable:
		op.set(StatusBlocked, CodeKeyTypeUnavailable, "%s's operator enables key type %s", id.Node, key.KeyType)
		return
	case len(held) == 0 && info.SigningFlow == signerapi.SigningFlowRotating1:
		op.set(StatusBlocked, CodeContractUnverifiable, "a node keeps no readable record of what a key of type %s was made from, so no later plan could confirm that it matches the file", key.KeyType)
		return
	}
	if unknown := p.unknownParameters(id, info); unknown != nil {
		op.set(StatusBlocked, CodeParameterUnknown, "%s refuses key type %s with %s: the type takes no such parameter", id.Node, key.KeyType, strings.Join(unknown, ", "))
		return
	}
	met, ok := p.genDependencies(op, id)
	if !ok {
		return
	}
	// A key they name that does not exist yet is an unmet dependency.
	params, _, err := p.bundle.Parameters(id, addressParameter(info), p.resolve)
	if err != nil {
		op.set(StatusConflict, CodeReferenceUntyped, "%v", err)
		return
	}
	if !met {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		if len(held) == 1 {
			p.warnOfStranding(id, held[0].Address)
		}
		return
	}
	if len(held) == 1 {
		p.compare(op, key, held[0], params)
		return
	}
	// A cosigner the file names by its Witness Key ID is no declared key,
	// so no dependency brought a reference to it here.
	if id := params[cosignerrefs.ParamCosignerName]; id != "" && !view.hasReference(id) {
		op.set(StatusBlocked, CodeReferenceUndeclared, "%s embeds witness %s, which no reference on %s holds", key.ID, id, key.ID.Node)
		return
	}
	op.set(StatusCreate, CodeUnpinned, "unpinned: creates a new %s key", key.KeyType)
	op.generation = &signerapi.AdminGenerateRequest{KeyType: key.KeyType, Parameters: params, Label: key.ID.Label}
}

// genDependencies adds a generation's dependencies: the accounts its
// parameters name, and for an embedded cosigner a reference to the witness
// on the key's own node, which a reference under any name meets. It reports
// whether they are met, and false for ok when op is settled already: a
// witness no reference brings to the node.
func (p *planner) genDependencies(op *Op, id deployment.KeyID) (met, ok bool) {
	needs := p.bundle.Needs(id)
	met = true
	for _, account := range needs.Accounts {
		met = waitOn(op, p.gen(account)) && met
	}
	if needs.Witness == nil {
		return met, true
	}
	witnessOp := p.gen(*needs.Witness)
	if witnessOp.Status == StatusMatched && p.views[id.Node].hasReference(witnessOp.Selector) {
		return waitOn(op, witnessOp) && met, true
	}
	for i, ref := range p.bundle.References {
		if ref.Node == id.Node && ref.Witness == *needs.Witness {
			return waitOn(op, p.reference(i)) && met, true
		}
	}
	op.set(StatusBlocked, CodeReferenceUndeclared, "%s embeds witness %s, but no reference to it on %s is declared or held", id, needs.Witness, id.Node)
	return false, false
}

// warnOfStranding warns of each key the plan creates that the key id,
// held as address, was made with another of: a new key has a new selector,
// so the held one can then only differ from the file.
func (p *planner) warnOfStranding(id deployment.KeyID, address string) {
	needs := p.bundle.Needs(id)
	names := slices.Clone(needs.Accounts)
	if needs.Witness != nil {
		names = append(names, *needs.Witness)
	}
	for _, name := range names {
		dep := p.gen(name)
		if dep.Status != StatusCreate && (dep.Status != StatusWaiting || len(p.views[name.Node].labelled(name.Label)) > 0) {
			continue
		}
		p.warn(dep.ID, WarningStrandsHeldKey, fmt.Sprintf("a new %s has a new selector, and %s was made with another: once %s is created, %s (%s) is in conflict with the file for good",
			name, id, name, id, address))
	}
}

// unknownParameters lists the parameters the file gives a key that its type
// does not take. The node refuses a request with one, to generate the key or
// to compare it. A type that takes a cosigner takes it by Witness Key ID even
// while /keytypes does not list that parameter: it lists the raw public key
// in its place until the node holds a reference the type can embed.
func (p *planner) unknownParameters(id deployment.KeyID, info signerapi.KeyTypeInfo) []string {
	// Only the names count, so a key that does not exist yet is as good as
	// one that does.
	params, _, _ := p.bundle.Parameters(id, func(string) bool { return true }, func(ref deployment.KeyID) (string, bool) { return p.bundle.Placeholder(ref), true })
	var unknown []string
	for name := range params {
		listed := slices.ContainsFunc(info.CreationParams, func(param signerapi.CreationParamInfo) bool { return param.Name == name })
		if !listed && (name != cosignerrefs.ParamCosignerName || len(info.CosignerComponentKeyTypes) == 0) {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	return unknown
}

// addressParameter says which of a key type's parameters take an address.
func addressParameter(info signerapi.KeyTypeInfo) func(string) bool {
	return func(name string) bool {
		for _, param := range info.CreationParams {
			if param.Name == name {
				return param.Type == "address" || param.Type == "address[]"
			}
		}
		return false
	}
}

// compare matches a key the agent holds under the label with the one the
// file asks for: the node compares them, so a match is never assumed.
func (p *planner) compare(op *Op, key *deployment.Key, held signerapi.KeyInfo, params map[string]string) {
	var answer *signerapi.AdminGenerateCompareResponse
	err := p.ask(key.ID.Node, func(ctx context.Context) (err error) {
		answer, err = p.clients[key.ID.Node].CompareGeneration(ctx, signerapi.AdminGenerateCompareRequest{
			AdminGenerateRequest: signerapi.AdminGenerateRequest{KeyType: key.KeyType, Parameters: params, Label: key.ID.Label},
			Address:              held.Address,
		})
		return err
	})
	switch {
	case err != nil && p.patience[key.ID.Node] <= 0:
		op.set(StatusWaiting, CodeNodeSlow, "%s not compared: the time %s has to answer is spent", held.Address, key.ID.Node)
		return
	case err != nil:
		op.set(StatusBlocked, CodeCompareFailed, "the node could not compare %s: %v", held.Address, err)
		return
	}
	var facts []string
	for _, d := range answer.Differences {
		if d.Name != "" {
			facts = append(facts, d.Fact+" "+d.Name)
		} else {
			facts = append(facts, d.Fact)
		}
	}
	switch answer.Result {
	case signerapi.ComparisonMatch:
		if id := params[cosignerrefs.ParamCosignerName]; id != "" && !embedsWitness(held, id) {
			op.set(StatusConflict, CodeContractDiffers, "%s does not embed witness %s, as %s lists it", held.Address, id, key.ID.Node)
			return
		}
		if why := p.run.mismatch(op.ID, held); why != "" {
			op.set(StatusBlocked, CodeContractMismatch, "%s", why)
			return
		}
		op.Status, op.Selector = StatusMatched, held.Address
	case signerapi.ComparisonDiffers:
		op.set(StatusConflict, CodeContractDiffers, "%s differs from the file in %s", held.Address, strings.Join(facts, ", "))
	default:
		op.set(StatusConflict, CodeContractUnverifiable, "%s cannot be shown to match the file: %s", held.Address, strings.Join(facts, ", "))
	}
}

// embedsWitness reports whether a listed account embeds the witness key
// witnessKeyID as its cosigner.
func embedsWitness(held signerapi.KeyInfo, witnessKeyID string) bool {
	return held.Host != nil && held.Host.Cosigner != nil && held.Host.Cosigner.ComponentKeyID == witnessKeyID
}

// reference is a declared cosigner reference.
func (p *planner) reference(i int) *Op {
	ref := p.bundle.References[i]
	opID := "ref:" + ref.Node + "/" + ref.Name
	if op, ok := p.ops[opID]; ok {
		return op
	}
	op := &Op{ID: opID, Node: ref.Node, Kind: OpReference}
	p.ops[opID] = op
	if !p.nodeBlocked(op, ref.Node) {
		p.evalReference(op, ref)
		p.run.hold(op, p.views[ref.Node].changes)
	}
	return op
}

func (p *planner) evalReference(op *Op, ref deployment.Reference) {
	if p.nodes[ref.Node].Role != string(noderole.RoleSigner) {
		op.set(StatusBlocked, CodeReferenceNeedsSigner, "%s is a cosigner node: a cosigner reference is a signer's", ref.Node)
		return
	}
	witnessOp := p.gen(ref.Witness)
	if !waitOn(op, witnessOp) {
		op.set(StatusWaiting, CodeDependency, "waits for %s", witnessOp.ID)
		return
	}
	view := p.views[ref.Node]
	for _, live := range view.cosigners {
		if live.Name != ref.Name {
			continue
		}
		if live.ComponentKeyID == witnessOp.Selector {
			op.Status = StatusMatched
			return
		}
		op.set(StatusConflict, CodeReferenceNameTaken, "%s names Witness Key ID %s on %s, not %s's", ref.Name, live.ComponentKeyID, ref.Node, ref.Witness)
		return
	}
	// A node holds one reference to a witness, and takes no second one
	// under another name. What embeds the witness needs any reference to
	// it, and only the operator can rename theirs.
	if i := slices.IndexFunc(view.cosigners, func(c signerapi.CosignerReferenceInfo) bool { return c.ComponentKeyID == witnessOp.Selector }); i >= 0 {
		op.Status = StatusMatched
		p.warn(op.ID, WarningReferenceOtherName, fmt.Sprintf("%s holds %s's witness key as %s, not %s: any name serves the accounts that embed it, and only %s's operator can rename it",
			ref.Node, ref.Witness, view.cosigners[i].Name, ref.Name, ref.Node))
		return
	}
	row, _ := p.heldKey(ref.Witness)
	filing, err := referenceFiling(ref.Name, row)
	if err != nil {
		op.set(StatusBlocked, CodeWitnessInvalid, "%s's public key, as %s lists it, is no witness reference: %v", ref.Witness, ref.Witness.Node, err)
		return
	}
	// The node takes no second open change for a name.
	for _, c := range view.changes {
		if isOpen(c) && c.Reference != nil && c.Reference.Name == ref.Name && c.Reference.WitnessKeyID != row.Address {
			p.unwanted(op, c, fmt.Sprintf("the agent's open change %s imports witness key %s as %s, not %s's %s", c.ID, c.Reference.WitnessKeyID, ref.Name, ref.Witness, row.Address))
			return
		}
	}
	op.file(view.changes, standingOf(view.changes, signerapi.ChangeKindReference, referenceIntent(ref.Name, row.Address), noBase, func(c *signerapi.Change) bool {
		return c.Reference != nil && c.Reference.Name == ref.Name && c.Reference.WitnessKeyID == row.Address
	}), fmt.Sprintf("import %s's witness key %s as %s", ref.Witness, row.Address, ref.Name), filing)
}

// referenceFiling is the filing that imports the witness key held as name.
func referenceFiling(name string, held signerapi.KeyInfo) (signerapi.FileChangeRequest, error) {
	envelope, err := witness.NewPublicReference(held.KeyType, held.Address, held.PublicKeyHex)
	return signerapi.FileChangeRequest{Kind: signerapi.ChangeKindReference, Reference: &signerapi.ReferenceChangeRequest{
		Name: name, Envelope: signerapi.WitnessPublicReference(envelope),
	}}, err
}

// assetFiling is the filing that adds asset.
func assetFiling(asset deployment.Asset) signerapi.FileChangeRequest {
	return signerapi.FileChangeRequest{Kind: signerapi.ChangeKindAsset, Asset: &signerapi.AssetChangeRequest{Network: asset.Network, AssetID: asset.AssetID}}
}

// heldKey is the key that holds a declared key's label, the agent's own,
// once its generation is matched.
func (p *planner) heldKey(id deployment.KeyID) (signerapi.KeyInfo, bool) {
	if p.gen(id).Status != StatusMatched {
		return signerapi.KeyInfo{}, false
	}
	return p.views[id.Node].labelled(id.Label)[0], true
}

// file settles an operation that files a change, from where the agent's
// changes leave its content: waiting on the open change, blocked on a
// rejection, or proposed, with filing, which makes the change, under the
// request ID it takes.
func (op *Op) file(changes []signerapi.Change, s standing, detail string, filing signerapi.FileChangeRequest) {
	switch {
	case s.open != nil && s.open.State == signerapi.ChangeStateApplying:
		op.applying("change "+s.open.ID, *s.open, &filing)
	case s.open != nil:
		op.set(StatusWaiting, CodeChangePending, "change %s is %s; the operator reviews it", s.open.ID, s.open.State)
		op.Change = changeOf(*s.open)
	case s.rejected != nil:
		op.set(StatusBlocked, CodeChangeRejected, "change %s with this content was rejected; it is not filed again while the node keeps its receipt", s.rejected.ID)
		op.Change = changeOf(*s.rejected)
	default:
		op.set(StatusPropose, "", "%s", detail)
		op.Change = &OpChange{RequestID: s.request}
		op.Ends = op.staleChanges(changes)
		op.filing = &filing
	}
}

func assetOpID(node, network string, assetID uint64) string {
	return fmt.Sprintf("asset:%s/%s/%d", node, network, assetID)
}

// asset is a declared asset.
func (p *planner) asset(i int) *Op {
	asset := p.bundle.Assets[i]
	op := &Op{ID: assetOpID(asset.Node, asset.Network, asset.AssetID), Node: asset.Node, Kind: OpAsset}
	p.ops[op.ID] = op
	if !p.nodeBlocked(op, asset.Node) {
		p.evalAsset(op, asset)
		p.run.hold(op, p.views[asset.Node].changes)
	}
	return op
}

func (p *planner) evalAsset(op *Op, asset deployment.Asset) {
	view := p.views[asset.Node]
	genesis, mapped := contextNetwork(view.context, asset.Network)
	if !mapped {
		op.set(StatusBlocked, CodeNetworkUnknown, "%s maps no network %s; its operator adds the mapping", asset.Node, asset.Network)
		return
	}
	for _, held := range view.context.Assets {
		if held.GenesisHash == genesis && held.AssetID == asset.AssetID {
			op.Status = StatusMatched
			return
		}
	}
	s := standingOf(view.changes, signerapi.ChangeKindAsset, assetIntent(genesis, asset.AssetID), noBase, func(c *signerapi.Change) bool {
		return c.Asset != nil && c.Asset.GenesisHash == genesis && c.Asset.AssetID == asset.AssetID
	})
	filing := assetFiling(asset)
	if !p.lookUpAssets || s.open != nil || s.rejected != nil {
		op.file(view.changes, s, fmt.Sprintf("add asset %d on %s", asset.AssetID, asset.Network), filing)
		return
	}
	if p.chainReads[asset.Node] == 0 {
		p.chainReadsSpent(op)
		return
	}
	p.chainReads[asset.Node]--
	var answer *signerapi.AssetLookupResponse
	err := p.ask(asset.Node, func(ctx context.Context) (err error) {
		answer, err = p.clients[asset.Node].LookupAsset(ctx, signerapi.AssetLookupRequest{Network: asset.Network, AssetID: asset.AssetID})
		return err
	})
	var status *signerclient.HTTPStatusError
	switch {
	case errors.As(err, &status) && status.Code == signerapi.ErrCodeAssetInSet:
		op.Status = StatusMatched
		return
	case errors.As(err, &status) && status.Code == signerapi.ErrCodeRateLimited:
		p.chainReads[asset.Node] = 0
		p.chainReadsSpent(op)
		return
	case err != nil && p.patience[asset.Node] <= 0:
		p.timeSpent(op)
		return
	case err != nil:
		op.set(StatusBlocked, CodeAssetLookupFailed, "%s could not look up asset %d on %s: %v", asset.Node, asset.AssetID, asset.Network, err)
		return
	}
	o := answer.Asset
	op.file(view.changes, s, fmt.Sprintf("add %s (%s), %d decimals, created by %s", o.Name, o.UnitName, o.Decimals, o.Creator), filing)
}

// chainReadsSpent settles an asset operation the node's chain reads do not
// reach this time.
func (p *planner) chainReadsSpent(op *Op) {
	op.set(StatusWaiting, CodeRateLimited, "not looked up: %s's chain reads for this minute are spent", op.Node)
	p.assetsUnread(op.Node, fmt.Sprintf("%s answers at most %d chain reads a minute", op.Node, maxChainReads))
}

// timeSpent settles an asset operation that the time the node has to answer
// the plan does not reach.
func (p *planner) timeSpent(op *Op) {
	op.set(StatusWaiting, CodeNodeSlow, "not looked up: the time %s has to answer one plan is spent", op.Node)
	p.assetsUnread(op.Node, fmt.Sprintf("%s answered too slowly for the time one plan gives it", op.Node))
}

func (p *planner) assetsUnread(node, why string) {
	p.partial(node, why+", so not every asset was looked up. File the changes shown, then plan again after a minute: an asset with an open change is not looked up again, so that plan reaches the rest")
}

// partial says, once a node and reason, that the plan did not read all it
// would.
func (p *planner) partial(node, why string) {
	u := Unresolved{Op: "node:" + node, Code: UnresolvedPartial, Detail: "this plan is partial: " + why}
	if !slices.Contains(p.plan.Unresolved, u) {
		p.plan.Unresolved = append(p.plan.Unresolved, u)
	}
}

// contextNetwork is the genesis hash a node's policy context maps network
// to.
func contextNetwork(ctx *signerapi.PolicyContextResponse, network string) (string, bool) {
	for _, n := range ctx.Networks {
		if n.Network == network {
			return n.GenesisHash, true
		}
	}
	return "", false
}

// rounds is how many rounds of review a node's changes take: its references
// and assets, those still waiting for a witness among them, in batches the
// open-change limit allows, then its policies when the file gives the node a
// document.
func (p *planner) rounds(node string) int {
	filings, policies := 0, false
	for _, op := range p.ops {
		if op.Node != node {
			continue
		}
		filing := op.Status == StatusPropose || op.Status == StatusWaiting
		switch op.Kind {
		case OpReference, OpAsset:
			if filing {
				filings++
			}
		case OpPolicies:
			policies = filing && p.declaresDocuments(node)
		}
	}
	rounds := (filings + maxOpenChanges - 1) / maxOpenChanges
	if policies {
		rounds++
	}
	return rounds
}

// networkOps compares, for every network the deployment names, the chain
// each node maps it to: one name must name one chain everywhere.
func (p *planner) networkOps() []Op {
	for _, asset := range p.bundle.Assets {
		p.networks[asset.Network] = true
	}
	for _, rekey := range p.bundle.Rekeys {
		p.networks[rekey.Network] = true
	}
	names := make([]string, 0, len(p.networks))
	for name := range p.networks {
		names = append(names, name)
	}
	sort.Strings(names)
	var ops []Op
	for _, name := range names {
		chains := map[string][]string{}
		for _, node := range p.bundle.Nodes {
			if view := p.views[node.Name]; view != nil {
				if genesis, ok := contextNetwork(view.context, name); ok {
					chains[genesis] = append(chains[genesis], node.Name)
				}
			}
		}
		switch len(chains) {
		case 0:
		case 1:
			for genesis, nodes := range chains {
				p.plan.Networks = append(p.plan.Networks, NetworkSummary{Name: name, GenesisHash: genesis, Nodes: nodes})
			}
		default:
			var parts []string
			for genesis, nodes := range chains {
				parts = append(parts, strings.Join(nodes, ", ")+": "+genesis)
			}
			sort.Strings(parts)
			op := Op{ID: "net:" + name, Kind: OpNetwork}
			op.set(StatusConflict, CodeNetworkGenesisDiffers, "%s names different chains: %s", name, strings.Join(parts, "; "))
			ops = append(ops, op)
		}
	}
	return ops
}

func (p *planner) unresolved(op string, code UnresolvedCode, detail string) {
	p.plan.Unresolved = append(p.plan.Unresolved, Unresolved{Op: op, Code: code, Detail: detail})
}

func (p *planner) warn(subject string, code WarningCode, detail string) {
	p.plan.Warnings = append(p.plan.Warnings, Warning{Subject: subject, Code: code, Detail: detail})
}
