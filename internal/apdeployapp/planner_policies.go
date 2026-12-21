// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// provisionalContext is a node's policy context with every asset the file
// adds to it and the node does not hold yet, which the local checks may
// name. It is nil when the node's context did not rebuild.
func (p *planner) provisionalContext(node string) *policycontext.Context {
	view := p.views[node]
	if view == nil || view.policyContext == nil {
		return nil
	}
	assets := view.policyContext.Assets().Assets()
	for _, asset := range p.bundle.Assets {
		genesis, ok := view.policyContext.Chain(asset.Network)
		if asset.Node != node || !ok {
			continue
		}
		identity := asaset.Identity{Genesis: genesis, AssetID: asset.AssetID}
		if _, held := view.policyContext.Assets().Lookup(identity); !held {
			assets = append(assets, asaset.Asset{Identity: identity, Origin: asaset.OriginOperator})
		}
	}
	ctx, err := contextOf(view.policyContext.Role(), view.policyContext.Networks(), assets, view.policyContext.RulesVersion())
	if err != nil {
		return nil
	}
	return ctx
}

// desiredDocument is one document a node's policies operation puts in
// place.
type desiredDocument struct {
	selector string
	path     string
	doc      []byte
	file     *policyauthor.File
	sha256   string
}

// policies is a node's policy documents: its declared default and each of
// its keys' own.
func (p *planner) policies(node string) *Op {
	op := &Op{ID: "pol:" + node, Node: node, Kind: OpPolicies}
	p.ops[op.ID] = op
	if !p.nodeBlocked(op, node) {
		p.evalPolicies(op, node)
		p.run.hold(op, p.views[node].changes)
	}
	return op
}

func (p *planner) evalPolicies(op *Op, node string) {
	view := p.views[node]
	var keys []*deployment.Key
	for _, key := range p.bundle.Keys {
		if key.ID.Node == node {
			keys = append(keys, key)
		}
	}
	for _, key := range keys {
		switch gen := p.gen(key.ID); {
		case gen.Code == CodeLabelHeldByOther || gen.Code == CodeLabelAmbiguous:
			op.set(StatusConflict, CodeKeyNotOwned, "%s: a policy is changed only for the one key of this agent's under its label", gen.Detail)
			return
		case key.Inherits() && gen.Status == StatusMatched && view.keyDocs[gen.Selector].Source == signerapi.PolicySourceOwn:
			op.set(StatusConflict, CodeInheritConflicts, "%s inherits the default in the file, but has a document of its own on %s", key.ID, node)
			return
		}
	}
	docs, pending, ok := p.desiredDocuments(op, node, keys)
	if !ok {
		return
	}
	p.documents[node] = docs
	met := true
	for _, key := range keys {
		met = waitOn(op, p.gen(key.ID)) && met
	}
	for _, id := range pending {
		met = waitOn(op, p.gen(id)) && met
	}
	for _, dep := range p.assetDependencies(node, docs) {
		met = waitOn(op, dep) && met
	}
	if !met {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		return
	}
	p.proposePolicies(op, view, docs)
}

// desiredDocuments expands and checks a node's documents. Keys that do not
// exist yet are checked with placeholders and returned as pending. It
// reports false when op is settled: a document the node would refuse.
func (p *planner) desiredDocuments(op *Op, node string, keys []*deployment.Key) ([]desiredDocument, []deployment.KeyID, bool) {
	declared, _ := p.bundle.Node(node)
	var docs []desiredDocument
	var pending []deployment.KeyID
	add := func(selector, path string) bool {
		data, missing, err := p.bundle.Policy(path, p.resolve)
		if err != nil {
			op.set(StatusBlocked, CodePolicyInvalid, "%s: %v", path, err)
			return false
		}
		// Documents often name the same keys.
		for _, id := range missing {
			if !slices.Contains(pending, id) {
				pending = append(pending, id)
			}
		}
		file := policyauthor.ParseBytes(path, data)
		docs = append(docs, desiredDocument{selector: selector, path: path, doc: data, file: file, sha256: file.LoadedSHA256})
		return true
	}
	if declared.Default != "" && !add(policy.DefaultKey, declared.Default) {
		return nil, nil, false
	}
	for _, key := range keys {
		if key.Inherits() {
			continue
		}
		selector, ok := p.resolve(key.ID)
		if !ok {
			selector = p.bundle.Placeholder(key.ID)
		}
		if !add(selector, key.Policy) {
			return nil, nil, false
		}
	}
	if len(pending) > 0 {
		var names []string
		for _, id := range pending {
			names = append(names, id.String())
		}
		slices.Sort(names)
		p.unresolved(op.ID, UnresolvedPlaceholders, "checked with placeholders for "+strings.Join(names, ", ")+"; checked again with the real selectors before filing")
	}
	for _, d := range docs {
		if d.file.Document != nil {
			for _, n := range d.file.Document.References().Networks {
				p.networks[n.Network] = true
			}
		}
	}
	op.Problems = checkDocuments(p.provisional[node], docs)
	for _, problem := range op.Problems {
		if problem.Severity == policyauthor.SeverityError {
			op.set(StatusBlocked, CodePolicyInvalid, "%s would refuse the documents: %s", node, problem.Message)
			return nil, nil, false
		}
	}
	return docs, pending, true
}

// checkDocuments is the local check of a node's documents: what the node
// would refuse to admit, against ctx, its policy context, and that each
// document is keyed to the key it governs.
func checkDocuments(ctx *policycontext.Context, docs []desiredDocument) []policyauthor.Problem {
	problems := keyProblems(docs)
	files := make([]*policyauthor.File, len(docs))
	for i, d := range docs {
		files[i] = d.file
	}
	if ctx == nil {
		// Without the node's context only each document's own problems are
		// known; the caller says the rest was not checked.
		for _, f := range files {
			problems = append(problems, f.Problems...)
		}
		return problems
	}
	ws := &policyauthor.Workspace{Files: files, Node: policyauthor.LiveNodeContext(ctx)}
	ws.Check()
	return append(problems, ws.AllProblems()...)
}

// keyProblems are the documents keyed to another key than the one they govern.
func keyProblems(docs []desiredDocument) []policyauthor.Problem {
	var problems []policyauthor.Problem
	for _, d := range docs {
		if d.file.Draft != nil && d.file.Key != d.selector {
			problems = append(problems, policyauthor.Problem{
				Path: d.path, Pointer: "/key", Severity: policyauthor.SeverityError,
				Message: fmt.Sprintf("the document's key is %q, but it is for %s", d.file.Key, d.selector),
			})
		}
	}
	return problems
}

// assetDependencies are the declared asset operations on node whose assets
// the documents name.
func (p *planner) assetDependencies(node string, docs []desiredDocument) []*Op {
	var deps []*Op
	for _, d := range docs {
		if d.file.Document == nil {
			continue
		}
		for _, ref := range d.file.Document.References().Assets {
			if dep, ok := p.ops[assetOpID(node, ref.Network, ref.AssetID)]; ok && !slices.Contains(deps, dep) {
				deps = append(deps, dep)
			}
		}
	}
	return deps
}

// proposePolicies settles a node's policies once every key exists: matched
// when every document is live, else one change with those that differ.
func (p *planner) proposePolicies(op *Op, view *nodeView, docs []desiredDocument) {
	var differing []desiredDocument
	for _, d := range docs {
		live := view.defaultDoc
		if d.selector != policy.DefaultKey {
			live = view.keyDocs[d.selector]
		}
		// A key that follows the default never matches here: a document
		// names its key.
		if live.SHA256 == d.sha256 {
			continue
		}
		differing = append(differing, d)
	}
	if len(differing) == 0 {
		op.Status = StatusMatched
		if op.Supersedes = otherPolicies(view.changes, docs, ""); op.Supersedes != nil {
			op.set(StatusWithdraw, CodeChangeUnwanted, "every document is in place, and an open policies change of the agent's would replace one of them")
		}
		return
	}
	for _, d := range differing {
		op.Documents = append(op.Documents, d.selector)
	}
	sort.Strings(op.Documents)
	filing := policiesFiling(view.context, differing)
	if why := tooLarge(filing); why != "" {
		op.set(StatusBlocked, CodeChangeTooLarge, "%s", why)
		return
	}
	intent := policiesIntent(digestsOf(differing))
	op.file(view.changes, policiesStanding(view.changes, differing, view.context),
		fmt.Sprintf("put in place %d of %d documents: %s", len(op.Documents), len(docs), strings.Join(op.Documents, ", ")), filing)
	op.Supersedes = otherPolicies(view.changes, docs, intent)
	// Said while the change is filed and open too, so that an apply's answer
	// says it.
	if op.Status == StatusPropose || op.Code == CodeChangePending {
		p.warnOfRejected(op, view.changes, docs)
	}
	if op.Status == StatusPropose {
		p.waitForAssets(op)
	}
}

// waitForAssets holds a policies change back until no declared asset of its
// node is still to be added: an added asset moves the base the change is
// written against, so the node would end it as stale.
func (p *planner) waitForAssets(op *Op) {
	var adding []*Op
	for _, asset := range p.bundle.Assets {
		if dep := p.ops[assetOpID(asset.Node, asset.Network, asset.AssetID)]; asset.Node == op.Node && (dep.Status == StatusPropose || dep.Status == StatusWaiting) {
			adding = append(adding, dep)
		}
	}
	if !waitOn(op, adding...) {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		op.Change, op.Ends = nil, nil
	}
}

// policiesFiling is the filing of a policies change with docs, written
// against a node's policy as ctx gives it.
func policiesFiling(ctx *signerapi.PolicyContextResponse, docs []desiredDocument) signerapi.FileChangeRequest {
	content := &signerapi.PolicyChangeContent{BasePolicySetSHA256: ctx.PolicySetSHA256, BaseSnapshotSHA256: ctx.SnapshotSHA256}
	for _, d := range docs {
		content.Documents = append(content.Documents, signerapi.PolicyChangeDocument{Selector: d.selector, Document: string(d.doc)})
	}
	return signerapi.FileChangeRequest{Kind: signerapi.ChangeKindPolicies, Policies: content}
}

// tooLarge says why a policies change is more than a node takes, or nothing.
func tooLarge(filing signerapi.FileChangeRequest) string {
	body, err := json.Marshal(filing)
	if documents := len(filing.Policies.Documents); err != nil || documents > maxChangeDocuments || len(body) > maxChangeBody {
		return fmt.Sprintf("%d documents in %d bytes; a change holds at most %d documents in %d bytes", documents, len(body), maxChangeDocuments, maxChangeBody)
	}
	return ""
}

// documentsFor are those of docs that a change naming selectors is about.
func documentsFor(docs []desiredDocument, selectors []string) []desiredDocument {
	var named []desiredDocument
	for _, d := range docs {
		if slices.Contains(selectors, d.selector) {
			named = append(named, d)
		}
	}
	return named
}

func digestsOf(docs []desiredDocument) []policyDocumentDigest {
	digests := make([]policyDocumentDigest, len(docs))
	for i, d := range docs {
		digests[i] = policyDocumentDigest{Selector: d.selector, SHA256: d.sha256}
	}
	return digests
}

// otherPolicies lists the agent's pending policies changes that name a key of
// docs, the file's documents for the node, with other content than intent. An
// operator could still approve one, and the node takes no second change for a
// key, so apply withdraws each. A change for other keys alone stands beside
// the file's, and is another file's, perhaps.
func otherPolicies(changes []signerapi.Change, docs []desiredDocument, intent string) []string {
	var ids []string
	for _, c := range changes {
		id, _ := parseRequestID(c.RequestID)
		if c.Kind == signerapi.ChangeKindPolicies && isOpen(c) && c.State != signerapi.ChangeStateApplying &&
			documentsFor(docs, c.Selectors) != nil && (intent == "" || id.intent != intent) {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// warnOfRejected warns when op files a document again that an operator
// rejected, alone or with others. A receipt keeps its selectors and, in its
// request ID, a digest of all it held, so the plan knows this only while every
// document it held is still as the file has it.
func (p *planner) warnOfRejected(op *Op, changes []signerapi.Change, docs []desiredDocument) {
	for _, c := range changes {
		id, _ := parseRequestID(c.RequestID)
		if c.Kind != signerapi.ChangeKindPolicies || c.State != signerapi.ChangeStateRejected {
			continue
		}
		held := documentsFor(docs, c.Selectors)
		var again []string
		for _, d := range held {
			if slices.Contains(op.Documents, d.selector) {
				again = append(again, d.selector)
			}
		}
		if again == nil || policiesIntent(digestsOf(held)) != id.intent {
			continue
		}
		detail := fmt.Sprintf("this document for %s was in change %s, which the operator rejected", strings.Join(again, ", "), c.ID)
		if c.Reason != "" {
			detail += ": " + c.Reason
		}
		p.warn(op.ID, WarningRejectedDocument, detail)
	}
}

// defaultEffect explains a node's current default when the plan generates
// keys there: each follows it until its own document is live. It is empty
// when the plan generates none.
func (p *planner) defaultEffect(node string) string {
	generates := slices.ContainsFunc(p.bundle.Keys, func(key *deployment.Key) bool {
		gen := p.gen(key.ID)
		return key.ID.Node == node && (gen.Status == StatusCreate || gen.Status == StatusWaiting)
	})
	if !generates {
		return ""
	}
	view := p.views[node]
	file := policyauthor.ParseBytes(policy.DefaultKey, []byte(view.defaultDoc.Document))
	if file.Document == nil {
		return ""
	}
	var lookup policyauthor.AssetLookup
	if view.policyContext != nil {
		lookup = policyauthor.LiveNodeContext(view.policyContext).Lookup()
	}
	return policyauthor.Explain(file.Document, lookup)
}

// declaresDocuments reports whether the file gives node a document: a
// default, or a key's own.
func (p *planner) declaresDocuments(node string) bool {
	declared, _ := p.bundle.Node(node)
	if declared.Default != "" {
		return true
	}
	return slices.ContainsFunc(p.bundle.Keys, func(key *deployment.Key) bool { return key.ID.Node == node && !key.Inherits() })
}
