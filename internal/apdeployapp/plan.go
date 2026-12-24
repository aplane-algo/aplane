// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// OpKind is what an operation brings about.
type OpKind string

const (
	// OpNetwork: one network name names one chain on every node.
	OpNetwork OpKind = "network"
	// OpGenerate: a declared key exists, with the contract the file asks.
	OpGenerate OpKind = "generate"
	// OpReference: a signer holds a cosigner reference to a witness.
	OpReference OpKind = "reference"
	// OpAsset: a node's ASA set holds an asset.
	OpAsset OpKind = "asset"
	// OpPolicies: a node's policy documents are the declared ones.
	OpPolicies OpKind = "policies"
	// OpRekey: an account answers to a declared key on chain. apdeploy never
	// rekeys: the account's holder does.
	OpRekey OpKind = "rekey"
	// OpOpenChange: an open change of the agent's that no other operation
	// names. The file does not ask for it, or the plan cannot say yet.
	OpOpenChange OpKind = "change"
)

// OpStatus is where an operation stands.
type OpStatus string

const (
	// StatusMatched: the node already has what the file asks.
	StatusMatched OpStatus = "matched"
	// StatusCreate: apply generates the key.
	StatusCreate OpStatus = "create"
	// StatusPropose: apply files a change for the node to apply.
	StatusPropose OpStatus = "propose"
	// StatusWithdraw: the node already has what the file asks, and apply
	// withdraws the agent's open changes that would undo it.
	StatusWithdraw OpStatus = "withdraw"
	// StatusWaiting: the operation waits on others, on an open change, or
	// on a person.
	StatusWaiting OpStatus = "waiting"
	// StatusBlocked: an operator or the file must act first.
	StatusBlocked OpStatus = "blocked"
	// StatusConflict: the node holds something the file contradicts. Apply
	// writes nothing while any operation is in conflict.
	StatusConflict OpStatus = "conflict"
)

// OpCode says why an operation has its status. The codes are a closed set.
type OpCode string

// The codes of every kind of operation.
const (
	// CodeDependency: waiting on the operations DependsOn lists.
	CodeDependency OpCode = "dependency"
	// CodeNodeUnreadable: the node could not be read: unreachable, its host
	// key not the one pinned, or the agent not enrolled there.
	CodeNodeUnreadable OpCode = "node_unreadable"
	// CodeNodeUnsettled: the node's keys, policy or changes kept changing
	// while it was read, or while an apply wrote to it.
	CodeNodeUnsettled OpCode = "node_unsettled"
	// CodeNodeLocked: the node is locked, or in recovery, where it holds no
	// keys either; Detail says which when the node does. Its operator unlocks
	// or restores it.
	CodeNodeLocked OpCode = "node_locked"
	// CodeDeployNotAllowed: the node's operator has not let the agent's key
	// deploy there. Detail names the key.
	CodeDeployNotAllowed OpCode = "deploy_not_allowed"
	// CodeNodeRoleMismatch: the node's role is not the one the file
	// declares.
	CodeNodeRoleMismatch OpCode = "node_role_mismatch"
	// CodeChangePending: the agent's change for this is open on the node,
	// Change names it.
	CodeChangePending OpCode = "change_pending"
	// CodeChangeUnwanted: an open change of the agent's asks for something
	// the file does not. Supersedes names those apply withdraws, Change one
	// that a person withdraws.
	CodeChangeUnwanted OpCode = "change_unwanted"
	// CodeRateLimited: the node's chain reads for the minute are spent;
	// UnresolvedPartial says how a later plan reaches the rest.
	CodeRateLimited OpCode = "rate_limited"
	// CodeNodeSlow: the time the node has to answer one plan, or one apply,
	// was spent before it answered this.
	CodeNodeSlow OpCode = "node_slow"
	// CodeNetworkUnknown: the node maps no such network; its operator adds
	// the mapping.
	CodeNetworkUnknown OpCode = "network_unknown"
)

// The codes an apply gives an operation it could not finish, beside the
// plan's own. Each holds for that run: the next one starts from the nodes.
const (
	// CodeAlreadyTried: the run made this write once, and a later read does
	// not show it: the change expired, say, or an operator deleted the key.
	// A run makes each write once, so the next one makes it again.
	CodeAlreadyTried OpCode = "already_tried"
	// CodeChangeFailed: the node took the change and could not apply it;
	// Change has its reason.
	CodeChangeFailed OpCode = "change_failed"
	// CodeChangeConflict: the node holds another change of the agent's under
	// the request ID, or a pending one for the same key, asset or reference
	// name.
	CodeChangeConflict OpCode = "change_conflict"
	// CodeQueueFull: the node takes no more open changes until its operator
	// decides some.
	CodeQueueFull OpCode = "queue_full"
	// CodeNodeRefused: the node refused the write, for the reason Detail
	// gives: a key's parameters, say.
	CodeNodeRefused OpCode = "node_refused"
	// CodeNodeUnavailable: the node could not take the write, or did not
	// answer it, twice. An asset its algod cannot read is refused so.
	CodeNodeUnavailable OpCode = "node_unavailable"
	// CodeNodeUnhealthy: the node failed in a way its operator must look at.
	CodeNodeUnhealthy OpCode = "node_unhealthy"
	// CodeAgentRevoked: the node no longer enrolls the agent's key.
	CodeAgentRevoked OpCode = "agent_revoked"
	// CodeContractMismatch: the node lists a key the run generated otherwise
	// than it answered: another selector, or another contract than it
	// prepared.
	CodeContractMismatch OpCode = "contract_mismatch"
)

// The codes of network operations.
const (
	// CodeNetworkGenesisDiffers: two nodes map one network name to
	// different chains.
	CodeNetworkGenesisDiffers OpCode = "network_genesis_differs"
)

// The codes of generation operations.
const (
	CodeUnpinned         OpCode = "unpinned"
	CodeLabelAmbiguous   OpCode = "label_ambiguous"
	CodeLabelHeldByOther OpCode = "label_held_by_other"
	CodePinMismatch      OpCode = "pin_mismatch"
	CodeContractDiffers  OpCode = "contract_differs"
	// CodeContractUnverifiable: the node's record of the key cannot show
	// that it matches the file. A key of a type that keeps no such record is
	// blocked before it exists; one held already is a conflict.
	CodeContractUnverifiable OpCode = "contract_unverifiable"
	// CodeParameterUnknown: the file gives the key a parameter its type does
	// not take, so the node refuses to generate the key or to compare it.
	CodeParameterUnknown    OpCode = "parameter_unknown"
	CodeCompareFailed       OpCode = "compare_failed"
	CodePinnedKeyMissing    OpCode = "pinned_key_missing"
	CodeKeyTypeUnavailable  OpCode = "key_type_unavailable"
	CodeReferenceUndeclared OpCode = "reference_undeclared"
	CodeReferenceUntyped    OpCode = "reference_untyped"
)

// The codes of reference and asset operations.
const (
	CodeReferenceNameTaken   OpCode = "reference_name_taken"
	CodeReferenceNeedsSigner OpCode = "reference_needs_signer"
	CodeWitnessInvalid       OpCode = "witness_invalid"
	CodeAssetLookupFailed    OpCode = "asset_lookup_failed"
)

// The codes of policies operations.
const (
	CodeInheritConflicts OpCode = "inherit_conflicts_explicit"
	CodeKeyNotOwned      OpCode = "key_not_owned"
	CodePolicyInvalid    OpCode = "policy_invalid"
	CodeChangeTooLarge   OpCode = "change_too_large"
)

// The codes of rekey operations.
const (
	CodeRekeyTargetNotValid   OpCode = "rekey_target_not_valid"
	CodeRekeyAccountRotating  OpCode = "rekey_account_rotating"
	CodeRekeySelf             OpCode = "rekey_self"
	CodeRekeyChain            OpCode = "rekey_chain"
	CodeRekeyTwice            OpCode = "rekey_twice"
	CodeRekeyRefusedByPolicy  OpCode = "rekey_refused_by_policy"
	CodeRekeyRefusedByProgram OpCode = "rekey_refused_by_program"
	// CodeAuthorizerUnread: who authorizes the account now was not read: by
	// an apply, which never reads it, or because the target's node did not
	// answer for it this time. A deployment status reads it.
	CodeAuthorizerUnread OpCode = "authorizer_unread"
	// CodeRekeyUnverifiable: what the target's node said of who authorizes
	// the account is no answer: it read another chain, say.
	CodeRekeyUnverifiable OpCode = "rekey_unverifiable"
	// CodeRekeyPending: the account's holder rekeys it. apdeploy never does.
	CodeRekeyPending OpCode = "rekey_pending"
)

// Op is one operation of a plan. Its ID is the same every run for the same
// declaration: gen:vault.treasury, ref:vault/ops-cosigner,
// asset:vault/mainnet/1234567, pol:vault, rekey:mainnet/@vault.a,
// net:mainnet. An open change's is the change's own: change:vault/<id>.
type Op struct {
	ID        string   `json:"id"`
	Node      string   `json:"node,omitempty"`
	Kind      OpKind   `json:"kind"`
	Status    OpStatus `json:"status"`
	Code      OpCode   `json:"code,omitempty"`
	DependsOn []string `json:"depends_on,omitempty"`
	// Detail is for a person. Node text in it (an error, a reason) is data.
	Detail string `json:"detail,omitempty"`
	// Selector is a generation's key, its address or Witness Key ID, once
	// the key is matched.
	Selector string `json:"selector,omitempty"`
	// Change is the change a filing would make (RequestID), or the open
	// change or receipt the operation stands on (ID).
	Change *OpChange `json:"change,omitempty"`
	// Documents are the selectors a policies change would replace.
	Documents []string `json:"documents,omitempty"`
	// Supersedes are the agent's pending policies changes on the node with
	// other content for a key this operation has a document for. Apply
	// withdraws them, before anything else it writes there.
	Supersedes []string `json:"supersedes,omitempty"`
	// Ends are the agent's pending changes for what the operation is for that
	// the node has moved from. The node ends them when the new one is filed.
	Ends []string `json:"ends,omitempty"`
	// Problems are a policies operation's local check: what the node would
	// refuse (errors) and its advisories (warnings).
	Problems []policyauthor.Problem `json:"problems,omitempty"`
	// Review is how a rekey's signer meets it: its policy's outcome and
	// rule.
	Review string `json:"review,omitempty"`
	// Authorizer is who authorizes a rekey's account now, once that is read.
	Authorizer *RekeyAuthorizer `json:"authorizer,omitempty"`

	// What apply sends: the key a create operation generates, the change a
	// propose operation files, or Change filed again, when the node left it
	// applying. A filing here lacks its request ID, and one filed again the
	// base it was written against.
	generation       *signerapi.AdminGenerateRequest
	filing, refiling *signerapi.FileChangeRequest

	// otherAuthorizer is the warning about a rekey whose account answers to
	// neither itself nor the target, WarningRekeyFromListed or
	// WarningRekeyFromOther.
	otherAuthorizer WarningCode
}

// RekeyAuthorizer is an account's authorizer on chain, the account itself
// when it is not rekeyed, as the algod of the rekey's node said at Round.
type RekeyAuthorizer struct {
	Address string `json:"address"`
	Round   uint64 `json:"round"`
	// Node and Label name the key on a node of the deployment. They are
	// empty when no node read holds it, or several do, and for a rekey that
	// is matched.
	Node  string `json:"node,omitempty"`
	Label string `json:"label,omitempty"`
	// Nodes are the nodes that hold the key when several do and the file
	// declares it on none: which of them signs is its holder's to say.
	Nodes []string `json:"nodes,omitempty"`
}

// OpChange is a change an operation files or stands on.
type OpChange struct {
	ID        string `json:"id,omitempty"`
	RequestID string `json:"request_id"`
	State     string `json:"state,omitempty"`
	// Reason is the node's reason for a rejection: data.
	Reason string `json:"reason,omitempty"`
}

// NodeSummary is one declared node as the plan read it.
type NodeSummary struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	URL      string `json:"url"`
	// endpointRole is Endpoint's role in apshell.
	endpointRole string
	// Role is the role the file declares.
	Role string `json:"role"`
	// Read is how reading the node ended; Detail says why for any code but
	// ok.
	Read   NodeStatusCode `json:"read"`
	Detail string         `json:"detail,omitempty"`
	// The node's /status, when it was read.
	NodeRole string `json:"node_role,omitempty"`
	State    string `json:"state,omitempty"`
	// DefaultSHA256 is the live node default's digest: the document a key
	// follows from its generation until its own is live.
	DefaultSHA256 string `json:"default_sha256,omitempty"`
	// DefaultEffect explains the live node default when the plan generates
	// keys there.
	DefaultEffect string `json:"default_effect,omitempty"`
	// Rounds is how many rounds of changes the node takes: references and
	// assets, then policies, more when they exceed the open-change limit.
	Rounds int `json:"rounds"`
}

// The read codes a node has besides NodeStatus's.
const (
	// NodeUnsettled: the node's keys kept changing while it was read.
	NodeUnsettled NodeStatusCode = "unsettled"
	// NodeLocked: the node is locked, or in recovery.
	NodeLocked NodeStatusCode = "locked"
	// NodeDeployNotAllowed: the node's operator has not let the agent's key
	// deploy there, so it shows none of its policy.
	NodeDeployNotAllowed NodeStatusCode = "deploy_not_allowed"
)

// NetworkSummary is a network the deployment names: its chain, which every
// node that maps the name agrees on.
type NetworkSummary struct {
	Name        string   `json:"name"`
	GenesisHash string   `json:"genesis_hash"`
	Nodes       []string `json:"nodes"`
}

// UnresolvedCode names a check the plan could not make in full.
type UnresolvedCode string

const (
	// UnresolvedContextSkew: the node's policy context did not rebuild to
	// its own digest, or is under other admission rules, so its documents
	// were not checked locally.
	UnresolvedContextSkew UnresolvedCode = "context_skew"
	// UnresolvedPlaceholders: documents were checked with placeholders for
	// keys that do not exist yet; they are checked again with the real
	// selectors before they are filed.
	UnresolvedPlaceholders UnresolvedCode = "placeholders"
	// UnresolvedPolicyUnreadable: the policy a rekey meets could not be
	// tried: no node read shows its signer's, or the policy does not
	// evaluate here.
	UnresolvedPolicyUnreadable UnresolvedCode = "policy_unreadable"
	// UnresolvedPartial: the node answers no more chain reads this minute,
	// or no more in the time it has, so not every asset was looked up, or not
	// every rekeyed account's authorizer read. Detail says how to reach the
	// rest.
	UnresolvedPartial UnresolvedCode = "partial"
)

// Unresolved is a check the plan could not make in full.
type Unresolved struct {
	Op     string         `json:"op"`
	Code   UnresolvedCode `json:"code"`
	Detail string         `json:"detail"`
}

// WarningCode names advice in a plan. A warning blocks nothing.
type WarningCode string

const (
	// WarningNamesAuthorizer: deployment.WarningNamesAuthorizer.
	WarningNamesAuthorizer WarningCode = WarningCode(deployment.WarningNamesAuthorizer)
	// WarningRekeyCrossNode: a rekey's target is on another node than the
	// account's signer, which sees a foreign target, and a spender must
	// then connect to the target's node.
	WarningRekeyCrossNode WarningCode = "rekey_cross_node"
	// WarningRecoveryRekeyRefused: a key's policy, as the file has it, refuses
	// a rekey to an address on the key's own rekey-to list, so recovery
	// through this node needs a policy change first. It is about a rekey whose
	// target the key is, or about the key's generation when it is none's.
	WarningRecoveryRekeyRefused WarningCode = "recovery_rekey_refused"
	// WarningRecoveryKeyShut: a declared key is on another's rekey-to list, and
	// its policy, as the file has it, refuses to pay an address outside the
	// file from an account rekeyed to it, so the recovery may free nothing.
	WarningRecoveryKeyShut WarningCode = "recovery_key_shut"
	// WarningRekeyFromListed: a rekeyed account answers to an address on the
	// target's own rekey-to list, so it may have been recovered there.
	WarningRekeyFromListed WarningCode = "rekey_from_listed_address"
	// WarningRekeyFromOther: a rekeyed account answers to neither its own key
	// nor the target, nor an address the target lists.
	WarningRekeyFromOther WarningCode = "rekey_from_other_address"
	// WarningStillPayable: an account under WarningRekeyFromOther is one
	// that other declared keys' programs, or the file's policies, still let
	// accounts pay.
	WarningStillPayable WarningCode = "still_payable"
	// WarningStrandsHeldKey: creating this key leaves a held one, made with
	// an earlier key of the same name, in conflict with the file.
	WarningStrandsHeldKey WarningCode = "strands_held_key"
	// WarningReferenceOtherName: the node holds the reference's witness
	// under another name, which serves as well.
	WarningReferenceOtherName WarningCode = "reference_other_name"
	// WarningRejectedDocument: a policies change files a document again that
	// was in a change the operator rejected. It is filed all the same.
	WarningRejectedDocument WarningCode = "rejected_document"
)

// Warning is advice in a plan: the op or file it is about, and why.
type Warning struct {
	Subject string      `json:"subject"`
	Code    WarningCode `json:"code"`
	Detail  string      `json:"detail"`
}

// Plan is what apply would do, from a read of every node: no writes.
type Plan struct {
	// Names are the apshell aliases and sets a network file uses, and the
	// addresses they stood for.
	Names      []netlang.ResolvedName `json:"names,omitempty"`
	Nodes      []NodeSummary          `json:"nodes"`
	Networks   []NetworkSummary       `json:"networks,omitempty"`
	Ops        []Op                   `json:"ops"`
	Unresolved []Unresolved           `json:"unresolved,omitempty"`
	Warnings   []Warning              `json:"warnings,omitempty"`

	// job is what it was made from.
	job *deploymentJob
}

// writes reports whether an apply that makes this plan would write anything.
func (p Plan) writes() bool {
	return !slices.ContainsFunc(p.Ops, func(op Op) bool { return op.Status == StatusConflict }) &&
		slices.ContainsFunc(p.Ops, func(op Op) bool { return op.proposesWrite() || len(op.Supersedes) > 0 })
}

// Settled reports that nothing in the plan is blocked or in conflict, and
// that no open change of the agent's would undo what is in place.
func (p Plan) Settled() bool {
	return !slices.ContainsFunc(p.Ops, func(op Op) bool {
		return op.Status == StatusBlocked || op.Status == StatusConflict || op.Status == StatusWithdraw
	})
}

// PlanRequest names a deployment file. Its directory is the workspace every
// file it names is read from.
type PlanRequest struct {
	File string
}

// Plan reads a deployment and every node it uses, and says what apply
// would do. It writes nothing anywhere: no file, no key, no change. A node
// that cannot be read, or does not answer in time, is reported and the
// others are still read; a ctx that ends, ends the plan with its error. A
// deployment that is invalid, or names an endpoint apdeploy does not know,
// is refused with a *deployment.Error.
func (a *Agent) Plan(ctx context.Context, req PlanRequest) (Plan, error) {
	ws, err := openWorkspace(filepath.Dir(req.File), a.dir)
	if err != nil {
		return Plan{}, err
	}
	defer ws.close()
	return a.plan(ctx, ws, filepath.Base(req.File))
}

// plan is Plan of the deployment file name in ws.
func (a *Agent) plan(ctx context.Context, ws *workspace, name string) (Plan, error) {
	job, err := a.openDeployment(ws, name)
	if err != nil {
		return Plan{}, err
	}
	return job.plan(ctx)
}

// same reports that other is the same deployment, on the same nodes.
func (j *deploymentJob) same(other *deploymentJob) bool {
	return maps.EqualFunc(j.content, other.content, bytes.Equal) && maps.Equal(j.nodes, other.nodes)
}

func (j *deploymentJob) plan(ctx context.Context) (Plan, error) {
	targets, closeConnections := j.connect(ctx, nil)
	defer closeConnections()
	plan := planDeployment(ctx, j.bundle, j.principal, targets, nil, true).plan
	plan.Names, plan.job = j.names(), j
	return plan, ctx.Err()
}

// deploymentJob is a deployment read from its workspace, the files it was
// read from, the node each of its endpoints names, and the agent that works
// on it.
type deploymentJob struct {
	files []FileDigest
	// content is all that decides what the deployment is: the files read, or
	// those a network file stood for.
	content map[string][]byte
	agent   *Agent
	bundle  *deployment.Bundle
	// network is what bundle was made from, if it was a network file.
	network   *netlang.Network
	nodes     map[string]Node
	principal string
}

// openDeployment reads the deployment file name in ws and every file it
// names, or compiles the network file name, and finds its nodes.
func (a *Agent) openDeployment(ws *workspace, name string) (*deploymentJob, error) {
	var bundle *deployment.Bundle
	var network *netlang.Network
	var err error
	if IsNetworkFile(name) {
		if network, err = a.compileNetwork(ws, name); err == nil {
			bundle, err = bindNetwork(network)
		}
	} else {
		bundle, err = loadDeployment(ws, name)
	}
	if err != nil {
		return nil, err
	}
	nodes, err := a.deploymentNodes(bundle)
	if err != nil {
		return nil, err
	}
	principal, err := a.principal()
	if err != nil {
		return nil, err
	}
	content := maps.Clone(ws.read)
	if network != nil {
		content = network.Files()
	}
	return &deploymentJob{files: ws.digests(), content: content, agent: a, bundle: bundle, network: network, nodes: nodes, principal: principal}, nil
}

// principal is the agent as a node records it on the keys it generated.
func (a *Agent) principal() (string, error) {
	public, err := sshtunnel.ReadIdentityPublicKey(a.path(identityFile))
	if err != nil {
		return "", err
	}
	return auth.RoleClient.PrincipalID(public.Fingerprint), nil
}

// connect opens a connection to each declared node, and returns the function
// that closes them. Connecting takes of the time the node has to answer the
// plan and, for an apply, of what is left of its time there, which left gives
// by node: one with none left is not connected to.
func (j *deploymentJob) connect(ctx context.Context, left map[string]time.Duration) ([]planTarget, func()) {
	var closers []func()
	targets := make([]planTarget, len(j.bundle.Nodes))
	for i, declared := range j.bundle.Nodes {
		target := &targets[i]
		*target = planTarget{name: declared.Name, node: j.nodes[declared.Endpoint], patience: nodePatience}
		if left != nil {
			target.patience = min(target.patience, left[target.name])
		}
		if target.patience <= 0 {
			target.err = errNoTimeLeft
			continue
		}
		start := time.Now()
		client, closeConnection, err := j.connectWithin(ctx, target.node, target.patience)
		spent := time.Since(start)
		target.patience -= spent
		if left != nil {
			left[target.name] -= spent
		}
		if err != nil {
			target.err = j.agent.connectError(target.node, err)
			continue
		}
		closers = append(closers, closeConnection)
		target.client = client
	}
	return targets, func() {
		for _, closeConnection := range closers {
			closeConnection()
		}
	}
}

// connectWithin connects to node within limit. The limit is on connecting
// alone: the connection lasts until it is closed or ctx ends.
func (j *deploymentJob) connectWithin(ctx context.Context, node Node, limit time.Duration) (*signerclient.Client, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(limit, cancel)
	client, closeConnection, err := j.agent.connect(ctx, node)
	timer.Stop()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return client, func() { closeConnection(); cancel() }, nil
}

// errNoTimeLeft is why an apply does not connect to a node whose applyPatience
// is spent.
var errNoTimeLeft = fmt.Errorf("the %s a node has to answer one apply is spent", applyPatience)

// planTarget is a declared node and the client the plan reads it with, or
// why it has none, and what is left of the time the node has to answer the
// plan.
type planTarget struct {
	name     string
	node     Node
	client   *signerclient.Client
	err      error
	patience time.Duration
}

// parseDeployment reads and parses the deployment file name in ws, and none
// it names. It is in the workspace's own directory: the paths in it are
// relative to its own, so each then means the same in the file, to the file
// tools and on the command line.
func parseDeployment(ws *workspace, name string) (*deployment.Deployment, error) {
	if strings.Contains(name, "/") {
		return nil, fmt.Errorf("%w: %s: a deployment file is in the workspace itself, not in a subdirectory", ErrWorkspace, name)
	}
	data, err := ws.readFile(name, deployment.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return deployment.Parse(data)
}

// loadDeployment reads, parses and binds the deployment file name in ws,
// with every file it names. A policy file is bound as the canonical form of
// its document, comments removed, or as read when it is no document, for
// the local check to say why.
func loadDeployment(ws *workspace, name string) (*deployment.Bundle, error) {
	d, err := parseDeployment(ws, name)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, path := range d.PolicyFiles() {
		if files[path], err = readPolicyFile(ws, path); err != nil {
			return nil, err
		}
	}
	for _, path := range d.BoundaryFiles() {
		if files[path], err = ws.readFile(path, boundary.MaxFileBytes); err != nil {
			return nil, err
		}
	}
	return deployment.Bind(d, files)
}

// deploymentNodes returns the node each declared endpoint names, by alias,
// refusing an endpoint apdeploy does not know as the deployment's problem.
func (a *Agent) deploymentNodes(bundle *deployment.Bundle) (map[string]Node, error) {
	known, err := a.Nodes()
	if err != nil {
		return nil, err
	}
	byName := map[string]Node{}
	for _, node := range known {
		byName[node.Name] = node
	}
	var problems []deployment.Problem
	bound := map[string]string{}
	for _, declared := range bundle.Nodes {
		path := "nodes." + declared.Name + ".endpoint"
		node, ok := byName[declared.Endpoint]
		switch {
		case !ok:
			problems = append(problems, deployment.Problem{Path: path, Code: deployment.CodeEndpoint,
				Detail: fmt.Sprintf("apshell has no endpoint %s; %s", declared.Endpoint, AddNodeAdvice)})
		case bound[node.place()] != "":
			// Two aliases may name one node, which can hold one role only.
			problems = append(problems, deployment.Problem{Path: path, Code: deployment.CodeEndpointBoundTwice,
				Detail: fmt.Sprintf("endpoint %s is at %s, which node %s binds too", declared.Endpoint, node.URL, bound[node.place()])})
		default:
			bound[node.place()] = declared.Name
		}
	}
	if problems != nil {
		return nil, &deployment.Error{Problems: problems}
	}
	return byName, nil
}
