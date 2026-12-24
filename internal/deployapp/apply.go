// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// applyPatience is how long a node has to answer one apply, over every
// connection, plan and write of it.
const applyPatience = 10 * time.Minute

var (
	// ErrChangedSincePlan refuses to apply a file that no longer stands for
	// what the person who agreed to it was shown.
	ErrChangedSincePlan = errors.New("the file, a name it uses or a node's endpoint changed after it was shown, so nothing was written: run apply again")
	// ErrNotAgreed ends an apply that its person did not agree to.
	ErrNotAgreed = errors.New("not agreed to, so nothing was written")
	// ErrApplyRunning refuses an apply while another runs in the same client
	// data directory: each would generate and file what the other is about to.
	ErrApplyRunning = errors.New("another apply is running in this client data directory")
)

// applyLockFile is the apply lock's, in the client data directory.
const applyLockFile = ".deploy.lock"

// Proposal is what a person agrees to before an apply writes anything.
type Proposal struct {
	// Text is the network file, as it was read.
	Text []byte
	Plan Plan
}

// ApplyResult is what an apply wrote, and where the deployment stands after
// it.
type ApplyResult struct {
	// Writes are the writes the run sent, in order, whatever became of each.
	Writes []Write
	// Plan is read from every node after the last write. It is nil when the
	// run was interrupted before that reading.
	Plan *Plan
	// Next are what is to be done now, and by whom. With a Plan, it is empty
	// only once the deployment is in place.
	Next []NextStep
	// Aliases are names apshell can save for the file's accounts.
	Aliases []SuggestedAlias
}

// WriteKind is what a write asks of a node.
type WriteKind string

const (
	WriteGenerate WriteKind = "generate"
	WriteFile     WriteKind = "file"
	WriteWithdraw WriteKind = "withdraw"
)

// WriteResult is how the node answered a write.
type WriteResult string

const (
	// WriteCreated: the node generated the key, Selector.
	WriteCreated WriteResult = "created"
	// WritePending: the node filed the change, for its operator to review.
	WritePending WriteResult = "pending"
	// WriteApplied: the node filed the change and applied it.
	WriteApplied WriteResult = "applied"
	// WriteApplying: the node filed the change and is still applying it.
	WriteApplying WriteResult = "applying"
	// WriteWithdrawn: the node ended the change.
	WriteWithdrawn WriteResult = "withdrawn"
	// WriteFailed: the node filed the change and could not apply it.
	WriteFailed WriteResult = "failed"
	// WriteRefused: the node refused, and wrote nothing.
	WriteRefused WriteResult = "refused"
	// WriteUnknown: the node did not answer, or failed while it acted, so it
	// may have carried the write out. The plan read afterwards shows whether
	// it did.
	WriteUnknown WriteResult = "unknown"
)

// Write is one write a run sent, for the plan's operation Op.
type Write struct {
	Op     string
	Node   string
	Kind   WriteKind
	Result WriteResult
	// Selector is the key a generation created.
	Selector string
	// Change is the change filed, filed again or withdrawn. A new one whose
	// filing was not answered has no ID.
	Change *OpChange
	// Code is the node's error code for a write it did not carry out.
	Code string
	// Detail is for a person: the node's text, or the connection's error.
	Detail string
	// Warnings are the node's advice about a key it created.
	Warnings []string
}

// Apply carries out the plan of the network file at path, once agree, given what
// that is, says so: it generates the keys the file declares, files the
// references, assets and policies the nodes lack for their operators to
// approve, and withdraws this client's own policies changes with other content
// for a key the file gives a policy. Rekeys are left to the accounts' holders.
// A plan that writes nothing is not asked about, and one that is not agreed to
// is ErrNotAgreed. The file and its names are read again after the answer, and
// if they stand for something else then, it is ErrChangedSincePlan.
//
// Each round plans from a new reading of every node, makes the writes that
// plan allows, each node's withdrawals first, and leaves the rest to the next,
// until a plan allows none. So every write follows from what the nodes hold,
// an apply keeps no state, and one run again after any failure goes on from
// where the nodes stand. A run makes each write once, and once more only when
// the node was not ready for it or did not answer; a change the node left
// applying it also files again, to have it settled. While any operation is in
// conflict it writes nothing, anywhere.
//
// A ctx that ends, ends the run with its error, and the result still lists
// every write sent.
func (d *Deployer) Apply(ctx context.Context, path string, agree func(Proposal) bool) (ApplyResult, error) {
	shown, err := d.open(path)
	if err != nil {
		return ApplyResult{}, err
	}
	plan, err := shown.plan(ctx)
	if err != nil {
		return ApplyResult{}, err
	}
	if !plan.writes() {
		return d.applyResult(shown, ApplyResult{Writes: []Write{}, Plan: &plan, Next: nextSteps(plan)}), nil
	}
	if !agree(Proposal{Text: shown.text, Plan: plan}) {
		return ApplyResult{}, ErrNotAgreed
	}
	unlock, err := fsutil.TryLock(filepath.Join(d.dataDir, applyLockFile))
	if errors.Is(err, fsutil.ErrLocked) {
		return ApplyResult{}, ErrApplyRunning
	}
	if err != nil {
		return ApplyResult{}, fmt.Errorf("take the apply lock: %w", err)
	}
	defer unlock()
	job, err := d.open(path)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("%w: %w", ErrChangedSincePlan, err)
	}
	if !job.same(shown) {
		return ApplyResult{}, ErrChangedSincePlan
	}
	result, err := applyDeployment(ctx, job.bundle, job.connect)
	return d.applyResult(job, result), err
}

// applyResult is result with what the network file adds to it.
func (d *Deployer) applyResult(j *job, result ApplyResult) ApplyResult {
	if result.Plan != nil {
		result.Plan.Names = j.network.Names
		result.Aliases = d.suggestAliases(j, *result.Plan)
	}
	return result
}

// applyDeployment runs an apply's rounds, each over connections of its own:
// one that broke with a write ends with that round.
func applyDeployment(ctx context.Context, bundle *deployment.Bundle, connect connectFunc) (ApplyResult, error) {
	run := newApplyRun(bundle)
	for rounds := 1; ; rounds++ {
		if rounds == run.maxRounds {
			run.stopEverywhere()
		}
		plan, done := run.round(ctx, bundle, connect)
		if err := ctx.Err(); err != nil {
			return ApplyResult{Writes: run.writes}, err
		}
		if done {
			return ApplyResult{Writes: run.writes, Plan: &plan, Next: nextSteps(plan)}, nil
		}
	}
}

// connectFunc is job.connect.
type connectFunc func(ctx context.Context, left map[string]time.Duration) ([]planTarget, func())

// applyRun is what one apply remembers between its rounds. It remembers an
// operation's write by the operation's ID, and a change it withdraws or files
// again by the change's.
type applyRun struct {
	// maxRounds bounds the rounds, the last of which only reads: no node that
	// keeps showing something new to write keeps a run going.
	maxRounds int
	// left is what is left of each node's applyPatience.
	left map[string]time.Duration
	// retried are the attempts made, or to be made, a second time.
	retried map[string]bool
	// handled are the open changes of each node that the run set out to
	// withdraw or to file again.
	handled map[string][]string
	// filed is the request ID of each operation's last filing, answered or
	// not.
	filed map[string]string
	// ended is what each attempt the run is done with comes to, if a plan
	// would still make it, and stopped the same for every operation on a
	// node the run is done with.
	ended, stopped map[string]ending
	// made are the keys the run generated, by operation.
	made   map[string]madeKey
	writes []Write
}

func newApplyRun(bundle *deployment.Bundle) *applyRun {
	// Each round before the last moves some operation on, and one takes five
	// at most: for its write, for filing its change again, and for a second
	// try of either and of what it withdraws. A run that loses more answers
	// than that is left for another to finish.
	operations := len(bundle.Keys) + len(bundle.References) + len(bundle.Assets) + len(bundle.Nodes)
	run := &applyRun{
		maxRounds: 5*operations + 1,
		left:      map[string]time.Duration{}, retried: map[string]bool{},
		handled: map[string][]string{}, filed: map[string]string{},
		ended: map[string]ending{}, stopped: map[string]ending{}, made: map[string]madeKey{}, writes: []Write{},
	}
	for _, node := range bundle.Nodes {
		run.left[node.Name] = applyPatience
	}
	return run
}

// ending is where a run leaves an operation it does not write again.
type ending struct {
	status OpStatus
	code   OpCode
	detail string
	change *OpChange
}

// madeKey is a key a run asked a node to generate: the contract the node
// prepared, and the selector it answered, empty when the answer was lost.
type madeKey struct {
	selector string
	host     *signerapi.HostInfo
}

// stopEverywhere ends the run's writes on every node.
func (r *applyRun) stopEverywhere() {
	for node := range r.left {
		if _, stopped := r.stopped[node]; !stopped {
			r.stopped[node] = ending{status: StatusWaiting, code: CodeNodeUnsettled,
				detail: fmt.Sprintf("not written: this run took the %d rounds its file can need, and the nodes still change", r.maxRounds)}
		}
	}
}

// round makes one plan and the writes it allows, and reports whether it
// allowed none.
func (r *applyRun) round(ctx context.Context, bundle *deployment.Bundle, connect connectFunc) (Plan, bool) {
	targets, closeConnections := connect(ctx, r.left)
	defer closeConnections()
	plan := planDeployment(ctx, bundle, targets, r, false).plan
	done := true
	if slices.ContainsFunc(plan.Ops, func(op Op) bool { return op.Status == StatusConflict }) {
		return plan, done
	}
	for _, target := range targets {
		if _, stopped := r.stopped[target.name]; stopped {
			continue
		}
		var ops []*Op
		for i := range plan.Ops {
			if plan.Ops[i].Node == target.name {
				ops = append(ops, &plan.Ops[i])
			}
		}
		if r.writeNode(ctx, target.client, ops) {
			done = false
		}
	}
	return plan, done
}

// writeNode makes the writes a plan allows on one node, ops its operations,
// and reports whether it allowed any. The withdrawals come first, so that
// nothing keeps open a change that the node's operator could still approve in
// place of what the file asks for.
func (r *applyRun) writeNode(ctx context.Context, client *signerclient.Client, ops []*Op) (allowed bool) {
	for _, op := range ops {
		if slices.ContainsFunc(op.Supersedes, func(id string) bool { _, ended := r.ended[id]; return !ended }) {
			allowed = true
			if !r.withdrawSuperseded(ctx, client, op) {
				return allowed
			}
		}
	}
	for _, op := range ops {
		if _, ended := r.ended[op.attempt()]; ended || !op.proposesWrite() || len(op.Supersedes) > 0 {
			continue
		}
		allowed = true
		if !r.write(ctx, client, op) {
			return allowed
		}
	}
	return allowed
}

// proposesWrite reports whether apply writes something to settle op, beside
// withdrawing what it supersedes: what its status is for, or Change again.
func (op *Op) proposesWrite() bool {
	return op.Status == StatusCreate || op.Status == StatusPropose || op.refiling != nil
}

// attempt is what a run remembers op's write by.
func (op *Op) attempt() string {
	if op.refiling != nil {
		return op.Change.ID
	}
	return op.ID
}

// hold settles an operation a plan would write, or withdraw changes for, that
// the run is done with, where changes are this client's on its node. An operation
// the nodes show otherwise settled keeps what they show. One with a change the
// run could not withdraw is blocked whatever else it waits for: an operator
// could approve that change.
func (r *applyRun) hold(op *Op, changes []signerapi.Change) {
	if r == nil {
		return
	}
	if op.proposesWrite() {
		r.holdWrite(op, changes)
	}
	for _, id := range op.Supersedes {
		end, ok := r.ended[id]
		if !ok {
			end, ok = r.stopped[op.Node]
		}
		if ok {
			op.set(StatusBlocked, end.code, "change %s, with other content, is still open: %s", id, end.detail)
			return
		}
	}
}

// holdWrite is hold for op's own write. A filing the run has no answer to is
// done too, when the node lists the change it made: a plan that would still
// file finds that change ended.
func (r *applyRun) holdWrite(op *Op, changes []signerapi.Change) {
	end, ok := r.ended[op.attempt()]
	if id := r.filed[op.attempt()]; id != "" {
		i := slices.IndexFunc(changes, func(c signerapi.Change) bool { return c.RequestID == id })
		if i >= 0 {
			end, ok = endingOf(op.Node, changeOf(changes[i])), true
		}
	}
	if !ok {
		if end, ok = r.stopped[op.Node]; !ok {
			return
		}
	}
	op.set(end.status, end.code, "%s", end.detail)
	op.Ends = nil
	if op.refiling == nil {
		op.Change = end.change
	}
}

// endingOf is where a run leaves an operation it filed change for, if a plan
// would file another.
func endingOf(node string, change *OpChange) ending {
	if change.State == signerapi.ChangeStateFailed {
		return ending{status: StatusBlocked, code: CodeChangeFailed, change: change,
			detail: fmt.Sprintf("%s took change %s and could not apply it", node, change.ID)}
	}
	return ending{status: StatusWaiting, code: CodeAlreadyTried, change: change,
		detail: fmt.Sprintf("this run filed it as change %s, which ended without it; run apply again to file another", change.ID)}
}

// mismatch says how a listed key is not the one the run generated for an
// operation, or nothing. A plan compares the key with the file; this compares
// it with what the node answered when it made it.
func (r *applyRun) mismatch(opID string, held signerapi.KeyInfo) string {
	if r == nil {
		return ""
	}
	made, ok := r.made[opID]
	switch {
	case !ok:
		return ""
	case made.selector != "" && made.selector != held.Address:
		return fmt.Sprintf("the node answered that it created %s, and lists %s under the label", made.selector, held.Address)
	case contractOf(made.host) != contractOf(held.Host):
		return fmt.Sprintf("the node lists %s with another contract than it prepared", held.Address)
	}
	return ""
}

// contractOf is a host contract as prepare can know it, for comparison: less
// the two facts only the generated key's record has, which its selector and
// the cosigner's Witness Key ID stand for.
func contractOf(host *signerapi.HostInfo) string {
	if host == nil {
		return ""
	}
	contract := *host
	if contract.Cosigner != nil {
		cosigner := *contract.Cosigner
		cosigner.PublicKeyHex = ""
		contract.Cosigner = &cosigner
	}
	if contract.RekeyList != nil {
		list := *contract.RekeyList
		list.RootHex = ""
		contract.RekeyList = &list
	}
	encoded, _ := json.Marshal(contract)
	return string(encoded)
}

// ready reports whether a write may still be sent to node: one that is not
// sent is not listed among the writes.
func (r *applyRun) ready(ctx context.Context, node string) bool {
	return ctx.Err() == nil && r.left[node] > 0
}

// ask sends one request of a write within what is left of the node's time.
func (r *applyRun) ask(ctx context.Context, node string, exchange func(context.Context) error) error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, r.left[node])
	defer cancel()
	err := exchange(ctx)
	r.left[node] -= time.Since(start)
	return err
}

// withdrawSuperseded withdraws the changes op supersedes that the run is not
// done with, and leaves op those still open. It reports whether the node takes
// more writes this round.
func (r *applyRun) withdrawSuperseded(ctx context.Context, client *signerclient.Client, op *Op) bool {
	var open []string
	for _, id := range op.Supersedes {
		if !r.handle(op.Node, id) {
			open = append(open, id)
			continue
		}
		if !r.ready(ctx, op.Node) {
			return false
		}
		withdrawn, more := r.withdraw(ctx, client, op, id)
		if !more {
			return false
		}
		if !withdrawn {
			open = append(open, id)
		}
	}
	op.Supersedes = open
	return true
}

// write makes op's write. It reports whether the node takes more writes this
// round.
func (r *applyRun) write(ctx context.Context, client *signerclient.Client, op *Op) bool {
	if !r.ready(ctx, op.Node) {
		return false
	}
	switch op.Status {
	case StatusCreate:
		return r.generate(ctx, client, op)
	case StatusPropose:
		return r.file(ctx, client, op)
	}
	return !r.handle(op.Node, op.Change.ID) || r.refile(ctx, client, op)
}

// handle counts the open change id of node's, which the run sets out to
// withdraw or to file again, and reports whether it may: the run is not done
// with the change, nor has the node listed more of them than it holds for one
// client.
func (r *applyRun) handle(node, id string) bool {
	if _, ended := r.ended[id]; ended {
		return false
	}
	switch handled := r.handled[node]; {
	case slices.Contains(handled, id):
		return true
	case len(handled) == maxOpenChanges:
		r.ended[id] = ending{status: StatusBlocked, code: CodeNodeUnsettled,
			detail: fmt.Sprintf("%s has listed more open changes in this run than the %d it holds for one client", node, maxOpenChanges)}
		return false
	}
	r.handled[node] = append(r.handled[node], id)
	return true
}

// withdraw withdraws one change op supersedes. It reports whether the node
// did, and whether the node takes more writes this round.
func (r *applyRun) withdraw(ctx context.Context, client *signerclient.Client, op *Op, id string) (withdrawn, more bool) {
	write := Write{Op: op.ID, Node: op.Node, Kind: WriteWithdraw, Change: &OpChange{ID: id}}
	var answer *signerapi.ChangeResponse
	err := r.ask(ctx, op.Node, func(ctx context.Context) (err error) {
		answer, err = client.WithdrawChange(ctx, id)
		return err
	})
	if err != nil {
		return false, r.refused(op, id, write, err)
	}
	r.ended[id] = ending{status: StatusBlocked, code: CodeNodeUnsettled,
		detail: fmt.Sprintf("%s answered that it was withdrawn, and still lists it as open", op.Node)}
	write.Result, write.Change = WriteWithdrawn, changeOf(answer.Change)
	r.writes = append(r.writes, write)
	return true, true
}

// generate generates op's key. The node prepares it first, which checks its
// parameters and gives the contract the key must then be listed with.
func (r *applyRun) generate(ctx context.Context, client *signerclient.Client, op *Op) bool {
	var prepared *signerapi.AdminGeneratePrepareResponse
	err := r.ask(ctx, op.Node, func(ctx context.Context) (err error) {
		prepared, err = client.AdminGeneratePrepare(ctx, *op.generation)
		return err
	})
	if err != nil {
		return r.refuse(op, op.ID, err)
	}
	if !r.ready(ctx, op.Node) {
		return false
	}
	write := Write{Op: op.ID, Node: op.Node, Kind: WriteGenerate}
	r.made[op.ID] = madeKey{host: prepared.Host}
	var answer *signerapi.AdminGenerateResponse
	err = r.ask(ctx, op.Node, func(ctx context.Context) (err error) {
		answer, err = client.AdminGenerate(ctx, *op.generation)
		return err
	})
	if err != nil {
		return r.refused(op, op.ID, write, err)
	}
	r.made[op.ID] = madeKey{selector: answer.Address, host: prepared.Host}
	write.Result, write.Selector, write.Warnings = WriteCreated, answer.Address, answer.Warnings
	r.writes = append(r.writes, write)
	r.ended[op.ID] = ending{status: StatusWaiting, code: CodeAlreadyTried,
		detail: fmt.Sprintf("this run generated it as %s, which %s does not list; run apply again to generate another", answer.Address, op.Node)}
	return true
}

// file files op's change.
func (r *applyRun) file(ctx context.Context, client *signerclient.Client, op *Op) bool {
	filing := *op.filing
	filing.RequestID = op.Change.RequestID
	r.filed[op.ID] = filing.RequestID
	change, more := r.send(ctx, client, op, filing)
	if change != nil {
		r.ended[op.ID] = endingOf(op.Node, change)
	}
	return more
}

// refile files again, once a run, the change op stands on, which the node left
// applying. A node settles every such change before it answers a filing, and
// answers one under a request ID it holds with the change of that ID, so this
// makes no second change, whatever became of the first meanwhile: the node
// holds its receipt, the newest, long after. The content is the file's, and
// only the base it was written against is the node's to say.
func (r *applyRun) refile(ctx context.Context, client *signerclient.Client, op *Op) bool {
	id := op.Change.ID
	var listed *signerapi.ChangeResponse
	err := r.ask(ctx, op.Node, func(ctx context.Context) (err error) {
		listed, err = client.GetChange(ctx, id)
		return err
	})
	if err != nil {
		return r.refuse(op, id, err)
	}
	switch {
	case listed.Change.State != signerapi.ChangeStateApplying:
		// Settled since, unless the next reading says otherwise.
		r.ended[id] = ending{status: StatusBlocked, code: CodeNodeUnsettled,
			detail: fmt.Sprintf("%s answered that change %s is %s, and still lists it as being applied", op.Node, id, listed.Change.State)}
		return true
	case op.refiling.Policies != nil && listed.Change.Policies == nil:
		r.ended[id] = ending{status: StatusBlocked, code: CodeNodeUnhealthy,
			detail: fmt.Sprintf("%s lists change %s as being applied and does not show its content, so it was not filed again", op.Node, id)}
		return true
	case !r.ready(ctx, op.Node):
		return false
	}
	filing := *op.refiling
	filing.RequestID = op.Change.RequestID
	if filing.Policies != nil {
		filing.Policies.BasePolicySetSHA256 = listed.Change.Policies.BasePolicySetSHA256
		filing.Policies.BaseSnapshotSHA256 = listed.Change.Policies.BaseSnapshotSHA256
	}
	// Answered or not, the filing is what would have settled the change.
	r.ended[id] = ending{status: StatusBlocked, code: CodeNodeUnhealthy,
		detail: fmt.Sprintf("%s still lists change %s as being applied, after this run filed it again to have it settled", op.Node, id)}
	_, more := r.send(ctx, client, op, filing)
	return more
}

// send files a change for op and records the write. It returns the change the
// node answered with, or nil, and whether the node takes more writes this
// round.
func (r *applyRun) send(ctx context.Context, client *signerclient.Client, op *Op, filing signerapi.FileChangeRequest) (change *OpChange, more bool) {
	write := Write{Op: op.ID, Node: op.Node, Kind: WriteFile, Change: op.Change}
	var answer *signerapi.ChangeResponse
	err := r.ask(ctx, op.Node, func(ctx context.Context) (err error) {
		answer, err = client.FileChange(ctx, filing)
		return err
	})
	if err != nil {
		return nil, r.refused(op, op.attempt(), write, err)
	}
	change = changeOf(answer.Change)
	switch change.State {
	case signerapi.ChangeStatePending:
		write.Result = WritePending
	case signerapi.ChangeStateApplied:
		write.Result = WriteApplied
	case signerapi.ChangeStateApplying:
		write.Result = WriteApplying
	case signerapi.ChangeStateFailed:
		write.Result = WriteFailed
	default:
		write.Result, write.Detail = WriteUnknown, "the node answered with a change that is "+change.State
	}
	write.Change = change
	r.writes = append(r.writes, write)
	return change, true
}

// refused records a write the node did not answer as carried out, and
// reports whether the node takes more writes this round. id is what the run
// remembers the write by.
func (r *applyRun) refused(op *Op, id string, write Write, err error) bool {
	write.Result, write.Detail = WriteRefused, err.Error()
	if _, uncertain := refusalOf(err); uncertain {
		write.Result = WriteUnknown
	}
	var status *signerclient.HTTPStatusError
	if errors.As(err, &status) {
		write.Code = status.Code
	}
	r.writes = append(r.writes, write)
	return r.refuse(op, id, err)
}

// refuse leaves a request for op that failed to the next round when its
// refusal allows another try and it had none, and otherwise settles it for the
// run. id is what the run remembers it by. It reports whether the node takes
// more writes this round.
func (r *applyRun) refuse(op *Op, id string, err error) bool {
	refusal, _ := refusalOf(err)
	if refusal.retry && !r.retried[id] {
		r.retried[id] = true
		return !refusal.stop
	}
	r.ended[id] = ending{status: refusal.status, code: refusal.code, detail: fmt.Sprintf("%s: %v", op.Node, err)}
	if refusal.stop {
		r.stopped[op.Node] = ending{status: refusal.status, code: refusal.code,
			detail: fmt.Sprintf("not written: %s took no more of this run's writes after %s", op.Node, op.ID)}
	}
	return !refusal.stop
}
