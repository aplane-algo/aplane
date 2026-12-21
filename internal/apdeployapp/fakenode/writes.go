// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fakenode

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// A node's bounds on one agent.
const (
	chainReadsPerMinute   = 20
	changeWritesPerMinute = 30
	directChangesPerHour  = 60
	openChangesPerAgent   = 16
)

// Fault breaks the next Times requests of a route. The node carries a
// request out first when Acts is set, and then answers Status and Code, with
// Message when it is set, or nothing for a zero Status: the connection ends,
// and the agent never learns what became of its request.
type Fault struct {
	Times   int
	Acts    bool
	Status  int
	Code    string
	Message string
}

// Inject breaks a route that writes, or prepare's, named "METHOD path"; a
// withdrawal's is "DELETE /changes/".
func (n *Node) Inject(route string, fault Fault) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.faults[route] = &fault
}

// OnWrite calls hook with the route of each request that writes, before the
// node acts on it, outside the node's lock.
func (n *Node) OnWrite(hook func(route string)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onWrite = hook
}

// SetDirect puts the node under agent_changes direct, or back in review.
func (n *Node) SetDirect(direct bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.agentChanges = "review"
	if direct {
		n.agentChanges = "direct"
	}
}

// FailApplying makes every direct change fail for reason once it is filed,
// or apply again for "".
func (n *Node) FailApplying(reason string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.applyFails = reason
}

// LeaveApplying leaves one direct change after another applying, as a node
// does that cannot record what became of it, each to end in the next of
// outcomes: one applied has taken effect already. The node settles them when
// it next takes a filing or an approval, but for one whose outcome is
// applying, which it never can.
func (n *Node) LeaveApplying(outcomes ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.outcomes = outcomes
}

// settle ends the changes left applying.
func (n *Node) settle() {
	for i := range n.changes {
		if c := &n.changes[i]; c.outcome != "" {
			c.change.State = c.outcome
		}
	}
}

// PassMinute starts the agent's next minute of chain reads and change
// writes.
func (n *Node) PassMinute() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.chainReads, n.changeWrites = 0, 0
}

// Writes lists the requests that write, as "METHOD path", those the node
// refused among them.
func (n *Node) Writes() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.writes)
}

// Keys lists the keys the node holds, oldest first.
func (n *Node) Keys() []signerapi.KeyInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	keys := make([]signerapi.KeyInfo, len(n.keys))
	for i, key := range n.keys {
		keys[i] = key.info
	}
	return keys
}

// DeleteKey deletes a key, as its operator would.
func (n *Node) DeleteKey(address string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.keys = slices.DeleteFunc(n.keys, func(k heldKey) bool { return k.info.Address == address })
	delete(n.docs, address)
	n.revision++
}

// Approve approves every pending change, oldest first, and reports how many
// it applied. One whose base the node has moved from ends stale.
func (n *Node) Approve() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.settle()
	applied := 0
	for i := range n.changes {
		c := &n.changes[i]
		switch {
		case c.change.State != signerapi.ChangeStatePending || c.request == nil:
		case n.stale(*c):
			c.change.State = signerapi.ChangeStateStale
		default:
			n.applyChange(c)
			applied++
		}
	}
	return applied
}

// End ends every pending change in state: rejected or expired, say.
func (n *Node) End(state, reason string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.changes {
		if c := &n.changes[i].change; c.State == signerapi.ChangeStatePending {
			c.State, c.Reason = state, reason
		}
	}
}

// applyChange puts a filed change's content in place.
func (n *Node) applyChange(c *filedChange) {
	switch {
	case c.request.Policies != nil:
		for _, doc := range c.request.Policies.Documents {
			n.docs[doc.Selector] = doc.Document
		}
	case c.request.Asset != nil:
		observed := n.lookups[lookupKey{c.request.Asset.Network, c.request.Asset.AssetID}]
		n.addAsset(c.request.Asset.Network, c.request.Asset.AssetID, observed.Name, observed.UnitName, observed.Decimals)
	default:
		ref := c.request.Reference
		n.cosigners = append(n.cosigners, signerapi.CosignerReferenceInfo{Name: ref.Name, ComponentKeyType: ref.Envelope.KeyType, ComponentKeyID: ref.Envelope.WitnessKeyID})
	}
	c.change.State = signerapi.ChangeStateApplied
}

// serveFaulty answers with serve, unless a fault breaks the route.
func (n *Node) serveFaulty(w http.ResponseWriter, route string, serve func(http.ResponseWriter)) {
	if strings.HasPrefix(route, "DELETE /changes/") {
		route = "DELETE /changes/"
	}
	fault := n.faults[route]
	if fault == nil || fault.Times == 0 {
		serve(w)
		return
	}
	fault.Times--
	if fault.Acts {
		serve(httptest.NewRecorder())
	}
	if fault.Status == 0 {
		panic(http.ErrAbortHandler)
	}
	if fault.Message == "" {
		writeError(w, fault.Status, fault.Code)
		return
	}
	writeErrorMessage(w, fault.Status, fault.Code, fault.Message)
}

// writeRoute is the handler of a route that writes, or nil.
func (n *Node) writeRoute(route string) func(http.ResponseWriter, *http.Request, auth.Identity) {
	switch {
	case route == "POST /admin/generate":
		return n.serveGenerate
	case route == "POST /changes":
		return n.serveFile
	case strings.HasPrefix(route, "DELETE /changes/"):
		return n.serveWithdraw
	}
	return nil
}

// decodeGeneration reads a generation request and makes the checks a node
// makes of it, in its order. It reports false once it answered a refusal.
func (n *Node) decodeGeneration(w http.ResponseWriter, r *http.Request) (signerapi.AdminGenerateRequest, bool) {
	var req signerapi.AdminGenerateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !keylabel.Valid(req.Label) {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return req, false
	}
	if slices.ContainsFunc(n.keys, func(k heldKey) bool { return k.info.Label == req.Label }) {
		writeError(w, http.StatusConflict, signerapi.ErrCodeLabelInUse)
		return req, false
	}
	known := slices.ContainsFunc(n.keyTypes, func(kt signerapi.KeyTypeInfo) bool { return kt.KeyType == req.KeyType })
	if !known || n.refusesParameters(req) || n.refusesValues(req) {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return req, false
	}
	return req, true
}

// refusesValues reports whether generation refuses a value req gives: an
// address that is none, or a cosigner the node holds no reference to.
func (n *Node) refusesValues(req signerapi.AdminGenerateRequest) bool {
	if id := req.Parameters[boundary.ParameterCosigner]; id != "" &&
		!slices.ContainsFunc(n.cosigners, func(c signerapi.CosignerReferenceInfo) bool { return c.ComponentKeyID == id }) {
		return true
	}
	for _, kt := range n.keyTypes {
		if kt.KeyType != req.KeyType {
			continue
		}
		for _, param := range kt.CreationParams {
			value, given := req.Parameters[param.Name]
			if !given || param.Type != "address" && param.Type != "address[]" {
				continue
			}
			for _, address := range strings.Split(value, ",") {
				if _, err := types.DecodeAddress(address); err != nil {
					return true
				}
			}
		}
	}
	return false
}

func (n *Node) servePrepare(w http.ResponseWriter, r *http.Request) {
	if req, ok := n.decodeGeneration(w, r); ok {
		writeJSON(w, signerapi.AdminGeneratePrepareResponse{KeyType: req.KeyType, Parameters: req.Parameters, Host: n.hostOf(req)})
	}
}

func (n *Node) serveGenerate(w http.ResponseWriter, r *http.Request, caller auth.Identity) {
	if req, ok := n.decodeGeneration(w, r); ok {
		info := n.addKey(caller.ID, req)
		writeJSON(w, signerapi.AdminGenerateResponse{
			Address: info.Address, PublicKeyHex: info.PublicKeyHex, KeyType: info.KeyType, IsWitnessKey: info.IsWitnessKey, Parameters: req.Parameters,
		})
	}
}

// serveFile answers POST /changes as a node does: a request ID it knows with
// the change it filed, before anything else is judged, and otherwise the
// proposal's judgment, the queue's limits, and the change, pending, applied
// or left applying. It settles the changes left applying before all that.
func (n *Node) serveFile(w http.ResponseWriter, r *http.Request, caller auth.Identity) {
	var req signerapi.FileChangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Validate() != nil {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	}
	if req.Reference != nil && n.role != noderole.RoleSigner {
		writeError(w, http.StatusForbidden, signerapi.ErrCodeForbidden)
		return
	}
	if n.changeWrites++; n.changeWrites > changeWritesPerMinute {
		writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
		return
	}
	if req.Asset != nil {
		if n.chainReads++; n.chainReads > chainReadsPerMinute {
			writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
			return
		}
	}
	n.settle()
	for _, c := range n.changes {
		if c.change.RequestID != req.RequestID {
			continue
		}
		if c.request == nil || !reflect.DeepEqual(*c.request, req) {
			writeError(w, http.StatusConflict, signerapi.ErrCodeChangeConflict)
			return
		}
		writeJSON(w, signerapi.ChangeResponse{Change: c.change, Replayed: true})
		return
	}
	if status, code := n.judge(req, caller); code != "" {
		writeError(w, status, code)
		return
	}
	direct := n.agentChanges == "direct"
	if direct && req.Reference == nil {
		if n.directChanges++; n.directChanges > directChangesPerHour {
			writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
			return
		}
	}
	filed := n.newChange(req)
	open := 0
	for i := range n.changes {
		other := &n.changes[i]
		if n.stale(*other) {
			other.change.State = signerapi.ChangeStateStale
		}
		if other.change.State != signerapi.ChangeStatePending && other.change.State != signerapi.ChangeStateApplying {
			continue
		}
		open++
		if other.change.State == signerapi.ChangeStatePending && sameTarget(other.change, filed.change) {
			writeError(w, http.StatusConflict, signerapi.ErrCodeChangeConflict)
			return
		}
	}
	if open >= openChangesPerAgent {
		writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeChangeQueueFull)
		return
	}
	n.filed++
	switch {
	case direct && n.applyFails != "":
		filed.change.State, filed.change.Reason = signerapi.ChangeStateFailed, n.applyFails
	case direct && len(n.outcomes) > 0:
		filed.outcome, n.outcomes = n.outcomes[0], n.outcomes[1:]
		if filed.outcome == signerapi.ChangeStateApplied {
			n.applyChange(&filed)
		}
		filed.change.State = signerapi.ChangeStateApplying
	case direct:
		n.applyChange(&filed)
	}
	n.changes = append(n.changes, filed)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(signerapi.ChangeResponse{Change: filed.change})
}

// newChange is the pending change req files.
func (n *Node) newChange(req signerapi.FileChangeRequest) filedChange {
	filed := filedChange{request: &req, change: signerapi.Change{
		ID: fmt.Sprintf("chg_%016x", n.filed+1), RequestID: req.RequestID, Kind: req.Kind, State: signerapi.ChangeStatePending, Selectors: []string{},
	}}
	switch {
	case req.Policies != nil:
		filed.policySet, filed.snapshot = req.Policies.BasePolicySetSHA256, req.Policies.BaseSnapshotSHA256
		for _, doc := range req.Policies.Documents {
			filed.change.Selectors = append(filed.change.Selectors, doc.Selector)
		}
		slices.Sort(filed.change.Selectors)
	case req.Asset != nil:
		filed.change.Asset = &signerapi.AssetChange{Network: req.Asset.Network, GenesisHash: n.networks[req.Asset.Network], AssetID: req.Asset.AssetID}
	default:
		filed.change.Reference = &signerapi.ReferenceChange{Name: req.Reference.Name, KeyType: req.Reference.Envelope.KeyType, WitnessKeyID: req.Reference.Envelope.WitnessKeyID}
	}
	return filed
}

// judge is a node's judgment of a proposal, in its order. An empty code
// admits it.
func (n *Node) judge(req signerapi.FileChangeRequest, caller auth.Identity) (status int, code string) {
	switch {
	case req.Policies != nil:
		return n.judgePolicies(*req.Policies, caller)
	case req.Asset != nil:
		genesis, mapped := n.networks[req.Asset.Network]
		_, found := n.lookups[lookupKey{req.Asset.Network, req.Asset.AssetID}]
		switch {
		case !mapped:
			return http.StatusBadRequest, signerapi.ErrCodeBadRequest
		case slices.ContainsFunc(n.policyContext().Assets, func(a signerapi.PolicyAsset) bool {
			return a.GenesisHash == genesis && a.AssetID == req.Asset.AssetID
		}):
			return http.StatusConflict, signerapi.ErrCodeAssetInSet
		case !found:
			return http.StatusNotFound, signerapi.ErrCodeNotFound
		}
	default:
		ref := *req.Reference
		named := slices.IndexFunc(n.cosigners, func(c signerapi.CosignerReferenceInfo) bool { return c.Name == ref.Name })
		holds := slices.ContainsFunc(n.cosigners, func(c signerapi.CosignerReferenceInfo) bool { return c.ComponentKeyID == ref.Envelope.WitnessKeyID })
		switch {
		case named >= 0 && n.cosigners[named].ComponentKeyID != ref.Envelope.WitnessKeyID:
			return http.StatusConflict, signerapi.ErrCodeReferenceInUse
		case holds:
			return http.StatusConflict, signerapi.ErrCodeNoChange
		}
	}
	return 0, ""
}

func (n *Node) judgePolicies(change signerapi.PolicyChangeContent, caller auth.Identity) (status int, code string) {
	for _, doc := range change.Documents {
		if doc.Selector == policy.DefaultKey {
			continue
		}
		key, held := n.held(doc.Selector)
		switch {
		case !held:
			return http.StatusNotFound, signerapi.ErrCodeNotFound
		case !caller.OwnsKey(key.info.GeneratedBy):
			return http.StatusForbidden, signerapi.ErrCodeForbidden
		}
	}
	context := n.policyContext()
	if change.BasePolicySetSHA256 != context.PolicySetSHA256 || change.BaseSnapshotSHA256 != context.SnapshotSHA256 {
		return http.StatusConflict, signerapi.ErrCodePolicySnapshotChanged
	}
	changes := false
	for _, doc := range change.Documents {
		if _, err := policy.DecodePolicyV1([]byte(doc.Document), doc.Selector, n.role); err != nil {
			return http.StatusUnprocessableEntity, signerapi.ErrCodePolicyInvalid
		}
		changes = changes || n.docs[doc.Selector] != doc.Document
	}
	if !changes {
		return http.StatusConflict, signerapi.ErrCodeNoChange
	}
	return 0, ""
}

// sameTarget reports whether two changes name the same key, asset or
// reference name: an agent has at most one pending for each.
func sameTarget(a, b signerapi.Change) bool {
	switch {
	case a.Kind != b.Kind:
		return false
	case a.Asset != nil && b.Asset != nil:
		return a.Asset.GenesisHash == b.Asset.GenesisHash && a.Asset.AssetID == b.Asset.AssetID
	case a.Reference != nil && b.Reference != nil:
		return a.Reference.Name == b.Reference.Name
	}
	return slices.ContainsFunc(a.Selectors, func(s string) bool { return slices.Contains(b.Selectors, s) })
}

func (n *Node) serveWithdraw(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if n.changeWrites++; n.changeWrites > changeWritesPerMinute {
		writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/changes/")
	i := slices.IndexFunc(n.changes, func(c filedChange) bool { return c.change.ID == id })
	switch {
	case i < 0:
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
	case n.changes[i].change.State != signerapi.ChangeStatePending:
		writeError(w, http.StatusConflict, signerapi.ErrCodeChangeNotPending)
	default:
		n.changes[i].change.State = signerapi.ChangeStateWithdrawn
		writeJSON(w, signerapi.ChangeResponse{Change: n.changes[i].change})
	}
}

// addAsset adds an asset to the node's ASA set.
func (n *Node) addAsset(network string, assetID uint64, name, unitName string, decimals uint64) {
	genesis, err := asaset.ParseGenesisHash(n.networks[network])
	if err != nil {
		panic(err)
	}
	n.assets = append(n.assets, asaset.Entry{
		Identity: asaset.Identity{Genesis: genesis, AssetID: assetID}, Name: name, UnitName: unitName, Decimals: decimals,
		Creator: types.Address{9}.String(), ConfirmedAt: time.Unix(1_800_000_000, 0).UTC(), NetworkAtConfirmation: network,
	})
}
