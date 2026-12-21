// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package fakenode is an in-memory node for apdeploy's tests: it answers the
// routes an agent uses from state a test sets, with the node's own digests,
// refusals, budgets and limits. Generation, filing and withdrawal act on that
// state as a node's do, in review or direct mode; a test plays the operator
// (Approve, End), and breaks an exchange with Inject. The requests that
// write are recorded, so a test can show what an apply sent, and that a plan
// wrote nothing.
package fakenode

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

type heldKey struct {
	info    signerapi.KeyInfo
	request signerapi.AdminGenerateRequest
}

// filedChange is a change, the request that filed it, if one did, for a
// policies change the base it was filed on, and for one left applying the
// state it ends in.
type filedChange struct {
	change              signerapi.Change
	request             *signerapi.FileChangeRequest
	policySet, snapshot string
	outcome             string
}

type failure struct {
	status int
	code   string
}

type lookupKey struct {
	network string
	assetID uint64
}

type accountKey struct {
	network, account string
}

// Node is one fake node. Its zero value is not usable: use New.
type Node struct {
	mu           sync.Mutex
	role         noderole.Role
	heldAs       auth.Role
	agentChanges string
	locked       bool
	recovery     bool
	revision     uint64
	keyTypes     []signerapi.KeyTypeInfo
	keys         []heldKey
	cosigners    []signerapi.CosignerReferenceInfo
	networks     map[string]string
	assets       []asaset.Entry
	docs         map[string]string
	changes      []filedChange
	// nextCursor, when set, is the cursor every change list gives, as a
	// node that answers what it likes would.
	nextCursor string
	lookups    map[lookupKey]signerapi.AssetObservation
	// authorizers are the rekeyed accounts of the node's chains; "" is one
	// its algod cannot read.
	authorizers map[accountKey]string
	comparisons map[string]signerapi.AdminGenerateCompareResponse
	failures    map[string]failure
	onRead      func(path string)
	onWrite     func(route string)
	editContext func(*signerapi.PolicyContextResponse)
	unanswered  []string
	writes      []string
	faults      map[string]*Fault
	applyFails  string
	outcomes    []string
	generated   int
	filed       int
	// The requests counted in the node's budgets.
	chainReads, changeWrites, directChanges int
}

// Principal is the agent a request is from when its connection carries no
// identity.
var Principal = auth.RoleAgent.PrincipalID("SHA256:fakenode-agent")

// LocalnetGenesis is the genesis hash New maps localnet to.
const LocalnetGenesis = "Zm9vYmFyYmF6cXV1eGZvb2JhcmJhenF1dXhmb29iYXI="

// New is a node of role, in review mode, unlocked, with no keys or key
// types, its role's shipped default policy, and the built-in networks plus
// localnet.
func New(role noderole.Role) *Node {
	doc, err := policy.EmbeddedDefault(role)
	if err != nil {
		panic(err)
	}
	n := &Node{
		role: role, heldAs: auth.RoleAgent, agentChanges: "review", revision: 1,
		networks: map[string]string{"localnet": LocalnetGenesis},
		docs:     map[string]string{policy.DefaultKey: string(doc)},
		lookups:  map[lookupKey]signerapi.AssetObservation{}, authorizers: map[accountKey]string{}, comparisons: map[string]signerapi.AdminGenerateCompareResponse{},
		failures: map[string]failure{}, faults: map[string]*Fault{},
	}
	for hash, token := range apconfig.BuiltinGenesisHashNetworks() {
		n.networks[token] = hash
	}
	return n
}

// SetRole changes the role the node reports.
func (n *Node) SetRole(role noderole.Role) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.role = role
}

// SetHeldAs changes the role the node holds the agent's key in, where the
// connection carries no identity of its own.
func (n *Node) SetHeldAs(role auth.Role) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.heldAs = role
}

// SetLocked locks or unlocks the node.
func (n *Node) SetLocked(locked bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.locked, n.recovery = locked, false
}

// SetRecovery puts the node in recovery: unlocked, its store not loaded.
func (n *Node) SetRecovery() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.locked, n.recovery = true, true
}

// SetNetwork maps a network token to a genesis hash, or unmaps it for "".
func (n *Node) SetNetwork(token, genesis string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if genesis == "" {
		delete(n.networks, token)
		return
	}
	n.networks[token] = genesis
}

// AddKeyType enables a key type.
func (n *Node) AddKeyType(info signerapi.KeyTypeInfo) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.keyTypes = append(n.keyTypes, info)
}

// AddKey holds a key generated by generatedBy from req, with req's label,
// and returns it: a witness key for a witness type, an account otherwise,
// its selector derived from the label and a counter. The key records what
// its type declares now, with the cosigner, rekey authority and rekey-to
// list req gives; its listing shows the recipients and no other parameter,
// where a node's also shows a cosigner's public key, and no LogicSig's
// authorization kind or resources. A rotating account lists no public key.
func (n *Node) AddKey(generatedBy string, req signerapi.AdminGenerateRequest) signerapi.KeyInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.addKey(generatedBy, req)
}

func (n *Node) addKey(generatedBy string, req signerapi.AdminGenerateRequest) signerapi.KeyInfo {
	n.generated++
	digest := sha512.Sum512_256([]byte(fmt.Sprintf("fakenode:%s:%d", req.Label, n.generated)))
	info := signerapi.KeyInfo{KeyType: req.KeyType, Label: req.Label, GeneratedBy: generatedBy}
	if recipients, ok := req.Parameters[boundary.ParameterRecipients]; ok {
		info.Parameters = map[string]string{boundary.ParameterRecipients: recipients}
	}
	if size, ok := witness.PublicKeySize(req.KeyType); ok {
		public := make([]byte, size)
		for i := range public {
			public[i] = digest[i%len(digest)]
		}
		info.IsWitnessKey = true
		info.PublicKeyHex = hex.EncodeToString(public)
		info.Address, _ = witness.ID(req.KeyType, public)
	} else {
		info.Address = types.Address(digest).String()
		info.PublicKeyHex = hex.EncodeToString(digest[:])
	}
	if req.KeyType == "native.ed25519" {
		info.AuthorizationKind = string(algorithm.AuthorizationEd25519)
	}
	for _, kt := range n.keyTypes {
		if kt.KeyType == req.KeyType {
			info.ValidRekeyTarget, info.SigningFlow = kt.ValidRekeyTarget, kt.SigningFlow
		}
	}
	if info.SigningFlow == signerapi.SigningFlowRotating1 {
		info.PublicKeyHex = ""
	}
	if req.Parameters[boundary.ParameterCosigner] != "" {
		info.SigningFlow = signerapi.SigningFlowCosigned2
	}
	info.Host = n.hostOf(req)
	if info.Host != nil && info.Host.Cosigner != nil {
		info.Host.Cosigner.PublicKeyHex = hex.EncodeToString(digest[:])
	}
	if info.Host != nil && info.Host.RekeyList != nil {
		info.Host.RekeyList.RootHex = hex.EncodeToString(digest[:])
	}
	n.keys = append(n.keys, heldKey{info: info, request: req})
	n.revision++
	return info
}

// hostOf is the contract of the account req creates, as prepare gives it:
// less the cosigner's public key and the rekey-to list's root, which only a
// held key lists.
func (n *Node) hostOf(req signerapi.AdminGenerateRequest) *signerapi.HostInfo {
	var host *signerapi.HostInfo
	for _, kt := range n.keyTypes {
		if kt.KeyType == req.KeyType && kt.Host != nil {
			declared := *kt.Host
			host = &declared
		}
	}
	// A rekey-to list is a fact beside the authority: under only_these the
	// host refuses every other rekey.
	switch req.Parameters[boundary.ParameterRekeyAuthority] {
	case boundary.RekeyRefused:
		host = &signerapi.HostInfo{Rekey: boundary.RekeyRefused}
	case boundary.RekeyOnlyThese:
		host = &signerapi.HostInfo{Rekey: boundary.RekeyRefused, RekeyList: &signerapi.HostRekeyListInfo{}}
	case boundary.RekeySpendingKey:
		host = &signerapi.HostInfo{Rekey: boundary.RekeySpendingKey}
	case boundary.RekeyPlusCosigned:
		host = &signerapi.HostInfo{Rekey: boundary.RekeySpendingKey, RekeyList: &signerapi.HostRekeyListInfo{}}
	}
	if id := req.Parameters[boundary.ParameterCosigner]; id != "" {
		if host == nil {
			host = &signerapi.HostInfo{}
		}
		host.Cosigner = &signerapi.HostCosignerInfo{ComponentKeyID: id}
	}
	if effects := req.Parameters[boundary.ParameterSpendEffects]; effects != "" && host != nil {
		maxFee := uint64(50_000)
		host.Bounds = &signerapi.HostBoundsInfo{SpendEffects: strings.Split(effects, ","), MaxFee: &maxFee}
	}
	return host
}

// EditKey changes a held key's listing.
func (n *Node) EditKey(address string, edit func(*signerapi.KeyInfo)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.keys {
		if n.keys[i].info.Address == address {
			edit(&n.keys[i].info)
		}
	}
}

// AddCosigner imports a cosigner reference.
func (n *Node) AddCosigner(name, keyType, witnessKeyID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cosigners = append(n.cosigners, signerapi.CosignerReferenceInfo{Name: name, ComponentKeyType: keyType, ComponentKeyID: witnessKeyID})
}

// SetPolicy puts doc in place for selector, a key's address or "default".
func (n *Node) SetPolicy(selector, doc string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.docs[selector] = doc
}

// AddAsset adds an asset the operator confirmed to the node's ASA set.
func (n *Node) AddAsset(network string, assetID uint64, name, unitName string, decimals uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.addAsset(network, assetID, name, unitName, decimals)
}

// SetLookup is what the node's algod reports for an asset.
func (n *Node) SetLookup(observation signerapi.AssetObservation) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lookups[lookupKey{observation.Network, observation.AssetID}] = observation
}

// AuthorizerRound is the round every authorizer read answers at.
const AuthorizerRound = 41_000_000

// Rekey has the node's algod name authorizer as account's on network, as
// after a rekey; "" leaves the account one it cannot read.
func (n *Node) Rekey(network, account, authorizer string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.authorizers[accountKey{network, account}] = authorizer
}

// SetComparison answers every comparison with a held key with response,
// in place of comparing.
func (n *Node) SetComparison(address string, response signerapi.AdminGenerateCompareResponse) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.comparisons[address] = response
}

// AddChange records one of the agent's changes, newest last, or replaces the
// one with its ID. A policies change is filed on the base its content names,
// or on the node's own now; one replaced keeps its base. The node decides
// itself which pending changes it lists as stale.
func (n *Node) AddChange(change signerapi.Change) {
	n.mu.Lock()
	defer n.mu.Unlock()
	i := slices.IndexFunc(n.changes, func(c filedChange) bool { return c.change.ID == change.ID })
	if i < 0 {
		context := n.policyContext()
		n.changes = append(n.changes, filedChange{policySet: context.PolicySetSHA256, snapshot: context.SnapshotSHA256})
		i = len(n.changes) - 1
	}
	filed := &n.changes[i]
	if change.Policies != nil {
		filed.policySet, filed.snapshot = change.Policies.BasePolicySetSHA256, change.Policies.BaseSnapshotSHA256
		change.Policies = nil // a list shows no content
	}
	filed.change = change
}

// Changes are the agent's changes as the node lists them, oldest first.
func (n *Node) Changes() []signerapi.Change {
	n.mu.Lock()
	defer n.mu.Unlock()
	changes := make([]signerapi.Change, len(n.changes))
	for i, c := range n.changes {
		changes[i] = c.change
	}
	return changes
}

// stale reports whether the node has moved from a pending change's base: its
// policy set or snapshot, for an asset the network's chain or an asset set
// without it, for a reference a library that uses neither its name nor its
// witness. A change of a kind the fake does not know is as the test gives it.
func (n *Node) stale(c filedChange) bool {
	if c.change.State != signerapi.ChangeStatePending {
		return false
	}
	context := n.policyContext()
	switch c.change.Kind {
	case signerapi.ChangeKindPolicies:
		return c.policySet != context.PolicySetSHA256 || c.snapshot != context.SnapshotSHA256
	case signerapi.ChangeKindAsset:
		asset := c.change.Asset
		return n.networks[asset.Network] != asset.GenesisHash || slices.ContainsFunc(context.Assets, func(held signerapi.PolicyAsset) bool {
			return held.GenesisHash == asset.GenesisHash && held.AssetID == asset.AssetID
		})
	case signerapi.ChangeKindReference:
		ref := c.change.Reference
		return slices.ContainsFunc(n.cosigners, func(held signerapi.CosignerReferenceInfo) bool {
			return held.Name == ref.Name || held.ComponentKeyID == ref.WitnessKeyID
		})
	}
	return c.change.Stale
}

// Fail answers every request for path with status and code.
func (n *Node) Fail(path string, status int, code string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.failures[path] = failure{status: status, code: code}
}

// OnRead calls hook before answering each request that writes nothing,
// outside the node's lock, so the hook may change the node.
func (n *Node) OnRead(hook func(path string)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onRead = hook
}

// EditContext changes the policy context the node reports, and nothing it
// answers by.
func (n *Node) EditContext(edit func(*signerapi.PolicyContextResponse)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.editContext = edit
}

// SetNextCursor makes every change list give cursor for its next page.
func (n *Node) SetNextCursor(cursor string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextCursor = cursor
}

// BumpRevision moves the keyset revision, as a key's generation or
// deletion does.
func (n *Node) BumpRevision() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.revision++
}

// Unanswered lists the requests the node answers none of, as "METHOD path".
func (n *Node) Unanswered() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.unanswered)
}

// policyContext is the node's policy context and digests, as
// GET /policy/context answers.
func (n *Node) policyContext() signerapi.PolicyContextResponse {
	byHash := map[string]string{}
	for token, hash := range n.networks {
		byHash[hash] = token
	}
	resolver, err := apconfig.GenesisHashNetworkResolverOf(byHash)
	if err != nil {
		panic(err)
	}
	set, err := asaset.New(n.assets)
	if err != nil {
		panic(err)
	}
	ctx, err := policycontext.New(n.role, resolver, set)
	if err != nil {
		panic(err)
	}
	response := signerapi.PolicyContextResponse{NodeRole: string(n.role), RulesVersion: ctx.RulesVersion(), ContextSHA256: ctx.SHA256()}
	tokens := make([]string, 0, len(n.networks))
	for token := range ctx.Networks() {
		tokens = append(tokens, token)
	}
	slices.Sort(tokens)
	for _, token := range tokens {
		genesis, _ := ctx.Chain(token)
		response.Networks = append(response.Networks, signerapi.PolicyNetwork{Network: token, GenesisHash: genesis.String()})
	}
	for _, a := range ctx.Assets().Assets() {
		token, _ := ctx.Network(a.Genesis)
		response.Assets = append(response.Assets, signerapi.PolicyAsset{
			Network: token, GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin),
		})
	}
	digests := make([]policy.DocumentDigest, 0, len(n.docs))
	for selector, doc := range n.docs {
		digests = append(digests, policy.DocumentDigest{Key: selector, SHA256: sha256Hex(doc)})
	}
	response.PolicySetSHA256 = policy.PolicySetSHA256OfDigests(digests)
	response.SnapshotSHA256 = policycontext.SnapshotSHA256(response.ContextSHA256, response.PolicySetSHA256)
	return response
}

// ServeHTTP answers the agent's routes.
func (n *Node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := r.Method + " " + r.URL.Path
	n.mu.Lock()
	onRead, onWrite, serveWrite := n.onRead, n.onWrite, n.writeRoute(route)
	if serveWrite != nil {
		n.writes = append(n.writes, route)
	}
	n.mu.Unlock()
	switch {
	case serveWrite != nil && onWrite != nil:
		onWrite(route)
	case serveWrite == nil && onRead != nil:
		onRead(r.URL.Path)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if f, ok := n.failures[r.URL.Path]; ok {
		writeError(w, f.status, f.code)
		return
	}
	role := string(n.heldAs)
	caller := auth.Identity{ID: Principal, Role: auth.RoleAgent}
	if identity, ok := auth.ConnIdentityFromContext(r.Context()); ok {
		role = string(identity.Role)
		caller = auth.Identity{ID: identity.Role.PrincipalID(identity.KeyFingerprint), Role: identity.Role}
	}
	owns := func(key heldKey) bool { return caller.OwnsKey(key.info.GeneratedBy) }
	if serveWrite != nil {
		n.serveFaulty(w, route, func(w http.ResponseWriter) {
			if n.locked {
				writeError(w, http.StatusForbidden, signerapi.ErrCodeLocked)
				return
			}
			serveWrite(w, r, caller)
		})
		return
	}
	switch {
	case route == "GET /status":
		state, count := "unlocked", len(n.keys)
		if n.locked {
			state, count = "locked", 0
		}
		if n.recovery {
			state = "recovery"
		}
		writeJSON(w, signerapi.StatusResponse{
			NodeRole: string(n.role), Role: role, AgentChanges: n.agentChanges, State: state,
			SignerLocked: n.locked, KeyCount: count, KeysetRevision: n.revision, BuildVersion: "fake",
		})
	case route == "GET /keytypes":
		writeJSON(w, signerapi.KeyTypesResponse{KeyTypes: n.keyTypes})
	case route == "GET /cosigners":
		writeJSON(w, signerapi.CosignersResponse{Cosigners: append([]signerapi.CosignerReferenceInfo{}, n.cosigners...)})
	case n.locked:
		writeError(w, http.StatusForbidden, signerapi.ErrCodeLocked)
	case route == "GET /keys":
		response := signerapi.KeysResponse{Keys: []signerapi.KeyInfo{}}
		for _, key := range n.keys {
			response.Keys = append(response.Keys, key.info)
		}
		writeJSON(w, response)
	case route == "GET /policy/context":
		response := n.policyContext()
		if n.editContext != nil {
			n.editContext(&response)
		}
		writeJSON(w, response)
	case route == "GET /policy/default":
		n.servePolicy(w, r, policy.DefaultKey, owns)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/policy/keys/"):
		n.servePolicy(w, r, strings.TrimPrefix(r.URL.Path, "/policy/keys/"), owns)
	case route == "GET /changes":
		n.serveChanges(w, r)
	case strings.HasPrefix(route, "GET /changes/"):
		n.serveChange(w, strings.TrimPrefix(r.URL.Path, "/changes/"))
	case route == "POST /admin/generate/prepare":
		n.serveFaulty(w, route, func(w http.ResponseWriter) { n.servePrepare(w, r) })
	case route == "POST /admin/generate/compare":
		n.serveCompare(w, r, owns)
	case route == "POST /assets/lookup":
		n.serveLookup(w, r)
	case route == "POST /accounts/authorizers":
		n.serveAuthorizers(w, r, owns)
	default:
		n.unanswered = append(n.unanswered, route)
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
	}
}

// serveChanges answers a page of the changes, newest first, after the one
// the cursor names.
func (n *Node) serveChanges(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 100 {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	}
	changes := make([]signerapi.Change, len(n.changes))
	for i, c := range n.changes {
		c.change.Stale = n.stale(c)
		changes[len(changes)-1-i] = c.change
	}
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		changes = changes[slices.IndexFunc(changes, func(c signerapi.Change) bool { return c.ID == cursor })+1:]
	}
	page := signerapi.ChangeListResponse{Changes: append([]signerapi.Change{}, changes[:min(limit, len(changes))]...)}
	if len(changes) > limit {
		page.NextCursor = changes[limit-1].ID
	}
	if n.nextCursor != "" {
		page.NextCursor = n.nextCursor
	}
	writeJSON(w, page)
}

// serveChange answers one change, with a policies change's content while it is
// open.
func (n *Node) serveChange(w http.ResponseWriter, id string) {
	i := slices.IndexFunc(n.changes, func(c filedChange) bool { return c.change.ID == id })
	if i < 0 {
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
		return
	}
	c := n.changes[i]
	open := c.change.State == signerapi.ChangeStatePending || c.change.State == signerapi.ChangeStateApplying
	if open && c.request != nil {
		c.change.Policies = c.request.Policies
	}
	writeJSON(w, signerapi.ChangeResponse{Change: c.change})
}

// held is the key at address, if the node holds it.
func (n *Node) held(address string) (heldKey, bool) {
	i := slices.IndexFunc(n.keys, func(k heldKey) bool { return k.info.Address == address })
	if i < 0 {
		return heldKey{}, false
	}
	return n.keys[i], true
}

func (n *Node) servePolicy(w http.ResponseWriter, r *http.Request, selector string, owns func(heldKey) bool) {
	if selector != policy.DefaultKey {
		key, ok := n.held(selector)
		switch {
		case !ok:
			writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
			return
		case !owns(key):
			writeError(w, http.StatusForbidden, signerapi.ErrCodeForbidden)
			return
		}
	}
	context := n.policyContext()
	if snapshot := r.URL.Query().Get("snapshot"); snapshot != "" && snapshot != context.SnapshotSHA256 {
		writeError(w, http.StatusConflict, signerapi.ErrCodePolicySnapshotChanged)
		return
	}
	source, doc := signerapi.PolicySourceOwn, n.docs[selector]
	if _, own := n.docs[selector]; !own || selector == policy.DefaultKey {
		source, doc = signerapi.PolicySourceDefault, n.docs[policy.DefaultKey]
	}
	writeJSON(w, signerapi.PolicyDocumentResponse{
		Selector: selector, Source: source, Document: doc, SHA256: sha256Hex(doc), SnapshotSHA256: context.SnapshotSHA256,
	})
}

// serveCompare compares a held key with the one a request would generate,
// as a node does, but for the definition: a node records a digest of the
// program a key was made from, and names that fact too when it differs.
func (n *Node) serveCompare(w http.ResponseWriter, r *http.Request, owns func(heldKey) bool) {
	var req signerapi.AdminGenerateCompareRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Label == "" {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	}
	if response, ok := n.comparisons[req.Address]; ok {
		writeJSON(w, response)
		return
	}
	key, ok := n.held(req.Address)
	switch {
	case !ok:
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
	case !owns(key):
		writeError(w, http.StatusForbidden, signerapi.ErrCodeForbidden)
	case slices.ContainsFunc(n.keys, func(k heldKey) bool { return k.info.Label == req.Label && k.info.Address != req.Address }):
		writeError(w, http.StatusConflict, signerapi.ErrCodeLabelInUse)
	case n.refusesParameters(req.AdminGenerateRequest):
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	default:
		writeJSON(w, compareKey(key, req.AdminGenerateRequest))
	}
}

// refusesParameters reports whether generation refuses req for a parameter
// its key type does not take: one it does not list, but for the cosigner of a
// type that takes one.
func (n *Node) refusesParameters(req signerapi.AdminGenerateRequest) bool {
	for _, kt := range n.keyTypes {
		if kt.KeyType != req.KeyType {
			continue
		}
		for name := range req.Parameters {
			if name == boundary.ParameterCosigner && len(kt.CosignerComponentKeyTypes) > 0 {
				continue
			}
			if !slices.ContainsFunc(kt.CreationParams, func(p signerapi.CreationParamInfo) bool { return p.Name == name }) {
				return true
			}
		}
	}
	return false
}

func compareKey(key heldKey, req signerapi.AdminGenerateRequest) signerapi.AdminGenerateCompareResponse {
	if key.info.KeyType != req.KeyType {
		return signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonDiffers,
			Differences: []signerapi.ComparisonDifference{{Fact: signerapi.ComparisonFactKeyType}}}
	}
	// A rotating key does not show what it was made from.
	held, mismatch := key.request.Parameters, signerapi.ComparisonDiffers
	if key.info.SigningFlow == signerapi.SigningFlowRotating1 {
		held, mismatch = nil, signerapi.ComparisonUnverifiable
	}
	names := map[string]bool{}
	for _, params := range []map[string]string{held, req.Parameters} {
		for name := range params {
			names[name] = true
		}
	}
	answer := signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch}
	for _, name := range sortedKeys(names) {
		recorded, heldOK := held[name]
		asked, askedOK := req.Parameters[name]
		if recorded != asked || heldOK != askedOK {
			answer.Result = mismatch
			answer.Differences = append(answer.Differences, signerapi.ComparisonDifference{Fact: signerapi.ComparisonFactParameter, Name: name})
		}
	}
	return answer
}

func (n *Node) serveLookup(w http.ResponseWriter, r *http.Request) {
	var req signerapi.AssetLookupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	}
	if n.chainReads++; n.chainReads > chainReadsPerMinute {
		writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
		return
	}
	for _, a := range n.policyContext().Assets {
		if a.Network == req.Network && a.AssetID == req.AssetID {
			writeError(w, http.StatusConflict, signerapi.ErrCodeAssetInSet)
			return
		}
	}
	observation, ok := n.lookups[lookupKey{req.Network, req.AssetID}]
	if !ok {
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
		return
	}
	writeJSON(w, signerapi.AssetLookupResponse{Asset: observation})
}

func (n *Node) serveAuthorizers(w http.ResponseWriter, r *http.Request, owns func(heldKey) bool) {
	var req signerapi.AccountAuthorizersRequest
	genesis := ""
	if json.NewDecoder(r.Body).Decode(&req) == nil && req.Validate() == nil {
		genesis = n.networks[req.Network]
	}
	i := slices.IndexFunc(n.keys, func(k heldKey) bool { return k.info.Address == req.Key })
	switch {
	case genesis == "":
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	case i < 0:
		writeError(w, http.StatusNotFound, signerapi.ErrCodeNotFound)
		return
	case !owns(n.keys[i]):
		writeError(w, http.StatusForbidden, signerapi.ErrCodeForbidden)
		return
	case n.chainReads+len(req.Accounts) > chainReadsPerMinute:
		writeError(w, http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
		return
	}
	n.chainReads += len(req.Accounts)
	response := signerapi.AccountAuthorizersResponse{Network: req.Network, GenesisHash: genesis, Round: AuthorizerRound, Accounts: []signerapi.AccountAuthorizer{}, Unread: []string{}}
	for _, account := range req.Accounts {
		authorizer, rekeyed := n.authorizers[accountKey{req.Network, account}]
		switch {
		case !rekeyed:
			authorizer = account
		case authorizer == "":
			response.Unread = append(response.Unread, account)
			continue
		}
		response.Accounts = append(response.Accounts, signerapi.AccountAuthorizer{Address: account, Authorizer: authorizer})
	}
	if len(response.Accounts) == 0 {
		writeError(w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
		return
	}
	writeJSON(w, response)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sha256Hex(doc string) string {
	return policy.PolicySHA256([]byte(doc))
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeErrorMessage(w, status, code, "fake node: "+code)
}

func writeErrorMessage(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(signerapi.ErrorResponse{Error: message, Code: code})
}
