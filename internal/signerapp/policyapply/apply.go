// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package policyapply owns the rules for checking and committing a change to
// a node's policy documents. The online admin service and the offline rescue
// workflow both apply policy through it, so the two paths cannot drift.
package policyapply

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/asasetstore"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policyadmission"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// Operation is the generation manifest operation for a policy apply.
const Operation = "policy-apply"

// MaxPolicies caps a node's per-key policy documents. Together with the
// credential caps it bounds the get_policy summary, which lists every
// document and every key's coverage, to one admin frame.
const MaxPolicies = 8192

// Env is the node context a policy change is checked and committed in.
type Env struct {
	Role     noderole.Role
	DataDir  string
	Config   *serverconfig.ServerConfig
	KeyPaths storepaths.Paths
	HeldKeys map[string]bool // key selectors the node holds
	Keyring  *crypto.Keyring
	// ASASet is the node's ASA set, for the admission checks; nil skips them.
	ASASet *asaset.Set
	// Networks is the node's network mapping. Its zero value means the one
	// built from Config, so callers that hold the node's resolver pass it
	// and the context has one source.
	Networks apconfig.GenesisHashNetworkResolver
	// SourceTokens looks up the bindings of a policy selector's tokens: the
	// live token index on a live check, for a session that may read token
	// names (policy.update), and the token files on a rescue. nil, or a
	// lookup that does not know, skips the missing-token advisory.
	SourceTokens SourceTokenBindings
}

// SourceTokenBindings returns the binding of each token selector holds, by
// source name, and known: false when which tokens selector has is not known.
type SourceTokenBindings func(selector string) (bindings map[string]policy.ExternalTokenBinding, known bool)

// SourceTokenBindingsOf looks bindings up in those of every selector with a
// token: a selector it does not list has none. A nil map knows nothing, and
// gives a nil lookup.
func SourceTokenBindingsOf(all policy.ExternalTokenBindings) SourceTokenBindings {
	if all == nil {
		return nil
	}
	return func(selector string) (map[string]policy.ExternalTokenBinding, bool) { return all[selector], true }
}

// Error is a policy request failure with a stable result code.
type Error struct {
	Code string
	Msg  string
}

func (e Error) Error() string { return e.Msg }

// Code returns err's result code, or fallback when err carries none.
func Code(err error, fallback string) string {
	var pe Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return fallback
}

// Candidate builds and compiles the policy that would result from applying
// docs and removals to current. Invalid documents are returned as problems;
// malformed requests are returned as errors. The layout is the same on both
// node roles: the default plus zero or more per-key documents. The default
// can be replaced but never removed.
func Candidate(env Env, current *policyruntime.NodePolicy, docs []adminproto.PolicyDocument, remove []string) (*policyruntime.NodePolicy, []adminproto.PolicyProblem, error) {
	if env.Role != noderole.RoleSigner && env.Role != noderole.RoleCosigner {
		return nil, nil, Error{protocol.ResultCodePolicyUnavailable, fmt.Sprintf("unsupported node role %q", env.Role)}
	}
	if len(docs) == 0 && len(remove) == 0 {
		return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, "the request changes no documents"}
	}
	byKey := make(map[string]policy.StoredDocument)
	if current != nil {
		for _, doc := range current.Documents {
			byKey[doc.Key] = doc
		}
	}
	seen := map[string]bool{}
	for _, key := range remove {
		if key == policy.DefaultKey {
			return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, "the node default cannot be removed; apply a new one instead"}
		}
		if err := storepaths.ValidatePolicySelector(key); err != nil {
			return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, err.Error()}
		}
		if _, ok := byKey[key]; !ok {
			return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, fmt.Sprintf("cannot remove the policy for %s: it has none of its own", key)}
		}
		seen[key] = true
		delete(byKey, key)
	}
	for _, doc := range docs {
		if doc.Key != policy.DefaultKey {
			if err := storepaths.ValidatePolicySelector(doc.Key); err != nil {
				return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, err.Error()}
			}
		}
		if seen[doc.Key] {
			return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, fmt.Sprintf("the policy for %s is listed twice or both replaced and removed", doc.Key)}
		}
		seen[doc.Key] = true
		byKey[doc.Key] = policy.StoredDocument{Key: doc.Key, Bytes: []byte(doc.Document)}
	}
	if _, ok := byKey[policy.DefaultKey]; !ok {
		return nil, nil, Error{protocol.ResultCodeInvalidPolicyRequest, "the node has no default policy; apply one with key \"default\""}
	}
	if len(byKey)-1 > MaxPolicies {
		return nil, nil, Error{protocol.ResultCodePolicySetTooLarge, fmt.Sprintf(
			"the change leaves %d key policy documents; a node holds at most %d", len(byKey)-1, MaxPolicies)}
	}
	var resulting []policy.StoredDocument
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		resulting = append(resulting, byKey[key])
	}

	var problems []adminproto.PolicyProblem
	decoded := make([]*policy.PolicyV1, len(docs))
	for i, doc := range docs {
		var err error
		if decoded[i], err = policy.DecodePolicyV1([]byte(doc.Document), doc.Key, env.Role); err != nil {
			problems = append(problems, documentProblem(doc.Key, err))
		}
	}
	if len(problems) > 0 {
		return nil, problems, nil
	}
	// Admission applies to what is submitted, and only to that: a stored
	// document the change leaves alone keeps its meaning and never blocks the
	// change, while a document submitted again, even unchanged, must pass.
	// Removals need no repair first.
	ctx, err := NodeContext(env)
	if err != nil {
		return nil, nil, Error{protocol.ResultCodePolicyContextUnavailable, fmt.Sprintf("the node's policy context is unavailable: %v", err)}
	}
	for i, doc := range docs {
		problems = append(problems, admissionProblems(ctx, doc.Key, decoded[i])...)
	}
	if len(problems) > 0 {
		return nil, problems, nil
	}
	candidate, err := policyruntime.Compile(env.Role, env.Config, resulting, ctx)
	if err != nil {
		return nil, []adminproto.PolicyProblem{{Message: err.Error()}}, nil
	}
	return candidate, nil, nil
}

// Check validates a candidate change and reports the key coverage it would
// leave: advisories for each submitted document and documents for keys the
// node does not hold.
func Check(env Env, current *policyruntime.NodePolicy, req adminproto.CheckPolicyRequest) adminproto.CheckPolicyResult {
	candidate, problems, err := Candidate(env, current, req.Documents, req.Remove)
	if err != nil {
		return adminproto.CheckPolicyResult{Code: Code(err, protocol.ResultCodePolicyCheckFailed), Error: err.Error()}
	}
	result := adminproto.CheckPolicyResult{Success: true, Valid: len(problems) == 0, Errors: problems}
	if candidate != nil {
		for _, doc := range req.Documents {
			result.Warnings = append(result.Warnings, advisoryWarnings(env, doc)...)
		}
		result.Warnings = append(result.Warnings, CoverageWarnings(KeyStatus(env.HeldKeys, candidate))...)
	}
	result.Errors, result.Warnings = BoundProblems(result.Errors, result.Warnings)
	return result
}

// PresetProblems checks a document an operator saves as one of the node's
// presets. It must decode as the node's default for env.Role; what
// admission would refuse on the node today, and the document's advisories,
// are warnings, since a preset is starting text, and a document started
// from it is checked again as any document is when it is applied.
func PresetProblems(env Env, document []byte) (errs, warnings []adminproto.PolicyProblem, err error) {
	doc := adminproto.PolicyDocument{Key: policy.DefaultKey, Document: string(document)}
	decoded, decodeErr := policy.DecodePolicyV1(document, policy.DefaultKey, env.Role)
	if decodeErr != nil {
		errs, warnings = BoundProblems([]adminproto.PolicyProblem{documentProblem(doc.Key, decodeErr)}, nil)
		return errs, warnings, nil
	}
	ctx, err := NodeContext(env)
	if err != nil {
		return nil, nil, Error{protocol.ResultCodePolicyContextUnavailable, fmt.Sprintf("the node's policy context is unavailable: %v", err)}
	}
	warnings = append(admissionProblems(ctx, doc.Key, decoded), advisoryWarnings(env, doc)...)
	errs, warnings = BoundProblems(nil, warnings)
	return errs, warnings, nil
}

// Diagnostics are bounded so a response always fits one admin frame: a
// valid document can produce tens of thousands of findings.
const (
	// MaxResponseProblems caps the errors and warnings one response carries.
	MaxResponseProblems = 256
	// MaxProblemTextBytes caps one problem's message and pointer.
	MaxProblemTextBytes = 512
)

// BoundProblems keeps at most MaxResponseProblems errors and warnings,
// errors first, truncates long messages and pointers, and ends the warnings
// with a note of how many were left out.
func BoundProblems(errs, warnings []adminproto.PolicyProblem) ([]adminproto.PolicyProblem, []adminproto.PolicyProblem) {
	total := len(errs) + len(warnings)
	keptErrs := boundList(errs, MaxResponseProblems)
	keptWarnings := boundList(warnings, MaxResponseProblems-len(keptErrs))
	if omitted := total - len(keptErrs) - len(keptWarnings); omitted > 0 {
		keptWarnings = append(keptWarnings, adminproto.PolicyProblem{
			Message: fmt.Sprintf("%d more problem(s) omitted from this response; fix those shown and check again", omitted),
		})
	}
	return keptErrs, keptWarnings
}

func boundList(problems []adminproto.PolicyProblem, limit int) []adminproto.PolicyProblem {
	if limit < 0 {
		limit = 0
	}
	if len(problems) > limit {
		problems = problems[:limit]
	}
	out := make([]adminproto.PolicyProblem, len(problems))
	for i, p := range problems {
		p.Message = TruncateText(p.Message, MaxProblemTextBytes)
		p.Pointer = TruncateText(p.Pointer, MaxProblemTextBytes)
		out[i] = p
	}
	return out
}

// TruncateText cuts s to at most limit bytes at a character boundary,
// marking the cut.
func TruncateText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// admissionProblems reports what a submitted document names that the node
// ctx describes does not know: a network outside its mapping, an asset
// outside its ASA set, a direct asa:<id> route term over several networks,
// and a route with no asset on one of its networks. A submitted document is
// refused for any of them.
func admissionProblems(ctx *policycontext.Context, key string, decoded *policy.PolicyV1) []adminproto.PolicyProblem {
	found := policyadmission.Check(decoded, ctx)
	out := make([]adminproto.PolicyProblem, 0, len(found))
	for _, p := range found {
		out = append(out, adminproto.PolicyProblem{Key: key, Pointer: p.Pointer, Message: p.Message})
	}
	return out
}

// NodeContext is the node's policy context: its role, its network mapping
// (the built-in networks plus the configured custom ones), and its ASA set.
func NodeContext(env Env) (*policycontext.Context, error) {
	networks := env.Networks
	if len(networks.Map()) == 0 {
		var custom map[string]string
		if env.Config != nil {
			custom = env.Config.GenesisHashNetworks
		}
		var err error
		if networks, err = apconfig.NewGenesisHashNetworkResolver(custom); err != nil {
			return nil, err
		}
	}
	set := env.ASASet
	if set == nil {
		set = asaset.Empty()
	}
	return policycontext.New(env.Role, networks, set)
}

// Snapshot is the node's composite snapshot: its policy set and its context
// digested together. Any change to the documents, the ASA set or the network
// mapping changes it.
func Snapshot(env Env, np *policyruntime.NodePolicy) (*policycontext.Context, string, error) {
	ctx, err := NodeContext(env)
	if err != nil {
		return nil, "", err
	}
	return ctx, policycontext.SnapshotSHA256(ctx.SHA256(), np.SetSHA256()), nil
}

// ContextView projects the node's context, with its digests, for the admin
// surface.
func ContextView(env Env, np *policyruntime.NodePolicy) adminproto.PolicyContextView {
	if np == nil || env.ASASet == nil {
		return adminproto.PolicyContextView{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	ctx, snapshot, err := Snapshot(env, np)
	if err != nil {
		return adminproto.PolicyContextView{Code: protocol.ResultCodePolicyContextUnavailable, Error: err.Error()}
	}
	view := adminproto.PolicyContextView{
		Success:         true,
		NodeRole:        string(ctx.Role()),
		RulesVersion:    ctx.RulesVersion(),
		ContextSHA256:   ctx.SHA256(),
		PolicySetSHA256: np.SetSHA256(),
		SnapshotSHA256:  snapshot,
	}
	tokens := map[asaset.GenesisHash]string{}
	for token, genesis := range ctx.Networks() {
		tokens[genesis] = token
		view.Networks = append(view.Networks, adminproto.PolicyNetwork{Network: token, GenesisHash: genesis.String()})
	}
	sort.Slice(view.Networks, func(i, j int) bool { return view.Networks[i].Network < view.Networks[j].Network })
	for _, a := range ctx.Assets().Assets() {
		view.Assets = append(view.Assets, adminproto.ASAInfo{
			Network: tokens[a.Genesis], GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin),
		})
	}
	return view
}

// advisoryWarnings reports a valid document's surprising shapes, and each
// source it declares a token for that its selector has none of.
func advisoryWarnings(env Env, doc adminproto.PolicyDocument) []adminproto.PolicyProblem {
	decoded, err := policy.DecodePolicyV1([]byte(doc.Document), doc.Key, env.Role)
	if err != nil {
		return nil
	}
	advisories := decoded.Advisories()
	if env.SourceTokens != nil {
		if bindings, known := env.SourceTokens(doc.Key); known {
			advisories = append(advisories, decoded.MissingTokenAdvisories(bindings)...)
		}
	}
	out := make([]adminproto.PolicyProblem, 0, len(advisories))
	for _, a := range advisories {
		out = append(out, adminproto.PolicyProblem{Key: doc.Key, Pointer: a.Pointer, Message: a.Message})
	}
	return out
}

// Outcome is the result of Commit.
type Outcome struct {
	// GenerationID is the committed generation, empty when the change left
	// the policy unchanged.
	GenerationID string
	// Uncertain means the commit may have landed but could not be confirmed
	// (genstore.RootCommitUncertain); the caller must block signing pending
	// reconciliation.
	Uncertain bool
	Problems  []adminproto.PolicyProblem
	// BasePolicySetSHA256 is the verified active policy set the change was
	// applied to, and PolicySetSHA256 the set it leaves (the same set when
	// it changed nothing). Both are empty until the active set is verified,
	// and PolicySetSHA256 until the change is valid.
	BasePolicySetSHA256 string
	PolicySetSHA256     string
}

// Commit verifies the active policy, checks the concurrency base, validates
// the change, and mints one generation carrying it. The caller holds the store
// mutation lock and env.Keyring.
func Commit(env Env, req adminproto.ApplyPolicyRequest) (Outcome, error) {
	if strings.TrimSpace(req.ExpectedPolicySetSHA256) == "" {
		return Outcome{}, Error{protocol.ResultCodeExpectedPolicySetSHA256Required, "apply requires the policy_set_sha256 of the policy it replaces"}
	}
	active, err := genstore.ResolveStoreRootWithKeyring(env.KeyPaths, env.Keyring)
	if err != nil {
		return Outcome{}, Error{protocol.ResultCodePolicyVerifyFailed, fmt.Sprintf("resolve active generation: %v", err)}
	}
	current, err := policyruntime.Load(env.Role, env.Config, active, env.Keyring)
	if err != nil {
		return Outcome{}, Error{protocol.ResultCodePolicyVerifyFailed, fmt.Sprintf("verify active policy: %v", err)}
	}
	if !strings.EqualFold(req.ExpectedPolicySetSHA256, current.SetSHA256()) {
		return Outcome{}, Error{protocol.ResultCodePolicySnapshotChanged, "active policy changed; reload it and try again"}
	}
	// The review covered the policy and its context: the ASA set and the
	// network mapping it was checked and rendered against.
	if strings.TrimSpace(req.ExpectedSnapshotSHA256) == "" {
		return Outcome{}, Error{protocol.ResultCodeExpectedSnapshotSHA256Required, "apply requires the snapshot_sha256 of the policy and context it was reviewed against"}
	}
	set, err := asasetstore.Load(active, env.Keyring)
	if err != nil {
		return Outcome{}, Error{protocol.ResultCodePolicyVerifyFailed, fmt.Sprintf("verify active asa set: %v", err)}
	}
	reviewEnv := env
	reviewEnv.ASASet = set
	if _, snapshot, err := Snapshot(reviewEnv, current); err != nil {
		return Outcome{}, Error{protocol.ResultCodePolicyContextUnavailable, err.Error()}
	} else if !strings.EqualFold(req.ExpectedSnapshotSHA256, snapshot) {
		return Outcome{}, Error{protocol.ResultCodePolicySnapshotChanged, "the node's ASA set or network mapping changed since this change was reviewed; review it again"}
	}
	// Admission is checked against the same verified set the snapshot was.
	candidate, problems, err := Candidate(reviewEnv, current, req.Documents, req.Remove)
	if err != nil {
		return Outcome{}, err
	}
	if len(problems) > 0 {
		// An apply result carries errors only, so the omission note goes
		// with them.
		bounded, note := BoundProblems(problems, nil)
		return Outcome{Problems: append(bounded, note...)}, Error{protocol.ResultCodePolicyValidationFailed, "policy documents are invalid"}
	}
	evidence := Outcome{BasePolicySetSHA256: current.SetSHA256(), PolicySetSHA256: candidate.SetSHA256()}
	if candidate.SetSHA256() == current.SetSHA256() {
		return evidence, nil
	}
	now := time.Now()
	generationID, err := genstore.NewGenerationID(now)
	if err != nil {
		return Outcome{}, err
	}
	operationID := req.OperationID
	if operationID == "" {
		operationID = "policy-" + generationID
	}
	_, mintErr := genstore.Mint(env.KeyPaths, genstore.MintRequest{
		GenerationID: generationID,
		Parent:       active.GenerationID(),
		Operation:    Operation,
		OperationID:  operationID,
		CreatedAt:    now,
		Integrity:    env.Keyring,
		Apply: func(staged storepaths.GenPaths) error {
			return writeChange(staged, env.Role, req, env.Keyring, now)
		},
		ValidateCandidate: storevalidate.StandardCandidate(env.KeyPaths, env.Role, env.DataDir, env.Config, env.Keyring),
	})
	if mintErr != nil {
		if genstore.MintOutcomeOf(mintErr) != genstore.NotCommitted {
			evidence.GenerationID, evidence.Uncertain = generationID, true
			return evidence, Error{protocol.ResultCodePolicyCommitUncertain, fmt.Sprintf(
				"policy may have committed as generation %s; signing is blocked pending reconciliation: %v",
				generationID, mintErr)}
		}
		return Outcome{BasePolicySetSHA256: evidence.BasePolicySetSHA256}, Error{protocol.ResultCodePolicySaveFailed, fmt.Sprintf("policy apply failed before commit: %v", mintErr)}
	}
	evidence.GenerationID = generationID
	return evidence, nil
}

// writeChange applies an already-validated change to a staged generation.
func writeChange(staged storepaths.GenPaths, role noderole.Role, req adminproto.ApplyPolicyRequest, kr *crypto.Keyring, now time.Time) error {
	for _, key := range req.Remove {
		if err := policy.RemoveKeyPolicy(staged, key); err != nil {
			return err
		}
	}
	for _, doc := range req.Documents {
		if doc.Key == policy.DefaultKey {
			if err := policy.WriteDefault(staged, role, []byte(doc.Document), kr, now); err != nil {
				return err
			}
			continue
		}
		if err := policy.WriteKeyPolicy(staged, role, doc.Key, []byte(doc.Document), kr, now); err != nil {
			return err
		}
	}
	return nil
}

// View projects a node's policy for the admin surface.
func View(np *policyruntime.NodePolicy, held map[string]bool, generationID string) adminproto.PolicyView {
	if np == nil {
		return adminproto.PolicyView{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	view := adminproto.PolicyView{
		Success:         true,
		NodeRole:        string(np.Role),
		PolicySetSHA256: np.SetSHA256(),
		GenerationID:    generationID,
	}
	for _, doc := range np.Documents {
		view.Documents = append(view.Documents, adminproto.PolicyDocumentInfo{
			Key: doc.Key, SHA256: doc.SHA256(), Size: len(doc.Bytes), SignedAtUnix: doc.SignedAtUnix,
		})
	}
	view.Keys = KeyStatus(held, np)
	return view
}

// Document returns one active policy document's exact bytes. key is
// policy.DefaultKey for the node default.
func Document(np *policyruntime.NodePolicy, key string) adminproto.PolicyDocumentResult {
	if np == nil {
		return adminproto.PolicyDocumentResult{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	if key == "" {
		return adminproto.PolicyDocumentResult{Code: protocol.ResultCodePolicyDocumentNotFound, Error: "name the document: \"default\" or a key"}
	}
	for _, doc := range np.Documents {
		if doc.Key == key {
			return adminproto.PolicyDocumentResult{
				Success: true, Key: doc.Key, Document: string(doc.Bytes), SHA256: doc.SHA256(), SignedAtUnix: doc.SignedAtUnix,
			}
		}
	}
	return adminproto.PolicyDocumentResult{Key: key, Code: protocol.ResultCodePolicyDocumentNotFound, Error: fmt.Sprintf("no policy of its own for key %s; it follows the node default", key)}
}

// HeldPolicyKeys returns the selectors among a key index's selector-to-file
// map that may carry a policy on role: account credentials on a signer node,
// cosigner credentials on a cosigner node.
func HeldPolicyKeys(role noderole.Role, keyFiles map[string]string) map[string]bool {
	want := keys.ManagedCredentialAccount
	if role == noderole.RoleCosigner {
		want = keys.ManagedCredentialCosigner
	}
	held := make(map[string]bool, len(keyFiles))
	for selector, file := range keyFiles {
		if _, class, ok := keys.ParseManagedCredentialFilename(filepath.Base(file)); ok && class == want {
			held[selector] = true
		}
	}
	return held
}

// HeldPolicyKeysInGeneration lists the role's credentials in a generation's
// key namespace by file name, without opening them.
func HeldPolicyKeysInGeneration(role noderole.Role, active storepaths.GenPaths) (map[string]bool, error) {
	entries, err := os.ReadDir(active.KeysDir())
	if err != nil {
		return nil, err
	}
	files := make(map[string]string, len(entries))
	for _, entry := range entries {
		if selector, _, ok := keys.ParseManagedCredentialFilename(entry.Name()); ok {
			files[selector] = entry.Name()
		}
	}
	return HeldPolicyKeys(role, files), nil
}

// KeyStatus reports coverage for every held key and every per-key document,
// sorted by key. The default is not a key and is not listed.
func KeyStatus(held map[string]bool, np *policyruntime.NodePolicy) []adminproto.PolicyKeyStatus {
	status := map[string]string{}
	for key := range held {
		status[key] = adminproto.PolicyKeyDefault
	}
	if np != nil {
		for _, doc := range np.Documents {
			if doc.Key == policy.DefaultKey {
				continue
			}
			if held[doc.Key] {
				status[doc.Key] = adminproto.PolicyKeyOwn
			} else {
				status[doc.Key] = adminproto.PolicyKeyNotHeld
			}
		}
	}
	out := make([]adminproto.PolicyKeyStatus, 0, len(status))
	for _, key := range slices.Sorted(maps.Keys(status)) {
		out = append(out, adminproto.PolicyKeyStatus{Key: key, Status: status[key]})
	}
	return out
}

// CoverageWarnings turns coverage anomalies into check warnings. A key on
// the node default is covered, not a gap.
func CoverageWarnings(statuses []adminproto.PolicyKeyStatus) []adminproto.PolicyProblem {
	var out []adminproto.PolicyProblem
	for _, st := range statuses {
		if st.Status == adminproto.PolicyKeyNotHeld {
			out = append(out, adminproto.PolicyProblem{Key: st.Key, Message: "policy is for a key this node does not hold"})
		}
	}
	return out
}

func documentProblem(key string, err error) adminproto.PolicyProblem {
	var docErr *policy.DocumentError
	if errors.As(err, &docErr) {
		return adminproto.PolicyProblem{Key: key, Pointer: docErr.Pointer, Message: docErr.Msg}
	}
	return adminproto.PolicyProblem{Key: key, Message: err.Error()}
}
