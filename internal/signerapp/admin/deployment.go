// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/keyadmin"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

const (
	// deploymentPage is how many keys one inspection reply describes.
	deploymentPage = 256
	// maxDeploymentAgents bounds the agents a listing names; any other is
	// still inspected by its fingerprint.
	maxDeploymentAgents = 256
	// maxSelectorLength bounds a named selector, which the reply repeats: an
	// address has 58 characters and a Witness Key ID 52.
	maxSelectorLength = 58
	// maxReferenceNames bounds the reference names listed for one key, so a
	// page of keys that share a cosigner fits an admin frame whatever the
	// library holds; a name is at most a file name.
	maxReferenceNames = 8
)

// ListDeploymentAgents lists the agents InspectDeployment can select: those
// enrolled, those a served key records as its generator, and those the
// change queue holds a change of. A revoked agent stays while a key records
// it, and otherwise until its last receipt lapses.
func (s Service) ListDeploymentAgents() adminproto.ListDeploymentAgentsResult {
	result := adminproto.ListDeploymentAgentsResult{Success: true}
	err := s.inspectLive(func() error {
		agents := map[string]*adminproto.DeploymentAgent{}
		named := func(principal string) *adminproto.DeploymentAgent {
			role, fingerprint, ok := auth.EnrolledKeyPrincipal(principal)
			if !ok || role != auth.RoleAgent {
				return nil
			}
			if agents[fingerprint] == nil {
				agents[fingerprint] = &adminproto.DeploymentAgent{Fingerprint: fingerprint}
			}
			return agents[fingerprint]
		}
		for _, entry := range s.Runtime.EnrolledKeys() {
			if agent := named(entry.Role.PrincipalID(entry.Fingerprint)); agent != nil {
				agent.Enrolled, agent.Label = true, entry.Label
			}
		}
		for _, metadata := range s.Runtime.KeyIndexSnapshot().KeyMetadata {
			if agent := named(metadata.GeneratedBy); agent != nil {
				agent.Keys++
			}
		}
		filers, known := s.openChangesByFiler()
		result.ChangesUnknown = !known
		for filer, open := range filers {
			if agent := named(filer); agent != nil {
				agent.OpenChanges = open
			}
		}
		for _, agent := range agents {
			result.Agents = append(result.Agents, *agent)
		}
		return nil
	})
	if err != nil {
		return adminproto.ListDeploymentAgentsResult{Code: deploymentCode(err), Error: err.Error()}
	}
	slices.SortFunc(result.Agents, func(a, b adminproto.DeploymentAgent) int {
		if a.Enrolled != b.Enrolled {
			if a.Enrolled {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Fingerprint, b.Fingerprint)
	})
	result.Omitted = max(len(result.Agents)-maxDeploymentAgents, 0)
	result.Agents = result.Agents[:len(result.Agents)-result.Omitted]
	return result
}

// openChangesByFiler counts the changes not ended of each principal the change
// queue holds a change of, 0 for one whose changes have all ended. known is
// false when the queue can't be read.
func (s Service) openChangesByFiler() (filers map[string]int, known bool) {
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		return nil, false
	}
	filers = map[string]int{}
	for _, rec := range q.Records() {
		open := 0
		if rec.State.Open() {
			open = 1
		}
		filers[rec.Filer] += open
	}
	return filers, true
}

// InspectDeployment says what the node serves and enforces for the keys req
// selects: each key's shape, the cosigner it requires and the names the
// reference library holds that under, and the policy document governing it.
// Everything in a reply is read under one hold of the store mutation lock,
// and a later page only of the state the first described. It states nothing
// of who wrote a policy or imported a reference, which the store does not
// record, and nothing of the chain.
func (s Service) InspectDeployment(req adminproto.InspectDeploymentRequest) adminproto.DeploymentInspection {
	var result adminproto.DeploymentInspection
	err := validateDeploymentRequest(req)
	if err == nil {
		err = s.inspectLive(func() (err error) {
			result, err = s.inspectDeploymentLocked(req)
			return err
		})
	}
	if err != nil {
		return adminproto.DeploymentInspection{Code: deploymentCode(err), Error: err.Error()}
	}
	return result
}

func validateDeploymentRequest(req adminproto.InspectDeploymentRequest) error {
	invalid := func(format string, args ...any) error {
		return deploymentError{protocol.ErrCodeInvalidRequest, fmt.Sprintf(format, args...)}
	}
	switch {
	case (req.Agent == "") == (len(req.Selectors) == 0):
		return invalid("name either an agent or the keys to inspect")
	case req.Agent != "" && !auth.ValidKeyFingerprint(req.Agent):
		return invalid("the agent is named by its key's fingerprint, SHA256:...")
	case len(req.Selectors) > adminproto.MaxInspectedSelectors:
		return invalid("at most %d keys are inspected at once", adminproto.MaxInspectedSelectors)
	}
	for _, selector := range req.Selectors {
		if selector == "" || len(selector) > maxSelectorLength {
			return invalid("a key is named by its address or Witness Key ID")
		}
	}
	return nil
}

// inspectLive runs read as a store inspection of an unlocked signer. The
// store mutation lock excludes every commit, key and reference write, queue
// transition and agent_changes update, but not a lock, which clears what the
// signer serves: one that lands during the read refuses it.
func (s Service) inspectLive(read func() error) error {
	locked := deploymentError{protocol.ErrCodeSignerLocked, "the signer is locked"}
	return s.Deps.TryWithStoreInspection(func() error {
		if s.Runtime.IsRecovery() {
			return deploymentError{protocol.ResultCodeRecoveryBlocked, "the store is in recovery mode, which serves no keys; resolve it first"}
		}
		generation, unlocked := s.Runtime.UnlockedGeneration()
		if !unlocked {
			return locked
		}
		err := read()
		if !s.Runtime.IsUnlockedIn(generation) {
			return locked
		}
		return err
	})
}

// deploymentError is an inspection's refusal with its protocol code.
type deploymentError struct{ code, msg string }

func (e deploymentError) Error() string { return e.msg }

func deploymentCode(err error) string {
	var refused deploymentError
	if errors.As(err, &refused) {
		return refused.code
	}
	return inspectionCode(err, protocol.ErrCodeInternal)
}

func (s Service) inspectDeploymentLocked(req adminproto.InspectDeploymentRequest) (adminproto.DeploymentInspection, error) {
	np, set := s.Runtime.PolicyState()
	if np == nil {
		return adminproto.DeploymentInspection{}, deploymentError{protocol.ResultCodePolicyUnavailable, "policy is not loaded"}
	}
	snapshot, refused := s.snapshotAt(np, set, adminproto.GetPolicyDocumentRequest{})
	if refused != nil {
		return adminproto.DeploymentInspection{}, deploymentError{refused.Code, refused.Error}
	}
	active, err := s.Runtime.ActivePaths()
	if err != nil {
		return adminproto.DeploymentInspection{}, err
	}
	cfg := s.Runtime.Config()
	result := adminproto.DeploymentInspection{
		Success:              true,
		NodeRole:             string(s.Runtime.NodeRole()),
		GenerationID:         active.GenerationID(),
		AgentChanges:         string(cfg.AgentChanges()),
		AgentChangesUnsaved:  cfg.IsUnsaved(adminproto.AdminSettingAgentChanges),
		PolicySnapshotSHA256: snapshot,
	}
	refs := s.deploymentReferences(req, &result)
	index := s.Runtime.KeyIndexSnapshot()
	selected := selectDeploymentKeys(req, index)
	if req.Agent != "" {
		s.describeAgent(req.Agent, len(selected) > 0, &result)
	}
	own := ownPolicyDigests(np, &result)
	countDeployment(selected, index, own, &result)

	result.State, err = deploymentState(index.Revision, result, refs)
	if err != nil {
		return adminproto.DeploymentInspection{}, err
	}
	if req.Cursor != "" && req.State != result.State {
		return adminproto.DeploymentInspection{}, deploymentError{protocol.ResultCodeInspectionMoved, "the node changed since the page before; inspect again from the start"}
	}
	start, found := slices.BinarySearch(selected, req.Cursor)
	if found {
		start++
	}
	end := min(start+deploymentPage, len(selected))
	for _, selector := range selected[start:end] {
		key := adminproto.DeploymentKey{Selector: selector}
		if metadata, served := index.KeyMetadata[selector]; served {
			key = deploymentKey(selector, index.KeyTypes[selector], metadata, index.KeyMetadata, refs)
			key.PolicySHA256, key.OwnPolicy = own[selector]
			if !key.OwnPolicy {
				key.PolicySHA256 = result.DefaultPolicySHA256
			}
		}
		result.Keys = append(result.Keys, key)
	}
	if end < len(selected) {
		result.NextCursor = selected[end-1]
	}
	return result, nil
}

// countDeployment counts the keys selected and, beside them, the served keys
// that were not and the documents for keys not served.
func countDeployment(selected []string, index productruntime.KeyIndexSnapshot, own map[string]string, result *adminproto.DeploymentInspection) {
	result.Selected = len(selected)
	for selector := range index.KeyMetadata {
		if _, found := slices.BinarySearch(selected, selector); found {
			continue
		}
		result.OtherKeys++
		if _, has := own[selector]; !has {
			result.OtherKeysOnDefault++
		}
	}
	for selector := range own {
		if _, held := index.KeyMetadata[selector]; !held {
			result.PoliciesNotHeld++
		}
	}
}

// deploymentReferences reads the reference library for a session that may
// view it, and records in result what could be said of it.
func (s Service) deploymentReferences(req adminproto.InspectDeploymentRequest, result *adminproto.DeploymentInspection) referenceLibrary {
	switch {
	case s.Runtime.NodeRole() == noderole.RoleCosigner:
		return referenceLibrary{}
	case !req.ReferencesReadable:
		result.References = adminproto.ReferencesNotShown
		return referenceLibrary{}
	}
	refs := readReferenceLibrary(s.Deps.KeyPaths())
	result.References = adminproto.ReferencesRead
	if !refs.known {
		result.References = adminproto.ReferencesUnknown
	}
	for _, id := range refs.byName {
		if id == "" {
			result.InvalidReferences++
		}
	}
	return refs
}

// deploymentState names the state an inspection describes: the key set's
// revision, which moves with every reload and so covers the keys, the facts
// of the whole inspection, and the library's entries.
func deploymentState(revision uint64, facts adminproto.DeploymentInspection, refs referenceLibrary) (string, error) {
	data, err := json.Marshal([]any{revision, facts, refs.byName})
	if err != nil {
		return "", fmt.Errorf("digest the inspected state: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// describeAgent records what names the agent here; hasKeys says a served key
// does.
func (s Service) describeAgent(fingerprint string, hasKeys bool, result *adminproto.DeploymentInspection) {
	entry, enrolled := s.Runtime.EnrolledKey(auth.RoleAgent, fingerprint)
	result.AgentEnrolled, result.AgentLabel = enrolled, entry.Label
	filers, known := s.openChangesByFiler()
	open, filed := filers[auth.RoleAgent.PrincipalID(fingerprint)]
	result.OpenChanges, result.ChangesUnknown = open, !known
	result.AgentUnknown = !enrolled && !hasKeys && !filed
}

// selectDeploymentKeys is the selectors req names, sorted, each once: every
// served key that records the agent, or the keys listed, served or not.
func selectDeploymentKeys(req adminproto.InspectDeploymentRequest, index productruntime.KeyIndexSnapshot) []string {
	if req.Agent == "" {
		return slices.Compact(slices.Sorted(slices.Values(req.Selectors)))
	}
	principal := auth.RoleAgent.PrincipalID(req.Agent)
	var selected []string
	for selector, metadata := range index.KeyMetadata {
		if metadata.GeneratedBy == principal {
			selected = append(selected, selector)
		}
	}
	slices.Sort(selected)
	return selected
}

// ownPolicyDigests is the digest of each document a key has of its own, and
// records the node default's in result.
func ownPolicyDigests(np *policyruntime.NodePolicy, result *adminproto.DeploymentInspection) map[string]string {
	own := make(map[string]string, len(np.Documents))
	for _, doc := range np.Documents {
		if doc.Key == policy.DefaultKey {
			result.DefaultPolicySHA256 = doc.SHA256()
			continue
		}
		own[doc.Key] = doc.SHA256()
	}
	return own
}

// deploymentKey describes a served key from its public metadata, which its
// load checked against the program's parameters. held is every key served,
// which names the recipients the node holds.
func deploymentKey(selector, keyType string, metadata productruntime.KeyPublicMetadata, held map[string]productruntime.KeyPublicMetadata,
	refs referenceLibrary) adminproto.DeploymentKey {
	key := adminproto.DeploymentKey{
		Selector: selector, Served: true, KeyType: keyType, Category: metadata.Category, BaseKeyType: metadata.BaseKeyType, Label: metadata.Label,
		Host: keyadmin.HostProfile(keyType, metadata.TemplateFingerprint, metadata.Host),
	}
	key.TemplateProvenanceStatus, _ = lsigprovider.CompareAccountProvenance(keyType, metadata.TemplateFingerprint, metadata.Parameters, metadata.Host)
	host := metadata.Host
	if host == nil {
		return key
	}
	if bounds := key.Host.Bounds; bounds != nil {
		list := metadata.Parameters[bounds.RecipientsParameter]
		key.Recipients, key.RecipientsDigest = boundary.RecipientList(list)
		if list != "" {
			addresses := strings.SplitN(list, ",", adminproto.MaxInspectedRecipients+1)
			for _, address := range addresses[:min(len(addresses), adminproto.MaxInspectedRecipients)] {
				key.RecipientList = append(key.RecipientList, adminproto.DeploymentRecipient{Address: address, Label: held[address].Label})
			}
		}
	}
	if host.RekeyList != nil {
		key.RekeyTargets = strings.Count(metadata.Parameters[hostmeta.RekeyListEntriesParameter], ",") + 1
	}
	if host.Cosigner != nil {
		key.CosignerKeyID = host.Cosigner.ComponentKeyID
		names := refs.byID[key.CosignerKeyID]
		key.ReferenceNames = names[:min(len(names), maxReferenceNames)]
		key.ReferenceNamesOmitted = len(names) - len(key.ReferenceNames)
	}
	return key
}
