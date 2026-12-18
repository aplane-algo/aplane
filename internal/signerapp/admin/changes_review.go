// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
)

// ListChanges returns a page of every change on the node, newest first,
// each with its filer's enrolled label.
func (s Service) ListChanges(req adminproto.ListChangesRequest) adminproto.ListChangesResult {
	return s.listChanges(req, func(changequeue.Record) bool { return true }, s.filerLabel)
}

// filerLabel is the enrolled label of principal's key, empty once it has
// left the registry.
func (s Service) filerLabel(principal string) string {
	role, fingerprint, ok := auth.EnrolledKeyPrincipal(principal)
	if !ok {
		return ""
	}
	entry, _ := s.Runtime.EnrolledKey(role, fingerprint)
	return entry.Label
}

// ReviewChange gives the operator what the node says of one change now. For
// a policies change: its documents, what the node would say of them if they
// were applied now (their problems, advisories, the coverage they leave,
// and on a cosigner whose session may read token names the tokens they
// would leave unsent), and the external sources they send requests to; the
// admin client compares each document with the one governing its key, as
// it does a file it applies. For an asset change: what the node observed
// of the asset at filing, and the assets whose name or unit reads the
// same (reviewAsset). For a reference change: what its name holds now and
// the names holding its Witness Key ID (reviewReference). An ended change
// is summarized only.
func (s Service) ReviewChange(req adminproto.ChangeReviewRequest) adminproto.ChangeReviewResult {
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		failure := changeQueueFailure(err)
		return adminproto.ChangeReviewResult{Code: failure.Code, Error: failure.Error}
	}
	rec, ok := q.Lookup(req.ID)
	if !ok {
		return adminproto.ChangeReviewResult{Code: protocol.ResultCodeNotFound, Error: "no such change"}
	}
	current, set := s.Runtime.PolicyState()
	if current == nil {
		return adminproto.ChangeReviewResult{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	env := s.policyEnv(nil)
	env.ASASet = set
	if req.SourceTokensReadable && env.Role == noderole.RoleCosigner {
		env.SourceTokens = s.Runtime.SourceTokenBindingsFor
	}
	_, snapshot, err := policyapply.Snapshot(env, current)
	if err != nil {
		return adminproto.ChangeReviewResult{Code: protocol.ResultCodePolicyContextUnavailable, Error: err.Error()}
	}
	base := newNodeBase(current.SetSHA256(), snapshot, env.Networks, set, readReferenceLibrary(s.Deps.KeyPaths()))
	result := adminproto.ChangeReviewResult{
		Success: true, Change: changeSummary(rec, base, s.filerLabel(rec.Filer)),
		CurrentPolicySetSHA256: base.set, CurrentSnapshotSHA256: base.snapshot,
	}
	if rec.Asset != nil && rec.Asset.Observation != nil {
		reviewAsset(&result, rec, base, q)
		return result
	}
	if rec.Reference != nil && rec.State.Open() {
		if !base.refs.known {
			return adminproto.ChangeReviewResult{Code: protocol.ResultCodePolicyUnavailable, Error: "the node's cosigner references cannot be read now"}
		}
		reviewReference(&result, *rec.Reference, base.refs, req.ReferencesReadable)
		return result
	}
	docs := changeDocuments(rec)
	if len(docs) == 0 {
		return result
	}
	check := policyapply.Check(env, current, adminproto.CheckPolicyRequest{Documents: docs})
	result.Errors, result.Warnings = check.Errors, check.Warnings
	if !check.Success {
		result.Errors = append(result.Errors, adminproto.PolicyProblem{Message: check.Error})
	}
	metadata := s.Runtime.KeyIndexSnapshot().KeyMetadata
	for _, doc := range docs {
		sum := sha256.Sum256([]byte(doc.Document))
		result.Documents = append(result.Documents, adminproto.ChangeDocumentReview{
			Key: doc.Key, KeyLabel: metadata[doc.Key].Label, SHA256: hex.EncodeToString(sum[:]), Size: len(doc.Document),
		})
		result.ExternalSources = append(result.ExternalSources, externalSources(env.Role, doc)...)
	}
	return result
}

// reviewAsset adds an open asset change's review to result: the chain the
// change names, under the token that names it now, what the node observed
// of the asset at filing, and the assets whose name or unit reads the same.
// The review reads no chain: the approval's read decides. A base that has
// moved from the change is an error, since approving it marks it stale.
func reviewAsset(result *adminproto.ChangeReviewResult, rec changequeue.Record, base nodeBase, q *changequeue.Queue) {
	asset := *rec.Asset
	review := &adminproto.ChangeAssetReview{
		GenesisHash: asset.GenesisHash, AssetID: asset.AssetID,
		ObservedAt: asset.ObservedAt, Observation: adminObservation(asset),
	}
	if genesis, err := asaset.ParseGenesisHash(asset.GenesisHash); err == nil {
		review.Network = base.networks[genesis]
	}
	if moved := base.assetMoved(rec.Asset); moved != "" {
		result.Errors = append(result.Errors, adminproto.PolicyProblem{Message: moved})
	}
	for _, known := range asaset.Builtins() {
		review.Collisions = appendCollisions(review.Collisions, asset, known.Identity, known.Name, known.UnitName, adminproto.CollisionOriginBuiltin, "", base.networks)
	}
	for _, entry := range base.assets.Entries() {
		review.Collisions = appendCollisions(review.Collisions, asset, entry.Identity, entry.Name, entry.UnitName, adminproto.CollisionOriginOperator, "", base.networks)
	}
	for _, other := range q.Records() {
		if other.ID == rec.ID || !other.State.Open() || other.Asset == nil || other.Asset.Observation == nil {
			continue
		}
		genesis, err := asaset.ParseGenesisHash(other.Asset.GenesisHash)
		if err != nil {
			continue
		}
		id := asaset.Identity{Genesis: genesis, AssetID: other.Asset.AssetID}
		review.Collisions = appendCollisions(review.Collisions, asset, id, other.Asset.Observation.Name, other.Asset.Observation.UnitName, adminproto.CollisionOriginProposed, other.ID, base.networks)
	}
	result.Asset = review
}

// reviewReference adds an open reference change's review to result: the
// name and the public witness key it imports, what the name holds now, and
// the other names that hold the key's Witness Key ID; those two only for a
// session that may view the references. A name used now, or the ID under
// another name, is an error, since approving the change marks it stale.
// The review checks no hold: the approval does.
func reviewReference(result *adminproto.ChangeReviewResult, ref changequeue.ReferenceChange, refs referenceLibrary, readable bool) {
	review := &adminproto.ChangeReferenceReview{
		Name: ref.Name, KeyType: ref.KeyType, WitnessKeyID: ref.WitnessKeyID,
		NameState: adminproto.ReferenceNameUnused,
	}
	id, used := refs.byName[ref.Name]
	switch {
	case used && id == "":
		review.NameState = adminproto.ReferenceNameInvalid
	case used:
		review.NameState = adminproto.ReferenceNameReference
	}
	if readable {
		review.NameKeyID, review.SameKeyNames = id, refs.otherNames(ref)
	}
	if moved := refs.moved(ref); moved != "" {
		result.Errors = append(result.Errors, adminproto.PolicyProblem{Message: moved})
	}
	result.Reference = review
}

// appendCollisions adds the collisions of the asset known as id, name and
// unit with the proposed asset: its name or unit read the same, trimmed
// and without regard to case, on any chain. An empty value collides with
// nothing, and the proposed asset itself only as another change proposes
// it.
func appendCollisions(out []adminproto.ChangeAssetCollision, proposed changequeue.AssetChange, id asaset.Identity, name, unit, origin, change string, networks map[asaset.GenesisHash]string) []adminproto.ChangeAssetCollision {
	if change == "" && id.Genesis.String() == proposed.GenesisHash && id.AssetID == proposed.AssetID {
		return out
	}
	collision := adminproto.ChangeAssetCollision{
		Origin: origin, Network: networks[id.Genesis], GenesisHash: id.Genesis.String(), AssetID: id.AssetID, Change: change,
	}
	if sameText(name, proposed.Observation.Name) {
		collision.Field = adminproto.CollisionFieldName
		out = append(out, collision)
	}
	if sameText(unit, proposed.Observation.UnitName) {
		collision.Field = adminproto.CollisionFieldUnit
		out = append(out, collision)
	}
	return out
}

func sameText(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	return a != "" && strings.EqualFold(a, b)
}

// externalSources lists the external sources doc sends requests to. A
// document that no longer decodes lists none; the review's errors say why.
func externalSources(role noderole.Role, doc adminproto.PolicyDocument) []adminproto.ChangeExternalSource {
	decoded, err := policy.DecodePolicyV1([]byte(doc.Document), doc.Key, role)
	if err != nil {
		return nil
	}
	var sources []adminproto.ChangeExternalSource
	for _, name := range decoded.ExternalSourceNames() {
		source := decoded.ExternalSources[name]
		entry := adminproto.ChangeExternalSource{Key: doc.Key, Name: name, BaseURL: source.BaseURL, TakesToken: source.Token != nil}
		if source.Token != nil {
			entry.TokenHeader, entry.TokenPrefix = source.Token.Header, source.Token.Prefix
		}
		for _, pin := range source.TLSPins {
			entry.TLSPins = append(entry.TLSPins, hex.EncodeToString(pin[:]))
		}
		sources = append(sources, entry)
	}
	return sources
}

// ChangeDocument returns one document of an open change.
func (s Service) ChangeDocument(req adminproto.ChangeDocumentRequest) adminproto.PolicyDocumentResult {
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		failure := changeQueueFailure(err)
		return adminproto.PolicyDocumentResult{Code: failure.Code, Error: failure.Error}
	}
	rec, ok := q.Lookup(req.ID)
	if !ok {
		return adminproto.PolicyDocumentResult{Code: protocol.ResultCodeNotFound, Error: "no such change"}
	}
	for _, doc := range changeDocuments(rec) {
		if doc.Key == req.Key {
			sum := sha256.Sum256([]byte(doc.Document))
			return adminproto.PolicyDocumentResult{Success: true, Key: doc.Key, Document: doc.Document, SHA256: hex.EncodeToString(sum[:])}
		}
	}
	return adminproto.PolicyDocumentResult{Code: protocol.ResultCodePolicyDocumentNotFound, Error: "the change has no open document for that key"}
}
