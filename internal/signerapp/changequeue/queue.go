// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package changequeue holds the changes agents propose for an operator's
// review, or under agent_changes direct apply at once, and the receipts of
// what became of them.
//
// An agent files a proposal; it waits, pending, until the operator approves
// it (the node reserves it, commits it and records the outcome), rejects it,
// or it ends some other way: the agent withdraws it, its base moves, its
// agent is revoked, or it lapses. Under direct the filing is filed already
// reserved, its agent the decider, and never pending. A proposal that has
// ended stays as a receipt for a while so its agent can learn what became
// of it.
//
// The queue is persisted beside the product's runtime settings, outside the
// generation tree, so backups and restores never carry it. Its writers are
// enrolled agents, so it is bounded: per agent, per node, by content size
// and by lifetime.
package changequeue

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/witness"
)

const (
	// SchemaVersion is the on-disk document version.
	SchemaVersion = 1
	// MaxOpenPerFiler caps the proposals one agent has open (pending or
	// being applied).
	MaxOpenPerFiler = 16
	// MaxOpen caps the proposals open on the node.
	MaxOpen = 64
	// MaxOpenContentBytes caps the content bytes of the open proposals: a
	// policies change's document bytes, an asset or reference change's
	// encoded length.
	MaxOpenContentBytes = 32 << 20
	// MaxOpenContentBytesPerFiler caps one agent's share of them, so no
	// agent fills the node's queue on its own.
	MaxOpenContentBytesPerFiler = 8 << 20
	// TTL is how long a proposal waits for review before it lapses.
	TTL = 7 * 24 * time.Hour
	// ReceiptTTL is how long a receipt is kept after its proposal ended.
	ReceiptTTL = 7 * 24 * time.Hour
	// MaxReceipts caps the receipts kept; the oldest go first.
	MaxReceipts = 1024
	// MaxReceiptsPerFiler caps one agent's receipts, its oldest first, so
	// an agent that files and withdraws in a loop drops only its own.
	MaxReceiptsPerFiler = 128
	// MaxReasonBytes bounds a recorded reason.
	MaxReasonBytes = 256
	// MaxRequestIDLength bounds an agent's request ID.
	MaxRequestIDLength = 128
	// MaxDocuments bounds the documents one change names, so its review fits
	// one admin message.
	MaxDocuments = 64
	// MaxReferenceNameLength bounds the cosigner reference name a change
	// proposes. An operator's own import is not bounded so.
	MaxReferenceNameLength = 64

	idPrefix          = "chg-"
	operationIDPrefix = "change-"
	contentDigestTag  = "aplane.change-content.v1"
)

// State is where a proposal stands.
type State string

const (
	StatePending   State = "pending"
	StateApplying  State = "applying"
	StateApplied   State = "applied"
	StateFailed    State = "failed"
	StateUnknown   State = "unknown"
	StateRejected  State = "rejected"
	StateWithdrawn State = "withdrawn"
	StateExpired   State = "expired"
	StateStale     State = "stale"
	StateRevoked   State = "revoked"
)

// Known reports whether s is a state this package records.
func (s State) Known() bool {
	switch s {
	case StatePending, StateApplying, StateApplied, StateFailed, StateUnknown,
		StateRejected, StateWithdrawn, StateExpired, StateStale, StateRevoked:
		return true
	}
	return false
}

// Open reports whether a proposal in state s has not ended: it is waiting
// for review or being applied.
func (s State) Open() bool {
	return s == StatePending || s == StateApplying
}

// Kind is what a proposal changes.
type Kind string

const (
	// KindPolicies replaces policy documents.
	KindPolicies Kind = "policies"
	// KindAsset adds an asset to the node's ASA set.
	KindAsset Kind = "asset"
	// KindReference imports a cosigner reference: a name for a cosigner's
	// public witness key. It writes a file outside the generation tree, so
	// it is reserved and applied with no generation.
	KindReference Kind = "reference"
)

// MintsGeneration reports whether applying a change of kind mints a
// generation, which its reservation and its applied receipt name.
func (k Kind) MintsGeneration() bool {
	return k != KindReference
}

var (
	// ErrInvalidFiling reports a filing the queue cannot hold as given.
	ErrInvalidFiling = errors.New("invalid change")
	// ErrNotFound reports an ID the queue does not hold, or one that belongs
	// to another agent.
	ErrNotFound = errors.New("no such change")
	// ErrNotPending reports a change that is no longer waiting for review.
	ErrNotPending = errors.New("the change is not pending")
	// ErrNotApplying reports a change that is not being applied.
	ErrNotApplying = errors.New("the change is not being applied")
	// ErrRequestConflict reports a request ID the agent already used for
	// different content.
	ErrRequestConflict = errors.New("the request ID was already used for a different change")
	// ErrTargetConflict reports a proposal naming what one of the agent's
	// pending proposals already names: a key, an asset, or a reference
	// name.
	ErrTargetConflict = errors.New("a pending change of this agent already names its target")
	// ErrFilerFull reports an agent at MaxOpenPerFiler.
	ErrFilerFull = errors.New("the agent has too many changes open")
	// ErrFilerContentFull reports an agent whose open documents would pass
	// MaxOpenContentBytesPerFiler.
	ErrFilerContentFull = errors.New("the agent's open changes hold too many document bytes")
	// ErrQueueFull reports a node at MaxOpen or MaxOpenContentBytes.
	ErrQueueFull = errors.New("the change queue is full")
)

// PolicyDocument is one proposed policy document.
type PolicyDocument struct {
	Key      string `json:"key"`
	Document string `json:"document"`
}

// PolicyChange is a proposal of kind policies: documents to put in place
// of the current ones, judged against the base the agent read.
type PolicyChange struct {
	BasePolicySetSHA256 string           `json:"base_policy_set_sha256"`
	BaseSnapshotSHA256  string           `json:"base_snapshot_sha256"`
	Documents           []PolicyDocument `json:"documents"`
}

// AssetObservation is what the node's algod reported of an asset when the
// change was filed. An approval reads the asset again and adds it only if
// every field is unchanged.
type AssetObservation struct {
	Name          string `json:"name"`
	UnitName      string `json:"unit_name"`
	Decimals      uint64 `json:"decimals"`
	Total         uint64 `json:"total"`
	DefaultFrozen bool   `json:"default_frozen"`
	URL           string `json:"url"`
	Creator       string `json:"creator"`
	Manager       string `json:"manager"`
	Reserve       string `json:"reserve"`
	Freeze        string `json:"freeze"`
	Clawback      string `json:"clawback"`
}

// AssetChange is a proposal of kind asset: an asset for the node's ASA set,
// named by the network token the agent gave, the chain it named then and
// the asset ID, with what the node's algod reported of it at ObservedAt.
// The node reads the asset itself; it never takes an observation from an
// agent. A receipt keeps the identity and drops the observation.
type AssetChange struct {
	Network     string            `json:"network"`
	GenesisHash string            `json:"genesis_hash"`
	AssetID     uint64            `json:"asset_id"`
	ObservedAt  time.Time         `json:"observed_at,omitzero"`
	Observation *AssetObservation `json:"observation,omitempty"`
}

// sameAsset reports whether a and b name the same asset on the same chain.
func (a AssetChange) sameAsset(b AssetChange) bool {
	return a.GenesisHash == b.GenesisHash && a.AssetID == b.AssetID
}

// ReferenceChange is a proposal of kind reference: a cosigner reference to
// import under Name, a name the node did not use when the change was filed,
// for the public witness key KeyType, WitnessKeyID and PublicKeyHex
// describe. A receipt keeps the name, type and ID and drops the key; the
// name is what a reference change's hold covers.
type ReferenceChange struct {
	Name         string `json:"name"`
	KeyType      string `json:"key_type"`
	WitnessKeyID string `json:"witness_key_id"`
	PublicKeyHex string `json:"public_key_hex,omitempty"`
}

// Record is one proposal or receipt. Content is kept only while the
// proposal is open; a receipt keeps its target (its keys, its asset's
// identity, or its reference's name and Witness Key ID) and its content
// digest.
type Record struct {
	ID        string
	Filer     string
	RequestID string
	Kind      Kind
	// Keys are the selectors a proposal of kind policies names, sorted.
	Keys           []string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	State          State
	StateChangedAt time.Time
	// Policies is the content of an open proposal of kind policies.
	Policies *PolicyChange
	// Asset is the asset a proposal of kind asset names, receipts
	// included, with its observation while it is open.
	Asset *AssetChange
	// Reference is the reference a proposal of kind reference imports,
	// receipts included, with its public key while it is open.
	Reference     *ReferenceChange
	ContentSHA256 string
	// OperationID is the identity the commit carries into the generation
	// it mints, so an interrupted application can be resolved.
	OperationID string
	// ReservedGenerationID is the generation that was current when the
	// proposal was reserved for application; none for a reference.
	ReservedGenerationID string
	// GenerationID is the generation an applied proposal minted; none for
	// a reference.
	GenerationID string
	DecidedBy    string
	// Direct marks a change filed under agent_changes direct, which
	// FileDirect files already reserved with its filer the decider: the
	// mode its filing read, which its audit and its receipt's decider
	// record.
	Direct bool
	Reason string
}

func (r Record) clone() Record {
	r.Keys = slices.Clone(r.Keys)
	if r.Policies != nil {
		p := *r.Policies
		p.Documents = slices.Clone(p.Documents)
		r.Policies = &p
	}
	if r.Asset != nil {
		a := *r.Asset
		if a.Observation != nil {
			o := *a.Observation
			a.Observation = &o
		}
		r.Asset = &a
	}
	if r.Reference != nil {
		ref := *r.Reference
		r.Reference = &ref
	}
	return r
}

// contentBytes is what an open proposal's content counts against the
// limits: a policies change's document bytes, an asset or reference
// change's encoded length.
func (r Record) contentBytes() int {
	switch {
	case r.Policies != nil:
		n := 0
		for _, doc := range r.Policies.Documents {
			n += len(doc.Document)
		}
		return n
	case r.Asset != nil:
		return len(mustMarshal(r.Asset))
	case r.Reference != nil:
		return len(mustMarshal(r.Reference))
	}
	return 0
}

// sharesTarget reports whether two proposals name the same thing: a key
// both policies changes name, the same asset, or the same reference name.
func (r Record) sharesTarget(other Record) bool {
	switch {
	case r.Kind != other.Kind:
		return false
	case r.Asset != nil && other.Asset != nil:
		return r.Asset.sameAsset(*other.Asset)
	case r.Reference != nil && other.Reference != nil:
		return r.Reference.Name == other.Reference.Name
	}
	return sharesKey(r.Keys, other.Keys)
}

// Queue is a parsed, validated queue ordered oldest first. The zero value is
// empty. Queues are values: transitions return a new queue.
type Queue struct {
	records []Record
}

// NewID returns a fresh change ID.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("changequeue: crypto/rand failed: %v", err))
	}
	return idPrefix + hex.EncodeToString(b[:])
}

// ValidID reports whether id has the form NewID gives.
func ValidID(id string) bool {
	rest, ok := strings.CutPrefix(id, idPrefix)
	if !ok || len(rest) != 16 {
		return false
	}
	for _, c := range rest {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// ValidRequestID reports whether id is a usable agent request ID: at most
// MaxRequestIDLength characters from [A-Za-z0-9._:-]. Empty means none.
func ValidRequestID(id string) bool {
	if len(id) > MaxRequestIDLength {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// OperationIDFor returns the operation ID a change's commit carries.
func OperationIDFor(id string) string {
	return operationIDPrefix + id
}

// contentDigest returns the digest an approval names: SHA-256 over a
// versioned encoding of the kind and its content. A policies change
// encodes its base digests, compared without regard to case, and its
// documents in key order; an asset change its network, chain, asset ID
// and every observed field, but not when it was observed, which is
// evidence only; a reference change its name, key type, Witness Key ID
// and public key.
func contentDigest(kind Kind, policies *PolicyChange, asset *AssetChange, reference *ReferenceChange) string {
	var encoded []byte
	switch {
	case policies != nil:
		docs := slices.Clone(policies.Documents)
		sort.Slice(docs, func(i, j int) bool { return docs[i].Key < docs[j].Key })
		if docs == nil {
			docs = []PolicyDocument{}
		}
		encoded = mustMarshal(struct {
			Tag                 string           `json:"tag"`
			Kind                Kind             `json:"kind"`
			BasePolicySetSHA256 string           `json:"base_policy_set_sha256"`
			BaseSnapshotSHA256  string           `json:"base_snapshot_sha256"`
			Documents           []PolicyDocument `json:"documents"`
		}{contentDigestTag, kind, strings.ToLower(policies.BasePolicySetSHA256), strings.ToLower(policies.BaseSnapshotSHA256), docs})
	case asset != nil:
		var observed AssetObservation
		if asset.Observation != nil {
			observed = *asset.Observation
		}
		encoded = mustMarshal(struct {
			Tag         string           `json:"tag"`
			Kind        Kind             `json:"kind"`
			Network     string           `json:"network"`
			GenesisHash string           `json:"genesis_hash"`
			AssetID     uint64           `json:"asset_id"`
			Observation AssetObservation `json:"observation"`
		}{contentDigestTag, kind, asset.Network, asset.GenesisHash, asset.AssetID, observed})
	case reference != nil:
		encoded = mustMarshal(struct {
			Tag          string `json:"tag"`
			Kind         Kind   `json:"kind"`
			Name         string `json:"name"`
			KeyType      string `json:"key_type"`
			WitnessKeyID string `json:"witness_key_id"`
			PublicKeyHex string `json:"public_key_hex"`
		}{contentDigestTag, kind, reference.Name, reference.KeyType, reference.WitnessKeyID, reference.PublicKeyHex})
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// mustMarshal encodes one of this package's own fixed types.
func mustMarshal(v any) []byte {
	encoded, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return encoded
}

// Filing is what an agent submits: its content is exactly the field its
// kind names.
type Filing struct {
	ID        string
	Filer     string
	RequestID string
	Kind      Kind
	Policies  *PolicyChange
	Asset     *AssetChange
	Reference *ReferenceChange
}

// Replay returns the change f's filer filed under f's request ID, which a
// retry of that request gets back. found is false when there is none, and
// ErrRequestConflict reports one filed with other content. A policies or
// reference change matches on its content digest; an asset change on its
// kind, chain and asset ID, since the observation in its digest can move
// between attempts, and so a retry never reads the chain.
func (q *Queue) Replay(f Filing) (rec Record, found bool, err error) {
	if f.RequestID == "" {
		return Record{}, false, nil
	}
	for _, existing := range q.records {
		if existing.Filer != f.Filer || existing.RequestID != f.RequestID {
			continue
		}
		var same bool
		switch {
		case existing.Kind != f.Kind:
		case f.Asset != nil:
			same = existing.Asset != nil && existing.Asset.sameAsset(*f.Asset)
		default:
			same = existing.ContentSHA256 == contentDigest(f.Kind, f.Policies, f.Asset, f.Reference)
		}
		if !same {
			return Record{}, false, ErrRequestConflict
		}
		return existing.clone(), true, nil
	}
	return Record{}, false, nil
}

// File records a new pending proposal at now. Its request ID must be new
// for the filer (Replay answers a retry), it must not name what one of the
// filer's pending proposals names, and it must fit the limits.
func (q *Queue) File(f Filing, now time.Time) (next *Queue, rec Record, err error) {
	if err := validateFiling(f); err != nil {
		return nil, Record{}, err
	}
	rec = Record{
		ID:             f.ID,
		Filer:          f.Filer,
		RequestID:      f.RequestID,
		Kind:           f.Kind,
		CreatedAt:      now,
		ExpiresAt:      now.Add(TTL),
		State:          StatePending,
		StateChangedAt: now,
		Asset:          f.Asset,
		Reference:      f.Reference,
		ContentSHA256:  contentDigest(f.Kind, f.Policies, f.Asset, f.Reference),
		OperationID:    OperationIDFor(f.ID),
	}
	if f.Policies != nil {
		change := *f.Policies
		change.BasePolicySetSHA256 = strings.ToLower(change.BasePolicySetSHA256)
		change.BaseSnapshotSHA256 = strings.ToLower(change.BaseSnapshotSHA256)
		change.Documents = slices.Clone(change.Documents)
		sort.Slice(change.Documents, func(i, j int) bool { return change.Documents[i].Key < change.Documents[j].Key })
		rec.Policies = &change
		rec.Keys = policyKeys(change)
	}
	rec = rec.clone()
	size := rec.contentBytes()
	filerOpen, open, contentBytes, filerBytes := 0, 0, size, size
	for _, existing := range q.records {
		switch {
		case existing.ID == f.ID:
			return nil, Record{}, fmt.Errorf("change queue: duplicate change ID %s", f.ID)
		case f.RequestID != "" && existing.Filer == f.Filer && existing.RequestID == f.RequestID:
			return nil, Record{}, ErrRequestConflict
		case !existing.State.Open():
			continue
		}
		open++
		contentBytes += existing.contentBytes()
		if existing.Filer != f.Filer {
			continue
		}
		filerOpen++
		filerBytes += existing.contentBytes()
		if existing.State == StatePending && existing.sharesTarget(rec) {
			return nil, Record{}, ErrTargetConflict
		}
	}
	switch {
	case filerOpen >= MaxOpenPerFiler:
		return nil, Record{}, ErrFilerFull
	case filerBytes > MaxOpenContentBytesPerFiler:
		return nil, Record{}, ErrFilerContentFull
	case open >= MaxOpen, contentBytes > MaxOpenContentBytes:
		return nil, Record{}, ErrQueueFull
	}
	next = q.clone()
	next.records = append(next.records, rec)
	next.sortRecords()
	return next, rec.clone(), nil
}

func validateFiling(f Filing) error {
	var err error
	switch {
	case !ValidID(f.ID):
		err = fmt.Errorf("invalid change ID %q", f.ID)
	case f.Filer == "":
		err = fmt.Errorf("the filer is required")
	case !ValidRequestID(f.RequestID):
		err = fmt.Errorf("invalid request ID")
	default:
		err = validateContent(f.Kind, f.Policies, f.Asset, f.Reference, true)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFiling, err)
	}
	return nil
}

// validateContent checks that a change of kind holds exactly the content
// its kind names: whole while the change is open, and for an ended asset
// or reference change its target only.
func validateContent(kind Kind, policies *PolicyChange, asset *AssetChange, reference *ReferenceChange, open bool) error {
	switch kind {
	case KindPolicies:
		switch {
		case asset != nil || reference != nil:
			return fmt.Errorf("a %s change names no asset or reference", kind)
		case !open && policies != nil:
			return fmt.Errorf("an ended change keeps no content")
		case !open:
			return nil
		case policies == nil:
			return fmt.Errorf("a %s change holds its documents", kind)
		}
		return validatePolicyChange(*policies)
	case KindAsset:
		switch {
		case policies != nil || reference != nil:
			return fmt.Errorf("a %s change holds no documents or reference", kind)
		case asset == nil:
			return fmt.Errorf("a %s change names its asset", kind)
		}
		return validateAssetChange(*asset, open)
	case KindReference:
		switch {
		case policies != nil || asset != nil:
			return fmt.Errorf("a %s change holds no documents or asset", kind)
		case reference == nil:
			return fmt.Errorf("a %s change names its reference", kind)
		}
		return validateReferenceChange(*reference, open)
	}
	return fmt.Errorf("unknown kind %q", kind)
}

// validateReferenceChange checks a reference change's shape, the agent's
// text included, as filed and as loaded: a name already canonical as a
// cosigner reference name and at most MaxReferenceNameLength characters,
// a witness key type, a canonical Witness Key ID, and while the change is
// open the public key that ID derives from; an ended change keeps no key.
func validateReferenceChange(c ReferenceChange, open bool) error {
	if name, err := cosignerrefs.NormalizeName(c.Name); err != nil || name != c.Name {
		return fmt.Errorf("a reference change names a cosigner reference name in canonical form")
	}
	if len(c.Name) > MaxReferenceNameLength {
		return fmt.Errorf("a reference change's name is at most %d characters", MaxReferenceNameLength)
	}
	if !open {
		id, err := witness.NormalizeID(c.WitnessKeyID)
		switch {
		case c.PublicKeyHex != "":
			return fmt.Errorf("an ended change keeps no content")
		case !witness.IsKeyType(c.KeyType):
			return fmt.Errorf("a reference change names a witness key type")
		case err != nil || id != c.WitnessKeyID:
			return fmt.Errorf("a reference change names a canonical Witness Key ID")
		}
		return nil
	}
	ref, err := witness.NewPublicReference(c.KeyType, c.WitnessKeyID, c.PublicKeyHex)
	switch {
	case err != nil:
		return err
	case ref.WitnessKeyID != c.WitnessKeyID:
		return fmt.Errorf("a reference change names a canonical Witness Key ID")
	}
	return nil
}

func validateAssetChange(c AssetChange, open bool) error {
	if c.Network == "" {
		return fmt.Errorf("an asset change names its network")
	}
	if _, err := asaset.ParseGenesisHash(c.GenesisHash); err != nil {
		return err
	}
	if c.AssetID == 0 {
		return fmt.Errorf("an asset change names a positive asset ID")
	}
	switch {
	case open && (c.Observation == nil || c.ObservedAt.IsZero()):
		return fmt.Errorf("an open asset change holds the node's observation and its time")
	case !open && (c.Observation != nil || !c.ObservedAt.IsZero()):
		return fmt.Errorf("an ended change keeps no content")
	}
	return nil
}

func validatePolicyChange(c PolicyChange) error {
	if !validDigest(c.BasePolicySetSHA256) || !validDigest(c.BaseSnapshotSHA256) {
		return fmt.Errorf("base digests must be SHA-256 hex")
	}
	if len(c.Documents) == 0 || len(c.Documents) > MaxDocuments {
		return fmt.Errorf("a change names 1 to %d documents", MaxDocuments)
	}
	seen := map[string]bool{}
	for _, doc := range c.Documents {
		if doc.Key == "" {
			return fmt.Errorf("a document's key is required")
		}
		if seen[doc.Key] {
			return fmt.Errorf("the document for %s is listed twice", doc.Key)
		}
		seen[doc.Key] = true
	}
	return nil
}

func validDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func policyKeys(c PolicyChange) []string {
	keys := make([]string, 0, len(c.Documents))
	for _, doc := range c.Documents {
		keys = append(keys, doc.Key)
	}
	slices.Sort(keys)
	return keys
}

func sharesKey(a, b []string) bool {
	for _, key := range a {
		if slices.Contains(b, key) {
			return true
		}
	}
	return false
}

// Lookup returns the record with id.
func (q *Queue) Lookup(id string) (Record, bool) {
	if q == nil {
		return Record{}, false
	}
	for _, rec := range q.records {
		if rec.ID == id {
			return rec.clone(), true
		}
	}
	return Record{}, false
}

// Records returns every record, oldest first.
func (q *Queue) Records() []Record {
	if q == nil {
		return nil
	}
	out := make([]Record, len(q.records))
	for i, rec := range q.records {
		out[i] = rec.clone()
	}
	return out
}

// Withdraw ends filer's pending proposal id at now.
func (q *Queue) Withdraw(id, filer string, now time.Time) (*Queue, Record, error) {
	return q.transition(id, filer, StatePending, StateWithdrawn, now, nil)
}

// Reject ends pending proposal id at now with the operator's reason.
func (q *Queue) Reject(id, decidedBy, reason string, now time.Time) (*Queue, Record, error) {
	return q.transition(id, "", StatePending, StateRejected, now, func(rec *Record) {
		rec.DecidedBy = decidedBy
		rec.Reason = boundReason(reason)
	})
}

// MarkStale ends pending proposal id at now because its base moved.
func (q *Queue) MarkStale(id string, now time.Time) (*Queue, Record, error) {
	return q.transition(id, "", StatePending, StateStale, now, nil)
}

// Reserve marks pending proposal id as being applied, recording the
// generation current at the reservation: a change whose application mints
// a generation names it, and a reference, which mints none, names none.
func (q *Queue) Reserve(id, decidedBy, reservedGenerationID string, now time.Time) (*Queue, Record, error) {
	return q.reserve(id, decidedBy, reservedGenerationID, false, now)
}

// FileDirect files f under agent_changes direct: already reserved at now,
// as Reserve leaves an approved change, its filer the decider, and marked
// Direct, so it is never pending.
func (q *Queue) FileDirect(f Filing, reservedGenerationID string, now time.Time) (*Queue, Record, error) {
	filed, rec, err := q.File(f, now)
	if err != nil {
		return nil, Record{}, err
	}
	return filed.reserve(rec.ID, f.Filer, reservedGenerationID, true, now)
}

func (q *Queue) reserve(id, decidedBy, reservedGenerationID string, direct bool, now time.Time) (*Queue, Record, error) {
	if rec, ok := q.Lookup(id); ok && rec.Kind.MintsGeneration() != (reservedGenerationID != "") {
		return nil, Record{}, fmt.Errorf("change queue: a %s change is reserved with a generation if and only if it mints one", rec.Kind)
	}
	return q.transition(id, "", StatePending, StateApplying, now, func(rec *Record) {
		rec.DecidedBy = decidedBy
		rec.ReservedGenerationID = reservedGenerationID
		rec.Direct = direct
	})
}

// Release returns reserved proposal id to pending at now, for an approval
// the node refused before committing anything, so the operator may approve
// it again. A direct change is never released: its refusal ends it failed.
func (q *Queue) Release(id string, now time.Time) (*Queue, Record, error) {
	if rec, ok := q.Lookup(id); ok && rec.Direct {
		return nil, Record{}, fmt.Errorf("change queue: a direct change is not released")
	}
	return q.transition(id, "", StateApplying, StatePending, now, func(rec *Record) {
		rec.DecidedBy = ""
		rec.ReservedGenerationID = ""
	})
}

// Finish records the outcome of applying proposal id: applied with the
// generation it minted, none for a reference, or failed or unknown with a
// reason.
func (q *Queue) Finish(id string, outcome State, generationID, reason string, now time.Time) (*Queue, Record, error) {
	switch outcome {
	case StateApplied, StateFailed, StateUnknown:
	default:
		return nil, Record{}, fmt.Errorf("change queue: %q is not an application outcome", outcome)
	}
	if rec, ok := q.Lookup(id); ok {
		if want := outcome == StateApplied && rec.Kind.MintsGeneration(); want != (generationID != "") {
			return nil, Record{}, fmt.Errorf("change queue: only an applied change that minted a generation records one")
		}
	}
	return q.transition(id, "", StateApplying, outcome, now, func(rec *Record) {
		rec.GenerationID = generationID
		rec.Reason = boundReason(reason)
	})
}

// Retire ends every pending proposal of filer at now, as its agent was
// revoked, and returns the records it ended.
func (q *Queue) Retire(filer string, now time.Time) (*Queue, []Record) {
	next := q.clone()
	var retired []Record
	for i := range next.records {
		rec := &next.records[i]
		if rec.Filer != filer || rec.State != StatePending {
			continue
		}
		end(rec, StateRevoked, now)
		retired = append(retired, rec.clone())
	}
	return next, retired
}

// Advance returns the queue as of now: pending proposals whose time ran out
// become expired receipts, and receipts past ReceiptTTL, or beyond
// MaxReceipts, are dropped. It returns the records it expired.
func (q *Queue) Advance(now time.Time) (*Queue, []Record) {
	next := q.clone()
	var expired []Record
	for i := range next.records {
		rec := &next.records[i]
		if rec.State == StatePending && !now.Before(rec.ExpiresAt) {
			// Stamped at its deadline, not the reader's clock, so every
			// reader sees the same receipt, aging from when the change lapsed.
			end(rec, StateExpired, rec.ExpiresAt)
			expired = append(expired, rec.clone())
		}
	}
	next.records = slices.DeleteFunc(next.records, func(rec Record) bool {
		return !rec.State.Open() && !now.Before(rec.StateChangedAt.Add(ReceiptTTL))
	})
	next.capReceipts()
	return next, expired
}

// capReceipts keeps each filer's newest MaxReceiptsPerFiler receipts, and
// of those the node's newest MaxReceipts.
func (q *Queue) capReceipts() {
	var receipts []int
	for i, rec := range q.records {
		if !rec.State.Open() {
			receipts = append(receipts, i)
		}
	}
	sort.SliceStable(receipts, func(a, b int) bool {
		return q.records[receipts[a]].StateChangedAt.After(q.records[receipts[b]].StateChangedAt)
	})
	drop := map[int]bool{}
	total, perFiler := 0, map[string]int{}
	for _, i := range receipts {
		filer := q.records[i].Filer
		if perFiler[filer] >= MaxReceiptsPerFiler || total >= MaxReceipts {
			drop[i] = true
			continue
		}
		perFiler[filer]++
		total++
	}
	if len(drop) == 0 {
		return
	}
	kept := q.records[:0:0]
	for i, rec := range q.records {
		if !drop[i] {
			kept = append(kept, rec)
		}
	}
	q.records = kept
}

func (q *Queue) transition(id, filer string, from, to State, now time.Time, mutate func(*Record)) (*Queue, Record, error) {
	next := q.clone()
	for i := range next.records {
		rec := &next.records[i]
		// Another agent's change reads as absent, whatever its state.
		if rec.ID != id || (filer != "" && rec.Filer != filer) {
			continue
		}
		if rec.State != from {
			return nil, Record{}, notInState(from)
		}
		if mutate != nil {
			mutate(rec)
		}
		end(rec, to, now)
		return next, rec.clone(), nil
	}
	return nil, Record{}, ErrNotFound
}

func notInState(from State) error {
	if from == StateApplying {
		return ErrNotApplying
	}
	return ErrNotPending
}

// end moves rec to state at now; a proposal that ends drops its content,
// keeping its target. A reference keeps its name, which a receipt not yet
// durable holds, and its key type and Witness Key ID.
func end(rec *Record, state State, now time.Time) {
	rec.State = state
	rec.StateChangedAt = now
	if !state.Open() {
		rec.Policies = nil
		if rec.Asset != nil {
			rec.Asset = &AssetChange{Network: rec.Asset.Network, GenesisHash: rec.Asset.GenesisHash, AssetID: rec.Asset.AssetID}
		}
		if rec.Reference != nil {
			rec.Reference = &ReferenceChange{Name: rec.Reference.Name, KeyType: rec.Reference.KeyType, WitnessKeyID: rec.Reference.WitnessKeyID}
		}
	}
}

func boundReason(reason string) string {
	reason = strings.Join(strings.Fields(strings.ToValidUTF8(reason, "\uFFFD")), " ")
	if len(reason) <= MaxReasonBytes {
		return reason
	}
	cut := MaxReasonBytes
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut]
}

func (q *Queue) clone() *Queue {
	out := &Queue{}
	if q != nil {
		out.records = make([]Record, len(q.records))
		for i, rec := range q.records {
			out.records[i] = rec.clone()
		}
	}
	return out
}

func (q *Queue) sortRecords() {
	sort.SliceStable(q.records, func(i, j int) bool {
		a, b := q.records[i], q.records[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.ID < b.ID
	})
}
