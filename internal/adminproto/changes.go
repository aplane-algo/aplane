// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import "time"

// FileChangeRequest is an agent's proposal: for kind policies, documents
// to put in place, judged against the base the agent read; for kind asset,
// the asset to add to the ASA set, which the node reads itself; for kind
// reference, a cosigner reference to import, a name and a public witness
// envelope, as the operator's import takes it.
type FileChangeRequest struct {
	// RequestID, when set, makes a retry return the change it filed.
	RequestID           string
	Kind                string
	BasePolicySetSHA256 string
	BaseSnapshotSHA256  string
	Documents           []PolicyDocument
	Asset               LookupASARequest
	Reference           ImportCosignerReferenceRequest
}

// ChangeAsset names the asset an asset change adds: the network the agent
// named, the chain it named then, and the asset ID. UnitName is the unit
// the node observed, while the change is open.
type ChangeAsset struct {
	Network     string
	GenesisHash string
	AssetID     uint64
	UnitName    string
}

// ChangeReference names a reference change's cosigner reference: the name
// it imports and the public witness key, by its type and Witness Key ID.
type ChangeReference struct {
	Name         string
	KeyType      string
	WitnessKeyID string
}

// ChangeSummary describes one change: a proposal or the receipt of one.
type ChangeSummary struct {
	ID    string
	Filer string
	// FilerLabel is the filer's enrolled label, on the operator's views.
	FilerLabel string
	RequestID  string
	Kind       string
	State      string
	// Keys are the selectors a policies change names; Asset names an asset
	// change's asset, and Reference a reference change's reference.
	Keys          []string
	Asset         *ChangeAsset
	Reference     *ChangeReference
	ContentSHA256 string
	// BasePolicySetSHA256 and BaseSnapshotSHA256 are an open change's base.
	BasePolicySetSHA256 string
	BaseSnapshotSHA256  string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	StateChangedAt      time.Time
	// GenerationID is the generation an applied change minted; a
	// reference change mints none.
	GenerationID string
	// DecidedBy is who decided a change: ChangeDecidedByOperator for one
	// the operator approved or rejected, ChangeDecidedByAgent for one its
	// agent applied under agent_changes direct; empty for a change no one
	// decided.
	DecidedBy string
	Reason    string
	// Stale reports a pending change whose base the node has moved from:
	// approving it is refused.
	Stale bool
}

// The deciders a change summary names (ChangeSummary.DecidedBy).
const (
	// ChangeDecidedByOperator decided a change the operator approved or
	// rejected.
	ChangeDecidedByOperator = "operator"
	// ChangeDecidedByAgent decided a change its own agent applied, filed
	// under agent_changes direct.
	ChangeDecidedByAgent = "agent"
)

// ChangeResult answers a request about one change. Documents, an asset
// change's observation and when the node made it, or a reference change's
// public key hold an open change's content where the request reads it;
// Replayed reports a filing whose request ID returned the change it filed
// before; Problems holds the reasons a filing's documents are invalid.
type ChangeResult struct {
	Success               bool
	Change                ChangeSummary
	Documents             []PolicyDocument
	Observation           *ASAObservation
	ObservedAt            time.Time
	ReferencePublicKeyHex string
	Replayed              bool
	Problems              []PolicyProblem
	Code                  string
	Error                 string
}

// ListChangesRequest reads a page of changes, newest first, after the
// change Cursor names.
type ListChangesRequest struct {
	Cursor string
	Limit  int
}

// ListChangesResult is one page of changes; NextCursor is empty on the last.
type ListChangesResult struct {
	Success    bool
	Changes    []ChangeSummary
	NextCursor string
	Code       string
	Error      string
}

// ChangeReviewRequest reads one change's review.
type ChangeReviewRequest struct {
	ID string
	// SourceTokensReadable is set by the server, never the client, for a
	// session that may read source token names: on a cosigner, the review
	// then names the tokens the change would leave unsent.
	SourceTokensReadable bool
	// ReferencesReadable is set by the server, never the client, for a
	// session that may view the node's cosigner references: a reference
	// change's review then names the Witness Key ID its name holds and the
	// other names holding its own.
	ReferencesReadable bool
}

// ChangeDocumentReview names one proposed document. The admin client
// compares it with the document governing its key, as it does a file it
// applies.
type ChangeDocumentReview struct {
	Key string
	// KeyLabel is the key's recorded label, if it has one.
	KeyLabel string
	SHA256   string
	Size     int
}

// ChangeExternalSource is one external source a proposed document sends
// requests to, with what it sends.
type ChangeExternalSource struct {
	Key         string
	Name        string
	BaseURL     string
	TakesToken  bool
	TokenHeader string
	TokenPrefix string
	// TLSPins are the server key pins, hex SHA-256; none means the system
	// roots decide.
	TLSPins []string
}

// ChangeReviewResult renders one change for the operator from the node's
// state now. An ended change has no content and is summarized only.
type ChangeReviewResult struct {
	Success bool
	Change  ChangeSummary
	// CurrentPolicySetSHA256 and CurrentSnapshotSHA256 are the node's base
	// now; Change.Stale reports a pending change whose base differs.
	CurrentPolicySetSHA256 string
	CurrentSnapshotSHA256  string
	Documents              []ChangeDocumentReview
	// Errors are the documents' problems as the node judges them now;
	// Warnings its advisories, the coverage the change leaves, and the
	// source tokens it would leave unsent.
	Errors          []PolicyProblem
	Warnings        []PolicyProblem
	ExternalSources []ChangeExternalSource
	// Asset is an open asset change's review, and Reference an open
	// reference change's.
	Asset     *ChangeAssetReview
	Reference *ChangeReferenceReview
	Code      string
	Error     string
}

// What a reference change's name holds now: nothing, a valid reference
// (its Witness Key ID in NameKeyID), or an entry that is not a valid
// reference.
const (
	ReferenceNameUnused    = "unused"
	ReferenceNameReference = "reference"
	ReferenceNameInvalid   = "invalid"
)

// ChangeReferenceReview is what the node says of a reference change now:
// the name and the public witness key it imports, with the full Witness
// Key ID; what the name holds now (NameState, and NameKeyID for a
// reference); and the other names that already hold this Witness Key ID.
type ChangeReferenceReview struct {
	Name         string
	KeyType      string
	WitnessKeyID string
	NameState    string
	NameKeyID    string
	SameKeyNames []string
}

// ChangeAssetReview is what the node says of an asset change now, from
// what it observed at filing; the review reads no chain. Network is the
// token that names the asset's chain now, empty when none does.
type ChangeAssetReview struct {
	Network     string
	GenesisHash string
	AssetID     uint64
	ObservedAt  time.Time
	Observation ASAObservation
	// Collisions are the assets the node knows, or other open changes
	// propose, whose name or unit reads the same.
	Collisions []ChangeAssetCollision
}

// Asset collision fields and origins.
const (
	CollisionFieldName = "name"
	CollisionFieldUnit = "unit"

	CollisionOriginBuiltin  = "builtin"
	CollisionOriginOperator = "operator"
	CollisionOriginProposed = "proposed"
)

// ChangeAssetCollision is an asset whose name or unit reads as the
// proposed asset's, compared trimmed and without regard to case, on any
// chain: a built-in, one the operator confirmed, or one another open
// change proposes (Change).
type ChangeAssetCollision struct {
	Field       string
	Origin      string
	Network     string
	GenesisHash string
	AssetID     uint64
	Change      string
}

// ChangeDocumentRequest reads one document of an open change.
type ChangeDocumentRequest struct {
	ID  string
	Key string
}

// ApproveChangeRequest approves a pending change, naming the content the
// operator reviewed: its digest binds the documents and their base.
type ApproveChangeRequest struct {
	ID            string
	ContentSHA256 string
	// Principal is the principal ID the session authenticated, set by the
	// server: the change records who decided it.
	Principal string
}

// ReferenceAuthorizer reports whether the session may import the cosigner
// reference named, auditing a denial itself. The server passes it beside
// an ApproveChangeRequest, and the approval calls it for a reference
// change under the store mutation lock, on the record it applies, so the
// decision and the import concern the same change; nil refuses.
type ReferenceAuthorizer func(name string) bool

// DirectChangeCharger counts one direct change that mints a generation
// against its agent's budget of them. It returns why the budget refuses
// it, or refund, which takes the count back. The HTTP handler passes it
// beside a FileChangeRequest; the filing calls it under the store mutation
// lock, only once that hold has decided to apply the change at once and
// judged it, and refunds it when the queue then files nothing: a filing
// the queue refuses, or a publish that fails outright. A change filed is
// charged whatever becomes of it, failed included. nil refuses.
type DirectChangeCharger func() (refund func(), err error)

// ApproveChangeResult reports an approval. On success the change was
// committed as GenerationID and the node runs it, or for a reference
// change, which mints no generation, its reference imported;
// PolicySetSHA256 is the policy set a policies change left.
// CommitUncertain reports a commit that may have landed without the
// runtime following it, which the store's reconcile resolves; a reference
// import whose outcome cannot be read is not one, since the store is as it
// was: it fails with reference_import_uncertain, the change applying.
// ReceiptError, when set, says the change's receipt is not yet durable;
// the commit stands.
type ApproveChangeResult struct {
	Success         bool
	Change          ChangeSummary
	GenerationID    string
	PolicySetSHA256 string
	CommitUncertain bool
	ReceiptError    string
	Code            string
	Error           string
}

// RejectChangeRequest rejects a pending change with a short public reason
// its agent reads.
type RejectChangeRequest struct {
	ID     string
	Reason string
	// Principal is as for ApproveChangeRequest.
	Principal string
}
