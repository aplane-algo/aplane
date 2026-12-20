// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// A filing's request ID is derived from its content, so apagent keeps no
// state of its own: ag1:<intent>:<base>:<attempt>.
//   - intent: 32 hex digits of a digest of what the change proposes: for
//     policies the sorted selectors and document digests, for an asset its
//     chain's genesis hash and ID, for a reference its name and Witness Key
//     ID. A policy receipt keeps no content, so the intent in its ID is how
//     the plan recognizes content the node rejected.
//   - base: 16 hex digits of a digest of the policy set and snapshot a
//     policies change was written against, "-" for other kinds. A moved
//     base gives a new ID, so content written against an old one is filed
//     again.
//   - attempt: one more than the last attempt of the same intent and base
//     the node still holds, however it ended: the node answers a used ID
//     with the change it named, so filing again takes a new one.
//
// A retry with the same ID returns the change filed before, so a lost reply
// is safe to repeat.
const (
	requestIDScheme = "ag1"
	noBase          = "-"
	intentDomain    = "aplane.apagent.intent.v1"
	intentHexDigits = 32
	baseHexDigits   = 16
)

// intentDigest is the intent of a change of kind with fields, each encoded
// with its length so no two contents share an encoding.
func intentDigest(kind string, fields ...string) string {
	var buf []byte
	for _, field := range append([]string{intentDomain, kind}, fields...) {
		buf = binary.AppendUvarint(buf, uint64(len(field)))
		buf = append(buf, field...)
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])[:intentHexDigits]
}

// policyDocumentDigest is one document of a policies change.
type policyDocumentDigest struct {
	Selector string
	SHA256   string
}

func policiesIntent(docs []policyDocumentDigest) string {
	sorted := slices.Clone(docs)
	slices.SortFunc(sorted, func(x, y policyDocumentDigest) int { return strings.Compare(x.Selector, y.Selector) })
	fields := make([]string, 0, 2*len(sorted))
	for _, doc := range sorted {
		fields = append(fields, doc.Selector, doc.SHA256)
	}
	return intentDigest(signerapi.ChangeKindPolicies, fields...)
}

func assetIntent(genesisHash string, assetID uint64) string {
	return intentDigest(signerapi.ChangeKindAsset, genesisHash, strconv.FormatUint(assetID, 10))
}

func referenceIntent(name, witnessKeyID string) string {
	return intentDigest(signerapi.ChangeKindReference, name, witnessKeyID)
}

// policiesBase is the base a policies change is written against: the
// policy set and snapshot digests, decoded, then digested together. A
// digest that is not hex is taken as text, which only the node could have
// sent, and still gives one base per pair.
func policiesBase(policySetSHA256, snapshotSHA256 string) string {
	var buf []byte
	for _, digest := range []string{policySetSHA256, snapshotSHA256} {
		raw, err := hex.DecodeString(digest)
		if err != nil {
			raw = []byte(digest)
		}
		buf = binary.AppendUvarint(buf, uint64(len(raw)))
		buf = append(buf, raw...)
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])[:baseHexDigits]
}

func requestID(intent, base string, attempt int) string {
	return requestIDScheme + ":" + intent + ":" + base + ":" + strconv.Itoa(attempt)
}

// parsedRequestID is an ag1 request ID read back.
type parsedRequestID struct {
	intent, base string
	attempt      int
}

func parseRequestID(id string) (parsedRequestID, bool) {
	parts := strings.Split(id, ":")
	if len(parts) != 4 || parts[0] != requestIDScheme {
		return parsedRequestID{}, false
	}
	attempt, err := strconv.Atoi(parts[3])
	if err != nil || attempt < 1 {
		return parsedRequestID{}, false
	}
	return parsedRequestID{intent: parts[1], base: parts[2], attempt: attempt}, true
}

// standing is what the agent's changes say of content with intent and base:
// the open change for it, the receipt of an operator's rejection that keeps it
// from being filed again, or the request ID a new filing takes.
type standing struct {
	open     *signerapi.Change
	rejected *signerapi.Change
	request  string
}

// standingOf reads the agent's changes of kind for content with intent and
// base: those with the intent in their request ID, and those asksFor, if
// given, recognizes by what they name, however they were filed. A rejection
// counts at any base, since a receipt of a policies change keeps no content,
// only its intent; a pending change on another base is stale. Every change at
// the base uses up its attempt, however it ended: one that ended without its
// content live now, an applied one whose content the operator removed since
// or one the agent withdrew among them, is filed again under the next.
func standingOf(changes []signerapi.Change, kind, intent, base string, asksFor func(*signerapi.Change) bool) standing {
	var s standing
	attempt := 1
	for i := range changes {
		change := &changes[i]
		id, _ := parseRequestID(change.RequestID)
		ours := id.intent == intent
		if change.Kind != kind || !ours && (asksFor == nil || !asksFor(change)) {
			continue
		}
		if ours && id.base == base {
			attempt = max(attempt, id.attempt+1)
		}
		switch {
		case change.State == signerapi.ChangeStateRejected && s.rejected == nil:
			s.rejected = change
		case isOpen(*change):
			s.open = change
		}
	}
	s.request = requestID(intent, base, attempt)
	return s
}

// policiesStanding is standingOf for a policies change with docs, written
// against a node's policy as ctx gives it.
func policiesStanding(changes []signerapi.Change, docs []desiredDocument, ctx *signerapi.PolicyContextResponse) standing {
	return standingOf(changes, signerapi.ChangeKindPolicies, policiesIntent(digestsOf(docs)), policiesBase(ctx.PolicySetSHA256, ctx.SnapshotSHA256), nil)
}

// assetStanding is standingOf for a change to add an asset.
func assetStanding(changes []signerapi.Change, genesisHash string, assetID uint64) standing {
	return standingOf(changes, signerapi.ChangeKindAsset, assetIntent(genesisHash, assetID), noBase, func(c *signerapi.Change) bool {
		return c.Asset != nil && c.Asset.GenesisHash == genesisHash && c.Asset.AssetID == assetID
	})
}

// referenceStanding is standingOf for a change to import a witness key under
// a name.
func referenceStanding(changes []signerapi.Change, name, witnessKeyID string) standing {
	return standingOf(changes, signerapi.ChangeKindReference, referenceIntent(name, witnessKeyID), noBase, func(c *signerapi.Change) bool {
		return c.Reference != nil && c.Reference.Name == name && c.Reference.WitnessKeyID == witnessKeyID
	})
}
