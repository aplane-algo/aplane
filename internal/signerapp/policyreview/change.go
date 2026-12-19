// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// NodeDefaultName labels the node default in an agent change's diffs.
const NodeDefaultName = "the node default"

// Stale notes: what a change's review says of a pending change whose base
// the node has moved from, by the change's kind (StaleChangeNote).
const (
	stalePoliciesNote  = "the node's policy or its context changed since this change was filed: approving it is refused"
	staleAssetNote     = "the asset's network or the node's ASA set changed since this change was filed: approving it is refused"
	staleReferenceNote = "the reference's name or its Witness Key ID is in use since this change was filed: approving it is refused"
)

// StaleChangeNote is what the review of a pending change of kind says when
// its base has moved.
func StaleChangeNote(kind string) string {
	switch kind {
	case string(changequeue.KindAsset):
		return staleAssetNote
	case string(changequeue.KindReference):
		return staleReferenceNote
	}
	return stalePoliciesNote
}

// changeIndent starts each detail line under a change's row.
const changeIndent = "            "

// changeLabelWidth bounds a quoted agent label or reason on one line.
const changeLabelWidth = 80

// GoverningKeys lists, each once, the documents DiffChange compares a change
// with: the node default, each submitted key that has a document of its own
// now, and each removal.
func GoverningKeys(view adminproto.PolicyView, docs []adminproto.PolicyDocument, remove []string) []string {
	own := ownDocuments(view)
	keys := []string{policy.DefaultKey}
	seen := map[string]bool{policy.DefaultKey: true}
	add := func(key string) {
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	for _, doc := range docs {
		if own[doc.Key] {
			add(doc.Key)
		}
	}
	for _, key := range remove {
		add(key)
	}
	return keys
}

// DiffChange compares each submitted document, and each removal, with the
// document that governs its key now. current holds the node's documents, by
// key, for every key GoverningKeys names, read against the snapshot whose
// context is nodeContext; ASA amounts appear in the display units of that
// context's ASA set, beside their base units. A key without a document of
// its own is compared with the node default; a removal is compared with the
// default in force after the change, which is the submitted one when the
// same change replaces it. A change to the default also lists the held keys
// it governs. names gives a document's label by key; the key is used
// without one.
func DiffChange(view adminproto.PolicyView, nodeContext *policycontext.Context, current map[string]string, docs []adminproto.PolicyDocument, remove []string, names map[string]string) ([]DocumentDiff, error) {
	role, err := noderole.ParseRole(view.NodeRole)
	if err != nil {
		return nil, err
	}
	read := func(key string) (string, error) {
		doc, ok := current[key]
		if !ok {
			return "", fmt.Errorf("the node's document for %s was not read", key)
		}
		return doc, nil
	}
	label := ContextLabel(nodeContext)
	own := ownDocuments(view)
	activeDefault, err := read(policy.DefaultKey)
	if err != nil {
		return nil, err
	}
	nextDefault := activeDefault
	var out []DocumentDiff
	for _, doc := range docs {
		name := names[doc.Key]
		if name == "" {
			name = doc.Key
		}
		governing := activeDefault
		if own[doc.Key] {
			if governing, err = read(doc.Key); err != nil {
				return nil, err
			}
		}
		changes, identical, err := DiffCandidate(role, doc.Key, governing, doc.Document, own[doc.Key], label)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if doc.Key == policy.DefaultKey {
			nextDefault = doc.Document
			name += governedKeysNote(view, docs, remove)
		}
		out = append(out, DocumentDiff{Label: name, Changes: changes, Identical: identical})
	}
	for _, key := range remove {
		governing, err := read(key)
		if err != nil {
			return nil, err
		}
		changes, err := DiffRemoval(role, key, governing, nextDefault, label)
		if err != nil {
			return nil, err
		}
		out = append(out, DocumentDiff{Label: key, Changes: changes})
	}
	return out, nil
}

func ownDocuments(view adminproto.PolicyView) map[string]bool {
	own := map[string]bool{}
	for _, doc := range view.Documents {
		own[doc.Key] = true
	}
	return own
}

// governedKeysNote names the held keys a changed default reaches once the
// whole change is applied: those on the default now that are not gaining a
// document of their own in the same change, plus held keys losing theirs.
func governedKeysNote(view adminproto.PolicyView, docs []adminproto.PolicyDocument, remove []string) string {
	gaining := map[string]bool{}
	for _, doc := range docs {
		if doc.Key != policy.DefaultKey {
			gaining[doc.Key] = true
		}
	}
	removing := map[string]bool{}
	for _, key := range remove {
		removing[key] = true
	}
	var governed []string
	for _, st := range view.Keys {
		switch {
		case st.Status == adminproto.PolicyKeyDefault && !gaining[st.Key]:
			governed = append(governed, st.Key)
		case st.Status == adminproto.PolicyKeyOwn && removing[st.Key] && !gaining[st.Key]:
			governed = append(governed, st.Key)
		}
	}
	if len(governed) == 0 {
		return " (governs no held key; every held key has a policy of its own)"
	}
	return fmt.Sprintf(" (governs %d held key(s): %s)", len(governed), strings.Join(governed, ", "))
}

// ProblemsFromWire is the problems a check reply carries.
func ProblemsFromWire(problems []protocol.PolicyProblemWire) []adminproto.PolicyProblem {
	var out []adminproto.PolicyProblem
	for _, problem := range problems {
		out = append(out, adminproto.PolicyProblem{Key: problem.Key, Pointer: problem.Pointer, Message: problem.Message})
	}
	return out
}

// PrintChangeSummary writes a change's row, then its details each on a line
// of its own: the agent's label, its target (the keys, the asset and the
// unit the node observed, or the reference's name and full Witness Key
// ID), who decided it, and the outcome. A row is wider than a
// terminal, so a value on it could start a line that reads like another
// change's row. Much of it is an agent's or an asset issuer's text: the
// caller escapes what it writes for a terminal.
func PrintChangeSummary(w io.Writer, change protocol.ChangeSummaryWire) {
	state := change.State
	if change.Stale {
		state += " (stale)"
	}
	_, _ = fmt.Fprintf(w, "  %s  %-17s  filed %s\n", change.ID, state, change.CreatedAt.UTC().Format(time.RFC3339))
	agent := change.FilerLabel
	if agent == "" {
		agent = change.Filer
	}
	_, _ = fmt.Fprintln(w, termsafe.QuotedField(changeIndent+"agent ", agent, changeLabelWidth))
	for _, key := range change.Keys {
		_, _ = fmt.Fprintln(w, changeIndent+"key "+key)
	}
	if a := change.Asset; a != nil {
		line := fmt.Sprintf("%sasset %s %d", changeIndent, asciiLine(a.Network), a.AssetID)
		if a.UnitName != "" {
			line = termsafe.QuotedField(line+" ", a.UnitName, 0)
		}
		_, _ = fmt.Fprintln(w, line)
	}
	if r := change.Reference; r != nil {
		// The node checked the name's and the ID's shape at filing and at
		// load; they are escaped all the same, as every agent text is.
		_, _ = fmt.Fprintf(w, "%sreference %s %s\n", changeIndent, asciiLine(r.Name), asciiLine(r.WitnessKeyID))
	}
	if decided := Decided(change.DecidedBy); decided != "" {
		_, _ = fmt.Fprintln(w, changeIndent+decided)
	}
	if change.GenerationID != "" {
		_, _ = fmt.Fprintln(w, changeIndent+"generation "+change.GenerationID)
	}
	if change.Reason != "" {
		_, _ = fmt.Fprintln(w, termsafe.QuotedField(changeIndent+"reason ", change.Reason, changeLabelWidth))
	}
}

// Decided says who decided a change, from its summary's decided_by, as
// apadmin's batch commands and its Changes pane both print it. It says
// nothing of a change no one decided, nor names a decider it does not
// know: an unknown value is never read as the operator or the agent.
func Decided(decidedBy string) string {
	switch decidedBy {
	case adminproto.ChangeDecidedByOperator:
		return "decided by the operator"
	case adminproto.ChangeDecidedByAgent:
		return "decided by its agent (direct)"
	}
	return ""
}

// PrintChange writes a change's review: what the node says of it now, each
// proposed document with its key's label, the documents compared with the
// ones governing their keys (diffs, or diffErr, why they could not be), the
// external sources it names, an asset change's asset (printAsset) or a
// reference change's reference (printReference), and the node's check of
// it. The caller escapes what it writes for a terminal
// (EscapeChange). Text an agent or an asset's issuer wrote, or that may
// quote it, is written in ASCII here already, the diffs' values quoted so
// by the policy diff, so the only arrow the review keeps is a diff's own
// separator.
func PrintChange(w io.Writer, review protocol.ChangeReviewMessage, diffs []DocumentDiff, diffErr error) {
	change := review.Change
	PrintChangeSummary(w, change)
	_, _ = fmt.Fprintln(w, changeIndent+"expires "+change.ExpiresAt.UTC().Format(time.RFC3339))
	_, _ = fmt.Fprintln(w, changeIndent+"content sha256 "+change.ContentSHA256)
	if change.Stale {
		_, _ = fmt.Fprintln(w, StaleChangeNote(change.Kind))
	}
	if review.Asset != nil {
		printAsset(w, *review.Asset)
	}
	if review.Reference != nil {
		printReference(w, *review.Reference)
	}
	if len(review.Documents) > 0 {
		_, _ = fmt.Fprintln(w)
		for _, doc := range review.Documents {
			_, _ = fmt.Fprintf(w, "document for %s: sha256 %s (%d bytes)\n", doc.Key, doc.SHA256, doc.Size)
			if doc.KeyLabel != "" {
				_, _ = fmt.Fprintln(w, termsafe.QuotedField("  key label ", doc.KeyLabel, changeLabelWidth))
			}
		}
		if diffErr != nil {
			_, _ = fmt.Fprintf(w, "the documents could not be compared with the node's policy: %s\n", asciiLine(diffErr.Error()))
		} else {
			PrintDiffs(w, diffs)
		}
	}
	for _, src := range review.ExternalSources {
		printChangeSource(w, src)
	}
	PrintProblems(w, "error", asciiProblems(review.Errors), nil)
	PrintProblems(w, "warning", asciiProblems(review.Warnings), nil)
}

// printAsset writes what the node observed of a proposed asset at filing:
// its chain, its numeric ID, its parameters and its control addresses in
// full, then each asset whose name or unit reads the same, as a warning.
// The issuer's text is quoted, so its ends are plain and a lookalike shows
// as an escape.
func printAsset(w io.Writer, asset protocol.ChangeAssetReviewWire) {
	o := asset.Observation
	chain := "a chain no network names now"
	if asset.Network != "" {
		chain = asciiLine(asset.Network)
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "asset %d on %s, genesis hash %s\n", asset.AssetID, chain, asciiLine(asset.GenesisHash))
	_, _ = fmt.Fprintln(w, "  observed at filing "+asset.ObservedAt.UTC().Format(time.RFC3339))
	_, _ = fmt.Fprintln(w, termsafe.QuotedField("  name ", o.Name, 0))
	_, _ = fmt.Fprintln(w, termsafe.QuotedField("  unit ", o.UnitName, 0))
	_, _ = fmt.Fprintf(w, "  decimals %d\n", o.Decimals)
	_, _ = fmt.Fprintf(w, "  total %d base units\n", o.Total)
	_, _ = fmt.Fprintf(w, "  default frozen %t\n", o.DefaultFrozen)
	_, _ = fmt.Fprintln(w, termsafe.QuotedField("  url ", o.URL, 0))
	for _, address := range []struct{ role, value string }{
		{"creator", o.Creator}, {"manager", o.Manager}, {"reserve", o.Reserve}, {"freeze", o.Freeze}, {"clawback", o.Clawback},
	} {
		value := "none"
		if address.value != "" {
			value = asciiLine(address.value)
		}
		_, _ = fmt.Fprintf(w, "  %s %s\n", address.role, value)
	}
	for _, c := range asset.Collisions {
		other := fmt.Sprintf("asset %d on %s", c.AssetID, asciiLine(c.Network))
		if c.Network == "" {
			other = fmt.Sprintf("asset %d on genesis hash %s", c.AssetID, asciiLine(c.GenesisHash))
		}
		switch c.Origin {
		case adminproto.CollisionOriginProposed:
			other += ", which change " + asciiLine(c.Change) + " proposes"
		case adminproto.CollisionOriginBuiltin:
			other = "built-in " + other
		default:
			other += ", in the node's ASA set"
		}
		_, _ = fmt.Fprintf(w, "warning: its %s reads as that of %s\n", asciiLine(c.Field), other)
	}
}

// printReference writes what a reference change imports, the name and
// the public witness key by its type and full Witness Key ID, then what
// the name holds now and the other names already holding the key. The
// node checked the agent's text for shape, and the library's names are
// the operator's; both are escaped all the same.
func printReference(w io.Writer, ref protocol.ChangeReferenceReviewWire) {
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "cosigner reference %s\n", asciiLine(ref.Name))
	_, _ = fmt.Fprintln(w, "  witness key id "+asciiLine(ref.WitnessKeyID))
	_, _ = fmt.Fprintln(w, "  key type "+asciiLine(ref.KeyType))
	// NameKeyID and SameKeyNames reach only a session that may view the
	// node's references.
	switch {
	case ref.NameState == adminproto.ReferenceNameReference && ref.NameKeyID == "":
		_, _ = fmt.Fprintln(w, "  the name holds a reference now")
	case ref.NameState == adminproto.ReferenceNameReference:
		_, _ = fmt.Fprintln(w, "  the name holds the reference "+asciiLine(ref.NameKeyID)+" now")
	case ref.NameState == adminproto.ReferenceNameInvalid:
		_, _ = fmt.Fprintln(w, "  the name holds an entry that is not a valid reference now")
	default:
		_, _ = fmt.Fprintln(w, "  the name is unused now")
	}
	for _, name := range ref.SameKeyNames {
		_, _ = fmt.Fprintln(w, "  the node holds this Witness Key ID as the reference "+asciiLine(name))
	}
}

// asciiProblems is the node's check of a change, each problem written in
// ASCII: a message may quote the agent's text.
func asciiProblems(wire []protocol.PolicyProblemWire) []adminproto.PolicyProblem {
	problems := ProblemsFromWire(wire)
	for i := range problems {
		p := &problems[i]
		p.Key, p.Pointer, p.Message = asciiLine(p.Key), asciiLine(p.Pointer), asciiLine(p.Message)
	}
	return problems
}

// diffArrow is the arrow a policy diff draws between a value and the one
// replacing it. It is the review's own, and EscapeChange keeps it.
const diffArrow = "\u2192"

// EscapeChange is text about agent changes as an operator reads it:
// printable ASCII is itself, line breaks are kept, and every other
// character is escaped as termsafe.ASCII escapes it, so a lookalike letter
// in an agent's host or label shows as an escape. The diff's arrow, which
// is the review's own, is kept; PrintChange writes no other.
func EscapeChange(s string) string { return escapeText(s, true) }

// asciiLine is s with every character that is not printable ASCII escaped,
// line breaks and arrows too: text the review quotes on one line.
func asciiLine(s string) string { return escapeText(s, false) }

// escapeText escapes every character of s that is not printable ASCII as
// termsafe.ASCII does, but keeps quotes and backslashes as they are. With
// keepLayout, line breaks and the diff's arrow are kept.
func escapeText(s string, keepLayout bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case s[i] >= 0x20 && s[i] < 0x7f:
			b.WriteByte(s[i])
		case keepLayout && s[i] == '\n':
			b.WriteByte('\n')
		case keepLayout && strings.HasPrefix(s[i:], diffArrow):
			b.WriteString(diffArrow)
		default:
			b.WriteString(termsafe.ASCII(s[i : i+size]))
		}
		i += size
	}
	return b.String()
}

// ChangeApprovable reports whether a change's review allows its approval:
// it is pending, its base is the node's, the node's check found no error,
// and its documents were compared with the policy governing their keys
// (diffErr nil): a review that could not show that is incomplete.
func ChangeApprovable(review protocol.ChangeReviewMessage, diffErr error) bool {
	return diffErr == nil && review.Change.State == string(changequeue.StatePending) && !review.Change.Stale && len(review.Errors) == 0
}

func printChangeSource(w io.Writer, src protocol.ChangeExternalSourceWire) {
	token := "sends no token"
	if src.TakesToken {
		token = "sends a token in " + asciiLine(src.TokenHeader)
		if src.TokenPrefix != "" {
			token += fmt.Sprintf(" after %+q", src.TokenPrefix)
		}
	}
	// The URL is quoted, so its end is plain and it carries no arrow.
	_, _ = fmt.Fprintf(w, "external source %s of %s: %+q, %s\n", asciiLine(src.Name), asciiLine(src.Key), src.BaseURL, token)
	for _, pin := range src.TLSPins {
		_, _ = fmt.Fprintln(w, "  pinned server key sha256 "+asciiLine(pin))
	}
}
