// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// ChangesUsage names the changes verbs.
const ChangesUsage = "usage: apadmin changes <list|show|approve|reject>"

const (
	changesList    = "list"
	changesShow    = "show"
	changesApprove = "approve"
	changesReject  = "reject"
)

// changesPage is the page size list asks for; it reads every page.
const changesPage = 100

// changeLabelWidth bounds a quoted agent label or reason on one line.
const changeLabelWidth = 80

// ChangesCommand is one apadmin changes command: the operator's review of
// the policy changes enrolled agents filed. Every one reads or changes
// policy, so it runs on an unlocked signer, as the policy commands do.
type ChangesCommand struct {
	Verb   string
	ID     string
	SHA256 string
	Reason string
}

// ParseChangesCommand parses the arguments after "apadmin changes".
func ParseChangesCommand(args []string) (ChangesCommand, error) {
	if len(args) == 0 {
		return ChangesCommand{}, errors.New(ChangesUsage)
	}
	command := ChangesCommand{Verb: args[0]}
	switch command.Verb {
	case changesList:
		if len(args) != 1 {
			return ChangesCommand{}, errors.New("usage: apadmin changes list")
		}
	case changesShow:
		if len(args) != 2 {
			return ChangesCommand{}, errors.New("usage: apadmin changes show <change-id>")
		}
		command.ID = args[1]
	case changesApprove:
		positional, flags, err := apadminapp.SplitFlags(args[1:], "sha256")
		if err != nil || len(positional) != 1 || flags["sha256"] == "" {
			return ChangesCommand{}, errors.New("usage: apadmin changes approve <change-id> --sha256 <content-sha256>")
		}
		command.ID, command.SHA256 = positional[0], flags["sha256"]
	case changesReject:
		positional, flags, err := apadminapp.SplitFlags(args[1:], "reason")
		if err != nil || len(positional) != 1 {
			return ChangesCommand{}, errors.New("usage: apadmin changes reject <change-id> [--reason <text>]")
		}
		command.ID, command.Reason = positional[0], flags["reason"]
	default:
		return ChangesCommand{}, errors.New(ChangesUsage)
	}
	return command, nil
}

// RunChanges runs a parsed changes command on an unlocked session.
func (r OnlineRunner) RunChanges(ctx context.Context, command ChangesCommand, streams Streams) error {
	streams = streams.normalized()
	return r.withBackend(streams, false, func(backend onlineBackend) error {
		return runChanges(ctx, command, streams, backend)
	})
}

func runChanges(ctx context.Context, command ChangesCommand, streams Streams, backend onlineBackend) error {
	// Much of a change is an agent's text: everything written about one is
	// escaped for a terminal.
	out := escapedWriter{streams.Stdout}
	switch command.Verb {
	case changesList:
		return listChanges(backend, out)
	case changesShow:
		return showChange(ctx, backend, command.ID, out)
	case changesApprove:
		return approveChange(backend, command, streams)
	case changesReject:
		return rejectChange(backend, command, streams)
	}
	return errors.New(ChangesUsage)
}

// escapedWriter escapes what it writes for a terminal, keeping line breaks.
type escapedWriter struct{ w io.Writer }

func (e escapedWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(e.w, termsafe.Lines(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// listChanges prints every change on the node, newest first.
func listChanges(backend onlineBackend, out io.Writer) error {
	var changes []protocol.ChangeSummaryWire
	cursor := ""
	for {
		var page protocol.ChangesListMessage
		if err := backend.roundTrip(protocol.ListChangesMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListChanges, ID: onlineRequestID("changes-list")},
			Cursor:      cursor, Limit: changesPage,
		}, protocol.MsgTypeChangesList, &page); err != nil {
			return err
		}
		if !page.Success {
			return resultError(page.Code, page.Error)
		}
		changes = append(changes, page.Changes...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if len(changes) == 0 {
		_, _ = fmt.Fprintln(out, "no changes filed")
		return nil
	}
	_, _ = fmt.Fprintf(out, "%d change(s)\n", len(changes))
	for _, change := range changes {
		printChangeSummary(out, change)
	}
	return nil
}

// changeIndent starts each detail line under a change's row.
const changeIndent = "            "

// printChangeSummary prints a change's row, then its details each on a line
// of its own: the agent's label, the keys, and the outcome. A row is wider
// than a terminal, so a value on it could start a line that reads like
// another change's row.
func printChangeSummary(out io.Writer, change protocol.ChangeSummaryWire) {
	state := change.State
	if change.Stale {
		state += " (stale)"
	}
	_, _ = fmt.Fprintf(out, "  %s  %-17s  filed %s\n", change.ID, state, change.CreatedAt.UTC().Format(time.RFC3339))
	agent := change.FilerLabel
	if agent == "" {
		agent = change.Filer
	}
	_, _ = fmt.Fprintln(out, termsafe.QuotedField(changeIndent+"agent ", agent, changeLabelWidth))
	for _, key := range change.Keys {
		_, _ = fmt.Fprintln(out, changeIndent+"key "+key)
	}
	if change.GenerationID != "" {
		_, _ = fmt.Fprintln(out, changeIndent+"generation "+change.GenerationID)
	}
	if change.Reason != "" {
		_, _ = fmt.Fprintln(out, termsafe.QuotedField(changeIndent+"reason ", change.Reason, changeLabelWidth))
	}
}

// showChange prints a change's review: what the node says of it now, each
// proposed document against the one governing its key (the review `policy
// apply` gives a file), and the digest an approval names.
func showChange(ctx context.Context, backend onlineBackend, id string, out io.Writer) error {
	var review protocol.ChangeReviewMessage
	if err := backend.roundTrip(protocol.GetChangeReviewMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetChangeReview, ID: onlineRequestID("changes-show")},
		ChangeID:    id,
	}, protocol.MsgTypeChangeReview, &review); err != nil {
		return err
	}
	if !review.Success {
		return resultError(review.Code, review.Error)
	}
	change := review.Change
	printChangeSummary(out, change)
	_, _ = fmt.Fprintln(out, changeIndent+"expires "+change.ExpiresAt.UTC().Format(time.RFC3339))
	_, _ = fmt.Fprintln(out, changeIndent+"content sha256 "+change.ContentSHA256)
	if change.Stale {
		_, _ = fmt.Fprintln(out, "the node's policy or its context changed since this change was filed: approving it is refused")
	}
	var compareErr error
	if len(review.Documents) > 0 {
		_, _ = fmt.Fprintln(out)
		for _, doc := range review.Documents {
			_, _ = fmt.Fprintf(out, "document for %s: sha256 %s (%d bytes)\n", doc.Key, doc.SHA256, doc.Size)
			if doc.KeyLabel != "" {
				_, _ = fmt.Fprintln(out, termsafe.QuotedField("  key label ", doc.KeyLabel, changeLabelWidth))
			}
		}
		if err := printChangeDiffs(ctx, backend, id, review.Documents, out); err != nil {
			compareErr = fmt.Errorf("the documents could not be compared with the node's policy, so the review is incomplete: %w", err)
		}
	}
	for _, src := range review.ExternalSources {
		printChangeSource(out, src)
	}
	policyreview.PrintProblems(out, "error", problemsFromWire(review.Errors), nil)
	policyreview.PrintProblems(out, "warning", problemsFromWire(review.Warnings), nil)
	// A review that could not show the comparison offers no approval, and
	// fails, so a script can tell it was incomplete.
	if compareErr != nil {
		return compareErr
	}
	if change.State == "pending" && !change.Stale && len(review.Errors) == 0 {
		_, _ = fmt.Fprintf(out, "approve with: apadmin changes approve %s --sha256 %s\n", change.ID, change.ContentSHA256)
	}
	return nil
}

// printChangeDiffs compares each of the change's documents with the one
// governing its key, as `policy apply` compares a file before it commits.
func printChangeDiffs(ctx context.Context, backend onlineBackend, id string, reviewed []protocol.ChangeDocumentReviewWire, out io.Writer) error {
	view, pctx, err := getReviewState(ctx, backend)
	if err != nil {
		return err
	}
	docs := make([]adminproto.PolicyDocument, 0, len(reviewed))
	for _, doc := range reviewed {
		var msg protocol.ChangeDocumentMessage
		if err := backend.roundTrip(protocol.GetChangeDocumentMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetChangeDocument, ID: onlineRequestID("changes-document")},
			ChangeID:    id, Key: doc.Key,
		}, protocol.MsgTypeChangeDocument, &msg); err != nil {
			return err
		}
		if !msg.Success {
			return resultError(msg.Code, msg.Error)
		}
		docs = append(docs, adminproto.PolicyDocument{Key: doc.Key, Document: msg.Document})
	}
	names := map[string]string{policy.DefaultKey: "the node default"}
	diffs, err := diffChange(ctx, backend, view, pctx, docs, nil, names)
	if err != nil {
		return err
	}
	policyreview.PrintDiffs(out, diffs)
	return nil
}

func printChangeSource(out io.Writer, src protocol.ChangeExternalSourceWire) {
	token := "sends no token"
	if src.TakesToken {
		token = "sends a token in " + src.TokenHeader
		if src.TokenPrefix != "" {
			token += fmt.Sprintf(" after %q", src.TokenPrefix)
		}
	}
	_, _ = fmt.Fprintf(out, "external source %s of %s: %s, %s\n", src.Name, src.Key, src.BaseURL, token)
	for _, pin := range src.TLSPins {
		_, _ = fmt.Fprintln(out, "  pinned server key sha256 "+pin)
	}
}

// approveChange applies a pending change, naming the content digest the
// review showed.
func approveChange(backend onlineBackend, command ChangesCommand, streams Streams) error {
	var result protocol.ApproveChangeResultMessage
	if err := backend.roundTrip(protocol.ApproveChangeMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeApproveChange, ID: onlineRequestID("changes-approve")},
		ChangeID:    command.ID, ContentSHA256: command.SHA256,
	}, protocol.MsgTypeApproveChangeResult, &result); err != nil {
		return err
	}
	if result.ReceiptError != "" {
		_, _ = fmt.Fprintln(streams.Stderr, termsafe.Line("warning: "+result.ReceiptError))
	}
	if !result.Success {
		if result.Change.State != "" {
			_, _ = fmt.Fprintln(streams.Stderr, termsafe.Line(fmt.Sprintf("change %s is %s", command.ID, result.Change.State)))
		}
		return resultError(result.Code, termsafe.Line(result.Error))
	}
	_, _ = fmt.Fprintln(streams.Stdout, termsafe.Line(fmt.Sprintf("change %s applied as generation %s", command.ID, result.GenerationID)))
	return nil
}

// rejectChange rejects a pending change; its agent reads the reason.
func rejectChange(backend onlineBackend, command ChangesCommand, streams Streams) error {
	var result protocol.RejectChangeResultMessage
	if err := backend.roundTrip(protocol.RejectChangeMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRejectChange, ID: onlineRequestID("changes-reject")},
		ChangeID:    command.ID, Reason: command.Reason,
	}, protocol.MsgTypeRejectChangeResult, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError(result.Code, termsafe.Line(result.Error))
	}
	_, _ = fmt.Fprintln(streams.Stdout, termsafe.Line("change "+command.ID+" rejected"))
	return nil
}
