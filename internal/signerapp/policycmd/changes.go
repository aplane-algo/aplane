// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"context"
	"errors"
	"fmt"
	"io"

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

// ChangesCommand is one apadmin changes command: the operator's review of
// the policy changes enrolled clients filed. Every one reads or changes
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
	// Much of a change is a client's text: everything written about one is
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

// escapedWriter escapes what it writes to printable ASCII, keeping line
// breaks (policyreview.EscapeChange).
type escapedWriter struct{ w io.Writer }

func (e escapedWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(e.w, policyreview.EscapeChange(string(p))); err != nil {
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
		policyreview.PrintChangeSummary(out, change)
	}
	return nil
}

// showChange prints a change's review: what the node says of it now, each
// proposed document against the one governing its key (the review `policy
// apply` gives a file), the asset or the reference it proposes, and the
// digest an approval names.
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
	var diffs []policyreview.DocumentDiff
	var diffErr error
	if len(review.Documents) > 0 {
		diffs, diffErr = changeDiffs(ctx, backend, id, review.Documents)
	}
	policyreview.PrintChange(out, review, diffs, diffErr)
	// A review that could not show the comparison offers no approval, and
	// fails, so a script can tell it was incomplete.
	if diffErr != nil {
		return fmt.Errorf("the documents could not be compared with the node's policy, so the review is incomplete: %w", diffErr)
	}
	if policyreview.ChangeApprovable(review, diffErr) {
		_, _ = fmt.Fprintf(out, "approve with: apadmin changes approve %s --sha256 %s\n", review.Change.ID, review.Change.ContentSHA256)
	}
	return nil
}

// changeDiffs compares each of the change's documents with the one
// governing its key, as `policy apply` compares a file before it commits.
func changeDiffs(ctx context.Context, backend onlineBackend, id string, reviewed []protocol.ChangeDocumentReviewWire) ([]policyreview.DocumentDiff, error) {
	view, pctx, err := getReviewState(ctx, backend)
	if err != nil {
		return nil, err
	}
	docs := make([]adminproto.PolicyDocument, 0, len(reviewed))
	for _, doc := range reviewed {
		var msg protocol.ChangeDocumentMessage
		if err := backend.roundTrip(protocol.GetChangeDocumentMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetChangeDocument, ID: onlineRequestID("changes-document")},
			ChangeID:    id, Key: doc.Key,
		}, protocol.MsgTypeChangeDocument, &msg); err != nil {
			return nil, err
		}
		if !msg.Success {
			return nil, resultError(msg.Code, msg.Error)
		}
		docs = append(docs, adminproto.PolicyDocument{Key: doc.Key, Document: msg.Document})
	}
	return diffChange(ctx, backend, view, pctx, docs, nil, map[string]string{policy.DefaultKey: policyreview.NodeDefaultName})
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
	applied := fmt.Sprintf("change %s applied as generation %s", command.ID, result.GenerationID)
	switch a, r := result.Change.Asset, result.Change.Reference; {
	case a != nil:
		applied += fmt.Sprintf(": asset %d on %s added to the ASA set", a.AssetID, a.Network)
	case r != nil:
		// A reference mints no generation.
		applied = fmt.Sprintf("change %s applied: reference %s imported", command.ID, termsafe.ASCII(r.Name))
	}
	_, _ = fmt.Fprintln(streams.Stdout, termsafe.Line(applied))
	return nil
}

// rejectChange rejects a pending change; its client reads the reason.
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
