// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policyexport"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
)

// ErrPolicyInvalid reports that check found errors; they have been printed.
var ErrPolicyInvalid = errors.New("policy is invalid")

// WriteOfflineTemplate writes a template apadmin carries itself: the
// shipped default for the role named by --embedded, or the preset named by
// --preset for the role --role names (cosigner by default), as the starting
// document for --key (or as the default itself); or, for --list-presets,
// that role's presets. It needs no node and no passphrase, and takes a
// command its caller validated. Every other template form prints a node's
// own default.
func WriteOfflineTemplate(command Command, streams Streams) error {
	if !command.NeedsNoNode() {
		return fmt.Errorf("policy template --embedded signer|cosigner, --preset NAME, or --list-presets is required without a node")
	}
	stdout := streams.normalized().Stdout
	var text string
	switch {
	case command.ListPresets:
		var b strings.Builder
		role := command.presetRole()
		for _, preset := range policytext.Presets(role) {
			fmt.Fprintf(&b, "%-20s %s\n", preset.Name, preset.Summary)
		}
		if note := policytext.PresetNote(role); note != "" {
			fmt.Fprintf(&b, "\n%s\n", note)
		}
		text = b.String()
	case command.Preset != "":
		var err error
		role := command.presetRole()
		if text, err = policytext.PresetTemplate(role, command.Preset, command.documentKey()); err != nil {
			// The role is never inferred from the name; say which flag
			// selects the other catalog when the name is there.
			for _, other := range []noderole.Role{noderole.RoleSigner, noderole.RoleCosigner} {
				if other != role && presetNamed(other, command.Preset) {
					return fmt.Errorf("%w; %q is a %s preset: add --role %s", err, command.Preset, other, other)
				}
			}
			return err
		}
	default:
		role, err := noderole.ParseRole(command.Embedded)
		if err != nil {
			return err
		}
		if text, err = policytext.EmbeddedTemplate(role, command.documentKey()); err != nil {
			return err
		}
	}
	_, err := io.WriteString(stdout, text)
	return err
}

// run executes one verb against a backend.
func run(ctx context.Context, command Command, streams Streams, backend Backend) error {
	switch command.Verb {
	case VerbStatus:
		return runStatus(ctx, streams, backend)
	case VerbExport:
		return runExport(ctx, command, streams, backend)
	case VerbTemplate:
		return runTemplate(ctx, command, streams, backend)
	case VerbCheck:
		return runCheck(ctx, command, streams, backend)
	case VerbDiff:
		return runDiff(ctx, command, streams, backend)
	case VerbApply, VerbRemove:
		return runApplyOrRemove(ctx, command, streams, backend)
	default:
		return fmt.Errorf("unsupported policy command %q", command.Verb)
	}
}

// runStatus prints the node's policy summary.
func runStatus(ctx context.Context, streams Streams, backend Backend) error {
	view, err := getPolicy(ctx, backend)
	if err != nil {
		return err
	}
	printStatus(streams.Stdout, view)
	return nil
}

// runExport writes one document, or with --dir every document and the node context.
func runExport(ctx context.Context, command Command, streams Streams, backend Backend) error {
	if command.ExportDir != "" {
		return exportAll(ctx, backend, streams, command.ExportDir)
	}
	doc, err := backend.Document(ctx, command.documentKey(), "")
	if err != nil {
		return err
	}
	if !doc.Success {
		return resultError(doc.Code, doc.Error)
	}
	_, err = io.WriteString(streams.Stdout, doc.Document)
	return err
}

// runTemplate prints a starting document for the node's role.
func runTemplate(ctx context.Context, command Command, streams Streams, backend Backend) error {
	view, err := getPolicy(ctx, backend)
	if err != nil {
		return err
	}
	role, err := noderole.ParseRole(view.NodeRole)
	if err != nil {
		return err
	}
	def, err := backend.Document(ctx, policy.DefaultKey, "")
	if err != nil {
		return err
	}
	if !def.Success {
		return resultError(def.Code, def.Error)
	}
	text, err := policytext.Template(role, command.documentKey(), []byte(def.Document))
	if err != nil {
		return err
	}
	_, err = io.WriteString(streams.Stdout, text)
	return err
}

// runCheck checks documents against the node, after comparing their export baseline.
func runCheck(ctx context.Context, command Command, streams Streams, backend Backend) error {
	selected, err := selectExport(command, streams)
	if err != nil {
		return err
	}
	if selected != nil {
		_, pctx, err := getReviewState(ctx, backend)
		if err != nil {
			return err
		}
		if err := compareExport(selected, pctx); err != nil {
			return err
		}
	}
	docs, names, err := policyreview.ReadDocuments(command.Args, streams.Stdin)
	if err != nil {
		return err
	}
	return checkDocuments(ctx, backend, streams, adminproto.CheckPolicyRequest{Documents: docs}, names)
}

// runDiff prints what applying the documents would change.
func runDiff(ctx context.Context, command Command, streams Streams, backend Backend) error {
	selected, err := selectExport(command, streams)
	if err != nil {
		return err
	}
	view, pctx, err := getReviewState(ctx, backend)
	if err != nil {
		return err
	}
	if err := compareExport(selected, pctx); err != nil {
		return err
	}
	docs, names, err := policyreview.ReadDocuments(command.Args, streams.Stdin)
	if err != nil {
		return err
	}
	diffs, err := diffChange(ctx, backend, view, pctx, docs, nil, names)
	if err != nil {
		return err
	}
	policyreview.PrintDiffs(streams.Stdout, diffs)
	return nil
}

// runApplyOrRemove checks, diffs, confirms and commits a change against the snapshot it reviewed.
func runApplyOrRemove(ctx context.Context, command Command, streams Streams, backend Backend) error {
	var selected *policyexport.Selected
	if command.Verb == VerbApply {
		var err error
		if selected, err = selectExport(command, streams); err != nil {
			return err
		}
	}
	view, pctx, err := getReviewState(ctx, backend)
	if err != nil {
		return err
	}
	if err := compareExport(selected, pctx); err != nil {
		return err
	}
	snapshot := pctx.SnapshotSHA256
	var req adminproto.ApplyPolicyRequest
	names := map[string]string{}
	if command.Verb == VerbApply {
		if req.Documents, names, err = policyreview.ReadDocuments(command.Args, streams.Stdin); err != nil {
			return err
		}
	} else {
		req.Remove = command.Args
	}
	if err := checkDocuments(ctx, backend, streams, adminproto.CheckPolicyRequest{Documents: req.Documents, Remove: req.Remove}, names); err != nil {
		return err
	}
	diffs, err := diffChange(ctx, backend, view, pctx, req.Documents, req.Remove, names)
	if err != nil {
		return err
	}
	if policyreview.Unchanged(diffs) {
		_, _ = fmt.Fprintln(streams.Stdout, "policy unchanged")
		return nil
	}
	policyreview.PrintDiffs(streams.Stdout, diffs)
	if !command.Yes {
		confirmed, err := ConfirmApply()
		if err != nil {
			return err
		}
		if !confirmed {
			return ErrApplyNotConfirmed
		}
	}
	// The commit is refused if anything the review saw moved: the
	// documents, the ASA set or the network mapping.
	req.ExpectedPolicySetSHA256 = view.PolicySetSHA256
	req.ExpectedSnapshotSHA256 = snapshot
	result, err := backend.Apply(ctx, req)
	if err != nil {
		return err
	}
	if !result.Success {
		policyreview.PrintProblems(streams.Stderr, "error", result.Errors, names)
		return resultError(result.Code, result.Error)
	}
	if result.Policy == nil || result.Policy.GenerationID == "" {
		_, _ = fmt.Fprintln(streams.Stdout, "policy unchanged")
		return nil
	}
	_, _ = fmt.Fprintf(streams.Stdout, "policy applied as generation %s\npolicy_set_sha256 %s\n",
		result.Policy.GenerationID, result.Policy.PolicySetSHA256)
	return nil
}

// getReviewState reads the policy summary and the node's context, and
// returns the summary with the composite snapshot a review is made against.
// The two reads must describe one state; if the policy moved between them,
// the review is refused rather than mixing two states.
func getReviewState(ctx context.Context, backend Backend) (adminproto.PolicyView, adminproto.PolicyContextView, error) {
	view, err := getPolicy(ctx, backend)
	if err != nil {
		return view, adminproto.PolicyContextView{}, err
	}
	pctx, err := backend.Context(ctx)
	if err != nil {
		return view, pctx, err
	}
	if !pctx.Success {
		return view, pctx, resultError(pctx.Code, pctx.Error)
	}
	if pctx.PolicySetSHA256 != view.PolicySetSHA256 || pctx.SnapshotSHA256 == "" {
		return view, pctx, resultError(protocol.ResultCodePolicySnapshotChanged, "the node's policy changed while it was being read; run the command again")
	}
	return view, pctx, nil
}

// exportAll writes every document the node holds, and its context, into dir.
// Each document is fetched against the snapshot the summary and context were
// read at, so the node refuses a fetch once either moved; the writer checks
// every document against the summary before anything is written.
func exportAll(ctx context.Context, backend Backend, streams Streams, dir string) error {
	view, pctx, err := getReviewState(ctx, backend)
	if err != nil {
		return err
	}
	docs := make([]policyexport.Document, 0, len(view.Documents))
	for _, info := range view.Documents {
		doc, err := backend.Document(ctx, info.Key, pctx.SnapshotSHA256)
		if err != nil {
			return err
		}
		if !doc.Success {
			return resultError(doc.Code, doc.Error)
		}
		docs = append(docs, policyexport.Document{Key: info.Key, Document: doc.Document, SHA256: info.SHA256})
	}
	tokens := exportSourceTokenBindings(ctx, backend, pctx, streams)
	paths, err := apadminapp.WritePolicyExport(dir, docs, pctx, tokens, time.Now())
	if err != nil {
		if len(paths) > 0 {
			return fmt.Errorf("%w; the unfinished export is left in %s", err, dir)
		}
		return err
	}
	_, _ = fmt.Fprintf(streams.Stdout, "exported %d policy document(s) and the node context to %s\n", len(paths), dir)
	return nil
}

// exportSourceTokenBindings reads, on a cosigner, the binding of every token
// by selector and source, for the export to record. When the node cannot
// say, the export records none and says so in one line: appolicy check then
// gives no missing-token warning for it.
func exportSourceTokenBindings(ctx context.Context, backend Backend, pctx adminproto.PolicyContextView, streams Streams) policy.ExternalTokenBindings {
	if pctx.NodeRole != string(noderole.RoleCosigner) {
		return nil
	}
	bindings, err := backend.SourceTokenBindings(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(streams.Stderr, "note: the export records no source tokens, so appolicy check gives no missing-token warning from it: %v\n", err)
		return nil
	}
	return bindings
}

// selectExport finds the export context the files come from, unless the
// command compares none. Files not from an export have none; that is said,
// since their review then has no export baseline to compare.
func selectExport(command Command, streams Streams) (*policyexport.Selected, error) {
	if command.NoNodeContext {
		_, _ = fmt.Fprintln(streams.Stderr, "note: --no-node-context: the files are compared with the node as it is now, with no export baseline")
		return nil, nil
	}
	selected, err := policyexport.Discover(command.Args, command.NodeContext)
	if err != nil {
		return nil, err
	}
	if selected == nil {
		_, _ = fmt.Fprintln(streams.Stderr, "note: the files are not from an export; they are compared with the node as it is now, with no export baseline")
	}
	return selected, nil
}

// compareExport refuses files from an export the node has moved on from
// (policyexport.Selected.Compare).
func compareExport(selected *policyexport.Selected, pctx adminproto.PolicyContextView) error {
	if selected == nil {
		return nil
	}
	if err := selected.Compare(pctx.ContextSHA256, pctx.PolicySetSHA256, pctx.SnapshotSHA256); err != nil {
		return resultError(protocol.ResultCodePolicyExportStale, err.Error())
	}
	return nil
}

func getPolicy(ctx context.Context, backend Backend) (adminproto.PolicyView, error) {
	view, err := backend.Get(ctx)
	if err != nil {
		return view, err
	}
	if !view.Success {
		return view, resultError(view.Code, view.Error)
	}
	return view, nil
}

// checkDocuments runs check, prints its problems, and fails when the
// documents are invalid.
func checkDocuments(ctx context.Context, backend Backend, streams Streams, req adminproto.CheckPolicyRequest, names map[string]string) error {
	result, err := backend.Check(ctx, req)
	if err != nil {
		return err
	}
	if !result.Success {
		return resultError(result.Code, result.Error)
	}
	policyreview.PrintProblems(streams.Stderr, "error", result.Errors, names)
	policyreview.PrintProblems(streams.Stderr, "warning", result.Warnings, names)
	if !result.Valid {
		return ErrPolicyInvalid
	}
	if len(req.Documents) > 0 {
		_, _ = fmt.Fprintln(streams.Stdout, "policy OK")
	}
	return nil
}

func printStatus(w io.Writer, view adminproto.PolicyView) {
	byKey := make(map[string]adminproto.PolicyDocumentInfo, len(view.Documents))
	for _, doc := range view.Documents {
		byKey[doc.Key] = doc
	}
	_, _ = fmt.Fprintf(w, "%s policy\n", view.NodeRole)
	if def, ok := byKey[policy.DefaultKey]; ok {
		_, _ = fmt.Fprintf(w, "  default       %s\n", documentSummary(def))
	}
	_, _ = fmt.Fprintf(w, "keys (%d)\n", len(view.Keys))
	for _, st := range view.Keys {
		switch st.Status {
		case adminproto.PolicyKeyOwn:
			_, _ = fmt.Fprintf(w, "  %s  own policy    %s\n", st.Key, documentSummary(byKey[st.Key]))
		case adminproto.PolicyKeyNotHeld:
			_, _ = fmt.Fprintf(w, "  %s  key not held  %s\n", st.Key, documentSummary(byKey[st.Key]))
		default:
			_, _ = fmt.Fprintf(w, "  %s  default\n", st.Key)
		}
	}
	_, _ = fmt.Fprintf(w, "policy_set_sha256 %s\n", view.PolicySetSHA256)
}

func documentSummary(doc adminproto.PolicyDocumentInfo) string {
	summary := fmt.Sprintf("sha256 %s  %d bytes", doc.SHA256, doc.Size)
	if doc.SignedAtUnix > 0 {
		summary += "  applied " + time.Unix(doc.SignedAtUnix, 0).UTC().Format(time.RFC3339)
	}
	return summary
}

func resultError(code, msg string) error {
	if msg == "" {
		msg = "policy request failed"
	}
	if code == "" {
		return errors.New(msg)
	}
	return fmt.Errorf("%s (%s)", msg, code)
}

// diffChange compares each submitted document, and each removal, with the
// document that governs its key now. A key without a document of its own is
// compared with the node default; a removal is compared with the default in
// force after the change, which is the submitted one when the same change
// replaces it. A change to the default also lists the held keys it governs.
func diffChange(ctx context.Context, backend Backend, view adminproto.PolicyView, pctx adminproto.PolicyContextView, docs []adminproto.PolicyDocument, remove []string, names map[string]string) ([]policyreview.DocumentDiff, error) {
	role, err := noderole.ParseRole(view.NodeRole)
	if err != nil {
		return nil, err
	}
	// The diff is rendered in the context of the reviewed snapshot, checked
	// against its own digests: ASA amounts appear in the display units of
	// the node's ASA set, beside their base units, and the apply names the
	// same snapshot.
	nodeContext, err := apadminapp.PolicyContextFromView(pctx)
	if err != nil {
		return nil, err
	}
	label := policyreview.ContextLabel(nodeContext)
	snapshot := pctx.SnapshotSHA256
	own := map[string]bool{}
	for _, doc := range view.Documents {
		own[doc.Key] = true
	}
	fetch := func(key string) (string, error) {
		// Read against the reviewed snapshot: a document that moved since is
		// refused, so the diff shows the state the apply will be checked
		// against.
		current, err := backend.Document(ctx, key, snapshot)
		if err != nil {
			return "", err
		}
		if !current.Success {
			return "", resultError(current.Code, current.Error)
		}
		return current.Document, nil
	}
	activeDefault, err := fetch(policy.DefaultKey)
	if err != nil {
		return nil, err
	}
	nextDefault := activeDefault
	var out []policyreview.DocumentDiff
	for _, doc := range docs {
		name := names[doc.Key]
		if name == "" {
			name = doc.Key
		}
		current, ownCurrent := activeDefault, false
		if own[doc.Key] {
			if current, err = fetch(doc.Key); err != nil {
				return nil, err
			}
			ownCurrent = true
		}
		changes, identical, err := policyreview.DiffCandidate(role, doc.Key, current, doc.Document, ownCurrent, label)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if doc.Key == policy.DefaultKey {
			nextDefault = doc.Document
			name += governedKeysNote(view, docs, remove)
		}
		out = append(out, policyreview.DocumentDiff{Label: name, Changes: changes, Identical: identical})
	}
	for _, key := range remove {
		current, err := fetch(key)
		if err != nil {
			return nil, err
		}
		changes, err := policyreview.DiffRemoval(role, key, current, nextDefault, label)
		if err != nil {
			return nil, err
		}
		out = append(out, policyreview.DocumentDiff{Label: key, Changes: changes})
	}
	return out, nil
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

func presetNamed(role noderole.Role, name string) bool {
	for _, p := range policytext.Presets(role) {
		if p.Name == name {
			return true
		}
	}
	return false
}
