// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keytypeux"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// An inspection says what a node serves and enforces now, for the operator to
// compare with the other node's inspection and the files the deployment was
// made from. It compares nothing itself, so nothing here says that a value
// is right. Every line is printable ASCII: labels and reference names, which
// someone chose, are quoted, and the rest is escaped as well.

// DeploymentWidth is the width the lines of an inspection's header and
// notices are kept to: the smallest terminal the TUI runs in, less a margin.
const DeploymentWidth = 78

// DeploymentAttempts bounds how often a client reads an inspection from its
// start, the first time included, while the node moves between its pages;
// after that it says DeploymentMoving.
const DeploymentAttempts = 4

// DeploymentMoving is what a client says of a node it could not read in one
// state.
const DeploymentMoving = "the node is changing: no one state could be read; try again"

// DeploymentAgentLine describes an agent an inspection can select, beside its
// fingerprint. changesUnknown says the change queue could not be read.
func DeploymentAgentLine(agent protocol.DeploymentAgentWire, changesUnknown bool) string {
	return labelled(fmt.Sprintf("%s; keys here %d; open changes %s", enrolled(agent.Enrolled), agent.Keys,
		openChanges(agent.OpenChanges, changesUnknown)), agent.Label, DeploymentWidth-6)
}

// labelled is line followed by a label someone chose, where there is one.
func labelled(line, label string, width int) string {
	if label == "" {
		return line
	}
	return termsafe.QuotedField(line+"  ", label, width)
}

func enrolled(is bool) string {
	if is {
		return "Enrolled"
	}
	return "Not enrolled"
}

func openChanges(open int, unknown bool) string {
	if unknown {
		return "unknown"
	}
	return fmt.Sprint(open)
}

// DeploymentHeader is the facts of a whole inspection: what was selected, the
// node, its default policy, and the keys beside the ones selected, which a
// change to that default reaches too. agent is the fingerprint inspected,
// empty for keys named by selector.
func DeploymentHeader(agent string, msg protocol.DeploymentInspectionMessage) []string {
	role := "Signer"
	if msg.NodeRole == string(noderole.RoleCosigner) {
		role = "Cosigner"
	}
	node := fmt.Sprintf("%s, %s; agent_changes %s", role, termsafe.ASCII(msg.GenerationID), termsafe.ASCII(msg.AgentChanges))
	selected := fmt.Sprintf("Keys named %d", msg.Selected)
	var lines []string
	if agent != "" {
		lines = append(lines, labelled("Agent "+agent, msg.AgentLabel, DeploymentWidth))
		node += "; open changes " + openChanges(msg.OpenChanges, msg.ChangesUnknown)
		selected = fmt.Sprintf("%s; its recorded keys %d", enrolled(msg.AgentEnrolled), msg.Selected)
	}
	return append(lines, node,
		"Node default  "+termsafe.ASCII(msg.DefaultPolicySHA256),
		fmt.Sprintf("%s; others here %d, %d on the default", selected, msg.OtherKeys, msg.OtherKeysOnDefault))
}

// DeploymentNotices is what the operator should know before reading an
// inspection, a line each.
func DeploymentNotices(msg protocol.DeploymentInspectionMessage) []string {
	var notices []string
	if msg.AgentChangesUnsaved {
		notices = append(notices, "agent_changes is NOT SAVED: a restart loads the saved mode.")
	}
	if msg.ChangesUnknown {
		notices = append(notices, "The change queue can't be read, so open changes are unknown.")
	}
	var other []string
	if msg.References == adminproto.ReferencesUnknown {
		other = append(other, "The reference library can't be read.")
	}
	if msg.InvalidReferences > 0 {
		other = append(other, fmt.Sprintf("Invalid library entries: %d.", msg.InvalidReferences))
	}
	if msg.PoliciesNotHeld > 0 {
		other = append(other, fmt.Sprintf("Policies for keys not held: %d.", msg.PoliciesNotHeld))
	}
	if len(other) > 0 {
		notices = append(notices, strings.Join(other, " "))
	}
	return notices
}

// DeploymentKeyMark says in a word which document governs a selected key.
func DeploymentKeyMark(key protocol.DeploymentKeyWire) string {
	switch {
	case !key.Served:
		return "not served"
	case key.OwnPolicy:
		return "own"
	}
	return "default"
}

// DeploymentRow is one fact about a key: its name and its value.
type DeploymentRow struct{ Name, Value string }

// DeploymentKeyRows is what the node serves and enforces for key, a fact a
// row. references is the inspection's account of the reference library. The
// label and the reference names are cut to keep their rows' values within
// width columns, or whole when width is 0.
func DeploymentKeyRows(key protocol.DeploymentKeyWire, references string, width int) []DeploymentRow {
	if !key.Served {
		return []DeploymentRow{{"Key", "not served by this node"}}
	}
	label := "none"
	if key.Label != "" {
		const note = " (locates only)"
		label = termsafe.QuotedField("", key.Label, max(width-len(note), 0)) + note
	}
	keyType := key.KeyType
	if mismatch := keytypeux.TemplateProvenanceLabel(key.TemplateProvenanceStatus); mismatch != "" {
		keyType += " (" + mismatch + ")"
	}
	rows := []DeploymentRow{{"Label", label}, {"Key type", keyType}}
	rows = append(rows, contractRows(key, references, width)...)
	policy := "On default"
	if key.OwnPolicy {
		policy = "Own policy"
	}
	rows = append(rows, DeploymentRow{policy, key.PolicySHA256})
	for i, row := range rows {
		if row.Name != "Label" && row.Name != "Library" && row.Name != recipientLabelRow {
			// The others name nothing anyone chose; one that is not ASCII
			// is escaped all the same.
			rows[i].Value = asciiLine(row.Value)
		}
	}
	return rows
}

// contractRows is the account's signing contract, as the review of a new
// account describes it, with the addresses of its recipient list that the
// inspection gives, as apdeploy's handoff lists them. The digest of the list is
// whole: whoever made the key chose the list, and could search for another
// that shares a part of the digest. A witness key has no contract, and what
// it may cosign is in its policy.
func contractRows(key protocol.DeploymentKeyWire, references string, width int) []DeploymentRow {
	host := key.Host
	if host == nil {
		if program := programWithoutHost(key); program != "" {
			return []DeploymentRow{{"Program", program}}
		}
		return nil
	}
	recipients, value := Recipients(host, key.Recipients)
	rows := []DeploymentRow{{"Transfers", Transfers(host)}, {recipients, value}}
	rows = append(rows, recipientRows(key, width)...)
	if key.RecipientsDigest != "" {
		rows = append(rows, DeploymentRow{"Digest", key.RecipientsDigest})
	}
	rows = append(rows, DeploymentRow{"Rekey", Rekey(host, key.RekeyTargets)})
	if !host.CosignerRequired {
		return append(rows, DeploymentRow{"Cosigner", "None"})
	}
	required := "Rekeys only, "
	if CosignerOnSpend(host) {
		required = "Required, "
	}
	return append(rows,
		DeploymentRow{"Cosigner", required + host.CosignerKeyType},
		DeploymentRow{"Witness ID", key.CosignerKeyID},
		DeploymentRow{"Library", libraryNames(key, references, width)})
}

// recipientLabelRow names the row under a recipient that gives its label,
// indented to read as the recipient's.
const recipientLabelRow = "  label"

// recipientRows is a row for each address of the recipient list the
// inspection gives, with the label of the node's key there on a row of its
// own under it, cut to width columns: beside an address, which takes most
// of an 80-column row, a label would keep a letter or two. One more row
// counts the rest, which only the digest covers.
func recipientRows(key protocol.DeploymentKeyWire, width int) []DeploymentRow {
	var rows []DeploymentRow
	for _, recipient := range key.RecipientList {
		rows = append(rows, DeploymentRow{"Recipient", recipient.Address})
		if recipient.Label != "" {
			rows = append(rows, DeploymentRow{recipientLabelRow, termsafe.QuotedField("", recipient.Label, width)})
		}
	}
	if more := key.Recipients - len(key.RecipientList); len(rows) > 0 && more > 0 {
		rows = append(rows, DeploymentRow{"Recipient", fmt.Sprintf("and %d more; the digest covers them", more)})
	}
	return rows
}

// programWithoutHost says what a key with no host contract authorizes, or
// "" for a witness key, which is no account's.
func programWithoutHost(key protocol.DeploymentKeyWire) string {
	switch key.Category {
	case keys.CategoryWitness:
		return ""
	case keys.CategoryEd25519, keys.CategoryNativePQ:
		return "none; the key alone authorizes any transaction"
	case keys.CategoryRotatingLsig:
		// What every stage program checks of the transaction it signs; that
		// the address is the next stage's is the signer's doing. It also
		// limits the validity to 100 rounds, which has no room here.
		return "any transaction that rekeys to another address and closes no ALGO"
	case keys.CategoryGenericLsig:
		return "no key; its own code decides, see its key details"
	case keys.CategoryDSALsig:
		if key.KeyType == key.BaseKeyType {
			return "no host contract; the key alone authorizes any transaction"
		}
	}
	return "no host contract; its own code decides, see its key details"
}

// libraryNames says under which names the node's reference library holds the
// key's Witness Key ID, as many as fit width columns, or all when it is 0,
// and counts the rest. An agent may have imported the entry, so it names the
// ID and confirms nothing.
func libraryNames(key protocol.DeploymentKeyWire, references string, width int) string {
	switch references {
	case adminproto.ReferencesRead:
	case adminproto.ReferencesNotShown:
		return "not shown to this session"
	default:
		return "unknown: the reference library can't be read"
	}
	count := len(key.ReferenceNames) + key.ReferenceNamesOmitted
	if count == 0 {
		return "no reference here holds this ID"
	}
	total := ""
	if count > 1 {
		total = fmt.Sprintf("%d names: ", count)
	}
	for shown := len(key.ReferenceNames); ; shown-- {
		rest := ""
		if shown < count {
			rest = fmt.Sprintf(" and %d more", count-shown)
		}
		if shown <= 1 {
			// One name is always shown, cut if it must be.
			return total + termsafe.QuotedField("", key.ReferenceNames[0], max(width-len(total)-len(rest), 0)) + rest
		}
		names := make([]string, shown)
		for i, name := range key.ReferenceNames[:shown] {
			names[i] = termsafe.QuotedField("", name, 0)
		}
		if value := total + strings.Join(names, ", ") + rest; width == 0 || len(value) <= width {
			return value
		}
	}
}

// PrintDeployment writes an inspection, every key of it. msg's Keys are those
// of all its pages.
func PrintDeployment(w io.Writer, agent string, msg protocol.DeploymentInspectionMessage) {
	for _, line := range DeploymentHeader(agent, msg) {
		_, _ = fmt.Fprintln(w, line)
	}
	for _, notice := range DeploymentNotices(msg) {
		_, _ = fmt.Fprintln(w, "note: "+notice)
	}
	for _, key := range msg.Keys {
		_, _ = fmt.Fprintf(w, "\n%s\n", asciiLine(key.Selector))
		for _, row := range DeploymentKeyRows(key, msg.References, 0) {
			_, _ = fmt.Fprintf(w, "  %-11s %s\n", row.Name+":", row.Value)
		}
	}
}
