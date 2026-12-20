// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const clientsUsage = "usage: apadmin clients <list|approve|reject|import|revoke>"

// maxClientPublicKeyBytes bounds a public-key file before it is read.
const maxClientPublicKeyBytes = 16 * 1024

// parseClients parses a clients command. Listing is read-only; enrollment
// changes take an unlocked session like other registry mutations.
func parseClients(args []string) (catalogCommand, error) {
	if len(args) == 0 {
		return catalogCommand{}, errors.New(clientsUsage)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return catalogCommand{}, errors.New("usage: apadmin clients list")
		}
		return observerCommand(Catalog.listClients), nil
	case "approve":
		fingerprint, flags, err := parseClientsFingerprintArgs("approve", args[1:], "role", "shown-label", "label", "delegation-digest")
		if err != nil {
			return catalogCommand{}, err
		}
		role := auth.RoleClient
		if value, set := flags["role"]; set {
			if role = auth.Role(value); !role.Known() {
				return catalogCommand{}, fmt.Errorf("unknown role %q: use client or agent", value)
			}
		}
		return unlockedCommand(func(c Catalog) error {
			return c.approveClient(fingerprint, role, flags["shown-label"], flags["label"], flags["delegation-digest"])
		}), nil
	case "reject":
		fingerprint, _, err := parseClientsFingerprintArgs("reject", args[1:])
		if err != nil {
			return catalogCommand{}, err
		}
		return unlockedCommand(func(c Catalog) error { return c.rejectClient(fingerprint) }), nil
	case "revoke":
		fingerprint, _, err := parseClientsFingerprintArgs("revoke", args[1:])
		if err != nil {
			return catalogCommand{}, err
		}
		return unlockedCommand(func(c Catalog) error { return c.revokeClient(fingerprint) }), nil
	case "import":
		path, label, err := parseClientsImportArgs(args[1:])
		if err != nil {
			return catalogCommand{}, err
		}
		cmd := unlockedCommand(func(c Catalog) error { return c.importClient(path, label) })
		cmd.readsStdin = path == "-"
		return cmd, nil
	}
	return catalogCommand{}, errors.New(clientsUsage)
}

// parseClientsFingerprintArgs parses a clients verb that names a key by
// fingerprint and takes the flags named, each at most once, trimmed.
func parseClientsFingerprintArgs(verb string, args []string, flagNames ...string) (fingerprint string, flags map[string]string, err error) {
	usage := fmt.Sprintf("usage: apadmin clients %s <fingerprint>", verb)
	for _, name := range flagNames {
		usage += fmt.Sprintf(" [--%s <%s>]", name, clientsFlagValue[name])
	}
	positional, flags, err := SplitFlags(args, flagNames...)
	if err != nil || len(positional) != 1 {
		return "", nil, fmt.Errorf("%s", usage)
	}
	fingerprint = strings.TrimSpace(positional[0])
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		return "", nil, fmt.Errorf("%s: fingerprint must be the SHA256: form shown by apshell", usage)
	}
	return fingerprint, flags, nil
}

// clientsFlagValue names each clients flag's value in a usage line.
var clientsFlagValue = map[string]string{"role": "client|agent", "shown-label": "text", "label": "text", "delegation-digest": "hex"}

func parseClientsImportArgs(args []string) (path, label string, err error) {
	const usage = "usage: apadmin clients import <public-key-file|-> [--label <text>]"
	positional, flags, err := SplitFlags(args, "label")
	if err != nil || len(positional) != 1 {
		return "", "", fmt.Errorf("%s", usage)
	}
	return positional[0], flags["label"], nil
}

// SplitFlags separates the optional flags named from the positional
// arguments of a batch verb (clients, changes, rotate), returning each flag's
// trimmed value. A flag is accepted before or after the positional argument,
// as the documented forms show it, which the standard flag package does not
// allow since it stops at the first positional. "--name <value>", "--name=<value>", and
// the single-dash spellings are all accepted; "--" ends flag parsing. Any
// other flag is an error, as is a repeated flag or one without a value.
func SplitFlags(args []string, names ...string) (positional []string, flags map[string]string, err error) {
	flags = map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !slices.Contains(names, name) {
			return nil, nil, fmt.Errorf("unknown flag %q", arg)
		}
		if _, set := flags[name]; set {
			return nil, nil, fmt.Errorf("--%s given more than once", name)
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("--%s needs a value", name)
			}
			i++
			value = args[i]
		}
		flags[name] = strings.TrimSpace(value)
	}
	return positional, flags, nil
}

// listClients prints the waiting enrollment requests and the enrolled keys,
// each with its role.
func (c Catalog) listClients() error {
	var pending protocol.PendingEnrollmentsListMessage
	if err := c.Client.Request(protocol.ListPendingEnrollmentsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListPendingEnrollments, ID: c.requestID("clients-pending")},
	}, &pending); err != nil {
		return err
	}
	var enrolled protocol.EnrolledKeysListMessage
	if err := c.Client.Request(protocol.ListEnrolledKeysMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListEnrolledKeys, ID: c.requestID("clients-list")},
	}, &enrolled); err != nil {
		return err
	}
	out := c.Streams.Stdout
	if len(pending.Requests) == 0 {
		c.info("no enrollment requests waiting")
	} else {
		c.info("%d enrollment request(s) waiting for approval", len(pending.Requests))
		for _, req := range pending.Requests {
			line := fmt.Sprintf("  pending   %-6s  %s  %s", req.Role, req.Fingerprint, req.KeyType)
			if req.RemoteAddr != "" {
				line += "  from " + req.RemoteAddr
			}
			line += "  " + time.Unix(req.RequestedAt, 0).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintln(out, termsafe.Line(line))
			printClientLabel(out, req.Label)
			printShownLabelArgument(out, req.Label)
			if auth.Role(req.Role) == auth.RoleAgent {
				printAgentGives(out, req)
			} else {
				_, _ = fmt.Fprintln(out, generatedKeysLine(req.GeneratedKeys))
			}
		}
	}
	if len(enrolled.Keys) == 0 {
		c.info("no enrolled keys")
		return nil
	}
	c.info("%d enrolled key(s)", len(enrolled.Keys))
	for _, key := range enrolled.Keys {
		line := fmt.Sprintf("  enrolled  %-6s  %s  %s", key.Role, key.Fingerprint, key.KeyType)
		if key.Connected {
			line += "  (connected)"
		}
		_, _ = fmt.Fprintln(out, termsafe.Line(line))
		printClientLabel(out, key.Label)
	}
	return nil
}

// generatedKeysLine says how many aplane keys on the node a requesting key
// generated: approving it restores its management of them.
func generatedKeysLine(count *int) string {
	if count == nil {
		return "            generated keys unknown while the signer is locked"
	}
	return fmt.Sprintf("            generated %d aplane key(s) here", *count)
}

// printAgentGives says what approving an agent's request gives it, and the
// digest to approve with; the keys it gives are the keys it generated, so
// they are not counted twice. GeneratedKeys is nil when the keys could not
// be read.
func printAgentGives(out io.Writer, req protocol.PendingEnrollmentInfo) {
	switch {
	case req.GeneratedKeys == nil:
		_, _ = fmt.Fprintln(out, "            what approving gives the agent is unknown while the signer is locked")
	case printGiven(out, "approving gives the agent", req.EnrollmentDelegation):
		_, _ = fmt.Fprintln(out, termsafe.Line("            to approve, add --role agent --delegation-digest "+req.DelegationDigest))
	}
}

// printGiven prints what an agent's approval gives it, after what: the
// aplane keys it is recorded as generating, none included, and the
// agent_changes mode it is enrolled under, with what that does to its
// changes; then each key on a row of its own with its key type and its
// label quoted on a line under it, as a client's label is, and the count
// of those not listed. It prints nothing and reports false for what
// carries no digest: a client's approval, which gives nothing.
func printGiven(out io.Writer, what string, given protocol.EnrollmentDelegation) bool {
	if given.DelegationDigest == "" {
		return false
	}
	keys := "no aplane key"
	if total := len(given.Delegated) + given.DelegatedOmitted; total > 0 {
		keys = fmt.Sprintf("%d aplane key(s)", total)
	}
	_, _ = fmt.Fprintln(out, termsafe.Line(fmt.Sprintf("            %s %s, under agent_changes %s", what, keys, given.AgentChanges)))
	if effect := AgentChangesEffect(given.AgentChanges); effect != "" {
		_, _ = fmt.Fprintln(out, "            its changes are "+effect)
	}
	if given.AgentChangesUnsaved {
		_, _ = fmt.Fprintln(out, "            agent_changes is not saved: the signer refuses the approval until it is")
	}
	for _, key := range given.Delegated {
		_, _ = fmt.Fprintln(out, termsafe.Line("              "+key.Selector+"  "+key.KeyType))
		if key.Label != "" {
			_, _ = fmt.Fprintln(out, termsafe.QuotedField("                label ", key.Label, clientLabelWidth))
		}
	}
	if given.DelegatedOmitted > 0 {
		_, _ = fmt.Fprintf(out, "              and %d more not listed\n", given.DelegatedOmitted)
	}
	return true
}

// AgentChangesEffect says, to an operator approving an agent, what the
// agent_changes mode it is enrolled under does with the changes it files;
// empty for a mode it does not know.
func AgentChangesEffect(mode string) string {
	switch mode {
	case adminproto.AgentChangesReview:
		return "held for your review"
	case adminproto.AgentChangesDirect:
		return "applied without your review"
	}
	return ""
}

// clientLabelWidth is the width a client's label line fits: the narrowest
// terminal apadmin is laid out for.
const clientLabelWidth = 80

// printClientLabel prints a client's label on a line of its own under its
// key's row: quoted in ASCII and cut to fit an 80-column terminal
// (termsafe.QuotedField). A key's row is wider than that and wraps, so a label on it could start a
// line that reads like another key's row.
func printClientLabel(out io.Writer, label string) {
	if label != "" {
		_, _ = fmt.Fprintln(out, termsafe.QuotedField("            label ", label, clientLabelWidth))
	}
}

// printShownLabelArgument prints, under a request's label, the argument that
// approves the request under it, quoted for a POSIX shell. It is joined with
// "=", since a label can begin with a dash. The argument is the label
// itself, so it has a row of its own that does not wrap: one of 64 bytes, the
// longest a node admits, just fits at the left edge, unless quotes in it
// are escaped. A label that does not fit, or is not plain text, is approved
// on apadmin's screens.
func printShownLabelArgument(out io.Writer, label string) {
	if label == "" {
		return
	}
	argument := "--shown-label='" + strings.ReplaceAll(label, "'", `'\''`) + "'"
	if len(argument) > clientLabelWidth || !termsafe.PrintableASCII(label) {
		_, _ = fmt.Fprintln(out, "            to approve, use apadmin's Enrolled Clients screen, not this command")
		return
	}
	_, _ = fmt.Fprintln(out, "            to approve, add")
	_, _ = fmt.Fprintln(out, strings.Repeat(" ", min(12, clientLabelWidth-len(argument)))+argument)
}

// approveClient approves the waiting request of a key as role, which must
// be the role the request asks for: approving an agent is stated, never a
// default. shownLabel is the request's label as the operator read it, and a
// refusal because the request carries another now prints that one; label,
// when set, replaces it. An agent's approval confirms the keys it gives,
// none included, and the agent_changes mode with digest, as clients list
// reported it; a refusal for what it gives names the keys, the mode and the
// digest that confirms them.
func (c Catalog) approveClient(fingerprint string, role auth.Role, shownLabel, label, digest string) error {
	var result protocol.ApproveEnrollmentResultMessage
	if err := c.Client.Request(protocol.ApproveEnrollmentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeApproveEnrollment, ID: c.requestID("clients-approve")},
		Fingerprint: fingerprint, Role: string(role), ShownLabel: shownLabel, Label: label, DelegationDigest: digest,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		if result.Code == protocol.ResultCodeEnrollmentLabelChanged && result.Waiting != nil {
			c.printWaitingLabel(*result.Waiting)
		}
		if result.Code == protocol.ResultCodeEnrollmentDelegationMismatch && printGiven(c.Streams.Stderr, "approving gives the agent", result.EnrollmentDelegation) {
			c.info("to approve, add --delegation-digest %s", result.DelegationDigest)
		}
		return resultError("enrollment approval failed", result.Code, result.Error)
	}
	if result.Label != "" {
		c.info("%s key %s enrolled (label %s)", role, result.Fingerprint, termsafe.ResultLabel(result.Label))
	} else {
		c.info("%s key %s enrolled", role, result.Fingerprint)
	}
	printGiven(c.Streams.Stderr, "gave the agent", result.EnrollmentDelegation)
	return nil
}

// printWaitingLabel says what label a request carries now, where it came
// from and how to approve it, after a refusal for its label. The label is
// whole, so the change shows.
func (c Catalog) printWaitingLabel(waiting protocol.WaitingEnrollment) {
	c.info("the request as it waits now, from %s at %s:", waiting.RemoteAddr, time.Unix(waiting.RequestedAt, 0).UTC().Format(time.RFC3339))
	if waiting.Label == "" {
		c.info("            no label; to approve, leave out --shown-label")
		return
	}
	_, _ = fmt.Fprintln(c.Streams.Stderr, termsafe.QuotedRows("            label ", waiting.Label, clientLabelWidth))
	printShownLabelArgument(c.Streams.Stderr, waiting.Label)
}

func (c Catalog) rejectClient(fingerprint string) error {
	var result protocol.RejectEnrollmentResultMessage
	if err := c.Client.Request(protocol.RejectEnrollmentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRejectEnrollment, ID: c.requestID("clients-reject")},
		Fingerprint: fingerprint,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("enrollment rejection failed", result.Code, result.Error)
	}
	c.info("enrollment request for %s rejected", fingerprint)
	return nil
}

func (c Catalog) revokeClient(fingerprint string) error {
	var result protocol.RevokeEnrolledKeyResultMessage
	if err := c.Client.Request(protocol.RevokeEnrolledKeyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRevokeEnrolledKey, ID: c.requestID("clients-revoke")},
		Fingerprint: fingerprint,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("client key revocation failed", result.Code, result.Error)
	}
	c.info("key %s revoked; closed %d connection(s)", fingerprint, result.ClosedConnections)
	return nil
}

// importClient pre-enrolls a public key from a file, or from stdin when path
// is "-". The file holds one OpenSSH public-key line; its comment is the
// label unless --label is given.
func (c Catalog) importClient(path, label string) error {
	data, err := readClientPublicKey(path, c.Streams.Stdin)
	if err != nil {
		return err
	}
	var result protocol.ImportClientKeyResultMessage
	if err := c.Client.Request(protocol.ImportClientKeyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeImportClientKey, ID: c.requestID("clients-import")},
		PublicKey:   data, Label: label,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("client key import failed", result.Code, result.Error)
	}
	switch {
	case !result.Added:
		c.info("client key %s was already enrolled", result.Fingerprint)
	case result.Label != "":
		c.info("client key %s enrolled (label %s)", result.Fingerprint, termsafe.ResultLabel(result.Label))
	case result.CommentRefused:
		c.info("client key %s enrolled without a label: its comment is not printable ASCII text of at most 64 bytes", result.Fingerprint)
	default:
		c.info("client key %s enrolled", result.Fingerprint)
	}
	return nil
}

// ReadClientPublicKeyFile reads one OpenSSH public-key line from a file on
// this machine, for pre-enrollment.
func ReadClientPublicKeyFile(path string) (string, error) {
	return readClientPublicKey(path, nil)
}

func readClientPublicKey(path string, stdin io.Reader) (string, error) {
	var data []byte
	if path == "-" {
		if stdin == nil {
			return "", fmt.Errorf("cannot read the public key from stdin: stdin is unavailable")
		}
		limited, err := io.ReadAll(io.LimitReader(stdin, maxClientPublicKeyBytes+1))
		if err != nil {
			return "", fmt.Errorf("failed to read the public key from stdin: %w", err)
		}
		if len(limited) > maxClientPublicKeyBytes {
			return "", fmt.Errorf("public key from stdin exceeds %d bytes", maxClientPublicKeyBytes)
		}
		data = limited
	} else {
		var err error
		data, _, err = fsutil.ReadRegularFileLimited(path, maxClientPublicKeyBytes)
		if err != nil {
			return "", fmt.Errorf("failed to read public key file: %w", err)
		}
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", fmt.Errorf("public key is empty")
	}
	if strings.ContainsAny(text, "\r\n") {
		return "", fmt.Errorf("public key must be a single OpenSSH public-key line")
	}
	return text, nil
}
