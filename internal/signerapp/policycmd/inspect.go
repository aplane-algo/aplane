// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
)

// InspectUsage names the forms of the inspect command.
const InspectUsage = "usage: apadmin inspect [SHA256:<client-fingerprint> | <selector>...]"

// clientPrefix starts a client's key fingerprint, and no key's selector.
const clientPrefix = "SHA256:"

// maxMissingNamed bounds the keys not served that an error names; the output
// marks every one.
const maxMissingNamed = 8

// InspectCommand is one apadmin inspect command: what the node serves and
// enforces for a client's keys or for the keys named, or with neither, the
// clients it can inspect.
type InspectCommand struct {
	Client    string
	Selectors []string
}

// ParseInspectCommand parses the arguments after "apadmin inspect".
func ParseInspectCommand(args []string) (InspectCommand, error) {
	if len(args) == 1 && strings.HasPrefix(args[0], clientPrefix) {
		return InspectCommand{Client: args[0]}, nil
	}
	for _, arg := range args {
		if arg == "" || strings.HasPrefix(arg, clientPrefix) || strings.HasPrefix(arg, "-") {
			return InspectCommand{}, errors.New(InspectUsage)
		}
	}
	if len(args) > adminproto.MaxInspectedSelectors {
		return InspectCommand{}, fmt.Errorf("inspect at most %d keys at once", adminproto.MaxInspectedSelectors)
	}
	return InspectCommand{Selectors: args}, nil
}

// RunInspect runs a parsed inspect command on an unlocked session.
func (r OnlineRunner) RunInspect(_ context.Context, command InspectCommand, streams Streams) error {
	streams = streams.normalized()
	return r.withBackend(streams, false, func(backend onlineBackend) error {
		// Labels and reference names are text someone chose.
		out := escapedWriter{streams.Stdout}
		if command.Client == "" && len(command.Selectors) == 0 {
			return listDeploymentClients(backend, out)
		}
		inspection, err := inspectDeployment(backend, command)
		if err != nil {
			return err
		}
		policyreview.PrintDeployment(out, command.Client, inspection)
		return inspectedNothing(command, inspection)
	})
}

// inspectedNothing is the error of an inspection that names something this
// node has no trace of: a client nothing here names, or keys it doesn't
// serve. A script that checks a deployment must not read such a name, mistyped
// or of another node, as one in order.
func inspectedNothing(command InspectCommand, inspection protocol.DeploymentInspectionMessage) error {
	if inspection.ClientUnknown {
		if inspection.ChangesUnknown {
			return fmt.Errorf("%s is not enrolled and no key here records it; whether it filed a change is unknown, as the change queue can't be read", command.Client)
		}
		return fmt.Errorf("%s is not enrolled, and no key or change here names it", command.Client)
	}
	var missing []string
	for _, key := range inspection.Keys {
		if !key.Served {
			missing = append(missing, key.Selector)
		}
	}
	switch count := len(missing); {
	case count == 0:
		return nil
	case count > maxMissingNamed:
		return fmt.Errorf("this node does not serve %d of the keys named: %s and %d more", count, strings.Join(missing[:maxMissingNamed], ", "), count-maxMissingNamed)
	default:
		return fmt.Errorf("this node does not serve %s", strings.Join(missing, ", "))
	}
}

func listDeploymentClients(backend onlineBackend, out io.Writer) error {
	msg, err := inspectionRead(backend, func() any {
		return protocol.ListDeploymentClientsMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListDeploymentClients, ID: onlineRequestID("inspect-clients")},
		}
	}, protocol.MsgTypeDeploymentClients, func(m *protocol.DeploymentClientsMessage) string { return m.Code })
	if err != nil {
		return err
	}
	if !msg.Success {
		return resultError(msg.Code, msg.Error)
	}
	if len(msg.Clients) == 0 {
		_, _ = fmt.Fprintln(out, "no client is enrolled, recorded by a key here or in the change queue")
		return nil
	}
	_, _ = fmt.Fprintf(out, "%d client(s)\n", len(msg.Clients)+msg.Omitted)
	for _, client := range msg.Clients {
		_, _ = fmt.Fprintf(out, "  %s\n      %s\n", client.Fingerprint, policyreview.DeploymentClientLine(client, msg.ChangesUnknown))
	}
	if msg.Omitted > 0 {
		_, _ = fmt.Fprintf(out, "%d more not listed; inspect one by its fingerprint\n", msg.Omitted)
	}
	return nil
}

// inspectDeployment reads every page of an inspection, from the start again
// when the node moves between two, so the pages it joins describe one state.
func inspectDeployment(backend onlineBackend, command InspectCommand) (protocol.DeploymentInspectionMessage, error) {
	for range policyreview.DeploymentAttempts {
		inspection, err := inspectDeploymentOnce(backend, command)
		if err != nil || inspection.Code != protocol.ResultCodeInspectionMoved {
			return inspection, err
		}
	}
	return protocol.DeploymentInspectionMessage{}, protocol.WithCode(protocol.ResultCodeInspectionMoved, errors.New(policyreview.DeploymentMoving))
}

func inspectDeploymentOnce(backend onlineBackend, command InspectCommand) (protocol.DeploymentInspectionMessage, error) {
	var whole protocol.DeploymentInspectionMessage
	for {
		page, err := inspectionRead(backend, func() any {
			return protocol.InspectDeploymentMessage{
				BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeInspectDeployment, ID: onlineRequestID("inspect")},
				Client:      command.Client, Selectors: command.Selectors, Cursor: whole.NextCursor, State: whole.State,
			}
		}, protocol.MsgTypeDeploymentInspection, func(m *protocol.DeploymentInspectionMessage) string { return m.Code })
		if err != nil || page.Code == protocol.ResultCodeInspectionMoved {
			return page, err
		}
		if !page.Success {
			return page, resultError(page.Code, page.Error)
		}
		page.Keys = append(whole.Keys, page.Keys...)
		whole = page
		if whole.NextCursor == "" {
			return whole, nil
		}
	}
}
