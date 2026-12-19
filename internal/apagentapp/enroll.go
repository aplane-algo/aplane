// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// EnrollRequest names the node to ask, and the label its operator sees with
// the request; an empty label is apagent-<hostname>.
type EnrollRequest struct {
	Node  string
	Label string
}

// EnrollResult is the node's answer: the agent key's fingerprint, which the
// operator compares before approving, and whether the request now waits for
// them (Pending) or the key was enrolled already. Label is the label sent,
// trimmed as the node records it.
type EnrollResult struct {
	Node        string
	Label       string
	Fingerprint string
	Pending     bool
}

// enrollTimeout bounds an enrollment request from dial to answer. The node
// answers at once, since the operator approves later, so a node that does
// not is not answering.
const enrollTimeout = 60 * time.Second

// Enroll asks a node to enroll the agent's key in the agent role. It
// returns at once: the operator approves the request later in apadmin, and
// status shows when they have. The node's host key must be pinned already,
// by node add.
func (a *Agent) Enroll(ctx context.Context, req EnrollRequest) (EnrollResult, error) {
	node, err := a.node(req.Node)
	if err != nil {
		return EnrollResult{}, err
	}
	// The node records the label trimmed; the result reports the one it
	// records.
	label := strings.TrimSpace(req.Label)
	if label == "" {
		hostname, _ := os.Hostname()
		label = defaultEnrollmentLabel(hostname)
	}
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()
	answer, err := a.tunnel(node).RequestEnrollment(ctx, auth.RoleAgent, label)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("enroll at %s: %w", node.Name, nodeConnectError(node, err))
	}
	return EnrollResult{Node: node.Name, Label: label, Fingerprint: answer.Fingerprint, Pending: answer.Pending}, nil
}

// defaultEnrollmentLabel names the machine the request came from, for the
// operator who reads it: apagent-<hostname>, kept to what a node admits.
// A hostname's bytes outside printable ASCII, and its spaces, are dropped,
// and the label is cut to the longest a node admits; a hostname with nothing
// left gives "apagent".
func defaultEnrollmentLabel(hostname string) string {
	var name strings.Builder
	for i := 0; i < len(hostname); i++ {
		if c := hostname[i]; c > ' ' && c <= '~' {
			name.WriteByte(c)
		}
	}
	if name.Len() == 0 {
		return "apagent"
	}
	label := "apagent-" + name.String()
	return label[:min(len(label), sshtunnel.MaxEnrollmentLabelBytes)]
}

// nodeConnectError is err, or for a host key known_hosts does not pin,
// apagent's advice, which still wraps sshtunnel.ErrUnknownHostKey: only node
// add pins a host key.
func nodeConnectError(node Node, err error) error {
	if errors.Is(err, sshtunnel.ErrUnknownHostKey) {
		return fmt.Errorf("%w: no host key is pinned for %s; only apagent node add pins one, so remove %s from %s and add it again",
			sshtunnel.ErrUnknownHostKey, node.URL, node.Name, nodesFile)
	}
	return err
}
