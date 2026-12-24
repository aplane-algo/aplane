// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// EnrollRequest names the node to ask, and the label its operator sees with
// the request; an empty label is apdeploy-<hostname>.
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
	// PinnedHostKey is the node's host key when Enroll pinned it now, after
	// the caller approved it.
	PinnedHostKey string
}

// enrollTimeout bounds an enrollment request from dial to answer. The node
// answers at once, since the operator approves later, so a node that does
// not is not answering.
const enrollTimeout = 60 * time.Second

// Enroll asks a node to enroll the agent's key in the agent role. It
// returns at once: the operator approves the request later in apadmin, and
// status shows when they have. It is the one place apdeploy trusts a host key
// on first use: approve is shown an unpinned node's key and decides. A pinned
// key that differs is refused, never replaced.
func (a *Agent) Enroll(ctx context.Context, req EnrollRequest, approve sshtunnel.HostKeyApprovalHandler) (EnrollResult, error) {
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
	pinned, err := pinnedFingerprints(node)
	if err != nil {
		return EnrollResult{}, err
	}
	result := EnrollResult{Node: node.Name, Label: label}
	if len(pinned) == 0 {
		if result.PinnedHostKey, err = a.pinHostKey(ctx, node, approve); err != nil {
			return EnrollResult{}, fmt.Errorf("connect to %s: %w", node.URL, err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()
	answer, err := a.tunnel(node).RequestEnrollment(ctx, auth.RoleAgent, label)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("enroll at %s: %w", node.Name, a.connectError(node, err))
	}
	result.Fingerprint, result.Pending = answer.Fingerprint, answer.Pending
	return result, nil
}

// defaultEnrollmentLabel names the machine the request came from, for the
// operator who reads it: apdeploy-<hostname>, kept to what a node admits.
// A hostname's bytes outside printable ASCII, and its spaces, are dropped,
// and the label is cut to the longest a node admits; a hostname with nothing
// left gives "apdeploy".
func defaultEnrollmentLabel(hostname string) string {
	var name strings.Builder
	for i := 0; i < len(hostname); i++ {
		if c := hostname[i]; c > ' ' && c <= '~' {
			name.WriteByte(c)
		}
	}
	if name.Len() == 0 {
		return "apdeploy"
	}
	label := "apdeploy-" + name.String()
	return label[:min(len(label), sshtunnel.MaxEnrollmentLabelBytes)]
}
