// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"net/http"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// NodeStatusCode is how a node's status read ended.
type NodeStatusCode string

const (
	// NodeOK: the node answered, and holds the agent's key in the agent role.
	NodeOK NodeStatusCode = "ok"
	// NodeNotAgent: the node answered, but holds the agent's key in another
	// role (Role), one apdeploy cannot work in.
	NodeNotAgent NodeStatusCode = "not_agent"
	// NodeNotEnrolled: the node refused the agent's key. Its enrollment may
	// be pending, rejected or revoked; the node does not say which.
	NodeNotEnrolled NodeStatusCode = "not_enrolled"
	// NodeHostKeyUnknown: known_hosts pins no host key for the node.
	NodeHostKeyUnknown NodeStatusCode = "host_key_unknown"
	// NodeHostKeyMismatch: the node's host key is not the one pinned, which
	// may be an interception.
	NodeHostKeyMismatch NodeStatusCode = "host_key_mismatch"
	// NodeUnavailable: the node could not be reached or did not answer.
	NodeUnavailable NodeStatusCode = "unavailable"
)

// NodeStatus is one node's status as the agent sees it. The fields after
// Detail come from the node's /status, read when Code is NodeOK or
// NodeNotAgent; they and Detail are the node's text.
type NodeStatus struct {
	Node string         `json:"node"`
	Code NodeStatusCode `json:"code"`
	// Detail is the error that ended the read, for any other code.
	Detail string `json:"detail,omitempty"`

	NodeRole string `json:"node_role,omitempty"`
	State    string `json:"state,omitempty"`
	// Role is the role the node holds the agent's key in.
	Role string `json:"role,omitempty"`
	// AgentChanges is how the agent's changes take effect there: "review"
	// (its operator approves each) or "direct".
	AgentChanges string `json:"agent_changes,omitempty"`
}

// StatusRequest names the node to read, or none for every node.
type StatusRequest struct {
	Node string
}

// StatusResult is each node's status, by name.
type StatusResult struct {
	Nodes []NodeStatus `json:"nodes"`
}

// Status reads each node's /status over its own connection. A node that
// cannot be read is reported with the reason, and the other nodes are still
// read.
func (a *Agent) Status(ctx context.Context, req StatusRequest) (StatusResult, error) {
	var nodes []Node
	if req.Node != "" {
		node, err := a.node(req.Node)
		if err != nil {
			return StatusResult{}, err
		}
		nodes = []Node{node}
	} else {
		var err error
		if nodes, err = a.Nodes(); err != nil {
			return StatusResult{}, err
		}
	}
	result := StatusResult{Nodes: make([]NodeStatus, 0, len(nodes))}
	for _, node := range nodes {
		result.Nodes = append(result.Nodes, a.nodeStatus(ctx, node))
	}
	return result, nil
}

func (a *Agent) nodeStatus(ctx context.Context, node Node) NodeStatus {
	status := NodeStatus{Node: node.Name}
	client, closeConnection, err := a.connect(ctx, node)
	if err != nil {
		status.Code, status.Detail = nodeErrorCode(err), a.connectError(node, err).Error()
		return status
	}
	defer closeConnection()
	answer, err := client.GetStatusWithContext(ctx)
	if err != nil {
		status.Code, status.Detail = nodeErrorCode(err), err.Error()
		return status
	}
	status.NodeRole, status.State, status.Role, status.AgentChanges = answer.NodeRole, answer.State, answer.Role, answer.AgentChanges
	status.Code = NodeOK
	if answer.Role != string(auth.RoleAgent) {
		status.Code = NodeNotAgent
	}
	return status
}

func nodeErrorCode(err error) NodeStatusCode {
	switch {
	case errors.Is(err, sshtunnel.ErrKeyNotEnrolled):
		return NodeNotEnrolled
	case errors.Is(err, sshtunnel.ErrHostKeyMismatch):
		return NodeHostKeyMismatch
	case errors.Is(err, sshtunnel.ErrUnknownHostKey):
		return NodeHostKeyUnknown
	}
	return NodeUnavailable
}

// nodeAPIAuthority is the host a node client's requests name. They never
// leave the process: the transport carries each connection over an SSH
// channel to the node's API and dials nothing else.
const nodeAPIAuthority = "node.aplane.invalid:80"

// connect opens an SSH connection to node and returns a client for its API
// over it, and the function that closes both.
func (a *Agent) connect(ctx context.Context, node Node) (*signerclient.Client, func(), error) {
	tunnel := a.tunnel(node)
	if err := tunnel.ConnectWithKey(ctx); err != nil {
		return nil, nil, err
	}
	transport := sshtunnel.NewHTTPTransport(tunnel, nodeAPIAuthority)
	client := signerclient.NewSignerClient("http://" + nodeAPIAuthority)
	client.Client = &http.Client{Transport: boundedAnswers{transport}}
	return client, func() {
		transport.CloseIdleConnections()
		_ = tunnel.Close()
	}, nil
}
