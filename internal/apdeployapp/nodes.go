// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/config"
)

// ErrUnknownNode means no endpoint has the name.
var ErrUnknownNode = errors.New("no such node")

// Node is an endpoint of the client data directory, which apshell and apdeploy
// share: its alias, and where its SSH server is.
type Node struct {
	Name string `json:"name"`
	// URL is ssh://host:port, the port always given.
	URL string `json:"url"`
	// role is the endpoint's in apshell; the node says its own.
	role string
	// ssh is the endpoint's transport. Its identity file is apshell's key,
	// which apdeploy never uses.
	ssh config.ClientEndpointSSH
}

// address is the host and port the node's SSH server is dialed and pinned at.
func (n Node) address() string { return net.JoinHostPort(n.ssh.Host, strconv.Itoa(n.ssh.Port)) }

// place is address in one form for each host, so two spellings of one
// compare equal: an IP address's own, or a DNS name in lower case without a final dot.
func (n Node) place() string {
	host := strings.TrimSuffix(strings.ToLower(n.ssh.Host), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(n.ssh.Port))
}

// Nodes returns the endpoints of the client data directory, by name.
func (a *Agent) Nodes() ([]Node, error) {
	registry, err := config.LoadClientEndpointRegistry(a.clientData)
	if err != nil {
		return nil, err
	}
	nodes := make([]Node, 0, len(registry.Endpoints))
	for alias, endpoint := range registry.Endpoints {
		transport, err := config.ResolveClientEndpointSSH(endpoint)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", alias, err)
		}
		node := Node{Name: alias, role: endpoint.Role, ssh: transport}
		node.URL = (&url.URL{Scheme: "ssh", Host: node.address()}).String()
		nodes = append(nodes, node)
	}
	slices.SortFunc(nodes, func(x, y Node) int { return strings.Compare(x.Name, y.Name) })
	return nodes, nil
}

// node returns the node named name.
func (a *Agent) node(name string) (Node, error) {
	nodes, err := a.Nodes()
	if err != nil {
		return Node{}, err
	}
	for _, node := range nodes {
		if node.Name == name {
			return node, nil
		}
	}
	return Node{}, fmt.Errorf("%w named %q; %s", ErrUnknownNode, name, AddNodeAdvice)
}

// AddNodeAdvice says how a node is added: apshell writes the endpoints.
const AddNodeAdvice = "add it in apshell: endpoints create --alias NAME --role signer|other-signer|cosigner --endpoint ssh://HOST:PORT"
