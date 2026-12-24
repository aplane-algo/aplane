// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package deployapp builds what a network file describes, on the signers and
// cosigners of one client data directory: it plans, applies and reports. It
// reaches a node only as apshell does, over SSH with the client key enrolled
// there. The nodes' operators approve every policy change. It makes no rekey: it
// says which are left, and what each leads to.
package deployapp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployment"
)

// ErrEndpoint refuses a network file that names a node apshell has no endpoint
// for, or one node twice.
var ErrEndpoint = errors.New("the file names an endpoint that can't be used")

// Deployer works on network files with a client data directory's endpoints,
// SSH keys, aliases, sets and assets.
type Deployer struct {
	dataDir string
}

// New returns the Deployer of a client data directory.
func New(dataDir string) *Deployer { return &Deployer{dataDir: dataDir} }

// Node is an endpoint of the client data directory: its alias, and where its
// SSH server is.
type Node struct {
	Name string
	// URL is ssh://host:port, the port always given.
	URL string
	// role is the endpoint's in apshell; the node says its own.
	role string
	ssh  config.ClientEndpointSSH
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

// enrollCommand is what is typed in apshell to enroll at the node.
func (n Node) enrollCommand() string {
	if n.role == config.ClientEndpointRoleSigner {
		return "enroll"
	}
	return "enroll --endpoint " + n.Name
}

// connectCommand is what is typed in apshell to connect to the node, a signer.
func connectCommand(endpoint, role string) string {
	if role == config.ClientEndpointRoleSigner {
		return "connect"
	}
	return "connect " + endpoint
}

// nodes returns the endpoints of the client data directory, by alias.
func (d *Deployer) nodes() (map[string]Node, error) {
	registry, err := config.LoadClientEndpointRegistry(d.dataDir)
	if err != nil {
		return nil, err
	}
	nodes := make(map[string]Node, len(registry.Endpoints))
	for alias, endpoint := range registry.Endpoints {
		transport, err := config.ResolveClientEndpointSSH(endpoint)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", alias, err)
		}
		node := Node{Name: alias, role: endpoint.Role, ssh: transport}
		node.URL = (&url.URL{Scheme: "ssh", Host: node.address()}).String()
		nodes[alias] = node
	}
	return nodes, nil
}

// bundleNodes returns the endpoints, by alias, refusing a bundle that uses one
// there is none for, or binds one node twice.
func (d *Deployer) bundleNodes(bundle *deployment.Bundle) (map[string]Node, error) {
	known, err := d.nodes()
	if err != nil {
		return nil, err
	}
	var problems []error
	bound := map[string]string{}
	for _, declared := range bundle.Nodes {
		node, ok := known[declared.Endpoint]
		switch {
		case !ok:
			problems = append(problems, fmt.Errorf("%w: there is no endpoint %s: add it with \"endpoints create --alias %s --role signer|other-signer|cosigner --endpoint ssh://HOST:PORT\"",
				ErrEndpoint, declared.Endpoint, declared.Endpoint))
		case bound[node.place()] != "":
			// Two aliases may name one node, which can hold one role only.
			problems = append(problems, fmt.Errorf("%w: %s is at %s, and so is %s", ErrEndpoint, declared.Endpoint, node.URL, bound[node.place()]))
		default:
			bound[node.place()] = declared.Endpoint
		}
	}
	return known, errors.Join(problems...)
}
