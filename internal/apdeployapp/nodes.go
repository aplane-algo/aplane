// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/endpointrefs"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

const (
	nodesSchema = "aplane.apdeploy-nodes.v1"
	// maxNodesFileBytes bounds nodes.yaml, which holds a line or two a node.
	maxNodesFileBytes = 256 << 10
)

var (
	// ErrInvalidNode refuses a node name outside the label grammar or a URL
	// that is not ssh://host[:port], as a caller gives them.
	ErrInvalidNode = errors.New("invalid node")
	// ErrInvalidNodesFile refuses a nodes.yaml apdeploy cannot read: not its
	// schema, or an entry ErrInvalidNode would refuse, or two entries for
	// one name or URL.
	ErrInvalidNodesFile = errors.New("invalid nodes file")
	// ErrNodeExists refuses a node whose name or URL another node has.
	ErrNodeExists = errors.New("node already added")
	// ErrUnknownNode means no node has the name.
	ErrUnknownNode = errors.New("no such node")
)

// Node is a node apdeploy knows: a name local to this credential directory
// and the URL of the node's SSH server.
type Node struct {
	Name string `json:"name"`
	// URL is ssh://host:port in its canonical form (canonicalHost), the port
	// always given.
	URL  string `json:"url"`
	host string
	port int
}

// parseNode checks a node's name and URL. The name follows the label
// grammar, so it is safe to show and to name on a command line; the URL is
// ssh://host[:port] and nothing more, its port defaulting to the signer's,
// and its host one canonicalHost admits, so the URL is safe to show too.
func parseNode(name, rawURL string) (Node, error) {
	if !keylabel.Valid(name) {
		return Node{}, fmt.Errorf("%w: name %q: %w", ErrInvalidNode, name, keylabel.ErrInvalid)
	}
	host, port, err := endpointrefs.ParseURL(rawURL)
	if err != nil {
		return Node{}, fmt.Errorf("%w: %s: %w", ErrInvalidNode, name, err)
	}
	// ParseURL ignores a user, path, query or fragment; a node is named by
	// its host and port alone.
	given := host
	if port != 0 {
		given = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		given = "[" + host + "]"
	}
	if rawURL != "ssh://"+given {
		return Node{}, fmt.Errorf("%w: %s: URL %q is not ssh://host[:port]", ErrInvalidNode, name, rawURL)
	}
	host, ok := canonicalHost(host)
	if !ok {
		return Node{}, fmt.Errorf("%w: %s: the host in %q is not a DNS name or an IP address", ErrInvalidNode, name, rawURL)
	}
	if port == 0 {
		port = config.DefaultSSHPort
	}
	return Node{
		Name: name,
		URL:  "ssh://" + net.JoinHostPort(host, strconv.Itoa(port)),
		host: host,
		port: port,
	}, nil
}

// canonicalHost is host in the one form apdeploy names it by, so one host
// has one URL: an IP address in its canonical form, or a DNS name in lower
// case without a trailing dot. It refuses anything else, text a DNS name
// cannot hold, a known_hosts pattern's '*', '?', '!' or ',' among it, so a
// pin is for one host. An IPv6 zone never reaches it: a URL percent-encodes
// one, and parseNode refuses a URL that is not exactly ssh://host[:port].
func canonicalHost(host string) (string, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), true
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			// '_' is no hostname character, but container and service
			// names use it, and resolvers answer for them.
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", false
			}
		}
	}
	return name, true
}

type nodesDocument struct {
	Schema string                  `yaml:"schema"`
	Nodes  map[string]nodeDocument `yaml:"nodes"`
}

type nodeDocument struct {
	URL string `yaml:"url"`
}

// Nodes returns the nodes apdeploy knows, by name.
func (a *Agent) Nodes() ([]Node, error) {
	data, _, err := fsutil.ReadRegularFileLimited(a.path(nodesFile), maxNodesFileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case errors.Is(err, fsutil.ErrFileTooLarge):
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidNodesFile, nodesFile, err)
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", nodesFile, err)
	}
	var doc nodesDocument
	if err := generictemplate.DecodeStrictYAML(data, &doc, generictemplate.RequireStringScalars()); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidNodesFile, nodesFile, err)
	}
	if doc.Schema != nodesSchema {
		return nil, fmt.Errorf("%w: %s: schema %q, want %q", ErrInvalidNodesFile, nodesFile, doc.Schema, nodesSchema)
	}
	// An entry's error does not wrap ErrInvalidNode, which refuses what a
	// caller gave: the file is not the caller's input.
	nodes := make([]Node, 0, len(doc.Nodes))
	for name, entry := range doc.Nodes {
		node, err := parseNode(name, entry.URL)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidNodesFile, nodesFile, err)
		}
		if err := checkNewNode(nodes, node); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidNodesFile, nodesFile, err)
		}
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
	return Node{}, fmt.Errorf("%w named %q; add it with apdeploy node add", ErrUnknownNode, name)
}

// checkNewNode refuses node when one of nodes has its name or URL: two
// names for one node would let a deployment bind it twice.
func checkNewNode(nodes []Node, node Node) error {
	for _, other := range nodes {
		if other.Name == node.Name {
			return fmt.Errorf("%w: %s is %s", ErrNodeExists, other.Name, other.URL)
		}
		if other.URL == node.URL {
			return fmt.Errorf("%w: %s is %s already", ErrNodeExists, node.URL, other.Name)
		}
	}
	return nil
}

func (a *Agent) writeNodes(nodes []Node) error {
	doc := nodesDocument{Schema: nodesSchema, Nodes: make(map[string]nodeDocument, len(nodes))}
	for _, node := range nodes {
		doc.Nodes[node.Name] = nodeDocument{URL: node.URL}
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode %s: %w", nodesFile, err)
	}
	if err := fsutil.WriteFileDurable(a.path(nodesFile), data); err != nil {
		return fmt.Errorf("write %s: %w", nodesFile, err)
	}
	return nil
}

// AddNodeRequest names a node and its SSH server's URL.
type AddNodeRequest struct {
	Name string
	URL  string
}

// AddNodeResult is the node added and its host key, the one the node
// presented: Pinned reports that node add pinned it now, after the caller
// approved it; otherwise known_hosts held the pin already. NotDurable
// reports that nodes.yaml holds the node but syncing its directory failed,
// so a crash may lose it.
type AddNodeResult struct {
	Node               Node
	Pinned             bool
	HostKeyFingerprint string
	NotDurable         bool
}

// AddNode records a node after connecting to it once. It is the one place
// apdeploy trusts a host key on first use: approve is shown an unpinned
// host's key and decides, and an approved key is pinned in known_hosts at
// once, before the node is recorded. A pinned key that differs is refused,
// never replaced. The agent's key need not be enrolled yet: the host key is
// checked before the node refuses it. It refuses while an apply, or another
// node add or remove, runs, and they while it does, its prompt included: each
// may write known_hosts or nodes.yaml, or rely on them.
func (a *Agent) AddNode(ctx context.Context, req AddNodeRequest, approve sshtunnel.HostKeyApprovalHandler) (AddNodeResult, error) {
	node, err := parseNode(req.Name, req.URL)
	if err != nil {
		return AddNodeResult{}, err
	}
	unlock, err := a.lockApply()
	if err != nil {
		return AddNodeResult{}, err
	}
	defer unlock()
	// Checked before connecting, so a duplicate is never prompted for.
	if _, err := a.nodesAdmitting(node); err != nil {
		return AddNodeResult{}, err
	}

	result := AddNodeResult{Node: node}
	tunnel := a.tunnel(node)
	tunnel.SetHostKeyApprovalHandler(func(host, fingerprint string) (bool, error) {
		approved, err := approve(host, fingerprint)
		result.Pinned = approved && err == nil
		return approved, err
	})
	switch err := tunnel.ConnectWithKey(ctx); {
	case err == nil:
		_ = tunnel.Close()
	case !errors.Is(err, sshtunnel.ErrKeyNotEnrolled):
		return AddNodeResult{}, fmt.Errorf("connect to %s: %w", node.URL, err)
	}
	result.HostKeyFingerprint = tunnel.HostKeyFingerprint()

	// nodes.yaml is read again after the prompt, which may have waited
	// long, so a node someone wrote there by hand meanwhile is kept, and one
	// with this name or URL refused.
	nodes, err := a.nodesAdmitting(node)
	if err != nil {
		return AddNodeResult{}, err
	}
	switch err := a.writeNodes(append(nodes, node)); {
	case errors.Is(err, fsutil.ErrPublishedNotDurable):
		result.NotDurable = true
	case err != nil:
		return AddNodeResult{}, err
	}
	return result, nil
}

// nodesAdmitting returns the nodes in nodes.yaml, refusing node when one of
// them has its name or URL.
func (a *Agent) nodesAdmitting(node Node) ([]Node, error) {
	nodes, err := a.Nodes()
	if err != nil {
		return nil, err
	}
	return nodes, checkNewNode(nodes, node)
}

// RemoveNodeResult is the node removed and the host keys that were pinned
// for it. NotDurable reports that syncing the credential directory failed
// after the node was removed, so a crash may bring it back, with no pin.
type RemoveNodeResult struct {
	Node       Node
	HostKeys   []string
	NotDurable bool
}

// RemoveNode forgets a node: the host key pinned for it, then its entry in
// nodes.yaml. Adding the node again then asks about its host key as the first
// time, which is how a changed one is pinned. The pin goes first, so a run
// that ends between the two leaves a node no command connects to, and that
// removing again finishes; the other way around would leave a pin nobody
// sees, which a later node add would trust. It refuses while an apply runs,
// which may be using the node, or a node add or remove. The node itself is not
// told: its operator revokes the agent there.
func (a *Agent) RemoveNode(name string) (RemoveNodeResult, error) {
	unlock, err := a.lockApply()
	if err != nil {
		return RemoveNodeResult{}, err
	}
	defer unlock()
	// What an earlier run changed and could not sync is put on disk before
	// anything that follows from it, and before this run says that the node
	// is gone.
	if err := fsutil.SyncDir(a.dir); err != nil {
		return RemoveNodeResult{}, fmt.Errorf("sync the credential directory: %w", err)
	}
	nodes, err := a.Nodes()
	if err != nil {
		return RemoveNodeResult{}, err
	}
	i := slices.IndexFunc(nodes, func(n Node) bool { return n.Name == name })
	if i < 0 {
		return RemoveNodeResult{}, fmt.Errorf("%w named %q", ErrUnknownNode, name)
	}
	result := RemoveNodeResult{Node: nodes[i]}
	if result.HostKeys, err = a.unpin(nodes[i]); err != nil {
		return RemoveNodeResult{}, err
	}
	switch err := a.writeNodes(slices.Delete(nodes, i, i+1)); {
	case errors.Is(err, fsutil.ErrPublishedNotDurable):
		result.NotDurable = true
	case err != nil:
		return RemoveNodeResult{}, err
	}
	return result, nil
}
