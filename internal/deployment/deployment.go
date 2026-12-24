// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package deployment is the aplane.deployment.v1 file: the nodes a
// deployment uses, the keys, cosigner references, assets and rekeys it
// declares, and the policy and boundary files it names. It parses and
// validates the file strictly, finds the references between declared keys
// and the order they must be generated in, and expands a reference where a
// typed position allows one. It is pure: bytes come in and values go out;
// reading the files and the nodes is apdeployapp's.
package deployment

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"gopkg.in/yaml.v3"

	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

const (
	// Schema is the deployment file's schema.
	Schema = "aplane.deployment.v1"
	// MaxFileBytes bounds a deployment file.
	MaxFileBytes = 256 << 10
	// MaxNodeRekeys bounds the rekeys to keys on one node: that node reads
	// who authorizes each account, and answers an agent no more chain reads
	// than this a minute, so no run could find more of them made.
	MaxNodeRekeys = 20
	// Inherit, as a key's policy, leaves the key to its node's default.
	Inherit = "inherit"
	// maxReferenceNameBytes bounds a reference name, as a reference change
	// bounds the name it proposes.
	maxReferenceNameBytes = 64
)

// ErrInvalid refuses a deployment: an *Error, which lists every problem.
var ErrInvalid = errors.New("invalid deployment")

// Code names what a problem refuses. The codes are a closed set: a caller
// branches on them, never on the detail text.
type Code string

const (
	// CodeYAML: the file is not one strict YAML mapping of the schema's
	// fields: an unknown field, a duplicate key, an alias, a merge key, a
	// second document, or a value of the wrong type.
	CodeYAML Code = "yaml"
	// CodeTooLarge: the file is over MaxFileBytes.
	CodeTooLarge Code = "too_large"
	// CodeSchema: the schema is not aplane.deployment.v1.
	CodeSchema Code = "schema"
	// CodeName: a node name or key label outside the label grammar, or a key
	// not named <node>.<label>.
	CodeName Code = "name"
	// CodeEndpoint: a node without an endpoint, or one that is no node
	// alias.
	CodeEndpoint Code = "endpoint"
	// CodeEndpointBoundTwice: two nodes bind one endpoint.
	CodeEndpointBoundTwice Code = "endpoint_bound_twice"
	// CodeRole: a node's role is not signer or cosigner.
	CodeRole Code = "role"
	// CodeUndeclaredNode: an entry names a node the file does not declare.
	CodeUndeclaredNode Code = "undeclared_node"
	// CodeKeyType: a key without a key type.
	CodeKeyType Code = "key_type"
	// CodeKeyTypeRole: a key type the key's node cannot hold for its role:
	// a witness type on a signer, or an account type on a cosigner.
	CodeKeyTypeRole Code = "key_type_role"
	// CodeParametersAndBoundary: a key with both inline parameters and a
	// boundary file.
	CodeParametersAndBoundary Code = "parameters_and_boundary"
	// CodePolicy: a key with neither a policy file nor inherit.
	CodePolicy Code = "policy"
	// CodeExpectedSelector: a pin that is no canonical address (an account)
	// or Witness Key ID (a witness).
	CodeExpectedSelector Code = "expected_selector"
	// CodeReferenceName: a reference name that is not canonical or is over
	// 64 bytes.
	CodeReferenceName Code = "reference_name"
	// CodeDuplicate: a reference name, a witness referenced on one node, an
	// asset or a rekeyed account declared twice.
	CodeDuplicate Code = "duplicate"
	// CodeNetwork: a missing or invalid network name.
	CodeNetwork Code = "network"
	// CodeAssetID: an asset ID of zero.
	CodeAssetID Code = "asset_id"
	// CodeReference: text in a generation parameter or a boundary file that
	// begins as a reference, alone or in a comma-separated list, and is not
	// exactly one.
	CodeReference Code = "reference"
	// CodeUndeclaredKey: a reference names a key the file does not declare.
	CodeUndeclaredKey Code = "undeclared_key"
	// CodeWitnessNotAccount: a reference in an account position names a
	// witness.
	CodeWitnessNotAccount Code = "witness_not_account"
	// CodeAccountNotWitness: a reference in a witness position names an
	// account, or the position holds no reference.
	CodeAccountNotWitness Code = "account_not_witness"
	// CodeCosigner: a literal cosigner that is no canonical Witness Key ID,
	// or one given by its public key. A node refuses an agent that names one
	// so, or by a reference's name.
	CodeCosigner Code = "cosigner"
	// CodeRekeyAccount: a rekeyed account that is neither a reference nor a
	// canonical, nonzero address.
	CodeRekeyAccount Code = "rekey_account"
	// CodeRekeyTarget: a rekey target that is not a reference.
	CodeRekeyTarget Code = "rekey_target"
	// CodeRekeySelf: a rekey of an account to itself.
	CodeRekeySelf Code = "rekey_self"
	// CodeRekeyChain: a rekey target that another rekey on the network
	// rekeys: Algorand follows no chain of rekeys.
	CodeRekeyChain Code = "rekey_chain"
	// CodeTooManyRekeys: more than MaxNodeRekeys rekeys to keys on one node.
	CodeTooManyRekeys Code = "too_many_rekeys"
	// CodeBoundary: a boundary file the boundary grammar refuses.
	CodeBoundary Code = "boundary"
	// CodeCycle: keys whose generation parameters name each other.
	CodeCycle Code = "cycle"
)

// Problem is one thing a deployment's validation refuses. Path locates it
// in the file (keys.vault.treasury.parameters.recipients) or names the file
// it is in.
type Problem struct {
	Path   string `json:"path"`
	Code   Code   `json:"code"`
	Detail string `json:"detail"`
}

// Error is every problem found in a deployment.
type Error struct {
	Problems []Problem
}

func (e *Error) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = p.Path + ": " + p.Detail
	}
	return fmt.Sprintf("%v: %s", ErrInvalid, strings.Join(lines, "; "))
}

func (e *Error) Is(target error) bool { return target == ErrInvalid }

// problems collects problems in the order found.
type problems []Problem

func (ps *problems) add(path string, code Code, format string, args ...any) {
	*ps = append(*ps, Problem{Path: path, Code: code, Detail: fmt.Sprintf(format, args...)})
}

func (ps problems) err() error {
	if len(ps) == 0 {
		return nil
	}
	return &Error{Problems: ps}
}

// KeyID names a declared key: its node and its label there.
type KeyID struct {
	Node  string
	Label string
}

// String is <node>.<label>, as the file names the key.
func (id KeyID) String() string { return id.Node + "." + id.Label }

// Ref is @<node>.<label>, as a reference to the key is written.
func (id KeyID) Ref() string { return "@" + id.String() }

func compareKeyIDs(x, y KeyID) int {
	return cmp.Or(strings.Compare(x.Node, y.Node), strings.Compare(x.Label, y.Label))
}

// ParseRef reads a reference: a whole string that is exactly
// @<node>.<label>, both in the label grammar. Any other string is a literal.
func ParseRef(text string) (KeyID, bool) {
	rest, ok := strings.CutPrefix(text, "@")
	if !ok {
		return KeyID{}, false
	}
	node, label, ok := strings.Cut(rest, ".")
	if !ok || !keylabel.Valid(node) || !keylabel.Valid(label) {
		return KeyID{}, false
	}
	return KeyID{Node: node, Label: label}, true
}

// Value is an inline generation parameter: a string, or a list of strings
// that generation receives joined with commas, as a boundary file's lists
// are.
type Value struct {
	Items []string
	List  bool
}

// UnmarshalYAML reads a scalar or a sequence of scalars.
func (v *Value) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*v = Value{Items: []string{node.Value}}
		return nil
	case yaml.SequenceNode:
		items := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: a parameter list holds strings only", item.Line)
			}
			items = append(items, item.Value)
		}
		*v = Value{Items: items, List: true}
		return nil
	}
	return fmt.Errorf("line %d: a parameter is a string or a list of strings", node.Line)
}

// The file's shape, as YAML holds it.
type fileDocument struct {
	Schema     string               `yaml:"schema"`
	Nodes      map[string]nodeEntry `yaml:"nodes"`
	Keys       map[string]keyEntry  `yaml:"keys"`
	References []referenceEntry     `yaml:"references,omitempty"`
	Assets     []assetEntry         `yaml:"assets,omitempty"`
	Rekeys     []rekeyEntry         `yaml:"rekeys,omitempty"`
}

type nodeEntry struct {
	Endpoint string `yaml:"endpoint"`
	Role     string `yaml:"role"`
	Default  string `yaml:"default,omitempty"`
}

type keyEntry struct {
	KeyType          string           `yaml:"key_type"`
	Parameters       map[string]Value `yaml:"parameters,omitempty"`
	Boundary         string           `yaml:"boundary,omitempty"`
	Policy           string           `yaml:"policy"`
	ExpectedSelector string           `yaml:"expected_selector,omitempty"`
}

type referenceEntry struct {
	Node    string `yaml:"node"`
	Name    string `yaml:"name"`
	Witness string `yaml:"witness"`
}

type assetEntry struct {
	Node    string      `yaml:"node"`
	Network string      `yaml:"network"`
	AssetID assetNumber `yaml:"asset_id"`
}

// assetNumber is an asset ID in the one form a file may write it: YAML alone
// would also read 0x10, 010 and 1_000 as numbers, each another asset than a
// reader may take it for.
type assetNumber uint64

// UnmarshalYAML reads an integer written as a plain decimal.
func (a *assetNumber) UnmarshalYAML(node *yaml.Node) error {
	id, err := strconv.ParseUint(node.Value, 10, 64)
	if err != nil || node.Tag != "!!int" || strconv.FormatUint(id, 10) != node.Value {
		return fmt.Errorf("line %d: asset_id %q is not a plain decimal number", node.Line, node.Value)
	}
	*a = assetNumber(id)
	return nil
}

type rekeyEntry struct {
	Network string `yaml:"network"`
	Account string `yaml:"account"`
	To      string `yaml:"to"`
}

// Node is a declared node: the name the file uses, the alias of the node
// apdeploy knows it as, the role the file expects of it, and the path of the
// node default to put in place, empty to leave the default as it is.
type Node struct {
	Name     string
	Endpoint string
	Role     noderole.Role
	Default  string
}

// Key is a declared key: its type, its generation parameters inline or in a
// boundary file, its policy file (empty when it inherits the node default)
// and the selector it is pinned to, if any.
type Key struct {
	ID               KeyID
	KeyType          string
	Parameters       map[string]Value
	Boundary         string
	Policy           string
	ExpectedSelector string

	inlineNeeds Needs
}

// Needs is what a key's generation waits for: the declared accounts its
// parameters name, and the witness it embeds as its cosigner, if any.
type Needs struct {
	Accounts []KeyID
	Witness  *KeyID
}

func (n *Needs) add(id KeyID, pos position) {
	if pos == positionWitness {
		n.Witness = &id
	} else if !slices.Contains(n.Accounts, id) {
		n.Accounts = append(n.Accounts, id)
	}
}

// Witness reports that the key is a cosigner's witness key, which signs no
// transaction: its selector is a Witness Key ID, never an account address.
func (k *Key) Witness() bool { return witness.IsKeyType(k.KeyType) }

// Reference is a cosigner reference to import on a signer: a name for the
// witness key a declared witness holds.
type Reference struct {
	Node    string
	Name    string
	Witness KeyID
}

// Asset is an asset to add to a node's ASA set.
type Asset struct {
	Node    string
	Network string
	AssetID uint64
}

// Rekey says that on Network, Account answers to the key To. Account is a
// declared account (AccountKey set) or a literal address (Account).
type Rekey struct {
	Network    string
	Account    string
	AccountKey *KeyID
	To         KeyID
}

// Deployment is a parsed and validated deployment file.
type Deployment struct {
	// Nodes and Keys are sorted by name.
	Nodes      []Node
	Keys       []*Key
	References []Reference
	Assets     []Asset
	Rekeys     []Rekey

	nodes map[string]*Node
	keys  map[KeyID]*Key
}

// Node returns the declared node named name.
func (d *Deployment) Node(name string) (*Node, bool) {
	n, ok := d.nodes[name]
	return n, ok
}

// Key returns the declared key id names.
func (d *Deployment) Key(id KeyID) (*Key, bool) {
	k, ok := d.keys[id]
	return k, ok
}

// PolicyFiles lists the policy files the deployment names, node defaults
// and key policies, each once, sorted.
func (d *Deployment) PolicyFiles() []string {
	var paths []string
	for _, n := range d.Nodes {
		if n.Default != "" {
			paths = append(paths, n.Default)
		}
	}
	for _, k := range d.Keys {
		if !k.Inherits() {
			paths = append(paths, k.Policy)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// BoundaryFiles lists the boundary files the deployment names, each once,
// sorted.
func (d *Deployment) BoundaryFiles() []string {
	var paths []string
	for _, k := range d.Keys {
		if k.Boundary != "" {
			paths = append(paths, k.Boundary)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// Parse reads and validates a deployment file, returning every problem it
// finds as an *Error.
func Parse(data []byte) (*Deployment, error) {
	var ps problems
	if len(data) > MaxFileBytes {
		ps.add("", CodeTooLarge, "the file is %d bytes, more than %d", len(data), MaxFileBytes)
		return nil, ps.err()
	}
	var doc fileDocument
	if err := generictemplate.DecodeStrictYAML(data, &doc, generictemplate.RequireStringScalars("asset_id", boundary.ParameterMaxFee, boundary.ParameterKeyregMaxFee)); err != nil {
		ps.add("", CodeYAML, "%v", err)
		return nil, ps.err()
	}
	if doc.Schema != Schema {
		ps.add("schema", CodeSchema, "schema is %q, want %q", doc.Schema, Schema)
		return nil, ps.err()
	}
	d := &Deployment{nodes: map[string]*Node{}, keys: map[KeyID]*Key{}}
	d.parseNodes(doc.Nodes, &ps)
	d.parseKeys(doc.Keys, &ps)
	d.parseReferences(doc.References, &ps)
	d.parseAssets(doc.Assets, &ps)
	d.parseRekeys(doc.Rekeys, &ps)
	d.collectInlineNeeds(&ps)
	if err := ps.err(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Deployment) parseNodes(entries map[string]nodeEntry, ps *problems) {
	endpoints := map[string]string{}
	for _, name := range sortedNames(entries) {
		entry, path := entries[name], "nodes."+name
		ok := true
		if !keylabel.Valid(name) {
			ps.add(path, CodeName, "node name %q: %v", name, keylabel.ErrInvalid)
			ok = false
		}
		switch {
		case apconfig.ValidateClientEndpointAlias(entry.Endpoint) != nil:
			ps.add(path+".endpoint", CodeEndpoint, "endpoint: %v", apconfig.ValidateClientEndpointAlias(entry.Endpoint))
			ok = false
		case endpoints[entry.Endpoint] != "":
			ps.add(path+".endpoint", CodeEndpointBoundTwice, "endpoint %s is bound by node %s too", entry.Endpoint, endpoints[entry.Endpoint])
			ok = false
		default:
			endpoints[entry.Endpoint] = name
		}
		role := noderole.Role(entry.Role)
		if role != noderole.RoleSigner && role != noderole.RoleCosigner {
			ps.add(path+".role", CodeRole, "role %q is not %s or %s", entry.Role, noderole.RoleSigner, noderole.RoleCosigner)
			ok = false
		}
		if ok {
			d.Nodes = append(d.Nodes, Node{Name: name, Endpoint: entry.Endpoint, Role: role, Default: entry.Default})
		}
	}
	for i := range d.Nodes {
		d.nodes[d.Nodes[i].Name] = &d.Nodes[i]
	}
}

func (d *Deployment) parseKeys(entries map[string]keyEntry, ps *problems) {
	for _, name := range sortedNames(entries) {
		entry, path := entries[name], "keys."+name
		node, label, found := strings.Cut(name, ".")
		if !found || !keylabel.Valid(node) || !keylabel.Valid(label) {
			ps.add(path, CodeName, "a key is named <node>.<label>, each a lowercase letter, then up to 63 lowercase letters, digits, '_' or '-'")
			continue
		}
		if _, ok := d.nodes[node]; !ok {
			ps.add(path, CodeUndeclaredNode, "node %s is not declared", node)
			continue
		}
		key := &Key{
			ID: KeyID{Node: node, Label: label}, KeyType: entry.KeyType, Parameters: entry.Parameters,
			Boundary: entry.Boundary, Policy: entry.Policy, ExpectedSelector: entry.ExpectedSelector,
		}
		ok := true
		if entry.KeyType == "" {
			ps.add(path+".key_type", CodeKeyType, "key_type is required")
			ok = false
		} else if cosigner := d.nodes[node].Role == noderole.RoleCosigner; cosigner && !key.Witness() {
			ps.add(path+".key_type", CodeKeyTypeRole, "%s is an account's key type, and %s is a cosigner, which holds witness keys only", entry.KeyType, node)
			ok = false
		} else if !cosigner && key.Witness() {
			ps.add(path+".key_type", CodeKeyTypeRole, "%s is a witness's key type, and %s is a signer: a witness key is held by a cosigner", entry.KeyType, node)
			ok = false
		}
		if entry.Parameters != nil && entry.Boundary != "" {
			ps.add(path, CodeParametersAndBoundary, "a key takes inline parameters or a boundary file, not both")
			ok = false
		}
		switch entry.Policy {
		case "":
			ps.add(path+".policy", CodePolicy, "policy is required: a policy file, or %s for the node default", Inherit)
			ok = false
		case Inherit:
			key.Policy = ""
		}
		if entry.ExpectedSelector != "" && !validSelector(key, entry.ExpectedSelector) {
			kind := "an Algorand address"
			if key.Witness() {
				kind = "a Witness Key ID"
			}
			ps.add(path+".expected_selector", CodeExpectedSelector, "expected_selector %q is not %s in canonical form", entry.ExpectedSelector, kind)
			ok = false
		}
		if ok {
			d.Keys = append(d.Keys, key)
			d.keys[key.ID] = key
		}
	}
}

// Inherits reports that the key has no policy file of its own.
func (k *Key) Inherits() bool { return k.Policy == "" }

func validSelector(key *Key, selector string) bool {
	if key.Witness() {
		return isWitnessID(selector)
	}
	return isAddress(selector)
}

// isWitnessID reports whether text is a canonical Witness Key ID and no
// more: witness.IsID also takes one with space around it.
func isWitnessID(text string) bool {
	id, err := witness.NormalizeID(text)
	return err == nil && id == text
}

// isAddress reports whether text is an Algorand address: decoding one
// refuses any but its canonical spelling.
func isAddress(text string) bool {
	_, err := types.DecodeAddress(text)
	return err == nil
}

func (d *Deployment) parseReferences(entries []referenceEntry, ps *problems) {
	names := map[[2]string]bool{}
	witnesses := map[string]map[KeyID]string{}
	for i, entry := range entries {
		path, ok := fmt.Sprintf("references[%d]", i), true
		if _, declared := d.nodes[entry.Node]; !declared {
			ps.add(path+".node", CodeUndeclaredNode, "node %q is not declared", entry.Node)
			ok = false
		}
		if name, err := cosignerrefs.NormalizeName(entry.Name); err != nil || name != entry.Name || len(name) > maxReferenceNameBytes {
			ps.add(path+".name", CodeReferenceName, "name %q is not a canonical reference name of at most %d bytes: lowercase letters, digits, '.', '-' and '_'", entry.Name, maxReferenceNameBytes)
			ok = false
		} else if names[[2]string{entry.Node, entry.Name}] {
			ps.add(path+".name", CodeDuplicate, "node %s declares reference %s twice", entry.Node, entry.Name)
			ok = false
		}
		names[[2]string{entry.Node, entry.Name}] = true
		id, refOK := d.reference(path+".witness", entry.Witness, positionWitness, ps)
		if first := witnesses[entry.Node][id]; ok && refOK && first != "" {
			ps.add(path+".witness", CodeDuplicate, "node %s references %s as %s already: a node holds one reference to a witness", entry.Node, entry.Witness, first)
			ok = false
		}
		if ok && refOK {
			if witnesses[entry.Node] == nil {
				witnesses[entry.Node] = map[KeyID]string{}
			}
			witnesses[entry.Node][id] = entry.Name
			d.References = append(d.References, Reference{Node: entry.Node, Name: entry.Name, Witness: id})
		}
	}
}

func (d *Deployment) parseAssets(entries []assetEntry, ps *problems) {
	seen := map[Asset]bool{}
	for i, entry := range entries {
		path, ok := fmt.Sprintf("assets[%d]", i), true
		if _, declared := d.nodes[entry.Node]; !declared {
			ps.add(path+".node", CodeUndeclaredNode, "node %q is not declared", entry.Node)
			ok = false
		}
		if err := apconfig.ValidateNetworkID(entry.Network); err != nil {
			ps.add(path+".network", CodeNetwork, "%v", err)
			ok = false
		}
		if entry.AssetID == 0 {
			ps.add(path+".asset_id", CodeAssetID, "asset_id must be above 0")
			ok = false
		}
		asset := Asset{Node: entry.Node, Network: entry.Network, AssetID: uint64(entry.AssetID)}
		if ok && seen[asset] {
			ps.add(path, CodeDuplicate, "node %s adds asset %d on %s twice", entry.Node, entry.AssetID, entry.Network)
			ok = false
		}
		if ok {
			seen[asset] = true
			d.Assets = append(d.Assets, asset)
		}
	}
}

func (d *Deployment) parseRekeys(entries []rekeyEntry, ps *problems) {
	accounts := map[[2]string]bool{}
	var paths []string // each valid rekey's, in d.Rekeys' order
	for i, entry := range entries {
		path, ok := fmt.Sprintf("rekeys[%d]", i), true
		if err := apconfig.ValidateNetworkID(entry.Network); err != nil {
			ps.add(path+".network", CodeNetwork, "%v", err)
			ok = false
		}
		rekey := Rekey{Network: entry.Network, Account: entry.Account}
		if _, isRef := ParseRef(entry.Account); isRef {
			if id, refOK := d.reference(path+".account", entry.Account, positionAccount, ps); refOK {
				rekey.AccountKey = &id
			} else {
				ok = false
			}
		} else if !isAddress(entry.Account) || entry.Account == (types.Address{}).String() {
			ps.add(path+".account", CodeRekeyAccount, "account %q is neither a reference to a declared account nor a canonical, nonzero address", entry.Account)
			ok = false
		}
		to, isRef := ParseRef(entry.To)
		switch key, declared := d.keys[to]; {
		case !isRef:
			ps.add(path+".to", CodeRekeyTarget, "to %q is not a reference: a rekey's target is a key this deployment declares", entry.To)
			ok = false
		case !declared:
			ps.add(path+".to", CodeUndeclaredKey, "%s is not a declared key", entry.To)
			ok = false
		case key.Witness():
			ps.add(path+".to", CodeWitnessNotAccount, "%s is a witness, which signs no transaction", entry.To)
			ok = false
		}
		rekey.To = to
		if ok && entry.Account == entry.To {
			ps.add(path, CodeRekeySelf, "%s cannot be rekeyed to itself", entry.Account)
			ok = false
		}
		if ok && accounts[[2]string{entry.Network, entry.Account}] {
			ps.add(path+".account", CodeDuplicate, "%s is rekeyed twice on %s: an account has one authorizer at a time", entry.Account, entry.Network)
			ok = false
		}
		accounts[[2]string{entry.Network, entry.Account}] = true
		if ok {
			d.Rekeys = append(d.Rekeys, rekey)
			paths = append(paths, path)
		}
	}
	onNode := map[string]int{}
	for _, rekey := range d.Rekeys {
		onNode[rekey.To.Node]++
	}
	for _, node := range d.Nodes {
		if count := onNode[node.Name]; count > MaxNodeRekeys {
			ps.add("rekeys", CodeTooManyRekeys,
				"%d accounts are rekeyed to keys on %s, more than %d: the node reads who authorizes at most %d accounts a minute, so no run could confirm them all; split the deployment, one file for at most %d of them",
				count, node.Name, MaxNodeRekeys, MaxNodeRekeys, MaxNodeRekeys)
		}
	}
	for i, rekey := range d.Rekeys {
		for _, other := range d.Rekeys {
			if other.Network == rekey.Network && other.Account == rekey.To.Ref() {
				ps.add(paths[i]+".to", CodeRekeyChain,
					"%s is itself rekeyed on %s: Algorand follows no chain of rekeys, so rekey %s to %s's own authorizer instead",
					rekey.To.Ref(), rekey.Network, rekey.Account, rekey.To.Ref())
			}
		}
	}
}

// position is what a reference may name where it is written.
type position int

const (
	// positionAccount takes a declared account.
	positionAccount position = iota
	// positionWitness takes a declared witness.
	positionWitness
	// positionSelector takes any declared key: the key a policy document
	// governs.
	positionSelector
)

// reference checks a reference written at a position: it names a declared
// key of the kind the position takes. A literal is refused at a witness
// position, which only a reference fills; elsewhere the caller decides.
func (d *Deployment) reference(path, text string, pos position, ps *problems) (KeyID, bool) {
	id, isRef := ParseRef(text)
	if !isRef {
		if pos == positionWitness {
			ps.add(path, CodeAccountNotWitness, "%q is not a reference to a declared witness", text)
		}
		return KeyID{}, false
	}
	key, declared := d.keys[id]
	switch {
	case !declared:
		ps.add(path, CodeUndeclaredKey, "%s is not a declared key", text)
		return KeyID{}, false
	case pos == positionAccount && key.Witness():
		ps.add(path, CodeWitnessNotAccount, "%s is a witness: an account position takes an account", text)
		return KeyID{}, false
	case pos == positionWitness && !key.Witness():
		ps.add(path, CodeAccountNotWitness, "%s is an account: a cosigner takes a witness", text)
		return KeyID{}, false
	}
	return id, true
}

// generationValue checks one string of a generation parameter or a boundary
// file: a reference to a declared key of the kind the position takes, or a
// literal, which for a cosigner is a Witness Key ID. Text that only begins
// as a reference, a list of them in one string or one with a space or a
// missing label, is refused: the node would take it as a literal. It returns
// the key a reference names, for the caller to collect what the generation
// needs.
func (d *Deployment) generationValue(path, text string, pos position, ps *problems) (KeyID, bool) {
	if _, isRef := ParseRef(text); isRef {
		return d.reference(path, text, pos, ps)
	}
	for _, part := range strings.Split(text, ",") {
		if strings.HasPrefix(strings.TrimSpace(part), "@") {
			ps.add(path, CodeReference, "%q is not a reference: one is exactly @<node>.<label>, and a list of them is a YAML list", text)
			return KeyID{}, false
		}
	}
	if pos == positionWitness && !isWitnessID(text) {
		ps.add(path, CodeCosigner, "cosigner %q is neither a reference to a declared witness nor a canonical Witness Key ID", text)
	}
	return KeyID{}, false
}

// collectInlineNeeds checks every key's inline parameters, where the
// cosigner takes a witness and every other an account, and records the keys
// they name. A node takes a cosigner from an agent only as a witness, never
// as a raw public key.
func (d *Deployment) collectInlineNeeds(ps *problems) {
	for _, key := range d.Keys {
		for _, name := range sortedNames(key.Parameters) {
			if name == hostmeta.CosignerPublicKeyParameter {
				ps.add(parameterPath(key, name, 0, false), CodeCosigner, "an agent names a cosigner as %s, a reference to a declared witness or a Witness Key ID, not by its public key", cosignerrefs.ParamCosignerName)
				continue
			}
			pos := parameterPosition(name)
			for i, item := range key.Parameters[name].Items {
				if id, ok := d.generationValue(parameterPath(key, name, i, key.Parameters[name].List), item, pos, ps); ok {
					key.inlineNeeds.add(id, pos)
				}
			}
		}
	}
}

func parameterPosition(name string) position {
	if name == cosignerrefs.ParamCosignerName {
		return positionWitness
	}
	return positionAccount
}

func parameterPath(key *Key, name string, index int, list bool) string {
	path := "keys." + key.ID.String() + ".parameters." + name
	if list {
		path += fmt.Sprintf("[%d]", index)
	}
	return path
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
