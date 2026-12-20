// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployment

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"gopkg.in/yaml.v3"
)

// Resolved encodes the deployment as a file of its own with every key pinned
// to the selector resolve gives it, and everything else as the file has it,
// comments aside: the same references, the same paths. Planned in a pinned
// file's place, it finds the same keys or a conflict, and never a new key. A
// deployment whose text YAML does not give back as it was is refused.
func (d *Deployment) Resolved(resolve Resolver) ([]byte, error) {
	doc := fileDocument{Schema: Schema, Nodes: map[string]nodeEntry{}, Keys: map[string]keyEntry{}}
	for _, n := range d.Nodes {
		doc.Nodes[n.Name] = nodeEntry{Endpoint: n.Endpoint, Role: string(n.Role), Default: n.Default}
	}
	for _, k := range d.Keys {
		selector, ok := resolve(k.ID)
		if !ok {
			return nil, fmt.Errorf("%s has no selector to pin", k.ID)
		}
		entry := keyEntry{KeyType: k.KeyType, Parameters: k.Parameters, Boundary: k.Boundary, Policy: k.Policy, ExpectedSelector: selector}
		if k.Inherits() {
			entry.Policy = Inherit
		}
		doc.Keys[k.ID.String()] = entry
	}
	for _, r := range d.References {
		doc.References = append(doc.References, referenceEntry{Node: r.Node, Name: r.Name, Witness: r.Witness.Ref()})
	}
	for _, a := range d.Assets {
		doc.Assets = append(doc.Assets, assetEntry{Node: a.Node, Network: a.Network, AssetID: assetNumber(a.AssetID)})
	}
	for _, r := range d.Rekeys {
		doc.Rekeys = append(doc.Rekeys, rekeyEntry{Network: r.Network, Account: r.Account, To: r.To.Ref()})
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode the resolved deployment: %w", err)
	}
	// The pins can make it larger than a deployment file may be, and the
	// encoder loses some text, a line break that begins a value, say, which
	// would have it name another file.
	written, err := Parse(data)
	if err != nil {
		// No ErrInvalid: the deployment itself is valid.
		return nil, fmt.Errorf("the deployment has no resolved form: %v", err)
	}
	if !written.saysAs(d) {
		return nil, errors.New("the deployment holds text that does not come back from YAML as it was, a line break that begins a value, say, so it has no resolved form: remove that text")
	}
	return data, nil
}

// saysAs reports whether d, a resolved form of other, says what other does,
// its pins aside, every key having one.
func (d *Deployment) saysAs(other *Deployment) bool {
	same := func(x, y *Key) bool {
		a, b := *x, *y
		// The same when there are none, however the file writes that.
		params := maps.EqualFunc(a.Parameters, b.Parameters, func(v, w Value) bool { return v.List == w.List && slices.Equal(v.Items, w.Items) })
		a.Parameters, b.Parameters, b.ExpectedSelector = nil, nil, a.ExpectedSelector
		return params && reflect.DeepEqual(a, b)
	}
	return slices.Equal(d.Nodes, other.Nodes) && slices.EqualFunc(d.Keys, other.Keys, same) &&
		slices.Equal(d.References, other.References) && slices.Equal(d.Assets, other.Assets) &&
		reflect.DeepEqual(d.Rekeys, other.Rekeys)
}

// MarshalYAML writes the value as UnmarshalYAML reads it.
func (v Value) MarshalYAML() (any, error) {
	if v.List {
		return v.Items, nil
	}
	return v.Items[0], nil
}
