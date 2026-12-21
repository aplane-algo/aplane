// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployment

import (
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/policy"
)

// WarningCode names advice about a deployment. A warning refuses nothing.
type WarningCode string

// WarningNamesAuthorizer: an address position names a key that some rekey
// makes an account's authorizer. On chain that key's address is no
// account: the rekeyed account's own address is the sender and receiver,
// so the position likely means the account.
const WarningNamesAuthorizer WarningCode = "names_authorizer"

// Warning is advice about a deployment, located as a Problem is.
type Warning struct {
	Path   string      `json:"path"`
	Code   WarningCode `json:"code"`
	Detail string      `json:"detail"`
}

// Bundle is a deployment with the files it names, checked together: every
// reference in them names a declared key of the kind its position takes,
// and no keys' generations wait on each other.
type Bundle struct {
	*Deployment
	// Order is every declared key, each after the keys its generation
	// needs, ties in name order.
	Order    []KeyID
	Warnings []Warning

	boundaries map[KeyID][]byte
	// policies holds each policy file's draft, or nil for a file that is
	// not strict JSON.
	policies map[string]*policy.Draft
	raw      map[string][]byte
	needs    map[KeyID]Needs
}

// Bind checks a deployment with the files it names, by workspace path: every
// file PolicyFiles and BoundaryFiles list, each policy file with its
// comments removed. It returns every problem as an *Error.
func Bind(d *Deployment, files map[string][]byte) (*Bundle, error) {
	b := &Bundle{
		Deployment: d, boundaries: map[KeyID][]byte{}, policies: map[string]*policy.Draft{},
		raw: files, needs: map[KeyID]Needs{},
	}
	var ps problems
	for _, key := range d.Keys {
		b.bindKey(key, &ps)
	}
	for _, path := range b.PolicyFiles() {
		b.bindPolicy(path, &ps)
	}
	b.order(&ps)
	if err := ps.err(); err != nil {
		return nil, err
	}
	b.warn()
	return b, nil
}

func (b *Bundle) bindKey(key *Key, ps *problems) {
	// A key has inline parameters or a boundary file, never both.
	needs := key.inlineNeeds
	if key.Boundary != "" {
		data := b.raw[key.Boundary]
		file, err := boundary.ParseFile(data)
		if err != nil {
			ps.add(key.Boundary, CodeBoundary, "%v", err)
			return
		}
		b.boundaries[key.ID] = data
		for _, entry := range file.Addresses() {
			if id, ok := b.generationValue(key.Boundary, *entry, positionAccount, ps); ok {
				needs.add(id, positionAccount)
			}
		}
		if file.Cosigner != nil {
			if id, ok := b.generationValue(key.Boundary+": cosigner", *file.Cosigner, positionWitness, ps); ok {
				needs.add(id, positionWitness)
			}
		}
	}
	slices.SortFunc(needs.Accounts, compareKeyIDs)
	b.needs[key.ID] = needs
}

func (b *Bundle) bindPolicy(path string, ps *problems) {
	draft, err := policy.ParseDraft(b.raw[path])
	if err != nil {
		// The local check reports why: the file is checked as written.
		b.policies[path] = nil
		return
	}
	b.policies[path] = draft
	for _, pointer := range policy.AddressPositions(draft) {
		pos := positionAccount
		if pointer == "/key" {
			pos = positionSelector
		}
		b.reference(path+"#"+pointer, draft.At(pointer).Text(), pos, ps)
	}
}

// Needs returns what a declared key's generation waits for.
func (b *Bundle) Needs(id KeyID) Needs { return b.needs[id] }

// dependsOn is every key a key's generation waits for.
func (n Needs) dependsOn() []KeyID {
	out := slices.Clone(n.Accounts)
	if n.Witness != nil {
		out = append(out, *n.Witness)
	}
	return out
}

// order sorts the keys so each follows those its generation needs, or
// reports the first cycle found, its label path from the least key in it.
func (b *Bundle) order(ps *problems) {
	const (
		unvisited = iota
		visiting
		done
	)
	state := map[KeyID]int{}
	var stack []KeyID
	var visit func(id KeyID) bool
	visit = func(id KeyID) bool {
		switch state[id] {
		case done:
			return true
		case visiting:
			start := slices.Index(stack, id)
			b.cycle(append(slices.Clone(stack[start:]), id), ps)
			return false
		}
		state[id] = visiting
		stack = append(stack, id)
		for _, dep := range b.needs[id].dependsOn() {
			if !visit(dep) {
				return false
			}
		}
		stack = stack[:len(stack)-1]
		state[id] = done
		b.Order = append(b.Order, id)
		return true
	}
	for _, key := range b.Keys {
		if !visit(key.ID) {
			b.Order = nil
			return
		}
	}
}

// cycle reports a cycle. Where a key on it is some rekey's target, the
// parameter that named it likely meant the account the key authorizes,
// whose address is the one that sends and receives: the detail says so.
// Where accounts name each other as recipients, it gives the way to what the
// cycle was meant for.
func (b *Bundle) cycle(path []KeyID, ps *problems) {
	names := make([]string, len(path))
	for i, id := range path {
		names[i] = id.String()
	}
	detail := strings.Join(names, " → ")
	guards, recipients := true, len(path) > 2
	for i, id := range path[1:] {
		guard := false
		for _, rekey := range b.Rekeys {
			if rekey.To == id {
				guard = true
				detail += fmt.Sprintf("; %s guards %s: name %s", id, rekey.Account, rekey.Account)
			}
		}
		guards = guards && guard
		recipients = recipients && slices.Contains(b.recipients(path[i]), id.Ref())
	}
	if !guards && recipients {
		detail += "; accounts can be limited to each other all the same: declare an ordinary account for each, whose address stays the same, name those accounts in these parameters, and rekey each to the key that limits it (the manual's section on anchor accounts)"
	}
	ps.add("keys."+path[0].String(), CodeCycle, "generation parameters form a cycle: %s", detail)
}

// recipients are a key's recipients as the file writes them, inline or in its
// boundary file.
func (b *Bundle) recipients(id KeyID) []string {
	key := b.keys[id]
	if key.Boundary == "" {
		return key.Parameters[boundary.ParameterRecipients].Items
	}
	file, err := boundary.ParseFile(b.boundaries[id])
	if err != nil {
		return nil
	}
	return file.Recipients
}

// Payers are where the file lets a payment reach an account it names by any
// of names, references or addresses: the declared keys whose generation
// parameters name it, other than a rekey-to list or a cosigner, inline or in
// a boundary file's recipients; and the policy files that name it in a
// route's destinations, directly or in an address set they name.
func (b *Bundle) Payers(names []string) (keys []KeyID, files []string) {
	named := func(text string) bool { return slices.Contains(names, text) }
	for _, key := range b.Keys {
		if slices.ContainsFunc(b.payees(key.ID), named) {
			keys = append(keys, key.ID)
		}
	}
	for _, path := range b.PolicyFiles() {
		draft := b.policies[path]
		if draft == nil {
			continue
		}
		if slices.ContainsFunc(policy.DestinationPositions(draft), func(pointer string) bool { return named(draft.At(pointer).Text()) }) {
			files = append(files, path)
		}
	}
	return keys, files
}

// payees are the addresses a key's generation parameters name, as the file
// writes them, other than its rekey-to list and cosigner: a boundary file's
// recipients, or any inline parameter's, such as an HTLC's recipient and
// refund address.
func (b *Bundle) payees(id KeyID) []string {
	key := b.keys[id]
	if key.Boundary != "" {
		return b.recipients(id)
	}
	var out []string
	for name, value := range key.Parameters {
		if name != boundary.ParameterRekeyTo && parameterPosition(name) == positionAccount {
			out = append(out, value.Items...)
		}
	}
	return out
}

// warn adds names_authorizer for each address position that names a rekey
// target: a parameter, a boundary file entry, or a policy document's
// position other than its key.
func (b *Bundle) warn() {
	authorizes := map[KeyID][]string{}
	for _, rekey := range b.Rekeys {
		// One account may be rekeyed to it on several networks.
		if !slices.Contains(authorizes[rekey.To], rekey.Account) {
			authorizes[rekey.To] = append(authorizes[rekey.To], rekey.Account)
		}
	}
	check := func(path, text string) {
		id, isRef := ParseRef(text)
		accounts := authorizes[id]
		if !isRef || len(accounts) == 0 {
			return
		}
		detail := fmt.Sprintf("%s authorizes %s; on chain the account is %s, so name %s here", text, accounts[0], accounts[0], accounts[0])
		if len(accounts) > 1 {
			detail = fmt.Sprintf("%s authorizes %s; on chain each of them is the account, so name the one meant here", text, strings.Join(accounts, ", "))
		}
		b.Warnings = append(b.Warnings, Warning{Path: path, Code: WarningNamesAuthorizer, Detail: detail})
	}
	for _, key := range b.Keys {
		for _, name := range sortedNames(key.Parameters) {
			value := key.Parameters[name]
			for i, item := range value.Items {
				check(parameterPath(key, name, i, value.List), item)
			}
		}
		if data, ok := b.boundaries[key.ID]; ok {
			file, _ := boundary.ParseFile(data)
			for _, entry := range file.Addresses() {
				check(key.Boundary, *entry)
			}
		}
	}
	for _, path := range b.PolicyFiles() {
		draft := b.policies[path]
		if draft == nil {
			continue
		}
		for _, pointer := range policy.AddressPositions(draft) {
			if pointer != "/key" {
				check(path+"#"+pointer, draft.At(pointer).Text())
			}
		}
	}
}

// Resolver returns a declared key's selector, its account address or
// Witness Key ID, once the key exists.
type Resolver func(KeyID) (string, bool)

// ErrUntypedReference refuses a reference in an inline parameter whose key
// type does not take an address there: the node would read it as text.
var ErrUntypedReference = errors.New("reference in a parameter that takes no address")

// Parameters returns a key's generation parameters with every reference
// expanded: those in inline parameters (an address where addressParameter
// says the key type takes one, a Witness Key ID in the cosigner), or those
// in its boundary file's address lists and cosigner. Lists are joined with
// commas, as a boundary file's are. When a key it names does not exist yet,
// it returns those keys as pending, and no parameters.
func (b *Bundle) Parameters(id KeyID, addressParameter func(name string) bool, resolve Resolver) (map[string]string, []KeyID, error) {
	key := b.keys[id]
	var pending []KeyID
	expand := func(text string) string {
		ref, isRef := ParseRef(text)
		if !isRef {
			return text
		}
		value, ok := resolve(ref)
		if !ok {
			pending = append(pending, ref)
		}
		return value
	}
	var params map[string]string
	if data, ok := b.boundaries[id]; ok {
		file, err := boundary.ParseFile(data)
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range file.Addresses() {
			*entry = expand(*entry)
		}
		if file.Cosigner != nil {
			*file.Cosigner = expand(*file.Cosigner)
		}
		params = file.CreationParameters()
	} else {
		params = make(map[string]string, len(key.Parameters))
		for _, name := range sortedNames(key.Parameters) {
			value := key.Parameters[name]
			items := make([]string, len(value.Items))
			for i, item := range value.Items {
				if _, isRef := ParseRef(item); isRef && parameterPosition(name) == positionAccount && !addressParameter(name) {
					return nil, nil, fmt.Errorf("%w: %s.%s names %s", ErrUntypedReference, id, name, item)
				}
				items[i] = expand(item)
			}
			params[name] = strings.Join(items, ",")
		}
	}
	if len(pending) > 0 {
		slices.SortFunc(pending, compareKeyIDs)
		return nil, slices.Compact(pending), nil
	}
	return params, nil, nil
}

// Policy returns a policy file with every reference at an address position
// expanded, in canonical form, and the keys it names that do not exist yet,
// each written as its Placeholder. A file that is not strict JSON is
// returned as it was read, for the local check to report.
func (b *Bundle) Policy(path string, resolve Resolver) ([]byte, []KeyID, error) {
	draft := b.policies[path]
	if draft == nil {
		return b.raw[path], nil, nil
	}
	var pending []KeyID
	expanded := policy.ReplaceAddresses(draft, func(text string) string {
		ref, isRef := ParseRef(text)
		if !isRef {
			return text
		}
		value, ok := resolve(ref)
		if !ok {
			pending = append(pending, ref)
			value = b.Placeholder(ref)
		}
		return value
	})
	doc, err := expanded.Canonical()
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(pending, compareKeyIDs)
	return doc, slices.Compact(pending), nil
}

// placeholderDomain keeps placeholders apart from any other digest.
const placeholderDomain = "aplane.deployment.placeholder.v1\x00"

// Placeholder stands for a key that does not exist yet, so a document that
// names it can be checked: a valid selector of the key's kind, an address
// or a Witness Key ID, distinct for each key and the same every run.
func (b *Bundle) Placeholder(id KeyID) string {
	digest := sha512.Sum512_256([]byte(placeholderDomain + id.Ref()))
	if key, ok := b.keys[id]; ok && key.Witness() {
		return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])
	}
	return types.Address(digest).String()
}
