// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"encoding/hex"
	"fmt"
	"maps"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/rekeylist"
)

// rekeyListProofSlot names the derived argument carrying a listed rekey's proof.
const rekeyListProofSlot = "rekey_list_proof"

// rekeyListEntriesParameterDef is the injected rekey_to parameter. Its
// description follows the rekey setting: only these refuses every other rekey,
// and plus cosigned (rekey spending_key with a list) takes any other one with the
// spending key and the cosigner.
func rekeyListEntriesParameterDef(rekey hostmeta.RekeySetting) lsigprovider.ParameterDef {
	description := "Addresses the account may be rekeyed to with the spending key alone. Every other rekey is refused."
	if rekey == hostmeta.RekeySpendingKey {
		description = "Addresses the account may be rekeyed to with the spending key alone. Any other rekey needs the spending key and the cosigner."
	}
	return lsigprovider.ParameterDef{
		Name:        hostmeta.RekeyListEntriesParameter,
		Label:       "Rekey-To Addresses",
		Description: description,
		Type:        "address[]",
		Required:    true,
		MinItems:    1,
		MaxItems:    rekeylist.MaxEntries,
		NonZero:     true,
	}
}

func rekeyListProofArg() hostmeta.DerivedArg {
	return hostmeta.DerivedArg{
		Name:      rekeyListProofSlot,
		Kind:      hostmeta.DerivedArgRekeyListProof,
		Parameter: hostmeta.RekeyListEntriesParameter,
		MaxSize:   hostmeta.RekeyListProofSize,
	}
}

// RekeyListEntries parses a rekey-to list's entries from creation parameters.
func RekeyListEntries(params map[string]string) ([]types.Address, error) {
	if strings.TrimSpace(params[hostmeta.RekeyListEntriesParameter]) == "" {
		return nil, fmt.Errorf("%s is required", hostmeta.RekeyListEntriesParameter)
	}
	entries, err := rekeylist.ParseEntries(params[hostmeta.RekeyListEntriesParameter])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", hostmeta.RekeyListEntriesParameter, err)
	}
	return entries, nil
}

// rekeyListRoot reads the root the generator added. A request can never carry
// it: it is not a creation parameter, so creation-parameter validation refuses
// it as unknown.
func rekeyListRoot(params map[string]string) ([]byte, error) {
	value, ok := params[hostmeta.RekeyListRootParameter]
	if !ok {
		return nil, fmt.Errorf("the rekey-to list root is computed at key generation, and this program has none")
	}
	// The stored metadata holds the same root under the same canonicality rule.
	root, err := hostmeta.DecodeCanonicalHex(hostmeta.RekeyListRootParameter, value, 32, 32)
	if err != nil {
		return nil, err
	}
	return root, nil
}

// isGeneratedParameter reports whether key generation writes a creation
// parameter of this name into an account's parameters itself: the rekey-to
// list's root. Every rule about such names as a set asks here, through
// SplitGeneratedParams outside this package; code that writes or reads the
// root itself names its constant. SplitGeneratedParams takes them out of a
// request before the program is rendered, so a composed template may not
// declare one (ValidateTemplateAdmission), and a bounded template may not use
// one anywhere (reservedFrameworkName).
func isGeneratedParameter(name string) bool {
	return name == hostmeta.RekeyListRootParameter
}

// GeneratedParameterError refuses a composed template that declares a
// creation parameter key generation writes itself: the value a request gives
// it would never reach the program.
type GeneratedParameterError struct {
	Name string
}

func (e *GeneratedParameterError) Error() string {
	return fmt.Sprintf("parameter %q is reserved: key generation sets a parameter of that name itself, so a template cannot declare one", e.Name)
}

// SplitGeneratedParams separates the parameters key generation adds
// (isGeneratedParameter) from the creation parameters, which are validated
// without them. Whether a given account has one is its host's:
// PrepareRekeyList adds the root only for a host with a rekey-to list, which
// the account records beside it (hostmeta.Metadata.RekeyList), so a reader of
// a stored record takes it from there.
func SplitGeneratedParams(params map[string]string) (request, generated map[string]string) {
	request = params
	for name, value := range params {
		if !isGeneratedParameter(name) {
			continue
		}
		if generated == nil {
			request, generated = maps.Clone(params), make(map[string]string)
		}
		delete(request, name)
		generated[name] = value
	}
	return request, generated
}

// PrepareRekeyList returns params with the rekey-to list's root added. The
// root comes from the entries and a seed derived from the spending private
// key, so the generator calls this once the keypair exists and before it
// renders the program. A composer without a list returns params unchanged.
func (c *ComposedDSA) PrepareRekeyList(privateKey []byte, params map[string]string) (map[string]string, error) {
	if c.host == nil || c.host.RekeyList == nil {
		return params, nil
	}
	if _, present := params[hostmeta.RekeyListRootParameter]; present {
		return nil, fmt.Errorf("%s is set by key generation, not by a request", hostmeta.RekeyListRootParameter)
	}
	root, err := RekeyListRootFor(privateKey, params)
	if err != nil {
		return nil, err
	}
	prepared := maps.Clone(params)
	prepared[hostmeta.RekeyListRootParameter] = hex.EncodeToString(root[:])
	return prepared, nil
}

// RekeyListFor rebuilds an account's list from its spending private key and
// its stored entries. The caller zeroes the result.
func RekeyListFor(privateKey []byte, params map[string]string) (*rekeylist.List, error) {
	entries, err := RekeyListEntries(params)
	if err != nil {
		return nil, err
	}
	return rekeylist.FromSpendingKey(privateKey, entries)
}

// RekeyListRootFor computes the root an account's program commits to.
func RekeyListRootFor(privateKey []byte, params map[string]string) ([32]byte, error) {
	list, err := RekeyListFor(privateKey, params)
	if err != nil {
		return [32]byte{}, err
	}
	defer list.Zero()
	return list.Root(), nil
}

// renderListedRekey checks that a pure rekey's target is on the list: the
// proof's salt and the target make the leaf, each sibling is folded in as a
// sorted pair, and the result must equal the root compiled here. The fold is
// the Merkle allowlist's, so a program whose Layer 3 already emits that
// subroutine (shareCombine) calls it instead of carrying a second copy.
func renderListedRekey(b *strings.Builder, proofIndex int, root []byte, shareCombine bool) {
	combine := hostRekeyListCombineLabel
	if shareCombine {
		combine = merkleCombineLabel
	}
	b.WriteString("// listed rekey: the target must be on the rekey-to list\n")
	b.WriteString(fmt.Sprintf("arg %d\nlen\npushint %d\n==\nassert\n", proofIndex, rekeylist.ProofSize))
	b.WriteString(fmt.Sprintf("pushbytes 0x%02x\narg %d\npushint 0\npushint 32\nextract3\nconcat\ntxn RekeyTo\nconcat\nsha256\n", rekeylist.LeafPrefix, proofIndex))
	for offset := 32; offset < rekeylist.ProofSize; offset += 32 {
		b.WriteString(fmt.Sprintf("arg %d\npushint %d\npushint 32\nextract3\ncallsub %s\n", proofIndex, offset, combine))
	}
	b.WriteString("pushbytes 0x" + hex.EncodeToString(root) + "\n==\nassert\n")
	b.WriteString("b " + hostAcceptLabel + "\n\n")
	if !shareCombine {
		writeSortedPairCombine(b, hostRekeyListCombineLabel, hostRekeyListOrderedLabel)
	}
}

// writeSortedPairCombine emits the subroutine both trees fold a proof with:
// the two hashes on the stack, smaller first, behind the 0x01 node prefix.
func writeSortedPairCombine(b *strings.Builder, label, orderedLabel string) {
	b.WriteString(label + ":\ndup2\nb<\nbnz " + orderedLabel + "\nswap\n" +
		orderedLabel + ":\nconcat\npushbytes 0x01\nswap\nconcat\nsha256\nretsub\n\n")
}

// sharesMerkleCombine reports whether the program's Layer 3 emits the Merkle
// allowlist's combine subroutine, which the listed rekey then calls.
func (c *ComposedDSA) sharesMerkleCombine() bool {
	if c.layer3 == nil {
		return false
	}
	rules, ok := rulesForLayer3Policy(c.layer3.Policy)
	return ok && rules.merkleList
}
