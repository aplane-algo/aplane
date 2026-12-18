// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package merkleallowlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	Depth     = 16
	ProofSize = Depth * sha256.Size
	MaxItems  = 1 << Depth
)

func RootHexFromRecipientsParam(recipients string) (string, error) {
	root, err := RootFromRecipientsParam(recipients)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(root[:]), nil
}

func RootFromRecipientsParam(recipients string) ([sha256.Size]byte, error) {
	entries, err := canonicalEntries(recipients)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	root, _ := build(entries, "")
	return root, nil
}

func ProofForAddressParam(recipients string, address types.Address) ([]byte, error) {
	entries, err := canonicalEntries(recipients)
	if err != nil {
		return nil, err
	}
	_, proof := build(entries, address.String())
	if proof == nil {
		return nil, fmt.Errorf("address %s is not in allowlist", address.String())
	}
	return proof, nil
}

func Verify(address types.Address, proof []byte, root [sha256.Size]byte) bool {
	if len(proof) != ProofSize {
		return false
	}
	hash := leaf(address)
	for offset := 0; offset < len(proof); offset += sha256.Size {
		var sibling [sha256.Size]byte
		copy(sibling[:], proof[offset:offset+sha256.Size])
		hash = node(hash, sibling)
	}
	return bytes.Equal(hash[:], root[:])
}

type entry struct {
	address string
	pubkey  types.Address
	leaf    [sha256.Size]byte
}

func canonicalEntries(recipients string) ([]entry, error) {
	parts := strings.Split(recipients, ",")
	entries := make([]entry, 0, len(parts))
	seen := make(map[types.Address]struct{}, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("recipients contains an empty address")
		}
		addr, err := types.DecodeAddress(item)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist address %q: %w", item, err)
		}
		if _, ok := seen[addr]; ok {
			return nil, fmt.Errorf("duplicate allowlist address public key: %s", addr.String())
		}
		seen[addr] = struct{}{}
		entries = append(entries, entry{
			address: addr.String(),
			pubkey:  addr,
			leaf:    leaf(addr),
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("recipients must contain at least one address")
	}
	if len(entries) > MaxItems {
		return nil, fmt.Errorf("recipients contains %d addresses, maximum is %d", len(entries), MaxItems)
	}
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].pubkey[:], entries[j].pubkey[:]) < 0
	})
	return entries, nil
}

// emptySubtree[d] is the hash of a subtree of height d whose leaves are all
// emptyLeaf. It is computed once and only read afterwards, so concurrent
// builds share it safely.
var emptySubtree = func() [Depth][sha256.Size]byte {
	var hashes [Depth][sha256.Size]byte
	hashes[0] = emptyLeaf()
	for d := 1; d < Depth; d++ {
		hashes[d] = node(hashes[d-1], hashes[d-1])
	}
	return hashes
}()

// build returns the root of the depth-Depth tree whose leaves are the
// entries' leaves in order followed by emptyLeaf up to 2^Depth, and the proof
// for proofAddress. The proof is nil when proofAddress is set but names no
// entry. entries must hold between one and MaxItems entries, as
// canonicalEntries ensures.
//
// It hashes only the occupied prefix of each level. Every node right of that
// prefix roots a subtree of empty leaves, so in the full tree its value is
// emptySubtree at that level. Padding the prefix with that value to an even
// width therefore yields the same parents, proof siblings and root as hashing
// all 2^Depth leaves.
func build(entries []entry, proofAddress string) ([sha256.Size]byte, []byte) {
	wantProof := strings.TrimSpace(proofAddress)
	proofIndex := -1
	if wantProof != "" {
		proofIndex = slices.IndexFunc(entries, func(e entry) bool { return e.address == wantProof })
		if proofIndex < 0 {
			return [sha256.Size]byte{}, nil
		}
	}
	proofWanted := proofIndex >= 0
	proof := make([]byte, 0, ProofSize)

	level := make([][sha256.Size]byte, len(entries), len(entries)+1)
	for i, e := range entries {
		level[i] = e.leaf
	}
	for depth := 0; depth < Depth; depth++ {
		width := len(level) + len(level)%2
		for len(level) < width {
			level = append(level, emptySubtree[depth])
		}
		if proofWanted {
			proof = append(proof, level[proofIndex^1][:]...)
			proofIndex /= 2
		}

		// Parent i reads children 2i and 2i+1, never left of slot i, so the
		// level reduces in place.
		for i := range width / 2 {
			level[i] = node(level[2*i], level[2*i+1])
		}
		level = level[:width/2]
	}
	return level[0], proof
}

func leaf(addr types.Address) [sha256.Size]byte {
	data := make([]byte, 0, 1+len(addr))
	data = append(data, 0x00)
	data = append(data, addr[:]...)
	return sha256.Sum256(data)
}

func emptyLeaf() [sha256.Size]byte {
	return sha256.Sum256([]byte{0x00})
}

func node(left, right [sha256.Size]byte) [sha256.Size]byte {
	first, second := left[:], right[:]
	if bytes.Compare(first, second) > 0 {
		first, second = second, first
	}
	data := make([]byte, 0, 1+sha256.Size*2)
	data = append(data, 0x01)
	data = append(data, first...)
	data = append(data, second...)
	return sha256.Sum256(data)
}
