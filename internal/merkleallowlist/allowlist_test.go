// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package merkleallowlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func TestMerkleAllowlistCompatibilityVector(t *testing.T) {
	low := types.Address{}
	high := types.Address{}
	for i := range low {
		low[i] = 0x11
		high[i] = 0x22
	}

	// Deliberately provide the larger public key first. Canonical construction
	// sorts raw public keys before assigning leaves.
	recipients := strings.Join([]string{high.String(), low.String()}, ",")
	root, err := RootFromRecipientsParam(recipients)
	if err != nil {
		t.Fatalf("RootFromRecipientsParam() error = %v", err)
	}
	const wantRootHex = "ea4421efa4bc1d9d5bfaf9d578e25655591bd27af8658bf94eee1687ec9c5d8d"
	if got := hex.EncodeToString(root[:]); got != wantRootHex {
		t.Fatalf("root = %s, want %s", got, wantRootHex)
	}

	proof, err := ProofForAddressParam(recipients, high)
	if err != nil {
		t.Fatalf("ProofForAddressParam() error = %v", err)
	}
	const wantProofHex = "" +
		"4635e1fa62a599a7880a8d14a56f720a1d40f6e5448ab5a5e39bedc8bd87fa8e" +
		"fe43d66afa4a9a5c4f9c9da89f4ffb52635c8f342e7ffb731d68e36c5982072a" +
		"deb82e155954d6be14592c66ccf7a1ece193eeebcdabaf747b91f44519f09f47" +
		"2960044c62f2354e945e8d78fdd220a05f2c0879f24df6f11ef5cc26b5270a0e" +
		"4cfabc48c6898a30b1b5d12dda8e09a96e9ea17e80f4b2a050b8a8b4803fbd43" +
		"7162ed848f19740e53766ce01ac099523b099d593e0782ddbc5296eece50ec50" +
		"2be3cf0551cc6936d461e3dc43f3c4bf50cbee1bc091925254e879f4e7665e94" +
		"12db5262a5500d2516b8f82362d2a87278d20f712ff1fce2019d42ecba17241d" +
		"1a1a9265f869676c206824aa7bfc2fe8c7fe34691dddfb35797b6a321f977dfc" +
		"6e0bb8243e268be3d2fa3ce83234b2f850c85162bd0fced30e919e069bd52df7" +
		"0162892fa669b555682d4c5666f42c98f230e76406d646e6dbbcefb5d311e047" +
		"fd5593f0bfde08caa41745a8a6b2d5dcaea03a5867e8432a995bea3a1fd4df56" +
		"7bbcd27ae0b8f5d7c013dc6d13a2e586b58f83eac62aa62aa56f332288ad8bf4" +
		"d6c82f90e341cc36aa0fb5f8d03bbb3e6d5148eb56fcf79eb415574aee7fa99a" +
		"e2b649c4fa703c323fc2c929ad269dfdd150bde6862d9bcebe966244b983f20f" +
		"48c12a8dd675e9dcd3c63141fbfde6d11056c392b4379c3bbdc79a8511d0e65b"
	if got := hex.EncodeToString(proof); got != wantProofHex {
		t.Fatalf("proof = %s, want %s", got, wantProofHex)
	}
	if len(proof) != ProofSize {
		t.Fatalf("proof length = %d, want %d", len(proof), ProofSize)
	}
	firstSibling := leaf(low)
	if !bytes.Equal(proof[:32], firstSibling[:]) {
		t.Fatalf("first proof sibling = %x, want leaf sibling %x", proof[:32], firstSibling)
	}
	emptyParent := node(emptyLeaf(), emptyLeaf())
	if !bytes.Equal(proof[32:64], emptyParent[:]) {
		t.Fatalf("second proof sibling = %x, want empty subtree %x", proof[32:64], emptyParent)
	}
	if !Verify(high, proof, root) {
		t.Fatal("frozen proof did not verify")
	}

	reordered := strings.Join([]string{low.String(), high.String()}, ",")
	reorderedRoot, err := RootFromRecipientsParam(reordered)
	if err != nil {
		t.Fatalf("RootFromRecipientsParam(reordered) error = %v", err)
	}
	reorderedProof, err := ProofForAddressParam(reordered, high)
	if err != nil {
		t.Fatalf("ProofForAddressParam(reordered) error = %v", err)
	}
	if !bytes.Equal(reorderedRoot[:], root[:]) || !bytes.Equal(reorderedProof, proof) {
		t.Fatal("root or proof changed when recipient input order changed")
	}
}

func TestMerkleAllowlistRejectsDuplicatePublicKeys(t *testing.T) {
	address := types.Address{1}.String()
	if _, err := RootFromRecipientsParam(address + "," + address); err == nil ||
		!strings.Contains(err.Error(), "duplicate allowlist address public key") {
		t.Fatalf("RootFromRecipientsParam(duplicate) error = %v, want duplicate rejection", err)
	}
}

func TestRootAndProofForAddressParam(t *testing.T) {
	accounts := []string{
		algocrypto.GenerateAccount().Address.String(),
		algocrypto.GenerateAccount().Address.String(),
		algocrypto.GenerateAccount().Address.String(),
	}
	root, err := RootFromRecipientsParam(strings.Join(accounts, ","))
	if err != nil {
		t.Fatalf("RootFromRecipientsParam() error = %v", err)
	}

	for _, address := range accounts {
		addr, err := types.DecodeAddress(address)
		if err != nil {
			t.Fatalf("DecodeAddress(%s) error = %v", address, err)
		}
		proof, err := ProofForAddressParam(strings.Join(accounts, ","), addr)
		if err != nil {
			t.Fatalf("ProofForAddressParam(%s) error = %v", address, err)
		}
		if len(proof) != ProofSize {
			t.Fatalf("proof length = %d, want %d", len(proof), ProofSize)
		}
		if !Verify(addr, proof, root) {
			t.Fatalf("proof for %s did not verify", address)
		}
	}

	outside := algocrypto.GenerateAccount().Address
	if _, err := ProofForAddressParam(strings.Join(accounts, ","), outside); err == nil {
		t.Fatal("ProofForAddressParam(outside) error = nil, want rejection")
	}
}

func TestRootCanonicalizesRecipientOrder(t *testing.T) {
	accounts := []string{
		algocrypto.GenerateAccount().Address.String(),
		algocrypto.GenerateAccount().Address.String(),
		algocrypto.GenerateAccount().Address.String(),
	}
	rootA, err := RootFromRecipientsParam(strings.Join(accounts, ","))
	if err != nil {
		t.Fatalf("RootFromRecipientsParam(order A) error = %v", err)
	}
	rootB, err := RootFromRecipientsParam(strings.Join([]string{accounts[2], accounts[0], accounts[1]}, ","))
	if err != nil {
		t.Fatalf("RootFromRecipientsParam(order B) error = %v", err)
	}
	if !bytes.Equal(rootA[:], rootB[:]) {
		t.Fatalf("roots differ for reordered recipients: %x != %x", rootA, rootB)
	}
}

// denseBuild is the build that hashed all 2^Depth leaves on every call, kept
// verbatim as the reference build must match byte for byte.
func denseBuild(entries []entry, proofAddress string) ([sha256.Size]byte, []byte, error) {
	leafCount := 1 << Depth
	empty := emptyLeaf()
	level := make([][sha256.Size]byte, leafCount)
	for i := range level {
		level[i] = empty
	}

	indices := make(map[string]int, len(entries))
	for i, e := range entries {
		level[i] = e.leaf
		indices[e.address] = i
	}

	wantProof := strings.TrimSpace(proofAddress)
	proofIndex, proofWanted := indices[wantProof]
	if wantProof != "" && !proofWanted {
		return [sha256.Size]byte{}, nil, nil
	}
	proof := make([]byte, 0, ProofSize)

	for depth := 0; depth < Depth; depth++ {
		if proofWanted {
			proof = append(proof, level[proofIndex^1][:]...)
			proofIndex /= 2
		}

		next := make([][sha256.Size]byte, len(level)/2)
		for i := range next {
			next[i] = node(level[i*2], level[i*2+1])
		}
		level = next
	}

	if proofWanted && len(proof) != ProofSize {
		return [sha256.Size]byte{}, nil, fmt.Errorf("internal proof length %d, want %d", len(proof), ProofSize)
	}
	return level[0], proof, nil
}

// randomAddresses returns n addresses drawn from a generator seeded with
// seed. A 256-bit collision would surface as canonicalEntries' duplicate error.
func randomAddresses(seed uint64, n int) []types.Address {
	rng := rand.New(rand.NewPCG(seed, 0))
	addrs := make([]types.Address, n)
	for i := range addrs {
		for offset := 0; offset < len(addrs[i]); offset += 8 {
			binary.LittleEndian.PutUint64(addrs[i][offset:], rng.Uint64())
		}
	}
	return addrs
}

func recipientsParam(addrs []types.Address) string {
	parts := make([]string, len(addrs))
	for i, addr := range addrs {
		parts[i] = addr.String()
	}
	return strings.Join(parts, ",")
}

func mustCanonicalEntries(t *testing.T, addrs []types.Address) []entry {
	t.Helper()
	entries, err := canonicalEntries(recipientsParam(addrs))
	if err != nil {
		t.Fatalf("canonicalEntries() error = %v", err)
	}
	return entries
}

// checkBuildMatchesDense compares build with denseBuild for one set. A single
// dense build gives the root and the proof of the last leaf, which build must
// match byte for byte: at each level of a non-empty set the only padded slot
// is the sibling of the last occupied node, so that proof carries every padded
// value. The proof of each leaf in leaves must verify against the dense root,
// which holds only for the dense proof unless SHA-256 collides. An absent
// address must get the same nil proof.
func checkBuildMatchesDense(t *testing.T, entries []entry, leaves []int, absent types.Address) {
	t.Helper()
	last := entries[len(entries)-1]
	wantRoot, wantProof, err := denseBuild(entries, last.address)
	if err != nil {
		t.Fatalf("denseBuild() error = %v", err)
	}

	if root, _ := build(entries, ""); root != wantRoot {
		t.Fatalf("build() root = %x; dense root %x", root, wantRoot)
	}
	proofRoot, proof := build(entries, last.address)
	if proofRoot != wantRoot || !bytes.Equal(proof, wantProof) || !Verify(last.pubkey, proof, wantRoot) {
		t.Fatalf("build(last leaf) = %x, %x; dense %x, %x", proofRoot, proof, wantRoot, wantProof)
	}
	for _, index := range leaves {
		member := entries[index].pubkey
		proofRoot, proof := build(entries, member.String())
		if proofRoot != wantRoot || !Verify(member, proof, wantRoot) {
			t.Fatalf("build(leaf %d) = %x, %x; does not verify against dense root %x",
				index, proofRoot, proof, wantRoot)
		}
	}

	gotRoot, gotProof := build(entries, absent.String())
	denseRoot, denseProof, denseErr := denseBuild(entries, absent.String())
	if gotRoot != denseRoot || gotProof != nil || denseProof != nil || denseErr != nil {
		t.Fatalf("build(absent) = %x, %x; dense %x, %x, %v",
			gotRoot, gotProof, denseRoot, denseProof, denseErr)
	}
}

func allLeaves(n int) []int {
	leaves := make([]int, n)
	for i := range leaves {
		leaves[i] = i
	}
	return leaves
}

func TestBuildMatchesDense(t *testing.T) {
	// No set below draws from seed 0.
	absent := randomAddresses(0, 1)[0]

	// Sizes on and around powers of two, where the padding at each level
	// changes, with every leaf: each proof includes its adjacent leaf.
	for _, n := range []int{1, 2, 3, 4, 5, 8, 9, 16, 17, 33} {
		t.Run(fmt.Sprintf("%d entries", n), func(t *testing.T) {
			entries := mustCanonicalEntries(t, randomAddresses(uint64(n), n))
			checkBuildMatchesDense(t, entries, allLeaves(n), absent)
		})
	}

	t.Run("extreme public keys", func(t *testing.T) {
		var lowest, highest types.Address
		for i := range highest {
			highest[i] = 0xff
		}
		addrs := append([]types.Address{highest, lowest}, randomAddresses(100, 3)...)
		entries := mustCanonicalEntries(t, addrs)
		if entries[0].pubkey != lowest || entries[len(entries)-1].pubkey != highest {
			t.Fatal("extreme public keys are not at the first and last leaves")
		}
		checkBuildMatchesDense(t, entries, allLeaves(len(entries)), absent)
	})

	// Large sets, checked at the left edge and the last leaf: one past half
	// full, padded on every level, its widest padded level above the leaves
	// 16,385 nodes; one short of full, padded only by the empty leaf at the
	// tree's right edge; and full, with no padding and its last entry at the
	// right edge.
	for _, n := range []int{MaxItems/2 + 1, MaxItems - 1, MaxItems} {
		t.Run(fmt.Sprintf("%d entries", n), func(t *testing.T) {
			entries := mustCanonicalEntries(t, randomAddresses(uint64(n), n))
			checkBuildMatchesDense(t, entries, []int{0}, absent)
		})
	}
}

// FuzzSparseMatchesDense checks the exported functions against the dense
// reference for a set of count+1 addresses drawn from seed: the root, its hex
// form, the proof for the member at leaf pick, and the refusal of an address
// outside the set. Its seed corpus runs under go test.
func FuzzSparseMatchesDense(f *testing.F) {
	f.Add(uint64(1), uint16(0), uint16(0))
	f.Add(uint64(2), uint16(1), uint16(1))
	f.Add(uint64(3), uint16(2), uint16(2))
	f.Add(uint64(4), uint16(5), uint16(3))
	f.Add(uint64(5), uint16(30), uint16(17))
	f.Add(uint64(6), uint16(63), uint16(63))
	f.Add(uint64(7), uint16(64), uint16(64))
	f.Add(uint64(8), uint16(250), uint16(129))
	f.Add(uint64(9), uint16(1000), uint16(511))
	f.Add(uint64(10), uint16(4095), uint16(4095))
	f.Fuzz(func(t *testing.T, seed uint64, count, pick uint16) {
		n := int(count) + 1
		addrs := randomAddresses(seed, n+1)
		outside := addrs[n]
		recipients := recipientsParam(addrs[:n])

		entries := mustCanonicalEntries(t, addrs[:n])
		member := entries[int(pick)%n].pubkey
		wantRoot, wantProof, err := denseBuild(entries, member.String())
		if err != nil {
			t.Fatalf("denseBuild() error = %v", err)
		}

		root, err := RootFromRecipientsParam(recipients)
		if err != nil || root != wantRoot {
			t.Fatalf("RootFromRecipientsParam() = %x, %v; dense root %x", root, err, wantRoot)
		}
		rootHex, err := RootHexFromRecipientsParam(recipients)
		if err != nil || rootHex != hex.EncodeToString(wantRoot[:]) {
			t.Fatalf("RootHexFromRecipientsParam() = %s, %v; dense root %x", rootHex, err, wantRoot)
		}
		proof, err := ProofForAddressParam(recipients, member)
		if err != nil || !bytes.Equal(proof, wantProof) {
			t.Fatalf("ProofForAddressParam(member) = %x, %v; dense proof %x", proof, err, wantProof)
		}
		if !Verify(member, proof, root) {
			t.Fatal("member proof does not verify")
		}

		proof, err = ProofForAddressParam(recipients, outside)
		wantErr := fmt.Sprintf("address %s is not in allowlist", outside)
		if proof != nil || err == nil || err.Error() != wantErr {
			t.Fatalf("ProofForAddressParam(outside) = %x, %v; want nil, %q", proof, err, wantErr)
		}
	})
}
