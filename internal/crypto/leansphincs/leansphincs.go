// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package leansphincs implements leanSPHINCS, the Ethereum Foundation's
// stateless hash-based signature, as the leanVM repository specifies it at
// commit daa95928 (2026-12-02): SLH-DSA's construction (FIPS 205) over
// Ethereum's Keccak-256 with n = 16, WOTS+C as the one-time signature, a FORS of
// k = 24 trees of height a = 10, and a hypertree of three layers of heights 8,
// 8 and 10 from the bottom (h = 26). A public key is 32 bytes and a signature
// 7,740. Keys and signatures are byte-compatible with the EthLib test vectors
// in testdata, which the tests pin.
//
// It is not a standard, and leanVM calls its parameters not the definitive
// set: a change to them is a new key type version, never an edit here. A key
// must not sign more than 2^30 messages.
//
// The secret key is SK.seed, 32 bytes. Two hashes of it under the scheme's tag
// give PK.seed and the 32-byte SK.prf, and every chain start and FORS secret is
// PRF(PK.seed, SK.seed, ADRS). F, H, T_l and PRF are one tweakable hash,
// Trunc_n(Keccak-256(PK.seed || ADRS || M)), with FIPS 205's full 32-byte
// address.
//
// WOTS+C replaces the WOTS+ checksum with a fixed digit sum: the signer
// searches a 32-bit counter until the encoding of what a layer signs has 64
// base-4 digits summing to exactly TargetSum, and the verifier requires that
// sum, so every valid signature walks the same number of chain steps and
// verification performs the same 491 hash calls.
package leansphincs

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"

	"golang.org/x/crypto/sha3"

	"github.com/aplane-algo/aplane/internal/crypto"
)

const (
	// N is the security parameter: the length of every hash value, PK.seed
	// and node.
	N = 16
	// SeedSize is SK.seed, the whole secret key.
	SeedSize = 32
	// PublicKeySize is PK.seed || PK.root.
	PublicKeySize = 2 * N
	// MessageSize is the only message length the scheme signs.
	MessageSize = 32

	// W is the bits of one WOTS+C digit, ChainLen one more than the steps of
	// a chain, V the chains, and TargetSum the sum every encoding has.
	W         = 2
	ChainLen  = 1 << W
	V         = 64
	TargetSum = 128

	// Layers is the hypertree's layer count and H its height.
	Layers = 3
	H      = 26

	// K is the FORS trees and A their height.
	K = 24
	A = 10

	// CounterSize is a layer's big-endian encoding counter.
	CounterSize = 4

	// ForsSignatureSize is K openings, each a secret and its path.
	ForsSignatureSize = K * (1 + A) * N
	// SignatureSize is R || FORS || each layer bottom first, a layer being its
	// counter, V chain values and its path.
	SignatureSize = N + ForsSignatureSize + Layers*(CounterSize+V*N) + H*N

	// mdSize, treeIndexSize and leafIndexSize are the digest's parts (FIPS 205
	// algorithm 19): the FORS message, the tree, and the bottom leaf.
	mdSize        = (K*A + 7) / 8
	treeIndexSize = (H - 8 + 7) / 8
	leafIndexSize = 1
	digestCalls   = 2

	// maxEncodingAttempts is C_max, the counters a signer tries per layer.
	maxEncodingAttempts = 1 << 32

	adrsSize = 32
)

// layerHeights are the hypertree's layers, bottom first.
var layerHeights = [Layers]int{8, 8, 10}

// Address types (FIPS 205 section 4.2), and WOTS+C's encoding.
const (
	addrWotsHash  = 0
	addrWotsPK    = 1
	addrTree      = 2
	addrForsTree  = 3
	addrForsRoots = 4
	addrWotsPRF   = 5
	addrForsPRF   = 6
	addrWotsEnc   = 7
)

// seedTag is hashed before SK.seed, and is the context of the framing
// PRF_msg hashes.
var seedTag = []byte("leanSPHINCS")

var (
	ErrKeySize       = errors.New("leansphincs: wrong key size")
	ErrMessageSize   = errors.New("leansphincs: message is not 32 bytes")
	ErrSignatureSize = errors.New("leansphincs: wrong signature size")
	ErrVerify        = errors.New("leansphincs: signature does not verify")
	ErrNoEncoding    = errors.New("leansphincs: no encoding counter within C_max")
)

// PublicKey is PK.seed || PK.root.
type PublicKey struct {
	Seed [N]byte
	Root [N]byte
}

// Bytes returns PK.seed || PK.root.
func (pk *PublicKey) Bytes() []byte {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, pk.Seed[:]...)
	return append(out, pk.Root[:]...)
}

// ParsePublicKey parses PK.seed || PK.root.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, ErrKeySize
	}
	pk := new(PublicKey)
	copy(pk.Seed[:], b[:N])
	copy(pk.Root[:], b[N:])
	return pk, nil
}

// SigningKey is SK.seed with what key generation derives from it: SK.prf, the
// public key, and the top tree, which every signature opens.
type SigningKey struct {
	skSeed [SeedSize]byte
	skPrf  [32]byte
	Public PublicKey
	top    [][][N]byte
}

// NewSigningKey derives the key of SK.seed: slh_keygen_internal, which builds
// the top tree for PK.root. The caller keeps and zeroes seed.
func NewSigningKey(seed []byte) (*SigningKey, error) {
	if len(seed) != SeedSize {
		return nil, ErrKeySize
	}
	sk := new(SigningKey)
	copy(sk.skSeed[:], seed)
	hs := newHasher()
	defer hs.zero()
	var derived [32]byte
	hs.sum(&derived, seedTag, sk.skSeed[:], []byte{1})
	sk.skPrf = derived
	hs.sum(&derived, seedTag, sk.skSeed[:], []byte{0})
	copy(sk.Public.Seed[:], derived[:N])
	crypto.ZeroBytes(derived[:])
	sk.top = hs.treeLevels(sk, otsKeyOf(Layers-1, 0))
	sk.Public.Root = sk.top[layerHeights[Layers-1]][0]
	return sk, nil
}

// Zero erases SK.seed and SK.prf.
func (sk *SigningKey) Zero() {
	crypto.ZeroBytes(sk.skSeed[:])
	crypto.ZeroBytes(sk.skPrf[:])
}

// address is FIPS 205's 32-byte ADRS: the layer (bytes 0..4), the tree (4..16,
// the low eight bytes used), the type (16..20), then the key pair, the chain or
// tree height, and the hash or tree index.
type address [adrsSize]byte

func newAddress(layer uint32, tree uint64) address {
	var a address
	binary.BigEndian.PutUint32(a[0:4], layer)
	binary.BigEndian.PutUint64(a[8:16], tree)
	return a
}

// withType is setTypeAndClear: type t and the last three words zero.
func (a address) withType(t uint32) address {
	clear(a[20:])
	binary.BigEndian.PutUint32(a[16:20], t)
	return a
}

func (a address) withWord(at int, v uint32) address {
	binary.BigEndian.PutUint32(a[at:at+4], v)
	return a
}

func (a address) withKeyPair(i uint32) address    { return a.withWord(20, i) }
func (a address) withChain(i uint32) address      { return a.withWord(24, i) }
func (a address) withTreeHeight(z uint32) address { return a.withWord(24, z) }
func (a address) withHash(j uint32) address       { return a.withWord(28, j) }
func (a address) withTreeIndex(j uint32) address  { return a.withWord(28, j) }

// otsKey is a one-time key of the hypertree: its layer from the bottom, its
// tree on that layer, and its leaf in that tree.
type otsKey struct {
	layer int
	tree  uint64
	leaf  uint32
}

// otsKeyOf is the key of layer on the way up from bottom leaf idx: the bits
// below the layer dropped, the rest split into a tree and a leaf.
func otsKeyOf(layer int, idx uint64) otsKey {
	e := idx
	for _, h := range layerHeights[:layer] {
		e >>= h
	}
	h := layerHeights[layer]
	return otsKey{layer: layer, tree: e >> h, leaf: uint32(e & (1<<h - 1))}
}

func (k otsKey) treeAddress() address { return newAddress(uint32(k.layer), k.tree) }

func (k otsKey) address(t uint32) address {
	return k.treeAddress().withType(t).withKeyPair(k.leaf)
}

// hasher is one Keccak-256 instance, reset before and after each call so it
// holds no input between them. A value is not safe for concurrent use.
type hasher struct {
	h   hash.Hash
	out [32]byte
}

func newHasher() *hasher { return &hasher{h: sha3.NewLegacyKeccak256()} }

func (hs *hasher) zero() {
	hs.h.Reset()
	crypto.ZeroBytes(hs.out[:])
}

// sum sets out to Keccak-256 of the concatenated parts.
func (hs *hasher) sum(out *[32]byte, parts ...[]byte) {
	hs.h.Reset()
	for _, p := range parts {
		hs.h.Write(p)
	}
	hs.h.Sum(out[:0])
	hs.h.Reset()
}

// th is F, H and T_l: Trunc_n(Keccak-256(PK.seed || ADRS || M)).
func (hs *hasher) th(pkSeed *[N]byte, adrs *address, m ...[]byte) (out [N]byte) {
	hs.h.Reset()
	hs.h.Write(pkSeed[:])
	hs.h.Write(adrs[:])
	for _, p := range m {
		hs.h.Write(p)
	}
	hs.h.Sum(hs.out[:0])
	hs.h.Reset()
	copy(out[:], hs.out[:N])
	return out
}

// thNodes is th over a concatenation of nodes.
func (hs *hasher) thNodes(pkSeed *[N]byte, adrs *address, nodes [][N]byte) [N]byte {
	hs.h.Reset()
	hs.h.Write(pkSeed[:])
	hs.h.Write(adrs[:])
	for i := range nodes {
		hs.h.Write(nodes[i][:])
	}
	hs.h.Sum(hs.out[:0])
	hs.h.Reset()
	var out [N]byte
	copy(out[:], hs.out[:N])
	return out
}

// prf is PRF(PK.seed, SK.seed, ADRS).
func (hs *hasher) prf(sk *SigningKey, adrs *address) [N]byte {
	return hs.th(&sk.Public.Seed, adrs, sk.skSeed[:])
}

// prfMsg is PRF_msg(SK.prf, opt_rand, M') = Trunc_n(Keccak-256(SK.prf ||
// opt_rand || M')), M' = 0x00 || len(tag) || tag || M, pure SLH-DSA's framing
// under the scheme's tag.
func (hs *hasher) prfMsg(skPrf *[32]byte, optRand *[N]byte, msg []byte) (r [N]byte) {
	var full [32]byte
	hs.sum(&full, skPrf[:], optRand[:], []byte{0, byte(len(seedTag))}, seedTag, msg)
	copy(r[:], full[:N])
	crypto.ZeroBytes(full[:])
	return r
}

// hMsg is H_msg(R, PK.seed, PK.root, M) in counter mode: Keccak-256(R ||
// PK.seed || PK.root || M || BE32(i)) for each call i, whole. The message is
// unframed.
func (hs *hasher) hMsg(r *[N]byte, pk *PublicKey, msg []byte) (out [32 * digestCalls]byte) {
	var counter [4]byte
	for i := range digestCalls {
		binary.BigEndian.PutUint32(counter[:], uint32(i))
		var call [32]byte
		hs.sum(&call, r[:], pk.Seed[:], pk.Root[:], msg, counter[:])
		copy(out[32*i:], call[:])
	}
	return out
}

// digestFields reads a digest as the bottom leaf index and the FORS leaves
// (FIPS 205 algorithm 19): K leaves of A bits, most significant first, then the
// tree and the leaf as big-endian integers cut to their bits.
func digestFields(digest *[32 * digestCalls]byte) (idx uint64, leaves [K]uint32) {
	bit := func(p int) uint32 { return uint32(digest[p/8]>>(7-p%8)) & 1 }
	for c := range K {
		for j := range A {
			leaves[c] = leaves[c]<<1 | bit(A*c+j)
		}
	}
	var tree uint64
	for _, b := range digest[mdSize : mdSize+treeIndexSize] {
		tree = tree<<8 | uint64(b)
	}
	tree &= 1<<(H-layerHeights[0]) - 1
	leaf := uint64(digest[mdSize+treeIndexSize]) & (1<<layerHeights[0] - 1)
	return tree<<layerHeights[0] | leaf, leaves
}

// codeword reads an encoding digest as V base-4 digits, most significant
// first, and reports whether they sum to TargetSum.
func codeword(digest *[N]byte) (x [V]byte, ok bool) {
	sum := 0
	for i := range V {
		x[i] = digest[i/4] >> (6 - 2*(i%4)) & (ChainLen - 1)
		sum += int(x[i])
	}
	return x, sum == TargetSum
}

// encoding is Enc(K, M, c): Trunc_n(Keccak-256(PK.seed || ADRS_enc(K) || M ||
// BE32(c))) as a codeword.
func (hs *hasher) encoding(pkSeed *[N]byte, key otsKey, msg *[N]byte, c uint32) ([V]byte, bool) {
	adrs := key.address(addrWotsEnc)
	var counter [CounterSize]byte
	binary.BigEndian.PutUint32(counter[:], c)
	digest := hs.th(pkSeed, &adrs, msg[:], counter[:])
	return codeword(&digest)
}

// chain walks steps steps of chain i from position start; a step's hash
// address is the position it leaves.
func (hs *hasher) chain(pkSeed *[N]byte, key otsKey, i, start, steps int, value [N]byte) [N]byte {
	adrs := key.address(addrWotsHash).withChain(uint32(i))
	for from := start; from < start+steps; from++ {
		step := adrs.withHash(uint32(from))
		value = hs.th(pkSeed, &step, value[:])
	}
	return value
}

// wotsSecrets are the starts of a one-time key's chains.
func (hs *hasher) wotsSecrets(sk *SigningKey, key otsKey) (secrets [V][N]byte) {
	adrs := key.address(addrWotsPRF)
	for i := range V {
		chainAdrs := adrs.withChain(uint32(i))
		secrets[i] = hs.prf(sk, &chainAdrs)
	}
	return secrets
}

// wotsLeafOf is a one-time key's leaf: T_v over its chain ends.
func (hs *hasher) wotsLeafOf(pkSeed *[N]byte, key otsKey, ends *[V][N]byte) [N]byte {
	adrs := key.address(addrWotsPK)
	return hs.thNodes(pkSeed, &adrs, ends[:])
}

// wotsPublicLeaf is wots_pkGen: a one-time key's leaf from the secret key.
func (hs *hasher) wotsPublicLeaf(sk *SigningKey, key otsKey) [N]byte {
	secrets := hs.wotsSecrets(sk, key)
	defer zeroNodes(secrets[:])
	var ends [V][N]byte
	for i := range V {
		ends[i] = hs.chain(&sk.Public.Seed, key, i, 0, ChainLen-1, secrets[i])
	}
	return hs.wotsLeafOf(&sk.Public.Seed, key, &ends)
}

// wotsSign signs msg with a one-time key at the least admissible counter. The
// search is deterministic in its inputs, which keeps a key to one codeword: a
// key only ever signs one value, the FORS key or tree root below it, and a
// resumed or randomized search would reveal two incomparable codewords of it.
func (hs *hasher) wotsSign(sk *SigningKey, key otsKey, msg *[N]byte, out []byte) error {
	var x [V]byte
	c, found := uint64(0), false
	for ; c < maxEncodingAttempts; c++ {
		if x, found = hs.encoding(&sk.Public.Seed, key, msg, uint32(c)); found {
			break
		}
	}
	if !found {
		return ErrNoEncoding
	}
	binary.BigEndian.PutUint32(out[:CounterSize], uint32(c))
	secrets := hs.wotsSecrets(sk, key)
	defer zeroNodes(secrets[:])
	for i := range V {
		value := hs.chain(&sk.Public.Seed, key, i, 0, int(x[i]), secrets[i])
		copy(out[CounterSize+i*N:], value[:])
	}
	return nil
}

// wotsLeaf is the leaf a layer's signature recovers for msg, or false if its
// counter does not encode msg as a codeword.
func (hs *hasher) wotsLeaf(pkSeed *[N]byte, key otsKey, msg *[N]byte, sig []byte) ([N]byte, bool) {
	x, ok := hs.encoding(pkSeed, key, msg, binary.BigEndian.Uint32(sig[:CounterSize]))
	if !ok {
		return [N]byte{}, false
	}
	var ends [V][N]byte
	for i := range V {
		var value [N]byte
		copy(value[:], sig[CounterSize+i*N:])
		ends[i] = hs.chain(pkSeed, key, i, int(x[i]), ChainLen-1-int(x[i]), value)
	}
	return hs.wotsLeafOf(pkSeed, key, &ends), true
}

// treeNode is node j at height z of the tree holding key.
func (hs *hasher) treeNode(pkSeed *[N]byte, key otsKey, z, j uint32, children *[2][N]byte) [N]byte {
	adrs := key.treeAddress().withType(addrTree).withTreeHeight(z).withTreeIndex(j)
	return hs.thNodes(pkSeed, &adrs, children[:])
}

// treeLevels are the levels of the tree holding key, its leaves first and its
// root last.
func (hs *hasher) treeLevels(sk *SigningKey, key otsKey) [][][N]byte {
	height := layerHeights[key.layer]
	leaves := make([][N]byte, 1<<height)
	for l := range leaves {
		leaves[l] = hs.wotsPublicLeaf(sk, otsKey{layer: key.layer, tree: key.tree, leaf: uint32(l)})
	}
	return merkleLevels(leaves, height, func(z, j uint32, children *[2][N]byte) [N]byte {
		return hs.treeNode(&sk.Public.Seed, key, z, j, children)
	})
}

func merkleLevels(leaves [][N]byte, height int, node func(z, j uint32, children *[2][N]byte) [N]byte) [][][N]byte {
	levels := [][][N]byte{leaves}
	for z := 1; z <= height; z++ {
		below := levels[z-1]
		up := make([][N]byte, len(below)/2)
		for j := range up {
			up[j] = node(uint32(z), uint32(j), &[2][N]byte{below[2*j], below[2*j+1]})
		}
		levels = append(levels, up)
	}
	return levels
}

// pathFold is the root that leaf, at index e, and its authentication path
// reach. Path holds the siblings from the leaf up, N bytes each.
func pathFold(leaf [N]byte, e uint32, path []byte, node func(z, j uint32, children *[2][N]byte) [N]byte) [N]byte {
	current := leaf
	for z := 0; z < len(path)/N; z++ {
		var sibling [N]byte
		copy(sibling[:], path[z*N:])
		children := [2][N]byte{current, sibling}
		if e>>z&1 == 1 {
			children = [2][N]byte{sibling, current}
		}
		current = node(uint32(z+1), e>>(z+1), &children)
	}
	return current
}

// forsAddress is FORS instance idx's address of type t: the bottom key's tree,
// and its leaf as the key pair.
func forsAddress(idx uint64, t uint32) address {
	return otsKeyOf(0, idx).address(t)
}

// forsNodeAddress is node j at height z of FORS tree c: its tree index counts
// across the trees.
func forsNodeAddress(idx uint64, c int, z, j uint32) address {
	return forsAddress(idx, addrForsTree).withTreeHeight(z).withTreeIndex(uint32(c)<<(A-z) + j)
}

func (hs *hasher) forsNode(pkSeed *[N]byte, idx uint64, c int, z, j uint32, children *[2][N]byte) [N]byte {
	adrs := forsNodeAddress(idx, c, z, j)
	return hs.thNodes(pkSeed, &adrs, children[:])
}

func (hs *hasher) forsLeaf(pkSeed *[N]byte, idx uint64, c int, s uint32, secret *[N]byte) [N]byte {
	adrs := forsNodeAddress(idx, c, 0, s)
	return hs.th(pkSeed, &adrs, secret[:])
}

// forsKey is T_k over the trees' roots.
func (hs *hasher) forsKey(pkSeed *[N]byte, idx uint64, roots *[K][N]byte) [N]byte {
	adrs := forsAddress(idx, addrForsRoots)
	return hs.thNodes(pkSeed, &adrs, roots[:])
}

// forsSign writes the opening of instance idx at leaves into out and returns
// the FORS key, building each tree once.
func (hs *hasher) forsSign(sk *SigningKey, idx uint64, leaves *[K]uint32, out []byte) [N]byte {
	pkSeed := &sk.Public.Seed
	var roots [K][N]byte
	secrets := make([][N]byte, 1<<A)
	defer zeroNodes(secrets)
	leafHashes := make([][N]byte, 1<<A)
	for c := range K {
		for s := range secrets {
			adrs := forsAddress(idx, addrForsPRF).withTreeIndex(uint32(c)<<A + uint32(s))
			secrets[s] = hs.prf(sk, &adrs)
			leafHashes[s] = hs.forsLeaf(pkSeed, idx, c, uint32(s), &secrets[s])
		}
		levels := merkleLevels(leafHashes, A, func(z, j uint32, children *[2][N]byte) [N]byte {
			return hs.forsNode(pkSeed, idx, c, z, j, children)
		})
		s := leaves[c]
		opening := out[c*(1+A)*N:]
		copy(opening, secrets[s][:])
		for z := range A {
			copy(opening[(1+z)*N:], levels[z][(s>>z)^1][:])
		}
		roots[c] = levels[A][0]
	}
	return hs.forsKey(pkSeed, idx, &roots)
}

// forsRecover is the FORS key an opening reaches at leaves.
func (hs *hasher) forsRecover(pkSeed *[N]byte, idx uint64, leaves *[K]uint32, opening []byte) [N]byte {
	var roots [K][N]byte
	for c := range K {
		tree := opening[c*(1+A)*N : (c+1)*(1+A)*N]
		var secret [N]byte
		copy(secret[:], tree[:N])
		leaf := hs.forsLeaf(pkSeed, idx, c, leaves[c], &secret)
		roots[c] = pathFold(leaf, leaves[c], tree[N:], func(z, j uint32, children *[2][N]byte) [N]byte {
			return hs.forsNode(pkSeed, idx, c, z, j, children)
		})
	}
	return hs.forsKey(pkSeed, idx, &roots)
}

// layerSize is one layer's part of a signature.
func layerSize(layer int) int { return CounterSize + V*N + layerHeights[layer]*N }

// layerOffset is where a layer's part begins in a signature.
func layerOffset(layer int) int {
	at := N + ForsSignatureSize
	for l := range layer {
		at += layerSize(l)
	}
	return at
}

// Sign signs a 32-byte message: slh_sign_internal with opt_rand as the
// additional randomness. The deterministic variant, which the reference
// implementation and the test vectors sign with, passes PK.seed.
func Sign(sk *SigningKey, msg []byte, optRand *[N]byte) ([]byte, error) {
	if len(msg) != MessageSize {
		return nil, ErrMessageSize
	}
	hs := newHasher()
	defer hs.zero()
	sig := make([]byte, SignatureSize)
	r := hs.prfMsg(&sk.skPrf, optRand, msg)
	copy(sig[:N], r[:])
	digest := hs.hMsg(&r, &sk.Public, msg)
	idx, leaves := digestFields(&digest)
	signed := hs.forsSign(sk, idx, &leaves, sig[N:N+ForsSignatureSize])
	for layer := range Layers {
		key := otsKeyOf(layer, idx)
		out := sig[layerOffset(layer) : layerOffset(layer)+layerSize(layer)]
		if err := hs.wotsSign(sk, key, &signed, out); err != nil {
			return nil, err
		}
		levels := sk.top
		if layer < Layers-1 {
			levels = hs.treeLevels(sk, key)
		}
		path := out[CounterSize+V*N:]
		for z := range layerHeights[layer] {
			copy(path[z*N:], levels[z][(key.leaf>>z)^1][:])
		}
		signed = levels[layerHeights[layer]][0]
	}
	return sig, nil
}

// Verify checks a signature of a 32-byte message.
func Verify(pk *PublicKey, msg, sig []byte) error {
	if len(msg) != MessageSize {
		return ErrMessageSize
	}
	if len(sig) != SignatureSize {
		return ErrSignatureSize
	}
	hs := newHasher()
	var r [N]byte
	copy(r[:], sig[:N])
	digest := hs.hMsg(&r, pk, msg)
	idx, leaves := digestFields(&digest)
	signed := hs.forsRecover(&pk.Seed, idx, &leaves, sig[N:N+ForsSignatureSize])
	for layer := range Layers {
		key := otsKeyOf(layer, idx)
		part := sig[layerOffset(layer) : layerOffset(layer)+layerSize(layer)]
		leaf, ok := hs.wotsLeaf(&pk.Seed, key, &signed, part)
		if !ok {
			return ErrVerify
		}
		signed = pathFold(leaf, key.leaf, part[CounterSize+V*N:], func(z, j uint32, children *[2][N]byte) [N]byte {
			return hs.treeNode(&pk.Seed, key, z, j, children)
		})
	}
	if subtle.ConstantTimeCompare(signed[:], pk.Root[:]) != 1 {
		return ErrVerify
	}
	return nil
}

// zeroNodes erases secret values.
func zeroNodes(nodes [][N]byte) {
	for i := range nodes {
		crypto.ZeroBytes(nodes[i][:])
	}
}
