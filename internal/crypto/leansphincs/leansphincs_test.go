// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package leansphincs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

const ethlibDir = "testdata/ethlib"

// ethlibCase is one EthLib data.yaml: named inputs and an output, each a
// 0x-hex byte string, a boolean, or null for an input the scheme rejects.
type ethlibCase struct {
	name   string
	input  map[string][]byte
	output any
}

func ethlibValue(t *testing.T, name, s string) any {
	t.Helper()
	switch s {
	case "null":
		return nil
	case "true":
		return true
	case "false":
		return false
	}
	quoted, ok := strings.CutPrefix(s, "'0x")
	if !ok || !strings.HasSuffix(quoted, "'") {
		t.Fatalf("%s: unknown value %q", name, s)
	}
	b, err := hex.DecodeString(strings.TrimSuffix(quoted, "'"))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

// ethlibCases reads every case of a handler, refusing any line outside the
// fixed shape "input:", indented "key: value" lines, then "output: value".
func ethlibCases(t *testing.T, handler string) []ethlibCase {
	t.Helper()
	dirs, err := os.ReadDir(filepath.Join(ethlibDir, handler))
	if err != nil {
		t.Fatal(err)
	}
	var cases []ethlibCase
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		name := dir.Name()
		text, err := os.ReadFile(filepath.Join(ethlibDir, handler, name, "data.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		c := ethlibCase{name: name, input: map[string][]byte{}}
		lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
		if len(lines) < 2 || lines[0] != "input:" {
			t.Fatalf("%s: no input", name)
		}
		for i, line := range lines[1:] {
			if field, ok := strings.CutPrefix(line, "  "); ok {
				key, value, ok := strings.Cut(field, ": ")
				b, isBytes := ethlibValue(t, name, value).([]byte)
				if !ok || !isBytes {
					t.Fatalf("%s: bad input line %q", name, line)
				}
				c.input[key] = b
				continue
			}
			value, ok := strings.CutPrefix(line, "output: ")
			if !ok || i != len(lines)-2 {
				t.Fatalf("%s: bad line %q", name, line)
			}
			c.output = ethlibValue(t, name, value)
		}
		cases = append(cases, c)
	}
	if len(cases) == 0 {
		t.Fatalf("no %s cases", handler)
	}
	return cases
}

func bytesOutput(t *testing.T, c ethlibCase) []byte {
	t.Helper()
	b, ok := c.output.([]byte)
	if !ok {
		t.Fatalf("%s: output %v is not bytes", c.name, c.output)
	}
	return b
}

// The vendored vectors are EthLib's bytes: every case file has the hash its
// SHA256SUMS records, and the list names every case file there is.
func TestEthlibVectorsMatchTheirSums(t *testing.T) {
	sums, err := os.ReadFile(filepath.Join(ethlibDir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		want, path, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("bad SHA256SUMS line %q", line)
		}
		data, err := os.ReadFile(filepath.Join(ethlibDir, path))
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != want {
			t.Errorf("%s does not match its recorded sum", path)
		}
		listed[path] = true
	}
	found, err := filepath.Glob(filepath.Join(ethlibDir, "*", "*", "data.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range found {
		if rel, _ := filepath.Rel(ethlibDir, path); !listed[filepath.ToSlash(rel)] {
			t.Errorf("%s is not in SHA256SUMS", rel)
		}
	}
	if len(listed) != len(found) {
		t.Errorf("SHA256SUMS lists %d cases, %d are present", len(listed), len(found))
	}
}

func TestKeyGenMatchesEthlib(t *testing.T) {
	for _, c := range ethlibCases(t, "key_gen") {
		sk, err := NewSigningKey(c.input["seed"])
		if c.output == nil {
			if !errors.Is(err, ErrKeySize) {
				t.Errorf("%s: err = %v, want ErrKeySize", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := sk.Public.Bytes(); !bytes.Equal(got, bytesOutput(t, c)) {
			t.Errorf("%s: public key %x, want %x", c.name, got, bytesOutput(t, c))
		}
	}
}

func TestSignMatchesEthlib(t *testing.T) {
	for _, c := range ethlibCases(t, "sign") {
		sk, err := NewSigningKey(c.input["seed"])
		if err == nil {
			var sig []byte
			sig, err = Sign(sk, c.input["message"], &sk.Public.Seed)
			if err == nil {
				if c.output == nil {
					t.Fatalf("%s: signed an input EthLib rejects", c.name)
				}
				if !bytes.Equal(sig, bytesOutput(t, c)) {
					t.Errorf("%s: signature differs from EthLib's", c.name)
				}
				continue
			}
		}
		if c.output != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !errors.Is(err, ErrKeySize) && !errors.Is(err, ErrMessageSize) {
			t.Errorf("%s: err = %v, want a size error", c.name, err)
		}
	}
}

func TestVerifyMatchesEthlib(t *testing.T) {
	for _, c := range ethlibCases(t, "verify") {
		pk, err := ParsePublicKey(c.input["public_key"])
		if err == nil {
			err = Verify(pk, c.input["message"], c.input["signature"])
		}
		switch want := c.output.(type) {
		case nil:
			if !errors.Is(err, ErrKeySize) && !errors.Is(err, ErrMessageSize) && !errors.Is(err, ErrSignatureSize) {
				t.Errorf("%s: err = %v, want a size error", c.name, err)
			}
		case bool:
			if want && err != nil {
				t.Errorf("%s: %v, want accepted", c.name, err)
			}
			if !want && !errors.Is(err, ErrVerify) {
				t.Errorf("%s: err = %v, want ErrVerify", c.name, err)
			}
		default:
			t.Fatalf("%s: output %v is not a boolean", c.name, want)
		}
	}
}

// A hedged signature, made with fresh opt_rand, verifies like the
// deterministic one and has its own randomizer. Only R depends on opt_rand.
func TestHedgedSignatureVerifies(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, SeedSize)
	sk, err := NewSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte{9}, MessageSize)
	deterministic, err := Sign(sk, msg, &sk.Public.Seed)
	if err != nil {
		t.Fatal(err)
	}
	optRand := [N]byte{1, 2, 3}
	hedged, err := Sign(sk, msg, &optRand)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(hedged[:N], deterministic[:N]) {
		t.Fatal("opt_rand did not change R")
	}
	for _, sig := range [][]byte{deterministic, hedged} {
		if err := Verify(&sk.Public, msg, sig); err != nil {
			t.Fatal(err)
		}
	}
	other := bytes.Clone(msg)
	other[0] ^= 1
	if err := Verify(&sk.Public, other, hedged); !errors.Is(err, ErrVerify) {
		t.Fatalf("another message: err = %v, want ErrVerify", err)
	}
}

// Every value of a signature is bound: a flipped bit in any node, secret,
// chain value or counter is refused.
func TestEveryValueIsBound(t *testing.T) {
	sk, err := NewSigningKey(bytes.Repeat([]byte{3}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte{5}, MessageSize)
	sig, err := Sign(sk, msg, &sk.Public.Seed)
	if err != nil {
		t.Fatal(err)
	}
	var offsets []int
	for at := 0; at < N+ForsSignatureSize; at += N {
		offsets = append(offsets, at)
	}
	for layer := range Layers {
		at := layerOffset(layer)
		for i := range CounterSize {
			offsets = append(offsets, at+i)
		}
		for v := at + CounterSize; v < at+layerSize(layer); v += N {
			offsets = append(offsets, v, v+N-1)
		}
	}
	for _, at := range offsets {
		bad := bytes.Clone(sig)
		bad[at] ^= 1
		if err := Verify(&sk.Public, msg, bad); !errors.Is(err, ErrVerify) {
			t.Fatalf("byte %d flipped: err = %v, want ErrVerify", at, err)
		}
	}
}

func TestParameters(t *testing.T) {
	// Every accepting verification's Keccak-256 calls: two for the digest, a
	// leaf and A nodes per FORS tree, the FORS key, and on each layer one
	// encoding, its chain steps and one leaf, then H path nodes.
	verifyHashCalls := 2 + K*(1+A) + 1 + Layers*(1+V*(ChainLen-1)-TargetSum+1) + H
	if SignatureSize != 7740 || verifyHashCalls != 491 || H != layerHeights[0]+layerHeights[1]+layerHeights[2] ||
		mdSize+treeIndexSize+leafIndexSize != 34 || W*V != 8*N {
		t.Fatalf("signature %d bytes, %d hash calls, h %d, digest %d bytes", SignatureSize, verifyHashCalls, H, mdSize+treeIndexSize+leafIndexSize)
	}
}

// forgeWithSum rewrites a layer of a valid signature at the first counter whose
// encoding's digits sum to sum, with the chain values that digits open: the
// chains still walk to the same ends, so the leaf, the path and the root all
// match, and only the digit-sum check can refuse it. This is what the target
// sum prevents: a sum other than TargetSum lets a forger trade the revealed
// positions for others.
func forgeWithSum(t *testing.T, sk *SigningKey, msg, sig []byte, layer, sum int) []byte {
	t.Helper()
	hs := newHasher()
	var r [N]byte
	copy(r[:], sig[:N])
	digest := hs.hMsg(&r, &sk.Public, msg)
	idx, leaves := digestFields(&digest)
	signed := hs.forsRecover(&sk.Public.Seed, idx, &leaves, sig[N:N+ForsSignatureSize])
	for l := range layer {
		key := otsKeyOf(l, idx)
		part := sig[layerOffset(l):]
		leaf, ok := hs.wotsLeaf(&sk.Public.Seed, key, &signed, part)
		if !ok {
			t.Fatal("the valid signature does not verify")
		}
		signed = pathFold(leaf, key.leaf, part[CounterSize+V*N:layerSize(l)], func(z, j uint32, children *[2][N]byte) [N]byte {
			return hs.treeNode(&sk.Public.Seed, key, z, j, children)
		})
	}
	key := otsKeyOf(layer, idx)
	for c := uint32(0); ; c++ {
		x, _ := hs.encoding(&sk.Public.Seed, key, &signed, c)
		total := 0
		for _, d := range x {
			total += int(d)
		}
		if total != sum {
			continue
		}
		forged := bytes.Clone(sig)
		out := forged[layerOffset(layer):]
		binary.BigEndian.PutUint32(out, c)
		secrets := hs.wotsSecrets(sk, key)
		ends := [V][N]byte{}
		for i := range V {
			value := hs.chain(&sk.Public.Seed, key, i, 0, int(x[i]), secrets[i])
			copy(out[CounterSize+i*N:], value[:])
			ends[i] = hs.chain(&sk.Public.Seed, key, i, int(x[i]), ChainLen-1-int(x[i]), value)
		}
		valid := sig[layerOffset(layer):]
		want, _ := hs.wotsLeaf(&sk.Public.Seed, key, &signed, valid)
		if hs.wotsLeafOf(&sk.Public.Seed, key, &ends) != want {
			t.Fatal("the forged layer does not reach the valid leaf")
		}
		return forged
	}
}

// A layer whose encoding's digits sum to anything but TargetSum is refused, by
// this verifier and by the TEAL core, on every layer, though its chains reach
// the right leaf.
func TestDigitSumIsRequired(t *testing.T) {
	sk, err := NewSigningKey(bytes.Repeat([]byte{21}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte{4}, MessageSize)
	sig, err := Sign(sk, msg, &sk.Public.Seed)
	if err != nil {
		t.Fatal(err)
	}
	teal, err := sigconstruction.LeanSPHINCSKeccakBeta1().VerifyTEAL(sk.Public.Bytes(), "txn TxID", 0)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	accepts := func(sig []byte) bool {
		args, err := sigconstruction.LeanSPHINCSKeccakBeta1().PackSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := prog.Run(avmsim.Txn{"TxID": avmsim.B(msg)}, args, avmsim.Hooks{})
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("the verifier reached something the interpreter cannot run: %v", err)
		}
		return ok
	}
	if !accepts(sig) {
		t.Fatal("the TEAL core refused the valid signature")
	}
	for layer := range Layers {
		for _, sum := range []int{TargetSum - 1, TargetSum + 1} {
			forged := forgeWithSum(t, sk, msg, sig, layer, sum)
			if err := Verify(&sk.Public, msg, forged); !errors.Is(err, ErrVerify) {
				t.Errorf("layer %d, digit sum %d: err = %v, want ErrVerify", layer, sum, err)
			}
			if accepts(forged) {
				t.Errorf("layer %d, digit sum %d: the TEAL core accepted it", layer, sum)
			}
		}
	}
}
