// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/algo/algotest"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
)

// goldenSize is the golden key's program: the plain program is 1,057 bytes,
// and this key's program needs no salt, its address being off-curve as
// compiled.
const goldenSize = 1_057

// goldenAddress is the plain program's address for goldenPublicKey. The
// program is frozen: a different address means every new key's address moved.
const goldenAddress = "M242VTBYUMKDAV5RL4ASYADA5BOD5GKVSCAQRURDSCZG7PNT34Q6PWY7R4"

// goldenPublicKey is the key of SK.seed = 00..1f.
func goldenPublicKey() []byte {
	seed := make([]byte, leansphincs.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk, err := leansphincs.NewSigningKey(seed)
	if err != nil {
		panic(err)
	}
	defer sk.Zero()
	return sk.Public.Bytes()
}

func readGolden(t *testing.T) (teal []byte, bytecode []byte) {
	t.Helper()
	teal, err := os.ReadFile("testdata/golden.teal")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/golden_bytecode.hex")
	if err != nil {
		t.Fatal(err)
	}
	bytecode, err = hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return teal, bytecode
}

// TestGoldenProgram pins the plain program's TEAL and its compiled bytecode for
// a fixed key: the source renders byte for byte, the bytecode embeds the key
// and hashes to the pinned, off-curve address.
func TestGoldenProgram(t *testing.T) {
	wantTEAL, bytecode := readGolden(t)
	pk := goldenPublicKey()
	teal, err := NewProvider().GenerateTEAL(pk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if teal != string(wantTEAL) {
		t.Fatal("the plain program's TEAL differs from testdata/golden.teal")
	}
	for _, part := range [][]byte{pk[:leansphincs.N], pk[leansphincs.N:]} {
		if !bytes.Contains(bytecode, append([]byte{0x80, leansphincs.N}, part...)) {
			t.Fatalf("the bytecode does not push %x", part)
		}
	}
	addr, err := crypto.LogicSigAccount{Lsig: types.LogicSig{Logic: bytecode}}.Address()
	if err != nil {
		t.Fatal(err)
	}
	if addr.String() != goldenAddress {
		t.Fatalf("address = %s, want %s", addr, goldenAddress)
	}
	if lsigsalt.IsOnCurve(addr) {
		t.Fatal("address decodes as an ed25519 point")
	}
	// This key's program took no salt: it ends with the follower's "pushint 1".
	if len(bytecode) != goldenSize || !bytes.Equal(bytecode[len(bytecode)-2:], []byte{0x81, 0x01}) {
		t.Fatalf("the golden program is not the unsalted form (%d bytes)", len(bytecode))
	}
}

// TestProductionDerivationOffline runs the production derivation against a
// stand-in compiler that returns the saved bytecode only if it is sent the
// saved TEAL, so a change to the generated program fails here without a node.
func TestProductionDerivationOffline(t *testing.T) {
	wantTEAL, bytecode := readGolden(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v2/teal/compile" || !bytes.Equal(body, wantTEAL) {
			http.Error(w, "unexpected TEAL source", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"hash":   goldenAddress,
			"result": base64.StdEncoding.EncodeToString(bytecode),
		})
	}))
	defer srv.Close()
	client, err := algod.MakeClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	provider := NewProvider()
	provider.SetAlgodClient(client)
	derived, err := provider.DeriveLsigWithSalt(context.Background(), goldenPublicKey(), nil)
	if err != nil {
		algotest.SkipIfRefused(t, err)
		t.Fatalf("DeriveLsigWithSalt() error = %v", err)
	}
	if derived.Address.String() != goldenAddress || !bytes.Equal(derived.Bytecode, bytecode) {
		t.Fatalf("derived = %d bytes / %s", len(derived.Bytecode), derived.Address)
	}
}

// TestLiveCompilerMatchesGolden asks a live algod to compile the golden TEAL
// (TEAL_COMPILE_ALGOD_URL, ALGOD_URL, or the public node) and requires the
// saved bytecode. It skips when no node is reachable. With
// LEANSPHINCS_GOLDEN_DIR set to this package's directory it rewrites testdata
// from that node instead, after a deliberate change to the program:
//
//	LEANSPHINCS_GOLDEN_DIR=$PWD/lsig/leansphincsbeta/v2 go test ./lsig/leansphincsbeta/v2/ -run TestLiveCompilerMatchesGolden
func TestLiveCompilerMatchesGolden(t *testing.T) {
	client, err := algod.MakeClient(algotest.ResolveTEALCompileAlgodURL(), algotest.ResolveTEALCompileAlgodToken())
	if err != nil {
		t.Skipf("algod client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := client.HealthCheck().Do(ctx); err != nil {
		t.Skipf("algod unreachable: %v", err)
	}
	teal, err := NewProvider().GenerateTEAL(goldenPublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.TealCompile([]byte(teal)).Do(ctx)
	if err != nil {
		algotest.SkipIfRefused(t, err)
		t.Fatalf("TealCompile() error = %v", err)
	}
	got, err := base64.StdEncoding.DecodeString(result.Result)
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("LEANSPHINCS_GOLDEN_DIR"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "testdata", "golden.teal"), []byte(teal), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "testdata", "golden_bytecode.hex"), []byte(hex.EncodeToString(got)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote testdata: %d bytes, address %s", len(got), result.Hash)
		return
	}
	_, want := readGolden(t)
	if !bytes.Equal(got, want) || result.Hash != goldenAddress {
		t.Fatalf("algod compiled %d bytes to %s; the golden is %d bytes at %s", len(got), result.Hash, len(want), goldenAddress)
	}
}
