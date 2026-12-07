// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/protocol"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cache"
	cosignercanonical "github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func presignTestTxn(t *testing.T, sender, note string) types.Transaction {
	t.Helper()
	sp := types.SuggestedParams{
		Fee: 1000, FirstRoundValid: 10, LastRoundValid: 1010,
		GenesisHash: make([]byte, 32), GenesisID: "presign-test", FlatFee: true,
	}
	txn, err := transaction.MakePaymentTxn(sender, sender, 0, []byte(note), "", sp)
	if err != nil {
		t.Fatalf("make txn: %v", err)
	}
	return txn
}

// presignAlgodParams is what a fake algod reports: a supported consensus
// version and the network presignTestTxn builds for.
// presignManagedCaches is what the client knows of a presign-plan group's
// managed account before /plan: it signs for itself, and the signer holds its
// ed25519 key. Its slot then meets the managed-slot preconditions without a
// query.
func presignManagedCaches(managed string) []EngineOption {
	authCache := cache.NewAuthAddressCacheForStore(nil)
	authCache.AuthAddresses[managed] = ""
	signerCache := cache.NewSignerCache()
	signerCache.AddAddress(managed, "native.ed25519", "ed25519")
	return []EngineOption{WithAuthCache(authCache), WithSignerCache(signerCache)}
}

func presignAlgodParams() models.TransactionParametersResponse {
	return models.TransactionParametersResponse{
		ConsensusVersion: string(protocol.ConsensusV42),
		GenesisHash:      make([]byte, 32),
		GenesisId:        "presign-test",
	}
}

// presignPlan builds a planned group from drafts the way the planner does: the
// first slot's fee raised by delta, appended canonical dummies, and the group id
// over the final group. It returns the planned group and its mutation report.
func presignPlan(t *testing.T, drafts []types.Transaction, delta uint64, dummies int) ([]types.Transaction, *signerapi.MutationReport) {
	t.Helper()
	planned := append([]types.Transaction(nil), drafts...)
	planned[0].Fee += types.MicroAlgos(delta)
	if dummies > 0 {
		first := drafts[0]
		extra, err := signing.CreateDummyTransactions(dummies, types.SuggestedParams{
			Fee: first.Fee, FirstRoundValid: first.FirstValid, LastRoundValid: first.LastValid,
			GenesisID: first.GenesisID, GenesisHash: first.GenesisHash[:], FlatFee: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		planned = append(planned, extra...)
	}
	gid, err := crypto.ComputeGroupID(planned)
	if err != nil {
		t.Fatal(err)
	}
	for i := range planned {
		planned[i].Group = gid
	}
	report := &signerapi.MutationReport{
		DummiesAdded: dummies, GroupIDChanged: true, TotalFeesDelta: int(delta),
		OriginalCount: len(drafts), FinalCount: len(planned), ForeignCount: 1,
	}
	if delta > 0 {
		report.FeesModified = []int{0}
	}
	return planned, report
}

// regroupPlan re-stamps the group id over planned after a test edit, so the
// check under test is the edit itself rather than a stale group id.
func regroupPlan(t *testing.T, planned []types.Transaction) {
	t.Helper()
	ungrouped := append([]types.Transaction(nil), planned...)
	for i := range ungrouped {
		ungrouped[i].Group = types.Digest{}
	}
	gid, err := crypto.ComputeGroupID(ungrouped)
	if err != nil {
		t.Fatal(err)
	}
	for i := range planned {
		planned[i].Group = gid
	}
}

func TestValidatePluginPlan(t *testing.T) {
	plugin := crypto.GenerateAccount()
	managed := crypto.GenerateAccount()
	drafts := []types.Transaction{
		presignTestTxn(t, managed.Address.String(), "funder"),
		presignTestTxn(t, plugin.Address.String(), "deposit"),
	}
	refs := map[string]string{plugin.Address.String(): "ref"}

	t.Run("group id, reported fee increase, canonical dummies -> ok", func(t *testing.T) {
		planned, report := presignPlan(t, drafts, 2000, 2)
		if err := validatePluginPlan(drafts, planned, report, refs); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(*types.Transaction)
	}{
		{"sender", func(tx *types.Transaction) { tx.Sender = crypto.GenerateAccount().Address }},
		{"firstValid", func(tx *types.Transaction) { tx.FirstValid++ }},
		{"lastValid", func(tx *types.Transaction) { tx.LastValid++ }},
		{"amount", func(tx *types.Transaction) { tx.Amount++ }},
		{"lease", func(tx *types.Transaction) { tx.Lease = [32]byte{9} }},
		{"genesisHash", func(tx *types.Transaction) { tx.GenesisHash = types.Digest{7} }},
		{"unreported fee", func(tx *types.Transaction) { tx.Fee += 1000 }},
	} {
		t.Run("plugin slot "+tc.name+" changed -> error", func(t *testing.T) {
			planned, report := presignPlan(t, drafts, 0, 0)
			tc.mutate(&planned[1])
			regroupPlan(t, planned)
			err := validatePluginPlan(drafts, planned, report, refs)
			if err == nil || !strings.Contains(err.Error(), "plugin slot at index 1") {
				t.Fatalf("expected plugin slot rejection when %s changed, got %v", tc.name, err)
			}
		})
	}

	reject := func(name, want string, edit func([]types.Transaction, *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport)) {
		t.Run(name, func(t *testing.T) {
			planned, report := presignPlan(t, drafts, 2000, 1)
			planned, report = edit(planned, report)
			err := validatePluginPlan(drafts, planned, report, refs)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want an error containing %q", err, want)
			}
		})
	}
	reject("fee decrease", "did not increase the fee", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		p[0].Fee = drafts[0].Fee - 1
		r.TotalFeesDelta = 0
		regroupPlan(t, p)
		return p, r
	})
	// The plain /sign path's reconciliation, shared here: a reported fee that
	// did not change, a negative total, and rises that wrap around are refused.
	reject("reported fee unchanged", "fee mutation at original index 0 did not increase the fee", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		p[0].Fee = drafts[0].Fee
		r.TotalFeesDelta = 0
		regroupPlan(t, p)
		return p, r
	})
	reject("negative total fee delta", "must not be negative", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		r.TotalFeesDelta = -1
		return p, r
	})
	reject("fee rises that overflow", "overflows uint64", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		// Each rise is 2^63, so the two wrap to zero, which a report of no
		// total delta would match if the sum were not checked.
		p[0].Fee = drafts[0].Fee + 1<<63
		p[1].Fee = drafts[1].Fee + 1<<63
		r.FeesModified = []int{0, 1}
		r.TotalFeesDelta = 0
		regroupPlan(t, p)
		return p, r
	})
	reject("wrong total fee delta", "total_fees_delta", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		r.TotalFeesDelta = 1
		return p, r
	})
	reject("dummies without a report", "without a mutation report", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		return p, nil
	})
	reject("dummy count mismatch", "dummies_added", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		r.DummiesAdded = 2
		return p, r
	})
	reject("non-canonical group id", "canonical group ID", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		for i := range p {
			p[i].Group = types.Digest{1}
		}
		return p, r
	})
	reject("non-canonical dummy", "canonical resource dummy", func(p []types.Transaction, r *signerapi.MutationReport) ([]types.Transaction, *signerapi.MutationReport) {
		p[2].Fee = 1000
		regroupPlan(t, p)
		return p, r
	})

	// The shared group ID rule: originals that all carry a group ID keep it
	// unless a fee raise or appended dummies change the group. A presign draft
	// has its group ID cleared, so this exercises the check, not the flow.
	t.Run("pre-grouped draft regrouped with nothing to change it -> error", func(t *testing.T) {
		grouped := append([]types.Transaction(nil), drafts...)
		regroupPlan(t, grouped)
		planned := append([]types.Transaction(nil), grouped...)
		for i := range planned {
			planned[i].Group = types.Digest{0x32}
		}
		report := &signerapi.MutationReport{GroupIDChanged: true, OriginalCount: 2, FinalCount: 2, ForeignCount: 1}
		err := validatePluginPlan(grouped, planned, report, refs)
		if err == nil || !strings.Contains(err.Error(), "existing group ID") {
			t.Fatalf("got %v, want the existing group ID change refused", err)
		}
	})

	// The signer raises fees only on the slots it signs. A plugin-owned slot
	// goes to /plan as foreign, so a raise on it is refused even when the
	// report lists it, while the same raise on the managed slot passes.
	t.Run("reported fee raise on the managed slot -> ok", func(t *testing.T) {
		planned, report := presignPlan(t, drafts, 2000, 0)
		if err := validatePluginPlan(drafts, planned, report, refs); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	raisePlugin := func(t *testing.T, managedDelta uint64) error {
		t.Helper()
		planned, report := presignPlan(t, drafts, managedDelta, 1)
		planned[1].Fee += 2000
		regroupPlan(t, planned)
		report.FeesModified = append(report.FeesModified, 1)
		report.TotalFeesDelta += 2000
		return validatePluginPlan(drafts, planned, report, refs)
	}
	const pluginRaise = "plan changed the fee of plugin-owned slot at index 1 from 1000 to 3000 microAlgos; " +
		"the signer may raise fees only on the slots it signs"
	t.Run("reported fee raise on the plugin slot -> error", func(t *testing.T) {
		if err := raisePlugin(t, 0); err == nil || err.Error() != pluginRaise {
			t.Fatalf("got %v, want %q", err, pluginRaise)
		}
	})
	t.Run("reported fee raises on both slots -> error naming the plugin slot", func(t *testing.T) {
		if err := raisePlugin(t, 2000); err == nil || err.Error() != pluginRaise {
			t.Fatalf("got %v, want %q", err, pluginRaise)
		}
	})
}

func TestVerifySignedAgainstPlan(t *testing.T) {
	acct := crypto.GenerateAccount()
	canonical := []types.Transaction{
		presignTestTxn(t, acct.Address.String(), "managed"),
		presignTestTxn(t, acct.Address.String(), "plugin"),
	}
	sign := func(txn types.Transaction) []byte {
		_, raw, err := signing.SignTransactionWithKey(acct.PrivateKey, txn)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	pluginSigned := sign(canonical[1])
	passthrough := map[int]string{1: hex.EncodeToString(pluginSigned)}

	if err := verifySignedAgainstPlan(canonical, passthrough, [][]byte{sign(canonical[0]), pluginSigned}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	other := canonical[0]
	other.Amount++
	if err := verifySignedAgainstPlan(canonical, passthrough, [][]byte{sign(other), pluginSigned}); err == nil || !strings.Contains(err.Error(), "different transaction than was planned at index 0") {
		t.Fatalf("substituted managed slot: got %v", err)
	}
	if err := verifySignedAgainstPlan(canonical, passthrough, [][]byte{sign(canonical[0]), sign(canonical[0])}); err == nil || !strings.Contains(err.Error(), "altered the passthrough slot at index 1") {
		t.Fatalf("altered passthrough slot: got %v", err)
	}
	if err := verifySignedAgainstPlan(canonical, passthrough, [][]byte{sign(canonical[0])}); err == nil {
		t.Fatal("short response accepted")
	}
	// A managed slot's bytes are submitted as returned, so they must be the
	// canonical encoding of the transaction that was checked.
	for name, variant := range nonCanonicalSignedTxnVariants(t, sign(canonical[0])) {
		if err := verifySignedAgainstPlan(canonical, passthrough, [][]byte{variant, pluginSigned}); !errors.Is(err, cosignercanonical.ErrNotCanonical) ||
			!strings.HasPrefix(err.Error(), "signed slot at index 0: ") {
			t.Errorf("managed slot with %s: got %v, want refused as not canonical", name, err)
		}
	}
}

func TestAssertPluginSignersMatched(t *testing.T) {
	a := crypto.GenerateAccount()
	b := crypto.GenerateAccount()
	txns := []types.Transaction{
		presignTestTxn(t, a.Address.String(), "a"),
		presignTestTxn(t, b.Address.String(), "b"),
	}

	t.Run("all declared signers match -> ok", func(t *testing.T) {
		refs := map[string]string{a.Address.String(): "ref-a"}
		if err := assertPluginSignersMatched(txns, refs); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("unused declared signer -> error", func(t *testing.T) {
		bogus := crypto.GenerateAccount()
		refs := map[string]string{
			a.Address.String():     "ref-a",
			bogus.Address.String(): "ref-bogus", // matches no txn
		}
		if err := assertPluginSignersMatched(txns, refs); err == nil {
			t.Fatal("expected error when a declared signer matches no transaction")
		}
	})
}

func TestValidatePluginSignedSlot(t *testing.T) {
	acct := crypto.GenerateAccount()
	canonical := presignTestTxn(t, acct.Address.String(), "canonical")
	canonical.Group = types.Digest{4, 2}

	sign := func(txn types.Transaction) string {
		_, raw, err := signing.SignTransactionWithKey(acct.PrivateKey, txn)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}

	t.Run("signs exact canonical -> ok", func(t *testing.T) {
		hexStr, err := validatePluginSignedSlot(canonical, sign(canonical), PluginSlotAuthorization{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if hexStr == "" {
			t.Fatal("expected non-empty signed hex")
		}
	})

	t.Run("signs a different txn -> rejected", func(t *testing.T) {
		other := canonical
		other.Amount++ // substitution
		if _, err := validatePluginSignedSlot(canonical, sign(other), PluginSlotAuthorization{}); err == nil {
			t.Fatal("expected substitution to be rejected")
		}
	})

	t.Run("signed bytes with trailing data are refused before the signer sees them", func(t *testing.T) {
		raw, err := base64.StdEncoding.DecodeString(sign(canonical))
		if err != nil {
			t.Fatal(err)
		}
		padded := base64.StdEncoding.EncodeToString(append(raw, 0xc0))
		if _, err := validatePluginSignedSlot(canonical, padded, PluginSlotAuthorization{}); !errors.Is(err, cosignercanonical.ErrNotCanonical) {
			t.Fatalf("padded signed bytes: %v, want refused as not canonical", err)
		}
	})
	t.Run("bad base64 -> error", func(t *testing.T) {
		if _, err := validatePluginSignedSlot(canonical, "!!!", PluginSlotAuthorization{}); err == nil {
			t.Fatal("expected error for bad base64")
		}
	})

	t.Run("bad msgpack -> error", func(t *testing.T) {
		if _, err := validatePluginSignedSlot(canonical, base64.StdEncoding.EncodeToString([]byte("nope")), PluginSlotAuthorization{}); err == nil {
			t.Fatal("expected error for bad msgpack")
		}
	})

	logicSigned := func(logic []byte, args [][]byte) string {
		return base64.StdEncoding.EncodeToString(msgpack.Encode(types.SignedTxn{
			Txn:  canonical,
			Lsig: types.LogicSig{Logic: logic, Args: args},
		}))
	}
	t.Run("LogicSig authorization matches declaration", func(t *testing.T) {
		resources := &signerapi.LogicSigResourceUsage{ProgramBytes: 3, ArgumentBytes: 2, MaxOpcodeCost: 20_000}
		if _, err := validatePluginSignedSlot(canonical, logicSigned([]byte{1, 2, 3}, [][]byte{{4, 5}}), PluginSlotAuthorization{LsigResources: resources}); err != nil {
			t.Fatalf("validatePluginSignedSlot() error = %v", err)
		}
	})
	t.Run("delegated PQ is counted once and mixed delegation rejects", func(t *testing.T) {
		stxn := types.SignedTxn{Txn: canonical, Lsig: types.LogicSig{
			Logic: []byte{1, 2, 3},
			PQsig: types.PQSig{Scheme: types.PQScheme{'f', '1'}, Signature: []byte{1}},
		}}
		authorization := PluginSlotAuthorization{LsigResources: &signerapi.LogicSigResourceUsage{ProgramBytes: 3, MaxOpcodeCost: 20_000}}
		encoded := base64.StdEncoding.EncodeToString(msgpack.Encode(stxn))
		if _, err := validatePluginSignedSlot(canonical, encoded, authorization); err != nil {
			t.Fatalf("single delegated PQ authorization: %v", err)
		}
		stxn.Lsig.Sig[0] = 1
		encoded = base64.StdEncoding.EncodeToString(msgpack.Encode(stxn))
		if _, err := validatePluginSignedSlot(canonical, encoded, authorization); err == nil || !strings.Contains(err.Error(), "multiple delegated") {
			t.Fatalf("mixed delegated authorization error = %v", err)
		}
	})
	t.Run("undeclared LogicSig authorization rejects", func(t *testing.T) {
		_, err := validatePluginSignedSlot(canonical, logicSigned([]byte{1}, nil), PluginSlotAuthorization{})
		if err == nil || !strings.Contains(err.Error(), "without declaring lsig_resources") {
			t.Fatalf("validatePluginSignedSlot() error = %v, want declaration rejection", err)
		}
	})
	t.Run("LogicSig size mismatch rejects", func(t *testing.T) {
		resources := &signerapi.LogicSigResourceUsage{ProgramBytes: 2, MaxOpcodeCost: 20_000}
		_, err := validatePluginSignedSlot(canonical, logicSigned([]byte{1}, nil), PluginSlotAuthorization{LsigResources: resources})
		if err == nil || !strings.Contains(err.Error(), "program_bytes") {
			t.Fatalf("validatePluginSignedSlot() error = %v, want program mismatch", err)
		}
	})
	t.Run("native-PQ authorization matches declaration", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString(msgpack.Encode(types.SignedTxn{
			Txn: canonical,
			PQsig: types.PQSig{
				Scheme:    types.PQScheme{'f', '1'},
				Signature: []byte{1},
			},
		}))
		if _, err := validatePluginSignedSlot(canonical, encoded, PluginSlotAuthorization{PQScheme: signerapi.PQSchemeFalcon1024}); err != nil {
			t.Fatalf("validatePluginSignedSlot() error = %v", err)
		}
	})
	t.Run("unsigned ordinary authorization rejects", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: canonical}))
		_, err := validatePluginSignedSlot(canonical, encoded, PluginSlotAuthorization{})
		if err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Fatalf("validatePluginSignedSlot() error = %v, want missing-authorization rejection", err)
		}
	})
}

func TestSignAndSubmitWithPluginSignersSimulatesSignedGroupClientSide(t *testing.T) {
	pluginAddress, err := signing.DummyAddress()
	if err != nil {
		t.Fatalf("signing.DummyAddress() error = %v", err)
	}
	managedAccount := crypto.GenerateAccount()
	pluginProgram := append([]byte(nil), signing.EmbeddedDummyTealTok...)
	pluginResources := &signerapi.LogicSigResourceUsage{
		ProgramBytes:  uint64(len(pluginProgram)),
		ArgumentBytes: 0,
		MaxOpcodeCost: 20_000,
	}
	txns := []types.Transaction{
		presignTestTxn(t, pluginAddress.String(), "plugin"),
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
	}

	var planCalls, signCalls, signerSimulateCalls atomic.Int32
	var signedMu sync.Mutex
	var finalSignedHex []string
	signerMux := http.NewServeMux()
	signerMux.HandleFunc("/plan", func(w http.ResponseWriter, r *http.Request) {
		planCalls.Add(1)
		var req signerapi.GroupSignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if got := req.Requests[0].LsigResources; got == nil || *got != *pluginResources {
			http.Error(w, fmt.Sprintf("plugin LogicSig resources = %#v, want %#v", got, pluginResources), http.StatusBadRequest)
			return
		}
		planned := make([]types.Transaction, len(req.Requests))
		for i, item := range req.Requests {
			txn, err := txnutil.DecodePrefixedHex(item.TxnBytesHex)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			planned[i] = txn
		}
		// The signer charges the managed slot for its authorization.
		planned[1].Fee += 2000
		groupID, err := crypto.ComputeGroupID(planned)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for i := range planned {
			planned[i].Group = groupID
		}
		encoded := make([]string, len(planned))
		for i, txn := range planned {
			encoded[i] = txnutil.EncodeWithPrefixHex(txn)
		}
		_ = json.NewEncoder(w).Encode(signerapi.GroupPlanResponse{
			Transactions: encoded,
			Mutations: &signerapi.MutationReport{
				GroupIDChanged: true, OriginalCount: len(planned), FinalCount: len(planned),
				FeesModified: []int{1}, TotalFeesDelta: 2000,
				ForeignCount: 1, Reason: "foreign",
			},
		})
	})
	signerMux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		signCalls.Add(1)
		var req signerapi.GroupSignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		signed := make([]string, len(req.Requests))
		for i, item := range req.Requests {
			if item.SignedTxnHex != "" {
				if i == 0 && (item.LsigResources == nil || *item.LsigResources != *pluginResources) {
					http.Error(w, fmt.Sprintf("final plugin LogicSig resources = %#v, want %#v", item.LsigResources, pluginResources), http.StatusBadRequest)
					return
				}
				signed[i] = item.SignedTxnHex
				continue
			}
			txn, err := txnutil.DecodePrefixedHex(item.TxnBytesHex)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, raw, err := signing.SignTransactionWithKey(managedAccount.PrivateKey, txn)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			signed[i] = hex.EncodeToString(raw)
		}
		signedMu.Lock()
		finalSignedHex = append([]string(nil), signed...)
		signedMu.Unlock()
		_ = json.NewEncoder(w).Encode(signerapi.GroupSignResponse{Signed: signed})
	})
	signerMux.HandleFunc("/simulate", func(w http.ResponseWriter, r *http.Request) {
		signerSimulateCalls.Add(1)
		http.NotFound(w, r)
	})
	signerServer := httptest.NewServer(signerMux)
	defer signerServer.Close()

	var simulateReq models.SimulateRequest
	algodServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/transactions/params" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(presignAlgodParams())
			return
		}
		if r.URL.Path != "/v2/transactions/simulate" {
			t.Fatalf("algod path = %s, want params or simulate", r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read simulate request: %v", err)
		}
		if err := msgpack.Decode(body, &simulateReq); err != nil {
			t.Fatalf("decode simulate request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(models.SimulateResponse{
			LastRound: 11,
			TxnGroups: []models.SimulateTransactionGroupResult{{
				TxnResults: make([]models.SimulateTransactionResult, len(simulateReq.TxnGroups[0].Txns)),
			}},
		})
	}))
	defer algodServer.Close()
	algodClient, err := algod.MakeClient(algodServer.URL, "")
	if err != nil {
		t.Fatalf("MakeClient() error = %v", err)
	}

	engine := NewEngine("test", append(presignManagedCaches(managedAccount.Address.String()), WithAlgodClient(algodClient))...)
	engine.Connection.SignerClient = signerclient.NewSignerClient(signerServer.URL)
	engine.Simulate = true

	var pluginCalls atomic.Int32
	result, err := engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAddress.String(): "plugin-ref"},
		map[string]PluginSlotAuthorization{
			pluginAddress.String(): {LsigResources: pluginResources},
		},
		func(requests []PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			pluginCalls.Add(1)
			out := make([]PluginSlotSigned, len(requests))
			for i, request := range requests {
				rawTxn, err := base64.StdEncoding.DecodeString(request.Encoded)
				if err != nil {
					return nil, err
				}
				var txn types.Transaction
				if err := msgpack.Decode(rawTxn, &txn); err != nil {
					return nil, err
				}
				signed := msgpack.Encode(types.SignedTxn{
					Txn:  txn,
					Lsig: types.LogicSig{Logic: pluginProgram},
				})
				out[i] = PluginSlotSigned{Index: request.Index, Encoded: base64.StdEncoding.EncodeToString(signed)}
			}
			return out, nil
		},
		LsigArgs{},
	)
	if err != nil {
		t.Fatalf("SignAndSubmitWithPluginSigners() error = %v", err)
	}
	if planCalls.Load() != 1 || pluginCalls.Load() != 1 || signCalls.Load() != 1 {
		t.Fatalf("plan/plugin/sign calls = %d/%d/%d, want 1/1/1", planCalls.Load(), pluginCalls.Load(), signCalls.Load())
	}
	if signerSimulateCalls.Load() != 0 {
		t.Fatalf("signer /simulate calls = %d, want 0", signerSimulateCalls.Load())
	}
	if len(result.TxIDs) != 2 || len(simulateReq.TxnGroups) != 1 || len(simulateReq.TxnGroups[0].Txns) != 2 {
		t.Fatalf("result/simulate shape = %d/%#v, want two transactions", len(result.TxIDs), simulateReq.TxnGroups)
	}
	if simulateReq.AllowEmptySignatures || simulateReq.FixSigners {
		t.Fatal("plugin signed simulation enabled empty-signature overrides")
	}
	// The checked fee raise is always shown, as the cosigned path shows it.
	if want := "[PLUGIN] Signer raised fees by 2000 microAlgos for authorization, on transaction(s) [2]\n"; !strings.Contains(result.Output, want) {
		t.Fatalf("output = %q, want the fee raise %q", result.Output, want)
	}
	signedMu.Lock()
	wantSigned := append([]string(nil), finalSignedHex...)
	signedMu.Unlock()
	for i, signedHex := range wantSigned {
		want, err := hex.DecodeString(signedHex)
		if err != nil {
			t.Fatalf("decode signed position %d: %v", i, err)
		}
		if got := msgpack.Encode(simulateReq.TxnGroups[0].Txns[i]); !bytes.Equal(got, want) {
			t.Fatalf("simulated position %d differs from final /sign bytes", i)
		}
	}
}

func TestSignAndSubmitWithPluginSignersRejectsNilAlgodBeforeSigning(t *testing.T) {
	pluginAccount := crypto.GenerateAccount()
	managedAccount := crypto.GenerateAccount()
	txns := []types.Transaction{
		presignTestTxn(t, pluginAccount.Address.String(), "plugin"),
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
	}
	engine := NewEngine("test")
	engine.Simulate = true
	var pluginCalls atomic.Int32
	_, err := engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAccount.Address.String(): "plugin-ref"},
		nil,
		func(requests []PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			pluginCalls.Add(1)
			return nil, nil
		},
		LsigArgs{},
	)
	if !errors.Is(err, ErrNoAlgodClient) {
		t.Fatalf("SignAndSubmitWithPluginSigners(nil algod) error = %v, want ErrNoAlgodClient", err)
	}
	if pluginCalls.Load() != 0 {
		t.Fatalf("plugin signing calls = %d, want 0", pluginCalls.Load())
	}
}

func TestSignAndSubmitWithPluginSignersRejectsUnsupportedConsensusBeforePlanning(t *testing.T) {
	pluginAccount := crypto.GenerateAccount()
	managedAccount := crypto.GenerateAccount()
	txns := []types.Transaction{
		presignTestTxn(t, pluginAccount.Address.String(), "plugin"),
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
	}
	client, server := consensusTestAlgod(t, string(protocol.ConsensusV41), nil)
	defer server.Close()
	engine := NewEngine("test", WithAlgodClient(client))
	var pluginCalls atomic.Int32
	_, err := engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAccount.Address.String(): "plugin-ref"},
		nil,
		func(requests []PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			pluginCalls.Add(1)
			return nil, nil
		},
		LsigArgs{},
	)
	if err == nil || !strings.Contains(err.Error(), "network consensus") {
		t.Fatalf("SignAndSubmitWithPluginSigners() error = %v, want unsupported-consensus rejection", err)
	}
	if pluginCalls.Load() != 0 {
		t.Fatalf("plugin signing calls = %d, want 0", pluginCalls.Load())
	}
}

// A /plan answer is the group the signer froze, so its bytes must be the
// canonical encoding of what they decode to, as the cosigned plan check
// requires. A lenient decode would let the client carry on with a different
// encoding than the signer holds.
func TestSignAndSubmitWithPluginSignersRefusesANonCanonicalPlan(t *testing.T) {
	pluginAddress, err := signing.DummyAddress()
	if err != nil {
		t.Fatalf("signing.DummyAddress() error = %v", err)
	}
	managedAccount := crypto.GenerateAccount()
	resources := &signerapi.LogicSigResourceUsage{
		ProgramBytes:  uint64(len(signing.EmbeddedDummyTealTok)),
		MaxOpcodeCost: 20_000,
	}
	txns := []types.Transaction{
		presignTestTxn(t, pluginAddress.String(), "plugin"),
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
	}

	var signCalls atomic.Int32
	signerMux := http.NewServeMux()
	signerMux.HandleFunc("/plan", func(w http.ResponseWriter, r *http.Request) {
		var req signerapi.GroupSignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		planned := make([]string, len(req.Requests))
		for i, item := range req.Requests {
			planned[i] = item.TxnBytesHex
		}
		// One trailing byte after the second transaction's msgpack value.
		planned[1] += "00"
		_ = json.NewEncoder(w).Encode(signerapi.GroupPlanResponse{
			Transactions: planned,
			Mutations: &signerapi.MutationReport{
				OriginalCount: len(planned), FinalCount: len(planned), ForeignCount: 1, Reason: "foreign",
			},
		})
	})
	signerMux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		signCalls.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	})
	signerServer := httptest.NewServer(signerMux)
	defer signerServer.Close()

	algodServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(presignAlgodParams())
	}))
	defer algodServer.Close()
	algodClient, err := algod.MakeClient(algodServer.URL, "")
	if err != nil {
		t.Fatalf("MakeClient() error = %v", err)
	}
	engine := NewEngine("test", append(presignManagedCaches(managedAccount.Address.String()), WithAlgodClient(algodClient))...)
	engine.Connection.SignerClient = signerclient.NewSignerClient(signerServer.URL)

	var pluginCalls atomic.Int32
	_, err = engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAddress.String(): "plugin-ref"},
		map[string]PluginSlotAuthorization{pluginAddress.String(): {LsigResources: resources}},
		func([]PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			pluginCalls.Add(1)
			return nil, errors.New("must not be reached")
		},
		LsigArgs{},
	)
	if !errors.Is(err, cosignercanonical.ErrNotCanonical) || !strings.Contains(err.Error(), "planned transaction at index 1") {
		t.Fatalf("error = %v, want the plan refused as not canonical at index 1", err)
	}
	if pluginCalls.Load() != 0 || signCalls.Load() != 0 {
		t.Fatalf("plugin signer calls = %d, /sign calls = %d, want none after a refused plan", pluginCalls.Load(), signCalls.Load())
	}
}

// The signer never raises the fee of a slot it does not sign. A plan that
// raises the plugin's slot, with a report that lists the raise, is refused
// before the plugin is asked to sign that fee.
func TestSignAndSubmitWithPluginSignersRefusesAFeeRaiseOnAPluginSlot(t *testing.T) {
	pluginAddress, err := signing.DummyAddress()
	if err != nil {
		t.Fatalf("signing.DummyAddress() error = %v", err)
	}
	managedAccount := crypto.GenerateAccount()
	resources := &signerapi.LogicSigResourceUsage{
		ProgramBytes:  uint64(len(signing.EmbeddedDummyTealTok)),
		MaxOpcodeCost: 20_000,
	}
	txns := []types.Transaction{
		presignTestTxn(t, pluginAddress.String(), "plugin"),
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
	}

	var signCalls atomic.Int32
	signerMux := http.NewServeMux()
	signerMux.HandleFunc("/plan", func(w http.ResponseWriter, r *http.Request) {
		var req signerapi.GroupSignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		drafts := make([]types.Transaction, len(req.Requests))
		for i, item := range req.Requests {
			txn, err := txnutil.DecodePrefixedHex(item.TxnBytesHex)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			drafts[i] = txn
		}
		// presignPlan raises the first slot, which is the plugin's here.
		planned, report := presignPlan(t, drafts, 2000, 0)
		encoded := make([]string, len(planned))
		for i, txn := range planned {
			encoded[i] = txnutil.EncodeWithPrefixHex(txn)
		}
		_ = json.NewEncoder(w).Encode(signerapi.GroupPlanResponse{Transactions: encoded, Mutations: report})
	})
	signerMux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		signCalls.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	})
	signerServer := httptest.NewServer(signerMux)
	defer signerServer.Close()

	algodServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(presignAlgodParams())
	}))
	defer algodServer.Close()
	algodClient, err := algod.MakeClient(algodServer.URL, "")
	if err != nil {
		t.Fatalf("MakeClient() error = %v", err)
	}
	engine := NewEngine("test", append(presignManagedCaches(managedAccount.Address.String()), WithAlgodClient(algodClient))...)
	engine.Connection.SignerClient = signerclient.NewSignerClient(signerServer.URL)

	var pluginCalls atomic.Int32
	result, err := engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAddress.String(): "plugin-ref"},
		map[string]PluginSlotAuthorization{pluginAddress.String(): {LsigResources: resources}},
		func([]PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			pluginCalls.Add(1)
			return nil, errors.New("must not be reached")
		},
		LsigArgs{},
	)
	want := "invalid group plan: plan changed the fee of plugin-owned slot at index 0 from 1000 to 3000 microAlgos; " +
		"the signer may raise fees only on the slots it signs"
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if result != nil {
		t.Fatalf("result = %+v, want none for a refused plan", result)
	}
	if pluginCalls.Load() != 0 || signCalls.Load() != 0 {
		t.Fatalf("plugin signer calls = %d, /sign calls = %d, want none after a refused plan", pluginCalls.Load(), signCalls.Load())
	}
}

// What the accepted plan changed is reported, and the report survives a step
// after the plan that fails: it comes back with the error, as a failed
// submission's output does, rather than being dropped with it.
func TestSignAndSubmitWithPluginSignersKeepsThePlanLinesWhenALaterStepFails(t *testing.T) {
	pluginAddress, err := signing.DummyAddress()
	if err != nil {
		t.Fatalf("signing.DummyAddress() error = %v", err)
	}
	managedAccount := crypto.GenerateAccount()
	resources := &signerapi.LogicSigResourceUsage{
		ProgramBytes:  uint64(len(signing.EmbeddedDummyTealTok)),
		MaxOpcodeCost: 20_000,
	}
	// The managed slot comes first: presignPlan raises the first slot's fee,
	// and the signer raises fees only on the slots it signs.
	txns := []types.Transaction{
		presignTestTxn(t, managedAccount.Address.String(), "managed"),
		presignTestTxn(t, pluginAddress.String(), "plugin"),
	}

	var signCalls atomic.Int32
	signerMux := http.NewServeMux()
	signerMux.HandleFunc("/plan", func(w http.ResponseWriter, r *http.Request) {
		var req signerapi.GroupSignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		drafts := make([]types.Transaction, len(req.Requests))
		for i, item := range req.Requests {
			txn, err := txnutil.DecodePrefixedHex(item.TxnBytesHex)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			drafts[i] = txn
		}
		planned, report := presignPlan(t, drafts, 2000, 1)
		encoded := make([]string, len(planned))
		for i, txn := range planned {
			encoded[i] = txnutil.EncodeWithPrefixHex(txn)
		}
		_ = json.NewEncoder(w).Encode(signerapi.GroupPlanResponse{Transactions: encoded, Mutations: report})
	})
	signerMux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		signCalls.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	})
	signerServer := httptest.NewServer(signerMux)
	defer signerServer.Close()

	algodServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(presignAlgodParams())
	}))
	defer algodServer.Close()
	algodClient, err := algod.MakeClient(algodServer.URL, "")
	if err != nil {
		t.Fatalf("MakeClient() error = %v", err)
	}
	engine := NewEngine("test", append(presignManagedCaches(managedAccount.Address.String()), WithAlgodClient(algodClient))...)
	engine.Connection.SignerClient = signerclient.NewSignerClient(signerServer.URL)

	result, err := engine.SignAndSubmitWithPluginSigners(
		context.Background(),
		txns,
		map[string]string{pluginAddress.String(): "plugin-ref"},
		map[string]PluginSlotAuthorization{pluginAddress.String(): {LsigResources: resources}},
		func([]PluginSlotSignRequest) ([]PluginSlotSigned, error) {
			return nil, errors.New("the plugin's key is unavailable")
		},
		LsigArgs{},
	)
	if err == nil || err.Error() != "plugin signing failed: the plugin's key is unavailable" {
		t.Fatalf("error = %v, want the plugin's failure", err)
	}
	if signCalls.Load() != 0 {
		t.Fatalf("/sign calls = %d, want none after the plugin failed", signCalls.Load())
	}
	want := "[PLUGIN] Signer added 1 dummy transaction(s) for LogicSig arguments/opcode budget\n" +
		"[PLUGIN] Signer raised fees by 2000 microAlgos for authorization, on transaction(s) [1]\n"
	if result == nil || result.Output != want {
		t.Fatalf("result = %+v, want the plan lines %q", result, want)
	}
	var carrier interface{ SubmissionOutput() string }
	if !errors.As(err, &carrier) || carrier.SubmissionOutput() != want {
		t.Fatalf("error %v does not carry the plan lines", err)
	}
}

// A presign-plan group's managed slots meet the preconditions the default
// flow gives every transaction it signs, before /plan: the sender's auth
// address is filled when the cache has none, so a rekeyed sender is planned
// under its authorizer, and a slot this mode cannot sign is refused by its
// position, not later at the signer or algod.
func TestPresignManagedSlotsMeetTheDefaultFlowsPreconditions(t *testing.T) {
	plugin := testAddress(31)
	rekeyed, native := testAddress(32), testAddress(33)
	lsigRekeyed, hashlock := testAddress(34), testAddress(35)
	rotating, cosigned := testAddress(36), testAddress(37)
	rekeyOnly, corridor, unknownFlow := testAddress(38), testAddress(39), testAddress(40)
	keys := []signerapi.KeyInfo{
		{Address: native.String(), KeyType: "native.ed25519"},
		{Address: hashlock.String(), KeyType: "aplane.htlc.v1", IsGenericLsig: true,
			SigningArgs: []signerapi.RuntimeArgInfo{{Name: "preimage", Type: "bytes", Required: true, MaxSize: 64}}},
		{Address: rotating.String(), KeyType: "aplane.rotating-triple-xmss.v1", SigningFlow: signerapi.SigningFlowRotating1},
		{Address: cosigned.String(), KeyType: "test.bounded-cosigner.v1", SigningFlow: signerapi.SigningFlowCosigned2,
			Host: &signerapi.HostInfo{Contract: signerapi.HostContractBounded2, Cosigner: &signerapi.HostCosignerInfo{RequiredOn: []string{signerapi.ComponentPathSpend, signerapi.ComponentPathSpendingRekey}}}},
		{Address: rekeyOnly.String(), KeyType: "aplane.falcon1024.v1", SigningFlow: signerapi.SigningFlowCosigned2,
			Host: &signerapi.HostInfo{Contract: signerapi.HostContractBounded2, Cosigner: &signerapi.HostCosignerInfo{RequiredOn: []string{signerapi.ComponentPathSpendingRekey}}}},
		{Address: corridor.String(), KeyType: "aplane.falcon1024.v1", SigningFlow: signerapi.SigningFlowCosigned2,
			Host: &signerapi.HostInfo{Contract: signerapi.HostContractBounded2, Cosigner: &signerapi.HostCosignerInfo{RequiredOn: []string{signerapi.ComponentPathSpend}}}},
		{Address: unknownFlow.String(), KeyType: "aplane.future.v1", SigningFlow: "future9"},
	}
	authAddrs := map[string]string{rekeyed.String(): native.String(), lsigRekeyed.String(): hashlock.String()}
	refs := map[string]string{plugin.String(): "plugin-ref"}
	notReached := func([]PluginSlotSignRequest) ([]PluginSlotSigned, error) { return nil, errors.New("not reached") }

	t.Run("a rekeyed sender is planned under its authorizer", func(t *testing.T) {
		f := newLsigArgsEngine(t, keys, authAddrs)
		_, err := f.eng.SignAndSubmitWithPluginSigners(context.Background(),
			[]types.Transaction{f.payment(t, plugin), f.payment(t, rekeyed)}, refs, nil, notReached, LsigArgs{})
		if err == nil || !strings.Contains(err.Error(), "group planning failed") {
			t.Fatalf("SignAndSubmitWithPluginSigners() error = %v, want the test signer's /plan refusal", err)
		}
		plans := plansOf(f)
		if len(plans) != 1 || plans[0][1].AuthAddress != native.String() {
			t.Fatalf("/plan requests = %+v, want the managed slot under its authorizer %s", plans, native)
		}
	})
	t.Run("a rekey-only spend is admitted to /plan", func(t *testing.T) {
		f := newLsigArgsEngine(t, keys, authAddrs)
		_, err := f.eng.SignAndSubmitWithPluginSigners(context.Background(),
			[]types.Transaction{f.payment(t, plugin), f.payment(t, rekeyOnly)}, refs, nil, notReached, LsigArgs{})
		if err == nil || !strings.Contains(err.Error(), "group planning failed") {
			t.Fatalf("SignAndSubmitWithPluginSigners(rekey-only spend) error = %v, want /plan reached", err)
		}
		if plans := plansOf(f); len(plans) != 1 || plans[0][1].AuthAddress != rekeyOnly.String() {
			t.Fatalf("/plan requests = %+v, want rekey-only spend admitted", plans)
		}
	})
	t.Run("a Corridor listed rekey is admitted to /plan", func(t *testing.T) {
		f := newLsigArgsEngine(t, keys, authAddrs)
		rekeyTxn := f.payment(t, corridor)
		rekeyTxn.RekeyTo = native
		_, err := f.eng.SignAndSubmitWithPluginSigners(context.Background(),
			[]types.Transaction{f.payment(t, plugin), rekeyTxn}, refs, nil, notReached, LsigArgs{})
		if err == nil || !strings.Contains(err.Error(), "group planning failed") {
			t.Fatalf("SignAndSubmitWithPluginSigners(Corridor rekey) error = %v, want /plan reached", err)
		}
		if plans := plansOf(f); len(plans) != 1 || plans[0][1].AuthAddress != corridor.String() {
			t.Fatalf("/plan requests = %+v, want Corridor rekey admitted", plans)
		}
	})
	for _, tc := range []struct {
		name  string
		build func(*testing.T, *lsigArgsEngine) types.Transaction
		want  string
	}{
		{"a required LogicSig argument of the authorizer is missing", func(t *testing.T, f *lsigArgsEngine) types.Transaction { return f.payment(t, lsigRekeyed) },
			"transaction 2: invalid LogicSig arguments: missing required argument: preimage"},
		{"a rotating account", func(t *testing.T, f *lsigArgsEngine) types.Transaction { return f.payment(t, rotating) },
			"transaction 2: a rotating account's transaction must be sent alone"},
		{"a spend-cosigned spend", func(t *testing.T, f *lsigArgsEngine) types.Transaction { return f.payment(t, cosigned) },
			`transaction 2: this spend of ` + cosigned.String() + ` needs the "cosigned2" signing flow, which a presign-plan group cannot use`},
		{"a rekey-only rekey", func(t *testing.T, f *lsigArgsEngine) types.Transaction {
			txn := f.payment(t, rekeyOnly)
			txn.RekeyTo = native
			return txn
		}, `transaction 2: this rekey of ` + rekeyOnly.String() + ` needs the "cosigned2" signing flow, which a presign-plan group cannot use`},
		{"an unknown signing flow", func(t *testing.T, f *lsigArgsEngine) types.Transaction { return f.payment(t, unknownFlow) },
			`transaction 2: this spend of ` + unknownFlow.String() + ` needs the "future9" signing flow, which a presign-plan group cannot use`},
	} {
		t.Run(tc.name+" is refused before /plan", func(t *testing.T) {
			f := newLsigArgsEngine(t, keys, authAddrs)
			_, err := f.eng.SignAndSubmitWithPluginSigners(context.Background(),
				[]types.Transaction{f.payment(t, plugin), tc.build(t, f)}, refs, nil, notReached, LsigArgs{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("SignAndSubmitWithPluginSigners() error = %v, want %q", err, tc.want)
			}
			if plans := plansOf(f); len(plans) != 0 {
				t.Fatalf("/plan was called %d time(s), want none", len(plans))
			}
		})
	}
}
