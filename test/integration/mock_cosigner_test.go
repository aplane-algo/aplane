// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	stded25519 "crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// mockCosignerEndpoint behaves like a cosigner node for one cosigner key of
// keyType: it
// advertises the Witness Key ID on /keys (so the client's
// endpoint-advertisement check passes) and produces real cosigner-role
// component signatures on /sign/component using the test-held private key.
// The handler is served behind an in-process SSH node, as a real cosigner is.
func mockCosignerEndpoint(
	t *testing.T,
	keyType string,
	publicKey, privateKey []byte,
	discoveryCalls *atomic.Int32,
) http.Handler {
	t.Helper()
	componentSelector, err := witness.ID(keyType, publicKey)
	if err != nil {
		t.Fatalf("Failed to derive Witness Key ID: %v", err)
	}
	publicKeyHex := hex.EncodeToString(publicKey)

	mux := http.NewServeMux()
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		discoveryCalls.Add(1)
		_ = json.NewEncoder(w).Encode(signerapi.KeysResponse{
			Keys: []signerapi.KeyInfo{{
				Address:      componentSelector,
				PublicKeyHex: publicKeyHex,
				KeyType:      keyType,
				IsWitnessKey: true,
			}},
		})
	})
	mux.HandleFunc("/sign/component", func(w http.ResponseWriter, r *http.Request) {
		var req signerapi.ComponentRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.TargetKind() != signerapi.ComponentTargetKindCosigner || len(req.Targets) == 0 || req.Targets[0].ComponentKey != componentSelector {
			http.Error(w, "wrong Witness Key ID", http.StatusBadRequest)
			return
		}
		group, err := canonical.DecodeGroupHex(req.GroupBytesHex)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := signerapi.ComponentResponse{
			RequestID:  req.RequestID,
			Components: make([]signerapi.Component, 0, len(req.Targets)),
		}
		for _, target := range req.Targets {
			index := target.TargetIndex
			if index < 0 || index >= len(group.Entries) {
				http.Error(w, "target index out of range", http.StatusBadRequest)
				return
			}
			msg := mockCosignerMessage(group, req.Targets, index)
			var signature []byte
			if keyType == witness.Ed25519V1 {
				signature = stded25519.Sign(stded25519.PrivateKey(privateKey), msg[:])
			} else if signature, err = signerops.New().Sign(privateKey, msg[:]); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			resp.Components = append(resp.Components, signerapi.Component{
				TargetIndex:     index,
				Kind:            signerapi.ComponentTargetKindCosigner,
				SignatureScheme: keyType,
				Signature:       hex.EncodeToString(signature),
			})
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

// mockCosignerMessage is the cosigner's message for a target: over the first
// named target from its sender and that sender's later transactions in the
// group, as a cosigner node whose gates judged them all signs.
func mockCosignerMessage(group *canonical.Group, targets []signerapi.ComponentTarget, index int) [32]byte {
	sender := group.Entries[index].Txn.Sender
	first := index
	for _, target := range targets {
		if target.TargetIndex >= 0 && target.TargetIndex < first && group.Entries[target.TargetIndex].Txn.Sender == sender {
			first = target.TargetIndex
		}
	}
	var followerMask uint64
	for i := first + 1; i < len(group.Entries); i++ {
		if group.Entries[i].Txn.Sender == sender {
			followerMask |= 1 << i
		}
	}
	return message.Message(group.Entries[first].TxID, followerMask)
}
