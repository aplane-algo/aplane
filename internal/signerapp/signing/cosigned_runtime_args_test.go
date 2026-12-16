// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024signerops "github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// A cosigned template's runtime arguments are each transaction's own: a
// cosigned account leads its group as a group-signing one does, but unlike one
// it takes LogicSig arguments, required ones on each spend, a follower's
// included.
func TestCosignedTemplateTakesRuntimeArgumentsInAGroup(t *testing.T) {
	groupSnapshot(t)
	spec, err := composeddsa.ParseTemplateSpec([]byte(`
schema_version: 2
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: aplane
family: bounded-cosigner-args-test
version: 1
display_name: Bounded Cosigner Args Test
valid_rekey_target: true
max_opcode_cost: 20000
bounded:
  contract: bounded2
  spend_effects: [pay]
  max_fee: 10000
  rekey: refused
  runtime_args:
    - name: preimage
      type: bytes
      max_size: 64
      required_on: [spend]
  cosigner:
    contract: cosigner2
    required_on: [spend]
teal: |
  arg 1
  len
  assert
`))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := composeddsa.NewProviderFromTemplateSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := falcon1024signerops.New().GenerateKeypair(bytes.Repeat([]byte{0x51}, 64))
	if err != nil {
		t.Fatal(err)
	}
	cosignerPublic, _, err := falcon1024signerops.New().GenerateKeypair(bytes.Repeat([]byte{0x52}, 64))
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerPublic)}
	bytecode := append([]byte{0x0a, 0x81, 0x01, 0x43}, "tpl"...)
	address, err := types.DecodeAddress(logicSigAddressForTest(t, bytecode))
	if err != nil {
		t.Fatal(err)
	}
	host, err := provider.BuildHostMetadata(public, params, bytecode)
	if err != nil {
		t.Fatal(err)
	}
	arguments := map[lsigresource.AuthorizationPath]uint64{
		lsigresource.PathSpend:         uint64(host.ArgumentBytesForPath(hostmeta.PathSpend)),
		lsigresource.PathSpendingRekey: uint64(host.ArgumentBytesForPath(hostmeta.PathSpendingRekey)),
		lsigresource.PathListedRekey:   uint64(host.ArgumentBytesForPath(hostmeta.PathListedRekey)),
	}
	profile, err := lsigresource.Materialize(uint64(len(bytecode)), nil, arguments, lsigresource.HostOpcodeProfile(20000, 20000, 20000))
	if err != nil {
		t.Fatal(err)
	}
	genesis := types.Digest{9}
	resolver, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{base64.StdEncoding.EncodeToString(genesis[:]): "group_auth_test"})
	if err != nil {
		t.Fatal(err)
	}
	key := address.String()
	planner := NewPlanner(stubPlannerDeps{
		keyTypes: map[string]string{key: provider.KeyType()},
		keyMetadata: map[string]PlannerKeyMetadata{key: {
			Category: keys.CategoryDSALsig, BaseKeyType: "aplane.falcon1024.v1", Parameters: params,
			PublicKeyHex: hex.EncodeToString(public), Host: host, LogicSigResources: &profile, ValidRekeyTarget: true,
		}},
	}, PlannerOptions{GenesisHashResolver: resolver})
	spend := func(note byte, args map[string]string) signerapi.SignRequest {
		txn := types.Transaction{Type: types.PaymentTx,
			Header:           types.Header{Sender: address, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: genesis, Note: []byte{note}},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{0x31}, Amount: 1}}
		return signerapi.SignRequest{AuthAddress: key, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn), LsigArgs: args}
	}
	preimage := map[string]string{"preimage": "aabb"}
	for name, requests := range map[string][]signerapi.SignRequest{
		"one spend":  {spend(0, preimage)},
		"two spends": {spend(0, preimage), spend(1, preimage)},
	} {
		if _, err := planner.PlanGroup(signerapi.GroupSignRequest{Requests: requests}); err != nil {
			t.Errorf("%s with its runtime arguments: %s", name, err.Message)
		}
	}
	if _, err := planner.PlanGroup(signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{spend(0, preimage), spend(1, nil)}}); err == nil || !strings.Contains(err.Message, `missing required bounded runtime argument "preimage"`) {
		t.Errorf("a follower without its required argument: error = %v", err)
	}
}
