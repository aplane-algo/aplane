// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/keyadmin"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// networksChain is a node's genesis-hash mapping with no algod behind it.
type networksChain struct {
	resolver apconfig.GenesisHashNetworkResolver
}

func (c networksChain) Networks() apconfig.GenesisHashNetworkResolver { return c.resolver }

func (networksChain) ReadAccounts(context.Context, []byte, []types.Address) (chainread.AccountsView, error) {
	return chainread.AccountsView{}, chainread.ErrUnavailable
}

func TestRotatingKeyGenerationIsOptIn(t *testing.T) {
	for _, keyType := range []string{rotatingkey.RotatingTripleSlhdsaV1, rotatingkey.RotatingTripleWotscV1} {
		t.Run(keyType, func(t *testing.T) { testRotatingKeyGenerationIsOptIn(t, keyType) })
	}
}

func testRotatingKeyGenerationIsOptIn(t *testing.T, keyType string) {
	ir := setupProductRuntime(t, true)
	// A configured custom network, as LocalNet is in a signer's config.
	const localnetGenesis = "mtfrXt6VMnEhUImpbE0uarG19rcO7L4Vx7TIPd8q8Ok="
	resolver, err := apconfig.GenesisHashNetworkResolverOf(map[string]string{localnetGenesis: "localnet", apconfig.AlgorandTestnetGenesisHash: "testnet"})
	if err != nil {
		t.Fatal(err)
	}
	networks := func() apconfig.GenesisHashNetworkResolver { return resolver }
	svc := Service{Deps: Dependencies{
		KeyAdmin: keyadmin.Service{Runtime: ir, Networks: networks},
		Chain:    networksChain{resolver},
	}}
	ctx := context.Background()
	req := signerapi.AdminGenerateRequest{KeyType: keyType, Parameters: map[string]string{"network": "testnet"}}

	// Library key types are hidden and refused until enabled.
	if _, err := svc.AdminGenerate(ctx, ir, auth.SystemProductAdminPrincipalID, req); err == nil {
		t.Fatal("rotating key generated before the key type was enabled")
	}
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType,
		Source:  keytypestate.SourceCompiled,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}

	types, typesErr := svc.KeyTypes(ir)
	if typesErr != nil {
		t.Fatal(typesErr)
	}
	var info *signerapi.KeyTypeInfo
	for i := range types.KeyTypes {
		if types.KeyTypes[i].KeyType == keyType {
			info = &types.KeyTypes[i]
		}
	}
	if info == nil {
		t.Fatal("enabled rotating key type missing from /keytypes")
	}
	if info.SigningFlow != signerapi.SigningFlowRotating1 || len(info.CreationParams) != 1 || info.CreationParams[0].Name != "network" {
		t.Fatalf("key type info = %+v", *info)
	}
	if got := info.CreationParams[0].Options; len(got) != 2 || got[0] != "localnet" || got[1] != "testnet" {
		t.Fatalf("network options = %v, want the configured networks", got)
	}
	if got := info.CreationParams[0].Default; got != "localnet" {
		t.Fatalf("network default = %q, want the only custom network", got)
	}

	for _, params := range []map[string]string{nil, {"network": "nowhere"}, {"network": "testnet", "extra": "1"}} {
		bad := req
		bad.Parameters = params
		if _, err := svc.AdminGenerate(ctx, ir, auth.SystemProductAdminPrincipalID, bad); err == nil {
			t.Fatalf("generation accepted parameters %v", params)
		}
	}

	resp, genErr := svc.Deps.KeyAdmin.GenerateKey(ctx, req.KeyType, req.Parameters, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if genErr != nil {
		t.Fatal(genErr)
	}
	keysResp, keysErr := svc.Keys(ir)
	if keysErr != nil {
		t.Fatal(keysErr)
	}
	var row *signerapi.KeyInfo
	for i := range keysResp.Keys {
		if keysResp.Keys[i].Address == resp.Address {
			row = &keysResp.Keys[i]
		}
	}
	if row == nil || row.SigningFlow != signerapi.SigningFlowRotating1 || row.PublicKeyHex != "" || row.AuthorizationKind != "logic_sig" {
		t.Fatalf("inventory row = %+v", row)
	}

	// A configured network name resolves to its genesis hash.
	local, localErr := svc.Deps.KeyAdmin.GenerateKey(ctx, req.KeyType, map[string]string{"network": "localnet"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if localErr != nil {
		t.Fatalf("generate on configured network localnet: %v", localErr)
	}
	if local.Address == resp.Address {
		t.Fatal("two generations returned the same account")
	}
}

func TestDefaultRotatingNetwork(t *testing.T) {
	tests := []struct {
		networks []string
		want     string
	}{
		{[]string{"betanet", "localnet", "mainnet", "testnet"}, "localnet"},
		{[]string{"betanet", "mainnet", "testnet"}, "testnet"},
		{[]string{"betanet", "devnet", "localnet", "mainnet", "testnet"}, "testnet"},
		{[]string{"mainnet"}, ""},
		{nil, ""},
	}
	for _, tt := range tests {
		if got := defaultRotatingNetwork(tt.networks); got != tt.want {
			t.Errorf("defaultRotatingNetwork(%v) = %q, want %q", tt.networks, got, tt.want)
		}
	}
}
