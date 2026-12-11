package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// tealUint is the type algod gives a uint64 entry of app state.
const tealUint = 2

type assetInfo struct {
	id       uint64
	decimals uint64
	unit     string
}

var algoAsset = assetInfo{id: 0, decimals: 6, unit: "ALGO"}

// label names an asset by unit name and ID, or ALGO.
func (a assetInfo) label() string {
	if a.id == 0 {
		return "ALGO"
	}
	return fmt.Sprintf("%s (%d)", a.unit, a.id)
}

func (a assetInfo) format(amount uint64) string {
	return formatUnits(amount, a.decimals) + " " + a.unit
}

// formatID is an amount with the asset's ID, since a unit name is the asset
// creator's choice and need not be unique.
func (a assetInfo) formatID(amount uint64) string {
	if a.id == 0 {
		return a.format(amount)
	}
	return fmt.Sprintf("%s (%d)", a.format(amount), a.id)
}

// chain is what the plugin reads from apshell's algod.
type chain interface {
	params(ctx context.Context) (types.SuggestedParams, error)
	// asset returns found false when no asset has the ID.
	asset(ctx context.Context, id uint64) (info assetInfo, found bool, err error)
	// holding returns optedIn false when the account has not opted into the
	// asset.
	holding(ctx context.Context, account types.Address, asset uint64) (amount uint64, optedIn bool, err error)
	// localUints returns the uint64 entries of an account's local state in an
	// app, or found false when the account has not opted into it.
	localUints(ctx context.Context, account types.Address, app uint64) (state map[string]uint64, found bool, err error)
	approvalProgram(ctx context.Context, app uint64) ([]byte, error)
}

type algodChain struct {
	client *algod.Client
}

func newAlgodChain(url, token string) (chain, error) {
	c, err := algod.MakeClient(url, token)
	if err != nil {
		return nil, fmt.Errorf("algod client: %w", err)
	}
	return &algodChain{client: c}, nil
}

func (a *algodChain) params(ctx context.Context) (types.SuggestedParams, error) {
	sp, err := a.client.SuggestedParams().Do(ctx)
	if err != nil {
		return types.SuggestedParams{}, fmt.Errorf("algod transaction params: %w", err)
	}
	return sp, nil
}

func (a *algodChain) asset(ctx context.Context, id uint64) (assetInfo, bool, error) {
	asset, err := a.client.GetAssetByID(id).Do(ctx)
	if isNotFound(err) {
		return assetInfo{}, false, nil
	}
	if err != nil {
		return assetInfo{}, false, fmt.Errorf("algod asset %d: %w", id, err)
	}
	unit := asset.Params.UnitName
	if unit == "" {
		unit = asset.Params.Name
	}
	if unit == "" {
		unit = fmt.Sprintf("#%d", id)
	}
	return assetInfo{id: id, decimals: asset.Params.Decimals, unit: unit}, true, nil
}

func (a *algodChain) holding(ctx context.Context, account types.Address, asset uint64) (uint64, bool, error) {
	info, err := a.client.AccountAssetInformation(account.String(), asset).Do(ctx)
	if isNotFound(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("algod account asset: %w", err)
	}
	return info.AssetHolding.Amount, true, nil
}

func (a *algodChain) localUints(ctx context.Context, account types.Address, app uint64) (map[string]uint64, bool, error) {
	info, err := a.client.AccountApplicationInformation(account.String(), app).Do(ctx)
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("algod account application: %w", err)
	}
	if info.AppLocalState.Id != app {
		return nil, false, nil
	}
	state := make(map[string]uint64, len(info.AppLocalState.KeyValue))
	for _, kv := range info.AppLocalState.KeyValue {
		if kv.Value.Type != tealUint {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(kv.Key)
		if err != nil {
			return nil, false, fmt.Errorf("algod local state key %q: %w", kv.Key, err)
		}
		state[string(key)] = kv.Value.Uint
	}
	return state, true, nil
}

func (a *algodChain) approvalProgram(ctx context.Context, app uint64) ([]byte, error) {
	info, err := a.client.GetApplicationByID(app).Do(ctx)
	if err != nil {
		return nil, fmt.Errorf("algod application %d: %w", app, err)
	}
	return info.Params.ApprovalProgram, nil
}

func isNotFound(err error) bool {
	var notFound common.NotFound
	return errors.As(err, &notFound)
}
