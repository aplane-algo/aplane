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

// tealBytes is the type algod gives a byte-slice entry of app state.
const tealBytes = 1

type assetInfo struct {
	id       uint64
	decimals uint64
	unit     string
}

var algoAsset = assetInfo{id: 0, decimals: 6, unit: "ALGO"}

func (a assetInfo) format(amount uint64) string {
	return formatUnits(amount, a.decimals) + " " + a.unit
}

// formatID is an amount with the asset's ID. A unit name is the asset
// creator's choice: on mainnet the WBTC and WBTC_NTT pools' assets share one.
func (a assetInfo) formatID(amount uint64) string {
	if a.id == 0 {
		return a.format(amount)
	}
	return fmt.Sprintf("%s (%d)", a.format(amount), a.id)
}

// label is the asset's unit name and ID.
func (a assetInfo) label() string {
	if a.id == 0 {
		return a.unit
	}
	return fmt.Sprintf("%s (%d)", a.unit, a.id)
}

// chain is what the plugin reads from apshell's algod.
type chain interface {
	params(ctx context.Context) (types.SuggestedParams, error)
	asset(ctx context.Context, id uint64) (assetInfo, error)
	// holding returns optedIn false when the account has not opted into the
	// asset.
	holding(ctx context.Context, account types.Address, asset uint64) (amount uint64, optedIn bool, err error)
	// holdings is every ASA balance of the account, by asset ID.
	holdings(ctx context.Context, account types.Address) (map[uint64]uint64, error)
	// globalBytes is the byte-slice entries of an app's global state.
	globalBytes(ctx context.Context, app uint64) (map[string][]byte, error)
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

func (a *algodChain) asset(ctx context.Context, id uint64) (assetInfo, error) {
	if id == 0 {
		return algoAsset, nil
	}
	asset, err := a.client.GetAssetByID(id).Do(ctx)
	if err != nil {
		return assetInfo{}, fmt.Errorf("algod asset %d: %w", id, err)
	}
	unit := asset.Params.UnitName
	if unit == "" {
		unit = asset.Params.Name
	}
	if unit == "" {
		unit = fmt.Sprintf("#%d", id)
	}
	return assetInfo{id: id, decimals: asset.Params.Decimals, unit: unit}, nil
}

func (a *algodChain) holding(ctx context.Context, account types.Address, asset uint64) (uint64, bool, error) {
	info, err := a.client.AccountAssetInformation(account.String(), asset).Do(ctx)
	var notFound common.NotFound
	if errors.As(err, &notFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("algod account asset: %w", err)
	}
	return info.AssetHolding.Amount, true, nil
}

func (a *algodChain) holdings(ctx context.Context, account types.Address) (map[uint64]uint64, error) {
	info, err := a.client.AccountInformation(account.String()).Do(ctx)
	if err != nil {
		return nil, fmt.Errorf("algod account: %w", err)
	}
	held := make(map[uint64]uint64, len(info.Assets))
	for _, h := range info.Assets {
		held[h.AssetId] = h.Amount
	}
	return held, nil
}

func (a *algodChain) globalBytes(ctx context.Context, app uint64) (map[string][]byte, error) {
	info, err := a.client.GetApplicationByID(app).Do(ctx)
	if err != nil {
		return nil, fmt.Errorf("algod application %d: %w", app, err)
	}
	state := make(map[string][]byte, len(info.Params.GlobalState))
	for _, kv := range info.Params.GlobalState {
		if kv.Value.Type != tealBytes {
			continue
		}
		key, kerr := base64.StdEncoding.DecodeString(kv.Key)
		value, verr := base64.StdEncoding.DecodeString(kv.Value.Bytes)
		if kerr != nil || verr != nil {
			return nil, fmt.Errorf("algod application %d: unreadable global state", app)
		}
		state[string(key)] = value
	}
	return state, nil
}
