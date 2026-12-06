package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// chain is what the plugin reads from apshell's algod. It never sends algod's
// URL or token anywhere else.
type chain interface {
	lastRound(ctx context.Context) (uint64, error)
	optedIn(ctx context.Context, account types.Address, asset uint64) (bool, error)
	asset(ctx context.Context, id uint64) (assetInfo, error)
	// confirmedLogs returns the logs of a confirmed transaction, or found false
	// when algod no longer knows it.
	confirmedLogs(ctx context.Context, txid string) (logs [][]byte, round uint64, found bool, err error)
}

type algodChain struct {
	client *algod.Client
}

func newAlgodChain(url, token string) (*algodChain, error) {
	c, err := algod.MakeClient(url, token)
	if err != nil {
		return nil, fmt.Errorf("algod client: %w", err)
	}
	return &algodChain{client: c}, nil
}

func (a *algodChain) lastRound(ctx context.Context) (uint64, error) {
	status, err := a.client.Status().Do(ctx)
	if err != nil {
		return 0, fmt.Errorf("algod status: %w", err)
	}
	return status.LastRound, nil
}

func (a *algodChain) optedIn(ctx context.Context, account types.Address, asset uint64) (bool, error) {
	_, err := a.client.AccountAssetInformation(account.String(), asset).Do(ctx)
	var notFound common.NotFound
	if errors.As(err, &notFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("algod account asset: %w", err)
	}
	return true, nil
}

func (a *algodChain) asset(ctx context.Context, id uint64) (assetInfo, error) {
	asset, err := a.client.GetAssetByID(id).Do(ctx)
	if err != nil {
		return assetInfo{}, fmt.Errorf("algod asset %d: %w", id, err)
	}
	unit := asset.Params.UnitName
	if unit == "" {
		unit = fmt.Sprintf("ASA %d", id)
	}
	return assetInfo{id: id, decimals: asset.Params.Decimals, unit: unit}, nil
}

func (a *algodChain) confirmedLogs(ctx context.Context, txid string) ([][]byte, uint64, bool, error) {
	info, _, err := a.client.PendingTransactionInformation(txid).Do(ctx)
	var notFound common.NotFound
	if errors.As(err, &notFound) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, fmt.Errorf("algod transaction %s: %w", txid, err)
	}
	if info.ConfirmedRound == 0 {
		return nil, 0, false, nil
	}
	return info.Logs, info.ConfirmedRound, true, nil
}
