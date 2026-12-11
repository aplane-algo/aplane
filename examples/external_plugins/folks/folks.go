package main

// Folks Finance's lending pool interface, read from Folks' SDK
// (@folks-finance/algorand-sdk 0.3.0): the pool's global state and its
// interest math (src/lend/deposit.ts, formulae.ts, math-lib.ts), and the
// pool app's ABI methods (src/lend/abi-contracts/pool.json).

import (
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Keys of a pool's global state the plugin reads. "i" packs the interest
// state as uint64s; "co" packs the pool's flags as bits.
const (
	keyInterest = "i"
	keyConfig   = "co"
)

// Positions in the interest state.
const (
	interestDepositRate  = 4 // 16 decimals, a year
	interestDepositIndex = 5 // 14 decimals, at the latest update
	interestLatestUpdate = 6 // unix seconds
	interestLen          = 7
)

const (
	secondsInYear = 365 * 24 * 60 * 60
	hoursInYear   = 365 * 24
)

var (
	one14 = big.NewInt(1e14)
	one16 = big.NewInt(1e16)
)

// The pool app's methods. The deposit takes the transfer into the pool before
// it; the withdrawal takes the fAsset transfer, and the amount of the asset to
// receive, zero for whatever the fAssets are worth. Each refers to the pool
// manager, which the pool calls.
var (
	methodDeposit       = mustMethod("deposit(txn,account,asset,asset,application)uint64")
	methodWithdraw      = mustMethod("withdraw(axfer,uint64,account,asset,asset,application)uint64")
	methodUpdateIndexes = mustMethod("update_pool_interest_indexes(application)void")
)

func mustMethod(signature string) []byte {
	m, err := abi.MethodFromSignature(signature)
	if err != nil {
		panic(err)
	}
	return m.GetSelector()
}

// poolState is what the plugin reads of a pool's global state.
type poolState struct {
	depositRate  *big.Int // 16 decimals
	depositIndex *big.Int // 14 decimals, projected to now
	deprecated   bool
}

// readPoolState decodes a pool's global state. The deposit interest index
// grows linearly between updates; the SDK projects it to the wall clock, as
// does the plugin.
func readPoolState(bytesState map[string][]byte, now int64) (poolState, error) {
	interest := bytesState[keyInterest]
	if len(interest) < 8*interestLen {
		return poolState{}, fmt.Errorf("the pool's interest state is %d bytes", len(interest))
	}
	word := func(i int) uint64 { return binary.BigEndian.Uint64(interest[8*i:]) }
	config := bytesState[keyConfig]
	if len(config) == 0 {
		return poolState{}, fmt.Errorf("the pool has no config state")
	}
	rate := new(big.Int).SetUint64(word(interestDepositRate))
	elapsed := now - int64(word(interestLatestUpdate))
	return poolState{
		depositRate:  rate,
		depositIndex: depositIndexAt(rate, new(big.Int).SetUint64(word(interestDepositIndex)), elapsed),
		// The flags are the last byte's bits, the highest first.
		deprecated: config[len(config)-1]&0x80 != 0,
	}, nil
}

// depositIndexAt is index * (1 + rate * elapsed / year), at 16 decimals.
func depositIndexAt(rate, index *big.Int, elapsed int64) *big.Int {
	growth := new(big.Int).Mul(rate, big.NewInt(elapsed))
	growth.Quo(growth, big.NewInt(secondsInYear))
	growth.Add(growth, one16)
	return mulScale(index, growth, one16)
}

// depositYield is the deposit rate compounded every hour for a year, at 16
// decimals.
func depositYield(rate *big.Int) *big.Int {
	hourly := new(big.Int).Quo(rate, big.NewInt(hoursInYear))
	return new(big.Int).Sub(expBySquaring(hourly.Add(hourly, one16), hoursInYear, one16), one16)
}

// expBySquaring is x to the n, at the scale, truncating as the SDK does.
func expBySquaring(x *big.Int, n int64, scale *big.Int) *big.Int {
	if n == 0 {
		return new(big.Int).Set(scale)
	}
	x = new(big.Int).Set(x)
	y := new(big.Int).Set(scale)
	for n > 1 {
		if n%2 == 1 {
			y = mulScale(x, y, scale)
			n = (n - 1) / 2
		} else {
			n /= 2
		}
		x = mulScale(x, x, scale)
	}
	return mulScale(x, y, scale)
}

func mulScale(a, b, scale *big.Int) *big.Int {
	r := new(big.Int).Mul(a, b)
	return r.Quo(r, scale)
}

// fAssetsFor is the fAssets a deposit mints at the index.
func fAssetsFor(amount uint64, index *big.Int) uint64 {
	r := new(big.Int).Mul(new(big.Int).SetUint64(amount), one14)
	return r.Quo(r, index).Uint64()
}

// worth is what fAssets redeem for at the index.
func worth(fAssets uint64, index *big.Int) uint64 {
	return mulScale(new(big.Int).SetUint64(fAssets), index, one14).Uint64()
}

// fAssetsNeeded is the fAssets that redeem for an amount at the index,
// rounded up.
func fAssetsNeeded(amount uint64, index *big.Int) *big.Int {
	r := new(big.Int).Mul(new(big.Int).SetUint64(amount), one14)
	r.Add(r, index).Sub(r, big.NewInt(1))
	return r.Quo(r, index)
}

// The ABI encodes each reference argument as an index into the call's
// references: the account 0 is the sender, assets count from 0 in the asset
// list, and apps count from 1 in the app list, 0 being the app called. The
// receiver is always the sender, and every call lists its assets and the pool
// manager in the same places.
const (
	refSender      = 0
	refAsset       = 0
	refFAsset      = 1
	refPoolManager = 1
)

// updateIndexesTxn brings the pool's interest indexes up to date. It goes
// ahead of each deposit and withdrawal: their call runs past one app call's
// opcode budget, and this call adds a second call's. It pays for the pool's
// inner call to the pool manager.
func updateIndexesTxn(account types.Address, p poolSpec, poolManager uint64, sp types.SuggestedParams) (types.Transaction, error) {
	return poolCall(account, p, poolManager, [][]byte{methodUpdateIndexes, {refPoolManager}}, false, withFee(sp, 2*sp.MinFee))
}

// depositTxns sends the amount to the pool and calls deposit, which mints the
// fAssets to the sender. The call pays for its two inner transactions.
func depositTxns(account types.Address, p poolSpec, poolManager, amount uint64, sp types.SuggestedParams) ([]types.Transaction, error) {
	send, err := transferTxn(account, crypto.GetApplicationAddress(p.appID), p.assetID, amount, withFee(sp, sp.MinFee))
	if err != nil {
		return nil, err
	}
	call, err := poolCall(account, p, poolManager,
		[][]byte{methodDeposit, {refSender}, {refAsset}, {refFAsset}, {refPoolManager}}, true, withFee(sp, 3*sp.MinFee))
	if err != nil {
		return nil, err
	}
	return []types.Transaction{send, call}, nil
}

// withdrawCallFee is the withdraw call's fee: itself and its inner
// transactions.
func withdrawCallFee(received, minFee uint64) uint64 {
	if received == 0 {
		return 3 * minFee
	}
	return 4 * minFee
}

// withdrawTxns sends fAssets to the pool and calls withdraw for the amount to
// receive, zero for what they are worth. For an amount the pool also returns
// the fAssets it does not use, so the call pays for three inner transactions
// rather than two.
func withdrawTxns(account types.Address, p poolSpec, poolManager, fAssets, received uint64, sp types.SuggestedParams) ([]types.Transaction, error) {
	send, err := transferTxn(account, crypto.GetApplicationAddress(p.appID), p.fAssetID, fAssets, withFee(sp, sp.MinFee))
	if err != nil {
		return nil, err
	}
	call, err := poolCall(account, p, poolManager,
		[][]byte{methodWithdraw, binary.BigEndian.AppendUint64(nil, received), {refSender}, {refAsset}, {refFAsset}, {refPoolManager}},
		true, withFee(sp, withdrawCallFee(received, sp.MinFee)))
	if err != nil {
		return nil, err
	}
	return []types.Transaction{send, call}, nil
}

// poolCall calls the pool app. A call that names the pool's assets lists them;
// every call lists the pool manager.
func poolCall(account types.Address, p poolSpec, poolManager uint64, args [][]byte, assets bool, sp types.SuggestedParams) (types.Transaction, error) {
	var foreignAssets []uint64
	if assets {
		foreignAssets = []uint64{p.assetID, p.fAssetID}
	}
	txn, err := transaction.MakeApplicationNoOpTx(p.appID, args, nil, []uint64{poolManager}, foreignAssets,
		sp, account, nil, types.Digest{}, [32]byte{}, types.Address{})
	if err != nil {
		return types.Transaction{}, fmt.Errorf("pool call: %w", err)
	}
	return txn, nil
}

// transferTxn sends ALGO or an ASA; to the sender itself with amount zero, it
// is an opt-in.
func transferTxn(sender, receiver types.Address, asset, amount uint64, sp types.SuggestedParams) (types.Transaction, error) {
	var txn types.Transaction
	var err error
	if asset == 0 {
		txn, err = transaction.MakePaymentTxn(sender.String(), receiver.String(), amount, nil, "", sp)
	} else {
		txn, err = transaction.MakeAssetTransferTxn(sender.String(), receiver.String(), amount, nil, sp, "", asset)
	}
	if err != nil {
		return types.Transaction{}, fmt.Errorf("transfer: %w", err)
	}
	return txn, nil
}

func withFee(sp types.SuggestedParams, fee uint64) types.SuggestedParams {
	sp.FlatFee = true
	sp.Fee = types.MicroAlgos(fee)
	return sp
}
