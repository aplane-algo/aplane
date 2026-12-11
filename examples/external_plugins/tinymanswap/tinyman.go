package main

// Tinyman v2's on-chain interface, read from Tinyman's JS SDK
// (@tinymanorg/tinyman-js-sdk 5.1.5): the pool account (src/contract/v2), the
// pool's state (src/util/pool/v2), and the fixed-input swap and its group
// (src/swap/v2).

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// validatorAppIDs is Tinyman v2's AMM app on each network.
var validatorAppIDs = map[string]uint64{"testnet": 148607000, "mainnet": 1002541853}

// poolProgramTemplate is the LogicSig program of a v2 pool account. Bytes 3 to
// 27 hold the validator app ID and the pair's asset IDs, the larger first, each
// eight bytes big-endian. The program authorizes only the pool's opt-in to the
// validator app, so the pool's address is fixed by the pair.
var poolProgramTemplate, _ = base64.StdEncoding.DecodeString("BoAYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgQBbNQA0ADEYEkQxGYEBEkSBAUM=")

// Keys of a pool's local state in the validator app.
const (
	keyAsset1ID       = "asset_1_id"
	keyAsset2ID       = "asset_2_id"
	keyAsset1Reserves = "asset_1_reserves"
	keyAsset2Reserves = "asset_2_reserves"
	keyTotalFeeShare  = "total_fee_share"
)

// feeShareScale is the denominator of a pool's total fee share: basis points.
const feeShareScale = 10_000

// swapNote marks a swap call the way Tinyman's SDK marks its own, with this
// plugin as the origin.
var swapNote = []byte(`tinyman/v2:j{"origin":"aplane-tinymanswap"}`)

// pool is a v2 pool's state; asset1 is the pair's larger asset ID.
type pool struct {
	address              types.Address
	asset1, asset2       uint64
	reserves1, reserves2 uint64
	totalFeeShare        uint64
}

// poolAddress is the account of the v2 pool for a pair.
func poolAddress(validator, assetA, assetB uint64) types.Address {
	program := append([]byte(nil), poolProgramTemplate...)
	binary.BigEndian.PutUint64(program[3:], validator)
	binary.BigEndian.PutUint64(program[11:], max(assetA, assetB))
	binary.BigEndian.PutUint64(program[19:], min(assetA, assetB))
	return crypto.AddressFromProgram(program)
}

// readPool reads a pool's local state in the validator app and checks it is
// the pool of the pair asked for.
func readPool(address types.Address, assetA, assetB uint64, state map[string]uint64) (pool, error) {
	p := pool{address: address}
	for key, field := range map[string]*uint64{
		keyAsset1ID: &p.asset1, keyAsset2ID: &p.asset2,
		keyAsset1Reserves: &p.reserves1, keyAsset2Reserves: &p.reserves2,
		keyTotalFeeShare: &p.totalFeeShare,
	} {
		v, ok := state[key]
		if !ok && key != keyAsset2ID {
			return pool{}, fmt.Errorf("pool %s has no %s in its state", address, key)
		}
		*field = v
	}
	if p.asset1 != max(assetA, assetB) || p.asset2 != min(assetA, assetB) {
		return pool{}, fmt.Errorf("pool %s holds assets %d and %d, not the pair asked for", address, p.asset1, p.asset2)
	}
	if p.totalFeeShare >= feeShareScale {
		return pool{}, fmt.Errorf("pool %s has a fee share of %d basis points", address, p.totalFeeShare)
	}
	return p, nil
}

// supplies are the pool's reserves of the input and output assets.
func (p pool) supplies(from uint64) (in, out uint64) {
	if from == p.asset1 {
		return p.reserves1, p.reserves2
	}
	return p.reserves2, p.reserves1
}

// quoteFixedInput is the pool's output for a fixed input. The pool takes its
// fee from the input, the input times the fee share rounded down, swaps the
// rest at constant product, and pays one base unit less than that.
func quoteFixedInput(amount, inSupply, outSupply, feeShare uint64) (uint64, error) {
	if inSupply == 0 || outSupply == 0 {
		return 0, errors.New("the pool has no liquidity")
	}
	in := new(big.Int).SetUint64(amount)
	fee := new(big.Int).Mul(in, new(big.Int).SetUint64(feeShare))
	fee.Quo(fee, big.NewInt(feeShareScale))
	if fee.Sign() == 0 {
		return 0, errors.New("the amount is too small to pay the pool's fee; swap a larger amount")
	}
	swapped := in.Sub(in, fee)
	inS, outS := new(big.Int).SetUint64(inSupply), new(big.Int).SetUint64(outSupply)
	k := new(big.Int).Mul(inS, outS)
	out := k.Quo(k, swapped.Add(swapped, inS))
	out.Sub(outS, out).Sub(out, big.NewInt(1))
	if out.Sign() <= 0 {
		return 0, errors.New("the swap would receive nothing; swap a larger amount")
	}
	return out.Uint64(), nil
}

// priceImpact is how far the swap's rate is from the pool's price, as a
// fraction: |(out / amount) / (outSupply / inSupply) - 1|.
func priceImpact(amount, out, inSupply, outSupply uint64) float64 {
	rate := new(big.Rat).SetFrac(
		new(big.Int).Mul(new(big.Int).SetUint64(out), new(big.Int).SetUint64(inSupply)),
		new(big.Int).Mul(new(big.Int).SetUint64(amount), new(big.Int).SetUint64(outSupply)),
	)
	f, _ := rate.Sub(rate, big.NewRat(1, 1)).Abs(rate).Float64()
	return f
}

// directSwapTxns is the v2 fixed-input swap group: the input to the pool, then
// the validator's swap call with the minimum output. The call pays for the
// pool's one inner transfer.
func directSwapTxns(account types.Address, from, amount, minOut, validator uint64, p pool, sp types.SuggestedParams) ([]types.Transaction, error) {
	input, err := transferTxn(account, p.address, from, amount, withFee(sp, sp.MinFee))
	if err != nil {
		return nil, err
	}
	call, err := transaction.MakeApplicationNoOpTx(
		validator,
		[][]byte{[]byte("swap"), []byte("fixed-input"), uint64Bytes(minOut)},
		[]string{p.address.String()},
		nil,
		[]uint64{p.asset1, p.asset2},
		withFee(sp, 2*sp.MinFee),
		account, swapNote, types.Digest{}, [32]byte{}, types.Address{},
	)
	if err != nil {
		return nil, fmt.Errorf("swap call: %w", err)
	}
	return []types.Transaction{input, call}, nil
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

func uint64Bytes(v uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, v)
}
