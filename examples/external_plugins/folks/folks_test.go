package main

import (
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func bigInt(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad number %q", s)
	}
	return v
}

// The vectors come from the SDK's compoundEveryHour, mulScale (as
// calcDepositInterestIndex uses it), calcDepositReturn and calcWithdrawReturn.
func TestInterestMath(t *testing.T) {
	yields := map[string]string{
		"0":                   "0",
		"1":                   "0",
		"15000000000000000":   "34811136135926160",
		"47123456789012345":   "1101720116115255645",
		"1598000000000000000": "5954598132454469404911894229102553371264466447736557130736780119921206509080563132325",
	}
	for rate, want := range yields {
		if got := depositYield(bigInt(t, rate)); got.String() != want {
			t.Errorf("depositYield(%s) = %s, want %s", rate, got, want)
		}
	}

	indexes := []struct {
		rate, index string
		elapsed     int64
		want        string
	}{
		{"15000000000000000", "116870000000000", 0, "116870000000000"},
		{"1598000000000000000", "596340000000000", 3600, "607218439726027"},
		{"47123456789012345", "100000000000000", 86400, "101291053610657"},
	}
	for _, c := range indexes {
		if got := depositIndexAt(bigInt(t, c.rate), bigInt(t, c.index), c.elapsed); got.String() != c.want {
			t.Errorf("depositIndexAt(%s, %s, %d) = %s, want %s", c.rate, c.index, c.elapsed, got, c.want)
		}
	}

	returns := []struct {
		amount     uint64
		index      string
		minted     uint64
		redeemedAt uint64
	}{
		{1000000, "596341234567890", 167689, 5963412},
		{10000000, "116870123456789", 8556506, 11687012},
	}
	for _, c := range returns {
		index := bigInt(t, c.index)
		if got := fAssetsFor(c.amount, index); got != c.minted {
			t.Errorf("fAssetsFor(%d) = %d, want %d", c.amount, got, c.minted)
		}
		if got := worth(c.amount, index); got != c.redeemedAt {
			t.Errorf("worth(%d) = %d, want %d", c.amount, got, c.redeemedAt)
		}
		// The fAssets needed for an amount redeem for at least that amount,
		// and one fewer would not.
		needed := fAssetsNeeded(c.amount, index).Uint64()
		if worth(needed, index) < c.amount || worth(needed-1, index) >= c.amount {
			t.Errorf("fAssetsNeeded(%d) = %d is not the least that redeems for it", c.amount, needed)
		}
	}
}

func TestReadPoolState(t *testing.T) {
	interest := make([]byte, 8*interestLen)
	binary.BigEndian.PutUint64(interest[8*interestDepositRate:], 47123456789012345)
	binary.BigEndian.PutUint64(interest[8*interestDepositIndex:], 100000000000000)
	binary.BigEndian.PutUint64(interest[8*interestLatestUpdate:], 1_700_000_000)
	state := map[string][]byte{keyInterest: interest, keyConfig: {0x00}}
	s, err := readPoolState(state, 1_700_000_000+86400)
	if err != nil {
		t.Fatal(err)
	}
	if s.depositIndex.String() != "101291053610657" || s.deprecated {
		t.Errorf("index %s deprecated %v", s.depositIndex, s.deprecated)
	}
	// The deprecated flag is the highest bit of the last byte.
	state[keyConfig] = []byte{0x01, 0x80}
	if s, _ := readPoolState(state, 1_700_000_000); !s.deprecated {
		t.Error("0x80 is not read as deprecated")
	}
	state[keyConfig] = []byte{0x7f}
	if s, _ := readPoolState(state, 1_700_000_000); s.deprecated {
		t.Error("0x7f is read as deprecated")
	}
	if _, err := readPoolState(map[string][]byte{keyInterest: interest[:48], keyConfig: {0}}, 0); err == nil {
		t.Error("short interest state accepted")
	}
	if _, err := readPoolState(map[string][]byte{keyInterest: interest}, 0); err == nil {
		t.Error("missing config accepted")
	}
}

// The calls must match what the SDK's AtomicTransactionComposer builds for
// the same pool: testnet USDC, recorded from prepareDepositIntoPool,
// prepareWithdrawFromPool and prepareUpdatePoolInterestIndexes.
func TestPoolCalls(t *testing.T) {
	account, _ := types.DecodeAddress("GD64YIY3TWGDMCNPP553DZPPR6LDUSFQOIJVFDPPXWEG3FVOJCCDBBHU5A")
	var spec poolSpec
	for _, p := range networks["testnet"].pools {
		if p.key == "USDC" {
			spec = p
		}
	}
	pm := networks["testnet"].poolManagerAppID
	sp := types.SuggestedParams{FirstRoundValid: 100, LastRoundValid: 1100, GenesisID: "testnet-v1.0", GenesisHash: make([]byte, 32), MinFee: 1000}

	dep, err := depositTxns(account, spec, pm, 5000000, sp)
	if err != nil {
		t.Fatal(err)
	}
	wd, err := withdrawTxns(account, spec, pm, 123, 4567, sp)
	if err != nil {
		t.Fatal(err)
	}
	upd, err := updateIndexesTxn(account, spec, pm, sp)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		txn    types.Transaction
		args   []string
		assets []uint64
		fee    uint64
	}{
		{"deposit", dep[1], []string{"b9d542fb", "00", "00", "01", "01"}, []uint64{67395862, 147171826}, 3000},
		{"withdraw", wd[1], []string{"eabe829d", "00000000000011d7", "00", "00", "01", "01"}, []uint64{67395862, 147171826}, 4000},
		{"update", upd, []string{"ecd1da38", "01"}, nil, 2000},
	}
	for _, c := range cases {
		call := c.txn.ApplicationCallTxnFields
		var args []string
		for _, a := range call.ApplicationArgs {
			args = append(args, hex.EncodeToString(a))
		}
		var assets []uint64
		for _, a := range call.ForeignAssets {
			assets = append(assets, uint64(a))
		}
		if uint64(call.ApplicationID) != spec.appID || !slices.Equal(args, c.args) || !slices.Equal(assets, c.assets) ||
			len(call.ForeignApps) != 1 || uint64(call.ForeignApps[0]) != pm || len(call.Accounts) != 0 ||
			uint64(c.txn.Fee) != c.fee || c.txn.Sender != account {
			t.Errorf("%s: app %d args %v assets %v apps %v accounts %v fee %d", c.name, call.ApplicationID, args, assets, call.ForeignApps, call.Accounts, c.txn.Fee)
		}
	}
	for i, txn := range []types.Transaction{dep[0], dep[1], wd[0], wd[1], upd} {
		checkNoAuthority(t, i, txn)
	}
	pool := crypto.GetApplicationAddress(spec.appID)
	if dep[0].AssetReceiver != pool || dep[0].AssetAmount != 5000000 || uint64(dep[0].XferAsset) != spec.assetID {
		t.Errorf("deposit transfer = %+v", dep[0].AssetTransferTxnFields)
	}
	if wd[0].AssetReceiver != pool || wd[0].AssetAmount != 123 || uint64(wd[0].XferAsset) != spec.fAssetID {
		t.Errorf("withdraw transfer = %+v", wd[0].AssetTransferTxnFields)
	}
}
