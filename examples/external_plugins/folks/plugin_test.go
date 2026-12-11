package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const testAccount = "GD64YIY3TWGDMCNPP553DZPPR6LDUSFQOIJVFDPPXWEG3FVOJCCDBBHU5A"

// testIndex is a deposit interest index of 1.2: one fAsset redeems for 1.2
// of the asset.
const testIndex = 120_000_000_000_000

type fakeChain struct {
	assets     map[uint64]assetInfo
	holdingsOf map[uint64]uint64 // asset -> amount; absent means not opted in
	config     byte
}

func (f *fakeChain) params(context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{FirstRoundValid: 100, LastRoundValid: 1100, GenesisID: "testnet-v1.0", GenesisHash: make([]byte, 32), MinFee: 1000}, nil
}

func (f *fakeChain) asset(_ context.Context, id uint64) (assetInfo, error) {
	if id == 0 {
		return algoAsset, nil
	}
	return f.assets[id], nil
}

func (f *fakeChain) holding(_ context.Context, _ types.Address, asset uint64) (uint64, bool, error) {
	amount, ok := f.holdingsOf[asset]
	return amount, ok, nil
}

func (f *fakeChain) holdings(context.Context, types.Address) (map[uint64]uint64, error) {
	return f.holdingsOf, nil
}

// globalBytes gives every pool a 1.5% deposit rate, 1.51% a year compounded
// hourly, and the test index, updated at the plugin's clock so it is not
// projected.
func (f *fakeChain) globalBytes(context.Context, uint64) (map[string][]byte, error) {
	interest := make([]byte, 8*interestLen)
	binary.BigEndian.PutUint64(interest[8*interestDepositRate:], 15_000_000_000_000_000/100)
	binary.BigEndian.PutUint64(interest[8*interestDepositIndex:], testIndex)
	binary.BigEndian.PutUint64(interest[8*interestLatestUpdate:], 1_700_000_000)
	return map[string][]byte{keyInterest: interest, keyConfig: {f.config}}, nil
}

func testPool(key string) poolSpec {
	for _, p := range networks["testnet"].pools {
		if p.key == key {
			return p
		}
	}
	panic(key)
}

func testPlugin(holdings map[uint64]uint64) *plugin {
	usdc := testPool("USDC")
	fc := &fakeChain{
		assets: map[uint64]assetInfo{
			usdc.assetID:                       {id: usdc.assetID, decimals: 6, unit: "USDC"},
			usdc.fAssetID:                      {id: usdc.fAssetID, decimals: 6, unit: "fUSDC"},
			testPool("ALGO").fAssetID:          {id: testPool("ALGO").fAssetID, decimals: 6, unit: "fALGO"},
			testPool("goBTC").fAssetID:         {id: testPool("goBTC").fAssetID, decimals: 8, unit: "fgoBTC"},
			testPool("goBTC").assetID:          {id: testPool("goBTC").assetID, decimals: 8, unit: "goBTC"},
			testPool("ISOLATED_USDC").fAssetID: {id: testPool("ISOLATED_USDC").fAssetID, decimals: 6, unit: "fUSDC"},
		},
		holdingsOf: holdings,
	}
	return &plugin{network: "testnet", chain: fc, now: func() time.Time { return time.Unix(1_700_000_000, 0) }}
}

func run(p *plugin, args string) executeResult {
	return p.execute(context.Background(), executeParams{
		Command: commandName,
		Args:    strings.Fields(args),
		Context: execContext{Network: "testnet", AddressMap: map[string]string{"alice": testAccount}},
	})
}

func decodeGroup(t *testing.T, intents []transactionIntent) []types.Transaction {
	t.Helper()
	txns := make([]types.Transaction, len(intents))
	for i, in := range intents {
		raw, err := base64.StdEncoding.DecodeString(in.Encoded)
		if err != nil || in.Type != "raw" {
			t.Fatalf("intent %d: %v", i, err)
		}
		if err := msgpack.Decode(raw, &txns[i]); err != nil {
			t.Fatalf("intent %d: %v", i, err)
		}
	}
	bare := append([]types.Transaction(nil), txns...)
	for i := range bare {
		bare[i].Group = types.Digest{}
	}
	gid, err := crypto.ComputeGroupID(bare)
	if err != nil {
		t.Fatal(err)
	}
	for i, txn := range txns {
		if txn.Group != gid {
			t.Errorf("txn %d is not in the group", i)
		}
	}
	return txns
}

func TestDepositGroup(t *testing.T) {
	usdc := testPool("USDC")
	res := run(testPlugin(map[uint64]uint64{usdc.assetID: 10_000_000}), "deposit 6 usdc for alice")
	if !res.Success {
		t.Fatal(res.Message)
	}
	txns := decodeGroup(t, res.Transactions)
	if len(txns) != 4 {
		t.Fatalf("%d transactions, want opt-in, update, transfer and deposit", len(txns))
	}
	optIn, update, send, call := txns[0], txns[1], txns[2], txns[3]
	account, _ := types.DecodeAddress(testAccount)
	if optIn.AssetReceiver != account || uint64(optIn.XferAsset) != usdc.fAssetID || optIn.AssetAmount != 0 {
		t.Errorf("opt-in = %+v", optIn.AssetTransferTxnFields)
	}
	if uint64(update.ApplicationID) != usdc.appID || string(update.ApplicationArgs[0]) != string(methodUpdateIndexes) {
		t.Errorf("update = %+v", update.ApplicationCallTxnFields)
	}
	if send.AssetReceiver != crypto.GetApplicationAddress(usdc.appID) || send.AssetAmount != 6_000_000 || uint64(send.XferAsset) != usdc.assetID {
		t.Errorf("transfer = %+v", send.AssetTransferTxnFields)
	}
	if uint64(call.ApplicationID) != usdc.appID || string(call.ApplicationArgs[0]) != string(methodDeposit) {
		t.Errorf("deposit = %+v", call.ApplicationCallTxnFields)
	}
	data := res.Data.(map[string]any)
	// 6 USDC at an index of 1.2 mints 5 fUSDC.
	if data["expectedFAssets"] != "5000000" || data["optIn"] != true {
		t.Errorf("data = %v", data)
	}
	if !strings.Contains(res.Message, "6.000000 USDC (67395862)") {
		t.Errorf("message %q does not show the asset ID", res.Message)
	}
}

func TestWithdrawalAmounts(t *testing.T) {
	pl := pool{asset: assetInfo{id: 1, decimals: 6, unit: "X"}, fAsset: assetInfo{id: 2, decimals: 6, unit: "fX"},
		state: poolState{depositIndex: big.NewInt(testIndex)}}
	cases := []struct {
		amount            string
		balance           uint64
		fAssets, received uint64
		err               string
	}{
		// 12 X needs 10 fX at 1.2; one basis point more is 0.001 fX.
		{"12", 50_000_000, 10_001_000, 12_000_000, ""},
		// The margin stops at the balance.
		{"12", 10_000_500, 10_000_500, 12_000_000, ""},
		{"all", 7, 7, 0, ""},
		{"12.000001", 10_000_000, 0, 0, "needs 10.000001 fX (2)"},
		{"0", 10, 0, 0, "above zero"},
	}
	for _, c := range cases {
		fAssets, received, err := withdrawalAmounts(c.amount, c.amount == "all", c.balance, pl)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s of %d: err = %v, want %q", c.amount, c.balance, err, c.err)
			}
			continue
		}
		if err != nil || fAssets != c.fAssets || received != c.received {
			t.Errorf("%s of %d = %d, %d, %v; want %d, %d", c.amount, c.balance, fAssets, received, err, c.fAssets, c.received)
		}
	}
}

func TestWithdrawGroup(t *testing.T) {
	gobtc := testPool("goBTC")
	res := run(testPlugin(map[uint64]uint64{gobtc.fAssetID: 100_000_000}), "withdraw all gobtc for alice")
	if !res.Success {
		t.Fatal(res.Message)
	}
	txns := decodeGroup(t, res.Transactions)
	if len(txns) != 4 || uint64(txns[0].XferAsset) != gobtc.assetID {
		t.Fatalf("%d transactions, want the goBTC opt-in first", len(txns))
	}
	send, call := txns[2], txns[3]
	if send.AssetAmount != 100_000_000 || uint64(send.XferAsset) != gobtc.fAssetID {
		t.Errorf("transfer = %+v", send.AssetTransferTxnFields)
	}
	if string(call.ApplicationArgs[0]) != string(methodWithdraw) || binary.BigEndian.Uint64(call.ApplicationArgs[1]) != 0 {
		t.Errorf("withdraw call args = %x", call.ApplicationArgs)
	}
	// Withdrawing everything returns no fAssets, so the call pays for two
	// inner transactions, not three.
	if call.Fee != 3000 {
		t.Errorf("withdraw call fee = %d, want 3000", call.Fee)
	}
	for i, txn := range txns {
		checkNoAuthority(t, i, txn)
	}
}

func TestRefusals(t *testing.T) {
	usdc := testPool("USDC")
	deprecated := testPlugin(map[uint64]uint64{usdc.assetID: 10_000_000})
	deprecated.chain.(*fakeChain).config = 0x80
	cases := []struct {
		name string
		p    *plugin
		args string
		want string
	}{
		{"deprecated pool", deprecated, "deposit 1 usdc for alice", "is deprecated"},
		{"short of the asset", testPlugin(map[uint64]uint64{usdc.assetID: 999_999}), "deposit 1 usdc for alice", "0.999999 USDC (67395862), less than the deposit"},
		{"no fAssets", testPlugin(map[uint64]uint64{}), "withdraw all usdc for alice", "holds no fUSDC (147171826)"},
		{"ambiguous asset", testPlugin(nil), "deposit 1 67395862 for alice", "more than one Folks pool (USDC, ISOLATED_USDC)"},
		{"unknown pool", testPlugin(nil), "deposit 1 nosuch for alice", "pools: ALGO, gALGO"},
		{"bad usage", testPlugin(nil), "deposit 1 usdc alice", "usage: folks deposit"},
		{"unknown verb", testPlugin(nil), "lend 1 usdc for alice", "usage: folks deposit"},
	}
	for _, c := range cases {
		if res := run(c.p, c.args); res.Success || !strings.Contains(res.Message, c.want) {
			t.Errorf("%s: %v %q, want %q", c.name, res.Success, res.Message, c.want)
		}
	}
}

func TestResolvePool(t *testing.T) {
	assets := []contextAsset{{AssetID: 67396528, UnitName: "goBTC"}}
	for input, want := range map[string]string{
		"isolated_usdc": "ISOLATED_USDC", "Algo": "ALGO", "gobtc": "goBTC", "67396528": "goBTC", "167184545": "gALGO",
	} {
		if p, err := resolvePool(input, "testnet", assets); err != nil || p.key != want {
			t.Errorf("resolvePool(%q) = %s, %v; want %s", input, p.key, err, want)
		}
	}
	// An ID means itself: an asset whose unit name is the same digits cannot
	// stand in for it.
	lookalike := []contextAsset{{AssetID: 67396528, UnitName: "99999"}}
	if p, err := resolvePool("99999", "testnet", lookalike); err == nil {
		t.Errorf("resolvePool(99999) = %s through an asset name", p.key)
	}
}

func TestBalance(t *testing.T) {
	res := run(testPlugin(map[uint64]uint64{
		testPool("ALGO").fAssetID: 5_000_000, testPool("USDC").fAssetID: 0, 12345: 7,
	}), "balance alice")
	if !res.Success || len(res.Presentation.Sections) != 1 {
		t.Fatalf("%v %q", res.Success, res.Message)
	}
	rows := res.Presentation.Sections[0].Rows
	if len(rows) != 1 || strings.Join(rows[0].Cells, "|") != "ALGO|5.000000 fALGO|6.000000 ALGO|1.51%" {
		t.Errorf("rows = %v", rows)
	}
}

// checkNoAuthority fails when a transaction rekeys, closes out or leases:
// the plugin sets none of these.
func checkNoAuthority(t *testing.T, i int, txn types.Transaction) {
	t.Helper()
	if !txn.RekeyTo.IsZero() || !txn.CloseRemainderTo.IsZero() || !txn.AssetCloseTo.IsZero() || txn.Lease != ([32]byte{}) {
		t.Errorf("txn %d: rekey %s, close %s, asset close %s, lease %x", i, txn.RekeyTo, txn.CloseRemainderTo, txn.AssetCloseTo, txn.Lease)
	}
}
