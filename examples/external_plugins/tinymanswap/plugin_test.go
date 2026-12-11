package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

type fakeChain struct {
	assets   map[uint64]assetInfo
	holdings map[uint64]uint64 // asset -> amount; absent means not opted in
	pools    map[types.Address]map[string]uint64
	programs map[uint64][]byte
}

func (f *fakeChain) approvalProgram(_ context.Context, app uint64) ([]byte, error) {
	return f.programs[app], nil
}

func (f *fakeChain) params(context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{FirstRoundValid: 100, LastRoundValid: 1100, GenesisID: "testnet-v1.0", GenesisHash: make([]byte, 32), MinFee: 1000}, nil
}

func (f *fakeChain) asset(_ context.Context, id uint64) (assetInfo, bool, error) {
	a, ok := f.assets[id]
	return a, ok, nil
}

func (f *fakeChain) holding(_ context.Context, _ types.Address, asset uint64) (uint64, bool, error) {
	amount, ok := f.holdings[asset]
	return amount, ok, nil
}

func (f *fakeChain) localUints(_ context.Context, account types.Address, _ uint64) (map[string]uint64, bool, error) {
	s, ok := f.pools[account]
	return s, ok, nil
}

var testUSDC = assetInfo{id: 10458941, decimals: 6, unit: "USDC"}

func testPlugin(holdings map[uint64]uint64) *plugin {
	pool := poolAddress(validatorAppIDs["testnet"], 0, testUSDC.id)
	fc := &fakeChain{
		assets:   map[uint64]assetInfo{testUSDC.id: testUSDC},
		holdings: holdings,
		pools: map[types.Address]map[string]uint64{pool: {
			keyAsset1ID: testUSDC.id, keyAsset1Reserves: 7_570_000_000, keyAsset2Reserves: 1_000_000_000, keyTotalFeeShare: 30,
		}},
	}
	return &plugin{network: "testnet", chain: fc}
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
	return txns
}

func TestDirectSwapGroup(t *testing.T) {
	p := testPlugin(map[uint64]uint64{})
	res := p.execute(context.Background(), executeParams{
		Command: commandName,
		Args:    strings.Fields("1 algo to usdc for alice"),
		Context: execContext{Network: "testnet", Assets: []contextAsset{{AssetID: testUSDC.id, UnitName: "USDC"}}, AddressMap: map[string]string{"alice": testAccount}},
	})
	if !res.Success {
		t.Fatal(res.Message)
	}
	txns := decodeGroup(t, res.Transactions)
	if len(txns) != 3 {
		t.Fatalf("%d transactions, want an opt-in and the swap", len(txns))
	}
	bare := append([]types.Transaction(nil), txns...)
	for i := range bare {
		bare[i].Group = types.Digest{}
	}
	gid, err := crypto.ComputeGroupID(bare)
	if err != nil {
		t.Fatal(err)
	}
	account, _ := types.DecodeAddress(testAccount)
	pool := poolAddress(validatorAppIDs["testnet"], 0, testUSDC.id)
	optIn, input, call := txns[0], txns[1], txns[2]
	for i, txn := range txns {
		if txn.Group != gid || txn.Sender != account {
			t.Errorf("txn %d: group %x sender %s", i, txn.Group, txn.Sender)
		}
		checkNoAuthority(t, i, txn)
	}
	if optIn.Type != types.AssetTransferTx || optIn.AssetReceiver != account || optIn.AssetAmount != 0 || uint64(optIn.XferAsset) != testUSDC.id {
		t.Errorf("opt-in = %+v", optIn.AssetTransferTxnFields)
	}
	if input.Type != types.PaymentTx || input.Receiver != pool || input.Amount != 1_000_000 || input.Fee != 1000 {
		t.Errorf("input = %+v, fee %d", input.PaymentTxnFields, input.Fee)
	}
	// 1 ALGO into 1000 ALGO and 7570 USDC at a 0.3% fee.
	expected, _ := quoteFixedInput(1_000_000, 1_000_000_000, 7_570_000_000, 30)
	minOut := minimumAfterSlippage(expected, 50)
	if uint64(call.ApplicationID) != 148607000 || call.Fee != 2000 || len(call.ApplicationArgs) != 3 ||
		string(call.ApplicationArgs[0]) != "swap" || string(call.ApplicationArgs[1]) != "fixed-input" ||
		string(call.ApplicationArgs[2]) != string(uint64Bytes(minOut)) ||
		len(call.Accounts) != 1 || call.Accounts[0] != pool ||
		len(call.ForeignAssets) != 2 || uint64(call.ForeignAssets[0]) != testUSDC.id || call.ForeignAssets[1] != 0 {
		t.Errorf("swap call = %+v, fee %d", call.ApplicationCallTxnFields, call.Fee)
	}
	data := res.Data.(map[string]any)
	if data["minOutput"] != formatUint(minOut) || data["optIn"] != true || data["networkFee"] != "4000" {
		t.Errorf("data = %v", data)
	}
}

func formatUint(v uint64) string { return formatUnits(v, 0) }

func TestSwapRefuses(t *testing.T) {
	ec := execContext{Network: "testnet", Assets: []contextAsset{{AssetID: testUSDC.id, UnitName: "USDC"}}}
	cases := []struct {
		name     string
		args     string
		network  string
		holdings map[uint64]uint64
		want     string
	}{
		{"short of the ASA", "5 usdc to algo for " + testAccount, "testnet", map[uint64]uint64{testUSDC.id: 4_999_999}, "less than the swap"},
		{"no pool", "1 algo to 777 for " + testAccount, "testnet", nil, "no Tinyman v2 pool"},
		{"router on testnet", "1 algo to usdc for " + testAccount + " via router", "testnet", nil, "no Tinyman swap router runs on testnet"},
		{"other network", "1 algo to usdc for " + testAccount, "mainnet", nil, "started on testnet"},
	}
	for _, c := range cases {
		p := testPlugin(c.holdings)
		p.chain.(*fakeChain).assets[777] = assetInfo{id: 777, decimals: 0, unit: "X"}
		ec.Network = c.network
		res := p.execute(context.Background(), executeParams{Command: commandName, Args: strings.Fields(c.args), Context: ec})
		if res.Success || !strings.Contains(res.Message, c.want) {
			t.Errorf("%s: %v %q, want %q", c.name, res.Success, res.Message, c.want)
		}
	}
}

// A route goes through only while its router app runs the program pinned
// for it.
func TestRouterSwapProgramPin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		data, _ := os.ReadFile("testdata/algo-usdc.quote.json")
		_, _ = w.Write(data)
	}))
	defer server.Close()
	pinned := []byte("pinned program")
	sum := sha256.Sum256(pinned)
	saved := routerPrograms[2614712672]
	routerPrograms[2614712672] = routerProgram{sha256: hex.EncodeToString(sum[:]), layout: singleSwap}
	defer func() { routerPrograms[2614712672] = saved }()

	run := func(program []byte) executeResult {
		p := testPlugin(map[uint64]uint64{usdc.id: 0})
		p.network = "mainnet"
		fc := p.chain.(*fakeChain)
		fc.assets[usdc.id] = usdc
		fc.programs = map[uint64][]byte{2614712672: program}
		p.router = &routerClient{url: server.URL, http: server.Client()}
		return p.execute(context.Background(), executeParams{
			Command: commandName,
			Args:    strings.Fields("10 algo to 31566704 for " + testAccount + " via router"),
			Context: execContext{Network: "mainnet"},
		})
	}
	if res := run(pinned); !res.Success {
		t.Fatalf("pinned program: %s", res.Message)
	} else if len(res.Transactions) != 4 {
		t.Errorf("%d transactions, want the route's 4", len(res.Transactions))
	}
	if res := run([]byte("updated program")); res.Success || !strings.Contains(res.Message, "other than the one this plugin checked") {
		t.Errorf("updated program: %v %q", res.Success, res.Message)
	}
}

func TestParseArgs(t *testing.T) {
	a, err := parseSwapArgs(strings.Fields("1.5 algo TO usdc FOR alice slippage 7% high-slippage via Router"))
	if err != nil || !a.router || a.slippage != "7" || !a.highSlippage || a.amount != "1.5" {
		t.Errorf("parseSwapArgs = %+v, %v", a, err)
	}
	for _, bad := range []string{"1 algo usdc for alice", "1 algo to usdc", "1 algo to usdc for alice via", "1 algo to usdc for alice now",
		"1 algo to usdc for alice via direct via router", "1 algo to usdc for alice slippage 1 slippage 2"} {
		if _, err := parseSwapArgs(strings.Fields(bad)); err == nil {
			t.Errorf("parseSwapArgs(%q) accepted", bad)
		}
	}

	slippages := map[string]uint64{"0": 0, "0.5": 50, "5": 500, "1.25": 125, "99.99": 9999}
	for s, want := range slippages {
		if got, err := parseSlippageBps(s, true); err != nil || got != want {
			t.Errorf("parseSlippageBps(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"5.01", "100", "0.125", "-1", "1e1", ""} {
		if _, err := parseSlippageBps(s, false); err == nil {
			t.Errorf("parseSlippageBps(%q) accepted", s)
		}
	}

	units := map[string]uint64{"1": 1_000_000, "0.000001": 1, ".5": 500_000, "18446744073709.551615": 18446744073709551615}
	for s, want := range units {
		if got, err := parseUnits(s, 6); err != nil || got != want {
			t.Errorf("parseUnits(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"0", "0.0000001", "18446744073709.551616", "1,5", "", ".", "1e6"} {
		if _, err := parseUnits(s, 6); err == nil {
			t.Errorf("parseUnits(%q) accepted", s)
		}
	}
}

func TestResolve(t *testing.T) {
	other := "UDFWT5DW3X5RZQYXKQEMZ6MRWAEYHWYP7YUAPZKPW6WJK3JH3OZPL7PO2Y"
	// An address means itself even when an alias of the same text exists.
	a, err := resolveAccount(strings.ToLower(testAccount), map[string]string{strings.ToLower(testAccount): other})
	if err != nil || a.String() != testAccount {
		t.Errorf("resolveAccount = %s, %v", a, err)
	}
	if a, err := resolveAccount("bob", map[string]string{"bob": other}); err != nil || a.String() != other {
		t.Errorf("alias = %s, %v", a, err)
	}

	assets := []contextAsset{{AssetID: 1, UnitName: "USD"}, {AssetID: 2, Name: "usd"}, {AssetID: 3, UnitName: "GO"}}
	if _, err := resolveAssetID("usd", assets); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("ambiguous name: %v", err)
	}
	if id, err := resolveAssetID("go", assets); err != nil || id != 3 {
		t.Errorf("unit name = %d, %v", id, err)
	}
	if id, err := resolveAssetID("ALGO", assets); err != nil || id != 0 {
		t.Errorf("algo = %d, %v", id, err)
	}
	// An ID means itself even when an asset's unit name is the same digits.
	assets = append(assets, contextAsset{AssetID: 386192725, UnitName: "31566704"})
	if id, err := resolveAssetID("31566704", assets); err != nil || id != 31566704 {
		t.Errorf("ID = %d, %v", id, err)
	}
}
