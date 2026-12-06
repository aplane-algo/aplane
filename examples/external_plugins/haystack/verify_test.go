package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// The fixtures are real Haystack responses for a public address that never
// signed them: the fee sink, which holds no assets and cannot send.
const fixtureSwapper = "Y76M3MSY6DKBRHBL7C3NNDXGS5IIMQVQVUAB6MP4XEMMGVF2QWNPL226CA"

var (
	usdc  = assetInfo{id: 31566704, decimals: 6, unit: "USDC"}
	gobtc = assetInfo{id: 386192725, decimals: 8, unit: "goBTC"}
)

type fixture struct {
	name     string
	from, to assetInfo
	amount   uint64
	exactOut bool
}

var fixtures = []fixture{
	{name: "algo-usdc", from: algoAsset, to: usdc, amount: 10_000_000},
	{name: "usdc-algo", from: usdc, to: algoAsset, amount: 5_000_000},
	{name: "usdc-gobtc", from: usdc, to: gobtc, amount: 50_000_000},
	{name: "algo-usdc-exactout", from: algoAsset, to: usdc, amount: 1_000_000, exactOut: true},
}

func fixtureByName(t *testing.T, name string) fixture {
	t.Helper()
	for _, f := range fixtures {
		if f.name == name {
			return f
		}
	}
	t.Fatalf("no fixture %q", name)
	return fixture{}
}

func (f fixture) request() swapRequest {
	return swapRequest{
		swapper: mustAddress(fixtureSwapper), from: f.from, to: f.to,
		amount: f.amount, exactOut: f.exactOut, slippage: big.NewRat(1, 2),
	}
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func (f fixture) load(t *testing.T) (*quoteResponse, *executeResponse) {
	t.Helper()
	var q quoteResponse
	readJSON(t, f.name+".quote.json", &q)
	amount, err := parseQuoteAmount(q.Quote)
	if err != nil {
		t.Fatal(err)
	}
	q.amount = amount
	var e executeResponse
	readJSON(t, f.name+".execute.json", &e)
	return &q, &e
}

// firstValid is the round the fixture's group became valid, which the tests
// take as algod's latest round.
func firstValid(t *testing.T, e *executeResponse) uint64 {
	t.Helper()
	return uint64(decodeSlot(t, e, 0).FirstValid)
}

func decodeSlot(t *testing.T, e *executeResponse, i int) types.Transaction {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(e.Txns[i].Data)
	if err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	if err := msgpack.Decode(raw, &tx); err != nil {
		t.Fatal(err)
	}
	return tx
}

func encodeSlot(e *executeResponse, i int, tx types.Transaction) {
	e.Txns[i].Data = base64.StdEncoding.EncodeToString(msgpack.Encode(tx))
}

func held() map[types.Address]bool {
	return map[types.Address]bool{mustAddress(fixtureSwapper): true}
}

func TestCheckGroupAcceptsRecordedGroups(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			q, e := f.load(t)
			d, err := checkGroup(f.request(), q, e, held(), firstValid(t, e))
			if err != nil {
				t.Fatal(err)
			}
			if d.txns[d.routeIndex].Sender != d.router || d.txns[d.inputIndex].Sender != mustAddress(fixtureSwapper) {
				t.Fatal("route and input slots have the wrong senders")
			}
			for i, tx := range d.txns {
				if tx.Group != (types.Digest{}) {
					t.Fatalf("slot %d keeps its group ID", i)
				}
			}
			if f.exactOut {
				if d.settlement.amount != f.amount {
					t.Fatalf("settlement delivers %d, want %d", d.settlement.amount, f.amount)
				}
			} else if floor := minOutput(q.amount, f.request().slippage); d.settlement.amount-floor > 1 {
				// Haystack rounds the minimum up; the plugin's floor is the bound.
				t.Fatalf("minimum out %d, want %d rounded up", d.settlement.amount, floor)
			}
			if d.totalFee == 0 || d.totalFee > maxGroupFee {
				t.Fatalf("total fee %d", d.totalFee)
			}
		})
	}
}

// TestHaystackKeyEncoding pins the undocumented encoding of the router key:
// an object of index → byte, which decodes to the router account's key.
func TestHaystackKeyEncoding(t *testing.T) {
	_, e := fixtureByName(t, "usdc-gobtc").load(t)
	for i, st := range e.Txns {
		if string(st.Signature) == "false" {
			continue
		}
		var sig struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(st.Signature, &sig); err != nil {
			t.Fatal(err)
		}
		if sig.Type != "secret_key" {
			t.Fatalf("slot %d: signature type %q", i, sig.Type)
		}
		key, err := indexedBytes(sig.Value)
		if err != nil || len(key) != ed25519.PrivateKeySize {
			t.Fatalf("slot %d: key %d bytes, %v", i, len(key), err)
		}
		sender := decodeSlot(t, e, i).Sender
		derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
		if string(derived) != string(key) || string(key[ed25519.SeedSize:]) != string(sender[:]) {
			t.Fatalf("slot %d: the key is not the one the sender's seed derives", i)
		}
	}
}

func routerSlot(t *testing.T, e *executeResponse) int {
	t.Helper()
	for i, st := range e.Txns {
		if string(st.Signature) != "false" && bytesEqual(selectorOf(decodeSlot(t, e, i).ApplicationArgs), routeSelector) {
			return i
		}
	}
	t.Fatal("no route call")
	return 0
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

// mutateSettlement rewrites one field of the route call's settlement.
func mutateSettlement(t *testing.T, e *executeResponse, field int, value any) {
	t.Helper()
	i := routerSlot(t, e)
	tx := decodeSlot(t, e, i)
	v, err := settlementABI.Decode(tx.ApplicationArgs[4])
	if err != nil {
		t.Fatal(err)
	}
	fields := v.([]interface{})
	fields[field] = value
	enc, err := settlementABI.Encode(fields)
	if err != nil {
		t.Fatal(err)
	}
	tx.ApplicationArgs[4] = enc
	encodeSlot(e, i, tx)
}

func TestCheckGroupRefusals(t *testing.T) {
	other := mustAddress("FJ2DSKGDEH66SDEHABYM35JMMDDVLMJFFYD5K6S2U7IIWKICMCGNIAWJ5Y")
	cases := []struct {
		name    string
		fixture string
		check   string
		mutate  func(t *testing.T, v *checkEnv)
	}{
		{"too many transactions", "usdc-gobtc", "shape", func(t *testing.T, v *checkEnv) {
			v.e.Txns = append(v.e.Txns, v.e.Txns[:5]...)
		}},
		{"router version", "algo-usdc", "shape", func(t *testing.T, v *checkEnv) {
			v.e.GroupMetadata[0].RouterVersion = 3
		}},
		{"split group", "algo-usdc", "shape", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.Group[0] ^= 1
			encodeSlot(v.e, 0, tx)
		}},
		{"testnet", "algo-usdc", "network", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.GenesisHash[0] ^= 1
			encodeSlot(v.e, 0, tx)
		}},
		{"rekey", "algo-usdc", "control", func(t *testing.T, v *checkEnv) {
			i := inputSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.RekeyTo = other
			encodeSlot(v.e, i, tx)
		}},
		{"close", "algo-usdc", "control", func(t *testing.T, v *checkEnv) {
			i := inputSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.CloseRemainderTo = other
			encodeSlot(v.e, i, tx)
		}},
		{"swapper slot presigned", "algo-usdc", "senders", func(t *testing.T, v *checkEnv) {
			v.e.Txns[inputSlot(t, v.e)].Signature = v.e.Txns[routerSlot(t, v.e)].Signature
		}},
		{"router slot unsigned", "algo-usdc", "senders", func(t *testing.T, v *checkEnv) {
			v.e.Txns[routerSlot(t, v.e)].Signature = json.RawMessage("false")
		}},
		{"router is held", "algo-usdc", "senders", func(t *testing.T, v *checkEnv) {
			v.held[decodeSlot(t, v.e, routerSlot(t, v.e)).Sender] = true
		}},
		{"router pays a fee", "algo-usdc", "router-slots", func(t *testing.T, v *checkEnv) {
			i := routerSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Fee = 1000
			encodeSlot(v.e, i, tx)
		}},
		{"router calls another app", "algo-usdc", "router-slots", func(t *testing.T, v *checkEnv) {
			i := routerSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.ApplicationID++
			encodeSlot(v.e, i, tx)
		}},
		{"router key is not the sender's", "algo-usdc", "router-key", func(t *testing.T, v *checkEnv) {
			_, sk, _ := ed25519.GenerateKey(nil)
			v.e.Txns[routerSlot(t, v.e)].Signature = indexedKeyJSON(sk)
		}},
		{"input amount", "usdc-algo", "input", func(t *testing.T, v *checkEnv) {
			v.req.amount++
		}},
		{"input asset", "usdc-algo", "input", func(t *testing.T, v *checkEnv) {
			v.req.from = gobtc
		}},
		{"exact-out input over slippage", "algo-usdc-exactout", "input", func(t *testing.T, v *checkEnv) {
			v.q.amount -= 2_000_000
		}},
		{"swapper pays a stranger", "usdc-gobtc", "swapper-slots", func(t *testing.T, v *checkEnv) {
			i := swapperPayment(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Receiver = strangerAddress()
			encodeSlot(v.e, i, tx)
		}},
		{"swapper pays the treasury app", "usdc-gobtc", "swapper-slots", func(t *testing.T, v *checkEnv) {
			i := swapperPayment(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Receiver = mustAddress("TLSRWHDWDMKYNHFKJNHIMSV6ZFV5PEQ5CFV7XUJ2EMA2ZZU2E5APMUDECY")
			encodeSlot(v.e, i, tx)
		}},
		{"escrow payment without its call", "algo-usdc", "swapper-slots", func(t *testing.T, v *checkEnv) {
			insertSlots(t, v.e, escrowPayment(t, v.e))
		}},
		{"escrow call without its payment", "algo-usdc", "swapper-slots", func(t *testing.T, v *checkEnv) {
			insertSlots(t, v.e, escrowCall(t, v.e))
		}},
		{"route costs over the cap", "usdc-gobtc", "fees", func(t *testing.T, v *checkEnv) {
			i := swapperPayment(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Amount = maxExtraAlgo + 1
			encodeSlot(v.e, i, tx)
		}},
		{"asset close", "algo-usdc", "control", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.AssetCloseTo = strangerAddress()
			encodeSlot(v.e, 0, tx)
		}},
		{"clawback", "algo-usdc", "control", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.AssetSender = strangerAddress()
			encodeSlot(v.e, 0, tx)
		}},
		{"third sender", "usdc-gobtc", "senders", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 1)
			tx.Sender = strangerAddress()
			encodeSlot(v.e, 1, tx)
		}},
		{"two route calls", "usdc-gobtc", "router-slots", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 1)
			tx.ApplicationArgs[0] = routeSelector
			encodeSlot(v.e, 1, tx)
		}},
		{"non-canonical encoding", "algo-usdc", "shape", func(t *testing.T, v *checkEnv) {
			raw, _ := base64.StdEncoding.DecodeString(v.e.Txns[0].Data)
			var m map[string]interface{}
			if err := msgpack.Decode(raw, &m); err != nil {
				t.Fatal(err)
			}
			m["zz"] = uint64(1)
			v.e.Txns[0].Data = base64.StdEncoding.EncodeToString(msgpack.Encode(m))
		}},
		{"settlement type flipped", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateSettlement(t, v.e, 2, uint8(1))
		}},
		{"minimum out above the quote", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateSettlement(t, v.e, 3, v.q.amount+1)
		}},
		{"truncated settlement", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateRouteArg(t, v.e, 4, func(b []byte) []byte { return b[:82] })
		}},
		{"truncated asset table", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateRouteArg(t, v.e, 1, func(b []byte) []byte { return b[:2] })
		}},
		{"ALGO input below the request", "algo-usdc", "input", func(t *testing.T, v *checkEnv) {
			v.req.amount++
		}},
		{"ALGO input over the request and route costs", "algo-usdc", "input", func(t *testing.T, v *checkEnv) {
			i := inputSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Amount = types.MicroAlgos(v.req.amount + maxExtraAlgo + 1)
			encodeSlot(v.e, i, tx)
			v.e.GroupMetadata[0].Amount = uint64(tx.Amount)
		}},
		{"fees that would wrap", "algo-usdc", "fees", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.Fee = types.MicroAlgos(^uint64(0) - 10)
			encodeSlot(v.e, 0, tx)
		}},
		{"router key with a foreign seed", "algo-usdc", "router-key", func(t *testing.T, v *checkEnv) {
			_, other, _ := ed25519.GenerateKey(nil)
			router := decodeSlot(t, v.e, routerSlot(t, v.e)).Sender
			forged := append(append([]byte{}, other.Seed()...), router[:]...)
			v.e.Txns[routerSlot(t, v.e)].Signature = indexedKeyJSON(forged)
		}},
		{"output asset", "usdc-algo", "settlement", func(t *testing.T, v *checkEnv) {
			v.req.to = gobtc
		}},
		{"beneficiary", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateSettlement(t, v.e, 7, other[:])
		}},
		{"referrer", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			swapper := mustAddress(fixtureSwapper)
			mutateSettlement(t, v.e, 8, swapper[:])
		}},
		{"fee bps", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateSettlement(t, v.e, 5, uint16(50))
		}},
		{"minimum out under slippage", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			mutateSettlement(t, v.e, 3, minOutput(v.q.amount, big.NewRat(1, 2))-1)
		}},
		{"quote differs", "algo-usdc", "settlement", func(t *testing.T, v *checkEnv) {
			v.q.amount++
		}},
		{"exact-out target", "algo-usdc-exactout", "settlement", func(t *testing.T, v *checkEnv) {
			v.req.amount++
		}},
		{"fee budget", "algo-usdc", "fees", func(t *testing.T, v *checkEnv) {
			i := inputSlot(t, v.e)
			tx := decodeSlot(t, v.e, i)
			tx.Fee = maxGroupFee + 1
			encodeSlot(v.e, i, tx)
		}},
		{"expiring", "algo-usdc", "validity", func(t *testing.T, v *checkEnv) {
			v.lastRound = uint64(decodeSlot(t, v.e, 0).LastValid) - minRoundsLeft + 1
		}},
		{"split window", "algo-usdc", "validity", func(t *testing.T, v *checkEnv) {
			tx := decodeSlot(t, v.e, 0)
			tx.LastValid--
			encodeSlot(v.e, 0, tx)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := fixtureByName(t, c.fixture)
			q, e := f.load(t)
			v := &checkEnv{req: f.request(), q: q, e: e, held: held(), lastRound: firstValid(t, e)}
			c.mutate(t, v)
			_, err := checkGroup(v.req, v.q, v.e, v.held, v.lastRound)
			var ce *checkError
			if !errors.As(err, &ce) {
				t.Fatalf("got %v, want a refusal", err)
			}
			if ce.check != c.check {
				t.Fatalf("refused by check %q (%v), want %q", ce.check, err, c.check)
			}
		})
	}
}

type checkEnv struct {
	req       swapRequest
	q         *quoteResponse
	e         *executeResponse
	held      map[types.Address]bool
	lastRound uint64
}

func strangerAddress() types.Address {
	pub, _, _ := ed25519.GenerateKey(nil)
	var a types.Address
	copy(a[:], pub)
	return a
}

// mutateRouteArg rewrites one argument of the route call.
func mutateRouteArg(t *testing.T, e *executeResponse, arg int, f func([]byte) []byte) {
	t.Helper()
	i := routerSlot(t, e)
	tx := decodeSlot(t, e, i)
	tx.ApplicationArgs[arg] = f(tx.ApplicationArgs[arg])
	encodeSlot(e, i, tx)
}

// swapperSlot is a transaction from the swapper with the group's header.
func swapperSlot(t *testing.T, e *executeResponse) types.Transaction {
	t.Helper()
	first := decodeSlot(t, e, 0)
	return types.Transaction{Header: types.Header{
		Sender: mustAddress(fixtureSwapper), Fee: 1000, FirstValid: first.FirstValid, LastValid: first.LastValid,
		GenesisID: first.GenesisID, GenesisHash: first.GenesisHash, Group: first.Group,
	}}
}

// escrowPayment funds the protocol escrow's opt-in to one asset.
func escrowPayment(t *testing.T, e *executeResponse) types.Transaction {
	tx := swapperSlot(t, e)
	tx.Type = types.PaymentTx
	tx.Receiver = protocolEscrow
	tx.Amount = 100_000
	return tx
}

// escrowCall is the Referrer Treasury app's opt_escrow_into_assets call.
func escrowCall(t *testing.T, e *executeResponse) types.Transaction {
	tx := swapperSlot(t, e)
	tx.Type = types.ApplicationCallTx
	tx.ApplicationID = treasuryAppID
	tx.ApplicationArgs = [][]byte{escrowOptInSelector, {1}}
	tx.Accounts = []types.Address{protocolEscrow}
	return tx
}

// insertSlots puts unsigned swapper transactions at the front of the group.
func insertSlots(t *testing.T, e *executeResponse, txns ...types.Transaction) {
	t.Helper()
	slots := make([]swapTxn, len(txns))
	for i, tx := range txns {
		slots[i] = swapTxn{Data: base64.StdEncoding.EncodeToString(msgpack.Encode(tx)), Signature: json.RawMessage("false")}
	}
	e.Txns = append(slots, e.Txns...)
}

func TestCheckGroupAcceptsAnEscrowOptIn(t *testing.T) {
	f := fixtureByName(t, "algo-usdc")
	q, e := f.load(t)
	insertSlots(t, e, escrowPayment(t, e), escrowCall(t, e))
	d, err := checkGroup(f.request(), q, e, held(), firstValid(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if d.extraAlgo != 100_000 {
		t.Fatalf("route costs %d, want the escrow's 100000", d.extraAlgo)
	}
}

func TestCheckGroupAcceptsARouterOptIn(t *testing.T) {
	f := fixtureByName(t, "usdc-gobtc")
	q, e := f.load(t)
	tx := decodeSlot(t, e, 1)
	tx.ApplicationArgs[0] = optInSelector
	encodeSlot(e, 1, tx)
	if _, err := checkGroup(f.request(), q, e, held(), firstValid(t, e)); err != nil {
		t.Fatal(err)
	}
}

func inputSlot(t *testing.T, e *executeResponse) int {
	t.Helper()
	return routerSlot(t, e) - 1
}

// swapperPayment finds a swapper payment other than the input.
func swapperPayment(t *testing.T, e *executeResponse) int {
	t.Helper()
	input := inputSlot(t, e)
	for i := range e.Txns {
		tx := decodeSlot(t, e, i)
		if i != input && tx.Sender == mustAddress(fixtureSwapper) && tx.Type == types.PaymentTx {
			return i
		}
	}
	t.Fatal("no swapper payment besides the input")
	return 0
}

func indexedKeyJSON(key []byte) json.RawMessage {
	m := make(map[string]int, len(key))
	for i, b := range key {
		m[fmt.Sprint(i)] = int(b)
	}
	v, _ := json.Marshal(map[string]any{"type": "secret_key", "value": m})
	return v
}

func TestIndexedBytesRefusesGaps(t *testing.T) {
	for _, raw := range []string{`{"0":1,"2":3}`, `{"0":256}`, `{"a":1}`, `[1,2]`} {
		if _, err := indexedBytes(json.RawMessage(raw)); err == nil {
			t.Errorf("%s decoded", raw)
		}
	}
}

func TestSlippageBounds(t *testing.T) {
	half := big.NewRat(1, 2)
	if got := minOutput(1_198_334, half); got != 1_192_342 {
		t.Errorf("minOutput = %d", got)
	}
	if got := maxInput(8_344_833, half); got != 8_386_767 {
		t.Errorf("maxInput = %d", got)
	}
	if got := maxInput(995, half); got != 1000 {
		t.Errorf("maxInput exact = %d", got)
	}
}
