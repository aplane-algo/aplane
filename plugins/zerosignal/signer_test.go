// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

var (
	ticketRaw   = []byte("0123456789abcdef")
	ticketB64   = base64.StdEncoding.EncodeToString(ticketRaw)
	otherRaw    = []byte("fedcba9876543210")
	someGroup   = types.Digest{1}
	testnetHash = mustDigest("SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=")
)

// signerFixture is a payer with a ticket reserved at 0.10 USDC in the
// running turn.
type signerFixture struct {
	signer *payerSigner
	state  *pluginState
	payer  types.Address
}

func newSignerFixture(t *testing.T) *signerFixture {
	t.Helper()
	dir := newStateDir(t)
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	payer, err := types.DecodeAddress(state.settings.Payer)
	if err != nil {
		t.Fatal(err)
	}
	state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, state.spend, ticketB64, 100_000)
	return &signerFixture{
		signer: &payerSigner{dir: dir, payer: state.settings.Payer, deployment: mainnetDeployment, guard: state.spend, holdings: &holdingStub{ok: true}},
		state:  state,
		payer:  payer,
	}
}

// call is an escrow call from the payer with ABI-encoded arguments.
func (f *signerFixture) call(t *testing.T, name string, args ...any) types.Transaction {
	t.Helper()
	method, err := escrow.MethodByName(name)
	if err != nil {
		t.Fatal(err)
	}
	appArgs := [][]byte{method.GetSelector()}
	i := 0
	for _, arg := range method.Args {
		if abi.IsTransactionType(arg.Type) {
			continue
		}
		typ, err := arg.GetTypeObject()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := typ.Encode(args[i])
		if err != nil {
			t.Fatalf("%s argument %d: %v", name, i, err)
		}
		appArgs = append(appArgs, encoded)
		i++
	}
	if i != len(args) {
		t.Fatalf("%s takes %d arguments, given %d", name, i, len(args))
	}
	return types.Transaction{
		Type:   types.ApplicationCallTx,
		Header: f.header(),
		ApplicationFields: types.ApplicationFields{ApplicationCallTxnFields: types.ApplicationCallTxnFields{
			ApplicationID:   types.AppIndex(mainnetDeployment.EscrowAppID),
			OnCompletion:    types.NoOpOC,
			ApplicationArgs: appArgs,
		}},
	}
}

// header is a standalone call's: no group, the payer paying its fee.
func (f *signerFixture) header() types.Header {
	return types.Header{Sender: f.payer, Fee: 3000, FirstValid: 1, LastValid: 1000, GenesisHash: mainnetDeployment.GenesisHash}
}

// funding is the payer's USDC transfer in an open group, whose fees the
// node pays.
func (f *signerFixture) funding(amount uint64) types.Transaction {
	header := f.header()
	header.Fee, header.Group = 0, someGroup
	return types.Transaction{
		Type:   types.AssetTransferTx,
		Header: header,
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     types.AssetIndex(mainnetDeployment.USDCAssetID),
			AssetAmount:   amount,
			AssetReceiver: crypto.GetApplicationAddress(mainnetDeployment.EscrowAppID),
		},
	}
}

func (f *signerFixture) settle(t *testing.T, ticket []byte, asOperator bool) types.Transaction {
	return f.settleCall(t, ticket, 40_000, asOperator)
}

func (f *signerFixture) settleAt(t *testing.T, ticket []byte, amount uint64) types.Transaction {
	return f.settleCall(t, ticket, amount, false)
}

func (f *signerFixture) settleCall(t *testing.T, ticket []byte, amount uint64, asOperator bool) types.Transaction {
	return f.call(t, "settle", ticket, amount, make([]byte, 32), uint64(1), uint64(2), uint64(3), uint64(4), uint64(0), uint64(0), uint64(0), asOperator)
}

func (f *signerFixture) protest(t *testing.T, ticket, excerpt []byte) types.Transaction {
	return f.call(t, "protest", ticket, uint64(40_000), make([]byte, 32), make([]byte, 64), excerpt, uint64(2))
}

func (f *signerFixture) sign(txn types.Transaction) error {
	_, _, err := f.signer.SignWithAccount(context.Background(), txn, f.signer.payer)
	return err
}

func TestTheSignerFundsEachReservedTicketOnce(t *testing.T) {
	f := newSignerFixture(t)
	txn := f.funding(100_000)
	txid, signed, err := f.signer.SignWithAccount(context.Background(), txn, f.signer.payer)
	if err != nil {
		t.Fatal(err)
	}
	var stx types.SignedTxn
	if err := msgpack.Decode(signed, &stx); err != nil {
		t.Fatal(err)
	}
	if txid != crypto.GetTxID(txn) || !ed25519.Verify(f.payer[:], append([]byte("TX"), msgpack.Encode(txn)...), stx.Sig[:]) {
		t.Fatal("the signature does not verify under the payer")
	}
	reopened, err := openSpendGuard(f.signer.dir, f.signer.payer, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if e := reopened.index[ticketB64]; e.FundingTxID != txid || e.FundingLastValid != 1000 {
		t.Fatalf("funding transfer in the ledger file: %q, last valid %d", e.FundingTxID, e.FundingLastValid)
	}
	if err := f.sign(txn); err != nil {
		t.Fatalf("the same group again: %v", err)
	}
	if err := f.sign(f.funding(50_000)); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("the same group at another amount: %v", err)
	}
	twin := f.funding(100_000)
	twin.Note = []byte("twin")
	if err := f.sign(twin); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("a second transfer in the same group against one reservation: %v", err)
	}
	another := f.funding(100_000)
	another.Group = types.Digest{2}
	if err := f.sign(another); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("a second group against one reservation: %v", err)
	}
	mustReserve(t, f.state.spend, "b3RoZXJvdGhlcm90aGVyMQ==", 100_000)
	if err := f.sign(another); err != nil {
		t.Fatalf("a second group against a second reservation: %v", err)
	}
}

func TestTheSignerRefusesFundingItDidNotReserve(t *testing.T) {
	f := newSignerFixture(t)
	other := types.Address{9}
	cases := map[string]types.Transaction{
		"another amount": f.funding(100_001),
		// The node signs the open; the payer never does.
		"the open itself": f.call(t, "open", ticketRaw, uint64(1), uint64(4), f.payer[:], uint64(100_000), uint64(1_900_000_000), uint64(0)),
	}
	ungrouped := f.funding(100_000)
	ungrouped.Group = types.Digest{}
	cases["funding outside a group"] = ungrouped
	feePaying := f.funding(100_000)
	feePaying.Fee = 1000
	cases["a fee in a group"] = feePaying
	otherAsset := f.funding(100_000)
	otherAsset.XferAsset = 1
	cases["another asset"] = otherAsset
	otherReceiver := f.funding(100_000)
	otherReceiver.AssetReceiver = other
	cases["another receiver"] = otherReceiver
	clawback := f.funding(100_000)
	clawback.AssetSender = other
	cases["a clawback"] = clawback
	for name, txn := range cases {
		if err := f.sign(txn); !errors.Is(err, errRefusedSignature) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if e := f.state.spend.index[ticketB64]; e.FundingTxID != "" {
		t.Fatal("a refused transfer used up the reservation")
	}
}

func TestTheSignerFundsOnlyInTheReservingTurn(t *testing.T) {
	f := newSignerFixture(t)
	funding := f.funding(100_000)
	f.state.spend.beginTurn(turn("ask-1", 2))
	if err := f.sign(funding); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("funding in the next turn: %v", err)
	}
	f.state.spend.endTurn()
	if err := f.sign(funding); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("funding outside a turn: %v", err)
	}
	f.state.spend.beginTurn(turn("ask-1", 1))
	f.state.spend.latch(errors.New("disk full"))
	if err := f.sign(funding); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("funding with spending blocked: %v", err)
	}
}

func TestTheSignerSettlesAndRefundsRecordedTicketsAnyTime(t *testing.T) {
	f := newSignerFixture(t)
	f.state.spend.Settle(ticketB64, 40_000)
	f.state.spend.endTurn()
	f.state.spend.latch(errors.New("disk full"))
	for name, txn := range map[string]types.Transaction{
		"settle":           f.settle(t, ticketRaw, false),
		"settleLapsed":     f.call(t, "settleLapsed", ticketRaw),
		"refundInactive":   f.call(t, "refundInactive", ticketRaw),
		"an empty protest": f.protest(t, ticketRaw, nil),
	} {
		if err := f.sign(txn); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheSignerRefusesEverythingElse(t *testing.T) {
	f := newSignerFixture(t)
	f.state.spend.Settle(ticketB64, 40_000)
	cases := map[string]types.Transaction{
		"settle as the operator":    f.settle(t, ticketRaw, true),
		"settle of another ticket":  f.settle(t, otherRaw, false),
		"refund of another ticket":  f.call(t, "refundInactive", otherRaw),
		"settle at another amount":  f.settleAt(t, ticketRaw, 100_000),
		"a protest with an excerpt": f.protest(t, ticketRaw, []byte("the model said")),
		"a deposit":                 f.call(t, "depositMbr"),
		"a withdrawal":              f.call(t, "withdrawMbr", uint64(1)),
		"closing the deposit":       f.call(t, "closeDeposit"),
	}
	extra := f.call(t, "refundInactive", ticketRaw)
	extra.ApplicationArgs = append(extra.ApplicationArgs, []byte{0})
	cases["an extra argument"] = extra
	base := f.settle(t, ticketRaw, false)
	if err := f.sign(base); err != nil {
		t.Fatalf("the settle every case edits: %v", err)
	}
	edits := map[string]func(*types.Transaction){
		"another sender":                func(x *types.Transaction) { x.Sender = types.Address{9} },
		"another network":               func(x *types.Transaction) { x.GenesisHash = testnetHash },
		"a rekey":                       func(x *types.Transaction) { x.RekeyTo = types.Address{9} },
		"a close-out":                   func(x *types.Transaction) { x.CloseRemainderTo = types.Address{9} },
		"an asset close-out":            func(x *types.Transaction) { x.AssetCloseTo = types.Address{9} },
		"a large fee":                   func(x *types.Transaction) { x.Fee = maxTxnFee + 1 },
		"a fee in a group":              func(x *types.Transaction) { x.Group = someGroup },
		"another application":           func(x *types.Transaction) { x.ApplicationID = 1 },
		"an opt-in":                     func(x *types.Transaction) { x.OnCompletion = types.OptInOC },
		"no method":                     func(x *types.Transaction) { x.ApplicationArgs = nil },
		"an unknown method":             func(x *types.Transaction) { x.ApplicationArgs[0] = []byte{1, 2, 3, 4} },
		"a missing argument":            func(x *types.Transaction) { x.ApplicationArgs = x.ApplicationArgs[:5] },
		"a trailing byte":               func(x *types.Transaction) { x.ApplicationArgs[1] = append(x.ApplicationArgs[1], 0) },
		"a truncated ticket":            func(x *types.Transaction) { x.ApplicationArgs[1] = x.ApplicationArgs[1][:5] },
		"a byte[] short of its length":  func(x *types.Transaction) { x.ApplicationArgs[3] = []byte{0, 1} },
		"a byte[] reading past its end": func(x *types.Transaction) { x.ApplicationArgs[3] = append(make([]byte, 0, 3), 0, 1) },
		"a payment": func(x *types.Transaction) {
			*x = types.Transaction{Type: types.PaymentTx, Header: x.Header}
		},
	}
	for name, edit := range edits {
		txn := base
		txn.ApplicationArgs = append([][]byte(nil), base.ApplicationArgs...)
		edit(&txn)
		cases[name] = txn
	}
	for name, txn := range cases {
		if err := f.sign(txn); !errors.Is(err, errRefusedSignature) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if _, _, err := f.signer.SignWithAccount(context.Background(), base, types.Address{9}.String()); !errors.Is(err, errRefusedSignature) {
		t.Errorf("signing as another address: %v", err)
	}
}

func TestTheSignerSettlesAtTheVerifiedCharge(t *testing.T) {
	f := newSignerFixture(t)
	if err := f.sign(f.settleAt(t, ticketRaw, 40_000)); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("settle before a verified charge: %v", err)
	}
	if err := f.sign(f.settleAt(t, ticketRaw, 0)); err != nil {
		t.Fatalf("a zero settle before a verified charge: %v", err)
	}
	f.state.spend.Settle(ticketB64, 40_000)
	if err := f.sign(f.settleAt(t, ticketRaw, 40_000)); err != nil {
		t.Fatalf("settle at the charge: %v", err)
	}
	if err := f.sign(f.settleAt(t, ticketRaw, 39_999)); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("settle below the charge: %v", err)
	}
}

func TestTheSignerSignsAReserveDigestOnlyInATurn(t *testing.T) {
	f := newSignerFixture(t)
	digest := make([]byte, 32)
	sig, err := f.signer.SignBytes(context.Background(), f.signer.payer, digest)
	if err != nil || !ed25519.Verify(f.payer[:], digest, sig) {
		t.Fatalf("reserve digest in a turn: %v", err)
	}
	if _, err := f.signer.SignBytes(context.Background(), f.signer.payer, make([]byte, 33)); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("a 33-byte message: %v", err)
	}
	// "Program" and a 25-byte TEAL program: pushbytes, pop, pushint 1.
	lsig := append([]byte("Program"), append([]byte{0x08, 0x80, 0x13}, make([]byte, 22)...)...)
	lsig[len(lsig)-3], lsig[len(lsig)-2], lsig[len(lsig)-1] = 0x48, 0x81, 0x01
	if _, err := f.signer.SignBytes(context.Background(), f.signer.payer, lsig); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("a LogicSig delegation: %v", err)
	}
	if _, err := f.signer.SignBytes(context.Background(), types.Address{9}.String(), digest); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("another address: %v", err)
	}
	f.state.spend.endTurn()
	if _, err := f.signer.SignBytes(context.Background(), f.signer.payer, digest); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("outside a turn: %v", err)
	}
}

// holdingStub answers holdsUSDC as set.
type holdingStub struct {
	ok    bool
	err   error
	reads int
}

func (h *holdingStub) holdsUSDC(context.Context, string) (bool, error) {
	h.reads++
	return h.ok, h.err
}

// The SDK's refund of a recorded ticket is signed only while the payer can
// receive it, read just before signing: a missing or frozen holding, one
// that cannot be read, or no way to read it is refused, since the escrow
// would send the USDC to its treasury.
func TestTheSignerRefundsOnlyToAPayerThatCanReceive(t *testing.T) {
	f := newSignerFixture(t)
	f.state.spend.Settle(ticketB64, 40_000)
	refund := f.call(t, "refundInactive", ticketRaw)
	holdings := &holdingStub{ok: true}
	f.signer.holdings = holdings
	if err := f.sign(refund); err != nil || holdings.reads != 1 {
		t.Fatalf("a refund the payer receives: %v, %d reads", err, holdings.reads)
	}
	for name, h := range map[string]holdingReader{
		"no holding or frozen":  &holdingStub{},
		"an unreadable holding": &holdingStub{ok: true, err: errors.New("algod down")},
		"no reader":             nil,
	} {
		f.signer.holdings = h
		if err := f.sign(refund); !errors.Is(err, errRefusedSignature) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	f.signer.holdings = &holdingStub{}
	if err := f.sign(f.settle(t, ticketRaw, false)); err != nil {
		t.Fatalf("a settle with no holding: %v", err)
	}
}
