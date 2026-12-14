// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"errors"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// captureSigner keeps the transaction the SDK's composer asks it to sign.
type captureSigner struct{ txn types.Transaction }

func (c *captureSigner) SignTransactions(group []types.Transaction, indexes []int) ([][]byte, error) {
	c.txn = group[0]
	return make([][]byte, len(indexes)), nil
}

func (c *captureSigner) Equals(other transaction.TransactionSigner) bool { return other == c }

// composedCall is an escrow call as the SDK composes it for the payer.
func composedCall(t *testing.T, name string, args []any, onComplete types.OnCompletion) types.Transaction {
	t.Helper()
	capture := &captureSigner{}
	if _, err := signCall(testPayer, name, args, onComplete, testCallFee, capture); err != nil {
		t.Fatal(err)
	}
	return capture.txn
}

// receivable finds the payer can receive a refund.
func receivable() error { return nil }

// testCallFee is the fee bound confirmed for an escrow call at the stub's
// minimum fee: the call pays for its inner transfer.
var testCallFee = 2 * mainnetParams.MinFee

func signedOnce(t *testing.T, signer *escrowCallSigner, group []types.Transaction, indexes []int) error {
	t.Helper()
	signed := 0
	signer.sign = func(types.Transaction) (string, []byte, error) {
		signed++
		return "", []byte("signed"), nil
	}
	_, err := signer.SignTransactions(group, indexes)
	if (err == nil) != (signed == 1) {
		t.Fatalf("signed %d times with error %v", signed, err)
	}
	return err
}

func TestTheRefundSignerSignsOnlyItsTicketsRefund(t *testing.T) {
	payer := mustAddress(testPayer)
	raw, _ := ticketID(1)
	other, _ := ticketID(2)
	refund := composedCall(t, "refundInactive", []any{raw}, types.NoOpOC)
	if err := signedOnce(t, refundSigner(payer, raw, testCallFee, receivable, nil), []types.Transaction{refund}, []int{0}); err != nil {
		t.Fatalf("the SDK's refund: %v", err)
	}
	signer := refundSigner(payer, raw, testCallFee, receivable, nil)
	_ = signedOnce(t, signer, []types.Transaction{refund}, []int{0})
	if err := signedOnce(t, signer, []types.Transaction{refund}, []int{0}); !errors.Is(err, errRefusedSignature) {
		t.Fatalf("a second refund = %v", err)
	}

	cases := map[string]func(*types.Transaction){
		"another ticket":     func(txn *types.Transaction) { *txn = composedCall(t, "refundInactive", []any{other}, types.NoOpOC) },
		"another method":     func(txn *types.Transaction) { *txn = composedCall(t, "closeDeposit", nil, types.NoOpOC) },
		"an extra argument":  func(txn *types.Transaction) { txn.ApplicationArgs = append(txn.ApplicationArgs, []byte{1}) },
		"another sender":     func(txn *types.Transaction) { txn.Sender = funder },
		"another network":    func(txn *types.Transaction) { txn.GenesisHash = types.Digest{1} },
		"a group":            func(txn *types.Transaction) { txn.Group = types.Digest{1} },
		"a rekey":            func(txn *types.Transaction) { txn.RekeyTo = funder },
		"a close-out":        func(txn *types.Transaction) { txn.CloseRemainderTo = funder },
		"an asset close-out": func(txn *types.Transaction) { txn.AssetCloseTo = funder },
		"another app":        func(txn *types.Transaction) { txn.ApplicationID++ },
		"an opt-in":          func(txn *types.Transaction) { txn.OnCompletion = types.OptInOC },
		"a payment":          func(txn *types.Transaction) { txn.Type = types.PaymentTx },
		"a high fee":         func(txn *types.Transaction) { txn.Fee = types.MicroAlgos(testCallFee + 1) },
	}
	for name, edit := range cases {
		txn := refund
		txn.ApplicationArgs = append([][]byte(nil), refund.ApplicationArgs...)
		edit(&txn)
		if err := signedOnce(t, refundSigner(payer, raw, testCallFee, receivable, nil), []types.Transaction{txn}, []int{0}); !errors.Is(err, errRefusedSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := signedOnce(t, refundSigner(payer, raw, testCallFee, receivable, nil), []types.Transaction{refund, refund}, []int{0}); !errors.Is(err, errRefusedSignature) {
		t.Errorf("two transactions: %v", err)
	}
	if err := signedOnce(t, refundSigner(payer, raw, testCallFee, receivable, nil), []types.Transaction{refund}, []int{1}); !errors.Is(err, errRefusedSignature) {
		t.Errorf("another index: %v", err)
	}
	fee := refund
	fee.Fee = types.MicroAlgos(testCallFee)
	if err := signedOnce(t, refundSigner(payer, raw, testCallFee, receivable, nil), []types.Transaction{fee}, []int{0}); err != nil {
		t.Errorf("the highest fee: %v", err)
	}
}

func TestTheCloseSignerSignsOnlyThePoolsClosing(t *testing.T) {
	payer := mustAddress(testPayer)
	closing := composedCall(t, "closeDeposit", nil, types.CloseOutOC)
	if err := signedOnce(t, closeSigner(payer, testCallFee, nil), []types.Transaction{closing}, []int{0}); err != nil {
		t.Fatalf("the SDK's closing: %v", err)
	}
	raw, _ := ticketID(1)
	for name, txn := range map[string]types.Transaction{
		"a no-op closing": composedCall(t, "closeDeposit", nil, types.NoOpOC),
		"a refund":        composedCall(t, "refundInactive", []any{raw}, types.CloseOutOC),
	} {
		if err := signedOnce(t, closeSigner(payer, testCallFee, nil), []types.Transaction{txn}, []int{0}); !errors.Is(err, errRefusedSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAProposalDropsExpiredOperations(t *testing.T) {
	srv, _ := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawCmd("1")...))
	srv.transfers[first.Confirm.OperationID].expires = time.Now().Add(-time.Second)
	srv.execute(mainnetCmd(withdrawCmd("2")...))
	if _, ok := srv.transfers[first.Confirm.OperationID]; ok || len(srv.transfers) != 1 {
		t.Fatalf("operations = %d, the expired one kept %v", len(srv.transfers), ok)
	}
}

func TestAnExpiredTransferIsOfferedAgain(t *testing.T) {
	srv, chain := withdrawServer(t, readyPayer())
	first := srv.execute(mainnetCmd(withdrawCmd("1")...))
	srv.transfers[first.Confirm.OperationID].expires = time.Now().Add(-time.Second)
	if again := srv.execute(confirmed(t, first, withdrawCmd("1")...)); again.Confirm == nil || len(chain.sent) != 0 {
		t.Fatalf("an expired operation = %+v", again)
	}
	if _, ok := srv.transfers[first.Confirm.OperationID]; ok {
		t.Fatal("the expired operation is kept")
	}
}
