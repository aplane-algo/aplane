// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/library/templates"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// These tests build HTLC programs by hand from the bundled template, so a guard
// in the TEAL is shown to hold on its own: generation and the signer refuse the
// inputs that would reach it. Each control strips the guard to show the same
// transactions are otherwise valid.

const htlcTestFee = 5_000

func htlcTestTEAL(t *testing.T) string {
	t.Helper()
	data, err := templates.ReadFile("aplane.htlc.v1.yaml")
	if err != nil {
		t.Fatalf("failed to read HTLC template: %v", err)
	}
	spec, err := generictemplate.ParseTemplateSpec(data)
	if err != nil {
		t.Fatalf("failed to parse HTLC template: %v", err)
	}
	return spec.TEAL
}

func htlcTestSource(teal, recipient, refund string, timeout uint64, hash []byte) string {
	return strings.NewReplacer(
		"@timeout_round", fmt.Sprintf("%d", timeout),
		"@recipient", recipient,
		"@refund_address", refund,
		"@hash", "0x"+hex.EncodeToString(hash),
	).Replace(teal)
}

func htlcTestCompile(t *testing.T, testnet *harness.TestnetConfig, source string) (crypto.LogicSigAccount, string) {
	t.Helper()
	compiled, err := testnet.Client.TealCompile([]byte(source)).Do(context.Background())
	if err != nil {
		t.Fatalf("failed to compile HTLC: %v", err)
	}
	bytecode, err := base64.StdEncoding.DecodeString(compiled.Result)
	if err != nil {
		t.Fatalf("failed to decode HTLC bytecode: %v", err)
	}
	account := crypto.LogicSigAccount{Lsig: types.LogicSig{Logic: bytecode}}
	address, err := account.Address()
	if err != nil {
		t.Fatalf("failed to derive HTLC address: %v", err)
	}
	return account, address.String()
}

// htlcTestSubmit submits a zero-amount payment from the HTLC to receiver,
// closing it to closeTo when that is set.
func htlcTestSubmit(t *testing.T, testnet *harness.TestnetConfig, account crypto.LogicSigAccount, receiver, closeTo string, args [][]byte, note string) (string, error) {
	t.Helper()
	sender, err := account.Address()
	if err != nil {
		t.Fatalf("failed to derive HTLC address: %v", err)
	}
	params, err := testnet.GetSuggestedParams()
	if err != nil {
		t.Fatalf("failed to get suggested params: %v", err)
	}
	params.FlatFee = true
	params.Fee = htlcTestFee
	txn, err := transaction.MakePaymentTxn(sender.String(), receiver, 0, []byte(note), closeTo, params)
	if err != nil {
		t.Fatalf("failed to build HTLC payment: %v", err)
	}
	account.Lsig.Args = args
	_, encoded, err := crypto.SignLogicSigAccountTransaction(account, txn)
	if err != nil {
		t.Fatalf("failed to sign HTLC payment: %v", err)
	}
	var signed types.SignedTxn
	if err := msgpack.Decode(encoded, &signed); err != nil {
		t.Fatalf("failed to decode HTLC payment: %v", err)
	}
	return testnet.SubmitTransaction(signed)
}

func htlcTestBalance(t *testing.T, testnet *harness.TestnetConfig, address string) uint64 {
	t.Helper()
	balance, err := testnet.GetAccountInfo(address)
	if err != nil {
		t.Fatalf("failed to read balance of %s: %v", address, err)
	}
	return balance
}

func htlcTestNetwork(t *testing.T) (*harness.TestnetConfig, *harness.FundTestAccount, uint64) {
	t.Helper()
	if os.Getenv("TEST_FUNDING_MNEMONIC") == "" {
		t.Skip("TEST_FUNDING_MNEMONIC not set, skipping funding-backed HTLC test")
	}
	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("failed to connect to testnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("failed to load funding account: %v", err)
	}
	status, err := testnet.Client.Status().Do(context.Background())
	if err != nil {
		t.Fatalf("failed to get algod status: %v", err)
	}
	return testnet, funder, status.LastRound
}

// A zero CloseRemainderTo means no close-out, so a path comparing it to a zero
// destination would pass without closing the account and could repeat, burning
// the balance in fees. Generation rejects a zero destination.
func TestHTLCCloseOutGuardRejectsZeroDestination(t *testing.T) {
	testnet, funder, lastRound := htlcTestNetwork(t)
	teal := htlcTestTEAL(t)
	const guard = "txn CloseRemainderTo\nglobal ZeroAddress\n!=\nassert\n"
	if !strings.Contains(teal, guard) {
		t.Fatalf("HTLC template is missing the close-out guard:\n%s", teal)
	}

	zero := types.ZeroAddress.String()
	other := crypto.GenerateAccount().Address.String()
	preimage := bytes.Repeat([]byte("z"), 32)
	digest := sha256.Sum256(preimage)
	paths := []struct {
		name      string
		recipient string
		refund    string
		timeout   uint64
		args      [][]byte
	}{
		{
			name: "refund", recipient: other, refund: zero, timeout: lastRound,
		},
		{
			name: "claim", recipient: zero, refund: other, timeout: lastRound + 2_000,
			args: [][]byte{preimage},
		},
	}

	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			source := htlcTestSource(teal, path.recipient, path.refund, path.timeout, digest[:])

			guarded, guardedAddress := htlcTestCompile(t, testnet, source)
			const funding = 300_000
			if err := funder.FundMicroAlgosAndWait(guardedAddress, funding); err != nil {
				t.Fatalf("failed to fund HTLC: %v", err)
			}
			if _, err := htlcTestSubmit(t, testnet, guarded, zero, "", path.args, "guarded"); err == nil {
				t.Fatal("guarded HTLC accepted a payment that does not close the account")
			} else if !strings.Contains(err.Error(), "rejected by logic") {
				t.Fatalf("guarded HTLC failed for the wrong reason: %v", err)
			}
			if balance := htlcTestBalance(t, testnet, guardedAddress); balance != funding {
				t.Fatalf("guarded HTLC holds %d, want %d", balance, funding)
			}

			// Without the guard, the same payment passes and repeats.
			control, controlAddress := htlcTestCompile(t, testnet, strings.Replace(source, guard, "", 1))
			if err := funder.FundMicroAlgosAndWait(controlAddress, funding); err != nil {
				t.Fatalf("failed to fund control: %v", err)
			}
			for attempt := 1; attempt <= 2; attempt++ {
				txid, err := htlcTestSubmit(t, testnet, control, zero, "", path.args, fmt.Sprintf("control %d", attempt))
				if err != nil {
					t.Fatalf("control payment %d rejected: %v", attempt, err)
				}
				if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
					t.Fatalf("control payment %d did not confirm: %v", attempt, err)
				}
			}
			if balance, want := htlcTestBalance(t, testnet, controlAddress), uint64(funding-2*htlcTestFee); balance != want {
				t.Fatalf("control holds %d, want %d after two repeated payments", balance, want)
			}
		})
	}
}

// A swap's other chain may take only a 32-byte secret, as Bitcoin HTLCs do. If
// this program took any length, whoever holds the secret could claim it with
// one the other chain refuses, and the counterparty could not use the revealed
// secret there. The signer refuses another length, so the claims here are built
// by hand, as anyone may submit the public program. The secret is 33 bytes and
// the hash is its own, so only the length check stands in the way.
func TestHTLCClaimRequiresA32BytePreimage(t *testing.T) {
	testnet, funder, lastRound := htlcTestNetwork(t)
	teal := htlcTestTEAL(t)
	const lengthCheck = "dup\nlen\nint 32\n==\nassert\n"
	if !strings.Contains(teal, lengthCheck) {
		t.Fatalf("HTLC template is missing the preimage length check:\n%s", teal)
	}

	secret := bytes.Repeat([]byte("s"), 33)
	digest := sha256.Sum256(secret)
	recipient := crypto.GenerateAccount().Address.String()
	refund := crypto.GenerateAccount().Address.String()
	source := htlcTestSource(teal, recipient, refund, lastRound+2_000, digest[:])
	args := [][]byte{secret}
	const funding = 300_000

	checked, checkedAddress := htlcTestCompile(t, testnet, source)
	if err := funder.FundMicroAlgosAndWait(checkedAddress, funding); err != nil {
		t.Fatalf("failed to fund HTLC: %v", err)
	}
	if _, err := htlcTestSubmit(t, testnet, checked, recipient, recipient, args, "checked"); err == nil {
		t.Fatal("HTLC accepted a claim with a 33-byte preimage")
	} else if !strings.Contains(err.Error(), "rejected by logic") {
		t.Fatalf("HTLC refused the 33-byte claim for the wrong reason: %v", err)
	}
	if balance := htlcTestBalance(t, testnet, checkedAddress); balance != funding {
		t.Fatalf("HTLC holds %d after a refused claim, want %d", balance, funding)
	}

	// Without the check, the same claim closes the account to the recipient.
	control, controlAddress := htlcTestCompile(t, testnet, strings.Replace(source, lengthCheck, "", 1))
	if err := funder.FundMicroAlgosAndWait(controlAddress, funding); err != nil {
		t.Fatalf("failed to fund control: %v", err)
	}
	txid, err := htlcTestSubmit(t, testnet, control, recipient, recipient, args, "control")
	if err != nil {
		t.Fatalf("control claim rejected: %v", err)
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Fatalf("control claim did not confirm: %v", err)
	}
	if balance, want := htlcTestBalance(t, testnet, recipient), uint64(funding-htlcTestFee); balance != want {
		t.Fatalf("recipient holds %d after the control claim, want %d", balance, want)
	}
}
