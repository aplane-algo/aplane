// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// payerDeployment is the chain and contract the payer may sign for.
type payerDeployment struct {
	GenesisHash types.Digest
	EscrowAppID uint64
	USDCAssetID uint64
}

// mainnetDeployment is ZeroSignal on Algorand mainnet, pinned here so the
// SDK's view of its deployment can be checked against it before spending.
var mainnetDeployment = payerDeployment{
	GenesisHash: mustDigest("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="),
	EscrowAppID: 3628061142,
	USDCAssetID: 31566704,
}

func mustDigest(b64 string) types.Digest {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != len(types.Digest{}) {
		panic("bad digest " + b64)
	}
	return types.Digest(raw)
}

// maxTxnFee bounds the fee the payer pays on one transaction, in microAlgos:
// a settle pays for its inner transactions, a few times the minimum fee.
const maxTxnFee = 100_000

// errRefusedSignature is a signature the payer's policy does not allow.
var errRefusedSignature = errors.New("the ZeroSignal payer refuses to sign")

// payerSigner is the SDK's zs.Signer for the payer. It signs the reserve
// digest only during a model turn, and of transactions only the escrow work
// for tickets the spend ledger holds: opening this turn's reserved ticket,
// settling, refunding or protesting a recorded one. It refuses deposits
// (funding is a separate, reviewed operation), a protest that would publish
// part of the response (design v3 section 7), and anything else.
type payerSigner struct {
	dir        string
	payer      string
	deployment payerDeployment
	guard      *spendGuard
	// holdings reads the payer's USDC holding before a refund is signed;
	// without it no refund is.
	holdings holdingReader
}

// holdingReader reads whether an account can receive USDC now.
type holdingReader interface {
	holdsUSDC(ctx context.Context, address string) (bool, error)
}

// payerReceivesRefund refuses a refund the payer could not receive now: the
// escrow sends refundInactive's USDC to its treasury when the payer's
// holding is missing or frozen. A holding that cannot be read refuses it
// too. Both routes that sign a refund, the SDK's and zs recover, ask it
// just before signing.
func payerReceivesRefund(ctx context.Context, holdings holdingReader, payer string) error {
	if holdings == nil {
		return errors.New("a refund with no way to read the payer's USDC holding")
	}
	ok, err := holdings.holdsUSDC(ctx, payer)
	switch {
	case err != nil:
		return fmt.Errorf("a refund the payer may not receive: could not read its USDC holding: %w", err)
	case !ok:
		return errors.New("a refund the escrow would send to its treasury: the payer's USDC holding is missing or frozen")
	}
	return nil
}

var _ zs.Signer = (*payerSigner)(nil)

// payerSigner signs for the payer under its policy and spend guard.
func (p *pluginState) payerSigner() *payerSigner {
	return &payerSigner{dir: p.dir, payer: p.settings.Payer, deployment: mainnetDeployment, guard: p.spend}
}

func (s *payerSigner) Address() string { return s.payer }

func (s *payerSigner) HasAccount(address string) bool { return address == s.payer }

// logicSigPrefix opens the bytes an account signs to delegate its authority
// to a LogicSig program.
var logicSigPrefix = []byte("Program")

// SignBytes signs the SDK's reserve digest, a SHA-256 output. It cannot see
// what the digest covers, so it allows one only while a turn runs, and
// never one that is "Program" and a 25-byte program: a signature over that
// would let the program spend from the payer. A digest begins so with
// probability 2^-56.
func (s *payerSigner) SignBytes(_ context.Context, address string, msg []byte) ([]byte, error) {
	if address != s.payer {
		return nil, fmt.Errorf("%w for %s", errRefusedSignature, address)
	}
	if len(msg) != 32 {
		return nil, fmt.Errorf("%w a %d-byte message, not a reserve digest", errRefusedSignature, len(msg))
	}
	if bytes.HasPrefix(msg, logicSigPrefix) {
		return nil, fmt.Errorf("%w a LogicSig delegation", errRefusedSignature)
	}
	if !s.guard.inTurn() {
		return nil, fmt.Errorf("%w a reserve outside a model turn", errRefusedSignature)
	}
	key, err := s.key()
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(key)
	return ed25519.Sign(key, msg), nil
}

// SignWithAccount signs one of the SDK's transactions, if the policy
// allows it.
func (s *payerSigner) SignWithAccount(ctx context.Context, txn types.Transaction, address string) (string, []byte, error) {
	if err := s.check(ctx, txn, address); err != nil {
		return "", nil, fmt.Errorf("%w: %w", errRefusedSignature, err)
	}
	return s.sign(txn)
}

// sign signs txn with the payer's key; the caller has checked it.
func (s *payerSigner) sign(txn types.Transaction) (string, []byte, error) {
	key, err := s.key()
	if err != nil {
		return "", nil, err
	}
	defer ZeroBytes(key)
	signer, err := crypto.SKToInMemorySigner(key)
	if err != nil {
		return "", nil, err
	}
	return transaction.SignTransaction(transaction.Ed25519AccountTransactionSigner{Signer: signer}, txn)
}

// key reads the payer's key from payer.key for one signature. The seed is
// wiped here, and the caller wipes the key once it has signed.
func (s *payerSigner) key() (ed25519.PrivateKey, error) {
	seed, err := readSeed(filepath.Join(s.dir, payerFile))
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(seed)
	if seedAddress(seed) != s.payer {
		return nil, fmt.Errorf("payer.key no longer holds payer %s", s.payer)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// check is the payer's signing policy for one transaction.
func (s *payerSigner) check(ctx context.Context, txn types.Transaction, address string) error {
	var zero types.Address
	switch {
	case address != s.payer || txn.Sender.String() != s.payer:
		return fmt.Errorf("a transaction from %s, not the payer", txn.Sender)
	case txn.GenesisHash != s.deployment.GenesisHash:
		return errors.New("a transaction for another network")
	case txn.RekeyTo != zero:
		return errors.New("a rekey")
	case txn.CloseRemainderTo != zero || txn.AssetCloseTo != zero:
		return errors.New("a close-out")
	case uint64(txn.Fee) > maxTxnFee:
		return fmt.Errorf("a fee of %d microAlgos", txn.Fee)
	case txn.Group != types.Digest{} && txn.Fee != 0:
		// In the open and settle groups the node pays every fee; a payer fee
		// there would pool into the node's transactions.
		return fmt.Errorf("a fee of %d microAlgos in a group", txn.Fee)
	}
	switch txn.Type {
	case types.AssetTransferTx:
		return s.checkEscrowFunding(txn)
	case types.ApplicationCallTx:
		return s.checkEscrowCall(ctx, txn)
	default:
		return fmt.Errorf("a %s transaction", txn.Type)
	}
}

// checkEscrowFunding allows the USDC half of an open: the payer signs only
// this transfer, and the node signs the open itself. So each group's
// transfer uses up one ticket reserved in this turn and not yet funded, at
// exactly its ceiling: however the node pairs the transfers, the USDC they
// move is counted by the ledger.
func (s *payerSigner) checkEscrowFunding(txn types.Transaction) error {
	escrowAddress := crypto.GetApplicationAddress(s.deployment.EscrowAppID)
	var zero types.Address
	var noGroup types.Digest
	switch {
	case txn.XferAsset != types.AssetIndex(s.deployment.USDCAssetID):
		return fmt.Errorf("a transfer of asset %d", txn.XferAsset)
	case txn.AssetReceiver != escrowAddress:
		return fmt.Errorf("a USDC transfer to %s, not the escrow", txn.AssetReceiver)
	case txn.AssetSender != zero:
		return errors.New("a clawback")
	case txn.Group == noGroup:
		return errors.New("a USDC transfer outside an open")
	}
	return s.guard.fund(crypto.GetTxID(txn), txn.AssetAmount, uint64(txn.LastValid))
}

// escrowMethods are the escrow methods the payer signs, by ABI selector.
// Their arguments are of these types only, which decodeMethodArgs checks
// exactly.
var escrowMethods = func() map[string]abi.Method {
	methods := map[string]abi.Method{}
	for _, name := range []string{"settle", "settleLapsed", "refundInactive", "protest"} {
		method, err := escrow.MethodByName(name)
		if err != nil {
			panic(err)
		}
		for _, arg := range method.Args {
			switch arg.Type {
			case "byte[]", "uint64", "bool", "address":
			default:
				panic("escrow " + name + " takes a " + arg.Type)
			}
		}
		methods[string(method.GetSelector())] = method
	}
	return methods
}()

// checkEscrowCall allows the escrow calls of the payer's tickets, decoding
// every argument: one that does not decode is refused.
func (s *payerSigner) checkEscrowCall(ctx context.Context, txn types.Transaction) error {
	switch {
	case uint64(txn.ApplicationID) != s.deployment.EscrowAppID:
		return fmt.Errorf("a call to application %d", txn.ApplicationID)
	case txn.OnCompletion != types.NoOpOC:
		return fmt.Errorf("an application call with on-completion %d", txn.OnCompletion)
	case len(txn.ApplicationArgs) == 0:
		return errors.New("an application call without a method")
	}
	method, ok := escrowMethods[string(txn.ApplicationArgs[0])]
	if !ok {
		return fmt.Errorf("an escrow call with selector %x", txn.ApplicationArgs[0])
	}
	args, err := decodeMethodArgs(method, txn.ApplicationArgs[1:])
	if err != nil {
		return fmt.Errorf("escrow %s: %w", method.Name, err)
	}
	ticketID, err := ticketIDArg(args[0])
	if err != nil {
		return fmt.Errorf("escrow %s: %w", method.Name, err)
	}
	switch method.Name {
	case "settle":
		// asOperator, the last argument, is the operator's side.
		if asOperator, ok := args[len(args)-1].(bool); !ok || asOperator {
			return errors.New("escrow settle as the operator")
		}
		amount, ok := args[1].(uint64)
		if !ok {
			return errors.New("escrow settle without an amount")
		}
		return s.guard.settleable(ticketID, amount)
	case "protest":
		// disputeExcerpt: the response bytes a body-hash protest publishes.
		if excerpt, ok := args[4].([]byte); !ok || len(excerpt) != 0 {
			return errors.New("an escrow protest that would publish part of the response")
		}
	case "refundInactive":
		if err := s.guard.recorded(ticketID); err != nil {
			return err
		}
		return payerReceivesRefund(ctx, s.holdings, s.payer)
	}
	return s.guard.recorded(ticketID)
}

// decodeMethodArgs decodes an escrow call's arguments after its selector by
// the method's ABI types, leaving out transaction arguments, which are
// group members rather than application arguments.
func decodeMethodArgs(method abi.Method, raw [][]byte) ([]any, error) {
	var types []abi.Type
	for _, arg := range method.Args {
		if abi.IsTransactionType(arg.Type) {
			continue
		}
		t, err := arg.GetTypeObject()
		if err != nil {
			return nil, err
		}
		types = append(types, t)
	}
	if len(raw) != len(types) {
		return nil, fmt.Errorf("%d arguments, not %d", len(raw), len(types))
	}
	args := make([]any, len(raw))
	for i, t := range types {
		// The decoder reads a byte[] by its length prefix without checking
		// that the bytes it names are there.
		if t.String() == "byte[]" && (len(raw[i]) < 2 || int(binary.BigEndian.Uint16(raw[i])) != len(raw[i])-2) {
			return nil, fmt.Errorf("argument %d is not a whole byte[]", i+1)
		}
		v, err := t.Decode(raw[i])
		if err != nil {
			return nil, fmt.Errorf("argument %d: %w", i+1, err)
		}
		args[i] = normalizeABI(v)
	}
	return args, nil
}

// normalizeABI turns a decoded byte array, which the ABI package returns
// as []any of byte, into []byte. Addresses already decode to []byte.
func normalizeABI(v any) any {
	x, ok := v.([]any)
	if !ok {
		return v
	}
	out := make([]byte, len(x))
	for i, b := range x {
		c, ok := b.(byte)
		if !ok {
			return v
		}
		out[i] = c
	}
	return out
}

// ticketIDArg is a ticket ID argument as the ledger spells it: standard
// base64 of 16 bytes.
func ticketIDArg(arg any) (string, error) {
	raw, ok := arg.([]byte)
	if !ok || len(raw) != 16 {
		return "", errors.New("a ticket ID that is not 16 bytes")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
