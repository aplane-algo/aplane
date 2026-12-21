// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

// The O4 agreement harness (account overlays design, invariant O4). Three places
// classify a bounded transaction: the rendered program, the argument layout's path
// masks, and this package's planner. For every bounded2 shape and every plain1
// arrangement of the plain host, on each of its bases (Falcon-1024, Ed25519, and
// SLH-DSA-SHA2-128s with a stand-in check of its three slots; leanSPHINCS, whose
// three slots, default fee and composition are the same, would render the same
// programs under that stand-in, so it is not run again), and for every bounded3
// shape, on Falcon-1024 and Ed25519 without a cosigner and on one of the two
// with one, each under fee ceilings that take every form of its fee gate
// between them,
// the harness renders the real program, runs it in an offline interpreter on every
// transaction in a corpus under every combination of supplied, wrong and absent
// arguments, and requires the program to accept exactly when:
//
//   - the planner admits the transaction (resolveHostPlanItems returns a path),
//   - the host's rules hold on that path, as an independent model below: the
//     spending rules on the spend path (on bounded3, for a key registration,
//     the key registration rule), and on a rekey path only the rekey rule
//     (a pure rekey, and on a list shape one to a listed target), never a
//     spending rule (O11), and
//   - every slot the planner's assembly fills for that path (the required masks,
//     and a recipient or rekey-to list proof hostDerivedArgs derives) holds the
//     signer's value.
//
// Slots the planner leaves empty may hold anything: the program checks what each
// path needs and does not assert that an unused slot is empty. Mutants of the
// rendered programs are the negative control: most weaken one check, and must make
// the program accept something the planner refuses; a few change what the program
// computes, and must make it reject something the planner admits.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/witness"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/merkleallowlist"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	ed25519v1 "github.com/aplane-algo/aplane/lsig/ed25519/v1"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const (
	// agFirstValid is the round every corpus transaction starts at; no rule reads it.
	agFirstValid uint64 = 5_000
	// agReportLimit caps the disagreements printed per shape; the count is exact.
	agReportLimit = 40
)

// The renderer's labels, which the layout check and the mutants edit. A renamed
// label makes every mutant that uses it fail, never pass silently.
const (
	agRekeyLabel  = "__aplane_bounded1_rekey"
	agSpendLabel  = "__aplane_bounded1_spend"
	agAcceptLabel = "__aplane_bounded1_accept"
	agAxferLabel  = "__aplane_bounded1_effect_axfer"
	// agKeyregLabel is bounded3's key registration branch.
	agKeyregLabel   = "__aplane_bounded1_effect_keyreg"
	agCosignerLabel = "__aplane_bounded1_cosigner"
	// agCosignerFollowerLabel is the cosigner check's outcome for a later
	// transaction from the sender, its last block.
	agCosignerFollowerLabel = "__aplane_cosigner_follower"
	// agCosignerMessageLabel is the subroutine the cosigner check calls for
	// the leader's message.
	agCosignerMessageLabel = "__aplane_cosigner_msg"
	// agCosignerScannedLabel begins the cosigner check's verification, which
	// the account's first transaction in the group runs.
	agCosignerScannedLabel = "__aplane_cosigner_scanned"
	agCosignedLabel        = "__aplane_bounded1_cosigned_rekey"
	agListCombineLabel     = "__aplane_bounded1_rekey_list_combine"
	agListOrderedLabel     = "__aplane_bounded1_rekey_list_ordered"
	// A Merkle shape's listed rekey folds its proof with the allowlist's
	// combine instead of carrying its own.
	agMerkleCombineLabel = "__aplane_bounded1_merkle_combine"
	agMerkleOrderedLabel = "__aplane_bounded1_merkle_ordered"
)

var (
	agSpendingKey = bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize)
	// agEd25519SpendingKey is the Ed25519 plain host's spending key.
	agEd25519SpendingKey = bytes.Repeat([]byte{0x22}, 32)
	// agSLHDSASpendingKey is the SLH-DSA-SHA2-128s plain host's spending key.
	agSLHDSASpendingKey = bytes.Repeat([]byte{0x23}, 32)
	// agSpendingPrivateKey is the private half the rekey-to list's seed derives
	// from. The harness fakes signatures, so any fixed bytes serve.
	agSpendingPrivateKey = bytes.Repeat([]byte{0x31}, falcon1024family.PrivateKeySize)
	agCosignerKey        = bytes.Repeat([]byte{0x41}, hostmeta.DefaultCosignerPublicKeySize)
	// agEd25519CosignerKey is the Ed25519-cosigned shapes' cosigner.
	agEd25519CosignerKey = bytes.Repeat([]byte{0x42}, witness.Ed25519PublicKeySize)
	agSender             = agAddress(0xA0)
	agListedA            = agAddress(0xA1)
	agListedB            = agAddress(0xA2)
	agUnlisted           = agAddress(0xB0)
	// agRekeyTarget is on no rekey-to list.
	agRekeyTarget = agAddress(0xD1)
	// agRekeyListedA and agRekeyListedB are every list shape's rekey-to list,
	// distinct from the recipient list and from the account.
	agRekeyListedA = agAddress(0xC1)
	agRekeyListedB = agAddress(0xC2)
	// agRecipients is every list shape's recipient list, already in canonical order.
	agRecipients = agListedA.String() + "," + agListedB.String()
	// agRekeyTo is every list shape's rekey-to list, already in canonical order.
	agRekeyTo = agRekeyListedA.String() + "," + agRekeyListedB.String()
	// agRekeyTargets is the corpus's RekeyTo values: none, then each target.
	agRekeyTargets = []types.Address{{}, agRekeyTarget, agRekeyListedA, agRekeyListedB, agSender}
	// Close and clawback fields name a listed address, so no list check can be
	// what refuses them.
	agCloseTarget = agListedA
	// agGarbageProof is a rekey-to list proof of the right length that proves
	// nothing.
	agGarbageProof = bytes.Repeat([]byte{0x5A}, rekeylist.ProofSize)
)

// agCosignerKeyFor is the harness's cosigner key of a cosigner key type.
func agCosignerKeyFor(componentKeyType string) []byte {
	if componentKeyType == witness.Ed25519V1 {
		return agEd25519CosignerKey
	}
	return agCosignerKey
}

// agAddCosigner adds a cosigner of componentKeyType to a request, as the
// signer does once it resolves a reference: the key, and its type when it is
// not the default.
func agAddCosigner(params map[string]string, componentKeyType string) {
	if componentKeyType == "" {
		return
	}
	params[hostmeta.CosignerPublicKeyParameter] = hex.EncodeToString(agCosignerKeyFor(componentKeyType))
	if componentKeyType != hostmeta.DefaultCosignerComponentKeyType {
		params[hostmeta.CosignerKeyTypeParameter] = componentKeyType
	}
}

// agCosignerVerifyOp is the opcode that verifies a cosigner of
// componentKeyType.
func agCosignerVerifyOp(componentKeyType string) string {
	if componentKeyType == witness.Ed25519V1 {
		return "ed25519verify_bare"
	}
	return "falcon_verify"
}

// agCosignerVerify is the verification a cosigner of componentKeyType's check
// ends with.
func agCosignerVerify(componentKeyType string) string {
	return agCosignerVerifyOp(componentKeyType) + "\nassert\n"
}

func agAddress(b byte) types.Address {
	var a types.Address
	for i := range a {
		a[i] = b
	}
	return a
}

// agTags holds each tag agTag has computed. The sweeps ask for the same twenty
// thousand or so tags millions of times, and under the race detector hashing
// them anew took about half the mutant search's time.
var agTags sync.Map

// agTag is the modeled signature: a valid signature by key over data is this tag,
// and anything else is invalid. The fixed keys are named rather than hashed,
// which keeps millions of runs cheap; any other key is hashed in full.
func agTag(key, data []byte) []byte {
	var id string
	switch {
	case bytes.Equal(key, agSpendingKey):
		id = "spending"
	case bytes.Equal(key, agEd25519SpendingKey):
		id = "ed25519-spending"
	case bytes.Equal(key, agSLHDSASpendingKey):
		id = "slhdsa-spending"
	case bytes.Equal(key, agCosignerKey):
		id = "cosigner"
	case bytes.Equal(key, agEd25519CosignerKey):
		id = "ed25519-cosigner"
	default:
		sum := sha256.Sum256(key)
		id = string(sum[:])
	}
	input := "aplane-o4-signature/" + id + "/" + string(data)
	tag, ok := agTags.Load(input)
	if !ok {
		tag, _ = agTags.LoadOrStore(input, sha256.Sum256([]byte(input)))
	}
	sum := tag.([sha256.Size]byte)
	return sum[:]
}

// agSLHDSAOps is the SLH-DSA-SHA2-128s base with its real three-slot argument
// layout and a stand-in check of each slot. The harness models routing and
// argument placement; the real verifier over every program and corpus
// transaction is beyond the interpreter's reach, and is checked on its own
// against the primitive, the ACVP vectors and a node (lsig/slhdsa128s,
// test/integration).
type agSLHDSAOps struct{ *slhv1.Ops }

func (agSLHDSAOps) BuildVerifyTEAL(publicKey []byte) (string, error) {
	var b strings.Builder
	for slot := range slhv1.NewOps().SignatureArgLayout().Count {
		fmt.Fprintf(&b, "txn TxID\narg %d\npushbytes 0x%s\ned25519verify_bare\n", slot, hex.EncodeToString(publicKey))
		if slot > 0 {
			b.WriteString("&&\n")
		}
	}
	return b.String(), nil
}

var agHooks = avmsim.Hooks{
	Falcon1024: func(data, sig, key []byte) bool { return bytes.Equal(sig, agTag(key, data)) },
	Ed25519:    func(data, sig, key []byte) bool { return bytes.Equal(sig, agTag(key, data)) },
}

// ---- the corpus ----

type agTxn struct {
	name   string
	txn    types.Transaction
	txid   [32]byte
	fields avmsim.Txn
	// receiver is the pay or axfer recipient; hasReceiver is false for other types.
	receiver    types.Address
	hasReceiver bool
}

// agTypeEnum is the AVM's TypeEnum for each transaction type. A type the inventory
// lists and this table lacks fails the corpus, so a new type gets a decision.
var agTypeEnum = map[types.TxType]uint64{
	"": 0, types.PaymentTx: 1, types.KeyRegistrationTx: 2, types.AssetConfigTx: 3, types.AssetTransferTx: 4,
	types.AssetFreezeTx: 5, types.ApplicationCallTx: 6, types.StateProofTx: 7, types.HeartbeatTx: 8,
}

func agInventoryTypes() ([]types.TxType, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "PROTOCOL_EFFECT_INVENTORY.json"))
	if err != nil {
		return nil, err
	}
	var inventory struct {
		TransactionTypes []struct {
			Name string `json:"name"`
			Wire string `json:"wire"`
		} `json:"transaction_types"`
	}
	if err := json.Unmarshal(data, &inventory); err != nil {
		return nil, err
	}
	var out []types.TxType
	for _, entry := range inventory.TransactionTypes {
		txType := types.TxType(entry.Wire)
		if _, ok := agTypeEnum[txType]; !ok {
			return nil, fmt.Errorf("inventory transaction type %q (%s) has no TypeEnum in the harness", entry.Wire, entry.Name)
		}
		out = append(out, txType)
	}
	if len(out) < len(agTypeEnum) {
		return nil, fmt.Errorf("inventory lists %d transaction types, the harness knows %d", len(out), len(agTypeEnum))
	}
	return out, nil
}

func agAddressName(a types.Address) string {
	switch a {
	case agSender:
		return "self"
	case agListedA:
		return "listed A"
	case agListedB:
		return "listed B"
	case agUnlisted:
		return "unlisted"
	case agRekeyTarget:
		return "elsewhere"
	case agRekeyListedA:
		return "rekey list A"
	case agRekeyListedB:
		return "rekey list B"
	}
	return a.String()
}

// agCorpus is every inventory transaction type, with and without each danger
// field; pay and axfer to self, to two listed recipients and to an unlisted one,
// with zero and nonzero amounts (an axfer of zero to self is the opt-in form); a
// key registration that goes online, one that goes offline and one that gives up
// participation; and each of fees. RekeyTo is unset, a target on no list, or the first rekey-to list entry,
// so every rekey variant (pure, with an amount, another recipient, a close or
// clawback field, or another type) also reaches a list shape with a proof that
// verifies; the second entry and the account itself take the pure rekey alone.
func agCorpus(fees []uint64) ([]*agTxn, error) {
	type base struct {
		name     string
		txn      types.Transaction
		receiver *types.Address
	}
	var bases []base
	receivers := []types.Address{agSender, agListedA, agListedB, agUnlisted}
	txTypes, err := agInventoryTypes()
	if err != nil {
		return nil, err
	}
	for _, txType := range txTypes {
		switch txType {
		case types.PaymentTx:
			for _, receiver := range receivers {
				for _, amount := range []uint64{0, 1_000_000} {
					txn := types.Transaction{Type: txType}
					txn.Receiver, txn.Amount = receiver, types.MicroAlgos(amount)
					bases = append(bases, base{fmt.Sprintf("pay %d to %s", amount, agAddressName(receiver)), txn, &receiver})
				}
			}
		case types.AssetTransferTx:
			for _, receiver := range receivers {
				for _, amount := range []uint64{0, 5} {
					txn := types.Transaction{Type: txType}
					txn.XferAsset, txn.AssetReceiver, txn.AssetAmount = 31566704, receiver, amount
					bases = append(bases, base{fmt.Sprintf("axfer %d to %s", amount, agAddressName(receiver)), txn, &receiver})
				}
			}
		case types.KeyRegistrationTx:
			online := types.Transaction{Type: txType}
			online.VotePK, online.SelectionPK = types.VotePK{0x56}, types.VRFPK{0x53}
			online.StateProofPK = types.MerkleVerifier{0x50}
			online.VoteFirst, online.VoteLast, online.VoteKeyDilution = types.Round(agFirstValid), types.Round(agFirstValid+3_000_000), 1_733
			nonparticipating := types.Transaction{Type: txType}
			nonparticipating.Nonparticipation = true
			bases = append(bases, base{"keyreg online", online, nil}, base{"keyreg offline", types.Transaction{Type: txType}, nil},
				base{"keyreg nonparticipating", nonparticipating, nil})
		default:
			name := string(txType)
			if name == "" {
				name = "unknown type"
			}
			bases = append(bases, base{name, types.Transaction{Type: txType}, nil})
		}
	}
	var corpus []*agTxn
	pureOnly := map[types.Address]bool{agRekeyListedB: true, agSender: true}
	for _, b := range bases {
		pureBase := b.txn.Type == types.PaymentTx && b.txn.Amount == 0 && b.receiver != nil && *b.receiver == agSender
		for _, rekeyTo := range agRekeyTargets {
			for danger := 0; danger < 8; danger++ {
				if pureOnly[rekeyTo] && (!pureBase || danger != 0) {
					continue
				}
				for _, fee := range fees {
					{
						txn := b.txn
						txn.Sender = agSender
						txn.Fee = types.MicroAlgos(fee)
						txn.FirstValid, txn.LastValid = types.Round(agFirstValid), types.Round(agFirstValid+1_000)
						txn.GenesisID = "o4-harness"
						txn.GenesisHash = [32]byte{0x4f, 0x34}
						name := fmt.Sprintf("%s, fee %d", b.name, fee)
						if !rekeyTo.IsZero() {
							txn.RekeyTo = rekeyTo
							name += ", RekeyTo " + agAddressName(rekeyTo)
						}
						if danger&1 != 0 {
							txn.CloseRemainderTo = agCloseTarget
							name += ", CloseRemainderTo"
						}
						if danger&2 != 0 {
							txn.AssetCloseTo = agCloseTarget
							name += ", AssetCloseTo"
						}
						if danger&4 != 0 {
							txn.AssetSender = agCloseTarget
							name += ", AssetSender"
						}
						tx := &agTxn{name: name, txn: txn}
						copy(tx.txid[:], algocrypto.TransactionID(txn))
						if b.receiver != nil {
							tx.receiver, tx.hasReceiver = *b.receiver, true
						}
						tx.fields = agFields(txn, tx.txid)
						corpus = append(corpus, tx)
					}
				}
			}
		}
	}
	return corpus, nil
}

// agPureRekey is the bounded contract's pure-rekey normal form, written from the
// contract rather than read from the classifier: a zero payment to the account
// itself that rekeys it and touches no close or clawback field.
func agPureRekey(txn types.Transaction) bool {
	return txn.Type == types.PaymentTx && txn.Amount == 0 && txn.Receiver == txn.Sender && !txn.RekeyTo.IsZero() &&
		txn.CloseRemainderTo.IsZero() && txn.AssetCloseTo.IsZero() && txn.AssetSender.IsZero()
}

// agFields is what the program sees. Fields of another transaction type read as
// their zero values, as on the AVM.
func agFields(txn types.Transaction, txid [32]byte) avmsim.Txn {
	address := func(a types.Address) avmsim.Value { return avmsim.B(bytes.Clone(a[:])) }
	return avmsim.Txn{
		"TxID":             avmsim.B(bytes.Clone(txid[:])),
		"Sender":           address(txn.Sender),
		"Fee":              avmsim.U(uint64(txn.Fee)),
		"FirstValid":       avmsim.U(uint64(txn.FirstValid)),
		"LastValid":        avmsim.U(uint64(txn.LastValid)),
		"TypeEnum":         avmsim.U(agTypeEnum[txn.Type]),
		"RekeyTo":          address(txn.RekeyTo),
		"Receiver":         address(txn.Receiver),
		"Amount":           avmsim.U(uint64(txn.Amount)),
		"CloseRemainderTo": address(txn.CloseRemainderTo),
		"XferAsset":        avmsim.U(uint64(txn.XferAsset)),
		"AssetAmount":      avmsim.U(txn.AssetAmount),
		"AssetReceiver":    address(txn.AssetReceiver),
		"AssetCloseTo":     address(txn.AssetCloseTo),
		"AssetSender":      address(txn.AssetSender),
		"VotePK":           avmsim.B(bytes.Clone(txn.VotePK[:])),
		"SelectionPK":      avmsim.B(bytes.Clone(txn.SelectionPK[:])),
		"StateProofPK":     avmsim.B(bytes.Clone(txn.StateProofPK[:])),
		"VoteFirst":        avmsim.U(uint64(txn.VoteFirst)),
		"VoteLast":         avmsim.U(uint64(txn.VoteLast)),
		"VoteKeyDilution":  avmsim.U(txn.VoteKeyDilution),
		"Nonparticipation": avmsim.U(agBool(txn.Nonparticipation)),
	}
}

func agBool(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// ---- accounts ----

type agRole int

const (
	agRoleBase agRole = iota
	agRoleProof
	agRoleListProof // the rekey-to list's proof
	agRoleCosigner
)

// agState is what one argument slot holds.
type agState int

const (
	agAbsent agState = iota
	agValid
	agWrongKey     // a valid-looking signature by the other key
	agWrongMessage // the cosigner's key over the transaction ID instead of its message
	agWrongEntry   // a real proof for another listed recipient, or another rekey-to entry
	agGarbage      // a rekey-to list proof of the right length that proves nothing
	agWrongLength  // a rekey-to list proof with a sibling too many, its first 160 bytes real
)

var agStateNames = map[agState]string{
	agAbsent: "absent", agValid: "valid", agWrongKey: "wrong key", agWrongMessage: "wrong message", agWrongEntry: "wrong entry",
	agGarbage: "garbage", agWrongLength: "wrong length",
}

var agRoleNames = map[agRole]string{agRoleBase: "base", agRoleProof: "proof", agRoleListProof: "rekey proof", agRoleCosigner: "cosigner"}

type agSlot struct {
	hostmeta.ArgumentSlot
	role agRole
}

// agPlan is the expected verdict for one transaction, from the planner and the
// host model.
type agPlan struct {
	admit bool
	// why is the path when admitted, else the planner's or host model's reason.
	why string
	// planned is the planner's own verdict, before the host model: it chose a
	// path. refusal is its error kind when it did not.
	planned bool
	refusal ErrorKind
	path    hostPath
	// required marks, by slot index, the slots the signer fills on this path.
	required []bool
	// absent marks, by slot index, the slots that must be empty for the program
	// to take this path: under plus cosigned, a non-empty list proof commits the
	// rekey to the listed branch, so the cosigned path needs it empty.
	absent []bool
	// alt is a second argument set the program admits for the same transaction,
	// from the shape rather than the planner: under plus cosigned a listed target
	// may also take the cosigned path, with the cosigner and no proof. The signer
	// never sends it, since it needs one more signature.
	alt *agNeed
	// assembled is the signer's own argument vector, when admitted.
	assembled [][]byte
}

// agNeed is one argument set a path takes: the slots it needs valid, and the
// slots it needs empty.
type agNeed struct {
	required, absent []bool
}

// satisfiedBy reports whether an argument set meets the need.
func (n agNeed) satisfiedBy(states []agState) bool {
	for s, state := range states {
		if n.required[s] && state != agValid {
			return false
		}
		if n.absent != nil && n.absent[s] && state != agAbsent {
			return false
		}
	}
	return true
}

// wants is the plan's verdict on an argument set.
func (p *agPlan) wants(states []agState) bool {
	if !p.admit {
		return false
	}
	return agNeed{required: p.required, absent: p.absent}.satisfiedBy(states) || (p.alt != nil && p.alt.satisfiedBy(states))
}

type agAccount struct {
	// shape is the account's bounded2 or bounded3 shape. A plain1 arrangement
	// has none of its own: its shape carries only the rekey setting and the
	// cosigner, and plain is set.
	shape       plainhost.Shape
	plain       bool
	name        string
	spendingKey []byte
	// maxFee and keyregMaxFee are the account's fee ceilings, nil for none: a
	// bounded2 account's is its base's default, which every bounded2 harness
	// shape takes, and a bounded3 account's are its spec's. corpus is the
	// transactions the account is run on, with fees around them.
	maxFee, keyregMaxFee *uint64
	corpus               []*agTxn
	teal                 string
	program              *avmsim.Program
	metadata             *hostmeta.Metadata
	keyMaterial          *coresigning.KeyMaterial
	// snapshot is the planner's view of the account, as the signer scans it.
	snapshot    PlannerRuntimeSnapshot
	cosignerKey []byte
	listed      map[types.Address]bool
	// proofs holds the list's proof for each listed recipient.
	proofs map[types.Address][]byte
	// rekeyListed and rekeyProofs are the rekey-to list and its proofs, and
	// listProofIndex is the proof's slot, or -1 without a list.
	rekeyListed    map[types.Address]bool
	rekeyProofs    map[types.Address][]byte
	listProofIndex int
	slots          []agSlot
	plans          []agPlan
}

func agParams(shape plainhost.Shape) map[string]string {
	spend := make([]string, len(shape.Spend))
	for i, effect := range shape.Spend {
		spend[i] = string(effect)
	}
	params := map[string]string{
		boundary.ParameterSpendEffects:   strings.Join(spend, ","),
		boundary.ParameterRekeyAuthority: shape.Rekey,
	}
	if shape.Encoding != "" {
		params[boundary.ParameterRecipients] = agRecipients
		params[boundary.ParameterListEncoding] = shape.Encoding
	}
	if shape.AnyRecipient {
		params[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
	}
	agAddCosigner(params, shape.Cosigner)
	agAddCosignerScope(params, shape.Arrangement)
	if shape.HasRekeyList() {
		params[boundary.ParameterRekeyTo] = agRekeyTo
	}
	return params
}

// agAddCosignerScope adds an arrangement's cosigner scope to a request when it
// narrows the cosigner to rekeys.
func agAddCosignerScope(params map[string]string, arrangement plainhost.Arrangement) {
	if arrangement.CosignerScope != "" {
		params[boundary.ParameterCosignerScope] = arrangement.CosignerScope
	}
}

// agFeeForm is a bounded3 account's fee ceilings, each nil for none, which
// select one of its fee gate's four forms.
type agFeeForm struct {
	name                 string
	maxFee, keyregMaxFee *uint64
}

// agFeeForms is the four forms over a transfer ceiling and a keyreg ceiling,
// none first.
func agFeeForms(maxFee, keyregMaxFee uint64) []agFeeForm {
	return []agFeeForm{
		{name: "no fee limit"},
		{name: "transfer fee limit", maxFee: &maxFee},
		{name: "keyreg fee limit", keyregMaxFee: &keyregMaxFee},
		{name: "both fee limits", maxFee: &maxFee, keyregMaxFee: &keyregMaxFee},
	}
}

// agList is the Merkle list every list shape is built over, with its proofs
// built once: the tree has 65,536 leaves, so building it per shape is slow. It
// also holds the rekey-to list every "only these" shape is built over, under the
// harness's spending key, with its root and proofs.
type agList struct {
	recipients string
	proof      map[types.Address][]byte
	rekeyRoot  string
	rekeyProof map[types.Address][]byte
}

func newAgList() (*agList, error) {
	list := &agList{recipients: agRecipients, proof: map[types.Address][]byte{}, rekeyProof: map[types.Address][]byte{}}
	for _, listed := range []types.Address{agListedA, agListedB} {
		proof, err := merkleallowlist.ProofForAddressParam(agRecipients, listed)
		if err != nil {
			return nil, err
		}
		list.proof[listed] = proof
	}
	rekeyList, err := rekeylist.FromSpendingKey(agSpendingPrivateKey, []types.Address{agRekeyListedA, agRekeyListedB})
	if err != nil {
		return nil, err
	}
	defer rekeyList.Zero()
	root := rekeyList.Root()
	list.rekeyRoot = hex.EncodeToString(root[:])
	for _, listed := range []types.Address{agRekeyListedA, agRekeyListedB} {
		proof, ok := rekeyList.Proof(listed)
		if !ok || len(proof) != rekeylist.ProofSize || !rekeylist.Verify(listed, proof, root) {
			return nil, fmt.Errorf("the harness's rekey-to list has no verifying proof for %s", agAddressName(listed))
		}
		list.rekeyProof[listed] = proof
	}
	return list, nil
}

// proofs returns the list's proofs for an account's stored recipients, which must
// be the harness's list.
func (list *agList) proofs(stored string) (map[types.Address][]byte, error) {
	if stored != list.recipients {
		return nil, fmt.Errorf("stored recipients %q are not the harness's list %q", stored, list.recipients)
	}
	return list.proof, nil
}

// agHost is what the harness needs of a key type that builds a bounded program:
// the plain host, on either base.
type agHost interface {
	ResolveInstance(map[string]string) (*lsigprovider.Instance, error)
	PrepareRekeyList([]byte, map[string]string) (map[string]string, error)
	GenerateTEAL([]byte, map[string]string) (string, error)
	BuildHostMetadata([]byte, map[string]string, []byte) (*hostmeta.Metadata, error)
	KeyType() string
	BaseKeyType() string
}

// agSpec is one account the harness builds: a plain host's bounded2 or bounded3
// shape or its plain1 arrangement, on one base.
type agSpec struct {
	shape       plainhost.Shape
	name        string
	params      map[string]string
	plain       bool
	spendingKey []byte
	// fees is a bounded3 shape's ceilings.
	fees agFeeForm
}

func agShapeSpec(base string, spendingKey []byte, shape plainhost.Shape) agSpec {
	return agSpec{shape: shape, name: base + " " + shape.Descriptor(), params: agParams(shape), spendingKey: spendingKey}
}

// agKeyregSpec is a bounded3 shape under one fee form.
func agKeyregSpec(base string, spendingKey []byte, shape plainhost.Shape, fees agFeeForm) agSpec {
	spec := agShapeSpec(base, spendingKey, shape)
	spec.name += " " + fees.name
	spec.fees = fees
	if fees.maxFee != nil {
		spec.params[boundary.ParameterMaxFee] = fmt.Sprint(*fees.maxFee)
	}
	if fees.keyregMaxFee != nil {
		spec.params[boundary.ParameterKeyregMaxFee] = fmt.Sprint(*fees.keyregMaxFee)
	}
	return spec
}

// agPlainSpec is a plain host arrangement. Its shape holds only what the shared
// code reads: the rekey setting and the cosigner. It has no recipient list
// and no spend effects, and the rekey-to list is the harness's.
func agPlainSpec(base string, spendingKey []byte, arrangement plainhost.Arrangement) agSpec {
	params := map[string]string{boundary.ParameterRekeyAuthority: arrangement.Rekey}
	agAddCosigner(params, arrangement.Cosigner)
	agAddCosignerScope(params, arrangement)
	if arrangement.Rekey == boundary.RekeyOnlyThese || arrangement.Rekey == boundary.RekeyPlusCosigned {
		params[boundary.ParameterRekeyTo] = agRekeyTo
	}
	name := fmt.Sprintf("plain %s rekey=%s cosigner=%s", base, arrangement.Rekey, cmp.Or(arrangement.Cosigner, "none"))
	if arrangement.CosignerScope != "" {
		name += " scope=" + arrangement.CosignerScope
	}
	return agSpec{
		shape:       plainhost.Shape{Arrangement: arrangement},
		name:        name,
		params:      params,
		plain:       true,
		spendingKey: spendingKey,
	}
}

func agBuildAccount(provider agHost, list *agList, spec agSpec, corpus []*agTxn) (*agAccount, error) {
	shape, name := spec.shape, spec.name
	// Generation resolves the request first and then uses, and persists, only the
	// resolved values; the harness does the same.
	instance, err := provider.ResolveInstance(spec.params)
	if err != nil {
		return nil, fmt.Errorf("%s: ResolveInstance: %w", name, err)
	}
	// Generation adds the rekey-to list's root once the keypair exists, renders
	// with it, and persists it; a shape without a list is unchanged.
	params, err := provider.PrepareRekeyList(agSpendingPrivateKey, instance.Values)
	if err != nil {
		return nil, fmt.Errorf("%s: PrepareRekeyList: %w", name, err)
	}
	teal, err := provider.GenerateTEAL(spec.spendingKey, params)
	if err != nil {
		return nil, fmt.Errorf("%s: GenerateTEAL: %w", name, err)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		return nil, fmt.Errorf("%s: assemble: %w", name, err)
	}
	// The bytecode length only feeds generation's resource backstop; the harness
	// runs the source, so a placeholder of a realistic size stands in for it.
	metadata, err := provider.BuildHostMetadata(spec.spendingKey, params, make([]byte, 3_000))
	if err != nil {
		return nil, fmt.Errorf("%s: BuildHostMetadata: %w", name, err)
	}
	wantContract, maxFee, keyregMaxFee := shape.Contract(), spec.fees.maxFee, spec.fees.keyregMaxFee
	switch {
	case spec.plain:
		wantContract = hostmeta.PlainContract
	case wantContract == hostmeta.Bounded2Contract:
		maxFee = new(agDefaultMaxFee(provider.BaseKeyType()))
	}
	if metadata.Contract != wantContract {
		return nil, fmt.Errorf("%s: contract %s, want %s", name, metadata.Contract, wantContract)
	}
	if !spec.plain && (!agSameFee(metadata.Bounds.MaxFee, maxFee) || !agSameFee(metadata.Bounds.KeyregMaxFee, keyregMaxFee)) {
		return nil, fmt.Errorf("%s: stored fee ceilings %v/%v differ from the harness's", name, metadata.Bounds.MaxFee, metadata.Bounds.KeyregMaxFee)
	}
	a := &agAccount{
		shape: shape, plain: spec.plain, name: name, spendingKey: spec.spendingKey, maxFee: maxFee, keyregMaxFee: keyregMaxFee,
		corpus: corpus, teal: teal, program: program, metadata: metadata,
		keyMaterial: &coresigning.KeyMaterial{
			Type: provider.KeyType(), BaseKeyType: provider.BaseKeyType(), PublicKey: spec.spendingKey,
			Value:      &coresigning.LsigKeyMaterial{PrivateKey: agSpendingPrivateKey},
			Parameters: params, Host: metadata,
		},
		snapshot: PlannerRuntimeSnapshot{KeyMetadata: map[string]PlannerKeyMetadata{agSender.String(): {
			BaseKeyType: provider.BaseKeyType(), PublicKeyHex: hex.EncodeToString(spec.spendingKey),
			Parameters: params, Host: metadata,
		}}},
		listed: map[types.Address]bool{}, proofs: map[types.Address][]byte{},
		rekeyListed: map[types.Address]bool{}, rekeyProofs: map[types.Address][]byte{}, listProofIndex: -1,
	}
	if len(metadata.RuntimeArgs) != 0 {
		return nil, fmt.Errorf("%s: the harness does not model runtime arguments", name)
	}
	if metadata.Cosigner != nil {
		if a.cosignerKey, err = hex.DecodeString(metadata.Cosigner.PublicKeyHex); err != nil {
			return nil, err
		}
		if !bytes.Equal(a.cosignerKey, agCosignerKeyFor(metadata.Cosigner.ComponentKeyType)) {
			return nil, fmt.Errorf("%s: stored cosigner key differs from the requested one", name)
		}
		if metadata.Cosigner.RequiresPath(hostmeta.PathSpend) != (shape.CosignerScope != boundary.CosignerScopeRekeyOnly) {
			return nil, fmt.Errorf("%s: the cosigner is required on %v, against its scope", name, metadata.Cosigner.RequiredOn)
		}
	}
	if shape.Encoding != "" {
		for _, listed := range []types.Address{agListedA, agListedB} {
			a.listed[listed] = true
		}
		if shape.Encoding == boundary.EncodingMerkle {
			if a.proofs, err = list.proofs(params[boundary.ParameterRecipients]); err != nil {
				return nil, err
			}
		}
	}
	if shape.HasRekeyList() != (metadata.RekeyList != nil) {
		return nil, fmt.Errorf("%s: rekey %s with rekey-to list metadata %+v", name, shape.Rekey, metadata.RekeyList)
	}
	if metadata.RekeyList != nil {
		// The account must hold the harness's list under the harness's key: the
		// planner rebuilds it from both, and the program compiled its root.
		switch {
		case params[boundary.ParameterRekeyTo] != agRekeyTo:
			return nil, fmt.Errorf("%s: stored rekey-to list %q is not the harness's %q", name, params[boundary.ParameterRekeyTo], agRekeyTo)
		case params[hostmeta.RekeyListRootParameter] != list.rekeyRoot || metadata.RekeyList.RootHex != list.rekeyRoot:
			return nil, fmt.Errorf("%s: stored rekey-to list root %s (metadata %s) is not the harness's %s",
				name, params[hostmeta.RekeyListRootParameter], metadata.RekeyList.RootHex, list.rekeyRoot)
		}
		for _, listed := range []types.Address{agRekeyListedA, agRekeyListedB} {
			a.rekeyListed[listed] = true
		}
		a.rekeyProofs = list.rekeyProof
	}
	derivedKinds := map[string]string{}
	for _, arg := range metadata.DerivedArgs {
		derivedKinds[arg.Name] = arg.Kind
	}
	for _, slot := range metadata.ArgumentLayout {
		s := agSlot{ArgumentSlot: slot}
		switch slot.Source {
		case hostmeta.ArgSourceBaseSignature:
			s.role = agRoleBase
		case hostmeta.ArgSourceDerived:
			switch kind := derivedKinds[slot.Name]; kind {
			case hostmeta.DerivedArgMerkleProof:
				s.role = agRoleProof
			case hostmeta.DerivedArgRekeyListProof:
				s.role = agRoleListProof
				a.listProofIndex = slot.Index
			default:
				return nil, fmt.Errorf("%s: derived slot %q has kind %q the harness does not model", name, slot.Name, kind)
			}
		case hostmeta.ArgSourceCosigner:
			s.role = agRoleCosigner
		default:
			return nil, fmt.Errorf("%s: slot %q has source %q the harness does not model", name, slot.Name, slot.Source)
		}
		if slot.Index != len(a.slots) {
			return nil, fmt.Errorf("%s: slot %q has index %d, want %d", name, slot.Name, slot.Index, len(a.slots))
		}
		a.slots = append(a.slots, s)
	}
	if (metadata.RekeyList != nil) != (a.listProofIndex >= 0) {
		return nil, fmt.Errorf("%s: rekey-to list proof slot %d with rekey-to list metadata %+v", name, a.listProofIndex, metadata.RekeyList)
	}
	derivedMemo := map[string]agDerived{}
	for _, tx := range corpus {
		plan, err := a.plan(tx, derivedMemo)
		if err != nil {
			return nil, fmt.Errorf("%s / %s: %w", name, tx.name, err)
		}
		a.plans = append(a.plans, plan)
	}
	return a, nil
}

func agSameFee(a, b *uint64) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

type agDerived struct {
	values map[string][]byte
	err    *ServiceError
}

// agHostRule is the host's spending rules, written from the shape rather than read
// from the program: the recipient must be the account itself or on its list. It
// returns "" when that holds. No
// spending rule applies on a rekey path (O11), so only the spend path calls it.
func (a *agAccount) agHostRule(tx *agTxn) string {
	// A plain host has no host rules: every transaction without RekeyTo is a
	// spend, closes, clawback and every type included.
	if a.plain {
		return ""
	}
	if tx.txn.Type == types.KeyRegistrationTx {
		return a.agKeyregRule(tx)
	}
	if a.shape.Encoding != "" {
		if !tx.hasReceiver {
			return "host: a spend with no recipient"
		}
		if tx.receiver != tx.txn.Sender && !a.listed[tx.receiver] {
			return "host: recipient is not on the list"
		}
	}
	return ""
}

// agKeyregRule is a bounded account's rule for a key registration that does not
// set RekeyTo, written from the contract rather than read from the program or
// the planner: only bounded3 takes one, with no close or clawback field, never
// one that gives up participation for good, and within the keyreg ceiling when
// the account has one. It returns "" when the rule admits the transaction.
func (a *agAccount) agKeyregRule(tx *agTxn) string {
	txn := tx.txn
	switch {
	case !agHasEffect(a, txeffects.SpendEffectKeyreg):
		return "host: the account takes no key registrations"
	case !txn.CloseRemainderTo.IsZero() || !txn.AssetCloseTo.IsZero() || !txn.AssetSender.IsZero():
		return "host: a close or clawback field"
	case txn.Nonparticipation:
		return "host: a nonparticipating key registration"
	case !a.feeWithinCeiling(tx):
		return "host: the fee is over the ceiling"
	}
	return ""
}

// agRekeyRule is the host's rule for a transaction that sets RekeyTo, written from
// the shape rather than read from the program or the planner: within the fee
// ceiling, a spending-key shape takes any pure rekey, a list shape only a pure
// rekey to a target on its list, and a refused shape none. On the listed path the
// program must also be shown that target's proof, which the plan requires in its
// slot. No spending rule (allowlist, cosigner) applies (O11). It returns
// "" when the rule admits the transaction.
func (a *agAccount) agRekeyRule(tx *agTxn) string {
	switch {
	case !a.feeWithinCeiling(tx):
		return "host: the fee is over the ceiling"
	case !agPureRekey(tx.txn):
		return "host: not a pure rekey"
	}
	switch a.shape.Rekey {
	case boundary.RekeySpendingKey, boundary.RekeyPlusCosigned:
		// Plus cosigned takes a listed target with its proof and any target with
		// the cosigner; the plan says which arguments.
		return ""
	case boundary.RekeyOnlyThese:
		if a.rekeyListed[tx.txn.RekeyTo] {
			return ""
		}
		return "host: the rekey target is not on the rekey-to list"
	}
	return "host: the account refuses rekeys"
}

// agKeyregMaxFee is the bounded3 accounts' keyreg ceiling where they have one:
// an incentive-eligible registration's 2,000,000 over the default ceiling.
const agKeyregMaxFee = 2_000_000 + boundary.DefaultMaxFee

// agDefaultMaxFee is each base's default fee ceiling, stated here rather than
// read from the program or its metadata.
func agDefaultMaxFee(baseKeyType string) uint64 {
	if baseKeyType == "aplane.slhdsa128s.v1" {
		return slhv1.DefaultMaxFee
	}
	return boundary.DefaultMaxFee
}

// feeWithinCeiling is the account's fee ceiling for the transaction's type: on
// bounded3 a key registration's own, and max_fee for everything else. A plain
// host has none, and a bounded3 account may have neither.
func (a *agAccount) feeWithinCeiling(tx *agTxn) bool {
	ceiling := a.maxFee
	if tx.txn.Type == types.KeyRegistrationTx && a.shape.Contract() == hostmeta.Bounded3Contract {
		ceiling = a.keyregMaxFee
	}
	return ceiling == nil || uint64(tx.txn.Fee) <= *ceiling
}

// agRequests is the one request the planner sees for each corpus transaction.
var agRequests = []signerapi.SignRequest{{AuthAddress: agSender.String()}}

func (a *agAccount) plan(tx *agTxn, derivedMemo map[string]agDerived) (agPlan, error) {
	items, planErr := resolveHostPlanItems(a.snapshot, agRequests, []types.Transaction{tx.txn}, nil, nil)
	if planErr != nil {
		if planErr.Kind != ErrorBadRequest && planErr.Kind != ErrorRekeyTargetNotListed {
			return agPlan{}, fmt.Errorf("resolveHostPlanItems failed internally (%s): %s", planErr.Kind, planErr.Message)
		}
		return agPlan{why: "planner: " + planErr.Message, refusal: planErr.Kind}, nil
	}
	if len(items) != 1 || items[0] == nil {
		return agPlan{}, fmt.Errorf("the planner does not plan the account as bounded")
	}
	item := items[0]
	path := item.Path
	switch path {
	case hostPathPureSpend:
		if reason := a.agHostRule(tx); reason != "" {
			return agPlan{why: reason, planned: true, path: path}, nil
		}
	case hostPathSpendingKeyRekey, hostPathListedRekey:
		if reason := a.agRekeyRule(tx); reason != "" {
			return agPlan{why: reason, planned: true, path: path}, nil
		}
	default:
		return agPlan{}, fmt.Errorf("the planner chose path %q the harness does not model", path)
	}
	// hostDerivedArgs depends only on the path, the type and the recipient, and
	// on a listed rekey the target, and building a Merkle proof is slow, so its
	// results are shared across the corpus.
	key := fmt.Sprintf("%s/%s/%s/%v", path, tx.txn.Type, tx.receiver, tx.receiver == tx.txn.Sender)
	if path == hostPathListedRekey {
		key += "/" + tx.txn.RekeyTo.String()
	}
	derived, ok := derivedMemo[key]
	if !ok {
		values, err := hostDerivedArgs(tx.txn, a.keyMaterial, a.metadata, path)
		derived = agDerived{values: values, err: err}
		derivedMemo[key] = derived
	}
	if derived.err != nil {
		return agPlan{why: "planner derived arguments: " + derived.err.Message, planned: true, refusal: derived.err.Kind, path: path}, nil
	}
	plan := agPlan{admit: true, why: string(path), planned: true, path: path, required: make([]bool, len(a.slots))}
	var base [][]byte
	var cosignerSignature []byte
	for _, slot := range a.slots {
		rule := hostSlotRule(slot.ArgumentSlot, path)
		switch rule {
		case hostmeta.ArgRequired, hostmeta.ArgOptional, hostmeta.ArgForbidden:
		default:
			return agPlan{}, fmt.Errorf("slot %q has no rule on path %s", slot.Name, path)
		}
		switch slot.role {
		case agRoleBase:
			base = append(base, a.value(slot, agValid, tx))
			plan.required[slot.Index] = rule == hostmeta.ArgRequired
		case agRoleProof, agRoleListProof:
			filled := derived.values[slot.Name]
			plan.required[slot.Index] = rule == hostmeta.ArgRequired || len(filled) != 0
			if len(filled) != 0 && !bytes.Equal(filled, a.value(slot, agValid, tx)) {
				return agPlan{}, fmt.Errorf("the signer's %s differs from the list's proof for this transaction", agRoleNames[slot.role])
			}
			// The rekey rule admits a listed rekey only with the target's proof,
			// so the plan must require it, whatever the mask says.
			if slot.role == agRoleListProof && path == hostPathListedRekey && !plan.required[slot.Index] {
				return agPlan{}, fmt.Errorf("the planner does not require the rekey-to list proof on a listed rekey")
			}
		case agRoleCosigner:
			plan.required[slot.Index] = rule == hostmeta.ArgRequired
			if plan.required[slot.Index] {
				cosignerSignature = a.value(slot, agValid, tx)
			}
		}
	}
	assembled, assembleErr := assembleHostArgsWithCosigner(a.metadata, item, leaderOnly{}, base, derived.values, cosignerSignature)
	if assembleErr != nil {
		return agPlan{}, fmt.Errorf("the signer's assembly failed: %s", assembleErr.Message)
	}
	plan.assembled = assembled
	if a.shape.Rekey == boundary.RekeyPlusCosigned {
		emptyProof := make([]bool, len(a.slots))
		emptyProof[a.listProofIndex] = true
		switch path {
		case hostPathSpendingKeyRekey:
			plan.absent = emptyProof
		case hostPathListedRekey:
			alt := agNeed{required: make([]bool, len(a.slots)), absent: emptyProof}
			for _, slot := range a.slots {
				alt.required[slot.Index] = slot.role == agRoleBase || slot.role == agRoleCosigner
			}
			plan.alt = &alt
		}
	}
	return plan, nil
}

// value is what a slot holds in a state, or nil when the state does not exist
// for this transaction (no valid proof for a recipient or rekey target that is not listed).
func (a *agAccount) value(slot agSlot, state agState, tx *agTxn) []byte {
	// The cosigner signs the signer's own cosigner message for the
	// transaction, which the harness runs ungrouped: it leads itself, so the
	// message binds its own ID.
	cosignerMessage := func() []byte {
		digest := message.Message(tx.txid, 0)
		return digest[:]
	}
	switch {
	case state == agAbsent:
		return []byte{}
	case slot.role == agRoleBase && state == agValid:
		return agTag(a.spendingKey, tx.txid[:])
	case slot.role == agRoleBase && state == agWrongKey:
		return agTag(agCosignerKey, tx.txid[:])
	case slot.role == agRoleCosigner && state == agValid:
		return agTag(a.cosignerKey, cosignerMessage())
	case slot.role == agRoleCosigner && state == agWrongKey:
		return agTag(a.spendingKey, cosignerMessage())
	case slot.role == agRoleCosigner && state == agWrongMessage:
		return agTag(a.cosignerKey, tx.txid[:])
	case slot.role == agRoleProof && state == agValid:
		if !tx.hasReceiver {
			return nil
		}
		return a.proofs[tx.receiver]
	case slot.role == agRoleProof && state == agWrongEntry:
		if tx.hasReceiver && tx.receiver == agListedA {
			return a.proofs[agListedB]
		}
		return a.proofs[agListedA]
	case slot.role == agRoleListProof && state == agValid:
		return a.rekeyProofs[tx.txn.RekeyTo]
	case slot.role == agRoleListProof && state == agWrongEntry:
		if tx.txn.RekeyTo == agRekeyListedA {
			return a.rekeyProofs[agRekeyListedB]
		}
		return a.rekeyProofs[agRekeyListedA]
	case slot.role == agRoleListProof && state == agGarbage:
		return agGarbageProof
	case slot.role == agRoleListProof && state == agWrongLength:
		// The target's own proof when it has one, so only the length is wrong.
		proof, ok := a.rekeyProofs[tx.txn.RekeyTo]
		if !ok {
			proof = a.rekeyProofs[agRekeyListedA]
		}
		return append(bytes.Clone(proof), agGarbageProof[:32]...)
	}
	return nil
}

// states lists the states worth sending in a slot for this transaction.
func (a *agAccount) states(slot agSlot, tx *agTxn) []agState {
	var candidates []agState
	switch slot.role {
	case agRoleBase:
		candidates = []agState{agValid, agWrongKey, agAbsent}
	case agRoleCosigner:
		candidates = []agState{agValid, agWrongKey, agWrongMessage, agAbsent}
	case agRoleProof:
		candidates = []agState{agValid, agWrongEntry, agAbsent}
	case agRoleListProof:
		candidates = []agState{agValid, agWrongEntry, agGarbage, agWrongLength, agAbsent}
	}
	var out []agState
	for _, state := range candidates {
		if a.value(slot, state, tx) != nil {
			out = append(out, state)
		}
	}
	return out
}

var agFixture struct {
	once     sync.Once
	err      error
	accounts []*agAccount
}

func agLoad(t *testing.T) []*agAccount {
	t.Helper()
	agFixture.once.Do(func() {
		falcon1024.RegisterClient()
		// Each base's bounded2 and plain accounts run on a corpus whose fees sit
		// around its own default ceiling; bounded3 accounts run on one whose fees
		// sit around both of the ceilings of their fee forms, and at 0.
		corpora := map[uint64][]*agTxn{}
		for _, maxFee := range []uint64{boundary.DefaultMaxFee, slhv1.DefaultMaxFee} {
			corpus, err := agCorpus([]uint64{1_000, maxFee, maxFee + 1})
			if err != nil {
				agFixture.err = err
				return
			}
			corpora[maxFee] = corpus
		}
		keyregCorpus, err := agCorpus([]uint64{0, boundary.DefaultMaxFee, boundary.DefaultMaxFee + 1, agKeyregMaxFee, agKeyregMaxFee + 1})
		if err != nil {
			agFixture.err = err
			return
		}
		forms := agFeeForms(boundary.DefaultMaxFee, agKeyregMaxFee)
		list, err := newAgList()
		if err != nil {
			agFixture.err = err
			return
		}
		falconPlain, err := plainhost.Wrap(falcon1024v1.NewProvider(), plainhost.Base{OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
		if err != nil {
			agFixture.err = err
			return
		}
		ed25519Plain, err := plainhost.Wrap(ed25519v1.NewProvider(), plainhost.Base{OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
		if err != nil {
			agFixture.err = err
			return
		}
		// SLH-DSA-SHA2-128s v1's plain program over the stand-in operations.
		slh := slhv1.NewProvider()
		slhPlain, err := plainhost.Wrap(composeddsa.NewComposedDSA(composeddsa.Config{
			KeyType: slh.KeyType(), BaseKeyType: slh.BaseKeyType(), FamilyName: slh.RoutingFamily(),
			Version: slh.Version(), DisplayName: slh.DisplayName(), Description: slh.Description(),
			Ops: agSLHDSAOps{slhv1.NewOps()}, SaltStyle: slh.SaltStyle(), OpcodeProfile: slh.LogicSigOpcodeProfile(),
		}), plainhost.Base{OpcodeCeiling: slhv1.HostOpcodeCeiling, DefaultMaxFee: slhv1.DefaultMaxFee})
		if err != nil {
			agFixture.err = err
			return
		}
		type build struct {
			host   agHost
			spec   agSpec
			corpus []*agTxn
		}
		var builds []build
		shapeBuild := func(host agHost, spec agSpec) build {
			return build{host, spec, corpora[agDefaultMaxFee(host.BaseKeyType())]}
		}
		var keyregShapes, cosignedKeyregShapes, cosignedPolicies int
		var cosignedPolicy string
		for _, shape := range plainhost.Shapes() {
			switch {
			case shape.Contract() == hostmeta.Bounded2Contract:
				builds = append(builds,
					shapeBuild(falconPlain, agShapeSpec("falcon1024", agSpendingKey, shape)),
					shapeBuild(ed25519Plain, agShapeSpec("ed25519", agEd25519SpendingKey, shape)),
					shapeBuild(slhPlain, agShapeSpec("slhdsa128s", agSLHDSASpendingKey, shape)))
			case shape.Cosigner != "":
				// A cosigned shape runs on one base, Falcon-1024 and Ed25519
				// taking turns by run of the eight spend sets: the base reaches
				// only the spending signature, which the shapes without a
				// cosigner cover on both. The turn also moves with the policy,
				// so every arrangement meets both bases. Within each run every
				// fee form comes round twice.
				if policy := shape.Policy(); policy != cosignedPolicy {
					cosignedPolicy = policy
					cosignedPolicies++
				}
				host, base, spendingKey := falconPlain, "falcon1024", agSpendingKey
				if (cosignedKeyregShapes/8+cosignedPolicies)%2 == 1 {
					host, base, spendingKey = ed25519Plain, "ed25519", agEd25519SpendingKey
				}
				turn := cosignedKeyregShapes + cosignedKeyregShapes/8
				builds = append(builds, build{host, agKeyregSpec(base, spendingKey, shape, forms[turn%len(forms)]), keyregCorpus})
				cosignedKeyregShapes++
			default:
				// The fee gate is the same on every base, so each shape takes one
				// form on each of two bases, and every form comes round on each;
				// a shape that takes key registrations alone takes all four on
				// Ed25519. The shapes come in runs of the eight spend sets, so
				// the forms also turn with each run, and each meets spend sets
				// with and without a pay.
				turn := keyregShapes + keyregShapes/8
				builds = append(builds,
					build{falconPlain, agKeyregSpec("falcon1024", agSpendingKey, shape, forms[(turn+2)%len(forms)]), keyregCorpus})
				ed25519Forms := []agFeeForm{forms[turn%len(forms)]}
				if len(shape.Spend) == 1 {
					ed25519Forms = forms
				}
				for _, form := range ed25519Forms {
					builds = append(builds, build{ed25519Plain, agKeyregSpec("ed25519", agEd25519SpendingKey, shape, form), keyregCorpus})
				}
				keyregShapes++
			}
		}
		for _, arrangement := range plainhost.Arrangements() {
			builds = append(builds,
				shapeBuild(falconPlain, agPlainSpec("falcon1024", agSpendingKey, arrangement)),
				shapeBuild(ed25519Plain, agPlainSpec("ed25519", agEd25519SpendingKey, arrangement)),
				shapeBuild(slhPlain, agPlainSpec("slhdsa128s", agSLHDSASpendingKey, arrangement)))
		}
		accounts := make([]*agAccount, len(builds))
		errs := make([]error, len(builds))
		var wg sync.WaitGroup
		for i, b := range builds {
			wg.Add(1)
			go func() {
				defer wg.Done()
				accounts[i], errs[i] = agBuildAccount(b.host, list, b.spec, b.corpus)
			}()
		}
		wg.Wait()
		agFixture.accounts, agFixture.err = accounts, errors.Join(errs...)
	})
	if agFixture.err != nil {
		t.Fatal(agFixture.err)
	}
	return agFixture.accounts
}

// ---- running ----

// agRun is one program run: the arguments sent, in the padded form (every slot
// present) or the trimmed form the signer sends (trailing empty slots dropped).
type agRun struct {
	tx      *agTxn
	plan    *agPlan
	states  []agState
	trimmed bool
	got     bool
	fault   error
	want    bool
}

func (r agRun) argsName(a *agAccount) string {
	parts := make([]string, len(r.states))
	for i, state := range r.states {
		parts[i] = agRoleNames[a.slots[i].role] + " " + agStateNames[state]
	}
	form := "padded"
	if r.trimmed {
		form = "trimmed"
	}
	return strings.Join(parts, ", ") + " (" + form + ")"
}

func (r agRun) String(a *agAccount) string {
	verdict := map[bool]string{true: "accepts", false: "rejects"}
	fault := ""
	if r.fault != nil {
		fault = fmt.Sprintf(" (%v)", r.fault)
	}
	return fmt.Sprintf("%s / %s / %s: program %s%s, expected %s (%s)",
		a.name, r.tx.name, r.argsName(a), verdict[r.got], fault, verdict[r.want], r.plan.why)
}

func agTrim(args [][]byte) [][]byte {
	for len(args) > 0 && len(args[len(args)-1]) == 0 {
		args = args[:len(args)-1]
	}
	return args
}

func agExec(t *testing.T, a *agAccount, program *avmsim.Program, tx *agTxn, args [][]byte) (bool, error) {
	ok, err := program.Run(tx.fields, args, agHooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		// An interpreter limit is not a rejection: reading it as one would let
		// every negative case pass on a path the interpreter cannot run.
		t.Fatalf("%s / %s: the program reached something the interpreter cannot run: %v", a.name, tx.name, err)
	}
	if errors.Is(err, avmsim.ErrReject) {
		err = nil
	}
	return ok && err == nil, err
}

// agCompare runs program on every corpus transaction under every argument set,
// in both forms, and passes each run to observe. It stops when observe returns
// false, and returns the number of runs.
func agCompare(t *testing.T, a *agAccount, program *avmsim.Program, corpus []*agTxn, observe func(agRun) bool) int {
	runs := 0
	for i, tx := range corpus {
		plan := &a.plans[i]
		options := make([][]agState, len(a.slots))
		values := make([][][]byte, len(a.slots))
		for s, slot := range a.slots {
			options[s] = a.states(slot, tx)
			for _, state := range options[s] {
				values[s] = append(values[s], a.value(slot, state, tx))
			}
		}
		// A base signature's slots carry one signature, which the signer fills
		// together, so they take the first base slot's state together.
		leader := make([]int, len(a.slots))
		firstBase := -1
		for s, slot := range a.slots {
			leader[s] = s
			if slot.role == agRoleBase {
				if firstBase < 0 {
					firstBase = s
				}
				leader[s] = firstBase
			}
		}
		choice := make([]int, len(a.slots))
		for {
			states := make([]agState, len(a.slots))
			args := make([][]byte, len(a.slots))
			for s := range a.slots {
				c := choice[leader[s]]
				states[s], args[s] = options[s][c], values[s][c]
			}
			want := plan.wants(states)
			forms := [][][]byte{args}
			if trimmed := agTrim(args); len(trimmed) != len(args) {
				forms = append(forms, trimmed)
			}
			for f, form := range forms {
				runs++
				got, fault := agExec(t, a, program, tx, form)
				if !observe(agRun{tx: tx, plan: plan, states: states, trimmed: f == 1, got: got, fault: fault, want: want}) {
					return runs
				}
			}
			// Advance the odometer over the slots' states.
			s := 0
			for ; s < len(choice); s++ {
				if leader[s] != s {
					continue
				}
				if choice[s]++; choice[s] < len(options[s]) {
					break
				}
				choice[s] = 0
			}
			if s == len(choice) {
				break
			}
		}
	}
	return runs
}

// TestBoundedPlannerAgreesWithProgram is the O4 agreement check for every shape.
func TestBoundedPlannerAgreesWithProgram(t *testing.T) {
	started := time.Now()
	accounts := agLoad(t)
	var mu sync.Mutex
	total, accepted, admittedPairs, pairs := 0, 0, 0, 0
	for _, a := range accounts {
		pairs += len(a.corpus)
	}
	t.Cleanup(func() {
		t.Logf("%d shapes, %d shape-transaction pairs (%d admitted), %d program runs (%d accepted), %s",
			len(accounts), pairs, admittedPairs, total, accepted, time.Since(started).Round(time.Millisecond))
	})
	for _, a := range accounts {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			disagreements, admitted, rekeysAccepted, acceptedRuns := 0, 0, 0, 0
			rekeyMismatches, listedAdmitted, keyregsAdmitted := 0, map[types.Address]bool{}, 0
			for i, tx := range a.corpus {
				plan := &a.plans[i]
				// The planner's own rekey decisions are the rekey rule's, both
				// ways, and it names the refusal of a target off the list.
				if !tx.txn.RekeyTo.IsZero() {
					reason := a.agRekeyRule(tx)
					unlisted := a.shape.Rekey == boundary.RekeyOnlyThese && agPureRekey(tx.txn) &&
						a.feeWithinCeiling(tx) && !a.rekeyListed[tx.txn.RekeyTo]
					switch {
					case plan.planned != (reason == ""):
						if rekeyMismatches++; rekeyMismatches <= agReportLimit {
							t.Errorf("%s / %s: the planner admits %v (%s), the rekey rule admits %v (%s)",
								a.name, tx.name, plan.planned, plan.why, reason == "", reason)
						}
					case unlisted && plan.refusal != ErrorRekeyTargetNotListed:
						t.Errorf("%s / %s: the planner refuses an unlisted target with %q, want %q", a.name, tx.name, plan.refusal, ErrorRekeyTargetNotListed)
					}
				}
				// The planner's key registration decisions are the keyreg rule's,
				// both ways.
				if !a.plain && tx.txn.Type == types.KeyRegistrationTx && tx.txn.RekeyTo.IsZero() {
					if reason := a.agKeyregRule(tx); plan.planned != (reason == "") {
						if rekeyMismatches++; rekeyMismatches <= agReportLimit {
							t.Errorf("%s / %s: the planner admits %v (%s), the keyreg rule admits %v (%s)",
								a.name, tx.name, plan.planned, plan.why, reason == "", reason)
						}
					}
				}
				// A plain host takes every transaction without RekeyTo as a spend.
				if a.plain && tx.txn.RekeyTo.IsZero() && (!plan.planned || plan.path != hostPathPureSpend) {
					t.Errorf("%s / %s: the planner does not take a plain host's transaction as a spend (%s)", a.name, tx.name, plan.why)
				}
				if !plan.admit {
					continue
				}
				admitted++
				if tx.txn.Type == types.KeyRegistrationTx {
					keyregsAdmitted++
				}
				if plan.path == hostPathListedRekey {
					listedAdmitted[tx.txn.RekeyTo] = true
				}
				// The signer's own argument vector must be what the harness calls
				// valid-where-required and absent elsewhere, in the trimmed form,
				// and the program must accept it.
				harness := make([][]byte, len(a.slots))
				for s, slot := range a.slots {
					state := agAbsent
					if plan.required[s] {
						state = agValid
					}
					harness[s] = a.value(slot, state, tx)
				}
				if harness := agTrim(harness); !slices.EqualFunc(harness, plan.assembled, bytes.Equal) {
					t.Errorf("%s / %s: the signer assembles %d arguments that differ from the harness's %d", a.name, tx.name, len(plan.assembled), len(harness))
				}
				if got, fault := agExec(t, a, a.program, tx, plan.assembled); !got {
					t.Errorf("%s / %s: the program rejects the signer's own arguments for %s (fault: %v)", a.name, tx.name, plan.path, fault)
				}
			}
			runs := agCompare(t, a, a.program, a.corpus, func(r agRun) bool {
				if r.got {
					acceptedRuns++
				}
				if r.got != r.want {
					if disagreements++; disagreements <= agReportLimit {
						t.Error(r.String(a))
					}
				}
				// Refused has no rekey path, "only these" no path but a pure rekey
				// to a listed target with that target's proof, and plus cosigned
				// that or a pure rekey with the cosigner and no proof: no argument
				// set opens another, whatever the planner says.
				if r.got && !r.tx.txn.RekeyTo.IsZero() {
					var why string
					cosignerIndex := slices.IndexFunc(a.slots, func(slot agSlot) bool { return slot.role == agRoleCosigner })
					switch {
					case a.shape.Rekey == boundary.RekeyRefused:
						why = "a shape that refuses rekeys accepts a rekey"
					case a.shape.HasRekeyList() && a.agRekeyRule(r.tx) != "":
						why = "a list shape accepts a rekey its rule refuses: " + a.agRekeyRule(r.tx)
					case a.shape.Rekey == boundary.RekeyOnlyThese && r.states[a.listProofIndex] != agValid:
						why = "a list shape accepts a rekey without the target's proof"
					case a.shape.Rekey == boundary.RekeyPlusCosigned && r.states[a.listProofIndex] != agValid &&
						(r.states[a.listProofIndex] != agAbsent || r.states[cosignerIndex] != agValid):
						why = "plus cosigned accepts a rekey with neither the target's proof nor the cosigner"
					case a.shape.Rekey == boundary.RekeySpendingKey && a.shape.Cosigner != "" && r.states[cosignerIndex] != agValid:
						why = "a cosigned spending-key rekey is accepted without the cosigner"
					}
					if why != "" {
						if rekeysAccepted++; rekeysAccepted <= agReportLimit {
							t.Errorf("%s / %s / %s: %s", a.name, r.tx.name, r.argsName(a), why)
						}
					}
				}
				return true
			})
			if disagreements > agReportLimit {
				t.Errorf("%s: %d disagreements in all, the first %d shown", a.name, disagreements, agReportLimit)
			}
			if rekeysAccepted > agReportLimit {
				t.Errorf("%s: %d accepted rekeys in all, the first %d shown", a.name, rekeysAccepted, agReportLimit)
			}
			if rekeyMismatches > agReportLimit {
				t.Errorf("%s: %d rekey and keyreg decisions differ from their rules in all, the first %d shown", a.name, rekeyMismatches, agReportLimit)
			}
			if !a.plain && (keyregsAdmitted != 0) != (a.shape.Contract() == hostmeta.Bounded3Contract) {
				t.Errorf("%s: the planner admits %d key registrations under %s", a.name, keyregsAdmitted, a.shape.Contract())
			}
			// A harness that admits nothing proves nothing.
			if admitted == 0 {
				t.Errorf("%s: the planner admits no corpus transaction", a.name)
			}
			if a.shape.HasRekeyList() && (!listedAdmitted[agRekeyListedA] || !listedAdmitted[agRekeyListedB]) {
				t.Errorf("%s: the planner admits a listed rekey to %d of the 2 listed targets", a.name, len(listedAdmitted))
			}
			mu.Lock()
			total, accepted, admittedPairs = total+runs, accepted+acceptedRuns, admittedPairs+admitted
			mu.Unlock()
		})
	}
}

// ---- layout (O11) ----

type agLine struct {
	label string // set for a label line
	op    string
	args  []string
}

func (l agLine) String() string {
	if l.label != "" {
		return l.label + ":"
	}
	return strings.TrimSpace(l.op + " " + strings.Join(l.args, " "))
}

func agParse(teal string) []agLine {
	var lines []agLine
	for _, raw := range strings.Split(teal, "\n") {
		if i := strings.Index(raw, "//"); i >= 0 {
			raw = raw[:i]
		}
		fields := strings.Fields(raw)
		switch {
		case len(fields) == 0 || fields[0] == "#pragma":
		case len(fields) == 1 && strings.HasSuffix(fields[0], ":"):
			lines = append(lines, agLine{label: strings.TrimSuffix(fields[0], ":")})
		default:
			lines = append(lines, agLine{op: fields[0], args: fields[1:]})
		}
	}
	return lines
}

// agBody returns the instructions from label up to and including the first that
// leaves straight-line code (err, return, or an unconditional branch).
func agBody(lines []agLine, label string) ([]agLine, bool) {
	start := slices.IndexFunc(lines, func(l agLine) bool { return l.label == label })
	if start < 0 {
		return nil, false
	}
	var body []agLine
	for _, l := range lines[start+1:] {
		if l.label != "" {
			continue
		}
		body = append(body, l)
		if l.op == "err" || l.op == "return" || l.op == "b" {
			return body, true
		}
	}
	return nil, false
}

// agCheckRekeyFirst checks O11's layout: the spending signature first (after salt
// pushes and pops only), then the fee gate, then the RekeyTo dispatch, before any
// Layer 3 or cosigner code; and a rekey body that runs no host rule and reads no
// argument, except that a list shape's reads its list proof, hashes it with the
// target through a subroutine that reads nothing, and compares the stored root.
func agCheckRekeyFirst(a *agAccount) error {
	lines := agParse(a.teal)
	i := 0
	for i < len(lines) {
		l := lines[i]
		if l.op == "bytecblock" || l.op == "intcblock" {
			i++
			continue
		}
		if (l.op == "byte" || l.op == "pushbytes" || l.op == "pushint" || l.op == "int") && i+1 < len(lines) && lines[i+1].op == "pop" {
			i += 2
			continue
		}
		break
	}
	// The spending verification: straight-line pushes of the transaction ID, the
	// base signature slots and the spending key, then the signature opcode, asserted.
	baseSlots := map[string]bool{}
	for _, slot := range a.slots {
		if slot.role == agRoleBase {
			baseSlots[fmt.Sprint(slot.Index)] = true
		}
	}
	spendingKey := "0x" + hex.EncodeToString(a.spendingKey)
	verifies := func(op string) bool { return op == "falcon_verify" || op == "ed25519verify_bare" }
	// check reads one verification from start: its pushes and the signature
	// opcode. It returns the index after the opcode.
	check := func(start int) (int, error) {
		sawKey := false
		j := start
		for ; j < len(lines) && !verifies(lines[j].op); j++ {
			l := lines[j]
			switch {
			case l.op == "txn" && len(l.args) == 1 && l.args[0] == "TxID":
			case l.op == "arg" && len(l.args) == 1 && baseSlots[l.args[0]]:
			case l.op == "pushbytes" && len(l.args) == 1 && l.args[0] == spendingKey:
				sawKey = true
			default:
				return 0, fmt.Errorf("instruction %q precedes the spending signature check", l)
			}
		}
		if j >= len(lines) || !sawKey {
			return 0, fmt.Errorf("the program does not start with the spending key's signature check")
		}
		return j + 1, nil
	}
	next, err := check(i)
	if err != nil {
		return err
	}
	i = next
	// A base whose signature spans several slots checks each, joined by &&.
	for {
		next, err := check(i)
		if err != nil || next >= len(lines) || lines[next].op != "&&" {
			break
		}
		i = next + 1
	}
	expect := func(what string, want ...string) error {
		for _, w := range want {
			if i >= len(lines) || lines[i].String() != w {
				got := "the end"
				if i < len(lines) {
					got = fmt.Sprintf("%q", lines[i])
				}
				return fmt.Errorf("%s: want %q, got %s", what, w, got)
			}
			i++
		}
		return nil
	}
	if err := expect("the spending signature is asserted", "assert"); err != nil {
		return err
	}
	// A plain host has no fee ceiling, nor a bounded3 account without one, so
	// its dispatch follows the spending check.
	if err := expect("the fee gate follows", agFeeGate(a)...); err != nil {
		return err
	}
	if err := expect("the RekeyTo dispatch follows", "txn RekeyTo", "global ZeroAddress", "!="); err != nil {
		return err
	}
	if i >= len(lines) || lines[i].op != "bnz" || len(lines[i].args) != 1 {
		return fmt.Errorf("the RekeyTo dispatch does not branch")
	}
	rekeyLabel := lines[i].args[0]
	// Every other transaction goes straight to the plain host's spend path.
	if a.plain && (i+1 >= len(lines) || lines[i+1].String() != "b "+agSpendLabel) {
		return fmt.Errorf("the plain host's dispatch is not followed by its spend path")
	}
	body, ok := agBody(lines, rekeyLabel)
	if !ok {
		return fmt.Errorf("the rekey branch %s has no straight-line body", rekeyLabel)
	}
	last := body[len(body)-1]
	if a.shape.Rekey == boundary.RekeyRefused && !a.shape.HasRekeyList() {
		if len(body) != 1 || last.op != "err" {
			return fmt.Errorf("a refused rekey branch is %q, want err alone", body)
		}
		return nil
	}
	// A spending-key rekey checks only the pure-rekey normal form, itself included,
	// and accepts; a listed rekey also checks the target against the list.
	normalForm := map[string]bool{
		"TypeEnum": true, "Amount": true, "Receiver": true, "Sender": true, "RekeyTo": true,
		"CloseRemainderTo": true, "AssetCloseTo": true, "AssetSender": true,
	}
	listed := a.metadata.RekeyList != nil
	// A cosigned spending-key rekey calls the cosigner check; under plus cosigned
	// only its cosigned branch does, taken when the proof slot is empty.
	cosignedRekey := a.metadata.Cosigner != nil && slices.Contains(a.metadata.Cosigner.RequiredOn, hostmeta.PathSpendingRekey)
	var proofArg, root string
	if listed {
		proofArg, root = fmt.Sprint(a.listProofIndex), "0x"+a.metadata.RekeyList.RootHex
	}
	readsRekeyTo, readsProof, comparesRoot, callsCosigner := false, false, false, false
	var subroutines []string
	cosignedBranch := ""
	for _, l := range body[:len(body)-1] {
		switch {
		case cosignedRekey && l.op == "callsub" && len(l.args) == 1 && l.args[0] == agCosignerLabel:
			callsCosigner = true
		case listed && cosignedRekey && l.op == "bz" && len(l.args) == 1 && cosignedBranch == "" && readsProof:
			cosignedBranch = l.args[0]
		case l.op == "txn" && len(l.args) == 1 && normalForm[l.args[0]]:
			readsRekeyTo = readsRekeyTo || l.args[0] == "RekeyTo"
		case l.op == "global" && len(l.args) == 1 && l.args[0] == "ZeroAddress":
		case l.op == "pushint" || l.op == "==" || l.op == "!=" || l.op == "assert":
		case listed && l.op == "arg" && len(l.args) == 1 && l.args[0] == proofArg:
			readsProof = true
		case listed && (l.op == "len" || l.op == "extract3" || l.op == "concat" || l.op == "sha256"):
		case listed && l.op == "pushbytes" && len(l.args) == 1:
			comparesRoot = comparesRoot || l.args[0] == root
		case listed && l.op == "callsub" && len(l.args) == 1:
			subroutines = append(subroutines, l.args[0])
		default:
			return fmt.Errorf("the rekey branch runs %q, which is not a normal-form or list check", l)
		}
	}
	if !readsRekeyTo {
		return fmt.Errorf("the rekey branch does not check RekeyTo itself")
	}
	if listed && (!readsProof || !comparesRoot) {
		return fmt.Errorf("the listed rekey branch does not check its proof (arg %s) against the stored root", proofArg)
	}
	switch {
	case listed && callsCosigner:
		return fmt.Errorf("the listed rekey branch asks for the cosigner")
	case cosignedRekey && !listed && !callsCosigner:
		return fmt.Errorf("the cosigned rekey branch does not call the cosigner check")
	case cosignedRekey && listed && cosignedBranch == "":
		return fmt.Errorf("plus cosigned's rekey branch has no cosigned branch on an empty proof")
	}
	if cosignedBranch != "" {
		// The cosigned branch calls the cosigner check and accepts, nothing else.
		branch, ok := agBody(lines, cosignedBranch)
		if !ok || len(branch) != 2 || branch[0].String() != "callsub "+agCosignerLabel || branch[1].String() != last.String() {
			return fmt.Errorf("plus cosigned's cosigned branch %s is %q, want the cosigner check and %q", cosignedBranch, branch, last)
		}
	}
	if callsCosigner || cosignedBranch != "" {
		if err := agCheckCosignerSubroutine(a, lines); err != nil {
			return err
		}
	}
	for _, label := range subroutines {
		if err := agCheckListSubroutine(lines, label); err != nil {
			return err
		}
	}
	if last.op != "b" || len(last.args) != 1 {
		return fmt.Errorf("the rekey branch ends with %q, want a branch to accept", last)
	}
	accept, ok := agBody(lines, last.args[0])
	if !ok || len(accept) != 2 || accept[0].String() != "pushint 1" || accept[1].op != "return" {
		return fmt.Errorf("the rekey branch ends at %s, which does not accept", last.args[0])
	}
	return nil
}

// agFeeGate is the fee gate the account's ceilings call for, an instruction a
// line, written from the contract: bounded2's one ceiling over every
// transaction; on bounded3 the transfer ceiling on all but a key registration,
// the keyreg ceiling on a key registration, both through a select, or none.
// agFeeGateText is the fee gate as the renderer writes it.
func agFeeGateText(a *agAccount) string {
	return strings.Join(agFeeGate(a), "\n") + "\n"
}

func agFeeGate(a *agAccount) []string {
	isKeyreg := []string{"txn TypeEnum", "pushint 2"}
	switch {
	case a.plain:
		return nil
	case a.shape.Contract() == hostmeta.Bounded2Contract:
		return []string{"txn Fee", fmt.Sprintf("pushint %d", *a.maxFee), "<=", "assert"}
	case a.maxFee != nil && a.keyregMaxFee != nil:
		return append(append([]string{"txn Fee", fmt.Sprintf("pushint %d", *a.maxFee), fmt.Sprintf("pushint %d", *a.keyregMaxFee)},
			isKeyreg...), "==", "select", "<=", "assert")
	case a.maxFee != nil:
		return append(isKeyreg, "==", "txn Fee", fmt.Sprintf("pushint %d", *a.maxFee), "<=", "||", "assert")
	case a.keyregMaxFee != nil:
		return append(isKeyreg, "!=", "txn Fee", fmt.Sprintf("pushint %d", *a.keyregMaxFee), "<=", "||", "assert")
	}
	return nil
}

// agCheckCosignerSubroutine checks that the cosigner check a rekey calls reads
// only the cosigner's slot, the group's identity and the sender, rekey and
// close-out of earlier transactions, verifies the cosigner's key over the
// message subroutine's result (agCheckCosignerMessage), and returns: a scan of
// the earlier transactions, then the first transaction's verification or a
// later one's outcome, branching only inside itself, with no host rule in it.
func agCheckCosignerSubroutine(a *agAccount, lines []agLine) error {
	start := slices.IndexFunc(lines, func(l agLine) bool { return l.label == agCosignerLabel })
	if start < 0 {
		return fmt.Errorf("the rekey calls %s, which is not in the program", agCosignerLabel)
	}
	cosignerArg := ""
	for _, slot := range a.slots {
		if slot.role == agRoleCosigner {
			cosignerArg = fmt.Sprint(slot.Index)
		}
	}
	key := "0x" + hex.EncodeToString(a.cosignerKey)
	verifies, follower, callsMessage := false, false, false
	inside := map[string]bool{}
	var targets []string
	field := func(l agLine, allowed ...string) bool {
		return len(l.args) == 1 && slices.Contains(allowed, l.args[0])
	}
	for _, l := range lines[start+1:] {
		switch {
		case l.label == agCosignerFollowerLabel:
			inside[l.label], follower = true, true
		case l.label != "" && strings.HasPrefix(l.label, "__aplane_cosigner_"):
			inside[l.label] = true
		case l.label != "":
			return fmt.Errorf("the cosigner check runs into label %s", l.label)
		case (l.op == "retsub" || l.op == "err") && follower:
			if !verifies {
				return fmt.Errorf("the cosigner check does not verify the cosigner's key")
			}
			if !callsMessage {
				return fmt.Errorf("the cosigner check does not compute the leader's message")
			}
			for _, target := range targets {
				if !inside[target] {
					return fmt.Errorf("the cosigner check branches out to %s", target)
				}
			}
			return agCheckCosignerMessage(lines)
		case l.op == "callsub" && field(l, agCosignerMessageLabel):
			callsMessage = true
		case l.op == "retsub":
		case (l.op == "b" || l.op == "bz" || l.op == "bnz") && len(l.args) == 1:
			targets = append(targets, l.args[0])
		case l.op == "arg" && len(l.args) == 1 && l.args[0] == cosignerArg:
		case l.op == "txn" && field(l, "TxID", "GroupIndex", "Sender"):
		case l.op == "gtxns" && field(l, "Sender", "RekeyTo", "CloseRemainderTo"):
		case l.op == "global" && field(l, "GroupID", "ZeroAddress"):
		case l.op == "pushbytes" && len(l.args) == 1:
			verifies = verifies || l.args[0] == key
		// The verification is its own cosigner type's, and no other.
		case l.op == agCosignerVerifyOp(a.shape.Cosigner) || slices.Contains([]string{
			"len", "pushint", ">", "<=", "==", "-", "assert", "concat", "sha512_256", "dup", "swap", "pop", "select",
		}, l.op):
		default:
			return fmt.Errorf("the cosigner check runs %q, which reads more than the cosigner's signature and the group", l)
		}
	}
	return fmt.Errorf("the cosigner check does not return")
}

// agCheckCosignerMessage checks the subroutine that computes the cosigner's
// message: it reads no argument, only this transaction's ID, position and
// sender, the group's size and its transactions' senders, pushes only the
// cosigner's domain tag and role, and branches only inside itself, up to its
// retsub. It may assert, as it does on the group's size.
func agCheckCosignerMessage(lines []agLine) error {
	start := slices.IndexFunc(lines, func(l agLine) bool { return l.label == agCosignerMessageLabel })
	if start < 0 {
		return fmt.Errorf("the cosigner check calls %s, which is not in the program", agCosignerMessageLabel)
	}
	tag := fmt.Sprintf("0x%s%02x", hex.EncodeToString([]byte(message.DomainTagV1)), message.RoleCosigner)
	field := func(l agLine, allowed ...string) bool {
		return len(l.args) == 1 && slices.Contains(allowed, l.args[0])
	}
	inside := map[string]bool{}
	var targets []string
	for _, l := range lines[start+1:] {
		switch {
		case l.label != "" && strings.HasPrefix(l.label, "__aplane_cosigner_mask_"):
			inside[l.label] = true
		case l.label != "":
			return fmt.Errorf("the cosigner's message runs into label %s", l.label)
		case l.op == "retsub":
			for _, target := range targets {
				if !inside[target] {
					return fmt.Errorf("the cosigner's message branches out to %s", target)
				}
			}
			return nil
		case (l.op == "b" || l.op == "bz") && len(l.args) == 1:
			targets = append(targets, l.args[0])
		case l.op == "pushbytes" && field(l, tag):
		case l.op == "txn" && field(l, "TxID", "GroupIndex", "Sender"):
		case l.op == "global" && field(l, "GroupSize"):
		case l.op == "gtxns" && field(l, "Sender"):
		case slices.Contains([]string{"pushint", "-", "+", ">", "<=", "==", "assert", "dup", "swap", "pop", "shl", "itob", "concat", "sha512_256"}, l.op):
		default:
			return fmt.Errorf("the cosigner's message runs %q, which reads more than the group's senders", l)
		}
	}
	return fmt.Errorf("the cosigner's message does not return")
}

// agCheckListSubroutine checks that a subroutine the listed rekey calls only folds
// the stack: it reads no argument, no transaction field and no global, and
// branches only inside itself, up to its retsub.
func agCheckListSubroutine(lines []agLine, label string) error {
	start := slices.IndexFunc(lines, func(l agLine) bool { return l.label == label })
	if start < 0 {
		return fmt.Errorf("the listed rekey calls %s, which is not in the program", label)
	}
	inside := map[string]bool{}
	var targets []string
	for _, l := range lines[start+1:] {
		switch {
		case l.label != "":
			inside[l.label] = true
		case l.op == "retsub":
			for _, target := range targets {
				if !inside[target] {
					return fmt.Errorf("the listed rekey's subroutine %s branches out to %s", label, target)
				}
			}
			return nil
		case l.op == "bnz" && len(l.args) == 1:
			targets = append(targets, l.args[0])
		case l.op == "pushbytes" || l.op == "dup2" || l.op == "b<" || l.op == "swap" || l.op == "concat" || l.op == "sha256":
		default:
			return fmt.Errorf("the listed rekey's subroutine %s runs %q, which is not a stack fold", label, l)
		}
	}
	return fmt.Errorf("the listed rekey's subroutine %s does not return", label)
}

// TestBoundedProgramChecksRekeyFirst checks O11's layout for every shape.
func TestBoundedProgramChecksRekeyFirst(t *testing.T) {
	accounts := agLoad(t)
	for _, a := range accounts {
		if err := agCheckRekeyFirst(a); err != nil {
			t.Errorf("%s: %v", a.name, err)
		}
	}
}

// TestBoundedRekeyFirstCheckRefusesOtherLayouts is the layout check's negative
// control: it must refuse a program that reorders the prelude or lets a rekey reach
// an argument or a host rule, or a listed rekey reach any argument but its proof or
// skip the stored root, and accept a salt push.
func TestBoundedRekeyFirstCheckRefusesOtherLayouts(t *testing.T) {
	accounts := agLoad(t)
	find := func(rekey string, cosigner bool) *agAccount {
		want := ""
		if cosigner {
			want = hostmeta.DefaultCosignerComponentKeyType
		}
		for _, a := range accounts {
			if a.shape.Rekey == rekey && a.shape.Cosigner == want && a.shape.Encoding == boundary.EncodingMerkle {
				return a
			}
		}
		t.Fatalf("no Merkle shape with rekey %s and cosigner %v", rekey, cosigner)
		return nil
	}
	findPlain := func(name string) *agAccount {
		for _, a := range accounts {
			if a.plain && a.name == name {
				return a
			}
		}
		t.Fatalf("no plain host %s", name)
		return nil
	}
	findKeyreg := func(form string) *agAccount {
		for _, a := range accounts {
			if !a.plain && a.shape.Contract() == hostmeta.Bounded3Contract && a.shape.Rekey == boundary.RekeySpendingKey && strings.HasSuffix(a.name, " "+form) {
				return a
			}
		}
		t.Fatalf("no bounded3 spending-key shape with %s", form)
		return nil
	}
	forms := agFeeForms(boundary.DefaultMaxFee, agKeyregMaxFee)
	noFeeLimit, transferFeeLimit, bothFeeLimits := findKeyreg(forms[0].name), findKeyreg(forms[1].name), findKeyreg(forms[3].name)
	plain := findPlain("plain falcon1024 rekey=spending_key cosigner=" + hostmeta.DefaultCosignerComponentKeyType)
	plainEd25519 := findPlain("plain ed25519 rekey=only_these cosigner=none")
	spending, cosignedListed := find(boundary.RekeySpendingKey, false), find(boundary.RekeyOnlyThese, true)
	listed := find(boundary.RekeyOnlyThese, false)
	cosigned, plus := find(boundary.RekeySpendingKey, true), find(boundary.RekeyPlusCosigned, true)
	cosignerArg := fmt.Sprint(len(cosigned.slots) - 1)
	// Each listed-rekey edit below adds exactly one instruction the check must
	// refuse; the rest are ones a listed rekey may run.
	rekeyEntry := func(code string) func(string) string {
		return func(teal string) string { return agReplace(t, teal, "", agRekeyLabel+":\n", agRekeyLabel+":\n"+code) }
	}
	fee := fmt.Sprintf("txn Fee\npushint %d\n<=\nassert\n", boundary.DefaultMaxFee)
	dispatch := "txn RekeyTo\nglobal ZeroAddress\n!=\nbnz " + agRekeyLabel + "\n"
	prepend := func(teal, code string) string {
		pragma, rest, _ := strings.Cut(teal, "\n")
		return pragma + "\n" + code + rest
	}
	for _, tc := range []struct {
		name   string
		a      *agAccount
		mutate func(string) string
		ok     bool
	}{
		{"a salt push and pop first", spending, func(teal string) string { return prepend(teal, "pushbytes 0x00\npop\n") }, true},
		{"an argument read before the spending check", cosignedListed, func(teal string) string { return prepend(teal, "arg 1\npop\n") }, false},
		{"the fee gate after the dispatch", spending, func(teal string) string {
			return agReplace(t, agReplace(t, teal, "", fee, ""), "", dispatch, dispatch+fee)
		}, false},
		{"a host rule before the dispatch", cosignedListed, func(teal string) string {
			return agReplace(t, teal, "", dispatch, "txn Receiver\npop\n"+dispatch)
		}, false},
		{"the rekey branch reads an argument", spending, func(teal string) string {
			return agReplace(t, teal, "", agRekeyLabel+":\n", agRekeyLabel+":\narg 1\npop\n")
		}, false},
		{"the rekey branch runs a host rule", spending, func(teal string) string {
			return agReplace(t, teal, "", agRekeyLabel+":\n", agRekeyLabel+":\ntxn FirstValid\npushint 1\n>=\nassert\n")
		}, false},
		{"a cosigned listed rekey asks for the cosigner", cosignedListed, func(teal string) string {
			return agReplace(t, teal, agRekeyLabel, "b "+agAcceptLabel+"\n", "callsub "+agCosignerLabel+"\nb "+agAcceptLabel+"\n")
		}, false},
		{"the cosigned rekey skips the cosigner", cosigned, func(teal string) string {
			return agReplace(t, teal, agRekeyLabel, "callsub "+agCosignerLabel+"\n", "")
		}, false},
		{"the cosigned rekey reads another argument", cosigned, rekeyEntry("arg " + cosignerArg + "\npop\n"), false},
		{"the cosigner check runs a host rule", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerLabel+":\n", agCosignerLabel+":\ntxn Receiver\npop\n")
		}, false},
		{"the cosigner check reads the spending signature", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerLabel+":\n", agCosignerLabel+":\narg 0\npop\n")
		}, false},
		{"the cosigner check reads an earlier transaction's receiver", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerLabel+":\n", agCosignerLabel+":\npushint 0\ngtxns Receiver\npop\n")
		}, false},
		{"the cosigner check branches out", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerLabel+":\n", agCosignerLabel+":\npushint 0\nbnz "+agAcceptLabel+"\n")
		}, false},
		{"the cosigner check skips the message", cosigned, func(teal string) string {
			return agReplace(t, teal, agCosignerScannedLabel, "callsub "+agCosignerMessageLabel+"\n", "txn TxID\n")
		}, false},
		{"the cosigner's message reads an argument", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerMessageLabel+":\n", agCosignerMessageLabel+":\narg 0\npop\n")
		}, false},
		{"the cosigner's message reads a later transaction's receiver", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerMessageLabel+":\n", agCosignerMessageLabel+":\npushint 0\ngtxns Receiver\npop\n")
		}, false},
		{"the cosigner's message pushes another tag", cosigned, func(teal string) string {
			return agReplace(t, teal, agCosignerMessageLabel, "pushbytes 0x", "pushbytes 0x00")
		}, false},
		{"the cosigner's message branches out", cosigned, func(teal string) string {
			return agReplace(t, teal, "", agCosignerMessageLabel+":\n", agCosignerMessageLabel+":\npushint 0\nbz "+agAcceptLabel+"\n")
		}, false},
		{"plus cosigned's listed branch asks for the cosigner", plus, func(teal string) string {
			return agReplace(t, teal, agRekeyLabel, "b "+agAcceptLabel+"\n", "callsub "+agCosignerLabel+"\nb "+agAcceptLabel+"\n")
		}, false},
		{"plus cosigned's cosigned branch skips the cosigner", plus, func(teal string) string {
			return agReplace(t, teal, agCosignedLabel, "callsub "+agCosignerLabel+"\n", "")
		}, false},
		{"plus cosigned has no cosigned branch", plus, func(teal string) string {
			return agReplace(t, teal, agRekeyLabel, "bz "+agCosignedLabel+"\n", "pop\n")
		}, false},
		{"a listed shape's salt push and pop first", listed, func(teal string) string { return prepend(teal, "pushbytes 0x00\npop\n") }, true},
		{"the listed rekey reads another argument", listed, rekeyEntry("arg 0\nlen\npushint 0\n!=\nassert\n"), false},
		{"the listed rekey runs a host rule", listed, rekeyEntry("txn FirstValid\npushint 0\n!=\nassert\n"), false},
		{"the listed rekey calls the recipient list", listed, rekeyEntry("txn Receiver\ncallsub __aplane_bounded1_merkle_verify\nassert\n"), false},
		{"the listed rekey compares another root", listed, func(teal string) string {
			return agReplace(t, teal, agRekeyLabel, "pushbytes 0x"+listed.metadata.RekeyList.RootHex+"\n", "pushbytes 0x"+strings.Repeat("00", 32)+"\n")
		}, false},
		// A Merkle shape's listed rekey shares the allowlist's combine; a plain
		// host's list, with no Merkle allowlist, carries its own.
		{"the shared combine reads an argument", listed, func(teal string) string {
			return agReplace(t, teal, "", agMerkleCombineLabel+":\n", agMerkleCombineLabel+":\narg 0\nconcat\n")
		}, false},
		{"the shared combine branches out", listed, func(teal string) string {
			return agReplace(t, teal, agMerkleCombineLabel, "bnz "+agMerkleOrderedLabel+"\n", "bnz "+agAcceptLabel+"\n")
		}, false},
		{"the list's own subroutine reads an argument", plainEd25519, func(teal string) string {
			return agReplace(t, teal, "", agListCombineLabel+":\n", agListCombineLabel+":\narg 0\nconcat\n")
		}, false},
		{"the list's own subroutine branches out", plainEd25519, func(teal string) string {
			return agReplace(t, teal, agListCombineLabel, "bnz "+agListOrderedLabel+"\n", "bnz "+agAcceptLabel+"\n")
		}, false},
		// A plain host's dispatch follows the spending check directly, and
		// everything else goes to its spend path.
		{"a plain host's salt push and pop first", plain, func(teal string) string { return prepend(teal, "pushbytes 0x00\npop\n") }, true},
		{"an Ed25519 plain host's salt push and pop first", plainEd25519, func(teal string) string { return prepend(teal, "pushbytes 0x00\npop\n") }, true},
		{"a plain host's host rule before the dispatch", plain, func(teal string) string {
			return agReplace(t, teal, "", dispatch, "txn Receiver\npop\n"+dispatch)
		}, false},
		{"a plain host's argument read before the dispatch", plainEd25519, func(teal string) string {
			return agReplace(t, teal, "", dispatch, "arg 1\npop\n"+dispatch)
		}, false},
		{"a plain host's dispatch skips the spend path", plain, func(teal string) string {
			return agReplace(t, teal, "", dispatch+"b "+agSpendLabel+"\n", dispatch+"b "+agAcceptLabel+"\n")
		}, false},
		{"a plain host's rekey branch runs a host rule", plain, func(teal string) string {
			return agReplace(t, teal, "", agRekeyLabel+":\n", agRekeyLabel+":\ntxn Fee\npushint 1\n>=\nassert\n")
		}, false},
		// A bounded3 account's gate takes the form of its ceilings, before the
		// dispatch, or is absent.
		{"a bounded3 salt push and pop first", noFeeLimit, func(teal string) string { return prepend(teal, "pushbytes 0x00\npop\n") }, true},
		{"a bounded3 gate after the dispatch", bothFeeLimits, func(teal string) string {
			gate := agFeeGateText(bothFeeLimits)
			return agReplace(t, agReplace(t, teal, "", gate, ""), "", dispatch, dispatch+gate)
		}, false},
		{"a gate on a bounded3 account without a ceiling", noFeeLimit, func(teal string) string {
			return agReplace(t, teal, "", dispatch, agFeeGateText(bothFeeLimits)+dispatch)
		}, false},
		{"a transfer ceiling that caps key registrations instead", transferFeeLimit, func(teal string) string {
			return agReplace(t, teal, "", "pushint 2\n==\ntxn Fee\n", "pushint 2\n!=\ntxn Fee\n")
		}, false},
	} {
		mutated := *tc.a
		mutated.teal = tc.mutate(tc.a.teal)
		if err := agCheckRekeyFirst(&mutated); (err == nil) != tc.ok {
			t.Errorf("%s: layout check error = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}

// ---- mutants ----

// agSection returns the span of a label's code, from its line to the next label.
func agSection(t *testing.T, teal, label string) (int, int) {
	t.Helper()
	marker := "\n" + label + ":\n"
	start := strings.Index(teal, marker)
	if start < 0 {
		t.Fatalf("mutant marker: label %s not found", label)
	}
	start += len(marker)
	end := len(teal)
	for offset := start; offset < len(teal); {
		next := strings.IndexByte(teal[offset:], '\n')
		if next < 0 {
			break
		}
		line := strings.TrimSpace(teal[offset : offset+next])
		if strings.HasSuffix(line, ":") && !strings.ContainsAny(line, " \t") && !strings.HasPrefix(line, "//") {
			end = offset
			break
		}
		offset += next + 1
	}
	return start, end
}

// agReplace replaces every occurrence of old with new in teal, or within one
// label's section when label is set, and fails the test when there is none.
func agReplace(t *testing.T, teal, label, old, replacement string) string {
	t.Helper()
	start, end := 0, len(teal)
	if label != "" {
		start, end = agSection(t, teal, label)
	}
	section := teal[start:end]
	if !strings.Contains(section, old) {
		where := "the program"
		if label != "" {
			where = label
		}
		t.Fatalf("mutant marker %q not found in %s", old, where)
	}
	return teal[:start] + strings.ReplaceAll(section, old, replacement) + teal[end:]
}

type agMutant struct {
	name    string
	applies func(*agAccount) bool
	mutate  func(*testing.T, *agAccount) string
	// rejects marks a mutant that changes what the program computes instead of
	// removing a check: it is caught when the program rejects something the
	// planner admits, and must not accept anything the planner refuses.
	rejects bool
}

func agHasRekeyList(a *agAccount) bool { return a.shape.HasRekeyList() }

func agBounded2(a *agAccount) bool {
	return !a.plain && a.shape.Contract() == hostmeta.Bounded2Contract
}

func agBounded3(a *agAccount) bool {
	return !a.plain && a.shape.Contract() == hostmeta.Bounded3Contract
}

// agSpendCosigned reports whether the account's spends need its cosigner.
func agSpendCosigned(a *agAccount) bool {
	return a.metadata.Cosigner != nil && a.metadata.Cosigner.RequiresPath(hostmeta.PathSpend)
}

// agFeeFormOf reports whether a bounded3 account has each ceiling as asked.
func agFeeFormOf(maxFee, keyregMaxFee bool) func(*agAccount) bool {
	return func(a *agAccount) bool {
		return agBounded3(a) && (a.maxFee != nil) == maxFee && (a.keyregMaxFee != nil) == keyregMaxFee
	}
}

// agFeeGateWithPay is a bounded3 account with that fee form that pays: a pay
// comes before a key registration in the corpus, so a mutant that moves the
// gate between the two is seen first on a pay.
func agFeeGateWithPay(maxFee, keyregMaxFee bool) func(*agAccount) bool {
	form := agFeeFormOf(maxFee, keyregMaxFee)
	return func(a *agAccount) bool { return form(a) && agHasEffect(a, txeffects.SpendEffectPay) }
}

// agRekeyAccepts reports whether some rekey can pass: every shape but one that
// refuses rekeys without a list, which only a plain host has.
func agRekeyAccepts(a *agAccount) bool {
	return a.shape.Rekey != boundary.RekeyRefused || a.shape.HasRekeyList()
}

// agPureRekeyForm is the rekey branch's pure-rekey normal form as the renderer
// writes it, the zero-address checks of every other danger field included.
const agPureRekeyForm = "txn TypeEnum\npushint 1\n==\nassert\n" +
	"txn Amount\npushint 0\n==\nassert\n" +
	"txn Receiver\ntxn Sender\n==\nassert\n" +
	"txn RekeyTo\nglobal ZeroAddress\n!=\nassert\n" +
	"txn CloseRemainderTo\nglobal ZeroAddress\n==\nassert\n" +
	"txn AssetCloseTo\nglobal ZeroAddress\n==\nassert\n" +
	"txn AssetSender\nglobal ZeroAddress\n==\nassert\n"

// agListBody replaces the listed rekey's list check, from its proof's length check
// through its branch to accept, leaving the pure-rekey normal form before it.
func agListBody(t *testing.T, a *agAccount, replacement string) string {
	t.Helper()
	start, end := agSection(t, a.teal, agRekeyLabel)
	section := a.teal[start:end]
	from := strings.Index(section, fmt.Sprintf("arg %d\nlen\npushint 160\n==\nassert\n", a.listProofIndex))
	if from < 0 {
		t.Fatalf("mutant marker: the list proof's length check not found in %s", agRekeyLabel)
	}
	accept := "b " + agAcceptLabel + "\n"
	to := strings.Index(section[from:], accept)
	if to < 0 {
		t.Fatalf("mutant marker: the listed rekey's branch to accept not found in %s", agRekeyLabel)
	}
	to += from + len(accept)
	return a.teal[:start] + section[:from] + replacement + section[to:] + a.teal[end:]
}

// agListCheck is the listed rekey's check after its length assertion, up to but not
// including its branch to accept.
func agListCheck(t *testing.T, a *agAccount) string {
	t.Helper()
	start, end := agSection(t, a.teal, agRekeyLabel)
	section := a.teal[start:end]
	length := fmt.Sprintf("arg %d\nlen\npushint 160\n==\nassert\n", a.listProofIndex)
	from := strings.Index(section, length)
	to := strings.Index(section, "b "+agAcceptLabel+"\n")
	if from < 0 || to < from {
		t.Fatalf("mutant marker: the listed rekey's check not found in %s", agRekeyLabel)
	}
	return section[from+len(length) : to]
}

func agHasEffect(a *agAccount, effect txeffects.SpendEffect) bool {
	return slices.Contains(a.shape.Spend, effect)
}

// agObservableEffect returns a spend effect the shape refuses whose opening the
// corpus can see, or "". The allowlists' Layer 3 dispatches on transaction type and
// refuses a type the account never spends, so opening a refused effect at the
// envelope is an equivalent mutant unless there is no Layer 3 to dispatch (limits only)
// or already handles that type for another effect.
func agObservableEffect(a *agAccount) txeffects.SpendEffect {
	sameType := map[txeffects.SpendEffect]txeffects.SpendEffect{
		txeffects.SpendEffectAxfer:      txeffects.SpendEffectAssetOptIn,
		txeffects.SpendEffectAssetOptIn: txeffects.SpendEffectAxfer,
	}
	for _, effect := range []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn} {
		if agHasEffect(a, effect) {
			continue
		}
		if sibling, ok := sameType[effect]; a.shape.Encoding == "" || (ok && agHasEffect(a, sibling)) {
			return effect
		}
	}
	return ""
}

// agListReachable reports whether a spend can reach the recipient list: only pay
// and axfer name another recipient. An account that may only opt in to assets
// carries a list no admitted transaction consults, so skipping it is an
// equivalent mutant there.
func agListReachable(a *agAccount) bool {
	return a.shape.Encoding != "" && (agHasEffect(a, txeffects.SpendEffectPay) || agHasEffect(a, txeffects.SpendEffectAxfer))
}

// agRekeyNormalFormMutant drops one normal-form check from a rekey branch that
// accepts something: a spending-key rekey, or a listed one, where the corpus
// carries each non-pure rekey to a listed target with that target's proof.
func agRekeyNormalFormMutant(field, assertion string) agMutant {
	return agMutant{
		name:    "the rekey branch drops its " + field + " check",
		applies: agRekeyAccepts,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agRekeyLabel, assertion, "")
		},
	}
}

var agMutants = []agMutant{
	{
		name:    "the cosigned rekey skips the cosigner",
		applies: func(a *agAccount) bool { return a.shape.Rekey == boundary.RekeySpendingKey && a.shape.Cosigner != "" },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agRekeyLabel, "callsub "+agCosignerLabel+"\n", "")
		},
	},
	{
		name:    "plus cosigned's empty proof skips the cosigner",
		applies: func(a *agAccount) bool { return a.shape.Rekey == boundary.RekeyPlusCosigned },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agCosignedLabel, "callsub "+agCosignerLabel+"\n", "")
		},
	},
	{
		// A proof that fails its root now falls through to the cosigner, so a
		// garbage proof beside the cosigner's signature passes.
		name:    "plus cosigned's failed proof falls through to the cosigner",
		applies: func(a *agAccount) bool { return a.shape.Rekey == boundary.RekeyPlusCosigned },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agRekeyLabel, "pushbytes 0x"+a.metadata.RekeyList.RootHex+"\n==\nassert\n",
				"pushbytes 0x"+a.metadata.RekeyList.RootHex+"\n==\nbz "+agCosignedLabel+"\n")
		},
	},
	{
		// The list is outside cosigner policy: a listed rekey that also needs the
		// cosigner refuses what the owner listed.
		name:    "the listed rekey asks for the cosigner",
		applies: func(a *agAccount) bool { return a.shape.HasRekeyList() && a.shape.Cosigner != "" },
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agListBody(t, a, fmt.Sprintf("arg %d\nlen\npushint 160\n==\nassert\n", a.listProofIndex)+
				agListCheck(t, a)+"callsub "+agCosignerLabel+"\nb "+agAcceptLabel+"\n")
		},
	},
	{
		// A plain host has no fee ceiling to remove; bounded3's gates follow.
		name:    "the fee assert is removed",
		applies: agBounded2,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", fmt.Sprintf("txn Fee\npushint %d\n<=\nassert\n", *a.maxFee), "")
		},
	},
	{
		// M1: a pay over the transfer ceiling and within the keyreg one passes.
		name:    "bounded3's two ceilings swap",
		applies: agFeeGateWithPay(true, true),
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", fmt.Sprintf("pushint %d\npushint %d\n", *a.maxFee, *a.keyregMaxFee),
				fmt.Sprintf("pushint %d\npushint %d\n", *a.keyregMaxFee, *a.maxFee))
		},
	},
	{
		// M2: a pay takes the keyreg ceiling.
		name:    "bounded3's select keys on a pay",
		applies: agFeeGateWithPay(true, true),
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", "txn TypeEnum\npushint 2\n==\nselect\n", "txn TypeEnum\npushint 1\n==\nselect\n")
		},
	},
	{
		// M3: nonparticipation is permanent, so the program refuses it.
		name:    "the keyreg branch drops its nonparticipation check",
		applies: agBounded3,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agKeyregLabel, "txn Nonparticipation\n!\nassert\n", "")
		},
	},
	{
		// M4: a key registration takes the spend path, so it needs the cosigner
		// whenever spends do.
		name:    "the keyreg branch skips the cosigner",
		applies: func(a *agAccount) bool { return agBounded3(a) && agSpendCosigned(a) },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agKeyregLabel, "callsub "+agCosignerLabel+"\n", "")
		},
	},
	{
		// A rekey-only cosigner never signs a key registration, so a keyreg
		// branch that asks for it refuses what the planner admits.
		name:    "a rekey-only keyreg branch asks for the cosigner",
		applies: func(a *agAccount) bool { return agBounded3(a) && a.metadata.Cosigner != nil && !agSpendCosigned(a) },
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agKeyregLabel, "b "+agAcceptLabel+"\n", "callsub "+agCosignerLabel+"\nb "+agAcceptLabel+"\n")
		},
	},
	{
		// M5: a key registration has no recipient for a list to admit.
		name:    "the keyreg branch runs the spend path",
		applies: func(a *agAccount) bool { return agBounded3(a) && a.shape.Encoding != "" },
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agKeyregLabel, "b "+agAcceptLabel+"\n", "b "+agSpendLabel+"\n")
		},
	},
	{
		// M6.
		name:    "the keyreg ceiling is one lower",
		applies: func(a *agAccount) bool { return agBounded3(a) && a.keyregMaxFee != nil },
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", fmt.Sprintf("pushint %d\n", *a.keyregMaxFee), fmt.Sprintf("pushint %d\n", *a.keyregMaxFee-1))
		},
	},
	{
		// M7: bounded2 takes no key registration.
		name:    "a bounded2 shape renders bounded3's keyreg branch",
		applies: agBounded2,
		mutate: func(t *testing.T, a *agAccount) string {
			axfer := "bnz " + agAxferLabel + "\n"
			teal := agReplace(t, a.teal, "", axfer, axfer+"txn TypeEnum\npushint 2\n==\nbnz "+agKeyregLabel+"\n")
			return agReplace(t, teal, "", agRekeyLabel+":\n",
				agKeyregLabel+":\ntxn Nonparticipation\n!\nassert\nb "+agAcceptLabel+"\n\n"+agRekeyLabel+":\n")
		},
	},
	{
		// M8: the transfer ceiling caps key registrations instead, and a pay
		// over it passes.
		name:    "the transfer-ceiling gate keys on a transfer",
		applies: agFeeGateWithPay(true, false),
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", "pushint 2\n==\ntxn Fee\n", "pushint 2\n!=\ntxn Fee\n")
		},
	},
	{
		// M8: the keyreg ceiling caps everything else instead, and a pay over
		// it, which has no ceiling, is refused.
		name:    "the keyreg-ceiling gate keys on a key registration",
		applies: agFeeGateWithPay(false, true),
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", "pushint 2\n!=\ntxn Fee\n", "pushint 2\n==\ntxn Fee\n")
		},
	},
	{
		// M9: the type the gate does not cap is refused.
		name:    "a single-ceiling gate needs both",
		applies: func(a *agAccount) bool { return agBounded3(a) && (a.maxFee == nil) != (a.keyregMaxFee == nil) },
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", "<=\n||\nassert\n", "<=\n&&\nassert\n")
		},
	},
	{
		// M10. A transfer ceiling caps nothing on an account that takes key
		// registrations alone and refuses rekeys, so removing it there is an
		// equivalent mutant.
		name: "bounded3's fee gate is removed",
		applies: func(a *agAccount) bool {
			return agBounded3(a) && (a.keyregMaxFee != nil || a.maxFee != nil && (len(a.shape.Spend) > 1 || agRekeyAccepts(a)))
		},
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", agFeeGateText(a), "")
		},
	},
	{
		// M11: a bounded3 account without a ceiling takes any fee.
		name:    "a bounded3 account without a ceiling gains a gate",
		applies: agFeeFormOf(false, false),
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			gate := fmt.Sprintf("txn Fee\npushint %d\npushint %d\ntxn TypeEnum\npushint 2\n==\nselect\n<=\nassert\n", boundary.DefaultMaxFee, agKeyregMaxFee)
			envelope := "// === bounded transaction envelope ===\n"
			return agReplace(t, a.teal, "", envelope, envelope+gate)
		},
	},
	agRekeyNormalFormMutant("amount", "txn Amount\npushint 0\n==\nassert\n"),
	agRekeyNormalFormMutant("receiver", "txn Receiver\ntxn Sender\n==\nassert\n"),
	agRekeyNormalFormMutant("CloseRemainderTo", "txn CloseRemainderTo\nglobal ZeroAddress\n==\nassert\n"),
	agRekeyNormalFormMutant("AssetCloseTo", "txn AssetCloseTo\nglobal ZeroAddress\n==\nassert\n"),
	agRekeyNormalFormMutant("AssetSender", "txn AssetSender\nglobal ZeroAddress\n==\nassert\n"),
	{
		// A rekey that isn't pure (a payment, a close or clawback, another type)
		// passes; the planner refuses each as a hybrid.
		name:    "the rekey branch takes a rekey that isn't pure",
		applies: agRekeyAccepts,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agRekeyLabel, agPureRekeyForm, "")
		},
	},
	{
		// The spend path, on a bounded host and a plain one, needs the cosigner.
		// A bounded3 account that takes key registrations alone admits nothing
		// that reaches it, so the edit is an equivalent mutant there; its keyreg
		// branch has M4.
		name: "a cosigned spend skips the cosigner",
		applies: func(a *agAccount) bool {
			return agSpendCosigned(a) && (!agBounded3(a) || len(a.shape.Spend) != 1)
		},
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agSpendLabel, "callsub "+agCosignerLabel+"\n", "")
		},
	},
	{
		// Without the dispatch a plain host's rekey falls into its spend path,
		// which checks nothing about it. On a bounded host, and on a plain host
		// with a list, the same edit also refuses a listed rekey, so it does not
		// only weaken a check there; the O11 layout check covers the dispatch on
		// every shape.
		name:    "a plain host's RekeyTo dispatch is removed",
		applies: func(a *agAccount) bool { return a.plain && !a.shape.HasRekeyList() },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, "", "txn RekeyTo\nglobal ZeroAddress\n!=\nbnz "+agRekeyLabel+"\n", "")
		},
	},
	{
		name:    "the cosigner verification always passes",
		applies: func(a *agAccount) bool { return a.shape.Cosigner != "" },
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agCosignerScannedLabel, agCosignerVerify(a.shape.Cosigner), "pop\npop\npop\n")
		},
	},
	{
		// A plain host has no spend-effect list.
		name:    "a refused spend effect is allowed",
		applies: func(a *agAccount) bool { return !a.plain && agObservableEffect(a) != "" },
		mutate: func(t *testing.T, a *agAccount) string {
			label := "__aplane_bounded1_effect_" + string(agObservableEffect(a))
			return agReplace(t, a.teal, label, "err\n", "b "+agSpendLabel+"\n")
		},
	},
	{
		name:    "the recipient-list check is skipped",
		applies: agListReachable,
		mutate: func(t *testing.T, a *agAccount) string {
			call := "callsub __aplane_bounded1_layer3_recipient_allowed\nassert\n"
			if a.shape.Encoding == boundary.EncodingMerkle {
				call = "callsub __aplane_bounded1_merkle_verify\nassert\n"
			}
			return agReplace(t, a.teal, "", call, "pop\n")
		},
	},
	{
		name: "the Merkle root comparison is dropped",
		applies: func(a *agAccount) bool {
			return a.shape.Encoding == boundary.EncodingMerkle && agListReachable(a)
		},
		mutate: func(t *testing.T, a *agAccount) string {
			root, err := merkleallowlist.RootHexFromRecipientsParam(a.keyMaterial.Parameters[boundary.ParameterRecipients])
			if err != nil {
				t.Fatal(err)
			}
			// The computed root is the only value on the stack: drop it and approve.
			return agReplace(t, a.teal, "", "pushbytes 0x"+root+"\n==\nretsub\n", "pop\npushint 1\nretsub\n")
		},
	},
	{
		name:    "the rekey-to list's root comparison is dropped",
		applies: agHasRekeyList,
		mutate: func(t *testing.T, a *agAccount) string {
			// The folded hash is the only value on the stack: drop it and accept.
			return agReplace(t, a.teal, agRekeyLabel, "pushbytes 0x"+a.metadata.RekeyList.RootHex+"\n==\nassert\n", "pop\n")
		},
	},
	{
		name:    "the rekey-to list's leaf leaves out the salt",
		applies: agHasRekeyList,
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			salted := fmt.Sprintf("pushbytes 0x02\narg %d\npushint 0\npushint 32\nextract3\nconcat\ntxn RekeyTo\n", a.listProofIndex)
			return agReplace(t, a.teal, agRekeyLabel, salted, "pushbytes 0x02\ntxn RekeyTo\n")
		},
	},
	{
		name:    "the rekey-to list's leaf prefix is the recipient tree's",
		applies: agHasRekeyList,
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			leaf := fmt.Sprintf("\narg %d\npushint 0\npushint 32\nextract3\n", a.listProofIndex)
			return agReplace(t, a.teal, agRekeyLabel, "pushbytes 0x02"+leaf, "pushbytes 0x00"+leaf)
		},
	},
	{
		// A short proof cannot pass any program that still folds four 32-byte
		// siblings, since extract3 past its end fails; what the length check
		// alone refuses is a long proof whose first 160 bytes are real.
		name:    "the rekey-to list proof's length check is removed",
		applies: agHasRekeyList,
		mutate: func(t *testing.T, a *agAccount) string {
			return agReplace(t, a.teal, agRekeyLabel, fmt.Sprintf("arg %d\nlen\npushint 160\n==\nassert\n", a.listProofIndex), "")
		},
	},
	{
		name:    "the listed rekey accepts any target",
		applies: agHasRekeyList,
		mutate: func(t *testing.T, a *agAccount) string {
			return agListBody(t, a, "b "+agAcceptLabel+"\n")
		},
	},
	{
		name:    "the refused branch's err replaces the list check",
		applies: agHasRekeyList,
		rejects: true,
		mutate: func(t *testing.T, a *agAccount) string {
			return agListBody(t, a, "err\n")
		},
	},
}

// TestBoundedAgreementMutantsAreCaught is the harness's negative control. Most
// mutants remove or weaken one check, so on every shape they apply to they must
// accept something the planner refuses; the search stops at the first such run. A
// weakening mutant that rejects something the planner admits before then is a
// broken edit, not a weakened check, and fails too. A rejecting mutant (rejects)
// is the other way round: it must reject something the planner admits, and must
// not accept anything the planner refuses before then.
func TestBoundedAgreementMutantsAreCaught(t *testing.T) {
	accounts := agLoad(t)
	for _, m := range agMutants {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			applied := 0
			for _, a := range accounts {
				if !m.applies(a) {
					continue
				}
				applied++
				mutated := m.mutate(t, a)
				if mutated == a.teal {
					t.Errorf("%s: the mutant leaves the program unchanged", a.name)
					continue
				}
				program, err := avmsim.Assemble(mutated)
				if err != nil {
					t.Fatalf("%s: assemble the mutant: %v", a.name, err)
				}
				var caught, wrongWay *agRun
				agCompare(t, a, program, a.corpus, func(r agRun) bool {
					opens, breaks := r.got && !r.want, !r.got && r.want
					switch {
					case (opens && !m.rejects) || (breaks && m.rejects):
						caught = &r
						return false
					case (opens || breaks) && wrongWay == nil:
						wrongWay = &r
					}
					return true
				})
				switch {
				case wrongWay != nil && m.rejects:
					t.Errorf("%s: the mutant accepts what the planner refuses, so the edit opens the program: %s", m.name, wrongWay.String(a))
				case wrongWay != nil:
					t.Errorf("%s: the mutant rejects what the planner admits, so the edit breaks the program: %s", m.name, wrongWay.String(a))
				}
				if caught == nil {
					t.Errorf("%s: %s: the mutant survives", m.name, a.name)
					continue
				}
				if applied == 1 {
					t.Logf("%s: caught, for example: %s", m.name, caught.String(a))
				}
			}
			if applied == 0 {
				t.Errorf("%s: the mutant applies to no shape", m.name)
			}
			t.Logf("%s: caught on %d shapes", m.name, applied)
		})
	}
}
