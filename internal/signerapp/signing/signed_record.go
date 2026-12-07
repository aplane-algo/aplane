// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"encoding/base32"
	"encoding/base64"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	// ApprovalSourceHuman means an operator explicitly approved the prompt.
	ApprovalSourceHuman = "human"
	// ApprovalSourceUserAutoApprove means the signer's User Auto-Approve
	// setting satisfied the approval or review gate without an operator prompt.
	ApprovalSourceUserAutoApprove = "user_auto_approve"
	// ApprovalSourceAlwaysApprove means a policy Always Approve rule approved
	// the request without prompting the operator.
	ApprovalSourceAlwaysApprove = "always_approve"
)

// approvalOutcome describes how a client-signing request was approved for
// SIGN_APPROVED audit records, and which positions the gates judged.
type approvalOutcome struct {
	PolicyRuleID   string
	ApprovalSource string
	// JudgedAuth maps each position both the signer invariants and the
	// policy judged to the key selector whose policy judged it. The approval
	// binding keeps it for the leaders' follower masks (approvedFollowerMask).
	JudgedAuth map[int]string
}

// SignedRecord is the audit record of one transaction this signer signed: the
// transaction as signed, after planning raised its fee, set its group ID and
// added dummies, and the group it was signed in. A refusal that names one
// transaction of a request records it the same way, built from the same
// group, for a transaction the signer did not sign: the transaction as
// planned, in the group the signer was asked to sign
// (AuditApproveLogger.LogSignRejectedRecord). It never holds key material,
// signatures or LogicSig argument values.
type SignedRecord struct {
	// AuthAddress is the signing key's address, or a cosigner's Witness Key ID.
	AuthAddress    string
	TxnSender      string
	Details        string
	PolicyRuleID   string
	ApprovalSource string
	TxID           string
	// Fee is the signed transaction's fee, in microAlgos.
	Fee uint64
	// GroupID (base64) and GroupTxIDs, every transaction of the group in
	// order, are empty for a transaction signed alone. The last DummyCount
	// of GroupTxIDs are the dummies this request added and signed.
	GroupID    string
	GroupTxIDs []string
	DummyCount int
}

// signedGroup is what every SignedRecord of one request shares: the final
// group, and how many of its trailing transactions are dummies this request
// signed. Every record built from it shares its one txIDs slice as
// GroupTxIDs; nothing that receives a record changes it (the audit log
// bounds a copy of its own).
type signedGroup struct {
	txns       []types.Transaction
	txIDs      []string
	groupID    string
	dummyCount int
}

// signedGroupOf describes the final group a request signed. txns are the
// transactions exactly as signed, whose IDs it computes as the executor
// does when it signs them, and whose group ID the planner set; dummyCount
// is how many trailing ones are dummies this request added and signed (none
// for a frozen group, whose dummies the client signs).
func signedGroupOf(txns []types.Transaction, dummyCount int) signedGroup {
	txIDs := make([]string, len(txns))
	for i, txn := range txns {
		txIDs[i] = algocrypto.GetTxID(txn)
	}
	var groupID types.Digest
	if len(txns) > 0 {
		groupID = txns[0].Group
	}
	return newSignedGroup(txns, txIDs, groupID, dummyCount)
}

// decodedSignedGroup describes a group signed as the client sent it, with
// the IDs computed from its bytes at decode, the IDs that were signed, and
// the group ID its decode validated every transaction carries.
func decodedSignedGroup(group *canonical.Group, dummyCount int) signedGroup {
	if group == nil {
		return signedGroup{}
	}
	txns := make([]types.Transaction, len(group.Entries))
	txIDs := make([]string, len(group.Entries))
	for i, entry := range group.Entries {
		txns[i] = entry.Txn
		txIDs[i] = txIDString(entry.TxID)
	}
	return newSignedGroup(txns, txIDs, group.GroupID, dummyCount)
}

// auditedGroup is the group a request's audit records name, built once for
// every record of that request, approved and refused alike: for a frozen plan
// (a cosigned component, a rotating sign), the IDs decoded from the presented
// bytes, which the signatures cover; for a group the planner built, the IDs
// of its transactions as the executor encodes them to sign. Its dummy count is
// signerSignedDummies(plan).
func auditedGroup(plan *PlanResult) signedGroup {
	if plan.presented != nil {
		return decodedSignedGroup(plan.presented, signerSignedDummies(plan))
	}
	return signedGroupOf(plan.AllTxns, signerSignedDummies(plan))
}

// signerSignedDummies is how many of plan's trailing transactions are dummies
// the signer added and signs itself: the dummy_count its audit records carry.
// A cosigned component's frozen group carries dummies the client signs, so it
// has none; the planner's group and a rotating sign's carry the signer's own.
func signerSignedDummies(plan *PlanResult) int {
	if plan.Frozen && plan.Rotating == nil {
		return 0
	}
	return len(plan.DummyTxns)
}

// txIDString is a transaction ID in the text form Algorand writes it in:
// unpadded base32.
func txIDString(id [32]byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:])
}

// newSignedGroup records groupID only when the transactions were signed in
// a group; a transaction signed alone has none.
func newSignedGroup(txns []types.Transaction, txIDs []string, groupID types.Digest, dummyCount int) signedGroup {
	g := signedGroup{txns: txns, txIDs: txIDs, dummyCount: dummyCount}
	if groupID != (types.Digest{}) {
		g.groupID = base64.StdEncoding.EncodeToString(groupID[:])
	}
	return g
}

// record is the SignedRecord of the transaction at index, signed by
// authAddress: its own fields from that transaction, in the group it was
// signed in.
func (g signedGroup) record(index int, authAddress, details string, outcome approvalOutcome) SignedRecord {
	r := SignedRecord{
		AuthAddress:    authAddress,
		Details:        details,
		PolicyRuleID:   outcome.PolicyRuleID,
		ApprovalSource: outcome.ApprovalSource,
	}
	if index < 0 || index >= len(g.txns) {
		return r
	}
	txn := g.txns[index]
	r.TxnSender = txn.Sender.String()
	r.TxID = g.txIDs[index]
	r.Fee = uint64(txn.Fee)
	return g.inGroup(r)
}

// inGroup is r with the group it was signed in: the group ID, every
// transaction ID of the group, and how many are dummies this request
// signed. r keeps its own fields; a transaction signed alone has no group.
func (g signedGroup) inGroup(r SignedRecord) SignedRecord {
	if g.groupID != "" {
		r.GroupID = g.groupID
		r.GroupTxIDs = g.txIDs
		r.DummyCount = g.dummyCount
	}
	return r
}
