// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"sort"

	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// approvalBinding records what an approval decision covered, so signing can
// prove it signs exactly that: the approval gate binds the plan when it
// passes, and every signing path checks the binding just before it signs.
// Nothing between approval and signing may change the group.
type approvalBinding struct {
	bound  bool
	digest [32]byte
	// judged are the positions the approval gates judged, each with the key
	// selector whose policy judged it (runApprovalGates). The leaders'
	// follower masks are built from them (approvedFollowerMask).
	judged map[int]string
}

// approvalDigest hashes everything an approval decision covers: each
// transaction of the final group, the bytes of every passthrough slot, which
// slots are foreign, the key that signs each request and the LogicSig
// arguments it signs with, which slots lead and which follow their account's
// group, and, for a rotating spend, the stages it hands the account between
// and the target stage's address.
func approvalDigest(req signerapi.GroupSignRequest, plan *PlanResult) [32]byte {
	h := sha256.New()
	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	writeField([]byte("aplane.approval-binding.v1"))
	writeField(binary.BigEndian.AppendUint64(nil, uint64(len(plan.AllTxns))))
	for _, txn := range plan.AllTxns {
		writeField(txnutil.EncodeWithPrefix(txn))
	}
	writeIndexed := func(label string, indices []int, value func(int) []byte) {
		writeField([]byte(label))
		writeField(binary.BigEndian.AppendUint64(nil, uint64(len(indices))))
		for _, i := range indices {
			writeField(binary.BigEndian.AppendUint64(nil, uint64(i)))
			writeField(value(i))
		}
	}
	writeIndexed("passthrough", sortedKeys(plan.PassthroughIndices), func(i int) []byte { return plan.PassthroughSignedTxns[i] })
	writeIndexed("foreign", sortedKeys(plan.ForeignIndices), func(int) []byte { return nil })
	requests := make([]int, len(req.Requests))
	for i := range requests {
		requests[i] = i
	}
	writeIndexed("auth", requests, func(i int) []byte { return []byte(req.Requests[i].AuthAddress) })
	writeIndexed("lsig_args", requests, func(i int) []byte { return encodeLsigArgs(req.Requests[i].LsigArgs) })
	writeIndexed("group_roles", slices.Sorted(maps.Keys(plan.GroupRoles)), func(i int) []byte { return []byte{byte(plan.GroupRoles[i])} })
	writeField([]byte("rotating"))
	if r := plan.Rotating; r != nil {
		writeField([]byte{1})
		writeField(binary.BigEndian.AppendUint64(nil, r.Stage))
		writeField(binary.BigEndian.AppendUint64(nil, r.Target))
		writeField(r.TargetAddress[:])
	} else {
		writeField([]byte{0})
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// encodeLsigArgs encodes a request's LogicSig arguments canonically: sorted
// by name, each name and value length-prefixed, so the digest does not
// depend on map iteration order. No arguments and an empty map are the same.
func encodeLsigArgs(args map[string]string) []byte {
	names := make([]string, 0, len(args))
	for name := range args {
		names = append(names, name)
	}
	sort.Strings(names)
	out := binary.BigEndian.AppendUint64(nil, uint64(len(names)))
	for _, name := range names {
		out = binary.BigEndian.AppendUint64(out, uint64(len(name)))
		out = append(out, name...)
		out = binary.BigEndian.AppendUint64(out, uint64(len(args[name])))
		out = append(out, args[name]...)
	}
	return out
}

func sortedKeys(set map[int]bool) []int {
	keys := make([]int, 0, len(set))
	for k, ok := range set {
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Ints(keys)
	return keys
}

// bindApproval records digest, computed before the approval gate ran, as
// what the approval covered, and the positions the gates judged.
func (p *PlanResult) bindApproval(digest [32]byte, judged map[int]string) {
	p.approval = approvalBinding{bound: true, digest: digest, judged: maps.Clone(judged)}
}

// checkApprovalBinding refuses to sign unless the plan was approved and is
// still exactly what the approval covered.
func checkApprovalBinding(req signerapi.GroupSignRequest, plan *PlanResult) *ServiceError {
	if plan == nil || !plan.approval.bound {
		return internal("refusing to sign: the transaction group has no approval decision")
	}
	if approvalDigest(req, plan) != plan.approval.digest {
		return internal("refusing to sign: the transaction group changed after it was approved")
	}
	return nil
}
