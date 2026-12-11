// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// The conformance vectors of the group program's specification,
// github.com/makman568/algorand-group-auth, copied unchanged from
// vectors/perSenderGroup.json at commit specCommit, which specifies protocol
// version specVersion. The Lean proof there generates them from the
// definitions its soundness theorem reasons about. A new protocol version, or
// new vectors for the same one, is copied in whole with the constants updated;
// a change to the document alone needs no copy.
const (
	specVersion       = "1.0.0"
	specCommit        = "b726438a4689883650425d193374e5dd75d7275c"
	specVectorsSHA256 = "508e56713f59e800e92b31fe876e4cc180f768dbe51ef45331f0398efc7e8e6e"
	specVectorsFile   = "testdata/group_auth_vectors.json"
)

type specVectors struct {
	Format       string `json:"format"`
	MaxGroupSize int    `json:"maxGroupSize"`
	Groups       []struct {
		Senders  []byte    `json:"senders"`
		Rekeys   []int     `json:"rekeys"`
		Closes   []int     `json:"closes"`
		Outcomes []string  `json:"outcomes"`
		Masks    []*string `json:"masks"`
	} `json:"groups"`
}

func loadSpecVectors(t *testing.T) specVectors {
	t.Helper()
	raw, err := os.ReadFile(specVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != specVectorsSHA256 {
		t.Fatalf("%s is not the vectors of spec commit %s: sha256 %x", specVectorsFile, specCommit, sum)
	}
	var v specVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Format != "group-auth-perSenderGroup-vectors/1" {
		t.Fatalf("vector format %q", v.Format)
	}
	return v
}

// programRunner runs the rendered VerifyTEAL, assembled once, at the positions
// of one group.
type programRunner struct {
	t       *testing.T
	prog    *avmsim.Program
	txns    []types.Transaction
	simTxns []avmsim.Txn
	groupID types.Digest
}

func newProgramRunner(t *testing.T) *programRunner {
	t.Helper()
	teal, err := VerifyTEAL(sigconstruction.Ed25519(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble("#pragma version 13\n" + teal)
	if err != nil {
		t.Fatal(err)
	}
	return &programRunner{t: t, prog: prog}
}

// load sets the group the runner runs at. The SDK computes no group ID past
// MaxGroupSize, so a larger group carries a stand-in, as in
// TestGroupSizeLimit: the program reads only the group's size and
// transactions.
func (r *programRunner) load(members []member) {
	r.t.Helper()
	if len(members) <= MaxGroupSize {
		r.txns, r.groupID = buildGroup(r.t, members, true)
	} else {
		r.txns, _ = buildGroup(r.t, members, false)
		r.groupID = types.Digest{1}
	}
	r.simTxns = make([]avmsim.Txn, len(r.txns))
	for i, txn := range r.txns {
		txID := txIDOf(txn)
		r.simTxns[i] = avmsim.Txn{
			"TxID":             avmsim.B(txID[:]),
			"Sender":           avmsim.B(txn.Sender[:]),
			"RekeyTo":          avmsim.B(txn.RekeyTo[:]),
			"CloseRemainderTo": avmsim.B(txn.CloseRemainderTo[:]),
		}
	}
}

// leads reports whether position l is accepted with a signature over its
// group-auth message for mask.
func (r *programRunner) leads(l int, mask uint64) bool {
	r.t.Helper()
	message := Message(txIDOf(r.txns[l]), mask)
	return r.run(l, [][]byte{stubSignature(message[:])})
}

// run reports whether the program accepts position i with args.
func (r *programRunner) run(i int, args [][]byte) bool {
	r.t.Helper()
	hooks := avmsim.Hooks{Ed25519: func(data, sig, key []byte) bool {
		return bytes.Equal(key, testKey) && bytes.Equal(sig, stubSignature(data))
	}}
	ok, err := r.prog.RunGroup(avmsim.Group{Txns: r.simTxns, Index: i, ID: r.groupID[:]}, args, hooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		r.t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

// TestProgramMatchesSpecVectors runs the program VerifyTEAL renders at every
// position of every group in the specification's conformance vectors, as its
// section 8.1 describes. Each position runs with no arguments, with a
// signature over some other message and, where the vector gives a mask, with a
// signature over the group-auth message for it: a fault refuses every run, a
// follower accepts every run, and a leader accepts only the last. A follower
// is attached on chain with no arguments. A leader's mask in a group of at most
// MaxGroupSize must also be the follower mask taken from the group.
func TestProgramMatchesSpecVectors(t *testing.T) {
	v := loadSpecVectors(t)
	if v.MaxGroupSize != MaxGroupSize {
		t.Fatalf("MaxGroupSize is %d; the vectors of spec version %s are for %d", MaxGroupSize, specVersion, v.MaxGroupSize)
	}
	r := newProgramRunner(t)
	wrong := [][]byte{stubSignature([]byte("not the message"))}
	for _, g := range v.Groups {
		members := make([]member, len(g.Senders))
		for i, sender := range g.Senders {
			members[i] = member{sender: sender}
			if g.Rekeys[i] == 1 {
				members[i].rekeyTo = 0x77
			}
			if g.Closes[i] == 1 {
				members[i].closeTo = 0x78
			}
		}
		r.load(members)
		for i, outcome := range g.Outcomes {
			signed := false
			if g.Masks[i] != nil {
				mask, err := strconv.ParseUint((*g.Masks[i])[2:], 16, 64)
				if err != nil {
					t.Fatal(err)
				}
				if outcome == "leader" && len(members) <= MaxGroupSize && mask != followerMask(r.txns, i) {
					t.Errorf("%v: the vector's mask at leader %d is %#x, the group's %#x", g.Senders, i, mask, followerMask(r.txns, i))
				}
				signed = r.leads(i, mask)
			}
			unsigned := r.run(i, wrong)
			bare := r.run(i, nil)
			var ok bool
			switch outcome {
			case "fault":
				ok = !signed && !unsigned && !bare
			case "follower":
				ok = unsigned && bare && (g.Masks[i] == nil || signed)
			case "leader":
				ok = signed && !unsigned && !bare
			default:
				t.Fatalf("unknown outcome %q", outcome)
			}
			if !ok {
				t.Errorf("senders %v rekeys %v closes %v position %d: the spec says %s; the program accepted %v with the signature, %v with another, %v with none",
					g.Senders, g.Rekeys, g.Closes, i, outcome, signed, unsigned, bare)
			}
		}
	}
}
