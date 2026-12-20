// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/appspec"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
	"github.com/aplane-algo/aplane/internal/stagetable"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/txnutil"

	"github.com/aplane-algo/aplane/pkg/signerapi"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// recordingReleaseAudit captures ROTATING_RELEASE entries and can fail.
type recordingReleaseAudit struct {
	releases []ReleaseRecord
	fail     error
	// approved counts approvals audited without a matched review rule;
	// rules holds the rule IDs of approvals that matched one. signed holds
	// every approval's record; withheld the SIGN_FAILED entries of
	// signatures recorded as signed that never left.
	approved int
	rules    []string
	signed   []SignedRecord
	withheld []withheldSignature
	// onRelease runs as a release is audited.
	onRelease func()
}

func (a *recordingReleaseAudit) LogSignApproved(record SignedRecord) {
	a.signed = append(a.signed, record)
	if record.PolicyRuleID == "" {
		a.approved++
		return
	}
	a.rules = append(a.rules, record.PolicyRuleID)
}

type withheldSignature struct {
	record SignedRecord
	reason string
}

func (a *recordingReleaseAudit) LogSignWithheld(record SignedRecord, reason string) {
	a.withheld = append(a.withheld, withheldSignature{record: record, reason: reason})
}

func (a *recordingReleaseAudit) LogSignRejectedRecord(SignedRecord, string) {}
func (a *recordingReleaseAudit) LogRotatingRelease(account, txid string, stage, lastValid, tree uint64, index uint32) error {
	if a.onRelease != nil {
		a.onRelease()
	}
	if a.fail != nil {
		return a.fail
	}
	a.releases = append(a.releases, ReleaseRecord{Account: account, Stage: stage, TxID: txid, LastValid: lastValid, Leaves: []LeafRelease{{Tree: tree, Index: index, TxID: txid, LastValid: lastValid}}})
	return nil
}

// signingFixture extends the table fixture with approval, policy and
// release memory, so prepare and sign can run end to end against the fake
// chain.
func newSigningFixture(t *testing.T) (*rotatingFixture, *recordingReleaseAudit) {
	t.Helper()
	return newSigningFixtureFor(t, wotscTestType)
}

func newSigningFixtureFor(t testing.TB, kind rotatingTestType) (*rotatingFixture, *recordingReleaseAudit) {
	t.Helper()
	f := newRotatingFixtureFor(t, kind)
	audit := &recordingReleaseAudit{}
	approve := true
	f.svc.Approval = &ApprovalService{UserAutoApprove: approve}
	f.svc.GenerateTxnDescriptionFromTxn = describeAs("txn")
	f.svc.PolicyFor = fixedPolicy(policy.DefaultConfig())
	f.svc.AuditLog = audit
	f.svc.Rotating.Releases = &ReleaseMemory{}
	f.chain.round = 1000
	return f, audit
}

func (f *rotatingFixture) spend(firstValid, lastValid uint64) types.Transaction {
	var gh [32]byte
	copy(gh[:], rotatingTestGenesis)
	return types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      f.account,
			Fee:         1000,
			FirstValid:  types.Round(firstValid),
			LastValid:   types.Round(lastValid),
			GenesisHash: gh,
		},
		PaymentTxnFields: types.PaymentTxnFields{Receiver: f.account, Amount: 0},
	}
}

func (f *rotatingFixture) prepare(t *testing.T, txn types.Transaction) (*signerapi.RotatingPrepareResponse, *ServiceError) {
	t.Helper()
	return f.svc.PrepareRotatingWithContext(context.Background(), signerapi.RotatingPrepareRequest{
		Account: f.account.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(txn),
	}, f.session)
}

func (f *rotatingFixture) sign(t *testing.T, txns []string) (*signerapi.RotatingSignResponse, *ServiceError) {
	t.Helper()
	return f.svc.SignRotatingWithContext(context.Background(), signerapi.RotatingSignRequest{
		Account: f.account.String(), Transactions: txns,
	}, f.session)
}

func mustPrepare(t *testing.T, f *rotatingFixture, txn types.Transaction) *signerapi.RotatingPrepareResponse {
	t.Helper()
	prep, err := f.prepare(t, txn)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	return prep
}

func mustSign(t *testing.T, f *rotatingFixture, txns []string) *signerapi.RotatingSignResponse {
	t.Helper()
	resp, err := f.sign(t, txns)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return resp
}

// land simulates the released rotation confirming on chain.
func (f *rotatingFixture) land(t *testing.T, resp *signerapi.RotatingSignResponse) {
	t.Helper()
	f.chain.authorizer = f.stageAddress(t, resp.Target)
	f.chain.round += 3
}

// TestRotatingHappyPathThreeRotations runs three rotations through prepare
// and sign for every rotating key type; the number of resource dummies is
// the only per-type difference in the protocol.
func TestRotatingHappyPathThreeRotations(t *testing.T) {
	for _, kind := range rotatingTestTypes {
		t.Run(kind.keyType, func(t *testing.T) {
			f, audit := newSigningFixtureFor(t, kind)
			runHappyPathThreeRotations(t, f, audit)
		})
	}
}

func runHappyPathThreeRotations(t *testing.T, f *rotatingFixture, audit *recordingReleaseAudit) {
	t.Helper()
	groupSize := f.kind.dummies + 1
	for stage := uint64(0); stage < 3; stage++ {
		prep := mustPrepare(t, f, f.spend(f.chain.round, f.chain.round+100))
		if prep.Stage != stage || prep.Target != stage+1 || prep.RekeyTo != f.stageAddress(t, stage+1).String() {
			t.Fatalf("stage %d prepare = %+v", stage, prep)
		}
		if len(prep.Transactions) != groupSize || prep.Mutations == nil || prep.Mutations.DummiesAdded != f.kind.dummies {
			t.Fatalf("stage %d group = %d txns, mutations %+v", stage, len(prep.Transactions), prep.Mutations)
		}
		resp := mustSign(t, f, prep.Transactions)
		if resp.Stage != stage || resp.Target != stage+1 || len(resp.Signed) != groupSize {
			t.Fatalf("stage %d sign = %+v", stage, resp)
		}
		// The LogicSig attached is the live stage's program, so its address
		// is the authorizer the chain showed.
		var stxn types.SignedTxn
		raw, _ := hex.DecodeString(resp.Signed[0])
		if err := msgpack.Decode(raw, &stxn); err != nil {
			t.Fatal(err)
		}
		if stxn.Txn.RekeyTo != f.stageAddress(t, stage+1) {
			t.Fatalf("signed rekey to %s, want stage %d", stxn.Txn.RekeyTo, stage+1)
		}
		if stage > 0 && stxn.AuthAddr != f.stageAddress(t, stage) {
			t.Fatalf("auth addr %s, want stage %d", stxn.AuthAddr, stage)
		}
		rec, ok := f.svc.Rotating.Releases.Get(f.account.String())
		if !ok || rec.Stage != stage || rec.StageAddr != f.stageAddress(t, stage) || rec.NextAddr != f.stageAddress(t, stage+1) || rec.TxID != resp.TxID {
			t.Fatalf("release memory = %+v, %v", rec, ok)
		}
		checkRotatingSignedRecord(t, f, audit, stage, resp)
		f.land(t, resp)
	}
	if len(audit.releases) != 3 || audit.releases[2].Stage != 2 {
		t.Fatalf("audit releases = %+v", audit.releases)
	}
	// The table now covers every stage used plus the next target.
	if f.table(t).Len() < 4 {
		t.Fatalf("table len = %d, want at least 4", f.table(t).Len())
	}
}

// checkRotatingSignedRecord checks that a rotating sign recorded what it
// released as signed: the response's TxID and group, with the dummies it
// signed, and the fee of the spend as signed.
func checkRotatingSignedRecord(t *testing.T, f *rotatingFixture, audit *recordingReleaseAudit, stage uint64, resp *signerapi.RotatingSignResponse) {
	t.Helper()
	if len(audit.signed) != int(stage)+1 || len(audit.withheld) != 0 {
		t.Fatalf("stage %d: signed %+v, withheld %+v; want one signed record per sign", stage, audit.signed, audit.withheld)
	}
	got := audit.signed[stage]
	if got.TxID != resp.TxID || got.AuthAddress != f.account.String() || got.TxnSender != f.account.String() {
		t.Fatalf("stage %d record %+v, want txid %s for %s", stage, got, resp.TxID, f.account)
	}
	grouped := len(resp.Signed) > 1
	if grouped && (got.GroupID != resp.GroupID || len(got.GroupTxIDs) != len(resp.Signed) || got.DummyCount != len(resp.Signed)-1) {
		t.Fatalf("stage %d recorded group %q %v with %d dummies, want %q and the %d signed transactions", stage, got.GroupID, got.GroupTxIDs, got.DummyCount, resp.GroupID, len(resp.Signed))
	}
	for i, signedHex := range resp.Signed {
		var stxn types.SignedTxn
		raw, _ := hex.DecodeString(signedHex)
		if err := msgpack.Decode(raw, &stxn); err != nil {
			t.Fatal(err)
		}
		if i == 0 && got.Fee != uint64(stxn.Txn.Fee) {
			t.Fatalf("stage %d recorded fee %d, want the signed %d", stage, got.Fee, stxn.Txn.Fee)
		}
		if grouped && got.GroupTxIDs[i] != algocrypto.GetTxID(stxn.Txn) {
			t.Fatalf("stage %d group txid %d = %s, want the signed %s", stage, i, got.GroupTxIDs[i], algocrypto.GetTxID(stxn.Txn))
		}
	}
}

func TestRotatingPrepareRejectsMalformedSpends(t *testing.T) {
	f, _ := newSigningFixture(t)
	good := f.spend(1000, 1100)
	cases := map[string]func(*types.Transaction){
		"wrong sender":  func(x *types.Transaction) { x.Sender = types.Address{9} },
		"wrong network": func(x *types.Transaction) { x.GenesisHash[0] ^= 1 },
		"close-out":     func(x *types.Transaction) { x.CloseRemainderTo = types.Address{9} },
		"window of 101": func(x *types.Transaction) { x.LastValid = x.FirstValid + 101 },
		"rekey preset":  func(x *types.Transaction) { x.RekeyTo = types.Address{9} },
		"grouped":       func(x *types.Transaction) { x.Group = types.Digest{1} },
	}
	for name, mutate := range cases {
		txn := good
		mutate(&txn)
		if _, err := f.prepare(t, txn); err == nil || err.Kind != ErrorBadRequest {
			t.Errorf("%s: err = %v, want bad request", name, err)
		}
	}
	if f.table(t).Len() > 2 {
		t.Fatalf("rejected prepares extended the table to %d", f.table(t).Len())
	}
}

// A rotating key's bound genesis is not enough: the network must also be one
// this node is configured for. Both rotating paths refuse an unconfigured
// network before any gate or chain read runs.
func TestRotatingRefusesANetworkThisNodeIsNotConfiguredFor(t *testing.T) {
	custom := bytes.Repeat([]byte{0x5a}, 32)
	saved := rotatingTestGenesis
	rotatingTestGenesis = custom
	t.Cleanup(func() { rotatingTestGenesis = saved })

	f, audit := newSigningFixture(t)
	configured, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{
		base64.StdEncoding.EncodeToString(custom): "customnet",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Planner.GenesisHashResolver = configured
	prep := mustPrepare(t, f, f.spend(1000, 1100))

	// The node drops the network from its configuration.
	f.svc.Planner.GenesisHashResolver = apconfig.GenesisHashNetworkResolver{}
	reads := f.chain.reads
	if _, err := f.prepare(t, f.spend(1000, 1100)); err == nil || err.Kind != ErrorBadRequest ||
		!strings.Contains(err.Message, "unrecognized genesis hash") {
		t.Fatalf("prepare on an unconfigured network: err = %v, want unrecognized genesis hash", err)
	}
	if _, err := f.sign(t, prep.Transactions); err == nil || err.Kind != ErrorBadRequest ||
		!strings.Contains(err.Message, "unrecognized genesis hash") {
		t.Fatalf("sign on an unconfigured network: err = %v, want unrecognized genesis hash", err)
	}
	if f.chain.reads != reads {
		t.Fatalf("refused requests read the chain %d times", f.chain.reads-reads)
	}
	if len(audit.releases) != 0 {
		t.Fatal("a refused sign recorded a release")
	}
}

func TestRotatingSignIsTheValidationBoundary(t *testing.T) {
	f, _ := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	decode := func(h string) types.Transaction {
		txn, err := txnutil.DecodePrefixedHex(h)
		if err != nil {
			t.Fatal(err)
		}
		return txn
	}
	spend, dummy := decode(prep.Transactions[0]), decode(prep.Transactions[1])
	with := func(mutateSpend func(*types.Transaction), mutateDummy func(*types.Transaction)) []string {
		s, d := spend, dummy
		if mutateSpend != nil {
			mutateSpend(&s)
		}
		if mutateDummy != nil {
			mutateDummy(&d)
		}
		return []string{txnutil.EncodeWithPrefixHex(s), txnutil.EncodeWithPrefixHex(d)}
	}
	cases := map[string][]string{
		"rekey to a non-stage":      with(func(x *types.Transaction) { x.RekeyTo = types.Address{7} }, nil),
		"rekey to the live stage":   with(func(x *types.Transaction) { x.RekeyTo = f.account }, nil),
		"rekey two stages ahead":    with(func(x *types.Transaction) { x.RekeyTo = f.stageAddress(t, 2) }, nil),
		"fee lowered":               with(func(x *types.Transaction) { x.Fee = 1000 }, nil),
		"dummy note changed":        with(nil, func(x *types.Transaction) { x.Note = []byte("x") }),
		"group id cleared":          with(func(x *types.Transaction) { x.Group = types.Digest{} }, func(x *types.Transaction) { x.Group = types.Digest{} }),
		"dummy dropped":             prep.Transactions[:1],
		"amount changed after prep": with(func(x *types.Transaction) { x.Amount = 5 }, nil),
	}
	for name, txns := range cases {
		_, err := f.sign(t, txns)
		if err == nil || err.Kind != ErrorBadRequest {
			t.Errorf("%s: err = %v, want bad request", name, err)
		}
	}
	// A stage-2 target was derived to serve the lookup above; the table may
	// have grown, but it is a cache and nothing was signed.
	if _, ok := f.svc.Rotating.Releases.Get(f.account.String()); ok {
		t.Fatal("a rejected sign recorded a release")
	}
	// The untouched group still signs.
	mustSign(t, f, prep.Transactions)
}

func TestRotatingSignRefusesWhenTheAccountMovedDuringApproval(t *testing.T) {
	f, _ := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	// Another release from stage 0 landed before this one was approved.
	f.chain.authorizer = f.stageAddress(t, 1)
	_, err := f.sign(t, prep.Transactions)
	if err == nil || err.Kind != ErrorRotatingStageChanged {
		t.Fatalf("err = %v, want rotating_stage_changed", err)
	}
	if _, ok := f.svc.Rotating.Releases.Get(f.account.String()); ok {
		t.Fatal("a refused sign recorded a release")
	}
	// Rebuilding from stage 1 works: the next prepare targets stage 2.
	prep = mustPrepare(t, f, f.spend(1000, 1100))
	if prep.Stage != 1 || prep.Target != 2 {
		t.Fatalf("prepare after move = %+v", prep)
	}
	mustSign(t, f, prep.Transactions)
}

// wantWindowNotCurrent asserts a round-relative timing refusal: the dedicated
// code, HTTP 409, and the message naming which bound failed.
func wantWindowNotCurrent(t *testing.T, label string, err *ServiceError, phrase string) {
	t.Helper()
	if err == nil || err.Kind != ErrorRotatingWindowNotCurrent {
		t.Fatalf("%s: err = %v, want %s", label, err, signerapi.ErrCodeRotatingWindowNotCurrent)
	}
	if err.Code() != signerapi.ErrCodeRotatingWindowNotCurrent || err.HTTPStatus() != http.StatusConflict {
		t.Fatalf("%s: code %q status %d, want %q %d", label, err.Code(), err.HTTPStatus(), signerapi.ErrCodeRotatingWindowNotCurrent, http.StatusConflict)
	}
	if !strings.Contains(err.Message, phrase) {
		t.Fatalf("%s: message %q does not say %q", label, err.Message, phrase)
	}
}

func TestRotatingTimingRules(t *testing.T) {
	f, audit := newSigningFixture(t)
	f.chain.round = 1000
	// FirstValid too far ahead of the node's round.
	prep := mustPrepare(t, f, f.spend(1003, 1100))
	_, err := f.sign(t, prep.Transactions)
	wantWindowNotCurrent(t, "lead", err, "ahead of the current round")
	// Too few rounds remain.
	prep = mustPrepare(t, f, f.spend(950, 1009))
	_, err = f.sign(t, prep.Transactions)
	wantWindowNotCurrent(t, "remaining", err, "remain before last valid")
	if len(audit.releases) != 0 {
		t.Fatal("a timing refusal audited a release")
	}
	if _, ok := f.svc.Rotating.Releases.Get(f.account.String()); ok {
		t.Fatal("a timing refusal recorded a release")
	}
	// Boundaries are accepted.
	prep = mustPrepare(t, f, f.spend(1002, 1010))
	mustSign(t, f, prep.Transactions)
}

// A refusal that does not depend on the chain round stays bad_request on the
// same endpoint: a window longer than the stage program accepts is refused
// before any chain read, whatever the round.
func TestRotatingRoundIndependentRefusalsStayBadRequest(t *testing.T) {
	f, _ := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	// The prepared group with the spend's window lengthened past the maximum
	// and regrouped, so the group decodes and the window rule is what refuses.
	group := make([]types.Transaction, len(prep.Transactions))
	for i, h := range prep.Transactions {
		txn, err := txnutil.DecodePrefixedHex(h)
		if err != nil {
			t.Fatal(err)
		}
		txn.Group = types.Digest{}
		group[i] = txn
	}
	group[0].LastValid = group[0].FirstValid + types.Round(rotatingkey.RotatingMaxValidityWindow) + 1
	gid, err := algocrypto.ComputeGroupID(group)
	if err != nil {
		t.Fatal(err)
	}
	long := make([]string, len(group))
	for i := range group {
		group[i].Group = gid
		long[i] = txnutil.EncodeWithPrefixHex(group[i])
	}
	reads := f.chain.reads
	_, svcErr := f.sign(t, long)
	if svcErr == nil || svcErr.Kind != ErrorBadRequest || svcErr.Code() != signerapi.ErrCodeBadRequest || svcErr.HTTPStatus() != http.StatusBadRequest {
		t.Fatalf("over-long window: %v, want bad_request 400", svcErr)
	}
	if !strings.Contains(svcErr.Message, "validity window must be at most") {
		t.Fatalf("over-long window message %q", svcErr.Message)
	}
	if f.chain.reads != reads {
		t.Fatalf("the over-long window refusal read the chain %d times", f.chain.reads-reads)
	}
	_, svcErr = f.sign(t, []string{"not hex"})
	if svcErr == nil || svcErr.Kind != ErrorBadRequest || svcErr.HTTPStatus() != http.StatusBadRequest {
		t.Fatalf("malformed group: %v, want bad_request 400", svcErr)
	}
}

func TestRotatingSecondReleaseFromTheSameStageIsAccepted(t *testing.T) {
	f, audit := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	first := mustSign(t, f, prep.Transactions)
	// The same group again, and a different spend from the same stage: both
	// sign, both rekey to the same next stage, nothing new is revealed.
	again := mustSign(t, f, prep.Transactions)
	other := mustSign(t, f, mustPrepare(t, f, f.spend(1001, 1090)).Transactions)
	for _, r := range []*signerapi.RotatingSignResponse{first, again, other} {
		if r.Stage != 0 || r.Target != 1 {
			t.Fatalf("release = %+v", r)
		}
	}
	if len(audit.releases) != 3 {
		t.Fatalf("audit releases = %d, want 3", len(audit.releases))
	}
	// Memory holds the newest release.
	rec, _ := f.svc.Rotating.Releases.Get(f.account.String())
	if rec.TxID != other.TxID {
		t.Fatalf("memory holds %s, want the newest %s", rec.TxID, other.TxID)
	}
}

func TestRotatingAuditFailureStillSigns(t *testing.T) {
	f, audit := newSigningFixture(t)
	audit.fail = errors.New("disk full")
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	resp := mustSign(t, f, prep.Transactions)
	if resp.Stage != 0 {
		t.Fatalf("resp = %+v", resp)
	}
	if rec, ok := f.svc.Rotating.Releases.Get(f.account.String()); !ok || rec.TxID != resp.TxID {
		t.Fatal("memory not updated when the audit write failed")
	}
}

// TestRotatingPrepareRequiresCanonicalEncoding checks that prepare decodes
// the spend as strictly as sign decodes the prepared group: bytes that do not
// re-encode to themselves are refused, not normalized into the returned
// group, even where the lenient decoder would accept them.
func TestRotatingPrepareRequiresCanonicalEncoding(t *testing.T) {
	f, _ := newSigningFixture(t)
	good := txnutil.EncodeWithPrefixHex(f.spend(1000, 1100))
	trailing := good + "c0"
	if _, err := txnutil.DecodePrefixedHex(trailing); err != nil {
		t.Fatalf("the lenient decoder no longer accepts trailing data (%v); pick another non-canonical case", err)
	}
	for name, tc := range map[string]struct{ txnHex, want string }{
		"trailing data": {trailing, "not canonical"},
		"no TX prefix":  {good[4:], "missing TX prefix"},
		"not hex":       {"zz" + good, "invalid transaction hex"},
	} {
		_, err := f.svc.PrepareRotatingWithContext(context.Background(), signerapi.RotatingPrepareRequest{
			Account: f.account.String(), TxnBytesHex: tc.txnHex,
		}, f.session)
		if err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, tc.want) {
			t.Errorf("%s: err = %v, want a bad request naming %q", name, err, tc.want)
		}
	}
	if _, err := f.svc.PrepareRotatingWithContext(context.Background(), signerapi.RotatingPrepareRequest{
		Account: f.account.String(), TxnBytesHex: good,
	}, f.session); err != nil {
		t.Fatalf("canonical spend refused: %v", err)
	}
}

// TestRotatingSignShowsTheSpendsAppCallInfo checks that app-call metadata on
// the sign request reaches the operator prompt for the spend, as it does on
// /sign, and that the prompt names no method without it.
func TestRotatingSignShowsTheSpendsAppCallInfo(t *testing.T) {
	const method = "withdraw(uint64)void"
	selector, err := appspec.SignatureSelector(method)
	if err != nil {
		t.Fatal(err)
	}
	for _, withInfo := range []bool{true, false} {
		f, _ := newSigningFixture(t)
		off := false
		var description string
		f.svc.Approval = &ApprovalService{
			UserAutoApprove: off,
			HasClient:       func() bool { return true },
			RequestSigningApprovalPrompt: promptFromDecision(func(_, _, _, desc string, _, _ uint64, _ []signerapproval.Violation, _ time.Duration) (bool, error) {
				description = desc
				return true, nil
			}),
		}
		call := f.spend(f.chain.round, f.chain.round+100)
		call.Type = types.ApplicationCallTx
		call.PaymentTxnFields = types.PaymentTxnFields{}
		call.ApplicationID = 77
		call.ApplicationArgs = [][]byte{selector}
		prep := mustPrepare(t, f, call)
		req := signerapi.RotatingSignRequest{Account: f.account.String(), Transactions: prep.Transactions}
		if withInfo {
			req.AppCallInfo = &signerapi.AppCallInfo{Mode: "abi", Method: method}
		}
		if _, err := f.svc.SignRotatingWithContext(context.Background(), req, f.session); err != nil {
			t.Fatalf("sign (app-call info %v): %v", withInfo, err)
		}
		if named := strings.Contains(description, abiMethodLabel+method); named != withInfo {
			t.Fatalf("app-call info %v: prompt names the method = %v\n%s", withInfo, named, description)
		}
	}
}

// /sign/rotating/sign only verifies the prepared group byte for byte, so its
// prompt reads like /sign/component's: the group checked as sent, with the
// dummies, contributions and authorization charge prepare's fee already pays,
// and no claim that this request added dummies, raised the fee or recomputed
// the group ID. What prepare added to the fee is stated as done earlier, so
// the operator can tell the client's fee from the signer's.
func TestRotatingSignPromptShowsThePreparedGroupAsChecked(t *testing.T) {
	f, _ := newSigningFixture(t)
	off := false
	var description string
	f.svc.Approval = &ApprovalService{
		UserAutoApprove: off,
		HasClient:       func() bool { return true },
		RequestSigningApprovalPrompt: promptFromDecision(func(_, _, _, desc string, _, _ uint64, _ []signerapproval.Violation, _ time.Duration) (bool, error) {
			description = desc
			return true, nil
		}),
	}
	prep := mustPrepare(t, f, f.spend(f.chain.round, f.chain.round+100))
	if prep.Mutations == nil || prep.Mutations.TotalFeesDelta <= 0 {
		t.Fatalf("prepare reported no authorization charge (%+v); the test needs one", prep.Mutations)
	}
	if _, err := f.svc.SignRotatingWithContext(context.Background(), signerapi.RotatingSignRequest{
		Account: f.account.String(), Transactions: prep.Transactions,
	}, f.session); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if prep.Mutations.DummiesAdded == 0 {
		t.Fatalf("prepare added no dummies (%+v); the test needs a group", prep.Mutations)
	}
	wants := []string{
		"[FROZEN GROUP: checked as sent, not changed by this request]",
		fmt.Sprintf("  • %d dummy transaction(s) for LogicSig arguments/opcode budget", prep.Mutations.DummiesAdded),
		fmt.Sprintf("  • %d microAlgos of fee added when the spend was prepared\n", prep.Mutations.TotalFeesDelta),
		"The fees shown already include these; this request adds no dummies or fees",
	}
	if strings.Contains(prep.Mutations.Reason, "lsig_program_fee") {
		wants = append(wants, "Required LogicSig program contribution")
	}
	if strings.Contains(prep.Mutations.Reason, "native_pq_fee") {
		wants = append(wants, "Required native Falcon-1024 contribution")
	}
	for _, want := range wants {
		if !strings.Contains(description, want) {
			t.Errorf("rotating prompt missing %q:\n%s", want, description)
		}
	}
	for _, notWant := range []string{"MODIFIED BY SERVER", "Added ", "Group fee adjustment", "Group ID recomputed"} {
		if strings.Contains(description, notWant) {
			t.Errorf("rotating prompt claims %q for a group it only checked:\n%s", notWant, description)
		}
	}
}

func TestRotatingPrepareScansForAnUnknownStage(t *testing.T) {
	f, _ := newSigningFixture(t)
	// The account is at stage 6 and the table is empty, as after a restore.
	f.chain.authorizer = f.stageAddress(t, 6)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	if prep.Stage != 6 || prep.Target != 7 {
		t.Fatalf("prepare = %+v", prep)
	}
	if f.table(t).Len() < 8 {
		t.Fatalf("table len = %d after scanning to stage 6 and deriving 7", f.table(t).Len())
	}
	resp := mustSign(t, f, prep.Transactions)
	if resp.Stage != 6 {
		t.Fatalf("sign = %+v", resp)
	}
}

func TestRotatingPrepareRefusesWhenTheScanIsCutOff(t *testing.T) {
	f, _ := newSigningFixture(t)
	f.chain.authorizer = types.Address{0xab, 31: 1} // never a stage
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		// Let a few derivations happen, then cut the request off.
		for f.table(t).Len() < 3 {
		}
		cancel()
	}()
	_, err := f.svc.PrepareRotatingWithContext(ctx, signerapi.RotatingPrepareRequest{
		Account: f.account.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(f.spend(1000, 1100)),
	}, f.session)
	if err == nil || err.Kind != ErrorRotatingStageUnproven {
		t.Fatalf("err = %v, want rotating_stage_unproven", err)
	}
	if !strings.Contains(err.Message, "stages scanned") || !strings.Contains(err.Message, "`rotate status` shows whether the signer is still searching; an operator can search further with `apadmin rotate recover`") {
		t.Fatalf("message %q does not report progress", err.Message)
	}
	if f.table(t).Len() == 0 {
		t.Fatal("progress was not kept in the table")
	}
}

func TestRotatingStatusFromReportsAndMemory(t *testing.T) {
	f, _ := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	resp := mustSign(t, f, prep.Transactions)
	acct := f.account.String()

	report := func(auth types.Address, round uint64) []StageTableReport {
		return []StageTableReport{{Account: acct, Resolved: true, Observed: true, ObservedSeq: f.svc.Rotating.Releases.Seq(), Authorizer: auth, Round: round}}
	}
	// In flight: a note, no warning.
	warnings, notes := f.svc.RotatingStatus(report(f.account, 1050))
	if len(warnings) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "in flight") || !strings.Contains(notes[0], resp.TxID) {
		t.Fatalf("in flight: warnings %v, notes %v", warnings, notes)
	}
	// Expired, still live: a warning naming the remedy.
	warnings, notes = f.svc.RotatingStatus(report(f.account, 1101))
	if len(warnings) != 1 || !strings.Contains(warnings[0], "rotate-only spend") || len(notes) != 0 {
		t.Fatalf("expired: warnings %v, notes %v", warnings, notes)
	}
	// Same input again: identical text, so the daemon logs it once.
	again, _ := f.svc.RotatingStatus(report(f.account, 1130))
	if len(again) != 1 || again[0] != warnings[0] {
		t.Fatalf("warning text changed between passes: %q vs %q", again[0], warnings[0])
	}
	// Landed: cleared, silent.
	warnings, notes = f.svc.RotatingStatus(report(f.stageAddress(t, 1), 1105))
	if len(warnings) != 0 || len(notes) != 0 {
		t.Fatalf("landed: warnings %v, notes %v", warnings, notes)
	}
	if _, ok := f.svc.Rotating.Releases.Get(acct); ok {
		t.Fatal("memory not cleared after the release landed")
	}
	// Unresolved account with no search running: a note with the cached
	// count and the operator's two remedies, never "foreign" or "exited".
	_, notes = f.svc.RotatingStatus([]StageTableReport{{Account: acct, Observed: true, Class: ClassUnknown, Scanned: 42}})
	if len(notes) != 1 || !strings.Contains(notes[0], "42 stage addresses this signer has cached") ||
		!strings.Contains(notes[0], "an operator can run `apadmin rotate recover` if the account was advanced elsewhere, or `apadmin key delete` if it was exited") ||
		strings.Contains(notes[0], "foreign") || strings.Contains(notes[0], "exited;") {
		t.Fatalf("unresolved note = %v", notes)
	}
	// With a grant running: the progress, not the remedies.
	hint := uint64(7)
	_, notes = f.svc.RotatingStatus([]StageTableReport{{Account: acct, Observed: true, Class: ClassUnknown, Scanned: 42,
		Recovery: RecoveryState{Grant: &RecoveryGrant{Kind: GrantOperator, Charged: 3, MaxStages: 10, Hint: &hint}}}})
	if len(notes) != 1 || !strings.Contains(notes[0], "operator recovery running, 3 of 10") || !strings.Contains(notes[0], "probing around stage 7") || strings.Contains(notes[0], "rotate recover") {
		t.Fatalf("recovering note = %v", notes)
	}
	// Rekeyed to a key this signer holds: a note naming it, no remedy.
	held := types.Address{1, 2, 3}
	_, notes = f.svc.RotatingStatus([]StageTableReport{{Account: acct, Observed: true, Class: ClassHeldKey, Authorizer: held}})
	if len(notes) != 1 || !strings.Contains(notes[0], "rekeyed to "+held.String()) || strings.Contains(notes[0], "rotate recover") {
		t.Fatalf("held-key note = %v", notes)
	}
}

func TestReleaseMemoryMarksStageReuse(t *testing.T) {
	m := &ReleaseMemory{}
	m.Record(ReleaseRecord{Account: "A", Stage: 3, TxID: "T1"})
	// Re-recording the same transaction (a retry) is not reuse.
	m.Record(ReleaseRecord{Account: "A", Stage: 3, TxID: "T1"})
	if rec, _ := m.Get("A"); rec.Reused {
		t.Fatal("a retry of the same transaction was marked as reuse")
	}
	// A different transaction from the same stage is.
	m.Record(ReleaseRecord{Account: "A", Stage: 3, TxID: "T2"})
	if rec, _ := m.Get("A"); !rec.Reused {
		t.Fatal("a second transaction from the same stage was not marked as reuse")
	}
	// The mark carries through later records from that stage...
	m.Record(ReleaseRecord{Account: "A", Stage: 3, TxID: "T2"})
	if rec, _ := m.Get("A"); !rec.Reused {
		t.Fatal("reuse mark lost on a retry")
	}
	// ...and is dropped once the account moves to a new stage.
	m.Record(ReleaseRecord{Account: "A", Stage: 4, TxID: "T3"})
	if rec, _ := m.Get("A"); rec.Reused {
		t.Fatal("reuse mark survived a stage change")
	}
	// Another account is unaffected.
	m.Record(ReleaseRecord{Account: "B", Stage: 4, TxID: "T4"})
	if rec, _ := m.Get("B"); rec.Reused {
		t.Fatal("reuse mark leaked across accounts")
	}
	// A stage with several leaves: distinct leaves are listed, the same
	// leaf twice is reuse, and a retry keeps its leaf.
	leaf := func(index uint32, txid string) ReleaseRecord {
		return ReleaseRecord{Account: "C", Stage: 7, TxID: txid, Leaves: []LeafRelease{{Tree: 1, Index: index, TxID: txid}}}
	}
	m.Record(leaf(448, "X1"))
	m.Record(leaf(449, "X2"))
	m.Record(leaf(449, "X2"))
	rec, _ := m.Get("C")
	if rec.Reused || len(rec.Leaves) != 2 || rec.TxID != "X2" || !rec.LeafUsed(1, 448, "other") || rec.LeafUsed(1, 448, "X1") {
		t.Fatalf("leaf list = %+v", rec)
	}
	if l, ok := rec.LeafFor("X1"); !ok || l.Index != 448 {
		t.Fatalf("LeafFor(X1) = %+v, %v", l, ok)
	}
	m.Record(leaf(448, "X3"))
	if rec, _ := m.Get("C"); !rec.Reused || len(rec.Leaves) != 3 {
		t.Fatalf("same leaf twice = %+v", rec)
	}
}

// A family with a tree per stage reuses leaf numbers at every stage. Each stage
// must get all of its leaves, and a leaf spent at one stage must stay free at
// the next, because the two are different keys.
func TestChooseLeafOwnTreePerStage(t *testing.T) {
	profile := rotatingkey.Profile{LeavesPerStage: 64}
	const stage = 9
	prior := ReleaseRecord{Stage: stage}
	used := map[uint32]bool{}
	for i := range 64 {
		txID := []byte{byte(i * 3)} // Several share a pick, so the search is exercised.
		name := fmt.Sprintf("T%d", i)
		leaf, reused := chooseLeaf(profile, stage, txID, name, prior)
		if reused {
			t.Fatalf("release %d reported reuse with %d leaves used", i, len(used))
		}
		if leaf.Tree != 0 || leaf.Index >= 64 || used[leaf.Index] {
			t.Fatalf("release %d chose leaf %+v, used %v", i, leaf, used)
		}
		used[leaf.Index] = true
		leaf.TxID = name
		prior.Leaves = append(prior.Leaves, leaf)
	}

	// An identical transaction keeps its leaf, even with every leaf spent.
	if leaf, reused := chooseLeaf(profile, stage, []byte{0}, "T0", prior); reused || leaf.Index != prior.Leaves[0].Index {
		t.Fatalf("retry chose %+v, reused %v", leaf, reused)
	}
	// The 65th distinct transaction is the first reuse. It still gets a leaf.
	if leaf, reused := chooseLeaf(profile, stage, []byte{200}, "T64", prior); !reused || leaf.Index != 200%64 {
		t.Fatalf("65th release chose %+v, reused %v", leaf, reused)
	}
	// The next stage has its own keys, so nothing recorded here applies.
	if leaf, reused := chooseLeaf(profile, stage+1, []byte{200}, "T64", prior); reused || leaf.Index != 200%64 {
		t.Fatalf("next stage chose %+v, reused %v", leaf, reused)
	}
}

func TestChooseLeaf(t *testing.T) {
	x, _ := rotatingkey.Lookup(rotatingkey.RotatingTripleXmssV1)
	const stage = 1025 // tree 1, leaves 64..127
	txID := []byte{70} // 70 mod 64 = 6: leaf 70
	l, reused := chooseLeaf(x, stage, txID, "T1", ReleaseRecord{})
	if l.Tree != 1 || l.Index != 70 || reused {
		t.Fatalf("fresh pick = %+v, %v", l, reused)
	}
	// The TxID's leaf is taken by another transaction: the next free one.
	prior := ReleaseRecord{Stage: stage, Leaves: []LeafRelease{{Tree: 1, Index: 70, TxID: "T0"}, {Tree: 1, Index: 71, TxID: "T2"}}}
	if l, reused := chooseLeaf(x, stage, txID, "T1", prior); l.Index != 72 || reused {
		t.Fatalf("next free = %+v, %v", l, reused)
	}
	// The same transaction again keeps its leaf.
	if l, _ := chooseLeaf(x, stage, txID, "T2", prior); l.Index != 71 {
		t.Fatalf("retry leaf = %+v", l)
	}
	// Wrap: a pick at the top of the range continues from the bottom.
	prior = ReleaseRecord{Stage: stage, Leaves: []LeafRelease{{Tree: 1, Index: 127, TxID: "T0"}}}
	if l, _ := chooseLeaf(x, stage, []byte{127}, "T1", prior); l.Index != 64 {
		t.Fatalf("wrapped leaf = %+v", l)
	}
	// A record from another stage does not constrain this one.
	prior.Stage = stage - 1
	if l, _ := chooseLeaf(x, stage, []byte{127}, "T1", prior); l.Index != 127 {
		t.Fatalf("other stage constrained the pick: %+v", l)
	}
	// Every leaf used: the pick is reused and reported.
	full := ReleaseRecord{Stage: stage}
	for i := uint32(64); i < 128; i++ {
		full.Leaves = append(full.Leaves, LeafRelease{Tree: 1, Index: i, TxID: fmt.Sprintf("U%d", i)})
	}
	if l, reused := chooseLeaf(x, stage, txID, "T1", full); l.Index != 70 || !reused {
		t.Fatalf("exhausted = %+v, %v", l, reused)
	}
}

// TestRotatingStatusReportsStageReuse signs two different transactions from
// one stage without either landing, then runs the stage out of leaves. A reused
// one-time key leaves the stage resting on its other schemes until the account
// moves, which is a warning, and the mark survives until a chain read shows the
// account moved. A stateless family has nothing to reuse.
func TestRotatingStatusReportsStageReuse(t *testing.T) {
	for _, kind := range rotatingTestTypes {
		t.Run(kind.keyType, func(t *testing.T) {
			f, _ := newSigningFixtureFor(t, kind)
			acct := f.account.String()
			report := func(auth types.Address, round uint64) []StageTableReport {
				return []StageTableReport{{Account: acct, Resolved: true, Observed: true, ObservedSeq: f.svc.Rotating.Releases.Seq(), Authorizer: auth, Round: round}}
			}
			first := mustSign(t, f, mustPrepare(t, f, f.spend(1000, 1100)).Transactions)
			second := mustSign(t, f, mustPrepare(t, f, f.spend(1001, 1101)).Transactions)
			if first.TxID == second.TxID || first.Stage != second.Stage {
				t.Fatalf("fixture did not sign two transactions from one stage: %+v %+v", first, second)
			}
			rec, _ := f.svc.Rotating.Releases.Get(acct)
			profile, _ := rotatingkey.Lookup(kind.keyType)
			if profile.StatelessHash {
				if rec.Reused || len(rec.Leaves) != 0 || rec.TxID != second.TxID {
					t.Fatalf("stateless release = %+v", rec)
				}
				warnings, notes := f.svc.RotatingStatus(report(f.account, 1050))
				if len(warnings) != 0 || len(notes) != 1 || strings.Contains(notes[0], "more than one") {
					t.Fatalf("stateless status: %v %v", warnings, notes)
				}
				warnings, _ = f.svc.RotatingStatus(report(f.account, 1200))
				if len(warnings) != 1 || !strings.Contains(warnings[0], "expired") {
					t.Fatalf("expired release lost: %v", warnings)
				}
				return
			}
			// Two transactions take two leaves: no reuse, an attempt count in
			// the note, and distinct leaves in the signatures.
			if rec.Reused || len(rec.Leaves) != 2 || rec.Leaves[0].Index == rec.Leaves[1].Index || rec.TxID != second.TxID {
				t.Fatalf("leaf family after two releases = %+v", rec)
			}
			_, notes := f.svc.RotatingStatus(report(f.account, 1050))
			if len(notes) != 1 || !strings.Contains(notes[0], "attempt 2 of") {
				t.Fatalf("leaf family note = %v", notes)
			}

			// Every other leaf goes, so the next transaction has to reuse one.
			lo, hi := profile.LeafRange(0)
			for index := lo; index < hi; index++ {
				if rec.LeafUsed(profile.TreeOf(0), uint32(index), "") {
					continue
				}
				used := rec
				used.TxID = fmt.Sprintf("EARLIER%d", index)
				used.Leaves = []LeafRelease{{Tree: profile.TreeOf(0), Index: uint32(index), TxID: used.TxID, LastValid: 1100}}
				f.svc.Rotating.Releases.Record(used)
			}
			last := mustSign(t, f, mustPrepare(t, f, f.spend(1002, 1102)).Transactions)
			rec, _ = f.svc.Rotating.Releases.Get(acct)
			if !rec.Reused || rec.TxID != last.TxID {
				t.Fatalf("release memory with every leaf used = %+v", rec)
			}

			warnings, notes := f.svc.RotatingStatus(report(f.account, 1050))
			if len(warnings) != 1 || len(notes) != 0 || !strings.Contains(warnings[0], "more than one transaction") || !strings.Contains(warnings[0], "Falcon-1024 and Ed25519") {
				t.Fatalf("one-time stage reuse in flight: warnings %v, notes %v", warnings, notes)
			}
			again, _ := f.svc.RotatingStatus(report(f.account, 1060))
			if len(again) != 1 || again[0] != warnings[0] {
				t.Fatalf("reuse warning text changed between passes: %q vs %q", again, warnings)
			}
			// Expired as well: the expired warning carries the reuse.
			warnings, _ = f.svc.RotatingStatus(report(f.account, 1103))
			if len(warnings) != 1 || !strings.Contains(warnings[0], "rotate-only spend") || !strings.Contains(warnings[0], "more than one transaction") {
				t.Fatalf("expired reused stage: warnings %v", warnings)
			}
			// A repair signed from the same stage keeps the account marked
			// rather than resetting to a clean in-flight note.
			f.chain.round = 1103
			repair := mustSign(t, f, mustPrepare(t, f, f.spend(1103, 1203)).Transactions)
			warnings, notes = f.svc.RotatingStatus(report(f.account, 1110))
			if len(warnings) != 1 || !strings.Contains(warnings[0], repair.TxID) {
				t.Fatalf("repair from a one-time stage silenced the reuse warning: warnings %v, notes %v", warnings, notes)
			}
			// Landed: the stage is retired and the mark goes with it.
			warnings, notes = f.svc.RotatingStatus(report(f.stageAddress(t, 1), 1120))
			if len(warnings) != 0 || len(notes) != 0 {
				t.Fatalf("landed: warnings %v, notes %v", warnings, notes)
			}
			if _, ok := f.svc.Rotating.Releases.Get(acct); ok {
				t.Fatal("memory not cleared after the account moved")
			}
		})
	}
}

func TestRebuildReleaseMemoryDerivesVerifiedAddresses(t *testing.T) {
	f, _ := newSigningFixture(t)
	n, err := f.svc.RebuildReleaseMemory(context.Background(), f.session, f.lockGen, []AuditedRelease{
		{Account: f.account.String(), Stage: 3, TxID: "TX", LastValid: 500, Reused: true},
		{Account: types.Address{5}.String(), Stage: 1, TxID: "GONE", LastValid: 9},
	})
	if err != nil || n != 1 {
		t.Fatalf("rebuilt %d, err %v", n, err)
	}
	rec, ok := f.svc.Rotating.Releases.Get(f.account.String())
	if !ok || rec.Stage != 3 || rec.StageAddr != f.stageAddress(t, 3) || rec.NextAddr != f.stageAddress(t, 4) || rec.TxID != "TX" || !rec.Reused {
		t.Fatalf("rebuilt record = %+v", rec)
	}
	if _, ok := f.svc.Rotating.Releases.Get(types.Address{5}.String()); ok {
		t.Fatal("a release for a key the signer does not hold was rebuilt")
	}
}

func TestRotatingApprovalDescriptionNamesTheRotation(t *testing.T) {
	item := &rotatingPlanItem{Stage: 4, Target: 5, TargetAddress: types.Address{1}}
	desc := item.describe().Line()
	if !strings.Contains(desc, "stage 4 signs") || !strings.Contains(desc, "stage 5") || !strings.Contains(desc, "held by this signer") {
		t.Fatalf("description = %q", desc)
	}
}

// forgeSuccessor rewrites the account's table so that stage `index` maps to
// addr, with a valid checksum, as an attacker with write access to the
// signer's data directory could.
func (f *rotatingFixture) forgeSuccessor(t *testing.T, index uint64, addr types.Address) {
	t.Helper()
	tb := f.table(t)
	for tb.Len() <= index {
		if _, err := tb.RecordDerived(tb.Len(), []types.Address{f.stageAddress(t, tb.Len())}); err != nil {
			t.Fatal(err)
		}
		if err := tb.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	path := storepaths.NewPaths(f.root).StageTablePath(f.account.String())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := data[:len(data)-32]
	off := 8 + 2 + 32 + 32 + 8 + int(index)*40 + 8
	copy(body[off:off+32], addr[:])
	sum := sha256.Sum256(body)
	if err := os.WriteFile(path, append(body, sum[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	// Drop the cached handle so the forged file is what gets opened.
	f.svc.Rotating.Tables = stagetable.NewStore(storepaths.NewPaths(f.root))
	f.tables = f.svc.Rotating.Tables
}

func TestForgedSuccessorInTableNeverReachesTheChain(t *testing.T) {
	f, _ := newSigningFixture(t)
	foreign := types.Address{0xfe, 0xed, 31: 3}
	f.forgeSuccessor(t, 1, foreign)

	// Prepare repairs the record and returns only the seed-derived successor.
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	if prep.RekeyTo != f.stageAddress(t, 1).String() {
		t.Fatalf("rekey_to %s, want the derived stage 1", prep.RekeyTo)
	}

	// Sign must refuse a group whose RekeyTo is the forged address even when
	// a forged table says it is stage 1.
	f.forgeSuccessor(t, 1, foreign)
	spend, _ := txnutil.DecodePrefixedHex(prep.Transactions[0])
	spend.RekeyTo = foreign
	plan, svcErr := (&Planner{}).buildRotatingGroup(f.account.String(), spend, mustProfile(t))
	if svcErr != nil {
		t.Fatal(svcErr)
	}
	group := make([]string, len(plan.AllTxns))
	for i, x := range plan.AllTxns {
		group[i] = txnutil.EncodeWithPrefixHex(x)
	}
	_, err := f.sign(t, group)
	if err == nil || (!strings.Contains(err.Message, "does not match the seed") && !strings.Contains(err.Message, "does not derive")) {
		t.Fatalf("sign with forged successor: %v, want a refusal naming the seed mismatch", err)
	}
	if _, ok := f.svc.Rotating.Releases.Get(f.account.String()); ok {
		t.Fatal("a refused sign recorded a release")
	}
	if got, ok := f.table(t).Address(1); !ok || got != f.stageAddress(t, 1) {
		t.Fatal("bad successor was not repaired")
	}
}

func mustProfile(t *testing.T) *lsigresource.Profile {
	t.Helper()
	argumentBytes := uint64(rotatingkey.RotatingWotscMaxArgumentBytes)
	profile, err := lsigresource.Materialize(rotatingkey.RotatingWotscMaxProgramBytes, &argumentBytes, nil,
		lsigresource.DefaultOpcodeProfile(rotatingkey.RotatingWotscMaxOpcodeCost))
	if err != nil {
		t.Fatal(err)
	}
	return &profile
}

func TestStatusIgnoresObservationsOlderThanTheRelease(t *testing.T) {
	f, _ := newSigningFixture(t)
	acct := f.account.String()
	// The pass read the chain before this release was made from stage 1. Its
	// read shows the address the release hands the account to, the one
	// reading that clears a record, so only the sequence guard keeps it: the
	// read is older than the record and says nothing about it.
	observedSeq := f.svc.Rotating.Releases.Seq()
	f.svc.Rotating.Releases.Record(ReleaseRecord{Account: acct, Stage: 1, StageAddr: f.stageAddress(t, 1), NextAddr: f.stageAddress(t, 2), TxID: "T1", LastValid: 200})
	stale := []StageTableReport{{Account: acct, Resolved: true, Observed: true, ObservedSeq: observedSeq, Authorizer: f.stageAddress(t, 2), Round: 150}}
	if w, n := f.svc.RotatingStatus(stale); len(w) != 0 || len(n) != 0 {
		t.Fatalf("stale observation produced status: %v %v", w, n)
	}
	if _, ok := f.svc.Rotating.Releases.Get(acct); !ok {
		t.Fatal("a stale observation erased a newer release")
	}
	// A fresh read that still shows stage 1 and an expired window warns.
	fresh := []StageTableReport{{Account: acct, Resolved: true, Observed: true, ObservedSeq: f.svc.Rotating.Releases.Seq(), Authorizer: f.stageAddress(t, 1), Round: 201}}
	if w, _ := f.svc.RotatingStatus(fresh); len(w) != 1 {
		t.Fatalf("expired release not warned: %v", w)
	}
}

func TestStatusSurvivesTableWriteFailures(t *testing.T) {
	f, _ := newSigningFixture(t)
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	resp := mustSign(t, f, prep.Transactions)
	// The pass read the chain fine but its table write failed.
	r := StageTableReport{Account: f.account.String(), Resolved: true, Observed: true, ObservedSeq: f.svc.Rotating.Releases.Seq(), Authorizer: f.account, Round: 1101, Err: errors.New("write failed")}
	w, _ := f.svc.RotatingStatus([]StageTableReport{r})
	if len(w) != 1 || !strings.Contains(w[0], resp.TxID) {
		t.Fatalf("expired release lost its warning behind a table write error: %v", w)
	}
}

func TestDerivedStageAddressToleratesConcurrentTableGrowth(t *testing.T) {
	f, _ := newSigningFixture(t)
	tb := f.table(t)
	derive := f.svc.requestDeriver(f.account.String(), f.session)
	// A deriver that, like a concurrent fill, publishes the very range being
	// derived before the caller appends it.
	racing := func(ctx context.Context, from, to uint64) ([]types.Address, error) {
		addrs, err := derive(ctx, from, to)
		if err != nil {
			return nil, err
		}
		if from == 3 && to == 4 {
			if _, err := tb.RecordDerived(from, addrs); err != nil {
				t.Fatal(err)
			}
			if err := tb.Flush(); err != nil {
				t.Fatal(err)
			}
		}
		return addrs, nil
	}
	addr, svcErr := derivedStageAddress(context.Background(), f.svc.Rotating, tb, racing, 3)
	if svcErr != nil {
		t.Fatalf("derivedStageAddress under concurrent growth: %v", svcErr)
	}
	if addr != f.stageAddress(t, 3) || tb.Len() != 1 {
		t.Fatalf("addr %s, len %d", addr, tb.Len())
	}
}

func TestPrepareDiscoveryIsBoundedServerSide(t *testing.T) {
	f, _ := newSigningFixture(t)
	f.chain.authorizer = types.Address{0xab, 31: 1} // never a stage
	f.svc.Rotating.DiscoveryTimeout = 300 * time.Millisecond
	started := time.Now()
	_, err := f.prepare(t, f.spend(1000, 1100))
	if err == nil || err.Kind != ErrorRotatingStageUnproven {
		t.Fatalf("err = %v, want rotating_stage_unproven", err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Fatalf("discovery ran %v past its bound", took)
	}
	if f.table(t).Len() == 0 {
		t.Fatal("progress was not kept")
	}
}

// A rotating spend's rekey is the protocol working, not a dangerous field.
// Under the shipped default policy (always_review_warnings on) a rotation
// matches no review rule, and the operator prompt, when auto-approve is off,
// shows no finding for it.
func TestRotatingRotationRekeyIsNotAWarning(t *testing.T) {
	cfg := *policy.DefaultConfig()
	cfg.AlwaysReviewWarnings = true
	reviewWarnings := fixedPolicy(&cfg)
	f, audit := newSigningFixture(t)
	f.svc.PolicyFor = reviewWarnings
	prep := mustPrepare(t, f, f.spend(f.chain.round, f.chain.round+100))
	mustSign(t, f, prep.Transactions)
	if len(audit.rules) != 0 || audit.approved != 1 {
		t.Fatalf("rotation audited with review rules %v (plain approvals %d); want none", audit.rules, audit.approved)
	}

	// Auto-approve off: the ordinary operator fallback prompts, and the
	// prompt carries no warning for the rekey.
	f2, _ := newSigningFixture(t)
	f2.svc.PolicyFor = reviewWarnings
	off := false
	calls := 0
	var seen []signerapproval.Violation
	f2.svc.Approval = &ApprovalService{
		UserAutoApprove: off,
		HasClient:       func() bool { return true },
		RequestSigningApprovalPrompt: promptFromDecision(func(_, _, _, _ string, _, _ uint64, violations []signerapproval.Violation, _ time.Duration) (bool, error) {
			calls++
			seen = violations
			return true, nil
		}),
	}
	prep2 := mustPrepare(t, f2, f2.spend(f2.chain.round, f2.chain.round+100))
	mustSign(t, f2, prep2.Transactions)
	if calls != 1 {
		t.Fatalf("operator prompts = %d, want 1", calls)
	}
	if len(seen) != 0 {
		t.Fatalf("prompt carried findings %+v for a rotation; want none", seen)
	}
}

// A release restored from the audit log merges with what the stage released
// while the log was being read, so no used leaf is forgotten.
func TestReleaseMemoryMergesAuditedHistory(t *testing.T) {
	leaf := func(index uint32, txid string) LeafRelease {
		return LeafRelease{Tree: 0, Index: index, TxID: txid}
	}
	m := &ReleaseMemory{}
	// Signed while the worker was reading a log that holds A and B.
	m.Record(ReleaseRecord{Account: "A", Stage: 2, TxID: "C", Leaves: []LeafRelease{leaf(3, "C")}})
	m.RecordAudited(ReleaseRecord{Account: "A", Stage: 2, TxID: "B", Leaves: []LeafRelease{leaf(1, "A"), leaf(2, "B")}})
	rec, _ := m.Get("A")
	if len(rec.Leaves) != 3 || !rec.LeafUsed(0, 1, "x") || !rec.LeafUsed(0, 2, "x") || !rec.LeafUsed(0, 3, "x") {
		t.Fatalf("merged leaves = %+v", rec.Leaves)
	}
	if rec.TxID != "C" || rec.Leaves[len(rec.Leaves)-1].TxID != "C" {
		t.Fatalf("memory's newer release was not kept as latest: %+v", rec)
	}
	if rec.Reused {
		t.Fatal("distinct leaves marked as reuse")
	}
	// The log is the newer side when it lists everything memory holds.
	m.RecordAudited(ReleaseRecord{Account: "A", Stage: 2, TxID: "D", Leaves: []LeafRelease{leaf(1, "A"), leaf(2, "B"), leaf(3, "C"), leaf(4, "D")}})
	if rec, _ = m.Get("A"); rec.TxID != "D" || len(rec.Leaves) != 4 || rec.Leaves[3].TxID != "D" {
		t.Fatalf("newer audited release not applied: %+v", rec)
	}
	// An audited release from a stage memory has moved past is stale.
	m.Record(ReleaseRecord{Account: "A", Stage: 3, TxID: "E", Leaves: []LeafRelease{leaf(64, "E")}})
	m.RecordAudited(ReleaseRecord{Account: "A", Stage: 2, TxID: "D", Leaves: []LeafRelease{leaf(4, "D")}})
	if rec, _ = m.Get("A"); rec.Stage != 3 || rec.TxID != "E" {
		t.Fatalf("stale audited release replaced the live stage: %+v", rec)
	}
	// A live record merges onto an audited one as before, and a leaf the
	// log already lists is reported as reuse.
	m.RecordAudited(ReleaseRecord{Account: "B", Stage: 5, TxID: "P", Leaves: []LeafRelease{leaf(320, "P")}})
	m.Record(ReleaseRecord{Account: "B", Stage: 5, TxID: "Q", Leaves: []LeafRelease{leaf(320, "Q")}})
	if rec, _ = m.Get("B"); !rec.Reused || len(rec.Leaves) != 2 || rec.TxID != "Q" {
		t.Fatalf("live release after audited = %+v", rec)
	}
	// A record without a leaf list stands for leaf (0, 0) (latestLeaf), so
	// it dedupes on that leaf and its TxID.
	m.RecordAudited(ReleaseRecord{Account: "C", Stage: 1, TxID: "T1"})
	m.Record(ReleaseRecord{Account: "C", Stage: 1, TxID: "T1"})
	if rec, _ = m.Get("C"); rec.Reused || len(rec.Leaves) != 1 {
		t.Fatalf("retry of an audited release = %+v", rec)
	}
}

// A transaction a retry signed on a second leaf after a loss lists both
// leaves wherever its releases meet: restored from the log, merged with the
// memory, or recorded live. Both leaves are then used for every other
// transaction, the retry keeps its first leaf, and a second leaf that was
// another transaction's is reuse.
func TestReleaseMemoryListsEveryLeafOfARetriedTransaction(t *testing.T) {
	leaf := func(index uint32, txid string) LeafRelease {
		return LeafRelease{Tree: 0, Index: index, TxID: txid}
	}
	spent := func(t *testing.T, rec ReleaseRecord, indexes ...uint32) {
		t.Helper()
		for _, i := range indexes {
			if !rec.LeafUsed(0, i, "D") {
				t.Fatalf("leaf %d not used for another transaction: %+v", i, rec.Leaves)
			}
		}
	}

	// Restored: the log holds A on 6 and, after a loss, A again on 5.
	m := &ReleaseMemory{}
	m.RecordAudited(ReleaseRecord{Account: "R", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(6, "A"), leaf(5, "A")}})
	rec, _ := m.Get("R")
	spent(t, rec, 5, 6)
	if rec.Reused || len(rec.Leaves) != 2 {
		t.Fatalf("one transaction on two leaves = %+v, want both listed, not reused", rec)
	}
	if l, ok := rec.LeafFor("A"); !ok || l.Index != 6 {
		t.Fatalf("LeafFor(A) = %+v, %v; want its first leaf, 6", l, ok)
	}
	// An identical retry adds nothing.
	m.Record(ReleaseRecord{Account: "R", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(6, "A")}})
	if rec, _ = m.Get("R"); len(rec.Leaves) != 2 || rec.Reused {
		t.Fatalf("identical retry = %+v", rec)
	}

	// Merged: memory holds B on 5; the log read at the same time holds A on 6
	// and A's retry on 5, B's leaf.
	m.Record(ReleaseRecord{Account: "M", Stage: 2, TxID: "B", Leaves: []LeafRelease{leaf(5, "B")}})
	m.RecordAudited(ReleaseRecord{Account: "M", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(6, "A"), leaf(5, "A")}})
	rec, _ = m.Get("M")
	spent(t, rec, 5, 6)
	if !rec.Reused || len(rec.Leaves) != 3 {
		t.Fatalf("merged retry on another transaction's leaf = %+v, want three listed and reused", rec)
	}
	// Merged the other way: memory holds A's retry on 5, which the log lacks.
	m.Record(ReleaseRecord{Account: "N", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(5, "A")}})
	m.RecordAudited(ReleaseRecord{Account: "N", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(6, "A")}})
	rec, _ = m.Get("N")
	spent(t, rec, 5, 6)
	if rec.Reused || len(rec.Leaves) != 2 {
		t.Fatalf("merged retry the log lacks = %+v", rec)
	}

	// Live: a release of a listed transaction on another leaf is recorded
	// as the log records it.
	m.RecordAudited(ReleaseRecord{Account: "L", Stage: 2, TxID: "B", Leaves: []LeafRelease{leaf(5, "B"), leaf(6, "A")}})
	m.Record(ReleaseRecord{Account: "L", Stage: 2, TxID: "A", Leaves: []LeafRelease{leaf(5, "A")}})
	rec, _ = m.Get("L")
	spent(t, rec, 5, 6)
	if !rec.Reused || len(rec.Leaves) != 3 || rec.TxID != "A" {
		t.Fatalf("live retry on another transaction's leaf = %+v", rec)
	}
}

// TestRotatingLeafSignWaitsForTheReleaseRestore pins the sign path's wait on
// the post-unlock audit restore. A leaf family picks its one-time leaf from
// the stage's release history, so a spend arriving between unlock and the
// restore must not sign from an empty memory: it waits, bounded by the
// request, and once the log is restored the audited leaf is not chosen
// again. The audited leaf is set to exactly the leaf the new spend's TxID
// would pick, so a sign that skipped the wait would reuse it.
func TestRotatingLeafSignWaitsForTheReleaseRestore(t *testing.T) {
	for _, kind := range []rotatingTestType{xmssTestType, wotscTestType} {
		t.Run(kind.keyType, func(t *testing.T) { testRotatingLeafSignWaitsForTheReleaseRestore(t, kind) })
	}
}

func testRotatingLeafSignWaitsForTheReleaseRestore(t *testing.T, kind rotatingTestType) {
	f, audit := newSigningFixtureFor(t, kind)
	profile, ok := rotatingkey.Lookup(f.kind.keyType)
	if !ok || profile.StatelessHash {
		t.Fatalf("%s is not a leaf family", f.kind.keyType)
	}
	prep := mustPrepare(t, f, f.spend(1000, 1100))
	txn, err := txnutil.DecodePrefixedHex(prep.Transactions[0])
	if err != nil {
		t.Fatalf("decode prepared spend: %v", err)
	}
	txID := algocrypto.TransactionID(txn)
	lo, _ := profile.LeafRange(0)
	picked := uint32(lo + uint64(txID[0])%uint64(profile.LeavesPerStage))

	// Unlock: the memory is armed and holds every account until the log is read.
	f.svc.Rotating.Releases.Reset()
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, svcErr := f.svc.SignRotatingWithContext(short, signerapi.RotatingSignRequest{
		Account: f.account.String(), Transactions: prep.Transactions,
	}, f.session)
	if svcErr == nil || svcErr.Kind != ErrorUnavailable {
		t.Fatalf("sign before the restore = %v, want unavailable", svcErr)
	}
	if len(audit.releases) != 0 {
		t.Fatalf("a signature was released before the restore: %+v", audit.releases)
	}
	if _, held := f.svc.Rotating.Releases.Get(f.account.String()); held {
		t.Fatal("the refused sign left a release in memory")
	}

	// The log holds an earlier release of this stage on the leaf this spend picks.
	if n, err := f.svc.RebuildReleaseMemory(context.Background(), f.session, f.lockGen, []AuditedRelease{{
		Account: f.account.String(), Stage: 0, TxID: "EARLIER", LastValid: 900,
		Leaves: []LeafRelease{{Tree: profile.TreeOf(0), Index: picked, TxID: "EARLIER", LastValid: 900}},
	}}); err != nil || n != 1 {
		t.Fatalf("restore: rebuilt %d, err %v", n, err)
	}
	resp := mustSign(t, f, prep.Transactions)
	if resp.Stage != 0 || len(audit.releases) != 1 {
		t.Fatalf("release = %+v, audit = %+v", resp, audit.releases)
	}
	if got := audit.releases[0].Leaves[0].Index; got == picked {
		t.Fatalf("signed on leaf %d, which the restored log shows already released", got)
	}
}
