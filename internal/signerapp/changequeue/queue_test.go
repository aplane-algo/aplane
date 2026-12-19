// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package changequeue

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const (
	agentA = "agent:SHA256:aaaa"
	agentB = "agent:SHA256:bbbb"
)

var (
	baseSet      = strings.Repeat("ab", 32)
	baseSnapshot = strings.Repeat("cd", 32)
)

func filing(filer, requestID string, keys ...string) Filing {
	f := Filing{ID: NewID(), Filer: filer, RequestID: requestID, Kind: KindPolicies,
		Policies: &PolicyChange{BasePolicySetSHA256: baseSet, BaseSnapshotSHA256: baseSnapshot}}
	for _, key := range keys {
		f.Policies.Documents = append(f.Policies.Documents, PolicyDocument{Key: key, Document: `{"for":"` + key + `"}`})
	}
	return f
}

func mustFile(t *testing.T, q *Queue, f Filing, now time.Time) (*Queue, Record) {
	t.Helper()
	next, rec, err := q.File(f, now)
	if err != nil {
		t.Fatalf("File: %v", err)
	}
	return next, rec
}

func TestFileRecordsAPendingProposal(t *testing.T) {
	q := &Queue{}
	f := filing(agentA, "req-1", "KEYB", "KEYA")
	f.Policies.BasePolicySetSHA256 = strings.ToUpper(baseSet)
	next, rec := mustFile(t, q, f, t0)
	if len(q.Records()) != 0 {
		t.Fatal("File changed the queue it was called on")
	}
	if rec.State != StatePending || rec.Filer != agentA || rec.RequestID != "req-1" ||
		!rec.CreatedAt.Equal(t0) || !rec.ExpiresAt.Equal(t0.Add(TTL)) || !rec.StateChangedAt.Equal(t0) ||
		rec.OperationID != "change-"+rec.ID || fmt.Sprint(rec.Keys) != "[KEYA KEYB]" {
		t.Fatalf("record = %+v", rec)
	}
	if rec.Policies.BasePolicySetSHA256 != baseSet || rec.Policies.Documents[0].Key != "KEYA" {
		t.Fatalf("content not normalized: %+v", rec.Policies)
	}
	if rec.ContentSHA256 != contentDigest(KindPolicies, f.Policies, nil, nil) {
		t.Fatal("content digest differs from contentDigest")
	}
	if got, ok := next.Lookup(rec.ID); !ok || got.ContentSHA256 != rec.ContentSHA256 {
		t.Fatalf("Lookup = %+v %v", got, ok)
	}
}

func TestContentDigestBindsEverythingButOrderAndCase(t *testing.T) {
	a := filing(agentA, "", "KEYA", "KEYB").Policies
	reordered := &PolicyChange{BasePolicySetSHA256: strings.ToUpper(a.BasePolicySetSHA256),
		BaseSnapshotSHA256: a.BaseSnapshotSHA256, Documents: []PolicyDocument{a.Documents[1], a.Documents[0]}}
	if contentDigest(KindPolicies, a, nil, nil) != contentDigest(KindPolicies, reordered, nil, nil) {
		t.Fatal("document order or digest case changed the content digest")
	}
	for name, mutate := range map[string]func(*PolicyChange){
		"base set":      func(c *PolicyChange) { c.BasePolicySetSHA256 = strings.Repeat("00", 32) },
		"base snapshot": func(c *PolicyChange) { c.BaseSnapshotSHA256 = strings.Repeat("00", 32) },
		"document":      func(c *PolicyChange) { c.Documents[0].Document += " " },
		"key":           func(c *PolicyChange) { c.Documents[0].Key = "KEYC" },
		"extra":         func(c *PolicyChange) { c.Documents = append(c.Documents, PolicyDocument{Key: "KEYC"}) },
	} {
		changed := filing(agentA, "", "KEYA", "KEYB").Policies
		mutate(changed)
		if contentDigest(KindPolicies, changed, nil, nil) == contentDigest(KindPolicies, a, nil, nil) {
			t.Errorf("%s: the content digest did not change", name)
		}
	}
}

func TestReplayAnswersARequestIDAndRefusesItsReuse(t *testing.T) {
	f := filing(agentA, "req-1", "KEYA")
	q, rec := mustFile(t, &Queue{}, f, t0)
	if got, found, err := q.Replay(f); err != nil || !found || got.ID != rec.ID {
		t.Fatalf("replay: %+v found=%v err=%v", got, found, err)
	}
	if _, _, err := q.Replay(filing(agentA, "req-1", "KEYB")); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("reused request ID: err = %v", err)
	}
	if _, _, err := q.Replay(assetFiling(agentA, "req-1", 7)); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("reused request ID for another kind: err = %v", err)
	}
	// File refuses a request ID the filer used, whatever its content, so a
	// caller that skipped Replay cannot file twice.
	if _, _, err := q.File(filing(agentA, "req-1", "KEYB"), t0); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("File with a used request ID: err = %v", err)
	}
	// Request IDs are the filer's own, and none means no replay.
	theirs := f
	theirs.Filer = agentB
	if _, found, err := q.Replay(theirs); err != nil || found {
		t.Fatalf("another agent's request ID: found=%v err=%v", found, err)
	}
	if _, _, err := q.File(filing(agentB, "req-1", "KEYB"), t0); err != nil {
		t.Fatalf("another agent's request ID: %v", err)
	}
	unnamed := f
	unnamed.RequestID = ""
	if _, found, err := q.Replay(unnamed); err != nil || found {
		t.Fatalf("no request ID: found=%v err=%v", found, err)
	}
	// A receipt still answers its request ID.
	q, _, _ = q.Withdraw(rec.ID, agentA, t0)
	if got, found, err := q.Replay(f); err != nil || !found || got.State != StateWithdrawn {
		t.Fatalf("replay of a receipt: %+v found=%v err=%v", got, found, err)
	}
}

func TestFileRefusesAKeyTheFilersPendingProposalNames(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, filing(agentA, "", "KEYA", "KEYB"), t0)
	if _, _, err := q.File(filing(agentA, "", "KEYB", "KEYC"), t0); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("overlapping key: err = %v", err)
	}
	if _, _, err := q.File(filing(agentB, "", "KEYB"), t0); err != nil {
		t.Fatalf("another agent naming the key: %v", err)
	}
	q, _, _ = q.MarkStale(rec.ID, t0)
	if _, _, err := q.File(filing(agentA, "", "KEYB"), t0); err != nil {
		t.Fatalf("after the pending proposal ended: %v", err)
	}
}

func TestFileEnforcesTheLimits(t *testing.T) {
	q := &Queue{}
	for i := 0; i < MaxOpenPerFiler; i++ {
		q, _ = mustFile(t, q, filing(agentA, "", fmt.Sprintf("KEY%d", i)), t0)
	}
	if _, _, err := q.File(filing(agentA, "", "KEYX"), t0); !errors.Is(err, ErrFilerFull) {
		t.Fatalf("over the filer cap: err = %v", err)
	}
	// Applying proposals still count; receipts do not.
	ids := []string{}
	for _, rec := range q.Records() {
		ids = append(ids, rec.ID)
	}
	q, _, _ = q.Reserve(ids[0], "operator", "gen-1", t0)
	if _, _, err := q.File(filing(agentA, "", "KEYX"), t0); !errors.Is(err, ErrFilerFull) {
		t.Fatalf("applying counted out: err = %v", err)
	}
	q, _, _ = q.Finish(ids[0], StateApplied, "gen-2", "", t0)
	if _, _, err := q.File(filing(agentA, "", "KEYX"), t0); err != nil {
		t.Fatalf("a receipt counted against the filer: %v", err)
	}

	q = &Queue{}
	for i := 0; i < MaxOpen; i++ {
		q, _ = mustFile(t, q, filing(fmt.Sprintf("agent:%d", i), "", "KEYA"), t0)
	}
	if _, _, err := q.File(filing(agentA, "", "KEYB"), t0); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("over the node cap: err = %v", err)
	}

	share := strings.Repeat("x", MaxOpenContentBytesPerFiler)
	q = &Queue{}
	for i := range MaxOpenContentBytes / MaxOpenContentBytesPerFiler {
		f := filing(fmt.Sprintf("agent:%d", i), "", "KEYA")
		f.Policies.Documents[0].Document = share
		q, _ = mustFile(t, q, f, t0)
	}
	if _, _, err := q.File(filing("agent:0", "", "KEYB"), t0); !errors.Is(err, ErrFilerContentFull) {
		t.Fatalf("over the filer's content share: err = %v", err)
	}
	if _, _, err := q.File(filing(agentA, "", "KEYB"), t0); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("over the content cap: err = %v", err)
	}
}

func TestFileRefusesMalformedFilings(t *testing.T) {
	for name, mutate := range map[string]func(*Filing){
		"bad ID":          func(f *Filing) { f.ID = "chg-xyz" },
		"no filer":        func(f *Filing) { f.Filer = "" },
		"bad request ID":  func(f *Filing) { f.RequestID = "a b" },
		"long request ID": func(f *Filing) { f.RequestID = strings.Repeat("a", MaxRequestIDLength+1) },
		"unknown kind":    func(f *Filing) { f.Kind = "settings" },
		"short base":      func(f *Filing) { f.Policies.BasePolicySetSHA256 = "ab" },
		"no documents":    func(f *Filing) { f.Policies.Documents = nil },
		"empty key":       func(f *Filing) { f.Policies.Documents[0].Key = "" },
		"duplicate key":   func(f *Filing) { f.Policies.Documents = append(f.Policies.Documents, f.Policies.Documents[0]) },
		"too many documents": func(f *Filing) {
			for i := range MaxDocuments {
				f.Policies.Documents = append(f.Policies.Documents, PolicyDocument{Key: fmt.Sprintf("K%d", i)})
			}
		},
	} {
		f := filing(agentA, "req", "KEYA")
		mutate(&f)
		if _, _, err := (&Queue{}).File(f, t0); !errors.Is(err, ErrInvalidFiling) {
			t.Errorf("%s: err = %v, want ErrInvalidFiling", name, err)
		}
	}
	q, rec := mustFile(t, &Queue{}, filing(agentA, "", "KEYA"), t0)
	dup := filing(agentB, "", "KEYB")
	dup.ID = rec.ID
	if _, _, err := q.File(dup, t0); err == nil {
		t.Error("a duplicate change ID was filed")
	}
}

func TestTransitionsMoveOnlyFromTheirState(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, filing(agentA, "", "KEYA"), t0)
	later := t0.Add(time.Hour)

	if _, _, err := q.Withdraw(rec.ID, agentB, later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another agent's withdrawal: err = %v", err)
	}
	if _, _, err := q.Withdraw("chg-0000000000000000", agentA, later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown ID: err = %v", err)
	}
	withdrawn, got, err := q.Withdraw(rec.ID, agentA, later)
	if err != nil || got.State != StateWithdrawn || got.Policies != nil || !got.StateChangedAt.Equal(later) {
		t.Fatalf("withdraw: %+v err=%v", got, err)
	}
	if _, _, err := withdrawn.Reject(rec.ID, "op", "no", later); !errors.Is(err, ErrNotPending) {
		t.Fatalf("reject a receipt: err = %v", err)
	}
	// Another agent's ended change still reads as absent, not as ended.
	if _, _, err := withdrawn.Withdraw(rec.ID, agentB, later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another agent's receipt: err = %v", err)
	}

	_, got, err = q.Reject(rec.ID, "operator", "  too\nloose  ", later)
	if err != nil || got.State != StateRejected || got.Reason != "too loose" || got.DecidedBy != "operator" {
		t.Fatalf("reject: %+v err=%v", got, err)
	}

	if _, _, err := q.Finish(rec.ID, StateApplied, "gen-2", "", later); !errors.Is(err, ErrNotApplying) {
		t.Fatalf("finish a pending change: err = %v", err)
	}
	if _, _, err := q.Reserve(rec.ID, "operator", "", later); err == nil {
		t.Fatal("reserved without the current generation")
	}
	reserved, got, err := q.Reserve(rec.ID, "operator", "gen-1", later)
	if err != nil || got.State != StateApplying || got.ReservedGenerationID != "gen-1" || got.Policies == nil {
		t.Fatalf("reserve: %+v err=%v", got, err)
	}
	if _, _, err := reserved.Withdraw(rec.ID, agentA, later); !errors.Is(err, ErrNotPending) {
		t.Fatalf("withdraw while applying: err = %v", err)
	}
	if _, _, err := reserved.Finish(rec.ID, StateApplied, "", "", later); err == nil {
		t.Fatal("applied without its generation")
	}
	if _, _, err := reserved.Finish(rec.ID, StateRejected, "", "", later); err == nil {
		t.Fatal("finished as rejected")
	}
	for _, outcome := range []State{StateApplied, StateFailed, StateUnknown} {
		generation := ""
		if outcome == StateApplied {
			generation = "gen-2"
		}
		_, got, err := reserved.Finish(rec.ID, outcome, generation, "why", later)
		if err != nil || got.State != outcome || got.Policies != nil || got.GenerationID != generation {
			t.Fatalf("finish %s: %+v err=%v", outcome, got, err)
		}
	}

	// A released reservation is pending again, its content and digest
	// kept, and can be reserved again.
	if _, _, err := q.Release(rec.ID, later); !errors.Is(err, ErrNotApplying) {
		t.Fatalf("release a pending change: err = %v", err)
	}
	released, got, err := reserved.Release(rec.ID, later.Add(time.Minute))
	if err != nil || got.State != StatePending || got.Policies == nil || got.ContentSHA256 != rec.ContentSHA256 ||
		got.DecidedBy != "" || got.ReservedGenerationID != "" {
		t.Fatalf("release: %+v err=%v", got, err)
	}
	if _, _, err := released.Reserve(rec.ID, "operator", "gen-1", later); err != nil {
		t.Fatalf("reserve after release: %v", err)
	}
}

// A direct filing is filed already reserved, its filer the decider and
// the change marked direct; it is never released, and an approval's
// reservation is not marked.
func TestFileDirectFilesAReservedChange(t *testing.T) {
	q, got, err := (&Queue{}).FileDirect(filing(agentA, "req-1", "KEYA"), "gen-1", t0)
	if err != nil || got.State != StateApplying || got.DecidedBy != agentA || !got.Direct || got.ReservedGenerationID != "gen-1" ||
		got.Policies == nil {
		t.Fatalf("FileDirect: %+v err=%v", got, err)
	}
	if _, _, err := (&Queue{}).FileDirect(filing(agentA, "req-1", "KEYA"), "", t0); err == nil {
		t.Fatal("filed direct without the current generation")
	}
	if _, _, err := q.Release(got.ID, t0); err == nil {
		t.Fatal("a direct change was released")
	}
	finished, done, err := q.Finish(got.ID, StateFailed, "", "why", t0)
	if err != nil || !done.Direct || done.DecidedBy != agentA {
		t.Fatalf("finish: %+v err=%v", done, err)
	}
	if parsed, err := Parse(finished.Marshal()); err != nil || !parsed.Records()[0].Direct {
		t.Fatalf("round trip: %+v err=%v", parsed, err)
	}
	approved, _ := mustFile(t, &Queue{}, filing(agentA, "req-2", "KEYB"), t0)
	if _, rec, _ := approved.Reserve(approved.Records()[0].ID, agentA, "gen-1", t0); rec.Direct {
		t.Fatal("an approval's reservation is marked direct")
	}
}

func TestRetireEndsOnlyTheFilersPendingProposals(t *testing.T) {
	q, a1 := mustFile(t, &Queue{}, filing(agentA, "", "KEYA"), t0)
	q, a2 := mustFile(t, q, filing(agentA, "", "KEYB"), t0)
	q, b1 := mustFile(t, q, filing(agentB, "", "KEYA"), t0)
	q, _, _ = q.Reserve(a2.ID, "operator", "gen-1", t0)
	next, retired := q.Retire(agentA, t0.Add(time.Minute))
	if len(retired) != 1 || retired[0].ID != a1.ID || retired[0].State != StateRevoked {
		t.Fatalf("retired = %+v", retired)
	}
	for id, want := range map[string]State{a1.ID: StateRevoked, a2.ID: StateApplying, b1.ID: StatePending} {
		if got, _ := next.Lookup(id); got.State != want {
			t.Errorf("%s: state %s, want %s", id, got.State, want)
		}
	}
}

func TestAdvanceExpiresAndPrunes(t *testing.T) {
	q, pending := mustFile(t, &Queue{}, filing(agentA, "", "KEYA"), t0)
	q, ended := mustFile(t, q, filing(agentA, "", "KEYB"), t0)
	q, _, _ = q.Withdraw(ended.ID, agentA, t0.Add(time.Hour))

	before, expired := q.Advance(t0.Add(TTL - time.Nanosecond))
	if len(expired) != 0 || len(before.Records()) != 2 {
		t.Fatalf("before the TTL: expired=%v len=%d", expired, len(before.Records()))
	}
	at, expired := q.Advance(t0.Add(TTL))
	if len(expired) != 1 || expired[0].ID != pending.ID || expired[0].State != StateExpired {
		t.Fatalf("at the TTL: expired=%+v", expired)
	}
	// Whenever it is read, the receipt is stamped at the deadline.
	late, _ := q.Advance(t0.Add(TTL + 3*time.Hour))
	if got, _ := late.Lookup(pending.ID); !got.StateChangedAt.Equal(pending.ExpiresAt) {
		t.Fatalf("expired at %v, want the deadline %v", got.StateChangedAt, pending.ExpiresAt)
	}
	if got, _ := at.Lookup(pending.ID); got.State != StateExpired || got.Policies != nil {
		t.Fatalf("expired record = %+v", got)
	}
	gone, _ := at.Advance(t0.Add(time.Hour + ReceiptTTL))
	if _, ok := gone.Lookup(ended.ID); ok {
		t.Fatal("a receipt outlived ReceiptTTL")
	}
	if _, ok := gone.Lookup(pending.ID); !ok {
		t.Fatal("the newer receipt was dropped with the older one")
	}

	// An applying proposal neither expires nor is pruned.
	q, rec := mustFile(t, &Queue{}, filing(agentA, "", "KEYA"), t0)
	q, _, _ = q.Reserve(rec.ID, "operator", "gen-1", t0)
	q, _ = q.Advance(t0.Add(10 * TTL))
	if got, _ := q.Lookup(rec.ID); got.State != StateApplying {
		t.Fatalf("applying record after a long time: %+v", got)
	}
}

func TestAdvanceCapsTheReceipts(t *testing.T) {
	q := &Queue{}
	var first string
	// Spread over enough agents that no agent's own cap binds first.
	agents := 2 * MaxReceipts / MaxReceiptsPerFiler
	for i := 0; i <= MaxReceipts; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		filer := fmt.Sprintf("agent:%d", i%agents)
		var rec Record
		q, rec = mustFile(t, q, filing(filer, "", "KEYA"), at)
		q, _, _ = q.Withdraw(rec.ID, filer, at)
		if i == 0 {
			first = rec.ID
		}
	}
	q, _ = q.Advance(t0.Add(time.Hour))
	if len(q.Records()) != MaxReceipts {
		t.Fatalf("receipts = %d, want %d", len(q.Records()), MaxReceipts)
	}
	if _, ok := q.Lookup(first); ok {
		t.Fatal("the oldest receipt was kept")
	}
}

// One agent's receipts beyond its share drop its own oldest, never
// another agent's.
func TestAdvanceCapsEachFilersReceipts(t *testing.T) {
	q, theirs := mustFile(t, &Queue{}, filing(agentB, "", "KEYB"), t0)
	q, _, _ = q.Withdraw(theirs.ID, agentB, t0)
	var first string
	for i := 0; i <= MaxReceiptsPerFiler; i++ {
		at := t0.Add(time.Duration(i+1) * time.Second)
		var rec Record
		q, rec = mustFile(t, q, filing(agentA, "", "KEYA"), at)
		q, _, _ = q.Withdraw(rec.ID, agentA, at)
		if i == 0 {
			first = rec.ID
		}
	}
	q, _ = q.Advance(t0.Add(time.Hour))
	if len(q.Records()) != MaxReceiptsPerFiler+1 {
		t.Fatalf("receipts = %d, want %d", len(q.Records()), MaxReceiptsPerFiler+1)
	}
	if _, ok := q.Lookup(first); ok {
		t.Fatal("the agent's oldest receipt was kept")
	}
	if _, ok := q.Lookup(theirs.ID); !ok {
		t.Fatal("another agent's older receipt was dropped")
	}
}

func TestCodecRoundTripsEveryState(t *testing.T) {
	q := &Queue{}
	var recs []Record
	for i := 0; i < 6; i++ {
		var rec Record
		q, rec = mustFile(t, q, filing(agentA, fmt.Sprintf("req-%d", i), fmt.Sprintf("KEY%d", i)), t0.Add(time.Duration(i)*time.Minute))
		recs = append(recs, rec)
	}
	q, _, _ = q.Reserve(recs[1].ID, "operator", "gen-1", t0)
	q, _, _ = q.Reserve(recs[2].ID, "operator", "gen-1", t0)
	q, _, _ = q.Finish(recs[2].ID, StateApplied, "gen-2", "", t0)
	q, _, _ = q.Reject(recs[3].ID, "operator", "no", t0)
	q, _, _ = q.MarkStale(recs[4].ID, t0)
	q, _ = q.Retire(agentA, t0)
	q, _, _ = q.FileDirect(filing(agentA, "req-direct", "KEYD"), "gen-1", t0)
	data := q.Marshal()
	parsed, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, data)
	}
	if string(parsed.Marshal()) != string(data) {
		t.Fatalf("round trip changed the document:\n%s\n%s", data, parsed.Marshal())
	}
	if empty, err := Parse([]byte(" \n")); err != nil || len(empty.Records()) != 0 {
		t.Fatalf("empty document: len=%d err=%v", len(empty.Records()), err)
	}
}

func TestParseRefusesInconsistentRecords(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, filing(agentA, "req-1", "KEYA"), t0)
	good := string(q.Marshal())
	q2, _, _ := q.Withdraw(rec.ID, agentA, t0)
	receipt := string(q2.Marshal())
	d, _, err := (&Queue{}).FileDirect(filing(agentA, "req-1", "KEYA"), "gen-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	direct := string(d.Marshal())
	cases := map[string]string{
		"unknown field":  strings.Replace(good, `"schema_version"`, `"extra": 1, "schema_version"`, 1),
		"schema version": strings.Replace(good, `"schema_version": 1`, `"schema_version": 2`, 1),
		"trailing data":  good + "{}",
		"bad state":      strings.Replace(good, `"state": "pending"`, `"state": "paused"`, 1),
		"digest":         strings.Replace(good, `{\"for\":\"KEYA\"}`, `{\"for\":\"KEYB\"}`, 1),
		"keys": strings.Replace(good, `"KEYA"
      ]`, `"KEYB"
      ]`, 1),
		"operation ID":   strings.Replace(good, `"operation_id": "change-`, `"operation_id": "policy-`, 1),
		"content kept":   strings.Replace(receipt, `"content_sha256"`, `"policies": {"base_policy_set_sha256": "`+baseSet+`", "base_snapshot_sha256": "`+baseSnapshot+`", "documents": [{"key": "KEYA", "document": "x"}]}, "content_sha256"`, 1),
		"never reserved": strings.Replace(good, `"operation_id"`, `"reserved_generation_id": "gen-1", "operation_id"`, 1),
		"generation":     strings.Replace(good, `"operation_id"`, `"generation_id": "gen-1", "operation_id"`, 1),
		"duplicate ID":   strings.Replace(good, `"changes": [`, `"changes": [`+recordJSON(t, q)+`,`, 1),
		// Its filer named as the decider, so only the state is wrong.
		"direct pending":                strings.Replace(good, `"operation_id"`, `"direct": true, "decided_by": "`+agentA+`", "operation_id"`, 1),
		"direct decided by another":     strings.Replace(direct, `"decided_by": "`+agentA+`"`, `"decided_by": "operator"`, 1),
		"its filer's decision unmarked": strings.Replace(direct, ",\n      \"direct\": true", "", 1),
	}
	for name, doc := range cases {
		if doc == good || doc == receipt || doc == direct {
			t.Fatalf("%s: the case did not change the document", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func recordJSON(t *testing.T, q *Queue) string {
	t.Helper()
	doc := string(q.Marshal())
	start := strings.Index(doc, "{\n      \"id\"")
	end := strings.LastIndex(doc, "}\n  ]")
	if start < 0 || end < 0 {
		t.Fatalf("unexpected layout:\n%s", doc)
	}
	return doc[start : end+1]
}

func TestLoadAndPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity", "pending_changes.json")
	q, err := Load(path)
	if err != nil || len(q.Records()) != 0 {
		t.Fatalf("missing file: len=%d err=%v", len(q.Records()), err)
	}
	q, rec := mustFile(t, q, filing(agentA, "", "KEYA"), t0)
	if err := Publish(path, q); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("published file: %v %v", info, err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := loaded.Lookup(rec.ID); !ok || got.ContentSHA256 != rec.ContentSHA256 {
		t.Fatalf("loaded = %+v %v", got, ok)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("loaded a damaged file")
	}
}

func TestIDs(t *testing.T) {
	id := NewID()
	if !ValidID(id) || id == NewID() {
		t.Fatalf("NewID = %q", id)
	}
	for _, bad := range []string{"", "chg-", "chg-0123456789ABCDEF", "chg-0123456789abcde", "x" + id[1:]} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true", bad)
		}
	}
	if !ValidRequestID("") || !ValidRequestID("a-Z_0.9:x") || ValidRequestID("a/b") {
		t.Fatal("ValidRequestID")
	}
}
