// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"testing"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/submitwatch"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func newTestAskWatch(t *testing.T, parent context.Context) (*AskWatch, context.Context) {
	t.Helper()
	watch, ctx := NewAskWatch(parent)
	t.Cleanup(watch.End)
	if submitwatch.From(ctx) != watch {
		t.Fatal("the ask's context does not carry its watch")
	}
	return watch, ctx
}

// A confirmed call goes on; an acceptance the call never saw confirmed
// halts the ask, even with a result that is not an error.
func TestAskWatchHaltsOnAnUnconfirmedAcceptance(t *testing.T) {
	watch, ctx := newTestAskWatch(t, context.Background())
	watch.BeginCall()
	watch.Accepted([]string{"A1", "A2"})
	watch.Confirmed([]string{"A1", "A2"})
	if halt := watch.EndCall(false); halt != nil {
		t.Fatalf("a confirmed call halted the ask: %v", halt)
	}
	watch.BeginCall()
	watch.Accepted([]string{"B1"})
	halt := watch.EndCall(false)
	if halt == nil || halt.Reason != HaltUnconfirmed || ctx.Err() == nil {
		t.Fatalf("halt = %v, context error = %v, want an unconfirmed halt and a cancelled ask", halt, ctx.Err())
	}
	got := watch.Submissions()
	if len(got) != 2 || !got[0].Confirmed || got[1].Confirmed || got[1].Failure != nil {
		t.Fatalf("submissions = %+v", got)
	}
}

// A failure after acceptance lands on the accepted submission's record, a
// failure before it gets its own, and the first cause is the halt.
func TestAskWatchRecordsFailuresAndKeepsTheFirstCause(t *testing.T) {
	watch, ctx := newTestAskWatch(t, context.Background())
	watch.BeginCall()
	watch.Accepted([]string{"A1"})
	watch.Failed(signing.ConfirmationFailure([]string{"A1"}, errors.New("timed out")))
	if ctx.Err() == nil {
		t.Fatal("a failed submission did not cancel the ask")
	}
	watch.Failed(&signing.SubmissionError{TxIDs: []string{"B1"}, State: signing.SubmissionNotSent, Err: context.Canceled})
	watch.Declined(nil)
	halt := watch.EndCall(true)
	if halt == nil || halt.Reason != HaltSubmission {
		t.Fatalf("halt = %v, want the first failure", halt)
	}
	got := watch.Submissions()
	if len(got) != 2 || got[0].Failure == nil || got[0].Failure.State != signing.SubmissionSubmitted ||
		got[1].Failure == nil || got[1].Failure.State != signing.SubmissionNotSent {
		t.Fatalf("submissions = %+v", got)
	}
}

// Only a denial halts the ask; a refusal that decides nothing, such as a
// locked signer, is the model's to read.
func TestAskWatchHaltsOnlyOnADenial(t *testing.T) {
	watch, _ := newTestAskWatch(t, context.Background())
	watch.BeginCall()
	watch.Refused(&signerclient.HTTPStatusError{StatusCode: 403, Code: signerapi.ErrCodeLocked})
	if halt := watch.EndCall(true); halt != nil {
		t.Fatalf("a locked signer halted the ask: %v", halt)
	}
	watch.BeginCall()
	watch.Refused(&signerclient.HTTPStatusError{StatusCode: 403, Code: signerapi.ErrCodeForbidden})
	if halt := watch.EndCall(true); halt == nil || halt.Reason != HaltDenied {
		t.Fatalf("halt = %v, want a denial", halt)
	}
}

// An unsubmitted item halts the ask only beside an accepted submission in
// the same call.
func TestAskWatchUnsubmittedItems(t *testing.T) {
	watch, _ := newTestAskWatch(t, context.Background())
	watch.BeginCall()
	watch.Unsubmitted()
	if halt := watch.EndCall(true); halt != nil {
		t.Fatalf("a call with nothing submitted halted the ask: %v", halt)
	}
	watch.BeginCall()
	watch.Accepted([]string{"A1"})
	watch.Confirmed([]string{"A1"})
	watch.Unsubmitted()
	if halt := watch.EndCall(false); halt == nil || halt.Reason != HaltPartial {
		t.Fatalf("halt = %v, want a partial call", halt)
	}
}

// An unfinished command halts the ask at once, cancelling its context, but
// only beside an accepted submission in the same call: a simulated run
// accepted nothing.
func TestAskWatchUnfinishedCommands(t *testing.T) {
	watch, ctx := newTestAskWatch(t, context.Background())
	watch.BeginCall()
	watch.Unfinished()
	if halt := watch.EndCall(false); halt != nil || ctx.Err() != nil {
		t.Fatalf("a call with nothing accepted halted the ask: %v", halt)
	}
	watch.BeginCall()
	watch.Accepted([]string{"A1"})
	watch.Confirmed([]string{"A1"})
	watch.Unfinished()
	if ctx.Err() == nil {
		t.Fatal("the ask's context was not cancelled before the call ended")
	}
	if halt := watch.EndCall(false); halt == nil || halt.Reason != HaltPartial {
		t.Fatalf("halt = %v, want a partial call", halt)
	}
}

// An interrupt ends the ask as an interrupt: what it cut short is recorded
// and halts nothing.
func TestAskWatchLeavesAnInterruptAlone(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	watch, _ := newTestAskWatch(t, parent)
	watch.BeginCall()
	watch.Accepted([]string{"A1"})
	cancel()
	watch.Failed(signing.ConfirmationFailure([]string{"A1"}, context.Canceled))
	if halt := watch.EndCall(true); halt != nil {
		t.Fatalf("an interrupt halted the ask: %v", halt)
	}
	if got := watch.Submissions(); len(got) != 1 || got[0].Failure == nil {
		t.Fatalf("submissions = %+v, want the cut-short submission", got)
	}
}
