// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/submitwatch"
)

// AskHaltReason says why an ask stopped on what one of its tool calls did.
type AskHaltReason int

const (
	// HaltSubmission is a submission that failed at or after its submit
	// call: rejected, not sent, or with an outcome that is not known.
	HaltSubmission AskHaltReason = iota + 1
	// HaltDenied is the signer refusing to sign.
	HaltDenied
	// HaltDeclined is the person declining a confirmation, or a
	// confirmation that could not be asked.
	HaltDeclined
	// HaltPartial is a tool call that failed after a submission it made
	// was accepted: part of its work is done.
	HaltPartial
	// HaltUnconfirmed is an accepted submission whose confirmation the
	// ask did not see.
	HaltUnconfirmed
)

// AskHalt is what stopped an ask: nothing more is signed, sent or run
// under it, and nothing is retried.
type AskHalt struct {
	Reason AskHaltReason
	// Err is the failure behind the halt, when there is one.
	Err error
}

func (h *AskHalt) Error() string {
	switch h.Reason {
	case HaltSubmission:
		return fmt.Sprintf("a submission failed: %v", h.Err)
	case HaltDenied:
		return fmt.Sprintf("the signer refused to sign: %v", h.Err)
	case HaltDeclined:
		if h.Err != nil {
			return fmt.Sprintf("a confirmation could not be asked: %v", h.Err)
		}
		return "a confirmation was declined"
	case HaltPartial:
		return "a tool call failed after a submission it made was accepted, so its work is partly done"
	default:
		return "a submission was accepted and its confirmation was not seen"
	}
}

func (h *AskHalt) Unwrap() error {
	return h.Err
}

// AskSubmission is a submission an ask made, as the submission pipeline
// reported it. One with neither a confirmation nor a failure was accepted
// by algod and not seen to confirm.
type AskSubmission struct {
	TxIDs     []string
	Confirmed bool
	// Failure is how the submission failed, when it did.
	Failure *signing.SubmissionError
}

// AskWatch watches the submissions of one ask and halts the ask on any
// outcome that is not a plain success. It records every submission, so
// the IDs outlive the conversation.
type AskWatch struct {
	parent context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	halt        *AskHalt
	submissions []AskSubmission
	// callFirst is the index of the running tool call's first submission;
	// callUnsubmitted is one of its items failing before its submit call.
	callFirst       int
	callUnsubmitted bool
}

var _ submitwatch.Watch = (*AskWatch)(nil)

// NewAskWatch watches an ask run under parent and returns the context its
// tool calls run under. A halt cancels that context, so nothing more is
// signed, sent or dispatched under the ask. End releases it.
func NewAskWatch(parent context.Context) (*AskWatch, context.Context) {
	ctx, cancel := context.WithCancel(parent)
	w := &AskWatch{parent: parent, cancel: cancel}
	return w, submitwatch.With(ctx, w)
}

// End releases the ask's context.
func (w *AskWatch) End() {
	w.cancel()
}

// Accepted records a submission algod accepted.
func (w *AskWatch) Accepted(txIDs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.submissions = append(w.submissions, AskSubmission{TxIDs: slices.Clone(txIDs)})
}

// Confirmed records a submission's confirmation.
func (w *AskWatch) Confirmed(txIDs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s := w.acceptedLocked(txIDs); s != nil {
		s.Confirmed = true
	}
}

// Failed records a failed submission and halts the ask.
func (w *AskWatch) Failed(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var failure *signing.SubmissionError
	if errors.As(err, &failure) {
		if s := w.acceptedLocked(failure.TxIDs); s != nil && failure.Submitted() {
			s.Failure = failure
		} else {
			w.submissions = append(w.submissions, AskSubmission{TxIDs: slices.Clone(failure.TxIDs), Failure: failure})
		}
	}
	w.haltLocked(HaltSubmission, err)
}

// Refused halts the ask on a signer's denial. Other refusals released no
// signature and decided nothing, so the model hears of them as errors.
func (w *AskWatch) Refused(err error) {
	var refusal *signerclient.HTTPStatusError
	if !errors.As(err, &refusal) || !refusal.IsDenial() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.haltLocked(HaltDenied, err)
}

// Unsubmitted records an item of the running call that failed before its
// submit call.
func (w *AskWatch) Unsubmitted() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.callUnsubmitted = true
}

// Unfinished halts the ask at once on a command that failed after a step
// it submitted, when the running call has an accepted submission: its work
// is partly done, and nothing more may run under the ask, even in the same
// script.
func (w *AskWatch) Unfinished() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.callAcceptedLocked() {
		w.haltLocked(HaltPartial, nil)
	}
}

// Declined halts the ask on a confirmation the person declined, or, with
// err, one that could not be asked.
func (w *AskWatch) Declined(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.haltLocked(HaltDeclined, err)
}

// BeginCall starts watching one tool call.
func (w *AskWatch) BeginCall() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.callFirst = len(w.submissions)
	w.callUnsubmitted = false
}

// EndCall judges the tool call that began last, failed saying whether it
// ended in an error, and returns the ask's halt, or nil to go on. A call
// that failed after a submission it made was accepted halts the ask, as
// does one that leaves an acceptance unconfirmed: every submission in an
// ask waits for its confirmation, so a missing one means the outcome is
// not known.
func (w *AskWatch) EndCall(failed bool) *AskHalt {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.submissions[w.callFirst:] {
		if s.Failure == nil && !s.Confirmed {
			w.haltLocked(HaltUnconfirmed, nil)
		}
	}
	if w.callAcceptedLocked() && (failed || w.callUnsubmitted) {
		w.haltLocked(HaltPartial, nil)
	}
	return w.halt
}

// callAcceptedLocked says whether the running call has a submission algod
// accepted.
func (w *AskWatch) callAcceptedLocked() bool {
	for _, s := range w.submissions[w.callFirst:] {
		if s.Failure == nil {
			return true
		}
	}
	return false
}

// Submissions returns the ask's submissions, in order.
func (w *AskWatch) Submissions() []AskSubmission {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.submissions)
}

// acceptedLocked is the latest accepted submission of txIDs, or nil.
func (w *AskWatch) acceptedLocked(txIDs []string) *AskSubmission {
	for i := len(w.submissions) - 1; i >= 0; i-- {
		s := &w.submissions[i]
		if s.Failure == nil && slices.Equal(s.TxIDs, txIDs) {
			return s
		}
	}
	return nil
}

// haltLocked halts the ask on the first cause, unless the person
// interrupted it: an interrupt ends the ask as such, and the submissions
// it cut short stay on record.
func (w *AskWatch) haltLocked(reason AskHaltReason, err error) {
	if w.halt != nil || w.parent.Err() != nil {
		return
	}
	w.halt = &AskHalt{Reason: reason, Err: err}
	w.cancel()
}
