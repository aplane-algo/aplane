// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package submitwatch carries a watch over the submission pipeline in a
// context. A run under a watched context reports to the watch what the
// signer refused, what algod accepted, confirmed or failed, and which items
// of a multi-item command failed before their submit call, and a command
// that failed after a step it submitted. Every submission
// in a watched run waits for its confirmation, so the watch sees each one
// settle.
package submitwatch

import "context"

// Watch receives a watched run's events. They can arrive from any
// goroutine the run uses.
type Watch interface {
	// Accepted is algod accepting the submission of txIDs, the group's
	// transactions in order.
	Accepted(txIDs []string)
	// Confirmed is the confirmation of the submission of txIDs.
	Confirmed(txIDs []string)
	// Failed is a submission that failed at or after its submit call, a
	// *signing.SubmissionError.
	Failed(err error)
	// Refused is the signer refusing a sign request, a
	// *signerclient.HTTPStatusError.
	Refused(err error)
	// Unsubmitted is an item of a multi-item command that failed before
	// its submit call.
	Unsubmitted()
	// Unfinished is a command that failed after a step of its own was
	// submitted: a plugin whose later step or continuation failed.
	Unfinished()
}

type watchKey struct{}

// With returns ctx watched by w.
func With(ctx context.Context, w Watch) context.Context {
	return context.WithValue(ctx, watchKey{}, w)
}

// From returns the watch of ctx, or nil.
func From(ctx context.Context) Watch {
	if ctx == nil {
		return nil
	}
	w, _ := ctx.Value(watchKey{}).(Watch)
	return w
}

// Wait resolves a request's wait for confirmation: under a watch it is
// always true.
func Wait(ctx context.Context, requested bool) bool {
	return requested || From(ctx) != nil
}
