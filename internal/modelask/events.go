// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

// Event is what an ask tells its host's Observe as it goes: RoundStarted,
// Said, CutOff, TooManyCalls, CallStarted or CallFinished.
type Event interface{ event() }

// RoundStarted is a model turn asked for: the model is thinking.
type RoundStarted struct {
	Round int
}

// Said is the model's text: its answer, or what it said beside its calls.
type Said struct {
	Text   string
	Answer bool
}

// CutOff is a reply of Round's that stopped at the provider's output limit:
// it is not kept and none of its Calls runs, and the host tells the model
// to write less in one reply.
type CutOff struct {
	Round int
	Calls int
}

// TooManyCalls is a reply of Round's that asked for Calls tool calls when
// the ask had Left: it is not kept and none of its calls runs, and the
// host tells the model to make fewer.
type TooManyCalls struct {
	Round, Calls, Left int
}

// CallStarted is a validated call about to run, or one about to be
// answered with an error, running nothing: Unknown, for a tool the ask
// does not offer, or Refused, why its tool's schema refuses its arguments.
type CallStarted struct {
	ID, Name string
	Args     map[string]any
	Unknown  bool
	Refused  error
}

// CallFinished is a call's result as the tool returned it, and the error
// with which its outcome ends the ask, if it does.
type CallFinished struct {
	ID, Name string
	Result   string
	Stop     error
}

func (RoundStarted) event() {}
func (Said) event()         {}
func (CutOff) event()       {}
func (TooManyCalls) event() {}
func (CallStarted) event()  {}
func (CallFinished) event() {}
