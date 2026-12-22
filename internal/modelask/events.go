// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

// Event is what an ask tells its host's Observe as it goes: RoundStarted,
// Charged, Said, CutOff, CallStarted or CallFinished.
type Event interface{ event() }

// RoundStarted is a model turn asked for: the model is thinking.
type RoundStarted struct {
	Round int
}

// Charged is what the model turn of Round cost.
type Charged struct {
	Round  int
	Charge Charge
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

// CallStarted is a validated call about to run, or one about to be
// answered with an error, running nothing: Unknown, for a tool the ask
// does not offer, Refused, why its tool's schema refuses its arguments, or
// OverBudget, past the calls the ask has left.
type CallStarted struct {
	ID, Name   string
	Args       map[string]any
	Unknown    bool
	Refused    error
	OverBudget bool
}

// CallFinished is a call's result as the tool returned it, and the error
// with which its outcome ends the ask, if it does.
type CallFinished struct {
	ID, Name string
	Result   string
	Stop     error
}

func (RoundStarted) event() {}
func (Charged) event()      {}
func (Said) event()         {}
func (CutOff) event()       {}
func (CallStarted) event()  {}
func (CallFinished) event() {}
