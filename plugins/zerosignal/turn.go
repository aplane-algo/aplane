// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strconv"
	"strings"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// maxOutputTokens bounds each turn's answer, and with it the ceiling a node
// signs.
const maxOutputTokens = 2048

// chatBody is the request sent to ZeroSignal: the selected model and the
// host's messages and tools, re-encoded from the typed fields so nothing
// else the host sent is forwarded, streamed, not stored, and bounded.
func chatBody(model string, req chatRequest) ([]byte, error) {
	return json.Marshal(struct {
		Model     string        `json:"model"`
		Messages  []chatMessage `json:"messages"`
		Tools     []chatTool    `json:"tools,omitempty"`
		Stream    bool          `json:"stream"`
		Store     bool          `json:"store"`
		MaxTokens int           `json:"max_tokens"`
	}{model, req.Messages, req.Tools, true, false, maxOutputTokens})
}

// modelStream is one paid turn: zs.Stream, or a test's script.
type modelStream interface {
	Events() iter.Seq2[zs.Event, error]
	Wait(ctx context.Context) (zs.Settlement, error)
}

// turnOutcome is what a turn's events said.
type turnOutcome struct {
	text      strings.Builder
	calls     []*chatToolCall
	callsByID map[string]*chatToolCall
	usage     *zs.Usage
	ticketID  string
	openFee   uint64
	receipt   *zs.ReceiptVerified
	violation *zs.ReceiptViolated
	settled   *zs.SettleSubmitted
	done      *zs.Done
	// snapshot is the paid ticket's box, read during the turn: the protocol
	// fee rates fixed at its open, and its expiry.
	snapshot      *escrow.TicketRecord
	snapshotTried bool
	err           error
}

func (o *turnOutcome) record(event zs.Event) {
	switch e := event.(type) {
	case zs.TextDelta:
		o.text.WriteString(e.Delta)
	case zs.ToolCallDelta:
		call := o.callsByID[e.CallID]
		if call == nil {
			call = &chatToolCall{ID: e.CallID, Type: "function"}
			o.callsByID[e.CallID] = call
			o.calls = append(o.calls, call)
		}
		if e.Name != "" {
			call.Function.Name = e.Name
		}
		call.Function.Arguments += e.ArgumentsDelta
	case zs.Usage:
		o.usage = &e
	case zs.PaymentCommitted:
		o.ticketID, o.openFee = e.TicketID, e.NetworkFees
	case zs.ReceiptVerified:
		o.receipt = &e
	case zs.ReceiptViolated:
		o.violation = &e
	case zs.SettleSubmitted:
		o.settled = &e
	case zs.Done:
		o.done = &e
	}
}

// answer is the turn's reply, if the turn delivered a whole one under a
// verified receipt for the ticket it paid. The host checks the reply's
// shape.
func (o *turnOutcome) answer() (*chatResponse, *providerFailure) {
	switch {
	case o.violation != nil && o.violation.ProtestTxID != "":
		return nil, &providerFailure{Kind: failureRecoveryRequired, Code: "protested",
			Message: "the node's receipt failed its " + o.violation.Violation + " check and the ticket was protested, which freezes it for arbitration"}
	case o.violation != nil:
		return nil, &providerFailure{Kind: failureUnverified, Code: "receipt_" + o.violation.Violation,
			Message: "the node's receipt failed its " + o.violation.Violation + " check, so its answer is not used"}
	case o.receipt == nil:
		return nil, &providerFailure{Kind: failureUnverified, Code: "no_receipt", Message: "the node sent no verified receipt"}
	case o.receipt.Ticket.TicketID != o.ticketID:
		return nil, &providerFailure{Kind: failureUnverified, Code: "other_ticket", Message: "the receipt is for another ticket than the one paid"}
	case o.done == nil:
		return nil, &providerFailure{Kind: failureFailed, Code: "unfinished", Message: "the node did not finish its answer"}
	}
	msg := chatMessage{Role: "assistant"}
	if o.text.Len() > 0 {
		text := o.text.String()
		msg.Content = &text
	}
	for _, call := range o.calls {
		msg.ToolCalls = append(msg.ToolCalls, *call)
	}
	resp := &chatResponse{Choices: []chatChoice{{FinishReason: o.done.FinishReason, Message: msg}}}
	if o.usage != nil {
		resp.Usage = &chatUsage{PromptTokens: int(o.usage.InputTokens), CompletionTokens: int(o.usage.OutputTokens)}
	}
	return resp, nil
}

// streamFailure is the failure of a turn whose events ended in an error.
func streamFailure(err error, cancelled bool) *providerFailure {
	var zerr *zs.Error
	if !errors.As(err, &zerr) {
		return &providerFailure{Kind: failureFailed, Message: err.Error()}
	}
	failure := &providerFailure{Kind: failureFailed, Code: string(zerr.Kind), Message: zerr.Error()}
	switch zerr.Kind {
	case zs.KindFunds:
		failure.Kind = failureUnfunded
	case zs.KindSpendCap:
		failure.Kind = failureRefused
	case zs.KindNoRoute, zs.KindBusy, zs.KindUnreachable, zs.KindPriceRejected:
		failure.Kind = failureUnavailable
	case zs.KindInterrupted:
		if cancelled {
			failure.Kind = failureCancelled
		}
	}
	return failure
}

// billing is what the turn cost as far as is known: the ceilings it
// reserved, the receipt's charge, and the payer's network fees for the open
// and the settle. The caller adds the settlement state, and the whole debit
// once the settle is seen to land.
func (o *turnOutcome) billing(reserved, settleFees uint64) *providerBilling {
	if reserved == 0 && o.receipt == nil {
		return nil
	}
	b := &providerBilling{Asset: payerAsset, Decimals: payerDecimals}
	if reserved > 0 {
		b.Reserved = strconv.FormatUint(reserved, 10)
	}
	if o.receipt != nil {
		b.OperatorCharge = strconv.FormatUint(o.receipt.Receipt.AmountCharged, 10)
		b.Receipt = receiptVerified
	}
	if fees := saturatingAdd(o.openFee, settleFees); fees > 0 {
		b.NetworkFee = &providerAmount{Asset: "ALGO", Decimals: 6, Amount: strconv.FormatUint(fees, 10)}
	}
	return b
}
