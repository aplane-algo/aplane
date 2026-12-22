// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// maxOutputTokens bounds each turn's answer, and with it the ceiling a node
// signs.
const maxOutputTokens = 8192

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
	frames    frameCheck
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
	case zs.Frame:
		if e.Sealed {
			o.frames.frame(e.Data)
		}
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
// receiptFailure is why the turn has no verified receipt for the ticket it
// paid, or nil.
func (o *turnOutcome) receiptFailure() *providerFailure {
	switch {
	case o.violation != nil && o.violation.ProtestTxID != "":
		return &providerFailure{Kind: failureRecoveryRequired, Code: "protested",
			Message: "the node's receipt failed its " + o.violation.Violation + " check and the ticket was protested, which freezes it for arbitration"}
	case o.violation != nil:
		return &providerFailure{Kind: failureUnverified, Code: "receipt_" + o.violation.Violation,
			Message: "the node's receipt failed its " + o.violation.Violation + " check, so its answer is not used"}
	case o.receipt == nil:
		return &providerFailure{Kind: failureUnverified, Code: "no_receipt", Message: "the node sent no verified receipt"}
	case o.receipt.Ticket.TicketID != o.ticketID:
		return &providerFailure{Kind: failureUnverified, Code: "other_ticket", Message: "the receipt is for another ticket than the one paid"}
	}
	return nil
}

// answer is the reply of a turn whose receipt verified, or why its content
// cannot be used: the turn is paid for either way.
func (o *turnOutcome) answer() (*chatResponse, *providerFailure) {
	if o.done == nil {
		return nil, &providerFailure{Kind: failureFailed, Code: "unfinished", Message: "the node did not finish its answer"}
	}
	if failure := o.frames.outcome(o.calls); failure != nil {
		return nil, failure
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
		// The SDK holds the list of node releases it trusts, so one older
		// than the nodes' release finds none attested.
		if zerr.Code == "no_tee_capacity" {
			failure.Message += "; if this lasts, the nodes may run a release newer than this plugin knows: update APlane"
		}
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

// maxRefusalQuote bounds the part of a model's refusal a failure quotes.
const maxRefusalQuote = 200

// frameCheck reads a turn's sealed frames, each before the events the SDK
// decodes from it. The decoder drops what its events cannot carry: choices
// past the first, a tool call's index and a refusal. So a stream could give
// one call ID two functions, or a call two IDs, or refuse beside its calls,
// and still decode to a reply that looks valid. The first violation fails
// the turn; the stream is still read to its end, for its billing.
type frameCheck struct {
	// calls are the tool calls by index, and ids their indices by ID.
	calls   map[int]frameCall
	ids     map[string]int
	refusal strings.Builder
	err     error
}

type frameCall struct{ id, name string }

// framePart is what frameCheck reads of a chunk's delta or a whole reply's
// message.
type framePart struct {
	Refusal   string `json:"refusal"`
	ToolCalls []struct {
		Index    *int   `json:"index"`
		ID       string `json:"id"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tool_calls"`
}

func (c *frameCheck) frame(data []byte) {
	if c.err == nil && len(strings.TrimSpace(string(data))) > 0 {
		c.err = c.check(data)
	}
}

// check reads one sealed frame: a chunk of a streamed reply, whose choice
// has a delta, or a whole reply, whose choice has a message. A frame with
// no choice, such as one carrying usage alone, passes.
func (c *frameCheck) check(data []byte) error {
	var top struct {
		Choices []struct {
			Index   *int       `json:"index"`
			Delta   *framePart `json:"delta"`
			Message *framePart `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return fmt.Errorf("a frame that does not read as a chat reply: %w", err)
	}
	if len(top.Choices) > 1 {
		return fmt.Errorf("a frame with %d choices", len(top.Choices))
	}
	for _, choice := range top.Choices {
		if choice.Index != nil && *choice.Index != 0 {
			return fmt.Errorf("a choice at index %d", *choice.Index)
		}
		if err := c.part(choice.Delta, true); err != nil {
			return err
		}
		if err := c.part(choice.Message, false); err != nil {
			return err
		}
	}
	return nil
}

// part reads a delta, whose calls name their index and carry their ID and
// function on their first chunk, or a whole message, whose calls are
// indexed by position and carry both.
func (c *frameCheck) part(p *framePart, streamed bool) error {
	if p == nil {
		return nil
	}
	c.refusal.WriteString(p.Refusal)
	for position, call := range p.ToolCalls {
		index := position
		if streamed {
			if call.Index == nil {
				return errors.New("a streamed tool call without an index")
			}
			index = *call.Index
		}
		if err := c.call(index, call.ID, call.Function.Name); err != nil {
			return err
		}
	}
	return nil
}

func (c *frameCheck) call(index int, id, name string) error {
	if c.calls == nil {
		c.calls, c.ids = map[int]frameCall{}, map[string]int{}
	}
	prev, seen := c.calls[index]
	switch {
	case !seen && id == "":
		return fmt.Errorf("tool call %d continued before it began", index)
	case seen && id != "" && id != prev.id:
		return fmt.Errorf("tool call %d changed its ID from %q to %q", index, prev.id, id)
	case seen && name != "" && prev.name != "" && name != prev.name:
		return fmt.Errorf("tool call %q changed its function from %q to %q", prev.id, prev.name, name)
	}
	if id != "" {
		if other, ok := c.ids[id]; ok && other != index {
			return fmt.Errorf("tool calls %d and %d share the ID %q", other, index, id)
		}
		prev.id, c.ids[id] = id, index
	}
	if name != "" {
		prev.name = name
	}
	c.calls[index] = prev
	return nil
}

// outcome is the turn's failure from its frames, if any: a violation, a
// call with no function, decoded calls other than the frames', a refusal
// beside calls, which makes the whole batch invalid, or a refusal alone,
// which is the model's answer that it will not help.
func (c *frameCheck) outcome(decoded []*chatToolCall) *providerFailure {
	invalid := func(err error) *providerFailure {
		return &providerFailure{Kind: failureFailed, Code: "invalid_reply", Message: "the model's reply is invalid: " + err.Error()}
	}
	if c.err != nil {
		return invalid(c.err)
	}
	for index, call := range c.calls {
		if call.name == "" {
			return invalid(fmt.Errorf("tool call %d names no function", index))
		}
	}
	if len(decoded) != len(c.calls) {
		return invalid(fmt.Errorf("its frames carry %d tool calls and decode to %d", len(c.calls), len(decoded)))
	}
	for _, call := range decoded {
		index, ok := c.ids[call.ID]
		if !ok || c.calls[index].name != call.Function.Name {
			return invalid(fmt.Errorf("tool call %q decodes other than its frames", call.ID))
		}
	}
	refusal := strings.TrimSpace(c.refusal.String())
	switch {
	case refusal != "" && len(c.calls) > 0:
		return invalid(errors.New("it refused and called tools in the same turn"))
	case refusal != "":
		return &providerFailure{Kind: failureRefused, Code: "model_refusal", Message: "the model refused: " + quoteRefusal(refusal)}
	}
	return nil
}

// quoteRefusal quotes the start of a refusal, escaped.
func quoteRefusal(refusal string) string {
	if utf8.RuneCountInString(refusal) <= maxRefusalQuote {
		return strconv.QuoteToGraphic(refusal)
	}
	runes := []rune(refusal)
	return strconv.QuoteToGraphic(string(runes[:maxRefusalQuote])) + "…"
}
