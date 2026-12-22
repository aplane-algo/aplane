// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package jsonrpc implements JSON-RPC client for plugin communication
package jsonrpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// ErrConnectionClosed indicates the plugin connection closed before a response arrived.
var ErrConnectionClosed = errors.New("plugin connection closed")

// ErrWriteStalled reports a frame whose write had begun but not finished
// frameWait after the call sending it ended: the plugin is not reading its
// input fast enough, or at all. Part of the frame may be in that input, so the
// client fails, and every later call returns this error.
var ErrWriteStalled = errors.New("plugin did not read its input")

// errWriterBusy is Shutdown's answer when another frame is still being written.
var errWriterBusy = errors.New("another frame is still being written")

// ErrRequestTimeout is a call that ran past its timeout without an answer.
var ErrRequestTimeout = errors.New("request timeout")

// frameWait is how long a frame's write may take to a plugin that is reading
// its input: long enough for one that is reading, too short to hold up a call
// or a stop behind one that is not. Shutdown waits this long for another
// frame's write to finish, and a write under way when its call ends gets this
// long to finish before the client is failed.
const frameWait = 100 * time.Millisecond

// maxQueuedReplies bounds the replies waiting to be written to a plugin. A
// plugin that sends requests faster than it reads the replies loses the excess:
// refusing them would take a reply, and it is the replies that are stuck.
const maxQueuedReplies = 16

// Client handles JSON-RPC communication with a plugin
type Client struct {
	writer  io.Writer
	scanner *bufio.Scanner

	// Request tracking
	requestID uint64
	pending   map[uint64]chan *Response
	mu        sync.Mutex

	// writeSlot holds one token while a frame is being written. A channel
	// rather than a mutex, so waiting for it can end with the call.
	writeSlot chan struct{}
	// done closes when the client fails (terminalErr is set).
	done chan struct{}
	// readDone closes when readLoop returns.
	readDone chan struct{}
	// replies holds the replies to the plugin's requests for writeReplies.
	replies chan *Response

	// terminalErr is the client's first failure, which every later call
	// returns.
	terminalErr error
}

// NewClient creates a new JSON-RPC client
func NewClient(reader io.Reader, writer io.Writer) *Client {
	scanner := bufio.NewScanner(reader)
	// Increase buffer size to handle large transaction payloads (up to 1MB)
	// Default is 64KB which may be insufficient for large transaction groups
	const maxScanTokenSize = 1024 * 1024 // 1MB
	buf := make([]byte, maxScanTokenSize)
	scanner.Buffer(buf, maxScanTokenSize)

	return &Client{
		writer:    writer,
		scanner:   scanner,
		pending:   make(map[uint64]chan *Response),
		writeSlot: make(chan struct{}, 1),
		done:      make(chan struct{}),
		readDone:  make(chan struct{}),
		replies:   make(chan *Response, maxQueuedReplies),
	}
}

// CallContext makes a JSON-RPC call that also ends when ctx does, returning
// ctx's error wrapped. The peer is then still working on the request, and a
// late answer is dropped. timeout and ctx bound the whole call, sending the
// request included, except that a write under way gets frameWait more to
// finish; a request cut off mid-write fails the client (see ErrWriteStalled).
func (c *Client) CallContext(ctx context.Context, method string, params interface{}, result interface{}, timeout time.Duration) error {
	return c.call(ctx, method, params, result, timeout, 0)
}

// Shutdown sends the shutdown request and waits up to timeout for the answer.
// It sends nothing if another frame is still being written after frameWait:
// the plugin has not read that one, so it would not read this one in time
// either, and its input is about to be closed.
func (c *Client) Shutdown(timeout time.Duration) error {
	return c.call(context.Background(), MethodShutdown, ShutdownParams{}, nil, timeout, frameWait)
}

// CallCancelling is CallContext for a call the plugin can be asked to
// stop. When ctx ends or timeout passes first, it runs cancel, given why,
// on the same connection, and returns cancel's error. The plugin's answers
// are read in the order it wrote them, so an answer to the call that it
// wrote before it answered the cancel has arrived by the time cancel
// returns: that answer is still parsed into result, and answered reports
// it. A later one is dropped.
func (c *Client) CallCancelling(ctx context.Context, method string, params, result interface{}, timeout time.Duration, cancel func(cause error) error) (answered bool, err error) {
	call, err := c.send(ctx, method, params, timeout, 0)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return false, cancel(ctx.Err())
	case errors.Is(err, ErrRequestTimeout):
		return false, cancel(err)
	default:
		return false, err
	}
	defer call.close()
	select {
	case resp, ok := <-call.replies:
		err := c.parseReply(resp, ok, result)
		return err == nil, err
	case <-call.ctx.Done():
	}
	cause := ctx.Err()
	if cause == nil {
		cause = context.Cause(call.ctx)
	}
	cancelErr := cancel(cause)
	select {
	case resp, ok := <-call.replies:
		return c.parseReply(resp, ok, result) == nil, cancelErr
	default:
		return false, cancelErr
	}
}

// call makes one call. maxWriterWait, when positive, bounds the wait for
// another frame's write to finish; zero waits for as long as the call lasts.
func (c *Client) call(ctx context.Context, method string, params interface{}, result interface{}, timeout, maxWriterWait time.Duration) error {
	call, err := c.send(ctx, method, params, timeout, maxWriterWait)
	if err != nil {
		return err
	}
	defer call.close()
	select {
	case resp, ok := <-call.replies:
		return c.parseReply(resp, ok, result)
	case <-call.ctx.Done():
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("request abandoned: %w", err)
		}
		return context.Cause(call.ctx)
	}
}

// pendingCall is a request sent and not yet answered.
type pendingCall struct {
	// replies gets the answer, and is closed if the client fails first.
	replies chan *Response
	// ctx ends with the call's ctx or its timeout.
	ctx   context.Context
	close func()
}

// send registers and writes one request, bounded by ctx and timeout.
func (c *Client) send(ctx context.Context, method string, params interface{}, timeout, maxWriterWait time.Duration) (*pendingCall, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("request not sent: %w", err)
	}
	id := atomic.AddUint64(&c.requestID, 1)
	request := NewRequest(method, params, id)
	replies := make(chan *Response, 1)

	c.mu.Lock()
	if c.terminalErr != nil {
		err := c.terminalErr
		c.mu.Unlock()
		return nil, err
	}
	c.pending[id] = replies
	c.mu.Unlock()

	callCtx, cancel := context.WithTimeoutCause(ctx, timeout, fmt.Errorf("%w after %v", ErrRequestTimeout, timeout))
	call := &pendingCall{replies: replies, ctx: callCtx, close: func() {
		cancel()
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}}
	if err := c.writeFrame(callCtx, request, maxWriterWait); err != nil {
		call.close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("request abandoned: %w", ctx.Err())
		}
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	return call, nil
}

// parseReply is the answer resp, as a call returns it: ok is false when
// the client failed before one came.
func (c *Client) parseReply(resp *Response, ok bool, result interface{}) error {
	if !ok {
		// The client failed; report its first failure, as later calls do.
		if err := c.terminalError(); err != nil {
			return err
		}
		return ErrConnectionClosed
	}
	if resp.Error != nil {
		return resp.Error
	}
	if result != nil {
		return resp.ParseResult(result)
	}
	return nil
}

// Start begins reading from the plugin and answering its requests.
func (c *Client) Start() {
	go c.readLoop()
	go c.writeReplies()
}

// ReadDone closes once the client has stopped reading the plugin's output. done
// doesn't say that: the client also fails while it is still reading, on a
// stalled write.
func (c *Client) ReadDone() <-chan struct{} {
	return c.readDone
}

// readLoop continuously reads responses from the plugin
func (c *Client) readLoop() {
	defer close(c.readDone)
	for c.scanner.Scan() {
		line := c.scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var frame rpcFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			continue
		}

		if frame.Method != "" {
			c.handleInboundRequest(frame)
			continue
		}
		// A response carries a result member (possibly null) or an error.
		if len(frame.Result) == 0 && frame.Error == nil {
			continue
		}
		response := Response{
			Jsonrpc: frame.Jsonrpc,
			Result:  frame.Result,
			Error:   frame.Error,
			ID:      frame.ID,
		}
		id, err := normalizeResponseID(response.ID)
		if err != nil {
			continue
		}

		c.deliverResponse(id, &response)
	}

	if err := c.scanner.Err(); err != nil {
		c.failPending(fmt.Errorf("scanner error: %w", err))
		return
	}

	c.failPending(ErrConnectionClosed)
}

// rpcFrame is one inbound line. Result is a non-pointer RawMessage so that a
// "result": null member decodes to the bytes "null" rather than to nothing.
type rpcFrame struct {
	Jsonrpc string          `json:"jsonrpc"`
	Method  string          `json:"method,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
	ID      interface{}     `json:"id,omitempty"`
}

// handleInboundRequest answers a plugin-initiated request. apshell serves no
// plugin-to-host methods, so a well-formed request is answered
// method-not-found.
func (c *Client) handleInboundRequest(frame rpcFrame) {
	switch {
	case frame.Jsonrpc != Version:
		c.respondToInbound(frame.ID, &Error{Code: InvalidRequest, Message: "invalid JSON-RPC version"})
	case !validIDType(frame.ID):
		c.respondToInbound(frame.ID, &Error{Code: InvalidRequest, Message: fmt.Sprintf("invalid request id type %T", frame.ID)})
	default:
		c.respondToInbound(frame.ID, &Error{Code: MethodNotFound, Message: fmt.Sprintf("method not found: %s", frame.Method)})
	}
}

// respondToInbound queues rpcErr as the reply to request id, or drops it when
// the queue is full. A notification, with no id, gets no reply.
func (c *Client) respondToInbound(id interface{}, rpcErr *Error) {
	if id == nil {
		return
	}
	select {
	case c.replies <- &Response{Jsonrpc: Version, Error: rpcErr, ID: id}:
	default:
	}
}

// writeReplies writes the queued replies, off the read goroutine: a reply the
// plugin does not read must not stop its answers to apshell's calls being read.
// No call bounds a reply, so it waits for as long as the client lasts. A plugin
// that stops reading also stops answering the call in progress, and that call's
// end tears the plugin down. A reply that can't be written is dropped: the
// client has failed, or its input is gone and the next call will fail it.
func (c *Client) writeReplies() {
	for {
		select {
		case reply := <-c.replies:
			_ = c.writeFrame(context.Background(), reply, 0)
		case <-c.done:
			return
		}
	}
}

// writeFrame writes v as one line. It gives up when ctx ends or the client
// fails. A frame it gives up on while waiting for another to finish is not
// sent. One still being written when ctx ends gets frameWait to finish, and
// one that has not by then fails the client with ErrWriteStalled, since the
// plugin's input may now hold part of it. The abandoned Write
// itself returns once the writer is closed, as the manager does when it stops
// the plugin. A positive maxWriterWait bounds the wait for another frame's
// write; a frame still waiting after it is not sent. A frame whose ctx has
// already ended is not sent either.
func (c *Client) writeFrame(ctx context.Context, v interface{}, maxWriterWait time.Duration) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON-RPC frame: %w", err)
	}
	data = append(data, '\n')

	var writerBusy <-chan time.Time // nil, so never ready, unless bounded
	if maxWriterWait > 0 {
		timer := time.NewTimer(maxWriterWait)
		defer timer.Stop()
		writerBusy = timer.C
	}
	select {
	case c.writeSlot <- struct{}{}:
	case <-c.done:
		return c.terminalError()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-writerBusy:
		return errWriterBusy
	}
	// The writer and an ending ctx can be ready together, and select picks
	// either: send nothing once ctx has ended.
	if ctx.Err() != nil {
		<-c.writeSlot
		return context.Cause(ctx)
	}

	written := make(chan error, 1)
	go func() {
		err := c.writeHeld(data)
		// Free the writer before reporting, so a frame sent right after
		// this one returns never finds it held.
		<-c.writeSlot
		written <- err
	}()
	select {
	case err := <-written:
		return err
	case <-c.done:
		return c.terminalError()
	case <-ctx.Done():
		// The plugin may have taken the frame whole before its writer
		// reports, and ctx can end in between: only a write that is still
		// unfinished after frameWait was cut off.
		grace := time.NewTimer(frameWait)
		defer grace.Stop()
		select {
		case err := <-written:
			return err
		case <-c.done:
			return c.terminalError()
		case <-grace.C:
			return c.failWrite(ctx)
		}
	}
}

// writeHeld writes data; the caller holds writeSlot. A failed client writes
// nothing more: a frame abandoned before it may have been cut short.
func (c *Client) writeHeld(data []byte) error {
	if err := c.terminalError(); err != nil {
		return err
	}
	n, err := c.writer.Write(data)
	if err != nil {
		return fmt.Errorf("failed to write JSON-RPC frame: %w", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

// failWrite fails the client for a frame cut off mid-write when ctx ended.
func (c *Client) failWrite(ctx context.Context) error {
	err := fmt.Errorf("%w: %w", ErrWriteStalled, context.Cause(ctx))
	c.failPending(err)
	return err
}

func normalizeResponseID(id interface{}) (uint64, error) {
	switch v := id.(type) {
	case float64:
		if v < 0 || math.Trunc(v) != v || v > math.MaxUint64 {
			return 0, fmt.Errorf("non-integral numeric id %v", v)
		}
		return uint64(v), nil
	default:
		return 0, fmt.Errorf("unsupported id type %T", id)
	}
}

func (c *Client) deliverResponse(id uint64, response *Response) {
	c.mu.Lock()
	defer c.mu.Unlock()

	respChan, ok := c.pending[id]
	if !ok {
		return
	}
	delete(c.pending, id)
	respChan <- response
}

// failPending fails the client. The first failure is the one later calls
// report.
func (c *Client) failPending(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.terminalErr == nil {
		c.terminalErr = err
		close(c.done)
	}
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
}

func (c *Client) terminalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminalErr
}

// Close closes the client (doesn't close underlying reader/writer)
func (c *Client) Close() {
	c.failPending(ErrConnectionClosed)
}
