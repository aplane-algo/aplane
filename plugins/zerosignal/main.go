// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Command zerosignal is apshell's ZeroSignal model provider: it answers an
// ask's model turns with private inference paid from a dedicated Algorand
// mainnet payer. See temp/zerosignal-design-v3.md and docs/ARCH_PLUGINS.md.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// maxRequestBytes bounds one request line. The host sends at most 512 KiB
// of complete params (jsonrpc.MaxCompleteBytes); the rest is the envelope.
const maxRequestBytes = 1 << 20

const (
	// cancelWait bounds cancelComplete's wait for the turn to stop, inside
	// the host's 20-second grace.
	cancelWait = 15 * time.Second
	// The host stops a plugin five seconds after its shutdown answer, so
	// shutdown waits a second for a running turn and three for the SDK's
	// escrow work. A settle left unsubmitted is in the SDK's journal, and
	// its reconciler sends it at the next start.
	shutdownTurnWait = time.Second
	shutdownWait     = 3 * time.Second
)

func main() {
	srv := &server{stateDir: os.Getenv(stateDirEnv), openProvider: openProvider, openChain: openChain}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "zerosignal: %v\n", err)
		os.Exit(1)
	}
}

type server struct {
	stateDir     string
	openProvider func(context.Context, *pluginState) (*provider, error)
	// openChain reaches mainnet for the payer's state.
	openChain func(ctx context.Context, payer string) (payerChain, error)
	// state is nil until initialize opens it. The host stops a plugin whose
	// initialize fails.
	state *pluginState

	// writeMu serializes responses: a turn answers from its own goroutine.
	writeMu  sync.Mutex
	writer   *bufio.Writer
	writeErr error

	// mu guards the running turn and the provider, which the first turn
	// opens.
	mu       sync.Mutex
	running  *runningTurn
	provider *provider
	// rounds is each ask's next round, for the asks this process has run.
	// An ask's rounds start at 1 and rise by one: a repeated round would
	// open a second ticket for the same turn, and an ask cut off by a
	// restart is never resumed.
	rounds map[string]int
	// slotsChecked is the ledger compared with the chain, once a process,
	// before its first paid admission.
	slotsChecked bool
	// balance is the payer's balance as providerStatus last read it, on the
	// serving goroutine; balanceStale says a paid turn ended since, so the
	// next status reads it again.
	balance      readBalance
	balanceStale atomic.Bool
	// turns counts turn goroutines until each has written its answer.
	turns sync.WaitGroup
	// ops are the settings changes waiting for their confirmation, read and
	// written only by execute, on the serving goroutine.
	ops map[string]pendingChange
	// funds are the funding operations handed to the host, by ID.
	funds map[string]*fundOperation
	// transfers are the payer transfers waiting for their confirmation.
	transfers map[string]*transferOperation
}

// runningTurn is a complete call in progress.
type runningTurn struct {
	askID  string
	round  int
	cancel context.CancelFunc
	done   chan struct{}
}

// serve answers requests, one per line, until shutdown or the end of input.
// A complete call runs on its own goroutine, so cancelComplete can reach
// it.
func (s *server) serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRequestBytes)
	s.writer = bufio.NewWriter(out)
	defer s.stop()
	for scanner.Scan() {
		resp, done := s.handleLine(scanner.Bytes())
		if resp != nil {
			if err := s.write(resp); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
	}
	return scanner.Err()
}

func (s *server) write(resp *response) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeErr != nil {
		return s.writeErr
	}
	data, err := json.Marshal(resp)
	if err == nil {
		_, err = s.writer.Write(append(data, '\n'))
	}
	if err == nil {
		err = s.writer.Flush()
	}
	s.writeErr = err
	return err
}

// stop ends the running turn and waits, bounded, for its answer and the
// SDK's escrow work.
func (s *server) stop() {
	s.cancelRunning(nil, 0)
	answered := make(chan struct{})
	go func() {
		s.turns.Wait()
		close(answered)
	}()
	select {
	case <-answered:
	case <-time.After(shutdownTurnWait):
	}
	s.mu.Lock()
	p := s.provider
	s.mu.Unlock()
	if p != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownWait)
		defer cancel()
		p.close(ctx)
	}
}

// handleLine answers one request line. done is true after shutdown.
func (s *server) handleLine(line []byte) (resp *response, done bool) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return errorResponse(nil, errCodeParse, "parse error"), false
	}
	if req.JSONRPC != jsonrpcVersion || req.Method == "" {
		return errorResponse(req.ID, errCodeInvalidRequest, "invalid request"), false
	}
	if req.Method == methodComplete && len(req.ID) != 0 {
		var params completeParams
		if err := decodeParams(req.Params, &params); err != nil {
			return &response{JSONRPC: jsonrpcVersion, ID: req.ID, Error: err}, false
		}
		if result, ok := s.startComplete(req.ID, params); !ok {
			return &response{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result}, false
		}
		return nil, false
	}
	result, rpcErr := s.dispatch(req)
	if len(req.ID) == 0 {
		// A notification gets no response.
		return nil, req.Method == methodShutdown
	}
	if rpcErr != nil {
		return &response{JSONRPC: jsonrpcVersion, ID: req.ID, Error: rpcErr}, false
	}
	return &response{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result}, req.Method == methodShutdown
}

func (s *server) dispatch(req request) (any, *rpcError) {
	switch req.Method {
	case methodInitialize:
		var params initializeParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		return s.initialize(), nil
	case methodExecute:
		var params executeParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		return s.execute(params), nil
	case methodProviderStatus:
		if s.state == nil {
			return nil, &rpcError{Code: errCodeInvalidRequest, Message: errNotInitialized.Error()}
		}
		return s.providerStatus(), nil
	case methodCancelComplete:
		var params cancelCompleteParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		return cancelCompleteResult{Status: s.cancelRunning(&params, cancelWait)}, nil
	case methodSignTransactions:
		var params signTransactionsParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		result, err := s.signTransactions(params)
		if err != nil {
			return nil, &rpcError{Code: errCodeInvalidRequest, Message: err.Error()}
		}
		return result, nil
	case methodShutdown:
		return shutdownResult{Success: true}, nil
	default:
		return nil, &rpcError{Code: errCodeMethodNotFound, Message: "method not found: " + req.Method}
	}
}

func decodeParams(raw json.RawMessage, v any) *rpcError {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return &rpcError{Code: errCodeInvalidParams, Message: "invalid params: " + err.Error()}
	}
	return nil
}

func errorResponse(id json.RawMessage, code int, message string) *response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &response{JSONRPC: jsonrpcVersion, ID: id, Error: &rpcError{Code: code, Message: message}}
}

// initialize opens the state directory, creating the payer on first use,
// before anything can show its address.
func (s *server) initialize() initializeResult {
	state, err := openState(s.stateDir)
	if err != nil {
		return initializeResult{Success: false, Message: err.Error(), Protocol: pluginProtocol}
	}
	s.state = state
	return initializeResult{Success: true, Protocol: pluginProtocol}
}

var errNotInitialized = errors.New("the ZeroSignal plugin was not initialized")

// startComplete starts a model turn on its own goroutine, which answers
// it. ok is false when the turn is refused at once, with result.
func (s *server) startComplete(id json.RawMessage, params completeParams) (result completeResult, ok bool) {
	if s.state == nil {
		return completeResult{Failure: &providerFailure{Kind: failureUnavailable, Message: errNotInitialized.Error()}}, false
	}
	if params.SettingsRevision != s.state.settings.status().SettingsRevision {
		return completeResult{Failure: &providerFailure{
			Kind:    failureRefused,
			Code:    "settings_changed",
			Message: "the ZeroSignal settings changed after this ask was allowed",
		}}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running != nil {
		return completeResult{Failure: &providerFailure{Kind: failureUnavailable, Code: "busy", Message: "another model turn is still running"}}, false
	}
	next := max(s.rounds[params.AskID], 1)
	if params.Round != next {
		return completeResult{Failure: &providerFailure{Kind: failureRefused, Code: "out_of_order",
			Message: fmt.Sprintf("round %d of this ask is out of order: the next is %d", params.Round, next)}}, false
	}
	if s.rounds == nil {
		s.rounds = make(map[string]int)
	}
	s.rounds[params.AskID] = next + 1
	ctx, cancel := context.WithCancel(context.Background())
	turn := &runningTurn{askID: params.AskID, round: params.Round, cancel: cancel, done: make(chan struct{})}
	s.running = turn
	s.turns.Add(1)
	go func() {
		defer s.turns.Done()
		result := s.runTurn(ctx, params)
		cancel()
		s.answerTurn(id, turn, result)
	}()
	return completeResult{}, true
}

// answerTurn writes a finished turn's answer and ends the turn. The answer
// goes out, and the turn ends, under the lock a cancel and the next round
// take: a cancel finds the turn running until its answer is written, so it
// never answers already_finished ahead of it, and the host's next round
// never finds it still running. A paid turn has the next status read the
// payer's balance again.
func (s *server) answerTurn(id json.RawMessage, turn *runningTurn, result completeResult) {
	if paid(result) {
		s.balanceStale.Store(true)
	}
	s.mu.Lock()
	_ = s.write(&response{JSONRPC: jsonrpcVersion, ID: id, Result: result})
	s.running = nil
	s.mu.Unlock()
	close(turn.done)
}

// runTurn checks admission, opens the provider on the first turn, then
// runs the turn.
func (s *server) runTurn(ctx context.Context, params completeParams) completeResult {
	if failure := s.checkAdmission(ctx); failure != nil {
		return completeResult{Failure: failure}
	}
	p, err := s.openedProvider(ctx)
	if err != nil {
		return completeResult{Failure: &providerFailure{Kind: failureUnavailable, Code: "no_client", Message: err.Error()}}
	}
	return p.turn(ctx, params)
}

// openedProvider is the provider, opened by the first caller that needs
// it: the running turn, or a command while no turn runs.
func (s *server) openedProvider(ctx context.Context) (*provider, error) {
	s.mu.Lock()
	p := s.provider
	s.mu.Unlock()
	if p != nil {
		return p, nil
	}
	p, err := s.openProvider(ctx, s.state)
	if err != nil {
		return nil, fmt.Errorf("could not reach ZeroSignal: %w", err)
	}
	s.mu.Lock()
	s.provider = p
	s.mu.Unlock()
	return p, nil
}

// cancelRunning cancels the running turn, the one params names or, for
// nil, any, and waits a while for it to stop. Once cancelled, the spend
// guard admits no reservation or open for it, and every ticket it reserved
// is already in the ledger, so the wait only lets it answer.
func (s *server) cancelRunning(params *cancelCompleteParams, wait time.Duration) string {
	s.mu.Lock()
	turn := s.running
	s.mu.Unlock()
	if turn == nil || params != nil && (turn.askID != params.AskID || turn.round != params.Round) {
		return cancelAlreadyFinished
	}
	turn.cancel()
	select {
	case <-turn.done:
	case <-time.After(wait):
	}
	return cancelCancelled
}
