// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Command zerosignal is apshell's ZeroSignal model provider: it answers an
// ask's model turns with private inference paid from a dedicated Algorand
// mainnet payer. See temp/zerosignal-design-v3.md and docs/ARCH_PLUGINS.md.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// maxRequestBytes bounds one request line. The host sends at most 512 KiB
// of complete params (jsonrpc.MaxCompleteBytes); the rest is the envelope.
const maxRequestBytes = 1 << 20

func main() {
	srv := &server{stateDir: os.Getenv(stateDirEnv)}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "zerosignal: %v\n", err)
		os.Exit(1)
	}
}

type server struct {
	stateDir string
	// state is nil until initialize opens it. The host stops a plugin whose
	// initialize fails.
	state *pluginState
}

// serve answers requests, one per line, until shutdown or the end of input.
func (s *server) serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRequestBytes)
	writer := bufio.NewWriter(out)
	for scanner.Scan() {
		resp, done := s.handleLine(scanner.Bytes())
		if resp != nil {
			if err := writeResponse(writer, resp); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
	}
	return scanner.Err()
}

func writeResponse(writer *bufio.Writer, resp *response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if _, err := writer.Write(append(data, '\n')); err != nil {
		return err
	}
	return writer.Flush()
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
		return s.state.settings.status(), nil
	case methodComplete:
		var params completeParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		return s.complete(params), nil
	case methodCancelComplete:
		var params cancelCompleteParams
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		// complete answers before the host can ask to cancel it.
		return cancelCompleteResult{Status: cancelAlreadyFinished}, nil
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

// complete refuses every model turn until the plugin can pay for one.
func (s *server) complete(params completeParams) completeResult {
	if s.state == nil {
		return completeResult{Failure: &providerFailure{Kind: failureUnavailable, Message: errNotInitialized.Error()}}
	}
	if params.SettingsRevision != s.state.settings.status().SettingsRevision {
		return completeResult{Failure: &providerFailure{
			Kind:    failureRefused,
			Code:    "settings_changed",
			Message: "the ZeroSignal settings changed after this ask was allowed",
		}}
	}
	return completeResult{Failure: &providerFailure{
		Kind:    failureUnavailable,
		Message: "this build of the ZeroSignal plugin cannot run model turns yet",
	}}
}
