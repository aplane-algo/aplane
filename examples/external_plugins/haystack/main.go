// Command haystack is an apshell plugin that swaps mainnet assets through
// Haystack Router's HTTP API (https://txnlab.gitbook.io/haystack-dev).
//
// Haystack returns an atomic group whose router app calls are already signed
// by a single-use account. The plugin checks that group against the request,
// returns it under the presign-plan group mode, and re-signs the router's
// slots once apsigner has fixed the final group. apsigner signs the swapper's
// slots under its own policy and approval; apshell submits.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
)

const pluginProtocol = "aplane-plugin/2"

// JSON-RPC error codes the plugin answers with.
const (
	codeInvalidParams  = -32602
	codeMethodNotFound = -32601
	codePluginError    = -32000
)

type request struct {
	Jsonrpc string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	ID      json.RawMessage `json:"id"`
}

type response struct {
	Jsonrpc string          `json:"jsonrpc"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
	ID      json.RawMessage `json:"id"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func main() {
	// stdout carries only JSON-RPC responses; every diagnostic goes to stderr.
	log.SetOutput(os.Stderr)
	log.SetFlags(0)

	p := newPlugin(newHaystackClient(nil))
	if err := serve(context.Background(), p, os.Stdin, os.Stdout); err != nil {
		log.Printf("haystack: %v", err)
		os.Exit(1)
	}
}

// serve answers one request per line until stdin closes.
func serve(ctx context.Context, p *plugin, in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	writer := bufio.NewWriter(out)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if resp := p.handleLine(ctx, line); resp != nil {
				if werr := writeResponse(writer, resp); werr != nil {
					return werr
				}
			}
		}
		if errors.Is(err, io.EOF) {
			p.forgetPending()
			return nil
		}
		if err != nil {
			return fmt.Errorf("read request: %w", err)
		}
	}
}

func writeResponse(w *bufio.Writer, resp *response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	return w.Flush()
}

// handleLine returns nil for a blank line or a notification, which get no reply.
func (p *plugin) handleLine(ctx context.Context, line []byte) *response {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		if len(bytes.TrimSpace(line)) > 0 {
			log.Printf("haystack: unreadable request: %v", err)
		}
		return nil
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil
	}
	result, rerr := p.dispatch(ctx, req)
	resp := &response{Jsonrpc: "2.0", ID: req.ID}
	if rerr != nil {
		resp.Error = rerr
	} else {
		resp.Result = result
	}
	return resp
}

func (p *plugin) dispatch(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var params initializeParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		return p.initialize(params), nil
	case "execute":
		var params executeParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		return p.execute(ctx, params), nil
	case "signTransactions":
		var params signTransactionsParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		result, err := p.signTransactions(params)
		if err != nil {
			return nil, &rpcError{Code: codePluginError, Message: err.Error()}
		}
		return result, nil
	case "shutdown":
		p.forgetPending()
		return map[string]any{"success": true, "message": "Plugin shutdown"}, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
	}
}
