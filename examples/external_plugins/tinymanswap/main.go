// Command tinymanswap is an apshell plugin that swaps assets on Tinyman v2,
// through one pool or, on mainnet, through Tinyman's swap router.
//
// It speaks to Tinyman's contracts directly: tinyman.go holds the on-chain
// interface, read from Tinyman's JS SDK, and router.go the router API's
// answer and the checks the plugin runs on it. Every transaction is the
// swapping account's own, so the plugin returns an unsigned group and apsigner
// signs it under its policy and approval.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"time"
)

// JSON-RPC error codes the plugin answers with.
const (
	codeInvalidParams  = -32602
	codeMethodNotFound = -32601
)

// maxRequestBytes bounds one request line; apshell's context lists the user's
// assets and aliases, which stay far below it.
const maxRequestBytes = 16 << 20

// executeTimeout keeps a command inside the manifest's 60-second timeout, so a
// slow algod or router API ends in the plugin's own refusal.
const executeTimeout = 50 * time.Second

type request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	ID     json.RawMessage `json:"id"`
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
	if err := serve(context.Background(), newPlugin(), os.Stdin, os.Stdout); err != nil {
		log.Printf("tinymanswap: %v", err)
		os.Exit(1)
	}
}

// serve answers one request per line until stdin closes or apshell sends
// shutdown. A notification, which has no ID, gets no reply.
func serve(ctx context.Context, p *plugin, in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 0, 64<<10), maxRequestBytes)
	replies := json.NewEncoder(out)
	for lines.Scan() {
		line := bytes.TrimSpace(lines.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			log.Printf("tinymanswap: unreadable request: %v", err)
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		result, rerr := p.dispatch(ctx, req)
		if err := replies.Encode(response{Jsonrpc: "2.0", Result: result, Error: rerr, ID: req.ID}); err != nil {
			return err
		}
		if req.Method == "shutdown" {
			return nil
		}
	}
	return lines.Err()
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
		ctx, cancel := context.WithTimeout(ctx, executeTimeout)
		defer cancel()
		return p.execute(ctx, params), nil
	case "shutdown":
		return map[string]any{"success": true}, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
	}
}
