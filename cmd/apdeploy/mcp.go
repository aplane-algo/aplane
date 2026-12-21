// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"regexp"
	"sync"
	"syscall"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/strictjson"
	"github.com/aplane-algo/aplane/internal/version"
)

// runMCP serves apdeploy's tools over workspace to an assistant, by MCP on
// stdin and stdout, until the client closes stdin or apdeploy is told to stop.
func runMCP(ctx context.Context, dir, workspace string, stdin io.Reader, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	tools, err := apdeployapp.NewToolset(agent, workspace)
	if err != nil {
		return fail(stderr, err)
	}
	// stdout carries the protocol and nothing else: what a library prints goes
	// to stderr. A client that is gone must not end a call half way, as the
	// signal for logging to its stderr would.
	realStdout := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = realStdout }()
	signal.Ignore(syscall.SIGPIPE)

	ctx, stop := interruptible(ctx)
	defer stop()
	ctx, gone := context.WithCancelCause(ctx)
	defer gone(nil)
	mcpServer := server.NewMCPServer("apdeploy", version.String(), server.WithToolCapabilities(false), server.WithInstructions(apdeployapp.Instructions))
	mcpServer.AddTools(mcpTools(tools)...)
	stdio := server.NewStdioServer(mcpServer)
	// Listen returns what it logs.
	stdio.SetErrorLogger(log.New(io.Discard, "", 0))
	answers := &answerWriter{out: stdout}
	err = stdio.Listen(ctx, readRequests(stdin, answers, gone), answers)
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	switch {
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, context.Canceled):
		return exitOK
	}
	return fail(stderr, fmt.Errorf("MCP: %w", err))
}

// mcpTools are the toolset's tools as the MCP server takes them.
func mcpTools(tools *apdeployapp.Toolset) []server.ServerTool {
	var out []server.ServerTool
	for _, tool := range tools.Tools() {
		declared := mcp.NewToolWithRawSchema(tool.Name, tool.Description, tool.InputSchema)
		declared.Annotations.ReadOnlyHint = &tool.ReadOnly
		out = append(out, server.ServerTool{Tool: declared, Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			arguments, err := json.Marshal(request.Params.Arguments)
			if err != nil {
				return nil, err
			}
			answer := tool.Call(ctx, arguments)
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent(answer.Text)}, IsError: answer.Failed}, nil
		}})
	}
	return out
}

const (
	// maxRequestBytes bounds one message of the client's. It holds the largest
	// bundle write_files takes: in JSON, text that may be a file's takes at
	// most three times its size, with every character not ASCII escaped.
	maxRequestBytes = 32 << 20
	// maxRequestDepth bounds how deep a message nests: no tool's arguments are
	// near it.
	maxRequestDepth = 64
	// maxWaitingRequests is how many messages are read ahead of the one being
	// answered.
	maxWaitingRequests = 16
)

// answerWriter writes the server's answers and the reader's, each whole.
type answerWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func (w *answerWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

// refuse answers a message that is not given to the server.
func (w *answerWriter) refuse(message []byte, code int, why string) error {
	data, err := json.Marshal(mcp.NewJSONRPCError(requestID(message), code, why, nil))
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// requestReader gives the MCP server the client's messages, which it reads
// ahead: the server itself reads none while it answers one, and would not see
// that the client is gone.
type requestReader struct {
	lines chan []byte
	rest  []byte
	ended error
}

// readRequests reads stdin's messages until it ends, and then calls gone with
// why: a call still running ends as if interrupted, and no message that waits
// is begun. A message that is too large or is not strict JSON is answered here,
// with an error, and the next is read: the server would take the last of two
// members of one name without a word.
func readRequests(stdin io.Reader, answers *answerWriter, gone context.CancelCauseFunc) *requestReader {
	r := &requestReader{lines: make(chan []byte, maxWaitingRequests)}
	go func() {
		defer func() {
			close(r.lines)
			gone(r.ended)
		}()
		in := bufio.NewReader(stdin)
		for {
			line, size, err := readMessage(in)
			if err != nil {
				// A last line without its end is half a message.
				r.ended = err
				return
			}
			why, code := "", mcp.INVALID_REQUEST
			if size > maxRequestBytes {
				why = fmt.Sprintf("the message is %d bytes, and apdeploy takes at most %d", size, maxRequestBytes)
			} else if _, err := strictjson.Parse(line, strictjson.Limits{MaxBytes: maxRequestBytes, MaxDepth: maxRequestDepth}); err != nil {
				why, code = "the message is not strict JSON: "+err.Error(), mcp.PARSE_ERROR
			}
			if why == "" {
				r.lines <- line
				continue
			}
			if r.ended = answers.refuse(line, code, why); r.ended != nil {
				return
			}
		}
	}()
	return r
}

// What a client writes before or after a request's ID, when it writes the
// parameters last or first.
var (
	firstID = regexp.MustCompile(`^\s*\{\s*(?:"jsonrpc"\s*:\s*"2\.0"\s*,\s*)?"id"\s*:\s*(-?\d+|"(?:[^"\\]|\\.)*")\s*,`)
	lastID  = regexp.MustCompile(`,\s*"id"\s*:\s*(-?\d+|"(?:[^"\\]|\\.)*")\s*\}\s*$`)
)

// requestID is the ID of a request that is refused, or nil when it cannot be
// told. Of a message that was too large, message is only the two ends.
func requestID(message []byte) any {
	var request struct {
		ID any `json:"id"`
	}
	if json.Unmarshal(message, &request) == nil {
		return request.ID
	}
	for _, place := range []*regexp.Regexp{firstID, lastID} {
		if found := place.FindSubmatch(message); found != nil && json.Valid(found[1]) {
			return json.RawMessage(found[1])
		}
	}
	return nil
}

// messageEnd is how much readMessage keeps of each end of a message that is
// too large.
const messageEnd = 1 << 10

// readMessage reads one message and its size. Of one over maxRequestBytes it
// keeps the two ends, where its ID is.
func readMessage(in *bufio.Reader) (line []byte, size int, err error) {
	for {
		part, err := in.ReadSlice('\n')
		size += len(part)
		line = append(line, part...)
		if len(line) > maxRequestBytes {
			line = append(line[:messageEnd:messageEnd], line[len(line)-messageEnd:]...)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, size, err
		}
	}
}

// Read gives the messages in order, and then why they ended.
func (r *requestReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		line, ok := <-r.lines
		if !ok {
			return 0, r.ended
		}
		r.rest = line
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}
