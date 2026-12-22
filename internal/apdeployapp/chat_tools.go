// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatTools is the toolset as a chat's model calls it: the same tools,
// with the names, descriptions, schemas, size caps and escaping --mcp
// serves, and nothing else. Each call's result is an MCP tool result, and
// a call after which the chat's scope is not the turn's ends the turn.
type chatTools struct {
	chat    *Chat
	scope   ChatScope
	offered []jsonrpc.ChatTool
	byName  map[string]Tool
}

var _ modelask.ToolExecutor = (*chatTools)(nil)

func newChatTools(chat *Chat, scope ChatScope) *chatTools {
	tools := &chatTools{chat: chat, scope: scope, byName: map[string]Tool{}}
	for _, tool := range chat.tools.Tools() {
		tools.offered = append(tools.offered, jsonrpc.ChatTool{Type: "function",
			Function: jsonrpc.ChatFunction{Name: tool.Name, Description: tool.Description, Parameters: tool.InputSchema}})
		tools.byName[tool.Name] = tool
	}
	return tools
}

func (t *chatTools) Tools() []jsonrpc.ChatTool {
	return t.offered
}

func (t *chatTools) Call(ctx context.Context, name string, args map[string]any) (string, error) {
	// Arguments decoded from JSON always marshal.
	arguments, _ := json.Marshal(args)
	answer := t.byName[name].Call(ctx, arguments)
	result := mcpResult(answer.Text, answer.Failed)
	now, err := t.chat.Scope()
	if err != nil {
		return result, err
	}
	if !t.scope.Equal(now) {
		return result, &ChatScopeChangedError{From: t.scope, To: now}
	}
	return result, nil
}

// chatDocumentTools return documents, which a call can ask for in parts:
// one that does not fit in the conversation is not sent, and the model is
// told how to ask for less.
var chatDocumentTools = map[string]bool{
	"reference":       true,
	"read_files":      true,
	"get_policy":      true,
	"policy_template": true,
}

func (t *chatTools) Unsent(name string, size, room int) (string, bool) {
	if !chatDocumentTools[name] {
		return "", false
	}
	return mcpResult(fmt.Sprintf("The result is %d KiB, more than the %d KiB left in this conversation, so it was not sent. "+
		"Ask for less: read_files with fewer paths. If it was the manual or one document, tell the person the conversation is too long, "+
		"and that they can /clear it and go on from the workspace files and the nodes.", size>>10, room>>10), true), true
}

// mcpResult is a tool's answer as an MCP tool result.
func mcpResult(text string, failed bool) string {
	// Strings always marshal.
	data, _ := json.Marshal(map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": failed,
	})
	return string(data)
}
