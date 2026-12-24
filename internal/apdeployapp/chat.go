// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatLimits bound each of the person's turns: one ask of the provider's.
// Trial runs took up to about 40 calls in a turn.
var chatLimits = modelask.Limits{Rounds: 30, Calls: 48}

// chatSystemPrompt is the host's instruction to the model: the tools'
// instructions, and what differs here from the MCP clients the manual
// describes.
const chatSystemPrompt = `You are the assistant inside apdeploy chat, talking with the person who builds and keeps these APlane nodes. You act only through the tools offered, with an agent's authority on the nodes: you read what they show, generate keys and file changes, and you never sign. A transfer, funding or a rekey is the person's to make, with the commands deployment_status gives them.

` + Instructions + `

Unlike the MCP clients the manual describes:
- The person reads each answer and replies. When something you need is missing or ambiguous, ask them.
- Nothing is written on a node before the person agrees, and apdeploy asks them itself: deployment_apply shows them the file as it is, what it means and the plan, and waits for their yes or no, and so do generate_key, file_change and withdraw_change. So do not ask them in words too, and do not repeat the file or the plan: check it with explain_network and deployment_plan, say in a line or two what you made of their request and what you chose for them, and call deployment_apply. On declined, ask them what to change, and do not call it again until they have answered.
- A network file you write is shown to them whole.
- Operators decide changes out of band, in apadmin. Tell the person what each operator must do, in the tools' words, then end your answer and wait for them to say it is done. Never call a tool again and again to see whether it is.
- The person can cancel a turn at any time, and the conversation is kept until they clear or leave the chat. What you did stays in the workspace files and on the nodes, where deployment_status reads it again, so a new chat can go on from there.`

// ChatScope is what a person agrees to when they allow a chat, beside the
// provider's settings: the provider, the workspace the model's files are
// in, and the nodes its tools reach.
type ChatScope struct {
	Provider  string
	Workspace string
	Nodes     []Node
}

var _ modelask.Scope[ChatScope] = ChatScope{}

// Equal reports whether s and other are the same scope.
func (s ChatScope) Equal(other ChatScope) bool {
	return s.Provider == other.Provider && s.Workspace == other.Workspace && slices.Equal(s.Nodes, other.Nodes)
}

// ChatScopeChangedError is a tool call after which the chat's scope was
// not the one agreed to: the turn ends, and the person is asked again.
type ChatScopeChangedError struct {
	From, To ChatScope
}

func (e *ChatScopeChangedError) Error() string {
	names := func(nodes []Node) string {
		var named []string
		for _, node := range nodes {
			named = append(named, node.Name+" "+node.URL)
		}
		return "[" + strings.Join(named, ", ") + "]"
	}
	return fmt.Sprintf("the nodes changed from %s to %s; agree to the new scope to go on", names(e.From.Nodes), names(e.To.Nodes))
}

// ChatConsent is what a person is shown before a chat's first message
// leaves the machine, and whenever it changes.
type ChatConsent struct {
	Scope  ChatScope
	Status jsonrpc.ProviderStatus
	// Nodes are each node's status as it answered when consent was asked.
	Nodes []NodeStatus
}

// Chat is one conversation between a person and a model over apdeploy's
// tools, on the shared conversation engine: apdeploy gives it its prompt,
// limits, scope and tools.
type Chat struct {
	// The conversation gives Payer as it is; Chat passes itself as the
	// host to the rest.
	*modelask.Conversation[ChatScope]
	name  string
	tools *Toolset
}

var _ modelask.Host[ChatScope] = (*Chat)(nil)

// NewChat is a chat with the model provider plugin name, through provider,
// over tools.
func NewChat(provider modelask.Provider, name string, tools *Toolset) *Chat {
	return &Chat{Conversation: modelask.NewConversation[ChatScope](provider, chatSystemPrompt, chatLimits), name: name, tools: tools}
}

// Scope is the chat's scope as it is now.
func (c *Chat) Scope() (ChatScope, error) {
	nodes, err := c.tools.agent.Nodes()
	if err != nil {
		return ChatScope{}, err
	}
	return ChatScope{Provider: c.name, Workspace: c.tools.dir, Nodes: nodes}, nil
}

// Tools are apdeploy's tools, as a turn in scope offers them.
func (c *Chat) Tools(scope ChatScope) (modelask.ToolExecutor, error) {
	return newChatTools(c, scope), nil
}

// Consent is what the person must agree to before the next turn, or nil
// when they have. It reads the provider's settings, and when they must be
// agreed to, every node's status.
func (c *Chat) Consent(ctx context.Context) (*ChatConsent, error) {
	agree, err := c.Conversation.Consent(ctx, c)
	if err != nil || agree == nil {
		return nil, err
	}
	nodes, err := c.tools.agent.Status(ctx, StatusRequest{})
	if err != nil {
		return nil, err
	}
	return &ChatConsent{Scope: agree.Scope, Status: agree.Status, Nodes: nodes.Nodes}, nil
}

// Agree records the person's consent to what Consent showed them.
func (c *Chat) Agree(consent *ChatConsent) {
	c.Conversation.Agree(&modelask.Consent[ChatScope]{Scope: consent.Scope, Status: consent.Status})
}

// ChatTurn is one of the person's turns as it ended.
type ChatTurn struct {
	modelask.Turn
	// ScopeChanged is the change that ended the turn: the person is asked
	// to agree again before the next.
	ScopeChanged *ChatScopeChangedError
}

// Send gives the model the person's text, under the consent given, and
// runs its calls until it answers or the turn ends, as
// modelask.Conversation.Send does.
//
// agree is asked before any call writes on a node.
func (c *Chat) Send(ctx context.Context, text string, observe func(modelask.Event), agree AgreeFunc) (*ChatTurn, error) {
	c.tools.setAgree(agree)
	turn, err := c.Conversation.Send(ctx, text, c, observe)
	if err != nil {
		return nil, err
	}
	chat := &ChatTurn{Turn: *turn}
	if turn.Result.End == modelask.Stopped {
		errors.As(turn.Result.Err, &chat.ScopeChanged)
	}
	return chat, nil
}

// ContextUsed is how much of a request the conversation takes, in percent,
// before the model adds to it.
func (c *Chat) ContextUsed() int {
	return c.Conversation.ContextUsed(c)
}

// DeploymentStatus is where the deployment of file, in the chat's
// workspace, stands: what deployment_status gives, for the person, at no
// cost. Without a file it is that of the workspace's one network file, or of
// deployment.yaml if there is none. It writes nothing.
func (c *Chat) DeploymentStatus(ctx context.Context, file string) (DeploymentStatus, error) {
	c.tools.mu.Lock()
	defer c.tools.mu.Unlock()
	if file == "" {
		var err error
		if file, err = c.tools.workspace.forTool().onlyDeployment(); err != nil {
			return DeploymentStatus{}, err
		}
	}
	return c.tools.agent.deploymentStatus(ctx, c.tools.workspace.forTool(), file, "")
}
