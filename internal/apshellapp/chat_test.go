// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/modelask"
)

// agreedChat is a chat on a fresh shell through provider, agreed to.
func agreedChat(t *testing.T, provider modelask.Provider) (*Chat, *App) {
	t.Helper()
	dataDir := t.TempDir()
	app := newEndpointTestApp(t, dataDir)
	app.DataDir = dataDir
	chat := app.NewChat(provider, "zs", func(AskScope) (modelask.ToolExecutor, error) { return manualTools{}, nil })
	consent, err := chat.Consent(t.Context())
	if err != nil || consent == nil || consent.Scope.Provider != "zs" {
		t.Fatalf("Consent() = %+v, %v", consent, err)
	}
	chat.Agree(consent)
	return chat, app
}

// A chat's turns send apshell's chat prompt, which tells the model the
// person replies and confirms in the window, and keep the conversation.
func TestChatKeepsTheConversationUnderItsPrompt(t *testing.T) {
	provider := &answeringProvider{answer: "Hello."}
	chat, _ := agreedChat(t, provider)
	for _, text := range []string{"Hi.", "Again."} {
		turn, err := chat.Send(context.Background(), text, nil)
		if err != nil || turn.Result.End != modelask.Answered {
			t.Fatalf("Send(%q) = %+v, %v", text, turn, err)
		}
	}
	messages := provider.requests[1].Request.Messages
	if len(messages) != 4 || *messages[0].Content != chatSystemPrompt || *messages[1].Content != "Hi." || *messages[3].Content != "Again." {
		t.Fatalf("the second turn sent %+v, want the prompt and the conversation", messages)
	}
	for _, want := range []string{"The person reads each answer and replies", "ask the person to confirm in the chat window", "If they decline, the turn ends"} {
		if !strings.Contains(chatSystemPrompt, want) {
			t.Errorf("the chat prompt lacks %q", want)
		}
	}
}

// A transcript is written on request only, under chats/ in the data
// directory, new and 0600, out of the doc tool's reach.
func TestChatSavesATranscript(t *testing.T) {
	chat, app := agreedChat(t, &answeringProvider{answer: "Hello."})
	if _, err := chat.Send(context.Background(), "Hi.", nil); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 22, 10, 30, 0, 0, time.FixedZone("x", 3600))
	path, err := chat.SaveTranscript(at)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(app.DataDir, "chats", "chat-20261222-093000.md"); path != want {
		t.Fatalf("saved to %s, want %s", path, want)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("Stat() = %v, %v, want mode 0600", info, err)
	}
	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), "# apshell chat\n") || !strings.Contains(string(data), "Hello.") {
		t.Fatalf("transcript:\n%s", data)
	}
	if _, err := chat.SaveTranscript(at); err == nil {
		t.Fatal("a second save at the same time overwrote the first")
	}
}
