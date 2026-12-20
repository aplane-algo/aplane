// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// shellSession is an apshell that keeps one connection to its signer, as
// apshell --mcp does until it ends.
type shellSession struct {
	t    *testing.T
	mcp  *harness.MCPSession
	last int
}

// session starts an apshell of the client's, with its SSH key, on a
// connection of its own.
func (c *spendingClient) session() *shellSession {
	c.w.t.Helper()
	mcp, err := c.apshell.StartMCP()
	if err != nil {
		c.w.t.Fatal(err)
	}
	s := &shellSession{t: c.w.t, mcp: mcp}
	s.t.Cleanup(func() { _, _ = mcp.Close(30 * time.Second) })
	s.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	awaitMCPResponse(s.t, mcp, 1)
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	s.last = 1
	return s
}

func (s *shellSession) send(message string) {
	s.t.Helper()
	if err := s.mcp.Send(message); err != nil {
		s.t.Fatal(err)
	}
}

// try has the session execute a command, and returns the result's text and
// whether the command failed.
func (s *shellSession) try(command string) (string, bool) {
	s.t.Helper()
	s.last++
	s.send(mcpExecute(s.last, command))
	var answer struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	line := awaitMCPResponse(s.t, s.mcp, s.last)
	if err := json.Unmarshal([]byte(line), &answer); err != nil || len(answer.Result.Content) != 1 {
		s.t.Fatalf("%s: %v in %s", command, err, line)
	}
	return answer.Result.Content[0].Text, answer.Result.IsError
}

// do is try for a command that must succeed.
func (s *shellSession) do(command string) string {
	s.t.Helper()
	text, failed := s.try(command)
	if failed {
		s.t.Fatalf("%s: %s", command, text)
	}
	return text
}

// generate makes a key of the session's own.
func (s *shellSession) generate(request string) string {
	s.t.Helper()
	var key struct {
		Address string `json:"address"`
	}
	if text := s.do("generate " + request); json.Unmarshal([]byte(text), &key) != nil || key.Address == "" {
		s.t.Fatalf("generate: %s", text)
	}
	return key.Address
}

// deleteRefused requires that the session may not delete a key, for the
// reason given, and that the signer still holds it.
func (s *shellSession) deleteRefused(key, reason string) {
	s.t.Helper()
	if text, failed := s.try("delete " + key); !failed || !strings.Contains(text, reason) {
		s.t.Fatalf("delete %s: failed %v: %s, want %q", key, failed, text, reason)
	}
	if keys := s.do("keys"); !strings.Contains(keys, key) {
		s.t.Fatalf("the signer does not hold %s after it refused to delete it: %s", key, keys)
	}
}

// A client's temporary key lives in one apshell session, which generates it,
// spends from it, closes it out and deletes it; the operator finds it in the
// archive. Another connection of the same SSH key may not delete a key the
// session made, and neither may the session once the operator gives the key a
// policy of its own. An HTLC that the operator deleted, and the other connection
// made again at the same address, is that connection's to delete.
func TestAcceptanceTemporaryKey(t *testing.T) {
	w := newPlanWorld(t)
	w.addNode("vault", "signer")
	apadmin := harness.NewApAdminHarness(t, w.nodes["vault"].dataDir)
	operator := func(args ...string) string {
		t.Helper()
		output, err := apadmin.RunWithInput(os.Getenv("TEST_PASSPHRASE")+"\n", args...)
		if err != nil {
			t.Fatalf("apadmin %v: %v\n%s", args, err, output)
		}
		return output
	}
	w.write("default.json", openDefault(t))
	operator("policy", "apply", "--yes", filepath.Join(w.workspace, "default.json"))
	client := w.newSpendingClient("vault")
	home := w.funder.GetAddress()

	session := client.session()
	temporary, kept := session.generate("native.ed25519"), session.generate("native.ed25519")
	client.owns(temporary)
	w.fund(500_000, temporary)
	before := w.balance(home)
	session.do(payment{from: temporary, to: home, amount: 100_000}.command())
	if got := w.balance(home); got != before+100_000 {
		t.Fatalf("the funder holds %d after %d came on top of %d", got, 100_000, before)
	}
	session.do("close " + temporary + " to " + home)
	if left := w.balance(temporary); left != 0 {
		t.Fatalf("%d is left after the close", left)
	}
	session.do("delete " + temporary)
	if keys := session.do("keys"); strings.Contains(keys, temporary) || !strings.Contains(keys, kept) {
		t.Fatalf("the signer holds %s", keys)
	}
	if archived := operator("archive", "list"); !strings.Contains(archived, temporary) || strings.Contains(archived, kept) {
		t.Fatalf("the archive holds\n%s", archived)
	}

	// The same SSH key on a connection of its own.
	other := client.session()
	other.deleteRefused(kept, "this key was not created on this connection")
	var refusal *signerclient.HTTPStatusError
	if err := client.clients["vault"].AdminDeleteKeyWithContext(t.Context(), kept); !errors.As(err, &refusal) || refusal.Code != signerapi.ErrCodeKeyDeleteRefused {
		t.Fatalf("over the API, the deletion is answered %v, want %s", err, signerapi.ErrCodeKeyDeleteRefused)
	}
	w.write("kept.json", policytest.Signer(t, kept, ""))
	operator("policy", "apply", "--yes", filepath.Join(w.workspace, "kept.json"))
	session.deleteRefused(kept, "this key has a policy of its own")
	if archived := operator("archive", "list"); strings.Contains(archived, kept) {
		t.Fatalf("a refused deletion archived the key:\n%s", archived)
	}

	// An HTLC's address follows from its parameters.
	operator("template", "import", syncTemplateLibraryFile(t, w.nodes["vault"].dataDir, "aplane.htlc.v1.yaml"))
	request := fmt.Sprintf("aplane.htlc.v1 hash=%064x recipient=%s refund_address=%s timeout_round=50000000", 1, home, home)
	htlc := session.generate(request)
	operator("key", "delete", "--confirm", htlc)
	if again := other.generate(request); again != htlc {
		t.Fatalf("made again, the HTLC is %s, not %s", again, htlc)
	}
	session.deleteRefused(htlc, "this key was written again since this connection created it")
	other.do("delete " + htlc)
}
