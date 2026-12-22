// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"golang.org/x/sys/unix"
)

// terminalProcess is a program on a pseudo-terminal of its own, which a
// test types into as a person does at a terminal, and whose screen it reads
// as text.
type terminalProcess struct {
	t    *testing.T
	pty  *os.File
	mu   sync.Mutex
	out  strings.Builder
	read int
	done chan error
}

// ansi matches a terminal control sequence: CSI, OSC, and the two-byte
// escapes.
var ansi = regexp.MustCompile(`\x1b(\[[0-9;?<=>!]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])`)

// openPTY is a new pseudo-terminal's controlling side and the terminal
// side a program runs on, rows by cols.
func openPTY(t *testing.T, rows, cols uint16) (*os.File, *os.File) {
	t.Helper()
	ptm, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetPointerInt(int(ptm.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(ptm.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols}); err != nil {
		t.Fatal(err)
	}
	return ptm, pts
}

// startOnTerminal runs binary with args and env on a terminal of its own.
func startOnTerminal(t *testing.T, binary string, env []string, args ...string) *terminalProcess {
	t.Helper()
	ptm, pts := openPTY(t, 40, 140)
	command := exec.CommandContext(t.Context(), binary, args...)
	command.Env = env
	command.Stdin, command.Stdout, command.Stderr = pts, pts, pts
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	_ = pts.Close()
	p := &terminalProcess{t: t, pty: ptm, done: make(chan error, 1)}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := ptm.Read(buf)
			p.mu.Lock()
			p.out.Write(buf[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() { p.done <- command.Wait() }()
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			<-p.done
		}
		_ = ptm.Close()
	})
	return p
}

// screen is what the program wrote since the last wait, as text.
func (p *terminalProcess) screen() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ansi.ReplaceAllString(p.out.String()[p.read:], "")
}

// waitFor waits for the program to write want, and moves past it.
func (p *terminalProcess) waitFor(want string) string {
	p.t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		raw := p.out.String()[p.read:]
		p.mu.Unlock()
		text := ansi.ReplaceAllString(raw, "")
		if strings.Contains(text, want) {
			p.mu.Lock()
			p.read += len(raw)
			p.mu.Unlock()
			return text
		}
		select {
		case err := <-p.done:
			p.done <- err
			p.t.Fatalf("the program ended (%v) before writing %q:\n%s", err, want, text)
		case <-time.After(50 * time.Millisecond):
		}
	}
	p.mu.Lock()
	raw := p.out.String()
	p.mu.Unlock()
	if dir := os.Getenv("APLANE_TERMINAL_LOG_DIR"); dir != "" {
		_ = os.WriteFile(filepath.Join(dir, "terminal.log"), []byte(raw), 0o600)
	}
	p.t.Fatalf("the program did not write %q:\n%s", want, p.screen())
	return ""
}

// typed types text a key at a time, as a person does, then enter.
func (p *terminalProcess) typed(text string) {
	p.t.Helper()
	for _, key := range text {
		if _, err := p.pty.WriteString(string(key)); err != nil {
			p.t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := p.pty.WriteString("\r"); err != nil {
		p.t.Fatal(err)
	}
}

// lookalikeAddress is an address that is not addr's but shares its ends,
// which a send to asks about.
func lookalikeAddress(t *testing.T, addr string) string {
	t.Helper()
	decoded, err := types.DecodeAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	decoded[16] ^= 0xff
	return decoded.String()
}

// A person talks a scripted model through a send in apshell's chat window,
// on a terminal, through the real plugin manager: the send to an address
// that looks like the funding account's asks in the window, and yes sends
// it; the same send again, declined, signs nothing and ends the turn. The
// shell takes its prompt back after /exit.
func TestApshellChatConfirmsASendInTheWindow(t *testing.T) {
	env := setupJavaScriptHarness(t)
	to := lookalikeAddress(t, env.fundingAddr)
	send := map[string]any{"name": "execute", "arguments": map[string]any{"command": fmt.Sprintf("send 0.2 algo from %s to %s", env.fundingAddr, to)}}
	root := installScriptedModel(t, nil, []map[string]any{
		{"calls": []any{send}},
		{"say": "Sent the 0.2 ALGO."},
		{"calls": []any{send}},
	})
	clientData := os.Getenv("APCLIENT_DATA")
	copied, err := exec.Command("cp", "-a", clientData+"/.", root).CombinedOutput()
	if err != nil {
		t.Fatalf("copy the client data: %v\n%s", err, copied)
	}
	if err := os.WriteFile(filepath.Join(root, "plugins.yaml"), []byte("enabled_plugins:\n  - fakemodel\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "apshell")
	buildBinary(t, "./cmd/apshell", binary)
	shell := startOnTerminal(t, binary, append(os.Environ(), "APCLIENT_DATA="+root, "TERM=xterm-256color"))
	if started := shell.waitFor("localnet> "); strings.Contains(started, "verification failed") {
		t.Fatalf("apshell did not connect:\n%s", started)
	}

	shell.typed("chat")
	consent := shell.waitFor("y: allow this chat")
	for _, want := range []string{"model provider fakemodel", "account details among them"} {
		if !strings.Contains(consent, want) {
			t.Errorf("the consent lacks %q:\n%s", want, consent)
		}
	}
	if _, err := shell.pty.WriteString("y"); err != nil {
		t.Fatal(err)
	}
	// As a person does, type once the window says it waits: keys that
	// reach a busy window together arrive as one, which the consent does
	// not take for its answer.
	shell.waitFor("waiting for you")
	shell.typed("Send 0.2 ALGO to " + to + ".")
	asked := shell.waitFor("Send anyway? [y/N]")
	if !strings.Contains(asked, "enter: answer") {
		t.Fatalf("the send's confirmation was not asked in the window:\n%s", asked)
	}
	shell.typed("y")
	shell.waitFor("Sent the 0.2 ALGO.")
	if got := algoBalance(t, env, to); got != 200_000 {
		t.Fatalf("the lookalike holds %d microALGO after yes, want 200000", got)
	}

	shell.typed("Again.")
	shell.waitFor("Send anyway? [y/N]")
	shell.typed("n")
	shell.waitFor("Turn stopped")
	if got := algoBalance(t, env, to); got != 200_000 {
		t.Fatalf("the lookalike holds %d microALGO after no, want 200000", got)
	}

	shell.typed("/exit")
	shell.waitFor("localnet> ")
	shell.typed("quit")
	select {
	case err := <-shell.done:
		if err != nil {
			t.Fatalf("apshell ended with %v:\n%s", err, shell.screen())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("apshell did not quit:\n%s", shell.screen())
	}
}

// algoBalance is what addr holds, in microALGO, once the node has it.
func algoBalance(t *testing.T, env *jsHarnessEnv, addr string) uint64 {
	t.Helper()
	info, err := env.testnet.Client.AccountInformation(addr).Do(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return info.Amount
}
