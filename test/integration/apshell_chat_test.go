// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"encoding/json"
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

	"github.com/aplane-algo/aplane/internal/plugin/integrity"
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
	if text, ok := p.waitUpTo(want, 3*time.Minute); ok {
		return text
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

// waitUpTo waits up to wait for the program to write want, and moves past
// it if it did.
func (p *terminalProcess) waitUpTo(want string, wait time.Duration) (string, bool) {
	p.t.Helper()
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		raw := p.out.String()[p.read:]
		p.mu.Unlock()
		text := ansi.ReplaceAllString(raw, "")
		if strings.Contains(text, want) {
			p.mu.Lock()
			p.read += len(raw)
			p.mu.Unlock()
			return text, true
		}
		select {
		case err := <-p.done:
			p.done <- err
			p.t.Fatalf("the program ended (%v) before writing %q:\n%s", err, want, text)
		case <-time.After(50 * time.Millisecond):
		}
	}
	return "", false
}

// answer answers the yes-or-no question the window asks, as a person
// does: after a quiet moment key, then, once the window shows the answer
// picked, a separate enter. A key that came too soon is dropped and starts
// the window's wait again, so it tries again after another quiet moment.
func (p *terminalProcess) answer(key string) {
	p.t.Helper()
	for range 20 {
		time.Sleep(400 * time.Millisecond)
		if _, err := p.pty.WriteString(key); err != nil {
			p.t.Fatal(err)
		}
		if _, ok := p.waitUpTo(key+" · enter to answer", time.Second); ok {
			if _, err := p.pty.WriteString("\r"); err != nil {
				p.t.Fatal(err)
			}
			return
		}
	}
	p.t.Fatalf("the window never took %q for its answer:\n%s", key, p.screen())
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

// buildBinary builds the module's package pkg to path.
func buildBinary(t *testing.T, pkg, path string) {
	t.Helper()
	build := exec.Command("go", "build", "-o", path, pkg)
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, output)
	}
}

// newClientData makes an empty client data directory.
func newClientData(t *testing.T) string {
	t.Helper()
	// The plugin sandbox mounts its own /tmp over the host's, which hides a
	// plugin directory there, so the directory is where a person's is: under
	// their home.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(cache, "aplane-chat-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

// installScriptedModel installs the fake model provider in the client data
// directory root, enabled, with steps as its model's turns.
func installScriptedModel(t *testing.T, root string, steps []map[string]any) {
	t.Helper()
	dir := filepath.Join(root, "plugins.available", "fakemodel")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	buildBinary(t, "./test/integration/cmd/fakemodel", filepath.Join(dir, "fakemodel"))
	data, err := json.Marshal(map[string]any{"steps": steps})
	if err != nil {
		t.Fatal(err)
	}
	manifest := `{"name": "fakemodel", "version": "1.0.0", "description": "a scripted model", "executable": "./fakemodel",
 "model_provider": true, "commands": [{"name": "fakemodel", "description": "none", "usage": "fakemodel"}], "timeout": 60, "manifest_format": "2.0"}`
	for name, content := range map[string][]byte{"script.json": data, "manifest.json": []byte(manifest)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	checksums, err := integrity.GenerateChecksums(dir, []string{"manifest.json", "fakemodel", "script.json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(checksums), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "plugins.yaml"), []byte("enabled_plugins:\n  - fakemodel\n"), 0o644); err != nil {
		t.Fatal(err)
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
	root := newClientData(t)
	installScriptedModel(t, root, []map[string]any{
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
	consent := shell.waitFor("y, then enter: allow this chat")
	for _, want := range []string{"model provider fakemodel", "account details among them"} {
		if !strings.Contains(consent, want) {
			t.Errorf("the consent lacks %q:\n%s", want, consent)
		}
	}
	shell.answer("y")
	shell.waitFor("waiting for you")
	shell.typed("Send 0.2 ALGO to " + to + ".")
	asked := shell.waitFor("Send anyway? [y/N]")
	if !strings.Contains(asked, "y or n, then enter") {
		t.Fatalf("the send's confirmation was not asked in the window:\n%s", asked)
	}
	// Keys typed ahead of the question answer nothing: y and enter
	// together, or a message typed a key at a time with a y in it, then,
	// after a pause, enter.
	for _, ahead := range []string{"y\r", "ok thank you"} {
		for _, key := range ahead {
			if _, err := shell.pty.WriteString(string(key)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(90 * time.Millisecond)
		}
		time.Sleep(400 * time.Millisecond)
		if _, err := shell.pty.WriteString("\r"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if strings.Contains(shell.screen(), "Sent the 0.2 ALGO.") || algoBalance(t, env, to) != 0 {
			t.Fatalf("%q typed ahead answered the send's confirmation", ahead)
		}
	}
	shell.answer("y")
	shell.waitFor("Sent the 0.2 ALGO.")
	if got := algoBalance(t, env, to); got != 200_000 {
		t.Fatalf("the lookalike holds %d microALGO after yes, want 200000", got)
	}

	shell.typed("Again.")
	shell.waitFor("Send anyway? [y/N]")
	shell.answer("n")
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
