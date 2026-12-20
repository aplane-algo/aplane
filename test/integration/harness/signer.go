// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package harness

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
)

// SignerHarness manages an Signer process for testing.
// It assumes APSIGNER_DATA and TEST_PASSPHRASE are already set in the environment.
type SignerHarness struct {
	t                     *testing.T
	cmd                   *exec.Cmd
	dataDir               string // From APSIGNER_DATA
	buildDir              string // Temp dir for binary
	port                  string // Read from config.yaml
	cancelFunc            context.CancelFunc
	omitTestPassphraseEnv bool

	// exited is closed when the process launched last is gone and its output
	// is in the log; exitErr is what Wait returned.
	exited  chan struct{}
	exitErr error

	// The REST API is reachable only through the signer's SSH server. GetURL
	// opens a tunnel with the client identity from APCLIENT_DATA on first
	// use and reopens it after a restart.
	tunnelMu   sync.Mutex
	tunnel     *sshtunnel.Client
	tunnelStop func()
	tunnelURL  string
}

// OmitTestPassphraseEnv starts apsigner without TEST_PASSPHRASE so tests can
// exercise configured startup unlock mechanisms such as passphrase_command_argv.
func (s *SignerHarness) OmitTestPassphraseEnv() {
	s.omitTestPassphraseEnv = true
}

// signerConfig represents the relevant parts of apsigner's config.yaml
type signerConfig struct {
	Endpoint struct {
		SignerPort int `yaml:"signer_port"`
	} `yaml:"endpoint"`
}

// NewSignerHarness creates a new Signer test harness.
// Requires APSIGNER_DATA environment variable to be set.
// TEST_PASSPHRASE can be set in environment or read from $APSIGNER_DATA/passphrase.
func NewSignerHarness(t *testing.T) *SignerHarness {
	// Get data directory from environment
	dataDir := os.Getenv("APSIGNER_DATA")
	if dataDir == "" {
		t.Fatal("APSIGNER_DATA environment variable must be set")
	}

	// Verify data directory exists
	if _, err := os.Stat(dataDir); os.IsNotExist(err) {
		t.Fatalf("APSIGNER_DATA directory does not exist: %s", dataDir)
	}

	// If TEST_PASSPHRASE not set, try to read from passphrase file
	if os.Getenv("TEST_PASSPHRASE") == "" {
		passFile := filepath.Join(dataDir, "passphrase")
		data, err := os.ReadFile(passFile)
		if err != nil {
			t.Fatalf("TEST_PASSPHRASE not set and cannot read %s: %v", passFile, err)
		}
		passphrase := strings.TrimSpace(string(data))
		if passphrase == "" {
			t.Fatalf("Passphrase file %s is empty", passFile)
		}
		if err := os.Setenv("TEST_PASSPHRASE", passphrase); err != nil {
			t.Fatalf("Failed to set TEST_PASSPHRASE: %v", err)
		}
		t.Logf("Read passphrase from %s", passFile)
	}

	// Read port from config.yaml
	configPath := filepath.Join(dataDir, "config.yaml")
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("Failed to read config.yaml: %v", err)
	}
	var cfg signerConfig
	if err := yaml.Unmarshal(configData, &cfg); err != nil {
		t.Fatalf("Failed to parse config.yaml: %v", err)
	}
	if cfg.Endpoint.SignerPort == 0 {
		t.Fatal("endpoint.signer_port not set in config.yaml")
	}
	port := fmt.Sprintf("%d", cfg.Endpoint.SignerPort)

	// Create temp build directory for binary
	buildDir := filepath.Join(t.TempDir(), "aplane-build")
	if err := os.MkdirAll(buildDir, 0755); err != nil {
		t.Fatalf("Failed to create build directory: %v", err)
	}

	return &SignerHarness{
		t:        t,
		dataDir:  dataDir,
		buildDir: buildDir,
		port:     port,
	}
}

// Build compiles Signer if needed
func (s *SignerHarness) Build() error {
	// Check if binary already exists
	binaryPath := filepath.Join(s.buildDir, "apsigner")
	if _, err := os.Stat(binaryPath); err == nil {
		return nil // Already built
	}

	// Get project root (where go.mod is)
	projectRoot, err := findProjectRoot()
	if err != nil {
		return fmt.Errorf("failed to find project root: %w", err)
	}

	// Build Signer
	cmd := exec.Command("go", "build", "-o", binaryPath, "./cmd/apsigner")
	cmd.Dir = projectRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to build apsigner: %w\nOutput: %s", err, output)
	}

	return nil
}

// Start launches the Signer process
func (s *SignerHarness) Start() error {
	// Check if the port is already in use (e.g., existing apsigner running)
	listener, err := net.Listen("tcp", "127.0.0.1:"+s.port)
	if err != nil {
		return fmt.Errorf("port %s already in use - stop existing apsigner before running integration tests", s.port)
	}
	_ = listener.Close()

	// Ensure it's built
	if err := s.Build(); err != nil {
		return err
	}

	// Create context for cancellation
	ctx, cancel := context.WithCancel(context.Background())
	s.cancelFunc = cancel

	// Create log file in build directory
	logPath := filepath.Join(s.buildDir, "aplane.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return fmt.Errorf("failed to create log file: %w", err)
	}

	// Prepare command - apsigner reads port from config.yaml
	binaryPath := filepath.Join(s.buildDir, "apsigner")
	s.cmd = exec.CommandContext(ctx, binaryPath)
	s.cmd.Dir = s.dataDir

	// Pass through environment (APSIGNER_DATA, TEST_PASSPHRASE already set)
	// Add DISABLE_MEMORY_LOCK for tests
	env := os.Environ()
	if s.omitTestPassphraseEnv {
		env = withoutEnvKey(env, "TEST_PASSPHRASE")
	}
	s.cmd.Env = append(
		env,
		fmt.Sprintf("APSIGNER_DATA=%s", s.dataDir),
		"DISABLE_MEMORY_LOCK=1",
	)

	// Capture stdout and stderr
	stdout, err := s.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	stderr, err := s.cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	// Start the process
	if err := s.cmd.Start(); err != nil {
		return fmt.Errorf("failed to start apsigner: %w", err)
	}

	// Wait closes the pipes, so it comes after both are read to their end.
	var captured sync.WaitGroup
	captured.Go(func() { s.captureOutput(logFile, stdout, "[STDOUT]") })
	captured.Go(func() { s.captureOutput(logFile, stderr, "[STDERR]") })
	cmd, exited := s.cmd, make(chan struct{})
	s.exited = exited
	go func() {
		defer close(exited)
		captured.Wait()
		s.exitErr = cmd.Wait()
		_ = logFile.Close()
	}()

	// Wait for it to be ready
	if err := s.WaitForReady(10 * time.Second); err != nil {
		_ = s.Stop()
		return fmt.Errorf("apsigner failed to start: %w", err)
	}

	s.t.Logf("Signer started on port %s", s.port)
	return nil
}

func withoutEnvKey(env []string, key string) []string {
	prefix := key + "="
	filtered := env[:0]
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

// Stop terminates the Signer process
func (s *SignerHarness) Stop() error {
	if s.exited == nil {
		return nil
	}

	s.tunnelMu.Lock()
	s.closeTunnelLocked()
	s.tunnelMu.Unlock()

	// Canceling the context kills the process.
	s.cancelFunc()
	select {
	case <-s.exited:
	case <-time.After(5 * time.Second):
		return fmt.Errorf("apsigner did not exit after it was killed")
	}

	s.t.Logf("Signer stopped")
	return nil
}

// WaitForReady waits for Signer to be ready to accept connections. One that
// exits first, or is not ready in time, is reported with its last output.
func (s *SignerHarness) WaitForReady(timeout time.Duration) error {
	deadline := time.After(timeout)
	url := fmt.Sprintf("http://localhost:%s/health", s.port)

	for {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}

		select {
		case <-s.exited:
			return fmt.Errorf("apsigner exited before it was ready (%v); its last output:\n%s", s.exitErr, s.lastOutput())
		case <-deadline:
			return fmt.Errorf("apsigner was not ready within %v; its last output:\n%s", timeout, s.lastOutput())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// lastOutput is the end of the log, enough to say why the signer stopped.
func (s *SignerHarness) lastOutput() string {
	logs, err := s.GetLogs()
	if err != nil {
		return err.Error()
	}
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	return strings.Join(lines[max(0, len(lines)-40):], "\n")
}

// GetURL returns a loopback URL that reaches this Signer's REST API through
// an SSH connection authenticated with the client identity configured in
// APCLIENT_DATA; a test-only forwarder carries each HTTP connection over its
// own channel. The connection is opened on first use and reopened when the
// previous one has dropped, for example after a signer restart.
func (s *SignerHarness) GetURL() string {
	s.t.Helper()
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	if s.tunnel != nil && s.tunnel.IsConnected() {
		return s.tunnelURL
	}
	s.closeTunnelLocked()

	clientDataDir := os.Getenv("APCLIENT_DATA")
	cfg, err := config.LoadConfig(clientDataDir)
	if err != nil {
		s.t.Fatalf("load client config for signer tunnel: %v", err)
	}
	_, endpoint, ok := cfg.Endpoints.SignerEndpoint()
	if !ok {
		s.t.Fatalf("client endpoint registry in %s has no default signer endpoint", clientDataDir)
	}
	sshCfg, err := config.ResolveClientEndpointSSH(endpoint)
	if err != nil {
		s.t.Fatalf("resolve client signer endpoint: %v", err)
	}
	client := sshtunnel.NewClient(sshCfg.Host, sshCfg.Port, sshCfg.IdentityFile, sshCfg.KnownHostsPath)
	if err := client.ConnectWithKey(context.Background()); err != nil {
		s.t.Fatalf("open signer tunnel with %s: %v", sshCfg.IdentityFile, err)
	}
	url, stop, err := sshtest.ForwardAPI(client)
	if err != nil {
		_ = client.Close()
		s.t.Fatalf("forward signer tunnel: %v", err)
	}
	s.tunnel, s.tunnelStop, s.tunnelURL = client, stop, url
	return s.tunnelURL
}

// LoopbackURL returns the signer's loopback REST listener, which carries no
// client identity and therefore answers only /health.
func (s *SignerHarness) LoopbackURL() string {
	return fmt.Sprintf("http://localhost:%s", s.port)
}

func (s *SignerHarness) closeTunnelLocked() {
	if s.tunnelStop != nil {
		s.tunnelStop()
	}
	if s.tunnel != nil {
		_ = s.tunnel.Close()
	}
	s.tunnel, s.tunnelStop, s.tunnelURL = nil, nil, ""
}

// GetWorkDir returns the data directory (APSIGNER_DATA)
func (s *SignerHarness) GetWorkDir() string {
	return s.dataDir
}

// captureOutput copies a pipe to the log, line by line, until its end.
func (s *SignerHarness) captureOutput(logFile *os.File, r io.Reader, prefix string) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		logLine := fmt.Sprintf("%s %s %s\n", time.Now().Format("15:04:05.000"), prefix, line)

		_, _ = logFile.WriteString(logLine)

		// Also log to test output in verbose mode
		if testing.Verbose() {
			s.t.Log(strings.TrimSpace(logLine))
		}
	}
}

// GetLogs returns the contents of the log file
func (s *SignerHarness) GetLogs() (string, error) {
	logPath := filepath.Join(s.buildDir, "aplane.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		return "", fmt.Errorf("failed to read log file: %w", err)
	}
	return string(data), nil
}

// logWaitTimeout bounds WaitForLog in the tests that check a line the
// daemon writes as it answers.
const logWaitTimeout = 10 * time.Second

// WaitForLog returns the log once it contains every one of want, or the log
// as it stands with an error after logWaitTimeout. The daemon's output
// reaches the log through goroutines reading its pipes (captureOutput), so a
// line it wrote before it answered a request, or before it exited, can land
// in the log after the test has seen the answer.
func (s *SignerHarness) WaitForLog(want ...string) (string, error) {
	deadline := time.Now().Add(logWaitTimeout)
	for {
		logs, err := s.GetLogs()
		if err == nil && containsAll(logs, want) {
			return logs, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return "", err
			}
			return logs, fmt.Errorf("signer log did not show %q within %v", want, logWaitTimeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func containsAll(s string, want []string) bool {
	for _, w := range want {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}
