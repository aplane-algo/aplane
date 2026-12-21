// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ErrHostKeyMismatch marks a remote SSH host key that differs from an
// existing known_hosts pin. Callers must treat this as possible interception,
// not as an ordinary unreachable or unenrolled endpoint.
var (
	ErrHostKeyMismatch = errors.New("SSH host key mismatch")
	ErrUnknownHostKey  = errors.New("unknown SSH host key")
	ErrKnownHostsFile  = errors.New("invalid SSH known_hosts file")
	// ErrKeyNotEnrolled marks an SSH handshake the node refused because the
	// client's key is not enrolled there (or was revoked). The client's key
	// is its only credential, so this is the one authentication failure.
	ErrKeyNotEnrolled = errors.New("SSH key not enrolled at this node")
)

// classifyHandshakeError marks an authentication refusal with
// ErrKeyNotEnrolled. The SSH library reports it only as text.
func classifyHandshakeError(err error) error {
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		return fmt.Errorf("%w: %w", ErrKeyNotEnrolled, err)
	}
	return err
}

// logger returns the SSH client's logger. It is made at each call, because a
// logger kept from package initialization would miss the handler the host installs.
func logger() *slog.Logger {
	return slog.With("component", "ssh")
}

// IdentityCreated describes an identity key generated while connecting.
type IdentityCreated struct {
	Path        string
	Fingerprint string
}

// HostKeyApprovalTimeoutNotice is shared by the shell and console prompts.
func HostKeyApprovalTimeoutNotice() string {
	return fmt.Sprintf("Timeout %.0f seconds", sshHandshakeTimeout.Seconds())
}

type keepaliveStopSignal struct {
	ch   chan struct{}
	once sync.Once
}

func newKeepaliveStopSignal() *keepaliveStopSignal {
	return &keepaliveStopSignal{ch: make(chan struct{})}
}

func (s *keepaliveStopSignal) done() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.ch
}

func (s *keepaliveStopSignal) stop() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		close(s.ch)
	})
}

// HostKeyApprovalHandler is called when connecting to an unknown SSH server. It
// owns the prompt: it should show the user the host, the fingerprint, and
// HostKeyApprovalTimeoutNotice, and return true if the server is trusted.
type HostKeyApprovalHandler func(host string, fingerprint string) (bool, error)

// Client is an SSH connection to a node, authenticated by the client's
// enrolled key. It opens a channel to the node's REST API for each HTTP
// connection (DialSignerAPI); nothing listens on this machine, so no other
// local process can use the client's identity.
type Client struct {
	host    string // remote host
	sshPort int    // SSH port on remote host

	sshClient *ssh.Client

	identityFile      string
	identityRequired  bool // RequireIdentityFile: no created identity, no SSH agent
	knownHostsPath    string
	hostKeyApproval   HostKeyApprovalHandler // Callback for TOFU host key approval
	onEnrollmentStart func(string)
	onIdentityCreated func(IdentityCreated)

	mu        sync.Mutex
	connected bool
	closeChan chan struct{}
	// hostKeyFingerprint is the host key the last handshake accepted.
	hostKeyFingerprint string

	// Connection monitoring
	keepaliveInterval time.Duration        // Tests may shorten keepaliveInterval
	keepaliveTimeout  time.Duration        // Tests may shorten keepaliveReplyTimeout
	keepaliveStop     *keepaliveStopSignal // Signal to stop keepalive goroutine
	onDisconnect      func()               // Callback when connection dies
	disconnectReason  string               // Set by server before closing (e.g. "key-revoked")
	interceptDone     chan struct{}        // Closed once the global-request interceptor has drained
}

// DisconnectReasonKeyRevoked is the disconnect reason recorded when the server
// closed the connection because the client's key was revoked.
const DisconnectReasonKeyRevoked = "key-revoked"

// DisconnectReasonConnectionLimit is the disconnect reason recorded when the
// server closed the connection because an authenticated connection limit was
// reached.
const DisconnectReasonConnectionLimit = "connection-limit"

// forwardedAPIAddress is the destination named in every direct-tcpip channel
// request. The server (see handleChannel) checks only that the address is
// loopback and always dials its own REST listener, so the port here is
// nominal: a client never chooses the remote port.
const forwardedAPIAddress = "127.0.0.1:11270"

// NewClient creates a new SSH tunnel client.
// host: remote host address
// sshPort: SSH port on remote host
// identityFile: path to SSH private key (optional; if empty, use SSH agent)
// knownHostsPath: path to known_hosts file
func NewClient(host string, sshPort int, identityFile, knownHostsPath string) *Client {
	return &Client{
		host:              host,
		sshPort:           sshPort,
		identityFile:      identityFile,
		knownHostsPath:    knownHostsPath,
		closeChan:         make(chan struct{}),
		keepaliveInterval: keepaliveInterval,
		keepaliveTimeout:  keepaliveReplyTimeout,
		keepaliveStop:     newKeepaliveStopSignal(),
	}
}

// SetDisconnectCallback sets a callback to be called when the connection dies
func (c *Client) SetDisconnectCallback(callback func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onDisconnect = callback
}

// SetIdentityCreatedCallback sets a callback for when connecting generates a new
// identity key, so the host can announce it. Without one, it is logged as a warning.
func (c *Client) SetIdentityCreatedCallback(callback func(IdentityCreated)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onIdentityCreated = callback
}

// RequireIdentityFile makes the identity file the client's only credential:
// when it is missing, or none is configured, connecting and enrolling fail
// with ErrNoIdentityKey. By default a missing file is created and a client
// with no identity file offers the SSH agent's keys. It exists for a client
// whose key an explicit step creates and enrolls in one role (apdeploy's init
// and enroll): such a client must never offer, or ask a node to enroll, a key
// it did not make for that purpose, one created by accident at a mistyped
// path or held by the user's SSH agent.
func (c *Client) RequireIdentityFile() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.identityRequired = true
}

// SetHostKeyApprovalHandler sets a callback for TOFU host key approval.
// When connecting to an unknown server, this handler will be called to prompt
// the user. If approved, the host key is saved to known_hosts.
func (c *Client) SetHostKeyApprovalHandler(handler HostKeyApprovalHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hostKeyApproval = handler
}

// HostKeyFingerprint returns the SHA256 fingerprint of the host key the last
// handshake accepted, pinned in known_hosts or approved then, or "" when no
// handshake has accepted one. A server that went on to refuse the client's
// key had its host key accepted first.
func (c *Client) HostKeyFingerprint() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hostKeyFingerprint
}

// SetEnrollmentStartCallback sets a callback for enrollment after the SSH
// session starts the remote enroll command. Its argument is the complete
// SHA256 fingerprint of the client key used for authentication.
func (c *Client) SetEnrollmentStartCallback(callback func(string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onEnrollmentStart = callback
}

// ConnectWithKey establishes an SSH connection authenticated by the client's
// enrolled key. The server is authenticated by its host key against
// known_hosts; no other credential is involved.
func (c *Client) ConnectWithKey(ctx context.Context) error {
	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		return fmt.Errorf("already connected")
	}
	c.resetCloseSignalLocked()
	c.mu.Unlock()

	authMethod, agentConn, err := c.authMethod(nil)
	if err != nil {
		return err
	}
	if agentConn != nil {
		// The agent's keys only authenticate, and the handshake is over
		// when ConnectWithKey returns.
		defer func() { _ = agentConn.Close() }()
	}

	hostKeyCallback, err := c.hostKeyCallback()
	if err != nil {
		return err
	}

	config := &ssh.ClientConfig{
		User:            productSSHUsername,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: hostKeyCallback,
		Timeout:         sshHandshakeTimeout,
	}

	// Connect to SSH server
	addr := net.JoinHostPort(c.host, fmt.Sprint(c.sshPort))

	// Clear any disconnect reason from a prior connection before dialing so a
	// server notice sent immediately after the handshake (for example key
	// revocation or a connection-limit refusal) cannot be overwritten here.
	c.mu.Lock()
	c.disconnectReason = ""
	c.mu.Unlock()

	sshClient, interceptDone, err := c.dialAndIntercept(ctx, "tcp", addr, config)
	if err != nil {
		return fmt.Errorf("SSH connection failed: %w", classifyHandshakeError(err))
	}

	c.mu.Lock()
	c.sshClient = sshClient
	c.interceptDone = interceptDone
	c.connected = true
	// Recreate keepaliveStop in case this is a reconnection.
	keepaliveStop := newKeepaliveStopSignal()
	c.keepaliveStop = keepaliveStop
	c.mu.Unlock()

	// Start connection monitoring
	go c.monitorConnection(ctx, sshClient, keepaliveStop)

	return nil
}

// authMethod is the client's credential: the SSH agent's keys when it has no
// identity file, otherwise the identity file, created when it is missing. The
// identity file is the key the node enrolled, so failing to create it is an
// error, never a switch to the agent's keys, which would offer (and could
// enroll) a key the user never meant for aplane. When another process
// created the file first, the key it wrote is used. Under
// RequireIdentityFile the file must exist and nothing else is used.
func (c *Client) authMethod(onSigned func(string)) (ssh.AuthMethod, net.Conn, error) {
	c.mu.Lock()
	identityRequired := c.identityRequired
	c.mu.Unlock()
	if c.identityFile == "" {
		if identityRequired {
			return nil, nil, fmt.Errorf("%w: no identity file is configured", ErrNoIdentityKey)
		}
		return c.agentAuthMethod(onSigned)
	}
	identityPath := expandUserPath(c.identityFile)
	keyData, err := readKeyFile(identityPath)
	if os.IsNotExist(err) {
		if identityRequired {
			return nil, nil, fmt.Errorf("%w: %s", ErrNoIdentityKey, identityPath)
		}
		signer, genErr := c.generateIdentityKey(identityPath)
		if genErr == nil {
			return ssh.PublicKeys(observeAuthSigner(signer, onSigned)), nil, nil
		}
		if !errors.Is(genErr, fs.ErrExist) {
			return nil, nil, fmt.Errorf("create SSH identity %s: %w", identityPath, genErr)
		}
		keyData, err = readKeyFile(identityPath)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read SSH identity file %s: %w", identityPath, err)
	}
	// The signer keeps x/crypto/ssh's own copy of the key.
	defer crypto.ZeroBytes(keyData)
	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		if _, ok := err.(*ssh.PassphraseMissingError); ok {
			return nil, nil, fmt.Errorf("%w: %s; use an unencrypted key", ErrIdentityKeyEncrypted, identityPath)
		}
		return nil, nil, fmt.Errorf("failed to parse SSH identity file %s: %w", identityPath, err)
	}
	return ssh.PublicKeys(observeAuthSigner(signer, onSigned)), nil, nil
}

func (c *Client) generateIdentityKey(path string) (ssh.Signer, error) {
	signer, err := createKeyFile(path)
	if err != nil {
		return nil, err
	}
	c.announceIdentityCreated(IdentityCreated{Path: path, Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())})

	return signer, nil
}

func (c *Client) announceIdentityCreated(created IdentityCreated) {
	c.mu.Lock()
	callback := c.onIdentityCreated
	c.mu.Unlock()
	if callback != nil {
		callback(created)
		return
	}
	logger().Warn("generated a new SSH identity key", "path", created.Path, "fingerprint", created.Fingerprint)
}

func (c *Client) agentAuthMethod(onSigned func(string)) (ssh.AuthMethod, net.Conn, error) {
	agentSock := os.Getenv("SSH_AUTH_SOCK")
	if agentSock == "" {
		return nil, nil, fmt.Errorf("no SSH identity file configured and SSH_AUTH_SOCK is not set")
	}

	conn, err := net.Dial("unix", agentSock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to SSH agent: %w", err)
	}

	agentClient := agent.NewClient(conn)
	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		signers, err := agentClient.Signers()
		if err != nil {
			return nil, err
		}
		for i, signer := range signers {
			signers[i] = observeAuthSigner(signer, onSigned)
		}
		return signers, nil
	}), conn, nil
}

func (c *Client) hostKeyCallback() (ssh.HostKeyCallback, error) {
	if c.knownHostsPath == "" {
		return nil, fmt.Errorf("known_hosts path is empty")
	}
	knownHostsPath := expandUserPath(c.knownHostsPath)

	// Try to load existing known_hosts file
	var existingCallback ssh.HostKeyCallback
	if _, err := os.Stat(knownHostsPath); err == nil {
		callback, err := knownhosts.New(knownHostsPath)
		if err != nil {
			return nil, fmt.Errorf("%w %s: %v", ErrKnownHostsFile, knownHostsPath, err)
		}
		existingCallback = callback
	}
	// The callback runs at every key exchange of the connection, rekeys
	// included, but known_hosts was read before the first one. So the host
	// key the user approves is remembered here: a later exchange accepts that
	// key and nothing else, and the user is asked at most once.
	var (
		approvalMu  sync.Mutex
		prompted    bool
		approvedKey []byte
	)

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		accept := func() error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.hostKeyFingerprint = fingerprint
			return nil
		}

		approvalMu.Lock()
		defer approvalMu.Unlock()
		if approvedKey != nil {
			if bytes.Equal(key.Marshal(), approvedKey) {
				return accept()
			}
			return fmt.Errorf("%w for %s: the key changed after it was approved (possible MITM attack)", ErrHostKeyMismatch, hostname)
		}

		// Check against existing known_hosts if available
		if existingCallback != nil {
			err := existingCallback(hostname, remote, key)
			if err == nil {
				return accept() // Host is known and key matches
			}
			if keyErr, ok := err.(*knownhosts.KeyError); ok {
				if len(keyErr.Want) > 0 {
					// Key mismatch - this is a security issue, don't allow TOFU
					return fmt.Errorf("%w for %s (possible MITM attack)", ErrHostKeyMismatch, hostname)
				}
				// Host not in known_hosts - fall through to TOFU
			} else {
				return err
			}
		}

		// Unknown host - attempt TOFU
		c.mu.Lock()
		handler := c.hostKeyApproval
		c.mu.Unlock()

		if handler == nil {
			return fmt.Errorf("%w %s (key %s); add it to %s or set approval handler", ErrUnknownHostKey, hostname, fingerprint, knownHostsPath)
		}

		// Prompt user for approval (only once per connection attempt)
		if prompted {
			return fmt.Errorf("host key rejected by user")
		}
		prompted = true
		approved, approvalErr := handler(hostname, fingerprint)
		if approvalErr != nil {
			return fmt.Errorf("host key approval failed: %w", approvalErr)
		}
		if !approved {
			return fmt.Errorf("host key rejected by user")
		}

		// Save to known_hosts
		if err := c.saveHostKey(knownHostsPath, hostname, key); err != nil {
			return fmt.Errorf("failed to save host key: %w", err)
		}
		logger().Info("host key saved", "path", knownHostsPath)
		approvedKey = key.Marshal()

		return accept()
	}, nil
}

func (c *Client) resetCloseSignalLocked() {
	select {
	case <-c.closeChan:
		c.closeChan = make(chan struct{})
	default:
	}
}

// saveHostKey appends a host key to the known_hosts file.
func (c *Client) saveHostKey(knownHostsPath, hostname string, key ssh.PublicKey) error {
	// Ensure directory exists
	dir := filepath.Dir(knownHostsPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
	}

	// Format the known_hosts line
	// Format: hostname key-type base64-key
	line := knownhosts.Line([]string{hostname}, key)

	// Append to file
	f, err := os.OpenFile(knownHostsPath, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("failed to open known_hosts: %w", err)
	}

	unterminated, err := lacksFinalNewline(f)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to read known_hosts: %w", err)
	}
	if unterminated {
		// The pin would otherwise end a comment or another host's line.
		line = "\n" + line
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write host key: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to save known_hosts: %w", err)
	}

	return nil
}

// lacksFinalNewline reports whether a file's last line does not end.
func lacksFinalNewline(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

func expandUserPath(path string) string {
	if path == "" || !strings.HasPrefix(path, "~") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return home + path[1:]
	}
	return path
}

// Close closes the SSH connection.
func (c *Client) Close() error {
	c.mu.Lock()

	// Prevent double-close
	select {
	case <-c.closeChan:
		// Already closed
		c.mu.Unlock()
		return nil
	default:
		close(c.closeChan)
	}

	keepaliveStop := c.keepaliveStop

	c.mu.Unlock()

	// Stop keepalive monitoring
	keepaliveStop.stop()

	var errs []error

	c.mu.Lock()
	if c.sshClient != nil {
		if err := c.sshClient.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close SSH client: %w", err))
		}
		c.sshClient = nil
	}

	c.connected = false
	c.mu.Unlock()

	if len(errs) > 0 {
		return fmt.Errorf("errors during close: %v", errs)
	}

	return nil
}

// IsConnected returns true if the client is currently connected
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// DialSignerAPI opens one context-bounded SSH channel to the node's REST
// API. Callers cannot select another remote destination through this method.
func (c *Client) DialSignerAPI(ctx context.Context) (net.Conn, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context is required")
	}
	c.mu.Lock()
	sshClient := c.sshClient
	connected := c.connected
	c.mu.Unlock()

	if !connected || sshClient == nil {
		return nil, fmt.Errorf("not connected")
	}
	return sshClient.DialContext(ctx, "tcp", forwardedAPIAddress)
}

// EnrollmentResult is a node's answer to an enroll session: the client
// key's fingerprint and whether the request now waits for the operator
// (Pending) or the key was already enrolled.
type EnrollmentResult struct {
	Fingerprint string
	Pending     bool
}

// RequestEnrollment connects as the enrollment user and asks the node to
// enroll this client's key in role, with an optional display label. It is a
// one-shot operation: connect, submit, receive the answer, disconnect. The
// request is recorded for the operator to approve later; the client learns
// the outcome by connecting. No credential is returned: the key is the
// credential.
func (c *Client) RequestEnrollment(ctx context.Context, role auth.Role, label string) (EnrollmentResult, error) {
	var none EnrollmentResult
	if ctx == nil {
		ctx = context.Background()
	}
	command, ok := enrollmentCommandLine(role, label)
	if !ok {
		return none, fmt.Errorf("%w: %q", errUnknownEnrollmentRole, role)
	}
	// The label is checked as it is sent, so a client refuses what the
	// server would.
	if !validEnrollmentLabel(label) {
		return none, errInvalidEnrollmentLabel
	}
	var clientFingerprint string
	authMethod, agentConn, err := c.authMethod(func(fingerprint string) { clientFingerprint = fingerprint })
	if err != nil {
		return none, err
	}
	if agentConn != nil {
		defer func() { _ = agentConn.Close() }()
	}

	hostKeyCallback, err := c.hostKeyCallback()
	if err != nil {
		return none, err
	}

	config := &ssh.ClientConfig{
		User:            enrollmentSSHUsername,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: hostKeyCallback,
		Timeout:         sshHandshakeTimeout,
	}

	// Connect to SSH server
	addr := net.JoinHostPort(c.host, fmt.Sprint(c.sshPort))
	sshClient, err := dialWithContext(ctx, "tcp", addr, config)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			// The enrollment username accepts any key of a supported type,
			// so a refusal here is a key-type problem, not enrollment.
			return none, fmt.Errorf("SSH connection failed: %w (client access accepts %s keys)", err, clientKeyRequirement)
		}
		return none, fmt.Errorf("SSH connection failed: %w", err)
	}
	defer func() { _ = sshClient.Close() }()

	// A server can let a client in without asking for a key. Its answer then
	// names no key this client used.
	if clientFingerprint == "" {
		return none, errors.New("the server did not authenticate this client's SSH key")
	}

	// Open a session channel
	session, err := sshClient.NewSession()
	if err != nil {
		return none, fmt.Errorf("failed to create session: %w", err)
	}
	defer func() { _ = session.Close() }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = session.Close()
		_ = sshClient.Close()
	})
	defer stopCancel()

	// The server writes every reply, an ERROR line included, to stdout.
	stdout, err := session.StdoutPipe()
	if err != nil {
		return none, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	if err := session.Start(command); err != nil {
		if ctx.Err() != nil {
			return none, ctx.Err()
		}
		return none, fmt.Errorf("failed to start enrollment: %w", err)
	}
	c.mu.Lock()
	onEnrollmentStart := c.onEnrollmentStart
	c.mu.Unlock()
	if onEnrollmentStart != nil {
		onEnrollmentStart(clientFingerprint)
	}

	output, err := io.ReadAll(io.LimitReader(stdout, maxEnrollmentReplyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return none, ctx.Err()
		}
		return none, fmt.Errorf("failed to read response: %w", err)
	}
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	if len(output) > maxEnrollmentReplyBytes {
		// No Wait: a server that streams without end may never exit. The
		// deferred closes end the session.
		return none, fmt.Errorf("enrollment response exceeded %d bytes", maxEnrollmentReplyBytes)
	}

	// Wait for command to complete
	if err := session.Wait(); err != nil {
		if ctx.Err() != nil {
			return none, ctx.Err()
		}
		if errMsg := strings.TrimSpace(string(output)); errMsg != "" {
			return none, fmt.Errorf("%s", safeEnrollmentText(errMsg))
		}
		// An exit signal's name and message are the server's text too.
		return none, fmt.Errorf("enrollment failed: %s", safeEnrollmentText(err.Error()))
	}

	reply := strings.TrimSpace(string(output))
	var result EnrollmentResult
	switch {
	case strings.HasPrefix(reply, "pending "):
		result = EnrollmentResult{Fingerprint: strings.TrimPrefix(reply, "pending "), Pending: true}
	case strings.HasPrefix(reply, "enrolled "):
		result = EnrollmentResult{Fingerprint: strings.TrimPrefix(reply, "enrolled ")}
	}
	if result.Fingerprint == "" {
		return none, fmt.Errorf("unexpected enrollment response: %s", quoteClientText(reply))
	}
	if result.Fingerprint != clientFingerprint {
		return none, fmt.Errorf("server answered for %s, but this client authenticated with %s", safeEnrollmentText(result.Fingerprint), clientFingerprint)
	}
	return result, nil
}

const (
	// maxEnrollmentReplyBytes caps stdout read from an enrollment session.
	// Legitimate replies are a single status line ("pending SHA256:...",
	// "enrolled SHA256:...") or a short ERROR line.
	maxEnrollmentReplyBytes = 4096
	// maxEnrollmentErrorBytes caps untrusted server text surfaced in an
	// enrollment error message.
	maxEnrollmentErrorBytes = 256
)

// safeEnrollmentText escapes non-printing characters without adding quotes
// (the server already quotes its ERROR text) and caps length at a valid rune
// boundary so an escape sequence is never sliced in half.
func safeEnrollmentText(s string) string {
	escaped := termsafe.Line(s)
	if len(escaped) <= maxEnrollmentErrorBytes {
		return escaped
	}
	var b strings.Builder
	b.Grow(maxEnrollmentErrorBytes + 3)
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		piece := termsafe.Line(s[i : i+size])
		if b.Len()+len(piece) > maxEnrollmentErrorBytes {
			break
		}
		b.WriteString(piece)
		i += size
	}
	return b.String() + "..."
}

// errUnknownEnrollmentRole refuses an enrollment request for a role that no
// verb in enrollVerbs asks for.
var errUnknownEnrollmentRole = errors.New("no enrollment command asks for this role")

// enrollmentCommandLine renders the exec command that asks for role: its verb
// in enrollVerbs, the table the server reads the command with, then the label
// if there is one. It reports false for a role with no verb.
func enrollmentCommandLine(role auth.Role, label string) (string, bool) {
	for verb, verbRole := range enrollVerbs {
		if verbRole == role {
			if label == "" {
				return verb, true
			}
			return verb + " " + label, true
		}
	}
	return "", false
}

// monitorConnection monitors the SSH connection and detects when it dies
// It runs two detection mechanisms:
//  1. SSH keepalive pings every keepaliveInterval; a ping with no reply within
//     keepaliveTimeout closes the connection (detects a server that went
//     silent: a partition, a suspended VM)
//  2. Wait for SSH connection to close (detects server shutdown)
func (c *Client) monitorConnection(ctx context.Context, sshClient *ssh.Client, keepaliveStop *keepaliveStopSignal) {
	// Start keepalive goroutine
	keepaliveDone := make(chan struct{})
	go func() {
		defer close(keepaliveDone)
		defer func() {
			if r := recover(); r != nil {
				logger().Error("keepalive goroutine panic", "panic", r)
				c.handleDisconnect()
			}
		}()
		ticker := time.NewTicker(c.keepaliveInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-keepaliveStop.done():
				return
			case <-ticker.C:
				// SendRequest waits for the reply until the connection closes,
				// which TCP may take many minutes to notice, so it runs aside
				// and the reply is awaited under a timer, as the server's
				// monitorClientConnection does. Closing the connection
				// unblocks it.
				replied := make(chan error, 1)
				go func() {
					_, _, err := sshClient.SendRequest("keepalive@openssh.com", true, nil)
					replied <- err
				}()
				select {
				case err := <-replied:
					if err != nil {
						// Connection is dead
						logger().Warn("keepalive failed", "error", err)
						c.handleDisconnect()
						return
					}
				case <-time.After(c.keepaliveTimeout):
					logger().Warn("no keepalive reply; closing the connection", "timeout", c.keepaliveTimeout)
					_ = sshClient.Close()
					c.handleDisconnect()
					return
				case <-ctx.Done():
					return
				case <-keepaliveStop.done():
					return
				}
			}
		}
	}()

	// Wait for SSH connection to close (blocks until connection dies)
	// This detects server-side shutdowns
	if err := sshClient.Wait(); err != nil {
		select {
		case <-c.closeChan:
			// Local shutdown path: suppress expected "use of closed network connection" noise.
		default:
			logConnectionError(err)
		}
	}

	// Stop keepalive goroutine
	keepaliveStop.stop()
	<-keepaliveDone

	// The server's revocation notice precedes its close on the wire, and
	// the SSH mux closes the request stream before Wait returns, so the
	// interceptor is about to finish; wait for it so the disconnect reason
	// is in place before the callback reads it.
	c.mu.Lock()
	interceptDone := c.interceptDone
	c.mu.Unlock()
	if interceptDone != nil {
		select {
		case <-interceptDone:
		case <-time.After(time.Second):
		}
	}

	// Handle disconnection
	c.handleDisconnect()
}

// logConnectionError reports why a connection ended, if that says anything: EOF is
// just how a remote close looks, and handleDisconnect reports the close itself.
func logConnectionError(err error) {
	if errors.Is(err, io.EOF) {
		logger().Debug("connection closed", "error", err)
		return
	}
	logger().Warn("connection closed", "error", err)
}

// DisconnectReason returns the server-sent disconnect reason recorded for this
// connection (such as DisconnectReasonKeyRevoked or
// DisconnectReasonConnectionLimit), or "" if none was received.
func (c *Client) DisconnectReason() string {
	c.mu.Lock()
	connected := c.connected
	interceptDone := c.interceptDone
	reason := c.disconnectReason
	c.mu.Unlock()
	if !connected && reason == "" && interceptDone != nil {
		select {
		case <-interceptDone:
		case <-time.After(time.Second):
		}
		c.mu.Lock()
		reason = c.disconnectReason
		c.mu.Unlock()
	}
	return reason
}

// handleDisconnect is called when the connection dies
func (c *Client) handleDisconnect() {
	c.mu.Lock()
	wasConnected := c.connected
	c.connected = false
	callback := c.onDisconnect
	reason := c.disconnectReason
	c.mu.Unlock()

	// Only report once. A local Close has already cleared connected, so this is the
	// remote side going away. Not every connection has a callback: a cosigner
	// connection doesn't, and its loss must still be reported.
	if !wasConnected {
		return
	}
	switch reason {
	case DisconnectReasonKeyRevoked:
		logger().Warn("disconnected: this client's key was revoked by the signer")
	case DisconnectReasonConnectionLimit:
		logger().Warn("disconnected: signer connection limit reached")
	default:
		logger().Warn("connection closed by remote server")
	}
	if callback != nil {
		callback()
	}
}

// dialAndIntercept connects to the SSH server and answers its global requests
// (interceptGlobalRequests). The returned channel closes once the request
// stream is drained, which the SSH mux closes when the connection ends.
func (c *Client) dialAndIntercept(ctx context.Context, network, addr string, config *ssh.ClientConfig) (*ssh.Client, chan struct{}, error) {
	sshConn, chans, reqs, err := dialSSHHandshake(ctx, network, addr, config)
	if err != nil {
		return nil, nil, err
	}

	// ssh.NewClient only refuses the requests it is given, so the interceptor
	// answers them all and NewClient gets none.
	noReqs := make(chan *ssh.Request)
	close(noReqs)
	done := c.interceptGlobalRequests(reqs)
	return ssh.NewClient(sshConn, chans, noReqs), done, nil
}

// interceptGlobalRequests answers the server's global requests, recording
// revocation and connection-limit notices and refusing the rest. It drains
// reqs until the SSH connection ends, since the mux stalls once its 16-slot
// channel fills; the returned channel closes when that is done.
func (c *Client) interceptGlobalRequests(reqs <-chan *ssh.Request) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for req := range reqs {
			reason := ""
			switch req.Type {
			case RevokedRequestType:
				reason = DisconnectReasonKeyRevoked
			case ConnectionLimitRequestType:
				reason = DisconnectReasonConnectionLimit
			}
			if reason != "" {
				c.mu.Lock()
				c.disconnectReason = reason
				c.mu.Unlock()
			}
			_ = req.Reply(reason != "", nil)
		}
	}()
	return done
}

// dialWithContext connects to SSH server with context support
func dialWithContext(ctx context.Context, network, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	c, chans, reqs, err := dialSSHHandshake(ctx, network, addr, config)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// dialSSHHandshake bounds TCP dialing and authentication together. Cancellation
// closes the socket, including when a read is already blocked. Successful
// connections detach from this setup lifetime before being returned.
func dialSSHHandshake(ctx context.Context, network, addr string, config *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = sshHandshakeTimeout
	}
	setupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialNetwork, dialAddr := sshDialTarget(network, addr)
	conn, err := (&net.Dialer{}).DialContext(setupCtx, dialNetwork, dialAddr)
	if err != nil {
		return nil, nil, nil, err
	}
	stop := context.AfterFunc(setupCtx, func() { _ = conn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	detached := stop()
	if err != nil || !detached || setupCtx.Err() != nil {
		_ = conn.Close()
		if setupCtx.Err() != nil {
			err = setupCtx.Err()
		}
		if err == nil {
			err = context.Canceled
		}
		return nil, nil, nil, err
	}
	return sshConn, chans, reqs, nil
}

func sshDialTarget(network, addr string) (string, string) {
	if network != "tcp" {
		return network, addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return network, addr
	}
	if strings.EqualFold(host, "localhost") {
		return "tcp4", net.JoinHostPort("127.0.0.1", port)
	}
	return network, addr
}
