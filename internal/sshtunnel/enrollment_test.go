// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/auth"
)

func TestParseExecCommandRejectsOversizedLength(t *testing.T) {
	if command, ok := parseExecCommand([]byte{0xff, 0xff, 0xff, 0xff}); ok {
		t.Fatalf("parseExecCommand() = (%q, true), want rejection", command)
	}
	if command, ok := parseExecCommand([]byte{0, 0, 0, 9, 'p'}); ok {
		t.Fatalf("parseExecCommand(short payload) = (%q, true), want rejection", command)
	}
	command, ok := parseExecCommand([]byte{0, 0, 0, 9, 'p', 'r', 'o', 'v', 'i', 's', 'i', 'o', 'n'})
	if !ok || command != "provision" {
		t.Fatalf("parseExecCommand(valid) = (%q, %v), want provision true", command, ok)
	}
}

func TestEnrollmentPublicKeyHandlesMissingPermissions(t *testing.T) {
	if _, ok := enrollmentPublicKey(nil); ok {
		t.Fatal("enrollmentPublicKey(nil) reported a key")
	}
	if _, ok := enrollmentPublicKey(&ssh.Permissions{}); ok {
		t.Fatal("enrollmentPublicKey(empty extensions) reported a key")
	}
	if _, ok := enrollmentPublicKey(&ssh.Permissions{Extensions: map[string]string{"public_key": "not a key"}}); ok {
		t.Fatal("enrollmentPublicKey(malformed) reported a key")
	}
	_, pub := generateClientKey(t)
	key, ok := enrollmentPublicKey(&ssh.Permissions{Extensions: map[string]string{"public_key": string(ssh.MarshalAuthorizedKey(pub))}})
	if !ok || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(pub) {
		t.Fatalf("enrollmentPublicKey() = %v, %v", key, ok)
	}
}

func TestParseEnrollmentCommand(t *testing.T) {
	tests := []struct {
		command string
		role    auth.Role
		label   string
		ok      bool
	}{
		{"enroll", auth.RoleClient, "", true},
		{"enroll laptop", auth.RoleClient, "laptop", true},
		{"enroll-agent", auth.RoleAgent, "", true},
		{"enroll-agent builder one", auth.RoleAgent, "builder one", true},
		// The label is returned as sent; it is checked, and trimmed, when the
		// request is admitted, which refuses it with a reason
		// (validEnrollmentLabel).
		{"enroll  padded label ", auth.RoleClient, " padded label ", true},
		{"enroll ", auth.RoleClient, "", true},
		{"enroll    ", auth.RoleClient, "   ", true},
		{"enrollx", "", "", false},
		{"enroll-agentx", "", "", false},
		{"enroll-client", "", "", false},
		{"enroll-admin", "", "", false},
		{"provision", "", "", false},
		{"enroll bad\x1bescape", auth.RoleClient, "bad\x1bescape", true},
		{"enroll " + strings.Repeat("a", MaxEnrollmentLabelBytes+1), auth.RoleClient, strings.Repeat("a", MaxEnrollmentLabelBytes+1), true},
	}
	for _, tt := range tests {
		role, label, ok := parseEnrollmentCommand(tt.command)
		if ok != tt.ok || role != tt.role || label != tt.label {
			t.Fatalf("parseEnrollmentCommand(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.command, role, label, ok, tt.role, tt.label, tt.ok)
		}
	}
	// Every role has exactly one verb, the one the client sends for it
	// (enrollmentCommandLine), and every verb a role.
	verbs := map[auth.Role]int{}
	for verb, role := range enrollVerbs {
		if !role.Known() {
			t.Errorf("verb %q asks for the unknown role %q", verb, role)
		}
		verbs[role]++
	}
	for _, role := range auth.Roles() {
		if verbs[role] != 1 {
			t.Errorf("role %q has %d enroll verbs, want 1", role, verbs[role])
		}
	}
}

// The client asks for a role with that role's verb, which the server reads
// back as the same role, followed by the label if there is one. A role with
// no verb has no command.
func TestEnrollmentCommandLineNamesTheRole(t *testing.T) {
	for _, tt := range []struct {
		role    auth.Role
		label   string
		command string
	}{
		{auth.RoleClient, "", "enroll"},
		{auth.RoleClient, "laptop", "enroll laptop"},
		{auth.RoleAgent, "", "enroll-agent"},
		{auth.RoleAgent, "builder one", "enroll-agent builder one"},
	} {
		command, ok := enrollmentCommandLine(tt.role, tt.label)
		if !ok || command != tt.command {
			t.Errorf("enrollmentCommandLine(%q, %q) = %q, %v; want %q", tt.role, tt.label, command, ok, tt.command)
		}
	}
	for _, role := range auth.Roles() {
		command, ok := enrollmentCommandLine(role, "builder")
		parsedRole, label, parsed := parseEnrollmentCommand(command)
		if !ok || !parsed || parsedRole != role || label != "builder" {
			t.Errorf("role %q: command %q, %v reads back as (%q, %q, %v)", role, command, ok, parsedRole, label, parsed)
		}
	}
	for _, role := range []auth.Role{"", "admin", "Client", "client ", "enroll"} {
		if command, ok := enrollmentCommandLine(role, ""); ok {
			t.Errorf("enrollmentCommandLine(%q) = %q, want no command", role, command)
		}
	}
}

// RequestEnrollment asks the node for the role it is given: for each role,
// the node records a request for that role, with the label.
func TestRequestEnrollmentAsksForTheRoleGiven(t *testing.T) {
	for _, role := range auth.Roles() {
		t.Run(string(role), func(t *testing.T) {
			srv, dir := testServer(t)
			asked := make(chan string, 1)
			setEnrollmentHooks(srv, EnrollmentHooks{Request: func(key ssh.PublicKey, role auth.Role, label, _ string) (bool, error) {
				asked <- ssh.FingerprintSHA256(key) + " " + string(role) + " " + label
				return true, nil
			}})
			host, port, known := startServer(t, srv, dir)
			_, public, identity := generateClientIdentityFile(t, dir)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			result, err := NewClient(host, port, identity, known).RequestEnrollment(ctx, role, "builder")
			if err != nil || !result.Pending || result.Fingerprint != ssh.FingerprintSHA256(public) {
				t.Fatalf("RequestEnrollment() = %+v, %v; want a pending request for this key", result, err)
			}
			select {
			case got := <-asked:
				if want := ssh.FingerprintSHA256(public) + " " + string(role) + " builder"; got != want {
					t.Fatalf("node recorded %q, want %q", got, want)
				}
			default:
				t.Fatal("node recorded no request")
			}
		})
	}
}

// A role no verb asks for is refused before anything is done: no
// connection is made and no identity is created.
func TestRequestEnrollmentRefusesAnUnknownRole(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var dials atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()
	host, port := splitHostPort(t, listener.Addr().String())
	dir := t.TempDir()
	identity := filepath.Join(dir, "id_ed25519")
	for _, role := range []auth.Role{"", "admin", "Client", "client "} {
		client := NewClient(host, port, identity, filepath.Join(dir, "known_hosts"))
		result, err := client.RequestEnrollment(t.Context(), role, "")
		if !errors.Is(err, errUnknownEnrollmentRole) || result != (EnrollmentResult{}) {
			t.Errorf("role %q: RequestEnrollment() = %+v, %v; want errUnknownEnrollmentRole", role, result, err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("directory holds %v, %v; an unknown role must create nothing", entries, err)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("%d connections made for an unknown role, want none", n)
	}
}

// An enrollment request carries no label or, once trimmed, 1 to 64 bytes of
// printable ASCII: an unenrolled client chooses it and the operator reads it
// on an approval screen, so its width must be exact on every terminal. A
// label of whitespace alone is refused, not taken for none.
func TestValidEnrollmentLabel(t *testing.T) {
	for _, tc := range []struct {
		label string
		ok    bool
	}{
		{"", true}, {"laptop", true}, {"  padded label ", true}, {` ops "laptop" \ #1 ~`, true},
		{strings.Repeat("a", MaxEnrollmentLabelBytes), true},
		{" " + strings.Repeat("a", MaxEnrollmentLabelBytes) + " ", true},
		{strings.Repeat("a", MaxEnrollmentLabelBytes+1), false},
		{" ", false}, {"   ", false},
		{"\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC", false}, {"phone \U0001f600", false}, {"a\u2e3bb", false}, {"e\u0301", false},
		{"bad\x1bescape", false}, {"bad\x7f", false}, {"bad\xff", false}, {"bad\ttab", false},
		{"bad\u0085c1", false}, {"bad\u202ebidi", false}, {"bad\u200bzero-width", false}, {"bad\u00a0space", false},
	} {
		if got := validEnrollmentLabel(tc.label); got != tc.ok {
			t.Errorf("validEnrollmentLabel(%q) = %v, want %v", tc.label, got, tc.ok)
		}
	}
}

// A request whose label is not printable ASCII, or is whitespace alone, is
// refused with the reason, and nothing is recorded; the client refuses it
// with the same reason before it sends it.
func TestEnrollment_RefusesALabelThatIsNotPrintableASCII(t *testing.T) {
	for _, label := range []string{"laptop\u202ebidi", "laptop\xff", "lap\u0085top", "\u7530\u4e2d", "a\u2e3bb", "   "} {
		srv, _ := testServer(t)
		var requests []string
		setEnrollmentHooks(srv, EnrollmentHooks{Request: pendingHook(&requests)})
		clientSigner, _ := generateClientKey(t)
		output, exitCode, err := runEnrollmentSessionWithCommand(t, srv, clientSigner, "enroll "+label)
		if err != nil {
			t.Fatalf("label %q: session error: %v", label, err)
		}
		if want := "ERROR: " + errInvalidEnrollmentLabel.Error() + "\n"; exitCode == 0 || output != want {
			t.Errorf("label %q: exit %d output %q, want %q", label, exitCode, output, want)
		}
		if len(requests) != 0 {
			t.Errorf("label %q: recorded %q", label, requests)
		}
		client := &Client{}
		if _, err := client.RequestEnrollment(t.Context(), auth.RoleClient, label); !errors.Is(err, errInvalidEnrollmentLabel) {
			t.Errorf("label %q: the client sends it, error %v", label, err)
		}
	}
}

// testServer creates a minimal Server for enrollment and channel tests.
func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	tmpDir := t.TempDir()

	hostKeyPath := filepath.Join(tmpDir, "host_key")

	srv, err := NewServer("127.0.0.1:0", hostKeyPath)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	return srv, tmpDir
}

func setEnrollmentHooks(srv *Server, hooks EnrollmentHooks) {
	srv.SetEnrollmentHooks(hooks)
}

// pendingHook records requests and answers that they wait for the operator.
func pendingHook(record *[]string) EnrollmentRequestFunc {
	return func(key ssh.PublicKey, _ auth.Role, label, _ string) (bool, error) {
		if record != nil {
			*record = append(*record, ssh.FingerprintSHA256(key)+" "+label)
		}
		return true, nil
	}
}

// generateClientKey creates an ephemeral Ed25519 SSH key pair for testing.
func generateClientKey(t *testing.T) (ssh.Signer, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer, signer.PublicKey()
}

// runEnrollmentSession starts a TCP listener, accepts one connection on the
// server side, and connects with an SSH client to run "enroll".
func runEnrollmentSession(t *testing.T, srv *Server, clientSigner ssh.Signer) (output string, exitCode int, err error) {
	t.Helper()
	return runEnrollmentSessionWithCommand(t, srv, clientSigner, "enroll")
}

func runEnrollmentSessionWithCommand(t *testing.T, srv *Server, clientSigner ssh.Signer, command string) (output string, exitCode int, err error) {
	t.Helper()

	// Listen on a random port
	ln, listenErr := net.Listen("tcp", "127.0.0.1:0")
	if listenErr != nil {
		return "", -1, fmt.Errorf("listen: %w", listenErr)
	}
	defer func() { _ = ln.Close() }()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		sshServerConn, chans, globalReqs, sshErr := ssh.NewServerConn(conn, srv.sshConfig)
		if sshErr != nil {
			return
		}
		defer func() { _ = sshServerConn.Close() }()
		go ssh.DiscardRequests(globalReqs)

		for newChannel := range chans {
			srv.handleEnrollmentChannel(sshServerConn, newChannel)
		}
	}()

	// Client side
	clientConfig := &ssh.ClientConfig{
		User: enrollmentSSHUsername,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(clientSigner),
		},
		HostKeyCallback: ssh.FixedHostKey(srv.hostKey.PublicKey()),
		Timeout:         5 * time.Second,
	}

	clientConn, dialErr := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if dialErr != nil {
		return "", -1, fmt.Errorf("dial: %w", dialErr)
	}
	defer func() { _ = clientConn.Close() }()

	cc, chans, reqs, connErr := ssh.NewClientConn(clientConn, ln.Addr().String(), clientConfig)
	if connErr != nil {
		<-serverDone
		return "", -1, fmt.Errorf("client connect: %w", connErr)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer func() {
		_ = client.Close()
		<-serverDone
	}()

	session, sessErr := client.NewSession()
	if sessErr != nil {
		return "", -1, fmt.Errorf("new session: %w", sessErr)
	}
	defer func() { _ = session.Close() }()

	out, runErr := session.CombinedOutput(command)
	outStr := string(out)

	if runErr != nil {
		if exitErr, ok := runErr.(*ssh.ExitError); ok {
			return outStr, exitErr.ExitStatus(), nil
		}
		return outStr, -1, runErr
	}
	return outStr, 0, nil
}

// Without the product hook a request is refused and nothing is enrolled.
func TestEnrollment_RefusedWithoutProductHook(t *testing.T) {
	srv, _ := testServer(t)

	clientSigner, _ := generateClientKey(t)
	output, exitCode, err := runEnrollmentSessionWithCommand(t, srv, clientSigner, "enroll laptop")
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if exitCode == 0 {
		t.Errorf("expected non-zero exit, got 0; output: %s", output)
	}
	if want := "ERROR: failed to record enrollment request\n"; output != want {
		t.Errorf("output = %q, want %q", output, want)
	}
}

// With the product hook a request is recorded with its label and answered
// "pending".
func TestEnrollment_Pending(t *testing.T) {
	srv, _ := testServer(t)
	var requests []string
	setEnrollmentHooks(srv, EnrollmentHooks{Request: pendingHook(&requests)})

	clientSigner, clientPub := generateClientKey(t)
	output, exitCode, err := runEnrollmentSessionWithCommand(t, srv, clientSigner, "enroll laptop")
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit 0, got %d; output: %s", exitCode, output)
	}
	fingerprint := ssh.FingerprintSHA256(clientPub)
	if want := "pending " + fingerprint + "\n"; output != want {
		t.Errorf("output = %q, want %q", output, want)
	}
	if len(requests) != 1 || requests[0] != fingerprint+" laptop" {
		t.Errorf("recorded requests = %q", requests)
	}
}

// The agent verb asks for the agent role, with its label.
func TestEnrollment_AgentVerbAsksForTheAgentRole(t *testing.T) {
	srv, _ := testServer(t)
	var asked []string
	setEnrollmentHooks(srv, EnrollmentHooks{Request: func(key ssh.PublicKey, role auth.Role, label, _ string) (bool, error) {
		asked = append(asked, string(role)+" "+label)
		return true, nil
	}})
	clientSigner, clientPub := generateClientKey(t)
	output, exitCode, err := runEnrollmentSessionWithCommand(t, srv, clientSigner, "enroll-agent builder")
	if err != nil || exitCode != 0 {
		t.Fatalf("session = %q, exit %d, err %v", output, exitCode, err)
	}
	if want := "pending " + ssh.FingerprintSHA256(clientPub) + "\n"; output != want {
		t.Errorf("output = %q, want %q", output, want)
	}
	if len(asked) != 1 || asked[0] != "agent builder" {
		t.Errorf("requests = %q, want one agent request labeled builder", asked)
	}
}

// A key the registry already holds is answered "enrolled" without a request.
func TestEnrollment_AlreadyEnrolled(t *testing.T) {
	srv, _ := testServer(t)
	setEnrollmentHooks(srv, EnrollmentHooks{
		Request: func(ssh.PublicKey, auth.Role, string, string) (bool, error) { return false, nil },
	})

	clientSigner, clientPub := generateClientKey(t)
	output, exitCode, err := runEnrollmentSession(t, srv, clientSigner)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if exitCode != 0 || output != "enrolled "+ssh.FingerprintSHA256(clientPub)+"\n" {
		t.Errorf("exit %d output %q", exitCode, output)
	}
}

// A request the product refuses (for example a full queue) is answered with
// the refusal and a non-zero exit.
func TestEnrollment_Refused(t *testing.T) {
	srv, _ := testServer(t)
	setEnrollmentHooks(srv, EnrollmentHooks{
		Request: func(ssh.PublicKey, auth.Role, string, string) (bool, error) {
			return false, fmt.Errorf("enrollment queue is full")
		},
	})

	clientSigner, _ := generateClientKey(t)
	output, exitCode, err := runEnrollmentSession(t, srv, clientSigner)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if exitCode == 0 {
		t.Errorf("expected non-zero exit, got 0; output: %s", output)
	}
	if !strings.Contains(output, "ERROR: ") || !strings.Contains(output, "enrollment queue is full") {
		t.Errorf("output = %q, want the refusal", output)
	}
}

// A refused request reaches the client as the server's ERROR line, which the
// server writes to the session's standard output.
func TestRequestEnrollmentReportsTheRefusalLine(t *testing.T) {
	srv, dir := testServer(t)
	setEnrollmentHooks(srv, EnrollmentHooks{
		Request: func(ssh.PublicKey, auth.Role, string, string) (bool, error) {
			return false, fmt.Errorf("enrollment queue is full")
		},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	host, port := splitHostPort(t, srv.listener.Addr().String())
	known := filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{hostWithPort(host, port)}, srv.hostKey.PublicKey()) + "\n"
	if err := os.WriteFile(known, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, identity := generateClientIdentityFile(t, dir)

	result, err := NewClient(host, port, identity, known).RequestEnrollment(ctx, auth.RoleClient, "")
	if err == nil {
		t.Fatalf("RequestEnrollment() = %+v, want the refusal", result)
	}
	if want := `ERROR: "enrollment queue is full"`; err.Error() != want {
		t.Fatalf("RequestEnrollment() error = %q, want %q", err.Error(), want)
	}
}
