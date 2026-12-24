// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/auth"
)

func TestEnrollmentFingerprintMatchesApprovedKey(t *testing.T) {
	for _, mode := range []string{"existing", "generated", "agent"} {
		t.Run(mode, func(t *testing.T) {
			srv, dir := testServer(t)
			approval := make(chan string, 1)
			setEnrollmentHooks(srv, EnrollmentHooks{
				Request: func(key ssh.PublicKey, _ auth.Role, _, _ string) (bool, error) {
					approval <- ssh.FingerprintSHA256(key)
					return true, nil
				},
			})
			identity := filepath.Join(dir, "new_identity")
			if mode == "existing" {
				_, _, identity = generateClientIdentityFile(t, dir)
			}
			if mode == "agent" {
				identity = ""
				keyring := agent.NewKeyring()
				_, first, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				_, second, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []ed25519.PrivateKey{first, second} {
					if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
						t.Fatal(err)
					}
				}
				// Force selection of the second agent identity.
				signer, err := ssh.NewSignerFromKey(second)
				if err != nil {
					t.Fatal(err)
				}
				expected := ssh.FingerprintSHA256(signer.PublicKey())
				original := srv.sshConfig.PublicKeyCallback
				srv.sshConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if ssh.FingerprintSHA256(key) != expected {
						return nil, fmt.Errorf("test rejects first agent key")
					}
					return original(conn, key)
				}
				sock := filepath.Join(t.TempDir(), "agent.sock")
				listener, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = listener.Close() }()
				t.Setenv("SSH_AUTH_SOCK", sock)
				done := make(chan struct{})
				go func() {
					defer close(done)
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					defer func() { _ = conn.Close() }()
					_ = agent.ServeAgent(keyring, conn)
				}()
				defer func() {
					_ = listener.Close()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("agent connection leaked")
					}
				}()
			}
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
			client := NewClient(host, port, identity, known)
			var displayed string
			client.SetEnrollmentStartCallback(func(fingerprint string) { displayed = fingerprint })
			result, err := client.RequestEnrollment(ctx, auth.RoleClient, "")
			if err != nil {
				t.Fatalf("RequestEnrollment() error = %v", err)
			}
			if !result.Pending {
				t.Fatalf("RequestEnrollment() = %+v, want a pending request", result)
			}
			select {
			case expected := <-approval:
				if displayed == "" || displayed != expected || result.Fingerprint != expected {
					t.Fatalf("client=%q server=%q requested=%q", displayed, expected, result.Fingerprint)
				}
			default:
				t.Fatal("approval missing")
			}
		})
	}
}

func TestObservedSignerPreservesAlgorithmRestrictions(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}
	var observed string
	wrapped := observeAuthSigner(restricted, func(fingerprint string) { observed = fingerprint })
	multi, ok := wrapped.(ssh.MultiAlgorithmSigner)
	if !ok || !reflect.DeepEqual(multi.Algorithms(), restricted.Algorithms()) {
		t.Fatal("changed algorithm restrictions")
	}
	payload := []byte("test SSH authentication payload")
	signature, err := multi.SignWithAlgorithm(rand.Reader, payload, ssh.KeyAlgoRSASHA512)
	if err != nil {
		t.Fatal(err)
	}
	if err := restricted.PublicKey().Verify(payload, signature); err != nil {
		t.Fatal(err)
	}
	if observed != ssh.FingerprintSHA256(restricted.PublicKey()) {
		t.Fatal("wrong observed key")
	}
}

// serveTestAgent serves an SSH agent holding one new Ed25519 key on a socket
// that SSH_AUTH_SOCK names for the test, and returns that key's fingerprint.
func serveTestAgent(t *testing.T) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: private}); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	t.Setenv("SSH_AUTH_SOCK", sock)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	return ssh.FingerprintSHA256(signer.PublicKey())
}

// A configured identity file that is missing and cannot be created is an
// error naming the file and the cause, for connect and enroll alike. The
// client never falls back to the SSH agent's keys, which an enrollment
// request would offer to the operator in place of the configured identity.
func TestIdentityThatCannotBeCreatedIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write in a read-only directory")
	}
	serveTestAgent(t)
	dir := t.TempDir()
	readOnly := filepath.Join(dir, "read-only")
	if err := os.Mkdir(readOnly, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0o700) })
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), dangling); err != nil {
		t.Fatal(err)
	}
	unmakeable := filepath.Join(readOnly, "sub", "id_ed25519")
	unwritable := filepath.Join(readOnly, "id_ed25519")
	for name, tc := range map[string]struct{ identity, want string }{
		"directory cannot be made": {unmakeable, "create SSH identity " + unmakeable + ": failed to create directory"},
		"file cannot be written":   {unwritable, "create SSH identity " + unwritable + ": failed to write private key"},
		// A name is in the way of the new file, as when another process
		// created it first, and there is still no key to read there.
		"name in the way": {dangling, "failed to read SSH identity file " + dangling},
	} {
		t.Run(name, func(t *testing.T) {
			client := NewClient("example.com", 22, tc.identity, filepath.Join(dir, "known_hosts"))
			method, conn, err := client.authMethod(nil)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("authMethod() = %v, %v; want the error %q, not the agent's keys", method, err, tc.want)
			}
		})
	}

	t.Run("enrollment", func(t *testing.T) {
		srv, srvDir := testServer(t)
		offered := make(chan string, 1)
		setEnrollmentHooks(srv, EnrollmentHooks{
			Request: func(key ssh.PublicKey, _ auth.Role, _, _ string) (bool, error) {
				offered <- ssh.FingerprintSHA256(key)
				return true, nil
			},
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := srv.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Stop() }()
		host, port := splitHostPort(t, srv.listener.Addr().String())
		known := filepath.Join(srvDir, "known_hosts")
		line := knownhosts.Line([]string{hostWithPort(host, port)}, srv.hostKey.PublicKey()) + "\n"
		if err := os.WriteFile(known, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}

		result, err := NewClient(host, port, unwritable, known).RequestEnrollment(ctx, auth.RoleClient, "")
		if err == nil || !strings.Contains(err.Error(), "create SSH identity "+unwritable) {
			t.Fatalf("RequestEnrollment() = %+v, %v; want the identity's creation failure", result, err)
		}
		select {
		case fingerprint := <-offered:
			t.Fatalf("the node was asked to enroll %s, want no request", fingerprint)
		default:
		}
	})
}

// fakeAgentSocket listens on a socket that SSH_AUTH_SOCK names for the test,
// with no agent behind it. The function it returns reports whether anything
// connected: a dial completes into the listen backlog, so a connection made
// before the call is there to accept.
func fakeAgentSocket(t *testing.T) func() bool {
	t.Helper()
	// A short directory: a socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	t.Setenv("SSH_AUTH_SOCK", sock)
	return func() bool {
		if err := listener.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.Accept()
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
}

// Under RequireIdentityFile the identity file is the only credential: a
// missing file is an error and is not created, and the SSH agent that
// SSH_AUTH_SOCK names is never consulted, whether the file is missing or
// none is configured.
func TestRequiredIdentityFileIsTheOnlyCredential(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing", "id_ed25519")
	for name, identity := range map[string]string{"missing file": missing, "no file configured": ""} {
		t.Run(name, func(t *testing.T) {
			agentDialed := fakeAgentSocket(t)
			client := NewClient("example.com", 22, identity, filepath.Join(dir, "known_hosts"))
			client.RequireIdentityFile()
			created := false
			client.SetIdentityCreatedCallback(func(IdentityCreated) { created = true })

			method, conn, err := client.authMethod(nil)
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, ErrNoIdentityKey) || method != nil || conn != nil {
				t.Fatalf("authMethod() = %v, %v, %v; want ErrNoIdentityKey", method, conn, err)
			}
			if agentDialed() {
				t.Fatal("the SSH agent was consulted")
			}
			if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) || created {
				t.Fatalf("identity created (announced %v, stat %v), want nothing made", created, err)
			}
		})
	}
}

// Under RequireIdentityFile an identity file that is there but can't be used,
// unreadable, unparsable or encrypted, is an error, and the SSH agent is
// never consulted in its place.
func TestRequiredIdentityFileThatCannotBeUsedIsAnError(t *testing.T) {
	dir := t.TempDir()
	// Reading a directory fails, for root too.
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	unparsable := filepath.Join(dir, "unparsable")
	if err := os.WriteFile(unparsable, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	encrypted, _ := writeIdentity(t, "passphrase")
	for name, tc := range map[string]struct {
		identity string
		want     error
	}{
		"unreadable": {unreadable, nil},
		"unparsable": {unparsable, nil},
		"encrypted":  {encrypted, ErrIdentityKeyEncrypted},
	} {
		t.Run(name, func(t *testing.T) {
			agentDialed := fakeAgentSocket(t)
			client := NewClient("example.com", 22, tc.identity, filepath.Join(dir, "known_hosts"))
			client.RequireIdentityFile()

			method, conn, err := client.authMethod(nil)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil || method != nil || conn != nil || errors.Is(err, ErrNoIdentityKey) {
				t.Fatalf("authMethod() = %v, %v, %v; want the file's own error", method, conn, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("authMethod() error = %v, want %v", err, tc.want)
			}
			if agentDialed() {
				t.Fatal("the SSH agent was consulted")
			}
		})
	}
}

// Without RequireIdentityFile nothing changes: a missing identity file is
// created, and a client with none offers the SSH agent's keys.
func TestIdentityDefaultsCreateTheFileOrUseTheAgent(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		agentDialed := fakeAgentSocket(t)
		path := filepath.Join(t.TempDir(), "missing", "id_ed25519")
		client := NewClient("example.com", 22, path, filepath.Join(t.TempDir(), "known_hosts"))
		var created []IdentityCreated
		client.SetIdentityCreatedCallback(func(c IdentityCreated) { created = append(created, c) })

		method, conn, err := client.authMethod(nil)
		if err != nil || method == nil || conn != nil {
			t.Fatalf("authMethod() = %v, %v, %v; want the created file's key", method, conn, err)
		}
		public, err := ReadIdentityPublicKey(path)
		if err != nil || len(created) != 1 || created[0].Fingerprint != public.Fingerprint {
			t.Fatalf("file %+v, %v; announced %+v; want the created key", public, err, created)
		}
		if agentDialed() {
			t.Fatal("the SSH agent was consulted for a configured identity file")
		}
	})
	t.Run("no file configured", func(t *testing.T) {
		agentDialed := fakeAgentSocket(t)
		client := NewClient("example.com", 22, "", filepath.Join(t.TempDir(), "known_hosts"))

		method, conn, err := client.authMethod(nil)
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil || method == nil || conn == nil {
			t.Fatalf("authMethod() = %v, %v, %v; want the agent's keys", method, conn, err)
		}
		if !agentDialed() {
			t.Fatal("the SSH agent was not consulted")
		}
	})
}

// With RequireIdentityFile and the file missing, neither enrolling nor
// connecting reaches the node; with the file there, enrollment offers its
// key as without the option.
func TestRequiredIdentityFileEnrollsOnlyTheFilesKey(t *testing.T) {
	srv, dir := testServer(t)
	asked := make(chan string, 2)
	setEnrollmentHooks(srv, EnrollmentHooks{Request: func(key ssh.PublicKey, _ auth.Role, _, _ string) (bool, error) {
		asked <- ssh.FingerprintSHA256(key)
		return true, nil
	}})
	host, port, known := startServer(t, srv, dir)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	missing := filepath.Join(dir, "missing_id")
	client := NewClient(host, port, missing, known)
	client.RequireIdentityFile()
	if result, err := client.RequestEnrollment(ctx, auth.RoleClient, ""); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("RequestEnrollment() = %+v, %v; want ErrNoIdentityKey", result, err)
	}
	if err := client.ConnectWithKey(ctx); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("ConnectWithKey() error = %v, want ErrNoIdentityKey", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("stat %s: %v; want no identity created", missing, err)
	}
	select {
	case fingerprint := <-asked:
		t.Fatalf("the node was asked to enroll %s, want no request", fingerprint)
	default:
	}

	_, public, identity := generateClientIdentityFile(t, dir)
	client = NewClient(host, port, identity, known)
	client.RequireIdentityFile()
	result, err := client.RequestEnrollment(ctx, auth.RoleClient, "builder")
	if err != nil || !result.Pending || result.Fingerprint != ssh.FingerprintSHA256(public) {
		t.Fatalf("RequestEnrollment() = %+v, %v; want a pending request for the file's key", result, err)
	}
	if got := <-asked; got != ssh.FingerprintSHA256(public) {
		t.Fatalf("the node was asked to enroll %s, want %s", got, ssh.FingerprintSHA256(public))
	}
}

// An encrypted identity file is refused as ErrIdentityKeyEncrypted, naming the
// file and the fix in words that fit any client.
func TestEncryptedIdentityFileNamesTheFix(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(identity, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = NewClient("example.com", 22, identity, filepath.Join(t.TempDir(), "known_hosts")).authMethod(nil)
	want := "SSH identity key is encrypted: " + identity + "; use an unencrypted key"
	if !errors.Is(err, ErrIdentityKeyEncrypted) || err.Error() != want {
		t.Fatalf("authMethod() error = %v, want %q", err, want)
	}
}
