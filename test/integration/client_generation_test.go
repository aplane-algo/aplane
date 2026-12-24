// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/transport"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// clientNode is a running signer, its admin channel, and one SSH key that
// asks to be enrolled.
type clientNode struct {
	t           *testing.T
	env         *sshEnrollmentEnv
	ipc         *transport.IPCClient
	sshCfg      config.ClientEndpointSSH
	keyPath     string
	fingerprint string
	workDir     string // the signer's data directory
}

func startClientNode(t *testing.T) *clientNode {
	t.Helper()
	env := prepareFreshEnrollmentEnv(t, true)
	signerd := harness.NewSignerHarness(t)
	if err := signerd.Start(); err != nil {
		t.Fatalf("failed to start signer: %v", err)
	}
	t.Cleanup(func() { _ = signerd.Stop() })
	ipcClient := mustConnectIPCClient(t, signerd.GetWorkDir())
	t.Cleanup(func() { ipcClient.Close() })
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	writeSSHIdentity(t, keyPath, keyPath+".pub")
	return &clientNode{
		t:           t,
		env:         env,
		ipc:         ipcClient,
		sshCfg:      mustLoadClientSSHConfig(t),
		keyPath:     keyPath,
		fingerprint: mustClientKeyFingerprint(t, keyPath+".pub"),
		workDir:     signerd.GetWorkDir(),
	}
}

// request asks for enrollment with the key file alone, as apdeploy does.
func (n *clientNode) request(label string) {
	n.t.Helper()
	client := sshtunnel.NewClient(n.sshCfg.Host, n.sshCfg.Port, n.keyPath, n.sshCfg.KnownHostsPath)
	client.RequireIdentityFile()
	result, err := client.RequestEnrollment(context.Background(), auth.RoleClient, label)
	if err != nil || !result.Pending || result.Fingerprint != n.fingerprint {
		n.t.Fatalf("enrollment request = %+v, %v; want pending for %s", result, err, n.fingerprint)
	}
}

// enroll asks for enrollment and approves it.
func (n *clientNode) enroll() {
	n.t.Helper()
	n.request("builder")
	mustApproveEnrollmentViaIPC(n.t, n.ipc, n.fingerprint, "")
}

// tunnelAPI is a client's tunnel to the signer's HTTP API.
type tunnelAPI struct {
	t      *testing.T
	tunnel *sshtunnel.Client
	http   *http.Client
}

// signerAPIAuthority is the host its requests name; the transport
// carries them over the tunnel and dials nothing else.
const signerAPIAuthority = "signer.aplane.invalid:80"

// connect opens the client's tunnel as apdeploy does: with its key file
// alone, and HTTP over the SSH transport every client binary shares.
func (n *clientNode) connect() *tunnelAPI {
	n.t.Helper()
	tunnel := sshtunnel.NewClient(n.sshCfg.Host, n.sshCfg.Port, n.keyPath, n.sshCfg.KnownHostsPath)
	tunnel.RequireIdentityFile()
	if err := tunnel.ConnectWithKey(context.Background()); err != nil {
		n.t.Fatalf("tunnel: %v", err)
	}
	n.t.Cleanup(func() { _ = tunnel.Close() })
	transport := sshtunnel.NewHTTPTransport(tunnel, signerAPIAuthority)
	n.t.Cleanup(transport.CloseIdleConnections)
	return &tunnelAPI{t: n.t, tunnel: tunnel, http: &http.Client{Timeout: 30 * time.Second, Transport: transport}}
}

func (a *tunnelAPI) call(method, path, body string) (int, string) {
	a.t.Helper()
	req, err := http.NewRequest(method, "http://"+signerAPIAuthority+path, strings.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// pausedGeneration starts a generation whose body has not finished
// arriving: the handler has the request and waits, before admission, for
// the last byte, which finish sends. reply receives the reply, or the error
// that ended the wait for one.
func (a *tunnelAPI) pausedGeneration(label string) (finish func(), reply <-chan error) {
	a.t.Helper()
	conn, err := a.tunnel.DialSignerAPI(context.Background())
	if err != nil {
		a.t.Fatalf("dial API: %v", err)
	}
	a.t.Cleanup(func() { _ = conn.Close() })
	body := `{"key_type":"native.ed25519","label":"` + label + `"}`
	if _, err := fmt.Fprintf(conn, "POST /admin/generate HTTP/1.1\r\nHost: signer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body[:len(body)-1]); err != nil {
		a.t.Fatalf("write paused request: %v", err)
	}
	replies := make(chan error, 1)
	go func() {
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		switch {
		case err != nil:
		case resp.StatusCode == http.StatusUnauthorized:
			_ = resp.Body.Close()
			err = errRefusedAtAdmission
		default:
			_ = resp.Body.Close()
			err = fmt.Errorf("%w %s", errPausedAnswered, resp.Status)
		}
		replies <- err
	}()
	// A write to a closed connection fails; the reply says why.
	return func() { _, _ = conn.Write([]byte(body[len(body)-1:])) }, replies
}

var (
	errPausedAnswered = errors.New("the paused generation was answered")
	// The revocation flag refuses a request that reaches admission. Paused
	// in its body, this one does not: its connection ends first.
	errRefusedAtAdmission = errors.New("the paused generation was refused at admission")
)

func (a *tunnelAPI) keysLabelled(label string) []signerapi.KeyInfo {
	a.t.Helper()
	status, body := a.call(http.MethodGet, "/keys", "")
	var keys signerapi.KeysResponse
	if status != http.StatusOK || json.Unmarshal([]byte(body), &keys) != nil {
		a.t.Fatalf("GET /keys = %d %s", status, body)
	}
	var labelled []signerapi.KeyInfo
	for _, key := range keys.Keys {
		if key.Label == label {
			labelled = append(labelled, key)
		}
	}
	return labelled
}

// A generation in flight when its client's key is revoked, one key or every
// key, never completes, even once the key is enrolled again: its connection
// is gone, and a request that outlived it would find its flag set at
// admission. A fresh generation on a new connection after the
// re-enrollment proceeds, and takes the label the old one asked for.
func TestRevokedClientsPausedGenerationFails(t *testing.T) {
	for _, mode := range []string{"one", "all"} {
		t.Run("revoke "+mode, func(t *testing.T) {
			node := startClientNode(t)
			node.enroll()
			api := node.connect()
			finish, reply := api.pausedGeneration("paused")

			var closed int
			if mode == "one" {
				closed = mustRevokeKeyViaIPC(t, node.ipc, node.fingerprint)
			} else {
				id := fmt.Sprintf("revoke-all-%d", time.Now().UnixNano())
				var result protocol.RevokeAllEnrolledKeysResultMessage
				ipcRequest(t, node.ipc, protocol.RevokeAllEnrolledKeysMessage{
					BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRevokeAllEnrolledKeys, ID: id},
				}, id, protocol.MsgTypeRevokeAllEnrolledKeysResult, &result)
				if !result.Success || result.RevokedCount != 1 {
					t.Fatalf("revoke all = %+v", result)
				}
				closed = result.ClosedConnections
			}
			if closed != 1 {
				t.Fatalf("revocation closed %d connections, want 1", closed)
			}

			node.enroll()
			finish()
			var timeout net.Error
			if err := <-reply; err == nil || errors.Is(err, errPausedAnswered) || (errors.As(err, &timeout) && timeout.Timeout()) {
				t.Fatalf("paused generation finished after re-enrollment: %v, want its connection gone", err)
			}

			fresh := node.connect()
			status, body := fresh.call(http.MethodPost, "/admin/generate", `{"key_type":"native.ed25519","label":"paused"}`)
			if status != http.StatusOK {
				t.Fatalf("fresh generation = %d %s", status, body)
			}
			if held := fresh.keysLabelled("paused"); len(held) != 1 || held[0].GeneratedBy != "client:"+node.fingerprint {
				t.Fatalf("keys labelled paused = %+v, want only the fresh generation's", held)
			}
		})
	}
}
