// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// A real node gives apshell's deploy commands what they read and write, over SSH
// with the client's enrolled key: before its operator lets the key deploy, whom to
// ask, and after that an apply makes a network file's keys, the status after it
// finds them in place, and another apply asks nothing.
func TestDeployToARealNode(t *testing.T) {
	server, cleanup := setupTestNode(t, noderole.RoleSigner, testSignerPolicy)
	t.Cleanup(cleanup)
	server.authorizer = authz.NewProductSingleAuthorizer()
	port := serveTestSSH(t, server, buildHTTPServer(server, 0))

	dir := t.TempDir()
	endpoint := config.ClientEndpointConfig{Role: config.ClientEndpointRoleSigner, URL: fmt.Sprintf("ssh://127.0.0.1:%d", port),
		IdentityFile: filepath.Join(dir, "id_ed25519"), KnownHostsPath: filepath.Join(dir, "known_hosts")}
	plan, err := config.PlanStoredClientEndpointUpsert(dir, "vault", endpoint, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveStoredClientEndpointRegistry(dir, plan.Registry); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "till.net")
	if err := os.WriteFile(file, []byte("aplane network v1\nnetwork testnet\nsigner vault\naccount till, spare : ed25519, unrestricted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tunnel := sshtunnel.NewClient("127.0.0.1", port, endpoint.IdentityFile, endpoint.KnownHostsPath)
	tunnel.SetHostKeyApprovalHandler(func(string, string) (bool, error) { return true, nil })
	requested, err := tunnel.RequestEnrollment(t.Context(), auth.RoleClient, "apshell")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := server.productRuntime().ApproveEnrollment(requested.Fingerprint, auth.RoleClient, "apshell", ""); err != nil {
		t.Fatal(err)
	}

	d := deployapp.New(dir)
	requireNotAllowed := func(state string) {
		t.Helper()
		status, err := d.Status(t.Context(), file)
		if err != nil || status.State != deployapp.StateBlocked {
			t.Fatalf("Status() = %+v, %v", status, err)
		}
		if node := status.Plan.Nodes[0]; node.Read != deployapp.NodeDeployNotAllowed || node.State != state ||
			!strings.Contains(node.Detail, "apadmin clients deploy on "+requested.Fingerprint) {
			t.Fatalf("a node that does not let the client deploy = %+v", node)
		}
	}
	requireNotAllowed("unlocked")
	if err := setDeploy(server, requested.Fingerprint, true); err != nil {
		t.Fatal(err)
	}
	asked := 0
	agree := func(deployapp.Proposal) bool { asked++; return true }
	result, err := d.Apply(t.Context(), file, agree)
	if err != nil || len(result.Writes) != 2 || result.Writes[0].Result != deployapp.WriteCreated || result.Writes[1].Result != deployapp.WriteCreated || len(result.Aliases) != 2 {
		t.Fatalf("Apply() = %+v, %v", result, err)
	}
	if status, err := d.Status(t.Context(), file); err != nil || status.State != deployapp.StateConverged {
		t.Fatalf("Status() = %+v, %v", status, err)
	}
	if result, err = d.Apply(t.Context(), file, agree); err != nil || len(result.Writes) != 0 || asked != 1 {
		t.Fatalf("a second Apply() = %+v, %v; asked %d times", result, err, asked)
	}

	if err := setDeploy(server, requested.Fingerprint, false); err != nil {
		t.Fatal(err)
	}
	server.productRuntime().Lock()
	requireNotAllowed("locked")
}
