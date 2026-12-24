// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// enrollTestDeployer enrolls a fresh key as a client that files changes,
// through the request and its approval, and returns its fingerprint.
func enrollTestDeployer(t *testing.T, server *Signer, label string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	ir := server.productRuntime()
	if _, _, err := ir.QueueEnrollment(key, auth.RoleClient, label, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, label, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.SetClientDeploy(fingerprint, true); err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

// routeTestSigner is an unlocked signer that authorizes as a node does, with
// two enrolled clients: client signs, and deployer files changes.
func routeTestSigner(t *testing.T) (server *Signer, client, deployer string) {
	t.Helper()
	server, cleanup := setupTestSigner(t)
	t.Cleanup(cleanup)
	server.authorizer = authz.NewProductSingleAuthorizer()
	return server, enrollTestClient(t, server, "laptop"), enrollTestDeployer(t, server, "builder")
}

// serveAs sends a request through the signer's routes on a connection of
// the client key with fingerprint.
func serveAs(server *Signer, fingerprint, method, target string, body any) *httptest.ResponseRecorder {
	return serveOn(server, newRouteConnection(fingerprint), method, target, body)
}

// newRouteConnection is what the SSH server verified about a new connection
// of the client key with fingerprint.
func newRouteConnection(fingerprint string) auth.ConnIdentity {
	return auth.ConnIdentity{KeyFingerprint: fingerprint, Role: auth.RoleClient, Revocation: &auth.Revocation{}, SessionKeys: &auth.SessionKeys{}}
}

// serveOn sends a request through the signer's routes on a channel of conn.
func serveOn(server *Signer, conn auth.ConnIdentity, method, target string, body any) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, target, reader)
	r = r.WithContext(auth.ContextWithConnIdentity(r.Context(), conn))
	w := httptest.NewRecorder()
	buildHTTPServer(server, 0).Handler.ServeHTTP(w, r)
	return w
}

func decodeRouteReply[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var reply T
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode %T: %v (body %s)", reply, err, w.Body.String())
	}
	return reply
}

// /status names the caller's role.
func TestStatusNamesTheCallersRole(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	w := serveAs(server, client, http.MethodGet, "/status", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/status = %d %s", w.Code, w.Body.String())
	}
	if got := decodeRouteReply[signerapi.StatusResponse](t, w).Role; got != string(auth.RoleClient) {
		t.Errorf("/status role = %q, want client", got)
	}
}

// GET /cosigners lists every valid reference by name, type and Witness Key
// ID, locked or not.
func TestCosignersListsReferences(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	publicKey := bytes.Repeat([]byte{0x42}, ed25519.PublicKeySize)
	keyID, err := witness.ID(witness.Ed25519V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := cosignerrefs.NewExportEnvelope(keyID, witness.Ed25519V1, hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cosignerrefs.Import(server.productRuntime().KeyPaths(), "lab", encoded); err != nil {
		t.Fatal(err)
	}

	w := serveAs(server, deployer, http.MethodGet, "/cosigners", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("client /cosigners = %d %s", w.Code, w.Body.String())
	}
	want := []signerapi.CosignerReferenceInfo{{Name: "lab", ComponentKeyType: witness.Ed25519V1, ComponentKeyID: keyID}}
	if got := decodeRouteReply[signerapi.CosignersResponse](t, w).Cosigners; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("cosigners = %+v, want %+v", got, want)
	}

	// The references are public: a locked signer lists them, as /keytypes
	// shows them.
	server.productRuntime().Lock()
	w = serveAs(server, deployer, http.MethodGet, "/cosigners", nil)
	if w.Code != http.StatusOK || len(decodeRouteReply[signerapi.CosignersResponse](t, w).Cosigners) != 1 {
		t.Fatalf("client /cosigners while locked = %d %s", w.Code, w.Body.String())
	}
}

// POST /admin/generate/prepare and /admin/generate refuse a creation
// parameter the key type does not take as 400 bad_request naming it, and
// create nothing: a native key takes none, so
// one is never dropped and echoed back.
func TestGenerateRoutesRefuseAParameterTheKeyTypeDoesNotTake(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	request := signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "stray",
		Parameters: map[string]string{"network": "testnet"}}
	for _, path := range []string{"/admin/generate/prepare", "/admin/generate"} {
		w := serveAs(server, client, http.MethodPost, path, request)
		reply := decodeRouteReply[signerapi.ErrorResponse](t, w)
		if w.Code != http.StatusBadRequest || reply.Code != signerapi.ErrCodeBadRequest ||
			!strings.Contains(reply.Error, `native.ed25519 takes no creation parameters, got ["network"]`) {
			t.Fatalf("%s = %d %s, want 400 naming the parameter", path, w.Code, w.Body.String())
		}
	}
	if n := len(server.productRuntime().KeyIndexSnapshot().KeyMetadata); n != 0 {
		t.Fatalf("the refusals created %d keys", n)
	}
}

// POST /admin/generate/prepare answers a request and creates nothing;
// generation then takes the label, the key records the client that made it, and a second
// generation with a held label, by any client, is 409 label_in_use.
func TestGeneratePrepareAndLabelsOverHTTP(t *testing.T) {
	server, client, deployer := routeTestSigner(t)
	keysHeld := func() int { return len(server.productRuntime().KeyIndexSnapshot().KeyMetadata) }

	request := signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "builder-1"}
	w := serveAs(server, client, http.MethodPost, "/admin/generate/prepare", request)
	if w.Code != http.StatusOK || decodeRouteReply[signerapi.AdminGeneratePrepareResponse](t, w).KeyType != "native.ed25519" {
		t.Fatalf("prepare = %d %s", w.Code, w.Body.String())
	}
	if n := keysHeld(); n != 0 {
		t.Fatalf("preparation created %d keys", n)
	}

	if w := serveAs(server, deployer, http.MethodPost, "/admin/generate", request); w.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", w.Code, w.Body.String())
	}
	keys := decodeRouteReply[signerapi.KeysResponse](t, serveAs(server, client, http.MethodGet, "/keys", nil)).Keys
	if len(keys) != 1 || keys[0].Label != "builder-1" || keys[0].GeneratedBy != auth.RoleClient.PrincipalID(deployer) {
		t.Fatalf("/keys = %+v, want the labelled key and the client that made it", keys)
	}
	for _, path := range []string{"/admin/generate/prepare", "/admin/generate"} {
		w := serveAs(server, client, http.MethodPost, path, request)
		if w.Code != http.StatusConflict || decodeRouteReply[signerapi.ErrorResponse](t, w).Code != signerapi.ErrCodeLabelInUse {
			t.Fatalf("%s with a held label = %d %s, want 409 label_in_use", path, w.Code, w.Body.String())
		}
	}
	if n := keysHeld(); n != 1 {
		t.Fatalf("%d keys after the refusals, want 1", n)
	}
}
