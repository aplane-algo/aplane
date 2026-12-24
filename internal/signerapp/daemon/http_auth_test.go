// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

type stubHTTPAuthenticator struct {
	identity *auth.Identity
	err      error
}

func (s stubHTTPAuthenticator) Authenticate(context.Context, *http.Request) (*auth.Identity, error) {
	return s.identity, s.err
}

type stubAuthorizer struct {
	err error
	got struct {
		identityID        string
		contextIdentityID string
		action            auth.Action
		resource          auth.Resource
	}
	calls int
}

func (s *stubAuthorizer) Authorize(ctx context.Context, ident *auth.Identity, action auth.Action, resource auth.Resource) error {
	s.calls++
	if ident != nil {
		s.got.identityID = ident.ID
	}
	if ctxIdent := auth.IdentityFromContext(ctx); ctxIdent != nil {
		s.got.contextIdentityID = ctxIdent.ID
	}
	s.got.action = action
	s.got.resource = resource
	return s.err
}

func newAuthTestSigner(t *testing.T) (*Signer, func()) {
	t.Helper()
	server, cleanup := setupTestSigner(t)
	return server, cleanup
}

func decodeErrorResponse(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("Decode() error = %v (body: %s)", err, w.Body.String())
	}
	return body["error"]
}

func TestAuthFailureReason(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "no credentials", err: auth.ErrNoCredentials, want: "missing_credentials"},
		{name: "invalid credentials", err: auth.ErrInvalidCredentials, want: "invalid_credentials"},
		{name: "other", err: context.Canceled, want: "auth_failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := authFailureReason(tt.err); got != tt.want {
				t.Fatalf("authFailureReason() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRequireAuthMissingCredentials(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/keys", nil)
	server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler should not be called")
	})(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if got := decodeErrorResponse(t, w); got != authRequiredError {
		t.Fatalf("error = %q, want %q", got, authRequiredError)
	}
}

// A request whose connection names a fingerprint that is not enrolled (for
// example a key revoked after the connection opened) is refused, and an
// Authorization header never substitutes for connection identity.
func TestRequireAuthInvalidCredentials(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	for _, tt := range []struct {
		name string
		req  func() *http.Request
	}{
		{name: "unknown fingerprint", req: func() *http.Request {
			return enrolledRequest("SHA256:not-enrolled", http.MethodGet, "/keys")
		}},
		{name: "bearer header only", req: func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/keys", nil)
			r.Header.Set("Authorization", "aplane anything")
			return r
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(http.ResponseWriter, *http.Request) {
				t.Fatal("next handler should not be called")
			})(w, tt.req())
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}

// enrolledRequest builds a request whose connection context carries the
// given client key fingerprint, as the HTTP server does for a tunneled API
// channel.
func enrolledRequest(fingerprint, method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	return r.WithContext(auth.ContextWithConnIdentity(r.Context(), auth.ConnIdentity{KeyFingerprint: fingerprint, Role: auth.RoleClient}))
}

// enrollTestClient enrolls a fresh key in the test signer's registry and
// returns its fingerprint.
func enrollTestClient(t *testing.T, server *Signer, label string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.productRuntime().ImportClientKey(key, label); err != nil {
		t.Fatalf("ImportClientKey() error = %v", err)
	}
	return ssh.FingerprintSHA256(key)
}

func TestProductAuthenticatorMintsClientPrincipalFromConnectionIdentity(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()
	fingerprint := enrollTestClient(t, server, "laptop")
	authenticator := newProductAuthenticator(&productruntime.NodeFailState{}, server.productRuntime())

	r := enrolledRequest(fingerprint, http.MethodGet, "/")
	identity, err := authenticator.Authenticate(r.Context(), r)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if identity == nil || identity.ID != auth.RoleClient.PrincipalID(fingerprint) || identity.Role != auth.RoleClient ||
		identity.KeyFingerprint != fingerprint || identity.Label != "laptop" || identity.Method != auth.MethodSSHKey {
		t.Fatalf("Authenticate() identity = %#v, want the client principal", identity)
	}

	// Revocation takes effect on the next request, keep-alive or not.
	if _, _, err := server.productRuntime().RevokeAuthorizedKey(fingerprint); err != nil {
		t.Fatal(err)
	}
	if identity, err := authenticator.Authenticate(r.Context(), r); identity != nil || !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("Authenticate() after revocation = (%#v, %v), want invalid credentials", identity, err)
	}
}

// A connection authenticates in the role it was bound to only while that
// role's registry holds its key, and a connection whose flag a revocation
// set stays refused even once its key is enrolled again.
func TestProductAuthenticatorChecksTheConnectionsRoleAndFlag(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if _, _, err := ir.QueueEnrollment(key, auth.RoleClient, "builder", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "builder", ""); err != nil {
		t.Fatal(err)
	}
	authenticator := newProductAuthenticator(&productruntime.NodeFailState{}, ir)
	sessionKeys := &auth.SessionKeys{}
	request := func(role auth.Role, flag *auth.Revocation) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		return r.WithContext(auth.ContextWithConnIdentity(r.Context(), auth.ConnIdentity{KeyFingerprint: fingerprint, Role: role, Revocation: flag, SessionKeys: sessionKeys}))
	}

	flag := &auth.Revocation{}
	r := request(auth.RoleClient, flag)
	identity, err := authenticator.Authenticate(r.Context(), r)
	if err != nil || identity.ID != auth.RoleClient.PrincipalID(fingerprint) || identity.Role != auth.RoleClient ||
		identity.Label != "builder" || identity.Revocation != flag || identity.SessionKeys != sessionKeys {
		t.Fatalf("Authenticate() = (%#v, %v), want the client principal carrying the connection's flag and keys", identity, err)
	}
	r = request("another", &auth.Revocation{})
	if identity, err := authenticator.Authenticate(r.Context(), r); identity != nil || !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("Authenticate() of a client key on a connection bound to another role = (%#v, %v), want invalid credentials", identity, err)
	}

	flag.Revoke()
	r = request(auth.RoleClient, flag)
	if identity, err := authenticator.Authenticate(r.Context(), r); identity != nil || !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("Authenticate() on a flagged connection of an enrolled key = (%#v, %v), want invalid credentials", identity, err)
	}
}

func TestProductAuthenticatorRejectsConnectionWithoutIdentity(t *testing.T) {
	runtime := productruntime.New(productruntime.Config{})
	authenticator := newProductAuthenticator(&productruntime.NodeFailState{}, runtime)

	identity, err := authenticator.Authenticate(context.Background(), httptest.NewRequest(http.MethodGet, "/", nil))
	if identity != nil || !errors.Is(err, auth.ErrNoCredentials) {
		t.Fatalf("Authenticate() = (%#v, %v), want no credentials", identity, err)
	}
}

func TestRequireAuthRejectsNilIdentity(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()
	server.httpAuth = stubHTTPAuthenticator{}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/keys", nil)
	server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler should not be called")
	})(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestRequireAuthForbidden(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	authz := &stubAuthorizer{err: auth.ErrForbidden}
	server.authorizer = authz

	fingerprint := enrollTestClient(t, server, "")
	want := auth.RoleClient.PrincipalID(fingerprint)
	w := httptest.NewRecorder()
	r := enrolledRequest(fingerprint, http.MethodGet, "/keys")
	server.requireAuth(auth.ActionKeysDelete, auth.Resource{Type: "key", ID: "ADDR"}, func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler should not be called")
	})(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	if got := decodeErrorResponse(t, w); got != "Forbidden" {
		t.Fatalf("error = %q, want Forbidden", got)
	}
	if authz.got.identityID != want {
		t.Fatalf("identityID = %q, want %q", authz.got.identityID, want)
	}
	if authz.got.contextIdentityID != want {
		t.Fatalf("context identityID = %q, want %q", authz.got.contextIdentityID, want)
	}
	if authz.got.action != auth.ActionKeysDelete {
		t.Fatalf("action = %q, want %q", authz.got.action, auth.ActionKeysDelete)
	}
	if authz.got.resource.Type != "key" || authz.got.resource.ID != "ADDR" {
		t.Fatalf("resource = %#v", authz.got.resource)
	}
}

func TestHTTPRouteAdminCosignerSyncIsNotRegistered(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	authz := &stubAuthorizer{}
	server.authorizer = authz

	fingerprint := enrollTestClient(t, server, "")
	w := httptest.NewRecorder()
	r := enrolledRequest(fingerprint, http.MethodPost, "/admin/cosigners/sync")
	buildHTTPServer(server, 0).Handler.ServeHTTP(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if authz.got.action != "" {
		t.Fatalf("retired route reached authorization with action %q", authz.got.action)
	}
}

func TestRequireAuthInjectsIdentityOnSuccess(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	authorizer := &stubAuthorizer{}
	server.authorizer = authorizer

	fingerprint := enrollTestClient(t, server, "laptop")
	w := httptest.NewRecorder()
	r := enrolledRequest(fingerprint, http.MethodGet, "/keys")

	called := false
	server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(w http.ResponseWriter, r *http.Request) {
		called = true
		ident := auth.IdentityFromContext(r.Context())
		if ident == nil {
			t.Fatal("identity missing from context")
			return
		}
		if ident.ID != auth.RoleClient.PrincipalID(fingerprint) || ident.Label != "laptop" {
			t.Fatalf("principal = %#v, want client %s", ident, fingerprint)
		}
		w.WriteHeader(http.StatusNoContent)
	})(w, r)

	if !called {
		t.Fatal("next handler was not called")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
}

func TestRequireAuthBindsProductPrincipalAndRuntime(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	productRuntime := server.productRuntime()
	fingerprint := enrollTestClient(t, server, "")

	invalid := httptest.NewRecorder()
	invalidRequest := enrolledRequest("SHA256:someone-else", http.MethodGet, "/keys")
	server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(http.ResponseWriter, *http.Request) {
		t.Fatal("an unenrolled fingerprint must not authenticate")
	})(invalid, invalidRequest)
	if invalid.Code != http.StatusUnauthorized {
		t.Fatalf("unenrolled fingerprint status = %d, want 401", invalid.Code)
	}

	authorizer := &stubAuthorizer{}
	server.authorizer = authorizer
	w := httptest.NewRecorder()
	r := enrolledRequest(fingerprint, http.MethodGet, "/keys")
	server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, func(w http.ResponseWriter, r *http.Request) {
		ident := auth.IdentityFromContext(r.Context())
		if ident == nil || ident.ID != auth.RoleClient.PrincipalID(fingerprint) {
			t.Fatalf("authenticated principal = %#v", ident)
		}
		ir, status, errMsg := server.productRuntimeFromRequest(r)
		if errMsg != "" || status != 0 || ir != productRuntime {
			t.Fatalf("productRuntimeFromRequest() = (%v, %d, %q), want product runtime", ir, status, errMsg)
		}
		w.WriteHeader(http.StatusNoContent)
	})(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if authorizer.got.identityID != auth.RoleClient.PrincipalID(fingerprint) {
		t.Fatalf("authorization binding = %#v", authorizer.got)
	}
}

func TestIdentityFromRequestIgnoresPrincipalIDAndPreservesNodeFailClosed(t *testing.T) {
	server, cleanup := newAuthTestSigner(t)
	defer cleanup()

	t.Run("principal does not select runtime", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/keys", nil)
		r = r.WithContext(auth.ContextWithIdentity(r.Context(), &auth.Identity{
			ID:     "missing",
			Type:   "system",
			Method: auth.MethodSSHKey,
		}))

		ir, status, errMsg := server.productRuntimeFromRequest(r)
		if ir != server.productRuntime() || status != 0 || errMsg != "" {
			t.Fatalf("productRuntimeFromRequest() = (%v, %d, %q), want fixed product runtime", ir, status, errMsg)
		}
	})

	t.Run("node fail closed", func(t *testing.T) {
		server.nodeFailState.Fail(context.Canceled)
		r := httptest.NewRequest(http.MethodGet, "/keys", nil)
		ir, status, errMsg := server.productRuntimeFromRequest(r)
		if ir != nil || status != http.StatusServiceUnavailable || errMsg == "" {
			t.Fatalf("productRuntimeFromRequest() = (%v, %d, %q), want node-fail-closed 503", ir, status, errMsg)
		}
	})
}
