// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// routeAccess is one request to a route, and the action it needs. A route
// with no action is public.
type routeAccess struct {
	pattern      string
	method, path string
	body         string
	action       auth.Action
}

// httpActionMatrix is every route of the REST API, with each method it
// answers; a route answers no method it isn't listed with. A client may take
// every action a route needs but the deployment actions
// (authz.DeploymentActions), which one the operator lets deploy may take too.
// A request without an identity is refused everywhere but on the public route.
// What a handler answers a request it was allowed is for the route's own tests.
var httpActionMatrix = []routeAccess{
	{"/health", http.MethodGet, "/health", "", ""},

	{"/status", http.MethodGet, "/status", "", auth.ActionIdentityView},
	{"/keys", http.MethodGet, "/keys", "", auth.ActionKeysView},
	{"/keytypes", http.MethodGet, "/keytypes", "", auth.ActionKeyTypesView},
	{"/admin/generate", http.MethodPost, "/admin/generate", "{}", auth.ActionKeysGenerate},
	{"/admin/generate/prepare", http.MethodPost, "/admin/generate/prepare", "{}", auth.ActionKeysGenerate},

	{"/sign", http.MethodPost, "/sign", "{}", auth.ActionSignRequest},
	{"/sign/component", http.MethodPost, "/sign/component", "{}", auth.ActionSignComponent},
	{"/sign/assemble", http.MethodPost, "/sign/assemble", "{}", auth.ActionSignAssemble},
	{"/sign/rotating/prepare", http.MethodPost, "/sign/rotating/prepare", "{}", auth.ActionSignRequest},
	{"/sign/rotating/sign", http.MethodPost, "/sign/rotating/sign", "{}", auth.ActionSignRequest},
	{"/sign/cancel", http.MethodPost, "/sign/cancel", "{}", auth.ActionSignRequest},
	{"/plan", http.MethodPost, "/plan", "{}", auth.ActionSignRequest},
	{"/admin/keys", http.MethodDelete, "/admin/keys?address=NONE", "", auth.ActionKeysDelete},

	{"/cosigners", http.MethodGet, "/cosigners", "", auth.ActionCosignersView},
	{"/policy/context", http.MethodGet, "/policy/context", "", auth.ActionPolicyView},
	{"/policy/default", http.MethodGet, "/policy/default", "", auth.ActionPolicyView},
	{"/policy/keys/{selector}", http.MethodGet, "/policy/keys/NONE", "", auth.ActionPolicyView},
	{"/assets/lookup", http.MethodPost, "/assets/lookup", "{}", auth.ActionPolicyView},
	{"/accounts/authorizers", http.MethodPost, "/accounts/authorizers", "{}", auth.ActionPolicyView},
	{"/admin/generate/compare", http.MethodPost, "/admin/generate/compare", "{}", auth.ActionKeysCompare},
	{"/changes", http.MethodGet, "/changes", "", auth.ActionChangesPropose},
	{"/changes", http.MethodPost, "/changes", "{}", auth.ActionChangesPropose},
	{"/changes/{id}", http.MethodGet, "/changes/NONE", "", auth.ActionChangesPropose},
	{"/changes/{id}", http.MethodDelete, "/changes/NONE", "", auth.ActionChangesPropose},
}

// requestMethods is what every route is asked with.
var requestMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

// refusalCodes are the refusals a matrix request can get, with their codes.
var refusalCodes = map[int]string{
	http.StatusUnauthorized:     signerapi.ErrCodeUnauthorized,
	http.StatusForbidden:        signerapi.ErrCodeForbidden,
	http.StatusMethodNotAllowed: signerapi.ErrCodeBadRequest,
}

// matrixRequest is a request to a route, and whether the route answers its
// method.
type matrixRequest struct {
	routeAccess
	listed bool
}

// matrixRequests returns every row's request, and each route's first row again
// with every method the route isn't listed with.
func matrixRequests() []matrixRequest {
	methods := map[string][]string{}
	for _, route := range httpActionMatrix {
		methods[route.pattern] = append(methods[route.pattern], route.method)
	}
	var requests []matrixRequest
	for _, route := range httpActionMatrix {
		requests = append(requests, matrixRequest{route, true})
		if route.method != methods[route.pattern][0] {
			continue
		}
		for _, method := range requestMethods {
			if !slices.Contains(methods[route.pattern], method) {
				route.method = method
				requests = append(requests, matrixRequest{route, false})
			}
		}
	}
	return requests
}

// decision is one answer of the authorizer.
type decision struct {
	principal string
	action    auth.Action
	err       error
}

// recordingAuthorizer records what the real authorizer decides.
type recordingAuthorizer struct {
	auth.Authorizer
	mu   sync.Mutex
	made []decision
}

func (r *recordingAuthorizer) Authorize(ctx context.Context, identity *auth.Identity, action auth.Action, resource auth.Resource) error {
	err := r.Authorizer.Authorize(ctx, identity, action, resource)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.made = append(r.made, decision{identity.ID, action, err})
	return err
}

// take returns the decisions made since the last call.
func (r *recordingAuthorizer) take() []decision {
	r.mu.Lock()
	defer r.mu.Unlock()
	made := r.made
	r.made = nil
	return made
}

// newSSHKey writes a fresh private key to a file.
func newSSHKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return key, path
}

// Every route, asked with every method by a client, by one that may deploy and
// by a caller without an identity, answers as httpActionMatrix says. The enrolled
// keys ask with a plain HTTP client through a real SSH tunnel. The status alone does not
// decide: an allowed request is one the authorizer allowed, for that principal
// and the route's action, and that the handler answered. requireAuth keeps the
// connection open only for those (closeUnlessAuthenticated), and only the
// handler writes their body, or refuses a method the route isn't listed with.
func TestHTTPActionMatrixOverTheTunnel(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	t.Cleanup(cleanup)
	authorizer := &recordingAuthorizer{Authorizer: authz.NewProductSingleAuthorizer()}
	server.authorizer = authorizer

	httpServer := buildHTTPServer(server, 0)
	routes := httpServer.Handler
	matched := make(chan string, 1)
	httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { matched <- r.Pattern }()
		routes.ServeHTTP(w, r)
	})
	loopback, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = httpServer.Serve(loopback) }()
	sshPort := serveTestSSH(t, server, httpServer)
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	hostLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, server.currentSSHServer().HostPublicKey())
	if err := os.WriteFile(knownHosts, []byte(hostLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	connect := func(identityFile string) (*sshtunnel.Client, error) {
		tunnel := sshtunnel.NewClient("127.0.0.1", sshPort, identityFile, knownHosts)
		t.Cleanup(func() { _ = tunnel.Close() })
		return tunnel, tunnel.ConnectWithKey(t.Context())
	}
	overTunnel := func(identityFile string) http.RoundTripper {
		tunnel, err := connect(identityFile)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return tunnel.DialSignerAPI(ctx) }}
	}

	ir := server.productRuntime()
	clientKey, clientFile := newSSHKey(t)
	if _, _, err := ir.ImportClientKey(clientKey, "laptop"); err != nil {
		t.Fatal(err)
	}
	deployerKey, deployerFile := newSSHKey(t)
	if _, _, err := ir.ImportClientKey(deployerKey, "builder"); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.SetClientDeploy(ssh.FingerprintSHA256(deployerKey), true); err != nil {
		t.Fatal(err)
	}
	// Only an enrolled key gets a tunnel, so a request without an identity can
	// come only over the loopback port.
	_, strangerFile := newSSHKey(t)
	if _, err := connect(strangerFile); err == nil {
		t.Fatal("a key that is not enrolled got a tunnel")
	}

	for _, caller := range []struct {
		name      string
		transport http.RoundTripper
		principal string
		mayDeploy bool
	}{
		{"client", overTunnel(clientFile), auth.RoleClient.PrincipalID(ssh.FingerprintSHA256(clientKey)), false},
		{"deployer", overTunnel(deployerFile), auth.RoleClient.PrincipalID(ssh.FingerprintSHA256(deployerKey)), true},
		{"no identity", &http.Transport{}, "", false},
	} {
		for _, route := range matrixRequests() {
			t.Run(caller.name+" "+route.method+" "+route.pattern, func(t *testing.T) {
				request, err := http.NewRequestWithContext(t.Context(), route.method, "http://"+loopback.Addr().String()+route.path, strings.NewReader(route.body))
				if err != nil {
					t.Fatal(err)
				}
				authorizer.take()
				response, err := caller.transport.RoundTrip(request)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = response.Body.Close() }()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				if pattern := <-matched; pattern != route.pattern {
					t.Fatalf("the request was served by route %q", pattern)
				}

				var want []decision
				refused, authorized := 0, false
				refusalCode := ""
				switch {
				case route.action == "":
				case caller.principal == "":
					refused = http.StatusUnauthorized
				case !caller.mayDeploy && slices.Contains(authz.DeploymentActions(), route.action):
					want = []decision{{caller.principal, route.action, auth.ErrDeployNotAllowed}}
					refused, refusalCode = http.StatusForbidden, signerapi.ErrCodeDeployNotAllowed
				default:
					want, authorized = []decision{{caller.principal, route.action, nil}}, true
				}
				if refused == 0 && !route.listed {
					refused = http.StatusMethodNotAllowed
				}
				if refused != 0 && refusalCode == "" {
					refusalCode = refusalCodes[refused]
				}
				if got := authorizer.take(); !slices.Equal(got, want) {
					t.Errorf("the authorizer decided %+v, want %+v", got, want)
				}
				if authorized == response.Close {
					t.Errorf("the connection was closed = %v, want %v", response.Close, !authorized)
				}
				if refused != 0 && response.StatusCode != refused {
					t.Errorf("answer = %d %s, want %d", response.StatusCode, body, refused)
				}
				if refused == 0 && refusalCodes[response.StatusCode] != "" {
					t.Errorf("an allowed request was refused: %d %s", response.StatusCode, body)
				}
				// The answer to a HEAD has no body.
				if route.method == http.MethodHead {
					return
				}
				var answer signerapi.ErrorResponse
				if err := json.Unmarshal(body, &answer); err != nil {
					t.Fatalf("decode %q: %v", body, err)
				}
				if answer.Code != refusalCode && refused != 0 {
					t.Errorf("refusal code = %q, want %q", answer.Code, refusalCode)
				}
			})
		}
	}
}

// The matrix names every route the package registers, and no other. Those with
// an action are registered directly behind requireAuth, so nothing runs before
// it, and the public ones are not.
func TestHTTPActionMatrixCoversEveryRoute(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{} // whether the route is behind requireAuth
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fileSet := token.NewFileSet()
		file, err := parser.ParseFile(fileSet, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (method.Sel.Name != "HandleFunc" && method.Sel.Name != "Handle") {
				return true
			}
			pattern, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s: a route registered without a literal pattern can't be checked", fileSet.Position(call.Pos()))
			}
			route, err := strconv.Unquote(pattern.Value)
			if err != nil {
				t.Fatal(err)
			}
			registered[route] = isRequireAuth(call.Args[1])
			return true
		})
	}
	listed := map[string]bool{}
	for _, route := range httpActionMatrix {
		listed[route.pattern] = route.action != ""
	}
	if !maps.Equal(registered, listed) {
		t.Fatalf("routes registered, true behind requireAuth: %v\nroutes in the matrix, true with an action: %v", registered, listed)
	}
}

// isRequireAuth reports whether handler is a call of requireAuth.
func isRequireAuth(handler ast.Expr) bool {
	call, ok := handler.(*ast.CallExpr)
	if !ok {
		return false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	return ok && method.Sel.Name == "requireAuth"
}
