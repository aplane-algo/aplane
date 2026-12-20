// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

const signerHTTPWriteTimeout = serverconfig.MaxApprovalWait + 2*time.Minute

// The REST API is served on two listeners: tunneled API channels from the
// SSH server, which carry the enrolled client's identity, and a loopback TCP
// listener where any local process can connect and only /health answers.
// Concurrent connections and header size are bounded on both so
// unauthenticated connections cannot grow the signer's memory, which
// mlockall keeps resident: beyond the cap, new connections wait in the
// kernel accept queue or are refused at the SSH channel. Only an
// authenticated request keeps its connection alive
// (closeUnlessAuthenticated), so an unauthenticated client holds a slot for
// at most one request and its header timeout.
const (
	maxHTTPConnections    = 64
	maxHTTPHeaderBytes    = 64 << 10
	httpReadHeaderTimeout = 5 * time.Second
)

func buildHTTPServer(server *Signer, port int) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/sign", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleSign))
	mux.HandleFunc("/sign/component", server.requireAuth(auth.ActionSignComponent, auth.Resource{Type: "transaction"}, server.handleSignComponent))
	mux.HandleFunc("/sign/assemble", server.requireAuth(auth.ActionSignAssemble, auth.Resource{Type: "transaction"}, server.handleSignAssemble))
	mux.HandleFunc("/sign/rotating/prepare", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleRotatingPrepare))
	mux.HandleFunc("/sign/rotating/sign", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleRotatingSign))
	mux.HandleFunc("/sign/cancel", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handleSignCancel))
	mux.HandleFunc("/plan", server.requireAuth(auth.ActionSignRequest, auth.Resource{Type: "transaction"}, server.handlePlan))
	mux.HandleFunc("/status", server.requireAuth(auth.ActionIdentityView, auth.Resource{Type: "identity"}, server.handleStatus))
	mux.HandleFunc("/keys", server.requireAuth(auth.ActionKeysView, auth.Resource{Type: "keys"}, server.handleKeys))
	mux.HandleFunc("/keytypes", server.requireAuth(auth.ActionKeyTypesView, auth.Resource{Type: "keytypes"}, server.handleKeyTypes))
	mux.HandleFunc("/cosigners", server.requireAuth(auth.ActionCosignersView, auth.Resource{Type: "cosigners"}, server.handleCosigners))
	mux.HandleFunc("/policy/context", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyContext))
	mux.HandleFunc("/policy/default", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyDefault))
	mux.HandleFunc("/policy/keys/{selector}", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "policy"}, server.handlePolicyKey))
	mux.HandleFunc("/assets/lookup", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "asset"}, server.handleAssetLookup))
	mux.HandleFunc("/accounts/authorizers", server.requireAuth(auth.ActionPolicyView, auth.Resource{Type: "account"}, server.handleAccountAuthorizers))
	mux.HandleFunc("/changes", server.requireAuth(auth.ActionChangesPropose, auth.Resource{Type: "change"}, server.handleChanges))
	mux.HandleFunc("/changes/{id}", server.requireAuth(auth.ActionChangesPropose, auth.Resource{Type: "change"}, server.handleChange))
	mux.HandleFunc("/admin/generate", server.requireAuth(auth.ActionKeysGenerate, auth.Resource{Type: "key"}, server.handleAdminGenerate))
	mux.HandleFunc("/admin/generate/prepare", server.requireAuth(auth.ActionKeysGenerate, auth.Resource{Type: "key"}, server.handleAdminGeneratePrepare))
	mux.HandleFunc("/admin/generate/compare", server.requireAuth(auth.ActionKeysCompare, auth.Resource{Type: "key"}, server.handleAdminGenerateCompare))
	mux.HandleFunc("/admin/keys", server.requireAuth(auth.ActionKeysDelete, auth.Resource{Type: "key"}, server.handleAdminDelete))
	mux.HandleFunc("/admin/rotating/recover", server.requireAuth(auth.ActionKeysRecover, auth.Resource{Type: "key"}, server.handleRotatingRecover))
	mux.HandleFunc("/health", server.handleHealth)

	return &http.Server{
		Addr:              httpBindAddr(port),
		Handler:           closeUnlessAuthenticated(mux),
		ConnContext:       apiConnContext,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      signerHTTPWriteTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}
}

// apiConnContext attaches the client identity the SSH server verified to a
// tunneled API connection's context. A loopback TCP connection carries no
// identity, so only /health answers on it. The connection may arrive wrapped
// by the connection limiter, so the API connection is looked for through
// every Unwrap layer.
func apiConnContext(ctx context.Context, c net.Conn) context.Context {
	for c != nil {
		if api, ok := c.(*sshtunnel.APIConn); ok {
			return auth.ContextWithConnIdentity(ctx, api.Identity())
		}
		wrapper, ok := c.(interface{ Unwrap() net.Conn })
		if !ok {
			break
		}
		c = wrapper.Unwrap()
	}
	return ctx
}

// closeUnlessAuthenticated closes the connection after every response that
// requireAuth did not authenticate: auth failures, /health, and unknown
// routes. Otherwise an unauthenticated client could hold every connection
// slot with keep-alive requests and leave authenticated clients waiting.
func closeUnlessAuthenticated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		next.ServeHTTP(w, r)
	})
}

// listenHTTP opens the REST listener with at most maxHTTPConnections
// connections open at once.
func listenHTTP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return newLimitListener(ln, maxHTTPConnections), nil
}

// limitListener blocks Accept while n accepted connections are still open.
type limitListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func newLimitListener(ln net.Listener, n int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitListenerConn{Conn: conn, release: func() { <-l.slots }}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitListenerConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitListenerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// Unwrap exposes the accepted connection, so apiConnContext can recognize a
// tunneled API connection behind the limiter.
func (c *limitListenerConn) Unwrap() net.Conn { return c.Conn }

func httpBindAddr(port int) string {
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func logHTTPStartup(keyCount int, keysSnapshot map[string]string, port int) {
	logInfof("starting signer on port %d", port)
	logInfof("loaded %d key(s)", keyCount)
	i := 1
	for address := range keysSnapshot {
		logInfof("  %d. %s", i, address)
		i++
	}
	logInfof("Endpoints:")
	logInfof("  POST   /sign                    - Sign transactions (handles groups, dummies, fee pooling)")
	logInfof("  POST   /sign/component           - Produce base or cosigner components")
	logInfof("  POST   /sign/assemble            - Assemble cosigned groups")
	logInfof("  POST   /sign/cancel             - Cancel a pending sign approval request")
	logInfof("  POST   /plan                    - Preview group building (no signing, no approval)")
	logInfof("  GET    /status                  - Signer status and keyset revision")
	logInfof("  GET    /keys                    - List all available signing addresses")
	logInfof("  GET    /keytypes                - List available key types and creation parameters")
	logInfof("  POST   /admin/generate          - Generate a new key")
	logInfof("  DELETE /admin/keys?address=...  - Delete a key the same connection generated (soft delete)")
	logInfof("  POST   /admin/rotating/recover  - Start or cancel a rotating account's stage recovery")
	logInfof("  GET    /changes                 - An agent's proposals and their receipts")
	logInfof("  POST   /changes                 - An agent files a change, for review or applied at once")
	logInfof("  GET    /changes/{id}            - One of an agent's changes")
	logInfof("  DELETE /changes/{id}            - An agent withdraws a pending change")
	logInfof("  GET    /health                  - Health check")
	logInfof("Key Management:")
	logInfof("  Use 'apadmin' tool or /admin/* REST endpoints for key operations")
	logInfof("  Keys auto-reload when filesystem changes detected")
	logInfof(strings.Repeat("=", 50))
	logInfof("REST API listening on %s (localhost only - accessed via SSH tunnel)", httpBindAddr(port))
}

// withCancelableRequests roots every request context of srv in one context
// and returns its cancel, so shutdown can end requests that would otherwise
// wait out the shutdown deadline.
func withCancelableRequests(srv *http.Server) context.CancelFunc {
	base, cancel := context.WithCancel(context.Background())
	srv.BaseContext = func(net.Listener) context.Context { return base }
	return cancel
}

// stopHTTPServer stops accepting API connections, cancels in-flight requests,
// and waits for their handlers. A /sign request parked on operator approval
// waits on its request context, so without the cancel it would hold shutdown
// until the deadline, and the operator could still approve a signature after
// the signer was told to stop. Canceled requests are rejected, not signed.
func stopHTTPServer(ctx context.Context, srv *http.Server, apiListener net.Listener, cancelRequests context.CancelFunc) error {
	if apiListener != nil {
		_ = apiListener.Close()
	}
	cancelRequests()
	return srv.Shutdown(ctx)
}
