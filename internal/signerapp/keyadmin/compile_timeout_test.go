// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/auth"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/serverconfig"
)

// hungAlgod is an algod that accepts every request and stops until the test
// ends: before it answers or, with sendHeaders, after the status line and the
// start of the body.
func hungAlgod(t *testing.T, sendHeaders bool) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sendHeaders {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"hash":`))
			w.(http.Flusher).Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	// Cleanups run last first: the handlers return before Close waits for them.
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	return server
}

// Key generation compiles a LogicSig key type's TEAL on algod while it holds
// the store mutation lock, which admin mutations, watcher reloads and the
// unlock reconcile also take. A hung algod must not hold the lock for longer
// than the compile's bound, whether it stops before answering or partway
// through its reply. Only the signer's own timer running out answers that
// algod did not answer in time, as unavailable; a caller's shorter deadline or
// a cancellation is an ordinary failure.
func TestGenerationWithAHungAlgodReleasesTheMutationLock(t *testing.T) {
	servers := []struct {
		name   string
		server *httptest.Server
	}{
		{"no reply", hungAlgod(t, false)},
		{"reply stops after its headers", hungAlgod(t, true)},
	}
	const (
		timedOut = "key generation failed: algod did not answer the TEAL compile within 200ms"
		generic  = "key generation failed"
	)

	for _, path := range []struct {
		name    string
		keyType string
		params  map[string]string
		setup   func(t *testing.T, svc *Service, algodURL string)
	}{
		{
			name:    "DSA LogicSig",
			keyType: "aplane.falcon1024.v1",
			setup: func(t *testing.T, _ *Service, algodURL string) {
				client, err := algod.MakeClient(algodURL, "")
				if err != nil {
					t.Fatal(err)
				}
				lsigprovider.ConfigureAlgodClient(client)
				t.Cleanup(func() { lsigprovider.ConfigureAlgodClient(nil) })
			},
		},
		{
			name:    "generic LogicSig",
			keyType: serviceGenericKeyType,
			params:  map[string]string{"owner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"},
			setup: func(t *testing.T, svc *Service, algodURL string) {
				registerServiceGenericTemplate(t)
				installServiceGenericTemplate(t, svc.Runtime)
				generator := GenericLSigGenerator{Config: &serverconfig.ServerConfig{
					TEALCompileNetwork: "testnet",
					Algod:              apconfig.AlgodConfig{"testnet": {Server: algodURL}},
				}}
				svc.GenerateGenericLSig = func(ctx context.Context, keyType string, params map[string]string, _ keys.Provenance) (string, error) {
					return generator.GenerateContext(ctx, svc.Runtime, keyType, params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
				}
			},
		},
	} {
		for _, c := range []struct {
			name    string
			timer   time.Duration
			caller  string // "", "deadline" or "cancel"
			kind    ErrorKind
			message string
		}{
			{name: "signer's timer", timer: 200 * time.Millisecond, kind: ErrorUnavailable, message: timedOut},
			{name: "caller's shorter deadline", timer: 5 * time.Second, caller: "deadline", kind: ErrorInternal, message: generic},
			{name: "caller cancelled", timer: 5 * time.Second, caller: "cancel", kind: ErrorInternal, message: generic},
		} {
			for _, hung := range servers {
				t.Run(hung.name+", "+path.name+", "+c.name, func(t *testing.T) {
					setTEALCompileTimeout(t, c.timer)
					lock := &sync.Mutex{}
					svc := Service{Runtime: setupProductRuntime(t), MutationLock: lock}
					path.setup(t, &svc, hung.server.URL)

					ctx := context.Background()
					switch c.caller {
					case "deadline":
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
						defer cancel()
					case "cancel":
						var cancel context.CancelFunc
						ctx, cancel = context.WithCancel(ctx)
						defer time.AfterFunc(100*time.Millisecond, cancel).Stop()
					}
					done := make(chan *Error, 1)
					go func() {
						_, err := svc.GenerateKey(ctx, path.keyType, path.params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
						done <- err
					}()
					var err *Error
					select {
					case err = <-done:
					case <-time.After(10 * time.Second):
						t.Fatal("GenerateKey() still holds the mutation lock behind a hung algod")
					}
					if err == nil || err.Kind != c.kind || err.Message != c.message {
						t.Fatalf("GenerateKey() error = %#v, want %s %q", err, c.kind, c.message)
					}
					if !lock.TryLock() {
						t.Fatal("the mutation lock is still held after GenerateKey() returned")
					}
					lock.Unlock()
					assertNoKeys(t, svc)
				})
			}
		}
	}
}

func setTEALCompileTimeout(t *testing.T, timeout time.Duration) {
	t.Helper()
	previous := tealCompileTimeout
	tealCompileTimeout = timeout
	t.Cleanup(func() { tealCompileTimeout = previous })
}
