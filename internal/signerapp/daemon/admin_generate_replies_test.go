// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// replyAlgodCause is the message a failing algod answers the compile with. No
// reply may carry it.
const replyAlgodCause = "distinctive-cause-7f3a"

// TestAdminGenerateFailureRepliesOverHTTP pins what /admin/generate answers
// when generation cannot compile its TEAL, for a DSA LogicSig and HTLC: no
// algod (TestAdminGenerateHTLCMissingAlgod covers HTLC's), the caller's
// deadline ending before the signer's compile timer, the caller cancelling,
// and algod failing the compile. Each is HTTP 500 internal "key generation
// failed", with no cause and no key written. The signer's own timer is 15
// seconds here; TestKeyGenerationTimeoutIsHiddenOverHTTP in internal/signerapp/rest
// pins its reply.
func TestAdminGenerateFailureRepliesOverHTTP(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(hung.Close)
	t.Cleanup(func() { close(release) })
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"` + replyAlgodCause + `"}`))
	}))
	t.Cleanup(failing.Close)
	t.Cleanup(func() { lsigprovider.ConfigureAlgodClient(nil) })

	htlcParams := map[string]string{
		"hash":           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"recipient":      "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI",
		"refund_address": "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI",
		"timeout_round":  "1000000",
	}
	for _, path := range []struct {
		name    string
		keyType string
		params  map[string]string
		// algod points the key type's path to a compiler at url, or to
		// none when url is "".
		algod func(t *testing.T, server *Signer, url string)
	}{
		{"DSA LogicSig", "aplane.falcon1024.v1", nil, func(t *testing.T, _ *Signer, url string) {
			if url == "" {
				lsigprovider.ConfigureAlgodClient(nil)
				return
			}
			client, err := algod.MakeClient(url, "")
			if err != nil {
				t.Fatal(err)
			}
			lsigprovider.ConfigureAlgodClient(client)
		}},
		{"HTLC", "aplane.htlc.v1", htlcParams, func(t *testing.T, server *Signer, url string) {
			registerLibraryGenericTemplateForTest(t, "aplane.htlc.v1.yaml")
			installLibraryGenericTemplateForTest(t, server, "aplane.htlc.v1.yaml")
			server.config.Algod = nil
			if url != "" {
				server.config.Algod = config.AlgodConfig{server.config.TEALCompileNetwork: {Server: url}}
			}
		}},
	} {
		for _, c := range []struct {
			name   string
			url    string
			caller string // "", "deadline" or "cancel"
		}{
			{"no algod", "", ""},
			{"caller's deadline first", hung.URL, "deadline"},
			{"caller cancelled", hung.URL, "cancel"},
			{"algod failed the compile", failing.URL, ""},
		} {
			if path.keyType == "aplane.htlc.v1" && c.url == "" {
				continue
			}
			t.Run(path.name+", "+c.name, func(t *testing.T) {
				server, cleanup := setupTestSigner(t)
				defer cleanup()
				path.algod(t, server, c.url)

				body, err := json.Marshal(AdminGenerateRequest{KeyType: path.keyType, Parameters: path.params})
				if err != nil {
					t.Fatal(err)
				}
				r := requestWithIdentity(http.MethodPost, "/admin/generate", body)
				// The caller's deadline or cancellation wraps the request's
				// context, which carries the client's identity.
				ctx := r.Context()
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
				w := httptest.NewRecorder()
				server.handleAdminGenerate(w, r.WithContext(ctx))

				var resp ErrorResponse
				decodeResponse(t, w, &resp)
				if w.Code != http.StatusInternalServerError || resp.Code != signerapi.ErrCodeInternal || resp.Error != "key generation failed" {
					t.Fatalf("reply = %d %q %q, want 500 internal \"key generation failed\"", w.Code, resp.Code, resp.Error)
				}
				if strings.Contains(w.Body.String(), replyAlgodCause) {
					t.Fatalf("reply %s carries algod's cause", w.Body.String())
				}
				ir := server.productRuntime()
				contents, err := keystoretest.Rescan(ir.KeyStore(), ir.KeyPaths())
				if err != nil {
					t.Fatal(err)
				}
				if files := contents.KeyFiles(); len(files) != 0 {
					t.Fatalf("store has %d key files after a failed generation", len(files))
				}
			})
		}
	}
}
