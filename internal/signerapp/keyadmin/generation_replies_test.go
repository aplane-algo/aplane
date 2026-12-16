// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/adminproto"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/serverconfig"
)

// distinctiveCause is the message a failing algod answers the compile with. No
// reply may carry it.
const distinctiveCause = "distinctive-cause-7f3a"

// failingAlgod answers every request with HTTP 500 and distinctiveCause.
func failingAlgod(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"` + distinctiveCause + `"}`))
	}))
	t.Cleanup(server.Close)
	return server
}

// replyCase is one way generation meets algod: the key type's own path to it
// (setup), how long the signer's compile timer runs, and how the caller's
// context ends, if it does.
type replyCase struct {
	name    string
	keyType string
	params  map[string]string
	setup   func(t *testing.T, svc *Service)
	timer   time.Duration
	caller  string // "", "deadline" or "cancel"
	want    string
}

// dsaAlgod gives the DSA providers a client for url, or none when url is "".
func dsaAlgod(url string) func(t *testing.T, svc *Service) {
	return func(t *testing.T, _ *Service) {
		t.Cleanup(func() { lsigprovider.ConfigureAlgodClient(nil) })
		if url == "" {
			lsigprovider.ConfigureAlgodClient(nil)
			return
		}
		client, err := algod.MakeClient(url, "")
		if err != nil {
			t.Fatal(err)
		}
		lsigprovider.ConfigureAlgodClient(client)
	}
}

// genericAlgod installs the service's generic template and a generator whose
// config names url as the TEAL compile network's algod, or none when url is "".
func genericAlgod(url string) func(t *testing.T, svc *Service) {
	return func(t *testing.T, svc *Service) {
		registerServiceGenericTemplate(t)
		installServiceGenericTemplate(t, svc.Runtime)
		config := &serverconfig.ServerConfig{TEALCompileNetwork: "testnet"}
		if url != "" {
			config.Algod = apconfig.AlgodConfig{"testnet": {Server: url}}
		}
		generator := GenericLSigGenerator{Config: config}
		svc.GenerateGenericLSig = func(ctx context.Context, keyType string, params map[string]string) (string, error) {
			return generator.GenerateContext(ctx, svc.Runtime, keyType, params)
		}
	}
}

// TestGenerationFailureRepliesOverIPC pins what the admin protocol answers when
// generation cannot compile its TEAL, for a DSA LogicSig and a generic
// LogicSig: no algod, the signer's compile timer running out, the caller's
// deadline ending first, the caller cancelling, and algod failing the compile.
// Every reply is internal_error and none names the cause. The caller's
// deadline is reported as the signer's timer running out, which is wrong.
func TestGenerationFailureRepliesOverIPC(t *testing.T) {
	hung := hungAlgod(t)
	failing := failingAlgod(t)
	owner := map[string]string{"owner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"}
	const (
		generic   = "key generation failed"
		timer200  = "key generation failed: algod did not answer the TEAL compile within 200ms"
		timer10s  = "key generation failed: algod did not answer the TEAL compile within 10s"
		dsaType   = "aplane.falcon1024.v1"
		longTimer = 10 * time.Second
	)
	var cases []replyCase
	for _, path := range []struct {
		name    string
		keyType string
		params  map[string]string
		algod   func(url string) func(t *testing.T, svc *Service)
	}{
		{"DSA LogicSig", dsaType, nil, dsaAlgod},
		{"generic LogicSig", serviceGenericKeyType, owner, genericAlgod},
	} {
		for _, c := range []replyCase{
			{name: "no algod", setup: path.algod(""), timer: longTimer, want: generic},
			{name: "signer's compile timer", setup: path.algod(hung.URL), timer: 200 * time.Millisecond, want: timer200},
			{name: "caller's deadline first", setup: path.algod(hung.URL), timer: longTimer, caller: "deadline", want: timer10s},
			{name: "caller cancelled", setup: path.algod(hung.URL), timer: longTimer, caller: "cancel", want: generic},
			{name: "algod failed the compile", setup: path.algod(failing.URL), timer: longTimer, want: generic},
		} {
			c.name = path.name + ", " + c.name
			c.keyType, c.params = path.keyType, path.params
			cases = append(cases, c)
		}
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setTEALCompileTimeout(t, c.timer)
			svc := Service{Runtime: setupProductRuntime(t)}
			c.setup(t, &svc)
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

			reply := IPCService{Service: svc}.GenerateKey(ctx, adminproto.GenerateKeyRequest{KeyType: c.keyType, Parameters: c.params})
			if reply.Success || reply.Code != protocol.ErrCodeInternal || reply.Error != c.want {
				t.Fatalf("reply = success %v, code %q, error %q; want internal_error %q", reply.Success, reply.Code, reply.Error, c.want)
			}
			if strings.Contains(reply.Error, distinctiveCause) {
				t.Fatalf("reply %q carries algod's cause", reply.Error)
			}
			assertNoKeys(t, svc)
		})
	}
}

// TestGenerationSucceedsOverIPCWithACompiler is the success case beside the
// failure replies: with a compiler, the same request creates the account.
func TestGenerationSucceedsOverIPCWithACompiler(t *testing.T) {
	configureFalconCompileMock(t)
	t.Cleanup(func() { lsigprovider.ConfigureAlgodClient(nil) })
	svc := Service{Runtime: setupProductRuntime(t)}
	reply := IPCService{Service: svc}.GenerateKey(context.Background(), adminproto.GenerateKeyRequest{KeyType: "aplane.falcon1024.v1"})
	if !reply.Success || reply.Address == "" {
		t.Fatalf("reply = success %v, code %q, error %q; want an account", reply.Success, reply.Code, reply.Error)
	}
	keys, err := svc.ListKeys()
	if err != nil || len(keys) != 1 || keys[0].Address != reply.Address {
		t.Fatalf("ListKeys() = %+v, %v; want the generated account", keys, err)
	}
}
