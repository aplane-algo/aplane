// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// POST /admin/generate/compare tells an agent how a key it generated
// compares with a generation request: a match, the facts that differ, or
// those its record can't establish. It is the agent's own keys only, never a
// client's route, it passes the compared key's own label and no other held
// one, it creates nothing, and it answers from the store, not from the keys
// it serves, which a failed reload leaves behind it.
func TestGenerateCompareForAnAgent(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	keysHeld := func() int { return len(server.productRuntime().KeyIndexSnapshot().KeyMetadata) }
	compare := func(fingerprint string, role auth.Role, keyType string, params map[string]string, label, address string) *httptest.ResponseRecorder {
		return serveAs(server, fingerprint, role, http.MethodPost, "/admin/generate/compare", signerapi.AdminGenerateCompareRequest{
			AdminGenerateRequest: signerapi.AdminGenerateRequest{KeyType: keyType, Parameters: params, Label: label},
			Address:              address,
		})
	}
	comparison := func(what string, w *httptest.ResponseRecorder, want signerapi.AdminGenerateCompareResponse) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", what, w.Code, w.Body.String())
		}
		if got := decodeRouteReply[signerapi.AdminGenerateCompareResponse](t, w); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s = %+v, want %+v", what, got, want)
		}
	}

	mine := generateAs(t, server, agent, auth.RoleAgent, "treasury")
	generateAs(t, server, agent, auth.RoleAgent, "hot")
	clients := generateAs(t, server, client, auth.RoleClient, "laptop-key")
	other := enrollTestAgent(t, server, "other")
	theirs := generateAs(t, server, other, auth.RoleAgent, "theirs")
	held := keysHeld()

	comparison("the request that made the key", compare(agent, auth.RoleAgent, "native.ed25519", nil, "treasury", mine),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch})
	comparison("another key type", compare(agent, auth.RoleAgent, "aplane.falcon1024.v1", nil, "treasury", mine),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonDiffers, Differences: []signerapi.ComparisonDifference{
			{Fact: signerapi.ComparisonFactKeyType},
		}})
	comparison("a parameter the key does not record", compare(agent, auth.RoleAgent, "native.ed25519", map[string]string{"network": "testnet"}, "treasury", mine),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonUnverifiable, Differences: []signerapi.ComparisonDifference{
			{Fact: signerapi.ComparisonFactParameter, Name: "network"},
		}})

	routeError(t, "a client", compare(client, auth.RoleClient, "native.ed25519", nil, "laptop-key", clients), http.StatusForbidden, signerapi.ErrCodeForbidden)
	routeError(t, "a client's key", compare(agent, auth.RoleAgent, "native.ed25519", nil, "probe", clients), http.StatusForbidden, signerapi.ErrCodeForbidden)
	routeError(t, "another agent's key", compare(agent, auth.RoleAgent, "native.ed25519", nil, "probe", theirs), http.StatusForbidden, signerapi.ErrCodeForbidden)
	unknown := types.Address{9}.String()
	routeError(t, "an unknown address", compare(agent, auth.RoleAgent, "native.ed25519", nil, "probe", unknown), http.StatusNotFound, signerapi.ErrCodeNotFound)
	routeError(t, "no address", compare(agent, auth.RoleAgent, "native.ed25519", nil, "probe", ""), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	routeError(t, "an address in lower case", compare(agent, auth.RoleAgent, "native.ed25519", nil, "treasury", strings.ToLower(mine)), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	routeError(t, "another key's label", compare(agent, auth.RoleAgent, "native.ed25519", nil, "hot", mine), http.StatusConflict, signerapi.ErrCodeLabelInUse)
	routeError(t, "the agent rules", compare(agent, auth.RoleAgent, "native.ed25519", nil, "", mine), http.StatusBadRequest, signerapi.ErrCodeBadRequest)

	if n := keysHeld(); n != held {
		t.Fatalf("%d keys after the comparisons, want %d", n, held)
	}

	// A generation whose reload fails writes a key the index does not list:
	// the comparison reads the store, which holds it.
	ir := server.productRuntime()
	opts, hooks := testProductBuildOptions(server), server.productBuildHooks()
	effects := productruntime.ReloadEffects{
		Audit: hooks.ReloadAuditLog, NotifyKeysChanged: hooks.NotifyKeysChanged,
		Info: hooks.Info, Warn: hooks.Warn, NodeFailClosed: hooks.NodeFailClosed,
	}
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		loaded, err := signerstartup.Build(ir, opts, kr)
		if err != nil {
			return loaded, err
		}
		return loaded, errors.New("injected read failure")
	}, effects)
	if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "unlisted"}); w.Code == http.StatusOK {
		t.Fatalf("generation with a failing reload = %d %s", w.Code, w.Body.String())
	}
	var unlisted []string
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := ir.ActivePaths()
		if err != nil {
			return err
		}
		report, err := keys.ScanKeysDirectory(active, kr, nil)
		if err != nil {
			return err
		}
		for address := range report.Keys {
			if _, listed := ir.KeyIndexSnapshot().KeyMetadata[address]; !listed {
				unlisted = append(unlisted, address)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(unlisted) != 1 {
		t.Fatalf("the store holds %d keys the index does not list, want 1", len(unlisted))
	}
	comparison("a key the index does not list", compare(agent, auth.RoleAgent, "native.ed25519", nil, "unlisted", unlisted[0]),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch})
}
