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

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	rotatingsignerreg "github.com/aplane-algo/aplane/lsig/rotatingtriplewotsc/signerreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// POST /admin/generate/compare tells a client how a key the node holds
// compares with a generation request: a match, the facts that differ, or
// those its record can't establish, whoever generated it. It passes the compared key's own label and no other held
// one, it creates nothing, and it answers from the store, not from the keys
// it serves, which a failed reload leaves behind it.
func TestGenerateCompare(t *testing.T) {
	server, client, deployer := routeTestSigner(t)
	keysHeld := func() int { return len(server.productRuntime().KeyIndexSnapshot().KeyMetadata) }
	compare := func(keyType string, params map[string]string, label, address string) *httptest.ResponseRecorder {
		return serveAs(server, deployer, http.MethodPost, "/admin/generate/compare", signerapi.AdminGenerateCompareRequest{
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

	mine := generateAs(t, server, deployer, "treasury")
	generateAs(t, server, deployer, "hot")
	theirs := generateAs(t, server, client, "theirs")
	held := keysHeld()

	comparison("the request that made the key", compare("native.ed25519", nil, "treasury", mine),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch})
	comparison("another client's key", compare("native.ed25519", nil, "theirs", theirs),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch})
	comparison("another key type", compare("aplane.falcon1024.v1", nil, "treasury", mine),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonDiffers, Differences: []signerapi.ComparisonDifference{
			{Fact: signerapi.ComparisonFactKeyType},
		}})

	routeError(t, "a parameter the key type does not take", compare("native.ed25519", map[string]string{"network": "testnet"}, "treasury", mine), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	unknown := types.Address{9}.String()
	routeError(t, "an unknown address", compare("native.ed25519", nil, "probe", unknown), http.StatusNotFound, signerapi.ErrCodeNotFound)
	routeError(t, "no address", compare("native.ed25519", nil, "probe", ""), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	routeError(t, "an address in lower case", compare("native.ed25519", nil, "treasury", strings.ToLower(mine)), http.StatusBadRequest, signerapi.ErrCodeBadRequest)
	routeError(t, "another key's label", compare("native.ed25519", nil, "hot", mine), http.StatusConflict, signerapi.ErrCodeLabelInUse)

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
	if w := serveAs(server, deployer, http.MethodPost, "/admin/generate", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "unlisted"}); w.Code == http.StatusOK {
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
	comparison("a key the index does not list", compare("native.ed25519", nil, "unlisted", unlisted[0]),
		signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonMatch})
}

// A rotating key keeps its network only in its encrypted payload, so the
// route answers the request that made it as unverifiable, naming the
// parameter its record can't establish.
func TestGenerateCompareNamesWhatARotatingKeyDoesNotRecord(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	rotatingsignerreg.Register()
	const keyType = rotatingkey.RotatingTripleWotscV1
	enableKeyTypeForTest(t, server, keyType)
	request := signerapi.AdminGenerateRequest{KeyType: keyType, Label: "rotating",
		Parameters: map[string]string{rotatingkey.RotatingNetworkParameter: "testnet"}}
	w := serveAs(server, deployer, http.MethodPost, "/admin/generate", request)
	if w.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", w.Code, w.Body.String())
	}
	address := decodeRouteReply[signerapi.AdminGenerateResponse](t, w).Address

	w = serveAs(server, deployer, http.MethodPost, "/admin/generate/compare",
		signerapi.AdminGenerateCompareRequest{AdminGenerateRequest: request, Address: address})
	if w.Code != http.StatusOK {
		t.Fatalf("compare = %d %s", w.Code, w.Body.String())
	}
	want := signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonUnverifiable, Differences: []signerapi.ComparisonDifference{
		{Fact: signerapi.ComparisonFactParameter, Name: rotatingkey.RotatingNetworkParameter},
	}}
	if got := decodeRouteReply[signerapi.AdminGenerateCompareResponse](t, w); !reflect.DeepEqual(got, want) {
		t.Fatalf("compare = %+v, want %+v", got, want)
	}
}
