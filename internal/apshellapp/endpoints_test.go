// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/endpointrefs"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestEndpointImportDryRunDoesNotWriteFiles(t *testing.T) {
	dataDir := t.TempDir()
	app := newEndpointTestApp(t, dataDir)
	result, err := app.EndpointImport(t.Context(), EndpointImportRequest{
		Alias: "cosigner-local", Role: config.ClientEndpointRoleCosigner,
		Path: writeEndpointEnvelope(t, dataDir), DryRun: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun || !result.Created {
		t.Fatalf("result = %#v, want dry-run create", result)
	}
	if _, err := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("endpoints.yaml stat error = %v, want absent", err)
	}
}

func TestEndpointImportWritesV2ConnectionProfileOnly(t *testing.T) {
	dataDir := t.TempDir()
	app := newEndpointTestApp(t, dataDir)
	result, err := app.EndpointImport(t.Context(), EndpointImportRequest{
		Alias: "cosigner-local", Role: config.ClientEndpointRoleCosigner,
		Path: writeEndpointEnvelope(t, dataDir),
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(config.GetClientEndpointsPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "schema_version: 2") || strings.Contains(string(data), "published_cosigners") {
		t.Fatalf("endpoints.yaml = %q, want v2 connection profile only", data)
	}
	if strings.Contains(string(data), "port") {
		t.Fatalf("import wrote a port field: result = %#v, endpoints.yaml = %q", result, data)
	}
	if _, ok := app.eng.EndpointRegistry.Endpoint("cosigner-local"); !ok {
		t.Fatal("live engine endpoint registry was not refreshed")
	}
}

// Re-importing over an alias replaces its routing; the envelope carries no
// SSH paths, so the alias keeps the identity file and known-hosts path it had.
func TestEndpointImportKeepsTheAliasSSHPaths(t *testing.T) {
	dataDir := t.TempDir()
	stored := "schema_version: 2\nendpoints:\n  cosigner-local:\n    role: cosigner\n    url: ssh://old.example\n" +
		"    identity_file: keys/id\n    known_hosts_path: keys/known_hosts\n"
	if err := os.WriteFile(config.GetClientEndpointsPath(dataDir), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newEndpointTestApp(t, dataDir).EndpointImport(t.Context(), EndpointImportRequest{
		Alias: "cosigner-local", Role: config.ClientEndpointRoleCosigner,
		Path: writeEndpointEnvelope(t, dataDir),
	}); err != nil {
		t.Fatal(err)
	}
	registry, err := config.LoadStoredClientEndpointRegistry(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	want := config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: "ssh://127.0.0.1:2223",
		IdentityFile: "keys/id", KnownHostsPath: "keys/known_hosts",
	}
	if got := registry.Endpoints["cosigner-local"]; got != want {
		t.Fatalf("stored endpoint = %+v, want %+v", got, want)
	}
}

// An envelope from before the port fields were retired is refused: the
// envelope is strict, and nothing could honor the ports anyway.
func TestEndpointImportRejectsEnvelopeWithRetiredPortFields(t *testing.T) {
	dataDir := t.TempDir()
	data := []byte(`{"schema":"aplane.endpoint.v1","url":"ssh://127.0.0.1:2223","signer_port":11270,"local_port":12271}`)
	path := filepath.Join(dataDir, "cosigner-with-ports.endpoint.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := newEndpointTestApp(t, dataDir).EndpointImport(t.Context(), EndpointImportRequest{
		Alias: "cosigner-local", Role: config.ClientEndpointRoleCosigner, Path: path,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("EndpointImport() error = %v, want unknown field rejection", err)
	}
	if _, statErr := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(statErr) {
		t.Fatalf("endpoints.yaml stat error = %v, want absent", statErr)
	}
}

func TestEndpointImportPointsCosignerKeyDocumentsAtEndpointsAdd(t *testing.T) {
	documents := map[string]string{
		"witness": `{"schema":"aplane.witness-key-public.v1","key_type":"aplane.witness-falcon1024.v1"}`,
	}
	for name, document := range documents {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			path := filepath.Join(dataDir, "lab.cos.json")
			if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := newEndpointTestApp(t, dataDir).EndpointImport(t.Context(), EndpointImportRequest{
				Alias: "cosigner-local", Role: config.ClientEndpointRoleCosigner, Path: path,
			})
			want := "the signer imports it (apadmin cosigner import); on this client run 'endpoints add <cosigner-url> --alias cosigner-local'"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("EndpointImport() error = %v, want hint %q", err, want)
			}
			if _, statErr := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(statErr) {
				t.Fatalf("endpoints.yaml stat error = %v, want absent", statErr)
			}
		})
	}
}

func TestEndpointCreateCosignerAndListContainNoCachedInventory(t *testing.T) {
	dataDir := t.TempDir()
	app := newEndpointTestApp(t, dataDir)
	_, err := app.EndpointCreate(t.Context(), EndpointCreateRequest{Role: "cosigner",
		Alias: "cosigner-local", URL: "ssh://127.0.0.1:2223",
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := app.EndpointsList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Endpoints) != 1 || list.Endpoints[0].Alias != "cosigner-local" || list.Endpoints[0].Role != config.ClientEndpointRoleCosigner {
		t.Fatalf("endpoints = %#v", list.Endpoints)
	}
	show, err := app.EndpointShow(t.Context(), "cosigner-local")
	if err != nil || show.Endpoint.URL != "ssh://127.0.0.1:2223" {
		t.Fatalf("EndpointShow() = %#v, %v", show, err)
	}
}

// A signer endpoint is created from its URL as from an envelope: the same
// profile, the default signer when it is the only one, and a role that is
// neither is refused.
func TestEndpointCreateTakesASignerAsImportDoes(t *testing.T) {
	created, imported := t.TempDir(), t.TempDir()
	byURL, byEnvelope := newEndpointTestApp(t, created), newEndpointTestApp(t, imported)
	if _, err := byURL.EndpointCreate(t.Context(), EndpointCreateRequest{Alias: "vault", Role: config.ClientEndpointRoleSigner, URL: "ssh://127.0.0.1:2222"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imported, "vault.json"), []byte(`{"schema": "aplane.endpoint.v1", "url": "ssh://127.0.0.1:2222"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := byEnvelope.EndpointImport(t.Context(), EndpointImportRequest{Alias: "vault", Role: config.ClientEndpointRoleSigner, Path: filepath.Join(imported, "vault.json")}); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(config.GetClientEndpointsPath(imported))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(config.GetClientEndpointsPath(created))
	if err != nil || strings.ReplaceAll(string(got), created, "DIR") != strings.ReplaceAll(string(want), imported, "DIR") {
		t.Fatalf("endpoints.yaml from a URL = %q, from an envelope %q (%v)", got, want, err)
	}
	if decision := byURL.StartupConnectDecision(); !decision.ShouldConnect || decision.SSHPort != 2222 {
		t.Fatalf("startup decision = %+v, want the new signer", decision)
	}
	if _, err := byURL.EndpointCreate(t.Context(), EndpointCreateRequest{Alias: "other", Role: "admin", URL: "ssh://127.0.0.1:2224"}); err == nil {
		t.Fatal("an endpoint of role admin was created")
	}
}

// An endpoint import and a cosigner endpoint created by URL are one upsert:
// a dry run plans without writing, a real one saves and is reported as
// created, unchanged or updated.
func TestEndpointUpsertsReportWhatBecameOfTheAlias(t *testing.T) {
	dataDir := t.TempDir()
	app := newEndpointTestApp(t, dataDir)
	envelope := writeEndpointEnvelope(t, dataDir)
	importAs := func(dryRun bool) []string {
		t.Helper()
		result, err := app.EndpointImport(t.Context(), EndpointImportRequest{
			Alias: "sig", Role: config.ClientEndpointRoleSigner, Path: envelope, DryRun: dryRun,
		})
		if err != nil {
			t.Fatalf("EndpointImport(dry run %v) error = %v", dryRun, err)
		}
		return result.RenderLines
	}
	cosigner := func(url string, dryRun bool) []string {
		t.Helper()
		result, err := app.EndpointCreate(t.Context(), EndpointCreateRequest{Role: "cosigner", Alias: "cos", URL: url, DryRun: dryRun})
		if err != nil {
			t.Fatalf("EndpointCreateCosigner(%s, dry run %v) error = %v", url, dryRun, err)
		}
		return result.RenderLines
	}
	steps := []struct {
		name string
		got  func() []string
		want []string
	}{
		{"import dry run", func() []string { return importAs(true) },
			[]string{"Would import signer endpoint sig (created)", "  url: ssh://127.0.0.1:2223"}},
		{"import", func() []string { return importAs(false) },
			[]string{"Imported signer endpoint sig (created)", "  url: ssh://127.0.0.1:2223"}},
		{"import again", func() []string { return importAs(false) },
			[]string{"Imported signer endpoint sig (unchanged)", "  url: ssh://127.0.0.1:2223"}},
		{"cosigner dry run", func() []string { return cosigner("ssh://127.0.0.1:3333", true) },
			[]string{"Would configure cosigner endpoint cos (created)", "  url: ssh://127.0.0.1:3333"}},
		{"cosigner", func() []string { return cosigner("ssh://127.0.0.1:3333", false) },
			[]string{"Configured cosigner endpoint cos (created)", "  url: ssh://127.0.0.1:3333"}},
		{"cosigner moved", func() []string { return cosigner("ssh://127.0.0.1:3334", false) },
			[]string{"Configured cosigner endpoint cos (updated)", "  url: ssh://127.0.0.1:3334"}},
	}
	for _, step := range steps {
		if got := step.got(); !reflect.DeepEqual(got, step.want) {
			t.Fatalf("%s: render lines = %q, want %q", step.name, got, step.want)
		}
	}
	if endpoint, ok := app.eng.EndpointRegistry.Endpoint("cos"); !ok || endpoint.URL != "ssh://127.0.0.1:3334" {
		t.Fatalf("live registry cos = %+v, %v; want the moved endpoint", endpoint, ok)
	}
}

func TestEndpointDiscoverCosignersIsReadOnly(t *testing.T) {
	dataDir := t.TempDir()
	publicKey := testCosignerPublicKeyHex()
	componentKey := testComponentSelector(t, witness.Falcon1024V1, publicKey)
	server := newEndpointKeysServer(t, []signerapi.KeyInfo{{
		Address: componentKey, PublicKeyHex: publicKey, KeyType: witness.Falcon1024V1, IsWitnessKey: true,
	}})
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-local", server)
	before, err := os.ReadFile(config.GetClientEndpointsPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	app := newEndpointTestApp(t, dataDir)
	result, err := app.EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(config.GetClientEndpointsPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("read-only discovery changed endpoints.yaml\nbefore: %s\nafter: %s", before, after)
	}
	if result.CosignerKeyCount != 1 || len(result.Endpoints) != 1 || len(result.Endpoints[0].Keys) != 1 {
		t.Fatalf("discovery result = %#v", result)
	}
	assertHumanEndpointOutputUsesComponentOnly(t, result.RenderLines, publicKey, componentKey)
}

// A public key advertised under a second key type is another component key,
// not a repeat publication, whether one endpoint or two advertise it.
func TestEndpointDiscoverCosignersKeepsAPublicKeyUnderTwoKeyTypes(t *testing.T) {
	dataDir := t.TempDir()
	publicKey := testCosignerPublicKeyHex()
	raw, err := hex.DecodeString(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	const otherType = "example.witness-other.v1"
	server := newEndpointKeysServer(t, []signerapi.KeyInfo{
		{Address: testComponentSelector(t, witness.Falcon1024V1, publicKey), PublicKeyHex: publicKey, KeyType: witness.Falcon1024V1, IsWitnessKey: true},
		{Address: witness.DeriveID(otherType, raw), PublicKeyHex: publicKey, KeyType: otherType, IsWitnessKey: true},
	})
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-local", server)
	app := newEndpointTestApp(t, dataDir)
	result, err := app.EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
	if err != nil {
		t.Fatalf("EndpointDiscoverCosigners() error = %v", err)
	}
	if result.CosignerKeyCount != 2 || len(result.Endpoints) != 1 || len(result.Endpoints[0].Keys) != 2 {
		t.Fatalf("discovery result = %#v, want both key types", result)
	}
	if want := "Discovered cosigner inventory from 1 endpoint(s): 2 key(s)"; len(result.RenderLines) == 0 || result.RenderLines[0] != want {
		t.Fatalf("render lines = %q, want first line %q", result.RenderLines, want)
	}
}

func TestEndpointDiscoverCosignersRejectsDuplicatePublication(t *testing.T) {
	dataDir := t.TempDir()
	publicKey := testCosignerPublicKeyHex()
	componentKey := testComponentSelector(t, witness.Falcon1024V1, publicKey)
	keys := []signerapi.KeyInfo{{Address: componentKey, PublicKeyHex: publicKey, KeyType: witness.Falcon1024V1, IsWitnessKey: true}}
	first := newEndpointKeysServer(t, keys)
	second := newEndpointKeysServer(t, keys)
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-a", first)
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-b", second)
	app := newEndpointTestApp(t, dataDir)
	_, err := app.EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
	if err == nil || !strings.Contains(err.Error(), "under key type "+witness.Falcon1024V1+" advertised by both endpoint aliases") {
		t.Fatalf("EndpointDiscoverCosigners() error = %v, want duplicate rejection", err)
	}
}

func TestEndpointDiscoverCosignersReportsUnavailableEndpoint(t *testing.T) {
	dataDir := t.TempDir()
	writeCosignerEndpointURL(t, dataDir, "cosigner-offline", "ssh://127.0.0.1:1")
	app := newEndpointTestApp(t, dataDir)
	result, err := app.EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 1 || !result.Endpoints[0].Skipped || result.Endpoints[0].Error == "" {
		t.Fatalf("discovery result = %#v, want skipped unavailable endpoint", result)
	}
}

// An endpoint this client is not enrolled at, which may be apdeploy's alone, is
// reported and does not hide the others.
func TestEndpointDiscoverCosignersSkipsAnEndpointThatRefusesTheKey(t *testing.T) {
	dataDir := t.TempDir()
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-a", newUnenrolledEndpointKeysServer(t, nil))
	writeLiveCosignerEndpoint(t, dataDir, "cosigner-b", newEndpointKeysServer(t, nil))
	result, err := newEndpointTestApp(t, dataDir).EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
	if err != nil || len(result.Endpoints) != 2 {
		t.Fatalf("EndpointDiscoverCosigners() = %+v, %v", result, err)
	}
	if refused := result.Endpoints[0]; !refused.Skipped || !strings.Contains(refused.Error, "SSH auth failed") || result.Endpoints[1].Skipped {
		t.Fatalf("endpoints = %+v, want only the first skipped", result.Endpoints)
	}
}

func TestEndpointDiscoverCosignersRejectsMalformedMetadata(t *testing.T) {
	tests := []struct {
		name    string
		server  func(*testing.T) *sshtest.Node
		wantErr string
	}{
		{
			name: "metadata",
			server: func(t *testing.T) *sshtest.Node {
				return newEndpointKeysServer(t, []signerapi.KeyInfo{{
					Address: "INVALID", PublicKeyHex: "zz", KeyType: witness.Falcon1024V1, IsWitnessKey: true,
				}})
			},
			wantErr: "invalid cosigner discovery metadata",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := t.TempDir()
			server := tt.server(t)
			writeLiveCosignerEndpoint(t, dataDir, "cosigner-local", server)
			app := newEndpointTestApp(t, dataDir)
			_, err := app.EndpointDiscoverCosigners(t.Context(), EndpointDiscoverCosignersRequest{})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("EndpointDiscoverCosigners() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestEndpointDeleteUpdatesLiveRegistry(t *testing.T) {
	dataDir := t.TempDir()
	if _, err := upsertStoredClientEndpoint(dataDir, "primary", config.ClientEndpointConfig{Role: config.ClientEndpointRoleSigner, URL: "ssh://signer.example"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := upsertStoredClientEndpoint(dataDir, "secondary", config.ClientEndpointConfig{Role: config.ClientEndpointRoleCosigner, URL: "ssh://cosigner.example"}, true); err != nil {
		t.Fatal(err)
	}
	app := newEndpointTestApp(t, dataDir)
	if _, err := app.EndpointDelete(t.Context(), "secondary"); err != nil {
		t.Fatal(err)
	}
	if _, ok := app.eng.EndpointRegistry.Endpoint("secondary"); ok {
		t.Fatal("deleted endpoint remained in live registry")
	}
}

// An envelope that apadmin endpoint export writes is one apshell endpoints
// import reads: export and import apply the same URL rules, and an imported
// URL is the exported one.
func TestEndpointExportImportRoundTrip(t *testing.T) {
	tests := []struct {
		url       string
		wantURL   string
		exportErr string
		importErr string
	}{
		{url: "ssh://signer.example:2223", wantURL: "ssh://signer.example:2223"},
		{url: "ssh://signer.example:2223/", wantURL: "ssh://signer.example:2223"},
		{url: "ssh://[::1]:2223", wantURL: "ssh://[::1]:2223"},
		{url: "https://signer.example:8443", exportErr: `unsupported url scheme "https"; endpoints are ssh://host[:port]`},
		{url: "http://127.0.0.1:11270", exportErr: `unsupported url scheme "http"; endpoints are ssh://host[:port]`},
		{url: "http://signer.example:11270", exportErr: `unsupported url scheme "http"; endpoints are ssh://host[:port]`},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			dataDir := t.TempDir()
			data, err := endpointrefs.Marshal(endpointrefs.Envelope{Schema: endpointrefs.Schema, URL: tt.url})
			if tt.exportErr != "" {
				if err == nil || err.Error() != tt.exportErr {
					t.Fatalf("export error = %v, want %q", err, tt.exportErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("export error = %v", err)
			}
			path := filepath.Join(dataDir, "signer.endpoint.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := newEndpointTestApp(t, dataDir).EndpointImport(t.Context(), EndpointImportRequest{
				Alias: "main", Role: config.ClientEndpointRoleSigner, Path: path,
			})
			if tt.importErr != "" {
				if err == nil || err.Error() != tt.importErr {
					t.Fatalf("import error = %v, want %q", err, tt.importErr)
				}
				if _, statErr := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(statErr) {
					t.Fatalf("a refused import wrote endpoints.yaml: %v", statErr)
				}
				return
			}
			if err != nil || result.URL != tt.wantURL {
				t.Fatalf("import = %+v, %v; want URL %q", result, err, tt.wantURL)
			}
			stored, err := config.LoadStoredClientEndpointRegistry(dataDir)
			if err != nil || stored.Endpoints["main"].URL != tt.wantURL {
				t.Fatalf("stored registry = %+v, %v; want main at %q", stored, err, tt.wantURL)
			}
		})
	}
}

// The signer endpoint is the one endpoints delete refuses; the refusal
// leaves the live registry as it was.
func TestEndpointDeleteRefusesSignerEndpoint(t *testing.T) {
	dataDir := t.TempDir()
	if _, err := upsertStoredClientEndpoint(dataDir, "primary", config.ClientEndpointConfig{Role: config.ClientEndpointRoleSigner, URL: "ssh://signer.example"}, true); err != nil {
		t.Fatal(err)
	}
	app := newEndpointTestApp(t, dataDir)
	_, err := app.EndpointDelete(t.Context(), "primary")
	if err == nil || err.Error() != `endpoint alias "primary" is the signer endpoint` {
		t.Fatalf("EndpointDelete(primary) error = %v", err)
	}
	if _, err := app.EndpointsList(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := app.eng.EndpointRegistry.Endpoint("primary"); !ok {
		t.Fatal("a refused delete dropped the signer endpoint from the live registry")
	}
}

func TestConcurrentEndpointCreatesPreserveBothAliases(t *testing.T) {
	dataDir := t.TempDir()
	appA := newEndpointTestApp(t, dataDir)
	appB := newEndpointTestApp(t, dataDir)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, item := range []struct {
		app   *App
		alias string
		url   string
	}{{appA, "cosigner-a", "ssh://a.example"}, {appB, "cosigner-b", "ssh://b.example"}} {
		wg.Add(1)
		go func(item struct {
			app   *App
			alias string
			url   string
		}) {
			defer wg.Done()
			<-start
			_, err := item.app.EndpointCreate(context.Background(), EndpointCreateRequest{Role: "cosigner",
				Alias: item.alias, URL: item.url,
			})
			errs <- err
		}(item)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	registry, err := config.LoadStoredClientEndpointRegistry(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"cosigner-a", "cosigner-b"} {
		if _, ok := registry.Endpoint(alias); !ok {
			t.Fatalf("concurrent endpoint %q was lost: %#v", alias, registry.Endpoints)
		}
	}
}

func TestConcurrentEndpointCreatesReportAppliedPlan(t *testing.T) {
	const workers = 32
	dataDir := t.TempDir()
	apps := make([]*App, workers)
	for i := range apps {
		apps[i] = newEndpointTestApp(t, dataDir)
	}

	start := make(chan struct{})
	results := make(chan *EndpointCreateResult, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for _, app := range apps {
		wg.Add(1)
		go func(app *App) {
			defer wg.Done()
			<-start
			result, err := app.EndpointCreate(context.Background(), EndpointCreateRequest{Role: "cosigner",
				Alias: "shared", URL: "ssh://cosigner.example:2223",
			})
			if err != nil {
				errs <- err
				return
			}
			results <- result
		}(app)
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	created := 0
	for result := range results {
		if result.Created {
			created++
		}
		if result.Updated {
			t.Fatalf("identical concurrent upsert reported update: %#v", result)
		}
	}
	if created != 1 {
		t.Fatalf("created results = %d, want exactly one applied creation", created)
	}
}

func newEndpointTestApp(t *testing.T, dataDir string) *App {
	t.Helper()
	eng := engine.NewEngine("testnet")
	return New(eng, config.DefaultConfig(), dataDir)
}

func writeEndpointEnvelope(t *testing.T, dir string) string {
	t.Helper()
	data, err := endpointrefs.Marshal(endpointrefs.Envelope{
		Schema: endpointrefs.Schema, URL: "ssh://127.0.0.1:2223",
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cosigner-local.endpoint.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeLiveCosignerEndpoint stores a cosigner endpoint for an in-process node,
// with the node's client identity and pinned host key.
func writeLiveCosignerEndpoint(t *testing.T, dir, alias string, node *sshtest.Node) {
	t.Helper()
	if _, err := upsertStoredClientEndpoint(dir, alias, config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: node.URL,
		IdentityFile: node.IdentityFile, KnownHostsPath: node.KnownHostsPath,
	}, true); err != nil {
		t.Fatal(err)
	}
}

// writeCosignerEndpointURL stores a cosigner endpoint by URL alone, for
// destinations that are not reachable or not live.
func writeCosignerEndpointURL(t *testing.T, dir, alias, rawURL string) {
	t.Helper()
	if _, err := upsertStoredClientEndpoint(dir, alias, config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: rawURL,
	}, true); err != nil {
		t.Fatal(err)
	}
}

func testCosignerPublicKeyHex() string {
	return strings.Repeat("ab", witness.Falcon1024PublicKeySize)
}

func testComponentSelector(t *testing.T, keyType, publicKeyHex string) string {
	t.Helper()
	publicKey, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := witness.ID(keyType, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return selector
}

func assertHumanEndpointOutputUsesComponentOnly(t *testing.T, lines []string, publicKeyHex, componentID string) {
	t.Helper()
	output := strings.Join(lines, "\n")
	if !strings.Contains(output, componentID) {
		t.Fatalf("endpoint output = %q, want Witness Key ID %s", output, componentID)
	}
	if strings.Contains(output, publicKeyHex) || strings.Contains(output, strings.ToUpper(publicKeyHex)) {
		t.Fatalf("endpoint output leaked raw cosigner public key: %q", output)
	}
}

// newEndpointKeysServer starts an in-process cosigner node advertising keys.
func newEndpointKeysServer(t *testing.T, keys []signerapi.KeyInfo) *sshtest.Node {
	t.Helper()
	return newEndpointRoleKeysServer(t, "cosigner", keys)
}

// endpointRoleKeysHandler serves /status with nodeRole and /keys with keys.
func endpointRoleKeysHandler(nodeRole string, keys []signerapi.KeyInfo) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || (r.URL.Path != "/keys" && r.URL.Path != "/status") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/status" {
			_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{NodeRole: nodeRole, State: "unlocked"})
			return
		}
		_ = json.NewEncoder(w).Encode(signerapi.KeysResponse{Keys: keys})
	})
}

// newEndpointRoleKeysServer starts an in-process node of the given role
// advertising keys, with the test client's key enrolled.
func newEndpointRoleKeysServer(t *testing.T, nodeRole string, keys []signerapi.KeyInfo) *sshtest.Node {
	t.Helper()
	return sshtest.Serve(t, endpointRoleKeysHandler(nodeRole, keys))
}

// newUnenrolledEndpointKeysServer starts a cosigner node that refuses the
// test client's key and queues its enrollment request for an operator who
// never answers, so every connection fails authentication.
func newUnenrolledEndpointKeysServer(t *testing.T, keys []signerapi.KeyInfo) *sshtest.Node {
	t.Helper()
	return sshtest.ServeWithOptions(t, endpointRoleKeysHandler("cosigner", keys), sshtest.Options{
		Unenrolled: true,
		Queue:      true,
	})
}

func endpointStatusHandler(status int, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// newEndpointKeysServerHTTP serves keys over loopback HTTP for a signer
// client pointed at it directly.
func newEndpointKeysServerHTTP(t *testing.T, keys []signerapi.KeyInfo) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(endpointRoleKeysHandler("signer", keys))
	t.Cleanup(server.Close)
	return server
}

// newEndpointKeysStatusServer serves one fixed status and body over loopback
// HTTP, for a signer client that is pointed at it directly.
func newEndpointKeysStatusServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(endpointStatusHandler(status, body))
	t.Cleanup(server.Close)
	return server
}

// newEndpointKeysStatusNode fronts the same fixed response with an SSH node.
func newEndpointKeysStatusNode(t *testing.T, status int, body string) *sshtest.Node {
	t.Helper()
	return sshtest.Serve(t, endpointStatusHandler(status, body))
}

func TestEndpointChangeReportsFailedConfigReload(t *testing.T) {
	dataDir := t.TempDir()
	app := New(nil, config.DefaultConfig(), dataDir)
	if err := os.WriteFile(config.GetConfigPath(dataDir), []byte("network: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := app.EndpointCreate(context.Background(), EndpointCreateRequest{Role: "cosigner",
		Alias: "cosigner", URL: "ssh://127.0.0.1:2223",
	})
	if err == nil || !strings.Contains(err.Error(), "endpoint change was saved, but reloading the client config failed") {
		t.Fatalf("EndpointCreateCosigner() error = %v, want the failed reload reported", err)
	}
	if _, ok := app.Config.Endpoints.Endpoint("cosigner"); ok {
		t.Fatal("app adopted a config it could not reload")
	}
}

// upsertStoredClientEndpoint plans and writes one endpoint upsert.
func upsertStoredClientEndpoint(dataDir, alias string, endpoint config.ClientEndpointConfig, replace bool) (config.ClientEndpointRegistry, error) {
	plan, err := config.PlanStoredClientEndpointUpsert(dataDir, alias, endpoint, replace)
	if err != nil {
		return config.ClientEndpointRegistry{}, err
	}
	if err := config.SaveStoredClientEndpointRegistry(dataDir, plan.Registry); err != nil {
		return config.ClientEndpointRegistry{}, err
	}
	return plan.Registry, nil
}
