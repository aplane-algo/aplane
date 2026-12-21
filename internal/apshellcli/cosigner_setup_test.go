// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestParseEndpointsAddArgs(t *testing.T) {
	options, err := parseEndpointsAddArgs([]string{
		"ssh://Cosigner.example:2223/path", "--alias", "Field", "--replace", "--dry-run",
	})
	if err != nil {
		t.Fatal(err)
	}
	if options.request.Alias != "Field" || options.request.URL != "ssh://Cosigner.example:2223/path" ||
		!options.replace || !options.request.DryRun {
		t.Fatalf("options = %#v", options)
	}
	// The flag spelling still works.
	options, err = parseEndpointsAddArgs([]string{"--endpoint", "ssh://cosigner.example", "--alias", "field"})
	if err != nil || options.request.URL != "ssh://cosigner.example" {
		t.Fatalf("options = %#v err = %v", options, err)
	}
}

// A key file belongs on the signer; handing it to the client names the right
// command on each side instead of a usage line.
func TestParseEndpointsAddArgsRefusesAFile(t *testing.T) {
	_, err := parseEndpointsAddArgs([]string{"handoff.json", "--alias", "field"})
	if err == nil || !strings.Contains(err.Error(), "not a file") || !strings.Contains(err.Error(), "apadmin") {
		t.Fatalf("parseEndpointsAddArgs() error = %v, want the key-file guidance", err)
	}
	if _, err := parseEndpointsAddArgs([]string{"ssh://a.example", "ssh://b.example"}); err == nil || !strings.Contains(err.Error(), endpointsAddUsage) {
		t.Fatalf("parseEndpointsAddArgs() error = %v, want usage error for two URLs", err)
	}
}

func TestParseEndpointsAddArgsRejectsLocalPort(t *testing.T) {
	_, err := parseEndpointsAddArgs([]string{
		"ssh://cosigner.example", "--alias", "field", "--local-port", "12271",
	})
	if err == nil || !strings.Contains(err.Error(), endpointsAddUsage) {
		t.Fatalf("parseEndpointsAddArgs() error = %v, want usage error", err)
	}
}

func TestEndpointsAddScriptRequiresURL(t *testing.T) {
	state := &REPLState{AutoConfirm: true, Out: &bytes.Buffer{}}
	_, err := state.runEndpointsAdd([]string{"--alias", "field"})
	if err == nil || !strings.Contains(err.Error(), "cosigner URL is required") {
		t.Fatalf("runEndpointsAdd() error = %v, want the URL requirement", err)
	}
}

func TestCosignerSetupScriptRejectsConflictingReplacement(t *testing.T) {
	dataDir := t.TempDir()
	if _, err := upsertStoredClientEndpoint(dataDir, "field", config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: "ssh://old.example",
	}, true); err != nil {
		t.Fatal(err)
	}
	eng := newIsolatedTestEngine(t, "testnet")
	cfg, err := config.LoadConfig(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	state := &REPLState{
		Out: &bytes.Buffer{}, App: apshellapp.New(eng, cfg, dataDir), DataDir: dataDir,
		AutoConfirm: true, currentCommandCtx: context.Background(),
	}
	_, err = state.cmdEndpoints([]string{
		"add", "ssh://new.example", "--alias", "field", "--replace",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "review the replacement in interactive apshell") {
		t.Fatalf("cmdEndpoints() error = %v, want script replacement rejection", err)
	}
	registry, err := config.LoadStoredClientEndpointRegistry(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint, _ := registry.Endpoint("field"); endpoint.URL != "ssh://old.example" {
		t.Fatalf("script replacement changed endpoint: %#v", endpoint)
	}
}

func TestReadRequiredSetupValuePreservesCase(t *testing.T) {
	state := &REPLState{
		Out: &bytes.Buffer{},
		LineReader: func() (string, error) {
			return " ssh://Cosigner.EXAMPLE/CaseSensitivePath ", nil
		},
	}
	got, err := state.readRequiredSetupValue("Endpoint: ")
	if err != nil {
		t.Fatal(err)
	}
	if got != "ssh://Cosigner.EXAMPLE/CaseSensitivePath" {
		t.Fatalf("value = %q, want original case", got)
	}
}

func TestCosignerSetupDryRunDoesNotWriteOrConnect(t *testing.T) {
	dataDir := t.TempDir()
	eng := newIsolatedTestEngine(t, "testnet")
	cfg := config.DefaultConfig()
	var out bytes.Buffer
	state := &REPLState{
		Out: &out, App: apshellapp.New(eng, cfg, dataDir), DataDir: dataDir,
		AutoConfirm: true, currentCommandCtx: context.Background(),
	}
	result, err := state.cmdEndpoints([]string{
		"add", "ssh://cosigner.example", "--alias", "field", "--dry-run",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.RenderText(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "no files changed; host trust, access, node role, and routes were not checked") {
		t.Fatalf("output = %q", out.String())
	}
	if _, err := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("endpoints.yaml stat error = %v, want absent", err)
	}
}

func TestCosignerSetupRefreshesREPLConfigBeforeVerificationFailure(t *testing.T) {
	dataDir := t.TempDir()
	eng := newIsolatedTestEngine(t, "testnet")
	cfg := config.DefaultConfig()
	state := &REPLState{
		Out: &bytes.Buffer{}, App: apshellapp.New(eng, cfg, dataDir), DataDir: dataDir,
		AutoConfirm: true, currentCommandCtx: context.Background(),
	}

	_, err := state.cmdEndpoints([]string{
		"add", "ssh://127.0.0.1:1", "--alias", "field",
	}, nil)
	if err == nil {
		t.Fatal("cmdEndpoints() error = nil, want the unreachable node's verification failure")
	}
	endpoint, ok := state.App.Config.Endpoints.Endpoint("field")
	if !ok || endpoint.URL != "ssh://127.0.0.1:1" {
		t.Fatalf("REPL endpoint after partial setup = %#v/%v, want persisted field endpoint", endpoint, ok)
	}
	if appEndpoint, appOK := state.App.Config.Endpoints.Endpoint("field"); !appOK || appEndpoint != endpoint {
		t.Fatalf("REPL and application config diverged: repl=%#v app=%#v/%v", endpoint, appEndpoint, appOK)
	}
}

func TestContextAwarePromptAdaptersReturnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	state := &REPLState{
		currentCommandCtx: ctx,
		LineReaderContext: func(ctx context.Context) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		},
		HostKeyApprovalContext: func(ctx context.Context, _, _ string) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		},
	}
	if _, err := state.readInteractiveLine(); !errors.Is(err, context.Canceled) {
		t.Fatalf("readInteractiveLine() error = %v, want context.Canceled", err)
	}
	if _, err := buildHostKeyApproval(state)("host", "fingerprint"); !errors.Is(err, context.Canceled) {
		t.Fatalf("host approval error = %v, want context.Canceled", err)
	}
}

func TestHostKeyPromptNamesWhatItAsksYouToTrust(t *testing.T) {
	var out bytes.Buffer
	state := &REPLState{
		Out: &out,
		LineReaderContext: func(context.Context) (string, error) {
			return "y", nil
		},
	}

	approved, err := buildHostKeyApproval(state)("signer.example", "SHA256:abc")

	if err != nil || !approved {
		t.Fatalf("approval = %v, %v", approved, err)
	}
	for _, want := range []string{"signer.example", "SHA256:abc", sshtunnel.HostKeyApprovalTimeoutNotice()} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("prompt %q does not show %q", out.String(), want)
		}
	}
}

func TestAutomationGetsNoHostKeyPrompt(t *testing.T) {
	var out bytes.Buffer
	state := &REPLState{Out: &out, AutoConfirm: true}

	if _, err := buildHostKeyApproval(state)("signer.example", "SHA256:abc"); err == nil {
		t.Fatal("an unknown host was accepted without a person")
	}
	if out.Len() != 0 {
		t.Fatalf("printed %q", out.String())
	}
}

// A script trusts a host key it has not seen only when apshell was given its
// fingerprint, and says so; any other it refuses, saying how to give one.
func TestAScriptTrustsOnlyTheHostKeysItWasGiven(t *testing.T) {
	named := "SHA256:" + strings.Repeat("A", 43)
	var keys apshellapp.ScriptHostKeys
	if err := keys.Add(named); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "SHA256:abc", "MD5:" + strings.Repeat("A", 43), strings.Repeat("A", 43)} {
		if err := keys.Add(bad); err == nil {
			t.Errorf("Add(%q) took it", bad)
		}
	}
	var out bytes.Buffer
	state := &REPLState{Out: &out, AutoConfirm: true, Script: true, ScriptHostKeys: keys}
	if approved, err := buildHostKeyApproval(state)("signer.example:1127", named); err != nil || !approved {
		t.Fatalf("approval of the named key = %v, %v", approved, err)
	}
	if !strings.Contains(out.String(), "signer.example:1127") || !strings.Contains(out.String(), named) || !strings.Contains(out.String(), "-trust-host-key") {
		t.Fatalf("printed %q", out.String())
	}
	other := "SHA256:" + strings.Repeat("B", 43)
	// A script is told where the fingerprint to pass comes from, and is shown
	// the one presented to compare, never as a flag ready to paste.
	approved, err := buildHostKeyApproval(state)("signer.example:1127", other)
	if approved || err == nil || !strings.Contains(err.Error(), "presents "+other) || !strings.Contains(err.Error(), `"SSH fingerprint"`) ||
		!strings.Contains(err.Error(), "with -trust-host-key") || strings.Contains(err.Error(), "-trust-host-key "+other) {
		t.Fatalf("approval of another key = %v, %v", approved, err)
	}
	// MCP has no -trust-host-key, so it is not told of it.
	mcp := &REPLState{Out: io.Discard, AutoConfirm: true}
	if approved, err := buildHostKeyApproval(mcp)("signer.example:1127", named); approved || err == nil || strings.Contains(err.Error(), "trust-host-key") {
		t.Fatalf("approval under MCP = %v, %v", approved, err)
	}
}

// The enrollment request returns at once, and what is printed meanwhile says
// nothing of waiting for the operator.
func TestCosignerEnrollmentNoticeDoesNotWait(t *testing.T) {
	var lines []string
	state := &REPLState{Out: io.Discard, ProgressLine: func(line string) { lines = append(lines, line) }}
	state.printCosignerEnrollmentWait("SHA256:abc")
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "  SHA256:abc") || strings.Contains(text, "Waiting") || strings.Contains(text, "open") {
		t.Fatalf("notice = %q", text)
	}
}

func TestIdentityCreatedIsAnnouncedAsProgress(t *testing.T) {
	var lines []string
	state := &REPLState{Out: io.Discard, ProgressLine: func(line string) { lines = append(lines, line) }}

	state.announceIdentityCreated(sshtunnel.IdentityCreated{Path: "/keys/id", Fingerprint: "SHA256:abc"})

	got := strings.Join(lines, "\n")
	for _, want := range []string{"/keys/id", "SHA256:abc", "endpoints public-key"} {
		if !strings.Contains(got, want) {
			t.Fatalf("announcement %q does not show %q", got, want)
		}
	}
}

func testCLIWitnessReference(t *testing.T) witness.PublicReference {
	t.Helper()
	publicKey := bytes.Repeat([]byte{0x4a}, witness.Falcon1024PublicKeySize)
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := witness.NewPublicReference(witness.Falcon1024V1, keyID, hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	return reference
}

func TestCosignerStatusWorksWithoutSignerAndProjectsResults(t *testing.T) {
	dir := t.TempDir()
	eng := newIsolatedTestEngine(t, "testnet")
	cfg := config.DefaultConfig()
	state := &REPLState{App: apshellapp.New(eng, cfg, dir), DataDir: dir, AutoConfirm: true}
	result, err := state.cmdCosigner([]string{"status"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := result.RenderText(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No cosigner connections") || !strings.Contains(out.String(), "Unavailable:") {
		t.Fatalf("status=%s", out.String())
	}
	if _, err := state.cmdCosigner([]string{"status", "extra"}, nil); err == nil {
		t.Fatal("accepted extra argument")
	}
}

func newEndpointsAddTestState(t *testing.T, dataDir string, out *bytes.Buffer) *REPLState {
	t.Helper()
	eng := newIsolatedTestEngine(t, "testnet")
	cfg, err := config.LoadConfig(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return &REPLState{
		Out: out, App: apshellapp.New(eng, cfg, dataDir), DataDir: dataDir,
		AutoConfirm: true, currentCommandCtx: context.Background(),
	}
}

// newCLICosignerNode serves the node role and key inventory guided setup reads.
func newCLICosignerNode(t *testing.T, reference witness.PublicReference) *sshtest.Node {
	t.Helper()
	return sshtest.Serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/status":
			_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{NodeRole: "cosigner", State: "unlocked"})
		case "/keys":
			_ = json.NewEncoder(w).Encode(signerapi.KeysResponse{Keys: []signerapi.KeyInfo{{
				Address: reference.WitnessKeyID, PublicKeyHex: reference.PublicKeyHex,
				KeyType: reference.KeyType, IsWitnessKey: true,
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
}

// writeCLICosignerConnection stores a cosigner connection to an in-process
// node, with the node's client identity and pinned host key.
func writeCLICosignerConnection(t *testing.T, dataDir, alias string, node *sshtest.Node) {
	t.Helper()
	if _, err := upsertStoredClientEndpoint(dataDir, alias, config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: node.URL,
		IdentityFile: node.IdentityFile, KnownHostsPath: node.KnownHostsPath,
	}, true); err != nil {
		t.Fatal(err)
	}
}

// writeCLICosignerConnectionURL stores a cosigner connection by URL alone.
func writeCLICosignerConnectionURL(t *testing.T, dataDir, alias, rawURL string) {
	t.Helper()
	if _, err := upsertStoredClientEndpoint(dataDir, alias, config.ClientEndpointConfig{
		Role: config.ClientEndpointRoleCosigner, URL: rawURL,
	}, true); err != nil {
		t.Fatal(err)
	}
}

// A second key on a connected cosigner needs no client change: running setup
// again for the same address reuses the connection without a name or a prompt.
func TestEndpointsAddReusesExistingConnectionWithoutAlias(t *testing.T) {
	dataDir := t.TempDir()
	server := newCLICosignerNode(t, testCLIWitnessReference(t))
	writeCLICosignerConnection(t, dataDir, "treasury", server)
	endpointsPath := config.GetClientEndpointsPath(dataDir)
	before, err := os.ReadFile(endpointsPath)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	state := newEndpointsAddTestState(t, dataDir, &out)
	result, err := state.cmdEndpoints([]string{"add", server.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.RenderText(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Already configured as treasury. Checking access...",
		"Connection treasury ready.",
		"1 cosigner key(s) advertised.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %q", out.String(), want)
		}
	}
	after, err := os.ReadFile(endpointsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("endpoints.yaml changed on a rerun:\n%s\nwant:\n%s", after, before)
	}
}

func TestEndpointsAddScriptRequiresAliasForNewConnection(t *testing.T) {
	dataDir := t.TempDir()
	state := newEndpointsAddTestState(t, dataDir, &bytes.Buffer{})
	_, err := state.cmdEndpoints([]string{"add", "--endpoint", "ssh://cosigner.example"}, nil)
	if err == nil || !strings.Contains(err.Error(), "--alias is required in script mode") {
		t.Fatalf("cmdEndpoints() error = %v, want the script alias requirement", err)
	}
	if _, statErr := os.Stat(config.GetClientEndpointsPath(dataDir)); !os.IsNotExist(statErr) {
		t.Fatalf("endpoints.yaml stat error = %v, want absent", statErr)
	}
}

func TestEndpointsAddRefusesSecondNameForConfiguredCosigner(t *testing.T) {
	dataDir := t.TempDir()
	writeCLICosignerConnectionURL(t, dataDir, "treasury", "ssh://cosigner.example:1127")
	state := newEndpointsAddTestState(t, dataDir, &bytes.Buffer{})
	_, err := state.cmdEndpoints([]string{"add", "--endpoint", "ssh://cosigner.example:1127", "--alias", "second"}, nil)
	if !errors.Is(err, apshellapp.ErrCosignerEndpointAlreadyConfigured) || !strings.Contains(err.Error(), "--alias treasury") {
		t.Fatalf("cmdEndpoints() error = %v, want guidance to reuse treasury", err)
	}
}

func TestEndpointsAddIsBlockedForAutomationOnly(t *testing.T) {
	if err := guardAutomatedEndpoints([]string{"add", "ssh://cosigner.example"}); err == nil {
		t.Fatal("guardAutomatedEndpoints() allowed guided setup")
	}
	// A signer endpoint from a URL alone is no new way for automation to set
	// or re-point one; however its flags are spelled, it is refused.
	for _, args := range [][]string{
		{"create", "--alias", "vault", "--role", "signer", "--endpoint", "ssh://signer.example:1127"},
		{"create", "-r", "signer", "--endpoint", "ssh://signer.example:1127", "--alias", "vault", "--dry-run"},
	} {
		if err := guardAutomatedEndpoints(args); err == nil || !strings.Contains(err.Error(), "unavailable through MCP") {
			t.Fatalf("guardAutomatedEndpoints(%v) error = %v, want refused", args, err)
		}
	}
	for _, args := range [][]string{{"list"}, {"show", "field"}, {"import", "--alias", "a"}, {"create"},
		{"create", "--alias", "control", "--role", "cosigner", "--endpoint", "ssh://cosigner.example:1127"}, {"discover-cosigners"}, nil} {
		if err := guardAutomatedEndpoints(args); err != nil {
			t.Fatalf("guardAutomatedEndpoints(%v) error = %v, want allowed", args, err)
		}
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
