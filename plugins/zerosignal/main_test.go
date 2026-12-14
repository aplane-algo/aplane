// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// session runs the plugin's server over a script of request lines and
// returns its responses by request ID.
func session(t *testing.T, dir string, lines ...string) map[string]response {
	t.Helper()
	var out bytes.Buffer
	srv := &server{stateDir: dir}
	if err := srv.serve(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	responses := map[string]response{}
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		var resp struct {
			response
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			t.Fatalf("response %q: %v", scanner.Text(), err)
		}
		resp.response.Result = resp.Result
		responses[string(resp.ID)] = resp.response
	}
	return responses
}

func call(id int, method string, params string) string {
	if params == "" {
		params = "{}"
	}
	return `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"` + method + `","params":` + params + `}`
}

func decodeResult[T any](t *testing.T, resp response) T {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("error response: %+v", resp.Error)
	}
	var v T
	if err := json.Unmarshal(resp.Result.(json.RawMessage), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestInitializeOpensTheStateAndDeclaresTheProtocol(t *testing.T) {
	dir := newStateDir(t)
	got := session(t, dir, call(1, methodInitialize, `{"network":"testnet"}`))
	result := decodeResult[initializeResult](t, got["1"])
	if !result.Success || result.Protocol != pluginProtocol {
		t.Fatalf("initialize: %+v", result)
	}
	if _, err := loadPayer(dir); err != nil {
		t.Fatalf("no payer after initialize: %v", err)
	}
}

func TestInitializeFailsOnStateItCannotTrust(t *testing.T) {
	dir := newStateDir(t)
	mustChmod(t, dir, 0o755)
	got := session(t, dir, call(1, methodInitialize, `{"network":"testnet"}`))
	result := decodeResult[initializeResult](t, got["1"])
	if result.Success || !strings.Contains(result.Message, "mode 0755") {
		t.Fatalf("initialize: %+v", result)
	}
}

func TestProviderStatusReportsTheSettings(t *testing.T) {
	dir := newStateDir(t)
	got := session(t, dir,
		call(1, methodInitialize, `{"network":"localnet"}`),
		call(2, methodProviderStatus, ""),
	)
	payer, err := loadPayer(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The host's field names (internal/plugin/jsonrpc/complete.go).
	want := `{"model":"gpt-oss-120b","settings_revision":"1","relay_required":true,"tee_required":true,` +
		`"payer":{"network":"mainnet","address":"` + payer + `","asset":"USDC","decimals":6,` +
		`"per_ask_limit":"500000","daily_limit":"5000000"}}`
	if got := string(got["2"].Result.(json.RawMessage)); got != want {
		t.Fatalf("providerStatus:\n got %s\nwant %s", got, want)
	}
}

func TestProviderStatusNeedsInitialize(t *testing.T) {
	got := session(t, newStateDir(t), call(1, methodProviderStatus, ""))
	if got["1"].Error == nil {
		t.Fatalf("providerStatus before initialize: %+v", got["1"])
	}
}

func TestCompleteRefusesUntilTurnsAreBuilt(t *testing.T) {
	got := session(t, newStateDir(t),
		call(1, methodInitialize, `{"network":"testnet"}`),
		call(2, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"1","request":{"messages":[]}}`),
		call(3, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"7","request":{"messages":[]}}`),
		call(4, methodCancelComplete, `{"ask_id":"a","round":1}`),
	)
	current := decodeResult[completeResult](t, got["2"])
	if current.Failure == nil || current.Failure.Kind != failureUnavailable {
		t.Fatalf("complete: %+v", current.Failure)
	}
	stale := decodeResult[completeResult](t, got["3"])
	if stale.Failure == nil || stale.Failure.Kind != failureRefused || stale.Failure.Code != "settings_changed" {
		t.Fatalf("complete on a stale revision: %+v", stale.Failure)
	}
	if cancel := decodeResult[cancelCompleteResult](t, got["4"]); cancel.Status != cancelAlreadyFinished {
		t.Fatalf("cancelComplete: %+v", cancel)
	}
}

func TestZsCommands(t *testing.T) {
	dir := newStateDir(t)
	got := session(t, dir,
		call(1, methodInitialize, `{"network":"testnet"}`),
		call(2, methodExecute, `{"command":"zs","args":["address"],"context":{"network":"testnet"}}`),
		call(3, methodExecute, `{"command":"zs","args":["status"],"context":{"network":"testnet"}}`),
		call(4, methodExecute, `{"command":"zs","args":["fund","1"],"context":{"network":"testnet"}}`),
		call(5, methodExecute, `{"command":"zs","args":[],"context":{"network":"testnet"}}`),
	)
	payer, err := loadPayer(dir)
	if err != nil {
		t.Fatal(err)
	}
	address := decodeResult[executeResult](t, got["2"])
	if !address.Success || !strings.Contains(address.Message, payer) || !strings.Contains(address.Message, dir+"/payer.key") {
		t.Fatalf("zs address: %+v", address)
	}
	status := decodeResult[executeResult](t, got["3"])
	for _, want := range []string{payer, "gpt-oss-120b", "0.50 USDC per ask", "5.00 USDC per UTC day", "revision 1", "TEE attestation required", "Balances:    unknown"} {
		if !strings.Contains(status.Message, want) {
			t.Fatalf("zs status lacks %q:\n%s", want, status.Message)
		}
	}
	for _, id := range []string{"4", "5"} {
		if result := decodeResult[executeResult](t, got[id]); result.Success || result.Message != zsUsage {
			t.Fatalf("request %s: %+v", id, result)
		}
	}
}

func TestServeEndsAtShutdown(t *testing.T) {
	got := session(t, newStateDir(t),
		call(1, methodShutdown, ""),
		call(2, methodProviderStatus, ""),
	)
	if !decodeResult[shutdownResult](t, got["1"]).Success {
		t.Fatalf("shutdown: %+v", got["1"])
	}
	if _, answered := got["2"]; answered {
		t.Fatal("a request after shutdown was answered")
	}
}

func TestServeAnswersBadRequests(t *testing.T) {
	got := session(t, newStateDir(t),
		`not json`,
		call(2, "nonesuch", ""),
		call(3, methodInitialize, `[1]`),
	)
	for id, code := range map[string]int{"null": errCodeParse, "2": errCodeMethodNotFound, "3": errCodeInvalidParams} {
		if got[id].Error == nil || got[id].Error.Code != code {
			t.Fatalf("request %s: %+v, want code %d", id, got[id], code)
		}
	}
}

func TestFormatUSDC(t *testing.T) {
	for micro, want := range map[uint64]string{
		0:          "0.00",
		500_000:    "0.50",
		5_000_000:  "5.00",
		1:          "0.000001",
		1_234_500:  "1.2345",
		10_000_000: "10.00",
	} {
		if got := formatUSDC(micro); got != want {
			t.Errorf("formatUSDC(%d) = %s, want %s", micro, got, want)
		}
	}
}

func TestZsStatusShowsTheLedger(t *testing.T) {
	state, err := openState(newStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := state.ledgerText(); got != "Today:       0.00 USDC counted against the daily cap" {
		t.Fatalf("an empty ledger: %q", got)
	}
	state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, state.spend, "t1", 100_000)
	if got := state.ledgerText(); got != "Today:       0.10 USDC counted against the daily cap, 1 ticket at its ceiling until settled" {
		t.Fatalf("one open ticket: %q", got)
	}
	mustReserve(t, state.spend, "t2", 20_000)
	state.spend.latch(errors.New("disk full"))
	want := "Today:       0.12 USDC counted against the daily cap, 2 tickets at their ceiling until settled\n" +
		"Accounting:  ZeroSignal spending is blocked: disk full"
	if got := state.ledgerText(); got != want {
		t.Fatalf("a blocked ledger:\n got %q\nwant %q", got, want)
	}
}
