// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/zs"
)

// session runs the plugin's server over a script of request lines and
// returns its responses by request ID.
func session(t *testing.T, dir string, lines ...string) map[string]response {
	t.Helper()
	return sessionWith(t, dir, noNetwork, noClient, lines...)
}

func noNetwork(context.Context, string) (payerChain, error) {
	return nil, errors.New("no network in tests")
}

func noClient(context.Context, *pluginState) (*provider, error) {
	return nil, errors.New("no network in tests")
}

// sessionWith is session with the chain and the provider open replaced.
func sessionWith(t *testing.T, dir string, chain func(context.Context, string) (payerChain, error), open func(context.Context, *pluginState) (*provider, error), lines ...string) map[string]response {
	t.Helper()
	var out bytes.Buffer
	srv := &server{stateDir: dir, openProvider: open, openChain: chain}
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
	want := `{"model":"gpt-oss-120b","settings_revision":"1","relay_required":true,"tee_required":false,` +
		`"payer":{"network":"mainnet","address":"` + payer + `","asset":"USDC","decimals":6,` +
		`"per_ask_limit":"500000","daily_limit":"5000000","status_command":"zs status","recover_command":"zs recover"}}`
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

func TestCompleteRefusals(t *testing.T) {
	got := sessionWith(t, newStateDir(t), quietChain, noClient,
		call(1, methodInitialize, `{"network":"testnet"}`),
		call(2, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"1","request":{"messages":[]}}`),
		call(3, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"7","request":{"messages":[]}}`),
	)
	current := decodeResult[completeResult](t, got["2"])
	if current.Failure == nil || current.Failure.Kind != failureUnavailable || current.Failure.Code != "no_client" {
		t.Fatalf("complete without a client: %+v", current.Failure)
	}
	stale := decodeResult[completeResult](t, got["3"])
	if stale.Failure == nil || stale.Failure.Kind != failureRefused || stale.Failure.Code != "settings_changed" {
		t.Fatalf("complete on a stale revision: %+v", stale.Failure)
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
	if !address.Success || !strings.Contains(address.Message, payer) || !strings.Contains(address.Message, dir+"/payer.key") ||
		!strings.Contains(address.Message, "back up an encrypted copy of the whole directory "+dir+",") ||
		!strings.Contains(address.Message, "run zs recover restored before the next ask") || strings.Contains(address.Message, "Back that file up") {
		t.Fatalf("zs address: %+v", address)
	}
	status := decodeResult[executeResult](t, got["3"])
	for _, want := range []string{payer, "gpt-oss-120b", "0.50 USDC per ask", "5.00 USDC per UTC day", "revision 1", "TEE attestation not required", "ALGO:        unknown: could not reach mainnet: no network in tests", "Funding:     unknown"} {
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
	if got := state.ledgerText(false); got != "Today:       0.00 USDC counted against the daily cap" {
		t.Fatalf("an empty ledger: %q", got)
	}
	state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, state.spend, "t1", 100_000)
	if got := state.ledgerText(false); got != "Today:       0.10 USDC counted against the daily cap, 1 ticket at its ceiling until settled" {
		t.Fatalf("one open ticket: %q", got)
	}
	if got := state.ledgerText(true); got != "Today:       0.10 USDC counted against the daily cap, 1 ticket kept in the ledger until its rounds pass" {
		t.Fatalf("one open ticket of a closed payer: %q", got)
	}
	mustReserve(t, state.spend, "t2", 20_000)
	state.spend.latch(errors.New("disk full"))
	want := "Today:       0.12 USDC counted against the daily cap, 2 tickets at their ceiling until settled\n" +
		"Accounting:  ZeroSignal spending is blocked: disk full"
	if got := state.ledgerText(false); got != want {
		t.Fatalf("a blocked ledger:\n got %q\nwant %q", got, want)
	}
	if got := state.ledgerText(true); !strings.HasPrefix(got, "Today:       0.12 USDC counted against the daily cap, 2 tickets kept in the ledger until their rounds pass\n") {
		t.Fatalf("a closed payer's ledger: %q", got)
	}
}

// blockingSession runs a session whose turns stream nothing until they are
// cancelled.
func blockingSession(t *testing.T, lines ...string) map[string]response {
	t.Helper()
	return sessionWith(t, newStateDir(t), quietChain, func(_ context.Context, state *pluginState) (*provider, error) {
		return &provider{
			state: state,
			stream: func(ctx context.Context, _ zs.Request) modelStream {
				return &scriptedStream{ctx: ctx, guard: state.spend, block: true}
			},
			now:   time.Now,
			close: func(context.Context) {},
		}, nil
	}, lines...)
}

func TestCancelCompleteStopsTheRunningTurn(t *testing.T) {
	got := blockingSession(t,
		call(1, methodInitialize, `{"network":"mainnet"}`),
		call(2, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"1","request":{"messages":[]}}`),
		call(3, methodComplete, `{"ask_id":"a","round":2,"settings_revision":"1","request":{"messages":[]}}`),
		call(4, methodCancelComplete, `{"ask_id":"a","round":2}`),
		call(5, methodCancelComplete, `{"ask_id":"a","round":1}`),
		call(6, methodCancelComplete, `{"ask_id":"a","round":1}`),
	)
	if busy := decodeResult[completeResult](t, got["3"]); busy.Failure == nil || busy.Failure.Code != "busy" {
		t.Fatalf("a second turn while one runs: %+v", busy.Failure)
	}
	if other := decodeResult[cancelCompleteResult](t, got["4"]); other.Status != cancelAlreadyFinished {
		t.Fatalf("cancel of a turn not running: %+v", other)
	}
	if cancel := decodeResult[cancelCompleteResult](t, got["5"]); cancel.Status != cancelCancelled {
		t.Fatalf("cancel of the running turn: %+v", cancel)
	}
	if again := decodeResult[cancelCompleteResult](t, got["6"]); again.Status != cancelAlreadyFinished {
		t.Fatalf("cancel of a stopped turn: %+v", again)
	}
	if turn := decodeResult[completeResult](t, got["2"]); turn.Failure == nil || turn.Failure.Kind != failureCancelled {
		t.Fatalf("the cancelled turn: %+v", turn.Failure)
	}
}

func TestShutdownStopsTheRunningTurn(t *testing.T) {
	got := blockingSession(t,
		call(1, methodInitialize, `{"network":"mainnet"}`),
		call(2, methodComplete, `{"ask_id":"a","round":1,"settings_revision":"1","request":{"messages":[]}}`),
		call(3, methodShutdown, ""),
	)
	if turn := decodeResult[completeResult](t, got["2"]); turn.Failure == nil || turn.Failure.Kind != failureCancelled {
		t.Fatalf("the turn running at shutdown: %+v", turn.Failure)
	}
}

func TestTheNextRoundNeverFindsTheLastStillRunning(t *testing.T) {
	srv := &server{stateDir: newStateDir(t), openChain: quietChain, openProvider: func(_ context.Context, state *pluginState) (*provider, error) {
		return &provider{
			state: state,
			stream: func(ctx context.Context, _ zs.Request) modelStream {
				return &scriptedStream{ctx: ctx, guard: state.spend, err: &zs.Error{Kind: zs.KindBusy}}
			},
			now:   time.Now,
			close: func(context.Context) {},
		}, nil
	}}
	if !srv.initialize().Success {
		t.Fatal("initialize failed")
	}
	in, out := io.Pipe()
	srv.writer = bufio.NewWriter(out)
	answers := bufio.NewScanner(in)
	for round := 1; round <= 200; round++ {
		params := completeParams{AskID: "a", Round: round, SettingsRevision: "1"}
		if result, started := srv.startComplete(json.RawMessage(strconv.Itoa(round)), params); !started {
			t.Fatalf("round %d was refused: %+v", round, result.Failure)
		}
		if !answers.Scan() {
			t.Fatal("no answer")
		}
	}
}

// roundServer is an initialized server whose turns fail at once, and a
// function that starts a turn and, if it started, waits for its answer.
func roundServer(t *testing.T, dir string) func(ask string, round int) *providerFailure {
	t.Helper()
	srv := &server{stateDir: dir, openChain: quietChain, openProvider: func(context.Context, *pluginState) (*provider, error) {
		return nil, errors.New("no network in tests")
	}}
	if !srv.initialize().Success {
		t.Fatal("initialize failed")
	}
	in, out := io.Pipe()
	t.Cleanup(func() { _ = in.Close() })
	srv.writer = bufio.NewWriter(out)
	answers := bufio.NewScanner(in)
	return func(ask string, round int) *providerFailure {
		params := completeParams{AskID: ask, Round: round, SettingsRevision: "1"}
		result, started := srv.startComplete(json.RawMessage(strconv.Itoa(round)), params)
		if !started {
			return result.Failure
		}
		if !answers.Scan() {
			t.Fatal("no answer")
		}
		return nil
	}
}

// An ask's rounds start at 1 and rise by one. A repeated or skipped round
// is refused before any stream opens, an ask that ended cannot start again,
// and a restarted plugin resumes no ask it was running.
func TestRoundsRunInOrder(t *testing.T) {
	dir := newStateDir(t)
	start := roundServer(t, dir)
	for _, step := range []struct {
		ask     string
		round   int
		refused bool
	}{
		{"a", 2, true},
		{"a", 0, true},
		{"a", 1, false},
		{"a", 1, true},
		{"a", 3, true},
		{"a", 2, false},
		{"b", 1, false},
		{"a", 3, false},
		{"b", 1, true},
		{"b", 2, false},
	} {
		failure := start(step.ask, step.round)
		refused := failure != nil && failure.Kind == failureRefused && failure.Code == "out_of_order"
		if refused != step.refused {
			t.Fatalf("ask %s round %d: failure %+v, want refused %t", step.ask, step.round, failure, step.refused)
		}
	}
	restarted := roundServer(t, dir)
	if failure := restarted("a", 4); failure == nil || failure.Code != "out_of_order" {
		t.Fatalf("ask a round 4 after a restart: %+v, want it refused", failure)
	}
	if failure := restarted("c", 1); failure != nil {
		t.Fatalf("a new ask after a restart: %+v", failure)
	}
}
