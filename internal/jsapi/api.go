// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package jsapi provides JavaScript API bindings for the APlane engine.
//
// This package exposes engine functionality to JavaScript scripts running in
// the Goja runtime. Functions are organized into domain-specific files:
//   - api.go: Core API struct, registration, output, network/status, utilities
//   - accounts.go: Account queries, aliases, sets, signers
//   - apps.go: Application state reads and application call execution
//   - assets.go: ASA info, cache, lifecycle
//   - transactions.go: Payment, transfer, keyreg, rekey operations
//   - atomic.go: Atomic transaction groups
//   - helpers.go: Type conversion utilities
package jsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/dop251/goja"

	"github.com/aplane-algo/aplane/internal/engine"
)

// PluginExecutor defines the interface for executing plugin commands from JS.
type PluginExecutor interface {
	ExecutePlugin(name string, args []string) (success bool, message string, data interface{}, presentation interface{}, err error)
}

// Sweeper runs the shell's sweep for sweep(). The sweep command's workflow
// lives in apshellapp, which imports this package, so the host hands it in:
// sweep() and the sweep command are then one implementation and cannot come
// to mean different things.
type Sweeper interface {
	Sweep(ctx context.Context, req SweepRequest) (*SweepResult, error)
}

// SweepRequest is what sweep() asks for. Amounts are in base units, as
// everywhere in the JS API.
type SweepRequest struct {
	From    []string
	To      string
	AssetID uint64 // 0 is ALGO
	// Leaving is read only when LeavingSet. Without it an ALGO sweep leaves
	// each account its minimum balance and an ASA sweep leaves nothing.
	Leaving    uint64
	LeavingSet bool
	Fee        uint64
	UseFlatFee bool
	Wait       bool
	LsigArgs   map[string][]byte
}

// SweepResult is the outcome of a sweep, one item per source account.
type SweepResult struct {
	AssetID uint64
	To      string
	// Simulated is true when simulate mode was on: nothing was sent.
	Simulated bool
	Succeeded int
	Failed    int
	Items     []SweepItem
}

// SweepItem is one source account's outcome. Amount is what was to be sent,
// whether or not it was. Skipped says why nothing was sent (not an error);
// Error says why a transaction failed. A failed item can still carry a TxID:
// the transaction was sent and waiting for its confirmation failed.
type SweepItem struct {
	From      string
	Amount    uint64
	TxID      string
	Confirmed bool
	Skipped   string
	Error     string
}

// API provides JavaScript bindings for the engine.
type API struct {
	engine         *engine.Engine
	runtime        *goja.Runtime
	output         func(string)
	hostMu         sync.RWMutex
	pluginExecutor PluginExecutor
	sweeper        Sweeper
	ctxMu          sync.RWMutex
	ctx            context.Context
	budget         Budget
	// goErrorCtor is the runtime's GoError constructor, taken before any
	// script runs.
	goErrorCtor goja.Value
}

// Budget is a run's script-time budget, which the runner keeps: the time the
// script may spend anywhere but in a blocking operation.
type Budget interface {
	// Pause stops the clock for a blocking operation; resume starts it again
	// with the time left.
	Pause() (resume func())
	// Spent reports whether the time ran out.
	Spent() bool
}

// NewAPI creates a new JavaScript API instance. The engine owns the write,
// verbose and simulate modes; the API reads and sets them there.
func NewAPI(eng *engine.Engine, output func(string)) *API {
	return &API{
		engine: eng,
		output: output,
		ctx:    context.Background(),
	}
}

// Context returns the caller context for host-side work triggered by JS.
func (a *API) Context() context.Context {
	a.ctxMu.RLock()
	defer a.ctxMu.RUnlock()
	return a.ctx
}

// SetBudget sets the budget for one script execution, nil for none, and
// returns a cleanup function that restores the previous one.
func (a *API) SetBudget(b Budget) func() {
	a.ctxMu.Lock()
	prev := a.budget
	a.budget = b
	a.ctxMu.Unlock()
	return func() {
		a.ctxMu.Lock()
		a.budget = prev
		a.ctxMu.Unlock()
	}
}

func (a *API) currentBudget() Budget {
	a.ctxMu.RLock()
	defer a.ctxMu.RUnlock()
	return a.budget
}

// blocking stops the run's budget clock for a blocking operation: a signer,
// algod, plugin or prompt wait. A binding calls it as `defer a.blocking()()`
// once it has turned its arguments into Go values. No JavaScript may run
// while the clock is stopped: an argument's getter would run unmetered. So
// a stopped binding builds its result with ToValue and throws with a string
// or throwSubmitError, none of which runs a script's accessors.
func (a *API) blocking() (resume func()) {
	if b := a.currentBudget(); b != nil {
		return b.Pause()
	}
	return func() {}
}

// stopped says why the script is being stopped, or "" while it may go on.
func (a *API) stopped(ctx context.Context) string {
	if ctx.Err() != nil {
		return "the script was interrupted"
	}
	if b := a.currentBudget(); b != nil && b.Spent() {
		return "the script ran out of time"
	}
	return ""
}

// SetContext sets the caller context for one script execution and returns a
// cleanup function that restores the previous value.
func (a *API) SetContext(ctx context.Context) func() {
	if ctx == nil {
		ctx = context.Background()
	}
	a.ctxMu.Lock()
	prev := a.ctx
	a.ctx = ctx
	a.ctxMu.Unlock()
	return func() {
		a.ctxMu.Lock()
		a.ctx = prev
		a.ctxMu.Unlock()
	}
}

// SetPluginExecutor sets the plugin executor for the API.
func (a *API) SetPluginExecutor(executor PluginExecutor) {
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	a.pluginExecutor = executor
}

// SetSweeper sets the host's sweep implementation for sweep().
func (a *API) SetSweeper(sweeper Sweeper) {
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	a.sweeper = sweeper
}

func (a *API) getSweeper() Sweeper {
	a.hostMu.RLock()
	defer a.hostMu.RUnlock()
	return a.sweeper
}

func (a *API) getPluginExecutor() PluginExecutor {
	a.hostMu.RLock()
	defer a.hostMu.RUnlock()
	return a.pluginExecutor
}

// Engine returns the underlying engine bound to this API.
func (a *API) Engine() *engine.Engine {
	return a.engine
}

// RestoreModeState resets the engine's mode flags after a script run.
func (a *API) RestoreModeState(writeMode, verbose, simulate bool) {
	a.engine.SetWriteMode(writeMode)
	a.engine.SetVerbose(verbose)
	a.engine.SetSimulate(simulate)
}

// RegisterAll registers all API functions on the given Goja runtime.
func (a *API) RegisterAll(vm *goja.Runtime) error {
	a.runtime = vm
	// No script has run on vm yet, so no accessor of a script's can run here.
	a.goErrorCtor = vm.NewGoError(errors.New("")).Get("constructor")

	type binding struct {
		name string
		fn   func(goja.FunctionCall) goja.Value
	}

	bindings := []binding{
		// Standalone helpers.
		{"algo", makeAlgoFunc(vm)},
		{"microalgos", makeMicroalgosFunc(vm)},

		// Output functions.
		{"print", a.jsPrint},
		{"log", a.jsLog},

		// Network/status functions.
		{"network", a.jsNetwork},
		{"status", a.jsStatus},
		{"connected", a.jsConnected},

		// Utility functions.
		{"waitForTx", a.jsWaitForTx},
		{"setWriteMode", a.jsSetWriteMode},
		{"writeMode", a.jsWriteMode},
		{"setVerbose", a.jsSetVerbose},
		{"setSimulate", a.jsSetSimulate},
		{"simulate", a.jsSimulate},
		{"plugin", a.jsPlugin},

		// Account functions.
		{"balance", a.jsBalance},
		{"accounts", a.jsAccounts},
		{"resolve", a.jsResolve},
		{"alias", a.jsAlias},
		{"aliases", a.jsAliases},
		{"addAlias", a.jsAddAlias},
		{"removeAlias", a.jsRemoveAlias},
		{"set", a.jsSet},
		{"sets", a.jsSets},
		{"createSet", a.jsCreateSet},
		{"addToSet", a.jsAddToSet},
		{"removeFromSet", a.jsRemoveFromSet},
		{"deleteSet", a.jsDeleteSet},
		{"signers", a.jsSigners},
		{"holders", a.jsHolders},
		{"keys", a.jsKeys},
		{"signableAddresses", a.jsSignableAddresses},
		{"canSignFor", a.jsCanSignFor},

		// Asset functions.
		{"assetInfo", a.jsAssetInfo},
		{"cachedAssets", a.jsCachedAssets},
		{"cacheAsset", a.jsCacheAsset},
		{"uncacheAsset", a.jsUncacheAsset},
		{"clearAssetCache", a.jsClearAssetCache},
		{"getAsaId", a.jsGetAsaId},

		// Application functions.
		{"appDeploy", a.jsAppDeploy},
		{"appInfo", a.jsAppInfo},
		{"appGlobal", a.jsAppGlobal},
		{"appLocal", a.jsAppLocal},
		{"appBox", a.jsAppBox},
		{"appBoxes", a.jsAppBoxes},
		{"appCallRaw", a.jsAppCallRaw},
		{"appCall", a.jsAppCall},

		// Transaction functions.
		{"validate", a.jsValidate},
		{"send", a.jsSend},
		{"sweep", a.jsSweep},
		{"sendAsset", a.jsSendAsset},
		{"optIn", a.jsOptIn},
		{"optOut", a.jsOptOut},
		{"keyreg", a.jsKeyreg},
		{"participation", a.jsParticipation},
		{"incentiveEligible", a.jsIncentiveEligible},
		{"rekey", a.jsRekey},
		{"unrekey", a.jsUnrekey},
		{"isRekeyed", a.jsIsRekeyed},
		{"close", a.jsClose},
		{"sign", a.jsSign},
		{"plan", a.jsPlan},

		// Key management functions.
		{"keyTypes", a.jsKeyTypes},
		{"generateKey", a.jsGenerateKey},
		{"deleteKey", a.jsDeleteKey},

		// Atomic transaction functions.
		{"atomicSend", a.jsAtomicSend},
		{"atomicSendAsset", a.jsAtomicSendAsset},
	}

	for _, b := range bindings {
		if err := vm.Set(b.name, a.hostCall(b.name, b.fn)); err != nil {
			return fmt.Errorf("failed to register %s: %w", b.name, err)
		}
	}

	return nil
}

// hostCall wraps a binding so that its outcome is not lost when the script is
// stopped while it runs, by a cancellation or by running out of time. The
// runner then interrupts the script at its next instruction, so neither the
// value the call returns (a transaction ID, say) nor the error it throws
// would reach the script. The call itself is not cut short: it ends on its
// own terms, under its context, and when it ends after the script was
// stopped its outcome is printed on the script's output.
//
// A call made once the script is stopped, in the moment before the
// interrupt reaches the script, is not run: it throws at once and prints
// nothing, so a loop that catches errors cannot fill the output.
func (a *API) hostCall(name string, fn func(goja.FunctionCall) goja.Value) func(goja.FunctionCall) goja.Value {
	return func(call goja.FunctionCall) (returned goja.Value) {
		ctx := a.Context()
		if reason := a.stopped(ctx); reason != "" {
			if err := ctx.Err(); err != nil {
				reason = fmt.Sprintf("%s (%v)", reason, err)
			}
			panic(a.runtime.ToValue(fmt.Sprintf("%s() not run: %s", name, reason)))
		}
		defer func() {
			reason := a.stopped(ctx)
			if reason == "" {
				return
			}
			if thrown := recover(); thrown != nil {
				a.output(fmt.Sprintf("%s() ended after %s, failing with: %s", name, reason, thrownMessage(thrown)))
				panic(thrown)
			}
			if returned != nil && !goja.IsUndefined(returned) && !goja.IsNull(returned) {
				a.output(fmt.Sprintf("%s() ended after %s, returning: %s", name, reason, reportedValue(returned)))
			}
		}()
		return fn(call)
	}
}

func thrownMessage(thrown interface{}) string {
	switch v := thrown.(type) {
	case goja.Value:
		return v.String()
	case error:
		return v.Error()
	default:
		return fmt.Sprint(v)
	}
}

// reportedValueLimit caps how much of a value hostCall prints: a host call can
// return hundreds of accounts or a group's signed transaction bytes.
const reportedValueLimit = 256

// reportedValue renders v as one line of JSON (or its string form when it has
// none), cut at reportedValueLimit bytes with a marker giving the full size.
func reportedValue(v goja.Value) string {
	var text string
	if data, err := json.Marshal(v.Export()); err == nil {
		text = string(data)
	} else {
		text = v.String()
	}
	text = strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(text)
	if len(text) <= reportedValueLimit {
		return text
	}
	cut := reportedValueLimit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (truncated: %d of %d bytes shown)", text[:cut], cut, len(text))
}

// jsPrint outputs a message to the console.
func (a *API) jsPrint(call goja.FunctionCall) goja.Value {
	args := make([]interface{}, len(call.Arguments))
	for i, arg := range call.Arguments {
		args[i] = arg.Export()
	}
	msg := fmt.Sprint(args...)
	a.output(msg)
	return goja.Undefined()
}

// jsLog outputs a debug message (only in the engine's verbose mode).
func (a *API) jsLog(call goja.FunctionCall) goja.Value {
	if !a.engine.GetVerbose() {
		return goja.Undefined()
	}
	args := make([]interface{}, len(call.Arguments))
	for i, arg := range call.Arguments {
		args[i] = arg.Export()
	}
	msg := fmt.Sprint(args...)
	a.output("[debug] " + msg)
	return goja.Undefined()
}

// jsNetwork returns the current network name.
func (a *API) jsNetwork(call goja.FunctionCall) goja.Value {
	return a.runtime.ToValue(a.engine.GetNetwork())
}

// jsStatus returns connection status info.
func (a *API) jsStatus(call goja.FunctionCall) goja.Value {
	status := a.engine.GetStatus()
	return a.runtime.ToValue(map[string]interface{}{
		"network":     status.Network,
		"connected":   status.IsConnected,
		"target":      status.ConnectionTarget,
		"signingMode": status.SigningMode,
		"writeMode":   status.WriteMode,
		"simulate":    a.engine.GetSimulate(),
	})
}

// jsConnected returns true if connected to Signer.
func (a *API) jsConnected(call goja.FunctionCall) goja.Value {
	status := a.engine.GetStatus()
	return a.runtime.ToValue(status.IsConnected)
}

// jsWaitForTx waits for a transaction to be confirmed.
// waitForTx(txid, rounds) - Waits up to 'rounds' for confirmation
func (a *API) jsWaitForTx(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "waitForTx() requires a txid argument")
	txid := a.stringArg(call, 0)

	var rounds uint64 = 5 // Default 5 rounds
	if len(call.Arguments) > 1 {
		rounds = toUint64(a.runtime, call.Arguments[1])
	}

	defer a.blocking()()
	result, err := a.engine.WaitForConfirmationResult(a.Context(), txid, rounds)
	if result != nil && result.Output != "" {
		a.output(result.Output)
	}
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("waitForTx() error: %v", err)))
	}

	return a.runtime.ToValue(true)
}

// jsSetWriteMode enables or disables transaction JSON writing.
// setWriteMode(enabled) - Sets write mode
func (a *API) jsSetWriteMode(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "setWriteMode() requires a boolean argument")
	enabled := a.boolArg(call, 0, "setWriteMode()")
	a.engine.SetWriteMode(enabled)

	return goja.Undefined()
}

// jsWriteMode returns the current write mode setting.
// writeMode() - Returns boolean
func (a *API) jsWriteMode(call goja.FunctionCall) goja.Value {
	return a.runtime.ToValue(a.engine.GetWriteMode())
}

// jsSetVerbose enables or disables verbose output.
// setVerbose(enabled) - Sets verbose mode
func (a *API) jsSetVerbose(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "setVerbose() requires a boolean argument")
	enabled := a.boolArg(call, 0, "setVerbose()")
	a.engine.SetVerbose(enabled)

	return goja.Undefined()
}

// jsSetSimulate enables or disables transaction simulation mode.
// setSimulate(enabled) - Sets simulate mode
func (a *API) jsSetSimulate(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "setSimulate() requires a boolean argument")
	enabled := a.boolArg(call, 0, "setSimulate()")
	a.engine.SetSimulate(enabled)

	return goja.Undefined()
}

// jsSimulate returns the current simulate mode setting.
// simulate() - Returns boolean
func (a *API) jsSimulate(call goja.FunctionCall) goja.Value {
	return a.runtime.ToValue(a.engine.GetSimulate())
}

// jsPlugin executes an external plugin command.
// plugin(name, ...args) - Executes plugin and returns { success, message, data, presentation }
func (a *API) jsPlugin(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "plugin() requires at least a plugin/command name")
	executor := a.getPluginExecutor()
	if executor == nil {
		panic(a.runtime.ToValue("plugin() is not available (no plugin executor configured)"))
	}

	// First argument is the plugin/command name
	pluginName := a.stringArg(call, 0)

	// Remaining arguments are passed to the plugin
	args := make([]string, len(call.Arguments)-1)
	for i := 1; i < len(call.Arguments); i++ {
		args[i-1] = a.pluginArg(call, i)
	}

	defer a.blocking()()
	success, message, data, presentation, err := executor.ExecutePlugin(pluginName, args)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("plugin() error: %w", err))
	}

	// Return result object
	result := map[string]interface{}{
		"success": success,
		"message": message,
	}
	if data != nil {
		result["data"] = data
	}
	if presentation != nil {
		result["presentation"] = presentation
	}

	return a.runtime.ToValue(result)
}
