// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apshellapp"
)

// unfinishedPluginShell is a shell on f's engine whose plugin command "wf"
// submits a payment from a to b, then fails in its continuation.
func unfinishedPluginShell(t *testing.T, f *submitFixture) *REPLState {
	t.Helper()
	txn, err := transaction.MakePaymentTxn(f.a.Address.String(), f.b.Address.String(), 1000, nil, "", types.SuggestedParams{
		Fee: 1000, FirstRoundValid: 1000, LastRoundValid: 1900, GenesisHash: f.genesis, GenesisID: "testnet-v1.0", FlatFee: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, _ := scriptedPluginShellOnEngine(t, f.eng,
		map[string]any{
			"success": true, "message": "pay",
			"transactions": []map[string]any{{"type": "raw", "encoded": base64.StdEncoding.EncodeToString(msgpack.Encode(txn))}},
			"continuation": map[string]any{"command": "wf", "args": []string{"next"}},
		},
		map[string]any{"success": false, "message": "step two failed"},
	)
	return state
}

// A plugin run that fails after a step it submitted halts the ask at once,
// though MCP reports a plugin's failure as a result and not an error. Its
// result keeps the shape an MCP client sees.
func TestAnUnfinishedPluginRunHaltsTheAsk(t *testing.T) {
	f := newSubmitFixture(t, nodeConfirms)
	state := unfinishedPluginShell(t, f)
	watch, ctx := apshellapp.NewAskWatch(context.Background())
	defer watch.End()
	defer state.bindCommandContext(ctx)()

	watch.BeginCall()
	result := mcpExecuteCommand(state, Command{Name: "wf", Args: []string{"start"}}, false)
	halt := watch.EndCall(result.IsError)
	if result.IsError {
		t.Fatalf("result = %+v, want the plugin's own result", result)
	}
	if halt == nil || halt.Reason != apshellapp.HaltPartial {
		t.Fatalf("halt = %v, want the ask halted as partly done", halt)
	}
	if f.submits != 1 {
		t.Fatalf("%d submit(s), want the first step's", f.submits)
	}
}

// In JavaScript the halt comes before plugin() returns, so a script that
// catches the failure cannot sign or send anything more.
func TestAnUnfinishedPluginRunStopsTheRestOfTheScript(t *testing.T) {
	f := newSubmitFixture(t, nodeConfirms)
	state := unfinishedPluginShell(t, f)
	watch, ctx := apshellapp.NewAskWatch(context.Background())
	defer watch.End()
	defer state.bindCommandContext(ctx)()

	watch.BeginCall()
	code := fmt.Sprintf(`try { plugin("wf", "start") } catch (e) {}
try { send(%q, %q, 1000) } catch (e) {}`, f.a.Address, f.b.Address)
	result := mcpJSExecutionResult(ctx, state, code)
	halt := watch.EndCall(result.IsError)
	if halt == nil || halt.Reason != apshellapp.HaltPartial {
		t.Fatalf("halt = %v, want the ask halted as partly done", halt)
	}
	if f.signRequests != 1 || f.submits != 1 {
		t.Fatalf("%d sign request(s) and %d submit(s), want the plugin's step alone", f.signRequests, f.submits)
	}
}
