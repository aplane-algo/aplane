// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package jsapi

// JavaScript API functions for transaction operations:
// - ALGO transfers (send, validate, sweep, close)
// - ASA transfers (sendAsset, optIn, optOut)
// - Key registration (keyreg, participation, incentiveEligible)
// - Rekey operations (rekey, unrekey, isRekeyed)
// - External transactions (sign)

import (
	"fmt"
	"strings"

	"github.com/dop251/goja"

	"github.com/aplane-algo/aplane/internal/algo"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/submitwatch"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// jsValidate validates signing capability by sending 0 ALGO to self.
// validate(account, { lsigArgs })
func (a *API) jsValidate(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "validate() requires an address or alias argument")
	addressOrAlias := a.stringArg(call, 0)
	var lsigArgs map[string][]byte
	if m := a.objectArg(call, 1, "validate()"); m != nil {
		a.refuseUnknownKeys(m, "validate() option", "lsigArgs")
		lsigArgs = a.lsigArgsOption(m, "validate()")
	}

	addr, _, err := a.engine.ResolveAddress(addressOrAlias)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("validate() error resolving address: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PreparePayment(a.Context(), engine.SendPaymentParams{
		From:   addr,
		To:     addr,
		Amount: 0,
		Note:   "validate",
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("validate() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(lsigArgs), true)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("validate() error: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
		"address":   addr,
	})
}

// jsSend sends ALGO from one account to another.
func (a *API) jsSend(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 3, "send() requires from, to, and amount arguments")
	from := a.stringArg(call, 0)
	to := a.stringArg(call, 1)
	amount := toUint64(a.runtime, call.Arguments[2])

	opts := a.parseNotedTxnOptions(call, 3, "send()")

	fromAddr, _, err := a.engine.ResolveAddress(from)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("send() error resolving from address: %v", err)))
	}
	toAddr, _, err := a.engine.ResolveAddress(to)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("send() error resolving to address: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PreparePayment(a.Context(), engine.SendPaymentParams{
		From:       fromAddr,
		To:         toAddr,
		Amount:     amount,
		Note:       opts.Note,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("send() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("send() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// jsSweep sends each source account's balance, less what is to be left, to
// one destination. It is the shell's sweep command: the account stays open.
// (It used to close the account, which close() does.)
//
//	sweep(from, to, {asset, leaving, fee, wait, lsigArgs})
//
// from is one account or an array of them. asset is an asset ID (0 or absent
// is ALGO) and leaving is in base units; without it an ALGO sweep leaves each
// account its minimum balance.
func (a *API) jsSweep(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "sweep() requires from and to arguments")
	sweeper := a.getSweeper()
	if sweeper == nil {
		panic(a.runtime.ToValue("sweep() is not available in this host"))
	}

	var from []string
	if _, isList := call.Arguments[0].Export().([]interface{}); isList {
		from = a.stringArrayArg(call.Arguments[0], "sweep() from")
		if len(from) == 0 {
			panic(a.runtime.ToValue("sweep() from: the list of accounts is empty"))
		}
	} else {
		from = []string{a.stringArg(call, 0)}
	}
	req := SweepRequest{From: from, To: a.stringArg(call, 1), Wait: true}
	// The address resolver passes an empty name over, which would drop a
	// source from the list or sweep to no destination.
	for i, account := range req.From {
		if account == "" {
			panic(a.runtime.ToValue(fmt.Sprintf("sweep() from: account %d is empty", i+1)))
		}
	}
	if req.To == "" {
		panic(a.runtime.ToValue("sweep() to: the destination is empty"))
	}

	if m := a.objectArg(call, 2, "sweep()"); m != nil {
		a.refuseUnknownKeys(m, "sweep() option", "asset", "leaving", "fee", "wait", "lsigArgs")
		req.AssetID, _ = a.optionUint64(m, "asset", "sweep()")
		req.Leaving, req.LeavingSet = a.optionUint64(m, "leaving", "sweep()")
		req.Fee, req.UseFlatFee = a.optionUint64(m, "fee", "sweep()")
		if wait, ok := a.optionBool(m, "wait", "sweep()"); ok {
			req.Wait = submitwatch.Wait(a.Context(), wait)
		}
		req.LsigArgs = a.lsigArgsOption(m, "sweep()")
	}

	defer a.blocking()()
	result, err := sweeper.Sweep(a.Context(), req)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("sweep() error: %w", err))
	}

	items := make([]interface{}, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, map[string]interface{}{
			"from":      item.From,
			"amount":    jsUint(item.Amount),
			"txid":      item.TxID,
			"confirmed": item.Confirmed,
			"skipped":   item.Skipped,
			"error":     item.Error,
		})
	}
	return a.runtime.ToValue(map[string]interface{}{
		"asset":     jsUint(result.AssetID),
		"to":        result.To,
		"simulated": result.Simulated,
		"succeeded": result.Succeeded,
		"failed":    result.Failed,
		"items":     items,
	})
}

// jsSendAsset sends an ASA from one account to another.
func (a *API) jsSendAsset(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 4, "sendAsset() requires from, to, assetId, and amount arguments")
	from := a.stringArg(call, 0)
	to := a.stringArg(call, 1)
	assetID := toUint64(a.runtime, call.Arguments[2])
	amount := toUint64(a.runtime, call.Arguments[3])

	opts := a.parseNotedTxnOptions(call, 4, "sendAsset()")

	fromAddr, _, err := a.engine.ResolveAddress(from)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("sendAsset() error resolving from address: %v", err)))
	}
	toAddr, _, err := a.engine.ResolveAddress(to)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("sendAsset() error resolving to address: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PrepareASATransfer(a.Context(), engine.SendASAParams{
		From:       fromAddr,
		To:         toAddr,
		AssetID:    assetID,
		Amount:     amount,
		Note:       opts.Note,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("sendAsset() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("sendAsset() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// jsOptIn opts an account into an ASA.
func (a *API) jsOptIn(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "optIn() requires account and assetId arguments")
	account := a.stringArg(call, 0)
	assetID := toUint64(a.runtime, call.Arguments[1])

	opts := a.parseTxnOptions(call, 2, "optIn()")

	accountAddr, _, err := a.engine.ResolveAddress(account)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("optIn() error resolving account: %v", err)))
	}

	defer a.blocking()()
	prep, err := a.engine.PrepareOptIn(a.Context(), engine.OptInParams{
		Account:    accountAddr,
		AssetID:    assetID,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("optIn() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("optIn() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// jsOptOut opts an account out of an ASA.
func (a *API) jsOptOut(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "optOut() requires account and assetId arguments")
	account := a.stringArg(call, 0)
	assetID := toUint64(a.runtime, call.Arguments[1])

	closeTo, opts := a.parseOptOutArgs(call)

	accountAddr, _, err := a.engine.ResolveAddress(account)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("optOut() error resolving account: %v", err)))
	}

	closeToAddr := ""
	if closeTo != "" {
		closeToAddr, _, err = a.engine.ResolveAddress(closeTo)
		if err != nil {
			panic(a.runtime.ToValue(fmt.Sprintf("optOut() error resolving closeTo: %v", err)))
		}
	}

	defer a.blocking()()
	prep, _, err := a.engine.PrepareOptOut(a.Context(), engine.OptOutParams{
		Account:    accountAddr,
		AssetID:    assetID,
		CloseTo:    closeToAddr,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("optOut() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("optOut() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// jsKeyreg marks an account online or offline for consensus participation.
// keyreg(account, "offline", { lsigArgs }) - Mark account offline
// keyreg(account, "online", { votekey, selkey, sproofkey, votefirst, votelast, keydilution, eligible, lsigArgs }) - Mark online
func (a *API) jsKeyreg(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "keyreg() requires account and mode arguments")
	account := a.stringArg(call, 0)
	mode := a.stringArg(call, 1)

	if mode != "online" && mode != "offline" {
		panic(a.runtime.ToValue("keyreg() mode must be 'online' or 'offline'"))
	}

	accountAddr, _, err := a.engine.ResolveAddress(account)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("keyreg() error resolving account: %v", err)))
	}

	params := engine.KeyRegParams{
		Account: accountAddr,
		Mode:    mode,
	}

	var lsigArgs map[string][]byte
	if mode == "online" {
		lsigArgs = a.keyRegOnlineOptions(call, &params)
	} else if m := a.objectArg(call, 2, "keyreg()"); m != nil {
		a.refuseUnknownKeys(m, "keyreg() offline option", "lsigArgs")
		lsigArgs = a.lsigArgsOption(m, "keyreg()")
	}

	defer a.blocking()()
	prep, err := a.engine.PrepareKeyReg(a.Context(), params)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("keyreg() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(lsigArgs), true)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("keyreg() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// keyRegOnlineOptions reads the participation keys of an online keyreg()
// from its options into params, and returns its lsigArgs.
func (a *API) keyRegOnlineOptions(call goja.FunctionCall, params *engine.KeyRegParams) map[string][]byte {
	opts := a.objectArg(call, 2, "keyreg()")
	if opts == nil {
		panic(a.runtime.ToValue("keyreg() online mode requires options with participation keys"))
	}
	a.refuseUnknownKeys(opts, "keyreg() option", "votekey", "selkey", "sproofkey", "votefirst", "votelast", "keydilution", "eligible", "lsigArgs")

	if v, ok := a.optionString(opts, "votekey", "keyreg()"); ok {
		params.VoteKey = v
	}
	if v, ok := a.optionString(opts, "selkey", "keyreg()"); ok {
		params.SelectionKey = v
	}
	if v, ok := a.optionString(opts, "sproofkey", "keyreg()"); ok {
		params.StateProofKey = v
	}
	if v, ok := opts["votefirst"]; ok {
		val, err := toUint64Interface(v)
		if err != nil {
			panic(a.runtime.ToValue(fmt.Sprintf("keyreg() invalid votefirst: %v", err)))
		}
		params.VoteFirst = val
	}
	if v, ok := opts["votelast"]; ok {
		val, err := toUint64Interface(v)
		if err != nil {
			panic(a.runtime.ToValue(fmt.Sprintf("keyreg() invalid votelast: %v", err)))
		}
		params.VoteLast = val
	}
	if v, ok := opts["keydilution"]; ok {
		val, err := toUint64Interface(v)
		if err != nil {
			panic(a.runtime.ToValue(fmt.Sprintf("keyreg() invalid keydilution: %v", err)))
		}
		params.KeyDilution = val
	}
	if v, ok := a.optionBool(opts, "eligible", "keyreg()"); ok {
		params.IncentiveEligible = v
	}
	return a.lsigArgsOption(opts, "keyreg()")
}

// jsParticipation returns participation status for an account.
// participation(address) - Returns participation keys and status
func (a *API) jsParticipation(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "participation() requires an address argument")
	addressOrAlias := a.stringArg(call, 0)

	defer a.blocking()()
	result, err := a.engine.GetParticipationStatus(a.Context(), addressOrAlias)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("participation() error: %v", err)))
	}

	status := "offline"
	if result.IsOnline {
		status = "online"
	}

	return a.runtime.ToValue(map[string]interface{}{
		"address":           result.Address,
		"status":            status,
		"isOnline":          result.IsOnline,
		"voteKey":           result.VoteKey,
		"selectionKey":      result.SelectionKey,
		"stateProofKey":     result.StateProofKey,
		"voteFirstValid":    jsUint(result.VoteFirstValid),
		"voteLastValid":     jsUint(result.VoteLastValid),
		"voteKeyDilution":   jsUint(result.VoteKeyDilution),
		"incentiveEligible": result.IncentiveEligible,
	})
}

// jsIncentiveEligible checks if an account is eligible for incentives.
// incentiveEligible(address) - Returns boolean
func (a *API) jsIncentiveEligible(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "incentiveEligible() requires an address argument")
	addressOrAlias := a.stringArg(call, 0)
	address, _, err := a.engine.ResolveAddress(addressOrAlias)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("incentiveEligible() error resolving address: %v", err)))
	}

	defer a.blocking()()
	eligible, err := a.engine.GetIncentiveEligibility(a.Context(), address)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("incentiveEligible() error: %v", err)))
	}

	return a.runtime.ToValue(eligible)
}

// jsRekey rekeys an account to a new auth address.
// rekey(from, to, options) - Rekey 'from' to be controlled by 'to'
func (a *API) jsRekey(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "rekey() requires from and to arguments")
	from := a.stringArg(call, 0)
	to := a.stringArg(call, 1)

	opts := a.parseTxnOptions(call, 2, "rekey()")

	fromAddr, _, err := a.engine.ResolveAddress(from)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("rekey() error resolving from address: %v", err)))
	}
	toAddr, _, err := a.engine.ResolveAddress(to)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("rekey() error resolving to address: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PrepareRekey(a.Context(), engine.RekeyParams{
		From:       fromAddr,
		To:         toAddr,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("rekey() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("rekey() error submitting transaction: %w", err))
	}

	out := map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	}
	if result.AuthRefreshWarning != "" {
		out["authCacheWarning"] = result.AuthRefreshWarning
	}
	return a.runtime.ToValue(out)
}

// jsUnrekey rekeys an account back to itself.
// unrekey(account, options) - Rekey 'account' back to self-control
func (a *API) jsUnrekey(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "unrekey() requires an account argument")
	account := a.stringArg(call, 0)

	opts := a.parseTxnOptions(call, 1, "unrekey()")

	accountAddr, _, err := a.engine.ResolveAddress(account)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("unrekey() error resolving account: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PrepareRekey(a.Context(), engine.RekeyParams{
		From:       accountAddr,
		To:         accountAddr, // Rekey to self
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("unrekey() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("unrekey() error submitting transaction: %w", err))
	}

	out := map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	}
	if result.AuthRefreshWarning != "" {
		out["authCacheWarning"] = result.AuthRefreshWarning
	}
	return a.runtime.ToValue(out)
}

// jsIsRekeyed checks if an account is rekeyed.
// isRekeyed(address) - Returns {rekeyed: bool, authAddr: string}
func (a *API) jsIsRekeyed(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "isRekeyed() requires an address argument")
	addressOrAlias := a.stringArg(call, 0)
	address, _, err := a.engine.ResolveAddress(addressOrAlias)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("isRekeyed() error resolving address: %v", err)))
	}

	rekeyed, authAddr := a.engine.IsRekeyed(address)

	return a.runtime.ToValue(map[string]interface{}{
		"rekeyed":  rekeyed,
		"authAddr": authAddr,
	})
}

// jsClose closes an account, sending all funds to a destination.
// close(from, to, options) - Close 'from' account, send funds to 'to'
func (a *API) jsClose(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 2, "close() requires from and to arguments")
	from := a.stringArg(call, 0)
	to := a.stringArg(call, 1)

	opts := a.parseTxnOptions(call, 2, "close()")

	fromAddr, _, err := a.engine.ResolveAddress(from)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("close() error resolving from address: %v", err)))
	}
	toAddr, _, err := a.engine.ResolveAddress(to)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("close() error resolving to address: %v", err)))
	}

	defer a.blocking()()
	prep, _, err := a.engine.PrepareClose(a.Context(), engine.CloseAccountParams{
		From:       fromAddr,
		CloseTo:    toAddr,
		Fee:        opts.Fee,
		UseFlatFee: opts.UseFlatFee,
	})
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("close() error preparing transaction: %v", err)))
	}

	result, err := a.engine.SignAndSubmit(a.Context(), prep, engine.UntargetedLsigArgs(opts.LsigArgs), opts.Wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("close() error submitting transaction: %w", err))
	}

	return a.runtime.ToValue(map[string]interface{}{
		"txid":      result.TxID,
		"confirmed": result.Confirmed,
	})
}

// jsSign signs and submits transactions loaded from a file.
// sign(filepath) - Sign and submit, wait for confirmation
// sign(filepath, {wait: false}) - Sign and submit without waiting
func (a *API) jsSign(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "sign() requires a filepath argument")
	filepath := a.stringArg(call, 0)

	wait := true
	if m := a.objectArg(call, 1, "sign()"); m != nil {
		a.refuseUnknownKeys(m, "sign() option", "wait")
		if w, ok := a.optionBool(m, "wait", "sign()"); ok {
			wait = submitwatch.Wait(a.Context(), w)
		}
	}

	txns, err := algo.ParseTransactionFile(filepath)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("sign() error parsing file: %v", err)))
	}

	defer a.blocking()()
	result, err := a.engine.SignAndSubmitTransactions(a.Context(), txns, wait)
	if err != nil {
		a.throwSubmitError(fmt.Errorf("sign() error: %w", err))
	}

	out := map[string]interface{}{
		"txids":     result.TxIDs,
		"confirmed": result.Confirmed,
	}
	if result.AuthRefreshWarning != "" {
		out["authCacheWarning"] = result.AuthRefreshWarning
	}
	return a.runtime.ToValue(out)
}

// jsPlan sends transactions to the signer's /plan endpoint for group planning
// without signing or triggering approval. Returns the planned group and
// mutations as the signer returned them, once the engine has checked them
// against the requests; a plan that fails the check throws, with the reason.
// plan([{authAddress, txnBytesHex, ...}, ...]) - Plan a transaction group
func (a *API) jsPlan(call goja.FunctionCall) goja.Value {
	a.requireArgs(call, 1, "plan() requires an array of sign requests")

	items := call.Arguments[0].Export()
	arr, ok := items.([]interface{})
	if !ok {
		panic(a.runtime.ToValue("plan() argument must be an array of sign request objects"))
	}

	requests := make([]signerapi.SignRequest, len(arr))
	for i, item := range arr {
		m, ok := item.(map[string]interface{})
		if !ok {
			panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: expected object", i+1)))
		}
		a.refuseUnknownKeys(m, fmt.Sprintf("plan() request %d key", i+1),
			"authAddress", "txnBytesHex", "signedTxnHex", "pqScheme", "lsigResources", "lsigArgs")
		if v, ok := a.optionString(m, "authAddress", fmt.Sprintf("plan() request %d", i+1)); ok {
			requests[i].AuthAddress = v
		}
		if v, ok := a.optionString(m, "txnBytesHex", fmt.Sprintf("plan() request %d", i+1)); ok {
			requests[i].TxnBytesHex = v
		}
		if v, ok := a.optionString(m, "signedTxnHex", fmt.Sprintf("plan() request %d", i+1)); ok {
			requests[i].SignedTxnHex = v
		}
		if v, exists := m["pqScheme"]; exists {
			scheme, ok := v.(string)
			if !ok || strings.TrimSpace(scheme) == "" {
				panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: pqScheme must be a non-empty string", i+1)))
			}
			requests[i].PQScheme = scheme
		}
		if v, ok := m["lsigResources"]; ok {
			resources, ok := v.(map[string]interface{})
			if !ok {
				panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: lsigResources must be an object", i+1)))
			}
			read := func(name string) uint64 {
				value, exists := resources[name]
				if !exists {
					panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: lsigResources.%s is required", i+1, name)))
				}
				parsed, err := toUint64Interface(value)
				if err != nil {
					panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: invalid lsigResources.%s: %v", i+1, name, err)))
				}
				return parsed
			}
			requests[i].LsigResources = &signerapi.LogicSigResourceUsage{
				ProgramBytes:  read("programBytes"),
				ArgumentBytes: read("argumentBytes"),
				MaxOpcodeCost: read("maxOpcodeCost"),
			}
		}
		if rawArgs, exists := m["lsigArgs"]; exists && rawArgs != nil {
			v, ok := rawArgs.(map[string]interface{})
			if !ok {
				panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: lsigArgs must be an object of hex strings, got %s", i+1, jsTypeName(rawArgs))))
			}
			args := make(map[string]string, len(v))
			for k, val := range v {
				s, ok := val.(string)
				if !ok {
					panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: lsigArgs[%q] must be a hex string", i+1, k)))
				}
				args[k] = s
			}
			requests[i].LsigArgs = args
		}
		if err := requests[i].Validate(); err != nil {
			panic(a.runtime.ToValue(fmt.Sprintf("plan() request %d: %v", i+1, err)))
		}
	}

	defer a.blocking()()
	resp, err := a.engine.RequestGroupPlanWithContext(a.Context(), requests)
	if err != nil {
		panic(a.runtime.ToValue(fmt.Sprintf("plan() error: %v", err)))
	}

	result := map[string]interface{}{
		"transactions": resp.Transactions,
	}
	if resp.Mutations != nil {
		result["mutations"] = map[string]interface{}{
			"dummiesAdded":     resp.Mutations.DummiesAdded,
			"groupIDChanged":   resp.Mutations.GroupIDChanged,
			"feesModified":     resp.Mutations.FeesModified,
			"totalFeesDelta":   resp.Mutations.TotalFeesDelta,
			"originalCount":    resp.Mutations.OriginalCount,
			"finalCount":       resp.Mutations.FinalCount,
			"passthroughCount": resp.Mutations.PassthroughCount,
			"foreignCount":     resp.Mutations.ForeignCount,
			"reason":           resp.Mutations.Reason,
		}
	}

	return a.runtime.ToValue(result)
}
