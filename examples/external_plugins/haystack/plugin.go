package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	commandName   = "haystack"
	resultCommand = "_result"
	signerKind    = "plugin-callback"
	groupMode     = "presign-plan"
)

var algoAsset = assetInfo{id: 0, decimals: 6, unit: "ALGO"}

type plugin struct {
	api     *haystackClient
	connect func(url, token string) (chain, error)

	chain  chain
	apiKey string

	// pending is the one swap waiting for signTransactions. Its router key
	// lives only here, in memory, and is zeroed once used or dropped.
	pending *pendingSwap
	// results maps a continuation handle to what _result reports.
	results map[string]*swapResult
}

type pendingSwap struct {
	signerRef string
	handle    string
	draft     *draft
}

type swapResult struct {
	from, to  assetInfo
	routeTxID string
}

func newPlugin(api *haystackClient) *plugin {
	return &plugin{
		api: api,
		connect: func(url, token string) (chain, error) {
			return newAlgodChain(url, token)
		},
		results: map[string]*swapResult{},
	}
}

func (p *plugin) initialize(params initializeParams) initializeResult {
	c, err := p.connect(params.AlgodURL, params.AlgodToken)
	if err != nil {
		return initializeResult{Success: false, Message: err.Error(), Protocol: pluginProtocol}
	}
	key, err := loadAPIKey()
	if err != nil {
		return initializeResult{Success: false, Message: err.Error(), Protocol: pluginProtocol}
	}
	p.chain, p.apiKey = c, key
	return initializeResult{Success: true, Message: "Haystack plugin initialized", Protocol: pluginProtocol}
}

func (p *plugin) execute(ctx context.Context, params executeParams) executeResult {
	if params.Context.Network != "mainnet" {
		return failure(fmt.Sprintf("Haystack Router supports mainnet only, not %q", params.Context.Network))
	}
	if p.chain == nil {
		return failure("the plugin was not initialized")
	}
	args := params.Args
	if params.Command != commandName || len(args) == 0 {
		return failure("usage: haystack quote|swap <amount> <from> to <to> ...")
	}
	var (
		result executeResult
		err    error
	)
	switch strings.ToLower(args[0]) {
	case "quote":
		result, err = p.quote(ctx, params.Context, args[1:])
	case "swap":
		result, err = p.swap(ctx, params.Context, args[1:])
	case resultCommand:
		result, err = p.result(ctx, args[1:])
	default:
		err = fmt.Errorf("unknown subcommand %q; use quote or swap", args[0])
	}
	if err != nil {
		return failure(err.Error())
	}
	return result
}

// resolved is a parsed command with its assets, amount and account resolved.
type resolved struct {
	args    swapArgs
	from    assetInfo
	to      assetInfo
	amount  uint64
	account types.Address // zero when the command named none
}

func (p *plugin) resolve(ctx context.Context, c execContext, raw []string) (resolved, error) {
	a, err := parseSwapArgs(raw)
	if err != nil {
		return resolved{}, err
	}
	r := resolved{args: a}
	if r.from, err = p.resolveAsset(ctx, a.from, c.Assets); err != nil {
		return resolved{}, err
	}
	if r.to, err = p.resolveAsset(ctx, a.to, c.Assets); err != nil {
		return resolved{}, err
	}
	if r.from.id == r.to.id {
		return resolved{}, fmt.Errorf("cannot swap %s for itself", r.from.unit)
	}
	amountAsset := r.from
	if a.exactOut {
		amountAsset = r.to
	}
	if r.amount, err = parseUnits(a.amount, amountAsset.decimals); err != nil {
		return resolved{}, err
	}
	if a.account != "" {
		if r.account, err = resolveAccount(a.account, c.AddressMap); err != nil {
			return resolved{}, err
		}
	}
	return r, nil
}

func (p *plugin) resolveAsset(ctx context.Context, s string, assets []contextAsset) (assetInfo, error) {
	if strings.EqualFold(s, "algo") {
		return algoAsset, nil
	}
	id, numErr := strconv.ParseUint(s, 10, 64)
	for _, a := range assets {
		named := strings.EqualFold(a.UnitName, s) || strings.EqualFold(a.Name, s)
		if named || (numErr == nil && a.AssetID == id) {
			unit := a.UnitName
			if unit == "" {
				unit = a.Name
			}
			return assetInfo{id: a.AssetID, decimals: a.Decimals, unit: unit}, nil
		}
	}
	if numErr != nil {
		return assetInfo{}, fmt.Errorf("unknown asset %q: use ALGO, a name from the ASA set, or an asset ID", s)
	}
	if id == 0 {
		return algoAsset, nil
	}
	return p.chain.asset(ctx, id)
}

// optInNeeded reports whether account must opt into the output asset in the swap.
func (p *plugin) optInNeeded(ctx context.Context, account types.Address, to assetInfo) (bool, error) {
	if to.id == 0 || account.IsZero() {
		return false, nil
	}
	opted, err := p.chain.optedIn(ctx, account, to.id)
	return !opted, err
}

func (p *plugin) fetchQuote(ctx context.Context, r resolved) (*quoteResponse, error) {
	optIn, err := p.optInNeeded(ctx, r.account, r.to)
	if err != nil {
		return nil, err
	}
	params := quoteParams{
		from: r.from.id, to: r.to.id, amount: r.amount, exactOut: r.args.exactOut,
		optIn: optIn, maxGroupSize: r.args.maxGroup,
	}
	if !r.account.IsZero() {
		params.address = r.account.String()
	}
	q, err := p.api.fetchQuote(ctx, p.apiKey, params)
	if err != nil {
		return nil, err
	}
	if q.amount == 0 {
		return nil, fmt.Errorf("haystack found no route from %s to %s for that amount", r.from.unit, r.to.unit)
	}
	if q.FromASAID != r.from.id || q.ToASAID != r.to.id || q.Type != swapType(r.args.exactOut) {
		return nil, fmt.Errorf("haystack quoted %s %d to %d, not the request", q.Type, q.FromASAID, q.ToASAID)
	}
	return q, nil
}

func (p *plugin) quote(ctx context.Context, c execContext, raw []string) (executeResult, error) {
	r, err := p.resolve(ctx, c, raw)
	if err != nil {
		return executeResult{}, err
	}
	q, err := p.fetchQuote(ctx, r)
	if err != nil {
		return executeResult{}, err
	}
	return quoteResult(r, q), nil
}

func (p *plugin) swap(ctx context.Context, c execContext, raw []string) (executeResult, error) {
	r, err := p.resolve(ctx, c, raw)
	if err != nil {
		return executeResult{}, err
	}
	if r.account.IsZero() {
		return executeResult{}, errors.New("swap needs the account: add for <account>")
	}
	held := heldAccounts(c.Accounts)
	if !held[r.account] {
		return executeResult{}, fmt.Errorf("the signer holds no key for %s", r.account)
	}
	slippage, err := parseSlippage(r.args.slippage, r.args.highSlippage)
	if err != nil {
		return executeResult{}, err
	}
	q, err := p.fetchQuote(ctx, r)
	if err != nil {
		return executeResult{}, err
	}
	resp, err := p.api.fetchSwapTxns(ctx, p.apiKey, r.account.String(), q.TxnPayload, slippage.FloatString(6))
	if err != nil {
		return executeResult{}, err
	}
	lastRound, err := p.chain.lastRound(ctx)
	if err != nil {
		return executeResult{}, err
	}
	req := swapRequest{swapper: r.account, from: r.from, to: r.to, amount: r.amount, exactOut: r.args.exactOut, slippage: slippage}
	d, err := checkGroup(req, q, resp, held, lastRound)
	if err != nil {
		return executeResult{}, err
	}
	return p.offer(r, q, slippage.FloatString(2), d)
}

// offer holds the verified draft for signTransactions and returns it to apshell.
func (p *plugin) offer(r resolved, q *quoteResponse, slippage string, d *draft) (executeResult, error) {
	ref, err := randomID()
	if err != nil {
		return executeResult{}, err
	}
	handle, err := randomID()
	if err != nil {
		return executeResult{}, err
	}
	intents := make([]transactionIntent, len(d.txns))
	for i, tx := range d.txns {
		intents[i] = transactionIntent{Type: "raw", Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(tx))}
	}
	p.forgetPending()
	for h, r := range p.results {
		// A swap that was never signed has nothing to report.
		if r.routeTxID == "" {
			delete(p.results, h)
		}
	}
	p.pending = &pendingSwap{signerRef: ref, handle: handle, draft: d}
	p.results[handle] = &swapResult{from: r.from, to: r.to}

	result := swapResultView(r, q, slippage, d)
	result.Transactions = intents
	result.GroupMode = groupMode
	result.RequiresApproval = true
	result.PluginSigners = []pluginSigner{{Address: d.router.String(), Kind: signerKind, SignerRef: ref}}
	result.Continuation = &continuation{
		Command: commandName,
		Args:    []string{resultCommand, handle},
		Context: map[string]any{"handle": handle},
	}
	return result, nil
}

// signTransactions re-signs the router's slots over the canonical group
// apsigner planned. apshell already holds every original slot's fields fixed;
// the plugin checks again because its key must sign only what it verified.
func (p *plugin) signTransactions(params signTransactionsParams) (signTransactionsResult, error) {
	pending := p.pending
	defer p.forgetPending()
	if pending == nil {
		return signTransactionsResult{}, errors.New("no Haystack swap is waiting to be signed")
	}
	d := pending.draft
	out := signTransactionsResult{Signed: make([]signedEntry, 0, len(params.Requests))}
	for _, req := range params.Requests {
		tx, err := pending.verifyRequest(req)
		if err != nil {
			return signTransactionsResult{}, err
		}
		// The router account signs for itself, so the signed transaction
		// carries no auth address.
		stx := types.SignedTxn{Txn: tx}
		copy(stx.Sig[:], ed25519.Sign(d.routerKey, append([]byte("TX"), msgpack.Encode(tx)...)))
		if req.Index == d.routeIndex {
			if r := p.results[pending.handle]; r != nil {
				r.routeTxID = crypto.TransactionIDString(tx)
			}
		}
		out.Signed = append(out.Signed, signedEntry{Index: req.Index, Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(stx))})
	}
	return out, nil
}

// verifyRequest returns the request's transaction when it is one of the router
// slots of the verified draft, changed in nothing but its group ID.
func (s *pendingSwap) verifyRequest(req signRequest) (types.Transaction, error) {
	d := s.draft
	if req.SignerRef != s.signerRef || req.Address != d.router.String() {
		return types.Transaction{}, fmt.Errorf("slot %d: not a slot of the pending swap's router account", req.Index)
	}
	if !containsInt(d.routerSlots, req.Index) {
		return types.Transaction{}, fmt.Errorf("slot %d is not a router slot of the pending swap", req.Index)
	}
	raw, err := base64.StdEncoding.DecodeString(req.Encoded)
	if err != nil {
		return types.Transaction{}, fmt.Errorf("slot %d: %w", req.Index, err)
	}
	var tx types.Transaction
	if err := msgpack.Decode(raw, &tx); err != nil || !bytes.Equal(msgpack.Encode(tx), raw) {
		return types.Transaction{}, fmt.Errorf("slot %d is not one canonical transaction", req.Index)
	}
	if tx.Group == (types.Digest{}) {
		return types.Transaction{}, fmt.Errorf("slot %d has no group ID", req.Index)
	}
	ungrouped := tx
	ungrouped.Group = types.Digest{}
	if !bytes.Equal(msgpack.Encode(ungrouped), msgpack.Encode(d.txns[req.Index])) {
		return types.Transaction{}, fmt.Errorf("slot %d differs from the verified Haystack transaction", req.Index)
	}
	return tx, nil
}

// forgetPending zeroes the pending swap's router key and drops the swap.
func (p *plugin) forgetPending() {
	if p.pending == nil {
		return
	}
	key := p.pending.draft.routerKey
	for i := range key {
		key[i] = 0
	}
	p.pending = nil
}

// result reports what the confirmed swap delivered, from the route call's
// Swap event.
func (p *plugin) result(ctx context.Context, args []string) (executeResult, error) {
	if len(args) != 1 {
		return executeResult{}, errors.New("usage: haystack _result <handle>")
	}
	r := p.results[args[0]]
	delete(p.results, args[0])
	if r == nil || r.routeTxID == "" {
		return executeResult{Success: true, Message: "No swap result to report: this session signed no route call for it."}, nil
	}
	logs, round, found, err := p.chain.confirmedLogs(ctx, r.routeTxID)
	if err != nil {
		return executeResult{}, err
	}
	if !found {
		return executeResult{Success: true, Message: fmt.Sprintf(
			"algod does not know the route call %s (a simulated swap, or one algod has dropped); look it up by its ID.", r.routeTxID)}, nil
	}
	event, err := findSwapEvent(logs)
	if err != nil {
		return executeResult{}, err
	}
	if event == nil {
		return executeResult{Success: true, Message: fmt.Sprintf("The route call %s, confirmed in round %d, logged no Swap event.", r.routeTxID, round)}, nil
	}
	return deliveredView(r, event, round), nil
}

func heldAccounts(accounts []string) map[types.Address]bool {
	held := make(map[types.Address]bool, len(accounts))
	for _, s := range accounts {
		if a, err := types.DecodeAddress(s); err == nil {
			held[a] = true
		}
	}
	return held
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random id: %w", err)
	}
	return hex.EncodeToString(b), nil
}
