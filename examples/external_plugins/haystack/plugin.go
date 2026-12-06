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
	"time"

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

// executeTimeout keeps a command inside the manifest's 60-second timeout, so a
// slow Haystack or algod ends in the plugin's own refusal.
const executeTimeout = 50 * time.Second

var algoAsset = assetInfo{id: 0, decimals: 6, unit: "ALGO", inSet: true}

type plugin struct {
	api     *haystackClient
	connect func(url, token string) (chain, error)

	chain  chain
	apiKey string

	// pending is the one swap waiting for signTransactions. Its router key
	// lives only here, in memory, and is zeroed once used or dropped. It never
	// outlives the command that offered it: the callback comes within that
	// command, so the next command drops it.
	pending *pendingSwap
	// last is what _result reports for the latest swap, which apshell runs in
	// the same command as the swap.
	last *swapResult
}

type pendingSwap struct {
	signerRef string
	draft     *draft
}

type swapResult struct {
	handle    string
	from, to  assetInfo
	routeTxID string
}

func newPlugin(api *haystackClient) *plugin {
	return &plugin{
		api: api,
		connect: func(url, token string) (chain, error) {
			return newAlgodChain(url, token)
		},
	}
}

func (p *plugin) initialize(params initializeParams) initializeResult {
	// apshell starts a plugin only on a network its manifest names, and a
	// network switch stops it, so algod here is mainnet's; this checks it.
	if params.Network != "mainnet" {
		return initializeResult{Success: false, Message: "Haystack Router supports mainnet only", Protocol: pluginProtocol}
	}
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
	p.forgetPending()
	ctx, cancel := context.WithTimeout(ctx, executeTimeout)
	defer cancel()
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

// resolveAsset reads ALGO, an asset ID, or a unit name or name from the node's
// ASA set. A name two assets of the set share is refused rather than guessed.
// An ID outside the set is looked up on algod and marked as outside it, since
// its creator chose its name.
func (p *plugin) resolveAsset(ctx context.Context, s string, assets []contextAsset) (assetInfo, error) {
	if strings.EqualFold(s, "algo") {
		return algoAsset, nil
	}
	if id, err := strconv.ParseUint(s, 10, 64); err == nil {
		if id == 0 {
			return algoAsset, nil
		}
		for _, a := range assets {
			if a.AssetID == id {
				return setAsset(a), nil
			}
		}
		return p.chain.asset(ctx, id)
	}
	var found *contextAsset
	for i, a := range assets {
		if !strings.EqualFold(a.UnitName, s) && !strings.EqualFold(a.Name, s) {
			continue
		}
		if found != nil && found.AssetID != a.AssetID {
			return assetInfo{}, fmt.Errorf("%q names assets %d and %d in the ASA set; use the asset ID", s, found.AssetID, a.AssetID)
		}
		found = &assets[i]
	}
	if found == nil {
		return assetInfo{}, fmt.Errorf("unknown asset %q: use ALGO, a name from the ASA set, or an asset ID", s)
	}
	return setAsset(*found), nil
}

func setAsset(a contextAsset) assetInfo {
	unit := a.UnitName
	if unit == "" {
		unit = a.Name
	}
	return assetInfo{id: a.AssetID, decimals: a.Decimals, unit: unit, inSet: true}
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
	if err == nil {
		var handle string
		if handle, err = randomID(); err == nil {
			p.last = &swapResult{handle: handle, from: r.from, to: r.to}
		}
	}
	if err != nil {
		zeroBytes(d.routerKey)
		return executeResult{}, err
	}
	intents := make([]transactionIntent, len(d.txns))
	for i, tx := range d.txns {
		intents[i] = transactionIntent{Type: "raw", Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(tx))}
	}
	p.pending = &pendingSwap{signerRef: ref, draft: d}
	handle := p.last.handle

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
// the plugin checks again because its key must sign only what it verified:
// each router slot once, all under one group ID, each changed in nothing but
// that group ID.
func (p *plugin) signTransactions(params signTransactionsParams) (signTransactionsResult, error) {
	pending := p.pending
	defer p.forgetPending()
	if pending == nil {
		return signTransactionsResult{}, errors.New("no Haystack swap is waiting to be signed")
	}
	d := pending.draft
	if len(params.Requests) != len(d.routerSlots) {
		return signTransactionsResult{}, fmt.Errorf("%d requests for the %d router slots", len(params.Requests), len(d.routerSlots))
	}
	txns := make([]types.Transaction, len(params.Requests))
	seen := make(map[int]bool, len(params.Requests))
	for i, req := range params.Requests {
		tx, err := pending.verifyRequest(req)
		if err != nil {
			return signTransactionsResult{}, err
		}
		if seen[req.Index] {
			return signTransactionsResult{}, fmt.Errorf("slot %d is requested twice", req.Index)
		}
		if i > 0 && tx.Group != txns[0].Group {
			return signTransactionsResult{}, fmt.Errorf("slot %d has a different group ID", req.Index)
		}
		seen[req.Index] = true
		txns[i] = tx
	}
	out := signTransactionsResult{Signed: make([]signedEntry, len(txns))}
	for i, tx := range txns {
		// The router account signs for itself, so the signed transaction
		// carries no auth address.
		stx := types.SignedTxn{Txn: tx}
		copy(stx.Sig[:], ed25519.Sign(d.routerKey, append([]byte("TX"), msgpack.Encode(tx)...)))
		index := params.Requests[i].Index
		if index == d.routeIndex {
			p.last.routeTxID = crypto.TransactionIDString(tx)
		}
		out.Signed[i] = signedEntry{Index: index, Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(stx))}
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
	zeroBytes(p.pending.draft.routerKey)
	p.pending = nil
}

// result reports what the confirmed swap delivered, from the route call's
// Swap event.
func (p *plugin) result(ctx context.Context, args []string) (executeResult, error) {
	if len(args) != 1 {
		return executeResult{}, errors.New("usage: haystack _result <handle>")
	}
	r := p.last
	p.last = nil
	if r == nil || r.handle != args[0] || r.routeTxID == "" {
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
