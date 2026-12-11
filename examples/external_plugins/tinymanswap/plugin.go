package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const commandName = "tinymanswap"

var errNotInitialized = errors.New("plugin not initialized")

type plugin struct {
	connect func(url, token string) (chain, error)
	router  *routerClient

	network string
	chain   chain
}

func newPlugin() *plugin {
	return &plugin{
		connect: newAlgodChain,
		router: &routerClient{url: routerQuoteURL, http: &http.Client{
			Timeout: 30 * time.Second,
			// The route comes from the API's own host or not at all.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("the router API redirected the request; refusing to follow")
			},
		}},
	}
}

func (p *plugin) initialize(params initializeParams) initializeResult {
	c, err := p.connect(params.AlgodURL, params.AlgodToken)
	if err != nil {
		return initializeResult{Success: false, Message: err.Error(), Protocol: pluginProtocol}
	}
	p.network, p.chain = params.Network, c
	return initializeResult{Success: true, Message: "Tinyman swap plugin initialized on " + params.Network, Protocol: pluginProtocol}
}

func (p *plugin) execute(ctx context.Context, params executeParams) executeResult {
	if params.Command != commandName {
		return executeResult{Success: false, Message: "unknown command: " + params.Command}
	}
	result, err := p.swap(ctx, params.Args, params.Context)
	if err != nil {
		return executeResult{Success: false, Message: err.Error()}
	}
	return result
}

// resolved is a command with its account, assets and amounts read.
type resolved struct {
	network     string
	account     types.Address
	from, to    assetInfo
	amount      uint64
	slippageBps uint64
	router      bool
}

func (p *plugin) resolve(ctx context.Context, args swapArgs, ec execContext) (resolved, error) {
	if p.chain == nil {
		return resolved{}, errNotInitialized
	}
	if ec.Network != "" && ec.Network != p.network {
		return resolved{}, fmt.Errorf("the plugin started on %s, but the command is for %s", p.network, ec.Network)
	}
	if _, ok := validatorAppIDs[p.network]; !ok {
		return resolved{}, fmt.Errorf("no Tinyman v2 on %s; it runs on testnet and mainnet", p.network)
	}
	r := resolved{network: p.network, router: args.router}
	var err error
	if r.slippageBps, err = parseSlippageBps(args.slippage, args.highSlippage); err != nil {
		return resolved{}, err
	}
	if r.account, err = resolveAccount(args.account, ec.AddressMap); err != nil {
		return resolved{}, err
	}
	fromID, err := resolveAssetID(args.from, ec.Assets)
	if err != nil {
		return resolved{}, err
	}
	toID, err := resolveAssetID(args.to, ec.Assets)
	if err != nil {
		return resolved{}, err
	}
	if fromID == toID {
		return resolved{}, errors.New("the two assets are the same")
	}
	if r.from, err = p.asset(ctx, fromID); err != nil {
		return resolved{}, err
	}
	if r.to, err = p.asset(ctx, toID); err != nil {
		return resolved{}, err
	}
	if r.amount, err = parseUnits(args.amount, r.from.decimals); err != nil {
		return resolved{}, err
	}
	return r, nil
}

func (p *plugin) asset(ctx context.Context, id uint64) (assetInfo, error) {
	if id == 0 {
		return algoAsset, nil
	}
	info, found, err := p.chain.asset(ctx, id)
	if err != nil {
		return assetInfo{}, err
	}
	if !found {
		return assetInfo{}, fmt.Errorf("asset %d does not exist on %s", id, p.network)
	}
	return info, nil
}

// swapPlan is a swap's transactions and what the presentation says of them.
type swapPlan struct {
	txns           []types.Transaction
	minOutput      uint64
	expectedOutput uint64
	priceImpact    float64
	venue          presentationItem
	legs           []routeLeg
}

// directSwap quotes from the pool's reserves on chain and swaps through that
// one pool. Nothing comes from Tinyman's API.
func (p *plugin) directSwap(ctx context.Context, r resolved, sp types.SuggestedParams) (swapPlan, error) {
	validator := validatorAppIDs[r.network]
	address := poolAddress(validator, r.from.id, r.to.id)
	state, found, err := p.chain.localUints(ctx, address, validator)
	if err != nil {
		return swapPlan{}, err
	}
	if !found {
		hint := ""
		if r.network == "mainnet" {
			hint = "; try via router"
		}
		return swapPlan{}, fmt.Errorf("no Tinyman v2 pool for %s and %s on %s%s", r.from.label(), r.to.label(), r.network, hint)
	}
	pl, err := readPool(address, r.from.id, r.to.id, state)
	if err != nil {
		return swapPlan{}, err
	}
	inSupply, outSupply := pl.supplies(r.from.id)
	expected, err := quoteFixedInput(r.amount, inSupply, outSupply, pl.totalFeeShare)
	if err != nil {
		return swapPlan{}, err
	}
	minOut := minimumAfterSlippage(expected, r.slippageBps)
	txns, err := directSwapTxns(r.account, r.from.id, r.amount, minOut, validator, pl, sp)
	if err != nil {
		return swapPlan{}, err
	}
	return swapPlan{
		txns:           txns,
		minOutput:      minOut,
		expectedOutput: expected,
		priceImpact:    priceImpact(r.amount, expected, inSupply, outSupply),
		venue:          presentationItem{Label: "Pool", Value: "Tinyman v2 pool " + address.String()},
	}, nil
}

// routerSwap takes the route from Tinyman's API and checks it before making
// its transactions.
func (p *plugin) routerSwap(ctx context.Context, r resolved, sp types.SuggestedParams) (swapPlan, error) {
	if r.network != "mainnet" {
		return swapPlan{}, fmt.Errorf("no Tinyman swap router runs on %s; use via direct", r.network)
	}
	q, err := p.router.quote(ctx, r.from.id, r.to.id, r.amount, r.slippageBps)
	if err != nil {
		return swapPlan{}, err
	}
	route, err := checkRoute(q, r, sp.MinFee)
	if err != nil {
		return swapPlan{}, err
	}
	program, err := p.chain.approvalProgram(ctx, route.app)
	if err != nil {
		return swapPlan{}, err
	}
	if sum := sha256.Sum256(program); hex.EncodeToString(sum[:]) != routerPrograms[route.app].sha256 {
		return swapPlan{}, fmt.Errorf("router app %d runs a program other than the one this plugin checked; its route is refused", route.app)
	}
	txns, err := routeTxns(route, r.account, sp)
	if err != nil {
		return swapPlan{}, err
	}
	return swapPlan{
		txns:           txns,
		minOutput:      route.minOutput,
		expectedOutput: route.expectedOutput,
		priceImpact:    route.priceImpact,
		venue:          presentationItem{Label: "Router", Value: fmt.Sprintf("Tinyman router app %d", route.app)},
		legs:           route.legs,
	}, nil
}

func (p *plugin) swap(ctx context.Context, rawArgs []string, ec execContext) (executeResult, error) {
	args, err := parseSwapArgs(rawArgs)
	if err != nil {
		return executeResult{}, err
	}
	r, err := p.resolve(ctx, args, ec)
	if err != nil {
		return executeResult{}, err
	}
	if r.from.id != 0 {
		held, _, err := p.chain.holding(ctx, r.account, r.from.id)
		if err != nil {
			return executeResult{}, err
		}
		if held < r.amount {
			return executeResult{}, fmt.Errorf("%s holds %s, less than the swap", r.account, r.from.format(held))
		}
	}
	sp, err := p.chain.params(ctx)
	if err != nil {
		return executeResult{}, err
	}
	var plan swapPlan
	if r.router {
		plan, err = p.routerSwap(ctx, r, sp)
	} else {
		plan, err = p.directSwap(ctx, r, sp)
	}
	if err != nil {
		return executeResult{}, err
	}
	if plan.minOutput < 1 {
		return executeResult{}, errors.New("the swap would accept no output at all; swap a larger amount")
	}
	optIn := false
	if r.to.id != 0 {
		if _, optedIn, err := p.chain.holding(ctx, r.account, r.to.id); err != nil {
			return executeResult{}, err
		} else if !optedIn {
			optInTxn, err := transferTxn(r.account, r.account, r.to.id, 0, withFee(sp, sp.MinFee))
			if err != nil {
				return executeResult{}, err
			}
			plan.txns = append([]types.Transaction{optInTxn}, plan.txns...)
			optIn = true
		}
	}
	intents, err := encodeGroup(plan.txns)
	if err != nil {
		return executeResult{}, err
	}
	return swapResult(r, plan, optIn, intents, uint64(sp.LastRoundValid)), nil
}

// encodeGroup gives the group its ID and encodes each transaction. apsigner
// computes the group ID again over the final group.
func encodeGroup(txns []types.Transaction) ([]transactionIntent, error) {
	gid, err := crypto.ComputeGroupID(txns)
	if err != nil {
		return nil, fmt.Errorf("group ID: %w", err)
	}
	intents := make([]transactionIntent, len(txns))
	for i := range txns {
		txns[i].Group = gid
		intents[i] = transactionIntent{Type: "raw", Encoded: base64.StdEncoding.EncodeToString(msgpack.Encode(txns[i]))}
	}
	return intents, nil
}

func swapResult(r resolved, plan swapPlan, optIn bool, intents []transactionIntent, lastValid uint64) executeResult {
	var fee uint64
	for _, txn := range plan.txns {
		fee += uint64(txn.Fee)
	}
	checked := []presentationItem{
		{Label: "Account", Value: r.account.String()},
		{Label: "You send", Value: r.from.formatID(r.amount)},
		{Label: "You receive at least", Value: r.to.formatID(plan.minOutput)},
		{Label: "Slippage", Value: formatUnits(r.slippageBps, 2) + "%"},
		plan.venue,
		{Label: "Network fees", Value: algoAsset.format(fee)},
		{Label: "Valid until round", Value: strconv.FormatUint(lastValid, 10)},
	}
	if optIn {
		checked = append(checked, presentationItem{Label: "Opt-in", Value: "opts the account into " + r.to.label() + " first"})
	}
	quoted := []presentationItem{
		{Label: "Expected to receive", Value: "about " + r.to.format(plan.expectedOutput)},
		{Label: "Price impact", Value: fmt.Sprintf("%.2f%%", plan.priceImpact*100)},
	}
	for i, leg := range plan.legs {
		label := "Path"
		if len(plan.legs) > 1 {
			label = fmt.Sprintf("Path %d", i+1)
		}
		quoted = append(quoted, presentationItem{Label: label, Value: legLabel(leg, r)})
	}
	quoteTitle := "From the pool's reserves when quoted"
	mode := "direct"
	if r.router {
		quoteTitle = "From Tinyman's router quote, not checked"
		mode = "router"
	}
	summary := fmt.Sprintf("Swap %s → about %s for %s", r.from.formatID(r.amount), r.to.formatID(plan.expectedOutput), r.account)
	return executeResult{
		Success:          true,
		Message:          summary,
		Transactions:     intents,
		RequiresApproval: true,
		Data: map[string]any{
			"account":        r.account.String(),
			"mode":           mode,
			"fromAssetId":    r.from.id,
			"toAssetId":      r.to.id,
			"inputAmount":    strconv.FormatUint(r.amount, 10),
			"minOutput":      strconv.FormatUint(plan.minOutput, 10),
			"expectedOutput": strconv.FormatUint(plan.expectedOutput, 10),
			"priceImpact":    plan.priceImpact,
			"networkFee":     strconv.FormatUint(fee, 10),
			"optIn":          optIn,
			"lastValid":      strconv.FormatUint(lastValid, 10),
		},
		Presentation: &presentation{
			Title:   "Tinyman swap",
			Summary: summary,
			Sections: []presentationSection{
				{Kind: "key_value", Title: "Checked in the group by this plugin", Items: checked},
				{Kind: "key_value", Title: quoteTitle, Items: quoted},
			},
		},
	}
}

// legLabel shows a path by the two assets' unit names and the IDs between.
func legLabel(leg routeLeg, r resolved) string {
	names := make([]string, len(leg.path))
	for i, id := range leg.path {
		switch {
		case i == 0:
			names[i] = r.from.unit
		case i == len(leg.path)-1:
			names[i] = r.to.unit
		case id == 0:
			names[i] = "ALGO"
		default:
			names[i] = strconv.FormatUint(id, 10)
		}
	}
	return r.from.format(leg.amount) + ": " + strings.Join(names, " → ")
}
