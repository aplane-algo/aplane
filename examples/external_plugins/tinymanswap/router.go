package main

// Tinyman's swap router, as its JS SDK uses it (src/swap/router): the quote
// API, which answers with the route and the transactions to make it, and the
// router apps' call layouts.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/http"
	"slices"
	"strconv"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// routerQuoteURL is Tinyman's router API on mainnet. Tinyman runs none for
// testnet.
const routerQuoteURL = "https://mainnet.analytics.tinyman.org/api/v1/swap-router/quotes-v3/"

// routerLayout is the call layout a router program takes.
type routerLayout struct {
	name string
	// read returns the route's minimum output and its paths.
	read func(calls []routeStep, r resolved) (uint64, []routeLeg, error)
	// methods are the calls a route may make: the swap calls, the router's
	// own asset opt-in, and its reference-only noop. The programs' other
	// methods are their manager's, or mint and burn tALGO.
	methods []string
}

var (
	// singleSwap is one swap call: swap, the input amount, the minimum
	// output, the path, the pools and the hop count.
	singleSwap = routerLayout{name: "single swap", read: readSingleSwap, methods: []string{"swap", "asset_opt_in", "noop"}}
	// swapGroup brackets a swap call per path, each with swap, its share of
	// the input, the path, the pools and the hop count, between
	// start_swap_group and end_swap_group. Both carry the input asset, the
	// output asset and the total input, and end_swap_group the minimum output.
	swapGroup = routerLayout{name: "swap group", read: readSwapGroup, methods: []string{"start_swap_group", "swap", "end_swap_group", "asset_opt_in", "noop"}}
)

// routerProgram pins a router app's approval program by its SHA-256, with the
// layout that program reads its arguments in.
type routerProgram struct {
	sha256 string
	layout routerLayout
}

// routerPrograms are the mainnet router apps a route may call. A route
// through any other app is refused, and so is one through an app whose
// manager has since updated its program, until the new program's layout is
// checked and its hash added here. Tinyman's API routes through more than one
// app: 2614712672 and 3422861405 share a creator, and 3422861405 runs the
// same program as 3119560942, the app Tinyman's SDK publishes.
var routerPrograms = map[uint64]routerProgram{
	2614712672: {sha256: "985a99ac58b6faeeb14841f9636d567cf64c7f6cb14ed455a652028237bc4511", layout: singleSwap},
	3119560942: {sha256: "ae3f71d74ed1bf965473b4cdc6f4601ce4e6fc018625cf5e8aec91a91cbcd3df", layout: swapGroup},
	3422861405: {sha256: "ae3f71d74ed1bf965473b4cdc6f4601ce4e6fc018625cf5e8aec91a91cbcd3df", layout: swapGroup},
}

// maxRouteFeeUnits bounds a route's fees, in minimum fees. A route pays one
// for each of its transactions and inner transactions; live routes paid 8 to
// 25.
const maxRouteFeeUnits = 64

// maxQuoteBytes bounds the router API's answer.
const maxQuoteBytes = 1 << 20

type routerClient struct {
	url  string
	http *http.Client
}

// routerQuote is the part of the router API's answer the plugin reads.
type routerQuote struct {
	SwapType       string        `json:"swap_type"`
	InputAmount    string        `json:"input_amount"`
	OutputAmount   string        `json:"output_amount"`
	InputAsset     routerAsset   `json:"input_asset"`
	OutputAsset    routerAsset   `json:"output_asset"`
	PriceImpact    string        `json:"price_impact"`
	TransactionFee string        `json:"transaction_fee"`
	Transactions   []routeRecipe `json:"transactions"`
}

type routerAsset struct {
	ID string `json:"id"`
}

// routeRecipe is one transaction of a route; args are base64.
type routeRecipe struct {
	Type     string   `json:"type"`
	Receiver string   `json:"receiver"`
	AppID    uint64   `json:"app_id"`
	AssetID  uint64   `json:"asset_id"`
	Amount   uint64   `json:"amount"`
	Args     []string `json:"args"`
	Accounts []string `json:"accounts"`
	Assets   []uint64 `json:"assets"`
	Apps     []uint64 `json:"apps"`
}

// quote asks the router for a fixed-input route. Slippage goes as a fraction,
// as the SDK sends it; the plugin checks the minimum output itself.
func (c *routerClient) quote(ctx context.Context, from, to, amount, slippageBps uint64) (routerQuote, error) {
	body, err := json.Marshal(map[string]string{
		"input_asset_id":  strconv.FormatUint(from, 10),
		"output_asset_id": strconv.FormatUint(to, 10),
		"swap_type":       "fixed-input",
		"input_amount":    strconv.FormatUint(amount, 10),
		"slippage":        strconv.FormatFloat(float64(slippageBps)/feeShareScale, 'f', -1, 64),
	})
	if err != nil {
		return routerQuote{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return routerQuote{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return routerQuote{}, fmt.Errorf("the router API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxQuoteBytes+1))
	if err != nil {
		return routerQuote{}, fmt.Errorf("the router API: %w", err)
	}
	if len(data) > maxQuoteBytes {
		return routerQuote{}, errors.New("the router API answered with more than 1 MiB")
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			Message string `json:"fallback_message"`
		}
		if json.Unmarshal(data, &apiErr) == nil && apiErr.Message != "" {
			return routerQuote{}, fmt.Errorf("the router API refused: %s", apiErr.Message)
		}
		return routerQuote{}, fmt.Errorf("the router API answered HTTP %d", resp.StatusCode)
	}
	var q routerQuote
	if err := json.Unmarshal(data, &q); err != nil {
		return routerQuote{}, fmt.Errorf("unreadable answer from the router API: %w", err)
	}
	return q, nil
}

// routeLeg is one path of a route and the part of the input it swaps.
type routeLeg struct {
	amount uint64
	path   []uint64
}

// routeStep is a recipe with its arguments decoded.
type routeStep struct {
	routeRecipe
	args [][]byte
}

// checkedRoute is a route that passed checkRoute.
type checkedRoute struct {
	steps          []routeStep
	app            uint64
	fee            uint64
	minOutput      uint64
	expectedOutput uint64
	priceImpact    float64
	legs           []routeLeg
}

// checkRoute checks the router's answer against the request before any of it
// becomes a transaction. The plugin sets every transaction's sender and
// leaves rekey and close fields empty; what comes from the router is checked
// here: every call goes to one pinned router app and is read in that app's
// layout, the only transfer sends exactly the requested input to that app,
// the swap calls carry the requested input on paths from the input asset to
// the output asset, the minimum output keeps within the slippage and the
// quote, and the fee is bounded. The router app's program is checked against
// its pin separately, since that needs algod.
func checkRoute(q routerQuote, r resolved, minFee uint64) (checkedRoute, error) {
	if q.SwapType != "fixed-input" || q.InputAsset.ID != strconv.FormatUint(r.from.id, 10) ||
		q.OutputAsset.ID != strconv.FormatUint(r.to.id, 10) || q.InputAmount != strconv.FormatUint(r.amount, 10) {
		return checkedRoute{}, errors.New("the router API quoted another swap than the one requested")
	}
	if len(q.Transactions) == 0 {
		return checkedRoute{}, errors.New("the router API found no route for this swap")
	}
	c := checkedRoute{}
	var err error
	if c.expectedOutput, err = strconv.ParseUint(q.OutputAmount, 10, 64); err != nil {
		return checkedRoute{}, fmt.Errorf("unreadable output amount %q from the router API", q.OutputAmount)
	}
	if c.fee, err = strconv.ParseUint(q.TransactionFee, 10, 64); err != nil {
		return checkedRoute{}, fmt.Errorf("unreadable fee %q from the router API", q.TransactionFee)
	}
	if c.fee > maxRouteFeeUnits*minFee {
		return checkedRoute{}, fmt.Errorf("the route pays %s in fees, over the %s bound",
			algoAsset.format(c.fee), algoAsset.format(maxRouteFeeUnits*minFee))
	}
	if c.priceImpact, err = strconv.ParseFloat(q.PriceImpact, 64); err != nil || math.IsNaN(c.priceImpact) || math.IsInf(c.priceImpact, 0) {
		return checkedRoute{}, fmt.Errorf("unreadable price impact %q from the router API", q.PriceImpact)
	}
	var calls []routeStep
	var transfers []routeStep
	for _, recipe := range q.Transactions {
		step := routeStep{routeRecipe: recipe}
		switch recipe.Type {
		case "pay", "axfer":
			transfers = append(transfers, step)
		case "appl":
			for _, arg := range recipe.Args {
				b, err := base64.StdEncoding.DecodeString(arg)
				if err != nil {
					return checkedRoute{}, fmt.Errorf("unreadable app argument %q in the route", arg)
				}
				step.args = append(step.args, b)
			}
			if len(step.args) == 0 {
				return checkedRoute{}, errors.New("the route makes a router call with no method")
			}
			calls = append(calls, step)
		default:
			return checkedRoute{}, fmt.Errorf("the route has a transaction of type %q", recipe.Type)
		}
		c.steps = append(c.steps, step)
	}
	if len(calls) == 0 {
		return checkedRoute{}, errors.New("the route calls no router app")
	}
	c.app = calls[0].AppID
	program, ok := routerPrograms[c.app]
	if !ok {
		return checkedRoute{}, fmt.Errorf("the route calls app %d, which is not a Tinyman router this plugin knows", c.app)
	}
	for _, call := range calls {
		if call.AppID != c.app {
			return checkedRoute{}, fmt.Errorf("the route calls app %d as well as router app %d", call.AppID, c.app)
		}
		if !slices.Contains(program.layout.methods, string(call.args[0])) {
			return checkedRoute{}, fmt.Errorf("the route calls %q, which the %s layout of router app %d does not take",
				call.args[0], program.layout.name, c.app)
		}
	}
	if err := checkRouteTransfer(transfers, r, crypto.GetApplicationAddress(c.app)); err != nil {
		return checkedRoute{}, err
	}
	if c.minOutput, c.legs, err = program.layout.read(calls, r); err != nil {
		return checkedRoute{}, err
	}
	if c.minOutput < minimumAfterSlippage(c.expectedOutput, r.slippageBps) {
		return checkedRoute{}, errors.New("the route accepts less output than the slippage allows")
	}
	// A minimum above the quote is no route the router API would build, and
	// would show a bound the swap cannot meet.
	if c.minOutput > c.expectedOutput {
		return checkedRoute{}, errors.New("the route's minimum output is above its quoted output")
	}
	return c, nil
}

// checkRouteTransfer checks the route has one transfer, and that it sends
// exactly the requested input to the router app.
func checkRouteTransfer(transfers []routeStep, r resolved, router types.Address) error {
	if len(transfers) != 1 {
		return fmt.Errorf("the route has %d transfers, not 1", len(transfers))
	}
	t := transfers[0]
	wantType := "axfer"
	if r.from.id == 0 {
		wantType = "pay"
	}
	if t.Type != wantType || (wantType == "axfer" && t.AssetID != r.from.id) ||
		t.Receiver != router.String() || t.Amount != r.amount {
		return fmt.Errorf("the route's transfer does not send %s to router %s", r.from.format(r.amount), router)
	}
	return nil
}

// callsNamed returns the calls whose method is name.
func callsNamed(calls []routeStep, name string) []routeStep {
	var out []routeStep
	for _, call := range calls {
		if string(call.args[0]) == name {
			out = append(out, call)
		}
	}
	return out
}

// readSingleSwap reads a route in the single-swap layout and returns its
// minimum output and its one path.
func readSingleSwap(calls []routeStep, r resolved) (uint64, []routeLeg, error) {
	swaps := callsNamed(calls, "swap")
	if len(swaps) != 1 || len(swaps[0].args) != 6 {
		return 0, nil, errors.New("the route is not one swap call")
	}
	v, err := argUint64s(swaps[0], 1, 2, 5)
	if err != nil {
		return 0, nil, err
	}
	amount, minOutput, hops := v[0], v[1], v[2]
	if amount != r.amount {
		return 0, nil, errors.New("the route's swap call is for another amount than the one requested")
	}
	path, err := readPath(swaps[0].args[3], hops, r)
	if err != nil {
		return 0, nil, err
	}
	return minOutput, []routeLeg{{amount: r.amount, path: path}}, nil
}

// readSwapGroup reads a route in the swap-group layout and returns its
// minimum output and its paths, whose shares must add up to the input.
func readSwapGroup(calls []routeStep, r resolved) (uint64, []routeLeg, error) {
	swaps, starts, ends := callsNamed(calls, "swap"), callsNamed(calls, "start_swap_group"), callsNamed(calls, "end_swap_group")
	if len(starts) != 1 || len(ends) != 1 || len(swaps) == 0 {
		return 0, nil, errors.New("the route does not bracket its swaps in one swap group")
	}
	for _, bracket := range []routeStep{starts[0], ends[0]} {
		v, err := argUint64s(bracket, 1, 2, 3)
		if err != nil {
			return 0, nil, err
		}
		if v[0] != r.from.id || v[1] != r.to.id || v[2] != r.amount {
			return 0, nil, errors.New("the route's swap group names other assets or another amount than the ones requested")
		}
	}
	v, err := argUint64s(ends[0], 4)
	if err != nil {
		return 0, nil, err
	}
	minOutput := v[0]
	legs := make([]routeLeg, 0, len(swaps))
	var total uint64
	for _, swap := range swaps {
		if len(swap.args) != 5 {
			return 0, nil, errors.New("a swap call of the route has an unexpected layout")
		}
		v, err := argUint64s(swap, 1, 4)
		if err != nil {
			return 0, nil, err
		}
		share, hops := v[0], v[1]
		path, err := readPath(swap.args[2], hops, r)
		if err != nil {
			return 0, nil, err
		}
		if total+share < total {
			return 0, nil, errors.New("the route's paths overflow")
		}
		total += share
		legs = append(legs, routeLeg{amount: share, path: path})
	}
	if total != r.amount {
		return 0, nil, errors.New("the route's paths do not add up to the amount requested")
	}
	return minOutput, legs, nil
}

// argUint64s reads a call's arguments at the given positions as uint64s.
// Each must be exactly eight bytes: the router programs read them with btoi,
// which also takes shorter ones and reads an empty one as 0, so an argument
// read any other way could carry a bound the plugin never checked.
func argUint64s(step routeStep, positions ...int) ([]uint64, error) {
	out := make([]uint64, len(positions))
	for i, p := range positions {
		if p >= len(step.args) || len(step.args[p]) != 8 {
			return nil, fmt.Errorf("the route's %s call has no eight-byte argument %d", step.args[0], p)
		}
		out[i] = binary.BigEndian.Uint64(step.args[p])
	}
	return out, nil
}

// readPath reads a route's asset path, eight-byte IDs, up to its hop count,
// and checks it runs from the input asset to the output asset.
func readPath(arg []byte, hops uint64, r resolved) ([]uint64, error) {
	var path []uint64
	for i := 0; i+8 <= len(arg); i += 8 {
		path = append(path, binary.BigEndian.Uint64(arg[i:]))
	}
	if hops < 1 || hops >= uint64(len(path)) || path[0] != r.from.id || path[hops] != r.to.id {
		return nil, fmt.Errorf("a path of the route does not go from %s to %s", r.from.label(), r.to.label())
	}
	return path[:hops+1], nil
}

// routeTxns makes a checked route's transactions, from the account. The first
// pays the route's whole fee, as the router expects.
func routeTxns(c checkedRoute, account types.Address, sp types.SuggestedParams) ([]types.Transaction, error) {
	free := withFee(sp, 0)
	txns := make([]types.Transaction, 0, len(c.steps))
	for _, step := range c.steps {
		var txn types.Transaction
		var err error
		switch step.Type {
		case "pay":
			txn, err = transaction.MakePaymentTxn(account.String(), step.Receiver, step.Amount, nil, "", free)
		case "axfer":
			txn, err = transaction.MakeAssetTransferTxn(account.String(), step.Receiver, step.Amount, nil, free, "", step.AssetID)
		default:
			var note []byte
			if string(step.args[0]) == "swap" {
				note = swapNote
			}
			txn, err = transaction.MakeApplicationNoOpTx(step.AppID, step.args, step.Accounts, step.Apps, step.Assets,
				free, account, note, types.Digest{}, [32]byte{}, types.Address{})
		}
		if err != nil {
			return nil, fmt.Errorf("route transaction: %w", err)
		}
		txns = append(txns, txn)
	}
	txns[0].Fee = types.MicroAlgos(c.fee)
	return txns, nil
}

// minimumAfterSlippage is the least output the slippage allows, rounded down.
// The product's high word stays below the scale, so the division cannot
// overflow.
func minimumAfterSlippage(expected, slippageBps uint64) uint64 {
	hi, lo := bits.Mul64(expected, feeShareScale-slippageBps)
	q, _ := bits.Div64(hi, lo, feeShareScale)
	return q
}
