package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const commandName = "folks"

var errNotInitialized = errors.New("plugin not initialized")

type plugin struct {
	connect func(url, token string) (chain, error)
	now     func() time.Time

	network string
	chain   chain
}

func newPlugin() *plugin {
	return &plugin{connect: newAlgodChain, now: time.Now}
}

func (p *plugin) initialize(params initializeParams) initializeResult {
	c, err := p.connect(params.AlgodURL, params.AlgodToken)
	if err != nil {
		return initializeResult{Success: false, Message: err.Error(), Protocol: pluginProtocol}
	}
	p.network, p.chain = params.Network, c
	return initializeResult{Success: true, Message: "Folks plugin initialized on " + params.Network, Protocol: pluginProtocol}
}

func (p *plugin) execute(ctx context.Context, params executeParams) executeResult {
	if params.Command != commandName {
		return executeResult{Success: false, Message: "unknown command: " + params.Command}
	}
	var verb string
	if len(params.Args) > 0 {
		verb = strings.ToLower(params.Args[0])
	}
	var result executeResult
	var err error
	switch verb {
	case "deposit":
		result, err = p.deposit(ctx, params.Args[1:], params.Context)
	case "withdraw":
		result, err = p.withdraw(ctx, params.Args[1:], params.Context)
	case "balance":
		result, err = p.balance(ctx, params.Args[1:], params.Context)
	default:
		err = fmt.Errorf("%s", usage)
	}
	if err != nil {
		return executeResult{Success: false, Message: err.Error()}
	}
	return result
}

// supported is the network the command runs on, refused unless the plugin
// started on it and Folks runs there.
func (p *plugin) supported(ec execContext) (string, error) {
	if p.chain == nil {
		return "", errNotInitialized
	}
	if ec.Network != "" && ec.Network != p.network {
		return "", fmt.Errorf("the plugin started on %s, but the command is for %s", p.network, ec.Network)
	}
	if _, ok := networks[p.network]; !ok {
		return "", fmt.Errorf("no Folks Finance on %s; it runs on testnet and mainnet", p.network)
	}
	return p.network, nil
}

// pool is a pool with its assets' names and its state now.
type pool struct {
	spec          poolSpec
	asset, fAsset assetInfo
	state         poolState
}

func (p *plugin) loadPool(ctx context.Context, spec poolSpec) (pool, error) {
	asset, err := p.chain.asset(ctx, spec.assetID)
	if err != nil {
		return pool{}, err
	}
	fAsset, err := p.chain.asset(ctx, spec.fAssetID)
	if err != nil {
		return pool{}, err
	}
	global, err := p.chain.globalBytes(ctx, spec.appID)
	if err != nil {
		return pool{}, err
	}
	state, err := readPoolState(global, p.now().Unix())
	if err != nil {
		return pool{}, fmt.Errorf("the Folks %s pool: %w", spec.key, err)
	}
	return pool{spec: spec, asset: asset, fAsset: fAsset, state: state}, nil
}

// optIn returns an opt-in to the asset when the account has not opted in.
func (p *plugin) optIn(ctx context.Context, account types.Address, asset uint64, sp types.SuggestedParams) ([]types.Transaction, error) {
	if asset == 0 {
		return nil, nil
	}
	_, optedIn, err := p.chain.holding(ctx, account, asset)
	if err != nil || optedIn {
		return nil, err
	}
	txn, err := transferTxn(account, account, asset, 0, withFee(sp, sp.MinFee))
	if err != nil {
		return nil, err
	}
	return []types.Transaction{txn}, nil
}

// deposit deposits into a pool for fAssets the account itself holds, with no
// deposit escrow. The account opts into the fAsset first when it has not.
func (p *plugin) deposit(ctx context.Context, args []string, ec execContext) (executeResult, error) {
	networkName, err := p.supported(ec)
	if err != nil {
		return executeResult{}, err
	}
	m, err := parseMove("deposit", args)
	if err != nil {
		return executeResult{}, err
	}
	account, err := resolveAccount(m.account, ec.AddressMap)
	if err != nil {
		return executeResult{}, err
	}
	spec, err := resolvePool(m.pool, networkName, ec.Assets)
	if err != nil {
		return executeResult{}, err
	}
	pl, err := p.loadPool(ctx, spec)
	if err != nil {
		return executeResult{}, err
	}
	amount, err := parseUnits(m.amount, pl.asset.decimals)
	if err != nil {
		return executeResult{}, err
	}
	if pl.state.deprecated {
		return executeResult{}, fmt.Errorf("the Folks %s pool is deprecated; it takes no deposits", spec.key)
	}
	if spec.assetID != 0 {
		held, _, err := p.chain.holding(ctx, account, spec.assetID)
		if err != nil {
			return executeResult{}, err
		}
		if held < amount {
			return executeResult{}, fmt.Errorf("%s holds %s, less than the deposit", account, pl.asset.formatID(held))
		}
	}
	sp, err := p.chain.params(ctx)
	if err != nil {
		return executeResult{}, err
	}
	txns, err := p.optIn(ctx, account, spec.fAssetID, sp)
	if err != nil {
		return executeResult{}, err
	}
	optedIn := len(txns) > 0
	poolManager := networks[networkName].poolManagerAppID
	update, err := updateIndexesTxn(account, spec, poolManager, sp)
	if err != nil {
		return executeResult{}, err
	}
	dep, err := depositTxns(account, spec, poolManager, amount, sp)
	if err != nil {
		return executeResult{}, err
	}
	txns = append(append(txns, update), dep...)
	intents, err := encodeGroup(txns)
	if err != nil {
		return executeResult{}, err
	}
	fAssets := fAssetsFor(amount, pl.state.depositIndex)

	checked := append([]presentationItem{
		{Label: "Account", Value: account.String()},
		{Label: "You deposit", Value: pl.asset.formatID(amount)},
		{Label: "Pool", Value: fmt.Sprintf("%s (app %d)", spec.key, spec.appID)},
	}, groupFacts(txns, sp)...)
	if optedIn {
		checked = append(checked, presentationItem{Label: "Opt-in", Value: "opts the account into " + pl.fAsset.label() + " first"})
	}
	summary := fmt.Sprintf("Deposit %s into Folks %s for %s", pl.asset.formatID(amount), spec.key, account)
	return executeResult{
		Success:          true,
		Message:          summary,
		Transactions:     intents,
		RequiresApproval: true,
		Data: map[string]any{
			"account": account.String(), "pool": spec.key, "poolAppId": spec.appID,
			"assetId": spec.assetID, "fAssetId": spec.fAssetID,
			"amount": strconv.FormatUint(amount, 10), "expectedFAssets": strconv.FormatUint(fAssets, 10),
			"optIn": optedIn,
		},
		Presentation: &presentation{
			Title:   "Folks deposit",
			Summary: summary,
			Sections: []presentationSection{
				{Kind: "key_value", Title: "In the group", Items: checked},
				{Kind: "key_value", Title: "From the pool's state when built", Items: []presentationItem{
					{Label: "You receive about", Value: pl.fAsset.formatID(fAssets)},
					{Label: "Deposit yield", Value: formatYield(depositYield(pl.state.depositRate)) + " a year"},
				}},
			},
		},
	}, nil
}

// withdraw redeems fAssets the account holds. "all" sends every fAsset and
// takes what they are worth. An amount sends the fAssets it needs at the
// interest index now, rounded up, and one basis point more, within the
// balance: the plugin projects the index to the wall clock, and the pool
// applies it at its last block, which can trail by a few seconds' interest.
// The pool returns the fAssets it does not use.
func (p *plugin) withdraw(ctx context.Context, args []string, ec execContext) (executeResult, error) {
	networkName, err := p.supported(ec)
	if err != nil {
		return executeResult{}, err
	}
	m, err := parseMove("withdraw", args)
	if err != nil {
		return executeResult{}, err
	}
	account, err := resolveAccount(m.account, ec.AddressMap)
	if err != nil {
		return executeResult{}, err
	}
	spec, err := resolvePool(m.pool, networkName, ec.Assets)
	if err != nil {
		return executeResult{}, err
	}
	pl, err := p.loadPool(ctx, spec)
	if err != nil {
		return executeResult{}, err
	}
	balance, _, err := p.chain.holding(ctx, account, spec.fAssetID)
	if err != nil {
		return executeResult{}, err
	}
	if balance == 0 {
		return executeResult{}, fmt.Errorf("%s holds no %s to withdraw", account, pl.fAsset.label())
	}
	all := strings.EqualFold(m.amount, "all")
	fAssets, received, err := withdrawalAmounts(m.amount, all, balance, pl)
	if err != nil {
		return executeResult{}, err
	}
	sp, err := p.chain.params(ctx)
	if err != nil {
		return executeResult{}, err
	}
	txns, err := p.optIn(ctx, account, spec.assetID, sp)
	if err != nil {
		return executeResult{}, err
	}
	optedIn := len(txns) > 0
	poolManager := networks[networkName].poolManagerAppID
	update, err := updateIndexesTxn(account, spec, poolManager, sp)
	if err != nil {
		return executeResult{}, err
	}
	wd, err := withdrawTxns(account, spec, poolManager, fAssets, received, sp)
	if err != nil {
		return executeResult{}, err
	}
	txns = append(append(txns, update), wd...)
	intents, err := encodeGroup(txns)
	if err != nil {
		return executeResult{}, err
	}
	return withdrawResult(account, pl, all, fAssets, received, balance, optedIn, intents, groupFacts(txns, sp)), nil
}

// withdrawalAmounts is the fAssets to send and the amount to ask for, zero
// for "all".
func withdrawalAmounts(amount string, all bool, balance uint64, pl pool) (fAssets, received uint64, err error) {
	if all {
		return balance, 0, nil
	}
	if received, err = parseUnits(amount, pl.asset.decimals); err != nil {
		return 0, 0, err
	}
	needed := fAssetsNeeded(received, pl.state.depositIndex)
	if !needed.IsUint64() || needed.Uint64() > balance {
		return 0, 0, fmt.Errorf("withdrawing %s %s needs %s %s; the account holds %s, worth about %s",
			amount, pl.asset.label(), formatBig(needed, pl.fAsset.decimals), pl.fAsset.label(),
			formatUnits(balance, pl.fAsset.decimals), pl.asset.format(worth(balance, pl.state.depositIndex)))
	}
	n := needed.Uint64()
	margin := (n + 9_999) / 10_000
	if n+margin > balance {
		return balance, received, nil
	}
	return n + margin, received, nil
}

func withdrawResult(account types.Address, pl pool, all bool, fAssets, received, balance uint64, optedIn bool, intents []transactionIntent, facts []presentationItem) executeResult {
	amountLabel := pl.asset.formatID(received)
	checked := []presentationItem{{Label: "Account", Value: account.String()}}
	if all {
		amountLabel = pl.asset.formatID(worth(balance, pl.state.depositIndex))
		checked = append(checked,
			presentationItem{Label: "You send", Value: pl.fAsset.formatID(fAssets) + ", all the account holds"},
			presentationItem{Label: "You receive", Value: "what they are worth when the group runs, about " + amountLabel})
	} else {
		checked = append(checked,
			presentationItem{Label: "You receive", Value: amountLabel},
			presentationItem{Label: "You send at most", Value: pl.fAsset.formatID(fAssets) + "; the pool returns what it does not use"})
	}
	checked = append(append(checked, presentationItem{Label: "Pool", Value: fmt.Sprintf("%s (app %d)", pl.spec.key, pl.spec.appID)}), facts...)
	if optedIn {
		checked = append(checked, presentationItem{Label: "Opt-in", Value: "opts the account into " + pl.asset.label() + " first"})
	}
	what, dataAmount := amountLabel, strconv.FormatUint(received, 10)
	if all {
		what, dataAmount = "all, about "+amountLabel+",", "all"
	}
	summary := fmt.Sprintf("Withdraw %s from Folks %s for %s", what, pl.spec.key, account)
	return executeResult{
		Success:          true,
		Message:          summary,
		Transactions:     intents,
		RequiresApproval: true,
		Data: map[string]any{
			"account": account.String(), "pool": pl.spec.key, "poolAppId": pl.spec.appID,
			"assetId": pl.spec.assetID, "fAssetId": pl.spec.fAssetID,
			"fAssetsSent": strconv.FormatUint(fAssets, 10), "amount": dataAmount, "optIn": optedIn,
		},
		Presentation: &presentation{Title: "Folks withdrawal", Summary: summary, Sections: []presentationSection{{Kind: "key_value", Items: checked}}},
	}
}

// balance lists the fAssets the account holds, with what each is worth now.
func (p *plugin) balance(ctx context.Context, args []string, ec execContext) (executeResult, error) {
	networkName, err := p.supported(ec)
	if err != nil {
		return executeResult{}, err
	}
	if len(args) != 1 {
		return executeResult{}, fmt.Errorf("usage: folks balance <account>")
	}
	account, err := resolveAccount(args[0], ec.AddressMap)
	if err != nil {
		return executeResult{}, err
	}
	held, err := p.chain.holdings(ctx, account)
	if err != nil {
		return executeResult{}, err
	}
	var rows []presentationRow
	var positions []map[string]any
	for _, spec := range networks[networkName].pools {
		fAssets := held[spec.fAssetID]
		if fAssets == 0 {
			continue
		}
		pl, err := p.loadPool(ctx, spec)
		if err != nil {
			return executeResult{}, err
		}
		w := worth(fAssets, pl.state.depositIndex)
		rows = append(rows, presentationRow{Cells: []string{
			spec.key, pl.fAsset.format(fAssets), pl.asset.format(w), formatYield(depositYield(pl.state.depositRate)),
		}})
		positions = append(positions, map[string]any{
			"pool": spec.key, "fAssetId": spec.fAssetID, "fAssets": strconv.FormatUint(fAssets, 10),
			"assetId": spec.assetID, "worth": strconv.FormatUint(w, 10),
		})
	}
	summary := fmt.Sprintf("%s holds no Folks fAssets on %s", account, networkName)
	var sections []presentationSection
	if len(rows) > 0 {
		plural := "s"
		if len(rows) == 1 {
			plural = ""
		}
		summary = fmt.Sprintf("%s holds fAssets in %d Folks pool%s", account, len(rows), plural)
		sections = []presentationSection{{Kind: "table", Columns: []string{"Pool", "fAssets", "Worth now", "Deposit yield"}, Rows: rows}}
	}
	return executeResult{
		Success:      true,
		Message:      summary,
		Data:         map[string]any{"account": account.String(), "positions": positions},
		Presentation: &presentation{Title: "Folks balance", Summary: summary, Sections: sections},
	}, nil
}

func groupFacts(txns []types.Transaction, sp types.SuggestedParams) []presentationItem {
	var fee uint64
	for _, txn := range txns {
		fee += uint64(txn.Fee)
	}
	return []presentationItem{
		{Label: "Network fees", Value: algoAsset.format(fee)},
		{Label: "Valid until round", Value: strconv.FormatUint(uint64(sp.LastRoundValid), 10)},
	}
}

// formatYield shows a 16-decimal yearly rate as a percentage.
func formatYield(rate *big.Int) string {
	return formatBig(new(big.Int).Quo(rate, big.NewInt(1e12)), 2) + "%"
}

func formatBig(v *big.Int, decimals uint64) string {
	if v.IsUint64() {
		return formatUnits(v.Uint64(), decimals)
	}
	return v.String() + " base units"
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
