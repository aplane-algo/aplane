package main

import (
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	defaultSlippage = "0.5"

	// maxPlainSlippage is the highest slippage, in percent, accepted without the
	// high-slippage word: above it, a typo would be a costly fill.
	maxPlainSlippage = 5

	// defaultMaxGroup leaves four of a group's sixteen slots for the budget
	// transactions apsigner appends for a LogicSig key; max-group overrides it.
	defaultMaxGroup = 12
	minMaxGroup     = 3

	// maxDecimals is the most decimals an ASA may have.
	maxDecimals = 19
)

// swapArgs is a parsed quote or swap command, before assets and the account
// are resolved:
//
//	<amount> <from> to <to> [for <account>] [slippage <pct> [high-slippage]] [exact-out] [max-group <n>]
type swapArgs struct {
	amount       string
	from, to     string
	account      string
	slippage     string
	highSlippage bool
	exactOut     bool
	maxGroup     int
}

func parseSwapArgs(args []string) (swapArgs, error) {
	if len(args) < 4 || !strings.EqualFold(args[2], "to") {
		return swapArgs{}, fmt.Errorf("usage: <amount> <from> to <to> [for <account>] [slippage <pct>] [exact-out] [max-group <n>]")
	}
	a := swapArgs{amount: args[0], from: args[1], to: args[3], slippage: defaultSlippage, maxGroup: defaultMaxGroup}
	rest := args[4:]
	for len(rest) > 0 {
		word := strings.ToLower(rest[0])
		switch word {
		case "exact-out":
			a.exactOut, rest = true, rest[1:]
			continue
		case "high-slippage":
			a.highSlippage, rest = true, rest[1:]
			continue
		case "for", "slippage", "max-group":
		default:
			return swapArgs{}, fmt.Errorf("unexpected %q", rest[0])
		}
		if len(rest) < 2 {
			return swapArgs{}, fmt.Errorf("%q needs a value", rest[0])
		}
		value := rest[1]
		rest = rest[2:]
		switch word {
		case "for":
			a.account = value
		case "slippage":
			a.slippage = strings.TrimSuffix(value, "%")
		case "max-group":
			n, err := strconv.Atoi(value)
			if err != nil || n < minMaxGroup || n > maxGroupSize {
				return swapArgs{}, fmt.Errorf("max-group must be %d to %d", minMaxGroup, maxGroupSize)
			}
			a.maxGroup = n
		}
	}
	return a, nil
}

// slippagePattern is a plain decimal percentage below 100 with at most two
// decimal places, so the value sent to Haystack and shown is exactly the one
// the plugin enforces.
var slippagePattern = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,2})?$`)

// parseSlippage reads a percentage from 0 to 99.99. Above 5% it needs the
// high-slippage word as well.
func parseSlippage(s string, high bool) (*big.Rat, error) {
	r, ok := new(big.Rat).SetString(s)
	if !slippagePattern.MatchString(s) || !ok {
		return nil, fmt.Errorf("slippage %q must be a percentage from 0 to 99.99, with at most two decimal places", s)
	}
	if r.Cmp(big.NewRat(maxPlainSlippage, 1)) > 0 && !high {
		return nil, fmt.Errorf("slippage %s%% is over %d%%; add high-slippage to accept it", s, maxPlainSlippage)
	}
	return r, nil
}

// parseUnits converts a decimal amount to base units, exactly.
func parseUnits(s string, decimals uint64) (uint64, error) {
	if decimals > maxDecimals {
		return 0, fmt.Errorf("an asset with %d decimals cannot be swapped here", decimals)
	}
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" && frac == "" || strings.Trim(whole+frac, "0123456789") != "" {
		return 0, fmt.Errorf("%q is not an amount", s)
	}
	if uint64(len(frac)) > decimals {
		return 0, fmt.Errorf("%q has more than %d decimal places", s, decimals)
	}
	digits := strings.TrimLeft(whole+frac+strings.Repeat("0", int(decimals)-len(frac)), "0")
	if digits == "" {
		return 0, fmt.Errorf("%q must be above zero", s)
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q does not fit in 64 bits", s)
	}
	return n, nil
}

// formatUnits renders base units with an asset's decimals, trailing zeros kept
// to the asset's precision.
func formatUnits(amount, decimals uint64) string {
	s := strconv.FormatUint(amount, 10)
	if decimals == 0 {
		return s
	}
	if pad := int(decimals) + 1 - len(s); pad > 0 {
		s = strings.Repeat("0", pad) + s
	}
	cut := len(s) - int(decimals)
	return s[:cut] + "." + s[cut:]
}

func formatAmount(amount uint64, a assetInfo) string {
	return formatUnits(amount, a.decimals) + " " + a.unit
}

// resolveAccount reads an address, in either case, or an alias. An address
// always means itself, so no alias can redirect it.
func resolveAccount(value string, addressMap map[string]string) (types.Address, error) {
	if a, err := types.DecodeAddress(strings.ToUpper(value)); err == nil {
		return a, nil
	}
	resolved, ok := addressMap[strings.ToLower(value)]
	if !ok {
		resolved, ok = addressMap[value]
	}
	if !ok {
		return types.Address{}, fmt.Errorf("%q is neither an Algorand address nor a known alias", value)
	}
	a, err := types.DecodeAddress(resolved)
	if err != nil {
		return types.Address{}, fmt.Errorf("alias %q: %w", value, err)
	}
	return a, nil
}
