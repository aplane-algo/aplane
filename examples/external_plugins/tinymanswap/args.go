package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

const usage = "usage: tinymanswap <amount> <from> to <to> for <account> [via direct|router] [slippage <pct> [high-slippage]]"

const (
	defaultSlippage = "0.5"

	// maxPlainSlippageBps is the highest slippage accepted without the
	// high-slippage word: above it, a typo would be a costly fill.
	maxPlainSlippageBps = 500

	// maxDecimals is the most decimals an ASA may have.
	maxDecimals = 19
)

// swapArgs is a parsed command, before its assets and account are resolved.
type swapArgs struct {
	amount       string
	from, to     string
	account      string
	router       bool
	slippage     string
	highSlippage bool
}

func parseSwapArgs(args []string) (swapArgs, error) {
	if len(args) < 6 || !strings.EqualFold(args[2], "to") || !strings.EqualFold(args[4], "for") {
		return swapArgs{}, errors.New(usage)
	}
	a := swapArgs{amount: args[0], from: args[1], to: args[3], account: args[5], slippage: defaultSlippage}
	rest := args[6:]
	seen := map[string]bool{}
	for len(rest) > 0 {
		word := strings.ToLower(rest[0])
		if seen[word] {
			return swapArgs{}, fmt.Errorf("%q is given twice", rest[0])
		}
		seen[word] = true
		if word == "high-slippage" {
			a.highSlippage, rest = true, rest[1:]
			continue
		}
		if word != "via" && word != "slippage" {
			return swapArgs{}, fmt.Errorf("unexpected %q; %s", rest[0], usage)
		}
		if len(rest) < 2 {
			return swapArgs{}, fmt.Errorf("%q needs a value", rest[0])
		}
		value := rest[1]
		rest = rest[2:]
		if word == "slippage" {
			a.slippage = strings.TrimSuffix(value, "%")
			continue
		}
		switch strings.ToLower(value) {
		case "direct":
			a.router = false
		case "router":
			a.router = true
		default:
			return swapArgs{}, fmt.Errorf("via must be direct or router, not %q", value)
		}
	}
	return a, nil
}

// slippagePattern is a percentage below 100 with at most two decimal places,
// so the bound applied is exactly the one shown.
var slippagePattern = regexp.MustCompile(`^([0-9]{1,2})(?:\.([0-9]{1,2}))?$`)

// parseSlippageBps reads a percentage as basis points. Above 5% it needs the
// high-slippage word as well.
func parseSlippageBps(s string, high bool) (uint64, error) {
	m := slippagePattern.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("slippage %q must be a percentage from 0 to 99.99, with at most two decimal places", s)
	}
	whole, _ := strconv.ParseUint(m[1], 10, 64)
	frac, _ := strconv.ParseUint((m[2] + "00")[:2], 10, 64)
	bps := whole*100 + frac
	if bps > maxPlainSlippageBps && !high {
		return 0, fmt.Errorf("slippage %s%% is over 5%%; add high-slippage to accept it", s)
	}
	return bps, nil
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

// formatUnits renders base units with an asset's decimals, trailing zeros kept.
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

// resolveAccount reads an address, in either case, before an alias, so no
// alias can redirect an address.
func resolveAccount(value string, addressMap map[string]string) (types.Address, error) {
	if a, err := types.DecodeAddress(strings.ToUpper(value)); err == nil {
		return a, nil
	}
	if resolved, ok := addressMap[value]; ok {
		if a, err := types.DecodeAddress(resolved); err == nil {
			return a, nil
		}
	}
	return types.Address{}, fmt.Errorf("unknown account %q", value)
}

// resolveAssetID reads "algo", then an asset ID, then a name or unit name
// from apshell's asset list that names one asset. An ID means itself, so no
// asset's name can redirect it.
func resolveAssetID(value string, assets []contextAsset) (uint64, error) {
	if strings.EqualFold(value, "algo") {
		return 0, nil
	}
	if id, err := strconv.ParseUint(value, 10, 64); err == nil {
		return id, nil
	}
	var named []uint64
	for _, a := range assets {
		if (strings.EqualFold(a.UnitName, value) || strings.EqualFold(a.Name, value)) && !slices.Contains(named, a.AssetID) {
			named = append(named, a.AssetID)
		}
	}
	switch {
	case len(named) == 1:
		return named[0], nil
	case len(named) > 1:
		return 0, fmt.Errorf("%q names more than one asset (%s); use the asset ID", value, joinIDs(named))
	}
	return 0, fmt.Errorf("unknown asset %q; use its ID or add it to apshell's assets", value)
}

func joinIDs(ids []uint64) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.FormatUint(id, 10)
	}
	return strings.Join(s, ", ")
}
