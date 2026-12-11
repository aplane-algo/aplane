package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

const usage = "usage: folks deposit <amount> <pool> for <account> | folks withdraw <amount|all> <pool> for <account> | folks balance <account>"

// maxDecimals is the most decimals an ASA may have.
const maxDecimals = 19

// move is a parsed deposit or withdrawal, before its pool and account are
// resolved.
type move struct {
	amount  string
	pool    string
	account string
}

func parseMove(verb string, args []string) (move, error) {
	if len(args) != 4 || !strings.EqualFold(args[2], "for") {
		what := "<amount>"
		if verb == "withdraw" {
			what = "<amount|all>"
		}
		return move{}, fmt.Errorf("usage: folks %s %s <pool> for <account>", verb, what)
	}
	return move{amount: args[0], pool: args[1], account: args[3]}, nil
}

// parseUnits converts a decimal amount to base units, exactly.
func parseUnits(s string, decimals uint64) (uint64, error) {
	if decimals > maxDecimals {
		return 0, fmt.Errorf("an asset with %d decimals cannot be moved here", decimals)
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

// resolvePool reads a Folks pool name first (algo, usdc, isolated_algo), then
// an asset that exactly one pool holds: by ID, which means itself so no
// asset's name can redirect it, or by apshell's name for it.
func resolvePool(value, networkName string, assets []contextAsset) (poolSpec, error) {
	pools := networks[networkName].pools
	for _, p := range pools {
		if strings.EqualFold(p.key, value) {
			return p, nil
		}
	}
	ids := map[uint64]bool{}
	if id, err := strconv.ParseUint(value, 10, 64); err == nil {
		ids[id] = true
	} else {
		for _, a := range assets {
			if strings.EqualFold(a.UnitName, value) || strings.EqualFold(a.Name, value) {
				ids[a.AssetID] = true
			}
		}
	}
	var matches []poolSpec
	for _, p := range pools {
		if ids[p.assetID] {
			matches = append(matches, p)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return poolSpec{}, fmt.Errorf("no Folks pool on %s for %q; pools: %s", networkName, value, poolKeys(pools))
	default:
		return poolSpec{}, fmt.Errorf("%q fits more than one Folks pool (%s); name the pool", value, poolKeys(matches))
	}
}

func poolKeys(pools []poolSpec) string {
	keys := make([]string, len(pools))
	for i, p := range pools {
		keys[i] = p.key
	}
	return strings.Join(keys, ", ")
}
