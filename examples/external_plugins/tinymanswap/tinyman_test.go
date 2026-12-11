package main

import (
	"math"
	"strings"
	"testing"
)

// Pool addresses seen on chain: the testnet ALGO/USDC pool and the mainnet
// ALGO/goBTC pool.
func TestPoolAddress(t *testing.T) {
	cases := []struct {
		network        string
		assetA, assetB uint64
		want           string
	}{
		{"testnet", 0, 10458941, "UDFWT5DW3X5RZQYXKQEMZ6MRWAEYHWYP7YUAPZKPW6WJK3JH3OZPL7PO2Y"},
		{"testnet", 10458941, 0, "UDFWT5DW3X5RZQYXKQEMZ6MRWAEYHWYP7YUAPZKPW6WJK3JH3OZPL7PO2Y"},
		{"mainnet", 386192725, 0, "FKMV6GSU57764TQ5NLSBEDXNPUXL7OAOKANVDP2A6FSB77BHI3GTWHQAZA"},
	}
	for _, c := range cases {
		if got := poolAddress(validatorAppIDs[c.network], c.assetA, c.assetB).String(); got != c.want {
			t.Errorf("poolAddress(%s, %d, %d) = %s, want %s", c.network, c.assetA, c.assetB, got, c.want)
		}
	}
	if len(poolProgramTemplate) != 47 {
		t.Fatalf("pool program template is %d bytes, want 47", len(poolProgramTemplate))
	}
}

// The vectors come from the SDK's calculateFixedInputSwap. The last case's
// product exceeds 2^53: the SDK rounds its fee in floating point there, and
// the plugin computes it exactly, as the pool does.
func TestQuoteFixedInput(t *testing.T) {
	cases := []struct {
		amount, in, out, fee uint64
		want                 uint64
		impact               float64
	}{
		{1000000, 1234567890123, 9876543210, 30, 7975, 0.00313},
		{334, 5000000000, 40000000, 30, 2, 0.2515},
		{123456789012, 999999999999, 888888888888, 30, 97419172817, 0.11227},
		{5000000, 70000000, 800000000, 25, 53208868, 0.06884},
		{18446744073709551, math.MaxUint64, math.MaxUint64, 100, 18244214860260797, 0.01098},
	}
	for _, c := range cases {
		got, err := quoteFixedInput(c.amount, c.in, c.out, c.fee)
		if err != nil || got != c.want {
			t.Errorf("quoteFixedInput(%d, %d, %d, %d) = %d, %v; want %d", c.amount, c.in, c.out, c.fee, got, err, c.want)
			continue
		}
		if impact := priceImpact(c.amount, got, c.in, c.out); math.Abs(impact-c.impact) > 0.000005 {
			t.Errorf("priceImpact for %d = %.5f, want %.5f", c.amount, impact, c.impact)
		}
	}
}

// The pool asserts its fee is not zero: a 333 µALGO swap fails in simulation
// at a 0.3% fee share, and 334 passes.
func TestQuoteFixedInputRefuses(t *testing.T) {
	cases := []struct {
		name                 string
		amount, in, out, fee uint64
		want                 string
	}{
		{"fee rounds to zero", 333, 5000000000, 40000000, 30, "too small to pay the pool's fee"},
		{"empty pool", 1000000, 0, 0, 30, "no liquidity"},
		{"nothing out", 1000, 1000000000000, 1, 30, "receive nothing"},
	}
	for _, c := range cases {
		if _, err := quoteFixedInput(c.amount, c.in, c.out, c.fee); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := quoteFixedInput(334, 5000000000, 40000000, 30); err != nil {
		t.Errorf("334 µALGO at 0.3%%: %v", err)
	}
}

func TestReadPool(t *testing.T) {
	address := poolAddress(148607000, 0, 10458941)
	state := map[string]uint64{
		keyAsset1ID: 10458941, keyAsset2ID: 0,
		keyAsset1Reserves: 700, keyAsset2Reserves: 90,
		keyTotalFeeShare: 30,
	}
	p, err := readPool(address, 0, 10458941, state)
	if err != nil {
		t.Fatal(err)
	}
	if in, out := p.supplies(0); in != 90 || out != 700 {
		t.Errorf("supplies(ALGO) = %d, %d; want 90, 700", in, out)
	}
	if in, out := p.supplies(10458941); in != 700 || out != 90 {
		t.Errorf("supplies(USDC) = %d, %d; want 700, 90", in, out)
	}

	// An ALGO pool may leave asset_2_id, zero, out of its state.
	delete(state, keyAsset2ID)
	if _, err := readPool(address, 0, 10458941, state); err != nil {
		t.Errorf("without asset_2_id: %v", err)
	}

	for name, mutate := range map[string]func(map[string]uint64){
		"missing reserves": func(s map[string]uint64) { delete(s, keyAsset1Reserves) },
		"other pair":       func(s map[string]uint64) { s[keyAsset1ID] = 31566704 },
		"fee share 100%":   func(s map[string]uint64) { s[keyTotalFeeShare] = feeShareScale },
	} {
		s := map[string]uint64{keyAsset1ID: 10458941, keyAsset1Reserves: 700, keyAsset2Reserves: 90, keyTotalFeeShare: 30}
		mutate(s)
		if _, err := readPool(address, 0, 10458941, s); err == nil {
			t.Errorf("%s: readPool accepted the state", name)
		}
	}
}

func TestMinimumAfterSlippage(t *testing.T) {
	cases := []struct{ expected, bps, want uint64 }{
		{7570550, 50, 7532697},
		{7570550, 100, 7494844},
		{1, 50, 0},
		{math.MaxUint64, 0, math.MaxUint64},
		{math.MaxUint64, 9999, math.MaxUint64 / 10000},
	}
	for _, c := range cases {
		if got := minimumAfterSlippage(c.expected, c.bps); got != c.want {
			t.Errorf("minimumAfterSlippage(%d, %d) = %d, want %d", c.expected, c.bps, got, c.want)
		}
	}
}
