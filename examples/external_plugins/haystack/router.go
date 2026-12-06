package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Haystack's mainnet contracts, from
// https://txnlab.gitbook.io/haystack-dev/haystack-router/contracts and
// .../referral-program/contracts. The plugin refuses a group that names others.
const (
	v4AppID       = 3757715482
	treasuryAppID = 3041355560

	// protocolEscrow receives the referrer share when a swap names no
	// referrer, which this plugin never does (GET /api/fetchTreasuryDetails).
	protocolEscrowAddr = "FJ2DSKGDEH66SDEHABYM35JMMDDVLMJFFYD5K6S2U7IIWKICMCGNIAWJ5Y"

	// requiredFeeBps is Haystack's minimum and default fee, 0.10%.
	requiredFeeBps = 10

	mainnetGenesisHash = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
)

const (
	subSwapType    = "(uint8,uint8,uint8,uint64,uint64,uint8,uint16,uint8,byte[16])"
	settlementType = "(uint8,uint8,uint8,uint64,uint64,uint16,uint64,address,address)"
	swapEventType  = "(uint64,uint64,uint8,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,address,address,address)"
)

// Method signatures of the V4 Order Router App's ARC-56 spec and the Referrer
// Treasury App's ABI.
var (
	routeSelector = mustSelector("route(txn,uint64[],address[]," + subSwapType + "[]," +
		settlementType + "," + subSwapType + ",byte[])void")
	refsSelector        = mustSelector("refs()void")
	optInSelector       = mustSelector("opt_in(pay,uint64[])void")
	escrowOptInSelector = mustSelector("opt_escrow_into_assets(pay,account)void")

	// ARC-28: the first four bytes of SHA-512/256 of the event's signature.
	swapEventSelector = eventSelector("Swap" + swapEventType)

	v4Address      = crypto.GetApplicationAddress(v4AppID)
	protocolEscrow = mustAddress(protocolEscrowAddr)
	mainnetGenesis = mustDigest(mainnetGenesisHash)

	settlementABI = mustABIType(settlementType)
	assetTableABI = mustABIType("uint64[]")
	swapEventABI  = mustABIType(swapEventType)
)

// settlementLength is the Settlement tuple's size: three uint8s, three uint64s,
// a uint16 and two addresses. The SDK's decoder does not check a static tuple's
// length, so the plugin does before decoding.
const settlementLength = 3 + 3*8 + 2 + 2*32

// swapEventLength is the Swap log's size: a 4-byte selector, eleven uint64s,
// one uint8 and three addresses.
const swapEventLength = 4 + 11*8 + 1 + 3*32

// settlement is the V4 route call's Settlement argument: what the swap must
// deliver, and to whom.
type settlement struct {
	assetIn, assetOut uint64 // resolved through the route's asset table
	fixedOutput       bool
	amount            uint64 // fixed-input: the minimum out; fixed-output: the target
	expectedAmountOut uint64
	feeBps            uint64
	beneficiary       types.Address
	referrer          types.Address
}

// decodeSettlement reads the asset table (argument 1) and the settlement
// (argument 4) of a route call.
func decodeSettlement(args [][]byte) (settlement, error) {
	if len(args) != 7 {
		return settlement{}, fmt.Errorf("route call has %d arguments, want 7", len(args))
	}
	if len(args[1]) < 2 || len(args[1]) != 2+8*int(binary.BigEndian.Uint16(args[1])) {
		return settlement{}, fmt.Errorf("asset table is %d bytes, not a uint64[]", len(args[1]))
	}
	if len(args[4]) != settlementLength {
		return settlement{}, fmt.Errorf("settlement is %d bytes, want %d", len(args[4]), settlementLength)
	}
	tableValue, err := assetTableABI.Decode(args[1])
	if err != nil {
		return settlement{}, fmt.Errorf("asset table: %w", err)
	}
	table := tableValue.([]interface{})
	value, err := settlementABI.Decode(args[4])
	if err != nil {
		return settlement{}, fmt.Errorf("settlement: %w", err)
	}
	f := value.([]interface{})
	assetAt := func(i uint8) (uint64, error) {
		if int(i) >= len(table) {
			return 0, fmt.Errorf("asset index %d outside the %d-entry table", i, len(table))
		}
		return table[i].(uint64), nil
	}
	s := settlement{
		fixedOutput:       f[2].(uint8) == 1,
		amount:            f[3].(uint64),
		expectedAmountOut: f[4].(uint64),
		feeBps:            uint64(f[5].(uint16)),
		beneficiary:       addressOf(f[7]),
		referrer:          addressOf(f[8]),
	}
	if t := f[2].(uint8); t > 1 {
		return settlement{}, fmt.Errorf("settlement type %d is neither fixed-input nor fixed-output", t)
	}
	if s.assetIn, err = assetAt(f[0].(uint8)); err != nil {
		return settlement{}, err
	}
	if s.assetOut, err = assetAt(f[1].(uint8)); err != nil {
		return settlement{}, err
	}
	return s, nil
}

// swapEvent is the part of the route call's ARC-28 Swap event the plugin reports.
type swapEvent struct {
	assetIn, assetOut uint64
	fixedOutput       bool
	amountIn          uint64
	outDelta          uint64
	delivered         uint64
	refunded          uint64
	algoReturned      uint64
	treasuryFee       uint64
	referrerFee       uint64
	beneficiary       types.Address
}

// findSwapEvent decodes the first Swap event among a route call's logs.
func findSwapEvent(logs [][]byte) (*swapEvent, error) {
	for _, l := range logs {
		if len(l) != swapEventLength || !bytes.Equal(l[:4], swapEventSelector) {
			continue
		}
		value, err := swapEventABI.Decode(l[4:])
		if err != nil {
			return nil, fmt.Errorf("swap event: %w", err)
		}
		f := value.([]interface{})
		return &swapEvent{
			assetIn:      f[0].(uint64),
			assetOut:     f[1].(uint64),
			fixedOutput:  f[2].(uint8) == 1,
			amountIn:     f[4].(uint64),
			outDelta:     f[5].(uint64),
			delivered:    f[6].(uint64),
			refunded:     f[8].(uint64),
			algoReturned: f[9].(uint64),
			treasuryFee:  f[10].(uint64),
			referrerFee:  f[11].(uint64),
			beneficiary:  addressOf(f[13]),
		}, nil
	}
	return nil, nil
}

func selectorOf(args [][]byte) []byte {
	if len(args) == 0 || len(args[0]) != 4 {
		return nil
	}
	return args[0]
}

func addressOf(v interface{}) types.Address {
	var a types.Address
	copy(a[:], v.([]byte))
	return a
}

func mustSelector(signature string) []byte {
	m, err := abi.MethodFromSignature(signature)
	if err != nil {
		panic(err)
	}
	return m.GetSelector()
}

func eventSelector(signature string) []byte {
	sum := sha512.Sum512_256([]byte(signature))
	return sum[:4]
}

func mustABIType(s string) abi.Type {
	t, err := abi.TypeOf(s)
	if err != nil {
		panic(err)
	}
	return t
}

func mustAddress(s string) types.Address {
	a, err := types.DecodeAddress(s)
	if err != nil {
		panic(err)
	}
	return a
}

func mustDigest(s string) types.Digest {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(types.Digest{}) {
		panic(fmt.Sprintf("bad digest %q", s))
	}
	var d types.Digest
	copy(d[:], b)
	return d
}
