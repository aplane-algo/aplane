package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const (
	// maxGroupSize is Algorand's atomic group limit.
	maxGroupSize = 16

	// maxGroupFee bounds the fee budget the swapper's input transfer carries
	// for the whole group. Recorded groups paid 12,000 to 91,000 microAlgos.
	maxGroupFee = 200_000

	// maxExtraAlgo bounds the ALGO the swapper pays Haystack's apps beyond the
	// input itself: route costs and 0.1 ALGO opt-in funding per asset.
	maxExtraAlgo = 1_000_000

	// minRoundsLeft is how many rounds a group must still be valid for, so it
	// does not expire while the operator reviews and approves it.
	minRoundsLeft = 300
)

// checkError is a refusal of Haystack's group, named by the check that failed.
type checkError struct {
	check  string
	detail string
}

func (e *checkError) Error() string {
	return fmt.Sprintf("refused the Haystack group (check %s): %s", e.check, e.detail)
}

func refuse(check, format string, args ...any) error {
	return &checkError{check: check, detail: fmt.Sprintf(format, args...)}
}

type assetInfo struct {
	id       uint64
	decimals uint64
	unit     string
	inSet    bool // ALGO, or an asset of the node's ASA set
}

// swapRequest is what the user asked for, resolved.
type swapRequest struct {
	swapper  types.Address
	from, to assetInfo
	amount   uint64 // base units: of from for fixed-input, of to for fixed-output
	exactOut bool
	slippage *big.Rat // percent
}

// draft is Haystack's group after every check passed, with its group ID cleared.
type draft struct {
	txns        []types.Transaction
	router      types.Address
	routerKey   ed25519.PrivateKey
	routerSlots []int
	inputIndex  int
	routeIndex  int
	inputAmount uint64
	settlement  settlement
	totalFee    uint64
	extraAlgo   uint64
	lastValid   uint64
}

// checkGroup runs every check on Haystack's response. held is the set of
// addresses apshell's signer can sign for; lastRound is algod's latest round.
func checkGroup(req swapRequest, q *quoteResponse, resp *executeResponse, held map[types.Address]bool, lastRound uint64) (*draft, error) {
	txns, sigs, err := checkShape(resp)
	if err != nil {
		return nil, err
	}
	if err := checkNetwork(txns); err != nil {
		return nil, err
	}
	if err := checkNoControlTransfer(txns); err != nil {
		return nil, err
	}
	d := &draft{txns: txns}
	if d.router, d.routerSlots, err = checkSenders(txns, sigs, req.swapper, held); err != nil {
		return nil, err
	}
	if d.routeIndex, err = checkRouterSlots(txns, d.routerSlots); err != nil {
		return nil, err
	}
	if err := d.checkInput(req, q, resp.GroupMetadata); err != nil {
		return nil, err
	}
	if err := d.checkSwapperSlots(req); err != nil {
		return nil, err
	}
	if d.settlement, err = checkSettlement(req, q, txns[d.routeIndex]); err != nil {
		return nil, err
	}
	if d.totalFee, err = checkFees(txns); err != nil {
		return nil, err
	}
	if d.lastValid, err = checkValidity(txns, lastRound); err != nil {
		return nil, err
	}
	// Last, so that no later refusal drops the key without zeroing it.
	if d.routerKey, err = checkRouterKey(sigs, d.routerSlots, d.router); err != nil {
		return nil, err
	}
	for i := range d.txns {
		// apsigner computes the group ID over the final group.
		d.txns[i].Group = types.Digest{}
	}
	return d, nil
}

// Check "shape": the response is internally consistent.
func checkShape(resp *executeResponse) ([]types.Transaction, []json.RawMessage, error) {
	n := len(resp.Txns)
	if n == 0 || n > maxGroupSize {
		return nil, nil, refuse("shape", "%d transactions; a group holds 1 to %d", n, maxGroupSize)
	}
	txns := make([]types.Transaction, n)
	sigs := make([]json.RawMessage, n)
	for i, st := range resp.Txns {
		raw, err := base64.StdEncoding.DecodeString(st.Data)
		if err != nil {
			return nil, nil, refuse("shape", "transaction %d is not base64: %v", i, err)
		}
		if err := msgpack.Decode(raw, &txns[i]); err != nil {
			return nil, nil, refuse("shape", "transaction %d does not decode: %v", i, err)
		}
		if !bytes.Equal(msgpack.Encode(txns[i]), raw) {
			return nil, nil, refuse("shape", "transaction %d is not canonically encoded", i)
		}
		if txns[i].Group != txns[0].Group || txns[i].Group == (types.Digest{}) {
			return nil, nil, refuse("shape", "transaction %d does not share the group ID", i)
		}
		sigs[i] = st.Signature
	}
	if len(resp.GroupMetadata) != 1 {
		return nil, nil, refuse("shape", "%d group metadata entries; want 1", len(resp.GroupMetadata))
	}
	if v := resp.GroupMetadata[0].RouterVersion; v != 4 {
		return nil, nil, refuse("shape", "router version %d; this plugin supports V4", v)
	}
	return txns, sigs, nil
}

// Check "network": every transaction is for mainnet.
func checkNetwork(txns []types.Transaction) error {
	for i, tx := range txns {
		if tx.GenesisHash != mainnetGenesis {
			return refuse("network", "transaction %d is not for mainnet", i)
		}
	}
	return nil
}

// Check "control": no transaction moves account control or closes a holding.
func checkNoControlTransfer(txns []types.Transaction) error {
	for i, tx := range txns {
		switch {
		case !tx.RekeyTo.IsZero():
			return refuse("control", "transaction %d rekeys %s", i, tx.Sender)
		case !tx.CloseRemainderTo.IsZero():
			return refuse("control", "transaction %d closes %s", i, tx.Sender)
		case !tx.AssetCloseTo.IsZero():
			return refuse("control", "transaction %d closes an asset holding", i)
		case !tx.AssetSender.IsZero():
			return refuse("control", "transaction %d is a clawback", i)
		}
	}
	return nil
}

// Check "senders": exactly the swapper and one router account, which the signer
// does not hold; Haystack has signed exactly the router's slots.
func checkSenders(txns []types.Transaction, sigs []json.RawMessage, swapper types.Address, held map[types.Address]bool) (types.Address, []int, error) {
	var router types.Address
	var routerSlots []int
	for i, tx := range txns {
		presigned := string(bytes.TrimSpace(sigs[i])) != "false"
		if tx.Sender == swapper {
			if presigned {
				return types.Address{}, nil, refuse("senders", "transaction %d is the swapper's but Haystack signed it", i)
			}
			continue
		}
		if !router.IsZero() && tx.Sender != router {
			return types.Address{}, nil, refuse("senders", "transaction %d adds a third sender, %s", i, tx.Sender)
		}
		if !presigned {
			return types.Address{}, nil, refuse("senders", "transaction %d is from %s but Haystack did not sign it", i, tx.Sender)
		}
		router = tx.Sender
		routerSlots = append(routerSlots, i)
	}
	if router.IsZero() {
		return types.Address{}, nil, refuse("senders", "no router transactions")
	}
	if len(routerSlots) == len(txns) {
		return types.Address{}, nil, refuse("senders", "no transaction from the swapper %s", swapper)
	}
	if held[router] {
		return types.Address{}, nil, refuse("senders", "the router account %s is one the signer holds", router)
	}
	return router, routerSlots, nil
}

// Check "router-slots": the router only calls the V4 app, for nothing but its
// route, refs and opt_in methods, and pays no fee.
func checkRouterSlots(txns []types.Transaction, routerSlots []int) (int, error) {
	routeIndex := -1
	for _, i := range routerSlots {
		tx := txns[i]
		if tx.Type != types.ApplicationCallTx || uint64(tx.ApplicationID) != v4AppID {
			return 0, refuse("router-slots", "transaction %d is not a call to the V4 router app", i)
		}
		if tx.OnCompletion != types.NoOpOC || len(tx.ApprovalProgram) > 0 || len(tx.ClearStateProgram) > 0 {
			return 0, refuse("router-slots", "transaction %d is not a plain NoOp call", i)
		}
		if tx.Fee != 0 {
			return 0, refuse("router-slots", "transaction %d carries a %d microAlgo fee", i, tx.Fee)
		}
		sel := selectorOf(tx.ApplicationArgs)
		switch {
		case bytes.Equal(sel, routeSelector):
			if routeIndex >= 0 {
				return 0, refuse("router-slots", "transactions %d and %d are both route calls", routeIndex, i)
			}
			routeIndex = i
		case bytes.Equal(sel, refsSelector), bytes.Equal(sel, optInSelector):
		default:
			return 0, refuse("router-slots", "transaction %d calls an unexpected method", i)
		}
	}
	if routeIndex < 0 {
		return 0, refuse("router-slots", "no route call")
	}
	return routeIndex, nil
}

// Check "router-key": Haystack returned the router account's Ed25519 key, so the
// plugin can re-sign its slots after apsigner regroups. The whole 64-byte key
// must be the one its seed derives, or its signatures would not verify.
func checkRouterKey(sigs []json.RawMessage, routerSlots []int, router types.Address) (ed25519.PrivateKey, error) {
	var key ed25519.PrivateKey
	for _, i := range routerSlots {
		b, err := slotKey(sigs[i])
		if err != nil {
			zeroBytes(key)
			return nil, refuse("router-key", "transaction %d: %v", i, err)
		}
		if key == nil {
			key = b
			continue
		}
		same := bytes.Equal(key, b)
		zeroBytes(b)
		if !same {
			zeroBytes(key)
			return nil, refuse("router-key", "transaction %d is signed by a different key", i)
		}
	}
	derived := ed25519.NewKeyFromSeed(key.Seed())
	matches := bytes.Equal(derived, key)
	zeroBytes(derived)
	if !matches || !bytes.Equal(key[ed25519.SeedSize:], router[:]) {
		zeroBytes(key)
		return nil, refuse("router-key", "the key is not the router account's")
	}
	return key, nil
}

// slotKey reads one router slot's key from Haystack's signature object.
func slotKey(raw json.RawMessage) ([]byte, error) {
	var sig struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &sig); err != nil {
		return nil, fmt.Errorf("unreadable signature: %w", err)
	}
	if sig.Type != "secret_key" {
		return nil, fmt.Errorf("signed by %q; this plugin re-signs only Ed25519 keys", sig.Type)
	}
	b, err := indexedBytes(sig.Value)
	if err != nil || len(b) != ed25519.PrivateKeySize {
		zeroBytes(b)
		return nil, errors.New("the key is not a 64-byte Ed25519 key")
	}
	return b, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// indexedBytes decodes Haystack's byte encoding: an object mapping each index,
// from 0, to a byte value. Only the SDK's source defines it.
func indexedBytes(raw json.RawMessage) ([]byte, error) {
	var m map[string]int
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	idx := make([]int, 0, len(m))
	for k, v := range m {
		i, err := strconv.Atoi(k)
		if err != nil || v < 0 || v > 255 {
			return nil, fmt.Errorf("entry %q: %d is not an index and a byte", k, v)
		}
		idx = append(idx, i)
	}
	sort.Ints(idx)
	out := make([]byte, len(idx))
	for j, i := range idx {
		if i != j {
			zeroBytes(out)
			return nil, fmt.Errorf("indices are not contiguous from 0")
		}
		out[j] = byte(m[strconv.Itoa(i)])
	}
	for k := range m {
		m[k] = 0
	}
	return out, nil
}

// Check "input": the swapper's transfer, directly before the route call, sends
// the requested asset and amount to the V4 app.
func (d *draft) checkInput(req swapRequest, q *quoteResponse, meta []groupMetadata) error {
	i := d.routeIndex - 1
	if i < 0 || d.txns[i].Sender != req.swapper {
		return refuse("input", "the transaction before the route call is not the swapper's")
	}
	tx := d.txns[i]
	var amount uint64
	switch {
	case req.from.id == 0 && tx.Type == types.PaymentTx && tx.Receiver == v4Address:
		amount = uint64(tx.Amount)
	case req.from.id != 0 && tx.Type == types.AssetTransferTx && uint64(tx.XferAsset) == req.from.id && tx.AssetReceiver == v4Address:
		amount = tx.AssetAmount
	default:
		return refuse("input", "transaction %d does not send asset %d to the V4 app", i, req.from.id)
	}
	if amount != meta[0].Amount {
		return refuse("input", "the input sends %d but Haystack reports %d", amount, meta[0].Amount)
	}
	limit, algoSlack := req.amount, uint64(0)
	if req.exactOut {
		limit = maxInput(q.amount, req.slippage)
	}
	if req.from.id == 0 {
		// An ALGO input carries the route's costs on top of the input itself.
		algoSlack = maxExtraAlgo
	}
	switch {
	case !req.exactOut && req.from.id != 0 && amount != req.amount:
		return refuse("input", "the input sends %d, not the requested %d", amount, req.amount)
	case !req.exactOut && amount < req.amount:
		return refuse("input", "the input sends %d, less than the requested %d", amount, req.amount)
	case amount > limit+algoSlack:
		return refuse("input", "the input sends %d, more than the %d allowed", amount, limit+algoSlack)
	}
	if amount > limit {
		if err := d.addExtraAlgo(amount - limit); err != nil {
			return err
		}
	}
	d.inputIndex, d.inputAmount = i, amount
	return nil
}

// Check "swapper-slots": besides the input, the swapper only opts into the
// output asset, pays the V4 app its route costs and opt-in funding, and opts
// Haystack's protocol escrow into the output asset: a payment to the escrow
// directly followed by the Referrer Treasury app's call that spends it.
func (d *draft) checkSwapperSlots(req swapRequest) error {
	optIns := 0
	for i, tx := range d.txns {
		if tx.Sender != req.swapper || i == d.inputIndex {
			continue
		}
		switch {
		case tx.Type == types.AssetTransferTx && tx.AssetReceiver == req.swapper &&
			uint64(tx.XferAsset) == req.to.id && req.to.id != 0 && tx.AssetAmount == 0:
			optIns++
		case tx.Type == types.PaymentTx && tx.Receiver == v4Address:
			if err := d.addExtraAlgo(uint64(tx.Amount)); err != nil {
				return err
			}
		case tx.Type == types.PaymentTx && tx.Receiver == protocolEscrow:
			if i+1 >= len(d.txns) || !isEscrowOptIn(d.txns[i+1], req.swapper) {
				return refuse("swapper-slots", "transaction %d pays the protocol escrow outside its asset opt-in", i)
			}
			if err := d.addExtraAlgo(uint64(tx.Amount)); err != nil {
				return err
			}
		case isEscrowOptIn(tx, req.swapper):
			if i == 0 || d.txns[i-1].Sender != req.swapper || d.txns[i-1].Type != types.PaymentTx ||
				d.txns[i-1].Receiver != protocolEscrow {
				return refuse("swapper-slots", "transaction %d is an escrow opt-in without its payment", i)
			}
		default:
			return refuse("swapper-slots", "transaction %d is not part of a V4 swap", i)
		}
	}
	if optIns > 1 {
		return refuse("swapper-slots", "%d opt-ins to the output asset", optIns)
	}
	return nil
}

// isEscrowOptIn reports whether tx is the swapper's plain call to the Referrer
// Treasury app's opt_escrow_into_assets method.
func isEscrowOptIn(tx types.Transaction, swapper types.Address) bool {
	return tx.Sender == swapper && tx.Type == types.ApplicationCallTx && uint64(tx.ApplicationID) == treasuryAppID &&
		tx.OnCompletion == types.NoOpOC && bytes.Equal(selectorOf(tx.ApplicationArgs), escrowOptInSelector) &&
		len(tx.ApprovalProgram) == 0 && len(tx.ClearStateProgram) == 0
}

// addExtraAlgo adds to the ALGO the swapper pays beyond its input, refusing
// past the cap, which also keeps the sum from wrapping.
func (d *draft) addExtraAlgo(amount uint64) error {
	if amount > maxExtraAlgo || d.extraAlgo+amount > maxExtraAlgo {
		return refuse("fees", "route costs exceed the %d microAlgo cap", uint64(maxExtraAlgo))
	}
	d.extraAlgo += amount
	return nil
}

// Check "settlement": the route call delivers the requested asset, at least
// the minimum the review shows, to the swapper, for the standard fee.
func checkSettlement(req swapRequest, q *quoteResponse, route types.Transaction) (settlement, error) {
	s, err := decodeSettlement(route.ApplicationArgs)
	if err != nil {
		return settlement{}, refuse("settlement", "%v", err)
	}
	switch {
	case s.assetIn != req.from.id || s.assetOut != req.to.id:
		return settlement{}, refuse("settlement", "the route swaps %d for %d, not %d for %d", s.assetIn, s.assetOut, req.from.id, req.to.id)
	case s.fixedOutput != req.exactOut:
		return settlement{}, refuse("settlement", "the route is %s, not %s", swapType(s.fixedOutput), swapType(req.exactOut))
	case s.beneficiary != req.swapper:
		return settlement{}, refuse("settlement", "the output goes to %s, not the swapper %s", s.beneficiary, req.swapper)
	case s.referrer != protocolEscrow:
		return settlement{}, refuse("settlement", "the fee share goes to %s, not Haystack's protocol treasury", s.referrer)
	case s.feeBps != requiredFeeBps:
		return settlement{}, refuse("settlement", "the fee is %d basis points, not %d", s.feeBps, requiredFeeBps)
	}
	if req.exactOut {
		if s.amount != req.amount {
			return settlement{}, refuse("settlement", "the route delivers %d, not the requested %d", s.amount, req.amount)
		}
		return s, nil
	}
	minOut := minOutput(q.amount, req.slippage)
	switch {
	case s.expectedAmountOut != q.amount:
		return settlement{}, refuse("settlement", "the route expects %d out, not the quoted %d", s.expectedAmountOut, q.amount)
	case s.amount < minOut || s.amount > q.amount:
		return settlement{}, refuse("settlement", "the minimum out is %d, outside %d to %d", s.amount, minOut, q.amount)
	}
	return s, nil
}

// Check "fees": the group's fee budget is bounded. addExtraAlgo bounds the
// ALGO the swapper pays Haystack beyond the input.
func checkFees(txns []types.Transaction) (uint64, error) {
	var total uint64
	for i, tx := range txns {
		// Each fee is checked before it is added, so the sum cannot wrap.
		if uint64(tx.Fee) > maxGroupFee || total+uint64(tx.Fee) > maxGroupFee {
			return 0, refuse("fees", "the group's fees pass the %d microAlgo cap at transaction %d", maxGroupFee, i)
		}
		total += uint64(tx.Fee)
	}
	return total, nil
}

// Check "validity": one validity window, with time left for approval.
func checkValidity(txns []types.Transaction, lastRound uint64) (uint64, error) {
	first, last := txns[0].FirstValid, txns[0].LastValid
	for i, tx := range txns {
		if tx.FirstValid != first || tx.LastValid != last {
			return 0, refuse("validity", "transaction %d has its own validity window", i)
		}
	}
	if uint64(last) < lastRound+minRoundsLeft {
		return 0, refuse("validity", "valid until round %d, fewer than %d rounds after round %d", last, minRoundsLeft, lastRound)
	}
	return uint64(last), nil
}

// minOutput is floor(quote × (100 − slippage) / 100).
func minOutput(quote uint64, slippage *big.Rat) uint64 {
	r := new(big.Rat).Sub(big.NewRat(100, 1), slippage)
	r.Mul(r, new(big.Rat).SetUint64(quote))
	r.Quo(r, big.NewRat(100, 1))
	return new(big.Int).Quo(r.Num(), r.Denom()).Uint64()
}

// maxInput is ceil(quote × 100 / (100 − slippage)).
func maxInput(quote uint64, slippage *big.Rat) uint64 {
	r := new(big.Rat).SetUint64(quote)
	r.Mul(r, big.NewRat(100, 1))
	r.Quo(r, new(big.Rat).Sub(big.NewRat(100, 1), slippage))
	q, m := new(big.Int).QuoRem(r.Num(), r.Denom(), new(big.Int))
	if m.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	return q.Uint64()
}
