package main

import (
	"fmt"
	"strconv"
	"strings"
)

// quoteResult shows a quote: what goes in, what comes out, and the route.
func quoteResult(r resolved, q *quoteResponse) executeResult {
	in, out := quoteSides(r, q)
	summary := fmt.Sprintf("%s → %s", in, out)
	return executeResult{
		Success: true,
		Message: "Quote: " + summary,
		Data: map[string]any{
			"fromAssetId": r.from.id, "toAssetId": r.to.id, "type": q.Type,
			"amount": r.amount, "quote": q.amount, "priceImpactPct": q.UserPriceImpact,
		},
		Presentation: &presentation{
			Title:   "Haystack quote",
			Summary: summary,
			Sections: []presentationSection{
				{Kind: "key_value", Items: []presentationItem{
					{Label: "You send", Value: in},
					{Label: "You receive", Value: out},
					{Label: "Price impact", Value: formatPercent(q.UserPriceImpact)},
				}},
				routeSection(q.Route),
			},
		},
	}
}

// quoteSides names the two sides of a quote; the quoted side is an estimate.
func quoteSides(r resolved, q *quoteResponse) (in, out string) {
	if r.args.exactOut {
		return "about " + formatAmount(q.amount, r.from), formatAmount(r.amount, r.to)
	}
	return formatAmount(r.amount, r.from), "about " + formatAmount(q.amount, r.to)
}

// swapResultView shows what the operator approves. apshell draws it before its
// review of the group, labelled as the plugin's. It keeps apart the bounds the
// plugin checked in the group and what only Haystack's quote says.
func swapResultView(r resolved, q *quoteResponse, slippage string, d *draft) executeResult {
	checked := []presentationItem{
		{Label: "Account", Value: r.account.String()},
		{Label: "Sell", Value: assetLabel(r.from)},
		{Label: "Buy", Value: assetLabel(r.to)},
	}
	quoted := []presentationItem{{Label: "Price impact", Value: formatPercent(q.UserPriceImpact)}}
	note := ""
	if r.args.exactOut {
		checked = append(checked,
			presentationItem{Label: "You receive", Value: formatAmount(d.settlement.amount, r.to)},
			presentationItem{Label: "You send at most", Value: formatAmount(d.inputAmount, r.from)},
		)
		quoted = append([]presentationItem{{Label: "Quoted input", Value: formatAmount(q.amount, r.from)}}, quoted...)
		note = "Input the swap does not use comes back to the account."
	} else {
		checked = append(checked,
			presentationItem{Label: "You send", Value: formatAmount(d.inputAmount, r.from)},
			presentationItem{Label: "You receive at least", Value: formatAmount(d.settlement.amount, r.to)},
			presentationItem{Label: "You receive at most", Value: formatAmount(d.settlement.expectedAmountOut, r.to)},
		)
		note = "Haystack keeps any output above the quote as fee, up to 3% of the quote, so the quote is also the most the account receives."
	}
	checked = append(checked,
		presentationItem{Label: "Slippage", Value: slippage + "%"},
		presentationItem{Label: "Haystack fee", Value: formatPercent(float64(d.settlement.feeBps) / 100)},
		presentationItem{Label: "Network fees", Value: formatAmount(d.totalFee, algoAsset)},
		presentationItem{Label: "Route costs and opt-in funding", Value: formatAmount(d.extraAlgo, algoAsset)},
		presentationItem{Label: "Valid until round", Value: strconv.FormatUint(d.lastValid, 10)},
	)
	in, out := quoteSides(r, q)
	summary := fmt.Sprintf("Swap %s → %s for %s", in, out, r.account)
	route := routeSection(q.Route)
	route.Title = "Route, from Haystack's quote"
	return executeResult{
		Success: true,
		Message: summary,
		Data: map[string]any{
			"account": r.account.String(), "fromAssetId": r.from.id, "toAssetId": r.to.id, "type": q.Type,
			"inputAmount": d.inputAmount, "settlementAmount": d.settlement.amount, "quote": q.amount,
			"networkFee": d.totalFee, "routeCosts": d.extraAlgo, "lastValid": d.lastValid,
		},
		Presentation: &presentation{
			Title:   "Haystack swap",
			Summary: summary,
			Sections: []presentationSection{
				{Kind: "key_value", Title: "Checked in the group by this plugin", Items: checked},
				{Kind: "text", Text: note},
				{Kind: "key_value", Title: "From Haystack's quote, not checked", Items: quoted},
				route,
				{Kind: "text", Text: fmt.Sprintf("%d transactions. The router account %s signs its own app calls with a "+
					"single-use key Haystack issued; the signer signs only %s's.", len(d.txns), d.router, r.account)},
			},
		},
	}
}

// assetLabel names an asset with its ID, and says when its name is only its
// creator's choice.
func assetLabel(a assetInfo) string {
	switch {
	case a.id == 0:
		return "ALGO"
	case a.inSet:
		return fmt.Sprintf("%s, ASA %d (in the node's ASA set)", a.unit, a.id)
	default:
		return fmt.Sprintf("%s, ASA %d (not in the node's ASA set: its creator chose this name)", a.unit, a.id)
	}
}

// deliveredView reports a confirmed swap's Swap event.
func deliveredView(r *swapResult, e *swapEvent, round uint64) executeResult {
	from, to := r.from, r.to
	if e.assetIn != from.id || e.assetOut != to.id {
		from, to = assetInfo{id: e.assetIn, unit: fmt.Sprintf("ASA %d", e.assetIn)}, assetInfo{id: e.assetOut, unit: fmt.Sprintf("ASA %d", e.assetOut)}
	}
	kept := "Haystack kept (its fee and any output above the quote)"
	if e.fixedOutput {
		kept = "Haystack kept (its fee)"
	}
	summary := fmt.Sprintf("Swapped %s for %s", formatAmount(e.amountIn, from), formatAmount(e.delivered, to))
	items := []presentationItem{
		{Label: "Sent", Value: formatAmount(e.amountIn, from)},
		{Label: "Route produced", Value: formatAmount(e.outDelta, to)},
		{Label: "Received", Value: formatAmount(e.delivered, to)},
		{Label: kept, Value: formatAmount(e.treasuryFee+e.referrerFee, to)},
		{Label: "Beneficiary", Value: e.beneficiary.String()},
		{Label: "Route call", Value: r.routeTxID},
		{Label: "Confirmed round", Value: strconv.FormatUint(round, 10)},
	}
	if e.refunded > 0 {
		items = append(items, presentationItem{Label: "Refunded", Value: formatAmount(e.refunded, from)})
	}
	if e.algoReturned > 0 {
		items = append(items, presentationItem{Label: "ALGO returned", Value: formatAmount(e.algoReturned, algoAsset)})
	}
	return executeResult{
		Success: true,
		Message: summary,
		Data: map[string]any{
			"routeTxId": r.routeTxID, "round": round, "amountIn": e.amountIn, "outDelta": e.outDelta,
			"delivered": e.delivered, "refunded": e.refunded, "algoReturned": e.algoReturned,
			"fee": e.treasuryFee + e.referrerFee,
		},
		Presentation: &presentation{
			Title:    "Haystack swap settled",
			Summary:  summary,
			Sections: []presentationSection{{Kind: "key_value", Items: items}},
		},
	}
}

func routeSection(route []routeSplit) presentationSection {
	rows := make([]presentationRow, 0, len(route))
	for _, split := range route {
		path := make([]string, 0, len(split.Path)+1)
		venues := make([]string, 0, len(split.Path))
		for i, hop := range split.Path {
			if i == 0 {
				path = append(path, hop.In.UnitName)
			}
			path = append(path, hop.Out.UnitName)
			venues = append(venues, hop.Name)
		}
		rows = append(rows, presentationRow{Cells: []string{
			formatPercent(split.Percentage), strings.Join(path, " → "), strings.Join(venues, "; "),
		}})
	}
	return presentationSection{Kind: "table", Title: "Route", Columns: []string{"Share", "Path", "Venues"}, Rows: rows}
}

// formatPercent rounds to two decimal places and drops trailing zeros.
func formatPercent(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + "%"
}
