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

// swapResultView shows what the operator approves: the bounds the plugin
// verified in Haystack's group, not only Haystack's estimate.
func swapResultView(r resolved, q *quoteResponse, slippage string, d *draft) executeResult {
	limits := []presentationItem{{Label: "Account", Value: r.account.String()}}
	if r.args.exactOut {
		limits = append(limits,
			presentationItem{Label: "You receive", Value: formatAmount(d.settlement.amount, r.to)},
			presentationItem{Label: "You send at most", Value: formatAmount(d.inputAmount, r.from)},
			presentationItem{Label: "Quoted input", Value: formatAmount(q.amount, r.from)},
		)
	} else {
		limits = append(limits,
			presentationItem{Label: "You send", Value: formatAmount(d.inputAmount, r.from)},
			presentationItem{Label: "You receive at least", Value: formatAmount(d.settlement.amount, r.to)},
			presentationItem{Label: "Quoted output", Value: formatAmount(q.amount, r.to)},
		)
	}
	limits = append(limits,
		presentationItem{Label: "Slippage", Value: slippage + "%"},
		presentationItem{Label: "Price impact", Value: formatPercent(q.UserPriceImpact)},
		presentationItem{Label: "Haystack fee", Value: formatPercent(float64(d.settlement.feeBps) / 100)},
		presentationItem{Label: "Network fees", Value: formatAmount(d.totalFee, algoAsset)},
		presentationItem{Label: "Route costs and opt-in funding", Value: formatAmount(d.extraAlgo, algoAsset)},
		presentationItem{Label: "Valid until round", Value: strconv.FormatUint(d.lastValid, 10)},
	)
	in, out := quoteSides(r, q)
	summary := fmt.Sprintf("Swap %s → %s for %s", in, out, r.account)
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
				{Kind: "key_value", Title: "Limits verified in the group", Items: limits},
				routeSection(q.Route),
				{Kind: "text", Text: fmt.Sprintf("%d transactions. The router account %s signs its own app calls with a "+
					"single-use key Haystack issued; the signer signs only %s's.", len(d.txns), d.router, r.account)},
			},
		},
	}
}

// deliveredView reports a confirmed swap's Swap event.
func deliveredView(r *swapResult, e *swapEvent, round uint64) executeResult {
	from, to := r.from, r.to
	if e.assetIn != from.id || e.assetOut != to.id {
		from, to = assetInfo{id: e.assetIn, unit: fmt.Sprintf("ASA %d", e.assetIn)}, assetInfo{id: e.assetOut, unit: fmt.Sprintf("ASA %d", e.assetOut)}
	}
	summary := fmt.Sprintf("Swapped %s for %s", formatAmount(e.amountIn, from), formatAmount(e.delivered, to))
	items := []presentationItem{
		{Label: "Sent", Value: formatAmount(e.amountIn, from)},
		{Label: "Received", Value: formatAmount(e.delivered, to)},
		{Label: "Beneficiary", Value: e.beneficiary.String()},
		{Label: "Haystack fee", Value: formatAmount(e.treasuryFee+e.referrerFee, to)},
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
			"routeTxId": r.routeTxID, "round": round, "amountIn": e.amountIn, "delivered": e.delivered,
			"refunded": e.refunded, "algoReturned": e.algoReturned,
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
