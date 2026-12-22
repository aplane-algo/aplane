// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/httpx"
	"github.com/TxnLab/zerosignal/go/zs"
)

// discoveryWait bounds zs model's discovery: the chain read and every
// node's probe.
const discoveryWait = 30 * time.Second

// servedModel is a model the nodes serve now, as one discovery found it:
// how many nodes serve it, the context window and largest output they
// declare, 0 when none does, and the kinds of output they declare, none
// when none does.
type servedModel struct {
	ID            string
	Nodes         int
	ContextWindow uint64
	MaxOutput     uint64
	Outputs       []string
}

// answersInText reports whether the model may answer an ask: its nodes
// declare text among its outputs, or declare none, which the SDK takes as
// text too.
func (m servedModel) answersInText() bool {
	return len(m.Outputs) == 0 || slices.ContainsFunc(m.Outputs, func(kind string) bool { return strings.EqualFold(kind, "text") })
}

// discoverOperators reads the operators from the escrow on mainnet and
// probes each node's details once, each probe through a relay, another node,
// so that the node probed doesn't see this machine's address (the relay does):
// the client's own discovery,
// without opening a client, so no reconciler runs and nothing refreshes
// after. The probes dial only public addresses, as the client's do.
func discoverOperators(ctx context.Context, payer string) ([]zs.Operator, error) {
	chain, err := mainnetAlgod(ctx)
	if err != nil {
		return nil, err
	}
	probe := httpx.Client(0, httpx.Options{BlockPrivateTargets: true})
	probe.Transport.(*http.Transport).Proxy = nil
	source := &zs.ChainOperatorSource{
		EscrowAppID:    mainnetDeployment.EscrowAppID,
		Algod:          chain,
		ProxyPayerAddr: payer,
		Details:        zs.NewDetailsClient(probe, 0),
		Log:            sdkLogger(),
		Privacy:        true,
	}
	return source.Fetch(ctx)
}

// servedModels are the models operators serve now, by name, as the SDK's
// registry aggregates them: a node counts once its probe reached it.
func servedModels(ctx context.Context, operators []zs.Operator) ([]servedModel, error) {
	registry, err := zs.NewStaticRegistryProvider(operators)
	if err != nil {
		return nil, err
	}
	details := make(map[string]servedModel)
	for _, d := range registry.AllModelDetails(ctx) {
		details[d.ID] = servedModel{ContextWindow: d.ContextWindow, MaxOutput: d.MaxOutputTokens, Outputs: d.OutputModalities}
	}
	var models []servedModel
	for _, id := range registry.AllModels(ctx) {
		m := details[id]
		m.ID = id
		for _, op := range operators {
			if op.Reachable && !op.Staging && op.ServesModel(id) {
				m.Nodes++
			}
		}
		models = append(models, m)
	}
	slices.SortFunc(models, func(a, b servedModel) int { return strings.Compare(a.ID, b.ID) })
	return models, nil
}

// maxListed is the most models zs model lists at once.
const maxListed = 30

// modelsText lists the models that may answer an ask, those whose names
// contain find when it is set, marking current, each name as a person may
// type it or, for a name no setting takes, quoted with its unprintable
// characters escaped: the names are the operators' own text.
func modelsText(models []servedModel, current, find string) string {
	chat := slices.DeleteFunc(slices.Clone(models), func(m servedModel) bool { return !m.answersInText() })
	if len(chat) == 0 {
		return "No node serves a model that answers in text now. zs model <name> --any sets one anyway."
	}
	shown := chat
	header := "Models the ZeroSignal nodes serve now that answer in text (* is the one set):"
	if find != "" {
		shown = slices.DeleteFunc(slices.Clone(chat), func(m servedModel) bool {
			return !strings.Contains(strings.ToLower(m.ID), strings.ToLower(find))
		})
		header = fmt.Sprintf("Models the ZeroSignal nodes serve now that answer in text, their names containing %s (* is the one set):", strconv.QuoteToGraphic(find))
	}
	lines := []string{header}
	if len(shown) == 0 {
		lines = append(lines, "  none")
	}
	for _, m := range shown[:min(len(shown), maxListed)] {
		lines = append(lines, modelLine(m, current))
	}
	if more := len(shown) - maxListed; more > 0 {
		lines = append(lines, fmt.Sprintf("%d more are not shown: zs model --find <text> lists those whose names contain text.", more))
	}
	if other := len(models) - len(chat); other > 0 {
		lines = append(lines, fmt.Sprintf("%d more answer only in other forms, such as images, so an ask cannot use them.", other))
	}
	if !slices.ContainsFunc(chat, func(m servedModel) bool { return m.ID == current }) {
		lines = append(lines, "The model set, "+modelName(current)+", is served by no node now as one that answers in text.")
	}
	lines = append(lines, fmt.Sprintf("Each turn asks for at most %s of output. zs model <name> sets the model.", tokensText(maxOutputTokens)))
	return strings.Join(lines, "\n")
}

// modelLine is m's line in the list.
func modelLine(m servedModel, current string) string {
	mark := " "
	if m.ID == current {
		mark = "*"
	}
	line := fmt.Sprintf("%s %s  %s", mark, modelName(m.ID), nodesText(m.Nodes))
	if m.ContextWindow > 0 {
		line += ", context " + tokensText(m.ContextWindow)
	}
	if m.MaxOutput > 0 {
		line += ", output up to " + tokensText(m.MaxOutput)
	}
	if len(m.Outputs) == 0 {
		line += ", its output not declared"
	}
	return line
}

// modelName is a model's name as shown: as written when a setting can take
// it, and quoted otherwise.
func modelName(id string) string {
	if modelID.MatchString(id) {
		return id
	}
	return strconv.QuoteToGraphic(id) + " (not a name zs model takes)"
}

func nodesText(n int) string {
	if n == 1 {
		return "1 node"
	}
	return strconv.Itoa(n) + " nodes"
}

func tokensText(n uint64) string {
	return strconv.FormatUint(n, 10) + " tokens"
}

// listModels is zs model [--find <text>]: the models the nodes serve now,
// those whose names contain find when it is set, from one relayed discovery
// that opens no client.
func (s *server) listModels(find string) executeResult {
	models, err := s.servedNow()
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	return executeResult{Success: true, Message: modelsText(models, s.state.settings.Model, find)}
}

// setModel is zs model <name> [--any]: a settings change, confirmed as any
// is. Unless any, the model must be one a node serves now.
func (s *server) setModel(params executeParams, name string, anyModel bool) executeResult {
	note := "Asks use the model from the next one."
	if !modelID.MatchString(name) {
		return executeResult{Message: strconv.QuoteToGraphic(name) + " is not a model name: a name is letters, digits and . _ : / -, starting with a letter or digit, at most 128 characters."}
	}
	if params.Context.Confirmed == nil {
		models, err := s.servedNow()
		if err != nil {
			return executeResult{Message: err.Error()}
		}
		i := slices.IndexFunc(models, func(m servedModel) bool { return m.ID == name && m.answersInText() })
		switch {
		case i >= 0:
			note = fmt.Sprintf("%s is served by %s now. %s", modelName(name), nodesText(models[i].Nodes), note)
		case !anyModel:
			return executeResult{Message: fmt.Sprintf("No node serves %s now as a model that answers in text: zs model lists those served, and --any sets it anyway.", modelName(name))}
		default:
			note = "No node serves " + modelName(name) + " now as a model that answers in text: asks fail until one does."
		}
	}
	result := s.proposeSettings(params, func(next *settings) error {
		next.Model = name
		return nil
	})
	if result.Confirm != nil {
		result.Presentation = &presentation{Title: "Use another ZeroSignal model", Summary: note}
	}
	return result
}

// servedNow are the models served now, from one discovery of the nodes.
func (s *server) servedNow() ([]servedModel, error) {
	// Discovery holds the serving goroutine, which a running turn's cancel
	// needs.
	if s.turnRunning() {
		return nil, errors.New("a model turn is running; list the models after it")
	}
	ctx, cancel := context.WithTimeout(context.Background(), discoveryWait)
	defer cancel()
	operators, err := s.discover(ctx, s.state.settings.Payer)
	if err != nil {
		return nil, fmt.Errorf("could not read the ZeroSignal nodes: %w", err)
	}
	return servedModels(ctx, operators)
}
