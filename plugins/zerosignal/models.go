// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TxnLab/zerosignal/go/zs"
)

// servedModel is a model the nodes serve now, as the SDK's node discovery
// reports it: how many nodes serve it, and the context window and largest
// output they declare, 0 when none does.
type servedModel struct {
	ID            string
	Nodes         int
	ContextWindow uint64
	MaxOutput     uint64
}

// servedModels are the models registry lists as served now, by name.
func servedModels(ctx context.Context, registry zs.RegistryProvider) []servedModel {
	details := make(map[string][2]uint64)
	for _, d := range registry.AllModelDetails(ctx) {
		details[d.ID] = [2]uint64{d.ContextWindow, d.MaxOutputTokens}
	}
	operators := registry.AllOperators(ctx)
	var models []servedModel
	for _, id := range registry.AllModels(ctx) {
		m := servedModel{ID: id, ContextWindow: details[id][0], MaxOutput: details[id][1]}
		for _, op := range operators {
			if !op.Staging && op.ServesModel(id) {
				m.Nodes++
			}
		}
		models = append(models, m)
	}
	slices.SortFunc(models, func(a, b servedModel) int { return strings.Compare(a.ID, b.ID) })
	return models
}

// modelsText lists models, marking current, each name as a person may
// type it or, for a name no setting takes, quoted with its unprintable
// characters escaped: the names are the operators' own text.
func modelsText(models []servedModel, current string) string {
	if len(models) == 0 {
		return "No node serves a model now. zs model <name> --any sets one anyway."
	}
	lines := []string{"Models the ZeroSignal nodes serve now (* is the one set):"}
	for _, m := range models {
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
		lines = append(lines, line)
	}
	if !slices.ContainsFunc(models, func(m servedModel) bool { return m.ID == current }) {
		lines = append(lines, "The model set, "+modelName(current)+", is served by no node now.")
	}
	lines = append(lines, fmt.Sprintf("Each turn asks for at most %s of output. zs model <name> sets the model.", tokensText(maxOutputTokens)))
	return strings.Join(lines, "\n")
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

// listModels is zs model: the models the nodes serve now, through the
// client, which it opens as a turn does.
func (s *server) listModels() executeResult {
	models, err := s.servedNow()
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	return executeResult{Success: true, Message: modelsText(models, s.state.settings.Model)}
}

// setModel is zs model <name> [--any]: a settings change, confirmed as any
// is. Unless any, the model must be one a node serves now.
func (s *server) setModel(params executeParams, name string, anyModel bool) executeResult {
	note := "Asks use the model from the next one."
	if params.Context.Confirmed == nil {
		models, err := s.servedNow()
		if err != nil {
			return executeResult{Message: err.Error()}
		}
		i := slices.IndexFunc(models, func(m servedModel) bool { return m.ID == name })
		switch {
		case i >= 0:
			note = fmt.Sprintf("%s is served by %s now. %s", modelName(name), nodesText(models[i].Nodes), note)
		case !anyModel:
			return executeResult{Message: fmt.Sprintf("No node serves %s now: zs model lists the models served, and --any sets it anyway.", modelName(name))}
		default:
			note = "No node serves " + modelName(name) + " now: asks fail until one does."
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

// servedNow are the models served now, through the client, opened if no
// turn has opened it.
func (s *server) servedNow() ([]servedModel, error) {
	// A turn that runs may be opening the client: only one opens it.
	if s.turnRunning() {
		return nil, errors.New("a model turn is running; list the models after it")
	}
	ctx, cancel := context.WithTimeout(context.Background(), chainReadWait)
	defer cancel()
	p, err := s.openedProvider(ctx)
	if err != nil {
		return nil, err
	}
	return p.models(ctx), nil
}
