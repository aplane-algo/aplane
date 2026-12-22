// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
)

// errNoClientData is a chat with no client data root to find its model
// provider plugin in.
var errNoClientData = errors.New("no client data directory: use -client-data DIR or set APCLIENT_DATA")

// modelPlugins is all of the plugin manager a chat may use: it finds the
// enabled plugins, asks a model provider for its status and its turns, and
// stops what it started. It cannot run a plugin's commands or have one
// sign.
type modelPlugins interface {
	DiscoverPluginsCached() ([]*discovery.Plugin, error)
	ProviderStatus(ctx context.Context, pluginName string) (*jsonrpc.ProviderStatus, error)
	Complete(ctx context.Context, pluginName string, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	StopAll()
}

var _ modelPlugins = (*manager.Manager)(nil)

// ModelHost runs the first model provider plugin enabled in a client data
// root, among the plugins apshell runs, and no other plugin: it asks the
// provider only for its status and for model turns.
type ModelHost struct {
	plugins modelPlugins
	// Name is the provider plugin's name.
	Name string
	// PassedOver are the other model providers enabled, which it does not
	// run.
	PassedOver []string
}

// OpenModelHost finds the first model provider plugin enabled in the client
// data root clientData.
func OpenModelHost(clientData string) (*ModelHost, error) {
	if clientData == "" {
		return nil, errNoClientData
	}
	return openModelHost(manager.NewManagerWithDataDir(clientData), clientData)
}

func openModelHost(plugins modelPlugins, clientData string) (*ModelHost, error) {
	discovered, err := plugins.DiscoverPluginsCached()
	if err != nil {
		return nil, err
	}
	provider, others, err := modelask.SelectProvider(discovered)
	if errors.Is(err, modelask.ErrNoProvider) {
		return nil, fmt.Errorf("%w in %s: enable a plugin whose manifest sets model_provider in plugins.yaml there", err, clientData)
	}
	if err != nil {
		return nil, err
	}
	return &ModelHost{plugins: plugins, Name: provider.Manifest.Name, PassedOver: others}, nil
}

// Provider is the provider plugin, as a chat asks it.
func (h *ModelHost) Provider() modelask.Provider {
	return modelask.PluginProvider{Host: h.plugins, Name: h.Name}
}

// Close stops the provider plugin, if it runs.
func (h *ModelHost) Close() {
	h.plugins.StopAll()
}
