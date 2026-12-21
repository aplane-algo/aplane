// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
)

// ErrNoClientData is a chat with no client data root to find its model
// provider plugin in.
var ErrNoClientData = errors.New("no client data directory: use -client-data DIR or set APCLIENT_DATA")

// ModelHost runs the first model provider plugin enabled in a client data
// root, among the plugins apshell runs, and no other plugin: it asks the
// provider only for its status and for model turns.
type ModelHost struct {
	plugins *manager.Manager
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
		return nil, ErrNoClientData
	}
	plugins := manager.NewManagerWithDataDir(clientData)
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
	return hostedProvider{modelask.PluginProvider{Host: h.plugins, Name: h.Name}}
}

// Close stops the provider plugin, if it runs.
func (h *ModelHost) Close() {
	h.plugins.StopAll()
}

// hostedProvider says plainly when another host holds the provider's
// state, as an apshell or another apdeploy running it does.
type hostedProvider struct {
	modelask.PluginProvider
}

func (p hostedProvider) Status(ctx context.Context) (*jsonrpc.ProviderStatus, error) {
	status, err := p.PluginProvider.Status(ctx)
	return status, p.inUse(err)
}

func (p hostedProvider) Complete(ctx context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	result, err := p.PluginProvider.Complete(ctx, params)
	return result, p.inUse(err)
}

func (p hostedProvider) inUse(err error) error {
	if errors.Is(err, manager.ErrPluginStateInUse) {
		return fmt.Errorf("the model provider %s is in use by another apshell or apdeploy; close it, or wait: %w", p.Name, err)
	}
	return err
}
