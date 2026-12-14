// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"

	"github.com/aplane-algo/aplane/internal/jsapi"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/scripting"
)

// PluginRuntime is the narrow application-facing plugin boundary.
type PluginRuntime interface {
	SetConfig(network, algodURL, algodToken string)
	DiscoverPluginsCached() ([]*discovery.Plugin, error)
	FindByCommand(command string) (*discovery.Plugin, error)
	FindByName(name string) (*discovery.Plugin, error)
	// ExecuteCommand, SignTransactions, ProviderStatus and Complete end when
	// ctx does.
	ExecuteCommand(ctx context.Context, pluginName, command string, args []string, pluginContext jsonrpc.Context) (*jsonrpc.ExecuteResult, error)
	SignTransactions(ctx context.Context, pluginName string, params jsonrpc.SignTransactionsParams) (*jsonrpc.SignTransactionsResult, error)
	ProviderStatus(ctx context.Context, pluginName string) (*jsonrpc.ProviderStatus, error)
	Complete(ctx context.Context, pluginName string, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	StopAll()
}

// ScriptRuntime is the narrow application-facing scripting boundary.
type ScriptRuntime interface {
	NewRunner(output func(string), pluginExecutor jsapi.PluginExecutor) *scripting.GojaRunner
}
