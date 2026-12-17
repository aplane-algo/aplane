// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/signingargs"

	"github.com/aplane-algo/aplane/internal/genericlsig"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/storemut"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

var errBadRequest = errors.New("bad request")

type GenericLSigGenerator struct {
	Config    *serverconfig.ServerConfig
	MakeAlgod func(string, string) (*algod.Client, error)
	AuditLog  AuditLogger
}

func (g GenericLSigGenerator) GenerateContext(ctx context.Context, ir *productruntime.Runtime, keyType string, parameters map[string]string, provenance keys.Provenance) (string, error) {
	template, err := genericlsig.GetOrError(keyType)
	if err != nil {
		return "", fmt.Errorf("%w: unknown generic lsig type: %s", errBadRequest, keyType)
	}
	if g.Config == nil {
		return "", fmt.Errorf("%w: TEAL compilation requires networks.testnet.algod.server to be configured in config.yaml", lsigprovider.ErrAlgodNotConfigured)
	}

	algodCfg, err := g.Config.GetTEALCompileAlgod()
	if err != nil || algodCfg.Server == "" {
		return "", fmt.Errorf("%w: TEAL compilation requires networks.%s.algod.server to be configured in config.yaml", lsigprovider.ErrAlgodNotConfigured, g.Config.TEALCompileNetwork)
	}

	makeAlgod := g.MakeAlgod
	if makeAlgod == nil {
		makeAlgod = algod.MakeClient
	}
	algodClient, err := makeAlgod(algodCfg.Server, algodCfg.Token)
	if err != nil {
		return "", fmt.Errorf("%w: failed to create algod client: %v", lsigprovider.ErrAlgodNotConfigured, err)
	}

	normalized, err := lsigprovider.NormalizeCreationParams(parameters, template.CreationParams())
	if err != nil {
		return "", fmt.Errorf("%w: parameter normalization failed: %v", errBadRequest, err)
	}
	parameters = normalized

	// Validate before TEAL generation so user parameter errors keep the admin
	// bad-request classification instead of becoming generic generation errors.
	if err := template.ValidateCreationParams(parameters); err != nil {
		return "", fmt.Errorf("%w: parameter validation failed: %v", errBadRequest, err)
	}

	tealSource, err := template.GenerateTEAL(parameters)
	if err != nil {
		return "", fmt.Errorf("TEAL generation failed: %v", err)
	}

	salted, err := template.CompileWithSalt(ctx, parameters, algodClient)
	if err != nil {
		return "", fmt.Errorf("%s generation failed: %w", template.DisplayName(), err)
	}
	bytecode := salted.Bytecode
	address := salted.Address.String()

	activeKeyPaths, err := ir.ActiveKeyPaths()
	if err != nil {
		return "", err
	}
	mut := storemut.New(activeKeyPaths)
	signingArgs := signingargs.FromRuntimeDefs(template.RuntimeArgs())
	opcodeProfile, err := lsigprovider.ResolveOpcodeProfile(template, false)
	if err != nil {
		return "", fmt.Errorf("%w: invalid LogicSig opcode profile: %v", errBadRequest, err)
	}
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		return mut.SaveGenericLSig(keyType, parameters, bytecode, salted.CompilerAutoSalted, tealSource, signingArgs, opcodeProfile, provenance, mk)
	}); err != nil {
		if errors.Is(err, keystore.ErrStoreLocked) {
			return "", err
		}
		return "", fmt.Errorf("failed to save %s file: %w", template.DisplayName(), err)
	}

	// The key is written and stays written, whatever the reload after it
	// finds, so its audit event is recorded first, and a failed reload is
	// answered with the address beside it.
	if g.AuditLog != nil {
		g.AuditLog.LogKeyGenerated(ctx, address, keyType)
	}
	if reloadErr := reloadKeys(ir); reloadErr != nil {
		return address, reloadErr
	}
	return address, nil
}
