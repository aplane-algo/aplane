// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Key management commands: generate, delete

import (
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
)

func (r *REPLState) cmdGenerate(args []string, _ *command.Context) (command.Result, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("usage: generate <key_type> [param=value ...] [--boundary <file>] [--result <file>]")
	}

	keyType := args[0]
	options, rest, err := apshellapp.SplitGenerateOptions(args[1:])
	if err != nil {
		return nil, err
	}
	positional, params, err := cmdspec.ParseKeyValueArgs(rest)
	if err != nil {
		return nil, err
	}
	if len(positional) > 0 {
		return nil, fmt.Errorf("invalid parameter %q (expected param=value)", positional[0])
	}

	var result *apshellapp.GenerateKeyCommandResult
	if options.BoundaryFile != "" {
		if len(params) != 0 {
			return nil, fmt.Errorf("a boundary file sets every parameter; remove the others")
		}
		var cancelled bool
		result, cancelled, err = r.generateFromBoundary(keyType, options.BoundaryFile)
		if err != nil {
			return nil, err
		}
		if cancelled {
			return newShellCommandResult(func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "Cancelled.")
				return err
			}, generatedKeyProjection{KeyType: keyType})
		}
	} else {
		result, err = r.app().GenerateKey(r.commandContext(), apshellapp.GenerateKeyRequest{KeyType: keyType, Params: params})
		if err != nil {
			return nil, err
		}
	}
	if options.ResultFile != "" {
		if err := apshellapp.WriteGenerationResult(options.ResultFile, result); err != nil {
			return nil, fmt.Errorf("generated %s, but %w", result.Address, err)
		}
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.printf("Generated %s key: %s\n", result.KeyType, result.Address)
			renderResolvedGeneration(r, result)
		})
	}, projectGeneratedKey(result))
}

// generateFromBoundary shows the local summary and creates the account. Interactive
// review is not an authorization: the signer checks every request regardless, so
// unattended callers skip the prompt.
func (r *REPLState) generateFromBoundary(keyType, path string) (*apshellapp.GenerateKeyCommandResult, bool, error) {
	if err := r.app().CheckBoundaryKeyType(r.commandContext(), keyType); err != nil {
		return nil, false, err
	}
	preview, err := r.app().PreviewBoundaryFile(keyType, path)
	if err != nil {
		return nil, false, err
	}
	if !r.AutoConfirm {
		renderBoundaryPreview(r, preview)
		create, err := r.confirm("Create this account? (y/N): ")
		if err != nil {
			return nil, false, err
		}
		if !create {
			return nil, true, nil
		}
	}
	result, err := r.app().GenerateFromBoundary(r.commandContext(), preview)
	return result, false, err
}

// previewFeeLimit is a bounded3 fee limit in microAlgos, or none.
func previewFeeLimit(fee, per string) string {
	if fee == "" {
		return "none"
	}
	return fee + " microAlgos " + per
}

// renderBoundaryPreview labels itself as local, because the guarantee differs from
// apadmin's review: the signer has not confirmed any of this yet.
func renderBoundaryPreview(r *REPLState, preview *apshellapp.BoundaryPreview) {
	r.println("Local summary. The signer has not confirmed this.")
	r.printf("  Key type:   %s\n", preview.KeyType)
	if !preview.NoBounds {
		r.printf("  Transfers:  %s\n", strings.Join(preview.Transfers, ", "))
		fee := preview.MaxFee
		switch {
		case preview.Keyreg:
			// bounded3 has no default: an absent limit is none.
			r.printf("  Fee limit:  %s\n", previewFeeLimit(fee, "per transaction but a key registration"))
			r.printf("  Keyreg fee: %s\n", previewFeeLimit(preview.KeyregMaxFee, "per key registration"))
		case fee == "" && preview.DefaultMaxFee == "":
			r.println("  Fee limit:  the key type's default")
		default:
			if fee == "" || fee == preview.DefaultMaxFee {
				fee = preview.DefaultMaxFee + " (default)"
			}
			r.printf("  Fee limit:  %s microAlgos per transaction\n", fee)
		}
	}
	switch {
	case preview.NoBounds:
		r.println("  Bounds:     none: no fee limit or transfer list; the spending key and the overlays decide")
	case preview.Recipients > 0:
		r.printf("  Recipients: %d, encoding %s, list %s\n", preview.Recipients, preview.Encoding, preview.ListDigest[:12])
	case preview.AnyRecipient:
		r.println("  Recipients: any; only the transfer kinds and any fee limit apply")
	}
	cosigned := preview.Cosigner != ""
	switch {
	case preview.Rekey == boundary.RekeyOnlyThese || preview.Rekey == boundary.RekeyPlusCosigned:
		switch {
		case preview.Rekey == boundary.RekeyPlusCosigned && len(preview.RekeyTo) == 1:
			r.println("  Rekey:      to this address with the spending key alone, or elsewhere with the cosigner:")
		case preview.Rekey == boundary.RekeyPlusCosigned:
			r.printf("  Rekey:      to these %d addresses with the spending key alone, or elsewhere with the cosigner:\n", len(preview.RekeyTo))
		case len(preview.RekeyTo) == 1:
			r.println("  Rekey:      only to this address, with the spending key alone:")
		default:
			r.printf("  Rekey:      only to these %d addresses, with the spending key alone:\n", len(preview.RekeyTo))
		}
		for _, target := range preview.RekeyTo {
			r.printf("              %s\n", target)
		}
		r.println("              A listed address can take the account over whenever the spending key chooses.")
		if cosigned {
			r.println("              The cosigner is not asked for a listed address.")
		}
	case preview.Rekey == boundary.RekeyRefused && preview.NoBounds:
		r.println("  Rekey:      none; the account can never be rekeyed, but can still spend and close")
	case preview.Rekey == boundary.RekeyRefused:
		r.println("  Rekey:      none; the account can never be rekeyed, so it leaves only by what it may spend")
	case cosigned:
		r.println("  Rekey:      spending key and cosigner together, to targets both nodes' policies allow")
	default:
		r.println("  Rekey:      spending key alone, which can rekey the account anywhere")
	}
	switch {
	case preview.Cosigner == "":
		r.println("  Cosigner:   none")
	case preview.CosignerIsKey:
		r.printf("  Cosigner:   Witness Key ID %s\n", preview.Cosigner)
	default:
		r.printf("  Cosigner:   %q is unresolved. The signer resolves this name during creation,\n", preview.Cosigner)
		r.println("              so an edited reference changes the authority. Prefer a Witness Key ID.")
	}
	if preview.CosignerScope == boundary.CosignerScopeRekeyOnly {
		r.println("  Scope:      rekeys only (spends use the spending key alone)")
	}
}

// renderResolvedGeneration shows what the signer actually created. It comes after
// creation, so it is a record and not an approval.
func renderResolvedGeneration(r *REPLState, result *apshellapp.GenerateKeyCommandResult) {
	if result.CosignerKeyID != "" {
		r.printf("  Cosigner:       %s\n", result.CosignerKeyID)
	}
	// Only a key type that takes a boundary file gives these names their
	// meaning: a template may use them for parameters of its own.
	parameters := result.Parameters
	if _, ok := lsigprovider.Get(result.KeyType).(interface{ BoundarySchema() string }); !ok {
		parameters = nil
	}
	if parameters[boundary.ParameterCosignerScope] == boundary.CosignerScopeRekeyOnly {
		r.println("  Cosigner on:    rekeys only")
	}
	if rekey := parameters[boundary.ParameterRekeyAuthority]; rekey != "" {
		r.printf("  Rekey:          %s\n", rekey)
	}
	if list := parameters[boundary.ParameterRekeyTo]; list != "" {
		r.printf("  Rekey-to:       %s\n", strings.ReplaceAll(list, ",", ", "))
	}
	if encoding := parameters[boundary.ParameterListEncoding]; encoding != "" {
		r.printf("  List encoding:  %s\n", encoding)
	}
	if fee := parameters[boundary.ParameterMaxFee]; fee != "" {
		r.printf("  Fee limit:      %s microAlgos per transaction\n", fee)
	}
	if fee := parameters[boundary.ParameterKeyregMaxFee]; fee != "" {
		r.printf("  Keyreg fee:     %s microAlgos per key registration\n", fee)
	}
	// The signer's advice about the account. It refused nothing.
	for _, warning := range result.Warnings {
		r.printf("  Warning:        %s\n", warning)
	}
}

func (r *REPLState) cmdDelete(args []string, _ *command.Context) (command.Result, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("usage: delete <address>")
	}

	target, err := r.app().ResolveDeleteKeyTarget(r.commandContext(), apshellapp.DeleteKeyRequest{Address: args[0]})
	if err != nil {
		return nil, err
	}

	if !r.AutoConfirm {
		remove, err := r.confirm("Delete key " + r.app().FormatAddress(target.Address) + "? This does not move its funds. [y/N]: ")
		if err != nil {
			return nil, err
		}
		if !remove {
			return newShellCommandResult(func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "Cancelled.")
				return err
			}, deletedKeyProjection{Address: target.Address, Cancelled: true})
		}
	}

	if err := r.app().DeleteKey(r.commandContext(), *target); err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		_, err := fmt.Fprintln(w, "Key deleted.")
		return err
	}, deletedKeyProjection{Address: target.Address, Deleted: true})
}
