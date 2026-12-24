// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// BoundaryPreview is what a boundary file asks for, read on this machine. It is a
// local summary and not a review: the signer has not seen it, so a cosigner name
// here is only a name until the signer resolves it during creation.
type BoundaryPreview struct {
	KeyType    string
	Parameters map[string]string
	// NoBounds is a file without spend: the overlays alone, a plain1 account.
	NoBounds  bool
	Transfers []string
	// MaxFee is the file's fee limit, or empty for the key type's default,
	// or with Keyreg for none.
	MaxFee string
	// Keyreg is a bounded3 account, whose transfers include keyreg, and
	// KeyregMaxFee its key registration fee limit, empty for none.
	Keyreg       bool
	KeyregMaxFee string
	// DefaultMaxFee is the key type's default fee limit, as this client's build
	// of it reports, or empty when the client doesn't carry the key type.
	DefaultMaxFee string
	Recipients    int
	ListDigest    string
	Encoding      string
	// AnyRecipient is a limits-only request: no recipient list.
	AnyRecipient bool
	Rekey        string
	// RekeyTo is the rekey-to list, with rekey authority only_these.
	RekeyTo       []string
	Cosigner      string
	CosignerIsKey bool
	CosignerScope string
}

// CheckBoundaryKeyType confirms from the signer's inventory that keyType takes
// boundary files, before the file is read or summarized. It is the only key type
// read on this path: creation from literals fetches none. A type a locked
// signer does not list is engine.ErrSignerLockedForGeneration.
func (a *App) CheckBoundaryKeyType(ctx context.Context, keyType string) error {
	canonical := keytypecatalog.Canonicalize(keyType)
	return checkBoundaryKeyType(canonical, func() ([]signerapi.KeyTypeInfo, error) {
		return a.eng.KeyTypesForGeneration(ctx, canonical)
	})
}

func checkBoundaryKeyType(keyType string, inventory func() ([]signerapi.KeyTypeInfo, error)) error {
	keyTypes, err := inventory()
	if errors.Is(err, engine.ErrSignerLockedForGeneration) {
		return err
	}
	if err != nil {
		return fmt.Errorf("read the signer's key types to check %s: %w", GenerateFlagBoundaryFile, err)
	}
	canonical := keytypecatalog.Canonicalize(keyType)
	index := slices.IndexFunc(keyTypes, func(info signerapi.KeyTypeInfo) bool { return info.KeyType == canonical })
	if index < 0 {
		return fmt.Errorf("the signer does not report key type %q", canonical)
	}
	if keyTypes[index].BoundarySchema != boundary.SchemaV1 {
		return fmt.Errorf("key type %s takes no boundary file; give its parameters directly", canonical)
	}
	return nil
}

// PreviewBoundaryFile reads a boundary file and summarizes it locally. keyType is a
// type CheckBoundaryKeyType accepted.
func (a *App) PreviewBoundaryFile(keyType, path string) (*BoundaryPreview, error) {
	parameters, err := boundary.LoadFile(path)
	if err != nil {
		return nil, err
	}
	_, bounded := parameters[boundary.ParameterSpendEffects]
	preview := &BoundaryPreview{
		KeyType:       keyType,
		Parameters:    parameters,
		NoBounds:      !bounded,
		Rekey:         parameters[boundary.ParameterRekeyAuthority],
		Cosigner:      parameters[boundary.ParameterCosigner],
		CosignerScope: parameters[boundary.ParameterCosignerScope],
		AnyRecipient:  parameters[boundary.ParameterRecipientScope] == boundary.RecipientScopeAny,
	}
	if bounded {
		preview.Transfers = strings.Split(parameters[boundary.ParameterSpendEffects], ",")
		preview.MaxFee = parameters[boundary.ParameterMaxFee]
		preview.Keyreg = slices.Contains(preview.Transfers, hostmeta.SpendEffectKeyreg)
		preview.KeyregMaxFee = parameters[boundary.ParameterKeyregMaxFee]
		if host, ok := lsigprovider.Get(keyType).(interface{ DefaultMaxFee() uint64 }); ok {
			preview.DefaultMaxFee = strconv.FormatUint(host.DefaultMaxFee(), 10)
		}
	}
	if list := parameters[boundary.ParameterRekeyTo]; list != "" {
		preview.RekeyTo = strings.Split(list, ",")
	}
	if list := parameters[boundary.ParameterRecipients]; list != "" {
		// In the order the signer keeps a list, so that both show one digest.
		addresses := strings.Split(list, ",")
		slices.Sort(addresses)
		preview.Recipients, preview.ListDigest = boundary.RecipientList(strings.Join(addresses, ","))
		preview.Encoding = parameters[boundary.ParameterListEncoding]
		if preview.Encoding == "" {
			preview.Encoding = boundary.EncodingAuto
		}
	}
	if preview.Cosigner != "" {
		if normalized, err := witness.NormalizeID(preview.Cosigner); err == nil {
			preview.Cosigner, preview.CosignerIsKey = normalized, true
			preview.Parameters[boundary.ParameterCosigner] = normalized
		}
	}
	return preview, nil
}

// GenerateFromBoundary creates the previewed account. The values are already
// literal, so they skip this client's alias expansion. A stable Witness Key ID can
// only select that authority, and the signer's answer is checked against it.
func (a *App) GenerateFromBoundary(ctx context.Context, preview *BoundaryPreview) (*GenerateKeyCommandResult, error) {
	result, err := a.eng.GenerateKeyFromLiterals(ctx, preview.KeyType, preview.Parameters)
	if err != nil {
		return nil, err
	}
	if preview.CosignerIsKey {
		if err := confirmCosigner(result, preview.Cosigner); err != nil {
			return nil, err
		}
	}
	return generateResultFromEngine(result), nil
}

// confirmCosigner checks the account against the requested Witness Key ID. An ID
// that cannot be read back is reported rather than passed: the point of asking for a
// stable ID is to know which authority was used.
func confirmCosigner(result *engine.GenerateKeyResult, requested string) error {
	if !result.InventoryRead {
		return fmt.Errorf("generated %s, but could not read it back to confirm its cosigner is %s; check with keys before funding it", result.Address, requested)
	}
	if result.CosignerKeyID != requested {
		return fmt.Errorf("generated %s, but its cosigner is %q, not the requested %s; do not fund this account", result.Address, result.CosignerKeyID, requested)
	}
	return nil
}

// generateResultFromEngine carries the signer's own authority IDs. apshell does not
// derive them: it would need to know each key type's identity rules, and the daemon
// that resolved the request is the better witness to what it resolved.
func generateResultFromEngine(result *engine.GenerateKeyResult) *GenerateKeyCommandResult {
	return &GenerateKeyCommandResult{
		KeyType: result.KeyType, Address: result.Address, Parameters: result.Parameters,
		CosignerKeyID: result.CosignerKeyID, Warnings: result.Warnings,
	}
}

// GenerationResultSchemaV1 identifies an apshell generation result. It is deliberately
// not a receipt: HTTP generation returns no grammar fingerprint or boundary digest,
// so this holds only what the signer returned and what can be computed from it.
const GenerationResultSchemaV1 = "aplane.generation-result.v1"

// WriteGenerationResult saves a result as public JSON. It refuses to overwrite, so
// a file on disk always names the account it was written for.
func WriteGenerationResult(path string, result *GenerateKeyCommandResult) error {
	encoded, err := json.MarshalIndent(struct {
		Schema        string            `json:"schema"`
		Address       string            `json:"address"`
		KeyType       string            `json:"key_type"`
		Parameters    map[string]string `json:"parameters"`
		CosignerKeyID string            `json:"cosigner_key_id,omitempty"`
		Warnings      []string          `json:"warnings,omitempty"`
	}{GenerationResultSchemaV1, result.Address, result.KeyType, result.Parameters, result.CosignerKeyID, result.Warnings}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode generation result: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("save generation result: %w", err)
	}
	_, writeErr := file.Write(append(encoded, '\n'))
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("save generation result: %w", writeErr)
	}
	return nil
}
