// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/witness"
)

func TestBoundaryFileCosignerScopeValidation(t *testing.T) {
	recipient := testAddress(1)
	listed := rekeyTarget(0x08)

	for _, tc := range []struct {
		name      string
		yaml      string
		wantScope string
	}{
		{
			name:      "bounded spending_key rekey_only",
			yaml:      "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey:\n  authority: spending_key\ncosigner: ops\ncosigner_scope: rekey_only\n",
			wantScope: boundary.CosignerScopeRekeyOnly,
		},
		{
			name:      "bounded plus_cosigned rekey_only",
			yaml:      "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey:\n  authority: plus_cosigned\n  to: [" + listed + "]\ncosigner: ops\ncosigner_scope: rekey_only\n",
			wantScope: boundary.CosignerScopeRekeyOnly,
		},
		{
			name:      "plain1 spending_key rekey_only",
			yaml:      "schema: aplane.boundary.v1\nrekey:\n  authority: spending_key\ncosigner: ops\ncosigner_scope: rekey_only\n",
			wantScope: boundary.CosignerScopeRekeyOnly,
		},
		{
			name:      "explicit all scope",
			yaml:      "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey:\n  authority: refused\ncosigner: ops\ncosigner_scope: all\n",
			wantScope: boundary.CosignerScopeAll,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := boundary.ParseFile([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("ParseFile() error = %v", err)
			}
			params := file.CreationParameters()
			if got := params[boundary.ParameterCosignerScope]; got != tc.wantScope {
				t.Fatalf("CreationParameters()[cosigner_scope] = %q, want %q", got, tc.wantScope)
			}
		})
	}

	for _, tc := range []struct {
		name, yaml, want string
	}{
		{
			name: "without cosigner",
			yaml: "schema: aplane.boundary.v1\nrekey:\n  authority: spending_key\ncosigner_scope: rekey_only\n",
			want: "cosigner_scope requires cosigner",
		},
		{
			name: "rekey_only with refused",
			yaml: "schema: aplane.boundary.v1\nrekey:\n  authority: refused\ncosigner: ops\ncosigner_scope: rekey_only\n",
			want: "cosigner_scope rekey_only requires rekey.authority spending_key or plus_cosigned",
		},
		{
			name: "rekey_only with only_these",
			yaml: "schema: aplane.boundary.v1\nrekey:\n  authority: only_these\n  to: [" + listed + "]\ncosigner: ops\ncosigner_scope: rekey_only\n",
			want: "cosigner_scope rekey_only requires rekey.authority spending_key or plus_cosigned",
		},
		{
			name: "unknown scope value",
			yaml: "schema: aplane.boundary.v1\nrekey:\n  authority: spending_key\ncosigner: ops\ncosigner_scope: spend_only\n",
			want: "cosigner_scope must be all or rekey_only",
		},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			_, err := boundary.ParseFile([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseFile() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPlainHostRekeyOnlyResolutionAndStoredFingerprint(t *testing.T) {
	provider := bases(t)[0].provider
	recipient := testAddress(1)
	listed := rekeyTarget(0x08)

	// Explicit cosigner_scope=all normalizes away so stored params match default.
	explicitAll, err := provider.ResolveInstance(map[string]string{
		boundary.ParameterSpendEffects:      "pay",
		boundary.ParameterRecipients:        recipient,
		boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
		hostmeta.CosignerPublicKeyParameter: testCosignerFor(falconCosigner),
		boundary.ParameterCosignerScope:     boundary.CosignerScopeAll,
	})
	if err != nil {
		t.Fatalf("ResolveInstance(all) error = %v", err)
	}
	if _, persisted := explicitAll.Values[boundary.ParameterCosignerScope]; persisted {
		t.Fatalf("explicit all scope persisted in canonical values: %v", explicitAll.Values)
	}
	if !slices.Equal(explicitAll.Host.Cosigner.RequiredOn, []string{hostmeta.PathSpend, hostmeta.PathSpendingRekey}) {
		t.Fatalf("all RequiredOn = %v", explicitAll.Host.Cosigner.RequiredOn)
	}

	// Rekey-only persists cosigner_scope=rekey_only and round-trips StoredFingerprint
	// on both plain1 and bounded2, for both cosigner types and both rekey modes.
	for _, cosignerType := range []string{falconCosigner, witness.Ed25519V1} {
		for _, bounded := range []bool{false, true} {
			for _, rekey := range []string{boundary.RekeySpendingKey, boundary.RekeyPlusCosigned} {
				params := map[string]string{
					boundary.ParameterRekeyAuthority:    rekey,
					hostmeta.CosignerPublicKeyParameter: testCosignerFor(cosignerType),
					boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
				}
				if cosignerType != hostmeta.DefaultCosignerComponentKeyType {
					params[hostmeta.CosignerKeyTypeParameter] = cosignerType
				}
				if bounded {
					params[boundary.ParameterSpendEffects] = "pay"
					params[boundary.ParameterRecipients] = recipient
				}
				if rekey == boundary.RekeyPlusCosigned {
					params[boundary.ParameterRekeyTo] = listed
				}
				inst, err := provider.ResolveInstance(params)
				if err != nil {
					t.Fatalf("ResolveInstance(bounded=%v, rekey=%s, cosigner=%s) error = %v", bounded, rekey, cosignerType, err)
				}
				if inst.Values[boundary.ParameterCosignerScope] != boundary.CosignerScopeRekeyOnly {
					t.Fatalf("canonical values missing cosigner_scope=rekey_only: %v", inst.Values)
				}
				if !slices.Equal(inst.Host.Cosigner.RequiredOn, []string{hostmeta.PathSpendingRekey}) {
					t.Fatalf("rekey_only RequiredOn = %v", inst.Host.Cosigner.RequiredOn)
				}
				storedFP, err := provider.StoredFingerprint(inst.Values, inst.Host)
				if err != nil || storedFP != inst.Fingerprint {
					t.Fatalf("StoredFingerprint() = (%q, %v), want %q", storedFP, err, inst.Fingerprint)
				}
			}
		}
	}

	// Invalid flat-parameter combinations are refused.
	for _, tc := range []struct {
		name   string
		params map[string]string
		want   string
	}{
		{
			name:   "scope without cosigner",
			params: map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey, boundary.ParameterCosignerScope: boundary.CosignerScopeRekeyOnly},
			want:   "cosigner_scope needs a cosigner",
		},
		{
			name: "rekey_only with refused",
			params: map[string]string{
				boundary.ParameterRekeyAuthority:    boundary.RekeyRefused,
				hostmeta.CosignerPublicKeyParameter: testCosignerFor(falconCosigner),
				boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
			},
			want: "cosigner_scope=rekey_only requires rekey_authority=spending_key or plus_cosigned",
		},
		{
			name: "rekey_only with only_these",
			params: map[string]string{
				boundary.ParameterRekeyAuthority:    boundary.RekeyOnlyThese,
				boundary.ParameterRekeyTo:           listed,
				hostmeta.CosignerPublicKeyParameter: testCosignerFor(falconCosigner),
				boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
			},
			want: "cosigner_scope=rekey_only requires rekey_authority=spending_key or plus_cosigned",
		},
		{
			name: "unknown scope",
			params: map[string]string{
				boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
				hostmeta.CosignerPublicKeyParameter: testCosignerFor(falconCosigner),
				boundary.ParameterCosignerScope:     "bogus",
			},
			want: "cosigner_scope must be all or rekey_only",
		},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			if _, err := provider.ResolveInstance(tc.params); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ResolveInstance() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPlainHostRekeyOnlyCreationWarnings(t *testing.T) {
	provider := bases(t)[0].provider
	cosigner := testCosignerFor(falconCosigner)
	recipient := testAddress(1)

	firstSentence := func(s string) string {
		if head, _, ok := strings.Cut(s, ". "); ok {
			return head + "."
		}
		return s
	}

	t.Run("plain1 rekey_only warns that spends have no bounds or cosigner", func(t *testing.T) {
		warnings, err := provider.CreationWarnings(map[string]string{
			boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
			hostmeta.CosignerPublicKeyParameter: cosigner,
			boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
		})
		if err != nil {
			t.Fatalf("CreationWarnings() error = %v", err)
		}
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "Spends have no bounds or cosigner.") {
			t.Fatalf("warnings = %v, want plain1 rekey-only warning", warnings)
		}
		if n := len(firstSentence(warnings[0])); n > 42 {
			t.Fatalf("first sentence %q is %d chars, exceeds 42-char summary budget", firstSentence(warnings[0]), n)
		}
	})

	t.Run("bounded2 limits-only rekey_only warns and composes with fee warning", func(t *testing.T) {
		warnings, err := provider.CreationWarnings(map[string]string{
			boundary.ParameterSpendEffects:      "pay",
			boundary.ParameterRecipientScope:    boundary.RecipientScopeAny,
			boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
			hostmeta.CosignerPublicKeyParameter: cosigner,
			boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
		})
		if err != nil {
			t.Fatalf("CreationWarnings() error = %v", err)
		}
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "Spends can pay anyone without a cosigner.") {
			t.Fatalf("warnings = %v, want limits-only rekey-only warning", warnings)
		}
		if n := len(firstSentence(warnings[0])); n > 42 {
			t.Fatalf("first sentence %q is %d chars, exceeds 42-char summary budget", firstSentence(warnings[0]), n)
		}

		// With fee ceiling 0, both the rekey-only and fee warnings are returned.
		combined, err := provider.CreationWarnings(map[string]string{
			boundary.ParameterSpendEffects:      "pay",
			boundary.ParameterRecipientScope:    boundary.RecipientScopeAny,
			boundary.ParameterMaxFee:            "0",
			boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
			hostmeta.CosignerPublicKeyParameter: cosigner,
			boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
		})
		if err != nil {
			t.Fatalf("CreationWarnings(max_fee=0) error = %v", err)
		}
		if len(combined) != 2 || !strings.HasPrefix(combined[0], "Spends can pay anyone without a cosigner.") || !strings.HasPrefix(combined[1], "Fee limit 0 is too low to pay alone.") {
			t.Fatalf("combined warnings = %v, want rekey-only + fee warnings", combined)
		}
	})

	t.Run("Guarded Allowlist (bounded2 allowlist + rekey_only) emits no no-recipient warning", func(t *testing.T) {
		warnings, err := provider.CreationWarnings(map[string]string{
			boundary.ParameterSpendEffects:      "pay,axfer,asset_opt_in",
			boundary.ParameterRecipients:        recipient,
			boundary.ParameterListEncoding:      boundary.EncodingAuto,
			boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
			hostmeta.CosignerPublicKeyParameter: cosigner,
			boundary.ParameterCosignerScope:     boundary.CosignerScopeRekeyOnly,
		})
		if err != nil {
			t.Fatalf("CreationWarnings() error = %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("Guarded Allowlist warnings = %v, want none", warnings)
		}
	})

	t.Run("spend-cosigned plain1 and limits-only emit no rekey-only warning", func(t *testing.T) {
		for _, params := range []map[string]string{
			{boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey, hostmeta.CosignerPublicKeyParameter: cosigner},
			{boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipientScope: boundary.RecipientScopeAny, boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey, hostmeta.CosignerPublicKeyParameter: cosigner},
		} {
			warnings, err := provider.CreationWarnings(params)
			if err != nil || len(warnings) != 0 {
				t.Fatalf("CreationWarnings(%v) = (%v, %v), want empty", params, warnings, err)
			}
		}
	})
}
