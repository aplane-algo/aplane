// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package lsigprovider

import (
	"fmt"

	"github.com/aplane-algo/aplane/internal/hostmeta"
)

// Instance is what one set of creation parameters selects from a provider: the
// contract the resulting account will have. A fixed provider has one instance
// for every set of values. A per-key provider has one for each shape it can
// produce, so its type-level definition cannot answer these questions.
type Instance struct {
	// Parameters are the definitions that apply to this instance.
	Parameters []ParameterDef
	// Values are the canonical creation values.
	Values map[string]string
	// Host is the definition-level host contract, or nil when the account
	// has none. Fields that need the final program are not populated.
	Host *hostmeta.Metadata
	// Fingerprint is the definition this account records as its provenance.
	Fingerprint string
	// ReviewFingerprint is what an operator approves by reviewing this request.
	// It is Fingerprint unless the type's approval covers more than one
	// definition, as a grammar does.
	ReviewFingerprint string
	// BoundaryDigest compares the resolved policy and external authorities of
	// two accounts. It is empty for a type that does not define one.
	BoundaryDigest string
}

// CreationAdvisor is implemented by providers that have advice about a creation
// request: what a reviewer should know before creating the account. A warning
// never refuses the request; an error means the advice could not be worked out.
type CreationAdvisor interface {
	CreationWarnings(params map[string]string) ([]string, error)
}

// InstanceResolver is implemented by providers whose contract varies by key.
// Providers that do not implement it have one fixed contract, and the package
// functions below adapt them.
type InstanceResolver interface {
	// CosignerComponentKeyTypes reports the component key types a cosigner the
	// parameters ask for may have. It runs before references are resolved, so
	// it must not need a resolved cosigner public key; the resolved reference's
	// type is then one of these.
	CosignerComponentKeyTypes(params map[string]string) ([]string, bool)
	// ResolveInstance selects and validates the instance for resolved parameters.
	ResolveInstance(params map[string]string) (*Instance, error)
	// StoredFingerprint returns the current fingerprint of a stored account's
	// definition. It reads only the stored values: resolving an old reference or
	// applying today's defaults could identify a different definition.
	StoredFingerprint(parameters map[string]string, metadata *hostmeta.Metadata) (string, error)
}

// recipientListDefinition is implemented by providers whose framework policy
// can check a recipient list. A template names the creation parameter that
// holds it, and may declare others no framework rule reads.
type recipientListDefinition interface {
	RecipientsParameter() string
}

// RecipientListParameter names the creation parameter holding the recipient
// list an account's program enforces, or "" when the account has no such list
// or its parameter can't be told. A Merkle list's name is in the account's own
// metadata, as signing reads it. An inline list's is only in the definition
// the account was made from. A provider whose contract varies by key is
// compiled in and calls every account's list the same, so its name holds
// whatever else of it has changed; a template may be registered again with
// another name, so its name is taken only while it is the definition the
// account recorded.
func RecipientListParameter(keyType, storedFingerprint string, metadata *hostmeta.Metadata) string {
	if metadata == nil || !hostmeta.IsRecipientListPolicy(metadata.Layer3Policy()) {
		return ""
	}
	if hostmeta.IsMerkleListPolicy(metadata.Layer3Policy()) {
		for _, arg := range metadata.DerivedArgs {
			if arg.Kind == hostmeta.DerivedArgMerkleProof {
				return arg.Parameter
			}
		}
		return ""
	}
	definition, ok := Get(keyType).(recipientListDefinition)
	if !ok {
		return ""
	}
	if _, compiledIn := definition.(InstanceResolver); !compiledIn {
		if status, _ := CompareTemplateFingerprint(keyType, storedFingerprint); storedFingerprint == "" || status != "" {
			return ""
		}
	}
	return definition.RecipientsParameter()
}

type hostDefinition interface {
	HostMetadata() *hostmeta.Metadata
}

func fixedHostMetadata(provider LSigProvider) *hostmeta.Metadata {
	if definition, ok := provider.(hostDefinition); ok {
		return definition.HostMetadata()
	}
	return nil
}

// CosignerComponentKeyTypes reports the component key types a cosigner that
// params ask for may have, before any reference is resolved. A fixed provider
// takes the one its definition names.
func CosignerComponentKeyTypes(provider LSigProvider, params map[string]string) ([]string, bool) {
	if resolver, ok := provider.(InstanceResolver); ok {
		return resolver.CosignerComponentKeyTypes(params)
	}
	metadata := fixedHostMetadata(provider)
	if metadata == nil || metadata.Cosigner == nil {
		return nil, false
	}
	return []string{metadata.Cosigner.ComponentKeyType}, true
}

// ResolveInstance returns the instance params select from provider.
func ResolveInstance(provider LSigProvider, params map[string]string) (*Instance, error) {
	if resolver, ok := provider.(InstanceResolver); ok {
		instance, err := resolver.ResolveInstance(params)
		if err != nil {
			return nil, err
		}
		if instance == nil {
			return nil, fmt.Errorf("%s resolved no instance", provider.KeyType())
		}
		return instance, nil
	}
	definitions := provider.CreationParams()
	values, err := NormalizeCreationParams(params, definitions)
	if err != nil {
		return nil, err
	}
	fingerprint, _ := CompatibilityFingerprintOf(provider)
	return &Instance{
		Parameters:        definitions,
		Values:            values,
		Host:              fixedHostMetadata(provider),
		Fingerprint:       fingerprint,
		ReviewFingerprint: fingerprint,
	}, nil
}

// CreationFingerprint returns the provenance fingerprint a new account records.
// An unregistered provider or one with no fingerprint records none.
func CreationFingerprint(keyType string, params map[string]string) (string, error) {
	provider := Get(keyType)
	if provider == nil {
		return "", nil
	}
	instance, err := ResolveInstance(provider, params)
	if err != nil {
		return "", fmt.Errorf("resolve creation fingerprint: %w", err)
	}
	return instance.Fingerprint, nil
}

// CompareAccountProvenance compares a stored account's provenance with the
// definition currently registered. A provider whose contract varies by key is
// compared against that account's own definition, so a change to an unrelated
// shape reports nothing.
func CompareAccountProvenance(keyType, storedFingerprint string, parameters map[string]string, metadata *hostmeta.Metadata) (status, note string) {
	resolver, ok := Get(keyType).(InstanceResolver)
	if !ok {
		return CompareTemplateFingerprint(keyType, storedFingerprint)
	}
	if storedFingerprint == "" {
		return "", ""
	}
	live, err := resolver.StoredFingerprint(parameters, metadata)
	if err != nil {
		return TemplateProvenanceStatusUnavailable, "the definition of this account is not available in this signer"
	}
	return compareFingerprints(storedFingerprint, live)
}
