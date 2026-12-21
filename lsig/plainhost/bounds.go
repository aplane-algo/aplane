// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/merkleallowlist"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

// The bounds: a request with any of the boundary grammar's bounds parameters
// selects a bounded shape over the plain host's base, the host rules beside
// the overlays: bounded3 when its transfer kinds include keyreg, otherwise
// bounded2.
const (
	// AutoInlineMax is the largest list auto encodes inline. It is part of the
	// grammar's meaning, so changing it changes the grammar fingerprint.
	AutoInlineMax = 10
	// InlineMax is the largest list inline encoding accepts.
	InlineMax = composeddsa.BoundedInlineListMax
	// RecipientsMax is the largest list any encoding accepts.
	RecipientsMax = merkleallowlist.MaxItems

	// shapeDerivationVersion is the template schema's derivation version for a
	// shape's spec. The host's own salt style replaces it when the shape is
	// composed.
	shapeDerivationVersion = 3
	merkleProofArg         = "merkle_proof"
	merkleProofSize        = 512
)

// boundsParameters are the parameters that select a shape.
var boundsParameters = []string{
	boundary.ParameterSpendEffects, boundary.ParameterRecipients, boundary.ParameterRecipientScope, boundary.ParameterListEncoding, boundary.ParameterMaxFee,
	boundary.ParameterKeyregMaxFee,
}

// hasBounds reports whether a request asks for a bounded shape.
func hasBounds(params map[string]string) bool {
	for _, name := range boundsParameters {
		if _, ok := params[name]; ok {
			return true
		}
	}
	return false
}

// transferOrder is the canonical order of a spend subset's transfers, which
// keyreg follows (spendEffectOrder).
var transferOrder = []txeffects.SpendEffect{
	txeffects.SpendEffectPay,
	txeffects.SpendEffectAxfer,
	txeffects.SpendEffectAssetOptIn,
}

// spendEffectOrder is the canonical order of a spend subset: bounded3's
// manifest order, which keeps a bounded2 subset's.
var spendEffectOrder = append(slices.Clone(transferOrder), txeffects.SpendEffectKeyreg)

// Shape is one bounded account the grammar can select: the bounds, and the
// overlay arrangement beside them. Its contract follows its transfer kinds:
// bounded3 with keyreg, bounded2 without.
type Shape struct {
	Arrangement
	// Spend is a non-empty subset in canonical order.
	Spend []txeffects.SpendEffect
	// Encoding is empty when the shape has no recipient list.
	Encoding string
	// AnyRecipient is the limits-only shape: no recipient list, so the
	// envelope's fee ceiling and transfer kinds are the whole rule. It is
	// an explicit field, not an empty Encoding, so no zero value selects it.
	AnyRecipient bool
}

// arrangementSetting is the contract's rekey setting under a rekey option: only
// these is refused plus the list, plus cosigned a spending-key rekey plus the list.
func arrangementSetting(rekey string) hostmeta.RekeySetting {
	if rekey == boundary.RekeySpendingKey || rekey == boundary.RekeyPlusCosigned {
		return hostmeta.RekeySpendingKey
	}
	return hostmeta.RekeyRefused
}

// Contract is the shape's bounded contract: bounded3 exactly when it may
// register keys.
func (s Shape) Contract() string {
	if slices.Contains(s.Spend, txeffects.SpendEffectKeyreg) {
		return hostmeta.Bounded3Contract
	}
	return hostmeta.Bounded2Contract
}

// Policy names the shape's framework Layer 3 policy.
func (s Shape) Policy() string {
	switch {
	case s.AnyRecipient:
		return hostmeta.Layer3PolicyNone
	case s.Encoding == boundary.EncodingMerkle:
		return hostmeta.Layer3PolicyMerkleAllowlist
	default:
		return hostmeta.Layer3PolicyFixedAllowlist
	}
}

// Descriptor labels the shape in its fingerprints, so it names everything that
// tells two shapes apart. Its format is frozen by the fingerprint goldens.
func (s Shape) Descriptor() string {
	spend := make([]string, len(s.Spend))
	for i, effect := range s.Spend {
		spend[i] = string(effect)
	}
	// The default type's label predates other types and is frozen with it.
	cosigner := "none"
	switch s.Cosigner {
	case "":
	case hostmeta.DefaultCosignerComponentKeyType:
		cosigner = "required"
	default:
		cosigner = s.Cosigner
	}
	desc := fmt.Sprintf("spend=%s;policy=%s;rekey=%s;cosigner=%s",
		strings.Join(spend, ","), s.Policy(), s.Rekey, cosigner)
	if s.CosignerScope != "" {
		desc += ";" + boundary.ParameterCosignerScope + "=" + s.CosignerScope
	}
	return desc
}

// Shapes enumerates every shape, in a stable order: every bounded2 shape, then
// every bounded3 shape. Within each contract, inline and Merkle allowlists,
// then limits-only; within each, every overlay arrangement in Arrangements
// order, and within that every transfer subset, which on bounded3 is followed
// by keyreg (keyreg alone included). The grammar is every combination the
// contracts allow (ninth amendment): a refused rekey, a refused account that
// can't send what it holds, and a list on an account that may only register
// keys are shapes too. Which one suits an account is the user's choice; the
// review says what it means.
func Shapes() []Shape {
	var shapes []Shape
	family := func(encoding string, anyRecipient, keyreg bool) {
		first := 1
		if keyreg {
			first = 0
		}
		for _, arrangement := range Arrangements() {
			for mask := first; mask < 1<<len(transferOrder); mask++ {
				var spend []txeffects.SpendEffect
				for bit, effect := range transferOrder {
					if mask&(1<<bit) != 0 {
						spend = append(spend, effect)
					}
				}
				if keyreg {
					spend = append(spend, txeffects.SpendEffectKeyreg)
				}
				shapes = append(shapes, Shape{
					Arrangement: arrangement, Spend: spend, Encoding: encoding, AnyRecipient: anyRecipient,
				})
			}
		}
	}
	for _, keyreg := range []bool{false, true} {
		for _, encoding := range []string{boundary.EncodingInline, boundary.EncodingMerkle} {
			family(encoding, false, keyreg)
		}
		family("", true, keyreg)
	}
	return shapes
}

// fees is the fee ceilings a shape is compiled with, each nil for none: a
// bounded2 shape has its transfer ceiling alone, and a bounded3 shape either,
// both or neither.
type fees struct {
	maxFee, keyregMaxFee *uint64
}

// standardFees is a shape's fee ceilings when its request names none: the
// base's default on bounded2, and none on bounded3.
func standardFees(shape Shape, defaultMaxFee uint64) fees {
	if shape.Contract() == hostmeta.Bounded3Contract {
		return fees{}
	}
	return fees{maxFee: &defaultMaxFee}
}

// shapeSpec expresses a shape in the expert template schema under the host's own
// identity, so a shape gets every check an imported template gets and cannot
// reach a composer state a template could not.
func shapeSpec(plain Plain, base Base, shape Shape, ceilings fees) (*composeddsa.TemplateSpec, error) {
	publisher, family, version, err := splitKeyType(plain.KeyType())
	if err != nil {
		return nil, err
	}
	derivationVersion := shapeDerivationVersion
	opcodeCost := base.OpcodeCeiling
	spend := make([]string, len(shape.Spend))
	for i, effect := range shape.Spend {
		spend[i] = string(effect)
	}
	bounded := &generictemplate.BoundedAuthorizationSpec{
		Contract:     shape.Contract(),
		SpendEffects: spend,
		MaxFee:       hostmeta.CloneMaxFee(ceilings.maxFee),
		KeyregMaxFee: hostmeta.CloneMaxFee(ceilings.keyregMaxFee),
		Layer3:       &generictemplate.TransactionLayer3Spec{Policy: shape.Policy()},
		Rekey:        shape.Rekey,
	}
	if shape.Cosigner != "" {
		requiredOn, err := hostmeta.CosignerRequiredOnForScope(arrangementSetting(shape.Rekey), shape.isRekeyOnly())
		if err != nil {
			return nil, err
		}
		bounded.Cosigner = &generictemplate.BoundedCosignerSpec{
			Contract:         hostmeta.CosignerContractV2,
			RequiredOn:       requiredOn,
			ComponentKeyType: shape.Cosigner,
		}
	}
	var parameters []generictemplate.ParameterSpec
	if shape.Encoding != "" {
		bounded.Layer3.RecipientsParameter = boundary.ParameterRecipients
		maxItems := InlineMax
		if shape.Encoding == boundary.EncodingMerkle {
			maxItems = RecipientsMax
		}
		parameters = append(parameters, generictemplate.ParameterSpec{
			Name:        boundary.ParameterRecipients,
			Label:       "Allowed Recipients",
			Description: "Addresses that may receive payments or asset transfers.",
			Type:        "address[]",
			Required:    true,
			MinItems:    1,
			MaxItems:    maxItems,
		})
	}
	if shape.Encoding == boundary.EncodingMerkle {
		bounded.DerivedArgs = []generictemplate.BoundedDerivedArgSpec{{
			Name:      merkleProofArg,
			Kind:      hostmeta.DerivedArgMerkleProof,
			Parameter: boundary.ParameterRecipients,
			MaxSize:   merkleProofSize,
		}}
	}
	return &composeddsa.TemplateSpec{
		SchemaVersion:     composeddsa.CurrentTemplateSchemaVersion,
		DerivationVersion: &derivationVersion,
		TemplateType:      "composed",
		BaseKeyType:       plain.KeyType(),
		TemplateMode:      generictemplate.TemplateModeStrict,
		Publisher:         publisher,
		Family:            family,
		Version:           version,
		DisplayName:       plain.DisplayName(),
		Description:       plain.Description(),
		MaxOpcodeCost:     &opcodeCost,
		Bounded:           bounded,
		Parameters:        parameters,
	}, nil
}

// newShapeComposer composes a shape over the host's base, under its identity and
// salt style.
func newShapeComposer(plain *composeddsa.ComposedDSA, base Base, shape Shape, ceilings fees) (*composeddsa.ComposedDSA, error) {
	spec, err := shapeSpec(plain, base, shape, ceilings)
	if err != nil {
		return nil, err
	}
	composer, err := composeddsa.NewHostProviderFromTemplateSpec(spec, composeddsa.BaseRegistration{
		BaseKeyType:           plain.KeyType(),
		FamilyName:            plain.RoutingFamily(),
		Version:               plain.Version(),
		Ops:                   plain.Ops(),
		FollowerOpcodeCeiling: base.FollowerOpcodeCeiling,
	}, plain.SaltStyle())
	if err != nil {
		return nil, err
	}
	metadata := composer.HostMetadata()
	if metadata == nil || metadata.Contract != shape.Contract() ||
		storedCosigner(metadata) != shape.Cosigner || storedCosignerScope(metadata) != shape.CosignerScope {
		return nil, fmt.Errorf("the bounded program has no valid contract")
	}
	return composer, nil
}

// splitKeyType splits publisher.family.vN into its parts.
func splitKeyType(keyType string) (publisher, family string, version int, err error) {
	first := strings.Index(keyType, ".")
	last := strings.LastIndex(keyType, ".v")
	if first <= 0 || last <= first {
		return "", "", 0, fmt.Errorf("key type %q is not publisher.family.vN", keyType)
	}
	version, err = strconv.Atoi(keyType[last+2:])
	if err != nil || version <= 0 {
		return "", "", 0, fmt.Errorf("key type %q has no version", keyType)
	}
	return keyType[:first], keyType[first+1 : last], version, nil
}
