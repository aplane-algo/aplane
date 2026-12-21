// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/templatepolicy"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

// CurrentTemplateSchemaVersion is the current composed YAML schema version.
const CurrentTemplateSchemaVersion = 2

// TemplateSpec represents the YAML schema for a composed DSA template. The
// schema is identical to the generic template schema; composed-specific rules
// (template_type, base_key_type, suffix-fragment TEAL) live in
// ValidateTemplateSpec.
type TemplateSpec = generictemplate.TemplateSpec

// ParseTemplateSpec parses YAML data into a composed template spec. A template
// can't declare the `none` Layer 3 policy: the plain hosts' bounds offer that
// account, selected by recipient_scope=any, and a second route would duplicate it.
func ParseTemplateSpec(data []byte) (*TemplateSpec, error) {
	spec, err := generictemplate.ParseTemplateSpec(data)
	if err != nil {
		return nil, err
	}
	if spec.Bounded != nil && spec.Bounded.Layer3 != nil && spec.Bounded.Layer3.Policy == hostmeta.Layer3PolicyNone {
		return nil, fmt.Errorf("bounded.layer3 policy %q is offered only by the plain hosts' bounds, with recipient_scope=any", hostmeta.Layer3PolicyNone)
	}
	return spec, nil
}

// templateBaseRules answers the questions a template asks about its base.
type templateBaseRules struct {
	registered     func(baseKeyType string) bool
	allowsCosigner func(contract, baseKeyType string) bool
	// hostProgram is set for a plain host's own program, which alone may be
	// bounded3. A key registration accepts before author TEAL, so an
	// installed template that took one would break "author TEAL can only
	// narrow".
	hostProgram bool
}

var productionTemplateBaseRules = templateBaseRules{
	registered:     IsBaseRegistered,
	allowsCosigner: boundedContractAllowsCosigner,
}

// boundedContractAllowsCosigner reports whether the generation support policy
// admits a cosigner on a bounded account over baseKeyType. The policy is the
// one record of which bases the cosigner workflow is reviewed for.
func boundedContractAllowsCosigner(contract, baseKeyType string) bool {
	support, ok := productionHostGenerationPolicy(contract, baseKeyType)
	return ok && support.cosigner
}

// ValidateTemplateSpec validates required fields and composed-base consistency.
func ValidateTemplateSpec(spec *TemplateSpec) error {
	return validateTemplateSpec(spec, productionTemplateBaseRules)
}

func validateTemplateSpec(spec *TemplateSpec, rules templateBaseRules) error {
	if err := spec.ValidateBase(CurrentTemplateSchemaVersion); err != nil {
		return err
	}
	if templatespec.TemplateType(spec.TemplateType) != templatespec.TemplateTypeComposed {
		return fmt.Errorf("template_type must be %q for composed templates", templatespec.TemplateTypeComposed)
	}
	if err := templatespec.ValidateBaseKeyType(templatespec.TemplateType(spec.TemplateType), spec.BaseKeyType); err != nil {
		return err
	}
	if !rules.registered(spec.BaseKeyType) {
		return fmt.Errorf("base_key_type %q is not registered as composable", spec.BaseKeyType)
	}
	for _, parameter := range spec.Parameters {
		if isCosignerReservedName(parameter.Name) {
			return fmt.Errorf("parameter %q is framework-injected or reserved and cannot be declared by the author", parameter.Name)
		}
	}
	if spec.Bounded != nil && spec.Bounded.Contract == hostmeta.Bounded3Contract && !rules.hostProgram {
		return fmt.Errorf("bounded.contract %s is the plain hosts' alone: a key registration would bypass the template's TEAL", hostmeta.Bounded3Contract)
	}
	if spec.SchemaVersion < 2 {
		if spec.Bounded != nil {
			return fmt.Errorf("schema_version 1 does not support bounded")
		}
	} else {
		if spec.Bounded == nil {
			return fmt.Errorf("composed schema_version 2 requires bounded")
		}
		if _, err := boundedProfileFromTemplate(spec.Bounded); err != nil {
			return err
		}
		if spec.Bounded.Cosigner != nil && !rules.allowsCosigner(spec.Bounded.Contract, spec.BaseKeyType) {
			return fmt.Errorf("bounded.cosigner is not reviewed for base_key_type %q", spec.BaseKeyType)
		}
		if len(spec.RuntimeArgs) != 0 {
			return fmt.Errorf("composed schema_version 2 runtime_args must be declared inside bounded")
		}
		if err := validateBoundedArguments(spec.Bounded, spec.Parameters); err != nil {
			return err
		}
	}
	hasAuthorTEAL := strings.TrimSpace(spec.TEAL) != ""
	if !hasAuthorTEAL && (spec.Bounded == nil || spec.Bounded.Layer3 == nil) {
		return fmt.Errorf("teal is required for custom Layer-3 policy")
	}
	if hasAuthorTEAL {
		if err := generictemplate.ValidateRelocatableTEAL(spec.TEAL); err != nil {
			return fmt.Errorf("composed template suffix: %w", err)
		}
	}
	if err := generictemplate.ValidateParameterSpecs(spec.Parameters); err != nil {
		return err
	}
	if spec.SchemaVersion < 2 {
		if err := generictemplate.ValidateRuntimeArgSpecs(spec.RuntimeArgs); err != nil {
			return err
		}
	}
	if err := generictemplate.ValidateTemplateSpecMode(spec); err != nil {
		return err
	}
	return spec.ValidateOpcodeCostDeclaration()
}

// NewProviderFromTemplateSpec creates a composed provider from a parsed spec.
func NewProviderFromTemplateSpec(spec *TemplateSpec) (*ComposedDSA, error) {
	if err := ValidateTemplateSpec(spec); err != nil {
		return nil, err
	}
	return newProviderFromValidSpec(spec)
}

// newProviderFromValidSpec composes a spec that passed ValidateTemplateSpec on
// its registered base.
func newProviderFromValidSpec(spec *TemplateSpec) (*ComposedDSA, error) {
	base, ok := LookupBase(spec.BaseKeyType)
	if !ok {
		return nil, fmt.Errorf("base_key_type %q is not registered as composable", spec.BaseKeyType)
	}
	return newProviderFromBase(spec, base, mustTemplateSaltStyle(spec.DerivationVersion))
}

// NewHostProviderFromTemplateSpec composes spec as one of its base key type's
// own programs, as a plain host's bounds are: under the base's identity (spec
// names the base as its key type) and the base's salt style, so it and the plain
// program on the same spending key differ only by the bounded profile. spec gets
// every template check. The base is given rather than looked up, because a host
// builds its programs while it registers, before the base is in the registry.
// Installed templates never reach this: each has an identity of its own.
func NewHostProviderFromTemplateSpec(spec *TemplateSpec, base BaseRegistration, saltStyle lsigsalt.Style) (*ComposedDSA, error) {
	if spec == nil || spec.KeyType() != base.BaseKeyType || spec.BaseKeyType != base.BaseKeyType {
		return nil, fmt.Errorf("a host program must name its base %q as its key type and base", base.BaseKeyType)
	}
	rules := templateBaseRules{
		registered: func(baseKeyType string) bool { return baseKeyType == base.BaseKeyType },
		// Admission is CheckGenerationSupport's: a host builds every program in
		// its grammar, including ones it may not yet generate, such as a
		// cosigned bounded3 account.
		allowsCosigner: func(string, string) bool { return true },
		hostProgram:    true,
	}
	if err := validateTemplateSpec(spec, rules); err != nil {
		return nil, err
	}
	return newProviderFromBase(spec, base, saltStyle)
}

// newProviderFromBase composes a validated spec on a resolved base. It does not
// consult the base registry, so tests can compose on a base production never
// registers.
func newProviderFromBase(spec *TemplateSpec, base BaseRegistration, saltStyle lsigsalt.Style) (*ComposedDSA, error) {
	bounded, err := boundedProfileFromTemplate(spec.Bounded)
	if err != nil {
		return nil, err
	}
	layer3, err := layer3PolicyFromTemplate(spec.Bounded, generictemplate.ParameterSpecToParameterDefs(spec.Parameters), bounded, strings.TrimSpace(spec.TEAL) != "")
	if err != nil {
		return nil, err
	}
	opcodeProfile := spec.LogicSigOpcodeProfile(bounded != nil)
	opcodeProfile.Follower = base.FollowerOpcodeCeiling
	return NewComposedDSA(Config{
		KeyType:       spec.KeyType(),
		BaseKeyType:   base.BaseKeyType,
		FamilyName:    base.FamilyName,
		Version:       spec.Version,
		DisplayName:   spec.DisplayName,
		Description:   spec.Description,
		Ops:           base.Ops,
		TEALSuffix:    strings.TrimSpace(spec.TEAL),
		SaltStyle:     saltStyle,
		TemplateMode:  spec.TemplateMode,
		TemplateVars:  spec.TemplateVariables,
		Params:        generictemplate.ParameterSpecToParameterDefs(spec.Parameters),
		RuntimeArgs:   append(generictemplate.RuntimeArgSpecToRuntimeArgDefs(spec.RuntimeArgs), boundedRuntimeArgsFromTemplate(spec.Bounded)...),
		DerivedArgs:   boundedDerivedArgsFromTemplate(spec.Bounded),
		Host:          bounded,
		Layer3:        layer3,
		OpcodeProfile: opcodeProfile,
		// An installed template declares it (install requires it); a plain
		// host's bounded shape, built from a spec in code, does not, and
		// answers its catalog entry.
		RekeyTargetDeclaration: spec.ValidRekeyTarget,
	}), nil
}

// ValidateTemplateAdmission is what a composed template must pass to be
// installed, beyond ValidateTemplateSpec: the checks that apply to a new template
// and never to one already in a store. A store reload builds its templates
// without them, so a template installed before a check existed keeps loading and
// can't take the whole store down. The checks:
//
//   - it declares valid_rekey_target;
//   - it declares no parameter key generation writes itself;
//   - its LogicSig arguments fit the network's limits on one LogicSig;
//   - a bounded template satisfies its template-level contract, so a mistake
//     key generation would refuse is refused here first.
func ValidateTemplateAdmission(spec *TemplateSpec) error {
	if err := ValidateTemplateSpec(spec); err != nil {
		return err
	}
	// GenerateTEAL takes such a parameter out of the account's values before
	// it renders the program (SplitGeneratedParams), so the requested value
	// would never reach it: every generation would fail for a required
	// parameter, and for one with a default would make a key whose program
	// holds the default instead of the value asked for. This is the
	// refusal for every composed template; a bounded one's host also reserves
	// the name in its arguments, variables and TEAL (reservedFrameworkName).
	for _, parameter := range spec.Parameters {
		if isGeneratedParameter(parameter.Name) {
			return &GeneratedParameterError{Name: parameter.Name}
		}
	}
	if err := spec.ValidateRekeyTargetDeclaration(); err != nil {
		return err
	}
	if err := generictemplate.ValidateParameterDefaultsAdmission(spec.Parameters); err != nil {
		return err
	}
	if err := generictemplate.ValidateRuntimeArgLimits(spec.RuntimeArgs); err != nil {
		return err
	}
	if spec.Bounded != nil {
		for _, arg := range spec.Bounded.RuntimeArgs {
			// The same refusal, in the same words, as a schema 1 runtime argument.
			if arg.MaxSize > lsigresource.MaxLogicSigArgBytes {
				return fmt.Errorf("runtime_arg %s is %d bytes: a LogicSig argument is at most %d", arg.Name, arg.MaxSize, lsigresource.MaxLogicSigArgBytes)
			}
		}
	}
	provider, err := newProviderFromValidSpec(spec)
	if err != nil {
		return err
	}
	metadata, err := provider.validateTemplateContract()
	if err != nil {
		return err
	}
	return provider.checkArgumentLimits(metadata)
}

// validateTemplateContract checks a bounded template against its template-level
// contract: the profile, the framework's injected parameters, and the argument
// layout's structure. Instance fields, such as a cosigner key, wait for key
// generation. It returns the template-level metadata it checked, nil for a
// template that is not bounded.
func (c *ComposedDSA) validateTemplateContract() (*hostmeta.Metadata, error) {
	if c.host == nil {
		return nil, nil
	}
	metadata, err := c.hostMetadataBase()
	if err != nil {
		return nil, fmt.Errorf("invalid bounded template contract: %w", err)
	}
	if metadata == nil {
		return nil, nil
	}
	if err := metadata.ValidateProfile(); err != nil {
		return nil, fmt.Errorf("invalid bounded template contract: %w", err)
	}
	return metadata, nil
}

// checkArgumentLimits refuses a program whose LogicSig the network would refuse
// on any transaction: too many arguments, or one too large. A bounded program's
// whole layout counts (signatures, proofs, runtime arguments and the cosigner's
// signature). Any other composed program has the base's signature arguments and
// the template's runtime arguments. metadata is what validateTemplateContract
// returned.
func (c *ComposedDSA) checkArgumentLimits(metadata *hostmeta.Metadata) error {
	if metadata != nil {
		return metadata.ValidateNetworkLimits()
	}
	// A base that doesn't describe its signature arguments still carries at
	// least one.
	signatureArgs := 1
	if _, described := c.SignatureArgLayout(); described {
		layout, err := c.validatedSignatureArgLayout()
		if err != nil {
			return err
		}
		for i, size := range layout.MaxSizes {
			if size > lsigresource.MaxLogicSigArgBytes {
				return fmt.Errorf("base signature argument %d is %d bytes: a LogicSig argument is at most %d", i, size, lsigresource.MaxLogicSigArgBytes)
			}
		}
		signatureArgs = layout.Count
	}
	if total := signatureArgs + len(c.runtimeArgs); total > lsigresource.MaxLogicSigArgs {
		return fmt.Errorf("%d arguments (%d signature, %d runtime): a LogicSig carries at most %d",
			total, signatureArgs, len(c.runtimeArgs), lsigresource.MaxLogicSigArgs)
	}
	return nil
}

func validateBoundedArguments(spec *generictemplate.BoundedAuthorizationSpec, parameters []generictemplate.ParameterSpec) error {
	if spec == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(spec.RuntimeArgs)+len(spec.DerivedArgs))
	parameterTypes := make(map[string]string, len(parameters))
	for _, parameter := range parameters {
		parameterTypes[parameter.Name] = parameter.Type
	}
	for _, arg := range spec.RuntimeArgs {
		if isCosignerReservedName(arg.Name) {
			return fmt.Errorf("bounded.runtime_args argument name %q uses reserved cosigner namespace", arg.Name)
		}
		if arg.Name == "" || (arg.Type != "bytes" && arg.Type != "string" && arg.Type != "uint64") {
			return fmt.Errorf("bounded.runtime_args contains invalid argument %q", arg.Name)
		}
		if arg.MaxSize <= 0 || arg.ByteLength < 0 || arg.ByteLength > arg.MaxSize {
			return fmt.Errorf("bounded.runtime_args argument %q has invalid size bounds", arg.Name)
		}
		if _, duplicate := seen[arg.Name]; duplicate {
			return fmt.Errorf("bounded argument name %q is duplicated", arg.Name)
		}
		seen[arg.Name] = struct{}{}
		// A rekey never reaches Layer 3, so a runtime argument is spend-only.
		if len(arg.RequiredOn) != 1 || arg.RequiredOn[0] != hostmeta.PathSpend {
			return fmt.Errorf("bounded.runtime_args argument %q must have required_on [%s]: a rekey never reaches Layer 3", arg.Name, hostmeta.PathSpend)
		}
	}
	for _, arg := range spec.DerivedArgs {
		if isCosignerReservedName(arg.Name) {
			return fmt.Errorf("bounded.derived_args argument name %q uses reserved cosigner namespace", arg.Name)
		}
		if arg.Name == "" || arg.Kind != hostmeta.DerivedArgMerkleProof || arg.Parameter == "" || arg.MaxSize != hostmeta.MerkleProofSize {
			return fmt.Errorf("bounded.derived_args contains invalid argument %q", arg.Name)
		}
		if _, duplicate := seen[arg.Name]; duplicate {
			return fmt.Errorf("bounded argument name %q is duplicated", arg.Name)
		}
		if parameterTypes[arg.Parameter] != "address[]" {
			return fmt.Errorf("bounded.derived_args argument %q requires address[] parameter %q", arg.Name, arg.Parameter)
		}
		seen[arg.Name] = struct{}{}
	}
	return nil
}

func boundedRuntimeArgsFromTemplate(spec *generictemplate.BoundedAuthorizationSpec) []lsigprovider.RuntimeArgDef {
	if spec == nil {
		return nil
	}
	defs := make([]lsigprovider.RuntimeArgDef, len(spec.RuntimeArgs))
	for i, arg := range spec.RuntimeArgs {
		defs[i] = lsigprovider.RuntimeArgDef{
			Name: arg.Name, Label: arg.Label, Description: arg.Description, Type: arg.Type,
			Required: true, ByteLength: arg.ByteLength, MaxSize: arg.MaxSize,
		}
	}
	return defs
}

func boundedDerivedArgsFromTemplate(spec *generictemplate.BoundedAuthorizationSpec) []hostmeta.DerivedArg {
	if spec == nil {
		return nil
	}
	args := make([]hostmeta.DerivedArg, len(spec.DerivedArgs))
	for i, arg := range spec.DerivedArgs {
		args[i] = hostmeta.DerivedArg{Name: arg.Name, Kind: arg.Kind, Parameter: arg.Parameter, MaxSize: arg.MaxSize}
	}
	return args
}

func boundedProfileFromTemplate(spec *generictemplate.BoundedAuthorizationSpec) (*HostProfile, error) {
	if spec == nil {
		return nil, nil
	}
	// The plain host is the plain providers' alone: a template is a bounded host.
	if spec.Contract == hostmeta.PlainContract {
		return nil, fmt.Errorf("bounded.contract %s is the plain host's, which templates don't declare", hostmeta.PlainContract)
	}
	if spec.MaxFee == nil && spec.Contract != hostmeta.Bounded3Contract {
		return nil, fmt.Errorf("bounded.max_fee is required")
	}
	bounds := &ProfileBounds{MaxFee: hostmeta.CloneMaxFee(spec.MaxFee), KeyregMaxFee: hostmeta.CloneMaxFee(spec.KeyregMaxFee)}
	profile := &HostProfile{Contract: spec.Contract, Bounds: bounds}
	if spec.Cosigner != nil {
		// A template's cosigner is the default type; only a plain host's
		// bounds choose another, through the spec's unexported field.
		componentKeyType := spec.Cosigner.ComponentKeyType
		if componentKeyType == "" {
			componentKeyType = hostmeta.DefaultCosignerComponentKeyType
		}
		_, signatureMaxSize, ok := hostmeta.CosignerSizes(componentKeyType)
		if !ok {
			return nil, fmt.Errorf("unsupported cosigner component key type %q", componentKeyType)
		}
		profile.Cosigner = &hostmeta.CosignerAuthorization{
			Contract:         spec.Cosigner.Contract,
			ComponentKeyType: componentKeyType,
			SignatureMaxSize: signatureMaxSize,
			RequiredOn:       append([]string(nil), spec.Cosigner.RequiredOn...),
		}
	}
	for _, effect := range spec.SpendEffects {
		switch effect {
		case string(txeffects.SpendEffectPay):
			bounds.SpendEffects = append(bounds.SpendEffects, txeffects.SpendEffectPay)
		case string(txeffects.SpendEffectAxfer):
			bounds.SpendEffects = append(bounds.SpendEffects, txeffects.SpendEffectAxfer)
		case string(txeffects.SpendEffectAssetOptIn):
			bounds.SpendEffects = append(bounds.SpendEffects, txeffects.SpendEffectAssetOptIn)
		case string(txeffects.SpendEffectKeyreg):
			bounds.SpendEffects = append(bounds.SpendEffects, txeffects.SpendEffectKeyreg)
		default:
			return nil, fmt.Errorf("bounded.spend_effects contains unsupported effect %q", effect)
		}
	}
	switch spec.Rekey {
	case "":
		return nil, fmt.Errorf("bounded.rekey is required: %s, %s, %s or %s", hostmeta.RekeyRefused, hostmeta.RekeySpendingKey, hostmeta.RekeyOnlyThese, hostmeta.RekeyPlusCosigned)
	case hostmeta.RekeyOnlyThese:
		// Only these addresses: no rekey except to an address on the list, which
		// the framework adds as the rekey_to parameter.
		profile.Rekey = hostmeta.RekeyRefused
		profile.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth}
	case hostmeta.RekeyPlusCosigned:
		// These addresses with the spending key alone, others with the cosigner
		// too; the profile check refuses it without a cosigner.
		profile.Rekey = hostmeta.RekeySpendingKey
		profile.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth}
	default:
		profile.Rekey = hostmeta.RekeySetting(spec.Rekey)
	}
	canonical, err := canonicalBoundedProfile(profile)
	if err != nil {
		return nil, fmt.Errorf("invalid bounded profile: %w", err)
	}
	return canonical, nil
}

func mustTemplateSaltStyle(derivationVersion *int) lsigsalt.Style {
	if derivationVersion == nil {
		return lsigsalt.StyleNone
	}
	style, err := generictemplate.SaltStyleForDerivationVersion(*derivationVersion)
	if err != nil {
		panic("composeddsa: validated template derivation version rejected: " + err.Error())
	}
	return style
}

// SemanticFingerprint returns a stable semantic fingerprint for the
// compatibility-bearing portions of a composed YAML template.
func SemanticFingerprint(data []byte) (string, error) {
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		return "", fmt.Errorf("failed to parse template: %w", err)
	}
	provider, err := NewProviderFromTemplateSpec(spec)
	if err != nil {
		return "", fmt.Errorf("invalid template: %w", err)
	}
	return provider.CompatibilityFingerprint(), nil
}

// PrepareKeystoreTemplateRegistration parses and validates one decrypted
// composed template. The caller remains responsible for state-record policy and
// registry conflict handling before invoking Register.
func PrepareKeystoreTemplateRegistration(keyType string, data []byte) (templatepolicy.PreparedTemplateRegistration, error) {
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		return templatepolicy.PreparedTemplateRegistration{}, err
	}
	provider, err := NewProviderFromTemplateSpec(spec)
	if err != nil {
		return templatepolicy.PreparedTemplateRegistration{}, err
	}
	if provider.KeyType() != keyType {
		return templatepolicy.PreparedTemplateRegistration{}, fmt.Errorf("template key type %q does not match state key type %q", provider.KeyType(), keyType)
	}
	registered := &templateProvider{provider}
	if _, err := lsigprovider.CheckContract(registered); err != nil {
		return templatepolicy.PreparedTemplateRegistration{}, err
	}
	return templatepolicy.PreparedTemplateRegistration{
		Fingerprint: provider.CompatibilityFingerprint(),
		Provider:    registered,
	}, nil
}

// templateProvider is the provider an installed composed template registers:
// its composer, which also declares the template's valid_rekey_target. Only a
// template-built provider declares it (lsigprovider.RekeyTargetDeclarer); a
// compiled key type, a plain host and its programs included, declares it in
// its catalog entry alone.
type templateProvider struct {
	*ComposedDSA
}

var _ lsigprovider.RekeyTargetDeclarer = (*templateProvider)(nil)

// RekeyTargetDeclaration is the template's valid_rekey_target and whether it
// declares one.
func (p *templateProvider) RekeyTargetDeclaration() (valid, declared bool) {
	if p.rekeyTargetDeclaration == nil {
		return false, false
	}
	return *p.rekeyTargetDeclaration, true
}
