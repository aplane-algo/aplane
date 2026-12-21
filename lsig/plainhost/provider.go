// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package plainhost makes a plain LogicSig key type a host for the account
// overlays and the bounds. With a rekey setting, and optionally a cosigner and a
// rekey-to list, the key type renders the plain1 contract over its own base: the
// spending key and the overlays, with no fee ceiling and no transaction-type
// list. With bounds as well (transfer kinds, and a recipient list or limits
// only), it renders a bounded shape over the same base: bounded3 when the
// transfer kinds include key registration, bounded2 otherwise. With no
// parameters it is the plain program it always was: the composition base every
// composed account names, an account of its own, and the program of restored
// plain keys.
//
// Every arrangement and shape is offered; which one suits an account is the
// user's choice. It depends on no signature family, so each family wraps its own
// plain provider.
package plainhost

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	txsigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
)

// RekeyAuthorities is every rekey setting a plain host takes, in order.
var RekeyAuthorities = []string{boundary.RekeyRefused, boundary.RekeySpendingKey, boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned}

// CosignerKeyTypes is every cosigner key type a plain host account can take,
// the default first.
var CosignerKeyTypes = []string{hostmeta.DefaultCosignerComponentKeyType, witness.Ed25519V1}

// Arrangement is one overlay arrangement: a rekey setting, with or without a
// cosigner, named by its key type (empty for none), and an optional cosigner
// scope (empty for the default "all", or boundary.CosignerScopeRekeyOnly for
// rekey-only cosigning). Plus cosigned always has a cosigner: without it the
// spending key alone rekeys anywhere, which is spending_key.
type Arrangement struct {
	Rekey         string
	Cosigner      string
	CosignerScope string
}

// isRekeyOnly reports whether the arrangement guards only spending-key rekeys.
func (a Arrangement) isRekeyOnly() bool {
	return a.CosignerScope == boundary.CosignerScopeRekeyOnly
}

// HasRekeyList reports whether the arrangement takes a rekey-to list.
func (a Arrangement) HasRekeyList() bool {
	return a.Rekey == boundary.RekeyOnlyThese || a.Rekey == boundary.RekeyPlusCosigned
}

// Arrangements is the plain host's grammar, in order: each rekey setting
// without and then with a default cosigner, then each rekey setting with each
// other cosigner type, and finally the rekey-only cosigner arrangements
// (spending_key and plus_cosigned for each cosigner key type). Existing
// arrangements keep their exact order, descriptors, and fingerprints.
func Arrangements() []Arrangement {
	var arrangements []Arrangement
	for _, rekey := range RekeyAuthorities {
		if rekey != boundary.RekeyPlusCosigned {
			arrangements = append(arrangements, Arrangement{Rekey: rekey})
		}
		arrangements = append(arrangements, Arrangement{Rekey: rekey, Cosigner: hostmeta.DefaultCosignerComponentKeyType})
	}
	for _, cosigner := range CosignerKeyTypes[1:] {
		for _, rekey := range RekeyAuthorities {
			arrangements = append(arrangements, Arrangement{Rekey: rekey, Cosigner: cosigner})
		}
	}
	for _, cosigner := range CosignerKeyTypes {
		for _, rekey := range []string{boundary.RekeySpendingKey, boundary.RekeyPlusCosigned} {
			arrangements = append(arrangements, Arrangement{
				Rekey: rekey, Cosigner: cosigner, CosignerScope: boundary.CosignerScopeRekeyOnly,
			})
		}
	}
	return arrangements
}

// storedCosigner is a stored account's cosigner key type, empty for none.
func storedCosigner(metadata *hostmeta.Metadata) string {
	if metadata.Cosigner == nil {
		return ""
	}
	return metadata.Cosigner.ComponentKeyType
}

// storedCosignerScope is a stored account's non-default cosigner scope, empty
// for the default (all) scope or an uncosigned account.
func storedCosignerScope(metadata *hostmeta.Metadata) string {
	if metadata.Cosigner != nil && !metadata.Cosigner.RequiresPath(hostmeta.PathSpend) {
		return boundary.CosignerScopeRekeyOnly
	}
	return ""
}

// cosignerAuthorization is the cosigner contract for a cosigner of
// componentKeyType on a rekey setting and scope.
func cosignerAuthorization(componentKeyType string, setting hostmeta.RekeySetting, rekeyOnly bool) (*hostmeta.CosignerAuthorization, error) {
	_, signatureMaxSize, ok := hostmeta.CosignerSizes(componentKeyType)
	if !ok {
		return nil, fmt.Errorf("unsupported cosigner key type %q", componentKeyType)
	}
	requiredOn, err := hostmeta.CosignerRequiredOnForScope(setting, rekeyOnly)
	if err != nil {
		return nil, err
	}
	return &hostmeta.CosignerAuthorization{
		Contract:         hostmeta.CosignerContractV2,
		ComponentKeyType: componentKeyType,
		SignatureMaxSize: signatureMaxSize,
		RequiredOn:       requiredOn,
	}, nil
}

// Plain is the plain provider a host wraps. Its methods answer for the plain
// program; Provider overrides the ones that depend on the parameters.
type Plain interface {
	logicsigdsa.LogicSigDSA
	logicsigdsa.TEALGenerator
	logicsigdsa.SaltedDeriver
	lsigprovider.SigningProvider
	lsigprovider.AlgodConfigurable
	lsigprovider.OpcodeProfileProvider
}

// Base is what a plain host adds to its plain program. Every overlay and bounded
// program composes over the plain program's own signature operations and salt
// style, so an account and a plain key on the same spending key differ only by
// overlays and bounds.
type Base struct {
	// OpcodeCeiling is every overlay and bounded program's reviewed ceiling on
	// every path: the base's signature check and the overlays' checks, the
	// cosigner's and, on a listed rekey, the list proof. It is part of each
	// program's fingerprint.
	OpcodeCeiling uint64
	// DefaultMaxFee is a bounded2 program's fee ceiling when the request names
	// none: a few times what the base's own transactions cost, so a spend
	// that pays for its group and the signer's charge stays under it. A
	// bounded3 program has no default ceiling.
	DefaultMaxFee uint64
	// FollowerOpcodeCeiling is set for a base that signs once per group per
	// account (internal/groupauth): every overlay and bounded program's
	// ceiling on a follower, which runs its own checks but no signature
	// check. Zero for a base that signs each transaction ID. Like
	// OpcodeCeiling, it is part of each program's fingerprint.
	FollowerOpcodeCeiling uint64
}

// program is one selectable composer, a plain1 arrangement or a bounded shape,
// with its provenance.
type program struct {
	descriptor  string
	composer    *composeddsa.ComposedDSA
	fingerprint string
}

// Provider is a plain key type with the overlay arrangements and the bounded
// shapes. It holds no per-account state: each request selects one of the shared
// composers.
type Provider struct {
	Plain
	// plain is Plain as its composer, for the operations and salt style every
	// program composes over.
	plain         *composeddsa.ComposedDSA
	base          Base
	params        []lsigprovider.ParameterDef
	byArrangement map[Arrangement]*program
	arrangements  []*program

	// The bounded shapes, and the grammar fingerprint that covers them, are
	// built once, on first use: there are hundreds, and a process that never
	// selects or reviews one, such as a client, shouldn't pay for them at start.
	shapesOnce sync.Once
	shapesErr  error
	byShape    map[string]*program
	ordered    []*program
	grammar    string

	algodMu sync.Mutex
	algod   *algod.Client

	// custom holds shapes compiled with fee ceilings other than their
	// standard ones, built when a request or a stored account first names them.
	customMu sync.Mutex
	custom   map[customShape]*program
}

// customShape names a shape compiled with its own fee ceilings, each in
// canonical decimal, or empty for none.
type customShape struct {
	descriptor           string
	maxFee, keyregMaxFee string
}

// feeKey is a ceiling as customShape holds it.
func feeKey(fee *uint64) string {
	if fee == nil {
		return ""
	}
	return strconv.FormatUint(*fee, 10)
}

// customShapesMax bounds the cache of custom-ceiling programs. They are rebuilt
// on demand, so dropping one loses nothing.
const customShapesMax = 1024

// Wrap builds a plain key type's arrangements, and the shapes on first use. A
// program that can't be built fails its first use; the tests build every shape
// of every production base, so none ships. Generation admission still decides
// per base at GenerateTEAL.
func Wrap(plain *composeddsa.ComposedDSA, base Base) (*Provider, error) {
	if plain == nil {
		return nil, fmt.Errorf("plain host needs a plain program")
	}
	if base.OpcodeCeiling == 0 || base.OpcodeCeiling > lsigresource.MaximumDeclaredOpcodeCost {
		return nil, fmt.Errorf("plain host %s: opcode ceiling %d is not in 1..%d", plain.KeyType(), base.OpcodeCeiling, lsigresource.MaximumDeclaredOpcodeCost)
	}
	if base.FollowerOpcodeCeiling > lsigresource.MaximumDeclaredOpcodeCost {
		return nil, fmt.Errorf("plain host %s: follower opcode ceiling %d exceeds %d", plain.KeyType(), base.FollowerOpcodeCeiling, lsigresource.MaximumDeclaredOpcodeCost)
	}
	if base.DefaultMaxFee == 0 || base.DefaultMaxFee > hostmeta.MaxFeeLimit {
		return nil, fmt.Errorf("plain host %s: default fee ceiling %d is not in 1..%d", plain.KeyType(), base.DefaultMaxFee, hostmeta.MaxFeeLimit)
	}
	provider := &Provider{
		Plain:         plain,
		plain:         plain,
		base:          base,
		params:        creationParameters(base.DefaultMaxFee),
		byArrangement: make(map[Arrangement]*program),
	}
	for _, selected := range Arrangements() {
		composer, err := newComposer(plain, base, selected)
		if err != nil {
			return nil, fmt.Errorf("plain host %s, %s: %w", plain.KeyType(), descriptor(selected), err)
		}
		built := &program{descriptor: descriptor(selected), composer: composer, fingerprint: arrangementFingerprint(selected, composer)}
		provider.byArrangement[selected] = built
		provider.arrangements = append(provider.arrangements, built)
	}
	return provider, nil
}

// loadShapes builds every bounded shape and the grammar fingerprint, once.
func (p *Provider) loadShapes() error {
	p.shapesOnce.Do(func() {
		byShape := make(map[string]*program)
		ordered := append([]*program(nil), p.arrangements...)
		for _, shape := range Shapes() {
			composer, err := newShapeComposer(p.plain, p.base, shape, standardFees(shape, p.base.DefaultMaxFee))
			if err != nil {
				p.shapesErr = fmt.Errorf("plain host %s, shape %s: %w", p.KeyType(), shape.Descriptor(), err)
				return
			}
			built := &program{descriptor: shape.Descriptor(), composer: composer, fingerprint: shapeFingerprint(shape, composer)}
			byShape[shape.Descriptor()] = built
			ordered = append(ordered, built)
		}
		p.algodMu.Lock()
		defer p.algodMu.Unlock()
		if p.algod != nil {
			for _, built := range byShape {
				built.composer.SetAlgodClient(p.algod)
			}
		}
		p.byShape, p.ordered = byShape, ordered
		p.grammar = grammarFingerprint(p.KeyType(), ordered)
	})
	return p.shapesErr
}

// AuthorizesGroups reports whether the base signs once per group per account.
func (p *Provider) AuthorizesGroups() bool {
	return p.base.FollowerOpcodeCeiling != 0
}

// MustWrap is Wrap for registration, where a plain host that can't be built is a
// programming error.
func MustWrap(plain *composeddsa.ComposedDSA, base Base) *Provider {
	provider, err := Wrap(plain, base)
	if err != nil {
		panic(err)
	}
	return provider
}

func newComposer(plain *composeddsa.ComposedDSA, base Base, selected Arrangement) (*composeddsa.ComposedDSA, error) {
	rekey := selected.Rekey
	setting := arrangementSetting(rekey)
	profile := &composeddsa.HostProfile{
		Contract: hostmeta.PlainContract,
		Rekey:    setting,
	}
	if selected.Cosigner != "" {
		cosigner, err := cosignerAuthorization(selected.Cosigner, setting, selected.isRekeyOnly())
		if err != nil {
			return nil, err
		}
		profile.Cosigner = cosigner
	}
	if selected.HasRekeyList() {
		profile.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth}
	}
	composer := composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       plain.KeyType(),
		BaseKeyType:   plain.KeyType(),
		FamilyName:    plain.RoutingFamily(),
		Version:       plain.Version(),
		DisplayName:   plain.DisplayName(),
		Description:   plain.Description(),
		Ops:           plain.Ops(),
		SaltStyle:     plain.SaltStyle(),
		OpcodeProfile: base.opcodeProfile(),
		Host:          profile,
		Layer3:        &composeddsa.Layer3Policy{Policy: hostmeta.Layer3PolicyNone},
	})
	metadata := composer.HostMetadata()
	if metadata == nil || storedCosigner(metadata) != selected.Cosigner || storedCosignerScope(metadata) != selected.CosignerScope {
		return nil, fmt.Errorf("the overlay program has no valid contract")
	}
	return composer, nil
}

// creationParameters is the vocabulary: the bounds, then the overlays. Every
// parameter is optional here, since no parameters select the plain program; a
// request with overlays or bounds must give a rekey authority, and one with
// bounds the transfer kinds, which resolve checks.
func creationParameters(defaultMaxFee uint64) []lsigprovider.ParameterDef {
	cosigner := composeddsa.CosignerParameterDef(hostmeta.DefaultCosignerComponentKeyType)
	cosigner.Required = false
	cosigner.Description = "The cosigner's public key, which the signer fills from a cosigner reference: a Falcon-1024 key, or an Ed25519 one with " + hostmeta.CosignerKeyTypeParameter + "."
	return []lsigprovider.ParameterDef{
		{
			Name:        boundary.ParameterSpendEffects,
			Label:       "Transfer Kinds",
			Description: "Bounds: comma-separated transfer kinds the account may make: pay, axfer, asset_opt_in, keyreg (key registration). Any bounds parameter makes the account a bounded one. Without keyreg it has a fee limit per transaction; with keyreg it has the fee limits it is given, if any.",
			Type:        "string",
			Example:     "pay,axfer,asset_opt_in",
		},
		{
			Name:        boundary.ParameterRecipients,
			Label:       "Allowed Recipients",
			Description: "Bounds: addresses that may receive payments or asset transfers. Absent with recipient scope any.",
			Type:        "address[]",
			MaxItems:    RecipientsMax,
		},
		{
			Name:        boundary.ParameterRecipientScope,
			Label:       "Recipient Scope",
			Description: "Bounds: listed (default) limits transfers to the recipient list; any keeps only the fee limit and transfer kinds.",
			Type:        "string",
			Options:     []string{boundary.RecipientScopeListed, boundary.RecipientScopeAny},
		},
		{
			Name:        boundary.ParameterListEncoding,
			Label:       "List Encoding",
			Description: "Bounds: how the program holds the recipient list. Auto chooses inline through 10 recipients and Merkle above that.",
			Type:        "string",
			Options:     []string{boundary.EncodingAuto, boundary.EncodingInline, boundary.EncodingMerkle},
		},
		{
			Name:        boundary.ParameterMaxFee,
			Label:       "Fee Limit",
			Description: "Bounds: the most the account may pay in fees on one transaction, in microAlgos; with keyreg, on one transaction but a key registration. Absent means " + formatMicroAlgos(defaultMaxFee) + ", or with keyreg no limit. Below what one of its transactions costs alone, it needs a group that shares the cost or another account to pay.",
			Type:        "uint64",
			Example:     strconv.FormatUint(defaultMaxFee, 10),
		},
		{
			Name:        boundary.ParameterKeyregMaxFee,
			Label:       "Key Registration Fee Limit",
			Description: "Bounds, with keyreg: the most the account may pay in fees on one key registration, in microAlgos. Absent means no limit. An incentive-eligible registration pays at least 2,000,000.",
			Type:        "uint64",
			Example:     "2010000",
		},
		{
			Name:        boundary.ParameterCosigner,
			Label:       "Cosigner",
			Description: "A cosigner reference name or Witness Key ID, which the signer resolves to its public key. Leave empty for no cosigner.",
			Type:        "string",
		},
		{
			Name:        hostmeta.CosignerKeyTypeParameter,
			Label:       "Cosigner Key Type",
			Description: "The cosigner's key type, which the signer fills from a cosigner reference. Absent means " + hostmeta.DefaultCosignerComponentKeyType + ".",
			Type:        "string",
			Options:     slices.Clone(CosignerKeyTypes),
		},
		{
			Name:        boundary.ParameterCosignerScope,
			Label:       "Cosigner Scope",
			Description: "Which paths the cosigner guards: all (default: spends, and spending-key rekeys when enabled) or rekey_only (only spending-key rekeys; spends use the spending key alone).",
			Type:        "string",
			Options:     []string{boundary.CosignerScopeAll, boundary.CosignerScopeRekeyOnly},
		},
		{
			Name:        boundary.ParameterRekeyAuthority,
			Label:       "Rekey Authority",
			Description: "How the account can be rekeyed: never (refused); by the spending key, with the cosigner too on a cosigned account (spending_key); by the spending key alone, only to an address on its rekey-to list (only_these); or by the spending key alone to a listed address and with the cosigner to any other (plus_cosigned).",
			Type:        "string",
			Options:     slices.Clone(RekeyAuthorities),
		},
		{
			Name:        boundary.ParameterRekeyTo,
			Label:       "Rekey-To Addresses",
			Description: "With only_these or plus_cosigned: the 1 to 16 addresses the spending key alone may rekey the account to. Each can take the account over.",
			Type:        "address[]",
			MaxItems:    rekeylist.MaxEntries,
		},
		cosigner,
	}
}

// formatMicroAlgos writes an amount with thousands separators, as the
// parameter descriptions do.
func formatMicroAlgos(amount uint64) string {
	digits := strconv.FormatUint(amount, 10)
	var b strings.Builder
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(digit)
	}
	return b.String()
}

// DefaultMaxFee is the fee ceiling a bounded2 account over this base takes
// when its request names none. A bounded3 account takes none.
func (p *Provider) DefaultMaxFee() uint64 { return p.base.DefaultMaxFee }

// present refuses a parameter given with an empty value. A request that names a
// parameter but gives no value is ambiguous, and reading it as absent can create a
// weaker account than asked for: an empty transfer list would drop the bounds,
// an empty cosigner the cosigner. Leave a
// parameter out to leave it unset; apadmin's form sends only what was chosen.
func present(params map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(params))
	for name, value := range params {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("%s is empty; leave it out to leave it unset", name)
		}
		out[name] = value
	}
	return out, nil
}

// hasContract reports whether a request asks for a program other than the plain
// one, a plain1 or bounded contract: any overlay or bounds parameter with a
// value does.
func hasContract(params map[string]string) bool {
	for _, name := range []string{boundary.ParameterCosigner, boundary.ParameterCosignerScope, boundary.ParameterRekeyAuthority, boundary.ParameterRekeyTo,
		hostmeta.CosignerPublicKeyParameter, hostmeta.CosignerKeyTypeParameter, hostmeta.RekeyListRootParameter} {
		if _, ok := params[name]; ok {
			return true
		}
	}
	return hasBounds(params)
}

// checkPlainProgram refuses any parameter on a request for the plain program, so
// a misspelled parameter is an error rather than a weaker account.
func checkPlainProgram(params map[string]string) error {
	for name := range params {
		return fmt.Errorf("unknown parameter %q", name)
	}
	return nil
}

// plainRequest returns a request's parameters as present gives them, and
// whether it is for the plain program. Every entry point applies the same rule
// as validation: a request naming only parameters no program reads is refused,
// so a caller that derives without validating first can't get a weaker account
// than it asked for.
func plainRequest(params map[string]string) (map[string]string, bool, error) {
	request, err := present(params)
	if err != nil {
		return nil, false, err
	}
	if hasContract(request) {
		return request, false, nil
	}
	return request, true, checkPlainProgram(request)
}

// resolve selects the program and the canonical values for a request, given
// without its empty parameters: a bounded shape when it has bounds, otherwise a
// plain1 arrangement.
func (p *Provider) resolve(params map[string]string) (*program, map[string]string, error) {
	selected, values, err := p.selectProgram(params)
	if err != nil {
		return nil, nil, err
	}
	return selected, values, nil
}

// admit resolves a request for a new account, refusing a program the host
// builds but may not yet generate, such as a cosigned bounded3 account, before
// the request is reviewed. GenerateTEAL checks the same again.
func (p *Provider) admit(params map[string]string) (*program, map[string]string, error) {
	selected, values, err := p.resolve(params)
	if err != nil {
		return nil, nil, err
	}
	if err := selected.composer.CheckGenerationSupport(); err != nil {
		return nil, nil, err
	}
	return selected, values, nil
}

// selectProgram picks the shape or arrangement a request names.
func (p *Provider) selectProgram(params map[string]string) (*program, map[string]string, error) {
	if hasBounds(params) {
		selected, err := selectShape(params, p.params, p.base.DefaultMaxFee)
		if err != nil {
			return nil, nil, err
		}
		shape, err := p.shapeProgram(selected.shape, selected.fees)
		if err != nil {
			return nil, nil, err
		}
		return shape, selected.values, nil
	}
	if err := checkKnown(params, p.params); err != nil {
		return nil, nil, err
	}
	normalized, err := lsigprovider.NormalizeCreationParams(params, p.params)
	if err != nil {
		return nil, nil, err
	}
	overlays, err := resolveOverlays(params, normalized)
	if err != nil {
		return nil, nil, err
	}
	selected, ok := p.byArrangement[overlays.arrangement]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported plain host arrangement %s", descriptor(overlays.arrangement))
	}
	values := map[string]string{}
	overlays.addTo(values)
	return selected, values, nil
}

// shapeProgram returns a shape's program at its fee ceilings. The grammar's own
// programs carry the standard ones (standardFees); any others are the same
// shape compiled with those values, with its own fingerprint.
func (p *Provider) shapeProgram(shape Shape, ceilings fees) (*program, error) {
	if err := p.loadShapes(); err != nil {
		return nil, err
	}
	standard, ok := p.byShape[shape.Descriptor()]
	if !ok {
		return nil, fmt.Errorf("unsupported bounded shape %s", shape.Descriptor())
	}
	if want := standardFees(shape, p.base.DefaultMaxFee); hostmeta.EqualMaxFee(ceilings.maxFee, want.maxFee) &&
		hostmeta.EqualMaxFee(ceilings.keyregMaxFee, want.keyregMaxFee) {
		return standard, nil
	}
	key := customShape{shape.Descriptor(), feeKey(ceilings.maxFee), feeKey(ceilings.keyregMaxFee)}
	p.customMu.Lock()
	built, ok := p.custom[key]
	p.customMu.Unlock()
	if ok {
		return built, nil
	}
	// Built outside the lock, so one request's build never holds up another's.
	// Two requests may build the same program; the first stored is kept.
	composer, err := newShapeComposer(p.plain, p.base, shape, ceilings)
	if err != nil {
		return nil, fmt.Errorf("plain host %s, shape %s, %s %q, %s %q: %w", p.KeyType(), shape.Descriptor(),
			boundary.ParameterMaxFee, key.maxFee, boundary.ParameterKeyregMaxFee, key.keyregMaxFee, err)
	}
	built = &program{descriptor: shape.Descriptor(), composer: composer, fingerprint: shapeFingerprint(shape, composer)}
	// Both locks, in SetAlgodClient's order, so a client set meanwhile reaches
	// either this program here or the stored one there.
	p.algodMu.Lock()
	defer p.algodMu.Unlock()
	p.customMu.Lock()
	defer p.customMu.Unlock()
	if kept, ok := p.custom[key]; ok {
		return kept, nil
	}
	if p.algod != nil {
		composer.SetAlgodClient(p.algod)
	}
	if p.custom == nil {
		p.custom = make(map[customShape]*program)
	}
	// Full: drop one entry, any one, so a store with more ceilings than the
	// cache holds rebuilds a few programs per pass, not all of them.
	if len(p.custom) >= customShapesMax {
		for stale := range p.custom {
			delete(p.custom, stale)
			break
		}
	}
	p.custom[key] = built
	return built, nil
}

// composerValues keeps only the parameters a program's composer declares: the
// selectors (rekey authority, transfer kinds, list encoding, scope) choose the
// composer and aren't its parameters.
func composerValues(selected *program, values map[string]string) map[string]string {
	declared := make(map[string]string)
	for _, def := range selected.composer.CreationParams() {
		if value, ok := values[def.Name]; ok {
			declared[def.Name] = value
		}
	}
	return declared
}

// resolveGenerated resolves a request, as plainRequest returns it, and returns
// the composer's values, with the rekey-to list's root added when generation
// made one. The root is not a creation parameter, so the program is resolved
// without it.
func (p *Provider) resolveGenerated(params map[string]string) (*program, map[string]string, error) {
	request, generated := composeddsa.SplitGeneratedParams(params)
	selected, values, err := p.resolve(request)
	if err != nil {
		return nil, nil, err
	}
	composer := composerValues(selected, values)
	maps.Copy(composer, generated)
	return selected, composer, nil
}

// BaseKeyType is the plain key type itself: every program verifies the same
// spending key the plain program does.
func (p *Provider) BaseKeyType() string { return p.KeyType() }

// BoundarySchema names the boundary file grammar this type's requests take.
func (p *Provider) BoundarySchema() string { return boundary.SchemaV1 }

// RecipientsParameter names the parameter holding a bounded shape's recipient
// list.
func (p *Provider) RecipientsParameter() string { return boundary.ParameterRecipients }

// CreationParams returns the vocabulary.
func (p *Provider) CreationParams() []lsigprovider.ParameterDef { return p.params }

// ValidateCreationParams checks a request; no parameters is the plain program,
// which the plain provider validates.
func (p *Provider) ValidateCreationParams(params map[string]string) error {
	request, plain, err := plainRequest(params)
	if err != nil {
		return err
	}
	if plain {
		return p.Plain.ValidateCreationParams(request)
	}
	selected, values, err := p.admit(request)
	if err != nil {
		return err
	}
	return selected.composer.ValidateCreationParams(composerValues(selected, values))
}

// CosignerComponentKeyTypes names the cosigner key types a request may take, so
// a cosigner reference is resolved before an instance is selected: the
// reference picks one of them, and its type then selects the program. A
// cosigner is optional, so a request naming none returns false.
func (p *Provider) CosignerComponentKeyTypes(params map[string]string) ([]string, bool) {
	_, hasName := params[boundary.ParameterCosigner]
	_, hasKey := params[hostmeta.CosignerPublicKeyParameter]
	if !hasName && !hasKey {
		return nil, false
	}
	return slices.Clone(CosignerKeyTypes), true
}

// ResolveInstance selects the program for resolved parameters. No parameters
// select the plain program, which has no contract.
func (p *Provider) ResolveInstance(params map[string]string) (*lsigprovider.Instance, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return nil, err
	}
	if plain {
		return &lsigprovider.Instance{Values: map[string]string{}}, nil
	}
	selected, values, err := p.admit(request)
	if err != nil {
		return nil, err
	}
	// The review fingerprint is the whole grammar's.
	if err := p.loadShapes(); err != nil {
		return nil, err
	}
	composer := selected.composer
	composerParams := composerValues(selected, values)
	if err := composer.ValidateCreationParams(composerParams); err != nil {
		return nil, err
	}
	digest, err := boundaryDigest(selected, composerParams)
	if err != nil {
		return nil, err
	}
	return &lsigprovider.Instance{
		Parameters:        composer.CreationParams(),
		Values:            values,
		Host:              composer.HostMetadata(),
		Fingerprint:       selected.fingerprint,
		ReviewFingerprint: p.grammar,
		BoundaryDigest:    digest,
	}, nil
}

// StoredFingerprint returns the current fingerprint of a stored account's
// program, read from its durable metadata alone.
func (p *Provider) StoredFingerprint(_ map[string]string, metadata *hostmeta.Metadata) (string, error) {
	if metadata == nil {
		return "", fmt.Errorf("stored account has no overlay contract")
	}
	switch metadata.Contract {
	case hostmeta.PlainContract:
		stored := Arrangement{
			Rekey:         storedRekey(metadata),
			Cosigner:      storedCosigner(metadata),
			CosignerScope: storedCosignerScope(metadata),
		}
		selected, ok := p.byArrangement[stored]
		if !ok {
			return "", fmt.Errorf("unsupported plain host arrangement %s", descriptor(stored))
		}
		return selected.fingerprint, nil
	case hostmeta.Bounded2Contract, hostmeta.Bounded3Contract:
		shape, err := shapeFromMetadata(metadata)
		if err != nil {
			return "", err
		}
		// The grammar's own check: bounded2 has its one ceiling, bounded3 its
		// optional two, and the contract follows the transfer kinds.
		bounds := metadata.Bounds
		if err := hostmeta.ValidateFeeCeilings(metadata.Contract, bounds.MaxFee, bounds.KeyregMaxFee); err != nil {
			return "", fmt.Errorf("stored account: %w", err)
		}
		if shape.Contract() != metadata.Contract {
			return "", fmt.Errorf("stored account has contract %s with transfer kinds %s", metadata.Contract, strings.Join(bounds.SpendEffects, ","))
		}
		selected, err := p.shapeProgram(shape, fees{maxFee: bounds.MaxFee, keyregMaxFee: bounds.KeyregMaxFee})
		if err != nil {
			return "", err
		}
		return selected.fingerprint, nil
	default:
		return "", fmt.Errorf("stored account has contract %q", metadata.Contract)
	}
}

// storedRekey is a stored account's rekey option: only these is refused plus the
// list, plus cosigned a spending-key rekey plus the list.
func storedRekey(metadata *hostmeta.Metadata) string {
	switch {
	case metadata.Rekey == hostmeta.RekeySpendingKey && metadata.RekeyList != nil:
		return boundary.RekeyPlusCosigned
	case metadata.Rekey == hostmeta.RekeySpendingKey:
		return boundary.RekeySpendingKey
	case metadata.RekeyList != nil:
		return boundary.RekeyOnlyThese
	default:
		return boundary.RekeyRefused
	}
}

// shapeFromMetadata reads a stored bounded account's shape.
func shapeFromMetadata(metadata *hostmeta.Metadata) (Shape, error) {
	bounds := metadata.Bounds
	if bounds == nil {
		return Shape{}, fmt.Errorf("stored account has no bounds")
	}
	spend, err := canonicalSpend(strings.Join(bounds.SpendEffects, ","))
	if err != nil {
		return Shape{}, err
	}
	if err := hostmeta.ValidateRekeySetting(metadata.Rekey); err != nil {
		return Shape{}, fmt.Errorf("stored account: %w", err)
	}
	shape := Shape{
		Arrangement: Arrangement{
			Rekey:         storedRekey(metadata),
			Cosigner:      storedCosigner(metadata),
			CosignerScope: storedCosignerScope(metadata),
		},
		Spend: spend,
	}
	switch bounds.Layer3Policy {
	case hostmeta.Layer3PolicyFixedAllowlist:
		shape.Encoding = boundary.EncodingInline
	case hostmeta.Layer3PolicyMerkleAllowlist:
		shape.Encoding = boundary.EncodingMerkle
	case hostmeta.Layer3PolicyNone:
		shape.AnyRecipient = true
	default:
		return Shape{}, fmt.Errorf("stored account has policy %q", bounds.Layer3Policy)
	}
	return shape, nil
}

// GrammarFingerprint identifies the arrangements and shapes an operator approves.
// A grammar whose shapes can't be built has no fingerprint, so a review against
// it never matches.
func (p *Provider) GrammarFingerprint() string {
	if err := p.loadShapes(); err != nil {
		return ""
	}
	return p.grammar
}

// GenerateTEAL renders the selected program.
func (p *Provider) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return "", err
	}
	if plain {
		return p.Plain.GenerateTEAL(publicKey, params)
	}
	selected, values, err := p.resolveGenerated(request)
	if err != nil {
		return "", err
	}
	return selected.composer.GenerateTEAL(publicKey, values)
}

// DeriveLsig derives the selected program and its address.
func (p *Provider) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return nil, "", err
	}
	if plain {
		return p.Plain.DeriveLsig(ctx, publicKey, params)
	}
	selected, values, err := p.resolveGenerated(request)
	if err != nil {
		return nil, "", err
	}
	return selected.composer.DeriveLsig(ctx, publicKey, values)
}

// DeriveLsigWithSalt derives the selected program with its salt metadata.
func (p *Provider) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return lsigsalt.FindResult{}, err
	}
	if plain {
		return p.Plain.DeriveLsigWithSalt(ctx, publicKey, params)
	}
	selected, values, err := p.resolveGenerated(request)
	if err != nil {
		return lsigsalt.FindResult{}, err
	}
	return selected.composer.DeriveLsigWithSalt(ctx, publicKey, values)
}

// PrepareRekeyList adds the rekey-to list's root once the spending key exists.
// Any other request is unchanged.
func (p *Provider) PrepareRekeyList(privateKey []byte, params map[string]string) (map[string]string, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return nil, err
	}
	if plain {
		return params, nil
	}
	selected, values, err := p.resolve(request)
	if err != nil {
		return nil, err
	}
	prepared, err := selected.composer.PrepareRekeyList(privateKey, composerValues(selected, values))
	if err != nil {
		return nil, err
	}
	root, ok := prepared[hostmeta.RekeyListRootParameter]
	if !ok {
		return params, nil
	}
	out := maps.Clone(params)
	out[hostmeta.RekeyListRootParameter] = root
	return out, nil
}

// BuildHostMetadata snapshots a program's signing contract and
// refuses one the network could not run in one transaction, before the key is
// persisted. The plain program has none.
func (p *Provider) BuildHostMetadata(publicKey []byte, params map[string]string, bytecode []byte) (*hostmeta.Metadata, error) {
	request, plain, err := plainRequest(params)
	if err != nil {
		return nil, err
	}
	if plain {
		return nil, nil
	}
	selected, values, err := p.resolveGenerated(request)
	if err != nil {
		return nil, err
	}
	metadata, err := selected.composer.BuildHostMetadata(publicKey, values, bytecode)
	if err != nil {
		return nil, err
	}
	if err := checkResources(metadata, p.HostLogicSigOpcodeProfile(), len(bytecode)); err != nil {
		return nil, err
	}
	return metadata, nil
}

// HostLogicSigOpcodeProfile is what a generated account stores: the profile
// every overlay and bounded program fingerprints.
func (p *Provider) HostLogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return p.base.opcodeProfile()
}

// opcodeProfile is every overlay and bounded program's path ceilings and, on a
// group-signing base, the follower's.
func (b Base) opcodeProfile() lsigresource.OpcodeProfile {
	profile := lsigresource.HostOpcodeProfile(b.OpcodeCeiling, b.OpcodeCeiling, b.OpcodeCeiling)
	profile.Follower = b.FollowerOpcodeCeiling
	return profile
}

// SetAlgodClient configures TEAL compilation for the plain program and every
// arrangement and shape.
func (p *Provider) SetAlgodClient(client *algod.Client) {
	p.Plain.SetAlgodClient(client)
	for _, selected := range p.arrangements {
		selected.composer.SetAlgodClient(client)
	}
	// Shapes built later take the client then.
	p.algodMu.Lock()
	defer p.algodMu.Unlock()
	p.algod = client
	for _, selected := range p.byShape {
		selected.composer.SetAlgodClient(client)
	}
	p.customMu.Lock()
	defer p.customMu.Unlock()
	for _, selected := range p.custom {
		selected.composer.SetAlgodClient(client)
	}
}

// checkResources is a generation backstop, not a promise about future networks:
// each path the program has must fit one transaction's resources. Signing still
// checks the selected path against the actual network rules. A fee ceiling below
// what a path costs is the user's choice, which the review warns about.
func checkResources(metadata *hostmeta.Metadata, opcodes lsigresource.OpcodeProfile, programBytes int) error {
	_, err := PathFees(metadata, opcodes, programBytes)
	return err
}

// PathFee is what one of a program's paths costs the account when it pays
// alone.
type PathFee struct {
	Name string
	Fee  uint64
}

// PathFees solves each path the program has as a transaction on its own, the
// spend path first.
func PathFees(metadata *hostmeta.Metadata, opcodes lsigresource.OpcodeProfile, programBytes int) ([]PathFee, error) {
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		return nil, fmt.Errorf("read consensus profile: %w", err)
	}
	type path struct {
		name   string
		opcode uint64
	}
	paths := []path{{hostmeta.PathSpend, opcodes.Spend}}
	switch metadata.Rekey {
	case hostmeta.RekeyRefused:
	case hostmeta.RekeySpendingKey:
		paths = append(paths, path{hostmeta.PathSpendingRekey, opcodes.SpendingRekey})
	default:
		return nil, fmt.Errorf("no resource path for rekey setting %q", metadata.Rekey)
	}
	if metadata.RekeyList != nil {
		paths = append(paths, path{hostmeta.PathListedRekey, opcodes.ListedRekey})
	}
	fees := make([]PathFee, 0, len(paths))
	for _, path := range paths {
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs: []lsigresource.Usage{{
				ProgramBytes:  uint64(programBytes),
				ArgumentBytes: uint64(metadata.ArgumentBytesForPath(path.name)),
				MaxOpcodeCost: path.opcode,
			}},
			Dummy: lsigresource.Usage{ProgramBytes: uint64(len(txsigning.EmbeddedDummyTealTok)), MaxOpcodeCost: txsigning.DummyOpcodeCost},
		})
		if err != nil {
			return nil, fmt.Errorf("%s path does not fit the network's resource limits: %w", path.name, err)
		}
		fees = append(fees, PathFee{path.name, planFee(plan, consensus.MinTxnFee)})
	}
	return fees, nil
}

// CreationWarnings reports pre-creation advisories for plain1 and bounded
// accounts: a mandatory warning when a rekey-only cosigned account has no
// recipient list (so spends use the spending key alone without recipient
// bounds), and a lower-bound fee warning for each fee ceiling an account has
// that cannot pay its own transactions alone: a transfer ceiling below what a
// path costs, and a keyreg ceiling below an incentive-eligible registration's
// fee plus what the spend path costs. A ceiling an account doesn't have is no
// warning: like a plain host, it has no limit.
func (p *Provider) CreationWarnings(params map[string]string) ([]string, error) {
	request, err := present(params)
	if err != nil {
		return nil, err
	}
	if !hasContract(request) {
		return nil, nil
	}
	selected, values, err := p.admit(request)
	if err != nil {
		return nil, err
	}
	metadata := selected.composer.HostMetadata()
	var warnings []string
	if metadata.Cosigner != nil && !metadata.Cosigner.RequiresPath(hostmeta.PathSpend) && !metadata.HasRecipientList() {
		// Each warning's first sentence stands alone within generate_review's
		// compact 42-char summary budget.
		if metadata.Bounds == nil {
			warnings = append(warnings, "Spends have no bounds or cosigner. "+
				"On a plain host, the spending key alone can make any payment, asset transfer, app call, or close-out; the cosigner guards only rekeys.")
		} else {
			warnings = append(warnings, "Spends can pay anyone without a cosigner. "+
				"This account has no recipient list, so the spending key alone can send its allowed transfer kinds to any address; the cosigner guards only rekeys.")
		}
	}
	bounds := metadata.Bounds
	if bounds == nil || (bounds.MaxFee == nil && bounds.KeyregMaxFee == nil) {
		return warnings, nil
	}
	programBytes := p.plain.Ops().PublicKeySize()
	if metadata.Cosigner != nil {
		publicKeySize, _, ok := hostmeta.CosignerSizes(metadata.Cosigner.ComponentKeyType)
		if !ok {
			return nil, fmt.Errorf("unsupported cosigner key type %q", metadata.Cosigner.ComponentKeyType)
		}
		programBytes += publicKeySize
	}
	if values[boundary.ParameterListEncoding] == boundary.EncodingInline {
		programBytes += addressBytes * (strings.Count(values[boundary.ParameterRecipients], ",") + 1)
	}
	paths, err := PathFees(metadata, p.HostLogicSigOpcodeProfile(), programBytes)
	if err != nil {
		return nil, err
	}
	if maxFee := bounds.MaxFee; maxFee != nil {
		var short []string
		for _, path := range paths {
			if path.Fee > *maxFee {
				short = append(short, fmt.Sprintf("%s (at least %d)", path.Name, path.Fee))
			}
		}
		if len(short) > 0 {
			// The first sentence stands alone: a review with no room shows only it.
			warnings = append(warnings, fmt.Sprintf("Fee limit %d is too low to pay alone. "+
				"A transaction on its own costs more: %s. Batch it with others that share the cost, or have another account in the group pay its fees.",
				*maxFee, strings.Join(short, ", ")))
		}
	}
	if keyregMaxFee := bounds.KeyregMaxFee; keyregMaxFee != nil {
		// A key registration takes the spend path, the first in paths.
		if eligible := goOnlineFee + paths[0].Fee; *keyregMaxFee < eligible {
			warnings = append(warnings, fmt.Sprintf("An incentive-eligible key registration cannot pay its own fees. "+
				"Key registration fee limit %d is below %d: the %d an eligible registration pays, and the %d its spend path costs on its own.",
				*keyregMaxFee, eligible, goOnlineFee, paths[0].Fee))
		}
	}
	return warnings, nil
}

// goOnlineFee is the fee a key registration pays to make its account eligible
// for incentives (consensus GoOnlineFee, from v40).
const goOnlineFee = 2_000_000

// addressBytes is what one inline recipient adds to a program.
const addressBytes = 32

// planFee is the plan's total fee, rounded up. Group size and the program fee
// factor are both small, so the product cannot overflow.
func planFee(plan lsigresource.Plan, minFee uint64) uint64 {
	const factorScale = 1_000_000
	usage := plan.GroupSize*factorScale + plan.ProgramFeeFactorUsage
	return (minFee*usage + factorScale - 1) / factorScale
}

// Compile-time interface checks.
var (
	_ logicsigdsa.LogicSigDSA                = (*Provider)(nil)
	_ logicsigdsa.SaltedDeriver              = (*Provider)(nil)
	_ logicsigdsa.TEALGenerator              = (*Provider)(nil)
	_ lsigprovider.SigningProvider           = (*Provider)(nil)
	_ lsigprovider.AlgodConfigurable         = (*Provider)(nil)
	_ lsigprovider.InstanceResolver          = (*Provider)(nil)
	_ lsigprovider.CreationAdvisor           = (*Provider)(nil)
	_ lsigprovider.OpcodeProfileProvider     = (*Provider)(nil)
	_ lsigprovider.HostOpcodeProfileProvider = (*Provider)(nil)
)
