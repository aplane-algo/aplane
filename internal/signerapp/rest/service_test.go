// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/signerapp/keyadmin"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

var restTestPassphrase = []byte("test-passphrase-for-unit-tests!")

const restGenericErrorKeyType = "test.generic-rest-error.v1"

func restTestMasterKey() []byte {
	return bytes.Repeat([]byte{9}, 32)
}

func writeTemplateStateForRestTest(t *testing.T, paths storepaths.Paths, keyType string, templateType templatespec.TemplateType, state keytypestate.State) {
	t.Helper()
	var source keytypestate.Source
	switch templateType {
	case templatespec.TemplateTypeGeneric:
		source = keytypestate.SourceYAMLGeneric
	case templatespec.TemplateTypeComposed:
		source = keytypestate.SourceYAMLComposed
	default:
		t.Fatalf("unsupported template type in test: %q", templateType)
	}
	if err := keytypestate.Put(paths, keytypestate.Record{
		KeyType: keyType,
		Source:  source,
		State:   state,
	}); err != nil {
		t.Fatalf("keytypestate.Put() error = %v", err)
	}
}

func init() {
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
	nativefalcon1024signerreg.RegisterSigner()
}

type stubSigningService struct {
	gotReq             signerapi.GroupSignRequest
	gotComponents      signerapi.ComponentRequest
	gotUnifiedAssembly signerapi.AssemblyRequest
	gotSession         *keystore.KeySession
	gotCtx             context.Context
	result             *signersigning.SignGroupResult
	components         *signerapi.ComponentResponse
	assembly           *signersigning.AssemblyResult
	err                *signersigning.ServiceError
	componentErr       *signersigning.ServiceError
	assemblyErr        *signersigning.ServiceError
}

func (s *stubSigningService) SignComponentsWithContext(ctx context.Context, req signerapi.ComponentRequest, session *keystore.KeySession) (*signerapi.ComponentResponse, *signersigning.ServiceError) {
	s.gotCtx, s.gotComponents, s.gotSession = ctx, req, session
	return s.components, s.componentErr
}

func (s *stubSigningService) AssembleWithContext(ctx context.Context, req signerapi.AssemblyRequest, session *keystore.KeySession) (*signersigning.AssemblyResult, *signersigning.ServiceError) {
	s.gotCtx, s.gotUnifiedAssembly, s.gotSession = ctx, req, session
	return s.assembly, s.assemblyErr
}

type testContextKey string

func (s *stubSigningService) SignGroupWithContext(ctx context.Context, req signerapi.GroupSignRequest, session *keystore.KeySession) (*signersigning.SignGroupResult, *signersigning.ServiceError) {
	s.gotCtx = ctx
	s.gotReq = req
	s.gotSession = session
	return s.result, s.err
}

func setupProductRuntime(t *testing.T, unlocked bool) *productruntime.Runtime {
	return setupProductRuntimeWithRole(t, unlocked, noderole.RoleSigner)
}

func setupProductRuntimeWithRole(t *testing.T, unlocked bool, role noderole.Role) *productruntime.Runtime {
	t.Helper()

	tmpDir := t.TempDir()
	keyPaths := storepaths.NewPaths(tmpDir)
	keyring, active := genstoretest.MintFirstAtomic(t, keyPaths, restTestPassphrase)
	keyring.Zero()
	keyPaths = genstoretest.BindActive(t, keyPaths, active)

	ks := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(ks, keyPaths, restTestPassphrase); err != nil {
		t.Fatalf("Unlock(): %v", err)
	}

	ir := productruntime.New(productruntime.Config{
		KeyStore: ks,
		KeyPaths: keyPaths,
		NodeRole: role,
	})
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		return scanBuildForTest(ir, kr)
	}, productruntime.ReloadEffects{})
	if unlocked {
		ir.SetUnlocked()
	}
	return ir
}

// scanBuildForTest is the reload's build reduced to its key scan: the
// generation the store selects, scanned, with the policy in service carried
// over as verified, so a reload leaves the policy as it found it.
func scanBuildForTest(ir *productruntime.Runtime, kr *crypto.Keyring) (*productruntime.Loaded, error) {
	selection, err := genstore.AuthenticateStoreRootSelection(ir.KeyPaths(), kr)
	if err != nil {
		return nil, err
	}
	contents, err := keystore.ScanGeneration(selection, kr)
	policy, set := ir.PolicyState()
	return &productruntime.Loaded{
		Selection: contents.Selection, PolicyVerified: true, Policy: policy, ASASet: set, Alerts: ir.PolicyAlerts(),
		Contents: contents,
	}, err
}

func TestServiceSignGroupDelegates(t *testing.T) {
	ir := setupProductRuntime(t, true)
	stub := &stubSigningService{
		result: &signersigning.SignGroupResult{
			Signed: []string{"abc123"},
			Mutations: &signerapi.MutationReport{
				OriginalCount: 1,
				FinalCount:    1,
			},
		},
	}
	svc := Service{
		Deps: Dependencies{
			NewSigningService: func(got *productruntime.Runtime) SigningService {
				if got != ir {
					t.Fatalf("runtime = %p, want %p", got, ir)
				}
				return stub
			},
		},
	}

	req := signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: "ADDR"}}}
	ctx := context.WithValue(context.Background(), testContextKey("sign"), "ctx")
	resp, err := svc.SignGroup(ctx, ir, req)
	if err != nil {
		t.Fatalf("SignGroup() error = %v", err)
	}
	if len(resp.Signed) != 1 || resp.Signed[0] != "abc123" {
		t.Fatalf("Signed = %#v, want [abc123]", resp.Signed)
	}
	if resp.Mutations == nil || resp.Mutations.OriginalCount != 1 {
		t.Fatalf("Mutations = %#v, want populated report", resp.Mutations)
	}
	if stub.gotSession == nil {
		t.Fatal("SignGroup() passed nil session")
	}
	if stub.gotCtx != ctx {
		t.Fatal("SignGroup() did not pass caller context to signing service")
	}
}

func TestServiceSignComponentsDelegates(t *testing.T) {
	ir := setupProductRuntimeWithRole(t, true, noderole.RoleCosigner)
	componentKey := strings.Repeat("ab", 32)
	stub := &stubSigningService{
		components: &signerapi.ComponentResponse{
			RequestID: "cmp-1",
			Components: []signerapi.Component{{
				TargetIndex:     0,
				Kind:            signerapi.ComponentTargetKindCosigner,
				Signature:       "aa",
				SignatureScheme: witness.Falcon1024V1,
			}},
		},
	}
	svc := Service{
		Deps: Dependencies{
			NewSigningService: func(got *productruntime.Runtime) SigningService {
				if got != ir {
					t.Fatalf("runtime = %p, want %p", got, ir)
				}
				return stub
			},
		},
	}

	req := signerapi.ComponentRequest{
		RequestID:     "cmp-1",
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.ComponentTarget{{
			TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: componentKey,
		}},
	}
	ctx := context.WithValue(context.Background(), testContextKey("component"), "ctx")
	resp, err := svc.SignComponents(ctx, ir, req)
	if err != nil {
		t.Fatalf("SignComponents() error = %v", err)
	}
	if stub.gotComponents.RequestID != req.RequestID || stub.gotComponents.Targets[0].ComponentKey != componentKey {
		t.Fatalf("got component request = %#v, want %#v", stub.gotComponents, req)
	}
	if stub.gotSession == nil {
		t.Fatal("SignComponents() passed nil session")
	}
	if stub.gotCtx != ctx {
		t.Fatal("SignComponents() did not pass caller context to signing service")
	}
	if resp.RequestID != "cmp-1" || len(resp.Components) != 1 {
		t.Fatalf("SignComponents() response = %#v", resp)
	}
}

func TestServiceAssembleDelegates(t *testing.T) {
	ir := setupProductRuntime(t, true)
	stub := &stubSigningService{
		assembly: &signersigning.AssemblyResult{
			RequestID:   "asm-1",
			SignedGroup: []string{"signed"},
		},
	}
	svc := Service{
		Deps: Dependencies{
			NewSigningService: func(got *productruntime.Runtime) SigningService {
				if got != ir {
					t.Fatalf("runtime = %p, want %p", got, ir)
				}
				return stub
			},
		},
	}

	req := signerapi.AssemblyRequest{
		RequestID:     "asm-1",
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.AssemblyTarget{{
			TargetIndex:       0,
			AuthAddress:       "ADDR",
			BaseSignatures:    []string{"aa"},
			AssemblyReceipt:   "cc",
			CosignerSignature: "bb",
		}},
	}
	ctx := context.WithValue(context.Background(), testContextKey("assemble"), "ctx")
	resp, err := svc.Assemble(ctx, ir, req)
	if err != nil {
		t.Fatalf("Assemble() error = %v", err)
	}
	if stub.gotUnifiedAssembly.RequestID != req.RequestID || len(stub.gotUnifiedAssembly.Targets) != 1 {
		t.Fatalf("got assembly request = %#v, want %#v", stub.gotUnifiedAssembly, req)
	}
	if stub.gotSession == nil {
		t.Fatal("Assemble() passed nil session")
	}
	if stub.gotCtx != ctx {
		t.Fatal("AssembleCosigned() did not pass caller context to signing service")
	}
	if resp.RequestID != "asm-1" || len(resp.SignedGroup) != 1 || resp.SignedGroup[0] != "signed" {
		t.Fatalf("AssembleCosigned() response = %#v", resp)
	}
}

func TestServicePlanShapesResponse(t *testing.T) {
	ir := setupProductRuntime(t, true)
	svc := Service{
		Deps: Dependencies{
			PlanGroup: func(req signerapi.GroupSignRequest) (*signersigning.PlanResult, *signersigning.ServiceError) {
				return &signersigning.PlanResult{
					AllTxns:        []types.Transaction{{Header: types.Header{Fee: 1000}}, {Header: types.Header{Fee: 2000}}},
					DummiesNeeded:  1,
					LsigIndices:    []int{0},
					FeeInfo:        signersigning.DummyFeeInfo{TotalFees: 1000},
					NeedsRegroup:   true,
					ForeignIndices: map[int]bool{},
				}, nil
			},
			EncodeTxnHex: func(txn types.Transaction) string {
				return fmt.Sprintf("fee-%d", txn.Fee)
			},
		},
	}

	req := signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{{AuthAddress: "ADDR"}}}
	resp, err := svc.Plan(ir, req)
	if err != nil {
		t.Fatalf("Plan() error = %v", err)
	}
	if len(resp.Transactions) != 2 {
		t.Fatalf("Transactions len = %d, want 2", len(resp.Transactions))
	}
	if resp.Mutations == nil || resp.Mutations.DummiesAdded != 1 || !resp.Mutations.GroupIDChanged {
		t.Fatalf("Mutations = %#v, want dummy/group mutation report", resp.Mutations)
	}
}

func TestServiceKeysAndAdminMutations(t *testing.T) {
	ir := setupProductRuntime(t, true)
	svc := Service{Deps: Dependencies{KeyAdmin: keyadmin.Service{Runtime: ir}}}

	client := auth.NewEnrolledKeyIdentity(auth.RoleClient, "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ", "", &auth.Revocation{})
	client.SessionKeys = &auth.SessionKeys{}
	ctx := auth.ContextWithIdentity(context.Background(), client)

	genResp, genErr := svc.AdminGenerate(ctx, ir, client.ID, signerapi.AdminGenerateRequest{KeyType: "native.ed25519"})
	if genErr != nil {
		t.Fatalf("AdminGenerate error = %v, want nil", genErr)
	}
	if genResp.Address == "" {
		t.Fatal("AdminGenerate() returned empty address")
	}

	keysResp, err := svc.Keys(ir)
	if err != nil {
		t.Fatalf("Keys() error = %v", err)
	}
	if len(keysResp.Keys) != 1 {
		t.Fatalf("Keys count = %d, want 1", len(keysResp.Keys))
	}
	if keysResp.Keys[0].Address != genResp.Address {
		t.Fatalf("Keys address = %q, want %q", keysResp.Keys[0].Address, genResp.Address)
	}
	if keysResp.Keys[0].AuthorizationKind != string(algorithm.AuthorizationEd25519) {
		t.Fatalf("Keys authorization kind = %q, want %q", keysResp.Keys[0].AuthorizationKind, algorithm.AuthorizationEd25519)
	}
	if got := keysResp.Keys[0]; got.GeneratedBy != client.ID || got.Label != "" {
		t.Fatalf("Keys provenance = %q, %q; want the generating principal and no label", got.Label, got.GeneratedBy)
	}

	if delErr := svc.AdminDelete(ctx, ir, genResp.Address); delErr != nil {
		t.Fatalf("AdminDelete error = %v, want nil", delErr)
	}
}

// /keys carries each key's label and generated_by, and leaves out what a key
// does not have.
func TestKeysCarryProvenance(t *testing.T) {
	ir := setupProductRuntime(t, true)
	admin := keyadmin.Service{Runtime: ir}
	client := auth.RoleClient.PrincipalID("SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ")
	labeled, err := admin.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{Label: "treasury", GeneratedBy: client})
	if err != nil {
		t.Fatal(err)
	}
	unlabeled, err := admin.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatal(err)
	}
	resp, keysErr := (Service{}).Keys(ir)
	if keysErr != nil {
		t.Fatal(keysErr)
	}
	want := map[string]string{
		labeled.Address:   `"label":"treasury","generated_by":"` + client + `"`,
		unlabeled.Address: `"generated_by":"` + auth.SystemProductAdminPrincipalID + `"`,
	}
	for _, key := range resp.Keys {
		encoded, err := json.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(encoded), want[key.Address]) {
			t.Fatalf("/keys entry %s lacks %s", encoded, want[key.Address])
		}
		if key.Address == unlabeled.Address && strings.Contains(string(encoded), `"label"`) {
			t.Fatalf("/keys entry %s carries an empty label", encoded)
		}
	}
	if len(resp.Keys) != 2 {
		t.Fatalf("/keys listed %d keys, want 2", len(resp.Keys))
	}
}

func TestAdminDeleteRejectsEmptyAddress(t *testing.T) {
	unlocked := setupProductRuntime(t, true)
	svc := Service{Deps: Dependencies{KeyAdmin: keyadmin.Service{Runtime: unlocked}}}

	err := svc.AdminDelete(context.Background(), unlocked, "")
	if err == nil || err.Kind != svcerr.KindBadRequest || err.Message != "address query parameter is required" {
		t.Fatalf("AdminDelete(empty) = %+v, want KindBadRequest with query-parameter message", err)
	}

	// Unlock check runs before the query-parameter check.
	locked := setupProductRuntime(t, false)
	lockedSvc := Service{Deps: Dependencies{KeyAdmin: keyadmin.Service{Runtime: locked}}}
	if err := lockedSvc.AdminDelete(context.Background(), locked, ""); err == nil || err.Kind != svcerr.KindLocked {
		t.Fatalf("AdminDelete(locked, empty) = %+v, want KindLocked", err)
	}
}

func TestAuthorizationKindForCategory(t *testing.T) {
	tests := []struct {
		category string
		want     string
	}{
		{category: keys.CategoryEd25519, want: string(algorithm.AuthorizationEd25519)},
		{category: keys.CategoryNativePQ, want: string(algorithm.AuthorizationNativePQ)},
		{category: keys.CategoryDSALsig, want: string(algorithm.AuthorizationLogicSig)},
		{category: keys.CategoryGenericLsig, want: string(algorithm.AuthorizationLogicSig)},
		{category: keys.CategoryRotatingLsig, want: string(algorithm.AuthorizationLogicSig)},
		{category: keys.CategoryWitness, want: ""},
		{category: "future-category", want: ""},
	}
	for _, test := range tests {
		t.Run(test.category, func(t *testing.T) {
			if got := authorizationKindForCategory(test.category); got != test.want {
				t.Fatalf("authorizationKindForCategory(%q) = %q, want %q", test.category, got, test.want)
			}
		})
	}
}

func TestServiceComponentKeyGenerateAndInventoryProjection(t *testing.T) {
	ir := setupProductRuntimeWithRole(t, true, noderole.RoleCosigner)
	svc := Service{Deps: Dependencies{KeyAdmin: keyadmin.Service{Runtime: ir}}}

	genResp, genErr := svc.AdminGenerate(context.Background(), ir, auth.SystemProductAdminPrincipalID, signerapi.AdminGenerateRequest{KeyType: witness.Falcon1024V1})
	if genErr != nil {
		t.Fatalf("AdminGenerate(component) error = %v, want nil", genErr)
	}
	if genResp.PublicKeyHex == "" {
		t.Fatal("AdminGenerate public key is empty")
	}
	if !witness.IsID(genResp.Address) {
		t.Fatalf("AdminGenerate address = %q, want Witness Key ID", genResp.Address)
	}
	if genResp.Address == genResp.PublicKeyHex {
		t.Fatal("AdminGenerate address unexpectedly equals public key hex")
	}
	if !genResp.IsWitnessKey {
		t.Fatal("AdminGenerate is_witness_key = false, want true")
	}

	keysResp, err := svc.Keys(ir)
	if err != nil {
		t.Fatalf("Keys() error = %v", err)
	}
	if len(keysResp.Keys) != 1 {
		t.Fatalf("Keys count = %d, want 1", len(keysResp.Keys))
	}
	row := keysResp.Keys[0]
	if row.Address != genResp.Address {
		t.Fatalf("component row address = %q, want %q", row.Address, genResp.Address)
	}
	if row.PublicKeyHex != genResp.PublicKeyHex {
		t.Fatalf("component row public key = %q, want %q", row.PublicKeyHex, genResp.PublicKeyHex)
	}
	if !row.IsWitnessKey {
		t.Fatal("component row is_witness_key = false, want true")
	}
}

func TestBuildKeyTypesServesSigningFlowMetadata(t *testing.T) {
	infos := Service{}.buildKeyTypes([]string{
		"native.ed25519",
		witness.Falcon1024V1,
	}, nil)
	byType := make(map[string]signerapi.KeyTypeInfo, len(infos))
	for _, info := range infos {
		byType[info.KeyType] = info
	}
	for _, keyType := range []string{"native.ed25519", witness.Falcon1024V1} {
		info := byType[keyType]
		if info.SigningFlow != "" || len(info.CosignerComponentKeyTypes) != 0 {
			t.Fatalf("%s signing flow metadata = %q/%v, want empty", keyType, info.SigningFlow, info.CosignerComponentKeyTypes)
		}
	}
}

func TestBuildKeyTypesServesRuntimeBoundedMetadata(t *testing.T) {
	const keyType = "test.rest-runtime-bounded.v1"
	lsigprovider.Register(restTestDSAProvider{
		keyType: keyType,
		bounded: &composeddsa.HostProfile{
			Contract: hostmeta.Bounded2Contract,
			Bounds:   &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectAxfer, txeffects.SpendEffectPay}, MaxFee: new(uint64(2_000))},
			Rekey:    hostmeta.RekeySpendingKey,
		},
	})

	infos := Service{}.buildKeyTypes([]string{keyType}, nil)
	if len(infos) != 1 {
		t.Fatalf("buildKeyTypes() returned %d rows", len(infos))
	}
	info := infos[0]
	// Without a cosigner a bounded key type signs through ordinary /sign and
	// advertises no flow.
	if info.SigningFlow != "" || info.Host == nil {
		t.Fatalf("bounded inventory = %#v", info)
	}
	bounded := info.Host
	if bounded.Contract != hostmeta.Bounded2Contract || bounded.Bounds == nil || bounded.Bounds.MaxFee == nil || *bounded.Bounds.MaxFee != 2_000 || len(bounded.DerivedArgs) != 0 || bounded.Bounds.Layer3Policy != hostmeta.Layer3PolicyCustom {
		t.Fatalf("host = %#v", bounded)
	}
	if got := strings.Join(bounded.Bounds.SpendEffects, ","); got != "pay,axfer" {
		t.Fatalf("spend_effects = %q", got)
	}
	if bounded.Rekey != string(hostmeta.RekeySpendingKey) {
		t.Fatalf("rekey = %q", bounded.Rekey)
	}
}

func TestBuildKeyTypesServesBoundedCosignerMetadata(t *testing.T) {
	const keyType = "test.rest-bounded-cosigner.v1"
	profile := &composeddsa.HostProfile{
		Contract: hostmeta.Bounded2Contract, Bounds: &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay}, MaxFee: new(uint64(2_000))},
		Rekey: hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: hostmeta.DefaultCosignerComponentKeyType,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
	}
	lsigprovider.Register(restTestDSAProvider{keyType: keyType, bounded: profile})
	infos := Service{}.buildKeyTypes([]string{keyType}, nil)
	if len(infos) != 1 {
		t.Fatalf("buildKeyTypes() returned %d rows", len(infos))
	}
	info := infos[0]
	if info.SigningFlow != signerapi.SigningFlowCosigned2 || !slices.Equal(info.CosignerComponentKeyTypes, []string{witness.Falcon1024V1}) {
		t.Fatalf("bounded cosigner routing = %#v", info)
	}
	if info.Host == nil || info.Host.Cosigner == nil {
		t.Fatalf("bounded cosigner metadata = %#v", info.Host)
	}
	if got := info.CreationParams; len(got) != 1 || got[0].Name != hostmeta.CosignerPublicKeyParameter {
		t.Fatalf("creation params = %#v, want raw cosigner public key before reference projection", got)
	}
}

// /keys and /keytypes nest a bounded host's rules in bounds, with a fee
// ceiling of zero written out, and give a plain host no bounds at all.
func TestHostInfoNestsTheBounds(t *testing.T) {
	layout := hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}
	bounded, err := json.Marshal(hostInfo(&hostmeta.Metadata{
		Contract: hostmeta.Bounded2Contract, BaseSignatureArgLayout: layout, Rekey: hostmeta.RekeyRefused,
		Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(0)), Layer3Policy: hostmeta.Layer3PolicyNone},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"bounds":{"spend_effects":["pay"],"max_fee":0,"layer3_policy":"none"}`; !strings.Contains(string(bounded), want) {
		t.Fatalf("bounded host = %s, want %s", bounded, want)
	}
	if strings.Count(string(bounded), `"max_fee"`) != 1 || strings.Count(string(bounded), `"spend_effects"`) != 1 {
		t.Fatalf("bounded host repeats its bounds outside the object: %s", bounded)
	}
	plain, err := json.Marshal(hostInfo(&hostmeta.Metadata{
		Contract: hostmeta.PlainContract, BaseSignatureArgLayout: layout, Rekey: hostmeta.RekeySpendingKey,
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"bounds"`, `"spend_effects"`, `"max_fee"`, `"layer3_policy"`} {
		if strings.Contains(string(plain), field) {
			t.Fatalf("plain host carries %s: %s", field, plain)
		}
	}
	if !strings.Contains(string(plain), `"contract":"plain1"`) {
		t.Fatalf("plain host = %s", plain)
	}
}

func TestBoundedInfoFromStoredIncludesInstanceMetadata(t *testing.T) {
	metadata := &hostmeta.Metadata{
		Contract:               hostmeta.Bounded2Contract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
		ArgumentLayout:         hostmeta.BaseArgumentLayout(hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}),
		Bounds:                 &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: hostmeta.Layer3PolicyCustom},
		Rekey:                  hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: hostmeta.DefaultCosignerComponentKeyType,
			PublicKeyHex: strings.Repeat("ab", 32), ComponentKeyID: "COSIGNER",
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
	}
	info := hostInfo(metadata)
	if info.Cosigner == nil || info.Cosigner.ComponentKeyID != "COSIGNER" || info.Cosigner.PublicKeyHex != metadata.Cosigner.PublicKeyHex ||
		info.Bounds == nil || info.Bounds.Layer3Policy != hostmeta.Layer3PolicyCustom || info.Rekey != string(hostmeta.RekeyRefused) {
		t.Fatalf("hostInfo() = %#v", info)
	}
}

func TestHostAccountParametersProjection(t *testing.T) {
	got := hostAccountParameters(map[string]string{
		"payees":                            "ADDR1,ADDR2",
		"recipients":                        "a decoy",
		hostmeta.CosignerPublicKeyParameter: "cosigner-public",
		"future_sensitive_parameter":        "must-not-leak",
	}, "payees")
	if len(got) != 2 || got["payees"] != "ADDR1,ADDR2" ||
		got[hostmeta.CosignerPublicKeyParameter] != "cosigner-public" {
		t.Fatalf("hostAccountParameters() = %#v, want reviewed public projection", got)
	}
	if _, ok := got["future_sensitive_parameter"]; ok {
		t.Fatalf("hostAccountParameters() projected unreviewed parameter: %#v", got)
	}
	if empty := hostAccountParameters(nil, ""); empty != nil {
		t.Fatalf("hostAccountParameters(nil) = %#v, want nil", empty)
	}
}

func TestServiceKeyTypesIncludesNativeAndFalconCosigner(t *testing.T) {
	keyTypes := Service{}.buildKeyTypes(keymgmt.GetValidKeyTypes(), nil)
	if len(keyTypes) == 0 {
		t.Fatal("buildKeyTypes() returned no key types")
	}

	foundEd25519 := false
	foundNativeFalcon := false
	foundFalconComponent := false
	for _, keyType := range keyTypes {
		if keyType.KeyType == "native.ed25519" {
			foundEd25519 = true
			if keyType.AuthorizationKind != "ed25519" {
				t.Fatalf("Ed25519 authorization kind = %q", keyType.AuthorizationKind)
			}
			if keyType.DisplayName != "Native Ed25519" {
				t.Fatalf("Ed25519 display name = %q", keyType.DisplayName)
			}
		}
		if keyType.KeyType == nativefalcon1024.KeyType {
			foundNativeFalcon = true
			if keyType.DisplayName != "Native Falcon-1024" ||
				keyType.AuthorizationKind != "native_pq" ||
				keyType.MnemonicWordCount != nativefalcon1024.MnemonicWordCount {
				t.Fatalf("native Falcon key type info = %#v", keyType)
			}
		}
		if keyType.KeyType == witness.Falcon1024V1 {
			foundFalconComponent = true
			if keyType.Family != "cosigner-falcon1024" || keyType.MnemonicImport {
				t.Fatalf("Falcon cosigner key type info = %#v, want cosigner metadata", keyType)
			}
		}
	}
	if !foundEd25519 {
		t.Fatal("KeyTypes() did not include ed25519")
	}
	if !foundNativeFalcon {
		t.Fatalf("KeyTypes() did not include %s", nativefalcon1024.KeyType)
	}
	if !foundFalconComponent {
		t.Fatalf("KeyTypes() did not include %s", witness.Falcon1024V1)
	}
}

func TestServiceKeyTypesHidesLibraryOnlyCompiledProvider(t *testing.T) {
	keyTypes := Service{}.buildKeyTypes(keymgmt.GetValidKeyTypes(), nil)
	for _, keyType := range keyTypes {
		if keyType.KeyType == "aplane.ed25519.v1" {
			t.Fatal("KeyTypes() included library-only provider before product-store activation")
		}
	}
}

func TestServiceKeyTypesForRuntimeFiltersByNodeRole(t *testing.T) {
	ir := setupProductRuntime(t, false)

	resp, svcErr := Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes(signing) error = %v", svcErr)
	}
	if !keyTypesResponseContains(resp.KeyTypes, "native.ed25519") {
		t.Fatal("signer node key types missing ed25519")
	}
	if keyTypesResponseContains(resp.KeyTypes, witness.Falcon1024V1) {
		t.Fatalf("signer node key types included %s", witness.Falcon1024V1)
	}
	if keyTypesResponseContains(resp.KeyTypes, witness.Falcon1024V1) {
		t.Fatalf("signer node key types included %s", witness.Falcon1024V1)
	}

	ir = setupProductRuntimeWithRole(t, false, noderole.RoleCosigner)
	resp, svcErr = Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes(cosigner) error = %v", svcErr)
	}
	if keyTypesResponseContains(resp.KeyTypes, "native.ed25519") {
		t.Fatal("cosigner node key types included ed25519")
	}
	if !keyTypesResponseContains(resp.KeyTypes, witness.Falcon1024V1) {
		t.Fatalf("cosigner node key types missing %s", witness.Falcon1024V1)
	}
}

func TestServiceKeyTypesForRuntimeUsesCosignerReferenceOptions(t *testing.T) {
	ir := setupProductRuntime(t, false)
	publicKey := strings.Repeat("ab", falcon1024family.PublicKeySize)
	publicKeyBytes, err := hex.DecodeString(publicKey)
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKeyBytes)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	env, err := cosignerrefs.NewExportEnvelope(componentKey, witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatalf("NewExportEnvelope() error = %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if _, err := cosignerrefs.Import(ir.KeyPaths(), "lab-cosigner", data); err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	// A reference file that is not valid is left out, and the log names it.
	if err := os.WriteFile(ir.KeyPaths().CosignerRefPath("corrupt"), []byte(`{"schema":"wrong"}`), 0o600); err != nil {
		t.Fatalf("WriteFile(corrupt cosigner reference) error = %v", err)
	}
	var reported []cosignerrefs.InvalidRecord
	svc := Service{Deps: Dependencies{ReportInvalidCosignerReferences: func(invalid []cosignerrefs.InvalidRecord) {
		reported = append(reported, invalid...)
	}}}
	// A fixed-contract cosigned template: its cosigner key becomes a selector.
	const keyType = "test.rest-reference-options.v1"
	lsigprovider.Register(restTestDSAProvider{keyType: keyType, bounded: &composeddsa.HostProfile{
		Contract: hostmeta.Bounded2Contract, Bounds: &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay}, MaxFee: new(uint64(1_000))},
		Rekey: hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: witness.Falcon1024V1,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
	}})
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType,
		Source:  keytypestate.SourceCompiled,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	resp, svcErr := svc.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes() error = %v", svcErr)
	}
	var params []signerapi.CreationParamInfo
	for _, info := range resp.KeyTypes {
		if info.KeyType == keyType {
			params = info.CreationParams
			break
		}
	}
	if len(params) != 1 {
		t.Fatalf("CreationParams = %#v, want one cosigner selector", params)
	}
	if params[0].Name != cosignerrefs.ParamCosignerName || params[0].Type != "select" {
		t.Fatalf("cosigner param = %#v, want select cosigner", params[0])
	}
	if params[0].Label != "Witness Key ID" {
		t.Fatalf("cosigner label = %q, want Witness Key ID label", params[0].Label)
	}
	if len(params[0].Options) != 1 || params[0].Options[0] != componentKey || params[0].Default != componentKey {
		t.Fatalf("cosigner options/default = %#v/%q, want Witness Key ID %s", params[0].Options, params[0].Default, componentKey)
	}
	want := []cosignerrefs.InvalidRecord{{
		Path: ir.KeyPaths().CosignerRefPath("corrupt"), Stem: "corrupt", Reason: `unsupported schema "wrong"`, Removable: true,
	}}
	if !reflect.DeepEqual(reported, want) {
		t.Fatalf("reported = %+v, want %+v", reported, want)
	}
}

func TestServiceKeyTypesUsesCosignerReferenceForBoundedProvider(t *testing.T) {
	ir := setupProductRuntime(t, false)
	publicKey := strings.Repeat("7d", falcon1024family.PublicKeySize)
	publicKeyBytes, err := hex.DecodeString(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	componentKey, err := witness.ID(witness.Falcon1024V1, publicKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	env, err := cosignerrefs.NewExportEnvelope(componentKey, witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cosignerrefs.Import(ir.KeyPaths(), "bounded-cosigner", data); err != nil {
		t.Fatal(err)
	}

	const keyType = "test.rest-reference-bounded-cosigner.v1"
	lsigprovider.Register(restTestDSAProvider{keyType: keyType, bounded: &composeddsa.HostProfile{
		Contract: hostmeta.Bounded2Contract, Bounds: &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay}, MaxFee: new(uint64(1_000))},
		Rekey: hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: witness.Falcon1024V1,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
	}})
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType, Source: keytypestate.SourceCompiled, State: keytypestate.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}

	resp, svcErr := Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes() error = %v", svcErr)
	}
	for _, info := range resp.KeyTypes {
		if info.KeyType != keyType {
			continue
		}
		if info.SigningFlow != signerapi.SigningFlowCosigned2 || len(info.CreationParams) != 1 {
			t.Fatalf("cosigner key type = %#v", info)
		}
		param := info.CreationParams[0]
		if param.Name != cosignerrefs.ParamCosignerName || len(param.Options) != 1 || param.Options[0] != componentKey {
			t.Fatalf("bounded cosigner selector = %#v", param)
		}
		return
	}
	t.Fatalf("KeyTypes() missing %s", keyType)
}

func TestServiceKeyTypesIncludesActivatedCompiledProvider(t *testing.T) {
	ir := setupProductRuntime(t, false)
	const keyType = "aplane.ed25519.v1"
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType,
		Source:  keytypestate.SourceCompiled,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	resp, svcErr := Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes() error = %v", svcErr)
	}
	found := false
	for _, item := range resp.KeyTypes {
		if item.KeyType == keyType {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("KeyTypes() did not include activated compiled provider")
	}
}

func TestServiceKeyTypesIncludesEnabledYAMLComposedProvider(t *testing.T) {
	ir := setupProductRuntime(t, false)
	keyType := "rest-composed-enabled-v1"
	logicsigdsa.RegisterIfAbsent(restTestDSAProvider{keyType: keyType})

	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType,
		Source:  keytypestate.SourceYAMLComposed,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	resp, svcErr := Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes() error = %v", svcErr)
	}
	if !keyTypesResponseContains(resp.KeyTypes, keyType) {
		t.Fatalf("KeyTypes() did not include enabled composed provider %q", keyType)
	}
}

func TestServiceKeyTypesForRuntimeReportsCorruptStateRecord(t *testing.T) {
	ir := setupProductRuntime(t, false)
	active, err := genstore.Resolve(ir.KeyPaths())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	path := active.KeyTypeRecord("bad-rest-state-v1")
	if err := os.WriteFile(path, []byte(`{bad`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	resp, svcErr := Service{}.KeyTypes(ir)
	if resp != nil {
		t.Fatalf("KeyTypes() response = %#v, want nil", resp)
	}
	if svcErr == nil || svcErr.Kind != signersigning.ErrorInternal {
		t.Fatalf("KeyTypes() error = %#v, want internal state error", svcErr)
	}
}

func TestServiceKeyTypesHidesDisabledInstalledTemplate(t *testing.T) {
	ir := setupProductRuntime(t, true)
	keyType := "test.generic-rest-disabled.v1"
	yamlData := []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: generic-rest-disabled
version: 1
display_name: Generic Rest Disabled
valid_rekey_target: false
description: Test disabled template
max_opcode_cost: 20000
parameters: []
runtime_args: []
teal: |
  #pragma version 8
  int 1
  return
`)
	spec, err := generictemplate.ParseTemplateSpec(yamlData)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() error = %v", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		_, saveErr := templatestore.SaveTemplateActive(genstoretest.Active(t, ir.KeyPaths()), yamlData, keyType, templatespec.TemplateTypeGeneric, mk)
		return saveErr
	}); err != nil {
		t.Fatalf("SaveTemplateActive() error = %v", err)
	}
	writeTemplateStateForRestTest(t, ir.KeyPaths(), keyType, templatespec.TemplateTypeGeneric, keytypestate.StateDisabled)

	resp, svcErr := Service{}.KeyTypes(ir)
	if svcErr != nil {
		t.Fatalf("KeyTypes() error = %v", svcErr)
	}
	for _, keyTypeInfo := range resp.KeyTypes {
		if keyTypeInfo.KeyType == keyType {
			t.Fatal("KeyTypes() included disabled installed template")
		}
	}
}

func TestServiceKeyTypesForRuntimeLifecycleMatrix(t *testing.T) {
	type matrixCase struct {
		name        string
		keyType     string
		setup       func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime
		wantVisible bool
	}

	tests := []matrixCase{
		{
			name:    "library-only compiled provider is hidden",
			keyType: "aplane.ed25519.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				return restMatrixRuntime(t, paths)
			},
		},
		{
			name:    "activated compiled provider is visible",
			keyType: "aplane.ed25519.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				if err := keytypestate.Put(paths, keytypestate.Record{
					KeyType: "aplane.ed25519.v1",
					Source:  keytypestate.SourceCompiled,
					State:   keytypestate.StateEnabled,
				}); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
				return restMatrixRuntime(t, paths)
			},
			wantVisible: true,
		},
		{
			name:    "enabled generic template is visible",
			keyType: "test.generic-rest-matrix-enabled.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				keyType := "test.generic-rest-matrix-enabled.v1"
				yamlData := restGenericMatrixTemplateYAML("generic-rest-matrix-enabled", "Generic Rest Matrix Enabled")
				registerRestGenericTemplateYAML(t, yamlData)
				if _, err := templatestore.SaveTemplateActive(genstoretest.Active(t, paths), yamlData, keyType, templatespec.TemplateTypeGeneric, cryptotest.Keyring(t, restTestMasterKey())); err != nil {
					t.Fatalf("SaveTemplateActive() error = %v", err)
				}
				writeTemplateStateForRestTest(t, paths, keyType, templatespec.TemplateTypeGeneric, keytypestate.StateEnabled)
				return restMatrixRuntime(t, paths)
			},
			wantVisible: true,
		},
		{
			name:    "disabled generic template is hidden",
			keyType: "test.generic-rest-matrix-disabled.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				keyType := "test.generic-rest-matrix-disabled.v1"
				yamlData := restGenericMatrixTemplateYAML("generic-rest-matrix-disabled", "Generic Rest Matrix Disabled")
				registerRestGenericTemplateYAML(t, yamlData)
				if _, err := templatestore.SaveTemplateActive(genstoretest.Active(t, paths), yamlData, keyType, templatespec.TemplateTypeGeneric, cryptotest.Keyring(t, restTestMasterKey())); err != nil {
					t.Fatalf("SaveTemplateActive() error = %v", err)
				}
				writeTemplateStateForRestTest(t, paths, keyType, templatespec.TemplateTypeGeneric, keytypestate.StateDisabled)
				return restMatrixRuntime(t, paths)
			},
		},
		{
			name:    "enabled composed provider is visible",
			keyType: "test.composed-rest-matrix-enabled.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				keyType := "test.composed-rest-matrix-enabled.v1"
				logicsigdsa.RegisterIfAbsent(restTestDSAProvider{keyType: keyType})
				if err := keytypestate.Put(paths, keytypestate.Record{
					KeyType: keyType,
					Source:  keytypestate.SourceYAMLComposed,
					State:   keytypestate.StateEnabled,
				}); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
				return restMatrixRuntime(t, paths)
			},
			wantVisible: true,
		},
		{
			name:    "disabled composed provider is hidden",
			keyType: "test.composed-rest-matrix-disabled.v1",
			setup: func(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
				t.Helper()
				keyType := "test.composed-rest-matrix-disabled.v1"
				logicsigdsa.RegisterIfAbsent(restTestDSAProvider{keyType: keyType})
				if err := keytypestate.Put(paths, keytypestate.Record{
					KeyType: keyType,
					Source:  keytypestate.SourceYAMLComposed,
					State:   keytypestate.StateDisabled,
				}); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
				return restMatrixRuntime(t, paths)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths := storepaths.NewPaths(t.TempDir())
			keyring, active := genstoretest.MintFirstAtomic(t, paths, restTestPassphrase)
			keyring.Zero()
			paths = genstoretest.BindActive(t, paths, active)
			ir := tt.setup(t, paths)

			resp, svcErr := Service{}.KeyTypes(ir)
			if svcErr != nil {
				t.Fatalf("KeyTypes() error = %v", svcErr)
			}
			if got := keyTypesResponseContains(resp.KeyTypes, tt.keyType); got != tt.wantVisible {
				t.Fatalf("KeyTypes() contains %q = %v, want %v", tt.keyType, got, tt.wantVisible)
			}
		})
	}
}

func keyTypesResponseContains(items []signerapi.KeyTypeInfo, keyType string) bool {
	for _, item := range items {
		if item.KeyType == keyType {
			return true
		}
	}
	return false
}

// restMatrixRuntime is a signer runtime over paths with its store unlocked,
// so key type listings read the store's activation records.
func restMatrixRuntime(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
	t.Helper()
	ks := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(ks, paths, restTestPassphrase); err != nil {
		t.Fatalf("Unlock(): %v", err)
	}
	return productruntime.New(productruntime.Config{
		KeyStore: ks,
		KeyPaths: paths,
		NodeRole: noderole.RoleSigner,
	})
}

func registerRestGenericTemplateYAML(t *testing.T, yamlData []byte) {
	t.Helper()
	spec, err := generictemplate.ParseTemplateSpec(yamlData)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() error = %v", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
}

func restGenericMatrixTemplateYAML(family, displayName string) []byte {
	return []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: ` + family + `
version: 1
display_name: ` + displayName + `
valid_rekey_target: false
description: Test generic template
max_opcode_cost: 20000
parameters: []
runtime_args: []
teal: |
  #pragma version 8
  int 1
  return
`)
}

type restTestDSAProvider struct {
	keyType string
	bounded *composeddsa.HostProfile
}

func (p restTestDSAProvider) KeyType() string { return p.keyType }
func (p restTestDSAProvider) RoutingFamily() string {
	return strings.TrimSuffix(p.keyType, "-v1")
}
func (p restTestDSAProvider) Version() int         { return 1 }
func (p restTestDSAProvider) Category() string     { return lsigprovider.CategoryDSALsig }
func (p restTestDSAProvider) DisplayName() string  { return "REST Test DSA" }
func (p restTestDSAProvider) Description() string  { return "Test provider" }
func (p restTestDSAProvider) DisplayColor() string { return "" }
func (p restTestDSAProvider) CreationParams() []lsigprovider.ParameterDef {
	if p.bounded != nil && p.bounded.Cosigner != nil {
		return []lsigprovider.ParameterDef{{
			Name: hostmeta.CosignerPublicKeyParameter, Type: "bytes", Required: true,
			MaxLength: hostmeta.DefaultCosignerPublicKeySize * 2,
		}}
	}
	return nil
}
func (p restTestDSAProvider) ValidateCreationParams(map[string]string) error {
	return nil
}
func (p restTestDSAProvider) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }
func (p restTestDSAProvider) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	if p.bounded != nil {
		return lsigresource.HostOpcodeProfile(
			lsigresource.SingleTransactionOpcodeCeiling,
			lsigresource.SingleTransactionOpcodeCeiling,
			lsigresource.SingleTransactionOpcodeCeiling,
		)
	}
	return lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling)
}
func (p restTestDSAProvider) BuildArgs([]byte, map[string][]byte) ([][]byte, error) {
	return nil, nil
}
func (p restTestDSAProvider) CryptoSignatureSize() int { return 0 }
func (p restTestDSAProvider) MnemonicScheme() string   { return "bip39" }
func (p restTestDSAProvider) MnemonicWordCount() int   { return 24 }
func (p restTestDSAProvider) DeriveLsig(context.Context, []byte, map[string]string) ([]byte, string, error) {
	return nil, "", nil
}
func (p restTestDSAProvider) HostMetadata() *hostmeta.Metadata {
	if p.bounded == nil {
		return nil
	}
	metadata := &hostmeta.Metadata{
		Contract:               p.bounded.Contract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
		ArgumentLayout:         hostmeta.BaseArgumentLayout(hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}),
		Bounds:                 &hostmeta.Bounds{MaxFee: p.bounded.Bounds.MaxFee, Layer3Policy: hostmeta.Layer3PolicyCustom},
	}
	if p.bounded.Cosigner != nil {
		cosigner := *p.bounded.Cosigner
		cosigner.RequiredOn = append([]string(nil), p.bounded.Cosigner.RequiredOn...)
		metadata.Cosigner = &cosigner
		metadata.ArgumentLayout = append(metadata.ArgumentLayout, hostmeta.ArgumentSlot{
			Index: 1, Name: hostmeta.CosignerSignatureSlot, Source: hostmeta.ArgSourceCosigner,
			MaxSize: hostmeta.DefaultCosignerSignatureMaxSize,
			Paths:   hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden},
		})
	}
	for _, spendType := range p.bounded.Bounds.SpendEffects {
		metadata.Bounds.SpendEffects = append(metadata.Bounds.SpendEffects, string(spendType))
	}
	sort.Slice(metadata.Bounds.SpendEffects, func(i, j int) bool {
		return metadata.Bounds.SpendEffects[i] == string(txeffects.SpendEffectPay)
	})
	metadata.Rekey = p.bounded.Rekey
	return metadata
}

func TestServiceHealthShapesRuntimeState(t *testing.T) {
	locked := setupProductRuntime(t, false)
	resp := (Service{}).Health(locked)
	if resp.Status != "healthy" {
		t.Fatalf("Status = %q, want healthy", resp.Status)
	}
	if !resp.SignerLocked {
		t.Fatal("SignerLocked = false, want true")
	}

	unlocked := setupProductRuntime(t, true)
	resp = (Service{}).Health(unlocked)
	if resp.SignerLocked {
		t.Fatal("SignerLocked = true, want false")
	}
}

func TestServiceHealthDegradedWithoutIdentity(t *testing.T) {
	resp := (Service{}).Health(nil)
	if resp.Status != "degraded" {
		t.Fatalf("Status = %q, want degraded", resp.Status)
	}
	// A signer without a runtime cannot sign, so it answers locked, as
	// Status does.
	if !resp.SignerLocked {
		t.Fatal("SignerLocked = false, want true")
	}
}

func TestServiceLockedAndInternalErrors(t *testing.T) {
	locked := setupProductRuntime(t, false)
	if _, err := (Service{}).SignGroup(context.Background(), locked, signerapi.GroupSignRequest{}); err == nil || err.HTTPStatus() != 403 {
		t.Fatalf("SignGroup(locked) error = %#v, want forbidden", err)
	}
	if _, err := (Service{}).SignComponents(context.Background(), locked, signerapi.ComponentRequest{}); err == nil || err.HTTPStatus() != 403 {
		t.Fatalf("SignComponents(locked) error = %#v, want forbidden", err)
	}
	if _, err := (Service{}).Assemble(context.Background(), locked, signerapi.AssemblyRequest{}); err == nil || err.HTTPStatus() != 403 {
		t.Fatalf("Assemble(locked) error = %#v, want forbidden", err)
	}
	if _, err := (Service{}).Keys(locked); err == nil || err.HTTPStatus() != 403 {
		t.Fatalf("Keys(locked) error = %#v, want forbidden", err)
	}

	ir := setupProductRuntime(t, true)
	svc := Service{
		Deps: Dependencies{
			NewSigningService: func(*productruntime.Runtime) SigningService {
				return &stubSigningService{
					err: &signersigning.ServiceError{Kind: signersigning.ErrorUnavailable, Message: "no approver"},
				}
			},
		},
	}
	if _, err := svc.SignGroup(context.Background(), ir, signerapi.GroupSignRequest{}); err == nil || err.HTTPStatus() != 503 {
		t.Fatalf("SignGroup(service error) = %#v, want unavailable", err)
	}

	svc = Service{
		Deps: Dependencies{
			KeyAdmin: keyadmin.Service{Runtime: ir, GenerateGenericLSig: func(context.Context, string, map[string]string, keys.Provenance) (string, error) {
				return "", errors.New("boom")
			}},
		},
	}
	registerRestGenericTemplate(t)
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		_, saveErr := templatestore.SaveTemplateActive(genstoretest.Active(t, ir.KeyPaths()), restGenericTemplateYAML(), restGenericErrorKeyType, templatespec.TemplateTypeGeneric, mk)
		return saveErr
	}); err != nil {
		t.Fatalf("SaveTemplateActive(rest generic template) error = %v", err)
	}
	writeTemplateStateForRestTest(t, ir.KeyPaths(), restGenericErrorKeyType, templatespec.TemplateTypeGeneric, keytypestate.StateEnabled)
	_, genErr := svc.AdminGenerate(context.Background(), ir, auth.SystemProductAdminPrincipalID, signerapi.AdminGenerateRequest{KeyType: restGenericErrorKeyType})
	if genErr == nil || genErr.HTTPStatus() != 500 || genErr.Message != "key generation failed" {
		t.Fatalf("AdminGenerate(internal) = %#v, want 500 key generation failed", genErr)
	}
}

func TestServiceNodeRoleGatesEndpointRoles(t *testing.T) {
	signingOnly := setupProductRuntime(t, true)
	componentReq := signerapi.ComponentRequest{GroupBytesHex: []string{"5458"}, Targets: []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner}}}
	if _, err := (Service{}).SignComponents(context.Background(), signingOnly, componentReq); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "cosigner component signing") {
		t.Fatalf("SignComponents(cosigner kind in signer node) error = %#v, want forbidden node role error", err)
	}

	cosignerOnly := setupProductRuntimeWithRole(t, true, noderole.RoleCosigner)
	if _, err := (Service{}).SignGroup(context.Background(), cosignerOnly, signerapi.GroupSignRequest{}); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "account signing") {
		t.Fatalf("SignGroup(cosigner node) error = %#v, want forbidden node role error", err)
	}
	if _, err := (Service{}).Plan(cosignerOnly, signerapi.GroupSignRequest{}); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "planning") {
		t.Fatalf("Plan(cosigner node) error = %#v, want forbidden node role error", err)
	}
	baseReq := signerapi.ComponentRequest{GroupBytesHex: []string{"5458"}, Targets: []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: "ADDR"}}}
	if _, err := (Service{}).SignComponents(context.Background(), cosignerOnly, baseReq); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "account component signing") {
		t.Fatalf("SignComponents(base kind in cosigner node) error = %#v, want forbidden node role error", err)
	}
	if _, err := (Service{}).Assemble(context.Background(), cosignerOnly, signerapi.AssemblyRequest{}); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "cosigned assembly") {
		t.Fatalf("Assemble(cosigner node) error = %#v, want forbidden node role error", err)
	}

	for _, action := range []string{adminproto.RotatingRecoverActionStart, adminproto.RotatingRecoverActionCancel} {
		if _, err := (Service{}).RecoverRotating(context.Background(), cosignerOnly, adminproto.RotatingRecoverRequest{Account: "ADDR", Action: action}); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "rotating account recovery") {
			t.Fatalf("RecoverRotating(%s, cosigner node) error = %#v, want forbidden node role error", action, err)
		}
	}

	unknownRole := setupProductRuntimeWithRole(t, true, noderole.Role("unknown"))
	if _, err := (Service{}).Plan(unknownRole, signerapi.GroupSignRequest{}); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "unknown node role") {
		t.Fatalf("Plan(unknown node role) error = %#v, want fail-closed unknown role error", err)
	}
	if _, err := (Service{}).SignComponents(context.Background(), unknownRole, componentReq); err == nil || err.HTTPStatus() != 403 || !strings.Contains(err.Message, "unknown node role") {
		t.Fatalf("SignComponents(unknown node role) error = %#v, want fail-closed unknown role error", err)
	}
}

func registerRestGenericTemplate(t *testing.T) {
	t.Helper()
	spec := &generictemplate.TemplateSpec{
		BaseTemplateSpec: templatespec.BaseTemplateSpec{
			Publisher:   "test",
			Family:      "generic-rest-error",
			Version:     1,
			DisplayName: "Generic Rest Error",
		},
		TemplateMode: "generated",
		TEAL:         "#pragma version 8\nint 1\nreturn",
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec(rest generic template) error = %v", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
}

func restGenericTemplateYAML() []byte {
	return []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: generic-rest-error
version: 1
display_name: Generic Rest Error
valid_rekey_target: false
description: Test generic rest template
max_opcode_cost: 20000
parameters: []
runtime_args: []
teal: |
  #pragma version 8
  int 1
  return
`)
}

// /keys answers with the list only when no lock came while it was built: a
// lock, or a lock and an unlock, between the unlock check and the end of the
// build empties the published keys, so the answer is the locked one, not a
// complete-looking list with no keys. A signer unlocked throughout with no
// keys still answers with an empty list.
func TestKeysAnswersLockedWhenALockCameDuringTheBuild(t *testing.T) {
	ir := setupProductRuntime(t, true)
	lockGen := ir.LockGeneration()
	if resp, err := keysAnswer(ir, lockGen, []signerapi.KeyInfo{}); err != nil || len(resp.Keys) != 0 {
		t.Fatalf("keysAnswer(unlocked, empty) = %+v, %v; want an empty list", resp, err)
	}
	if resp, err := (Service{}).Keys(ir); err != nil || len(resp.Keys) != 0 {
		t.Fatalf("Keys(unlocked, no keys) = %+v, %v; want no keys", resp, err)
	}

	list := (Service{}).BuildKeyInfoList(ir)
	ir.Lock()
	resp, err := keysAnswer(ir, lockGen, list)
	if err == nil || err.Kind != svcerr.KindLocked || err.HTTPStatus() != 403 || resp != nil {
		t.Fatalf("keysAnswer(locked during the build) = %+v, %#v; want the locked answer", resp, err)
	}
	if _, locked := (Service{}).Keys(ir); locked == nil || locked.Kind != err.Kind || locked.HTTPStatus() != err.HTTPStatus() || locked.Message != err.Message {
		t.Fatalf("the answer differs from a locked signer's: %#v and %#v", err, locked)
	}

	ir.SetUnlocked()
	if _, err := keysAnswer(ir, lockGen, list); err == nil || err.Kind != svcerr.KindLocked {
		t.Fatalf("keysAnswer(locked and unlocked during the build) error = %#v, want the locked answer", err)
	}
}
