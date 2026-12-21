// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package hostmeta

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/witness"
)

func TestMetadataValidateRejectsInvalidContracts(t *testing.T) {
	base := Metadata{
		Contract:               Bounded2Contract,
		BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{64}},
		ArgumentLayout:         BaseArgumentLayout(SignatureArgLayout{Count: 1, MaxSizes: []int{64}}),
		Bounds:                 &Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyCustom},
		Rekey:                  RekeyRefused,
	}
	tests := []struct {
		name   string
		mutate func(*Metadata)
		want   string
	}{
		{name: "derived args", mutate: func(m *Metadata) { m.DerivedArgs = []DerivedArg{{Name: "proof", Kind: "unknown"}} }, want: "invalid derived arg"},
		{name: "runtime args", mutate: func(m *Metadata) { m.RuntimeArgs = []RuntimeArg{{Name: "proof"}} }, want: "invalid runtime arg"},
		{name: "unknown spend", mutate: func(m *Metadata) { m.Bounds.SpendEffects = []string{"appl"} }, want: "unsupported spend effect"},
		{name: "duplicate spend", mutate: func(m *Metadata) { m.Bounds.SpendEffects = []string{"pay", "pay"} }, want: "duplicate spend effect"},
		{name: "no fee ceiling", mutate: func(m *Metadata) { m.Bounds.MaxFee = nil }, want: "requires max_fee"},
		{name: "fee ceiling above the wire limit", mutate: func(m *Metadata) { m.Bounds.MaxFee = new(uint64(9007199254740992)) }, want: "max_fee 9007199254740992 is above 9007199254740991, the largest value every client reads exactly"},
		{name: "largest uint64 fee ceiling", mutate: func(m *Metadata) { m.Bounds.MaxFee = new(uint64(math.MaxUint64)) }, want: "max_fee 18446744073709551615 is above 9007199254740991, the largest value every client reads exactly"},
		{name: "unknown Layer-3 policy", mutate: func(m *Metadata) { m.Bounds.Layer3Policy = "open" }, want: "layer3_policy"},
		{name: "Merkle policy without proof", mutate: func(m *Metadata) { m.Bounds.Layer3Policy = Layer3PolicyMerkleAllowlist }, want: "exactly one"},
		{name: "missing rekey setting", mutate: func(m *Metadata) { m.Rekey = "" }, want: `unsupported rekey setting ""`},
		{name: "unknown rekey setting", mutate: func(m *Metadata) { m.Rekey = "admin_key" }, want: `unsupported rekey setting "admin_key"`},
		// The contract follows the capability: keyreg is bounded3's alone, and
		// bounded3 always has it.
		{name: "bounded2 with keyreg", mutate: func(m *Metadata) { m.Bounds.SpendEffects = []string{"pay", "keyreg"} }, want: `unsupported spend effect "keyreg"`},
		{name: "bounded2 with a keyreg ceiling", mutate: func(m *Metadata) { m.Bounds.KeyregMaxFee = new(uint64(2_000_000)) }, want: "bounded2 has no keyreg_max_fee"},
		{name: "bounded3 without keyreg", mutate: func(m *Metadata) { m.Contract = Bounded3Contract }, want: "bounded3 requires the keyreg spend effect"},
		{name: "bounded3 keyreg ceiling above the wire limit", mutate: func(m *Metadata) {
			m.Contract, m.Bounds.SpendEffects, m.Bounds.KeyregMaxFee = Bounded3Contract, []string{"keyreg"}, new(uint64(9007199254740992))
		}, want: "keyreg_max_fee 9007199254740992 is above"},
		{name: "unknown bounded contract", mutate: func(m *Metadata) { m.Contract = "bounded4" }, want: "bounded4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := Clone(&base)
			tt.mutate(metadata)
			if err := metadata.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// Durable validation checks structure only. A combination that may not be wise
// is the user's to choose, and must load: a refused account that can never send
// its ALGO or an asset it opts into.
func TestMetadataValidateAcceptsTheUsersChoice(t *testing.T) {
	base := Metadata{
		Contract:               Bounded2Contract,
		BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{64}},
		ArgumentLayout:         BaseArgumentLayout(SignatureArgLayout{Count: 1, MaxSizes: []int{64}}),
		Bounds:                 &Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyCustom},
		Rekey:                  RekeyRefused,
	}
	for name, mutate := range map[string]func(*Metadata){
		"refused without pay":          func(m *Metadata) { m.Bounds.SpendEffects = []string{"axfer"} },
		"refused opt-in without axfer": func(m *Metadata) { m.Bounds.SpendEffects = []string{"pay", "asset_opt_in"} },
		// The fee ceiling is the user's: the only cap is what the wire carries, and
		// zero is a value.
		"fee ceiling above 10,000": func(m *Metadata) { m.Bounds.MaxFee = new(uint64(10_001)) },
		"fee ceiling of 20,000":    func(m *Metadata) { m.Bounds.MaxFee = new(uint64(20_000)) },
		"largest fee ceiling":      func(m *Metadata) { m.Bounds.MaxFee = new(uint64(9007199254740991)) },
		"zero fee ceiling":         func(m *Metadata) { m.Bounds.MaxFee = new(uint64(0)) },
		// bounded3's ceilings are each optional, and keyreg alone is a choice.
		"bounded3 with no ceiling": func(m *Metadata) {
			m.Contract, m.Bounds.SpendEffects, m.Bounds.MaxFee = Bounded3Contract, []string{"pay", "keyreg"}, nil
		},
		"bounded3 with a transfer ceiling": func(m *Metadata) {
			m.Contract, m.Bounds.SpendEffects = Bounded3Contract, []string{"pay", "axfer", "asset_opt_in", "keyreg"}
		},
		"bounded3 with a keyreg ceiling": func(m *Metadata) {
			m.Contract, m.Bounds.SpendEffects, m.Bounds.MaxFee, m.Bounds.KeyregMaxFee = Bounded3Contract, []string{"keyreg"}, nil, new(uint64(0))
		},
		"bounded3 with both ceilings": func(m *Metadata) {
			m.Contract, m.Bounds.SpendEffects, m.Bounds.KeyregMaxFee = Bounded3Contract, []string{"axfer", "keyreg"}, new(uint64(2_010_000))
		},
	} {
		t.Run(name, func(t *testing.T) {
			metadata := Clone(&base)
			mutate(metadata)
			if err := metadata.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestMetadataValidateCombinedLayer3Policies(t *testing.T) {
	layout := SignatureArgLayout{Count: 1, MaxSizes: []int{64}}
	proof := DerivedArg{Name: "merkle_proof", Kind: DerivedArgMerkleProof, Parameter: "recipients", MaxSize: MerkleProofSize}
	metadata := func(policy string, derived ...DerivedArg) *Metadata {
		slots := BaseArgumentLayout(layout)
		for _, arg := range derived {
			slots = append(slots, ArgumentSlot{
				Index: len(slots), Name: arg.Name, Source: ArgSourceDerived, MaxSize: arg.MaxSize,
				Paths: ArgumentPathMask{Spend: ArgOptional, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden},
			})
		}
		return &Metadata{
			Contract: Bounded2Contract, BaseSignatureArgLayout: layout, ArgumentLayout: slots,
			Bounds: &Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: policy}, Rekey: RekeyRefused, DerivedArgs: derived,
		}
	}
	withRuntimeArg := func(input *Metadata) *Metadata {
		input.RuntimeArgs = []RuntimeArg{{Name: "extra", Type: "bytes", Required: true, MaxSize: 8}}
		input.ArgumentLayout = append(input.ArgumentLayout, ArgumentSlot{
			Index: len(input.ArgumentLayout), Name: "extra", Source: ArgSourceRuntime, MaxSize: 8,
			Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden},
		})
		return input
	}
	for _, test := range []struct {
		name    string
		input   *Metadata
		wantErr string
	}{
		{name: "fixed", input: metadata(Layer3PolicyFixedAllowlistCustom)},
		{name: "merkle", input: metadata(Layer3PolicyMerkleAllowlistCustom, proof)},
		{name: "fixed takes no proof", input: metadata(Layer3PolicyFixedAllowlistCustom, proof), wantErr: "must not declare derived arguments"},
		{name: "merkle needs a proof", input: metadata(Layer3PolicyMerkleAllowlistCustom), wantErr: "requires exactly one derived"},
		{name: "vocabulary stays closed", input: metadata("none_custom"), wantErr: "unsupported bounded2 layer3_policy"},
		// The framework timelock is gone; its stored names no longer load.
		{name: "a timelock name is not in the vocabulary", input: metadata("timelock"), wantErr: "unsupported bounded2 layer3_policy"},
		{name: "none takes no runtime argument", input: withRuntimeArg(metadata(Layer3PolicyNone)), wantErr: "must not declare runtime arguments"},
		{name: "combined allowlist keeps its runtime argument", input: withRuntimeArg(metadata(Layer3PolicyFixedAllowlistCustom))},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.input.ValidateProfile()
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateProfile() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("ValidateProfile() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestMetadataArgumentLayoutPathSizes(t *testing.T) {
	metadata := &Metadata{
		Contract:               Bounded2Contract,
		BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{64}},
		Bounds:                 &Bounds{SpendEffects: []string{SpendEffectPay}, MaxFee: new(uint64(2_000)), Layer3Policy: Layer3PolicyCustom},
		Rekey:                  RekeySpendingKey,
		DerivedArgs:            []DerivedArg{{Name: "proof", Kind: DerivedArgMerkleProof, Parameter: "recipients", MaxSize: MerkleProofSize}},
		RuntimeArgs:            []RuntimeArg{{Name: "preimage", Type: "bytes", Required: true, ByteLength: 32, MaxSize: 32}},
		ArgumentLayout: []ArgumentSlot{
			{Index: 0, Name: "base_signature_0", Source: ArgSourceBaseSignature, MaxSize: 64, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgRequired, ListedRekey: ArgRequired}},
			{Index: 1, Name: "proof", Source: ArgSourceDerived, MaxSize: MerkleProofSize, Paths: ArgumentPathMask{Spend: ArgOptional, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden}},
			{Index: 2, Name: "preimage", Source: ArgSourceRuntime, MaxSize: 32, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden}},
		},
	}
	if err := metadata.ValidateProfile(); err != nil {
		t.Fatalf("ValidateProfile() error = %v", err)
	}
	if got, want := metadata.ArgumentBytesForPath(PathSpend), 64+MerkleProofSize+32; got != want {
		t.Fatalf("spend argument bytes = %d, want %d", got, want)
	}
	if got, want := metadata.ArgumentBytesForPath(PathSpendingRekey), 64; got != want {
		t.Fatalf("spending-rekey argument bytes = %d, want %d", got, want)
	}
	// bounded1's admin_rekey path is gone: it names no path, so it has no bytes.
	if got := metadata.ArgumentBytesForPath("admin_rekey"); got != 0 {
		t.Fatalf("admin_rekey argument bytes = %d, want 0", got)
	}
}

func TestMetadataValidateCosignerAuthorization(t *testing.T) {
	publicKey := bytes.Repeat([]byte{0x6b}, DefaultCosignerPublicKeySize)
	componentKeyID, err := witness.ID(DefaultCosignerComponentKeyType, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	metadata := &Metadata{
		Contract:               Bounded2Contract,
		BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
		Bounds:                 &Bounds{SpendEffects: []string{SpendEffectPay}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyCustom},
		Rekey:                  RekeyRefused,
		Cosigner: &CosignerAuthorization{
			Contract: CosignerContractV2, ComponentKeyType: DefaultCosignerComponentKeyType,
			PublicKeyHex: hex.EncodeToString(publicKey), ComponentKeyID: componentKeyID,
			SignatureMaxSize: DefaultCosignerSignatureMaxSize, RequiredOn: []string{PathSpend},
		},
		ArgumentLayout: []ArgumentSlot{
			{Index: 0, Name: "base_signature_0", Source: ArgSourceBaseSignature, MaxSize: 1280, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgRequired, ListedRekey: ArgRequired}},
			{Index: 1, Name: CosignerSignatureSlot, Source: ArgSourceCosigner, MaxSize: DefaultCosignerSignatureMaxSize, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden}},
		},
	}
	if err := metadata.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if got, want := metadata.ArgumentBytesForPath(PathSpend), 1280+DefaultCosignerSignatureMaxSize; got != want {
		t.Fatalf("spend argument bytes = %d, want %d", got, want)
	}
	if got, want := metadata.ArgumentBytesForPath(PathSpendingRekey), 1280; got != want {
		t.Fatalf("spending-rekey argument bytes = %d, want %d", got, want)
	}

	cloned := Clone(metadata)
	if !metadata.Equal(cloned) || cloned.Cosigner == metadata.Cosigner {
		t.Fatalf("Clone() did not deep-copy cosigner metadata: %#v", cloned.Cosigner)
	}
	cloned.Cosigner.RequiredOn[0] = PathSpendingRekey
	if metadata.Equal(cloned) {
		t.Fatal("cosigner RequiredOn change not detected")
	}

	badID := Clone(metadata)
	badID.Cosigner.ComponentKeyID = strings.Repeat("A", len(componentKeyID))
	if err := badID.Validate(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Validate() error = %v, want cosigner key-ID mismatch", err)
	}
	badPath := Clone(metadata)
	badPath.Cosigner.RequiredOn = []string{PathSpendingRekey}
	if err := badPath.ValidateProfile(); err == nil || !strings.Contains(err.Error(), "exactly [spend] with rekey refused") {
		t.Fatalf("ValidateProfile() error = %v, want path rejection", err)
	}
	// A cosigned spending-key rekey needs the cosigner on that path too, in the
	// record and in the slot's mask.
	spendingRekey := Clone(metadata)
	spendingRekey.Rekey = RekeySpendingKey
	if err := spendingRekey.ValidateProfile(); err == nil || !strings.Contains(err.Error(), "[spend, spending_rekey] or [spending_rekey] with rekey spending_key") {
		t.Fatalf("ValidateProfile() error = %v, want the cosigned rekey's required_on", err)
	}
	spendingRekey.Cosigner.RequiredOn = CosignerRequiredOn(RekeySpendingKey)
	if err := spendingRekey.ValidateProfile(); err == nil || !strings.Contains(err.Error(), "cosigner's required_on paths") {
		t.Fatalf("ValidateProfile() error = %v, want the cosigner slot's mask", err)
	}
	spendingRekey.ArgumentLayout[1].Paths = CosignerSlotPaths(spendingRekey.Cosigner)
	if err := spendingRekey.Validate(); err != nil {
		t.Fatalf("cosigned spending-key rekey: Validate() error = %v", err)
	}
	if got, want := spendingRekey.ArgumentBytesForPath(PathSpendingRekey), 1280+DefaultCosignerSignatureMaxSize; got != want {
		t.Fatalf("cosigned spending-rekey argument bytes = %d, want %d", got, want)
	}

	// Rekey-only cosigning: required_on is [spending_rekey] with spending_key rekey,
	// so spends exclude the cosigner signature and spending rekeys include it.
	rekeyOnly := Clone(spendingRekey)
	rekeyOnly.Cosigner.RequiredOn = []string{PathSpendingRekey}
	rekeyOnly.ArgumentLayout[1].Paths = CosignerSlotPaths(rekeyOnly.Cosigner)
	if err := rekeyOnly.Validate(); err != nil {
		t.Fatalf("rekey-only cosigner: Validate() error = %v", err)
	}
	if rekeyOnly.Cosigner.RequiresPath(PathSpend) || !rekeyOnly.Cosigner.RequiresPath(PathSpendingRekey) || rekeyOnly.Cosigner.RequiresPath(PathListedRekey) {
		t.Fatalf("rekey-only RequiresPath unexpected: %+v", rekeyOnly.Cosigner.RequiredOn)
	}
	if got, want := rekeyOnly.ArgumentBytesForPath(PathSpend), 1280; got != want {
		t.Fatalf("rekey-only spend argument bytes = %d, want %d", got, want)
	}
	if got, want := rekeyOnly.ArgumentBytesForPath(PathSpendingRekey), 1280+DefaultCosignerSignatureMaxSize; got != want {
		t.Fatalf("rekey-only spending-rekey argument bytes = %d, want %d", got, want)
	}
	if got, want := rekeyOnly.ArgumentBytesForPath(PathListedRekey), 1280; got != want {
		t.Fatalf("rekey-only listed-rekey argument bytes = %d, want %d", got, want)
	}

	// Refused combinations for ValidateCosignerAuthorizationProfile.
	for _, tc := range []struct {
		name       string
		rekey      RekeySetting
		requiredOn []string
	}{
		{name: "rekey_only with refused", rekey: RekeyRefused, requiredOn: []string{PathSpendingRekey}},
		{name: "spend_only with spending_key", rekey: RekeySpendingKey, requiredOn: []string{PathSpend}},
		{name: "empty required_on", rekey: RekeySpendingKey, requiredOn: nil},
		{name: "listed_rekey in required_on", rekey: RekeySpendingKey, requiredOn: []string{PathSpend, PathListedRekey}},
		{name: "reversed order", rekey: RekeySpendingKey, requiredOn: []string{PathSpendingRekey, PathSpend}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Clone(rekeyOnly).Cosigner
			c.RequiredOn = tc.requiredOn
			if err := ValidateCosignerAuthorizationProfile(c, tc.rekey); err == nil {
				t.Fatalf("ValidateCosignerAuthorizationProfile(%v, %s) = nil, want error", tc.requiredOn, tc.rekey)
			}
		})
	}
}

func TestMetadataEqual(t *testing.T) {
	base := func() *Metadata {
		return &Metadata{
			Contract:               Bounded2Contract,
			BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
			ArgumentLayout:         BaseArgumentLayout(SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}),
			Bounds:                 &Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(5000)), Layer3Policy: Layer3PolicyCustom},
			Rekey:                  RekeySpendingKey,
		}
	}

	if !base().Equal(base()) {
		t.Fatal("identical metadata records compare unequal")
	}

	// nil and empty slices must compare equal: JSON-decoded records carry nil,
	// Clone-normalized records carry empty.
	jsonLike := base()
	jsonLike.RuntimeArgs = nil
	cloned := Clone(base())
	if !jsonLike.Equal(cloned) {
		t.Fatal("nil vs Clone-normalized empty slices compare unequal")
	}

	changed := base()
	changed.Bounds.MaxFee = new(uint64(4999))
	if base().Equal(changed) {
		t.Fatal("MaxFee change not detected")
	}
	// bounded3's keyreg ceiling: a set one differs from none, and from another.
	keyreg := func(fee *uint64) *Metadata {
		m := base()
		m.Contract, m.Bounds.SpendEffects, m.Bounds.KeyregMaxFee = Bounded3Contract, []string{"pay", "keyreg"}, fee
		return m
	}
	if !keyreg(new(uint64(2_010_000))).Equal(keyreg(new(uint64(2_010_000)))) {
		t.Fatal("identical keyreg ceilings compare unequal")
	}
	if keyreg(nil).Equal(keyreg(new(uint64(0)))) || keyreg(new(uint64(2_010_000))).Equal(keyreg(new(uint64(2_010_001)))) {
		t.Fatal("KeyregMaxFee change not detected")
	}
	changed = base()
	changed.Bounds.SpendEffects = []string{"axfer"}
	if base().Equal(changed) {
		t.Fatal("SpendEffects change not detected")
	}
	changed = base()
	changed.Bounds.Layer3Policy = Layer3PolicyNone
	if base().Equal(changed) {
		t.Fatal("Layer3Policy change not detected")
	}
	changed = base()
	changed.Bounds = nil
	if base().Equal(changed) || changed.Equal(base()) {
		t.Fatal("missing bounds not detected")
	}
	// A clone owns its bounds: changing one must not reach the other.
	original := base()
	copied := Clone(original)
	copied.Bounds.SpendEffects[0] = "axfer"
	*copied.Bounds.MaxFee = 1
	if original.Bounds.SpendEffects[0] != "pay" || *original.Bounds.MaxFee != 5000 {
		t.Fatal("a clone shares its bounds with the original")
	}
	original = keyreg(new(uint64(2_010_000)))
	copied = Clone(original)
	if copied.Bounds.KeyregMaxFee == nil || *copied.Bounds.KeyregMaxFee != 2_010_000 {
		t.Fatalf("a clone's keyreg ceiling = %v, want 2010000", copied.Bounds.KeyregMaxFee)
	}
	*copied.Bounds.KeyregMaxFee = 1
	if *original.Bounds.KeyregMaxFee != 2_010_000 {
		t.Fatal("a clone shares its keyreg ceiling with the original")
	}
	if Clone(keyreg(nil)).Bounds.KeyregMaxFee != nil {
		t.Fatal("a clone gains a keyreg ceiling")
	}
	changed = base()
	changed.Rekey = RekeyRefused
	if base().Equal(changed) {
		t.Fatal("Rekey change not detected")
	}
	changed = base()
	changed.ArgumentLayout[0].Paths.Spend = ArgForbidden
	if base().Equal(changed) {
		t.Fatal("ArgumentLayout change not detected")
	}
	var nilMeta *Metadata
	if nilMeta.Equal(base()) || base().Equal(nilMeta) {
		t.Fatal("nil vs non-nil compare equal")
	}
	if !nilMeta.Equal(nil) {
		t.Fatal("nil vs nil compare unequal")
	}
}

// TestMetadataEqualCoversAllFields forces Equal to be updated when the
// Metadata struct grows a field: bump the count only alongside Equal.
func TestMetadataEqualCoversAllFields(t *testing.T) {
	if n := reflect.TypeOf(Metadata{}).NumField(); n != 9 {
		t.Fatalf("Metadata has %d fields; update Equal and this count together", n)
	}
	if n := reflect.TypeOf(Bounds{}).NumField(); n != 4 {
		t.Fatalf("Bounds has %d fields; update equalBounds, CloneBounds and this count together", n)
	}
}

func listMetadata() *Metadata {
	layout := SignatureArgLayout{Count: 1, MaxSizes: []int{64}}
	slots := BaseArgumentLayout(layout)
	slots = append(slots, ArgumentSlot{
		Index: 1, Name: "rekey_list_proof", Source: ArgSourceDerived, MaxSize: RekeyListProofSize,
		Paths: ArgumentPathMask{Spend: ArgForbidden, SpendingRekey: ArgForbidden, ListedRekey: ArgRequired},
	})
	return &Metadata{
		Contract: Bounded2Contract, BaseSignatureArgLayout: layout, ArgumentLayout: slots,
		Bounds: &Bounds{SpendEffects: []string{"axfer"}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyCustom}, Rekey: RekeyRefused,
		RekeyList:   &RekeyList{Contract: RekeyListContractV1, Depth: 4, RootHex: strings.Repeat("ab", 32)},
		DerivedArgs: []DerivedArg{{Name: "rekey_list_proof", Kind: DerivedArgRekeyListProof, Parameter: RekeyListEntriesParameter, MaxSize: RekeyListProofSize}},
	}
}

// A listed address is a way out, so "only these" needs no pay to hold assets.
// The list must be at the contract's depth, with its one proof slot used on the
// listed rekey alone.
func TestMetadataValidateRekeyList(t *testing.T) {
	if err := listMetadata().Validate(); err != nil {
		t.Fatalf("valid list metadata: %v", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Metadata)
		want   string
	}{
		// Plus cosigned needs the cosigner: alone, the spending key already rekeys
		// anywhere.
		{"spending-key rekey without a cosigner", func(m *Metadata) { m.Rekey = RekeySpendingKey }, "(plus_cosigned) needs a cosigner"},
		{"unknown contract", func(m *Metadata) { m.RekeyList.Contract = "rekey_list2" }, "unsupported rekey-to list contract"},
		{"other depth", func(m *Metadata) { m.RekeyList.Depth = 16 }, "depth 16, want 4"},
		{"bad root", func(m *Metadata) { m.RekeyList.RootHex = "ab" }, "expected 32 bytes"},
		{"upper-case root", func(m *Metadata) { m.RekeyList.RootHex = strings.Repeat("AB", 32) }, "lowercase hex"},
		// A stored account's root is what every listed rekey is checked against.
		{"stored without a root", func(m *Metadata) { m.RekeyList.RootHex = "" }, "rekey-to list root must be non-empty"},
		{"no proof", func(m *Metadata) { m.DerivedArgs = nil; m.ArgumentLayout = m.ArgumentLayout[:1] }, "exactly one rekey-list proof"},
		{"proof over another parameter", func(m *Metadata) { m.DerivedArgs[0].Parameter = "recipients" }, "needs the rekey-to list"},
		{"proof without a list", func(m *Metadata) { m.RekeyList = nil }, "needs the rekey-to list"},
		{"proof on the spend path", func(m *Metadata) { m.ArgumentLayout[1].Paths.Spend = ArgOptional }, "path rules"},
		{"base signature skips the listed rekey", func(m *Metadata) { m.ArgumentLayout[0].Paths.ListedRekey = ArgForbidden }, "required on every path"},
	} {
		t.Run(test.name, func(t *testing.T) {
			metadata := listMetadata()
			test.mutate(metadata)
			if err := metadata.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want %q", err, test.want)
			}
		})
	}
	// Without its list the same account can never send its ALGO; that is the
	// user's choice, and it validates.
	bare := listMetadata()
	bare.RekeyList, bare.DerivedArgs, bare.ArgumentLayout = nil, nil, bare.ArgumentLayout[:1]
	if err := bare.Validate(); err != nil {
		t.Fatalf("a bare refused assets-only account: error = %v", err)
	}
	if !listMetadata().Equal(listMetadata()) || listMetadata().Equal(bare) {
		t.Fatal("Equal ignores the rekey-to list")
	}
	declaration, err := listMetadata().Declaration()
	if err != nil || !declaration.RekeyList {
		t.Fatalf("declaration %+v, %v", declaration, err)
	}
}

// cosignedListMetadata is listMetadata with a cosigner, under the given rekey
// setting: only these (refused) or plus cosigned (spending key).
func cosignedListMetadata(t *testing.T, rekey RekeySetting) *Metadata {
	t.Helper()
	publicKey := bytes.Repeat([]byte{0x6b}, DefaultCosignerPublicKeySize)
	componentKeyID, err := witness.ID(DefaultCosignerComponentKeyType, publicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	metadata := listMetadata()
	metadata.Rekey = rekey
	metadata.Cosigner = &CosignerAuthorization{
		Contract: CosignerContractV2, ComponentKeyType: DefaultCosignerComponentKeyType,
		PublicKeyHex: hex.EncodeToString(publicKey), ComponentKeyID: componentKeyID,
		SignatureMaxSize: DefaultCosignerSignatureMaxSize, RequiredOn: CosignerRequiredOn(rekey),
	}
	metadata.ArgumentLayout = append(metadata.ArgumentLayout, ArgumentSlot{
		Index: 2, Name: CosignerSignatureSlot, Source: ArgSourceCosigner, MaxSize: DefaultCosignerSignatureMaxSize,
		Paths: CosignerSlotPaths(metadata.Cosigner),
	})
	return metadata
}

// A cosigned account takes a list both ways. Under only these the cosigner signs
// spends alone; under plus cosigned it also signs every unlisted rekey. Neither
// asks it for a listed rekey, so the proof and the cosigner never share a path.
func TestMetadataValidateCosignedRekeyLists(t *testing.T) {
	for _, test := range []struct {
		rekey        RekeySetting
		spendingRule string
	}{
		{RekeyRefused, ArgForbidden},
		{RekeySpendingKey, ArgRequired},
	} {
		metadata := cosignedListMetadata(t, test.rekey)
		if err := metadata.Validate(); err != nil {
			t.Fatalf("rekey %s: Validate() error = %v", test.rekey, err)
		}
		cosignerSlot := metadata.ArgumentLayout[2]
		if cosignerSlot.Paths.Spend != ArgRequired || cosignerSlot.Paths.SpendingRekey != test.spendingRule || cosignerSlot.Paths.ListedRekey != ArgForbidden {
			t.Fatalf("rekey %s: cosigner mask %+v", test.rekey, cosignerSlot.Paths)
		}
		if got, want := metadata.ArgumentBytesForPath(PathListedRekey), 64+RekeyListProofSize; got != want {
			t.Fatalf("rekey %s: listed-rekey bytes = %d, want %d (no cosigner)", test.rekey, got, want)
		}
		asked := cosignedListMetadata(t, test.rekey)
		asked.ArgumentLayout[2].Paths.ListedRekey = ArgRequired
		if err := asked.Validate(); err == nil || !strings.Contains(err.Error(), "required_on paths") {
			t.Fatalf("rekey %s: a cosigner on the listed rekey: error = %v", test.rekey, err)
		}
	}
	// The record names the cosigned rekey, so a plus-cosigned account that
	// leaves it out is refused rather than read as only these.
	plus := cosignedListMetadata(t, RekeySpendingKey)
	plus.Cosigner.RequiredOn = []string{PathSpend}
	if err := plus.Validate(); err == nil || !strings.Contains(err.Error(), "[spend, spending_rekey] or [spending_rekey]") {
		t.Fatalf("plus cosigned with a spend-only cosigner: error = %v", err)
	}
	// Rekey-only on plus_cosigned is valid when the slot mask matches.
	plus.Cosigner.RequiredOn = []string{PathSpendingRekey}
	plus.ArgumentLayout[2].Paths = CosignerSlotPaths(plus.Cosigner)
	if err := plus.Validate(); err != nil {
		t.Fatalf("plus cosigned with rekey-only cosigner: Validate() error = %v", err)
	}
	if got, want := plus.ArgumentBytesForPath(PathSpend), 64; got != want {
		t.Fatalf("plus cosigned rekey-only spend bytes = %d, want %d", got, want)
	}
	if got, want := plus.ArgumentBytesForPath(PathSpendingRekey), 64+DefaultCosignerSignatureMaxSize; got != want {
		t.Fatalf("plus cosigned rekey-only spending-rekey bytes = %d, want %d", got, want)
	}
	if got, want := plus.ArgumentBytesForPath(PathListedRekey), 64+RekeyListProofSize; got != want {
		t.Fatalf("plus cosigned rekey-only listed-rekey bytes = %d, want %d", got, want)
	}
}

// A plain host has no bounds at all, so it cannot state a host rule: there is
// no fee ceiling, spend-effect list or Layer 3 policy to set. Without a Layer
// 3 it is held to the rules of none. Its overlays are optional.
func TestMetadataValidatePlainHost(t *testing.T) {
	publicKey := bytes.Repeat([]byte{0x6b}, DefaultCosignerPublicKeySize)
	componentKeyID, err := witness.ID(DefaultCosignerComponentKeyType, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	plain := func() *Metadata {
		return &Metadata{
			Contract:               PlainContract,
			BaseSignatureArgLayout: SignatureArgLayout{Count: 1, MaxSizes: []int{1280}},
			Rekey:                  RekeyRefused,
			Cosigner: &CosignerAuthorization{
				Contract: CosignerContractV2, ComponentKeyType: DefaultCosignerComponentKeyType,
				PublicKeyHex: hex.EncodeToString(publicKey), ComponentKeyID: componentKeyID,
				SignatureMaxSize: DefaultCosignerSignatureMaxSize, RequiredOn: []string{PathSpend},
			},
			ArgumentLayout: []ArgumentSlot{
				{Index: 0, Name: "base_signature_0", Source: ArgSourceBaseSignature, MaxSize: 1280, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgRequired, ListedRekey: ArgRequired}},
				{Index: 1, Name: CosignerSignatureSlot, Source: ArgSourceCosigner, MaxSize: DefaultCosignerSignatureMaxSize, Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden}},
			},
		}
	}
	if err := plain().Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Metadata)
		want   string
	}{
		{"bounds", func(m *Metadata) {
			m.Bounds = &Bounds{SpendEffects: []string{SpendEffectPay}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyNone}
		}, "plain1 has no host rules: bounds must be absent"},
		{"empty bounds", func(m *Metadata) { m.Bounds = &Bounds{} }, "plain1 has no host rules: bounds must be absent"},
		// Laid out correctly, so that only the missing Layer 3 refuses them.
		{"a runtime argument", func(m *Metadata) {
			m.Cosigner, m.ArgumentLayout = nil, m.ArgumentLayout[:1]
			m.RuntimeArgs = []RuntimeArg{{Name: "preimage", Type: "bytes", MaxSize: 32}}
			m.ArgumentLayout = append(m.ArgumentLayout, ArgumentSlot{
				Index: 1, Name: "preimage", Source: ArgSourceRuntime, MaxSize: 32,
				Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden},
			})
		}, "none must not declare runtime arguments"},
		{"a recipient proof", func(m *Metadata) {
			m.Cosigner, m.ArgumentLayout = nil, m.ArgumentLayout[:1]
			m.DerivedArgs = []DerivedArg{{Name: "recipient_proof", Kind: DerivedArgMerkleProof, Parameter: "recipients", MaxSize: MerkleProofSize}}
			m.ArgumentLayout = append(m.ArgumentLayout, ArgumentSlot{
				Index: 1, Name: "recipient_proof", Source: ArgSourceDerived, MaxSize: MerkleProofSize,
				Paths: ArgumentPathMask{Spend: ArgOptional, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden},
			})
		}, "none must not declare derived arguments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := plain()
			tc.mutate(metadata)
			if err := metadata.ValidateProfile(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateProfile() error = %v, want %q", err, tc.want)
			}
		})
	}

	// A plain host writes no bounds object, so no fee ceiling, zero or otherwise.
	encoded, err := json.Marshal(Clone(plain()))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"bounds", "max_fee", "spend_effects", "layer3_policy"} {
		if strings.Contains(string(encoded), field) {
			t.Fatalf("plain metadata encodes %s: %s", field, encoded)
		}
	}
	// The bounded contract is the one that needs them, whole.
	bounded := plain()
	bounded.Contract = Bounded2Contract
	if err := bounded.ValidateProfile(); err == nil || !strings.Contains(err.Error(), "bounded2 requires bounds") {
		t.Fatalf("bounded without bounds: ValidateProfile() error = %v", err)
	}
	bounded.Bounds = &Bounds{SpendEffects: []string{SpendEffectPay}, Layer3Policy: Layer3PolicyNone}
	if err := bounded.ValidateProfile(); err == nil || !strings.Contains(err.Error(), "bounded2 requires max_fee") {
		t.Fatalf("bounds without a fee ceiling: ValidateProfile() error = %v", err)
	}
	// A stored bounds object without a fee ceiling is refused, never read as
	// a ceiling of zero, and a ceiling of zero is a value, written out.
	var decoded Metadata
	if err := json.Unmarshal([]byte(`{"contract":"bounded2","bounds":{"spend_effects":["pay"],"layer3_policy":"none"}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Bounds == nil || decoded.Bounds.MaxFee != nil {
		t.Fatalf("a bounds object without max_fee decoded to %+v, want a nil ceiling", decoded.Bounds)
	}
	zero, err := json.Marshal(&Bounds{SpendEffects: []string{SpendEffectPay}, MaxFee: new(uint64(0)), Layer3Policy: Layer3PolicyNone})
	if err != nil || !strings.Contains(string(zero), `"max_fee":0`) {
		t.Fatalf("a zero fee ceiling encodes as %s, %v", zero, err)
	}
	// The rekey-to list's own proof serves the rekey path, not Layer 3, so a
	// plain host with a list keeps it.
	listed := plain()
	listed.Cosigner, listed.ArgumentLayout = nil, listed.ArgumentLayout[:1]
	listed.RekeyList = &RekeyList{Contract: RekeyListContractV1, Depth: 4, RootHex: strings.Repeat("ab", 32)}
	listed.DerivedArgs = []DerivedArg{{Name: "rekey_list_proof", Kind: DerivedArgRekeyListProof, Parameter: RekeyListEntriesParameter, MaxSize: RekeyListProofSize}}
	listed.ArgumentLayout = append(listed.ArgumentLayout, ArgumentSlot{
		Index: 1, Name: "rekey_list_proof", Source: ArgSourceDerived, MaxSize: RekeyListProofSize,
		Paths: ArgumentPathMask{Spend: ArgForbidden, SpendingRekey: ArgForbidden, ListedRekey: ArgRequired},
	})
	if err := listed.Validate(); err != nil {
		t.Fatalf("a plain host with a rekey-to list: Validate() error = %v", err)
	}
	// The cosigner is optional.
	uncosigned := plain()
	uncosigned.Cosigner, uncosigned.ArgumentLayout = nil, uncosigned.ArgumentLayout[:1]
	if err := uncosigned.Validate(); err != nil {
		t.Fatalf("a plain host without a cosigner: Validate() error = %v", err)
	}
	declaration, err := plain().Declaration()
	if err != nil || declaration.Contract != PlainContract || declaration.Bounds != nil {
		t.Fatalf("Declaration() = %+v, %v", declaration, err)
	}
}

// The network refuses a LogicSig with more than 255 arguments or one argument
// over 4,096 bytes. ValidateNetworkLimits refuses a layout that describes one;
// durable validation doesn't, so an account stored with one still loads.
func TestNetworkLimitsRefuseArgumentsTheNetworkRefuses(t *testing.T) {
	base := func(signatureSize int) *Metadata {
		layout := SignatureArgLayout{Count: 1, MaxSizes: []int{signatureSize}}
		return &Metadata{
			Contract: Bounded2Contract, BaseSignatureArgLayout: layout, ArgumentLayout: BaseArgumentLayout(layout),
			Bounds: &Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: Layer3PolicyCustom}, Rekey: RekeyRefused,
		}
	}
	withRuntimeArgs := func(input *Metadata, count, size int) *Metadata {
		for i := range count {
			name := "extra" + string(rune('a'+i/26)) + string(rune('a'+i%26))
			input.RuntimeArgs = append(input.RuntimeArgs, RuntimeArg{Name: name, Type: "bytes", Required: true, MaxSize: size})
			input.ArgumentLayout = append(input.ArgumentLayout, ArgumentSlot{
				Index: len(input.ArgumentLayout), Name: name, Source: ArgSourceRuntime, MaxSize: size,
				Paths: ArgumentPathMask{Spend: ArgRequired, SpendingRekey: ArgForbidden, ListedRekey: ArgForbidden},
			})
		}
		return input
	}
	for _, test := range []struct {
		name    string
		input   *Metadata
		wantErr string
	}{
		{name: "base alone", input: base(64)},
		{name: "runtime argument at the size limit", input: withRuntimeArgs(base(64), 1, 4096)},
		{name: "runtime argument over the size limit", input: withRuntimeArgs(base(64), 1, 4097), wantErr: "argument slot 1 (extraaa) is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "base signature at the size limit", input: base(4096)},
		{name: "base signature over the size limit", input: base(4097), wantErr: "argument slot 0 (base_signature_0) is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "255 arguments", input: withRuntimeArgs(base(64), 254, 8)},
		{name: "256 arguments", input: withRuntimeArgs(base(64), 255, 8), wantErr: "argument_layout has 256 arguments: a LogicSig carries at most 255"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Durable validation is structure only, so a stored account past a
			// network limit still loads: a path that doesn't carry the oversized
			// argument may still work.
			if err := test.input.Validate(); err != nil {
				t.Fatalf("Validate() error = %v: a stored account must keep loading", err)
			}
			// The limits are checked when a template is built and a key generated.
			err := test.input.ValidateNetworkLimits()
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateNetworkLimits() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("ValidateNetworkLimits() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

// A key registration takes the keyreg ceiling on bounded3, and every other
// transaction, and every transaction on bounded2, the transfer ceiling. An
// absent ceiling is nil, never 0.
func TestFeeCeilingForIsPerType(t *testing.T) {
	transfer, keyreg := uint64(10_000), uint64(2_010_000)
	tests := []struct {
		name                string
		bounds              *Bounds
		wantPay, wantKeyreg *uint64
	}{
		{"plain host", nil, nil, nil},
		{"bounded2", &Bounds{SpendEffects: []string{"pay"}, MaxFee: &transfer}, &transfer, &transfer},
		{"bounded3, neither", &Bounds{SpendEffects: []string{"pay", "keyreg"}}, nil, nil},
		{"bounded3, transfer only", &Bounds{SpendEffects: []string{"pay", "keyreg"}, MaxFee: &transfer}, &transfer, nil},
		{"bounded3, keyreg only", &Bounds{SpendEffects: []string{"pay", "keyreg"}, KeyregMaxFee: &keyreg}, nil, &keyreg},
		{"bounded3, both", &Bounds{SpendEffects: []string{"pay", "keyreg"}, MaxFee: &transfer, KeyregMaxFee: &keyreg}, &transfer, &keyreg},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata := &Metadata{Bounds: test.bounds}
			for txType, want := range map[types.TxType]*uint64{
				types.PaymentTx: test.wantPay, types.AssetTransferTx: test.wantPay, types.KeyRegistrationTx: test.wantKeyreg,
			} {
				if got := metadata.FeeCeilingFor(txType); !EqualMaxFee(got, want) {
					t.Errorf("%s: FeeCeilingFor = %v, want %v", txType, got, want)
				}
			}
		})
	}
	var none *Metadata
	if none.FeeCeilingFor(types.PaymentTx) != nil {
		t.Fatal("nil metadata has a ceiling")
	}
}
