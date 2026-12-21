// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// bounded2ShapeCount is how many of Shapes() are bounded2's: they come first,
// in the order they had before bounded3 joined, and bounded3's follow.
const bounded2ShapeCount = 315

// keyregTransfers is a bounded3 account's every transfer kind.
var keyregTransfers = append(append([]txeffects.SpendEffect(nil), everyTransfer...), txeffects.SpendEffectKeyreg)

// feeGate is the envelope's fee check for a bounded3 account's ceilings, each
// nil for none.
func feeGate(maxFee, keyregMaxFee *uint64) string {
	switch {
	case maxFee != nil && keyregMaxFee != nil:
		return fmt.Sprintf("txn Fee\npushint %d\npushint %d\ntxn TypeEnum\npushint 2\n==\nselect\n<=\nassert\n", *maxFee, *keyregMaxFee)
	case maxFee != nil:
		return fmt.Sprintf("txn TypeEnum\npushint 2\n==\ntxn Fee\npushint %d\n<=\n||\nassert\n", *maxFee)
	case keyregMaxFee != nil:
		return fmt.Sprintf("txn TypeEnum\npushint 2\n!=\ntxn Fee\npushint %d\n<=\n||\nassert\n", *keyregMaxFee)
	}
	return ""
}

// A bounded3 account has no fee ceiling unless the request names one: the
// standard program has no fee gate. Each ceiling, either, both or neither,
// selects its own program, whose gate is the only difference from the
// standard one and comes before the rekey dispatch. The values persisted
// select it again, and a stored account reports it.
func TestBounded3FeeGateForms(t *testing.T) {
	transfer, keyreg := uint64(0), uint64(2_010_000)
	shapes := []plainhost.Shape{
		{Spend: keyregTransfers, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey},
		{Spend: []txeffects.SpendEffect{txeffects.SpendEffectKeyreg}, Rekey: boundary.RekeyRefused, AnyRecipient: true},
		{Spend: keyregTransfers, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese},
	}
	for _, b := range bases(t) {
		for _, shape := range shapes {
			absent := shapeRequest(shape, testRecipients(2))
			standard, err := b.provider.ResolveInstance(absent)
			if err != nil {
				t.Fatal(err)
			}
			if standard.Host.Contract != hostmeta.Bounded3Contract || standard.Host.Bounds.MaxFee != nil || standard.Host.Bounds.KeyregMaxFee != nil {
				t.Fatalf("%s %s: standard bounds %+v", b.name, shape.Descriptor(), standard.Host.Bounds)
			}
			standardTEAL := shapeTEAL(t, b, absent)
			envelope := "// === bounded transaction envelope ===\n"
			if !strings.Contains(standardTEAL, envelope+"txn RekeyTo\n") || strings.Contains(standardTEAL, "txn Fee\n") {
				t.Fatalf("%s %s: the standard program has a fee gate:\n%s", b.name, shape.Descriptor(), standardTEAL)
			}
			if !strings.Contains(standardTEAL, "__aplane_bounded1_effect_keyreg:\ntxn Nonparticipation\n!\nassert\nb __aplane_bounded1_accept\n") {
				t.Fatalf("%s %s: no keyreg branch:\n%s", b.name, shape.Descriptor(), standardTEAL)
			}
			fingerprints := map[string]string{standard.Fingerprint: "neither"}
			for _, form := range []struct {
				name                 string
				maxFee, keyregMaxFee *uint64
			}{
				{"transfer only", &transfer, nil},
				{"keyreg only", nil, &keyreg},
				{"both", &transfer, &keyreg},
			} {
				name := fmt.Sprintf("%s %s %s", b.name, shape.Descriptor(), form.name)
				params := maps.Clone(absent)
				if form.maxFee != nil {
					params[boundary.ParameterMaxFee] = strconv.FormatUint(*form.maxFee, 10)
				}
				if form.keyregMaxFee != nil {
					params[boundary.ParameterKeyregMaxFee] = strconv.FormatUint(*form.keyregMaxFee, 10)
				}
				instance, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				bounds := instance.Host.Bounds
				if !hostmeta.EqualMaxFee(bounds.MaxFee, form.maxFee) || !hostmeta.EqualMaxFee(bounds.KeyregMaxFee, form.keyregMaxFee) {
					t.Fatalf("%s: bounds %+v", name, bounds)
				}
				if !maps.Equal(instance.Values, withoutEmpty(params)) {
					t.Fatalf("%s: persisted %v, want %v", name, instance.Values, params)
				}
				if other, ok := fingerprints[instance.Fingerprint]; ok {
					t.Fatalf("%s: shares a fingerprint with %s", name, other)
				}
				fingerprints[instance.Fingerprint] = form.name
				teal := shapeTEAL(t, b, params)
				gate := feeGate(form.maxFee, form.keyregMaxFee)
				if strings.Count(teal, gate) != 1 || strings.Replace(teal, envelope+gate+"\n", envelope, 1) != standardTEAL {
					t.Fatalf("%s: the program differs from the standard one beyond its gate %q:\n%s", name, gate, teal)
				}
				if got, err := b.provider.StoredFingerprint(nil, instance.Host); err != nil || got != instance.Fingerprint {
					t.Fatalf("%s: StoredFingerprint() = %q, %v; want %s", name, got, err, instance.Fingerprint)
				}
				again, err := b.provider.ResolveInstance(instance.Values)
				if err != nil || again.Fingerprint != instance.Fingerprint {
					t.Fatalf("%s: the persisted values select another account: %v", name, err)
				}
			}
			if got, err := b.provider.StoredFingerprint(nil, standard.Host); err != nil || got != standard.Fingerprint {
				t.Fatalf("%s %s: StoredFingerprint(standard) = %q, %v", b.name, shape.Descriptor(), got, err)
			}
		}
	}
}

// withoutEmpty is a request's values as an instance persists them.
func withoutEmpty(params map[string]string) map[string]string {
	values := maps.Clone(params)
	maps.DeleteFunc(values, func(_, value string) bool { return value == "" })
	return values
}

// A bounded2 shape renders no keyreg dispatch and bounded3 one, so the
// transfer kinds are the only thing that tells the contracts apart.
func TestOnlyBounded3RendersTheKeyregBranch(t *testing.T) {
	b := bases(t)[0]
	for _, shape := range []plainhost.Shape{
		{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey},
		{Spend: keyregTransfers, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey},
	} {
		teal := shapeTEAL(t, b, shapeRequest(shape, testRecipients(1)))
		keyreg := shape.Contract() == hostmeta.Bounded3Contract
		if strings.Contains(teal, "pushint 2\n==\nbnz __aplane_bounded1_effect_keyreg\n") != keyreg ||
			strings.Contains(teal, "__aplane_bounded1_effect_keyreg:\n") != keyreg {
			t.Fatalf("%s: keyreg branch present = %v, want %v", shape.Descriptor(), !keyreg, keyreg)
		}
		if keyreg == strings.Contains(teal, feeCheck(b.defaultMaxFee)) {
			t.Fatalf("%s: the default fee check is present = %v", shape.Descriptor(), !keyreg)
		}
	}
}

// A cosigned bounded3 account is generated on every base, of either cosigner
// type and scope. A key registration takes the spend path, so its branch calls
// the cosigner exactly when spends need it, and accepts without Layer 3.
func TestCosignedBounded3Generates(t *testing.T) {
	const keyreg = "__aplane_bounded1_effect_keyreg:\ntxn Nonparticipation\n!\nassert\n"
	const accept = "b __aplane_bounded1_accept\n"
	for _, b := range bases(t) {
		cosigned := 0
		for _, shape := range plainhost.Shapes()[bounded2ShapeCount:] {
			if shape.Cosigner == "" {
				continue
			}
			cosigned++
			request := shapeRequest(shape, testRecipients(1))
			if err := b.provider.ValidateCreationParams(request); err != nil {
				t.Fatalf("%s %s: ValidateCreationParams: %v", b.name, shape.Descriptor(), err)
			}
			instance, err := b.provider.ResolveInstance(request)
			if err != nil {
				t.Fatalf("%s %s: ResolveInstance: %v", b.name, shape.Descriptor(), err)
			}
			if instance.Host.Contract != hostmeta.Bounded3Contract || instance.Host.Cosigner == nil {
				t.Fatalf("%s %s: resolved %s, cosigner %v", b.name, shape.Descriptor(), instance.Host.Contract, instance.Host.Cosigner)
			}
			if _, err := b.provider.CreationWarnings(request); err != nil {
				t.Fatalf("%s %s: CreationWarnings: %v", b.name, shape.Descriptor(), err)
			}
			teal := shapeTEAL(t, b, request)
			branch := keyreg + accept
			if instance.Host.Cosigner.RequiresPath(hostmeta.PathSpend) {
				branch = keyreg + "callsub __aplane_bounded1_cosigner\n" + accept
			}
			if strings.Count(teal, "__aplane_bounded1_effect_keyreg:\n") != 1 || !strings.Contains(teal, branch) {
				t.Fatalf("%s %s: the keyreg branch is not %q:\n%s", b.name, shape.Descriptor(), branch, teal)
			}
		}
		if cosigned != 288 {
			t.Fatalf("%s: %d cosigned bounded3 shapes, want 288", b.name, cosigned)
		}
	}
}

// A keyreg ceiling below what an incentive-eligible registration pays, plus
// its spend path's own fee, is advised against; a ceiling that covers it, and
// a bounded3 account with no ceiling at all, are not. The transfer ceiling
// keeps its own advice.
func TestBounded3CreationWarnings(t *testing.T) {
	for _, b := range bases(t) {
		request := shapeRequest(plainhost.Shape{Spend: keyregTransfers, Rekey: boundary.RekeySpendingKey, AnyRecipient: true}, "")
		if warnings := creationWarnings(t, b.provider, request); len(warnings) != 0 {
			t.Fatalf("%s: no ceiling: warnings %q", b.name, warnings)
		}
		low := maps.Clone(request)
		low[boundary.ParameterKeyregMaxFee] = "2000000"
		warnings := creationWarnings(t, b.provider, low)
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "An incentive-eligible key registration cannot pay its own fees. Key registration fee limit 2000000 is below 20") {
			t.Fatalf("%s: keyreg ceiling 2000000: warnings %q", b.name, warnings)
		}
		// The boundary is exact: a ceiling of what an eligible registration
		// costs is enough, and one microAlgo less is not.
		var below, eligible uint64
		if _, err := fmt.Sscanf(warnings[0][strings.Index(warnings[0], "Key registration fee limit"):], "Key registration fee limit %d is below %d", &below, &eligible); err != nil || eligible <= 2_000_000 {
			t.Fatalf("%s: warning %q names no cost: %v", b.name, warnings[0], err)
		}
		for ceiling, want := range map[uint64]int{eligible: 0, eligible - 1: 1} {
			at := maps.Clone(request)
			at[boundary.ParameterKeyregMaxFee] = strconv.FormatUint(ceiling, 10)
			if warnings := creationWarnings(t, b.provider, at); len(warnings) != want {
				t.Fatalf("%s: keyreg ceiling %d against a cost of %d: warnings %q", b.name, ceiling, eligible, warnings)
			}
		}
		both := maps.Clone(low)
		both[boundary.ParameterMaxFee] = "0"
		if warnings := creationWarnings(t, b.provider, both); len(warnings) != 2 || !strings.HasPrefix(warnings[0], "Fee limit 0 is too low to pay alone.") {
			t.Fatalf("%s: both ceilings low: warnings %q", b.name, warnings)
		}
	}
}

// The keyreg advice starts exactly where the ceiling stops covering an
// eligible registration and its spend path's fee, on every bounded3 shape: a
// ceiling of that sum is enough, one microAlgo less is not.
func TestBounded3KeyregWarningBoundary(t *testing.T) {
	const prefix = "An incentive-eligible key registration cannot pay its own fees. Key registration fee limit 0 is below "
	for _, b := range bases(t) {
		for _, shape := range plainhost.Shapes()[bounded2ShapeCount:] {
			// A rekey-only cosigner over any recipient has its own warning,
			// whatever the ceilings.
			others := 0
			if shape.AnyRecipient && shape.CosignerScope == boundary.CosignerScopeRekeyOnly {
				others = 1
			}
			request := shapeRequest(shape, testRecipients(1))
			request[boundary.ParameterKeyregMaxFee] = "0"
			warnings := creationWarnings(t, b.provider, request)
			if len(warnings) != others+1 || !strings.HasPrefix(warnings[others], prefix) {
				t.Fatalf("%s %s: keyreg ceiling 0: warnings %q", b.name, shape.Descriptor(), warnings)
			}
			eligible, _, _ := strings.Cut(strings.TrimPrefix(warnings[others], prefix), ":")
			need, err := strconv.ParseUint(eligible, 10, 64)
			if err != nil || need <= 2_000_000 {
				t.Fatalf("%s %s: the advice names %q", b.name, shape.Descriptor(), eligible)
			}
			request[boundary.ParameterKeyregMaxFee] = strconv.FormatUint(need, 10)
			if warnings := creationWarnings(t, b.provider, request); len(warnings) != others {
				t.Fatalf("%s %s: keyreg ceiling %d: warnings %q", b.name, shape.Descriptor(), need, warnings)
			}
			request[boundary.ParameterKeyregMaxFee] = strconv.FormatUint(need-1, 10)
			if warnings := creationWarnings(t, b.provider, request); len(warnings) != others+1 {
				t.Fatalf("%s %s: keyreg ceiling %d: warnings %q", b.name, shape.Descriptor(), need-1, warnings)
			}
		}
	}
}

// These values freeze what the bounded3 shapes render on each base, and their
// provenance, at the standard (no-ceiling) program: the shapes without a
// cosigner and the cosigned ones apart, so the cosigned shapes' arrival shows
// the others unchanged. A failure is a review obligation as
// TestBoundsFingerprintGoldens's: a changed program raises
// keyregRendererRevision, or the revision of the part it touches.
func TestBounded3FingerprintGoldens(t *testing.T) {
	want := map[bool]map[string]string{
		false: {
			"falcon":      "15bac08d299b31409149376bf9ebf043158fcdab881411b8bb207863094212f9",
			"ed25519":     "a5dcaa48453793d8b175d348f5d6de2fde281761681ad017fe7ba0f340ae7790",
			"slhdsa128s":  "4f74c766b75e9b5e58f942b41fe2a0f2b638249359e419578956f99e2d6637d6",
			"leansphincs": "44b1293da4d0ab79dff3e09a06c762d6191a598004b16bb71497095c927dc0c2",
		},
		true: {
			"falcon":      "9a8277911b7950a9b0f5a4d8d5453bc1990b7e67cd1049141e1fa61b5a089540",
			"ed25519":     "995d1687f12b6c9065a8dc94b7c8a86318d71614fe26b407bdbfdbb5a2779e41",
			"slhdsa128s":  "e7bc6afe8172b836b6d73f7b2bdce05fd5cbdc3d4c001e7bd8be3e00792253c3",
			"leansphincs": "5306b52e875dd37e05e452212288345e7e14f580f3e91b72781d4a67e7eac8dc",
		},
	}
	counts := map[bool]int{false: 72, true: 288}
	for _, b := range bases(t) {
		for _, cosigned := range []bool{false, true} {
			digest := sha256.New()
			count := 0
			for _, shape := range plainhost.Shapes()[bounded2ShapeCount:] {
				if (shape.Cosigner != "") != cosigned {
					continue
				}
				count++
				params := shapeRequest(shape, testAddress(1)+","+testAddress(2))
				teal := shapeTEAL(t, b, params)
				resolved, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(digest, "%s\n%s\n%s\n%d\n%s\n", shape.Descriptor(), resolved.Fingerprint, resolved.BoundaryDigest, len(teal), teal); err != nil {
					t.Fatal(err)
				}
			}
			if count != counts[cosigned] {
				t.Fatalf("%s: %d bounded3 shapes with cosigned %v, want %d", b.name, count, cosigned, counts[cosigned])
			}
			if got := hex.EncodeToString(digest.Sum(nil)); got != want[cosigned][b.name] {
				t.Errorf("%s bounded3 golden (cosigned %v) = %s, want %s", b.name, cosigned, got, want[cosigned][b.name])
			}
		}
	}
}

// The keyreg ceiling caps a key registration and nothing else: FeeCeilingFor
// reads it for a keyreg alone, on what generation stores.
func TestBounded3MetadataCeilingsArePerType(t *testing.T) {
	b := bases(t)[0]
	params := shapeRequest(plainhost.Shape{Spend: keyregTransfers, Rekey: boundary.RekeyRefused, AnyRecipient: true}, "")
	params[boundary.ParameterMaxFee], params[boundary.ParameterKeyregMaxFee] = "1000", "2010000"
	metadata, err := b.provider.BuildHostMetadata(b.spendingKey, params, make([]byte, 3_000))
	if err != nil {
		t.Fatal(err)
	}
	if fee := metadata.FeeCeilingFor(types.PaymentTx); fee == nil || *fee != 1000 {
		t.Fatalf("pay ceiling %v", fee)
	}
	if fee := metadata.FeeCeilingFor(types.KeyRegistrationTx); fee == nil || *fee != 2_010_000 {
		t.Fatalf("keyreg ceiling %v", fee)
	}
}

// Golden vector 5 (ARCH_BOUNDED_DSA.md): the fullest bounded3 shape without a
// cosigner on aplane.falcon1024.v1, with a keyreg ceiling and no transfer
// ceiling, so its profile carries one ceiling absent and one present. The
// digest is reproduced from the profile and behavior bytes by the document's
// rules, and the profile's fee field is checked byte for byte.
func TestBounded3GoldenVector(t *testing.T) {
	const (
		fingerprint       = "1:987b17c86a9a1203b5cf08182b029cd339e9749bcc25a271d85bb7415d57bc8c"
		profileLength     = 529
		profileDigest     = "098828e662647f4c0f9d72b4f4337b3339815f11714cf7fc5e725e70b907d90e"
		behaviorLength    = 257
		behaviorDigest    = "ef251a9846a378b242c0d1deafb42b9c3b65ea516df6198de25582bb7c68b26b"
		boundaryDigestHex = "fc25d591d39832fecc8f5e976be81db366abd92cd2c6f5d327e3951b0eb0c012"
	)
	b := bases(t)[0]
	if b.name != "falcon" {
		t.Fatalf("the first base is %s, want falcon", b.name)
	}
	shape := plainhost.Shape{Spend: keyregTransfers, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese}
	params := shapeRequest(shape, testAddress(1)+","+testAddress(2))
	keyregMaxFee := uint64(2_010_000)
	params[boundary.ParameterKeyregMaxFee] = strconv.FormatUint(keyregMaxFee, 10)
	resolved, err := b.provider.ResolveInstance(params)
	if err != nil {
		t.Fatal(err)
	}
	composer, err := b.provider.FeeShapeComposerForTest(shape, nil, &keyregMaxFee)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := composeddsa.CanonicalBoundedProfile(composer.HostProfile(), composer.HostMetadata())
	if err != nil {
		t.Fatal(err)
	}
	behavior, err := composeddsa.CanonicalBoundedBehaviorParameters(resolved.Values, composer.CreationParams())
	if err != nil {
		t.Fatal(err)
	}
	// The spend effects in frozen order, then max_fee absent, then
	// keyreg_max_fee present, then the rekey setting.
	var fee []byte
	fee = binary.BigEndian.AppendUint32(fee, 4)
	for _, effect := range []string{"pay", "axfer", "asset_opt_in", "keyreg"} {
		fee = hostmeta.AppendField(fee, []byte(effect))
	}
	fee = binary.BigEndian.AppendUint32(fee, 0)
	fee = binary.BigEndian.AppendUint32(fee, 1)
	fee = binary.BigEndian.AppendUint64(fee, keyregMaxFee)
	fee = hostmeta.AppendField(fee, []byte(boundary.RekeyRefused))
	if !bytes.Contains(profile, fee) {
		t.Fatalf("the profile's fee field is not %x", fee)
	}
	var encoded []byte
	for _, field := range [][]byte{[]byte("APLANE_HOST_BOUNDARY_V1"), []byte("aplane.boundary.v1"), []byte(resolved.Fingerprint),
		[]byte("falcon1024-v1"), profile, behavior} {
		encoded = hostmeta.AppendField(encoded, field)
	}
	digest := sha512.Sum512_256(encoded)
	profileSum, behaviorSum := sha512.Sum512_256(profile), sha512.Sum512_256(behavior)
	for _, check := range []struct{ name, got, want string }{
		{"selected fingerprint", resolved.Fingerprint, fingerprint},
		{"profile length", strconv.Itoa(len(profile)), strconv.Itoa(profileLength)},
		{"profile digest", hex.EncodeToString(profileSum[:]), profileDigest},
		{"behavior length", strconv.Itoa(len(behavior)), strconv.Itoa(behaviorLength)},
		{"behavior digest", hex.EncodeToString(behaviorSum[:]), behaviorDigest},
		{"reproduced boundary digest", hex.EncodeToString(digest[:]), boundaryDigestHex},
		{"boundary digest", resolved.BoundaryDigest, boundaryDigestHex},
	} {
		if check.got != check.want {
			t.Errorf("%s = %s, want %s", check.name, check.got, check.want)
		}
	}
}
