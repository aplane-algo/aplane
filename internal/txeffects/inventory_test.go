// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package txeffects_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/txeffects"
)

// protocolSurface is the contract-neutral protocol surface: what the SDK and the
// AVM expose, with no judgment of it.
type protocolSurface struct {
	Schema               string   `json:"schema"`
	GoAlgorandSDK        string   `json:"go_algorand_sdk"`
	SDKTransactionFields []string `json:"sdk_transaction_fields"`
	TransactionTypes     []struct {
		Name string `json:"name"`
		Wire string `json:"wire"`
	} `json:"transaction_types"`
	AVMTxnFields []string `json:"avm_txn_fields"`
}

// contractClassifications is one bounded contract's judgment of the surface.
type contractClassifications struct {
	Schema           string   `json:"schema"`
	Contract         string   `json:"contract"`
	TEALVersion      int      `json:"teal_version"`
	Surface          string   `json:"surface"`
	SpendEffects     []string `json:"spend_effects"`
	TransactionTypes []struct {
		Name           string `json:"name"`
		Classification string `json:"classification"`
	} `json:"transaction_types"`
	Classifications map[string][]string `json:"classifications"`
	// KeyregUnconstrainedReasons is bounded3's reason for each keyreg field
	// the framework leaves free.
	KeyregUnconstrainedReasons map[string]string `json:"keyreg_unconstrained_reasons,omitempty"`
}

// boundedClassificationFiles is each bounded contract's classification file.
var boundedClassificationFiles = map[string]string{
	hostmeta.Bounded2Contract: "BOUNDED_EFFECT_CLASSIFICATIONS.json",
	hostmeta.Bounded3Contract: "BOUNDED3_EFFECT_CLASSIFICATIONS.json",
}

// protocolInventory is the surface and a bounded contract's classifications of it, joined
// for the comparisons below.
type protocolInventory struct {
	Schema               string                     `json:"schema"`
	Contract             string                     `json:"contract"`
	TEALVersion          int                        `json:"teal_version"`
	GoAlgorandSDK        string                     `json:"go_algorand_sdk"`
	TransactionTypes     []inventoryTransactionType `json:"transaction_types"`
	SpendEffects         []string                   `json:"spend_effects"`
	AVMTxnFields         []string                   `json:"avm_txn_fields"`
	Classifications      map[string][]string        `json:"classifications"`
	SDKTransactionFields []string                   `json:"sdk_transaction_fields"`
}

type inventoryTransactionType struct {
	Name           string `json:"name"`
	Wire           string `json:"wire"`
	Classification string `json:"classification"`
}

func TestIndependentInventoryMatchesManifest(t *testing.T) {
	for contract, file := range boundedClassificationFiles {
		t.Run(contract, func(t *testing.T) {
			if err := compareManifestToInventory(mustBoundedManifest(t, contract), readProtocolInventory(t, file)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Each contract's manifest is checked against its own file: bounded2's
// against bounded3's file, or the reverse, is a mismatch.
func TestIndependentInventoryTellsTheContractsApart(t *testing.T) {
	if err := compareManifestToInventory(mustBoundedManifest(t, hostmeta.Bounded2Contract), readProtocolInventory(t, boundedClassificationFiles[hostmeta.Bounded3Contract])); err == nil {
		t.Fatal("bounded2's manifest matched bounded3's inventory")
	}
	bounded3 := mustBoundedManifest(t, hostmeta.Bounded3Contract)
	bounded3.Contract = hostmeta.Bounded2Contract
	if err := compareManifestToInventory(bounded3, readProtocolInventory(t, boundedClassificationFiles[hostmeta.Bounded2Contract])); err == nil {
		t.Fatal("bounded3's effects matched bounded2's inventory")
	}
}

func TestIndependentInventoryDetectsEveryRemovedDangerPredicate(t *testing.T) {
	for contract, file := range boundedClassificationFiles {
		inventory := readProtocolInventory(t, file)
		manifest := mustBoundedManifest(t, contract)
		for i, predicate := range manifest.Predicates {
			t.Run(contract+" "+string(predicate.Field), func(t *testing.T) {
				mutated := mustBoundedManifest(t, contract)
				mutated.Predicates = append(mutated.Predicates[:i], mutated.Predicates[i+1:]...)
				if err := compareManifestToInventory(mutated, inventory); err == nil {
					t.Fatal("inventory comparison accepted a removed danger predicate")
				}
			})
		}
	}
}

func TestIndependentInventoryClassifiesEveryAVMField(t *testing.T) {
	for _, file := range boundedClassificationFiles {
		inventory := readProtocolInventory(t, file)
		known := stringSet(inventory.AVMTxnFields)
		classified := make(map[string]int)
		for class, fields := range inventory.Classifications {
			if len(fields) == 0 {
				t.Fatalf("%s: classification %q is empty", file, class)
			}
			for _, field := range fields {
				if _, ok := known[field]; !ok {
					t.Errorf("%s: classification %q contains unknown AVM field %q", file, class, field)
				}
				classified[field]++
			}
		}
		for _, field := range inventory.AVMTxnFields {
			if classified[field] == 0 {
				t.Errorf("%s: AVM field %q has no classification", file, field)
			}
		}
	}
}

// keyregFields are the AVM fields only a key registration carries.
var keyregFields = []string{"VotePK", "SelectionPK", "StateProofPK", "VoteFirst", "VoteLast", "VoteKeyDilution", "Nonparticipation"}

// bounded3 signs a key registration, so its file accounts for every keyreg
// field: Nonparticipation, the one the framework refuses, and each other one
// with the protocol rule that bounds it. bounded2 denies the type.
func TestIndependentInventoryAccountsForEveryKeyregField(t *testing.T) {
	classes := readContractClassifications(t, boundedClassificationFiles[hostmeta.Bounded3Contract])
	if diff := stringSetDiff([]string{"Nonparticipation"}, classes.Classifications["framework_keyreg_rule"]); diff != "" {
		t.Fatalf("framework_keyreg_rule: %s", diff)
	}
	unconstrained := classes.Classifications["keyreg_unconstrained"]
	if diff := stringSetDiff(keyregFields, append(slices.Clone(unconstrained), classes.Classifications["framework_keyreg_rule"]...)); diff != "" {
		t.Fatalf("keyreg fields: %s", diff)
	}
	for _, field := range unconstrained {
		if strings.TrimSpace(classes.KeyregUnconstrainedReasons[field]) == "" {
			t.Errorf("keyreg field %s is unconstrained with no reason", field)
		}
	}
	if len(classes.KeyregUnconstrainedReasons) != len(unconstrained) {
		t.Errorf("reasons %v for unconstrained fields %v", classes.KeyregUnconstrainedReasons, unconstrained)
	}
	for _, field := range keyregFields {
		if slices.Contains(classes.Classifications["known_denied_type_only"], field) {
			t.Errorf("%s is both a keyreg field and known_denied_type_only", field)
		}
	}
	bounded2 := readContractClassifications(t, boundedClassificationFiles[hostmeta.Bounded2Contract])
	if len(bounded2.KeyregUnconstrainedReasons) != 0 || len(bounded2.Classifications["keyreg_unconstrained"]) != 0 || len(bounded2.Classifications["framework_keyreg_rule"]) != 0 {
		t.Fatal("bounded2's file classifies keyreg fields")
	}
}

func mustBoundedManifest(t *testing.T, contract string) txeffects.ContractManifest {
	t.Helper()
	manifest, err := txeffects.BoundedManifest(contract)
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

// The plain host classifies the same surface in its own file, and its manifest
// must say what that file says: every type a spend, no type denied, and the
// effects a spend may carry.
func TestIndependentPlainInventoryMatchesManifest(t *testing.T) {
	surface := readProtocolSurface(t)
	classes := readContractClassifications(t, "PLAIN_EFFECT_CLASSIFICATIONS.json")
	if err := comparePlainManifestToInventory(txeffects.PlainManifest(), surface, classes); err != nil {
		t.Fatal(err)
	}
}

func TestIndependentPlainInventoryDetectsEveryRemovedEntry(t *testing.T) {
	surface := readProtocolSurface(t)
	classes := readContractClassifications(t, "PLAIN_EFFECT_CLASSIFICATIONS.json")
	manifest := txeffects.PlainManifest()
	for i, txType := range manifest.SpendTypes {
		t.Run("type "+string(txType), func(t *testing.T) {
			mutated := txeffects.PlainManifest()
			mutated.SpendTypes = append(mutated.SpendTypes[:i], mutated.SpendTypes[i+1:]...)
			if err := comparePlainManifestToInventory(mutated, surface, classes); err == nil {
				t.Fatal("inventory comparison accepted a removed spend type")
			}
		})
	}
	for i, effect := range manifest.SpendEffects {
		t.Run("effect "+string(effect), func(t *testing.T) {
			mutated := txeffects.PlainManifest()
			mutated.SpendEffects = append(mutated.SpendEffects[:i], mutated.SpendEffects[i+1:]...)
			if err := comparePlainManifestToInventory(mutated, surface, classes); err == nil {
				t.Fatal("inventory comparison accepted a removed spend effect")
			}
		})
	}
}

func TestIndependentPlainInventoryClassifiesEveryAVMField(t *testing.T) {
	surface := readProtocolSurface(t)
	classes := readContractClassifications(t, "PLAIN_EFFECT_CLASSIFICATIONS.json")
	known := stringSet(surface.AVMTxnFields)
	classified := make(map[string]int)
	for class, fields := range classes.Classifications {
		if len(fields) == 0 {
			t.Fatalf("classification %q is empty", class)
		}
		for _, field := range fields {
			if _, ok := known[field]; !ok {
				t.Errorf("classification %q contains unknown AVM field %q", class, field)
			}
			classified[field]++
		}
	}
	for _, field := range surface.AVMTxnFields {
		if classified[field] == 0 {
			t.Errorf("AVM field %q has no classification", field)
		}
	}
}

// plainEffectFields maps the effects a plain spend may carry to the fields that
// carry them, from the bounded danger predicates the two contracts share.
var plainEffectFields = map[txeffects.EffectKind]string{
	txeffects.EffectClose:      "CloseRemainderTo",
	txeffects.EffectAssetClose: "AssetCloseTo",
	txeffects.EffectClawback:   "AssetSender",
}

func comparePlainManifestToInventory(manifest txeffects.PlainContractManifest, surface protocolSurface, classes contractClassifications) error {
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("manifest validation: %w", err)
	}
	if manifest.Contract != classes.Contract || manifest.TEALVersion != classes.TEALVersion {
		return fmt.Errorf("manifest contract/version %s/%d differs from inventory %s/%d", manifest.Contract, manifest.TEALVersion, classes.Contract, classes.TEALVersion)
	}
	if len(classes.SpendEffects) != 0 {
		return fmt.Errorf("a plain host declares no spend effects, the inventory lists %v", classes.SpendEffects)
	}
	if len(classes.TransactionTypes) != len(surface.TransactionTypes) {
		return fmt.Errorf("the plain contract classifies %d transaction types, the surface lists %d", len(classes.TransactionTypes), len(surface.TransactionTypes))
	}
	var inventorySpend []string
	for i, entry := range surface.TransactionTypes {
		if classes.TransactionTypes[i].Name != entry.Name {
			return fmt.Errorf("plain transaction type %d is %q, the surface lists %q", i, classes.TransactionTypes[i].Name, entry.Name)
		}
		switch classes.TransactionTypes[i].Classification {
		case "spend", "spend_or_rekey":
			inventorySpend = append(inventorySpend, entry.Wire)
		default:
			return fmt.Errorf("plain transaction type %q has classification %q; a plain host denies no type", entry.Name, classes.TransactionTypes[i].Classification)
		}
	}
	if diff := stringSetDiff(txTypeStrings(manifest.SpendTypes), inventorySpend); diff != "" {
		return fmt.Errorf("spend type mismatch: %s", diff)
	}
	manifestFields := make([]string, 0, len(manifest.SpendEffects))
	for _, effect := range manifest.SpendEffects {
		field, ok := plainEffectFields[effect]
		if !ok {
			return fmt.Errorf("spend effect %q has no field", effect)
		}
		manifestFields = append(manifestFields, field)
	}
	if diff := stringSetDiff(manifestFields, classes.Classifications["spend_carried_effect"]); diff != "" {
		return fmt.Errorf("spend effect mismatch: %s", diff)
	}
	if diff := stringSetDiff([]string{"RekeyTo"}, classes.Classifications["framework_rekey_dispatch"]); diff != "" {
		return fmt.Errorf("rekey dispatch mismatch: %s", diff)
	}
	return nil
}

func TestIndependentInventoryMatchesPinnedSDKSurface(t *testing.T) {
	inventory := readProtocolInventory(t, boundedClassificationFiles[hostmeta.Bounded2Contract])
	const pinnedSDK = "github.com/algorand/go-algorand-sdk/v2 v2.11.2-0.20260731180711-967fcacfacdf"
	if inventory.GoAlgorandSDK != pinnedSDK {
		t.Fatalf("go_algorand_sdk = %q, want %q", inventory.GoAlgorandSDK, pinnedSDK)
	}

	wantTypes := make([]string, 0, len(inventory.TransactionTypes))
	for _, entry := range inventory.TransactionTypes {
		wantTypes = append(wantTypes, entry.Wire)
	}
	assertSameStrings(t, "SDK transaction types", sdkTransactionTypes(t), wantTypes)
	assertSameStrings(t, "SDK transaction fields", sdkTransactionFields(), inventory.SDKTransactionFields)
}

func compareManifestToInventory(manifest txeffects.ContractManifest, inventory protocolInventory) error {
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("manifest validation: %w", err)
	}
	if manifest.Contract != inventory.Contract || manifest.TEALVersion != inventory.TEALVersion {
		return fmt.Errorf("manifest contract/version %s/%d differs from inventory %s/%d", manifest.Contract, manifest.TEALVersion, inventory.Contract, inventory.TEALVersion)
	}

	manifestDanger := make([]string, 0, len(manifest.Predicates))
	for _, predicate := range manifest.Predicates {
		manifestDanger = append(manifestDanger, string(predicate.Field))
	}
	if diff := stringSetDiff(manifestDanger, inventory.Classifications["framework_danger_predicate"]); diff != "" {
		return fmt.Errorf("danger predicate mismatch: %s", diff)
	}

	var inventoryAllowed, inventoryDenied []string
	for _, entry := range inventory.TransactionTypes {
		switch entry.Classification {
		case "spend", "spend_or_rekey":
			inventoryAllowed = append(inventoryAllowed, entry.Wire)
		case "denied":
			inventoryDenied = append(inventoryDenied, entry.Wire)
		default:
			return fmt.Errorf("transaction type %q has unknown classification %q", entry.Name, entry.Classification)
		}
	}
	manifestEffects := spendEffectStrings(manifest.SpendEffects)
	if diff := stringSetDiff(manifestEffects, inventory.SpendEffects); diff != "" {
		return fmt.Errorf("spend effect mismatch: %s", diff)
	}
	var manifestAllowed []string
	for _, effect := range manifest.SpendEffects {
		switch effect {
		case txeffects.SpendEffectPay:
			manifestAllowed = append(manifestAllowed, string(types.PaymentTx))
		case txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn:
			manifestAllowed = append(manifestAllowed, string(types.AssetTransferTx))
		case txeffects.SpendEffectKeyreg:
			manifestAllowed = append(manifestAllowed, string(types.KeyRegistrationTx))
		}
	}
	manifestDenied := txTypeStrings(manifest.KnownDeniedTypes)
	if diff := stringSetDiff(manifestAllowed, inventoryAllowed); diff != "" {
		return fmt.Errorf("allowed transaction type mismatch: %s", diff)
	}
	if diff := stringSetDiff(manifestDenied, inventoryDenied); diff != "" {
		return fmt.Errorf("denied transaction type mismatch: %s", diff)
	}
	return nil
}

func readProtocolInventory(t *testing.T, name string) protocolInventory {
	t.Helper()
	surface := readProtocolSurface(t)
	classes := readContractClassifications(t, name)
	inventory := protocolInventory{
		Schema:               surface.Schema,
		Contract:             classes.Contract,
		TEALVersion:          classes.TEALVersion,
		GoAlgorandSDK:        surface.GoAlgorandSDK,
		SpendEffects:         classes.SpendEffects,
		AVMTxnFields:         surface.AVMTxnFields,
		Classifications:      classes.Classifications,
		SDKTransactionFields: surface.SDKTransactionFields,
	}
	if len(classes.TransactionTypes) != len(surface.TransactionTypes) {
		t.Fatalf("the bounded contract classifies %d transaction types, the surface lists %d", len(classes.TransactionTypes), len(surface.TransactionTypes))
	}
	for i, entry := range surface.TransactionTypes {
		if classes.TransactionTypes[i].Name != entry.Name {
			t.Fatalf("bounded transaction type %d is %q, the surface lists %q", i, classes.TransactionTypes[i].Name, entry.Name)
		}
		inventory.TransactionTypes = append(inventory.TransactionTypes, inventoryTransactionType{
			Name: entry.Name, Wire: entry.Wire, Classification: classes.TransactionTypes[i].Classification,
		})
	}
	return inventory
}

func readProtocolSurface(t *testing.T) protocolSurface {
	t.Helper()
	var surface protocolSurface
	readInventoryFile(t, "PROTOCOL_EFFECT_INVENTORY.json", &surface)
	if surface.Schema != "aplane.protocol-effect-inventory.v1" {
		t.Fatalf("unexpected protocol surface schema %q", surface.Schema)
	}
	return surface
}

func readContractClassifications(t *testing.T, name string) contractClassifications {
	t.Helper()
	var classes contractClassifications
	readInventoryFile(t, name, &classes)
	if classes.Schema != "aplane.bounded-effect-classifications.v1" {
		t.Fatalf("%s: unexpected classification schema %q", name, classes.Schema)
	}
	if classes.Surface != "PROTOCOL_EFFECT_INVENTORY.json" {
		t.Fatalf("%s classifies surface %q", name, classes.Surface)
	}
	return classes
}

func readInventoryFile(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(out); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
}

func sdkTransactionTypes(t *testing.T) []string {
	t.Helper()
	pc := reflect.ValueOf(types.DecodeAddress).Pointer()
	fn := runtime.FuncForPC(pc)
	if fn == nil {
		t.Fatal("locate SDK DecodeAddress source")
	}
	file, _ := fn.FileLine(pc)
	parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(file), "basics.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse SDK basics.go: %v", err)
	}

	typesFound := []string{""}
	for _, declaration := range parsed.Decls {
		gen, ok := declaration.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			valueSpec, ok := spec.(*ast.ValueSpec)
			if !ok || len(valueSpec.Values) != 1 {
				continue
			}
			ident, ok := valueSpec.Type.(*ast.Ident)
			if !ok || ident.Name != "TxType" {
				continue
			}
			literal, ok := valueSpec.Values[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				continue
			}
			wire, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatalf("decode SDK TxType constant: %v", err)
			}
			typesFound = append(typesFound, wire)
		}
	}
	return typesFound
}

func sdkTransactionFields() []string {
	var fields []string
	var walk func(reflect.Type)
	walk = func(value reflect.Type) {
		if value.Kind() == reflect.Pointer {
			value = value.Elem()
		}
		for i := 0; i < value.NumField(); i++ {
			field := value.Field(i)
			if field.Name == "_struct" {
				continue
			}
			fieldType := field.Type
			if fieldType.Kind() == reflect.Pointer {
				fieldType = fieldType.Elem()
			}
			if field.Anonymous && fieldType.Name() != "HeartbeatTxnFields" {
				walk(fieldType)
				continue
			}
			fields = append(fields, field.Name)
		}
	}
	walk(reflect.TypeOf(types.Transaction{}))
	return fields
}

func txTypeStrings(values []types.TxType) []string {
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = string(value)
	}
	return result
}

func spendEffectStrings(values []txeffects.SpendEffect) []string {
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = string(value)
	}
	return result
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func stringSetDiff(left, right []string) string {
	leftSet := stringSet(left)
	rightSet := stringSet(right)
	var onlyLeft, onlyRight []string
	for value := range leftSet {
		if _, ok := rightSet[value]; !ok {
			onlyLeft = append(onlyLeft, value)
		}
	}
	for value := range rightSet {
		if _, ok := leftSet[value]; !ok {
			onlyRight = append(onlyRight, value)
		}
	}
	sort.Strings(onlyLeft)
	sort.Strings(onlyRight)
	if len(onlyLeft) == 0 && len(onlyRight) == 0 {
		return ""
	}
	return fmt.Sprintf("only left=%v, only right=%v", onlyLeft, onlyRight)
}

func assertSameStrings(t *testing.T, label string, got, want []string) {
	t.Helper()
	if diff := stringSetDiff(got, want); diff != "" {
		t.Fatalf("%s mismatch: %s; got=%v", label, diff, got)
	}
	if len(got) != len(stringSet(got)) || len(want) != len(stringSet(want)) {
		t.Fatalf("%s contains duplicate entries", label)
	}
}
