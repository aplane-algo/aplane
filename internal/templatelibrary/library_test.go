// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package templatelibrary

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	sdkcrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
	"github.com/aplane-algo/aplane/library/templates"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

const testIdentityID = "default"

func TestListProjectsLibraryTemplatesAndInstalledStatus(t *testing.T) {
	falcon1024.RegisterClient()
	paths := newLibraryTestPaths(t)
	writeLibraryFile(t, paths, "generic.yaml", testGenericTemplateYAML("library-generic", "Library Generic"))
	writeLibraryFile(t, paths, "composed.yaml", testComposedTemplateYAML("falcon1024-library", "Composed Library"))
	writeLibraryFile(t, paths, "README.md", []byte("ignored"))

	installed := mustParseYAML(t, "installed.yaml", testGenericTemplateYAML("library-generic", "Library Generic"))
	if _, err := InstallParsed(paths, installed, cryptotest.Keyring(t, testMasterKey())); err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	byKeyType := map[string]LibraryTemplate{}
	for _, item := range items {
		byKeyType[item.KeyType] = item
	}
	if got := byKeyType["test.library-generic.v1"]; !got.Installed || got.Conflict != "" || got.Invalid != "" {
		t.Fatalf("generic status = %+v, want installed only", got)
	}
	composed := byKeyType["test.falcon1024-library.v1"]
	if composed.TemplateType != string(templatespec.TemplateTypeComposed) {
		t.Fatalf("composed TemplateType = %q, want composed", composed.TemplateType)
	}
	if len(composed.Parameters) != 1 || composed.Parameters[0].Name != "recipient" {
		t.Fatalf("composed params = %#v, want recipient param", composed.Parameters)
	}
}

func TestListMarksDuplicateLibraryDeclarationsAsConflict(t *testing.T) {
	paths := newLibraryTestPaths(t)
	writeLibraryFile(t, paths, "one.yaml", testGenericTemplateYAML("duplicate-library", "Duplicate One"))
	writeLibraryFile(t, paths, "two.yaml", testGenericTemplateYAML("duplicate-library", "Duplicate Two"))

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	duplicates := 0
	for _, item := range items {
		if item.KeyType != "test.duplicate-library.v1" {
			continue
		}
		duplicates++
		if item.Conflict == "" || !strings.Contains(item.Conflict, "multiple library files") {
			t.Fatalf("item conflict = %q, want duplicate conflict", item.Conflict)
		}
	}
	if duplicates != 2 {
		t.Fatalf("duplicate item count = %d, want 2", duplicates)
	}
}

func TestParseYAMLRejectsMissingTemplateMode(t *testing.T) {
	_, err := ParseYAML("legacy.yaml", []byte(`schema_version: 1
template_type: generic
publisher: test
family: legacy
version: 1
display_name: Legacy
valid_rekey_target: false
teal: |
  int 1
`))
	if err == nil {
		t.Fatal("ParseYAML() error = nil, want missing template_mode rejection")
	}
	if !strings.Contains(err.Error(), "template_mode is required") {
		t.Fatalf("ParseYAML() error = %q, want missing template_mode rejection", err.Error())
	}
}

func TestParseYAMLDefaultsMissingOpcodeCeiling(t *testing.T) {
	_, err := ParseYAML("missing-opcode-ceiling.yaml", []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: missing-opcode-ceiling
version: 1
display_name: Missing Opcode Ceiling
valid_rekey_target: false
teal: |
  int 1
`))
	if err != nil {
		t.Fatalf("ParseYAML() error = %v, want omitted ceiling accepted", err)
	}
}

func TestParseYAMLRejectsExplicitZeroOpcodeCeiling(t *testing.T) {
	_, err := ParseYAML("zero-opcode-ceiling.yaml", []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: zero-opcode-ceiling
version: 1
display_name: Zero Opcode Ceiling
valid_rekey_target: false
max_opcode_cost: 0
teal: |
  int 1
`))
	if err == nil || !strings.Contains(err.Error(), "max_opcode_cost must be greater than zero") {
		t.Fatalf("ParseYAML() error = %v, want explicit-zero rejection", err)
	}
}

const testBoundedTemplateYAML = `schema_version: 2
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: test
family: bounded-library
version: 1
display_name: Bounded Library
valid_rekey_target: true
description: Test bounded template
derivation_version: 3
max_opcode_cost: 20000
bounded:
  contract: bounded2
  spend_effects: [pay, axfer]
  max_fee: 2000
  rekey: refused
teal: |
  int 1
  return
`

func TestInstallComposedSchemaV2BoundedTemplate(t *testing.T) {
	falcon1024.RegisterClient()
	paths := newLibraryTestPaths(t)
	data := []byte(testBoundedTemplateYAML)
	parsed, err := ParseYAML("bounded.yaml", data)
	if err != nil {
		t.Fatalf("ParseYAML() error = %v", err)
	}
	if parsed.KeyType != "test.bounded-library.v1" || parsed.TemplateType != templatespec.TemplateTypeComposed {
		t.Fatalf("ParseYAML() = %#v", parsed)
	}
	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	stored, err := templatestore.LoadTemplateFromPath(installed.OutputPath, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("LoadTemplateFromPath() error = %v", err)
	}
	reparsed, err := ParseYAML(installed.OutputPath, stored)
	if err != nil {
		t.Fatalf("ParseYAML(stored) error = %v", err)
	}
	if reparsed.KeyType != parsed.KeyType {
		t.Fatalf("stored key type = %q, want %q", reparsed.KeyType, parsed.KeyType)
	}
}

// A bounded1 template does not import: the contract, its administrative
// operations, and a missing rekey setting are each refused.
func TestParseYAMLRefusesBounded1Template(t *testing.T) {
	falcon1024.RegisterClient()
	for _, test := range []struct {
		name, old, new, want string
	}{
		{name: "bounded1 contract", old: "contract: bounded2", new: "contract: bounded1", want: `unsupported host contract "bounded1"`},
		{name: "administrative operations", old: "rekey: refused", new: "admin_operations: []", want: "field admin_operations not found"},
		{name: "missing rekey", old: "  rekey: refused\n", new: "", want: "bounded.rekey is required"},
		{name: "unknown rekey", old: "rekey: refused", new: "rekey: admin_key", want: `unsupported rekey setting "admin_key"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := strings.Replace(testBoundedTemplateYAML, test.old, test.new, 1)
			if data == testBoundedTemplateYAML {
				t.Fatalf("fixture does not contain %q", test.old)
			}
			if _, err := ParseYAML("bounded.yaml", []byte(data)); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ParseYAML() error = %v, want %q", err, test.want)
			}
		})
	}
}

// The default library ships no retired template: each file parses as a current
// template, and none is one of the templates retired with bounded1.
func TestShippedLibraryHoldsNoRetiredTemplate(t *testing.T) {
	falcon1024.RegisterClient()
	retired := []string{"aplane." + "falcon1024-allowlist.v1", "aplane." + "falcon1024-allowlist.v2", "aplane." + "falcon1024-timelock.v1"}
	entries, err := templates.FS.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	shipped := 0
	for _, entry := range entries {
		data, err := templates.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseYAML(entry.Name(), data)
		if err != nil {
			t.Fatalf("shipped template %s does not parse: %v", entry.Name(), err)
		}
		if slices.Contains(retired, parsed.KeyType) {
			t.Fatalf("shipped template %s is the retired %s", entry.Name(), parsed.KeyType)
		}
		shipped++
	}
	if shipped == 0 {
		t.Fatal("the default library ships no template")
	}
}

func TestListInvalidPrecedenceSkipsConflictDetection(t *testing.T) {
	paths := newLibraryTestPaths(t)
	writeLibraryFile(t, paths, "invalid.yaml", []byte("not: valid: yaml: ["))

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	var invalid *LibraryTemplate
	for i := range items {
		if items[i].FileName == "invalid.yaml" {
			invalid = &items[i]
			break
		}
	}
	if invalid == nil {
		t.Fatal("invalid.yaml not listed")
		return
	}
	if invalid.Invalid == "" {
		t.Fatal("Invalid is empty, want parse error")
	}
	if invalid.Conflict != "" || invalid.Installed {
		t.Fatalf("invalid item status = %+v, want no conflict/installed", *invalid)
	}
}

func TestListIncludesInstalledTemplateWithoutLibrarySource(t *testing.T) {
	paths := newLibraryTestPaths(t)
	keyType := "falcon1024-installed-only-v2"
	if _, err := templatestore.SaveTemplateActive(genstoretest.Active(t, paths), testComposedTemplateYAML("falcon1024-installed-only", "Installed Only"), keyType, templatespec.TemplateTypeComposed, cryptotest.Keyring(t, testMasterKey())); err != nil {
		t.Fatalf("SaveTemplateActive() error = %v", err)
	}
	writeTemplateStateForTest(t, paths, keyType, templatespec.TemplateTypeComposed, keytypestate.StateDisabled)

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	item := findLibraryItem(items, keyType)
	if item == nil {
		t.Fatalf("installed-only template %q not listed", keyType)
		return
	}
	if item.TemplateType != string(templatespec.TemplateTypeComposed) || !item.Installed || item.Enabled {
		t.Fatalf("installed-only item = %+v, want installed disabled composed", *item)
	}
	if item.FileName != keyType+".template" {
		t.Fatalf("installed-only FileName = %q, want template filename", item.FileName)
	}
}

func TestInstallFromLibraryRejectsAmbiguousTemplateRef(t *testing.T) {
	paths := newLibraryTestPaths(t)
	writeLibraryFile(t, paths, "one.yaml", testGenericTemplateYAML("ambiguous-library", "Ambiguous One"))
	writeLibraryFile(t, paths, "two.yaml", testGenericTemplateYAML("ambiguous-library", "Ambiguous Two"))

	_, err := InstallFromLibrary(paths, TemplateRef{
		KeyType:      "test.ambiguous-library.v1",
		TemplateType: templatespec.TemplateTypeGeneric,
	}, cryptotest.Keyring(t, testMasterKey()))
	if err == nil || !strings.Contains(err.Error(), "multiple library files") {
		t.Fatalf("InstallFromLibrary() error = %v, want ambiguity error", err)
	}
}

func TestInstallParsedWritesEncryptedTemplateAndDoesNotUseLibraryDir(t *testing.T) {
	paths := newLibraryTestPaths(t)
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("install-library", "Install Library"))

	result, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	if result.AlreadyExists {
		t.Fatal("InstallParsed().AlreadyExists = true, want false on first install")
	}
	if !strings.Contains(result.OutputPath, filepath.Join("identities", testIdentityID)) ||
		!strings.Contains(result.OutputPath, string(filepath.Separator)+"keytypes"+string(filepath.Separator)) {
		t.Fatalf("OutputPath = %q, want the identity's active key type directory", result.OutputPath)
	}
	if strings.Contains(result.OutputPath, "library/templates") {
		t.Fatalf("OutputPath = %q, must not write into plaintext library", result.OutputPath)
	}
	if _, err := os.Stat(result.OutputPath); err != nil {
		t.Fatalf("installed template stat error = %v", err)
	}

	again, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed(second) error = %v", err)
	}
	if !again.AlreadyExists {
		t.Fatal("InstallParsed(second).AlreadyExists = false, want true")
	}
}

func TestInstallParsedExistingTemplateCanRollbackStateChange(t *testing.T) {
	paths := newLibraryTestPaths(t)
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("install-disabled-existing", "Install Disabled Existing"))

	if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey())); err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	rec, ok, err := keytypestate.Get(paths, parsed.KeyType)
	if err != nil || !ok {
		t.Fatalf("Get(installed state) = (%+v, %v, %v), want record", rec, ok, err)
	}
	rec.State = keytypestate.StateDisabled
	if err := keytypestate.Put(paths, rec); err != nil {
		t.Fatalf("Put(disabled state) error = %v", err)
	}

	again, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed(second) error = %v", err)
	}
	if !again.AlreadyExists {
		t.Fatal("InstallParsed(second).AlreadyExists = false, want true")
	}
	if !again.StateChanged {
		t.Fatal("InstallParsed(second).StateChanged = false, want true")
	}
	if !testKeyTypeEnabled(paths, parsed.KeyType) {
		t.Fatalf("key type %q was not enabled by reinstall", parsed.KeyType)
	}

	if err := RollbackTemplateStateChange(paths, again); err != nil {
		t.Fatalf("RollbackTemplateStateChange() error = %v", err)
	}
	if !testKeyTypeDisabled(paths, parsed.KeyType) {
		t.Fatalf("key type %q = enabled, want disabled restored", parsed.KeyType)
	}
}

func TestInstallParsedRollsBackTemplateWhenStateWriteFails(t *testing.T) {
	paths := newLibraryTestPaths(t)
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("install-rollback", "Install Rollback"))
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatal(err)
	}
	// A directory where the state record goes: the template file is
	// written, and the state record then cannot be read or written.
	recordPath := active.KeyTypeRecord(parsed.KeyType)
	if err := os.Mkdir(recordPath, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey())); err == nil {
		t.Fatal("InstallParsed() error = nil, want the state write failure")
	}
	templatePath, pathErr := templatestore.GetTemplateFilePathForPaths(paths, parsed.KeyType)
	if pathErr != nil {
		t.Fatalf("GetTemplateFilePathForPaths() error = %v", pathErr)
	}
	if _, statErr := os.Stat(templatePath); !os.IsNotExist(statErr) {
		t.Fatalf("installed template stat error = %v, want removed rollback file", statErr)
	}
	if err := os.Remove(recordPath); err != nil {
		t.Fatal(err)
	}
	if _, ok, stateErr := keytypestate.Get(paths, parsed.KeyType); stateErr != nil || ok {
		t.Fatalf("key type state exists=%v err=%v, want none written", ok, stateErr)
	}
}

// A new template passes the preparation the reload after its install runs
// before anything is written. One that fails it would be the content defect
// that reload finds: the signer would enter recovery, and the install's
// rollback would then remove the files that caused it. Admission covers the
// rest of preparation, so the failure left is a template stored under a key
// type that is not its own, which only a hand-built ParsedTemplate has.
func TestInstallParsedRefusesATemplateTheReloadWouldNotLoad(t *testing.T) {
	falcon1024.RegisterClient()
	for _, tc := range []struct {
		name string
		yaml []byte
	}{
		{name: "generic", yaml: testGenericTemplateYAML("prepare-refusal", "Prepare Refusal")},
		{name: "composed", yaml: testComposedTemplateYAML("prepare-refusal", "Prepare Refusal")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := newLibraryTestPaths(t)
			parsed := mustParseYAML(t, tc.name+".yaml", tc.yaml)
			parsed.KeyType = "test.stored-elsewhere.v1"

			_, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
			if err == nil || !strings.Contains(err.Error(), "template test.stored-elsewhere.v1 would not load") ||
				!strings.Contains(err.Error(), `does not match state key type "test.stored-elsewhere.v1"`) {
				t.Fatalf("InstallParsed() error = %v, want the preparation refusal", err)
			}
			active, err := genstore.Resolve(paths)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(active.KeyTypeRecordsDir())
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("the refused install left %d entries in keytypes/, want none", len(entries))
			}
		})
	}
}

func TestInstallParsedRejectsExistingTemplateDefinitionMismatch(t *testing.T) {
	paths := newLibraryTestPaths(t)
	original := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("install-conflict", "Install Conflict"))
	if _, err := InstallParsed(paths, original, cryptotest.Keyring(t, testMasterKey())); err != nil {
		t.Fatalf("InstallParsed(original) error = %v", err)
	}

	conflictingYAML := []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: install-conflict
version: 1
display_name: "Install Conflict Changed"
valid_rekey_target: false
description: "changed same-key-type template"
max_opcode_cost: 20000
teal: |
  #pragma version 8
  int 0
`)
	conflicting := mustParseYAML(t, "conflict.yaml", conflictingYAML)
	_, err := InstallParsed(paths, conflicting, cryptotest.Keyring(t, testMasterKey()))
	if err == nil {
		t.Fatal("InstallParsed(conflicting) error = nil, want template conflict")
	}
	if !strings.Contains(err.Error(), "installed template does not match incoming definition") {
		t.Fatalf("InstallParsed(conflicting) error = %v, want mismatch context", err)
	}
}

func TestInstallParsedRejectsOtherTemplateTypeAndBuiltInConflicts(t *testing.T) {
	t.Run("other template type", func(t *testing.T) {
		falcon1024.RegisterClient()
		paths := newLibraryTestPaths(t)
		generic := mustParseYAML(t, "generic.yaml", testGenericTemplateYAML("cross-type", "Cross Type"))
		if _, err := InstallParsed(paths, generic, cryptotest.Keyring(t, testMasterKey())); err != nil {
			t.Fatalf("InstallParsed(generic) error = %v", err)
		}
		composed := mustParseYAML(t, "composed.yaml", testComposedTemplateYAML("cross-type", "Cross Type Composed"))
		_, err := InstallParsed(paths, composed, cryptotest.Keyring(t, testMasterKey()))
		if err == nil || !strings.Contains(err.Error(), "already exists as a generic template") {
			t.Fatalf("InstallParsed(composed) error = %v, want other-type conflict", err)
		}
	})

	t.Run("registered provider", func(t *testing.T) {
		keyType := "test.templatelibrary-built-in-conflict.v1"
		lsigprovider.Register(stubProvider{keyType: keyType})
		t.Cleanup(func() { lsigprovider.Unregister(keyType) })

		paths := newLibraryTestPaths(t)
		parsed := mustParseYAML(t, "conflict.yaml", testGenericTemplateYAML("templatelibrary-built-in-conflict", "Built In Conflict"))
		_, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
		if err == nil || !strings.Contains(err.Error(), "built-in provider") {
			t.Fatalf("InstallParsed() error = %v, want built-in conflict", err)
		}
	})
}

func TestInstallParsedAllowsGloballyRegisteredMatchingTemplate(t *testing.T) {
	paths := newLibraryTestPaths(t)
	yamlData := testGenericTemplateYAML("templatelibrary-matching-global", "Matching Global")
	writeLibraryFile(t, paths, "matching.yaml", yamlData)
	parsed := mustParseYAML(t, "matching.yaml", yamlData)

	spec, err := generictemplate.ParseTemplateSpec(yamlData)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if !lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec)) {
		t.Fatalf("provider %q already registered", parsed.KeyType)
	}
	t.Cleanup(func() { lsigprovider.Unregister(parsed.KeyType) })

	result, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v, want matching global provider to be allowed", err)
	}
	if result.AlreadyExists {
		t.Fatal("InstallParsed().AlreadyExists = true, want fresh install")
	}

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	var matching *LibraryTemplate
	for i := range items {
		if items[i].KeyType == parsed.KeyType {
			matching = &items[i]
			break
		}
	}
	if matching == nil {
		t.Fatalf("List() missing %s", parsed.KeyType)
		return
	}
	if matching.Conflict != "" || !matching.Installed {
		t.Fatalf("List() status = %+v, want installed without global-provider conflict", *matching)
	}
}

func TestListAndActivateCompiledProvider(t *testing.T) {
	keyType := "compiled-library-test-v1"
	keytypecatalog.Register(keytypecatalog.Entry{
		KeyType:      keyType,
		Family:       "compiled-library-test",
		Availability: keytypecatalog.AvailabilityLibrary,
	})
	if !lsigprovider.Has(keyType) {
		lsigprovider.Register(stubProvider{keyType: keyType})
		t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	}

	paths := newLibraryTestPaths(t)
	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	item := findLibraryItem(items, keyType)
	if item == nil {
		t.Fatalf("List() missing compiled provider %s", keyType)
		return
	}
	if item.TemplateType != TemplateTypeCompiledProvider {
		t.Fatalf("TemplateType = %q, want %q", item.TemplateType, TemplateTypeCompiledProvider)
	}
	if item.Installed {
		t.Fatal("compiled provider starts installed")
	}

	result, err := ActivateCompiledProvider(paths, keyType)
	if err != nil {
		t.Fatalf("ActivateCompiledProvider() error = %v", err)
	}
	if result.AlreadyExists {
		t.Fatal("ActivateCompiledProvider().AlreadyExists = true, want false")
	}
	if !testKeyTypeEnabled(paths, keyType) {
		t.Fatal("enabled state was not written")
	}
	if rec, ok, err := keytypestate.Get(paths, keyType); err != nil {
		t.Fatalf("keytypestate.Get() error = %v", err)
	} else if !ok || rec.Source != keytypestate.SourceCompiled {
		t.Fatalf("compiled provider state = %#v, exists=%v; want SourceCompiled", rec, ok)
	}

	items, err = List(paths)
	if err != nil {
		t.Fatalf("List(after activate) error = %v", err)
	}
	item = findLibraryItem(items, keyType)
	if item == nil || !item.Installed {
		t.Fatalf("compiled provider after activation = %+v, want installed", item)
	}

	removed, err := DeactivateCompiledProvider(paths, keyType, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("DeactivateCompiledProvider() error = %v", err)
	}
	if !removed.Removed {
		t.Fatal("DeactivateCompiledProvider().Removed = false, want true")
	}
	if testKeyTypeEnabled(paths, keyType) {
		t.Fatal("enabled state still exists after deactivate")
	}

	items, err = List(paths)
	if err != nil {
		t.Fatalf("List(after deactivate) error = %v", err)
	}
	item = findLibraryItem(items, keyType)
	if item == nil || item.Installed {
		t.Fatalf("compiled provider after deactivation = %+v, want not installed", item)
	}
}

func TestDeactivateCompiledProviderRejectsKeyTypeInUse(t *testing.T) {
	keyType := "compiled-library-in-use-v1"
	keytypecatalog.Register(keytypecatalog.Entry{
		KeyType:      keyType,
		Family:       "compiled-library-in-use",
		Availability: keytypecatalog.AvailabilityLibrary,
	})
	if !lsigprovider.Has(keyType) {
		lsigprovider.Register(stubProvider{keyType: keyType})
		t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	}

	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	if _, err := ActivateCompiledProvider(paths, keyType); err != nil {
		t.Fatalf("ActivateCompiledProvider() error = %v", err)
	}
	bytecode := []byte{0x26, 0x01, 0x01, 0x05, 0x81, 0x01}
	payload := apkeys.NewDSALSigPayload(keyType, keyType, []byte{0x01}, []byte{0x02}, nil, bytecode, "", nil, "")
	if err := payload.SetLogicSigOpcodeProfile(lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), false); err != nil {
		t.Fatal(err)
	}
	defer payload.ZeroSecrets()
	if _, err := apkeys.SaveNewPayload(paths, payload, false, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}

	_, err := DeactivateCompiledProvider(paths, keyType, cryptotest.Keyring(t, masterKey))
	if err == nil {
		t.Fatal("DeactivateCompiledProvider() error = nil, want in-use rejection")
	}
	if !strings.Contains(err.Error(), "key(s) still use it") {
		t.Fatalf("DeactivateCompiledProvider() error = %v, want in-use context", err)
	}
	if !testKeyTypeEnabled(paths, keyType) {
		t.Fatal("enabled state was removed despite in-use rejection")
	}
}

func TestDeactivateCompiledProviderRejectsYAMLTemplateRecord(t *testing.T) {
	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("yaml-not-compiled", "YAML Not Compiled"))

	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}

	_, err = DeactivateCompiledProvider(paths, installed.KeyType, cryptotest.Keyring(t, masterKey))
	if err == nil {
		t.Fatal("DeactivateCompiledProvider() error = nil, want rejection for YAML template record")
	}
	if !strings.Contains(err.Error(), "not a compiled provider") || !strings.Contains(err.Error(), "apstore template repair") {
		t.Fatalf("DeactivateCompiledProvider() error = %v, want compiled-provider mismatch and repair guidance", err)
	}
	rec, ok, err := keytypestate.Get(paths, installed.KeyType)
	if err != nil || !ok || rec.Source != keytypestate.SourceYAMLGeneric {
		t.Fatalf("keytypestate.Get() = (%+v, %v, %v), want intact generic YAML record", rec, ok, err)
	}
}

func TestRemoveInstalledTemplateMovesUnusedTemplateToDeletedArchive(t *testing.T) {
	paths := newLibraryTestPaths(t)
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("remove-unused", "Remove Unused"))

	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}

	removed, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("RemoveInstalledTemplate() error = %v", err)
	}
	if !removed.Removed {
		t.Fatal("RemoveInstalledTemplate().Removed = false, want true")
	}
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	wantArchive := active.DeletedKeyTypeTemplate(parsed.KeyType)
	if removed.OutputPath != wantArchive {
		t.Fatalf("RemoveInstalledTemplate().OutputPath = %q, want %q", removed.OutputPath, wantArchive)
	}
	if _, err := os.Stat(installed.OutputPath); !os.IsNotExist(err) {
		t.Fatalf("template still exists after removal, stat err=%v", err)
	}
	if _, err := os.Stat(removed.OutputPath); err != nil {
		t.Fatalf("archived template missing after removal: %v", err)
	}
	if _, err := os.Stat(active.DeletedKeysDir()); err != nil {
		t.Fatalf("deleted keys dir missing after template removal: %v", err)
	}

	again, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("RemoveInstalledTemplate(second) error = %v", err)
	}
	if again.Removed {
		t.Fatal("RemoveInstalledTemplate(second).Removed = true, want idempotent false")
	}
}

func TestRemoveInstalledTemplateRestoresStateWhenArchiveFails(t *testing.T) {
	paths := newLibraryTestPaths(t)
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("remove-archive-fails", "Remove Archive Fails"))

	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	blockingPath := active.DeletedKeyTypeRecordsDir()
	if err := os.RemoveAll(blockingPath); err != nil {
		t.Fatalf("RemoveAll() error = %v", err)
	}
	if err := os.WriteFile(blockingPath, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("WriteFile(blocking archive dir) error = %v", err)
	}

	_, err = RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, testMasterKey()))
	if err == nil {
		t.Fatal("RemoveInstalledTemplate() error = nil, want archive failure")
	}
	if !testKeyTypeEnabled(paths, parsed.KeyType) {
		t.Fatalf("key type state for %q was not restored", parsed.KeyType)
	}
	if _, statErr := os.Stat(installed.OutputPath); statErr != nil {
		t.Fatalf("installed template stat error = %v, want source template preserved", statErr)
	}
}

func TestDisableAndEnableInstalledTemplateKeepsTemplateFile(t *testing.T) {
	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	yamlData := testGenericTemplateYAML("disable-template", "Disable Template")
	writeLibraryFile(t, paths, "disable-template.yaml", yamlData)
	parsed := mustParseYAML(t, "source.yaml", yamlData)

	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}

	disabled, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("DisableInstalledTemplate() error = %v", err)
	}
	if !disabled.Removed {
		t.Fatal("DisableInstalledTemplate().Removed = false, want true for first disable")
	}
	if _, err := os.Stat(installed.OutputPath); err != nil {
		t.Fatalf("template file missing after disable: %v", err)
	}
	if !testKeyTypeDisabled(paths, parsed.KeyType) {
		t.Fatal("disabled state was not written")
	}

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List(disabled) error = %v", err)
	}
	item := findLibraryItem(items, parsed.KeyType)
	if item == nil || !item.Installed || item.Enabled {
		t.Fatalf("disabled template list item = %+v, want installed but not enabled", item)
	}

	enabled, err := EnableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, testMasterKey()))
	if err != nil {
		t.Fatalf("EnableInstalledTemplate() error = %v", err)
	}
	if enabled.AlreadyExists {
		t.Fatal("EnableInstalledTemplate().AlreadyExists = true, want false after state change")
	}
	if testKeyTypeDisabled(paths, parsed.KeyType) {
		t.Fatal("disabled state still exists after enable")
	}
}

func TestRemoveInstalledTemplateClearsDisabledMarker(t *testing.T) {
	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("remove-disabled", "Remove Disabled"))

	if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("DisableInstalledTemplate() error = %v", err)
	}
	if !testKeyTypeDisabled(paths, parsed.KeyType) {
		t.Fatal("disabled state was not written")
	}

	removed, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("RemoveInstalledTemplate() error = %v", err)
	}
	if !removed.Removed {
		t.Fatal("RemoveInstalledTemplate().Removed = false, want true")
	}
	if testKeyTypeDisabled(paths, parsed.KeyType) {
		t.Fatal("disabled state still exists after template removal")
	}
	if templatestore.TemplateExistsForPaths(paths, parsed.KeyType, parsed.TemplateType) {
		t.Fatal("template still exists after removal")
	}
}

func TestRemoveInstalledTemplateRejectsKeyTypeInUse(t *testing.T) {
	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("remove-in-use", "Remove In Use"))

	installed, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	writeTemplateKeyInUse(t, paths, parsed.KeyType, masterKey)

	_, err = RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey))
	if err == nil {
		t.Fatal("RemoveInstalledTemplate() error = nil, want in-use rejection")
	}
	if !strings.Contains(err.Error(), "key(s) still use it") {
		t.Fatalf("RemoveInstalledTemplate() error = %v, want in-use context", err)
	}
	if _, err := os.Stat(installed.OutputPath); err != nil {
		t.Fatalf("template was removed despite in-use rejection: %v", err)
	}
}

func TestDisableInstalledTemplateRejectsKeyTypeInUse(t *testing.T) {
	paths := newLibraryTestPaths(t)
	masterKey := testMasterKey()
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("disable-in-use", "Disable In Use"))

	if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("InstallParsed() error = %v", err)
	}
	writeTemplateKeyInUse(t, paths, parsed.KeyType, masterKey)

	_, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey))
	if err == nil {
		t.Fatal("DisableInstalledTemplate() error = nil, want in-use rejection")
	}
	if !strings.Contains(err.Error(), "key(s) still use it") {
		t.Fatalf("DisableInstalledTemplate() error = %v, want in-use context", err)
	}
	if !testKeyTypeEnabled(paths, parsed.KeyType) {
		t.Fatal("enabled state was removed despite in-use rejection")
	}
	if !templatestore.TemplateExistsForPaths(paths, parsed.KeyType, parsed.TemplateType) {
		t.Fatal("template file was removed by disable")
	}
}

func TestInstalledTemplateLifecycleMatrix(t *testing.T) {
	type wantProjection struct {
		templateExists bool
		archiveExists  bool
		state          keytypestate.State
		stateExists    bool
		libraryItem    bool
		installed      bool
		enabled        bool
	}

	tests := []struct {
		name string
		run  func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte)
		want wantProjection
	}{
		{
			name: "install creates enabled product-store state",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
			},
			want: wantProjection{
				templateExists: true,
				stateExists:    true,
				state:          keytypestate.StateEnabled,
				libraryItem:    true,
				installed:      true,
				enabled:        true,
			},
		},
		{
			name: "disable keeps template but hides enabled projection",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("DisableInstalledTemplate() error = %v", err)
				}
			},
			want: wantProjection{
				templateExists: true,
				stateExists:    true,
				state:          keytypestate.StateDisabled,
				libraryItem:    true,
				installed:      true,
				enabled:        false,
			},
		},
		{
			name: "enable restores enabled projection",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("DisableInstalledTemplate() error = %v", err)
				}
				if _, err := EnableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("EnableInstalledTemplate() error = %v", err)
				}
			},
			want: wantProjection{
				templateExists: true,
				stateExists:    true,
				state:          keytypestate.StateEnabled,
				libraryItem:    true,
				installed:      true,
				enabled:        true,
			},
		},
		{
			name: "remove enabled archives template and clears state",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				if _, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("RemoveInstalledTemplate() error = %v", err)
				}
			},
			want: wantProjection{
				archiveExists: true,
			},
		},
		{
			name: "remove disabled archives template and clears state",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("DisableInstalledTemplate() error = %v", err)
				}
				if _, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("RemoveInstalledTemplate() error = %v", err)
				}
			},
			want: wantProjection{
				archiveExists: true,
			},
		},
		{
			name: "disable in use rejects without mutating file or state",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				writeTemplateKeyInUse(t, paths, parsed.KeyType, masterKey)
				if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err == nil {
					t.Fatal("DisableInstalledTemplate() error = nil, want in-use rejection")
				}
			},
			want: wantProjection{
				templateExists: true,
				stateExists:    true,
				state:          keytypestate.StateEnabled,
				libraryItem:    true,
				installed:      true,
				enabled:        true,
			},
		},
		{
			name: "remove in use rejects without mutating file or state",
			run: func(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, masterKey []byte) {
				t.Helper()
				if _, err := InstallParsed(paths, parsed, cryptotest.Keyring(t, masterKey)); err != nil {
					t.Fatalf("InstallParsed() error = %v", err)
				}
				writeTemplateKeyInUse(t, paths, parsed.KeyType, masterKey)
				if _, err := RemoveInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, cryptotest.Keyring(t, masterKey)); err == nil {
					t.Fatal("RemoveInstalledTemplate() error = nil, want in-use rejection")
				}
			},
			want: wantProjection{
				templateExists: true,
				stateExists:    true,
				state:          keytypestate.StateEnabled,
				libraryItem:    true,
				installed:      true,
				enabled:        true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths := newLibraryTestPaths(t)
			masterKey := testMasterKey()
			family := "lifecycle-" + strings.ReplaceAll(tt.name, " ", "-")
			parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML(family, "Lifecycle Matrix"))

			tt.run(t, paths, parsed, masterKey)

			assertInstalledTemplateProjection(t, paths, parsed, tt.want)
		})
	}
}

func newLibraryTestPaths(t *testing.T) storepaths.Paths {
	t.Helper()
	paths := storepaths.NewPaths(t.TempDir())
	paths = genstoretest.MintFirst(t, paths)
	if err := fsutil.MkdirAllPrivate(paths.TemplateLibraryDir()); err != nil {
		t.Fatalf("create library directory: %v", err)
	}
	return paths
}

func writeLibraryFile(t *testing.T, paths storepaths.Paths, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(paths.TemplateLibraryDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write library file: %v", err)
	}
	return path
}

func mustParseYAML(t *testing.T, path string, data []byte) ParsedTemplate {
	t.Helper()
	parsed, err := ParseYAML(path, data)
	if err != nil {
		t.Fatalf("ParseYAML() error = %v", err)
	}
	return parsed
}

func findLibraryItem(items []LibraryTemplate, keyType string) *LibraryTemplate {
	for i := range items {
		if items[i].KeyType == keyType {
			return &items[i]
		}
	}
	return nil
}

func testKeyTypeEnabled(paths storepaths.Paths, keyType string) bool {
	rec, ok, err := keytypestate.Get(paths, keyType)
	return err == nil && ok && rec.State == keytypestate.StateEnabled
}

func writeTemplateStateForTest(t *testing.T, paths storepaths.Paths, keyType string, templateType templatespec.TemplateType, state keytypestate.State) {
	t.Helper()
	source, ok := templatestore.SourceForTemplateType(templateType)
	if !ok {
		t.Fatalf("no state source for template type %q", templateType)
	}
	if err := keytypestate.Put(paths, keytypestate.Record{
		KeyType: keyType,
		Source:  source,
		State:   state,
	}); err != nil {
		t.Fatalf("keytypestate.Put() error = %v", err)
	}
}

func testKeyTypeDisabled(paths storepaths.Paths, keyType string) bool {
	rec, ok, err := keytypestate.Get(paths, keyType)
	return err == nil && ok && rec.State == keytypestate.StateDisabled
}

func writeTemplateKeyInUse(t *testing.T, paths storepaths.Paths, keyType string, masterKey []byte) {
	t.Helper()
	bytecode := []byte{0x26, 0x01, 0x01, 0x05, 0x81, 0x01}
	address := logicSigAddressForTemplateTest(t, bytecode)
	payload := apkeys.NewGenericLSigPayload(keyType, map[string]string{"recipient": address}, bytecode, "", nil, "")
	if err := payload.SetLogicSigOpcodeProfile(lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), false); err != nil {
		t.Fatal(err)
	}
	if _, err := apkeys.SaveNewPayload(paths, payload, false, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}
}

func logicSigAddressForTemplateTest(t *testing.T, bytecode []byte) string {
	t.Helper()
	lsig := sdkcrypto.LogicSigAccount{Lsig: types.LogicSig{Logic: bytecode}}
	addr, err := lsig.Address()
	if err != nil {
		t.Fatalf("LogicSig address error = %v", err)
	}
	return addr.String()
}

func assertInstalledTemplateProjection(t *testing.T, paths storepaths.Paths, parsed ParsedTemplate, want struct {
	templateExists bool
	archiveExists  bool
	state          keytypestate.State
	stateExists    bool
	libraryItem    bool
	installed      bool
	enabled        bool
}) {
	t.Helper()
	if got := templatestore.TemplateExistsForPaths(paths, parsed.KeyType, parsed.TemplateType); got != want.templateExists {
		t.Fatalf("template exists = %v, want %v", got, want.templateExists)
	}
	active, resolveErr := genstore.Resolve(paths)
	if resolveErr != nil {
		t.Fatalf("Resolve() error = %v", resolveErr)
	}
	if _, err := os.Stat(active.DeletedKeyTypeTemplate(parsed.KeyType)); (err == nil) != want.archiveExists {
		t.Fatalf("archive exists = %v, want %v (stat err=%v)", err == nil, want.archiveExists, err)
	}

	rec, ok, err := keytypestate.Get(paths, parsed.KeyType)
	if err != nil {
		t.Fatalf("Get(state) error = %v", err)
	}
	if ok != want.stateExists {
		t.Fatalf("state exists = %v, want %v", ok, want.stateExists)
	}
	if ok && rec.State != want.state {
		t.Fatalf("state = %q, want %q", rec.State, want.state)
	}

	items, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	item := findLibraryItem(items, parsed.KeyType)
	if (item != nil) != want.libraryItem {
		t.Fatalf("library item exists = %v, want %v", item != nil, want.libraryItem)
	}
	if item != nil && (item.Installed != want.installed || item.Enabled != want.enabled) {
		t.Fatalf("library projection = installed %v enabled %v, want installed %v enabled %v", item.Installed, item.Enabled, want.installed, want.enabled)
	}
}

func testMasterKey() []byte {
	return bytes.Repeat([]byte{7}, 32)
}

func testGenericTemplateYAML(family, displayName string) []byte {
	return []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: ` + family + `
version: 1
display_name: "` + displayName + `"
valid_rekey_target: false
description: "Test generic template"
max_opcode_cost: 20000
parameters:
  - name: recipient
    label: "Recipient"
    type: address
    required: true
teal: |
  #pragma version 10
  txn Receiver
  addr @recipient
  ==
  return
`)
}

func testComposedTemplateYAML(family, displayName string) []byte {
	return []byte(`schema_version: 1
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: generated
publisher: test
family: ` + family + `
version: 1
display_name: "` + displayName + `"
valid_rekey_target: true
description: "Test composed template"
max_opcode_cost: 20000
parameters:
  - name: recipient
    label: "Recipient"
    type: address
    required: true
teal: |
  txn Receiver
  addr @recipient
  ==
  assert
`)
}

type stubProvider struct {
	keyType string
}

func (s stubProvider) KeyType() string                             { return s.keyType }
func (s stubProvider) RoutingFamily() string                       { return strings.TrimSuffix(s.keyType, "-v1") }
func (s stubProvider) Version() int                                { return 1 }
func (s stubProvider) DisplayName() string                         { return s.keyType }
func (s stubProvider) Description() string                         { return "" }
func (s stubProvider) DisplayColor() string                        { return "" }
func (s stubProvider) Category() string                            { return lsigprovider.CategoryGenericLsig }
func (s stubProvider) CreationParams() []lsigprovider.ParameterDef { return nil }
func (s stubProvider) ValidateCreationParams(map[string]string) error {
	return nil
}
func (s stubProvider) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }
func (s stubProvider) BuildArgs([]byte, map[string][]byte) ([][]byte, error) {
	return nil, nil
}
func (s stubProvider) SetAlgodClient(*algod.Client) {}

// valid_rekey_target is part of a template's definition: reinstalling the
// same key type with another declaration is a conflict, as any other changed
// field of the same version is, for both template types. A corrected
// declaration needs a new version.
func TestInstallParsedRejectsAChangedValidRekeyTargetDeclaration(t *testing.T) {
	falcon1024.RegisterClient()
	for _, tc := range []struct {
		name string
		yaml []byte
		from string
		to   string
	}{
		{"generic", testGenericTemplateYAML("rekey-declaration", "Rekey Declaration"), "valid_rekey_target: false", "valid_rekey_target: true"},
		{"composed", testComposedTemplateYAML("rekey-declaration-composed", "Rekey Declaration Composed"), "valid_rekey_target: true", "valid_rekey_target: false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := newLibraryTestPaths(t)
			kr := cryptotest.Keyring(t, testMasterKey())
			original := mustParseYAML(t, "source.yaml", tc.yaml)
			if _, err := InstallParsed(paths, original, kr); err != nil {
				t.Fatalf("InstallParsed(original) error = %v", err)
			}
			again, err := InstallParsed(paths, original, kr)
			if err != nil || !again.AlreadyExists {
				t.Fatalf("reinstall of the same template = %+v, %v; want already installed", again, err)
			}
			if !strings.Contains(string(tc.yaml), tc.from) {
				t.Fatalf("test template does not declare %q", tc.from)
			}
			changed := mustParseYAML(t, "changed.yaml", []byte(strings.Replace(string(tc.yaml), tc.from, tc.to, 1)))
			_, err = InstallParsed(paths, changed, kr)
			if err == nil || !strings.Contains(err.Error(), "installed template does not match incoming definition") {
				t.Fatalf("reinstall with another declaration error = %v, want template conflict", err)
			}
		})
	}
}

// The library's HTLC template with its text changed, as a shared copy of it
// could be: a YAML double-quoted string decodes \e, \a and \u escapes. Each
// change is refused, so the template cannot be installed or imported.
func TestParseRefusesTemplateTextThatDoesNotPrint(t *testing.T) {
	data, err := templates.ReadFile("aplane.htlc.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseYAML("htlc.yaml", data); err != nil {
		t.Fatalf("the bundled template is refused: %v", err)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"display name with an escape sequence", `display_name: "HTLC"`, `display_name: "HTLC\e[2J"`,
			`display_name holds a character that does not print, shown escaped: HTLC\x1b[2J`},
		{"display name with a right-to-left override", `display_name: "HTLC"`, `display_name: "HTLC\u202e"`,
			`display_name holds a character that does not print, shown escaped: HTLC\u202e`},
		{"parameter label with a window title", `label: "Hash (SHA256)"`, `label: "Hash\e]0;x\a"`,
			`parameter hash label holds a character that does not print, shown escaped: Hash\x1b]0;x\a`},
		{"parameter description with a zero-width space", `description: "SHA256 hash`, `description: "SHA256\u200b hash`,
			`parameter hash description holds a character that does not print`},
		{"input mode label with a newline", "    max_length: 64\n    example:", "    max_length: 64\n    input_modes:\n      - name: hash\n        label: \"Has\\nh\"\n    example:",
			`parameter hash input mode hash label must be one line of text but holds a line break, shown escaped: Has\nh`},
		{"runtime argument label with a newline", `label: "Preimage"`, `label: "Pre\nimage"`,
			`runtime_arg preimage label must be one line of text but holds a line break, shown escaped: Pre\nimage`},
		{"description block scalar with two lines", `description: "Hash time-locked ALGO contract: recipient claims all with the 32-byte preimage before timeout, refund address reclaims all after"`,
			"description: |\n  Hash time-locked ALGO contract\n  for one payment",
			`description must be one line of text but holds a line break, shown escaped: Hash time-locked ALGO contract\nfor one payment`},
		{"runtime argument description with DEL", `description: "The 32-byte secret that hashes`, `description: "The 32-byte secret\x7f that hashes`,
			`runtime_arg preimage description holds a character that does not print, shown escaped: The 32-byte secret\x7f that hashes`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(string(data), tc.old, tc.new, 1)
			if changed == string(data) {
				t.Fatalf("the template has no %q", tc.old)
			}
			if _, err := ParseYAML("htlc.yaml", []byte(changed)); err == nil || !strings.Contains(err.Error(), "invalid generic template: "+tc.want) {
				t.Fatalf("ParseYAML() error = %v, want %q", err, tc.want)
			}
		})
	}
}

// A YAML block scalar ends a description with a line break, which is no part
// of it: such a template is admitted, and the library lists the text without
// the break.
func TestParseAcceptsABlockScalarDescription(t *testing.T) {
	data, err := templates.ReadFile("aplane.htlc.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	changed := string(data)
	for from, to := range map[string]string{
		`description: "Hash time-locked ALGO contract: recipient claims all with the 32-byte preimage before timeout, refund address reclaims all after"`: "description: |\n  Hash time-locked ALGO contract",
		`    description: "SHA256 hash of the 32-byte secret preimage (64 hex characters)"`:                                                               "    description: >\n      SHA256 hash of the\n      secret preimage",
		`    description: "The 32-byte secret that hashes to the stored hash"`:                                                                            "    description: |+\n      The secret\n\n",
	} {
		if !strings.Contains(changed, from) {
			t.Fatalf("the template has no %q", from)
		}
		changed = strings.Replace(changed, from, to, 1)
	}
	parsed, err := ParseYAML("htlc.yaml", []byte(changed))
	if err != nil {
		t.Fatalf("ParseYAML() error = %v", err)
	}
	if parsed.Description != "Hash time-locked ALGO contract" {
		t.Fatalf("description = %q", parsed.Description)
	}
	if got := parsed.Parameters[0].Description; got != "SHA256 hash of the secret preimage" {
		t.Fatalf("parameter description = %q", got)
	}
	if got := parsed.RuntimeArgs[0].Description; got != "The secret" {
		t.Fatalf("runtime argument description = %q", got)
	}
}

// TestParseYAMLSchemaVersion pins what an install does with each
// schema_version a template declares, or with none: there is no default.
func TestParseYAMLSchemaVersion(t *testing.T) {
	const body = `template_type: generic
template_mode: generated
publisher: test
family: schema-version
version: 1
display_name: Schema Version
valid_rekey_target: false
teal: |
  int 1
`
	for _, tt := range []struct {
		line    string
		wantErr string
	}{
		{line: "schema_version: 1\n"},
		{line: "", wantErr: "schema_version is required and must be an integer >= 1"},
		{line: "schema_version: 0\n", wantErr: "schema_version is required and must be an integer >= 1"},
		{line: "schema_version: -1\n", wantErr: "schema_version is required and must be an integer >= 1"},
		{line: "schema_version: 2\n", wantErr: "invalid generic template: schema_version 2 is newer than supported version 1"},
	} {
		_, err := ParseYAML("schema-version.yaml", []byte(tt.line+body))
		if tt.wantErr == "" && err != nil {
			t.Errorf("%q: ParseYAML() error = %v, want nil", tt.line, err)
		}
		if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
			t.Errorf("%q: ParseYAML() error = %v, want %q", tt.line, err, tt.wantErr)
		}
	}
}

// A disabled record whose fingerprint no longer matches its stored template
// passes every reload, which compares an enabled record's fingerprint only,
// until it is enabled. The enable runs the reload's checks first and refuses
// such a record with nothing changed: enabled, the reload after it would find
// an external edit and enter recovery, and the enable's rollback would then
// remove the cause.
func TestEnableInstalledTemplateRefusesARecordTheReloadWouldNotLoad(t *testing.T) {
	paths := newLibraryTestPaths(t)
	kr := cryptotest.Keyring(t, testMasterKey())
	parsed := mustParseYAML(t, "source.yaml", testGenericTemplateYAML("enable-drift", "Enable Drift"))
	if _, err := InstallParsed(paths, parsed, kr); err != nil {
		t.Fatal(err)
	}
	if _, err := DisableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, kr); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := keytypestate.Get(paths, parsed.KeyType)
	if err != nil || !ok {
		t.Fatalf("record: %v %v", ok, err)
	}
	stored := rec.Fingerprint
	rec.Fingerprint = "1:" + strings.Repeat("b", 64)
	if err := keytypestate.Put(paths, rec); err != nil {
		t.Fatal(err)
	}
	drifted, _, _ := keytypestate.Get(paths, parsed.KeyType)

	_, err = EnableInstalledTemplate(paths, parsed.KeyType, parsed.TemplateType, kr)
	if err == nil || !strings.Contains(err.Error(), "an external edit") || !strings.Contains(err.Error(), stored) ||
		!strings.Contains(err.Error(), "apadmin template import") || !strings.Contains(err.Error(), "docs/USER_KEYTYPES.md, Invalid or externally edited YAML template") {
		t.Fatalf("EnableInstalledTemplate() error = %v, want the external edit with the fingerprint the template computes, the import that repins it, and the section that says so", err)
	}
	after, _, _ := keytypestate.Get(paths, parsed.KeyType)
	if after != drifted {
		t.Fatalf("record after the refused enable = %+v, want it unchanged: %+v", after, drifted)
	}
}
