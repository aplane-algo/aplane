// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package cosignerrefs

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/hostmeta"

	"github.com/aplane-algo/aplane/internal/cosigner/keytypes"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
)

func TestImportGetListDelete(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	export := testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))

	rec, err := Import(paths, "Lab-Cosigner", export)
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	if rec.Name != "lab-cosigner" {
		t.Fatalf("Name = %q, want normalized lab-cosigner", rec.Name)
	}
	if rec.Schema != RecordSchema {
		t.Fatalf("Schema = %q, want %q", rec.Schema, RecordSchema)
	}
	if rec.ImportedAt == "" {
		t.Fatal("ImportedAt is empty")
	}

	got, ok, err := Get(paths, "lab-cosigner")
	if err != nil || !ok {
		t.Fatalf("Get() = (%#v, %v, %v), want record", got, ok, err)
	}
	if got.PublicKeyHex != rec.PublicKeyHex {
		t.Fatalf("PublicKeyHex = %q, want %q", got.PublicKeyHex, rec.PublicKeyHex)
	}

	list, invalid, err := List(paths)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("List() invalid = %+v, error = %v", invalid, err)
	}
	if len(list) != 1 || list[0].Name != "lab-cosigner" {
		t.Fatalf("List() = %#v, want one lab-cosigner record", list)
	}

	removal, err := Remove(paths, "lab-cosigner")
	if err != nil || !removal.Removed || removal.Path != paths.CosignerRefPath("lab-cosigner") || removal.ComponentKey != rec.ComponentKey {
		t.Fatalf("Remove() = (%+v, %v), want removed", removal, err)
	}
	_, ok, err = Get(paths, "lab-cosigner")
	if err != nil || ok {
		t.Fatalf("Get(after delete) = (_, %v, %v), want absent", ok, err)
	}
}

func TestImportIsIdempotentAndRejectsNameReplacement(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	firstExport := testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))
	first, err := Import(paths, "prod-cosigner", firstExport)
	if err != nil {
		t.Fatal(err)
	}
	idempotent, err := Import(paths, "prod-cosigner", firstExport)
	if err != nil {
		t.Fatalf("identical Import() error = %v", err)
	}
	if idempotent.ComponentKey != first.ComponentKey || idempotent.ImportedAt != first.ImportedAt {
		t.Fatalf("identical Import() rewrote record: first=%#v second=%#v", first, idempotent)
	}

	secondExport := testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xcd))
	_, err = Import(paths, "prod-cosigner", secondExport)
	if err == nil || !strings.Contains(err.Error(), "remove it explicitly") {
		t.Fatalf("replacement Import() error = %v, want explicit removal requirement", err)
	}
	stored, found, getErr := Get(paths, "prod-cosigner")
	if getErr != nil || !found {
		t.Fatalf("Get() after rejected replacement = (%#v, %v, %v)", stored, found, getErr)
	}
	if stored.ComponentKey != first.ComponentKey {
		t.Fatalf("stored Witness Key ID = %q, want original %q", stored.ComponentKey, first.ComponentKey)
	}
}

func TestImportRejectsMismatchedWitnessIdentity(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	publicKey := bytesOfLen(falcon1024family.PublicKeySize, 0xab)
	otherPublicKey := bytesOfLen(falcon1024family.PublicKeySize, 0xcd)
	otherID, err := witness.ID(witness.Falcon1024V1, otherPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "public key does not match Witness Key ID",
			mutate: func(envelope map[string]any) {
				envelope["witness_key_id"] = otherID
			},
			want: "does not match",
		},
		{
			name: "unsupported key type",
			mutate: func(envelope map[string]any) {
				const unsupported = "aplane.witness-unknown.v1"
				envelope["key_type"] = unsupported
				envelope["witness_key_id"] = witness.DeriveID(unsupported, publicKey)
			},
			want: "is not a witness key type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var envelope map[string]any
			if err := json.Unmarshal(testExportJSON(t, witness.Falcon1024V1, publicKey), &envelope); err != nil {
				t.Fatal(err)
			}
			tt.mutate(envelope)
			data, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := Import(paths, "invalid", data); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Import() error = %v, want %q", err, tt.want)
			}
			if _, found, err := Get(paths, "invalid"); err != nil || found {
				t.Fatalf("invalid reference persisted: found=%v err=%v", found, err)
			}
		})
	}
}

func TestImportAllowsFormerEndpointDiscoveryNamespace(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	export := testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))
	record, err := Import(paths, "endpoint-manual-planted", export)
	if err != nil {
		t.Fatalf("Import(endpoint-* name) error = %v", err)
	}
	if record.Name != "endpoint-manual-planted" {
		t.Fatalf("record name = %q", record.Name)
	}
}

// List reports every file that is not a valid reference beside the valid
// ones: one bad file never hides the rest. A file named for a reference name
// is cleared with Remove; any other one has to be deleted by hand.
func TestListReportsInvalidFilesBesideTheValidOnes(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	if _, err := Import(paths, "valid", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(paths.CosignerRefPath("valid"))
	if err != nil {
		t.Fatal(err)
	}
	writeRawRecordBytes(t, paths, "bad", []byte(`{"schema":"wrong"}`))
	unreachable := []string{"._lab.json", "Foo.json", "a..b.json", "my ref.json"}
	for _, file := range unreachable {
		if err := os.WriteFile(filepath.Join(paths.CosignerRefsDir(), file), valid, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	records, invalid, err := List(paths)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(records) != 1 || records[0].Name != "valid" {
		t.Fatalf("List() records = %#v, want the valid one", records)
	}
	want := []InvalidRecord{
		{Path: filepath.Join(paths.CosignerRefsDir(), "._lab.json"), Stem: "._lab", Reason: `"._lab" is not a reference name`},
		{Path: filepath.Join(paths.CosignerRefsDir(), "Foo.json"), Stem: "Foo", Reason: `"Foo" is not a reference name`},
		{Path: filepath.Join(paths.CosignerRefsDir(), "a..b.json"), Stem: "a..b", Reason: `"a..b" is not a reference name`},
		{Path: paths.CosignerRefPath("bad"), Stem: "bad", Reason: `unsupported schema "wrong"`, Removable: true},
		{Path: filepath.Join(paths.CosignerRefsDir(), "my ref.json"), Stem: "my ref", Reason: `"my ref" is not a reference name`},
	}
	if !reflect.DeepEqual(invalid, want) {
		t.Fatalf("List() invalid = %+v\nwant %+v", invalid, want)
	}
	if got, want := invalid[1].String(), fmt.Sprintf("%q", invalid[1].Path)+`: "Foo" is not a reference name (remove does not reach it; delete the file to clear it)`; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if got, want := invalid[3].String(), fmt.Sprintf("%q", invalid[3].Path)+`: unsupported schema "wrong" (remove reference bad to clear it)`; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	if removal, err := Remove(paths, "bad"); err != nil || !removal.Removed || removal.ComponentKey != "" {
		t.Fatalf("Remove(bad) = %+v, %v", removal, err)
	}
	if _, invalid, err = List(paths); err != nil || len(invalid) != len(unreachable) {
		t.Fatalf("List() after Remove invalid = %+v, %v; want the unreachable files only", invalid, err)
	}
}

// Choosing a cosigner by Witness Key ID takes a valid match even beside
// invalid files. With no valid match it fails naming them, since the one
// sought may be among them; with none, the ID is simply not found.
func TestResolveByWitnessKeyIDNamesInvalidFilesOnlyWithoutAMatch(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	pub := bytesOfLen(falcon1024family.PublicKeySize, 0xab)
	if _, err := Import(paths, "valid", testExportJSON(t, witness.Falcon1024V1, pub)); err != nil {
		t.Fatal(err)
	}
	matching, err := witness.ID(witness.Falcon1024V1, pub)
	if err != nil {
		t.Fatal(err)
	}
	other, err := witness.ID(witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xcd))
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(id string) (map[string]string, error) {
		params, _, err := ResolveCreationParamsForComponents(paths, "test.cosigned.v1", []string{witness.Falcon1024V1}, map[string]string{ParamCosignerName: id})
		return params, err
	}

	if _, err := resolve(other); err == nil || errors.Is(err, ErrInvalidRecord) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("resolve(no match, no invalid files) error = %v, want not found", err)
	}
	writeRawRecordBytes(t, paths, "bad", []byte(`{"schema":"wrong"}`))
	if resolved, err := resolve(matching); err != nil || resolved[keytypes.ParameterCosignerPublicKey] != hex.EncodeToString(pub) {
		t.Fatalf("resolve(match) = %v, %v; want the valid reference", resolved, err)
	}
	// A REST client gets this error, so it names the file, not its path on
	// the signer.
	_, err = resolve(other)
	if !errors.Is(err, ErrInvalidRecord) || !strings.HasSuffix(err.Error(), `these reference files are not valid: "bad.json": unsupported schema "wrong"`) ||
		strings.Contains(err.Error(), paths.CosignerRefsDir()) {
		t.Fatalf("resolve(no match) error = %v, want the invalid file named by its file name", err)
	}
}

func TestResolveCreationParamsUsesImportedReference(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	pub := bytesOfLen(falcon1024family.PublicKeySize, 0xab)
	componentKey, err := witness.ID(witness.Falcon1024V1, pub)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	if _, err := Import(paths, "lab-cosigner", testExportJSON(t, witness.Falcon1024V1, pub)); err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	resolved, _, err := ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", []string{witness.Falcon1024V1}, map[string]string{
		ParamCosignerName: "lab-cosigner",
	})
	if err != nil {
		t.Fatalf("ResolveCreationParamsForComponents() error = %v", err)
	}
	if got := resolved[keytypes.ParameterCosignerPublicKey]; got != strings.Repeat("ab", falcon1024family.PublicKeySize) {
		t.Fatalf("cosigner_public_key = %q, want imported public key", got)
	}
	if _, ok := resolved[ParamCosignerName]; ok {
		t.Fatalf("resolved params still contain %s: %#v", ParamCosignerName, resolved)
	}

	resolved, rec, err := ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", []string{witness.Falcon1024V1}, map[string]string{
		ParamCosignerName: componentKey,
	})
	if err != nil {
		t.Fatalf("ResolveCreationParamsForComponents(Witness Key ID) error = %v", err)
	}
	if rec == nil || rec.Name != "lab-cosigner" || rec.ComponentKey != componentKey {
		t.Fatalf("resolved reference = %+v, want lab-cosigner", rec)
	}
	if got := resolved[keytypes.ParameterCosignerPublicKey]; got != strings.Repeat("ab", falcon1024family.PublicKeySize) {
		t.Fatalf("Witness Key ID cosigner_public_key = %q, want imported public key", got)
	}
}

func TestResolveCreationParamsForBoundedProvider(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	pub := bytesOfLen(falcon1024family.PublicKeySize, 0x7c)
	if _, err := Import(paths, "bounded-cosigner", testExportJSON(t, witness.Falcon1024V1, pub)); err != nil {
		t.Fatal(err)
	}
	resolved, _, err := ResolveCreationParamsForComponents(
		paths,

		"aplane.custom-bounded-cosigner.v1",
		[]string{witness.Falcon1024V1},
		map[string]string{ParamCosignerName: "bounded-cosigner", "limit": "10"},
	)
	if err != nil {
		t.Fatalf("ResolveCreationParamsForComponents() error = %v", err)
	}
	if got := resolved[keytypes.ParameterCosignerPublicKey]; got != strings.Repeat("7c", falcon1024family.PublicKeySize) {
		t.Fatalf("cosigner_public_key = %q, want imported public key", got)
	}
	if resolved["limit"] != "10" {
		t.Fatalf("resolved params lost provider parameter: %#v", resolved)
	}
}

// A reference resolves when the account type takes its type. A type other
// than the default is recorded beside the key; the default never is. A type
// the request already gives must be the reference's.
func TestResolveCreationParamsTakesAnyListedCosignerType(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	falconPub := bytesOfLen(falcon1024family.PublicKeySize, 0xab)
	edPub := bytesOfLen(witness.Ed25519PublicKeySize, 0xcd)
	for name, pub := range map[string][]byte{"falcon": falconPub, "ed": edPub} {
		keyType := witness.Falcon1024V1
		if name == "ed" {
			keyType = witness.Ed25519V1
		}
		if _, err := Import(paths, name, testExportJSON(t, keyType, pub)); err != nil {
			t.Fatalf("Import(%s) error = %v", name, err)
		}
	}
	both := []string{witness.Falcon1024V1, witness.Ed25519V1}

	resolved, _, err := ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", both, map[string]string{ParamCosignerName: "ed"})
	if err != nil {
		t.Fatalf("Ed25519 reference: %v", err)
	}
	if resolved[keytypes.ParameterCosignerPublicKey] != hex.EncodeToString(edPub) || resolved[hostmeta.CosignerKeyTypeParameter] != witness.Ed25519V1 {
		t.Fatalf("Ed25519 reference resolved to %v", resolved)
	}
	resolved, _, err = ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", both, map[string]string{ParamCosignerName: "falcon"})
	if err != nil {
		t.Fatalf("Falcon reference: %v", err)
	}
	if _, recorded := resolved[hostmeta.CosignerKeyTypeParameter]; recorded {
		t.Fatalf("the default type was recorded: %v", resolved)
	}

	for _, tc := range []struct {
		name   string
		types  []string
		params map[string]string
		want   string
	}{
		{"a type the account type doesn't take", []string{witness.Falcon1024V1}, map[string]string{ParamCosignerName: "ed"}, "takes aplane.witness-falcon1024.v1"},
		{"a type that contradicts the reference", both, map[string]string{ParamCosignerName: "ed", hostmeta.CosignerKeyTypeParameter: witness.Falcon1024V1}, "contradicts"},
	} {
		if _, _, err := ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", tc.types, tc.params); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
	// An empty type isn't a contradiction: the provider refuses it as empty.
	// One with stray spaces is compared as the type it names.
	for _, given := range []string{"", " " + witness.Ed25519V1 + " "} {
		if _, _, err := ResolveCreationParamsForComponents(paths, "aplane.falcon1024.v1", both, map[string]string{ParamCosignerName: "ed", hostmeta.CosignerKeyTypeParameter: given}); err != nil {
			t.Errorf("type %q: error = %v, want the reference to resolve", given, err)
		}
	}
}

func TestResolveCreationParamsRejectsConflictingInputs(t *testing.T) {
	_, _, err := ResolveCreationParamsForComponents(storepaths.NewPaths(t.TempDir()), "aplane.falcon1024.v1", []string{witness.Falcon1024V1}, map[string]string{
		ParamCosignerName:                   "lab-cosigner",
		keytypes.ParameterCosignerPublicKey: strings.Repeat("ab", falcon1024family.PublicKeySize),
	})
	if err == nil {
		t.Fatal("ResolveCreationParamsForComponents() error = nil, want conflicting input rejection")
	}
	if !strings.Contains(err.Error(), "not both") {
		t.Fatalf("ResolveCreationParamsForComponents() error = %v, want not both", err)
	}
}

// Only the current record schema is read. Earlier schemas and their fields
// are rejected rather than migrated.
func TestGetRejectsRetiredSchemaAndFields(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	record, err := ParseImport("strict", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab)))
	if err != nil {
		t.Fatal(err)
	}
	record.ImportedAt = "2026-08-17T00:00:00Z"
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"v1 schema":        func(raw map[string]any) { raw["schema"] = "aplane.cosigner-public-key-ref.v1" },
		"source":           func(raw map[string]any) { raw["source"] = "discovery" },
		"migration_origin": func(raw map[string]any) { raw["migration_origin"] = "v1_client_discovery" },
	} {
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		mutate(raw)
		writeRawRecord(t, paths, "strict", raw)
		if _, _, err := Get(paths, "strict"); err == nil {
			t.Errorf("Get() accepted a record with a retired %s", name)
		}
	}
}

func writeRawRecord(t *testing.T, paths storepaths.Paths, name string, raw map[string]any) {
	t.Helper()
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	writeRawRecordBytes(t, paths, name, data)
}

func writeRawRecordBytes(t *testing.T, paths storepaths.Paths, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(paths.CosignerRefsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.CosignerRefPath(name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testExportJSON(t *testing.T, keyType string, pub []byte) []byte {
	t.Helper()
	componentKey, err := witness.ID(keyType, pub)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	env, err := NewExportEnvelope(componentKey, keyType, hex.EncodeToString(pub))
	if err != nil {
		t.Fatalf("NewExportEnvelope() error = %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal(export) error = %v", err)
	}
	return data
}

func bytesOfLen(n int, fill byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = fill
	}
	return b
}

// Remove takes a reference name exactly as listed. Removing "Foo" beside a
// valid "foo" would otherwise delete foo.json and leave Foo.json, so it is
// refused, naming both files.
func TestRemoveRefusesANameNotAsListed(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	if _, err := Import(paths, "foo", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(paths.CosignerRefPath("foo"))
	if err != nil {
		t.Fatal(err)
	}
	upper := filepath.Join(paths.CosignerRefsDir(), "Foo.json")
	if err := os.WriteFile(upper, valid, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"Foo", " foo"} {
		removal, err := Remove(paths, name)
		want := fmt.Sprintf(`remove takes a reference name exactly as listed: %q would be the reference "foo", stored as "foo.json", not %q`, name, name+".json")
		if err == nil || err.Error() != want || removal.Removed {
			t.Fatalf("Remove(%q) = %+v, %v; want %q", name, removal, err, want)
		}
	}
	for _, path := range []string{paths.CosignerRefPath("foo"), upper} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("a refused remove deleted %s: %v", path, err)
		}
	}
	if removal, err := Remove(paths, "foo"); err != nil || removal.Path != paths.CosignerRefPath("foo") {
		t.Fatalf("Remove(foo) = %+v, %v", removal, err)
	}
	records, invalid, err := List(paths)
	if err != nil || len(records) != 0 || len(invalid) != 1 || invalid[0].Path != upper {
		t.Fatalf("List() after Remove(foo) = %+v, %+v, %v; want only Foo.json reported", records, invalid, err)
	}
}

// An entry that cannot be read, or is not a regular file, is reported, not
// fatal, and Remove does not reach it. A dangling symlink is reported too, and
// Remove deletes it. Only a directory that cannot be read fails the list.
func TestListReportsEntriesItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	paths := storepaths.NewPaths(t.TempDir())
	if _, err := Import(paths, "foo", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))); err != nil {
		t.Fatal(err)
	}
	dir := paths.CosignerRefsDir()
	if err := os.WriteFile(filepath.Join(dir, "locked.json"), []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]string{"todir.json": target, "dangling.json": filepath.Join(dir, "missing")} {
		if err := os.Symlink(link, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	records, invalid, err := List(paths)
	if err != nil || len(records) != 1 || records[0].Name != "foo" {
		t.Fatalf("List() = %+v, %v; want the valid reference", records, err)
	}
	want := []InvalidRecord{
		{Path: filepath.Join(dir, "dangling.json"), Stem: "dangling", Reason: "symlink to a missing file", Removable: true},
		{Path: filepath.Join(dir, "dir.json"), Stem: "dir", Reason: "is a directory"},
		{Path: filepath.Join(dir, "locked.json"), Stem: "locked", Reason: "cannot be read: permission denied"},
		{Path: filepath.Join(dir, "todir.json"), Stem: "todir", Reason: "is a directory"},
	}
	if !reflect.DeepEqual(invalid, want) {
		t.Fatalf("List() invalid = %+v\nwant %+v", invalid, want)
	}
	if removal, err := Remove(paths, "dangling"); err != nil || !removal.Removed {
		t.Fatalf("Remove(dangling) = %+v, %v", removal, err)
	}
	for _, name := range []string{"locked", "todir", "dir"} {
		if removal, err := Remove(paths, name); err == nil || removal.Removed {
			t.Fatalf("Remove(%s) = %+v, %v; want it refused", name, removal, err)
		}
	}

	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, _, err := List(paths); err == nil || !strings.HasPrefix(err.Error(), "failed to read cosigner reference directory: ") {
		t.Fatalf("List() of an unreadable directory error = %v, want it to fail", err)
	}
}

// A removal syncs the reference directory after the file goes, so a crash
// never brings it back. A removal of a name that holds nothing removes
// nothing but syncs the directory too, so a retry after a removal whose
// sync failed is durable; with no directory there is nothing to sync.
func TestRemoveIsDurable(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	if _, err := Import(paths, "foo", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))); err != nil {
		t.Fatal(err)
	}
	var synced []string
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync {
			synced = append(synced, path)
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if removal, err := Remove(paths, "foo"); err != nil || !removal.Removed {
		t.Fatalf("Remove(foo) = %+v, %v", removal, err)
	}
	if !reflect.DeepEqual(synced, []string{paths.CosignerRefsDir()}) {
		t.Fatalf("synced %v, want the reference directory", synced)
	}
	synced = nil
	if removal, err := Remove(paths, "foo"); err != nil || removal.Removed || !reflect.DeepEqual(synced, []string{paths.CosignerRefsDir()}) {
		t.Fatalf("Remove(foo) again = %+v, %v, synced %v", removal, err, synced)
	}
	if removal, err := Remove(storepaths.NewPaths(t.TempDir()), "foo"); err != nil || removal.Removed {
		t.Fatalf("Remove(foo) with no reference directory = %+v, %v", removal, err)
	}
}

// A removal whose directory sync fails has unlinked the file and reports
// the failure; its retry finds nothing, and syncs the directory before it
// reports success, so the removal is durable when the operator is told so.
func TestARemovalRetrySyncsTheDirectory(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	if _, err := Import(paths, "foo", testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))); err != nil {
		t.Fatal(err)
	}
	fail, synced := true, 0
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op != fsutil.OpDirSync {
			return nil
		}
		if fail {
			fail = false
			return errors.New("injected directory sync failure")
		}
		synced++
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if removal, err := Remove(paths, "foo"); err == nil {
		t.Fatalf("the removal whose sync failed = %+v", removal)
	}
	if _, err := os.Lstat(paths.CosignerRefPath("foo")); !os.IsNotExist(err) {
		t.Fatalf("the file after the failed removal: %v", err)
	}
	if removal, err := Remove(paths, "foo"); err != nil || removal.Removed || synced != 1 {
		t.Fatalf("the retry = %+v, %v, synced %d", removal, err, synced)
	}
}

// An import whose directory sync fails has already renamed the record into
// place; its retry finds the same reference there and syncs the directory
// before reporting it imported, failing while the sync still fails.
func TestAnImportRetrySyncsTheDirectory(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	env := testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, 0xab))
	renamed, fail, synced := false, 1, []string(nil)
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename {
			renamed = true
		}
		if op != fsutil.OpDirSync || !renamed {
			return nil
		}
		if fail > 0 {
			fail--
			return errors.New("injected directory sync failure")
		}
		synced = append(synced, path)
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if _, err := Import(paths, "foo", env); err == nil {
		t.Fatal("the import whose sync failed succeeded")
	}
	if _, err := os.Lstat(paths.CosignerRefPath("foo")); err != nil {
		t.Fatalf("the record after the failed import: %v", err)
	}
	fail = 1
	if _, err := Import(paths, "foo", env); err == nil {
		t.Fatal("a retry whose sync fails again succeeded")
	}
	rec, err := Import(paths, "foo", env)
	if err != nil || rec == nil || !slices.Equal(synced, []string{paths.CosignerRefsDir()}) {
		t.Fatalf("the retry = %+v, %v, synced %v", rec, err, synced)
	}
}

// Every import syncs the product directory after making sure the reference
// directory is there, before it writes the record: the first creates the
// directory, and a later one finds it present but perhaps not durable.
func TestImportSyncsTheReferenceDirectorysParent(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var trace []string
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		trace = append(trace, string(op)+" "+path)
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	parent := "dir-sync " + filepath.Dir(paths.CosignerRefsDir())
	for i, name := range []string{"foo", "bar"} {
		trace = nil
		if _, err := Import(paths, name, testExportJSON(t, witness.Falcon1024V1, bytesOfLen(falcon1024family.PublicKeySize, byte(i)))); err != nil {
			t.Fatal(err)
		}
		synced, renamed := slices.Index(trace, parent), slices.Index(trace, "rename "+paths.CosignerRefPath(name))
		if synced < 0 || renamed < 0 || synced > renamed {
			t.Fatalf("import %s: %v", name, trace)
		}
	}
}
