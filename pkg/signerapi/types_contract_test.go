// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	contractFixtureManifestName          = "fixture_manifest.json"
	contractFixtureHashManifestName      = "SHA256SUMS"
	contractErrorCodesFixtureName        = "error_codes.json"
	contractErrorClassificationsFileName = "error_code_classifications.json"
	contractFixtureSchemaVersion         = 1
)

// contractSuite names a fixture directory under test/contracts. The signer
// API suite is the contract the SDK repository mirrors byte for byte; the
// deployment API suite pins the deployment routes, whose one consumer is apshell's deploy, and is
// never copied to the SDKs.
type contractSuite string

const (
	signerAPIContract contractSuite = "signerapi"
	deployAPIContract contractSuite = "deployapi"
)

var contractSuites = []contractSuite{signerAPIContract, deployAPIContract}

type contractFixtureManifest struct {
	SchemaVersion int      `json:"schema_version"`
	Fixtures      []string `json:"fixtures"`
}

type contractErrorCodesFixture struct {
	SchemaVersion int      `json:"schema_version"`
	Codes         []string `json:"codes"`
}

type contractErrorClassificationsFixture struct {
	SchemaVersion   int               `json:"schema_version"`
	Classifications map[string]string `json:"classifications"`
}

func (s contractSuite) dir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "test", "contracts", string(s))
}

func (s contractSuite) path(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(s.dir(t), name)
}

func (s contractSuite) expectedFixtureNames(t *testing.T) []string {
	t.Helper()
	var manifest contractFixtureManifest
	s.readMetadata(t, contractFixtureManifestName, &manifest)
	label := string(s) + "/" + contractFixtureManifestName
	if manifest.SchemaVersion != contractFixtureSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", label, manifest.SchemaVersion, contractFixtureSchemaVersion)
	}
	names := sortedUniqueStrings(t, label, manifest.Fixtures)
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			t.Fatalf("%s contains non-json fixture %q", label, name)
		}
		if isContractMetadataFile(name) {
			t.Fatalf("%s must list API payload fixtures only, not metadata file %q", label, name)
		}
	}
	return names
}

func (s contractSuite) committedFixtureNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(s.dir(t))
	if err != nil {
		t.Fatalf("read %s contract fixture dir: %v", s, err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") && !isContractMetadataFile(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names
}

func isContractMetadataFile(name string) bool {
	switch name {
	case contractFixtureManifestName, contractErrorCodesFixtureName, contractErrorClassificationsFileName:
		return true
	default:
		return false
	}
}

func (s contractSuite) readMetadata(t *testing.T, name string, out any) {
	t.Helper()
	raw, err := os.ReadFile(s.path(t, name))
	if err != nil {
		t.Fatalf("read contract metadata %s/%s: %v", s, name, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("unmarshal contract metadata %s/%s: %v", s, name, err)
	}
}

func assertContractRoundTrip[T any](t *testing.T, suite contractSuite, name string) {
	t.Helper()
	raw, err := os.ReadFile(suite.path(t, name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}

	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("unmarshal %s into contract type: %v", name, err)
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s from contract type: %v", name, err)
	}

	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("unmarshal fixture %s as generic JSON: %v", name, err)
	}
	var got any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("unmarshal round-tripped %s as generic JSON: %v", name, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch for %s\nwant: %#v\n got: %#v", name, want, got)
	}
}

type contractRoundTrip struct {
	name string
	run  func(*testing.T, contractSuite, string)
}

// Every fixture a suite's manifest lists must round-trip, so each suite's
// table names exactly its manifest.
func TestSignerAPIContractFixturesRoundTrip(t *testing.T) {
	roundTrips := map[contractSuite][]contractRoundTrip{
		signerAPIContract: {
			{"group_sign_request_mixed.json", assertContractRoundTrip[GroupSignRequest]},
			{"group_sign_request_native_pq.json", assertContractRoundTrip[GroupSignRequest]},
			{"group_sign_request_passthrough_lsig.json", assertContractRoundTrip[GroupSignRequest]},
			{"group_sign_response_mutated.json", assertContractRoundTrip[GroupSignResponse]},
			{"assembly_request_mixed.json", assertContractRoundTrip[AssemblyRequest]},
			{"assembly_response.json", assertContractRoundTrip[AssemblyResponse]},
			{"group_plan_response_mutated.json", assertContractRoundTrip[GroupPlanResponse]},
			{"error_response.json", assertContractRoundTrip[ErrorResponse]},
			{"error_response_key_delete_refused.json", assertContractRoundTrip[ErrorResponse]},
			{"error_response_deleted_archive_full.json", assertContractRoundTrip[ErrorResponse]},
			{"keys_response_plain_host.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_bounded.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_bounded3.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_generic.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_component.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_rotating_wotsc.json", assertContractRoundTrip[KeysResponse]},
			{"keys_response_rotating_xmss.json", assertContractRoundTrip[KeysResponse]},
			{"rotating_prepare_request.json", assertContractRoundTrip[RotatingPrepareRequest]},
			{"rotating_prepare_response.json", assertContractRoundTrip[RotatingPrepareResponse]},
			{"rotating_sign_request.json", assertContractRoundTrip[RotatingSignRequest]},
			{"rotating_sign_response.json", assertContractRoundTrip[RotatingSignResponse]},
			{"keytypes_response_full.json", assertContractRoundTrip[KeyTypesResponse]},
			{"keytypes_response_bounded.json", assertContractRoundTrip[KeyTypesResponse]},
			{"keytypes_response_per_key.json", assertContractRoundTrip[KeyTypesResponse]},
			{"admin_generate_request_generic.json", assertContractRoundTrip[AdminGenerateRequest]},
			{"admin_generate_response_generic.json", assertContractRoundTrip[AdminGenerateResponse]},
			{"admin_generate_response_component.json", assertContractRoundTrip[AdminGenerateResponse]},
			{"admin_generate_prepare_response_plain_host.json", assertContractRoundTrip[AdminGeneratePrepareResponse]},
			{"admin_delete_response_success.json", assertContractRoundTrip[AdminDeleteResponse]},
			{"cancel_sign_request.json", assertContractRoundTrip[CancelSignRequest]},
			{"cancel_sign_response_not_found.json", assertContractRoundTrip[CancelSignResponse]},
			{"cancel_sign_response_success.json", assertContractRoundTrip[CancelSignResponse]},
			{"component_request.json", assertContractRoundTrip[ComponentRequest]},
			{"component_response.json", assertContractRoundTrip[ComponentResponse]},
			{"health_response_ready.json", assertContractRoundTrip[HealthResponse]},
			{"status_response_ready.json", assertContractRoundTrip[StatusResponse]},
			{"status_response_rotating.json", assertContractRoundTrip[StatusResponse]},
		},
		deployAPIContract: {
			{"account_authorizers_request.json", assertContractRoundTrip[AccountAuthorizersRequest]},
			{"account_authorizers_response.json", assertContractRoundTrip[AccountAuthorizersResponse]},
			{"account_authorizers_response_unread.json", assertContractRoundTrip[AccountAuthorizersResponse]},
			{"admin_generate_compare_request.json", assertContractRoundTrip[AdminGenerateCompareRequest]},
			{"admin_generate_compare_response_match.json", assertContractRoundTrip[AdminGenerateCompareResponse]},
			{"admin_generate_compare_response_differs.json", assertContractRoundTrip[AdminGenerateCompareResponse]},
			{"admin_generate_compare_response_unverifiable.json", assertContractRoundTrip[AdminGenerateCompareResponse]},
			{"cosigners_response.json", assertContractRoundTrip[CosignersResponse]},
			{"policy_context_response.json", assertContractRoundTrip[PolicyContextResponse]},
			{"policy_document_response_default.json", assertContractRoundTrip[PolicyDocumentResponse]},
			{"policy_document_response_own.json", assertContractRoundTrip[PolicyDocumentResponse]},
			{"asset_lookup_request.json", assertContractRoundTrip[AssetLookupRequest]},
			{"asset_lookup_response.json", assertContractRoundTrip[AssetLookupResponse]},
			{"change_file_request.json", assertContractRoundTrip[FileChangeRequest]},
			{"change_file_request_asset.json", assertContractRoundTrip[FileChangeRequest]},
			{"change_file_request_reference.json", assertContractRoundTrip[FileChangeRequest]},
			{"change_response_filed.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_open.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_open_asset.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_open_reference.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_applied_reference.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_applied_policies.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_failed.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_applying.json", assertContractRoundTrip[ChangeResponse]},
			{"change_response_rejected.json", assertContractRoundTrip[ChangeResponse]},
			{"change_list_response.json", assertContractRoundTrip[ChangeListResponse]},
			{"change_list_response_stale.json", assertContractRoundTrip[ChangeListResponse]},
		},
	}

	for _, suite := range contractSuites {
		t.Run(string(suite), func(t *testing.T) {
			var names []string
			for _, tt := range roundTrips[suite] {
				names = append(names, tt.name)
				t.Run(tt.name, func(t *testing.T) {
					tt.run(t, suite, tt.name)
				})
			}
			assertStringSetEqual(t, string(suite)+" round-trip fixtures", suite.expectedFixtureNames(t), names)
		})
	}
}

func TestSignerAPIRequestFixturesValidate(t *testing.T) {
	var prepare RotatingPrepareRequest
	signerAPIContract.readMetadata(t, "rotating_prepare_request.json", &prepare)
	if err := prepare.Validate(); err != nil {
		t.Fatalf("rotating_prepare_request.json: Validate() = %v", err)
	}
	var sign RotatingSignRequest
	signerAPIContract.readMetadata(t, "rotating_sign_request.json", &sign)
	if err := sign.Validate(); err != nil {
		t.Fatalf("rotating_sign_request.json: Validate() = %v", err)
	}
	var lookup AssetLookupRequest
	deployAPIContract.readMetadata(t, "asset_lookup_request.json", &lookup)
	if err := lookup.Validate(); err != nil {
		t.Fatalf("asset_lookup_request.json: Validate() = %v", err)
	}
	var authorizers AccountAuthorizersRequest
	deployAPIContract.readMetadata(t, "account_authorizers_request.json", &authorizers)
	if err := authorizers.Validate(); err != nil {
		t.Fatalf("account_authorizers_request.json: Validate() = %v", err)
	}
	for _, name := range []string{"change_file_request.json", "change_file_request_asset.json", "change_file_request_reference.json"} {
		var change FileChangeRequest
		deployAPIContract.readMetadata(t, name, &change)
		if err := change.Validate(); err != nil {
			t.Fatalf("%s: Validate() = %v", name, err)
		}
	}
	for name, r := range map[string]RotatingPrepareRequest{
		"no account": {TxnBytesHex: "00"},
		"no txn":     {Account: "A"},
	} {
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if (RotatingSignRequest{Account: "A"}).Validate() == nil {
		t.Error("sign request without transactions accepted")
	}
}

// The rotating status fixture carries an operator's hinted search and the stage
// an earlier one found, which no other fixture does.
func TestSignerAPIContractStatusCarriesAnOperatorRecovery(t *testing.T) {
	var status StatusResponse
	signerAPIContract.readMetadata(t, "status_response_rotating.json", &status)
	hint, found, stopped := uint64(10000), uint64(10002), uint64(9000)
	want := &RotatingRecoveryStatus{
		Active: true, Kind: RotatingRecoveryOperator, GrantID: 7, StagesCharged: 4, MaxStages: 4096, ActiveSeconds: 1,
		Hint: &hint, FoundStage: &found,
		Stopped: "found", StoppedKind: RotatingRecoveryOperator, StoppedGrantID: 6, StoppedStage: &stopped,
		AllowanceMax: 1024,
	}
	if got := status.Rotating[len(status.Rotating)-1].Recovery; !reflect.DeepEqual(got, want) {
		t.Fatalf("recovery = %+v, want %+v", got, want)
	}
}

func TestSignerAPIComponentRequestFixtureValidates(t *testing.T) {
	var request ComponentRequest
	signerAPIContract.readMetadata(t, "component_request.json", &request)
	if err := request.Validate(); err != nil {
		t.Fatalf("component_request.json does not satisfy its wire validator: %v", err)
	}
}

func TestSignerAPIContractFixtureManifest(t *testing.T) {
	for _, suite := range contractSuites {
		t.Run(string(suite), func(t *testing.T) {
			expected := suite.expectedFixtureNames(t)
			if got := suite.committedFixtureNames(t); !reflect.DeepEqual(got, expected) {
				t.Fatalf("%s contract fixture manifest mismatch\nwant: %#v\n got: %#v", suite, expected, got)
			}
			for _, name := range expected {
				raw, err := os.ReadFile(suite.path(t, name))
				if err != nil {
					t.Fatalf("read fixture %s/%s: %v", suite, name, err)
				}
				var value any
				if err := json.Unmarshal(raw, &value); err != nil {
					t.Fatalf("fixture %s/%s is not valid JSON: %v", suite, name, err)
				}
			}
		})
	}
}

// Every error-code constant belongs to exactly one set: the shared set in
// signerapi, which the SDKs mirror, or the deployment routes' set in deployapi.
func TestSignerAPIContractErrorCodes(t *testing.T) {
	owner := map[string]contractSuite{}
	for _, suite := range contractSuites {
		for _, code := range suite.errorCodes(t) {
			if other, ok := owner[code]; ok {
				t.Fatalf("error code %q is in both %s and %s", code, other, suite)
			}
			owner[code] = suite
		}
	}
	for _, code := range errorCodeConstants(t) {
		if _, ok := owner[code]; !ok {
			t.Errorf("error code constant %q is in neither %s nor %s", code, signerAPIContract, deployAPIContract)
		}
		delete(owner, code)
	}
	for code, suite := range owner {
		t.Errorf("%s/%s lists %q, which error_codes.go does not declare", suite, contractErrorCodesFixtureName, code)
	}
}

// Each set classifies exactly its own codes.
func TestSignerAPIContractErrorClassifications(t *testing.T) {
	for _, suite := range contractSuites {
		t.Run(string(suite), func(t *testing.T) {
			var fixture contractErrorClassificationsFixture
			suite.readMetadata(t, contractErrorClassificationsFileName, &fixture)
			label := string(suite) + "/" + contractErrorClassificationsFileName
			if fixture.SchemaVersion != contractFixtureSchemaVersion {
				t.Fatalf("%s schema_version = %d, want %d", label, fixture.SchemaVersion, contractFixtureSchemaVersion)
			}
			var classifiedCodes []string
			for code, class := range fixture.Classifications {
				if strings.TrimSpace(class) == "" {
					t.Fatalf("%s has empty classification for code %q", label, code)
				}
				classifiedCodes = append(classifiedCodes, code)
			}
			assertStringSetEqual(t, label, suite.errorCodes(t), classifiedCodes)
		})
	}
}

func TestSignerAPIContractHashManifest(t *testing.T) {
	for _, suite := range contractSuites {
		t.Run(string(suite), func(t *testing.T) {
			want := suite.readHashManifest(t)
			got := suite.computeHashes(t)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s contract fixture hash manifest mismatch\nwant: %#v\n got: %#v", suite, want, got)
			}
		})
	}
}

func (s contractSuite) errorCodes(t *testing.T) []string {
	t.Helper()
	var fixture contractErrorCodesFixture
	s.readMetadata(t, contractErrorCodesFixtureName, &fixture)
	label := string(s) + "/" + contractErrorCodesFixtureName
	if fixture.SchemaVersion != contractFixtureSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", label, fixture.SchemaVersion, contractFixtureSchemaVersion)
	}
	return sortedUniqueStrings(t, label, fixture.Codes)
}

// errorCodeConstants reads the value of every ErrCode constant declared in
// error_codes.go, so a constant added there joins the set check unasked.
func errorCodeConstants(t *testing.T) []string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path")
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(file), "error_codes.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse error_codes.go: %v", err)
	}
	var codes []string
	for _, decl := range parsed.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			for i, name := range value.Names {
				if !strings.HasPrefix(name.Name, "ErrCode") {
					continue
				}
				var lit *ast.BasicLit
				if i < len(value.Values) {
					lit, _ = value.Values[i].(*ast.BasicLit)
				}
				if lit == nil || lit.Kind != token.STRING {
					t.Fatalf("error_codes.go: %s is not a string literal", name.Name)
				}
				code, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("error_codes.go: %s: %v", name.Name, err)
				}
				codes = append(codes, code)
			}
		}
	}
	if len(codes) == 0 {
		t.Fatal("error_codes.go declares no ErrCode constants")
	}
	return codes
}

func assertStringSetEqual(t *testing.T, label string, want, got []string) {
	t.Helper()
	wantSorted := sortedUniqueStrings(t, label+" want", want)
	gotSorted := sortedUniqueStrings(t, label+" got", got)
	if !reflect.DeepEqual(gotSorted, wantSorted) {
		t.Fatalf("%s mismatch\nwant: %#v\n got: %#v", label, wantSorted, gotSorted)
	}
}

func sortedUniqueStrings(t *testing.T, label string, values []string) []string {
	t.Helper()
	seen := make(map[string]struct{}, len(values))
	out := append([]string(nil), values...)
	sort.Strings(out)
	for _, value := range out {
		if strings.TrimSpace(value) == "" {
			t.Fatalf("%s contains an empty value", label)
		}
		if _, ok := seen[value]; ok {
			t.Fatalf("%s contains duplicate value %q", label, value)
		}
		seen[value] = struct{}{}
	}
	return out
}

func (s contractSuite) readHashManifest(t *testing.T) map[string]string {
	t.Helper()
	file, err := os.Open(s.path(t, contractFixtureHashManifestName))
	if err != nil {
		t.Fatalf("open %s: %v", contractFixtureHashManifestName, err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Fatalf("close %s: %v", contractFixtureHashManifestName, err)
		}
	}()

	hashes := map[string]string{}
	scanner := bufio.NewScanner(file)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("%s:%d: expected '<sha256>  <filename>', got %q", contractFixtureHashManifestName, lineNo, line)
		}
		hash, name := fields[0], fields[1]
		if len(hash) != sha256.Size*2 {
			t.Fatalf("%s:%d: invalid sha256 length for %q", contractFixtureHashManifestName, lineNo, name)
		}
		if _, err := hex.DecodeString(hash); err != nil {
			t.Fatalf("%s:%d: invalid sha256 for %q: %v", contractFixtureHashManifestName, lineNo, name, err)
		}
		if name == contractFixtureHashManifestName {
			t.Fatalf("%s:%d: hash manifest must not include itself", contractFixtureHashManifestName, lineNo)
		}
		if filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
			t.Fatalf("%s:%d: expected base filename, got %q", contractFixtureHashManifestName, lineNo, name)
		}
		if _, exists := hashes[name]; exists {
			t.Fatalf("%s:%d: duplicate hash entry for %q", contractFixtureHashManifestName, lineNo, name)
		}
		hashes[name] = hash
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", contractFixtureHashManifestName, err)
	}
	return hashes
}

func (s contractSuite) computeHashes(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(s.dir(t))
	if err != nil {
		t.Fatalf("read %s contract fixture dir: %v", s, err)
	}
	hashes := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == contractFixtureHashManifestName {
			continue
		}
		raw, err := os.ReadFile(s.path(t, entry.Name()))
		if err != nil {
			t.Fatalf("read contract fixture file %s/%s: %v", s, entry.Name(), err)
		}
		sum := sha256.Sum256(raw)
		hashes[entry.Name()] = hex.EncodeToString(sum[:])
	}
	return hashes
}
