// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/clientreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// boundaryHostKeyType is a plain host, which takes boundary files.
const boundaryHostKeyType = "aplane.falcon1024.v1"

func writeBoundary(t *testing.T, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "boundary.yaml")
	recipient := types.Address{31: 7}.String()
	body := "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey: {authority: spending_key}\n" + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func witnessIDFor(t *testing.T, fill byte) (string, string) {
	t.Helper()
	publicKey := bytes.Repeat([]byte{fill}, witness.Falcon1024PublicKeySize)
	id, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return id, hex.EncodeToString(publicKey)
}

func TestPreviewSummarizesTheFileWithoutResolvingAnything(t *testing.T) {
	preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, "cosigner: ops-cosigner\n"))
	if err != nil {
		t.Fatal(err)
	}
	if preview.Recipients != 1 || preview.Encoding != boundary.EncodingAuto || strings.Join(preview.Transfers, ",") != "pay" {
		t.Fatalf("preview = %+v", preview)
	}
	if preview.Cosigner != "ops-cosigner" || preview.CosignerIsKey {
		t.Fatalf("a reference name was treated as a key: %+v", preview)
	}
	if preview.Parameters[boundary.ParameterCosigner] != "ops-cosigner" {
		t.Fatalf("the name must reach the signer unresolved: %v", preview.Parameters)
	}
	if _, present := preview.Parameters[hostmeta.CosignerPublicKeyParameter]; present {
		t.Fatal("apshell resolved a cosigner locally")
	}
}

// The preview carries the file's fee limit as the file wrote it, a number or
// text, and sends it to the signer as the max_fee parameter. A file that names
// none previews none and sends none, which the signer reads as the default.
func TestPreviewCarriesTheFeeLimit(t *testing.T) {
	for _, test := range []struct {
		name, line, want string
	}{
		{"absent", "", ""},
		{"number", "max_fee: 20000\n", "20000"},
		{"text", "max_fee: \"20000\"\n", "20000"},
		{"zero", "max_fee: 0\n", "0"},
		{"the default, named", "max_fee: 10000\n", "10000"},
		{"the largest", "max_fee: 9007199254740991\n", "9007199254740991"},
	} {
		preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, test.line))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if preview.NoBounds || preview.MaxFee != test.want {
			t.Fatalf("%s: preview = %+v, want MaxFee %q", test.name, preview, test.want)
		}
		if got, present := preview.Parameters[boundary.ParameterMaxFee]; got != test.want || present != (test.want != "") {
			t.Fatalf("%s: max_fee parameter = %q (present %v)", test.name, got, present)
		}
	}
	// It is a bounds field: a file without spend may not name one.
	path := filepath.Join(t.TempDir(), "boundary.yaml")
	if err := os.WriteFile(path, []byte("schema: aplane.boundary.v1\nrekey: {authority: refused}\nmax_fee: 20000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, path); err == nil || !strings.Contains(err.Error(), "max_fee needs spend") {
		t.Fatalf("PreviewBoundaryFile(max_fee without spend) error = %v", err)
	}
	if _, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, "max_fee: \"\"\n")); err == nil || !strings.Contains(err.Error(), "max_fee is empty") {
		t.Fatalf("PreviewBoundaryFile(empty max_fee) error = %v", err)
	}
	// A value the signer would refuse, or read differently, never reaches the
	// preview: the file is refused when it is read.
	for line, want := range map[string]string{
		"max_fee: 010\n":                      `boundary file: max_fee must be a whole number of microAlgos: "010"`,
		"max_fee: -1\n":                       `boundary file: max_fee must be a whole number of microAlgos: "-1"`,
		"max_fee: 0x10\n":                     `boundary file: max_fee must be a whole number of microAlgos: "0x10"`,
		"max_fee: 10_000\n":                   `boundary file: max_fee must be a whole number of microAlgos: "10_000"`,
		"max_fee: +5\n":                       `boundary file: max_fee must be a whole number of microAlgos: "+5"`,
		"max_fee: \"abc\"\n":                  `boundary file: max_fee must be a whole number of microAlgos: "abc"`,
		"max_fee: 1.5\n":                      `must be a whole number: "1.5"`,
		"max_fee: 9007199254740992\n":         "max_fee 9007199254740992 is above 9007199254740991, the largest value every client reads exactly",
		"max_fee: 18446744073709551615\n":     "max_fee 18446744073709551615 is above 9007199254740991, the largest value every client reads exactly",
		"max_fee: \"9007199254740992\"\n":     "the largest value every client reads exactly",
		"max_fee: 18446744073709551616\n":     `must be a whole number: "18446744073709551616"`,
		"max_fee: \"18446744073709551616\"\n": `boundary file: max_fee must be a whole number of microAlgos: "18446744073709551616"`,
	} {
		preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, line))
		if err == nil || !strings.Contains(err.Error(), want) || preview != nil {
			t.Fatalf("PreviewBoundaryFile(%q) = %+v, %v; want error %q", line, preview, err, want)
		}
	}
}

// The preview names the key type's own default fee limit, as this client's build
// of the key type reports it: each plain host has its own.
func TestPreviewCarriesTheKeyTypesDefaultFee(t *testing.T) {
	clientreg.RegisterClient()
	for keyType, want := range map[string]string{
		"aplane.falcon1024.v1":       "10000",
		"aplane.ed25519.v1":          "10000",
		"aplane.slhdsa128s.v1":       "50000",
		"aplane.leansphincs-beta.v1": "50000",
		"example.unknown.v1":         "",
	} {
		preview, err := (&App{}).PreviewBoundaryFile(keyType, writeBoundary(t, ""))
		if err != nil {
			t.Fatalf("%s: %v", keyType, err)
		}
		if preview.MaxFee != "" || preview.DefaultMaxFee != want {
			t.Fatalf("%s: preview fee %q, default %q; want default %q", keyType, preview.MaxFee, preview.DefaultMaxFee, want)
		}
	}
}

func TestPreviewRecognizesAStableWitnessKeyID(t *testing.T) {
	id, _ := witnessIDFor(t, 0x61)
	preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, "cosigner: "+id+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !preview.CosignerIsKey || preview.Cosigner != id {
		t.Fatalf("preview = %+v, want Witness Key ID %s", preview, id)
	}
}

func TestPreviewOfALimitsOnlyAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boundary.yaml")
	if err := os.WriteFile(path, []byte("schema: aplane.boundary.v1\nspend: [pay]\nrekey: {authority: spending_key}\nrecipient_scope: any\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, path)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.AnyRecipient || preview.Recipients != 0 {
		t.Fatalf("preview = %+v", preview)
	}
	if preview.Parameters[boundary.ParameterRecipientScope] != boundary.RecipientScopeAny {
		t.Fatalf("the scope must reach the signer: %v", preview.Parameters)
	}
}

func TestPreviewRejectsAnInvalidFile(t *testing.T) {
	if _, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundary(t, "teal: \"int 1\"\n")); err == nil {
		t.Fatal("a file carrying TEAL was accepted")
	}
}

func TestResultCarriesTheSignersAuthorityIDs(t *testing.T) {
	result := generateResultFromEngine(&engine.GenerateKeyResult{
		Address: "ADDRESS", KeyType: boundaryHostKeyType, CosignerKeyID: "COSIGNER",
	})
	if result.CosignerKeyID != "COSIGNER" {
		t.Fatalf("result = %+v", result)
	}
	if len(result.Warnings) != 0 {
		t.Fatalf("a result without warnings carries %q", result.Warnings)
	}
}

// The signer's advice about the account it created reaches the command result
// beside the parameters it resolved.
func TestResultCarriesTheSignersWarnings(t *testing.T) {
	warnings := []string{"Fee limit 0 is too low to pay alone.", "a second note"}
	result := generateResultFromEngine(&engine.GenerateKeyResult{
		Address: "ADDRESS", KeyType: boundaryHostKeyType, Parameters: map[string]string{boundary.ParameterMaxFee: "0"}, Warnings: warnings,
	})
	if result.Address != "ADDRESS" || result.KeyType != boundaryHostKeyType || result.Parameters[boundary.ParameterMaxFee] != "0" {
		t.Fatalf("result = %+v", result)
	}
	if len(result.Warnings) != 2 || result.Warnings[0] != warnings[0] || result.Warnings[1] != warnings[1] {
		t.Fatalf("Warnings = %q, want %q", result.Warnings, warnings)
	}
}

// A stable ID exists so the operator knows which authority was used, so an account
// that cannot be shown to use it is an error, not a success with a blank field.
func TestRequestedCosignerMustBeConfirmed(t *testing.T) {
	for _, test := range []struct {
		name   string
		result engine.GenerateKeyResult
		want   string
	}{
		{"matches", engine.GenerateKeyResult{Address: "A", CosignerKeyID: "WANTED", InventoryRead: true}, ""},
		{"different authority", engine.GenerateKeyResult{Address: "A", CosignerKeyID: "OTHER", InventoryRead: true}, "do not fund"},
		{"no cosigner", engine.GenerateKeyResult{Address: "A", InventoryRead: true}, "do not fund"},
		{"inventory unreadable", engine.GenerateKeyResult{Address: "A"}, "could not read it back"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := confirmCosigner(&test.result, "WANTED")
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("confirmCosigner() error = %v", err)
			}
		})
	}
}

// The file must not pass for a daemon-issued receipt, so it has no such fields.
func TestGenerationResultIsNotAReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	result := &GenerateKeyCommandResult{Address: "ADDRESS", KeyType: boundaryHostKeyType, Parameters: map[string]string{"recipients": "A"}, CosignerKeyID: "COSIGNER"}
	if err := WriteGenerationResult(path, result); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["schema"] != GenerationResultSchemaV1 || fields["address"] != "ADDRESS" || fields["cosigner_key_id"] != "COSIGNER" {
		t.Fatalf("fields = %v", fields)
	}
	for _, name := range []string{"boundary_digest", "grammar_fingerprint", "selected_shape_fingerprint"} {
		if _, present := fields[name]; present {
			t.Fatalf("apshell invented %s", name)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	if err := WriteGenerationResult(path, result); err == nil {
		t.Fatal("overwrote an existing result")
	}
}

// apshell's own options are flags, so a parameter named boundary or result is a
// signer parameter, sent on, and no lookup is needed to tell them apart.
func TestSplitGenerateOptions(t *testing.T) {
	options, rest, err := SplitGenerateOptions([]string{"recipients=A", "--boundary", "rules.yaml", "boundary=42", "--result=out.json"})
	if err != nil {
		t.Fatal(err)
	}
	if options.BoundaryFile != "rules.yaml" || options.ResultFile != "out.json" {
		t.Fatalf("options = %+v", options)
	}
	if len(rest) != 2 || rest[0] != "recipients=A" || rest[1] != "boundary=42" {
		t.Fatalf("rest = %v", rest)
	}
	// A file whose name has "=" in it is given as --flag=FILE.
	if options, _, err = SplitGenerateOptions([]string{"--result=out=1.json"}); err != nil || options.ResultFile != "out=1.json" {
		t.Fatalf("--result=FILE with =: options = %+v, err = %v", options, err)
	}
	options, rest, err = SplitGenerateOptions([]string{"other=1"})
	if err != nil || options != (GenerateOptions{}) || len(rest) != 1 {
		t.Fatalf("no flags: options = %+v, rest = %v, err = %v", options, rest, err)
	}
	for name, args := range map[string][]string{
		"unknown flag":       {"--boundry=rules.yaml"},
		"missing value":      {"--result"},
		"empty value":        {"--boundary="},
		"boundary twice":     {"--boundary=a", "--boundary=b"},
		"result given twice": {"--result=a", "--result", "b"},
		"flag as a value":    {"--result", "--boundary=corridor.yaml"},
		// A forgotten file name must not swallow a parameter.
		"parameter as a result file":   {"--result", "cosigner=ops", "rekey_authority=spending_key"},
		"parameter as a boundary file": {"--boundary", "list_encoding=merkle"},
	} {
		if _, _, err := SplitGenerateOptions(args); err == nil {
			t.Fatalf("%s: SplitGenerateOptions(%v) accepted it", name, args)
		}
	}
}

func TestPreviewCarriesTheClassifiedKeyType(t *testing.T) {
	preview, err := (&App{}).PreviewBoundaryFile("example.second-bounded.v1", writeBoundary(t, "cosigner: ops-cosigner\n"))
	if err != nil {
		t.Fatal(err)
	}
	if preview.KeyType != "example.second-bounded.v1" {
		t.Fatalf("KeyType = %q", preview.KeyType)
	}
}

func inventoryOf(infos ...signerapi.KeyTypeInfo) func() ([]signerapi.KeyTypeInfo, error) {
	return func() ([]signerapi.KeyTypeInfo, error) { return infos, nil }
}

// A boundary file goes only to a type the signer says takes one, canonicalized; a
// plain host, an unreported type or a failed lookup stops before the file is read.
func TestCheckBoundaryKeyType(t *testing.T) {
	bounded := signerapi.KeyTypeInfo{KeyType: "example.second-bounded.v1", PerKeyContract: true, BoundarySchema: boundary.SchemaV1}
	if err := checkBoundaryKeyType("  EXAMPLE.Second-Bounded.v1 ", inventoryOf(bounded)); err != nil {
		t.Fatal(err)
	}
	for name, inventory := range map[string]func() ([]signerapi.KeyTypeInfo, error){
		"lookup failed":        func() ([]signerapi.KeyTypeInfo, error) { return nil, errors.New("signer unavailable") },
		"type not in the list": inventoryOf(signerapi.KeyTypeInfo{KeyType: "native.falcon1024"}),
		"plain host":           inventoryOf(signerapi.KeyTypeInfo{KeyType: "example.second-bounded.v1", PerKeyContract: true}),
	} {
		if err := checkBoundaryKeyType(bounded.KeyType, inventory); err == nil {
			t.Fatalf("%s: checkBoundaryKeyType() accepted it", name)
		}
	}
}

func writeBoundaryBody(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "boundary.yaml")
	if err := os.WriteFile(path, []byte("schema: aplane.boundary.v1\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A file without spend has no bounds: it describes the overlays alone, a
// plain1 account, and can't name what only bounds take.
func TestBoundaryFileWithoutSpendIsOverlaysOnly(t *testing.T) {
	target := types.Address{31: 9}.String()
	preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundaryBody(t, "rekey: {authority: only_these, to: ["+target+"]}\ncosigner: ops-cosigner\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !preview.NoBounds || preview.Transfers != nil || preview.Rekey != boundary.RekeyOnlyThese || len(preview.RekeyTo) != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	if _, ok := preview.Parameters[boundary.ParameterSpendEffects]; ok {
		t.Fatalf("an overlays-only file sent spend_effects: %v", preview.Parameters)
	}
	refused, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundaryBody(t, "rekey: {authority: refused}\n"))
	if err != nil || !refused.NoBounds || refused.Rekey != boundary.RekeyRefused {
		t.Fatalf("refused = %+v, %v", refused, err)
	}
	rekeyOnly, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundaryBody(t, "spend: [pay]\nrecipients: ["+target+"]\nrekey: {authority: spending_key}\ncosigner: ops-cosigner\ncosigner_scope: rekey_only\n"))
	if err != nil || rekeyOnly.CosignerScope != boundary.CosignerScopeRekeyOnly || rekeyOnly.Parameters[boundary.ParameterCosignerScope] != boundary.CosignerScopeRekeyOnly {
		t.Fatalf("rekey_only preview = %+v, %v", rekeyOnly, err)
	}
	for name, body := range map[string]string{
		"recipients without spend": "recipients: [" + target + "]\nrekey: {authority: spending_key}\n",
		"a scope without spend":    "recipient_scope: any\nrekey: {authority: spending_key}\n",
		// The framework timelock is gone, so its field is unknown to the grammar.
		"an unlock round":       "spend: [pay]\nrecipient_scope: any\nunlock_round: 5\nrekey: {authority: spending_key}\n",
		"an empty spend":        "spend: []\nrekey: {authority: spending_key}\n",
		"no rekey":              "cosigner: ops-cosigner\n",
		"a list beside refused": "rekey: {authority: refused, to: [" + target + "]}\n",
	} {
		if _, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundaryBody(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The preview's digest of a recipient list is the signer's, whatever order the
// file gives the list in.
func TestPreviewDigestsTheListAsTheSignerKeepsIt(t *testing.T) {
	first, second := types.Address{1}.String(), types.Address{2}.String()
	preview, err := (&App{}).PreviewBoundaryFile(boundaryHostKeyType, writeBoundaryBody(t, "spend: [pay]\nrecipients: ["+second+", "+first+"]\nrekey: {authority: refused}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, want := boundary.RecipientList(first + "," + second); preview.Recipients != 2 || preview.ListDigest != want {
		t.Fatalf("preview counts %d with digest %s, want 2 with %s", preview.Recipients, preview.ListDigest, want)
	}
}
