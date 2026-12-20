// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"encoding/hex"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/endpointrefs"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
)

func testCosignerReference(t *testing.T) witness.PublicReference {
	t.Helper()
	publicKey := bytes.Repeat([]byte{0x24}, 1793)
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := witness.NewPublicReference(witness.Falcon1024V1, keyID, hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	return reference
}

type fakeRequester struct {
	requests []any
	timeouts []time.Duration
	handle   func(any, any) error
}

func (f *fakeRequester) Request(message, result any) error {
	return f.RequestWithTimeout(message, result, DefaultTimeout)
}

func (f *fakeRequester) RequestWithTimeout(message, result any, timeout time.Duration) error {
	return f.requestWithTimeout(message, result, timeout)
}

func (f *fakeRequester) requestWithTimeout(message, result any, timeout time.Duration) error {
	f.requests = append(f.requests, message)
	f.timeouts = append(f.timeouts, timeout)
	if f.handle == nil {
		return nil
	}
	return f.handle(message, result)
}

func TestCatalogAuthModePinsObservers(t *testing.T) {
	observers := [][]string{
		{"cosigner", "export", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"cosigner", "list"},
		{"cosigner", "show", "lab"},
		{"endpoint", "export", "--host", "127.0.0.1"},
		{"generations", "list"},
	}
	for _, command := range observers {
		mode, err := CatalogAuthMode(command[0], command[1:])
		if err != nil {
			t.Fatalf("CatalogAuthMode(%v) error = %v", command, err)
		}
		if mode != AuthObserve {
			t.Fatalf("CatalogAuthMode(%v) = %v, want observe", command, mode)
		}
	}

	mutating := [][]string{
		{"template", "list"},
		{"archive", "list"},
		{"template", "import", "template.yaml"},
		{"keytype", "enable", "aplane.ed25519.v1"},
		{"cosigner", "import", "cosigner.json", "lab"},
		{"cosigner", "remove", "lab"},
		{"generations", "prune", "--confirm", "gen-1700000000-0123abcd"},
		{"generations", "discard", "--confirm", "gen-1700000000-0123abcd"},
		{"archive", "prune", "--confirm", "deleted/keys/A.key"},
	}
	for _, command := range mutating {
		mode, err := CatalogAuthMode(command[0], command[1:])
		if err != nil {
			t.Fatalf("CatalogAuthMode(%v) error = %v", command, err)
		}
		if mode != AuthUnlock {
			t.Fatalf("CatalogAuthMode(%v) = %v, want unlock", command, mode)
		}
	}
}

func TestCatalogAuthModeRejectsMalformedBeforeConnection(t *testing.T) {
	for _, command := range [][]string{
		{"template", "show", "example.v1"},
		{"keytype", "disable"},
		{"cosigner", "import", "only.json"},
		{"endpoint", "export", "--bogus"},
		{"generations", "prune"},
		{"generations", "discard"},
		{"archive", "prune"},
	} {
		if _, err := CatalogAuthMode(command[0], command[1:]); err == nil {
			t.Fatalf("CatalogAuthMode(%v) error = nil", command)
		}
	}
}

func TestCatalogTemplateListSeparatesRowsFromStatus(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		if _, ok := message.(protocol.ListInstalledTemplatesMessage); !ok {
			return fmt.Errorf("request = %T", message)
		}
		out := result.(*protocol.InstalledTemplatesMessage)
		out.Templates = []protocol.InstalledTemplateInfo{{KeyType: "aplane.ed25519.v1", Size: 42, TemplateType: "compiled", Enabled: true}}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("template", []string{"list"})
	if err != nil {
		t.Fatal(err)
	}
	if stdout.String() == "" || bytes.Contains(stdout.Bytes(), []byte("found 1")) {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !bytes.Contains(stderr.Bytes(), []byte("found 1 installed")) {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestCatalogDestructiveCommandDefaultsToCancellation(t *testing.T) {
	requester := &fakeRequester{}
	err := (Catalog{Client: requester}).Run("keytype", []string{"disable", "aplane.ed25519.v1"})
	if err == nil {
		t.Fatal("disable error = nil, want cancellation")
	}
	if len(requester.requests) != 0 {
		t.Fatalf("requests = %d, want none", len(requester.requests))
	}
}

func TestCatalogGenerationListRetriesIdentityBusy(t *testing.T) {
	now := time.Unix(100, 0)
	attempt := 0
	requester := &fakeRequester{handle: func(message, result any) error {
		if _, ok := message.(protocol.ListGenerationsMessage); !ok {
			return fmt.Errorf("request = %T", message)
		}
		attempt++
		out := result.(*protocol.GenerationsListMessage)
		if attempt == 1 {
			out.Code = protocol.ResultCodeStoreBusy
		} else {
			out.Current = "gen-2"
		}
		return nil
	}}
	var stderr bytes.Buffer
	catalog := Catalog{
		Client: requester, Streams: Streams{Stderr: &stderr},
		Now:   func() time.Time { return now },
		Sleep: func(d time.Duration) { now = now.Add(d) },
	}
	if err := catalog.Run("generations", []string{"list"}); err != nil {
		t.Fatal(err)
	}
	if attempt != 2 || !bytes.Contains(stderr.Bytes(), []byte("current: gen-2")) {
		t.Fatalf("attempts=%d stderr=%q", attempt, stderr.String())
	}
}

func TestCatalogArchiveListRetriesIdentityBusy(t *testing.T) {
	now := time.Unix(100, 0)
	attempt := 0
	requester := &fakeRequester{handle: func(message, result any) error {
		if _, ok := message.(protocol.ListDeletedArchiveMessage); !ok {
			return fmt.Errorf("request = %T", message)
		}
		attempt++
		out := result.(*protocol.DeletedArchiveListMessage)
		if attempt == 1 {
			out.Code = protocol.ResultCodeStoreBusy
			out.Error = "product store mutation is in progress"
		} else {
			out.Entries = []protocol.DeletedArchiveEntry{{Path: "deleted/keys/A.key", EncodedBytes: 42}}
			out.EntryCount = 1
		}
		return nil
	}}
	var stderr bytes.Buffer
	catalog := Catalog{
		Client: requester, Streams: Streams{Stderr: &stderr},
		Now:   func() time.Time { return now },
		Sleep: func(d time.Duration) { now = now.Add(d) },
	}
	if err := catalog.Run("archive", []string{"list"}); err != nil {
		t.Fatal(err)
	}
	if attempt != 2 || !bytes.Contains(stderr.Bytes(), []byte("archived deleted/keys/A.key (42 bytes)")) {
		t.Fatalf("attempts=%d stderr=%q", attempt, stderr.String())
	}
}

func TestCatalogGenerationQuarantinePruneSendsExplicitSelection(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.PruneGenerationQuarantineMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if !request.Confirm {
			return fmt.Errorf("confirmation = false")
		}
		want := []string{"gen-1700000000-0123abcd", "gen-1700000001-4567abcd"}
		if !reflect.DeepEqual(request.GenerationIDs, want) {
			return fmt.Errorf("generation IDs = %v, want %v", request.GenerationIDs, want)
		}
		out := result.(*protocol.PruneGenerationQuarantineResultMessage)
		*out = protocol.PruneGenerationQuarantineResultMessage{
			Success: true,
			Pruned: []protocol.PrunedQuarantinedGeneration{
				{GenerationID: want[0], EncodedBytes: 42},
				{GenerationID: want[1], AlreadyAbsent: true},
			},
		}
		return nil
	}}
	var stderr bytes.Buffer
	err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run(
		"generations",
		[]string{
			"prune", "--confirm",
			"gen-1700000000-0123abcd",
			"gen-1700000001-4567abcd",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "pruned quarantined generation gen-1700000000-0123abcd (42 bytes)") ||
		!strings.Contains(stderr.String(), "gen-1700000001-4567abcd already absent") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestCatalogArchivePruneSendsExplicitSelection(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.PruneDeletedArchiveMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		want := []string{"deleted/keys/A.key", "deleted/keytypes/example.template"}
		if !request.Confirm || !reflect.DeepEqual(request.Entries, want) {
			return fmt.Errorf("request = %#v, want confirmed %v", request, want)
		}
		out := result.(*protocol.PruneDeletedArchiveResultMessage)
		*out = protocol.PruneDeletedArchiveResultMessage{
			Success: true,
			Pruned: []protocol.PrunedDeletedArchiveEntry{
				{Path: want[0], EncodedBytes: 42},
				{Path: want[1], AlreadyAbsent: true},
			},
		}
		return nil
	}}
	var stderr bytes.Buffer
	err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run(
		"archive",
		[]string{"prune", "--confirm", "deleted/keys/A.key", "deleted/keytypes/example.template"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "pruned archive entry deleted/keys/A.key (42 bytes)") ||
		!strings.Contains(stderr.String(), "deleted/keytypes/example.template already absent") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestCatalogTemplateShowUsesCanonicalKeyTypeAndExactYAML(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.ShowInstalledTemplateMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if request.KeyType != "aplane.ed25519.v1" {
			return fmt.Errorf("key type = %q", request.KeyType)
		}
		out := result.(*protocol.ShowInstalledTemplateResultMessage)
		*out = protocol.ShowInstalledTemplateResultMessage{
			Success: true, KeyType: request.KeyType, TemplateType: "compiled",
			TemplateYAML: protocol.SensitiveBytes("key_type: aplane.ed25519.v1\n"),
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout}}).Run(
		"template", []string{"show", " APLANE.Ed25519.V1 ", "--show-sensitive-template"},
	); err != nil {
		t.Fatal(err)
	}
	if got := stdout.String(); got != "key_type: aplane.ed25519.v1\n\n" {
		t.Fatalf("stdout = %q", got)
	}
}

func TestCatalogTemplateImportReadsLocalFileAndPreservesBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.yaml")
	want := []byte("key_type: example.template.v1\nmax_fee: 1000\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.ImportInstalledTemplateMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if !bytes.Equal(request.TemplateYAML, want) {
			return fmt.Errorf("template bytes = %q", request.TemplateYAML)
		}
		out := result.(*protocol.ImportInstalledTemplateResultMessage)
		*out = protocol.ImportInstalledTemplateResultMessage{Success: true, KeyType: "example.template.v1", TemplateType: "generic"}
		return nil
	}}
	var stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run("template", []string{"import", path}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "no max_opcode_cost") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestCatalogTemplateAndKeyTypeMutationsPreserveStructuredFailures(t *testing.T) {
	tests := []struct {
		name    string
		command string
		args    []string
		result  func(any) error
		code    string
	}{
		{
			name: "template in use", command: "template", args: []string{"remove", "example.v1"}, code: protocol.ResultCodeKeyTypeInUse,
			result: func(out any) error {
				*out.(*protocol.RemoveInstalledTemplateResultMessage) = protocol.RemoveInstalledTemplateResultMessage{Success: false, Code: protocol.ResultCodeKeyTypeInUse, Error: "key still uses template"}
				return nil
			},
		},
		{
			name: "key type deactivation", command: "keytype", args: []string{"disable", "native.ed25519"}, code: protocol.ResultCodeDeactivationFailed,
			result: func(out any) error {
				*out.(*protocol.DeactivateKeyTypeResultMessage) = protocol.DeactivateKeyTypeResultMessage{Success: false, Code: protocol.ResultCodeDeactivationFailed, Error: "cannot disable"}
				return nil
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requester := &fakeRequester{handle: func(_ any, out any) error { return tt.result(out) }}
			err := (Catalog{Client: requester, Confirm: func(string) bool { return true }}).Run(tt.command, tt.args)
			if got := protocol.CodeForError(err); got != tt.code {
				t.Fatalf("error code = %q error=%v, want %q", got, err, tt.code)
			}
		})
	}
}

func TestCatalogKeyTypeEnableCanonicalizesAlias(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		request := message.(protocol.ActivateKeyTypeMessage)
		if request.KeyType != "aplane.ed25519.v1" {
			return fmt.Errorf("key type = %q", request.KeyType)
		}
		*result.(*protocol.ActivateKeyTypeResultMessage) = protocol.ActivateKeyTypeResultMessage{Success: true, KeyType: request.KeyType}
		return nil
	}}
	if err := (Catalog{Client: requester}).Run("keytype", []string{"enable", " APLANE.Ed25519.V1 "}); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogCosignerImportListShowAndRemoveRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cosigner.json")
	data, err := witness.MarshalPublicReference(testCosignerReference(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	requester := &fakeRequester{handle: func(message, result any) error {
		switch request := message.(type) {
		case protocol.ImportCosignerReferenceMessage:
			if request.Name != "Lab-Cosigner" || request.EnvelopeJSON != string(data) {
				return fmt.Errorf("import = %#v", request)
			}
			*result.(*protocol.ImportCosignerReferenceResultMessage) = protocol.ImportCosignerReferenceResultMessage{
				Success: true, Reference: protocol.CosignerReferenceInfo{Name: "lab-cosigner", KeyType: "aplane.witness-falcon1024.v1"},
			}
		case protocol.ListCosignerReferencesMessage:
			*result.(*protocol.CosignerReferencesListMessage) = protocol.CosignerReferencesListMessage{References: []protocol.CosignerReferenceInfo{{Name: "lab-cosigner", ComponentKey: "KEY", KeyType: "TYPE"}}}
		case protocol.GetCosignerReferenceMessage:
			*result.(*protocol.CosignerReferenceMessage) = protocol.CosignerReferenceMessage{Success: true, Reference: protocol.CosignerReferenceInfo{Name: request.Name, ComponentKey: "KEY"}}
		case protocol.RemoveCosignerReferenceMessage:
			*result.(*protocol.RemoveCosignerReferenceResultMessage) = protocol.RemoveCosignerReferenceResultMessage{Success: true, Removed: true, Name: request.Name}
		default:
			return fmt.Errorf("request = %T", message)
		}
		return nil
	}}
	var stdout bytes.Buffer
	catalog := Catalog{Client: requester, Streams: Streams{Stdout: &stdout}}
	if err := catalog.Run("cosigner", []string{"import", path, "Lab-Cosigner"}); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Run("cosigner", []string{"list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "lab-cosigner  KEY  (TYPE)") {
		t.Fatalf("list stdout = %q", stdout.String())
	}
	stdout.Reset()
	if err := catalog.Run("cosigner", []string{"show", "lab-cosigner"}); err != nil {
		t.Fatal(err)
	}
	var shown protocol.CosignerReferenceInfo
	if err := json.Unmarshal(stdout.Bytes(), &shown); err != nil || shown.Name != "lab-cosigner" {
		t.Fatalf("show = %#v err=%v output=%q", shown, err, stdout.String())
	}
	if err := catalog.Run("cosigner", []string{"remove", "lab-cosigner"}); err != nil {
		t.Fatal(err)
	}
}

// The cosigner list names each reference file that is not a valid reference
// and how to clear it, beside the valid references.
func TestCatalogCosignerListReportsInvalidReferenceFiles(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		if request, ok := message.(protocol.RemoveCosignerReferenceMessage); ok {
			*result.(*protocol.RemoveCosignerReferenceResultMessage) = protocol.RemoveCosignerReferenceResultMessage{
				Success: true, Removed: true, Name: request.Name, Path: request.Name + ".json",
			}
			return nil
		}
		if _, ok := message.(protocol.ListCosignerReferencesMessage); !ok {
			return fmt.Errorf("request = %T", message)
		}
		*result.(*protocol.CosignerReferencesListMessage) = protocol.CosignerReferencesListMessage{
			References: []protocol.CosignerReferenceInfo{{Name: "lab", ComponentKey: "KEY", KeyType: "TYPE"}},
			Invalid: []protocol.InvalidCosignerReferenceInfo{
				{Path: "bad.json", Name: "bad", Reason: `unsupported schema "wrong"`, Removable: true},
				{Path: "Lab.json", Name: "Lab", Reason: `"Lab" is not a reference name`},
			},
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	catalog := Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}
	if err := catalog.Run("cosigner", []string{"list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "lab  KEY  (TYPE)") {
		t.Fatalf("list stdout = %q", stdout.String())
	}
	for _, want := range []string{
		`warning: "bad.json" is not a valid cosigner reference: unsupported schema "wrong"; clear it with: apadmin cosigner remove bad` + "\n",
		`warning: "Lab.json" is not a valid cosigner reference: "Lab" is not a reference name; apadmin cosigner remove does not reach it, so delete it from the signer's cosigners directory to clear it` + "\n",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("list stderr = %q, want %q", stderr.String(), want)
		}
	}
	// A removal names the file it deleted.
	stderr.Reset()
	if err := catalog.Run("cosigner", []string{"remove", "bad"}); err != nil {
		t.Fatal(err)
	}
	if want := `cosigner reference bad removed: deleted "bad.json"` + "\n"; stderr.String() != want {
		t.Fatalf("remove stderr = %q, want %q", stderr.String(), want)
	}
}

func TestCatalogImportsCosignerEnvelopeFromStdin(t *testing.T) {
	data, err := witness.MarshalPublicReference(testCosignerReference(t))
	if err != nil {
		t.Fatal(err)
	}
	envelope := string(data)
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.ImportCosignerReferenceMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if request.Name != "Lab" || request.EnvelopeJSON != envelope {
			return fmt.Errorf("import = %#v", request)
		}
		*result.(*protocol.ImportCosignerReferenceResultMessage) = protocol.ImportCosignerReferenceResultMessage{
			Success: true,
			Reference: protocol.CosignerReferenceInfo{
				Name: "lab", KeyType: "aplane.witness-falcon1024.v1",
			},
		}
		return nil
	}}
	catalog := Catalog{
		Client: requester,
		Streams: Streams{
			Stdin: strings.NewReader(envelope),
		},
	}
	if err := catalog.Run("cosigner", []string{"import", "-", "Lab"}); err != nil {
		t.Fatalf("Catalog.Run() error = %v", err)
	}
}

func TestCosignerReferenceFilesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cosignerPath := filepath.Join(dir, "lab.cos.json")
	if err := WriteCosignerPublicEnvelope(cosignerPath, []byte("{}")); err != nil {
		t.Fatalf("WriteCosignerPublicEnvelope(.cos.json) error = %v", err)
	}
	if _, err := ReadCosignerPublicEnvelope(cosignerPath, nil); err != nil {
		t.Fatalf("ReadCosignerPublicEnvelope(.cos.json) error = %v", err)
	}
	if _, err := ReadCosignerPublicEnvelope("-", strings.NewReader("{}")); err != nil {
		t.Fatalf("ReadCosignerPublicEnvelope(stdin) error = %v", err)
	}
}

func TestReadCosignerEnvelopeFromStdinRejectsOversize(t *testing.T) {
	_, err := ReadCosignerPublicEnvelope("-", strings.NewReader(strings.Repeat("x", MaxCosignerPublicEnvelopeBytes+1)))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("ReadCosignerPublicEnvelope() error = %v, want size rejection", err)
	}
}

func TestCatalogCosignerExportStdoutIsJSONOnly(t *testing.T) {
	const witnessKeyID = "6VY7A6IRYQVODHJ7QSLURSEZSYIR5VKMAPSHKNTGTYMH4GTEHA7Q"
	const envelope = `{"schema":"aplane.cosigner-public.v1","witness_key_id":"` + witnessKeyID + `"}`
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.ExportCosignerPublicMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if request.WitnessKeyID != witnessKeyID {
			return fmt.Errorf("witness key ID = %q", request.WitnessKeyID)
		}
		*result.(*protocol.ExportCosignerPublicResultMessage) = protocol.ExportCosignerPublicResultMessage{
			Success: true, EnvelopeJSON: envelope,
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run(
		"cosigner", []string{"export", witnessKeyID},
	)
	if err != nil {
		t.Fatal(err)
	}
	if stdout.String() != envelope {
		t.Fatalf("stdout = %q, want JSON envelope only", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
}

func TestCatalogCosignerExportRejectsSpendingKeyBeforeRequest(t *testing.T) {
	const spendingAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	requester := &fakeRequester{}
	err := (Catalog{Client: requester, Streams: Streams{Stdout: io.Discard}}).Run(
		"cosigner", []string{"export", spendingAddress},
	)
	if err == nil || !strings.Contains(err.Error(), "invalid Witness Key ID") {
		t.Fatalf("cosigner export error = %v, want Witness Key ID rejection", err)
	}
	if len(requester.requests) != 0 {
		t.Fatalf("requests = %d, want validation before request", len(requester.requests))
	}
}

func TestCatalogEndpointExportPrecedenceAndDefaults(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		settings protocol.AdminSettingsMessage
		wantURL  string
		wantErr  string
	}{
		{
			name: "host uses configured ssh port", args: []string{"export", "--host", "signer.example"},
			settings: protocol.AdminSettingsMessage{SSHPort: 2223, SignerPort: 12345},
			wantURL:  "ssh://signer.example:2223",
		},
		{
			name: "explicit URL wins", args: []string{"export", "--host", "ignored.example", "--url", "ssh://signer.example:8443"},
			settings: protocol.AdminSettingsMessage{EndpointAdvertiseURL: "ssh://advertised:22"},
			wantURL:  "ssh://signer.example:8443",
		},
		{
			name: "advertised URL", args: []string{"export"},
			settings: protocol.AdminSettingsMessage{EndpointAdvertiseURL: "ssh://advertised.example:2200", SignerPort: 1111},
			wantURL:  "ssh://advertised.example:2200",
		},
		{
			name: "default ports", args: []string{"export", "--host", "127.0.0.1"},
			wantURL: "ssh://127.0.0.1:" + fmt.Sprint(config.DefaultSSHPort),
		},
		{name: "missing routing", args: []string{"export"}, wantErr: "advertise_url"},
		{name: "self rejected", args: []string{"export", "--url", "self"}, wantErr: `unsupported url scheme ""`},
		{name: "https rejected", args: []string{"export", "--url", "https://signer.example:8443"}, wantErr: `unsupported url scheme "https"; endpoints are ssh://host[:port]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requester := &fakeRequester{handle: func(message, result any) error {
				if _, ok := message.(protocol.GetAdminSettingsMessage); !ok {
					return fmt.Errorf("request = %T", message)
				}
				*result.(*protocol.AdminSettingsMessage) = tt.settings
				return nil
			}}
			var stdout bytes.Buffer
			err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout}}).Run("endpoint", tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var envelope endpointrefs.Envelope
			if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
				t.Fatalf("output = %q: %v", stdout.String(), err)
			}
			if envelope.URL != tt.wantURL {
				t.Fatalf("envelope = %#v, want URL=%q", envelope, tt.wantURL)
			}
			// The REST port behind an SSH endpoint is the node's own business.
			if strings.Contains(stdout.String(), "port") {
				t.Fatalf("envelope carries a port field: %s", stdout.String())
			}
		})
	}
}

func TestCatalogEndpointExportRefusesSymlinkOutput(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target.json")
	link := filepath.Join(t.TempDir(), "endpoint.json")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	requester := &fakeRequester{handle: func(_ any, result any) error {
		*result.(*protocol.AdminSettingsMessage) = protocol.AdminSettingsMessage{EndpointAdvertiseURL: "ssh://example:22"}
		return nil
	}}
	err := (Catalog{Client: requester}).Run("endpoint", []string{"export", "--out", link})
	if err == nil {
		t.Fatal("endpoint export error = nil, want symlink refusal")
	}
	data, readErr := os.ReadFile(target)
	if readErr != nil || string(data) != "keep" {
		t.Fatalf("target = %q err=%v", data, readErr)
	}
}

// The signer stores the canonical key document whatever layout the file
// used, and a file with anything beyond the public key never reaches the
// daemon: the exported file is the key and nothing else.
func TestCosignerImportNormalizesKeyFileAndRejectsExtraFields(t *testing.T) {
	reference := testCosignerReference(t)
	canonical, err := witness.MarshalPublicReference(reference)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(reference)
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]string{
		"compact layout":    string(compact),
		"endpoint included": strings.Replace(string(canonical), "{\n", "{\n  \"endpoint\": {\"url\": \"ssh://cosigner.example:2223\"},\n", 1),
	} {
		requester := &fakeRequester{handle: func(message, result any) error {
			req := message.(protocol.ImportCosignerReferenceMessage)
			if req.EnvelopeJSON != string(canonical) {
				t.Fatal("daemon received noncanonical witness")
			}
			*result.(*protocol.ImportCosignerReferenceResultMessage) = protocol.ImportCosignerReferenceResultMessage{Success: true}
			return nil
		}}
		err := (Catalog{Client: requester, Streams: Streams{Stdin: strings.NewReader(input)}}).Run("cosigner", []string{"import", "-", "lab"})
		if name == "endpoint included" {
			if err == nil || len(requester.requests) != 0 {
				t.Fatalf("%s: a key file with an endpoint reached the daemon", name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestCatalogRunAcceptsEveryCatalogCommand(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		return fmt.Errorf("unexpected request %T", message)
	}}
	for _, command := range CatalogCommands {
		err := (Catalog{Client: requester, Streams: Streams{Stderr: io.Discard}}).Run(command, nil)
		if err != nil && strings.Contains(err.Error(), "unknown apadmin command") {
			t.Fatalf("Run(%q) does not handle a listed command: %v", command, err)
		}
	}
}

func TestCatalogGenerationsDiscardSendsConfirmedRequest(t *testing.T) {
	want := []string{"gen-1700000000-0123abcd", "gen-1700000001-4567cdef"}
	requester := &fakeRequester{handle: func(message, result any) error {
		request, ok := message.(protocol.DiscardAbandonedGenerationsMessage)
		if !ok {
			return fmt.Errorf("request = %T", message)
		}
		if !request.Confirm || !reflect.DeepEqual(request.GenerationIDs, want) {
			return fmt.Errorf("request = %#v, want confirmed %v", request, want)
		}
		out := result.(*protocol.DiscardAbandonedGenerationsResultMessage)
		*out = protocol.DiscardAbandonedGenerationsResultMessage{Success: true}
		return nil
	}}
	args := append([]string{"discard", "--confirm"}, want...)
	if _, err := CatalogAuthMode("generations", args); err != nil {
		t.Fatalf("CatalogAuthMode() error = %v", err)
	}
	if err := (Catalog{Client: requester, Streams: Streams{Stderr: io.Discard}}).Run("generations", args); err != nil {
		t.Fatal(err)
	}
}

// archive list warns when the signer says the archive is down to the
// operator's reserve, and only then.
func TestCatalogArchiveListWarnsOfTheReserve(t *testing.T) {
	for _, warning := range []bool{false, true} {
		requester := &fakeRequester{handle: func(_, result any) error {
			*result.(*protocol.DeletedArchiveListMessage) = protocol.DeletedArchiveListMessage{EntryCount: 4_032, Warning: warning}
			return nil
		}}
		var stderr bytes.Buffer
		if err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run("archive", []string{"list"}); err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(stderr.Bytes(), []byte("clients' deletions can be refused until you prune it")); got != warning {
			t.Errorf("warning %v: stderr = %q", warning, stderr.String())
		}
	}
}
