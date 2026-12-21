// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
	"github.com/aplane-algo/aplane/internal/txnreview"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/aplane-algo/aplane/internal/protocol"
)

func TestProtocolRestoreBackupResultOmitsProcessLocalCommitState(t *testing.T) {
	msg := ProtocolRestoreBackupResultMessage("restore-1", adminproto.RestoreBackupResult{
		Success:         true,
		OperationID:     "operation-1",
		CommitUncertain: true,
	})

	wire, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if strings.Contains(string(wire), "commit_uncertain") {
		t.Fatalf("restore response exposed process-local commit state: %s", wire)
	}
}

// The signer's warnings reach the review on the wire, in order. A result without
// any carries no warnings field at all.
func TestProtocolPrepareGenerateResultCarriesWarnings(t *testing.T) {
	warnings := []string{
		"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).",
		"a second note",
	}
	msg := ProtocolPrepareGenerateResultMessage("prepare-1", adminproto.PrepareGenerateKeyResult{
		Success: true, KeyType: "aplane.falcon1024.v1", Warnings: warnings,
		Host: &adminproto.PreparedHostProfile{Rekey: "refused", Bounds: &adminproto.PreparedHostBounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(0))}},
	})
	if len(msg.Warnings) != 2 || msg.Warnings[0] != warnings[0] || msg.Warnings[1] != warnings[1] {
		t.Fatalf("Warnings = %q", msg.Warnings)
	}
	wire, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var decoded protocol.PrepareGenerateResultMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !decoded.Success || len(decoded.Warnings) != 2 || decoded.Warnings[0] != warnings[0] || decoded.Warnings[1] != warnings[1] {
		t.Fatalf("decoded = %+v from %s", decoded, wire)
	}
	// A fee limit of zero is a value on the wire, not an absent one.
	if decoded.Host == nil || decoded.Host.Bounds == nil || decoded.Host.Bounds.MaxFee == nil || *decoded.Host.Bounds.MaxFee != 0 || !strings.Contains(string(wire), `"max_fee":0`) {
		t.Fatalf("a zero fee limit was lost: %s", wire)
	}

	quiet, err := json.Marshal(ProtocolPrepareGenerateResultMessage("prepare-2", adminproto.PrepareGenerateKeyResult{Success: true, KeyType: "aplane.falcon1024.v1"}))
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if strings.Contains(string(quiet), "warnings") {
		t.Fatalf("a result without warnings names them: %s", quiet)
	}
}

// The generation result carries the signer's warnings about the account it
// created, since one can be new since the review. A result without any, and a
// failure, name none on the wire.
func TestProtocolGenerateResultCarriesWarnings(t *testing.T) {
	warnings := []string{
		"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).",
		"The cosigner is a key this signer holds. It is the key of ADDR, so the cosigner isn't independent of this signer: whoever controls this signer's keys can give both signatures.",
	}
	msg := ProtocolGenerateResultMessage("generate-1", adminproto.GenerateKeyResult{
		Success: true, Address: "NEWADDR", KeyType: "aplane.falcon1024.v1", Warnings: warnings,
	})
	if msg.Type != protocol.MsgTypeGenerateResult || msg.ID != "generate-1" {
		t.Fatalf("message = %+v", msg.BaseMessage)
	}
	if len(msg.Warnings) != 2 || msg.Warnings[0] != warnings[0] || msg.Warnings[1] != warnings[1] {
		t.Fatalf("Warnings = %q", msg.Warnings)
	}
	wire, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var decoded protocol.GenerateResultMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !decoded.Success || decoded.Address != "NEWADDR" || len(decoded.Warnings) != 2 ||
		decoded.Warnings[0] != warnings[0] || decoded.Warnings[1] != warnings[1] {
		t.Fatalf("decoded = %+v from %s", decoded, wire)
	}

	for name, result := range map[string]adminproto.GenerateKeyResult{
		"no warnings":   {Success: true, Address: "NEWADDR", KeyType: "aplane.falcon1024.v1"},
		"an empty list": {Success: true, Address: "NEWADDR", KeyType: "aplane.falcon1024.v1", Warnings: []string{}},
		"a failure":     {Code: protocol.ErrCodeInvalidRequest, Error: "bad request"},
	} {
		quiet, err := json.Marshal(ProtocolGenerateResultMessage("generate-2", result))
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		if strings.Contains(string(quiet), "warnings") {
			t.Fatalf("%s: the result names warnings: %s", name, quiet)
		}
	}
}

func TestProtocolKeyDetailsMessageIncludesPublicKey(t *testing.T) {
	msg := ProtocolKeyDetailsMessage("details-1", adminproto.GetKeyDetailsResult{
		Success:      true,
		Address:      "ADDR",
		KeyType:      "aplane.witness-falcon1024.v1",
		PublicKeyHex: "aabbccdd",
	})

	if msg.Type != protocol.MsgTypeKeyDetails || msg.ID != "details-1" {
		t.Fatalf("message identity = (%q, %q), want (%q, details-1)", msg.Type, msg.ID, protocol.MsgTypeKeyDetails)
	}
	if msg.PublicKeyHex != "aabbccdd" {
		t.Fatalf("PublicKeyHex = %q, want aabbccdd", msg.PublicKeyHex)
	}
}

func TestProtocolChangeStorePassphraseResultPreservesFailureRecoveryState(t *testing.T) {
	msg := ProtocolChangeStorePassphraseResultMessage(
		"change-1",
		adminproto.ChangeStorePassphraseResult{
			PriorGenerations: 2,
			HelperWarning:    "helper still has old passphrase",
			RootCommitted:    true,
			Code:             "passphrase_change_failed",
			Error:            "injected completion failure",
		},
	)
	if msg.Success ||
		msg.PriorGenerations != 2 ||
		msg.HelperWarning == "" ||
		!msg.RootCommitted ||
		msg.Code != "passphrase_change_failed" {
		t.Fatalf("failure recovery state was not preserved: %#v", msg)
	}
}

func TestProtocolChangeStorePassphraseResultCarriesEveryMigratedCount(t *testing.T) {
	msg := ProtocolChangeStorePassphraseResultMessage("change-2", adminproto.ChangeStorePassphraseResult{
		Success: true, KeysMigrated: 3, TemplatesMigrated: 1, PolicySidecarsMigrated: 2, SourceTokenFilesMigrated: 4,
	})
	if msg.KeysMigrated != 3 || msg.TemplatesMigrated != 1 || msg.PolicySidecarsMigrated != 2 || msg.SourceTokenFilesMigrated != 4 {
		t.Fatalf("counts = %#v", msg)
	}
}

func TestBackupProtocolMessagesDoNotExposeStorePaths(t *testing.T) {
	created := ProtocolBackupResultMessage("backup-1", adminproto.BackupIdentityResult{
		Success: true, ArchivePath: "/var/lib/apsigner/backups/default/created.tar.gz",
	})
	if created.ArchivePath != "created.tar.gz" {
		t.Fatalf("backup archive_path = %q, want basename", created.ArchivePath)
	}

	listed := ProtocolBackupsListMessage("list-1", adminproto.ListBackupsResult{Backups: []adminproto.BackupInfo{{
		FileName: "../default/listed.tar.gz",
	}}})
	if len(listed.Backups) != 1 || listed.Backups[0].FileName != "listed.tar.gz" {
		t.Fatalf("listed backup leaked path: %#v", listed.Backups)
	}

	committed := ProtocolCommitBackupImportResultMessage("commit-1", adminproto.CommitBackupImportResult{
		Success: true, Warning: "directory durability warning", Backup: adminproto.BackupInfo{
			FileName: "/var/lib/apsigner/backups/default/imported.tar.gz",
		},
	})
	if committed.Backup.FileName != "imported.tar.gz" {
		t.Fatalf("committed backup leaked path: %#v", committed.Backup)
	}
	if committed.Warning != "directory durability warning" {
		t.Fatalf("committed backup warning = %q", committed.Warning)
	}

	preview := ProtocolRestorePreviewMessage("preview-1", adminproto.RestorePreviewResult{
		ArchivePath: "/var/lib/apsigner/backups/default/preview.tar.gz",
	})
	if preview.ArchivePath != "preview.tar.gz" {
		t.Fatalf("restore preview archive_path = %q, want basename", preview.ArchivePath)
	}

	refs := ProtocolCosignerReferencesListMessage("refs-1", adminproto.ListCosignerReferencesResult{
		Invalid: []adminproto.InvalidCosignerReference{{
			Path: "/var/lib/apsigner/identities/default/cosigner-references/broken.json", Name: "broken", Reason: "invalid JSON",
		}},
	})
	if len(refs.Invalid) != 1 || refs.Invalid[0].Path != "broken.json" {
		t.Fatalf("cosigner list invalid leaked path: %#v", refs.Invalid)
	}

	removed := ProtocolRemoveCosignerReferenceResultMessage("rm-1", adminproto.RemoveCosignerReferenceResult{
		Success: true, Name: "office", Removed: true, Path: "/var/lib/apsigner/identities/default/cosigner-references/office.json",
	})
	if removed.Path != "office.json" {
		t.Fatalf("cosigner remove leaked path: %q", removed.Path)
	}

	shown := ProtocolShowLibraryTemplateResultMessage("show-1", adminproto.ShowLibraryTemplateResult{
		Success: true, SourcePath: "/var/lib/apsigner/template-library/htlc.v1.yaml",
	})
	if shown.SourcePath != "htlc.v1.yaml" {
		t.Fatalf("show library template leaked source_path: %q", shown.SourcePath)
	}

	library := ProtocolLibraryTemplatesMessage("lib-1", adminproto.ListLibraryTemplatesResult{
		Templates: []adminproto.LibraryTemplateInfo{{
			KeyType:    "aplane.htlc.v1",
			SourcePath: "/var/lib/apsigner/template-library/htlc.v1.yaml",
			FileName:   "/var/lib/apsigner/template-library/htlc.v1.yaml",
		}},
	})
	if len(library.Templates) != 1 || library.Templates[0].SourcePath != "htlc.v1.yaml" || library.Templates[0].FileName != "htlc.v1.yaml" {
		t.Fatalf("library templates leaked paths: %#v", library.Templates)
	}

	// Deleted archive paths are generation-relative logical keys, not host paths.
	archive := ProtocolDeletedArchiveListMessage("arch-1", adminproto.DeletedArchiveInventory{
		Entries: []adminproto.DeletedArchiveEntry{{Path: "keys/ADDR.key", EncodedBytes: 128}},
	})
	if len(archive.Entries) != 1 || archive.Entries[0].Path != "keys/ADDR.key" {
		t.Fatalf("deleted archive key changed: %#v", archive.Entries)
	}
}

// A sign request's review reaches the wire whole, and a request without one
// carries none.
func TestProtocolSignRequestMessageCarriesTheReview(t *testing.T) {
	balance, wantBalance := uint64(9), uint64(9)
	review := &txnreview.Review{
		Group:   true,
		Banners: []string{"banner"},
		Changes: txnreview.Changes{Heading: "heading", Lines: []string{"line"}, Frozen: true, Dummies: 2, FeeAdded: 3},
		Items: []txnreview.Item{{
			Position: txnreview.PositionPassthrough,
			Label:    "PASSTHROUGH",
			Notes:    []txnreview.Field{{Label: "Authorized by", Value: "X"}},
			Claims:   []string{"claim"},
			Details: txnreview.Details{
				Title: "title", Sender: "S",
				Fields:  []txnreview.Field{{Label: "To", Value: "R", Party: "R", Alert: true, Depth: 1}},
				Effects: []txnreview.Effect{{Kind: txnreview.EffectClawback, From: "A", To: "B", Authority: "S", App: 7, NewApp: true, Text: "text", Severity: txnreview.SeverityCaution}},
			},
			Findings: []txnreview.Finding{{Field: "F", Value: "V", Critical: true, Message: "M"}, {Field: "G"}},
		}},
		Parties: []txnreview.Party{{Address: "S", Held: true, Signs: true, KeyType: "native.ed25519", Lookalike: true, MicroAlgos: &balance, Signable: true}},
		Chain:   &txnreview.ChainRead{Round: 77, Unavailable: "why"},
		Batch:   &txnreview.Batch{Position: 2, Count: 3},
	}
	got := ProtocolSignRequestMessage(signerapproval.SignRequest{ID: "apv-1", Review: review}).Review
	want := &protocol.Review{
		Version: protocol.ReviewVersion,
		Group:   true,
		Banners: []string{"banner"},
		Changes: protocol.ReviewChanges{Heading: "heading", Lines: []string{"line"}, Frozen: true, Dummies: 2, FeeAdded: 3},
		Items: []protocol.ReviewItem{{
			Position: protocol.ReviewPositionPassthrough,
			Label:    "PASSTHROUGH",
			Notes:    []protocol.ReviewField{{Label: "Authorized by", Value: "X"}},
			Claims:   []string{"claim"},
			Title:    "title",
			Sender:   "S",
			Fields:   []protocol.ReviewField{{Label: "To", Value: "R", Party: "R", Alert: true, Depth: 1}},
			Effects:  []protocol.ReviewEffect{{Kind: "clawback", From: "A", To: "B", Authority: "S", App: 7, NewApp: true, Text: "text", Severity: protocol.ReviewSeverityCaution}},
			Findings: []protocol.PolicyViolation{{Field: "F", Value: "V", Severity: "critical", Message: "M"}, {Field: "G", Severity: "warning"}},
		}},
		Parties: []protocol.ReviewParty{{Address: "S", Held: true, Signs: true, KeyType: "native.ed25519", Lookalike: true, MicroAlgos: &wantBalance, Signable: true}},
		Chain:   &protocol.ReviewChain{Round: 77, Unavailable: "why"},
		Batch:   &protocol.ReviewBatch{Position: 2, Count: 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("review on the wire:\n%+v\nwant:\n%+v", got, want)
	}
	if msg := ProtocolSignRequestMessage(signerapproval.SignRequest{ID: "apv-2"}); msg.Review != nil {
		t.Fatalf("a request without a review carries one: %+v", msg.Review)
	}
}

// The finding levels the signer names are the violation severities its
// clients read, so a notice reaches apadmin and apapprover as a notice.
func TestFindingLevelsAreProtocolSeverities(t *testing.T) {
	for level, severity := range map[string]string{
		txnreview.LevelCritical: protocol.ViolationSeverityCritical,
		txnreview.LevelWarning:  protocol.ViolationSeverityWarning,
		txnreview.LevelNotice:   protocol.ViolationSeverityNotice,
	} {
		if level != severity {
			t.Errorf("finding level %q is sent as severity %q", level, severity)
		}
	}
	for _, f := range []txnreview.Finding{{Critical: true}, {}, {Notice: true}} {
		switch f.Level() {
		case protocol.ViolationSeverityCritical, protocol.ViolationSeverityWarning, protocol.ViolationSeverityNotice:
		default:
			t.Errorf("finding %+v has level %q, which no client reads", f, f.Level())
		}
	}
}

// The admin protocol carries a key type's deprecation in both the key type and
// the library lists, which apadmin's labels read.
func TestProtocolKeyTypeListsCarryDeprecation(t *testing.T) {
	keyTypes := protocolKeyTypes([]signerapi.KeyTypeInfo{{KeyType: "aplane.slhdsa128s.v1", Deprecated: true}})
	if len(keyTypes) != 1 || !keyTypes[0].Deprecated {
		t.Fatalf("key types = %+v", keyTypes)
	}
	library := protocolLibraryTemplates([]adminproto.LibraryTemplateInfo{{KeyType: "aplane.slhdsa128s.v1", Deprecated: true}})
	if len(library) != 1 || !library[0].Deprecated {
		t.Fatalf("library = %+v", library)
	}
}

// A change summary carries who decided the change as decided_by, and a
// summary of a change no one decided carries no such field.
func TestProtocolChangeSummaryCarriesWhoDecided(t *testing.T) {
	for decidedBy, want := range map[string]string{
		adminproto.ChangeDecidedByOperator: `"decided_by":"operator"`,
		adminproto.ChangeDecidedByAgent:    `"decided_by":"agent"`,
		"":                                 "",
	} {
		wire, err := json.Marshal(protocolChangeSummary(adminproto.ChangeSummary{ID: "chg-1", DecidedBy: decidedBy}))
		if err != nil {
			t.Fatal(err)
		}
		if (want == "" && strings.Contains(string(wire), "decided_by")) || !strings.Contains(string(wire), want) {
			t.Errorf("decided by %q: wire %s", decidedBy, wire)
		}
	}
}

// The prepare review on the wire carries each fee ceiling the account would
// have, and leaves out one it would not: no max_fee, not 0.
func TestProtocolHostProfileCarriesEachFeeCeiling(t *testing.T) {
	for name, test := range map[string]struct {
		bounds adminproto.PreparedHostBounds
		want   string
	}{
		"keyreg only":   {adminproto.PreparedHostBounds{SpendEffects: []string{"pay", "keyreg"}, KeyregMaxFee: new(uint64(2_010_000))}, `"keyreg_max_fee":2010000`},
		"both":          {adminproto.PreparedHostBounds{SpendEffects: []string{"pay", "keyreg"}, MaxFee: new(uint64(10_000)), KeyregMaxFee: new(uint64(2_010_000))}, `"max_fee":10000,"keyreg_max_fee":2010000`},
		"neither":       {adminproto.PreparedHostBounds{SpendEffects: []string{"pay", "keyreg"}}, `"spend_effects":["pay","keyreg"]`},
		"bounded2 at 0": {adminproto.PreparedHostBounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(0))}, `"max_fee":0`},
	} {
		out := protocolHostProfile(&adminproto.PreparedHostProfile{Rekey: "refused", Bounds: &test.bounds})
		data, err := json.Marshal(out.Bounds)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), test.want) || !hostmeta.EqualMaxFee(out.Bounds.MaxFee, test.bounds.MaxFee) || !hostmeta.EqualMaxFee(out.Bounds.KeyregMaxFee, test.bounds.KeyregMaxFee) {
			t.Fatalf("%s: bounds %s, want %s", name, data, test.want)
		}
		if test.bounds.MaxFee == nil && strings.Contains(string(data), `"max_fee"`) {
			t.Fatalf("%s: an absent transfer ceiling is on the wire: %s", name, data)
		}
	}
}
