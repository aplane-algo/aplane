// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/protocol"
)

func TestStoreAuthModeRejectsMalformedBeforeAuthentication(t *testing.T) {
	for _, command := range [][]string{
		{"backup"},
		{"backup", "create"},
		{"backup", "list", "extra"},
		{"restore", "apply", "archive", "--address"},
		{"restore", "unknown"},
		{"changepass", "extra"},
	} {
		if _, err := StoreAuthMode(command[0], command[1:]); err == nil {
			t.Fatalf("StoreAuthMode(%v) error = nil", command)
		}
	}
}

func TestStoreBackupCreateAndList(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		switch request := message.(type) {
		case protocol.BackupMessage:
			if string(request.ExportPassphrase) != "export-secret" || len(request.Addresses) != 1 || request.Addresses[0] != "ADDR" {
				return errors.New("unexpected backup request")
			}
			*result.(*protocol.BackupResultMessage) = protocol.BackupResultMessage{Success: true, ArchivePath: "backup.tar.gz", ArchiveChecksum: "sum", ArchiveSize: 100, KeyCount: 1, Verified: true}
		case protocol.ListBackupsMessage:
			*result.(*protocol.BackupsListMessage) = protocol.BackupsListMessage{Backups: []protocol.BackupInfo{{FileName: "backup.tar.gz", Size: 100, Checksum: "sum"}}}
		default:
			return errors.New("unexpected request")
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	store := Store{
		Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr},
		ReadConfirmed: func(string, string) ([]byte, error) { return []byte("export-secret"), nil },
	}
	if err := store.RunBackup([]string{"create", "address", "ADDR"}); err != nil {
		t.Fatal(err)
	}
	if err := store.RunBackup([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "managed backup created") || !strings.Contains(stdout.String(), "backup.tar.gz  100 B  sum") {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

// A backup published without a durable directory entry says so in batch
// mode too, as a backup import does.
func TestStoreBackupCreatePrintsTheDurabilityWarning(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		if _, ok := message.(protocol.BackupMessage); !ok {
			return errors.New("unexpected request")
		}
		*result.(*protocol.BackupResultMessage) = protocol.BackupResultMessage{
			Success: true, ArchivePath: "backup.tar.gz", Verified: true,
			Warning: "backup archive was published but directory durability could not be confirmed",
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	store := Store{
		Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr},
		ReadConfirmed: func(string, string) ([]byte, error) { return []byte("export-secret"), nil },
	}
	if err := store.RunBackup([]string{"create", "all"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "durability could not be confirmed") {
		t.Fatalf("batch backup create did not print the warning: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestStoreBackupExportVerifiesAndRefusesReplacement(t *testing.T) {
	payload := []byte("managed backup bytes")
	checksum := testSHA256(payload)
	requester := &fakeRequester{handle: func(message, result any) error {
		switch request := message.(type) {
		case protocol.ListBackupsMessage:
			*result.(*protocol.BackupsListMessage) = protocol.BackupsListMessage{Backups: []protocol.BackupInfo{{FileName: "backup.tar.gz", Size: int64(len(payload)), Checksum: checksum}}}
		case protocol.ReadBackupChunkMessage:
			if request.Offset != 0 {
				return errors.New("unexpected offset")
			}
			*result.(*protocol.BackupChunkMessage) = protocol.BackupChunkMessage{Success: true, Offset: 0, Data: payload, EOF: true}
		default:
			return errors.New("unexpected request")
		}
		return nil
	}}
	destination := filepath.Join(t.TempDir(), "exports")
	store := Store{Client: requester}
	if err := store.RunBackup([]string{"export", checksum, destination}); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(destination, "backup.tar.gz")
	data, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("output=%q err=%v", data, err)
	}
	if err := store.RunBackup([]string{"export", checksum, destination}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second export error = %v", err)
	}
}

func TestStoreBackupExportRejectsOffsetAndChecksumMismatch(t *testing.T) {
	for _, test := range []struct {
		name     string
		offset   int64
		checksum string
		want     string
	}{
		{name: "offset", offset: 1, checksum: testSHA256([]byte("data")), want: "returned offset"},
		{name: "checksum", offset: 0, checksum: "wrong", want: "checksum mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			requester := &fakeRequester{handle: func(message, result any) error {
				switch message.(type) {
				case protocol.ListBackupsMessage:
					*result.(*protocol.BackupsListMessage) = protocol.BackupsListMessage{Backups: []protocol.BackupInfo{{FileName: "backup.tar.gz", Size: 4, Checksum: test.checksum}}}
				case protocol.ReadBackupChunkMessage:
					*result.(*protocol.BackupChunkMessage) = protocol.BackupChunkMessage{Success: true, Offset: test.offset, Data: []byte("data"), EOF: true}
				}
				return nil
			}}
			err := (Store{Client: requester}).RunBackup([]string{"export", "backup.tar.gz", t.TempDir()})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestPublishBackupExportHardLinkFallbackIsNoReplace(t *testing.T) {
	tmpPath := filepath.Join(t.TempDir(), "staging")
	destination := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := os.WriteFile(tmpPath, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Exercise the injectable primitive with a hard-link fallback by using an
	// error recognized on this platform.
	unsupportedErr := syscall.ENOSYS
	if _, err := publishBackupExportNoReplaceWith(tmpPath, destination, func(string, string) error { return unsupportedErr }, os.Link, os.Remove); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != "new" {
		t.Fatalf("destination=%q err=%v", data, err)
	}
}

func TestStoreBackupDeleteCancellationSendsNoDelete(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		if _, ok := message.(protocol.ListBackupsMessage); ok {
			*result.(*protocol.BackupsListMessage) = protocol.BackupsListMessage{Backups: []protocol.BackupInfo{{FileName: "backup.tar.gz"}}}
			return nil
		}
		return errors.New("delete request must not be sent")
	}}
	err := (Store{Client: requester, Confirm: func(string) bool { return false }}).RunBackup([]string{"delete", "backup.tar.gz"})
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("error = %v", err)
	}
}

func TestStoreBackupImportUploadsCommitsAndAbortsOnFailure(t *testing.T) {
	for _, failCommit := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "abort"}[failCommit], func(t *testing.T) {
			root := t.TempDir()
			if err := backup.WriteSealedManifest(root, noderole.RoleSigner, time.Unix(1, 0), []byte("export-secret"), nil); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(t.TempDir(), "backup.tar.gz")
			if err := backup.CreateTarGzArchive(root, archive); err != nil {
				t.Fatal(err)
			}
			requester := &fakeRequester{handle: func(message, result any) error {
				switch request := message.(type) {
				case protocol.BeginBackupImportMessage:
					*result.(*protocol.BeginBackupImportResultMessage) = protocol.BeginBackupImportResultMessage{Success: true, UploadID: "upload-1"}
				case protocol.AppendBackupImportMessage:
					*result.(*protocol.AppendBackupImportResultMessage) = protocol.AppendBackupImportResultMessage{Success: true, NextOffset: request.Offset + int64(len(request.Data))}
				case protocol.CommitBackupImportMessage:
					if string(request.ExportPassphrase) != "export-secret" {
						return errors.New("wrong export passphrase")
					}
					*result.(*protocol.CommitBackupImportResultMessage) = protocol.CommitBackupImportResultMessage{Success: !failCommit, Code: "commit_failed", Error: "rejected"}
				case protocol.AbortBackupImportMessage:
					*result.(*protocol.AbortBackupImportResultMessage) = protocol.AbortBackupImportResultMessage{Success: true}
				default:
					return errors.New("unexpected request")
				}
				return nil
			}}
			store := Store{Client: requester, ReadSecret: func(string) ([]byte, error) { return []byte("export-secret"), nil }}
			err := store.RunBackup([]string{"import", archive})
			if failCommit && err == nil {
				t.Fatal("import error = nil")
			}
			if !failCommit && err != nil {
				t.Fatal(err)
			}
			commitTimeout := time.Duration(0)
			aborted := false
			for i, request := range requester.requests {
				switch request.(type) {
				case protocol.CommitBackupImportMessage:
					commitTimeout = requester.timeouts[i]
				case protocol.AbortBackupImportMessage:
					aborted = true
				}
			}
			if commitTimeout != BackupCommitTimeout {
				t.Fatalf("commit timeout = %s", commitTimeout)
			}
			if aborted != failCommit {
				t.Fatalf("aborted = %t, want %t", aborted, failCommit)
			}
		})
	}
}

func TestStoreRestoreApplyPreservesSelectionAndConflicts(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		request := message.(protocol.RestoreBackupMessage)
		if request.ArchivePath != "backup.tar.gz" || len(request.Addresses) != 1 || request.Addresses[0] != "ADDR" || !request.ReplaceExisting || string(request.ExportPassphrase) != "export-secret" {
			return errors.New("unexpected restore request")
		}
		*result.(*protocol.RestoreBackupResultMessage) = protocol.RestoreBackupResultMessage{Success: true, GenerationID: "gen-2"}
		return nil
	}}
	var stderr bytes.Buffer
	store := Store{
		Client: requester, Streams: Streams{Stderr: &stderr},
		ReadSecret: func(string) ([]byte, error) { return []byte("export-secret"), nil },
	}
	if err := store.RunRestore([]string{"apply", "backup.tar.gz", "--address", "ADDR", "--replace-existing"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "generation: gen-2") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestStoreRestoreRollbackDefaultsToCancellation(t *testing.T) {
	requester := &fakeRequester{}
	err := (Store{Client: requester}).RunRestore([]string{"rollback"})
	if err == nil || len(requester.requests) != 0 {
		t.Fatalf("error=%v requests=%d", err, len(requester.requests))
	}
}

// A rollback refused for the keys it gives to agents names them and gives
// the digest its refusal reported; a rollback with --delegation-digest sends
// it.
func TestStoreRestoreRollbackConfirmsTheKeysItGivesToAgents(t *testing.T) {
	var sent []string
	requester := &fakeRequester{handle: func(message, result any) error {
		request := message.(protocol.RollbackRestoreMessage)
		sent = append(sent, request.DelegationDigest)
		reply := protocol.RollbackRestoreResultMessage{
			Delegated: []protocol.RestoreDelegation{{Selector: "ADDR", Fingerprint: "SHA256:agent"}}, DelegatedOmitted: 2,
		}
		if request.DelegationDigest == "" {
			reply.Code, reply.Error = protocol.ResultCodeRestoreDelegationMismatch, "rollback refused"
			reply.AgentChanges, reply.DelegationDigest = "direct", "abc123"
		} else {
			reply.Success, reply.GenerationID = true, "gen-3"
		}
		*result.(*protocol.RollbackRestoreResultMessage) = reply
		return nil
	}}
	var stderr bytes.Buffer
	store := Store{Client: requester, Streams: Streams{Stderr: &stderr}, Confirm: func(string) bool { return true }}
	err := store.RunRestore([]string{"rollback"})
	out := stderr.String()
	if code := protocol.CodeForError(err); code != protocol.ResultCodeRestoreDelegationMismatch ||
		!strings.Contains(out, "would give ADDR to agent SHA256:agent") || !strings.Contains(out, "3 key(s) to enrolled agents, under agent_changes direct") ||
		!strings.Contains(out, "add --delegation-digest abc123") {
		t.Fatalf("rollback without a digest = %v (code %q):\n%s", err, code, out)
	}
	stderr.Reset()
	if err := store.RunRestore([]string{"rollback", "--delegation-digest", "abc123"}); err != nil || !strings.Contains(stderr.String(), "gave ADDR to agent SHA256:agent") {
		t.Fatalf("rollback with the digest = %v:\n%s", err, stderr.String())
	}
	if len(sent) != 2 || sent[0] != "" || sent[1] != "abc123" {
		t.Fatalf("digests sent = %q", sent)
	}
	for _, args := range [][]string{{"rollback", "--delegation-digest"}, {"rollback", "--address", "A"}, {"rollback", "x"}} {
		if _, err := StoreAuthMode("restore", args); fmt.Sprint(err) != restoreRollbackUsage {
			t.Fatalf("StoreAuthMode(restore %q) = %v, want the rollback usage", args, err)
		}
	}
}

func TestStoreChangePassphraseCopiesSecretsAndPreservesCommittedWarning(t *testing.T) {
	current := []byte("current")
	next := []byte("next")
	requester := &fakeRequester{handle: func(message, result any) error {
		request := message.(protocol.ChangeStorePassphraseMessage)
		if string(request.CurrentPassphrase) != "current" || string(request.NewPassphrase) != "next" {
			return errors.New("unexpected secrets")
		}
		// Mutating the caller-owned buffers after message construction must not
		// change the transmitted copies.
		current[0] = 'X'
		next[0] = 'Y'
		if string(request.CurrentPassphrase) != "current" || string(request.NewPassphrase) != "next" {
			return errors.New("message aliases caller secrets")
		}
		*result.(*protocol.ChangeStorePassphraseResultMessage) = protocol.ChangeStorePassphraseResultMessage{
			Success: false, Code: "rotation_failed", Error: "helper failed", RootCommitted: true,
		}
		return nil
	}}
	var stderr bytes.Buffer
	err := (Store{Client: requester, Streams: Streams{Stderr: &stderr}}).ChangePassphrase(current, next)
	if err == nil || protocol.CodeForError(err) != "rotation_failed" {
		t.Fatalf("error = %v", err)
	}
	if !strings.Contains(stderr.String(), "new passphrase and generation are authoritative") || !strings.Contains(stderr.String(), "reconcile") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// A passphrase change reports each kind of file it re-encrypted, source
// token files beside key files, templates and policy sidecars.
func TestStoreChangePassphraseReportsEveryMigratedCount(t *testing.T) {
	requester := &fakeRequester{handle: func(_, result any) error {
		*result.(*protocol.ChangeStorePassphraseResultMessage) = protocol.ChangeStorePassphraseResultMessage{
			Success: true, KeysMigrated: 3, TemplatesMigrated: 1, PolicySidecarsMigrated: 2, SourceTokenFilesMigrated: 4,
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if err := (Store{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).ChangePassphrase([]byte("a"), []byte("b")); err != nil {
		t.Fatal(err)
	}
	out := stdout.String() + stderr.String()
	for _, want := range []string{"3 key file(s) migrated", "1 template file(s) migrated", "2 policy sidecar(s) re-signed", "4 source token file(s) re-encrypted"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q lacks %q", out, want)
		}
	}
}

func testSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// restore apply takes the backup name, any number of --address values and
// --replace-existing in any order; a value after --address is an address
// whatever it spells.
func TestStoreRestoreApplyArguments(t *testing.T) {
	tests := []struct {
		args      []string
		err       string
		addresses []string
		replace   bool
		digest    string
	}{
		{args: []string{"apply"}, err: restoreApplyUsage},
		{args: []string{"apply", "b"}},
		{args: []string{"apply", "b", "--address"}, err: restoreApplyUsage},
		{args: []string{"apply", "b", "--bogus"}, err: "unknown restore apply option: --bogus"},
		{args: []string{"apply", "b", "--address", "A", "--replace-existing", "--address", "B"}, addresses: []string{"A", "B"}, replace: true},
		{args: []string{"apply", "b", "--address", "--replace-existing"}, addresses: []string{"--replace-existing"}},
		{args: []string{"apply", "b", "--replace-existing", "--replace-existing"}, replace: true},
		{args: []string{"apply", "b", "--delegation-digest"}, err: restoreApplyUsage},
		{args: []string{"apply", "b", "--address", "A", "--delegation-digest", "D"}, addresses: []string{"A"}, digest: "D"},
	}
	for _, tt := range tests {
		_, err := StoreAuthMode("restore", tt.args)
		if got := fmt.Sprint(err); (tt.err == "" && err != nil) || (tt.err != "" && got != tt.err) {
			t.Fatalf("StoreAuthMode(%q) = %v, want %q", tt.args, err, tt.err)
		}
		var sent protocol.RestoreBackupMessage
		requester := &fakeRequester{handle: func(message, result any) error {
			sent = message.(protocol.RestoreBackupMessage)
			*result.(*protocol.RestoreBackupResultMessage) = protocol.RestoreBackupResultMessage{Success: true}
			return nil
		}}
		store := Store{Client: requester, ReadSecret: func(string) ([]byte, error) { return []byte("s"), nil }}
		err = store.RunRestore(tt.args)
		if tt.err != "" {
			if fmt.Sprint(err) != tt.err {
				t.Fatalf("RunRestore(%q) = %v, want %q", tt.args, err, tt.err)
			}
			continue
		}
		if err != nil || sent.ArchivePath != "b" || !reflect.DeepEqual(sent.Addresses, tt.addresses) || sent.ReplaceExisting != tt.replace || sent.DelegationDigest != tt.digest {
			t.Fatalf("RunRestore(%q) = %v, sent %q %#v %v %q", tt.args, err, sent.ArchivePath, sent.Addresses, sent.ReplaceExisting, sent.DelegationDigest)
		}
	}
}

// A preview names the agent each key goes to and, when the selection its
// --address options name gives any key to an agent, the mode and the digest
// a restore of that selection carries; a selection that gives none has none.
func TestStoreRestorePreviewGivesTheSelectionsDelegationDigest(t *testing.T) {
	const agent = "SHA256:agent"
	keys := []protocol.RestoreKeyInfo{{Address: "A", DelegatesTo: agent}, {Address: "B", DelegatesTo: agent}, {Address: "C"}}
	for _, tt := range []struct {
		args []string
		want []adminproto.Delegation
	}{
		{[]string{"preview", "b"}, []adminproto.Delegation{{Selector: "A", Fingerprint: agent}, {Selector: "B", Fingerprint: agent}}},
		{[]string{"preview", "b", "--address", "A", "--address", "C"}, []adminproto.Delegation{{Selector: "A", Fingerprint: agent}}},
		{[]string{"preview", "b", "--address", "C"}, nil},
	} {
		var stdout, stderr strings.Builder
		requester := &fakeRequester{handle: func(_, result any) error {
			*result.(*protocol.RestorePreviewMessage) = protocol.RestorePreviewMessage{AgentChanges: "direct", Keys: keys}
			return nil
		}}
		store := Store{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}, ReadSecret: func(string) ([]byte, error) { return []byte("s"), nil }}
		if err := store.RunRestore(tt.args); err != nil {
			t.Fatalf("RunRestore(%q) = %v", tt.args, err)
		}
		out := stdout.String() + stderr.String()
		if !strings.Contains(out, "A  ") || !strings.Contains(out, "given to agent "+agent) {
			t.Fatalf("RunRestore(%q) does not name the agents:\n%s", tt.args, out)
		}
		digest := adminproto.DelegationDigest("direct", tt.want)
		if tt.want == nil {
			if strings.Contains(out, "--delegation-digest") {
				t.Fatalf("RunRestore(%q) gives a digest for a selection that gives no key to an agent:\n%s", tt.args, out)
			}
			continue
		}
		if !strings.Contains(out, "--delegation-digest "+digest) || !strings.Contains(out, "agent_changes direct") {
			t.Fatalf("RunRestore(%q) does not give the selection's digest %s:\n%s", tt.args, digest, out)
		}
	}
	if _, err := StoreAuthMode("restore", []string{"preview", "b", "--address"}); fmt.Sprint(err) != restorePreviewUsage {
		t.Fatalf("a preview --address without a value = %v", err)
	}
	if _, err := StoreAuthMode("restore", []string{"preview", "b", "--replace-existing"}); fmt.Sprint(err) != "unknown restore preview option: --replace-existing" {
		t.Fatalf("a preview with an apply option = %v", err)
	}
}

// A preview line gives an archived key's label and names the first other key
// that holds it.
func TestRestorePreviewLabelNamesAHolder(t *testing.T) {
	for key, want := range map[*protocol.RestoreKeyInfo]string{
		{Label: "cold"}:                                               "  label: cold",
		{Label: "cold", LabelHeldBy: "HOLDER"}:                        "  label: cold, also held by HOLDER",
		{Label: "cold", LabelHeldBy: "HOLDER", LabelHeldByOmitted: 2}: "  label: cold, also held by HOLDER and 2 more",
		{}: "",
	} {
		if got := restorePreviewLabel(*key); got != want {
			t.Fatalf("restorePreviewLabel(%+v) = %q, want %q", *key, got, want)
		}
	}
}

// A preview line names the sources an archived cosigner key carries a token
// for, or says how many names the preview left out, and never shows more.
func TestRestorePreviewTokensNamesSourcesOnly(t *testing.T) {
	for key, want := range map[*protocol.RestoreKeyInfo]string{
		{SourceTokens: []string{"screening", "treasury"}}: "  source tokens: screening, treasury",
		{SourceTokensOmitted: 3}:                          "  source tokens: 3 (names not listed)",
		{}:                                                "",
	} {
		if got := restorePreviewTokens(*key); got != want {
			t.Fatalf("restorePreviewTokens(%+v) = %q, want %q", *key, got, want)
		}
	}
}

// An outcome names the keys as given once the commit landed, recovery_blocked
// included; perhaps given when the commit landed or its outcome is unknown;
// and not given on a refusal.
func TestDelegationVerbSaysWhatTheOutcomeDid(t *testing.T) {
	for _, tc := range []struct {
		success    bool
		code, want string
	}{
		{true, "", "gave"},
		{false, protocol.ResultCodeRecoveryBlocked, "gave"},
		{false, protocol.ResultCodeRestoreRollbackFailed, "may have given"},
		{false, protocol.ResultCodeRestoreDelegationMismatch, "would give"},
		{false, protocol.ResultCodeRestoreFailed, "would give"},
	} {
		if got := delegationVerb(tc.success, tc.code); got != tc.want {
			t.Errorf("delegationVerb(%v, %q) = %q, want %q", tc.success, tc.code, got, tc.want)
		}
	}
}

// A preview or a rollback refusal that reports agent_changes not saved says
// the signer refuses the restore or rollback until it is, and what works in
// recovery, where it cannot be saved.
func TestStoreRestoreSaysAgentChangesIsUnsaved(t *testing.T) {
	var stdout, stderr strings.Builder
	requester := &fakeRequester{handle: func(message, result any) error {
		switch result := result.(type) {
		case *protocol.RestorePreviewMessage:
			*result = protocol.RestorePreviewMessage{AgentChanges: "review", AgentChangesUnsaved: true,
				Keys: []protocol.RestoreKeyInfo{{Address: "A", DelegatesTo: "SHA256:agent"}}}
		case *protocol.RollbackRestoreResultMessage:
			*result = protocol.RollbackRestoreResultMessage{Code: protocol.ResultCodeRestoreDelegationMismatch, Error: "rollback refused",
				Delegated:    []protocol.RestoreDelegation{{Selector: "A", Fingerprint: "SHA256:agent"}},
				AgentChanges: "review", AgentChangesUnsaved: true, DelegationDigest: "abc123"}
		}
		return nil
	}}
	store := Store{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr},
		ReadSecret: func(string) ([]byte, error) { return []byte("s"), nil }, Confirm: func(string) bool { return true }}
	if err := store.RunRestore([]string{"preview", "b"}); err != nil {
		t.Fatalf("preview = %v", err)
	}
	if out := stderr.String(); !strings.Contains(out, "agent_changes is not saved: the signer refuses the restore until it is\n") ||
		!strings.Contains(out, "in recovery, restart the daemon instead, which starts under the saved mode, and preview again, or select other keys with --address\n") {
		t.Fatalf("the preview does not say the mode is not saved:\n%s", out)
	}
	stderr.Reset()
	if err := store.RunRestore([]string{"rollback"}); err == nil || !strings.Contains(stderr.String(), "agent_changes is not saved: the signer refuses the rollback until it is\n") ||
		!strings.Contains(stderr.String(), "in recovery, restart the daemon instead, which starts under the saved mode, and roll back again\n") {
		t.Fatalf("rollback = %v:\n%s", err, stderr.String())
	}
}
