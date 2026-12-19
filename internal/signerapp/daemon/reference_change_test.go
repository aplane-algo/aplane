// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// witnessEnvelope is the public witness envelope of an Ed25519 witness key
// of bytes all b.
func witnessEnvelope(b byte) signerapi.WitnessPublicReference {
	key := bytes.Repeat([]byte{b}, witness.Ed25519PublicKeySize)
	return signerapi.WitnessPublicReference{
		Schema: witness.PublicReferenceSchema, KeyType: witness.Ed25519V1,
		WitnessKeyID: witness.DeriveID(witness.Ed25519V1, key), PublicKeyHex: hex.EncodeToString(key),
	}
}

// allowReferences is a session that may import any cosigner reference.
func allowReferences(string) bool { return true }

func referenceProposal(name string, b byte) signerapi.FileChangeRequest {
	return signerapi.FileChangeRequest{Kind: signerapi.ChangeKindReference,
		Reference: &signerapi.ReferenceChangeRequest{Name: name, Envelope: witnessEnvelope(b)}}
}

// importAsOperator imports the envelope of key b under name, as the
// operator's import_cosigner_reference does.
func importAsOperator(t *testing.T, server *Signer, name string, b byte) adminproto.ImportCosignerReferenceResult {
	t.Helper()
	raw, err := json.Marshal(witnessEnvelope(b))
	if err != nil {
		t.Fatal(err)
	}
	return server.adminServices().adminApp().ImportCosignerReference(adminproto.ImportCosignerReferenceRequest{Name: name, EnvelopeJSON: string(raw)})
}

func removeAsOperator(server *Signer, name string) adminproto.RemoveCosignerReferenceResult {
	return server.adminServices().adminApp().RemoveCosignerReference(adminproto.RemoveCosignerReferenceRequest{Name: name})
}

// referenceHolds reports the Witness Key ID the reference name holds, or
// "" when it holds none.
func referenceHolds(t *testing.T, server *Signer, name string) string {
	t.Helper()
	rec, found, err := cosignerrefs.Get(server.productRuntime().KeyPaths(), name)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return ""
	}
	return rec.ComponentKey
}

// queueSyncFault fails the directory sync that follows each rename of the
// change queue file once it is on, so the queue's writes are applied but
// not durable; the next sync, an import's, say, goes through. A rename of onAfter turns it on; a rename of failRename fails,
// so that file's write never lands. Neither fails once it is stopped.
type queueSyncFault struct {
	on, stopped bool
	last        string
	onAfter     string
	failRename  string
}

func (f *queueSyncFault) install(t *testing.T) {
	t.Helper()
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		switch {
		case op == fsutil.OpRename:
			f.last = filepath.Base(path)
			f.on = f.on || f.last == f.onAfter
			if f.last == f.failRename && !f.stopped {
				return errors.New("injected rename failure")
			}
		case op == fsutil.OpDirSync && f.on && !f.stopped && f.last == storepaths.ChangeQueueName:
			f.last = ""
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// failCosignersSync fails each sync of the reference directory once the
// file name.json is renamed into it, once or for as long as the test runs.
func failCosignersSync(t *testing.T, name string, once bool) {
	t.Helper()
	renamed, fired := false, false
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && filepath.Base(path) == name+".json" {
			renamed = true
		}
		if op == fsutil.OpDirSync && renamed && filepath.Base(path) == "cosigners" && (!once || !fired) {
			fired = true
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// An agent proposes a reference under a name the node does not use, for a
// key it holds under no other name. The same envelope already under the
// name, or the ID under another, is no change; anything else under the
// name, an entry that is not a valid reference included, is
// reference_in_use. A name not in canonical form or over 64 characters,
// and an envelope whose ID does not derive from its key, are bad requests;
// a cosigner node refuses the kind, and the same agent's second change to a
// name conflicts. The open change carries its key; its filing does not.
func TestAReferenceFilingNeedsAnUnusedName(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	if imported := importAsOperator(t, server, "lab", 0xab); !imported.Success {
		t.Fatalf("import = %+v", imported)
	}
	if err := os.WriteFile(server.productRuntime().KeyPaths().CosignerRefPath("bad"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	forged := referenceProposal("forged", 0xcd)
	forged.Reference.Envelope.WitnessKeyID = witnessEnvelope(0xee).WitnessKeyID
	for name, tc := range map[string]struct {
		req    signerapi.FileChangeRequest
		status int
		code   string
	}{
		"the same envelope": {referenceProposal("lab", 0xab), http.StatusConflict, signerapi.ErrCodeNoChange},
		"another key":       {referenceProposal("lab", 0xcd), http.StatusConflict, signerapi.ErrCodeReferenceInUse},
		"an invalid entry":  {referenceProposal("bad", 0xcd), http.StatusConflict, signerapi.ErrCodeReferenceInUse},
		"the ID elsewhere":  {referenceProposal("other", 0xab), http.StatusConflict, signerapi.ErrCodeNoChange},
		"not canonical":     {referenceProposal("Ops", 0xcd), http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"65 characters":     {referenceProposal(strings.Repeat("a", 65), 0xcd), http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"a forged ID":       {forged, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
	} {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", tc.req)
		if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != tc.status || reply.Code != tc.code {
			t.Errorf("%s: %d %+v, want %d %s", name, w.Code, reply, tc.status, tc.code)
		}
	}

	filed := fileAs(t, server, agent, referenceProposal("ops", 0xcd), http.StatusCreated)
	envelope := witnessEnvelope(0xcd)
	if filed.Kind != signerapi.ChangeKindReference || filed.Reference == nil || filed.Reference.Name != "ops" ||
		filed.Reference.WitnessKeyID != envelope.WitnessKeyID || filed.Reference.PublicKeyHex != "" || len(filed.Selectors) != 0 {
		t.Fatalf("filed = %+v %+v", filed, filed.Reference)
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)).Change
	if got.Reference == nil || got.Reference.PublicKeyHex != envelope.PublicKeyHex || got.Reference.KeyType != witness.Ed25519V1 {
		t.Fatalf("the open change = %+v", got.Reference)
	}
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("ops", 0xee))
	if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusConflict || reply.Code != signerapi.ErrCodeChangeConflict {
		t.Fatalf("a second change to the name = %d %+v", w.Code, reply)
	}
	fileAs(t, server, agent, referenceProposal(strings.Repeat("b", 64), 0x12), http.StatusCreated)

	cosigner, cleanup := setupTestNode(t, noderole.RoleCosigner, policytest.MustDocument(noderole.RoleCosigner, policy.DefaultKey,
		`{"transfer_policy": {"routes": [{"id": "any", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["*"]}]}}`))
	t.Cleanup(cleanup)
	cosigner.authorizer = authz.NewProductSingleAuthorizer()
	cosignerAgent := enrollTestAgent(t, cosigner, "builder")
	w = serveAs(cosigner, cosignerAgent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("ops", 0xcd))
	if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusForbidden || reply.Code != signerapi.ErrCodeForbidden {
		t.Fatalf("a filing on a cosigner node = %d %+v", w.Code, reply)
	}
}

// An approval finds the reference's name taken, or its ID under another
// name, and marks the change stale with every other change the library
// now refuses. An approved reference imports the key under its name and
// mints no generation; it stales no policy or asset change, which are
// approved after it.
func TestAReferenceApprovalIsStaleWhenTheNameWasTaken(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	policies := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	asset := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	taken := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	moved := fileAs(t, server, agent, referenceProposal("dup", 0x11), http.StatusCreated)
	free := fileAs(t, server, agent, referenceProposal("lab", 0xcd), http.StatusCreated)
	for name, b := range map[string]byte{"ops": 0xee, "elsewhere": 0x11} {
		if imported := importAsOperator(t, server, name, b); !imported.Success {
			t.Fatalf("import %s = %+v", name, imported)
		}
	}

	result := approve(server, taken)
	if result.Success || result.Code != protocol.ResultCodeReferenceInUse || result.Change.State != string(changequeue.StateStale) {
		t.Fatalf("approval of a taken name = %+v", result)
	}
	if rec := changeRecord(t, server, moved.ID); rec.State != changequeue.StateStale {
		t.Fatalf("the change whose ID is under another name is %s", rec.State)
	}
	if referenceHolds(t, server, "ops") != witnessEnvelope(0xee).WitnessKeyID {
		t.Fatal("a stale approval wrote the name")
	}

	result = approve(server, free)
	if !result.Success || result.GenerationID != "" || result.Change.State != string(changequeue.StateApplied) {
		t.Fatalf("approval = %+v", result)
	}
	if referenceHolds(t, server, "lab") != witnessEnvelope(0xcd).WitnessKeyID {
		t.Fatal("the approval did not import the reference")
	}
	receipt := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+free.ID, nil)).Change
	if receipt.State != signerapi.ChangeStateApplied || receipt.GenerationID != "" || receipt.Reference == nil ||
		receipt.Reference.Name != "lab" || receipt.Reference.PublicKeyHex != "" {
		t.Fatalf("the agent's receipt = %+v %+v", receipt, receipt.Reference)
	}
	for _, change := range []signerapi.Change{policies, asset} {
		if got := changeRecord(t, server, change.ID); got.State != changequeue.StatePending {
			t.Fatalf("the %s change after the reference's approval is %s", change.Kind, got.State)
		}
		if approved := approve(server, change); !approved.Success {
			t.Fatalf("the %s change's approval = %+v", change.Kind, approved)
		}
	}
}

// A startup load whose directory sync fails is logged as a warning that
// says why the queue's writes are refused, not as a damaged queue to
// discard; the queue still holds what the file holds.
func TestALoadWhoseSyncFailsIsLogged(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	logs := &syncBuffer{}
	appLogger.SetOutput(logs)
	t.Cleanup(func() { appLogger.SetOutput(os.Stderr) })
	dir := filepath.Dir(server.keyPaths.ChangeQueuePath())
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync && path == dir {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	server.loadChangeQueue()
	got := logs.String()
	if !strings.Contains(got, "[WARN] change queue: "+productruntime.ErrChangeQueueNotSynced.Error()) || strings.Contains(got, "discard") {
		t.Fatalf("the log = %q", got)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change after the load = %+v", rec)
	}
}

// A release the queue cannot write leaves the change applying, and its
// refusal says what records it failed: for a reference change, whose name
// stays held, any resolution, such as the operator's import of another
// name.
func TestAReleaseNotWrittenSaysWhatEndsIt(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	policies := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	reference := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	app := server.adminServices().adminApp()
	t.Cleanup(func() { fsutil.TestHook = nil })
	for _, tc := range []struct {
		change signerapi.Change
		hint   string
	}{
		{policies, "until the next approval, agent filing or unlock records it failed"},
		{reference, "its name held, until the next approval, agent filing, cosigner reference import or removal, unlock or restart records it failed"},
	} {
		fail := false
		fsutil.TestHook = func(op fsutil.HookOp, path string) error {
			if op == fsutil.OpFileSync && filepath.Base(path) == storepaths.ChangeQueueName && fail {
				fail = false
				return errors.New("injected file sync failure")
			}
			return nil
		}
		var released []string
		app.ChangeAudit = changeAuditSpy{before: func() { fail = true }, err: errors.New("disk full"), released: &released}
		result := app.ApproveChange(t.Context(), adminproto.ApproveChangeRequest{
			ID: tc.change.ID, ContentSHA256: tc.change.ContentSHA256, Principal: "operator",
		}, allowReferences)
		fsutil.TestHook = nil
		if result.Success || !strings.Contains(result.ReceiptError, tc.hint) || len(released) != 0 {
			t.Fatalf("the %s approval = %+v, released %v", tc.change.Kind, result, released)
		}
		if rec := changeRecord(t, server, tc.change.ID); rec.State != changequeue.StateApplying {
			t.Fatalf("the %s change = %+v", tc.change.Kind, rec)
		}
	}
	if imported := importAsOperator(t, server, "lab", 0xcd); !imported.Success {
		t.Fatalf("the operator's import of another name = %+v", imported)
	}
	if rec := changeRecord(t, server, reference.ID); rec.State != changequeue.StateFailed {
		t.Fatalf("the reference change after the operator's import = %+v", rec)
	}
}

// While an approved reference change's receipt is not durable, the file
// the queue would load may still say applying, so the name's file is the
// only record of its outcome: the operator's import and removal of the
// name are refused (reference_name_held), and the queue takes no other
// write, while the daemon stays up. The hold covers an import that landed,
// one that failed, and a release whose write is late; it ends when the
// queue is durable again, and the operator's write then goes through.
func TestAReferenceNameIsHeldUntilItsReceiptIsDurable(t *testing.T) {
	for name, tc := range map[string]struct {
		fault    queueSyncFault
		audit    bool
		code     string
		state    changequeue.State
		holds    string
		finalize func(*testing.T, *Signer)
	}{
		"applied": {fault: queueSyncFault{onAfter: "ops.json"}, state: changequeue.StateApplied, holds: witnessEnvelope(0xab).WitnessKeyID},
		"failed": {
			fault: queueSyncFault{onAfter: "ops.json", failRename: "ops.json"}, code: protocol.ResultCodeImportFailed,
			state: changequeue.StateFailed,
		},
		"released": {audit: true, code: protocol.ResultCodeAuditWriteFailed, state: changequeue.StatePending},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, agent := routeTestSigner(t)
			useTestAuditLog(t, server)
			second := enrollTestAgent(t, server, "second")
			filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
			fault := tc.fault
			fault.install(t)
			app := server.adminServices().adminApp()
			if tc.audit {
				var released []string
				app.ChangeAudit = changeAuditSpy{before: func() { fault.on = true }, err: errors.New("disk full"), released: &released}
			}
			result := app.ApproveChange(t.Context(), adminproto.ApproveChangeRequest{
				ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator",
			}, allowReferences)
			if result.Success != (tc.code == "") || result.Code != tc.code || result.Change.State != string(tc.state) {
				t.Fatalf("approval = %+v", result)
			}
			if !fault.on {
				t.Fatal("the fault never turned on")
			}

			for what, code := range map[string]string{
				"import":  importAsOperator(t, server, "ops", 0xcd).Code,
				"removal": removeAsOperator(server, "ops").Code,
			} {
				if code != protocol.ResultCodeReferenceNameHeld {
					t.Errorf("the operator's %s of the held name = %q", what, code)
				}
			}
			if other := importAsOperator(t, server, "lab", 0xcd); !other.Success {
				t.Fatalf("the operator's import of another name = %+v", other)
			}
			for who, fingerprint := range map[string]string{"its agent": agent, "another agent": second} {
				w := serveAs(server, fingerprint, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("ops", 0xee))
				if w.Code < 400 {
					t.Errorf("%s's change to the held name was filed: %s", who, w.Body.String())
				}
			}
			w := serveAs(server, second, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("zz", 0xee))
			if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusServiceUnavailable || reply.Code != signerapi.ErrCodeUnavailable {
				t.Fatalf("a filing while the queue is not durable = %d %+v", w.Code, reply)
			}
			if got := referenceHolds(t, server, "ops"); got != tc.holds {
				t.Fatalf("the name holds %q, want %q", got, tc.holds)
			}

			fault.stopped = true
			if tc.holds != "" {
				if removed := removeAsOperator(server, "ops"); !removed.Success || !removed.Removed {
					t.Fatalf("the operator's removal once durable = %+v", removed)
				}
			} else if imported := importAsOperator(t, server, "ops", 0xcd); !imported.Success {
				t.Fatalf("the operator's import once durable = %+v", imported)
			}
			if rec := changeRecord(t, server, filed.ID); rec.State != tc.state || rec.GenerationID != "" || rec.ReservedGenerationID != "" {
				t.Fatalf("the change = %+v", rec)
			}
		})
	}
}

// A change whose import cannot be read back stays applying and holds its
// name, so a second change proposing the same envelope cannot be approved:
// were it reserved, the first one's outcome, read from the file, could be
// the second one's write. It waits, pending, until the first is resolved;
// the name then holds the first one's reference, and the second is stale.
func TestASecondApprovalWaitsForTheNameHold(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	other := enrollTestAgent(t, server, "other")
	first := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	second := fileAs(t, server, other, referenceProposal("ops", 0xab), http.StatusCreated)
	failCosignersSync(t, "ops", false)

	if result := approve(server, first); result.Success || result.Code != protocol.ResultCodeReferenceImportUncertain || result.CommitUncertain {
		t.Fatalf("the first approval = %+v", result)
	}
	if rec := changeRecord(t, server, first.ID); rec.State != changequeue.StateApplying {
		t.Fatalf("the first change is %s", rec.State)
	}
	if result := approve(server, second); result.Success || result.Code != protocol.ResultCodeReferenceNameHeld {
		t.Fatalf("the second approval = %+v", result)
	}
	if rec := changeRecord(t, server, second.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the second change is %s", rec.State)
	}

	fsutil.TestHook = nil
	if result := approve(server, second); result.Success || result.Code != protocol.ResultCodeReferenceInUse {
		t.Fatalf("the second approval once the first resolves = %+v", result)
	}
	if rec := changeRecord(t, server, first.ID); rec.State != changequeue.StateApplied {
		t.Fatalf("the first change is %s", rec.State)
	}
	if rec := changeRecord(t, server, second.ID); rec.State != changequeue.StateStale {
		t.Fatalf("the second change is %s", rec.State)
	}
}

// hookTrace records each durable operation as "op base-name".
func hookTrace(t *testing.T) *[]string {
	t.Helper()
	var trace []string
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		trace = append(trace, string(op)+" "+filepath.Base(path))
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	return &trace
}

// An approval syncs the reference library before it reserves the change,
// so an absence it read, a removal not yet synced included, is durable
// before the change is applying and its outcome is read from the file.
func TestReferenceApprovalSyncsTheLibraryFirst(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	if imported := importAsOperator(t, server, "lab", 0xcd); !imported.Success {
		t.Fatalf("import = %+v", imported)
	}
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	trace := hookTrace(t)
	if result := approve(server, filed); !result.Success {
		t.Fatalf("approval = %+v", result)
	}
	synced := slices.Index(*trace, "dir-sync cosigners")
	reserved := slices.Index(*trace, "rename "+storepaths.ChangeQueueName)
	if synced < 0 || reserved < 0 || synced > reserved {
		t.Fatalf("the library was not synced before the reservation: %v", *trace)
	}
}

// The first import creates the reference directory in the product
// directory, which the import syncs before it writes the reference, so
// the receipt never records a reference a crash could take away with its
// directory.
func TestTheFirstImportSyncsTheProductDir(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	trace := hookTrace(t)
	if result := approve(server, filed); !result.Success {
		t.Fatalf("approval = %+v", result)
	}
	// The queue's reservation syncs the product directory too, right after
	// its rename; the import's own sync comes after that one.
	write := slices.Index(*trace, "file-sync ops.json")
	product := "dir-sync " + filepath.Base(server.productRuntime().KeyPaths().ProductDir())
	if write < 2 || (*trace)[write-1] != product || (*trace)[write-2] == "rename "+storepaths.ChangeQueueName {
		t.Fatalf("the import did not sync the product directory before its write: %v", *trace)
	}
}

// An approval interrupted while its reference change is applying leaves
// the outcome in the name's file. A restart reads it there before the
// unlock, on a node that starts locked: the change's own key is applied,
// nothing failed, and another key or an entry that is not a valid
// reference unknown. Every name is then free.
func TestStartupResolvesInterruptedReferenceImports(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	names := []string{"present", "absent", "other", "invalid"}
	ids := map[string]string{}
	for i, name := range names {
		ids[name] = fileAs(t, server, agent, referenceProposal(name, byte(0x10+i)), http.StatusCreated).ID
	}
	if _, err := ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
		for _, name := range names {
			next, _, err := q.Reserve(ids[name], "operator", "", time.Now())
			if err != nil {
				return nil, err
			}
			q = next
		}
		return q, nil
	}); err != nil {
		t.Fatal(err)
	}
	paths := ir.KeyPaths()
	for name, b := range map[string]byte{"present": 0x10, "other": 0x99} {
		raw, err := json.Marshal(witnessEnvelope(b))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cosignerrefs.Import(paths, name, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths.CosignerRefPath("invalid"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ir.Lock()
	server.loadChangeQueue()
	if ir.IsUnlocked() {
		t.Fatal("the resolution unlocked the node")
	}
	for name, want := range map[string]changequeue.State{
		"present": changequeue.StateApplied, "absent": changequeue.StateFailed,
		"other": changequeue.StateUnknown, "invalid": changequeue.StateUnknown,
	} {
		if rec := changeRecord(t, server, ids[name]); rec.State != want || rec.GenerationID != "" {
			t.Errorf("%s: %+v, want %s", name, rec, want)
		}
		if ir.ReferenceNameHeld(name, "") {
			t.Errorf("%s is still held", name)
		}
	}
}

// On a node with no reference directory, an interrupted reference change
// failed: no import created it.
func TestStartupFailsAReferenceChangeWithNoLibrary(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	id := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated).ID
	if _, err := ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, _, err := q.Reserve(id, "operator", "", time.Now())
		return next, err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ir.KeyPaths().CosignerRefsDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the reference directory: %v", err)
	}
	server.loadChangeQueue()
	if rec := changeRecord(t, server, id); rec.State != changequeue.StateFailed {
		t.Fatalf("the change = %+v", rec)
	}
}

// An import whose directory sync fails once is read back on the next sync
// and applied. One whose sync keeps failing cannot be read: the approval
// says so, the change stays applying and holds its name, and once the
// fault is gone the restart, or the operator's own import, resolves it
// first. A receipt the queue could not write at all says where the outcome
// will be read from.
func TestALateReferenceImportResolvesAfterTheSync(t *testing.T) {
	t.Run("once", func(t *testing.T) {
		server, _, agent := routeTestSigner(t)
		useTestAuditLog(t, server)
		filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
		failCosignersSync(t, "ops", true)
		if result := approve(server, filed); !result.Success || result.Change.State != string(changequeue.StateApplied) {
			t.Fatalf("approval = %+v", result)
		}
	})
	t.Run("always", func(t *testing.T) {
		server, _, agent := routeTestSigner(t)
		useTestAuditLog(t, server)
		filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
		failCosignersSync(t, "ops", false)
		if result := approve(server, filed); result.Code != protocol.ResultCodeReferenceImportUncertain || result.Change.State != string(changequeue.StateApplying) {
			t.Fatalf("approval = %+v", result)
		}
		if code := importAsOperator(t, server, "ops", 0xab).Code; code != protocol.ResultCodeReferenceNameHeld {
			t.Fatalf("the operator's import of the name = %q", code)
		}
		fsutil.TestHook = nil
		server.loadChangeQueue()
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied {
			t.Fatalf("the change after the restart = %+v", rec)
		}
	})
	t.Run("a receipt not written", func(t *testing.T) {
		server, _, agent := routeTestSigner(t)
		useTestAuditLog(t, server)
		filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
		imported := false
		fsutil.TestHook = func(op fsutil.HookOp, path string) error {
			switch base := filepath.Base(path); {
			case op == fsutil.OpRename && base == "ops.json":
				imported = true
			case op == fsutil.OpFileSync && base == storepaths.ChangeQueueName && imported:
				imported = false
				return errors.New("injected file sync failure")
			}
			return nil
		}
		t.Cleanup(func() { fsutil.TestHook = nil })
		result := approve(server, filed)
		if !result.Success || !strings.Contains(result.ReceiptError, "from the reference's file") {
			t.Fatalf("approval = %+v", result)
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplying {
			t.Fatalf("the change before its outcome is read again = %+v", rec)
		}
		if imported := importAsOperator(t, server, "lab", 0xcd); !imported.Success {
			t.Fatalf("the operator's import of another name = %+v", imported)
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied {
			t.Fatalf("the change after the operator's import = %+v", rec)
		}
	})
	t.Run("then the operator's import", func(t *testing.T) {
		server, _, agent := routeTestSigner(t)
		useTestAuditLog(t, server)
		filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
		failCosignersSync(t, "ops", false)
		if result := approve(server, filed); result.Code != protocol.ResultCodeReferenceImportUncertain {
			t.Fatalf("approval = %+v", result)
		}
		fsutil.TestHook = nil
		if imported := importAsOperator(t, server, "ops", 0xab); !imported.Success {
			t.Fatalf("the operator's import once the fault is gone = %+v", imported)
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied {
			t.Fatalf("the change after the operator's import = %+v", rec)
		}
	})
}

// A reference change's review says what its name holds now, and which
// names hold its Witness Key ID; either makes it unapprovable, and a list
// reads it as stale. The Witness Key ID the name holds and the other names
// are shown only to a session that may view the references. References
// the node cannot read fail the review, the filing and the approval, which
// leaves the change pending.
func TestAReferenceReviewShowsWhatTheNameHolds(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	app := server.adminServices().adminApp()
	free := fileAs(t, server, agent, referenceProposal("free", 0x01), http.StatusCreated)
	taken := fileAs(t, server, agent, referenceProposal("taken", 0x02), http.StatusCreated)
	invalid := fileAs(t, server, agent, referenceProposal("bad", 0x03), http.StatusCreated)
	elsewhere := fileAs(t, server, agent, referenceProposal("dup", 0x04), http.StatusCreated)
	for name, b := range map[string]byte{"taken": 0xee, "other": 0x04} {
		if imported := importAsOperator(t, server, name, b); !imported.Success {
			t.Fatalf("import %s = %+v", name, imported)
		}
	}
	if err := os.WriteFile(server.productRuntime().KeyPaths().CosignerRefPath("bad"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		change            signerapi.Change
		state, keyID      string
		sameKey           []string
		approvable, stale bool
	}{
		{free, adminproto.ReferenceNameUnused, "", nil, true, false},
		{taken, adminproto.ReferenceNameReference, witnessEnvelope(0xee).WitnessKeyID, nil, false, true},
		{invalid, adminproto.ReferenceNameInvalid, "", nil, false, true},
		{elsewhere, adminproto.ReferenceNameUnused, "", []string{"other"}, false, true},
	} {
		review := app.ReviewChange(adminproto.ChangeReviewRequest{ID: tc.change.ID, ReferencesReadable: true})
		ref := review.Reference
		if !review.Success || ref == nil || ref.Name != tc.change.Reference.Name || ref.WitnessKeyID != tc.change.Reference.WitnessKeyID ||
			ref.KeyType != witness.Ed25519V1 || ref.NameState != tc.state || ref.NameKeyID != tc.keyID ||
			!slices.Equal(ref.SameKeyNames, tc.sameKey) || (len(review.Errors) == 0) != tc.approvable || review.Change.Stale != tc.stale {
			t.Errorf("%s: %+v %+v", tc.change.Reference.Name, review, ref)
		}
		unread := app.ReviewChange(adminproto.ChangeReviewRequest{ID: tc.change.ID})
		if r := unread.Reference; r == nil || r.NameState != tc.state || r.NameKeyID != "" || r.SameKeyNames != nil ||
			(len(unread.Errors) == 0) != tc.approvable || strings.Contains(fmt.Sprint(unread.Errors), `"other"`) {
			t.Errorf("%s, unread: %+v %+v", tc.change.Reference.Name, unread, r)
		}
	}

	dir := server.productRuntime().KeyPaths().CosignerRefsDir()
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if review := app.ReviewChange(adminproto.ChangeReviewRequest{ID: free.ID}); review.Success || review.Code != protocol.ResultCodePolicyUnavailable {
		t.Fatalf("the review of an unreadable library = %+v", review)
	}
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("new", 0x05))
	if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusServiceUnavailable || reply.Code != signerapi.ErrCodeUnavailable {
		t.Fatalf("a filing against an unreadable library = %d %+v", w.Code, reply)
	}
	useTestAuditLog(t, server)
	if result := approve(server, free); result.Success {
		t.Fatalf("the approval against an unreadable library = %+v", result)
	}
	if rec := changeRecord(t, server, free.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change after a refused approval is %s", rec.State)
	}
}

// An approval asks the session for cosigners.manage on the name of the
// record it applies, under the store lock, so a queue that cannot be read
// for a moment never lets a reference through unasked: here the queue's
// earlier write left a placeholder, the operator repaired the file, and
// the disk fails one more directory sync as the approval runs. A session
// refused, or a request that cannot ask, imports nothing and leaves the
// change pending; one allowed imports it.
func TestAReferenceApprovalAsksCosignersManageOfItsRecord(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	app := server.adminServices().adminApp()
	path := server.productRuntime().KeyPaths().ChangeQueuePath()

	var good []byte
	last, mode := "", "corrupt"
	fsutil.TestHook = func(op fsutil.HookOp, p string) error {
		if op == fsutil.OpRename {
			last = filepath.Base(p)
		}
		if op != fsutil.OpDirSync || last != storepaths.ChangeQueueName {
			return nil
		}
		switch mode {
		case "corrupt":
			mode = ""
			good, _ = os.ReadFile(path)
			_ = os.WriteFile(path, []byte("not a queue"), 0o600)
			return errors.New("injected directory sync failure")
		case "once":
			mode = ""
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("zz", 0xee)); w.Code < 400 || good == nil {
		t.Fatalf("the faulted filing = %d %s", w.Code, w.Body.String())
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	mode = "once"

	var asked []string
	deny := func(name string) bool {
		asked = append(asked, name)
		return false
	}
	for name, authorize := range map[string]func(string) bool{"refused": deny, "unasked": nil} {
		result := app.ApproveChange(t.Context(), adminproto.ApproveChangeRequest{
			ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator",
		}, authorize)
		if result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
			t.Fatalf("%s: approval = %+v", name, result)
		}
	}
	if !slices.Equal(asked, []string{"ops"}) {
		t.Fatalf("asked about %v, want the change's own name", asked)
	}
	if referenceHolds(t, server, "ops") != "" || changeRecord(t, server, filed.ID).State != changequeue.StatePending {
		t.Fatal("a refused approval imported the reference or moved the change")
	}
	if result := approve(server, filed); !result.Success {
		t.Fatalf("the allowed approval = %+v", result)
	}
	if referenceHolds(t, server, "ops") != witnessEnvelope(0xab).WitnessKeyID {
		t.Fatal("the allowed approval did not import the reference")
	}
}

// With the queue's last write not durable, a pending reference change
// whose name no other change names is not held by its own record: its
// approval is refused as any change's is, for the queue
// (change_queue_unavailable), and stays pending; once the queue is
// durable it is approved.
func TestAPendingReferenceApprovalIsNotHeldByItself(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	queueDir, failing := filepath.Dir(server.productRuntime().KeyPaths().ChangeQueuePath()), true
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if failing && op == fsutil.OpDirSync && path == queueDir {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("zz", 0xee)); w.Code < 400 {
		t.Fatalf("the late filing = %d", w.Code)
	}
	if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeChangeQueueUnavailable {
		t.Fatalf("approval = %+v", result)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change is %s", rec.State)
	}
	if referenceHolds(t, server, "ops") != "" {
		t.Fatal("the refused approval imported the reference")
	}
	failing = false
	if result := approve(server, filed); !result.Success {
		t.Fatalf("the approval once durable = %+v", result)
	}
}
