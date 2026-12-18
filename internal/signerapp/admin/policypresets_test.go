// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/policypresetstore"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// presetDocument is a valid signer default with description, as a client
// sends it.
func presetDocument(description string) string {
	return policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, fmt.Sprintf(`{"description": %q}`, description))
}

func compactJSON(t *testing.T, doc string) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Saving a preset mints a generation holding it; the list and get read it
// back, and a later commit of anything else carries it forward.
func TestSavePolicyPresetMintsAndReadsBack(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	if got := svc.ListPolicyPresets(); !got.Success || len(got.Presets) != 0 {
		t.Fatalf("ListPolicyPresets() before any = %+v", got)
	}
	before := currentGeneration(t, svc, ir)
	doc := presetDocument("Ops: payments only")
	saved := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: doc})
	if !saved.Success || saved.GenerationID == "" || saved.Info.Name != "ops" || saved.Info.Summary != "Ops: payments only" || !saved.Info.Valid {
		t.Fatalf("SavePolicyPreset() = %+v", saved)
	}
	if after := currentGeneration(t, svc, ir); after == before || after != saved.GenerationID {
		t.Fatalf("generation %s -> %s, result %s", before, after, saved.GenerationID)
	}
	list := svc.ListPolicyPresets()
	if !list.Success || len(list.Presets) != 1 || list.Presets[0] != saved.Info {
		t.Fatalf("ListPolicyPresets() = %+v, want %+v", list, saved.Info)
	}
	got := svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "ops"})
	if !got.Success || got.Document != compactJSON(t, doc) || got.Info != saved.Info {
		t.Fatalf("GetPolicyPreset() = %+v", got)
	}
	if got := svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "missing"}); got.Code != protocol.ResultCodeNotFound {
		t.Fatalf("GetPolicyPreset(missing) = %+v", got)
	}

	// A policy apply mints from the generation, which keeps the preset.
	applyDefault(t, svc, `{"max_fee_microalgos": "5000"}`)
	if list := svc.ListPolicyPresets(); len(list.Presets) != 1 || list.Presets[0].Name != "ops" {
		t.Fatalf("after a policy apply: %+v", list)
	}
}

// Create refuses a name in use; a replacement must name the document it
// replaces, so a change made meanwhile is never lost.
func TestSavePolicyPresetCreatesOrReplacesWhatItRead(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	first := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("first")})
	if !first.Success {
		t.Fatal(first)
	}
	gen := currentGeneration(t, svc, ir)
	for name, tc := range map[string]struct {
		req  adminproto.SavePolicyPresetRequest
		code string
	}{
		"create over an existing preset":  {adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("second")}, protocol.ResultCodePolicyPresetExists},
		"replace naming another document": {adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("second"), ExpectedSHA256: strings.Repeat("0", 64)}, protocol.ResultCodePolicyPresetChanged},
		"replace a preset that is not":    {adminproto.SavePolicyPresetRequest{Name: "other", Document: presetDocument("second"), ExpectedSHA256: first.Info.SHA256}, protocol.ResultCodeNotFound},
	} {
		if got := svc.SavePolicyPreset(tc.req); got.Success || got.Code != tc.code || got.GenerationID != "" {
			t.Errorf("%s: %+v, want %s", name, got, tc.code)
		}
	}
	if after := currentGeneration(t, svc, ir); after != gen {
		t.Fatalf("a refused save committed %s -> %s", gen, after)
	}
	replaced := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("second"), ExpectedSHA256: first.Info.SHA256})
	if !replaced.Success || replaced.Info.Summary != "second" || replaced.Info.SHA256 == first.Info.SHA256 {
		t.Fatalf("replace = %+v", replaced)
	}
	if list := svc.ListPolicyPresets(); len(list.Presets) != 1 || list.Presets[0].Summary != "second" {
		t.Fatalf("after the replace: %+v", list)
	}
}

// A preset must have a name of the format's, not a built-in's, and a
// document that decodes as this node's default. What only admission refuses
// is a warning.
func TestSavePolicyPresetChecksTheNameAndTheDocument(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	gen := currentGeneration(t, svc, ir)
	for name, tc := range map[string]struct {
		req  adminproto.SavePolicyPresetRequest
		code string
	}{
		"a bad name":               {adminproto.SavePolicyPresetRequest{Name: "Ops", Document: presetDocument("x")}, protocol.ResultCodePolicyPresetNameInvalid},
		"a built-in signer name":   {adminproto.SavePolicyPresetRequest{Name: "listed-destinations", Document: presetDocument("x")}, protocol.ResultCodePolicyPresetNameInvalid},
		"a built-in cosigner name": {adminproto.SavePolicyPresetRequest{Name: "capped-any", Document: presetDocument("x")}, protocol.ResultCodePolicyPresetNameInvalid},
		"another role's document":  {adminproto.SavePolicyPresetRequest{Name: "ops", Document: policytest.MustDocument(noderole.RoleCosigner, policy.DefaultKey, `{}`)}, protocol.ResultCodePolicyPresetInvalid},
		"a key's document": {adminproto.SavePolicyPresetRequest{Name: "ops",
			Document: policytest.MustDocument(noderole.RoleSigner, "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", `{}`)}, protocol.ResultCodePolicyPresetInvalid},
		"not JSON": {adminproto.SavePolicyPresetRequest{Name: "ops", Document: "{"}, protocol.ResultCodePolicyPresetInvalid},
	} {
		got := svc.SavePolicyPreset(tc.req)
		if got.Success || got.Code != tc.code {
			t.Errorf("%s: %+v, want %s", name, got, tc.code)
		}
		if tc.code == protocol.ResultCodePolicyPresetInvalid && len(got.Errors) == 0 {
			t.Errorf("%s: no problem says why", name)
		}
	}
	if after := currentGeneration(t, svc, ir); after != gen {
		t.Fatalf("a refused save committed %s -> %s", gen, after)
	}

	// A network the node does not know would fail admission: the preset is
	// saved, and says so.
	unknown := policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"limits": {"nowhere": {"algo": {"reject_above": "5"}}}}`)
	got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "elsewhere", Document: unknown})
	if !got.Success || len(got.Warnings) == 0 || !strings.Contains(got.Warnings[0].Message, "nowhere") {
		t.Fatalf("save naming an unknown network = %+v, want it saved with a warning", got)
	}
	// A refusal once the document was checked still says what it found.
	again := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "elsewhere", Document: unknown})
	if again.Code != protocol.ResultCodePolicyPresetExists || len(again.Warnings) == 0 {
		t.Fatalf("save over an existing preset = %+v, want %s with the document's warnings", again, protocol.ResultCodePolicyPresetExists)
	}
}

// A saved document's warnings come from the ASA set the signer loaded: an
// asset the operator confirmed draws none, one they did not draws one.
func TestPolicyPresetWarningsSeeTheLoadedASASet(t *testing.T) {
	svc, _, _ := setupASAAdmin(t)
	if added := confirmASA9(t, svc); !added.Success {
		t.Fatalf("AddASA() = %+v", added)
	}
	for asset, warned := range map[string]bool{"9": false, "10": true} {
		document := policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"limits": {"private-dev": {"asa:`+asset+`": {"reject_above": "7"}}}}`)
		got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "asset-" + asset, Document: document})
		if !got.Success {
			t.Fatalf("save limiting asset %s = %+v", asset, got)
		}
		gotWarned := slices.ContainsFunc(got.Warnings, func(p adminproto.PolicyProblem) bool { return strings.Contains(p.Message, "ASA set") })
		if gotWarned != warned {
			t.Errorf("save limiting asset %s: warnings %+v, want an ASA set warning %v", asset, got.Warnings, warned)
		}
	}
}

func TestDeletePolicyPreset(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	saved := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")})
	if !saved.Success {
		t.Fatal(saved)
	}
	gen := currentGeneration(t, svc, ir)
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "ops", ExpectedSHA256: strings.Repeat("0", 64)}); got.Code != protocol.ResultCodePolicyPresetChanged {
		t.Fatalf("delete naming another document = %+v", got)
	}
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "other"}); got.Code != protocol.ResultCodeNotFound {
		t.Fatalf("delete a preset that is not = %+v", got)
	}
	if after := currentGeneration(t, svc, ir); after != gen {
		t.Fatalf("a refused delete committed %s -> %s", gen, after)
	}
	deleted := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "ops", ExpectedSHA256: saved.Info.SHA256})
	if !deleted.Success || deleted.GenerationID == "" || currentGeneration(t, svc, ir) != deleted.GenerationID {
		t.Fatalf("DeletePolicyPreset() = %+v", deleted)
	}
	if list := svc.ListPolicyPresets(); !list.Success || len(list.Presets) != 0 {
		t.Fatalf("after the delete: %+v", list)
	}
	// The name is free again.
	if again := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("y")}); !again.Success {
		t.Fatalf("save after the delete = %+v", again)
	}
}

func TestPolicyPresetsLimit(t *testing.T) {
	svc, _, _ := setupASAAdmin(t)
	for i := range policypresets.MaxPresets {
		if got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: fmt.Sprintf("p%02d", i), Document: presetDocument("x")}); !got.Success {
			t.Fatalf("preset %d: %+v", i, got)
		}
	}
	if got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "one-more", Document: presetDocument("x")}); got.Code != protocol.ResultCodePolicyPresetLimit {
		t.Fatalf("preset %d = %+v, want the limit", policypresets.MaxPresets+1, got)
	}
	// Replacing one at the limit is not adding one.
	list := svc.ListPolicyPresets()
	if got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "p00", Document: presetDocument("y"), ExpectedSHA256: list.Presets[0].SHA256}); !got.Success {
		t.Fatalf("replace at the limit = %+v", got)
	}
}

// A stored preset that no longer decodes, as after a release changed the
// format, is listed as invalid, never refused, and can be read and deleted.
func TestAPresetThatNoLongerDecodesIsListedInvalid(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	stale, err := policypresets.New([]policypresets.Preset{{Name: "old", Document: []byte(`{"format": "aplane.policy.v0"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := genstore.ResolveStoreRootWithKeyring(svc.Deps.KeyPaths(), kr)
		if err != nil {
			return err
		}
		_, err = svc.mintGeneration(active, PolicyPresetOperation, "policy-preset-", "", kr, func(staged storepaths.GenPaths, now time.Time) error {
			return policypresetstore.Write(staged, stale, kr, now)
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	list := svc.ListPolicyPresets()
	if !list.Success || len(list.Presets) != 1 || list.Presets[0].Valid || list.Presets[0].Problem == "" || list.Presets[0].Summary != "" {
		t.Fatalf("ListPolicyPresets() = %+v, want the preset listed invalid with its problem", list)
	}
	if got := svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "old"}); !got.Success || got.Info.Valid {
		t.Fatalf("GetPolicyPreset() = %+v", got)
	}
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "old"}); !got.Success {
		t.Fatalf("DeletePolicyPreset() = %+v", got)
	}
}

// Presets are read and changed only on an unlocked signer, outside
// recovery, checked under the store mutation lock as every store commit
// is.
func TestPolicyPresetsNeedAnUnlockedSigner(t *testing.T) {
	// A document the node would warn about: a refused save checks nothing,
	// so it carries no warnings.
	warned := policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"limits": {"nowhere": {"algo": {"reject_above": "5"}}}}`)
	locked, lockedIR, _, _ := setupUnpublishedASAAdmin(t)
	failBuild(lockedIR, errors.New("build failed"))
	for _, document := range []string{warned, "{"} {
		if got := locked.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: document}); got.Code != protocol.ErrCodeSignerLocked || len(got.Warnings)+len(got.Errors) != 0 {
			t.Errorf("save of %q on a locked signer = %+v, want %s with no problems", document, got, protocol.ErrCodeSignerLocked)
		}
	}
	for name, code := range map[string]string{
		"list":   locked.ListPolicyPresets().Code,
		"get":    locked.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "ops"}).Code,
		"save":   locked.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")}).Code,
		"delete": locked.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "ops"}).Code,
	} {
		if code != protocol.ErrCodeSignerLocked {
			t.Errorf("%s on a locked signer: %q, want %s", name, code, protocol.ErrCodeSignerLocked)
		}
	}

	svc, ir, _ := setupASAAdmin(t)
	ir.EnterRecovery(nil)
	for _, document := range []string{warned, "{"} {
		if got := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: document}); got.Code != protocol.ResultCodeRecoveryBlocked || len(got.Warnings)+len(got.Errors) != 0 {
			t.Errorf("save of %q in recovery = %+v, want %s with no problems", document, got, protocol.ResultCodeRecoveryBlocked)
		}
	}
	for name, code := range map[string]string{
		"list":   svc.ListPolicyPresets().Code,
		"get":    svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "ops"}).Code,
		"save":   svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")}).Code,
		"delete": svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "ops"}).Code,
	} {
		if code != protocol.ResultCodeRecoveryBlocked {
			t.Errorf("%s in recovery: %q, want %s", name, code, protocol.ResultCodeRecoveryBlocked)
		}
	}
}

// heldPresetSHA256 is the digest of document as a preset holds it.
func heldPresetSHA256(t *testing.T, document string) string {
	t.Helper()
	set, err := policypresets.Empty().With(policypresets.Preset{Name: "held", Document: []byte(document)})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := set.Lookup("held")
	return documentSHA256(p.Document)
}

// A preset change is a store-root commit like any other: an uncertain one,
// or one whose reload fails, enters recovery before the store mutation lock
// is released, and the presets are then refused.
func TestPolicyPresetChangeEntersRecoveryBeforeReleasingTheLock(t *testing.T) {
	t.Run("uncertain commit", func(t *testing.T) {
		svc, ir, _ := setupASAAdmin(t)
		deps := &recordingMutationDeps{Deps: svc.Deps, ir: ir}
		svc.Deps = deps
		defer failIdentityDirSync(svc)()

		result := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")})
		if result.Success || !result.CommitUncertain || result.Code != protocol.ResultCodePolicyPresetCommitUncertain {
			t.Fatalf("SavePolicyPreset(uncertain) = %+v", result)
		}
		if result.Info.Name != "ops" || result.Info.SHA256 != heldPresetSHA256(t, presetDocument("x")) {
			t.Fatalf("uncertain save named %+v, want the document it may have stored", result.Info)
		}
		if !deps.recoveryAtRelease || !ir.IsRecovery() {
			t.Fatalf("recovery at release %v, now %v; want recovery before the lock was released", deps.recoveryAtRelease, ir.IsRecovery())
		}
		if again := svc.ListPolicyPresets(); again.Code != protocol.ResultCodeRecoveryBlocked {
			t.Fatalf("ListPolicyPresets() in recovery = %+v", again)
		}
	})

	t.Run("failed post-commit reload", func(t *testing.T) {
		svc, ir, _ := setupASAAdmin(t)
		failBuild(ir, errors.New("build failed"))
		deps := &recordingMutationDeps{Deps: svc.Deps, ir: ir}
		svc.Deps = deps

		result := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")})
		if result.Success || !result.CommitUncertain || result.Code != protocol.ResultCodePolicyPresetReloadFailed {
			t.Fatalf("SavePolicyPreset(reload failed) = %+v", result)
		}
		if result.GenerationID == "" || result.GenerationID != currentGeneration(t, svc, ir) {
			t.Fatalf("reload failure lost its commit generation: %+v", result)
		}
		if result.Info.SHA256 != heldPresetSHA256(t, presetDocument("x")) {
			t.Fatalf("reload failure named %+v, want the document it stored", result.Info)
		}
		if !deps.recoveryAtRelease || !ir.IsRecovery() {
			t.Fatalf("recovery at release %v, now %v; want recovery before the lock was released", deps.recoveryAtRelease, ir.IsRecovery())
		}
	})
}

// Presets that no longer authenticate fail every preset request that reads
// them, and no other: a policy apply still commits, carrying them forward.
// Clearing them replaces them with none without reading them.
func TestClearingPresetsRepairsAFileThatNoLongerAuthenticates(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	if saved := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")}); !saved.Success {
		t.Fatal(saved)
	}
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := genstore.ResolveStoreRootWithKeyring(svc.Deps.KeyPaths(), kr)
		if err != nil {
			return err
		}
		return os.WriteFile(active.PolicyPresetsPath(), []byte("damaged"), 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if got := svc.ListPolicyPresets(); got.Success || !strings.Contains(got.Error, "apadmin policy preset clear") {
		t.Fatalf("ListPolicyPresets() over a damaged file = %+v, want the repair named", got)
	}
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: "ops"}); got.Success {
		t.Fatalf("delete one over a damaged file = %+v", got)
	}
	view := svc.GetPolicy()
	applied := svc.ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: signerPolicyDoc("5000")}},
		ExpectedPolicySetSHA256: view.PolicySetSHA256,
		ExpectedSnapshotSHA256:  svc.GetPolicyContext().SnapshotSHA256,
	})
	if !applied.Success {
		t.Fatalf("a policy apply refused damaged presets it never reads: %+v", applied)
	}
	if got := svc.ListPolicyPresets(); got.Success {
		t.Fatalf("the apply repaired the presets it carried forward: %+v", got)
	}
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{All: true, Name: "ops"}); got.Code != protocol.ResultCodePolicyPresetNameInvalid {
		t.Fatalf("clear naming a preset = %+v", got)
	}
	cleared := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{All: true})
	if !cleared.Success || cleared.GenerationID == "" {
		t.Fatalf("clear = %+v", cleared)
	}
	if got := svc.ListPolicyPresets(); !got.Success || len(got.Presets) != 0 {
		t.Fatalf("after the clear: %+v", got)
	}
	applyDefault(t, svc, `{"max_fee_microalgos": "5000"}`)
	// Clearing none again mints nothing.
	if again := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{All: true}); !again.Success || again.GenerationID != "" {
		t.Fatalf("clearing none = %+v", again)
	}
}

// A read is a store inspection: during a store change it answers store_busy
// at once instead of waiting.
func TestPolicyPresetReadsDoNotWaitBehindAStoreChange(t *testing.T) {
	svc, _, _ := setupASAAdmin(t)
	deps := svc.Deps.(*fakeDeps)
	deps.mu.Lock()
	list := svc.ListPolicyPresets()
	got := svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: "ops"})
	deps.mu.Unlock()
	if list.Code != protocol.ResultCodeStoreBusy || got.Code != protocol.ResultCodeStoreBusy {
		t.Fatalf("reads during a store change: list %+v, get %+v; want store_busy", list, got)
	}
}

// Saving the document a preset already holds changes nothing: no generation
// is minted. A name is checked before anything is read.
func TestPolicyPresetNoOpsAndNames(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	doc := presetDocument("x")
	first := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: doc})
	if !first.Success {
		t.Fatal(first)
	}
	gen := currentGeneration(t, svc, ir)
	same := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: doc, ExpectedSHA256: first.Info.SHA256})
	if !same.Success || same.GenerationID != "" || same.Info.SHA256 != first.Info.SHA256 || currentGeneration(t, svc, ir) != gen {
		t.Fatalf("saving the same document = %+v, generation %s -> %s", same, gen, currentGeneration(t, svc, ir))
	}
	long := strings.Repeat("\x7f", 1<<20)
	for name, code := range map[string]string{
		"get":    svc.GetPolicyPreset(adminproto.GetPolicyPresetRequest{Name: long}).Code,
		"delete": svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: long}).Code,
	} {
		if code != protocol.ResultCodePolicyPresetNameInvalid {
			t.Errorf("%s of a 1 MiB name: %q", name, code)
		}
	}
	if got := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{Name: long}); len(got.Error) > 512 {
		t.Errorf("the refusal of a 1 MiB name is %d bytes", len(got.Error))
	}
}

// Clearing repairs presets however they fail to authenticate: a missing
// sidecar or file, a garbled sidecar, or a file over the size limit.
func TestClearingPresetsRepairsEveryKindOfDamage(t *testing.T) {
	for name, damage := range map[string]func(storepaths.GenPaths) error{
		"no sidecar": func(g storepaths.GenPaths) error { return os.Remove(g.PolicyPresetsIntegritySidecar()) },
		"no file":    func(g storepaths.GenPaths) error { return os.Remove(g.PolicyPresetsPath()) },
		"garbled sidecar": func(g storepaths.GenPaths) error {
			return os.WriteFile(g.PolicyPresetsIntegritySidecar(), []byte("{"), 0o600)
		},
		"oversized file": func(g storepaths.GenPaths) error {
			return os.WriteFile(g.PolicyPresetsPath(), bytes.Repeat([]byte(" "), policypresets.MaxFileBytes+1), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, ir, _ := setupASAAdmin(t)
			if saved := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "ops", Document: presetDocument("x")}); !saved.Success {
				t.Fatal(saved)
			}
			if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
				active, err := genstore.ResolveStoreRootWithKeyring(svc.Deps.KeyPaths(), kr)
				if err != nil {
					return err
				}
				return damage(active)
			}); err != nil {
				t.Fatal(err)
			}
			if got := svc.ListPolicyPresets(); got.Success {
				t.Fatalf("ListPolicyPresets() over the damage = %+v", got)
			}
			if cleared := svc.DeletePolicyPreset(adminproto.DeletePolicyPresetRequest{All: true}); !cleared.Success || cleared.GenerationID == "" {
				t.Fatalf("clear = %+v", cleared)
			}
			if got := svc.ListPolicyPresets(); !got.Success || len(got.Presets) != 0 {
				t.Fatalf("after the clear: %+v", got)
			}
		})
	}
}

// The presets file's limit, indentation counted, is checked before any
// generation is staged: the save past it is refused and commits nothing.
func TestPolicyPresetsFileLimit(t *testing.T) {
	svc, ir, _ := setupASAAdmin(t)
	large := func(seed byte) string {
		var addrs []string
		for i := range 3900 {
			addrs = append(addrs, fmt.Sprintf("%q", types.Address{seed, byte(i), byte(i >> 8)}.String()))
		}
		return policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"address_sets": {"big": [`+strings.Join(addrs, ", ")+`]}}`)
	}
	saved := 0
	var last adminproto.SavePolicyPresetResult
	for i := range 6 {
		last = svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: fmt.Sprintf("big%d", i), Document: large(byte(i))})
		if !last.Success {
			break
		}
		saved++
	}
	if saved == 0 || saved >= 6 || last.Code != protocol.ResultCodePolicyPresetLimit || last.GenerationID != "" {
		t.Fatalf("%d large presets saved, then %+v; want the file limit", saved, last)
	}
	gen := currentGeneration(t, svc, ir)
	if again := svc.SavePolicyPreset(adminproto.SavePolicyPresetRequest{Name: "big-more", Document: large(9)}); again.Code != protocol.ResultCodePolicyPresetLimit || currentGeneration(t, svc, ir) != gen {
		t.Fatalf("a save past the file limit: %+v, generation %s -> %s", again, gen, currentGeneration(t, svc, ir))
	}
}
