// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

var delegationDigestRE = regexp.MustCompile(`--delegation-digest ([0-9a-f]{64})`)

// A key an agent generated, backed up, then taken over by the admin at the
// same address, goes back to the agent only with the operator's
// confirmation: restoring it over the admin's copy is refused without the
// preview's delegation digest, refused with it once agent_changes has
// changed, and done with it under the mode it was taken under. Restoring
// the admin's copy over it again needs no digest, and rolling that back,
// which gives the key back, is refused once with the digest to confirm it
// and done with that digest.
func TestRestoreGivingAKeyToAnAgentNeedsItsDigest(t *testing.T) {
	const exportPassphrase = "restore-delegation-export"
	node := startAgentNode(t)
	node.enroll()
	api := node.connect()
	if status, body := api.call(http.MethodPost, "/admin/generate", `{"key_type":"native.ed25519","label":"handoff"}`); status != http.StatusOK {
		t.Fatalf("agent generation = %d %s", status, body)
	}
	generated := api.keysLabelled("handoff")
	if len(generated) != 1 || generated[0].GeneratedBy != "agent:"+node.fingerprint {
		t.Fatalf("keys labelled handoff = %+v", generated)
	}
	address := generated[0].Address

	apadmin := harness.NewApAdminHarness(t, node.workDir)
	t.Cleanup(apadmin.Cleanup)
	t.Setenv("APSIGNER_PASSPHRASE", mustReadPassphrase(t, node.workDir))
	output, err := apadmin.RunWithInput(exportPassphrase+"\n"+exportPassphrase+"\n", "backup", "create", "address", address)
	if err != nil {
		t.Fatalf("backup create: %v\n%s", err, output)
	}
	backupName := mustParseManagedBackupName(t, output)

	// The admin takes the key over at the same address.
	phrase := mustExportPhrase(t, apadmin, address, "native.ed25519")
	defer phrase.Zero()
	if err := apadmin.DeleteKey(address); err != nil {
		t.Fatalf("delete the agent's key: %v", err)
	}
	if reimported, err := apadmin.ImportKeyWithType("native.ed25519", string(phrase)); err != nil || reimported != address {
		t.Fatalf("admin import = %s, %v; want %s", reimported, err, address)
	}
	if held := api.keysLabelled(""); !hasKeyBy(held, address, auth.SystemProductAdminPrincipalID) {
		t.Fatalf("the admin's copy of %s is not recorded as the admin's: %+v", address, held)
	}
	output, err = apadmin.RunWithInput(exportPassphrase+"\n"+exportPassphrase+"\n", "backup", "create", "address", address)
	if err != nil {
		t.Fatalf("backup create of the admin's copy: %v\n%s", err, output)
	}
	adminsBackup := mustParseManagedBackupName(t, output)

	output, err = apadmin.RunWithInput(exportPassphrase+"\n", "restore", "preview", backupName)
	if err != nil || !strings.Contains(output, "given to agent "+node.fingerprint) || !strings.Contains(output, "agent_changes review") {
		t.Fatalf("restore preview: %v\n%s", err, output)
	}
	match := delegationDigestRE.FindStringSubmatch(output)
	if match == nil {
		t.Fatalf("restore preview gives no delegation digest:\n%s", output)
	}
	digest := match[1]
	apply := func(args ...string) (string, error) {
		return apadmin.RunWithInput(exportPassphrase+"\n", append([]string{"restore", "apply", backupName, "--replace-existing"}, args...)...)
	}
	refusedFor := func(what, output string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(output, "would give "+address+" to agent "+node.fingerprint) {
			t.Fatalf("restore %s was not refused for the key it gives: %v\n%s", what, err, output)
		}
	}

	output, err = apply()
	refusedFor("without a digest", output, err)

	setAgentChanges(t, node.workDir, adminproto.AgentChangesDirect)
	output, err = apply("--delegation-digest", digest)
	refusedFor("with a digest from before agent_changes changed", output, err)
	setAgentChanges(t, node.workDir, adminproto.AgentChangesReview)

	output, err = apply("--delegation-digest", digest)
	if err != nil || !strings.Contains(output, "gave "+address+" to agent "+node.fingerprint) {
		t.Fatalf("restore with the preview's digest: %v\n%s", err, output)
	}
	if held := api.keysLabelled("handoff"); len(held) != 1 || held[0].Address != address || held[0].GeneratedBy != "agent:"+node.fingerprint {
		t.Fatalf("after the restore, keys labelled handoff = %+v, want %s back as the agent's", held, address)
	}

	output, err = apadmin.RunWithInput(exportPassphrase+"\n", "restore", "apply", adminsBackup, "--replace-existing")
	if err != nil || !hasKeyBy(api.keysLabelled(""), address, auth.SystemProductAdminPrincipalID) {
		t.Fatalf("restore of the admin's copy over the agent's: %v\n%s", err, output)
	}
	output, err = apadmin.RunWithInput("y\n", "restore", "rollback")
	if err == nil || !strings.Contains(output, "would give "+address+" to agent "+node.fingerprint) {
		t.Fatalf("rollback giving the key back was not refused for it: %v\n%s", err, output)
	}
	match = delegationDigestRE.FindStringSubmatch(output)
	if match == nil {
		t.Fatalf("the refused rollback gives no delegation digest:\n%s", output)
	}
	output, err = apadmin.RunWithInput("y\n", "restore", "rollback", "--delegation-digest", match[1])
	if err != nil || !strings.Contains(output, "gave "+address+" to agent "+node.fingerprint) {
		t.Fatalf("rollback with its digest: %v\n%s", err, output)
	}
	if held := api.keysLabelled("handoff"); len(held) != 1 || held[0].GeneratedBy != "agent:"+node.fingerprint {
		t.Fatalf("after the rollback, keys labelled handoff = %+v, want %s back as the agent's", held, address)
	}
}

func hasKeyBy(keys []signerapi.KeyInfo, address, generatedBy string) bool {
	for _, key := range keys {
		if key.Address == address && key.GeneratedBy == generatedBy {
			return true
		}
	}
	return false
}

func mustParseManagedBackupName(t *testing.T, output string) string {
	t.Helper()
	path := mustParseManagedBackupPath(t, output)
	return path[strings.LastIndex(path, "/")+1:]
}

// setAgentChanges sets agent_changes over a fresh admin session.
func setAgentChanges(t *testing.T, workDir, mode string) {
	t.Helper()
	ipc := mustConnectIPCClient(t, workDir)
	defer ipc.Close()
	raw, err := ipc.SendAndReceive(protocol.UpdateAdminSettingMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeUpdateAdminSetting, ID: fmt.Sprintf("agent-changes-%d", time.Now().UnixNano())},
		Key:         adminproto.AdminSettingAgentChanges,
		Value:       mode,
	}, 10*time.Second)
	var reply protocol.UpdateAdminSettingResultMessage
	if err != nil || json.Unmarshal(raw, &reply) != nil || !reply.Success {
		t.Fatalf("set agent_changes %s: %v %s", mode, err, raw)
	}
}
