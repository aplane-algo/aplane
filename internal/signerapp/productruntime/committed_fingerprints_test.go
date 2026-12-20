// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// While a failed write leaves the agent registry unreadable, its placeholder
// view refuses every key, yet the agents it stands committed to are still
// counted: the file becomes the intended registry again without the store
// mutation lock, so a restore deciding under that lock which keys it gives
// to agents must count them already.
func TestCommittedFingerprintsCountWhatAFailedWriteIntended(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	agentA, agentB := testSSHKey(t), testSSHKey(t)
	for i, key := range []ssh.PublicKey{agentA, agentB} {
		if _, _, err := ir.QueueEnrollment(key, auth.RoleAgent, "agent", "10.0.0.1:1"); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			failSyncAndCorrupt(t, ir.RegistryPath(auth.RoleAgent))
		}
		_, enrolled, _, err := ir.ApproveEnrollment(ssh.FingerprintSHA256(key), auth.RoleAgent, "agent", "")
		if !enrolled {
			t.Fatalf("approval %d: enrolled = false, err %v", i, err)
		}
	}
	fpA, fpB := ssh.FingerprintSHA256(agentA), ssh.FingerprintSHA256(agentB)
	if _, held := ir.EnrolledKey(auth.RoleAgent, fpA); held {
		t.Fatal("the placeholder view holds agent A; the probe no longer reaches an unreadable registry")
	}
	committed := ir.CommittedFingerprints(auth.RoleAgent)
	if len(committed) != 2 || !committed[fpA] || !committed[fpB] {
		t.Fatalf("CommittedFingerprints(agent) = %v, want both agents", committed)
	}
	if clients := ir.CommittedFingerprints(auth.RoleClient); len(clients) != 0 {
		t.Fatalf("CommittedFingerprints(client) = %v, want none", clients)
	}
}
