// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// The documented forms put --label after the positional argument; the
// parser accepts it on either side, in both spellings, and refuses it on the
// verbs that take none.
func TestClientsArgsAcceptLabelInEitherPosition(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct {
		name  string
		args  []string
		label string
	}{
		{"no label", []string{fp}, ""},
		{"trailing", []string{fp, "--label", "laptop"}, "laptop"},
		{"leading", []string{"--label", "laptop", fp}, "laptop"},
		{"trailing equals", []string{fp, "--label=ops laptop"}, "ops laptop"},
		{"single dash", []string{fp, "-label", "laptop"}, "laptop"},
		{"double dash terminator", []string{"--label", "laptop", "--", fp}, "laptop"},
	} {
		gotFP, flags, err := parseClientsFingerprintArgs("approve", tc.args, "role", "label")
		if err != nil || gotFP != fp || flags["label"] != tc.label {
			t.Errorf("%s: approve %q = %q, %q, %v; want %q, %q", tc.name, tc.args, gotFP, flags["label"], err, fp, tc.label)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing fingerprint", []string{"--label", "laptop"}},
		{"two positionals", []string{fp, "extra", "--label", "laptop"}},
		{"label without value", []string{fp, "--label"}},
		{"repeated label", []string{"--label", "a", fp, "--label", "b"}},
		{"unknown flag", []string{fp, "--origin", "x"}},
		{"not a fingerprint", []string{"laptop", "--label", "laptop"}},
	} {
		if _, _, err := parseClientsFingerprintArgs("approve", tc.args, "role", "label"); err == nil || !strings.HasPrefix(err.Error(), "usage: apadmin clients approve") {
			t.Errorf("%s: approve %q error = %v, want usage", tc.name, tc.args, err)
		}
	}
	for _, args := range [][]string{{fp, "--label", "laptop"}, {"--label", "laptop", fp}} {
		if _, _, err := parseClientsFingerprintArgs("reject", args); err == nil {
			t.Errorf("reject %q accepted a label", args)
		}
	}
	if got, _, err := parseClientsFingerprintArgs("revoke", []string{fp}); err != nil || got != fp {
		t.Errorf("revoke = %q, %v", got, err)
	}
}

// clients approve sends the role it names, client unless --role says
// otherwise, and refuses a role the signer has none of.
func TestClientsApproveSendsTheRole(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct {
		args []string
		role string
	}{
		{[]string{"approve", fp}, "client"},
		{[]string{"approve", fp, "--role", "agent"}, "agent"},
		{[]string{"approve", "--role=client", fp, "--label", "ops"}, "client"},
	} {
		var sent protocol.ApproveEnrollmentMessage
		requester := &fakeRequester{handle: func(message, result any) error {
			if approve, ok := message.(protocol.ApproveEnrollmentMessage); ok {
				sent = approve
			}
			if result, ok := result.(*protocol.ApproveEnrollmentResultMessage); ok {
				*result = protocol.ApproveEnrollmentResultMessage{Success: true, Fingerprint: fp}
			}
			return nil
		}}
		var stderr bytes.Buffer
		if err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}}).Run("clients", tc.args); err != nil {
			t.Fatalf("clients %q: %v", tc.args, err)
		}
		if sent.Role != tc.role || sent.Fingerprint != fp {
			t.Errorf("clients %q sent %+v, want role %q", tc.args, sent, tc.role)
		}
		if want := tc.role + " key " + fp + " enrolled\n"; stderr.String() != want {
			t.Errorf("clients %q: %q, want %q", tc.args, stderr.String(), want)
		}
	}
	for _, args := range [][]string{{"approve", fp, "--role", "admin"}, {"approve", fp, "--role", ""}, {"reject", fp, "--role", "agent"}} {
		if _, err := parseClients(args); err == nil {
			t.Errorf("clients %q accepted", args)
		}
	}
}

// clients list names each request's and each key's role, and how many keys
// a requesting client generated, or that the count is unknown while locked;
// an agent's request says only what its approval gives, which is the keys
// it generated, or that it is unknown while locked.
func TestClientsListShowsRolesAndGeneratedKeys(t *testing.T) {
	three := 3
	requester := &fakeRequester{handle: func(message, result any) error {
		switch result := result.(type) {
		case *protocol.PendingEnrollmentsListMessage:
			result.Requests = []protocol.PendingEnrollmentInfo{
				{Fingerprint: "SHA256:agentreq", Role: "agent", KeyType: "ssh-ed25519"},
				{Fingerprint: "SHA256:clientreq", Role: "client", KeyType: "ssh-ed25519", GeneratedKeys: &three},
				{Fingerprint: "SHA256:lockedclient", Role: "client", KeyType: "ssh-ed25519"},
			}
		case *protocol.EnrolledKeysListMessage:
			result.Keys = []protocol.EnrolledKeyInfo{{Fingerprint: "SHA256:agentkey", Role: "agent", KeyType: "ssh-ed25519"}}
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	for _, want := range []string{
		"  pending   agent   SHA256:agentreq",
		"            what approving gives the agent is unknown while the signer is locked",
		"  pending   client  SHA256:clientreq",
		"            generated 3 aplane key(s) here",
		"  pending   client  SHA256:lockedclient",
		"            generated keys unknown while the signer is locked",
		"  enrolled  agent   SHA256:agentkey",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("clients list lacks %q:\n%s", want, stdout.String())
		}
	}
	if strings.Count(stdout.String(), "generated") != 2 {
		t.Errorf("an agent's request was given a generated count:\n%s", stdout.String())
	}
}

func TestClientsImportArgsAcceptLabelInEitherPosition(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		path  string
		label string
	}{
		{[]string{"id_ed25519.pub"}, "id_ed25519.pub", ""},
		{[]string{"id_ed25519.pub", "--label", "laptop"}, "id_ed25519.pub", "laptop"},
		{[]string{"--label", "laptop", "id_ed25519.pub"}, "id_ed25519.pub", "laptop"},
		{[]string{"-", "--label=laptop"}, "-", "laptop"},
		{[]string{"--label", "laptop", "--", "-"}, "-", "laptop"},
	} {
		path, label, err := parseClientsImportArgs(tc.args)
		if err != nil || path != tc.path || label != tc.label {
			t.Errorf("import %q = %q, %q, %v; want %q, %q", tc.args, path, label, err, tc.path, tc.label)
		}
	}
	for _, args := range [][]string{{}, {"a.pub", "b.pub"}, {"a.pub", "--label"}, {"a.pub", "--force"}} {
		if _, _, err := parseClientsImportArgs(args); err == nil || !strings.HasPrefix(err.Error(), "usage: apadmin clients import") {
			t.Errorf("import %q error = %v, want usage", args, err)
		}
	}
}

// clients list prints a client's label on a line of its own under its key's
// row, quoted in ASCII and cut to 80 columns: a key's row is wider than that
// and wraps, so a label on it could start a line reading like another key.
func TestClientsListPutsTheLabelOnItsOwnQuotedLine(t *testing.T) {
	const fingerprint = "SHA256:RealRealRealRealRealRealRealRealRealReal123"
	labels := []string{
		"x                  pending   SHA256:FakeFakeFakeFakeFakeFakeFake",
		"\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC",
		`quote " and backslash \ ` + strings.Repeat(`\`, 40),
	}
	requester := &fakeRequester{handle: func(message, result any) error {
		switch result := result.(type) {
		case *protocol.PendingEnrollmentsListMessage:
			for _, label := range labels {
				result.Requests = append(result.Requests, protocol.PendingEnrollmentInfo{Fingerprint: fingerprint, Label: label,
					KeyType: "ssh-ed25519", RemoteAddr: "203.0.113.9:51234", RequestedAt: 1790000000})
			}
		case *protocol.EnrolledKeysListMessage:
			for _, label := range labels {
				result.Keys = append(result.Keys, protocol.EnrolledKeyInfo{Fingerprint: fingerprint, Label: label, KeyType: "ssh-ed25519"})
			}
		}
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	labelLines := 0
	for _, line := range strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n") {
		if strings.HasPrefix(line, `            label "`) {
			labelLines++
			if len(line) > 80 || !strings.HasSuffix(line, `"`) || strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				t.Errorf("label line not one quoted ASCII line of 80 columns: %q", line)
			}
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " "), "--shown-label='") && len(line) <= 80 {
			continue // an approval's argument, which holds the label whole
		}
		if strings.Contains(line, "Fake") || strings.Contains(line, "\u7530") {
			t.Errorf("a label is on a key's row: %q", line)
		}
	}
	if labelLines != 2*len(labels) {
		t.Errorf("%d label lines, want %d:\n%s", labelLines, 2*len(labels), stdout.String())
	}
	if !strings.Contains(stdout.String(), `label "\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC"`) {
		t.Errorf("a stored non-ASCII label is not shown as escapes:\n%s", stdout.String())
	}
}

// The lines reporting an approval or an import name the label quoted in
// ASCII and cut to 32 columns: they run on past 80 columns, and a whole
// label could start a line of its own reading like another key.
func TestClientsResultLinesQuoteAndCutTheLabel(t *testing.T) {
	const fingerprint = "SHA256:RealRealRealRealRealRealRealRealRealReal123"
	for _, label := range []string{
		"x client key SHA256:ExpectedLaptopKeyAbCdEfGhIjKlMnOpQrStUvWx",
		"laptop\u202e\u0085\u7530",
	} {
		requester := &fakeRequester{handle: func(message, result any) error {
			switch result := result.(type) {
			case *protocol.ApproveEnrollmentResultMessage:
				*result = protocol.ApproveEnrollmentResultMessage{Success: true, Fingerprint: fingerprint, Label: label}
			case *protocol.ImportClientKeyResultMessage:
				*result = protocol.ImportClientKeyResultMessage{Success: true, Fingerprint: fingerprint, Label: label, Added: true}
			}
			return nil
		}}
		keyFile := filepath.Join(t.TempDir(), "id.pub")
		if err := os.WriteFile(keyFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"approve", fingerprint}, {"import", keyFile}} {
			var stdout, stderr bytes.Buffer
			if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("clients", args); err != nil {
				t.Fatalf("clients %s: %v", args[0], err)
			}
			want := "client key " + fingerprint + " enrolled (label " + termsafe.ResultLabel(label) + ")\n"
			if stderr.String() != want || strings.ContainsAny(stderr.String(), "\u202e\u0085\u7530") {
				t.Errorf("clients %s with label %+q: %q, want %q", args[0], label, stderr.String(), want)
			}
		}
	}
}

// An import whose key comment is not a label the signer admits reports that
// the key was enrolled without a label, rather than an error the operator
// did not cause.
func TestClientsImportSaysTheCommentWasNotTheLabel(t *testing.T) {
	requester := &fakeRequester{handle: func(message, result any) error {
		if result, ok := result.(*protocol.ImportClientKeyResultMessage); ok {
			*result = protocol.ImportClientKeyResultMessage{Success: true, Fingerprint: "SHA256:one", Added: true, CommentRefused: true}
		}
		return nil
	}}
	keyFile := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(keyFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl \u7530\u4e2d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}}).Run("clients", []string{"import", keyFile}); err != nil {
		t.Fatalf("clients import: %v", err)
	}
	if want := "client key SHA256:one enrolled without a label: its comment is not printable ASCII text of at most 64 bytes\n"; stderr.String() != want {
		t.Errorf("output %q, want %q", stderr.String(), want)
	}
}

// hostileLabel is an agent-chosen label that would, printed raw, end its
// line and start one that reads as another key's row.
const hostileLabel = "x\n              FAKEADDRESS  native.ed25519\x1b[2J\u202e"

func givenKeys() protocol.EnrollmentDelegation {
	return protocol.EnrollmentDelegation{
		Delegated: []protocol.EnrollmentKey{
			{Selector: "ADDR1", KeyType: "native.ed25519", Label: hostileLabel},
			{Selector: "ADDR2", KeyType: "native.falcon1024"},
		},
		DelegatedOmitted: 2, AgentChanges: "direct", DelegationDigest: "ab12cd",
	}
}

// requireNoRawText checks that every line is printable ASCII and that no
// line but a label's reads as the planted row.
func requireNoRawText(t *testing.T, what, output string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("%s: line not printable ASCII: %q", what, line)
		}
		if strings.Contains(line, "FAKEADDRESS") && !strings.HasPrefix(line, `                label "`) {
			t.Errorf("%s: an agent's label reads as a row: %q", what, line)
		}
	}
}

// clients list prints what approving an agent's request gives it: each key
// with its key type, its label quoted on a line of its own, the count of
// the rest, the agent_changes mode and what it does with the agent's
// changes, and the digest to approve with. An agent given no key is printed
// the mode and a digest too; a client's request, neither.
func TestClientsListShowsWhatAnAgentsApprovalGives(t *testing.T) {
	none := 0
	requester := &fakeRequester{handle: func(message, result any) error {
		if result, ok := result.(*protocol.PendingEnrollmentsListMessage); ok {
			four := 4
			result.Requests = []protocol.PendingEnrollmentInfo{
				{Fingerprint: "SHA256:agentreq", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &four, EnrollmentDelegation: givenKeys()},
				{Fingerprint: "SHA256:emptyagent", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &none,
					EnrollmentDelegation: protocol.EnrollmentDelegation{AgentChanges: "review", DelegationDigest: "ef34"}},
				{Fingerprint: "SHA256:clientreq", Role: "client", KeyType: "ssh-ed25519", GeneratedKeys: &none},
			}
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	for _, want := range []string{
		"            approving gives the agent 4 aplane key(s), under agent_changes direct\n" +
			"            its changes are applied without your review\n" +
			"              ADDR1  native.ed25519\n" +
			termsafe.QuotedField("                label ", hostileLabel, clientLabelWidth) + "\n" +
			"              ADDR2  native.falcon1024\n" +
			"              and 2 more not listed\n" +
			"            to approve, add --role agent --delegation-digest ab12cd\n",
		"  pending   agent   SHA256:emptyagent  ssh-ed25519  1970-01-01T00:00:00Z\n" +
			"            approving gives the agent no aplane key, under agent_changes review\n" +
			"            its changes are held for your review\n" +
			"            to approve, add --role agent --delegation-digest ef34\n",
		"  pending   client  SHA256:clientreq  ssh-ed25519  1970-01-01T00:00:00Z\n" +
			"            generated 0 aplane key(s) here\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("clients list lacks %q:\n%s", want, stdout.String())
		}
	}
	if strings.Count(stdout.String(), "delegation-digest") != 2 || strings.Count(stdout.String(), "agent_changes") != 2 {
		t.Errorf("the client's request was printed a mode or a digest:\n%s", stdout.String())
	}
	requireNoRawText(t, "clients list", stdout.String())
}

// While agent_changes is not saved, the signer refuses an agent's
// approval, so clients list says so under the mode; a request listed with
// the mode saved says nothing of it.
func TestClientsListSaysTheModeIsNotSaved(t *testing.T) {
	none := 0
	requester := &fakeRequester{handle: func(message, result any) error {
		if result, ok := result.(*protocol.PendingEnrollmentsListMessage); ok {
			result.Requests = []protocol.PendingEnrollmentInfo{
				{Fingerprint: "SHA256:agentreq", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &none,
					EnrollmentDelegation: protocol.EnrollmentDelegation{AgentChanges: "review", AgentChangesUnsaved: true, DelegationDigest: "ef34"}},
				{Fingerprint: "SHA256:savedagent", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &none,
					EnrollmentDelegation: protocol.EnrollmentDelegation{AgentChanges: "review", DelegationDigest: "ef34"}},
			}
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	want := "            approving gives the agent no aplane key, under agent_changes review\n" +
		"            its changes are held for your review\n" +
		"            agent_changes is not saved: the signer refuses the approval until it is\n" +
		"            to approve, add --role agent --delegation-digest ef34\n"
	if !strings.Contains(stdout.String(), want) || strings.Count(stdout.String(), "not saved") != 1 {
		t.Errorf("clients list lacks %q once:\n%s", want, stdout.String())
	}
}

// The agent_changes mode comes from the signer, so clients list escapes it
// as it does a label: a mode that is not review or direct cannot move the
// cursor, clear the screen or print a row of its own.
func TestClientsListEscapesTheMode(t *testing.T) {
	const hostileMode = "review\x1b[2J\u202e\n            its changes are held for your review"
	none := 0
	requester := &fakeRequester{handle: func(message, result any) error {
		if result, ok := result.(*protocol.PendingEnrollmentsListMessage); ok {
			result.Requests = []protocol.PendingEnrollmentInfo{
				{Fingerprint: "SHA256:agentreq", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &none,
					EnrollmentDelegation: protocol.EnrollmentDelegation{AgentChanges: hostileMode, DelegationDigest: "ef34"}},
			}
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	want := "            approving gives the agent no aplane key, under agent_changes " + termsafe.Line(hostileMode) + "\n"
	if !strings.Contains(stdout.String(), want) || strings.Contains(stdout.String(), "\n            its changes are") {
		t.Errorf("clients list printed the mode other than escaped on its line, %q:\n%s", want, stdout.String())
	}
	requireNoRawText(t, "clients list", stdout.String())
}

// clients approve sends the digest it is given; a refusal for what the
// approval gives names the keys and the digest to approve with, and an
// approval that goes through names the keys it gave.
func TestClientsApproveConfirmsWhatItGives(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	run := func(reply protocol.ApproveEnrollmentResultMessage) (protocol.ApproveEnrollmentMessage, string, error) {
		var sent protocol.ApproveEnrollmentMessage
		requester := &fakeRequester{handle: func(message, result any) error {
			sent, _ = message.(protocol.ApproveEnrollmentMessage)
			*result.(*protocol.ApproveEnrollmentResultMessage) = reply
			return nil
		}}
		var stderr bytes.Buffer
		err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}}).Run("clients",
			[]string{"approve", fp, "--role", "agent", "--delegation-digest", "0011"})
		return sent, stderr.String(), err
	}

	sent, stderr, err := run(protocol.ApproveEnrollmentResultMessage{
		Code: protocol.ResultCodeEnrollmentDelegationMismatch, Error: "differ", Fingerprint: fp, EnrollmentDelegation: givenKeys(),
	})
	if sent.DelegationDigest != "0011" || sent.Role != "agent" {
		t.Fatalf("sent %+v, want the digest and role given", sent)
	}
	if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentDelegationMismatch ||
		!strings.Contains(stderr, "approving gives the agent 4 aplane key(s), under agent_changes direct\n"+
			"            its changes are applied without your review\n              ADDR1  native.ed25519\n") ||
		!strings.HasSuffix(stderr, "to approve, add --delegation-digest ab12cd\n") {
		t.Fatalf("refusal = %v, printed:\n%s", err, stderr)
	}
	requireNoRawText(t, "refusal", stderr)

	_, stderr, err = run(protocol.ApproveEnrollmentResultMessage{Success: true, Fingerprint: fp, EnrollmentDelegation: givenKeys()})
	if err != nil || !strings.HasPrefix(stderr, "agent key "+fp+" enrolled\n            gave the agent 4 aplane key(s), under agent_changes direct\n"+
		"            its changes are applied without your review\n") ||
		strings.Contains(stderr, "delegation-digest") {
		t.Fatalf("approval = %v, printed:\n%s", err, stderr)
	}
	requireNoRawText(t, "approval", stderr)

	// An agent given no key: the refusal names the mode and the digest
	// confirming it, and the approval the mode it was enrolled under.
	noKey := protocol.EnrollmentDelegation{AgentChanges: "direct", DelegationDigest: "ef34"}
	_, stderr, err = run(protocol.ApproveEnrollmentResultMessage{
		Code: protocol.ResultCodeEnrollmentDelegationMismatch, Error: "differ", Fingerprint: fp, EnrollmentDelegation: noKey,
	})
	if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentDelegationMismatch ||
		stderr != "            approving gives the agent no aplane key, under agent_changes direct\n"+
			"            its changes are applied without your review\n"+
			"to approve, add --delegation-digest ef34\n" {
		t.Fatalf("refusal of an agent given no key = %v, printed:\n%s", err, stderr)
	}
	_, stderr, err = run(protocol.ApproveEnrollmentResultMessage{Success: true, Fingerprint: fp, EnrollmentDelegation: noKey})
	if err != nil || stderr != "agent key "+fp+" enrolled\n            gave the agent no aplane key, under agent_changes direct\n"+
		"            its changes are applied without your review\n" {
		t.Fatalf("approval of an agent given no key = %v, printed:\n%s", err, stderr)
	}
}

// clients list gives a labelled request's approval argument, the label whole
// and quoted for a POSIX shell, on a row that fits 80 columns, so a shell
// passes back exactly the label; an unlabelled request takes none, and a
// label that would wrap, or is not plain text, is left to apadmin's screens.
func TestClientsListGivesTheLabelArgument(t *testing.T) {
	longest := strings.Repeat("x", 64)
	for label, given := range map[string]bool{
		"laptop": true, "ops laptop": true, "two  spaces": true, "-x": true, "--label": true, "--": true, "a=b": true,
		`bob's "laptop"`: true, `C:\Users\bob`: true, "$(reboot) `id` !! ~ * #": true, longest: true, strings.Repeat(`\`, 64): true,
		strings.Repeat("x", 63) + "'": false, hostileLabel: false, "\u7530": false, "": false,
	} {
		requester := &fakeRequester{handle: func(message, result any) error {
			if result, ok := result.(*protocol.PendingEnrollmentsListMessage); ok {
				result.Requests = []protocol.PendingEnrollmentInfo{{Fingerprint: "SHA256:one", Role: "client", Label: label}}
			}
			return nil
		}}
		var stdout bytes.Buffer
		if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
			t.Fatalf("clients list: %v", err)
		}
		_, argument, found := strings.Cut(stdout.String(), "            to approve, add\n")
		if found != given || strings.Contains(stdout.String(), "Enrolled Clients screen") != (!given && label != "") {
			t.Fatalf("label %q: the argument given is %v, want %v:\n%s", label, found, given, stdout.String())
		}
		if !given {
			continue
		}
		argument, _, _ = strings.Cut(argument, "\n")
		if len(argument) > 80 {
			t.Fatalf("label %q: the argument's row is %d columns", label, len(argument))
		}
		passed, err := exec.Command("sh", "-c", "printf '%s|' "+argument).Output()
		if err != nil || string(passed) != "--shown-label="+label+"|" {
			t.Fatalf("label %q: a shell passes %q from %q (%v)", label, passed, argument, err)
		}
		_, flags, err := SplitFlags([]string{"SHA256:one", strings.TrimSuffix(string(passed), "|")}, "shown-label")
		if err != nil || flags["shown-label"] != label {
			t.Fatalf("label %q: approve takes it as %q (%v)", label, flags["shown-label"], err)
		}
	}
}

// clients approve sends the label the operator names as shown, beside one
// that replaces it. A refusal because the request carries another label now
// prints that one, escaped, and where the request came from, in either
// role, and the command fails with the signer's code.
func TestClientsApproveNamesTheLabelShown(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, role := range []string{"client", "agent"} {
		for now, want := range map[string]string{
			"ops": "            label \"ops\"\n            to approve, add\n            --shown-label='ops'\n",
			"":    "            no label; to approve, leave out --shown-label\n",
			// The label is whole, so what changed in it shows.
			strings.Repeat(`\`, 64): `            label "` + strings.Repeat(`\`, 60) + "\"\n                + \"" + strings.Repeat(`\`, 60) + "\"\n                + \"" +
				strings.Repeat(`\`, 8) + "\"\n            to approve, add\n--shown-label='" + strings.Repeat(`\`, 64) + "'\n",
		} {
			var sent protocol.ApproveEnrollmentMessage
			requester := &fakeRequester{handle: func(message, result any) error {
				sent, _ = message.(protocol.ApproveEnrollmentMessage)
				*result.(*protocol.ApproveEnrollmentResultMessage) = protocol.ApproveEnrollmentResultMessage{
					Code: protocol.ResultCodeEnrollmentLabelChanged, Error: "another label", Fingerprint: fp,
					Waiting: &protocol.WaitingEnrollment{Label: now, RemoteAddr: "10.0.0.2:2", RequestedAt: 1790000000},
				}
				return nil
			}}
			var stderr bytes.Buffer
			err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}}).Run("clients",
				[]string{"approve", fp, "--role", role, "--shown-label", "builder", "--label", "mine"})
			if sent.ShownLabel != "builder" || sent.Label != "mine" || sent.Role != role {
				t.Fatalf("sent %+v, want builder as the label shown and mine as its replacement", sent)
			}
			want := "the request as it waits now, from 10.0.0.2:2 at 2026-09-21T14:13:20Z:\n" + want
			if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentLabelChanged || stderr.String() != want {
				t.Fatalf("%s now labelled %q: %v, printed:\n%s\nwant:\n%s", role, now, err, stderr.String(), want)
			}
		}
	}
}
