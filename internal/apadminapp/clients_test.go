// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"errors"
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

// clients approve enrolls a key as a client: it sends the role, which no
// argument chooses.
func TestClientsApproveSendsTheRole(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, args := range [][]string{{"approve", fp}, {"approve", fp, "--label", "ops"}} {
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
		if err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}}).Run("clients", args); err != nil {
			t.Fatalf("clients %q: %v", args, err)
		}
		if sent.Role != "client" || sent.Fingerprint != fp {
			t.Errorf("clients %q sent %+v, want role client", args, sent)
		}
		if want := "client key " + fp + " enrolled\n"; stderr.String() != want {
			t.Errorf("clients %q: %q, want %q", args, stderr.String(), want)
		}
	}
	for _, args := range [][]string{{"approve", fp, "--role", "client"}, {"reject", fp, "--role", "client"}} {
		if _, err := parseClients(args); err == nil {
			t.Errorf("clients %q accepted", args)
		}
	}
}

// clients list names each request's and each key's role, and how many keys
// a requesting client generated, or that the count is unknown while locked.
// A label is the client's text, and is printed escaped.
func TestClientsListShowsRolesAndGeneratedKeys(t *testing.T) {
	three := 3
	requester := &fakeRequester{handle: func(message, result any) error {
		switch result := result.(type) {
		case *protocol.PendingEnrollmentsListMessage:
			result.Requests = []protocol.PendingEnrollmentInfo{
				{Fingerprint: "SHA256:clientreq", Role: "client", KeyType: "ssh-ed25519", Label: hostileLabel, GeneratedKeys: &three},
				{Fingerprint: "SHA256:lockedclient", Role: "client", KeyType: "ssh-ed25519"},
			}
		case *protocol.EnrolledKeysListMessage:
			result.Keys = []protocol.EnrolledKeyInfo{
				{Fingerprint: "SHA256:enrolled", Role: "client", KeyType: "ssh-ed25519", Label: hostileLabel},
				{Fingerprint: "SHA256:deployer", Role: "client", KeyType: "ssh-ed25519", MayDeploy: true, Connected: true},
			}
		}
		return nil
	}}
	var stdout bytes.Buffer
	if err := (Catalog{Client: requester, Streams: Streams{Stdout: &stdout, Stderr: &bytes.Buffer{}}}).Run("clients", []string{"list"}); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	for _, want := range []string{
		"  pending   client  SHA256:clientreq",
		"            generated 3 aplane key(s) here",
		"  pending   client  SHA256:lockedclient",
		"            generated keys unknown while the signer is locked",
		"  enrolled  client  SHA256:enrolled  ssh-ed25519\n",
		"  enrolled  client  SHA256:deployer  ssh-ed25519  (may deploy)  (connected)\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("clients list lacks %q:\n%s", want, stdout.String())
		}
	}
	for _, line := range strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n") {
		if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("line not printable ASCII: %q", line)
		}
		if strings.HasPrefix(strings.TrimLeft(line, " "), "FAKEADDRESS") {
			t.Errorf("a client's label reads as a row: %q", line)
		}
	}
}

// clients deploy on says what it allows and sends it once confirmed; off, and
// on for a key that may deploy already, ask nothing. A refusal is an error.
func TestClientsDeploy(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct {
		name        string
		ask         string
		fingerprint string
		before      bool
		confirm     func(string) (bool, error)
		answer      protocol.SetClientDeployResultMessage
		asked, sent bool
		said, err   string
	}{
		{name: "on", ask: "on", asked: true, sent: true, answer: protocol.SetClientDeployResultMessage{Success: true, MayDeploy: true}, said: "key " + fp + " may deploy\n"},
		{name: "on already", ask: "on", before: true, sent: true, answer: protocol.SetClientDeployResultMessage{Success: true, MayDeploy: true}, said: "key " + fp + " may deploy\n"},
		{name: "off", ask: "off", before: true, sent: true, answer: protocol.SetClientDeployResultMessage{Success: true}, said: "key " + fp + " may not deploy\n"},
		{name: "not confirmed", ask: "on", confirm: func(string) (bool, error) { return false, nil }, asked: true, err: "not changed"},
		{name: "no terminal", ask: "on", confirm: func(string) (bool, error) { return false, errors.New("no terminal") }, asked: true, err: "no terminal"},
		{name: "not enrolled", ask: "on", fingerprint: "SHA256:other", err: "is not enrolled"},
		{name: "refused", ask: "off", before: true, sent: true, answer: protocol.SetClientDeployResultMessage{MayDeploy: true, Error: "the key may still deploy"}, err: "key " + fp + " may deploy now: the key may still deploy"},
		{name: "on, not durable", ask: "on", asked: true, sent: true, answer: protocol.SetClientDeployResultMessage{MayDeploy: true, Error: "not yet saved for certain"}, err: "key " + fp + " may deploy now: not yet saved"},
		{name: "off, not durable", ask: "off", before: true, sent: true, answer: protocol.SetClientDeployResultMessage{Error: "not yet saved for certain"}, err: "key " + fp + " may not deploy now: not yet saved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent []protocol.SetClientDeployMessage
			requester := &fakeRequester{handle: func(message, result any) error {
				switch result := result.(type) {
				case *protocol.EnrolledKeysListMessage:
					result.Keys = []protocol.EnrolledKeyInfo{{Fingerprint: fp, Label: hostileLabel, MayDeploy: tc.before}}
				case *protocol.SetClientDeployResultMessage:
					sent = append(sent, message.(protocol.SetClientDeployMessage))
					*result = tc.answer
				}
				return nil
			}}
			fingerprint := fp
			if tc.fingerprint != "" {
				fingerprint = tc.fingerprint
			}
			var shown []string
			var stderr bytes.Buffer
			err := (Catalog{Client: requester, Streams: Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}, ConfirmOnTerminal: func(message string) (bool, error) {
				shown = append(shown, message)
				if tc.confirm != nil {
					return tc.confirm(message)
				}
				return true, nil
			}}).Run("clients", []string{"deploy", tc.ask, fingerprint})
			if (err != nil) != (tc.err != "") || (err != nil && !strings.Contains(err.Error(), tc.err)) || stderr.String() != tc.said {
				t.Fatalf("clients deploy = %v, said %q", err, stderr.String())
			}
			if (len(shown) == 1) != tc.asked || (tc.asked && (!strings.Contains(shown[0], MayDeployEffect) || !strings.Contains(shown[0], fp) || !termsafe.PrintableASCII(strings.ReplaceAll(shown[0], "\n", "")))) {
				t.Errorf("asked %q", shown)
			}
			if (len(sent) == 1) != tc.sent || (tc.sent && (sent[0].Fingerprint != fp || sent[0].MayDeploy != (tc.ask == "on"))) {
				t.Errorf("sent %+v", sent)
			}
		})
	}
	for _, args := range [][]string{{"deploy"}, {"deploy", "on"}, {"deploy", fp}, {"deploy", "yes", fp}, {"deploy", "on", fp, fp}, {"deploy", "on", "laptop"}} {
		if _, err := parseClients(args); err == nil || !strings.HasPrefix(err.Error(), "usage: apadmin clients deploy <on|off>") {
			t.Errorf("clients %q = %v, want usage", args, err)
		}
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

// hostileLabel is a client-chosen label that would, printed raw, end its
// line and start one that reads as another key's row.
const hostileLabel = "x\n              FAKEADDRESS  native.ed25519\x1b[2J\u202e"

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
// prints that one, escaped, and where the request came from, and the
// command fails with the signer's code.
func TestClientsApproveNamesTheLabelShown(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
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
			[]string{"approve", fp, "--shown-label", "builder", "--label", "mine"})
		if sent.ShownLabel != "builder" || sent.Label != "mine" {
			t.Fatalf("sent %+v, want builder as the label shown and mine as its replacement", sent)
		}
		want := "the request as it waits now, from 10.0.0.2:2 at 2026-09-21T14:13:20Z:\n" + want
		if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentLabelChanged || stderr.String() != want {
			t.Fatalf("now labelled %q: %v, printed:\n%s\nwant:\n%s", now, err, stderr.String(), want)
		}
	}
}
