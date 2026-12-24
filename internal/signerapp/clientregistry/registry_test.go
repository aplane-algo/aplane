// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package clientregistry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func keyLine(key ssh.PublicKey, comment string) string {
	line := strings.TrimRight(string(ssh.MarshalAuthorizedKey(key)), "\n")
	if comment != "" {
		line += " " + comment
	}
	return line + "\n"
}

func TestParseAcceptsOptionFreeLinesCommentsAndLabels(t *testing.T) {
	a, b := testKey(t), testKey(t)
	data := "# enrolled clients\n\n" + keyLine(a, "laptop") + "\r\n" + keyLine(b, "")
	reg, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(reg.Entries()) != 2 {
		t.Fatalf("entries = %d, want 2", len(reg.Entries()))
	}
	entry, ok := reg.LookupFingerprint(ssh.FingerprintSHA256(a))
	if !ok || entry.Label != "laptop" || entry.Fingerprint != ssh.FingerprintSHA256(a) {
		t.Fatalf("LookupFingerprint(a) = %+v, %v", entry, ok)
	}
	if entry, ok := reg.LookupFingerprint(ssh.FingerprintSHA256(b)); !ok || entry.Label != "" {
		t.Fatalf("LookupFingerprint(b) = %+v, %v", entry, ok)
	}
	if !reg.Has(b) || reg.Has(testKey(t)) {
		t.Fatal("Has() does not match enrollment")
	}
}

// A line carries the grant to deploy as one bare option, the only one the
// registry accepts: any other, or that one with a value or twice, refuses the
// whole file.
func TestParseRejectsOptionsMalformedAndDuplicates(t *testing.T) {
	a := testKey(t)
	tests := []struct {
		name     string
		data     string
		wantLine int
		wantText string
	}{
		{name: "openssh option", data: "restrict " + keyLine(a, ""), wantLine: 1, wantText: `option "restrict" is not accepted`},
		{name: "reserved prefix option", data: "# c\n" + `aplane-role="admin" ` + keyLine(a, ""), wantLine: 2, wantText: `option "aplane-role=\"admin\"" is not accepted`},
		{name: "another option beside the grant", data: DeployOption + ",restrict " + keyLine(a, ""), wantLine: 1, wantText: `option "restrict" is not accepted`},
		{name: "another option before the grant", data: "restrict," + DeployOption + " " + keyLine(a, ""), wantLine: 1, wantText: `option "restrict" is not accepted`},
		{name: "the grant twice", data: DeployOption + "," + DeployOption + " " + keyLine(a, ""), wantLine: 1, wantText: "is not accepted"},
		{name: "the grant with a value", data: DeployOption + `="yes" ` + keyLine(a, ""), wantLine: 1, wantText: "is not accepted"},
		{name: "the grant in another case", data: "Aplane-Deploy " + keyLine(a, ""), wantLine: 1, wantText: "is not accepted"},
		{name: "malformed", data: keyLine(a, "") + "ssh-ed25519 not-base64\n", wantLine: 2, wantText: "malformed"},
		{name: "duplicate", data: keyLine(a, "one") + "\n" + keyLine(a, "two"), wantLine: 3, wantText: "duplicate of the key on line 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.data))
			var perr *Error
			if !errors.As(err, &perr) {
				t.Fatalf("Parse() error = %v, want *Error", err)
			}
			if perr.Line != tt.wantLine || !strings.Contains(perr.Reason, tt.wantText) {
				t.Fatalf("Parse() error = %q, want line %d containing %q", perr, tt.wantLine, tt.wantText)
			}
		})
	}
}

func TestParseEmptyAndNilRegistry(t *testing.T) {
	reg, err := Parse(nil)
	if err != nil || len(reg.Entries()) != 0 {
		t.Fatalf("Parse(nil) = %v, %v", reg, err)
	}
	var none *Registry
	if len(none.Entries()) != 0 || none.Has(testKey(t)) || none.Marshal() != nil {
		t.Fatal("nil registry is not empty")
	}
}

func TestWithKeyIsIdempotentAndMarshalRoundTrips(t *testing.T) {
	a, b := testKey(t), testKey(t)
	reg, _ := Parse(nil)
	reg, added := reg.WithKey(a, "laptop")
	if !added || len(reg.Entries()) != 1 {
		t.Fatalf("WithKey(a) added=%v len=%d", added, len(reg.Entries()))
	}
	again, added := reg.WithKey(a, "other label")
	if added || len(again.Entries()) != 1 || !bytes.Equal(again.Marshal(), reg.Marshal()) {
		t.Fatal("re-adding an enrolled key must change nothing")
	}
	reg, _ = reg.WithKey(b, "")

	parsed, err := Parse(reg.Marshal())
	if err != nil {
		t.Fatalf("Parse(Marshal()) error = %v", err)
	}
	if !bytes.Equal(parsed.Marshal(), reg.Marshal()) || len(parsed.Entries()) != 2 {
		t.Fatalf("round trip changed the registry:\n%s\n%s", reg.Marshal(), parsed.Marshal())
	}
	if want := keyLine(a, "laptop") + keyLine(b, ""); string(reg.Marshal()) != want {
		t.Fatalf("Marshal() =\n%s\nwant\n%s", reg.Marshal(), want)
	}
}

// The grant is a key's own, outlives a round trip and another key's removal,
// and is never the label's to give. Enrolling a key that has it changes
// nothing, and one removed and enrolled again starts without it.
func TestWithDeploy(t *testing.T) {
	a, b := testKey(t), testKey(t)
	fpA := ssh.FingerprintSHA256(a)
	mayDeploy := func(reg *Registry, key ssh.PublicKey) bool {
		entry, ok := reg.LookupFingerprint(ssh.FingerprintSHA256(key))
		return ok && entry.MayDeploy
	}
	reg, _ := Parse(nil)
	reg, _ = reg.WithKey(b, "b")
	reg, _ = reg.WithKey(a, DeployOption)
	if mayDeploy(reg, a) {
		t.Fatal("a label granted the deployment actions")
	}
	granted, changed, err := reg.WithDeploy(fpA, true)
	if err != nil || !changed || !mayDeploy(granted, a) || mayDeploy(granted, b) || mayDeploy(reg, a) {
		t.Fatalf("WithDeploy(a, true) = %v, %v; granted %+v, before %+v", changed, err, granted.Entries(), reg.Entries())
	}
	if want := keyLine(b, "b") + DeployOption + " " + keyLine(a, DeployOption); string(granted.Marshal()) != want {
		t.Fatalf("Marshal() =\n%s\nwant\n%s", granted.Marshal(), want)
	}
	parsed, err := Parse(granted.Marshal())
	if err != nil || !mayDeploy(parsed, a) || mayDeploy(parsed, b) || !bytes.Equal(parsed.Marshal(), granted.Marshal()) {
		t.Fatalf("round trip = %v:\n%s", err, parsed.Marshal())
	}
	if _, changed, err := parsed.WithDeploy(fpA, true); changed || err != nil {
		t.Fatalf("granting again = %v, %v", changed, err)
	}
	if again, added := parsed.WithKey(a, "again"); added || !mayDeploy(again, a) {
		t.Fatalf("enrolling an enrolled key: added %v, may deploy %v", added, mayDeploy(again, a))
	}
	if without, err := parsed.WithoutFingerprint(ssh.FingerprintSHA256(b)); err != nil || !mayDeploy(without, a) {
		t.Fatalf("removing another key: %v, may deploy %v", err, mayDeploy(without, a))
	}
	without, err := parsed.WithoutFingerprint(fpA)
	if err != nil {
		t.Fatal(err)
	}
	if again, added := without.WithKey(a, "again"); !added || mayDeploy(again, a) {
		t.Fatalf("enrolled again: added %v, may deploy %v", added, mayDeploy(again, a))
	}
	if off, changed, err := parsed.WithDeploy(fpA, false); err != nil || !changed || mayDeploy(off, a) {
		t.Fatalf("WithDeploy(a, false) = %v, %v", changed, err)
	}
	if _, _, err := parsed.WithDeploy("SHA256:nope", true); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("WithDeploy(unknown) = %v, want ErrNotEnrolled", err)
	}
}

func TestWithoutFingerprint(t *testing.T) {
	a, b := testKey(t), testKey(t)
	reg, _ := Parse(nil)
	reg, _ = reg.WithKey(a, "a")
	reg, _ = reg.WithKey(b, "b")

	removed, err := reg.WithoutFingerprint(ssh.FingerprintSHA256(a))
	if err != nil || len(removed.Entries()) != 1 || removed.Has(a) || !removed.Has(b) {
		t.Fatalf("WithoutFingerprint(a) = %v, %v", removed, err)
	}
	if len(reg.Entries()) != 2 {
		t.Fatal("WithoutFingerprint mutated the receiver")
	}
	if _, err := reg.WithoutFingerprint("SHA256:nope"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("WithoutFingerprint(unknown) error = %v, want ErrNotEnrolled", err)
	}
}

func TestNormalizeLabel(t *testing.T) {
	tests := []struct {
		name  string
		label string
		want  string
		ok    bool
	}{
		{name: "plain", label: "  ops laptop  ", want: "ops laptop", ok: true},
		{name: "none", label: "", want: "", ok: true},
		{name: "whitespace alone", label: "   "},
		{name: "at the bound", label: strings.Repeat("a", MaxLabelBytes), want: strings.Repeat("a", MaxLabelBytes), ok: true},
		{name: "over the bound", label: strings.Repeat("a", MaxLabelBytes+1)},
		{name: "line break injects a key line", label: "lab\nssh-ed25519 AAAA evil"},
		{name: "control character", label: "lab\x7fel"},
		{name: "tab", label: "lab\tel"},
		{name: "printable ASCII punctuation", label: `ops "laptop" \ #1 ~`, want: `ops "laptop" \ #1 ~`, ok: true},
		{name: "CJK", label: "\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC"},
		{name: "emoji", label: "phone \U0001f600"},
		{name: "three-em dash", label: "a\u2e3bb"},
		{name: "invalid UTF-8", label: "lab\xffel"},
		{name: "C1 control", label: "lab\u0085el"},
		{name: "bidirectional override", label: "lab\u202eel"},
		{name: "no-break space", label: "lab\u00a0el"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeLabel(tt.label)
			if (err == nil) != tt.ok || got != tt.want {
				t.Fatalf("NormalizeLabel(%q) = (%q, %v), want (%q, ok=%v)", tt.label, got, err, tt.want, tt.ok)
			}
		})
	}
}
