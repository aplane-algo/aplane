// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policycmd"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
)

func TestParsePolicyCommandGrammar(t *testing.T) {
	const keyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	tests := []struct {
		name         string
		args         []string
		wantVerb     policycmd.Verb
		wantArgs     []string
		wantKey      string
		wantEmbedded string
		wantPreset   string
		wantRole     string
		wantList     bool
		wantRescue   bool
		wantReplace  bool
		wantErr      string
	}{
		{name: "verb required", wantErr: "requires a verb"},
		{name: "edit retired", args: []string{"edit"}, wantErr: "unknown policy command"},
		{name: "digest retired", args: []string{"digest"}, wantErr: "unknown policy command"},
		{name: "status", args: []string{"status"}, wantVerb: policycmd.VerbStatus},
		{name: "export default", args: []string{"export"}, wantVerb: policycmd.VerbExport},
		{name: "export key", args: []string{"export", "--key", keyID}, wantVerb: policycmd.VerbExport, wantKey: keyID},
		{name: "check files", args: []string{"check", "a.json", "b.json"}, wantVerb: policycmd.VerbCheck, wantArgs: []string{"a.json", "b.json"}},
		{name: "rescue apply", args: []string{"rescue", "apply", "policy.json"}, wantVerb: policycmd.VerbApply, wantArgs: []string{"policy.json"}, wantRescue: true},
		{name: "apply stdin", args: []string{"apply", "-"}, wantVerb: policycmd.VerbApply, wantArgs: []string{"-"}},
		{name: "remove keys", args: []string{"remove", keyID}, wantVerb: policycmd.VerbRemove, wantArgs: []string{keyID}},
		{name: "diff files", args: []string{"diff", "a.json"}, wantVerb: policycmd.VerbDiff, wantArgs: []string{"a.json"}},
		{name: "yes only for mutations", args: []string{"diff", "--yes", "a.json"}, wantErr: "--yes applies only"},
		{name: "apply requires a file", args: []string{"apply"}, wantErr: "requires at least one policy file"},
		{name: "stdin must be alone", args: []string{"check", "-", "a.json"}, wantErr: "sole file"},
		{name: "remove requires a key", args: []string{"remove"}, wantErr: "requires at least one key"},
		{name: "remove refuses the default", args: []string{"remove", "default"}, wantErr: "cannot be removed"},
		{name: "key only for export and template", args: []string{"status", "--key", keyID}, wantErr: "--key applies only"},
		{name: "status takes no files", args: []string{"status", "a.json"}, wantErr: "takes no arguments"},
		{name: "retired flag", args: []string{"--check"}, wantErr: "flag provided but not defined: -check"},
		{name: "target retired", args: []string{"check", "--target", "signer", "a.json"}, wantErr: "flag provided but not defined: -target"},
		// The flag package stops at the first file or key; a flag after one
		// is refused as a flag, never read as a file or key name.
		{name: "unknown flag after a file", args: []string{"apply", "a.json", "--online"}, wantErr: "flag provided but not defined: -online"},
		{name: "unknown flag after files", args: []string{"check", "a.json", "b.json", "--yaml"}, wantErr: "flag provided but not defined: -yaml"},
		{name: "unknown flag with a value after a file", args: []string{"diff", "a.json", "--save=x"}, wantErr: "flag provided but not defined: -save"},
		{name: "unknown flag after a key", args: []string{"remove", keyID, "--target", "signer"}, wantErr: "flag provided but not defined: -target"},
		{name: "single-dash flag after a file", args: []string{"apply", "a.json", "-x"}, wantErr: "flag provided but not defined: -x"},
		{name: "known flag after a file", args: []string{"apply", "a.json", "--yes"}, wantErr: "flag -yes must come before the policy files or keys"},
		{name: "known flag with a value after a file", args: []string{"check", "a.json", "-node-context=ctx.json"}, wantErr: "flag -node-context must come before the policy files or keys"},
		{name: "stdin after a file is a file", args: []string{"check", "a.json", "-"}, wantErr: "sole file"},
		{name: "dash file after --", args: []string{"check", "--", "-a.json"}, wantVerb: policycmd.VerbCheck, wantArgs: []string{"-a.json"}},
		{name: "dash file after a file and --", args: []string{"check", "a.json", "--", "-b.json", "--yes"}, wantVerb: policycmd.VerbCheck, wantArgs: []string{"a.json", "-b.json", "--yes"}},
		{name: "unknown verb", args: []string{"frobnicate"}, wantErr: "unknown policy command"},
		{name: "template default", args: []string{"template"}, wantVerb: policycmd.VerbTemplate},
		{name: "template key", args: []string{"template", "--key", keyID}, wantVerb: policycmd.VerbTemplate, wantKey: keyID},
		{name: "template embedded", args: []string{"template", "--embedded", "cosigner", "--key", keyID}, wantVerb: policycmd.VerbTemplate, wantKey: keyID, wantEmbedded: "cosigner"},
		{name: "template takes no role argument", args: []string{"template", "signer"}, wantErr: "takes no arguments"},
		{name: "embedded needs a node role", args: []string{"template", "--embedded", "operator"}, wantErr: "signer or cosigner"},
		{name: "embedded only for template", args: []string{"status", "--embedded", "signer"}, wantErr: "--embedded applies only"},
		{name: "template preset", args: []string{"template", "--preset", "self-only", "--key", keyID}, wantVerb: policycmd.VerbTemplate, wantKey: keyID, wantPreset: "self-only"},
		{name: "template list presets", args: []string{"template", "--list-presets"}, wantVerb: policycmd.VerbTemplate, wantList: true},
		{name: "preset only for template", args: []string{"status", "--preset", "self-only"}, wantErr: "apply only to policy template"},
		{name: "preset or embedded", args: []string{"template", "--preset", "self-only", "--embedded", "cosigner"}, wantErr: "alternatives"},
		{name: "list presets alone", args: []string{"template", "--list-presets", "--key", keyID}, wantErr: "takes no other template flag"},
		{name: "signer presets", args: []string{"template", "--role", "signer", "--list-presets"}, wantVerb: policycmd.VerbTemplate, wantList: true, wantRole: "signer"},
		{name: "signer preset", args: []string{"template", "--role", "signer", "--preset", "self-only", "--key", keyID}, wantVerb: policycmd.VerbTemplate, wantKey: keyID, wantPreset: "self-only", wantRole: "signer"},
		{name: "role needs a preset form", args: []string{"template", "--role", "signer"}, wantErr: "--role applies only to policy template --preset or --list-presets"},
		{name: "role only for template", args: []string{"status", "--role", "signer"}, wantErr: "--role applies only"},
		{name: "role is not embedded", args: []string{"template", "--role", "signer", "--embedded", "signer"}, wantErr: "--role applies only"},
		{name: "role names a node role", args: []string{"template", "--role", "operator", "--list-presets"}, wantErr: "signer or cosigner"},
		{name: "preset list", args: []string{"preset", "list"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"list"}},
		{name: "preset show", args: []string{"preset", "show", "ops"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"show", "ops"}},
		{name: "preset save", args: []string{"preset", "save", "ops", "ops.json"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"save", "ops", "ops.json"}},
		{name: "preset replace", args: []string{"preset", "save", "--replace", "ops", "ops.json"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"save", "ops", "ops.json"}, wantReplace: true},
		{name: "preset delete", args: []string{"preset", "delete", "ops"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"delete", "ops"}},
		{name: "preset clear", args: []string{"preset", "clear"}, wantVerb: policycmd.VerbPreset, wantArgs: []string{"clear"}},
		{name: "preset clear takes nothing", args: []string{"preset", "clear", "ops"}, wantErr: "usage: apadmin policy preset"},
		{name: "preset needs an action", args: []string{"preset"}, wantErr: "usage: apadmin policy preset"},
		{name: "preset action unknown", args: []string{"preset", "rename", "a", "b"}, wantErr: "usage: apadmin policy preset"},
		{name: "preset show needs a name", args: []string{"preset", "show"}, wantErr: "usage: apadmin policy preset"},
		{name: "preset list takes nothing", args: []string{"preset", "list", "ops"}, wantErr: "usage: apadmin policy preset"},
		{name: "preset save reads a file", args: []string{"preset", "save", "ops", "-"}, wantErr: "reads a file"},
		{name: "replace only for save", args: []string{"preset", "delete", "--replace", "ops"}, wantErr: "--replace applies only"},
		{name: "replace only for presets", args: []string{"apply", "--replace", "a.json"}, wantErr: "--replace applies only"},
		{name: "rescue has no presets", args: []string{"rescue", "preset", "list"}, wantErr: "need a running signer"},
		{name: "preset takes no other flag", args: []string{"preset", "delete", "--yes", "ops"}, wantErr: "takes no flag but save's --replace"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			command, rescue, err := parsePolicyCommand(tt.args, io.Discard)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parsePolicyCommand() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if command.Verb != tt.wantVerb || command.Key != tt.wantKey || command.Embedded != tt.wantEmbedded || command.Preset != tt.wantPreset || command.ListPresets != tt.wantList || command.PresetRole != tt.wantRole || rescue != tt.wantRescue || command.Replace != tt.wantReplace ||
				strings.Join(command.Args, ",") != strings.Join(tt.wantArgs, ",") {
				t.Fatalf("command = %#v rescue=%t", command, rescue)
			}
		})
	}
}

func TestProductionAndTestmodeCommandCatalogsAreDisjoint(t *testing.T) {
	production := make(map[string]bool)
	for command, kind := range productionSubcommands {
		production[command] = true
		switch kind {
		case productionPolicy, productionChanges, productionInspect, productionCatalog, productionStore:
		default:
			t.Fatalf("production command %q has unroutable kind %d", command, kind)
		}
	}
	testModeCommandNames := []string{
		testModeListCommand,
		testModeGenerateCommand,
		testModeImportCommand,
		testModeUnlockCommand,
	}
	for _, command := range testModeCommandNames {
		if production[command] {
			t.Fatalf("command %q is both production and testmode-only", command)
		}
	}
	if classifyProductionSubcommand([]string{"policy", "check"}) != productionPolicy {
		t.Fatal("policy command did not reach production dispatch")
	}
}

func TestPolicyHelpDocumentsSecurityBoundaries(t *testing.T) {
	var stderr bytes.Buffer
	code := runPolicyCommand(context.Background(), []string{"--help"}, adminBatchGlobalOptions{}, adminBatchStreams{
		stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr,
	})
	if code != 0 {
		t.Fatalf("runPolicyCommand() code = %d", code)
	}
	for _, want := range []string{"Online commands authenticate and unlock", "APSIGNER_PASSPHRASE", "IPC commands may read", "rescue commands"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("help missing %q:\n%s", want, stderr.String())
		}
	}
}

func TestPolicyRescueRejectsOnlineTransportFlagsBeforeWork(t *testing.T) {
	var stderr bytes.Buffer
	code := runPolicyCommand(context.Background(), []string{"rescue", "check", "policy.json"}, adminBatchGlobalOptions{
		ipcPathPassed: true,
	}, adminBatchStreams{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr})
	if code != 2 || !strings.Contains(stderr.String(), "rescue cannot use") {
		t.Fatalf("runPolicyCommand() code=%d stderr=%q", code, stderr.String())
	}
}

func TestPolicyRescueDataDirectoryFailureIsRuntimeError(t *testing.T) {
	t.Setenv("APSIGNER_DATA", "")
	var stderr bytes.Buffer
	code := runPolicyCommand(context.Background(), []string{"rescue", "status"}, adminBatchGlobalOptions{}, adminBatchStreams{
		stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr,
	})
	if code != 1 {
		t.Fatalf("runPolicyCommand() code=%d stderr=%q, want runtime failure code 1", code, stderr.String())
	}
}

// template --embedded needs no store: it prints with a data directory that
// does not exist, through both the online and the rescue entry points.
func TestPolicyTemplateEmbeddedNeedsNoStore(t *testing.T) {
	t.Setenv("APSIGNER_PASSPHRASE", "")
	missing := filepath.Join(t.TempDir(), "no-such-store")
	want, err := policytext.EmbeddedTemplate(noderole.RoleSigner, policy.DefaultKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"template", "--embedded", "signer"}, {"rescue", "template", "--embedded", "signer"}} {
		var stdout, stderr bytes.Buffer
		code := runPolicyCommand(context.Background(), args, adminBatchGlobalOptions{dataDir: missing}, adminBatchStreams{
			stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		})
		if code != 0 || stdout.String() != want || stderr.Len() != 0 {
			t.Fatalf("%v: code=%d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
		}
	}
	// The preset forms are answered by apadmin too, before either runner.
	preset, err := policytext.PresetTemplate(noderole.RoleCosigner, "self-only", policy.DefaultKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"template", "--preset", "self-only"}, {"rescue", "template", "--preset", "self-only"}} {
		var stdout, stderr bytes.Buffer
		code := runPolicyCommand(context.Background(), args, adminBatchGlobalOptions{dataDir: missing}, adminBatchStreams{
			stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		})
		if code != 0 || stdout.String() != preset || stderr.Len() != 0 {
			t.Fatalf("%v: code=%d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
		}
	}
	for _, args := range [][]string{{"template", "--list-presets"}, {"rescue", "template", "--role", "signer", "--list-presets"}} {
		var stdout, stderr bytes.Buffer
		code := runPolicyCommand(context.Background(), args, adminBatchGlobalOptions{dataDir: missing}, adminBatchStreams{
			stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		})
		if code != 0 || !strings.Contains(stdout.String(), "self-only") || stderr.Len() != 0 {
			t.Fatalf("%v: code=%d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
		}
	}
	var stdout, stderr bytes.Buffer
	code := runPolicyCommand(context.Background(), []string{"template", "--embedded", "operator"}, adminBatchGlobalOptions{dataDir: missing}, adminBatchStreams{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != 2 || !strings.Contains(stderr.String(), "signer or cosigner") {
		t.Fatalf("bad role: code=%d stderr=%q", code, stderr.String())
	}
	// Without --embedded, template prints the node's own default and needs
	// the node: a missing store is a runtime failure, never the shipped text.
	stdout.Reset()
	stderr.Reset()
	code = runPolicyCommand(context.Background(), []string{"rescue", "template"}, adminBatchGlobalOptions{dataDir: missing}, adminBatchStreams{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != 1 || stdout.Len() != 0 {
		t.Fatalf("rescue template without a store: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

// A retired flag is an unknown flag wherever it stands. Before the first file
// or key the flag package refuses it; after one, the policy command does.
// Either way the usage is printed and the command exits 2 before it asks for
// a passphrase or connects.
func TestPolicyCommandRefusesRetiredFlagAsUnknown(t *testing.T) {
	for _, tt := range []struct {
		args []string
		flag string
	}{
		{[]string{"check", "--yaml", "a.json"}, "-yaml"},
		{[]string{"apply", "a.json", "--online"}, "-online"},
		{[]string{"remove", "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ", "--target", "signer"}, "-target"},
	} {
		var stderr bytes.Buffer
		code := runPolicyCommand(context.Background(), tt.args, adminBatchGlobalOptions{ipcPath: "/nonexistent/aplane.sock", ipcPathPassed: true}, adminBatchStreams{
			stdin: strings.NewReader("secret\n"), stdout: io.Discard, stderr: &stderr,
		})
		out := stderr.String()
		if code != 2 || !strings.Contains(out, "apadmin: flag provided but not defined: "+tt.flag+"\n") ||
			!strings.Contains(out, "Usage: apadmin [GLOBAL FLAGS] policy VERB") || strings.Contains(out, "connect") {
			t.Fatalf("%v: runPolicyCommand() code=%d stderr=%q", tt.args, code, out)
		}
	}
}

func TestEveryCatalogCommandIsRouted(t *testing.T) {
	catalog := make(map[string]bool)
	for _, command := range apadminapp.CatalogCommands {
		catalog[command] = true
		if kind, ok := productionSubcommands[command]; !ok || kind != productionCatalog {
			t.Errorf("catalog command %q is not routed to catalog dispatch (kind %d, routed %t)", command, kind, ok)
		}
	}
	for command, kind := range productionSubcommands {
		if kind == productionCatalog && !catalog[command] {
			t.Errorf("command %q routes to catalog dispatch but apadminapp.Catalog does not list it", command)
		}
	}
}

// A command run in a session with the signer exits with 2 for arguments that
// are no command, before it looks for the signer, and with 1 when it fails,
// and says why on stderr.
func TestSessionCommandExitCodes(t *testing.T) {
	t.Setenv("APSIGNER_PASSPHRASE", "passphrase")
	unreachable := adminBatchGlobalOptions{ipcPath: filepath.Join(t.TempDir(), "no.sock"), ipcPathPassed: true}
	type command func(context.Context, []string, adminBatchGlobalOptions, adminBatchStreams) int
	for name, run := range map[string]command{"inspect": runInspectCommand, "changes": runChangesCommand} {
		for _, tc := range []struct {
			args []string
			code int
			want string
		}{
			{[]string{"--no-such-flag"}, 2, "usage: apadmin " + name},
			{[]string{""}, 2, "usage: apadmin " + name},
			{map[string][]string{"changes": {"list"}}[name], 1, "no.sock"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, unreachable, adminBatchStreams{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
			if code != tc.code || !strings.HasPrefix(stderr.String(), "apadmin: ") || !strings.Contains(stderr.String(), tc.want) || stdout.Len() != 0 {
				t.Errorf("%s %q: code %d, stderr %q, stdout %q", name, tc.args, code, stderr.String(), stdout.String())
			}
		}
	}
}
