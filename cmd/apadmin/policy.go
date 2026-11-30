// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	signerbootstrap "github.com/aplane-algo/aplane/internal/bootstrap/signer"
	"github.com/aplane-algo/aplane/internal/signerapp/policycmd"
)

func runPolicyCommand(ctx context.Context, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	command, rescue, err := parsePolicyCommand(args, streams.stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		printBatchError(streams.stderr, err)
		return 2
	}
	command.DataDir = globals.dataDir
	ioStreams := policycmd.Streams{Stdin: streams.stdin, Stdout: streams.stdout, Stderr: streams.stderr}

	// template --embedded, --preset, and --list-presets print apadmin's own
	// text: no store, socket, data directory, or passphrase takes part, so
	// none is resolved. Every other template form prints the node's own
	// default and needs the node. The runners take only node commands.
	if command.NeedsNoNode() {
		if err := policycmd.WriteOfflineTemplate(command, ioStreams); err != nil {
			printBatchError(streams.stderr, err)
			return 1
		}
		return 0
	}

	if rescue {
		if globals.ipcPathPassed {
			printBatchError(streams.stderr, fmt.Errorf("policy rescue cannot use --ipc-path"))
			return 2
		}
		dataDir, err := signerbootstrap.ResolveDataDir(globals.dataDir)
		if err != nil {
			printBatchError(streams.stderr, err)
			return 1
		}
		command.DataDir = dataDir
		if err := (policycmd.RescueRunner{}).Run(ctx, command, ioStreams); err != nil {
			printBatchError(streams.stderr, err)
			return 1
		}
		return 0
	}

	session, err := selectAdminTransport(globals)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	if err := (policycmd.OnlineRunner{Session: session}).Run(ctx, command, ioStreams); err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	return 0
}

func parsePolicyCommand(args []string, stderr io.Writer) (policycmd.Command, bool, error) {
	var command policycmd.Command
	rescue := false
	if len(args) > 0 && args[0] == "rescue" {
		rescue = true
		args = args[1:]
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, err := policycmd.ParseVerb(args[0])
		if err != nil {
			return command, rescue, err
		}
		command.Verb = verb
		args = args[1:]
	}
	// A preset action comes before its flags: preset save --replace NAME FILE.
	var presetAction []string
	if command.Verb == policycmd.VerbPreset && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		presetAction, args = args[:1], args[1:]
	}
	fs := flag.NewFlagSet("apadmin policy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := ""
	if rescue {
		mode = " rescue"
	}
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, `Usage: apadmin [GLOBAL FLAGS] policy%s VERB [ARGS]

Verbs:
  status            list the node's default policy and each held key's coverage
  export [--key K]  write one policy document exactly as stored: the node
                    default, or key K's own policy
  export --all DIR  write every policy document exactly as stored into the
                    new or empty directory DIR, with the node's policy
                    context in DIR/.appolicy/node.json, for appolicy
  check FILE...     validate policy files against the node
  diff FILE...|-    describe how policy files differ from the policy that
                    governs each key now
  apply FILE...|-   check, show the diff, confirm, then replace documents in one commit
  remove K...       show the diff, confirm, then delete keys' own policies;
                    the keys follow the node default
  template [--key K]
                    write the node's current default policy as the starting
                    document for key K (or annotated as the default itself)
  template --embedded signer|cosigner [--key K]
                    write the shipped default for that role instead
  template [--role signer|cosigner] --preset NAME [--key K]
                    write a preset: a starting policy for one common
                    intent (see --list-presets). --role picks the role's
                    presets; without it, the cosigner presets
  template [--role signer|cosigner] --list-presets
                    list the presets for the role (cosigner by default)
                    The --embedded, --preset, and --list-presets forms need
                    no node and no passphrase.
  preset list       list the node's own presets: documents saved as
                    starting text beside the built-in ones
  preset show NAME  write one of them
  preset save [--replace] NAME FILE
                    save the default policy FILE as the preset NAME, or
                    with --replace replace the node's preset of that name
  preset delete NAME
                    delete a preset; a document started from a preset is a
                    copy and never changes with it
  preset clear      delete every preset without reading them: the repair
                    when they no longer authenticate

apply and remove ask for confirmation on the terminal; --yes skips it.
Flags come before the files or keys; a file whose name starts with "-"
follows --.

Files from an export carry its context: check, diff and apply first compare
the node with it and refuse when the node's policy, ASA set or network map
changed since the export. Export again and carry the edits over.
--node-context FILE names the context to compare instead; --no-node-context
compares none.

Each file is one document and names it in its "key" field: "default" for the
node default, or the key it governs (an address on a signer node, a Witness
Key ID on a cosigner node). apply leaves documents for other keys unchanged.
A key with no policy of its own follows the node default. Policy files may
carry // and /* */ comments, which apadmin removes before the document
reaches the node.

Online commands authenticate and unlock before policy access; local IPC may use
APSIGNER_PASSPHRASE. IPC commands may read one passphrase line from stdin.
When applying policy from stdin, use APSIGNER_PASSPHRASE or a controlling terminal
so the policy document and passphrase stay separate.
Policy rescue commands access the store directly, require a stopped daemon for
apply and remove, and reject --ipc-path.

`, mode)
	}
	key := fs.String("key", "", "key whose own document to export, or to name in a template (default: the node default)")
	embedded := fs.String("embedded", "", "template only: write the shipped default for this node role (signer or cosigner) instead of the node's own")
	preset := fs.String("preset", "", "template only: write this preset instead of the node's default (see --list-presets)")
	listPresets := fs.Bool("list-presets", false, "template only: list the presets for --role")
	presetRole := fs.String("role", "", "template --preset and --list-presets only: the role whose presets to use, signer or cosigner (default cosigner)")
	yes := fs.Bool("yes", false, "apply or remove without asking for confirmation")
	replace := fs.Bool("replace", false, "preset save only: replace the node's preset of that name")
	all := fs.String("all", "", "export only: write every document and the node's context into this new or empty directory")
	nodeContext := fs.String("node-context", "", "check, diff and apply: compare the node with this export context instead of the one beside the files")
	noNodeContext := fs.Bool("no-node-context", false, "check, diff and apply: compare the node with no export context, even for files from an export")
	if err := fs.Parse(args); err != nil {
		return command, rescue, err
	}
	if command.Verb == "" {
		return command, rescue, fmt.Errorf("policy requires a verb: status, export, check, diff, apply, remove, template, or preset")
	}
	operands, err := policyOperands(fs, args)
	if err != nil {
		// Refused as the flag package refuses a flag: the error, then the
		// usage.
		_, _ = fmt.Fprintln(stderr, err)
		fs.Usage()
		return command, rescue, err
	}
	command.Key = *key
	command.Embedded = *embedded
	command.Preset = *preset
	command.ListPresets = *listPresets
	command.PresetRole = *presetRole
	command.Yes = *yes
	command.ExportDir = *all
	command.NodeContext = *nodeContext
	command.NoNodeContext = *noNodeContext
	command.Replace = *replace
	command.Args = append(presetAction, operands...)
	if rescue && command.Verb == policycmd.VerbPreset {
		return command, rescue, fmt.Errorf("policy presets need a running signer; policy rescue has none")
	}
	// The one validation of the command: the runners and
	// WriteOfflineTemplate take it as given.
	if err := command.Validate(); err != nil {
		return command, rescue, err
	}
	return command, rescue, nil
}

// policyOperands is the files or keys that follow the flags parsed from
// parsed. The flag package stops at the first of them, so a flag after one
// would be read as a file or key name; it is refused instead, before any
// passphrase prompt or connection. A lone "-" is stdin, and every argument
// after "--" is a file or key as given, so a file whose name starts with "-"
// follows "--".
func policyOperands(fs *flag.FlagSet, parsed []string) ([]string, error) {
	rest := fs.Args()
	// Parsing ended at "--" when the argument before the rest is one.
	literal := len(rest) < len(parsed) && parsed[len(parsed)-len(rest)-1] == "--"
	operands := make([]string, 0, len(rest))
	for _, arg := range rest {
		switch {
		case literal || arg == "-" || !strings.HasPrefix(arg, "-"):
			operands = append(operands, arg)
		case arg == "--":
			literal = true
		default:
			name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if fs.Lookup(name) != nil {
				return nil, fmt.Errorf("flag -%s must come before the policy files or keys", name)
			}
			return nil, fmt.Errorf("flag provided but not defined: -%s", name)
		}
	}
	return operands, nil
}
