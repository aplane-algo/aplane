// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Command apdeploy is the client an assistant, or a person, uses to build
// signer and cosigner networks from empty nodes. It reaches a node only over
// SSH, with its own key enrolled there in the agent role, and is never an
// admin. This package parses the command line and renders results; the
// workflows are internal/apdeployapp's.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/clientlog"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/internal/version"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// dataDirEnv names the credential directory when -d does not.
const dataDirEnv = "APDEPLOY_DATA"

// clientDataDir is the credential directory's name in the client data root,
// where it is when neither -d nor dataDirEnv names one.
const clientDataDir = "apdeploy"

// synopses are each command's usage line.
var synopses = map[string]string{
	"init":       "apdeploy [-d DIR] init",
	"node":       "apdeploy [-d DIR] node add NAME ssh://host[:port] | node remove NAME | node list",
	"enroll":     "apdeploy [-d DIR] enroll NAME [--label TEXT]",
	"status":     "apdeploy [-d DIR] status [NAME]",
	"keys":       "apdeploy [-d DIR] keys NODE [--json]",
	"keytypes":   "apdeploy [-d DIR] keytypes NODE [--json]",
	"references": "apdeploy [-d DIR] references NODE [--json]",
	"deployment": "apdeploy [-d DIR] deployment plan|apply|status FILE [--json] [--write-resolved PATH, for status]",
	"chat":       "apdeploy [-d DIR] [-client-data DIR] chat --workspace DIR [--plain] [--max-spend AMOUNT]",
	"change":     "apdeploy [-d DIR] change list NODE [--cursor CURSOR] [--json] | change withdraw NODE ID",
	"policy": "apdeploy policy check FILE POLICY [--json] | policy explain FILE POLICY | policy try FILE POLICY --from ADDR --to ADDR|self --network NAME [...] | " +
		"[-d DIR] policy context NODE [--json] | [-d DIR] policy template NODE [--json] | policy template --role signer|cosigner [--json]",
}

func main() {
	clientlog.Install(clientlog.StartLevel(slog.LevelWarn), clientlog.WriterSink(os.Stderr))
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := newFlagSet("apdeploy", stderr)
	dataDir := flags.String("d", "", "credential directory")
	clientData := flags.String("client-data", "", "the client data directory, as apshell's: its plugins and the credential directory's default")
	printVersion := flags.Bool("version", false, "print the version")
	mcp := flags.Bool("mcp", false, "serve an assistant over MCP on stdin and stdout")
	workspace := flags.String("workspace", "", "with --mcp: the directory the assistant's files are in")
	if err := flags.Parse(args); err != nil {
		return parseExit(err)
	}
	if *printVersion {
		writef(stdout, "apdeploy %s\n", version.String())
		return exitOK
	}
	var command func(dir string) int
	switch {
	case *mcp && *workspace != "" && flags.NArg() == 0:
		command = func(dir string) int { return runMCP(ctx, dir, *workspace, stdin, stdout, stderr) }
	case *mcp || *workspace != "":
		writeln(stderr, "usage: apdeploy [-d DIR] --mcp --workspace DIR")
		return exitUsage
	case flags.NArg() == 0:
		usage(stderr)
		return exitUsage
	case flags.Arg(0) == "help":
		usage(stdout)
		return exitOK
	case flags.Arg(0) == "policy":
		command, offline, code, ok := parsePolicy(ctx, flags.Args()[1:], stdout, stderr)
		if !ok {
			return code
		}
		if offline {
			// It reads the files it is given, and no credential directory.
			return command("")
		}
		return inCredentialDirectory(*dataDir, *clientData, command, stderr)
	case flags.Arg(0) == "chat":
		var code int
		var ok bool
		if command, code, ok = parseChat(ctx, config.GetClientDataDir(*clientData), flags.Args()[1:], stdin, stdout, stderr); !ok {
			return code
		}
	default:
		var code int
		var ok bool
		if command, code, ok = parseCommand(ctx, flags.Arg(0), flags.Args()[1:], stdin, stdout, stderr); !ok {
			return code
		}
	}
	return inCredentialDirectory(*dataDir, *clientData, command, stderr)
}

// inCredentialDirectory runs command in the credential directory: dir, or
// the one the environment names, or the one in the client data root.
func inCredentialDirectory(dir, clientData string, command func(dir string) int, stderr io.Writer) int {
	if dir == "" {
		dir = os.Getenv(dataDirEnv)
	}
	if root := config.GetClientDataDir(clientData); dir == "" && root != "" {
		dir = filepath.Join(root, clientDataDir)
	}
	if dir == "" {
		writef(stderr, "apdeploy: no credential directory: use -d DIR, set %s, or give the client data directory with -client-data DIR or APCLIENT_DATA\n", dataDirEnv)
		return exitUsage
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return fail(stderr, err)
	}
	return command(dir)
}

// parseCommand parses a command's arguments, before the credential
// directory is looked for, and returns what runs the command in it. It
// reports false, with the code to exit with, when parsing ends the run: 0
// after -h, which prints apdeploy's usage as it does for apdeploy -h.
func parseCommand(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) (func(dir string) int, int, bool) {
	synopsis, known := synopses[name]
	if !known {
		writef(stderr, "apdeploy: unknown command %q\n", name)
		usage(stderr)
		return nil, exitUsage, false
	}
	flags := newFlagSet("apdeploy "+name, stderr)
	var label *string
	if name == "enroll" {
		label = flags.String("label", "", "label the operator sees with the request")
	}
	var writeResolved, cursor *string
	switch name {
	case "deployment":
		writeResolved = flags.String("write-resolved", "", "status: write the resolved manifest, a new file beside FILE")
	case "change":
		cursor = flags.String("cursor", "", "list: the next page, after the one that gave this cursor")
	}
	var asJSON *bool
	switch name {
	case "deployment", "change", "keys", "keytypes", "references":
		asJSON = flags.Bool("json", false, "print the result as JSON")
	}
	operands, code, ok := parseOperands(flags, args)
	if !ok {
		return nil, code, false
	}
	switch {
	case name == "init" && len(operands) == 0:
		return func(dir string) int { return runInit(dir, stdout, stderr) }, exitOK, true
	case name == "node" && len(operands) == 3 && operands[0] == "add":
		return func(dir string) int {
			return runNodeAdd(ctx, dir, operands[1], operands[2], stdin, stdout, stderr)
		}, exitOK, true
	case name == "node" && len(operands) == 2 && operands[0] == "remove":
		return func(dir string) int { return runNodeRemove(dir, operands[1], stdout, stderr) }, exitOK, true
	case name == "node" && len(operands) == 1 && operands[0] == "list":
		return func(dir string) int { return runNodeList(dir, stdout, stderr) }, exitOK, true
	case name == "enroll" && len(operands) == 1:
		return func(dir string) int { return runEnroll(ctx, dir, operands[0], *label, stdout, stderr) }, exitOK, true
	case name == "status" && len(operands) <= 1:
		return func(dir string) int { return runStatus(ctx, dir, operands, stdout, stderr) }, exitOK, true
	case name == "change" && len(operands) == 2 && operands[0] == "list":
		return func(dir string) int {
			return runChangeList(ctx, dir, apdeployapp.ChangesRequest{Node: operands[1], Cursor: *cursor}, *asJSON, stdout, stderr)
		}, exitOK, true
	case name == "change" && len(operands) == 3 && operands[0] == "withdraw" && *cursor == "" && !*asJSON:
		return func(dir string) int { return runChangeWithdraw(ctx, dir, operands[1], operands[2], stdout, stderr) }, exitOK, true
	case (name == "keys" || name == "keytypes" || name == "references") && len(operands) == 1:
		return readCommand(ctx, name, operands[0], *asJSON, stdout, stderr), exitOK, true
	case name == "deployment" && len(operands) == 2 && operands[0] == "status":
		return func(dir string) int {
			return runDeploymentStatus(ctx, dir, operands[1], *writeResolved, *asJSON, stdout, stderr)
		}, exitOK, true
	case name == "deployment" && *writeResolved != "":
	case name == "deployment" && len(operands) == 2 && operands[0] == "plan":
		return func(dir string) int { return runPlan(ctx, dir, operands[1], *asJSON, stdout, stderr) }, exitOK, true
	case name == "deployment" && len(operands) == 2 && operands[0] == "apply":
		return func(dir string) int { return runApply(ctx, dir, operands[1], *asJSON, stdout, stderr) }, exitOK, true
	}
	writeln(stderr, "usage: "+synopsis)
	return nil, exitUsage, false
}

// parseChat parses chat's arguments; clientData is the client data root,
// where its model provider plugin is.
func parseChat(ctx context.Context, clientData string, args []string, stdin io.Reader, stdout, stderr io.Writer) (func(dir string) int, int, bool) {
	flags := newFlagSet("apdeploy chat", stderr)
	options := chatOptions{clientData: clientData}
	flags.StringVar(&options.workspace, "workspace", "", "the directory the model's files are in")
	flags.BoolVar(&options.plain, "plain", false, "talk line by line, without the window")
	flags.StringVar(&options.maxSpend, "max-spend", apdeployapp.DefaultChatSpend, "the most the session's model turns may cost, in the payer's units")
	operands, code, ok := parseOperands(flags, args)
	if !ok {
		return nil, code, false
	}
	if len(operands) > 0 || options.workspace == "" {
		writeln(stderr, "usage: "+synopses["chat"])
		return nil, exitUsage, false
	}
	return func(dir string) int { return runChat(ctx, dir, options, stdin, stdout, stderr) }, exitOK, true
}

// newFlagSet is a flag set whose -h prints apdeploy's usage.
func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { usage(stderr) }
	return flags
}

// parseOperands parses args with flags, which may come before, between or
// after a command's operands, and returns the operands. It reports false
// when parsing ends the run, with the code to exit with.
func parseOperands(flags *flag.FlagSet, args []string) ([]string, int, bool) {
	var operands []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, parseExit(err), false
		}
		if flags.NArg() == 0 {
			return operands, exitOK, true
		}
		operands = append(operands, flags.Arg(0))
		args = flags.Args()[1:]
	}
}

// parseExit is the exit code for a flag parse error: -h asked for the usage
// the flag set printed.
func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return exitUsage
}

func usage(w io.Writer) {
	writes(w, `Usage:
  apdeploy [-d DIR] init
  apdeploy [-d DIR] node add NAME ssh://host[:port]
  apdeploy [-d DIR] node remove NAME
  apdeploy [-d DIR] node list
  apdeploy [-d DIR] enroll NAME [--label TEXT]
  apdeploy [-d DIR] status [NAME]
  apdeploy [-d DIR] keys NODE [--json]
  apdeploy [-d DIR] keytypes NODE [--json]
  apdeploy [-d DIR] references NODE [--json]
  apdeploy [-d DIR] deployment plan FILE [--json]
  apdeploy [-d DIR] deployment apply FILE [--json]
  apdeploy [-d DIR] deployment status FILE [--write-resolved PATH] [--json]
  apdeploy [-d DIR] change list NODE [--cursor CURSOR] [--json]
  apdeploy [-d DIR] change withdraw NODE ID
  apdeploy policy check FILE POLICY [--json]
  apdeploy policy explain FILE POLICY
  apdeploy policy try FILE POLICY --from ADDR --to ADDR|self --network NAME
                 [--amount N] [--asset-id ID] [--fee N] [--close-to ADDR]
                 [--clawback-from ADDR] [--rekey-to ADDR [--rekey-held]]
                 [--answer CHECK-ID=FILE]... [--json]
  apdeploy [-d DIR] policy context NODE [--json]
  apdeploy [-d DIR] policy template NODE [--json]
  apdeploy policy template --role signer|cosigner [--json]
  apdeploy [-d DIR] --mcp --workspace WORKSPACE
  apdeploy [-d DIR] [-client-data CLIENT] chat --workspace WORKSPACE [--plain]
                 [--max-spend AMOUNT]
  apdeploy --version

DIR is the agent's credential directory, or $APDEPLOY_DATA, or else the
apdeploy directory in the client data directory: its SSH key, the host keys
of its nodes, and the nodes it knows. It must be 0700, and only init accepts
it otherwise, narrowing it. CLIENT is the client data directory apshell uses,
or $APCLIENT_DATA: its plugins.yaml, plugins.available and plugin-state.

  init     create the directory and the agent's SSH key, or show the key
           there already, and write the key's public half to
           id_ed25519.pub. Its fingerprint is what each node's operator
           compares before enrolling the agent.
  node     add a node under a NAME of your choosing: apdeploy connects once,
           shows the node's host key for you to compare with its operator,
           and pins it. No other command trusts a new host key. remove
           forgets the node and its pinned host key; to pin a changed one,
           check it with the operator, then remove the node and add it
           again. list shows the nodes added.
  enroll   ask the node to enroll this agent's key as an agent. The node
           queues the request and answers at once, pending, and its
           operator approves it later in apadmin: status shows when they
           have. A node that has not answered in 60 seconds is given up
           on. The default label is apdeploy-<hostname>.
  status   read each node's status, or NAME's: its role, whether it is
           locked, the role it holds this agent's key in, and how the
           agent's changes take effect there (review or direct).
           Exit 1 when a node cannot be read or does not hold the key as
           an agent's.
  keys     list the keys NODE shows: each one's selector (an address on a
           signer, a Witness Key ID on a cosigner), label, type and the
           principal that generated it. --json gives each key's public
           facts too, as list_keys does.
  keytypes list the key types NODE can generate, with the parameters each
           takes; --json in full, as list_keytypes does.
  references
           list the cosigner references of the signer NODE: the witness
           keys an account on it can embed, each under a name.
  deployment plan
           read the deployment FILE, every file it names in FILE's
           directory, and every node it uses, and show what apply would
           do: each operation matched, to create or propose, waiting,
           blocked or in conflict, and the agent's open changes the file
           does not ask for. It writes nothing. --json prints the plan as
           JSON. Exit 1 when an operation is blocked or in conflict, or an
           open change would undo what is in place or is for something
           the file does not ask for, 2 when the file is invalid.
  deployment apply
           carry that plan out: generate the keys the nodes lack, file
           references, assets and policies as changes, and withdraw the
           agent's own pending policies changes that ask for something
           else for a key the file gives a policy. It shows what it
           wrote, what waits, and who acts next. A node's operator
           reviews each change in apadmin, or under agent_changes direct
           the node applies it at once. Run apply again once they have:
           it goes on from what the nodes hold, so it is safe to repeat
           after any failure. It writes nothing while an operation is in
           conflict, never rekeys an account, and does not read whether
           one was rekeyed: deployment status does. Exit 0 when the
           deployment is in place, or waits for others or for apply to be
           run again, 1 when an operation is blocked or in conflict, the
           run was interrupted, or another apply, or a node add or
           remove, with the same credentials is running, 2 when the file
           is invalid.
  deployment status
           say where the deployment stands: converged, pending, blocked or
           conflict. It reads what plan reads and, for each account the
           file rekeys, its authorizer as the node's algod gives it. It
           shows what each node holds, for its operator to compare, and
           once everything but the rekeys is in place, what is left to
           people, in order, with the apshell commands for each rekey,
           but for one that would undo what looks like a recovery.
           It writes nothing on a node. --write-resolved writes the file
           with every key pinned to PATH, a new <name>.resolved.yaml
           beside FILE, once the deployment is converged. Exit 0 when it
           is converged or pending, 1 when it is blocked or in conflict
           or the resolved manifest was not written, 2 when the file or
           PATH is invalid.
  change list
           list the changes this agent filed on NODE, newest first, a page
           at a time: the open ones, and for a while those that ended, with
           the operator's reason. --cursor reads the page after the one
           that printed it.
  change withdraw
           withdraw the agent's own pending change ID on the node NODE, a
           name node list shows, and show what it was for. Changes the
           operator decided, or the node is applying, stay as they are.
  policy   check, explain or try the policy file POLICY, offline, as the
           deployment FILE names it: each @node.label in it stands for that
           key, a pinned key for its selector, and one not yet made for a
           stand-in, as plan checks it. The output names the key again.
           appolicy cannot read these files. It reads FILE and the files it
           names, POLICY among them, in FILE's directory, and each
           --answer FILE wherever it is, as appolicy try does; no node or
           credential directory.
           check gives the document's errors and warnings, against the
           built-in networks and assets only: plan checks it against its node.
           explain says what the document allows. try says what it decides
           for one transaction, as appolicy try does; an address may be
           @node.label too, and an amount is in base units. Exit 1 when check
           finds an error, or the file is no policy document, 2 for bad
           input.
           context and template read a node instead, and no file: context
           says what NODE evaluates policy with, its role, its networks and
           the chain each names, and its ASA set; template prints NODE's
           default document, or with --role the default APlane ships for
           that role, which reads no node, to start a draft from.
  --mcp    serve these workflows to an assistant, over MCP on stdin and
           stdout, until it disconnects. It can do what plan, apply, status
           and change withdraw do, read and write the deployment files in
           WORKSPACE, and generate a key or file a change on its own. It
           cannot make the key, add or remove a node, or enroll: a person
           does that first. Give it a directory of its own with nothing
           else in it: it can read and replace any .yaml, .yml or .json
           file there, but a resolved manifest. WORKSPACE and DIR may not
           be inside one another.
  chat     talk with a model about the nodes, in a chat window, through the
           first model provider plugin CLIENT's plugins.yaml enables. The
           model has the tools --mcp serves, over WORKSPACE, and no
           plugin's commands: it acts as this agent and never signs. You
           agree first to what leaves this machine: everything the model
           reads. Each of your messages is one ask of the provider; with a
           payer, the chat ends once its turns cost AMOUNT (1), in the
           payer's units. --plain, or a stdin or stdout that is no
           terminal, talks line by line instead. Ctrl-C cancels a turn,
           ctrl-d or exit leaves; /help lists the commands. The
           conversation is kept in memory only, and /save writes it to the
           workspace. A provider runs for one host at a time: close the
           apshell, or the other chat, that runs it.
`)
}

func runInit(dir string, stdout, stderr io.Writer) int {
	result, err := apdeployapp.Init(dir)
	// The narrowing is done even when init then fails, so it is told first.
	if result.Narrowed {
		warnNarrowed(stderr, dir, result.PreviousMode, err == nil)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if result.PublicKeyReplaced {
		writeln(stderr, "id_ed25519.pub held another key or other text: init wrote the key's public half over it.")
	}
	if result.Created {
		writef(stdout, "Created the agent's SSH key in %s\n", termsafe.Line(dir))
	} else {
		writef(stdout, "The agent's SSH key is already in %s\n", termsafe.Line(dir))
	}
	writef(stdout, "Fingerprint  %s\n", result.Fingerprint)
	writef(stdout, "Public key   %s\n", result.PublicKey)
	return exitOK
}

// warnNarrowed reports that init narrowed the directory. Group or other
// write bits let another user replace its files meanwhile; init writes
// id_ed25519.pub again when it finishes, so that file needs checking only
// when it did not.
func warnNarrowed(stderr io.Writer, dir string, previous os.FileMode, finished bool) {
	writef(stderr, "Narrowed %s from %04o to 0700.\n", termsafe.Line(dir), previous)
	if previous&0o022 == 0 {
		return
	}
	if finished {
		writeln(stderr, "Another user could have changed its files meanwhile: check known_hosts and nodes.yaml. init wrote id_ed25519.pub again from the key.")
		return
	}
	writeln(stderr, "Another user could have changed its files meanwhile: check id_ed25519.pub, known_hosts and nodes.yaml.")
}

// runNodeAdd adds a node. A node URL, like a name, is printed unescaped:
// parseNode admits only a host safe to show.
func runNodeAdd(ctx context.Context, dir, name, url string, stdin io.Reader, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	result, err := agent.AddNode(ctx, apdeployapp.AddNodeRequest{Name: name, URL: url}, hostKeyPrompt(stdin, stderr))
	if err != nil {
		return fail(stderr, err)
	}
	writef(stdout, "Added %s  %s\n", result.Node.Name, result.Node.URL)
	if result.Pinned {
		writef(stdout, "Pinned its host key %s\n", result.HostKeyFingerprint)
	} else {
		writef(stdout, "Its host key %s was pinned already\n", result.HostKeyFingerprint)
	}
	if result.NotDurable {
		writeln(stderr, "warning: nodes.yaml holds the node, but syncing it to disk failed: a crash could lose it")
	}
	return exitOK
}

// hostKeyPrompt asks whether to trust a host key node add has not seen. The
// prompt goes to stderr and the answer comes from stdin; anything but yes,
// an unreadable answer included, refuses the key. host is the node's host
// and port, which parseNode admits only in a form safe to show.
func hostKeyPrompt(stdin io.Reader, stderr io.Writer) sshtunnel.HostKeyApprovalHandler {
	answers := bufio.NewReader(stdin)
	return func(host, fingerprint string) (bool, error) {
		writef(stderr, "No host key is pinned for %s.\n", host)
		writef(stderr, "Its host key is %s.\n", fingerprint)
		writeln(stderr, "Compare it with the node's operator before you trust it.")
		writeln(stderr, sshtunnel.HostKeyApprovalTimeoutNotice())
		writes(stderr, "Trust this host key? [y/N]: ")
		answer, _ := answers.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
			return true, nil
		}
		return false, nil
	}
}

// runNodeRemove removes a node.
func runNodeRemove(dir, name string, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	result, err := agent.RemoveNode(name)
	if err != nil {
		return fail(stderr, err)
	}
	writef(stdout, "Removed %s  %s\n", result.Node.Name, result.Node.URL)
	for _, fingerprint := range result.HostKeys {
		writef(stdout, "Its host key %s is no longer pinned\n", fingerprint)
	}
	writeln(stdout, "The node may still enroll this agent's key: its operator revokes it in apadmin.")
	if result.NotDurable {
		writeln(stderr, "warning: the node is removed, but syncing nodes.yaml to disk failed: a crash could bring it back")
	}
	return exitOK
}

func runNodeList(dir string, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	nodes, err := agent.Nodes()
	if err != nil {
		return fail(stderr, err)
	}
	if len(nodes) == 0 {
		writeln(stdout, "No nodes: add one with apdeploy node add NAME ssh://host[:port]")
		return exitOK
	}
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, node := range nodes {
		writef(table, "%s\t%s\n", node.Name, node.URL)
	}
	_ = table.Flush()
	return exitOK
}

// runEnroll asks a node to enroll the agent. The label is printed
// unescaped: a node admits only printable ASCII, so one the request carried
// is.
func runEnroll(ctx context.Context, dir, name, label string, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	result, err := agent.Enroll(ctx, apdeployapp.EnrollRequest{Node: name, Label: label})
	if err != nil {
		return fail(stderr, err)
	}
	if !result.Pending {
		writef(stdout, "enrolled %s\n", result.Fingerprint)
		return exitOK
	}
	writef(stdout, "pending %s\n", result.Fingerprint)
	writef(stdout, "The operator of %s compares this whole fingerprint with the request labelled %s in apadmin before approving it.\n",
		result.Node, result.Label)
	return exitOK
}

func runStatus(ctx context.Context, dir string, operands []string, stdout, stderr io.Writer) int {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	var req apdeployapp.StatusRequest
	if len(operands) == 1 {
		req.Node = operands[0]
	}
	result, err := agent.Status(ctx, req)
	if err != nil {
		return fail(stderr, err)
	}
	if len(result.Nodes) == 0 {
		writeln(stdout, "No nodes: add one with apdeploy node add NAME ssh://host[:port]")
		return exitOK
	}
	return renderStatus(stdout, result)
}

// renderStatus writes a row per node and, below the rows, why each node
// that is not ok is not. It returns exitFailed when one is not.
func renderStatus(stdout io.Writer, result apdeployapp.StatusResult) int {
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	writeln(table, "NODE\tSTATUS\tNODE ROLE\tSTATE\tAGENT ROLE\tCHANGES")
	var problems []string
	for _, node := range result.Nodes {
		writef(table, "%s\t%s\t%s\t%s\t%s\t%s\n", node.Node, node.Code,
			field(node.NodeRole), field(node.State), field(node.Role), field(node.AgentChanges))
		if problem := statusProblem(node); problem != "" {
			problems = append(problems, node.Node+": "+problem)
		}
	}
	_ = table.Flush()
	for _, problem := range problems {
		writeln(stdout, problem)
	}
	if len(problems) > 0 {
		return exitFailed
	}
	return exitOK
}

// field is a value the node sent, escaped, or "-" when it sent none.
func field(value string) string {
	if value == "" {
		return "-"
	}
	return termsafe.Line(value)
}

func statusProblem(node apdeployapp.NodeStatus) string {
	switch node.Code {
	case apdeployapp.NodeOK:
		return ""
	case apdeployapp.NodeNotAgent:
		return "the node holds this agent's key in the " + field(node.Role) + " role, not as an agent's"
	case apdeployapp.NodeNotEnrolled:
		return "the node refuses this agent's key: its enrollment is pending, rejected or revoked"
	case apdeployapp.NodeHostKeyMismatch:
		return "the node's host key is not the one pinned, which may be an interception: ask its operator"
	}
	return termsafe.Line(node.Detail)
}

// fail reports err and returns its exit code: a node name or URL the
// caller gave that is refused, a change ID that is none, a deployment file
// that is invalid, a path outside its workspace, and a policy command's
// arguments that are refused are usage errors. A
// deployment's problems are listed one a line.
func fail(stderr io.Writer, err error) int {
	var invalid *deployment.Error
	if errors.As(err, &invalid) {
		writeln(stderr, "apdeploy: invalid deployment:")
		for _, problem := range invalid.Problems {
			writef(stderr, "  %s: %s (%s)\n", termsafe.Line(problem.Path), termsafe.Line(problem.Detail), problem.Code)
		}
		return exitUsage
	}
	writef(stderr, "apdeploy: %s\n", termsafe.Line(err.Error()))
	if errors.Is(err, apdeployapp.ErrInvalidNode) || errors.Is(err, apdeployapp.ErrWorkspace) || errors.Is(err, apdeployapp.ErrInvalidChangeID) ||
		errors.Is(err, apdeployapp.ErrInvalidArgument) {
		return exitUsage
	}
	return exitFailed
}

// writef, writeln and writes write to an output stream. There is nothing
// useful to do when the terminal or a pipe refuses output, so the error is
// dropped.
func writef(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func writeln(w io.Writer, s string) { _, _ = fmt.Fprintln(w, s) }

func writes(w io.Writer, s string) { _, _ = fmt.Fprint(w, s) }
