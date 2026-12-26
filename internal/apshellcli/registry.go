// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Command registry initialization

import (
	"fmt"

	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/config"
)

// mustRegister registers a command and panics if there's an error.
// Used during initialization where registration errors are programming bugs.
func mustRegister(registry *command.Registry, cmd *command.Command) {
	if cmd.Automation.Disposition == command.AutomationUnspecified {
		policy, ok := builtInAutomationPolicies[cmd.Name]
		if !ok {
			panic(fmt.Sprintf("command %q has no automation policy", cmd.Name))
		}
		cmd.Automation = policy
	}
	if err := registry.Register(cmd); err != nil {
		panic(fmt.Sprintf("failed to register command %q: %v", cmd.Name, err))
	}
}

var builtInAutomationPolicies = map[string]command.AutomationPolicy{
	"send":          command.StructuredAutomation,
	"sweep":         command.StructuredAutomation,
	"sign":          command.StructuredAutomation,
	"optin":         command.StructuredAutomation,
	"optout":        command.StructuredAutomation,
	"keyreg":        command.GuardedStructuredAutomation(guardAutomatedKeyreg),
	"close":         command.StructuredAutomation,
	"rotate":        command.StructuredAutomation,
	"balance":       command.StructuredAutomation,
	"holders":       command.StructuredAutomation,
	"participation": command.StructuredAutomation,
	"app":           command.StructuredAutomation,
	"alias":         command.StructuredAutomation,
	"validate":      command.StructuredAutomation,
	"sets":          command.StructuredAutomation,
	"rekey":         command.StructuredAutomation,
	"unrekey":       command.StructuredAutomation,
	"status":        command.StructuredAutomation,
	"accounts":      command.StructuredAutomation,
	"keys":          command.StructuredAutomation,
	"keytypes":      command.StructuredAutomation,
	"generate":      command.StructuredAutomation,
	"delete":        command.StructuredAutomation,
	"info":          command.StructuredAutomation,
	"plugins":       command.GuardedStructuredAutomation(guardAutomatedPlugins),
	"asa":           command.StructuredAutomation,
	"network":       command.StructuredAutomation,
	"write":         command.StructuredAutomation,
	"verbose":       command.StructuredAutomation,
	"loglevel":      command.StructuredAutomation,
	"simulate":      command.StructuredAutomation,
	"connect":       command.StructuredAutomation,
	"disconnect":    command.StructuredAutomation,
	"endpoints":     command.GuardedStructuredAutomation(guardAutomatedEndpoints),
	"cosigner":      command.BlockedAutomation("cosigner status is unavailable through MCP; use apshell directly"),
	"help":          command.BlockedAutomation("use the mcp_reference MCP tool instead"),
	"config":        command.BlockedAutomation("use the safe status command instead"),
	"script":        command.BlockedAutomation("issue commands individually or use the js MCP tool"),
	"js":            command.BlockedAutomation("use the js MCP tool instead"),
	"jssave":        command.BlockedAutomation("use the jssave MCP tool instead"),
	"jslist":        command.BlockedAutomation("use the jslist MCP tool instead"),
	"ask":           command.BlockedAutomation("ask needs a person at an interactive shell prompt"),
	"chat":          command.BlockedAutomation("chat opens a window for a person at an interactive shell prompt"),
	"deploy":        command.BlockedAutomation("deploy needs a person at an interactive shell prompt"),
	"enroll":        command.BlockedAutomation("client enrollment requires an interactive apshell session"),
	"clear":         command.BlockedAutomation("terminal clearing has no machine meaning"),
	"quit":          command.BlockedAutomation("Use MCP disconnect instead"),
}

// guardAutomatedEndpoints blocks the guided setup subcommand, which needs
// interactive host trust and an operator approval wait, and the creation of
// a signer endpoint, the default or another, from a URL: through MCP one comes
// only from an operator's exported envelope, by endpoints import. The other
// endpoints subcommands stay available.
func guardAutomatedEndpoints(args []string) error {
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "add":
		return fmt.Errorf("endpoints add is unavailable through MCP; use apshell directly")
	case "create":
		// Arguments that don't parse are left for the command to refuse.
		if req, err := parseEndpointCreateArgs(args[1:]); err == nil && req.Role != config.ClientEndpointRoleCosigner {
			return fmt.Errorf("endpoints create --role %s is unavailable through MCP; use endpoints import with the operator's envelope, or apshell directly", req.Role)
		}
	}
	return nil
}

// guardAutomatedPlugins blocks plugins enable and disable: which plugins run
// in apshell, and may ask the signer to sign, is for a person to decide.
func guardAutomatedPlugins(args []string) error {
	if len(args) > 0 && isPluginActivation(args[0]) {
		return fmt.Errorf("plugins %s is unavailable through MCP; use apshell directly", args[0])
	}
	return nil
}

func guardAutomatedKeyreg(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("keyreg paste mode not available via MCP — provide arguments directly (e.g., 'keyreg alice online')")
	}
	return nil
}

// initCommandRegistry initializes the command registry with all REPL commands
func (r *REPLState) initCommandRegistry() *command.Registry {
	registry := command.NewRegistry()

	// Transaction Commands
	mustRegister(registry, &command.Command{
		Name:        "send",
		Usage:       "send <amount> <asset> from <sender> to <receiver> [note=<text>] [fee=<microalgos>] [nowait] [atomic] [arg:[<account>:]<name>=<value>]",
		Description: "Send ALGO or ASA tokens. Use 'atomic' with @setname to send as atomic group",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdSend),
	})

	mustRegister(registry, &command.Command{
		Name:        "sweep",
		Usage:       "sweep <asset> [from [account1 account2 ...]] to <dest> [leaving <amount>] [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Sweep asset from accounts to destination (defaults to all signable accounts)",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdSweep),
	})

	mustRegister(registry, &command.Command{
		Name:        "sign",
		Usage:       "sign <file> [nowait]",
		Description: "Sign and submit transaction(s) from external file",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdSign),
	})

	mustRegister(registry, &command.Command{
		Name:        "optin",
		Usage:       "optin <asset> for <account> [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Opt into an ASA",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdOptin),
	})

	mustRegister(registry, &command.Command{
		Name:        "optout",
		Usage:       "optout <asset> from <account> [to <dest>] [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Opt out of an ASA. Requires 'to <dest>' if account holds balance",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdOptout),
	})

	mustRegister(registry, &command.Command{
		Name:        "keyreg",
		Usage:       "keyreg [<account> online|offline [votekey=<key>] [selkey=<key>] [sproofkey=<key>] [votefirst=<round>] [votelast=<round>] [keydilution=<n>] [eligible=true] [nowait] [arg:[<account>:]<name>=<value>]]",
		Description: "Mark account status for consensus participation, or enter paste mode with no arguments",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdKeyreg),
	})

	mustRegister(registry, &command.Command{
		Name:        "close",
		Usage:       "close <account> to <destination> [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Close account and send all ALGO to destination. Fails if account is online or has ASAs",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdClose),
	})

	mustRegister(registry, &command.Command{
		Name:        "rotate",
		Usage:       rotateUsage,
		Description: "Rotate a rotating account to its next stage with a 0-ALGO payment to itself, or show rotating accounts' authorizers and the signer's status",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdRotate),
	})

	mustRegister(registry, &command.Command{
		Name:        "balance",
		Aliases:     []string{"bal"},
		Usage:       "balance <account|@all|@signers|@set> [asa|algo]",
		Description: "Show balances for account(s) or sets",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdBalance),
		ArgSpecs: []cmdspec.ArgSpec{
			{Type: cmdspec.ArgTypeAddress},
			{Type: cmdspec.ArgTypeAsset},
		},
	})

	mustRegister(registry, &command.Command{
		Name:        "holders",
		Usage:       "holders [asa|algo]",
		Description: "Show accounts with non-zero balance",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdHolders),
		ArgSpecs: []cmdspec.ArgSpec{
			{Type: cmdspec.ArgTypeAsset},
		},
	})

	mustRegister(registry, &command.Command{
		Name:        "participation",
		Usage:       "participation <address>",
		Description: "Show detailed account participation status",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdParticipation),
	})

	mustRegister(registry, &command.Command{
		Name:        "app",
		Usage:       "app read info <app-id> | app read global <app-id> | app read local <app-id> <account> | app read box <app-id> <box-name> | app read boxes <app-id> | app deploy from <account> approval=<path>|approval-teal=<path>|approval-bin=<path> clear=<path>|clear-teal=<path>|clear-bin=<path> global-uint=<n> global-bytes=<n> local-uint=<n> local-bytes=<n> [extra-pages=<n>] ... [arg:[<account>:]<name>=<value>] | app call <app-id> <method> --abi <path> from <account> [--pay <microalgos>] ... | app call raw <app-id> from <account> [--pay <microalgos>] ...",
		Description: "Read Algorand application metadata/state, deploy applications from TEAL source or compiled programs, and submit ABI-backed or raw application call transactions",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdApp),
	})

	// Alias Management
	mustRegister(registry, &command.Command{
		Name:        "alias",
		Usage:       "alias list | alias <name> <address> | alias <name> | alias delete <name>",
		Description: "Manage address aliases",
		Category:    command.CategoryAlias,
		Handler:     command.NewInternalHandler(r.cmdAlias),
	})

	// Account Validation
	mustRegister(registry, &command.Command{
		Name:        "validate",
		Usage:       "validate <account> [arg:[<account>:]<name>=<value>]",
		Description: "Validate account signing by sending 0 ALGO to itself (works with sets: validate @setname)",
		Category:    command.CategoryTransaction,
		Handler:     command.NewInternalHandler(r.cmdValidate),
	})

	mustRegister(registry, &command.Command{
		Name:        "sets",
		Usage:       "sets list | sets <name> [<addr>...] | sets add <addr>... to <name> | sets remove <addr>... from <name> | sets delete <name>",
		Description: "Manage address sets (collections). Reference with @setname",
		Category:    command.CategoryAlias,
		Handler:     command.NewInternalHandler(r.cmdSets),
	})

	// Rekey Management
	mustRegister(registry, &command.Command{
		Name:        "rekey",
		Usage:       "rekey list | rekey refresh [<address|alias>] | rekey <account> to <signer> [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Query and manage account rekeying. Use 'rekey refresh' to rebuild auth cache",
		Category:    command.CategoryRekey,
		Handler:     command.NewInternalHandler(r.cmdRekey),
	})

	mustRegister(registry, &command.Command{
		Name:        "unrekey",
		Usage:       "unrekey <address|alias> [fee=<microalgos>] [nowait] [arg:[<account>:]<name>=<value>]",
		Description: "Rekey account back to itself",
		Category:    command.CategoryRekey,
		Handler:     command.NewInternalHandler(r.cmdUnrekey),
	})

	// Information
	mustRegister(registry, &command.Command{
		Name:        "help",
		Aliases:     []string{"h"},
		Usage:       "help [command]",
		Description: "Show help for commands",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdHelp),
	})

	mustRegister(registry, &command.Command{
		Name:        "status",
		Usage:       "status",
		Description: "Show current configuration",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdStatus),
	})

	mustRegister(registry, &command.Command{
		Name:        "accounts",
		Usage:       "accounts",
		Description: "List all accounts (aliases + signer accounts)",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdAccounts),
	})

	mustRegister(registry, &command.Command{
		Name:        "keys",
		Usage:       "keys",
		Description: "List accounts available for signing from Signer",
		Category:    command.CategoryKeyMgmt,
		Handler:     command.NewInternalHandler(r.cmdSigners),
	})

	mustRegister(registry, &command.Command{
		Name:        "keytypes",
		Usage:       "keytypes",
		Description: "List available key types from Signer",
		Category:    command.CategoryKeyMgmt,
		Handler:     command.NewInternalHandler(r.cmdKeytypes),
	})

	mustRegister(registry, &command.Command{
		Name: "generate",
		Usage: "generate <key_type> [param=value ...] [--boundary <file>] [--result <file>]; the plain hosts aplane.falcon1024.v1, aplane.ed25519.v1, aplane.slhdsa128s.v2 and aplane.leansphincs-beta.v2 take overlays " +
			"(rekey_authority=refused|spending_key|only_these|plus_cosigned, required with any overlay or bound; rekey_to=ADDR[,ADDR...] with only_these or plus_cosigned; cosigner=, cosigner_scope=), " +
			"bounds (spend_effects=, recipients=, recipient_scope=, list_encoding=, max_fee=, keyreg_max_fee=) beside them, or a --boundary file. " +
			"For example, rekey_authority=only_these rekey_to=ADDR lets the spending key rekey the account only to ADDR. See doc USER_KEYTYPES, section Plain Hosts",
		Description: "Generate a new key on Signer",
		Category:    command.CategoryKeyMgmt,
		Handler:     command.NewInternalHandler(r.cmdGenerate),
	})

	mustRegister(registry, &command.Command{
		Name:        "delete",
		Usage:       "delete <address>",
		Description: "Delete a key this session created on Signer; this does not move its funds",
		Category:    command.CategoryKeyMgmt,
		Handler:     command.NewInternalHandler(r.cmdDelete),
	})

	mustRegister(registry, &command.Command{
		Name:        "info",
		Usage:       "info <asa>",
		Description: "Show ASA information",
		Category:    command.CategoryASA,
		Handler:     command.NewInternalHandler(r.cmdInfo),
	})

	mustRegister(registry, &command.Command{
		Name:        "plugins",
		Usage:       "plugins [name | enable <name> | disable <name>]",
		Description: "List external plugins, show one, or enable or disable one in plugins.yaml (takes effect at restart)",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdPlugins),
	})

	// ASA Management
	mustRegister(registry, &command.Command{
		Name:        "asa",
		Usage:       "asa <list|add|remove|clear> [args...]",
		Description: "manage ASA cache",
		Category:    command.CategoryASA,
		Handler:     command.NewInternalHandler(r.cmdASA),
	})

	// Configuration
	mustRegister(registry, &command.Command{
		Name:        "network",
		Usage:       "network <network>",
		Description: "Change network",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdNetwork),
	})

	mustRegister(registry, &command.Command{
		Name:        "write",
		Usage:       "write [on|off]",
		Description: "Toggle transaction write mode (debugging tool)",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdWrite),
	})

	mustRegister(registry, &command.Command{
		Name:        "verbose",
		Usage:       "verbose [on|off]",
		Description: "Toggle detailed signing output (default: off)",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdVerbose),
	})

	mustRegister(registry, &command.Command{
		Name:        "loglevel",
		Usage:       logLevelUsage,
		Description: "Show or set which diagnostics appear; info shows plugin output (default: warn)",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdLogLevel),
	})

	mustRegister(registry, &command.Command{
		Name:        "simulate",
		Usage:       "simulate [on|off | <transaction-command>]",
		Description: "Toggle simulation mode or simulate a single transaction command (dry-run)",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdSimulate),
	})

	mustRegister(registry, &command.Command{
		Name:        "config",
		Usage:       "config",
		Description: "Display configuration from ./config.yaml",
		Category:    command.CategoryConfig,
		Handler:     command.NewInternalHandler(r.cmdConfig),
	})

	// Automation
	mustRegister(registry, &command.Command{
		Name:        "script",
		Usage:       "script <file>",
		Description: "Execute REPL commands from a file",
		Category:    command.CategoryAutomation,
		Handler:     command.NewInternalHandler(r.cmdScript),
	})

	mustRegister(registry, &command.Command{
		Name:        "js",
		Usage:       "js [-help | file.js | { code } | code]",
		Description: "Execute JavaScript code (file, inline, or multi-line). -help prints the JS API reference",
		Category:    command.CategoryAutomation,
		Handler:     command.NewInternalHandler(r.cmdJS),
	})

	mustRegister(registry, &command.Command{
		Name:        "jssave",
		Usage:       "jssave [-f] <filename|/absolute/path.js> [-last | <javascript code>]",
		Description: "Save JavaScript code to the scripts folder by filename, or to an absolute path",
		Category:    command.CategoryAutomation,
		Handler:     command.NewInternalHandler(r.cmdJSSave),
	})

	mustRegister(registry, &command.Command{
		Name:        "jslist",
		Usage:       "jslist",
		Description: "List saved JavaScript scripts in the data directory",
		Category:    command.CategoryAutomation,
		Handler:     command.NewInternalHandler(r.cmdJSList),
	})

	mustRegister(registry, &command.Command{
		Name:        "ask",
		Usage:       "ask <question>",
		Description: "Ask the first enabled model provider plugin's model, which can use the MCP tools",
		LongHelp: `ask sends the question to the first enabled model provider plugin and lets its model
call the tools an MCP client has: execute, js, jssave, jslist and the references. It
works until the model answers, the person cancels with Ctrl-C, or a limit is reached.
Each call and its outcome is shown as it runs, and commands keep their prompts.

The first ask in a session shows what leaves the machine and what the model can do,
and asks to allow it; a change of network, signer or plugins asks again. ask runs
only from a line typed at the prompt, and is not saved in the history.`,
		Category: command.CategoryAutomation,
		Handler:  command.NewInternalHandler(r.cmdAsk),
	})

	mustRegister(registry, &command.Command{
		Name:        "chat",
		Usage:       "chat",
		Description: "Talk with the first enabled model provider plugin's model in a chat window; it can use the MCP tools",
		LongHelp: `chat opens a window in which you talk with the first enabled model provider plugin's
model. Each message you send is a turn: the model may call the tools an ask has, under
the same limits, until it answers, and the conversation is kept until you /clear it or
leave with /exit or Ctrl-D. Ctrl-C cancels the running turn, and a sign request waiting for the
signer's approval with it. A command's confirmation is asked in the window, and
declining ends the turn. /balance shows the provider's payer, and /save writes the
conversation to chats/ in the data directory. /clear empties the chat, which a full one
needs before it takes another message.

The chat shows what leaves the machine and asks to allow it before its first message,
and again when the network, signer, plugins or the provider's settings change. It runs
only from a line typed at the interactive prompt, on a terminal. ask is its one-shot form.`,
		Category: command.CategoryAutomation,
		Handler:  command.NewInternalHandler(r.cmdChat),
	})

	// Remote Signing
	mustRegister(registry, &command.Command{
		Name:        "connect",
		Usage:       "connect [endpoint-alias]",
		Description: "Connect to Signer via SSH tunnel (uses the default endpoint or endpoint alias)",
		Category:    command.CategoryRemote,
		Handler:     command.NewInternalHandler(r.cmdConnect),
	})

	mustRegister(registry, &command.Command{
		Name:        "disconnect",
		Usage:       "disconnect",
		Description: "Close the active Signer SSH tunnel",
		Category:    command.CategoryRemote,
		Handler:     command.NewInternalHandler(r.cmdDisconnect),
	})

	mustRegister(registry, &command.Command{
		Name:        "enroll",
		Usage:       "enroll [--endpoint <alias>] [--label <text>]",
		Description: "Ask the Signer to enroll this client's SSH key (requires operator approval)",
		Category:    command.CategoryRemote,
		Handler:     command.NewInternalHandler(r.cmdEnroll),
	})

	mustRegister(registry, &command.Command{
		Name:        "endpoints",
		Usage:       endpointsUsage,
		Description: "Manage client-local signer and cosigner endpoint profiles",
		Category:    command.CategoryRemote,
		Handler:     command.NewInternalHandler(r.cmdEndpoints),
	})

	mustRegister(registry, &command.Command{
		Name:        "deploy",
		Usage:       deployUsage,
		Description: "Build what a network file describes on the configured signer and cosigners",
		LongHelp: `A network file (.net) describes accounts, what each may do and which cosigner
approves it, a statement a line.

  deploy edit    write a file in an editor that checks it as you type
  deploy show    say what a file means, account by account; it reads no node
  deploy plan    compare a file with the nodes and say what apply would do
  deploy apply   show the file and the plan, ask, and carry it out
  deploy status  say where a deployment stands and what is left to people
  deploy finish  make the rekeys that put the rules in force, asking before each

Each node must have this client's key enrolled, with "may deploy" turned on for it by
the node's operator in apadmin. apply creates accounts, and files policies, assets and
cosigner references for the operators to approve. finish needs apshell connected to the
file's signer and on a network of the file. deploy runs only from a line typed at the prompt.`,
		Category: command.CategoryRemote,
		Handler:  command.NewInternalHandler(r.cmdDeploy),
	})

	mustRegister(registry, &command.Command{
		Name:        "cosigner",
		Usage:       cosignerUsage,
		Description: "Inspect current cosigner routes (add connections with 'endpoints add')",
		Category:    command.CategoryRemote,
		Handler:     command.NewInternalHandler(r.cmdCosigner),
	})

	// Terminal
	mustRegister(registry, &command.Command{
		Name:        "clear",
		Aliases:     []string{"cls"},
		Usage:       "clear",
		Description: "Clear the terminal screen",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdClear),
	})

	// Quit
	mustRegister(registry, &command.Command{
		Name:        "quit",
		Aliases:     []string{"exit", "q"},
		Usage:       "quit",
		Description: "Exit apshell",
		Category:    command.CategoryInfo,
		Handler:     command.NewInternalHandler(r.cmdQuit),
	})

	return registry
}
