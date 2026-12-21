// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"io"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

func executeConnectConfigured(r *REPLState) (*apshellapp.ConnectResult, error) {
	hostKeyApproval := buildHostKeyApproval(r)
	return r.app().ConnectConfigured(r.commandContext(), hostKeyApproval, nil)
}

// connectConfigured is the startup/interactive lifecycle wrapper. Registered
// command execution uses the result-bearing cmdConnect path instead.
func connectConfigured(r *REPLState) error {
	r.println("Using SSH public key authentication...")
	result, err := executeConnectConfigured(r)
	if err != nil {
		return err
	}
	return r.renderConnectResult(result)
}

func executeConnectEndpointAlias(r *REPLState, alias string) (*apshellapp.ConnectResult, error) {
	hostKeyApproval := buildHostKeyApproval(r)
	return r.app().ConnectEndpointAlias(r.commandContext(), alias, hostKeyApproval, nil)
}

func (r *REPLState) cmdDisconnect(args []string, _ *command.Context) (command.Result, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("usage: disconnect")
	}
	result, err := r.app().Disconnect(r.commandContext())
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			if result.WasConnected {
				r.println("Closing SSH tunnel...")
				r.println("✓ Tunnel disconnected")
			}
		})
	}, disconnectProjection{WasConnected: result.WasConnected})
}

// disconnectTunnel closes the SSH tunnel connection and reports the shell-visible result.
func disconnectTunnel(r *REPLState) error {
	if r.app().IsConnected() {
		r.println("Closing SSH tunnel...")
	}
	res, err := r.app().Disconnect(r.commandContext())
	if err != nil {
		return err
	}
	if res.WasConnected {
		r.println("✓ Tunnel disconnected")
	}
	return nil
}

// requestEnrollment asks alias, or the default signer endpoint when alias is
// empty, to enroll this client's SSH key.
func requestEnrollment(r *REPLState, alias, label string) error {
	target, err := r.app().ResolveEnrollmentTarget(alias)
	if err != nil {
		return err
	}
	alias = target.Alias

	r.printf("Requesting enrollment at endpoint %s...\n", alias)
	r.println("The node's operator approves the request later in apadmin; this command returns at once.")
	r.println()

	hostKeyApproval := buildHostKeyApproval(r)
	result, err := r.app().RequestEnrollmentEndpointAlias(r.commandContext(), alias, label, hostKeyApproval, r.printEnrollmentWait)
	if err != nil {
		return err
	}
	for _, line := range result.RenderLines {
		r.println(line)
	}
	if target.AutoConnect && !result.Pending {
		// The key is enrolled now, so the session is replaced with one that
		// uses it. A pending request leaves the current session untouched:
		// nothing could follow it until the operator approves.
		if r.app().IsConnected() {
			r.println("Disconnecting current session...")
			_ = disconnectTunnel(r)
		}
		r.println("Connecting to signer with the enrolled key...")
		connectResult, err := executeConnectEndpointAlias(r, alias)
		if err != nil {
			return err
		}
		return r.renderConnectResult(connectResult)
	}
	return nil
}

func (r *REPLState) printEnrollmentWait(clientFingerprint string) {
	r.progressPrintln("Client SSH key fingerprint: " + clientFingerprint)
	r.progressPrintln("The operator compares this complete fingerprint with the enrollment request in apadmin before approving it.")
}

// buildHostKeyApproval returns a TOFU host key approval handler for SSH connections.
// In auto-confirm mode, an unknown host is rejected unless a script was
// given its host key; only a script is told of -trust-host-key, which no
// other mode takes. If a HostKeyApprovalContext handler is set on the
// REPLState (e.g. by a TUI host), it is used instead of prompting via stdin.
// Otherwise the user is prompted interactively.
func buildHostKeyApproval(r *REPLState) sshtunnel.HostKeyApprovalHandler {
	return func(host string, fingerprint string) (bool, error) {
		if r.AutoConfirm {
			if r.ScriptHostKeys.Trusts(fingerprint) {
				r.printf("[SSH] Trusting the host key of %s, %s, as -trust-host-key gave it\n", host, fingerprint)
				return true, nil
			}
			if r.Script {
				// The fingerprint presented is shown to compare with, never as a
				// flag to paste: what it should be comes from the operator.
				return false, fmt.Errorf("unknown SSH host key of %s, which presents %s. Ask the node's operator for its fingerprint "+
					"(apadmin's Settings shows it as \"SSH fingerprint\"), compare it with this one, and pass the operator's with -trust-host-key; "+
					"or connect from an interactive apshell first", host, fingerprint)
			}
			return false, fmt.Errorf("unknown SSH host key (fingerprint: %s). Connect via interactive apshell first to verify and trust this host", fingerprint)
		}
		if r.HostKeyApprovalContext != nil {
			return r.HostKeyApprovalContext(r.commandContext(), host, fingerprint)
		}
		r.printf("\n[SSH] Unknown host: %s\n", host)
		r.printf("[SSH] Host key fingerprint: %s\n", fingerprint)
		r.println(sshtunnel.HostKeyApprovalTimeoutNotice())
		return r.confirm("Do you want to trust this server? [y/N]: ")
	}
}

// announceIdentityCreated tells the user a new SSH key now exists. The key itself
// is a result, so it comes from endpoints public-key, not from this one message.
func (r *REPLState) announceIdentityCreated(created sshtunnel.IdentityCreated) {
	r.progressPrintln("Generated new SSH identity key: " + created.Path)
	r.progressPrintln("Public key fingerprint: " + created.Fingerprint)
	r.progressPrintln("Run 'endpoints public-key' to print the key.")
}
