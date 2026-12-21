// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package policycmd owns the application workflows behind apadmin policy
// commands. Command parsing and process exit remain in cmd/apadmin; the rules
// for checking and committing policy live in policyapply.
package policycmd

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
)

type Verb string

const (
	VerbStatus   Verb = "status"
	VerbExport   Verb = "export"
	VerbCheck    Verb = "check"
	VerbDiff     Verb = "diff"
	VerbApply    Verb = "apply"
	VerbRemove   Verb = "remove"
	VerbTemplate Verb = "template"
	// VerbPreset manages the node's own presets; it needs a running signer.
	VerbPreset Verb = "preset"
)

var ProductionVerbs = []Verb{
	VerbStatus,
	VerbExport,
	VerbCheck,
	VerbDiff,
	VerbApply,
	VerbRemove,
	VerbTemplate,
	VerbPreset,
}

func ParseVerb(raw string) (Verb, error) {
	verb := Verb(strings.ToLower(strings.TrimSpace(raw)))
	for _, candidate := range ProductionVerbs {
		if verb == candidate {
			return verb, nil
		}
	}
	return "", fmt.Errorf("unknown policy command %q", raw)
}

// Command is one parsed apadmin policy invocation. Args holds policy files
// for check, diff, and apply, or key selectors for remove. Key selects one
// document for export ("default" when empty) or the key a template is for.
// Embedded, for template only, names a node role whose shipped default is
// printed instead of a node's own. Preset, for template only, names a
// preset to print instead, and ListPresets lists the presets; PresetRole
// selects the role whose presets those are (cosigner when empty, as before
// signer presets existed). These are the template forms that need no node. Yes applies without asking
// for confirmation. ExportDir, for export only, writes every document and the
// node's context into a directory instead of printing one document.
// NodeContext names the export context for check, diff and apply to compare
// the node with, overriding the one beside the files; NoNodeContext compares
// none, even when the files are from an export. For preset, Args holds the
// action and its operands, and Replace lets save replace the node's preset
// of that name.
type Command struct {
	Verb          Verb
	Args          []string
	Key           string
	Embedded      string
	Preset        string
	ListPresets   bool
	PresetRole    string
	Yes           bool
	ExportDir     string
	NodeContext   string
	NoNodeContext bool
	Replace       bool
	DataDir       string
}

// presetRole is the role whose presets --preset and --list-presets name:
// the one --role gives, else cosigner, the only role with presets before
// signer presets existed.
func (c Command) presetRole() noderole.Role {
	if c.PresetRole == "" {
		return noderole.RoleCosigner
	}
	role, _ := noderole.ParseRole(c.PresetRole)
	return role
}

// NeedsNoNode reports a template form that prints text apadmin carries
// itself, so no store, socket, data directory, or passphrase takes part.
func (c Command) NeedsNoNode() bool {
	return c.Verb == VerbTemplate && (c.Embedded != "" || c.Preset != "" || c.ListPresets)
}

func (c Command) Validate() error {
	if _, err := ParseVerb(string(c.Verb)); err != nil {
		return err
	}
	if c.Verb == VerbPreset {
		return c.validatePreset()
	}
	switch c.Verb {
	case VerbStatus, VerbExport, VerbTemplate:
		if len(c.Args) > 0 {
			return fmt.Errorf("policy %s takes no arguments", c.Verb)
		}
	case VerbCheck, VerbDiff, VerbApply:
		if len(c.Args) == 0 {
			return fmt.Errorf("policy %s requires at least one policy file, or - for stdin", c.Verb)
		}
		for _, arg := range c.Args {
			if arg == "-" && len(c.Args) > 1 {
				return fmt.Errorf("policy %s reads stdin only as its sole file", c.Verb)
			}
		}
	case VerbRemove:
		if len(c.Args) == 0 {
			return fmt.Errorf("policy remove requires at least one key")
		}
		for _, arg := range c.Args {
			if arg == policy.DefaultKey {
				return fmt.Errorf("the node default cannot be removed; apply a new one instead")
			}
		}
	}
	if c.Embedded != "" {
		if c.Verb != VerbTemplate {
			return fmt.Errorf("--embedded applies only to policy template")
		}
		if _, err := noderole.ParseRole(c.Embedded); err != nil {
			return fmt.Errorf("--embedded takes a node role: signer or cosigner")
		}
	}
	if (c.Preset != "" || c.ListPresets) && c.Verb != VerbTemplate {
		return fmt.Errorf("--preset and --list-presets apply only to policy template")
	}
	if c.Preset != "" && c.Embedded != "" {
		return fmt.Errorf("--preset and --embedded are alternatives; give one")
	}
	if c.ListPresets && (c.Preset != "" || c.Embedded != "" || c.Key != "") {
		return fmt.Errorf("--list-presets takes no other template flag but --role")
	}
	if c.PresetRole != "" {
		if c.Verb != VerbTemplate || (c.Preset == "" && !c.ListPresets) {
			return fmt.Errorf("--role applies only to policy template --preset or --list-presets")
		}
		if c.Embedded != "" {
			return fmt.Errorf("--role selects a preset catalog; --embedded names its role itself")
		}
		if _, err := noderole.ParseRole(c.PresetRole); err != nil {
			return fmt.Errorf("--role takes a node role: signer or cosigner")
		}
	}
	if c.Replace {
		return fmt.Errorf("--replace applies only to policy preset save")
	}
	if c.Key != "" && c.Verb != VerbExport && c.Verb != VerbTemplate {
		return fmt.Errorf("--key applies only to policy export and template")
	}
	if c.Yes && !c.mutates() {
		return fmt.Errorf("--yes applies only to policy apply and remove")
	}
	if c.ExportDir != "" {
		if c.Verb != VerbExport {
			return fmt.Errorf("--all applies only to policy export")
		}
		if c.Key != "" {
			return fmt.Errorf("--all exports every document; it takes no --key")
		}
	}
	if c.NodeContext != "" || c.NoNodeContext {
		if !c.readsFiles() {
			return fmt.Errorf("--node-context and --no-node-context apply only to policy check, diff and apply")
		}
		if c.NodeContext != "" && c.NoNodeContext {
			return fmt.Errorf("--node-context and --no-node-context are alternatives; give one")
		}
	}
	return nil
}

func (c Command) readsFiles() bool {
	return c.Verb == VerbCheck || c.Verb == VerbDiff || c.Verb == VerbApply
}

func (c Command) readsStdin() bool {
	return c.readsFiles() && len(c.Args) == 1 && c.Args[0] == "-"
}

func (c Command) mutates() bool {
	return c.Verb == VerbApply || c.Verb == VerbRemove
}

// documentKey is the document export and template act on: the named key, or
// the node default.
func (c Command) documentKey() string {
	if c.Key == "" {
		return policy.DefaultKey
	}
	return c.Key
}

type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

func (s Streams) normalized() Streams {
	if s.Stdin == nil {
		s.Stdin = strings.NewReader("")
	}
	if s.Stdout == nil {
		s.Stdout = io.Discard
	}
	if s.Stderr == nil {
		s.Stderr = io.Discard
	}
	return s
}

// Backend reaches a node's policy, online through the daemon or offline
// through the store.
type Backend interface {
	Get(context.Context) (adminproto.PolicyView, error)
	// Context is the node's policy context with its digests.
	Context(context.Context) (adminproto.PolicyContextView, error)
	// Document reads one document; a non-empty expectedSnapshot refuses the
	// read if the policy or context moved since that snapshot.
	Document(ctx context.Context, key, expectedSnapshot string) (adminproto.PolicyDocumentResult, error)
	Check(context.Context, adminproto.CheckPolicyRequest) (adminproto.CheckPolicyResult, error)
	Apply(context.Context, adminproto.ApplyPolicyRequest) (adminproto.ApplyPolicyResult, error)
	// SourceTokenBindings is, on a cosigner, the binding of every token by
	// selector and source, for an export to record. nil bindings with no
	// error means they are not known.
	SourceTokenBindings(context.Context) (policy.ExternalTokenBindings, error)
}

type OnlineSession interface {
	Dial() error
	Close()
	Authenticate([]byte, time.Duration) (bool, error)
	WaitForStatus(time.Duration) (*protocol.StatusMessage, error)
	Unlock([]byte, time.Duration) (*protocol.UnlockResultMessage, error)
	SendAndReceive(interface{}, time.Duration) ([]byte, error)
}
