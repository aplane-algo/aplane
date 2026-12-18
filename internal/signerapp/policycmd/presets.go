// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// The preset verb manages the node's own policy presets: starting text an
// operator saved, beside the presets apadmin is built with (template
// --list-presets). It needs a running signer; a document started from a
// preset is a full copy and never follows a later change to it.

const presetUsage = "usage: apadmin policy preset list | show NAME | save [--replace] NAME FILE | delete NAME | clear"

// Preset actions.
const (
	PresetList   = "list"
	PresetShow   = "show"
	PresetSave   = "save"
	PresetDelete = "delete"
	// PresetClear deletes every preset without reading them: the repair for
	// presets that no longer authenticate, which every other preset command
	// and a passphrase change refuse.
	PresetClear = "clear"
)

// validatePreset checks a preset command, which takes only --replace.
func (c Command) validatePreset() error {
	if c.Key != "" || c.Embedded != "" || c.Preset != "" || c.ListPresets || c.PresetRole != "" ||
		c.Yes || c.ExportDir != "" || c.NodeContext != "" || c.NoNodeContext {
		return fmt.Errorf("policy preset takes no flag but save's --replace")
	}
	if len(c.Args) == 0 {
		return fmt.Errorf("%s", presetUsage)
	}
	want := map[string]int{PresetList: 1, PresetShow: 2, PresetSave: 3, PresetDelete: 2, PresetClear: 1}
	n, ok := want[c.Args[0]]
	if !ok || len(c.Args) != n {
		return fmt.Errorf("%s", presetUsage)
	}
	if c.Replace && c.Args[0] != PresetSave {
		return fmt.Errorf("--replace applies only to policy preset save")
	}
	if c.Args[0] == PresetSave && c.Args[2] == "-" {
		return fmt.Errorf("policy preset save reads a file; stdin carries the passphrase")
	}
	return nil
}

// runPreset runs one preset action against the node. It uses the online
// backend directly: rescue has no presets.
func runPreset(command Command, streams Streams, backend onlineBackend) error {
	switch command.Args[0] {
	case PresetList:
		return listPresets(streams, backend)
	case PresetShow:
		return showPreset(command.Args[1], streams, backend)
	case PresetSave:
		return savePreset(command.Args[1], command.Args[2], command.Replace, streams, backend)
	case PresetDelete:
		return deletePreset(command.Args[1], streams, backend)
	default:
		return clearPresets(streams, backend)
	}
}

// presetBusyRetry is how long a preset read waits before asking again while
// the node answers store_busy; presetReadTimeout bounds the whole read.
const presetBusyRetry = 100 * time.Millisecond

var presetReadTimeout = OnlineTimeout

// presetRead sends a preset read, again while the node answers store_busy,
// as every store inspection client does, each attempt bounded by the time
// left, until presetReadTimeout passes. Each answer is decoded afresh: a
// later one omits the code an earlier carried.
func presetRead[T any](backend onlineBackend, build func() any, wantType string, code func(*T) string) (T, error) {
	deadline := time.Now().Add(presetReadTimeout)
	for {
		var msg T
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return msg, protocol.WithCode(protocol.ResultCodeStoreBusy, fmt.Errorf("the store stayed busy; try again"))
		}
		if err := backend.roundTripWithin(build(), wantType, &msg, remaining); err != nil {
			return msg, err
		}
		if code(&msg) != protocol.ResultCodeStoreBusy {
			return msg, nil
		}
		if time.Until(deadline) < presetBusyRetry {
			// Too little time left for another attempt to be answered.
			return msg, protocol.WithCode(protocol.ResultCodeStoreBusy, fmt.Errorf("the store stayed busy; try again"))
		}
		time.Sleep(presetBusyRetry)
	}
}

func listPresets(streams Streams, backend onlineBackend) error {
	msg, err := presetRead(backend, func() any {
		return protocol.ListPolicyPresetsMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListPolicyPresets, ID: onlineRequestID("preset-list")},
		}
	}, protocol.MsgTypePolicyPresets, func(m *protocol.PolicyPresetsMessage) string { return m.Code })
	if err != nil {
		return err
	}
	if !msg.Success {
		return resultError(msg.Code, msg.Error)
	}
	if len(msg.Presets) == 0 {
		_, _ = fmt.Fprintln(streams.Stdout, "this node has no presets of its own; apadmin policy template --list-presets lists the built-in ones")
		return nil
	}
	_, _ = fmt.Fprintf(streams.Stdout, "%d preset(s) of this node's own:\n", len(msg.Presets))
	width := 0
	for _, p := range msg.Presets {
		width = max(width, len(termsafe.Line(p.Name)))
	}
	for _, p := range msg.Presets {
		line := fmt.Sprintf("  %-*s  %s", width, termsafe.Line(p.Name), termsafe.Line(p.Summary))
		if !p.Valid {
			line = fmt.Sprintf("  %-*s  (no longer valid for this node: %s)", width, termsafe.Line(p.Name), termsafe.Line(p.Problem))
		}
		_, _ = fmt.Fprintln(streams.Stdout, strings.TrimRight(line, " "))
	}
	return nil
}

// getPreset reads one preset and its document.
func getPreset(name string, backend onlineBackend) (protocol.PolicyPresetMessage, error) {
	msg, err := presetRead(backend, func() any {
		return protocol.GetPolicyPresetMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetPolicyPreset, ID: onlineRequestID("preset-get")},
			Name:        name,
		}
	}, protocol.MsgTypePolicyPreset, func(m *protocol.PolicyPresetMessage) string { return m.Code })
	if err != nil {
		return msg, err
	}
	if !msg.Success {
		return msg, resultError(msg.Code, msg.Error)
	}
	return msg, nil
}

// showPreset prints a preset's document, indented, ready to edit and save
// again or to start a document from.
func showPreset(name string, streams Streams, backend onlineBackend) error {
	msg, err := getPreset(name, backend)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := json.Indent(&b, []byte(msg.Document), "", "  "); err != nil {
		return fmt.Errorf("preset %s: %w", name, err)
	}
	b.WriteByte('\n')
	_, err = streams.Stdout.Write(b.Bytes())
	return err
}

// savePreset saves FILE as the preset name, a new one, or with replace the
// one the node holds now.
func savePreset(name, file string, replace bool, streams Streams, backend onlineBackend) error {
	docs, names, err := policyreview.ReadDocuments([]string{file}, streams.Stdin)
	if err != nil {
		return err
	}
	doc := docs[0]
	if doc.Key != policy.DefaultKey {
		return fmt.Errorf("%s is the policy of %s; a preset is saved as the node default: set its \"key\" to %q", file, doc.Key, policy.DefaultKey)
	}
	req := protocol.SavePolicyPresetMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSavePolicyPreset, ID: onlineRequestID("preset-save")},
		Name:        name,
		Document:    doc.Document,
	}
	if replace {
		current, err := getPreset(name, backend)
		if err != nil {
			return err
		}
		req.ExpectedSHA256 = current.Preset.SHA256
	}
	var result protocol.SavePolicyPresetResultMessage
	if err := backend.roundTrip(req, protocol.MsgTypeSavePolicyPresetResult, &result); err != nil {
		return err
	}
	policyreview.PrintProblems(streams.Stderr, "error", policyreview.ProblemsFromWire(result.Errors), names)
	policyreview.PrintProblems(streams.Stderr, "warning", policyreview.ProblemsFromWire(result.Warnings), names)
	if !result.Success {
		return resultError(result.Code, result.Error)
	}
	if result.GenerationID == "" {
		_, _ = fmt.Fprintf(streams.Stdout, "preset %s unchanged\n", name)
		return nil
	}
	_, _ = fmt.Fprintf(streams.Stdout, "preset %s saved as generation %s\n", name, result.GenerationID)
	return nil
}

// deletePreset deletes the preset as it reads it now, so the deletion and
// its audit name the document removed.
func deletePreset(name string, streams Streams, backend onlineBackend) error {
	current, err := getPreset(name, backend)
	if err != nil {
		return err
	}
	result, err := sendPresetDelete(protocol.DeletePolicyPresetMessage{Name: name, ExpectedSHA256: current.Preset.SHA256}, backend)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(streams.Stdout, "preset %s deleted as generation %s; documents started from it are unchanged\n", name, result.GenerationID)
	return nil
}

// clearPresets deletes every preset without reading them.
func clearPresets(streams Streams, backend onlineBackend) error {
	result, err := sendPresetDelete(protocol.DeletePolicyPresetMessage{All: true}, backend)
	if err != nil {
		return err
	}
	if result.GenerationID == "" {
		_, _ = fmt.Fprintln(streams.Stdout, "this node has no presets of its own")
		return nil
	}
	_, _ = fmt.Fprintf(streams.Stdout, "every preset deleted as generation %s; documents started from them are unchanged\n", result.GenerationID)
	return nil
}

func sendPresetDelete(req protocol.DeletePolicyPresetMessage, backend onlineBackend) (protocol.DeletePolicyPresetResultMessage, error) {
	req.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeDeletePolicyPreset, ID: onlineRequestID("preset-delete")}
	var result protocol.DeletePolicyPresetResultMessage
	if err := backend.roundTrip(req, protocol.MsgTypeDeletePolicyPresetResult, &result); err != nil {
		return result, err
	}
	if !result.Success {
		return result, resultError(result.Code, result.Error)
	}
	return result, nil
}
