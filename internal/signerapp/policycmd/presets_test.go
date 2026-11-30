// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
)

func presetSHA(doc string) string {
	sum := sha256.Sum256([]byte(doc))
	return hex.EncodeToString(sum[:])
}

func presetInfo(name, doc string) protocol.PolicyPresetInfo {
	return protocol.PolicyPresetInfo{Name: name, Summary: "summary of " + name, SHA256: presetSHA(doc), Size: len(doc), Valid: true}
}

// presetReply answers the preset requests as a node holding f.presets.
func (f *fakeOnlineSession) presetReply(request any) ([]byte, error) {
	if f.presets == nil {
		f.presets = map[string]string{}
	}
	switch r := request.(type) {
	case protocol.ListPolicyPresetsMessage:
		if f.presetBusy > 0 {
			f.presetBusy--
			return protocol.MarshalAdminMessage(protocol.PolicyPresetsMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPresets, ID: r.ID}, Code: protocol.ResultCodeStoreBusy, Error: "store busy"})
		}
		reply := protocol.PolicyPresetsMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPresets, ID: r.ID}, Success: true, Presets: []protocol.PolicyPresetInfo{}}
		for _, name := range []string{"broken", "ops"} {
			if doc, ok := f.presets[name]; ok {
				info := presetInfo(name, doc)
				if name == "broken" {
					info.Valid, info.Summary, info.Problem = false, "", "format \"aplane.policy.v0\" is not supported"
				}
				reply.Presets = append(reply.Presets, info)
			}
		}
		return protocol.MarshalAdminMessage(reply)
	case protocol.GetPolicyPresetMessage:
		if f.presetBusy > 0 {
			f.presetBusy--
			return protocol.MarshalAdminMessage(protocol.PolicyPresetMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPreset, ID: r.ID}, Code: protocol.ResultCodeStoreBusy, Error: "store busy"})
		}
		reply := protocol.PolicyPresetMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePolicyPreset, ID: r.ID}, Code: "not_found", Error: "no such preset"}
		if doc, ok := f.presets[r.Name]; ok {
			reply = protocol.PolicyPresetMessage{BaseMessage: reply.BaseMessage, Success: true, Preset: presetInfo(r.Name, doc), Document: doc}
		}
		return protocol.MarshalAdminMessage(reply)
	case protocol.SavePolicyPresetMessage:
		f.presetSaves = append(f.presetSaves, r)
		reply := protocol.SavePolicyPresetResultMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSavePolicyPresetResult, ID: r.ID}}
		current, exists := f.presets[r.Name]
		switch {
		case r.ExpectedSHA256 == "" && exists:
			reply.Code, reply.Error = "policy_preset_exists", "preset already exists"
		case r.ExpectedSHA256 != "" && presetSHA(current) != r.ExpectedSHA256:
			reply.Code, reply.Error = "policy_preset_changed", "preset changed"
		case exists && compactJSON(r.Document) == current:
			reply.Success, reply.Preset = true, presetInfo(r.Name, current)
		default:
			var b bytes.Buffer
			if err := json.Compact(&b, []byte(r.Document)); err != nil {
				return nil, err
			}
			f.presets[r.Name] = b.String()
			reply.Success, reply.Preset, reply.GenerationID = true, presetInfo(r.Name, b.String()), "gen-preset"
			reply.Warnings = []protocol.PolicyProblemWire{{Key: policy.DefaultKey, Pointer: "/limits/nowhere", Message: "network nowhere is not one this node knows"}}
		}
		return protocol.MarshalAdminMessage(reply)
	case protocol.DeletePolicyPresetMessage:
		f.presetDeletes = append(f.presetDeletes, r)
		reply := protocol.DeletePolicyPresetResultMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeDeletePolicyPresetResult, ID: r.ID}, Code: "not_found", Error: "no such preset"}
		current, ok := f.presets[r.Name]
		switch {
		case r.All:
			reply = protocol.DeletePolicyPresetResultMessage{BaseMessage: reply.BaseMessage, Success: true}
			if len(f.presets) > 0 {
				reply.GenerationID = "gen-cleared"
			}
			f.presets = map[string]string{}
		case ok && r.ExpectedSHA256 != "" && presetSHA(current) != r.ExpectedSHA256:
			reply.Code, reply.Error = "policy_preset_changed", "preset changed"
		case ok:
			delete(f.presets, r.Name)
			reply = protocol.DeletePolicyPresetResultMessage{BaseMessage: reply.BaseMessage, Success: true, GenerationID: "gen-deleted"}
		}
		return protocol.MarshalAdminMessage(reply)
	}
	return nil, errors.New("unexpected preset request")
}

func compactJSON(doc string) string {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(doc)); err != nil {
		return doc
	}
	return b.String()
}

// hasCode reports whether err is a refusal the node gave code for.
func hasCode(err error, code string) bool {
	return err != nil && strings.Contains(err.Error(), "("+code+")")
}

func runPresetCommand(t *testing.T, session *fakeOnlineSession, command Command) (string, string, error) {
	t.Helper()
	command.Verb = VerbPreset
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := (OnlineRunner{Session: session}).Run(context.Background(), command, Streams{Stdout: &stdout, Stderr: &stderr})
	return stdout.String(), stderr.String(), err
}

func TestOnlinePresetListShowsTheNodesOwnAndWhichNoLongerDecode(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetList}})
	if err != nil || !strings.Contains(out, "no presets of its own") || !strings.Contains(out, "template --list-presets") {
		t.Fatalf("list with none: %v\n%s", err, out)
	}
	session.presets = map[string]string{"ops": `{"key":"default"}`, "broken": `{"format":"aplane.policy.v0"}`}
	out, _, err = runPresetCommand(t, session, Command{Args: []string{PresetList}})
	if err != nil || !strings.Contains(out, "2 preset(s)") || !strings.Contains(out, "  ops     summary of ops") ||
		!strings.Contains(out, "  broken  (no longer valid for this node: format") {
		t.Fatalf("list: %v\n%s", err, out)
	}
}

func TestOnlinePresetShowWritesTheDocumentIndented(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.presets = map[string]string{"ops": `{"key":"default","max_fee_microalgos":"2000"}`}
	out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetShow, "ops"}})
	if err != nil || out != "{\n  \"key\": \"default\",\n  \"max_fee_microalgos\": \"2000\"\n}\n" {
		t.Fatalf("show: %v\n%q", err, out)
	}
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetShow, "missing"}}); err == nil || !hasCode(err, "not_found") {
		t.Fatalf("show missing: %v", err)
	}
}

// save creates; with --replace it names the document it read, so it never
// overwrites a change made meanwhile. A key's own policy is refused before
// anything reaches the node: a preset is a default.
func TestOnlinePresetSaveCreatesOrReplaces(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	file := writePolicyFile(t, "ops.json", "// ops\n"+embeddedDefault("signer"))
	out, stderr, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "ops", file}})
	if err != nil || !strings.Contains(out, "preset ops saved as generation gen-preset") || !strings.Contains(stderr, "network nowhere") {
		t.Fatalf("save: %v\nstdout %s\nstderr %s", err, out, stderr)
	}
	if save := session.presetSaves[0]; save.ExpectedSHA256 != "" || strings.Contains(save.Document, "//") {
		t.Fatalf("a create sent %+v", save)
	}
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "ops", file}}); !hasCode(err, "policy_preset_exists") {
		t.Fatalf("create over an existing preset: %v", err)
	}
	read := session.presets["ops"]
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "ops", file}, Replace: true}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if replace := session.presetSaves[len(session.presetSaves)-1]; replace.ExpectedSHA256 != presetSHA(read) {
		t.Fatalf("replace named %q, want the read document's %q", replace.ExpectedSHA256, presetSHA(read))
	}
	if out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "ops", file}, Replace: true}); err != nil || !strings.Contains(out, "preset ops unchanged") {
		t.Fatalf("replace with the same document: %v\n%s", err, out)
	}

	// A file is read as check and apply read it, through a symlink too.
	link := filepath.Join(t.TempDir(), "linked.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "linked", link}}); err != nil {
		t.Fatalf("save through a symlink: %v", err)
	}

	keyFile := writePolicyFile(t, "key.json", testCosignerDoc(testKeyA))
	saves := len(session.presetSaves)
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetSave, "mine", keyFile}}); err == nil || !strings.Contains(err.Error(), `set its "key" to "default"`) || len(session.presetSaves) != saves {
		t.Fatalf("save of a key's policy: %v, %d saves", err, len(session.presetSaves)-saves)
	}
}

// delete names the document it read, so its audit says what it removed;
// clear deletes every preset without reading them.
func TestOnlinePresetDeleteAndClear(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.presets = map[string]string{"ops": `{"key":"default"}`, "other": `{"key":"default","description":"x"}`}
	out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetDelete, "ops"}})
	if err != nil || !strings.Contains(out, "preset ops deleted as generation gen-deleted; documents started from it are unchanged") {
		t.Fatalf("delete: %v\n%s", err, out)
	}
	if del := session.presetDeletes[0]; del.Name != "ops" || del.ExpectedSHA256 != presetSHA(`{"key":"default"}`) || del.All {
		t.Fatalf("delete sent %+v", del)
	}
	deletes := len(session.presetDeletes)
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetDelete, "ops"}}); !hasCode(err, "not_found") || len(session.presetDeletes) != deletes {
		t.Fatalf("delete missing: %v, %d deletes sent", err, len(session.presetDeletes)-deletes)
	}
	out, _, err = runPresetCommand(t, session, Command{Args: []string{PresetClear}})
	if err != nil || !strings.Contains(out, "every preset deleted as generation gen-cleared") || len(session.presets) != 0 {
		t.Fatalf("clear: %v\n%s", err, out)
	}
	if clear := session.presetDeletes[len(session.presetDeletes)-1]; !clear.All || clear.Name != "" {
		t.Fatalf("clear sent %+v", clear)
	}
	if out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetClear}}); err != nil || !strings.Contains(out, "no presets of its own") {
		t.Fatalf("clear of none: %v\n%s", err, out)
	}
}

// A read the node answers store_busy is asked again, as every store
// inspection is, so a list, a show and the read before a delete wait out a
// busy store instead of failing; one that stays busy gives up with
// store_busy once the read's time is up.
func TestOnlinePresetReadsWaitOutABusyStore(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("signer")
	session.presets = map[string]string{"ops": `{"key":"default"}`}
	session.presetBusy = 2
	start := time.Now()
	if out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetList}}); err != nil || !strings.Contains(out, "1 preset(s)") || session.presetBusy != 0 {
		t.Fatalf("list through a busy store: %v, %d busy answers left\n%s", err, session.presetBusy, out)
	}
	if took := time.Since(start); took > OnlineTimeout/2 {
		t.Fatalf("the list took %v: it kept asking after the store answered", took)
	}
	session.presetBusy = 2
	if out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetShow, "ops"}}); err != nil || !strings.Contains(out, `"key": "default"`) {
		t.Fatalf("show through a busy store: %v\n%s", err, out)
	}
	session.presetBusy = 2
	if out, _, err := runPresetCommand(t, session, Command{Args: []string{PresetDelete, "ops"}}); err != nil || !strings.Contains(out, "deleted") {
		t.Fatalf("delete through a busy store: %v\n%s", err, out)
	}

	defer func(saved time.Duration) { presetReadTimeout = saved }(presetReadTimeout)
	presetReadTimeout = 300 * time.Millisecond
	session.presetBusy = 1 << 30
	if _, _, err := runPresetCommand(t, session, Command{Args: []string{PresetList}}); protocol.CodeForError(err) != protocol.ResultCodeStoreBusy {
		t.Fatalf("a store that stays busy: %v, want store_busy", err)
	}
}
