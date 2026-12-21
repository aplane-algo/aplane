// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const settingsUsage = "usage: apadmin settings <show | set SETTING VALUE>"

// What switching agent_changes to direct delegates, shown by the Settings
// screen's confirmation and by apadmin settings set: a lead line, then what
// an agent can then do.
const (
	AgentChangesDirectLead    = "Every agent enrolled now or later applies its changes at once."
	AgentChangesDirectEffects = "It can replace the node default, which governs every key without its own policy, " +
		"other agents', restored and future keys included; add assets to the ASA set; and import cosigner references. " +
		"It can remove a policy check, or add an external lookup that sends transaction facts to a server it names; " +
		"a source token goes only where you set it for."
)

// UserAutoApproveEffect is what turning User Auto-Approve on does, shown by
// the Settings screen's confirmation and by apadmin settings set.
const UserAutoApproveEffect = "The signer then approves, without asking, every signing request its policy does not reject, " +
	"on every key, Always Review matches included."

// lockReason is the reason apadmin lock gives the signer, which its audit
// log records.
const lockReason = "apadmin lock command"

// parseSettings parses a settings command. Showing them is a public read; a
// change needs a session that owns the signer, as the Settings screen's does.
func parseSettings(args []string) (catalogCommand, error) {
	switch {
	case len(args) == 1 && args[0] == "show":
		return observerCommand(Catalog.showSettings), nil
	case len(args) == 3 && args[0] == "set":
		key, value := args[1], args[2]
		return unlockedCommand(func(c Catalog) error { return c.setSetting(key, value) }), nil
	}
	return catalogCommand{}, errors.New(settingsUsage)
}

// parseLock parses apadmin lock. It locks from an observer session, which
// cannot unlock the signer as a login that owns it would.
func parseLock(args []string) (catalogCommand, error) {
	if len(args) != 0 {
		return catalogCommand{}, errors.New("usage: apadmin lock")
	}
	cmd := observerCommand(Catalog.lockSigner)
	cmd.waitsForLogin = true
	return cmd, nil
}

func (c Catalog) loadSettings() (protocol.AdminSettingsMessage, error) {
	var settings protocol.AdminSettingsMessage
	if err := c.Client.Request(protocol.GetAdminSettingsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetAdminSettings, ID: c.requestID("settings")},
	}, &settings); err != nil {
		return protocol.AdminSettingsMessage{}, fmt.Errorf("read the signer's settings: %w", err)
	}
	return settings, nil
}

// showSettings prints the rows of the Settings screen, one setting a line:
// the writable ones under the names settings set takes, then what the node
// runs with. The SSH host key is printed as clients show it when they ask
// whether to trust it.
func (c Catalog) showSettings() error {
	s, err := c.loadSettings()
	if err != nil {
		return err
	}
	rows := [][2]string{
		{adminproto.AdminSettingUserAutoApprove, strconv.FormatBool(s.UserAutoApprove)},
		{adminproto.AdminSettingLockOnDisconnect, strconv.FormatBool(s.LockOnDisconnect)},
		{adminproto.AdminSettingPassphraseTimeout, s.PassphraseTimeout},
		{adminproto.AdminSettingTheme, s.Theme},
		{adminproto.AdminSettingAgentChanges, s.AgentChanges},
	}
	if s.NodeRole != "cosigner" {
		// A cosigner node holds no accounts to restrict.
		rows = append(rows,
			[2]string{adminproto.AdminSettingRequireContained, strconv.FormatBool(s.RequireContained)},
			[2]string{adminproto.AdminSettingRequireCosigner, strconv.FormatBool(s.RequireCosigner)},
		)
	}
	rows = append(rows,
		[2]string{"node_role", s.NodeRole},
		[2]string{"passphrase_method", s.PassphraseMethod},
		[2]string{"endpoint", s.EndpointDisplayURL},
		[2]string{"ssh_host_key", s.SSHFingerprint},
		[2]string{"ssh_clients", strconv.Itoa(s.SSHClients)},
		[2]string{"signer_port", strconv.Itoa(s.SignerPort)},
		[2]string{"teal_compile_network", s.TEALCompileNet},
	)
	for _, row := range rows {
		if row[1] == "" {
			continue
		}
		_, _ = fmt.Fprintln(c.Streams.Stdout, termsafe.Line(fmt.Sprintf("%-21s %s", row[0], row[1])))
	}
	for _, key := range s.UnsavedSettings {
		c.warn("%s is in effect but not saved; a restart reverts it", key)
	}
	return nil
}

// setSetting changes one setting with the update the Settings screen sends.
// The two that hand approval away, agent_changes direct and User
// Auto-Approve on, are first confirmed on the terminal, as the screen
// confirms the first, after what they do; a value already in effect is
// left alone. The signer validates every value.
func (c Catalog) setSetting(key, value string) error {
	if c.UnlockedAtLogin {
		c.warn("the signer was locked and was unlocked to make this change; " +
			"it locks again when apadmin exits unless lock_on_disconnect is false")
	}
	loosening := (key == adminproto.AdminSettingAgentChanges && value == adminproto.AgentChangesDirect) ||
		(key == adminproto.AdminSettingUserAutoApprove && value == "true")
	if loosening {
		settings, err := c.loadSettings()
		if err != nil {
			return err
		}
		if (key == adminproto.AdminSettingAgentChanges && settings.AgentChanges == value) ||
			(key == adminproto.AdminSettingUserAutoApprove && settings.UserAutoApprove) {
			c.info("%s is already %s", key, value)
			return nil
		}
		confirmation, err := c.looseningConfirmation(key)
		if err != nil {
			return err
		}
		confirmed, err := c.ConfirmOnTerminal(confirmation)
		if err != nil {
			return err
		}
		if !confirmed {
			return fmt.Errorf("%s not changed", key)
		}
	}
	var result protocol.UpdateAdminSettingResultMessage
	if err := c.Client.Request(protocol.UpdateAdminSettingMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeUpdateAdminSetting, ID: c.requestID("settings-set")},
		Key:         key, Value: value,
	}, &result); err != nil {
		return err
	}
	if result.Code == protocol.ResultCodeAppliedNotSaved {
		// Not a refusal: the value holds now, and a restart reverts it.
		reason := result.Error
		if reason == "" {
			reason = key + " is in effect but not saved"
		}
		return protocol.WithCode(result.Code, errors.New(reason))
	}
	if !result.Success {
		return resultError("setting "+key+" not changed", result.Code, result.Error)
	}
	c.info("%s set to %s", key, value)
	return nil
}

// looseningConfirmation is what the terminal shows before key is set to its
// loosening value, the question last.
func (c Catalog) looseningConfirmation(key string) (string, error) {
	if key == adminproto.AdminSettingUserAutoApprove {
		return "TURN ON USER AUTO-APPROVE\n" + UserAutoApproveEffect + "\nTurn on User Auto-Approve? [y/N]: ", nil
	}
	var enrolled protocol.EnrolledKeysListMessage
	if err := c.Client.Request(protocol.ListEnrolledKeysMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListEnrolledKeys, ID: c.requestID("settings-agents")},
	}, &enrolled); err != nil {
		return "", fmt.Errorf("read the enrolled agents: %w", err)
	}
	var policy protocol.PolicyMessage
	if err := c.Client.Request(protocol.GetPolicyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetPolicy, ID: c.requestID("settings-policy")},
	}, &policy); err != nil {
		return "", fmt.Errorf("read the policy summary: %w", err)
	}
	if !policy.Success {
		return "", resultError("read the policy summary", policy.Code, policy.Error)
	}
	var b strings.Builder
	b.WriteString("SWITCH AGENT CHANGES TO DIRECT\n" + AgentChangesDirectLead + "\n" + AgentChangesDirectEffects + "\n")
	agents := EnrolledAgents(enrolled.Keys)
	fmt.Fprintf(&b, "Enrolled agents: %d\n", len(agents))
	for _, agent := range agents {
		line := "  " + agent.Fingerprint
		if agent.Label != "" {
			line += "  " + termsafe.ResultLabel(agent.Label)
		}
		b.WriteString(termsafe.Line(line) + "\n")
	}
	keys := DefaultPolicyKeys(policy.Keys)
	fmt.Fprintf(&b, "Keys following the node default: %d\n", len(keys))
	for _, key := range keys {
		b.WriteString(termsafe.Line("  "+key) + "\n")
	}
	b.WriteString("Switch agent changes to direct? [y/N]: ")
	return b.String(), nil
}

// EnrolledAgents are the enrolled keys the agent registry holds.
func EnrolledAgents(keys []protocol.EnrolledKeyInfo) []protocol.EnrolledKeyInfo {
	var agents []protocol.EnrolledKeyInfo
	for _, key := range keys {
		if key.Role == string(auth.RoleAgent) {
			agents = append(agents, key)
		}
	}
	return agents
}

// DefaultPolicyKeys are the held keys that follow the node default policy.
func DefaultPolicyKeys(keys []protocol.PolicyKeyStatusWire) []string {
	var following []string
	for _, key := range keys {
		if key.Status == adminproto.PolicyKeyDefault {
			following = append(following, key.Key)
		}
	}
	return following
}

// lockSigner locks the signer with the request the screen's lock sends.
func (c Catalog) lockSigner() error {
	var result protocol.LockIdentityResultMessage
	if err := c.Client.Request(protocol.LockIdentityMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeLockIdentity, ID: c.requestID("lock")},
		Reason:      lockReason,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("lock failed", result.Code, result.Error)
	}
	c.info("signer locked")
	return nil
}
