// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const settingsUsage = "usage: apadmin settings <show | set SETTING VALUE>"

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
// User Auto-Approve on hands approval away, so it is first confirmed on the
// terminal after what it does; already on, it is left alone. The signer
// validates every value.
func (c Catalog) setSetting(key, value string) error {
	if c.UnlockedAtLogin {
		c.warn("the signer was locked and was unlocked to make this change; " +
			"it locks again when apadmin exits unless lock_on_disconnect is false")
	}
	if key == adminproto.AdminSettingUserAutoApprove && value == "true" {
		settings, err := c.loadSettings()
		if err != nil {
			return err
		}
		if settings.UserAutoApprove {
			c.info("%s is already %s", key, value)
			return nil
		}
		confirmed, err := c.ConfirmOnTerminal("TURN ON USER AUTO-APPROVE\n" + UserAutoApproveEffect + "\nTurn on User Auto-Approve? [y/N]: ")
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
