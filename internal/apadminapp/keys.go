// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/rotatingtext"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const keyUsage = "usage: apadmin key delete [--confirm] <address> [address...]"

// parseKey parses a key command. Deleting moves each key into the selected
// generation's deleted archive, so it needs an unlocked signer.
func parseKey(args []string) (catalogCommand, error) {
	if len(args) == 0 || args[0] != "delete" {
		return catalogCommand{}, errors.New(keyUsage)
	}
	confirm, addresses, err := parseConfirmedList("key delete", "<address> [address...]", args[1:])
	if err != nil {
		return catalogCommand{}, err
	}
	return unlockedCommand(func(c Catalog) error { return c.deleteKeys(confirm, addresses) }), nil
}

// deleteKeys deletes each address in turn and stops at the first refusal,
// saying how many it deleted before it. The count leaves out the address it
// stopped at, whose key a refusal can leave archived: the reload after the
// archive is what failed. Without confirm it asks once first.
func (c Catalog) deleteKeys(confirm bool, addresses []string) error {
	if !confirm && !c.Confirm(fmt.Sprintf("Delete %d key(s): %s? [y/N]: ", len(addresses), strings.Join(addresses, ", "))) {
		return errors.New("key deletion cancelled")
	}
	for i, address := range addresses {
		var result protocol.DeleteResultMessage
		if err := c.Client.Request(protocol.DeleteKeyMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeDeleteKey, ID: c.requestID("key-delete")},
			Address:     address,
		}, &result); err != nil {
			return fmt.Errorf("delete %s (%d of %d deleted before it): %w", address, i, len(addresses), err)
		}
		if !result.Success {
			return resultError(fmt.Sprintf("delete %s failed (%d of %d deleted before it)", address, i, len(addresses)), result.Code, result.Error)
		}
		c.info("deleted key %s into the deleted archive", address)
	}
	return nil
}

const rotateUsage = "usage: apadmin rotate recover <address> [--stage N] [--window W] [--max-stages M] [--timeout SECONDS] | apadmin rotate recover <address> cancel"

// parseRotate parses a rotate command: an operator's search for a rotating
// account's live stage. It runs in an observer session (AuthObserve): a
// grant lives only while the signer stays unlocked, and an owning session's
// end locks the signer under lock_on_disconnect. So a start needs a signer
// something else keeps unlocked, and a cancel runs whatever the lock state.
func parseRotate(args []string) (catalogCommand, error) {
	if len(args) < 2 || args[0] != "recover" || strings.HasPrefix(args[1], "-") {
		return catalogCommand{}, errors.New(rotateUsage)
	}
	msg := protocol.RotatingRecoverMessage{Account: args[1], Action: signerapi.RotatingRecoverActionStart}
	rest := args[2:]
	if len(rest) == 1 && rest[0] == "cancel" {
		msg.Action = signerapi.RotatingRecoverActionCancel
		return observerCommand(func(c Catalog) error { return c.recoverRotating(msg) }), nil
	}
	fs := flag.NewFlagSet("apadmin rotate recover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	stage := fs.Uint64("stage", 0, "the stage believed live")
	fs.Uint64Var(&msg.Window, "window", 0, "stages to probe on each side of --stage")
	fs.Uint64Var(&msg.MaxStages, "max-stages", 0, "the search's derivation budget")
	fs.Int64Var(&msg.TimeoutSeconds, "timeout", 0, "the search's derivation time in seconds")
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return catalogCommand{}, errors.New(rotateUsage)
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "stage" {
			msg.Stage = stage
		}
	})
	if msg.Window != 0 && msg.Stage == nil {
		return catalogCommand{}, errors.New("--window needs --stage")
	}
	return observerCommand(func(c Catalog) error { return c.recoverRotating(msg) }), nil
}

func (c Catalog) recoverRotating(msg protocol.RotatingRecoverMessage) error {
	msg.BaseMessage = protocol.BaseMessage{Type: protocol.MsgTypeRotatingRecover, ID: c.requestID("rotate-recover")}
	var result protocol.RotatingRecoverResultMessage
	if err := c.Client.Request(msg, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("rotate recover failed", result.Code, result.Error)
	}
	switch {
	case result.Action == signerapi.RotatingRecoverActionCancel && result.GrantID == 0:
		c.info("%s: no recovery was running", result.Account)
	case result.Action == signerapi.RotatingRecoverActionCancel:
		c.info("%s: recovery grant %d cancelled", result.Account, result.GrantID)
	default:
		c.info("%s: recovery grant %d started; the signer searches in the background until it finds the stage, the grant runs out, or the signer locks", result.Account, result.GrantID)
	}
	for _, line := range rotatingtext.RecoveryLines("  ", result.Recovery) {
		c.info("%s", line)
	}
	return nil
}
