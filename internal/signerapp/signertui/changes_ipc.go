// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// ChangesListMsg carries one page of the change queue.
type ChangesListMsg struct {
	List protocol.ChangesListMessage
}

// ChangeReviewMsg carries one change's review.
type ChangeReviewMsg struct {
	Review protocol.ChangeReviewMessage
}

// ChangeDocumentMsg carries one document a change proposes.
type ChangeDocumentMsg struct {
	Document protocol.ChangeDocumentMessage
}

// ApproveChangeResultMsg carries the outcome of one change's approval.
type ApproveChangeResultMsg struct {
	Result protocol.ApproveChangeResultMessage
}

// RejectChangeResultMsg carries the outcome of one change's rejection.
type RejectChangeResultMsg struct {
	Result protocol.RejectChangeResultMessage
}

func init() {
	signerMessageDecoders[protocol.MsgTypeChangesList] = decodeAs(func(r protocol.ChangesListMessage) tea.Msg {
		return ChangesListMsg{List: r}
	})
	signerMessageDecoders[protocol.MsgTypeChangeReview] = decodeAs(func(r protocol.ChangeReviewMessage) tea.Msg {
		return ChangeReviewMsg{Review: r}
	})
	signerMessageDecoders[protocol.MsgTypeChangeDocument] = decodeAs(func(r protocol.ChangeDocumentMessage) tea.Msg {
		return ChangeDocumentMsg{Document: r}
	})
	signerMessageDecoders[protocol.MsgTypeApproveChangeResult] = decodeAs(func(r protocol.ApproveChangeResultMessage) tea.Msg {
		return ApproveChangeResultMsg{Result: r}
	})
	signerMessageDecoders[protocol.MsgTypeRejectChangeResult] = decodeAs(func(r protocol.RejectChangeResultMessage) tea.Msg {
		return RejectChangeResultMsg{Result: r}
	})
}

// changesPage is the page size the list asks for; it reads every page.
const changesPage = 100

func (m Model) sendListChangesCmd(id, cursor string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.ListChangesMessage{BaseMessage: base(protocol.MsgTypeListChanges, id), Cursor: cursor, Limit: changesPage})
	})
}

func (m Model) sendGetChangeReviewCmd(id, changeID string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetChangeReviewMessage{BaseMessage: base(protocol.MsgTypeGetChangeReview, id), ChangeID: changeID})
	})
}

func (m Model) sendGetChangeDocumentCmd(id, changeID, key string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.GetChangeDocumentMessage{BaseMessage: base(protocol.MsgTypeGetChangeDocument, id), ChangeID: changeID, Key: key})
	})
}

func (m Model) sendApproveChangeCmd(id, changeID, digest string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.ApproveChangeMessage{BaseMessage: base(protocol.MsgTypeApproveChange, id), ChangeID: changeID, ContentSHA256: digest})
	})
}

func (m Model) sendRejectChangeCmd(id, changeID, reason string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.RejectChangeMessage{BaseMessage: base(protocol.MsgTypeRejectChange, id), ChangeID: changeID, Reason: reason})
	})
}
