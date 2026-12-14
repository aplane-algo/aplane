// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"

	"github.com/TxnLab/zerosignal/go/zs"
)

// spendJournal is the SDK's ticket journal as the plugin hands it over: the
// durable file journal, with every failure blocking further spending, and
// each open row and deletion recorded in the spend ledger. The SDK logs a
// failed journal write and carries on, so this is how the plugin learns of
// one.
type spendJournal struct {
	inner zs.TicketJournal
	guard *spendGuard
}

var _ zs.TicketJournal = (*spendJournal)(nil)

func (j *spendJournal) Put(ctx context.Context, rec zs.TicketRecord) error {
	if err := j.inner.Put(ctx, rec); err != nil {
		j.guard.latch(fmt.Errorf("the ticket journal could not record ticket %s: %w", rec.TicketID, err))
		return err
	}
	if rec.Status == zs.TicketOpen {
		j.guard.noteOpen(rec)
	}
	return nil
}

func (j *spendJournal) Delete(ctx context.Context, ticketID string) error {
	if err := j.inner.Delete(ctx, ticketID); err != nil {
		j.guard.latch(fmt.Errorf("the ticket journal could not forget ticket %s: %w", ticketID, err))
		return err
	}
	j.guard.noteJournalDeleted(ticketID)
	return nil
}

func (j *spendJournal) List(ctx context.Context, payer string, d zs.Deployment) ([]zs.TicketRecord, error) {
	recs, err := j.inner.List(ctx, payer, d)
	if err != nil {
		j.guard.latch(fmt.Errorf("the ticket journal could not be read: %w", err))
	}
	return recs, err
}
