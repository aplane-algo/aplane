// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// applyDirectLocked applies filing at once under agent_changes direct, with
// the store mutation lock held, the filer admitted, its request ID new, and
// the changes an interrupted application left applying resolved. The
// delegation stands in for the operator's review, so the filing does what
// an approval does but ask the session's authority over a reference: the
// audit log must be open, judge judges it against the node now, and it is
// filed already reserved (FileDirect), its agent the decider, in one
// publish that also marks stale every pending change whose base moved. A
// change that mints a generation is reserved at the generation current now
// and charged to its agent's budget (chargeDirect) before that publish, the
// charge refunded when the queue files nothing, so only a change filed is
// charged, whatever becomes of it. Then the approval's tail applies it
// (applyReservedLocked). A refusal before that publish files nothing; one
// after it ends the change failed, as no review follows.
func (s Service) applyDirectLocked(ctx context.Context, filing changequeue.Filing, chargeDirect adminproto.DirectChangeCharger, judge func() *adminproto.ChangeResult) adminproto.ChangeResult {
	if s.ChangeAudit == nil {
		return changeFailure(protocol.ResultCodeAuditUnavailable, "the daemon has no audit log, because it could not be opened at startup, so no change is applied at once")
	}
	if refusal := judge(); refusal != nil {
		return *refusal
	}
	base, err := s.currentBase()
	if err != nil {
		return changeFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
	}
	reservedGen := ""
	if filing.Kind.MintsGeneration() {
		active, err := s.Runtime.ActivePaths()
		if err != nil {
			return changeFailure(protocol.ResultCodePolicyUnavailable, "the node's current generation cannot be read now")
		}
		reservedGen = active.GenerationID()
	}
	refund := func() {}
	if filing.Kind.MintsGeneration() {
		if chargeDirect == nil {
			return changeFailure(protocol.ResultCodeDirectChangeLimit, "the request carries no budget for direct changes")
		}
		charged, err := chargeDirect()
		if err != nil {
			return changeFailure(protocol.ResultCodeDirectChangeLimit, err.Error())
		}
		refund = charged
	}
	now := s.now()
	filing.ID = changequeue.NewID()
	var stale []changequeue.Record
	reserved, notDurable, err := s.reserveLocked(now, func(q *changequeue.Queue) (*changequeue.Queue, changequeue.Record, error) {
		q, stale = markStale(q, base, now)
		return q.FileDirect(filing, reservedGen, now)
	})
	if err != nil {
		refund()
		return changeQueueFailure(err)
	}
	s.logChanges(stale)
	applied := s.applyReservedLocked(ctx, reserved, notDurable, func(code, msg string) adminproto.ApproveChangeResult {
		return s.failReservedLocked(ctx, reserved, code, msg)
	})
	return s.directResult(applied, notDurable)
}

// failReservedLocked ends a direct filing's reserved change failed, the
// node having refused it before any commit, and returns the refusal with
// code and detail. Its agent reads the code only; detail, which may name
// the node's files, goes to the audit log and the daemon log
// (directResult). A finish the queue cannot record leaves the change
// applying for its next resolution, which finds no commit for it, or for a
// reference no import, and records it failed without the detail, so only
// the daemon log then has it.
func (s Service) failReservedLocked(ctx context.Context, reserved changequeue.Record, code, detail string) adminproto.ApproveChangeResult {
	result := approveFailure(code, detail)
	result.Change = changeSummary(reserved, nodeBase{}, "")
	finished, ok := s.finishLocked(reserved.ID, changequeue.StateFailed, "", "the node could not apply the change ("+code+")")
	if !ok {
		result.ReceiptError = "the change's outcome could not be recorded in the queue, so it stays applying until the next approval, agent filing or unlock records it failed"
		if !reserved.Kind.MintsGeneration() {
			result.ReceiptError = "the change's outcome could not be recorded in the queue, so it stays applying, its name held, until the next approval, agent filing, cosigner reference import or removal, unlock or restart records it failed"
		}
		return result
	}
	s.logChange(ctx, finished, code, detail)
	result.Change = changeSummary(finished, nodeBase{}, "")
	return result
}

// directResult answers a direct filing from its application: the change as
// the queue holds it, whose state says what became of it (applied, failed,
// or applying until its outcome is recorded). The queue durably holds the
// change once its reservation is durable, or once a later write recorded
// its outcome, which republished the reservation first. A change it may
// not hold durably fails with it (change_not_durable), and a retry with the
// same request ID returns it once the queue is durable. A change that
// failed, or stays applying, is reported to the daemon log with its code
// and detail, as no operator saw its approval: the agent reads only the
// result code, and the audit log may be what failed. One left applying
// because the queue could not record its outcome is reported with both the
// cause of that outcome and the receipt's failure.
func (s Service) directResult(applied adminproto.ApproveChangeResult, notDurable error) adminproto.ChangeResult {
	switch applied.Change.State {
	case string(changequeue.StateFailed):
		s.Deps.Warnf("agent change %s failed (%s): %s", applied.Change.ID, applied.Code, applied.Error)
		return adminproto.ChangeResult{Success: true, Change: applied.Change}
	case string(changequeue.StateApplying):
	default:
		return adminproto.ChangeResult{Success: true, Change: applied.Change}
	}
	var causes []string
	if applied.Code != "" {
		causes = append(causes, "("+applied.Code+") "+applied.Error)
	}
	if applied.ReceiptError != "" {
		causes = append(causes, applied.ReceiptError)
	}
	s.Deps.Warnf("agent change %s stays applying until its outcome is recorded: %s", applied.Change.ID, strings.Join(causes, "; "))
	if notDurable != nil {
		result := changeFailure(protocol.ResultCodeChangeNotDurable, "the change was filed but is not yet durable; retry with the same request ID")
		result.Change = applied.Change
		return result
	}
	return adminproto.ChangeResult{Success: true, Change: applied.Change}
}
