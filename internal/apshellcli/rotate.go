// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"io"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/rotatingtext"
	"github.com/aplane-algo/aplane/internal/submitwatch"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const rotateUsage = "rotate <account> [nowait] | rotate status [<account>]"

type rotateProjection struct {
	Account            string `json:"account"`
	PreviousAuthorizer string `json:"previous_authorizer"`
	Authorizer         string `json:"authorizer,omitempty"`
	TxID               string `json:"tx_id,omitempty"`
	Confirmed          bool   `json:"confirmed"`
	Simulated          bool   `json:"simulated"`
}

type rotatingAccountProjection struct {
	Account    string   `json:"account"`
	Authorizer string   `json:"authorizer"`
	Alerts     []string `json:"alerts,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	// SignerViewDiffers is set when signer, the signer's last finished
	// pass, is of another authorizer than authorizer, which apshell read
	// now. When signer is absent the signer reported no view at all.
	SignerViewDiffers bool `json:"signer_view_differs,omitempty"`
	// Signer is the signer's own view of the account: observed authorizer,
	// classification, cached entry count and recovery state.
	Signer *signerapi.RotatingAccountStatus `json:"signer,omitempty"`
}

type rotateStatusProjection struct {
	Accounts []rotatingAccountProjection `json:"accounts"`
}

// cmdRotate sends a rotate-only spend or reports rotating accounts.
func (r *REPLState) cmdRotate(args []string, _ *command.Context) (command.Result, error) {
	if len(args) >= 1 && args[0] == "status" {
		if len(args) > 2 {
			return nil, fmt.Errorf("usage: %s", rotateUsage)
		}
		account := ""
		if len(args) == 2 {
			account = args[1]
		}
		return r.runRotateStatus(account)
	}
	if len(args) < 1 || len(args) > 2 || (len(args) == 2 && args[1] != "nowait") {
		return nil, fmt.Errorf("usage: %s", rotateUsage)
	}
	result, err := r.app().Rotate(r.commandContext(), apshellapp.RotateRequest{
		Account: args[0],
		Wait:    submitwatch.Wait(r.commandContext(), len(args) == 1),
	})
	if err != nil {
		return nil, err
	}
	simulated := r.app().IsSimulateEnabled()
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.renderSubmissionOutput(result.Output)
			r.renderWarnings(result.Warnings)
			if simulated {
				return
			}
			r.printf("Rotate-only spend submitted: %s\n", result.TxID)
			if result.Confirmed {
				r.printf("Rotated %s: authorizer %s -> %s\n",
					r.app().FormatAddress(result.Account), result.PreviousAuthorizer, result.Authorizer)
			}
		})
	}, rotateProjection{
		Account: result.Account, PreviousAuthorizer: result.PreviousAuthorizer, Authorizer: result.Authorizer,
		TxID: result.TxID, Confirmed: result.Confirmed, Simulated: simulated,
	})
}

func (r *REPLState) runRotateStatus(account string) (command.Result, error) {
	result, err := r.app().RotateStatus(r.commandContext(), account)
	if err != nil {
		return nil, err
	}
	projection := rotateStatusProjection{Accounts: []rotatingAccountProjection{}}
	for _, status := range result.Accounts {
		projection.Accounts = append(projection.Accounts, rotatingAccountProjection{
			Account: status.Account, Authorizer: status.Authorizer, Alerts: status.Alerts, Notes: status.Notes,
			SignerViewDiffers: status.SignerViewDiffers, Signer: status.Signer,
		})
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			if len(result.Accounts) == 0 {
				r.printf("No rotating accounts\n")
				return
			}
			for _, status := range result.Accounts {
				r.printf("%s\n  authorizer: %s\n", r.app().FormatAddress(status.Account), status.Authorizer)
				renderSignerRotatingView(r, "  ", status.Signer, status.SignerViewDiffers)
				if len(status.Alerts) == 0 {
					r.printf("  alerts: none\n")
				}
				for _, alert := range status.Alerts {
					r.printf("  ALERT: %s\n", alert)
				}
				for _, note := range status.Notes {
					r.printf("  note: %s\n", note)
				}
			}
		})
	}, projection)
}

// renderSignerRotatingView prints the signer's classification, cached entry
// count (sparse records, not coverage from stage 0) and recovery state for one
// account.
//
// The authorizer printed above is read from apshell's algod now. The signer's
// view is from its last finished pass, which read the signer's algod when it
// began. differs says the signer saw another authorizer. Most often a spend
// confirmed after the signer's read; it can also be apshell's node that is
// behind, or the two reading different networks, and nothing here can tell
// which. So the line claims no direction: it names what the signer saw and
// when, does not call that stage live, leaves out its readiness, and the
// lines after it say that the alerts and notes below come from the same read.
func renderSignerRotatingView(r *REPLState, indent string, s *signerapi.RotatingAccountStatus, differs bool) {
	if s == nil {
		r.printf("%ssigner: no view of this account in its status; it reports the keys it holds after a background pass, while unlocked\n", indent)
		return
	}
	lead := indent + "signer: "
	preparation := ", " + termsafe.Line(s.Preparation)
	if differs {
		lead += "sees another authorizer; "
		if s.Round != 0 {
			lead += fmt.Sprintf("at round %d ", s.Round)
		}
		lead += fmt.Sprintf("it saw %s, ", termsafe.Line(s.Authorizer))
		// Readiness is of the stage the signer saw, not of the authorizer above.
		preparation = ""
	}
	switch s.Classification {
	case signerapi.RotatingClassStage:
		switch {
		case s.Stage == nil:
			// A signer that names no stage still gets its line, so the lines
			// that follow a differing view are never left without it.
			r.printf("%sa stage it did not number%s, %d cached entries\n", lead, preparation, s.CachedEntries)
		case differs:
			r.printf("%sstage %d%s, %d cached entries\n", lead, *s.Stage, preparation, s.CachedEntries)
		default:
			r.printf("%slive stage %d%s, %d cached entries\n", lead, *s.Stage, preparation, s.CachedEntries)
		}
	case signerapi.RotatingClassHeldKey:
		r.printf("%srekeyed to a key this signer holds, %d cached entries\n", lead, s.CachedEntries)
	case signerapi.RotatingClassUnknown:
		r.printf("%sauthorizer not placed, %d cached entries\n", lead, s.CachedEntries)
	default:
		r.printf("%saccount not read in the last pass, %d cached entries\n", lead, s.CachedEntries)
	}
	if differs {
		r.printf("%s  this view, and any alert or note below, is from that read; the signer reads again on its next pass\n", indent)
		r.printf("%s  if the two still differ after that, apshell and the signer are reading different nodes or networks\n", indent)
	}
	for _, line := range rotatingtext.RecoveryLines(indent, s.Recovery) {
		r.printf("%s\n", line)
	}
}
