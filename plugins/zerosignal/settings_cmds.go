// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"regexp"
	"time"
)

// operationTTL is how long a proposed change waits for its confirmation.
const operationTTL = 5 * time.Minute

// pendingChange is a settings change the host showed the person, waiting
// for the follow-up that applies it. It holds only in memory, so a restart
// forgets it and the host asks again.
type pendingChange struct {
	base     uint64
	proposed settings
	expires  time.Time
}

// proposeSettings answers a settings command. The first call proposes the
// change under a new operation; the host's follow-up applies it if the
// operation is known, unexpired, single-use, and still the same change of
// the same revision. Anything else proposes again.
func (s *server) proposeSettings(params executeParams, edit func(*settings) error) executeResult {
	if s.turnRunning() {
		return executeResult{Message: "a model turn is running; change the settings after it"}
	}
	current := s.state.settings
	next := current
	if err := edit(&next); err != nil {
		return executeResult{Message: err.Error()}
	}
	if err := next.check(current.Payer); err != nil {
		return executeResult{Message: "not a usable setting: " + err.Error()}
	}
	if next == current {
		return executeResult{Success: true, Message: "The settings already say that."}
	}
	now := time.Now()
	if confirmed := params.Context.Confirmed; confirmed != nil {
		op, ok := s.ops[confirmed.OperationID]
		delete(s.ops, confirmed.OperationID)
		if ok && now.Before(op.expires) && op.base == current.Revision && op.proposed == next {
			return s.applySettings(next)
		}
	}
	for id, op := range s.ops {
		if !now.Before(op.expires) {
			delete(s.ops, id)
		}
	}
	id, err := newOperationID()
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	if s.ops == nil {
		s.ops = map[string]pendingChange{}
	}
	s.ops[id] = pendingChange{base: current.Revision, proposed: next, expires: now.Add(operationTTL)}
	shown := next
	shown.Revision = current.Revision + 1
	status := shown.status()
	return executeResult{Success: true, Confirm: &confirmRequest{OperationID: id, Settings: &status}}
}

// applySettings saves next under the next revision, which voids consent to
// asks under the old settings.
func (s *server) applySettings(next settings) executeResult {
	previous := s.state.settings
	next.Revision = previous.Revision + 1
	s.state.settings = next
	if err := s.state.saveSettings(); err != nil {
		s.state.settings = previous
		return executeResult{Message: "the settings were not saved: " + err.Error()}
	}
	return executeResult{Success: true, Message: fmt.Sprintf("Settings changed (revision %d).", next.Revision)}
}

func (s *server) turnRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running != nil
}

func newOperationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "op-" + hex.EncodeToString(b[:]), nil
}

// capEdit sets the spend caps from USDC amounts.
func capEdit(perAsk, perDay string) func(*settings) error {
	return func(s *settings) error {
		ask, err := parseUSDC(perAsk)
		if err != nil {
			return fmt.Errorf("per-ask cap: %w", err)
		}
		day, err := parseUSDC(perDay)
		if err != nil {
			return fmt.Errorf("daily cap: %w", err)
		}
		s.PerAskLimit, s.DailyLimit = ask, day
		return nil
	}
}

// teeEdit sets whether a turn needs TEE attestation.
func teeEdit(value string) func(*settings) error {
	return func(s *settings) error {
		switch value {
		case "on":
			s.TEERequired = true
		case "off":
			s.TEERequired = false
		default:
			return errors.New("usage: zs tee on | off")
		}
		return nil
	}
}

var usdcAmount = regexp.MustCompile(`^([0-9]{1,14})(?:\.([0-9]{1,6}))?$`)

// parseUSDC reads a USDC amount, at most six decimals, as whole microUSDC.
func parseUSDC(text string) (uint64, error) {
	m := usdcAmount.FindStringSubmatch(text)
	if m == nil {
		return 0, fmt.Errorf("%q is not a USDC amount with at most six decimals", text)
	}
	var whole, frac uint64
	for _, c := range m[1] {
		whole = whole*10 + uint64(c-'0')
	}
	digits := m[2]
	for len(digits) < 6 {
		digits += "0"
	}
	for _, c := range digits {
		frac = frac*10 + uint64(c-'0')
	}
	hi, lo := bits.Mul64(whole, 1_000_000)
	sum, carry := bits.Add64(lo, frac, 0)
	if hi != 0 || carry != 0 {
		return 0, fmt.Errorf("%q is too large", text)
	}
	return sum, nil
}
