// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package lsigresource

import "fmt"

// SingleTransactionOpcodeCeiling is the v42 stateless per-group-member
// opcode unit. It may be used as a conservative path ceiling only for a
// program independently reviewed to fit one unit; it is not an analyzer.
const SingleTransactionOpcodeCeiling = 20_000

// AuthorizationPath is a closed signing path whose argument and opcode
// ceilings may differ while the compiled program remains the same.
type AuthorizationPath uint8

const (
	PathDefault AuthorizationPath = iota + 1
	PathSpend
	PathSpendingRekey
	// PathListedRekey is a pure rekey to an address on the account's rekey-to
	// list. Every bounded profile carries it, as it carries the spending-key
	// rekey, whether or not this account can take it.
	PathListedRekey
	// PathFollower names a group-signing program's follower ceiling
	// (OpcodeProfile.Follower) where ceilings are checked against node costs.
	// A follower's usage is Profile.FollowerUsage's, on its own path.
	PathFollower
)

// MaximumDeclaredOpcodeCost is the largest path ceiling accepted in durable
// metadata. It is the full v42 group pool, not a per-transaction allowance.
const MaximumDeclaredOpcodeCost = 16 * SingleTransactionOpcodeCeiling

// OpcodeProfile is the durable portion of a LogicSig resource profile. The
// program length and argument maxima are derived from other authoritative key
// fields; only reviewed opcode ceilings need their own stored contract.
type OpcodeProfile struct {
	Default       uint64 `json:"default,omitempty"`
	Spend         uint64 `json:"spend,omitempty"`
	SpendingRekey uint64 `json:"spending_rekey,omitempty"`
	ListedRekey   uint64 `json:"listed_rekey,omitempty"`
	// Follower is a group-signing program's ceiling for a transaction that
	// rests on an earlier one's signature. The other ceilings are then the
	// leader's.
	Follower uint64 `json:"follower,omitempty"`
}

// DefaultOpcodeProfile returns the closed profile for a non-bounded LogicSig.
func DefaultOpcodeProfile(maxCost uint64) OpcodeProfile {
	return OpcodeProfile{Default: maxCost}
}

// HostOpcodeProfile returns the closed profile of a host account's paths.
func HostOpcodeProfile(spend, spendingRekey, listedRekey uint64) OpcodeProfile {
	return OpcodeProfile{Spend: spend, SpendingRekey: spendingRekey, ListedRekey: listedRekey}
}

// Validate checks that exactly the expected path vocabulary is populated.
func (p OpcodeProfile) Validate(bounded bool) error {
	check := func(path string, value uint64, required bool) error {
		if required && value == 0 {
			return fmt.Errorf("%w: %s opcode ceiling is missing", ErrInvalidUsage, path)
		}
		if !required && value != 0 {
			return fmt.Errorf("%w: %s opcode ceiling is not valid for this profile", ErrInvalidUsage, path)
		}
		if value > MaximumDeclaredOpcodeCost {
			return fmt.Errorf("%w: %s opcode ceiling %d exceeds maximum %d", ErrInvalidUsage, path, value, MaximumDeclaredOpcodeCost)
		}
		return nil
	}
	if err := check("default", p.Default, !bounded); err != nil {
		return err
	}
	if err := check("spend", p.Spend, bounded); err != nil {
		return err
	}
	if err := check("spending_rekey", p.SpendingRekey, bounded); err != nil {
		return err
	}
	if err := check("listed_rekey", p.ListedRekey, bounded); err != nil {
		return err
	}
	// A follower ceiling is optional: a program that signs each transaction
	// has none.
	if p.Follower > MaximumDeclaredOpcodeCost {
		return fmt.Errorf("%w: follower opcode ceiling %d exceeds maximum %d", ErrInvalidUsage, p.Follower, MaximumDeclaredOpcodeCost)
	}
	return nil
}

// PathProfile is the maximum resource use of one reachable authorization path.
type PathProfile struct {
	ArgumentBytes uint64 `json:"argument_bytes"`
	MaxOpcodeCost uint64 `json:"max_opcode_cost"`
}

// Profile materializes the resources for one stored final LogicSig program.
// ProgramBytes is derived from the final bytecode rather than persisted as an
// independent authority. Bounded paths are explicit; they never fall back to
// Default silently.
type Profile struct {
	ProgramBytes  uint64       `json:"program_bytes"`
	Default       *PathProfile `json:"default,omitempty"`
	Spend         *PathProfile `json:"spend,omitempty"`
	SpendingRekey *PathProfile `json:"spending_rekey,omitempty"`
	ListedRekey   *PathProfile `json:"listed_rekey,omitempty"`
	// Follower holds only the follower opcode ceiling: a follower's arguments
	// are its path's less the base signature, which FollowerUsage takes.
	Follower *PathProfile `json:"follower,omitempty"`
}

// Materialize combines derived program/argument sizes with the durable opcode
// ceilings. Bounded path arguments must contain both closed paths.
func Materialize(programBytes uint64, defaultArgs *uint64, hostArgs map[AuthorizationPath]uint64, opcodes OpcodeProfile) (Profile, error) {
	bounded := defaultArgs == nil
	if err := opcodes.Validate(bounded); err != nil {
		return Profile{}, err
	}
	profile := Profile{ProgramBytes: programBytes}
	if opcodes.Follower != 0 {
		profile.Follower = &PathProfile{MaxOpcodeCost: opcodes.Follower}
	}
	if !bounded {
		profile.Default = &PathProfile{ArgumentBytes: *defaultArgs, MaxOpcodeCost: opcodes.Default}
		return profile, nil
	}
	spend, spendOK := hostArgs[PathSpend]
	spendingRekey, spendingRekeyOK := hostArgs[PathSpendingRekey]
	listedRekey, listedRekeyOK := hostArgs[PathListedRekey]
	if !spendOK || !spendingRekeyOK || !listedRekeyOK {
		return Profile{}, fmt.Errorf("%w: host argument profile is incomplete", ErrInvalidUsage)
	}
	profile.Spend = &PathProfile{ArgumentBytes: spend, MaxOpcodeCost: opcodes.Spend}
	profile.SpendingRekey = &PathProfile{ArgumentBytes: spendingRekey, MaxOpcodeCost: opcodes.SpendingRekey}
	profile.ListedRekey = &PathProfile{ArgumentBytes: listedRekey, MaxOpcodeCost: opcodes.ListedRekey}
	return profile, nil
}

// UsageForPath returns a complete solver usage for the selected path.
func (p Profile) UsageForPath(path AuthorizationPath) (Usage, error) {
	if p.ProgramBytes == 0 {
		return Usage{}, fmt.Errorf("%w: profile program is empty", ErrInvalidUsage)
	}
	var selected *PathProfile
	switch path {
	case PathDefault:
		selected = p.Default
	case PathSpend:
		selected = p.Spend
	case PathSpendingRekey:
		selected = p.SpendingRekey
	case PathListedRekey:
		selected = p.ListedRekey
	default:
		return Usage{}, fmt.Errorf("%w: unknown authorization path %d", ErrInvalidUsage, path)
	}
	if selected == nil {
		return Usage{}, fmt.Errorf("%w: authorization path %d has no resource profile", ErrInvalidUsage, path)
	}
	if selected.MaxOpcodeCost == 0 {
		return Usage{}, fmt.Errorf("%w: authorization path %d has zero opcode ceiling", ErrInvalidUsage, path)
	}
	return Usage{
		ProgramBytes:  p.ProgramBytes,
		ArgumentBytes: selected.ArgumentBytes,
		MaxOpcodeCost: selected.MaxOpcodeCost,
	}, nil
}

// FollowerUsage returns a follower's usage on path: the path's program and
// argument bytes, less leaderBytes, the arguments only its account's first
// transaction in the group carries. A follower of a program that signs once per
// group (groupSigning) checks no signature and runs under the follower
// ceiling; any other checks its own and keeps the path's.
func (p Profile) FollowerUsage(path AuthorizationPath, leaderBytes uint64, groupSigning bool) (Usage, error) {
	usage, err := p.UsageForPath(path)
	if err != nil {
		return Usage{}, err
	}
	if usage.ArgumentBytes < leaderBytes {
		return Usage{}, fmt.Errorf("%w: path %d carries %d argument bytes, fewer than the leader's own %d", ErrInvalidUsage, path, usage.ArgumentBytes, leaderBytes)
	}
	usage.ArgumentBytes -= leaderBytes
	if groupSigning {
		if p.Follower == nil || p.Follower.MaxOpcodeCost == 0 {
			return Usage{}, fmt.Errorf("%w: profile has no follower ceiling", ErrInvalidUsage)
		}
		usage.MaxOpcodeCost = p.Follower.MaxOpcodeCost
	}
	return usage, nil
}

// Clone returns a deep copy suitable for immutable runtime snapshots.
func (p Profile) Clone() Profile {
	return Profile{
		ProgramBytes:  p.ProgramBytes,
		Default:       clonePathProfile(p.Default),
		Spend:         clonePathProfile(p.Spend),
		SpendingRekey: clonePathProfile(p.SpendingRekey),
		ListedRekey:   clonePathProfile(p.ListedRekey),
		Follower:      clonePathProfile(p.Follower),
	}
}

func clonePathProfile(profile *PathProfile) *PathProfile {
	if profile == nil {
		return nil
	}
	cloned := *profile
	return &cloned
}
