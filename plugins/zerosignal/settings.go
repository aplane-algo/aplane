// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const settingsSchemaVersion = 1

// The deployment inference pays on. Inference always pays on Algorand
// mainnet, whatever network the shell's tools act on.
const (
	deploymentMainnet = "mainnet"
	payerNetwork      = "mainnet"
	// The payer pays in USDC, counted in whole microUSDC. asset is the unit
	// name the host shows.
	payerAsset    = "USDC"
	payerDecimals = 6
)

// The defaults a new payer starts with (design v3, "Spend guard"), and the
// model apshell's tool calling was first tested on.
const (
	defaultModel       = "gpt-oss-120b"
	defaultPerAskLimit = 500_000
	defaultDailyLimit  = 5_000_000
)

// settings is settings.json: what the person chose for this payer. Every
// change bumps Revision, which consent to an ask is bound to.
type settings struct {
	SchemaVersion int    `json:"schema_version"`
	Payer         string `json:"payer"`
	Deployment    string `json:"deployment"`
	Model         string `json:"model"`
	TEERequired   bool   `json:"tee_required"`
	// The spend caps, in whole microUSDC.
	PerAskLimit uint64 `json:"per_ask_limit"`
	DailyLimit  uint64 `json:"daily_limit"`
	Revision    uint64 `json:"revision"`
}

var modelID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

func defaultSettings(payer string) settings {
	return settings{
		SchemaVersion: settingsSchemaVersion,
		Payer:         payer,
		Deployment:    deploymentMainnet,
		Model:         defaultModel,
		TEERequired:   true,
		PerAskLimit:   defaultPerAskLimit,
		DailyLimit:    defaultDailyLimit,
		Revision:      1,
	}
}

// check refuses settings this build cannot use as they stand. It never
// repairs them.
func (s settings) check(payer string) error {
	switch {
	case s.SchemaVersion != settingsSchemaVersion:
		return fmt.Errorf("schema version %d, not %d", s.SchemaVersion, settingsSchemaVersion)
	case s.Payer != payer:
		return fmt.Errorf("they name payer %s, but payer.key holds %s", s.Payer, payer)
	case s.Deployment != deploymentMainnet:
		return fmt.Errorf("deployment %q, not %q", s.Deployment, deploymentMainnet)
	case !modelID.MatchString(s.Model):
		return fmt.Errorf("model %q is not a model ID", s.Model)
	case s.PerAskLimit == 0 || s.DailyLimit == 0:
		return errors.New("a spend cap of zero")
	case s.PerAskLimit > s.DailyLimit:
		return errors.New("a per-ask cap above the daily cap")
	case s.Revision == 0:
		return errors.New("revision 0")
	}
	return nil
}

// status is the provider status the host binds an ask's consent to.
func (s settings) status() providerStatus {
	return providerStatus{
		Model:            s.Model,
		SettingsRevision: strconv.FormatUint(s.Revision, 10),
		RelayRequired:    true,
		TEERequired:      s.TEERequired,
		Payer: &providerPayer{
			Network:        payerNetwork,
			Address:        s.Payer,
			Asset:          payerAsset,
			Decimals:       payerDecimals,
			PerAskLimit:    strconv.FormatUint(s.PerAskLimit, 10),
			DailyLimit:     strconv.FormatUint(s.DailyLimit, 10),
			StatusCommand:  "zs status",
			RecoverCommand: "zs recover",
		},
	}
}

// pluginState is the plugin's opened state directory.
type pluginState struct {
	dir      string
	settings settings
	spend    *spendGuard
}

// openState checks the state directory and the host's lock, and reads the
// payer, its settings and its spend ledger, creating them on first use.
// Settings without payer.key or spend.json stop it: a lost seed or ledger is
// never silently replaced. What a first start that did not finish left
// behind, which is created before the settings, is kept.
func openState(dir string) (*pluginState, error) {
	if err := checkStateDir(dir); err != nil {
		return nil, err
	}
	if err := checkHostLock(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, settingsFile)
	var current settings
	err := readStateJSON(path, &current)
	if errors.Is(err, fs.ErrNotExist) {
		return createState(dir)
	}
	if err != nil {
		return nil, err
	}
	payer, err := loadPayer(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s names payer %s, but %s is missing: restore it from your backup", settingsFile, current.Payer, payerFile)
	}
	if err != nil {
		return nil, err
	}
	if err := current.check(payer); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errInsecureState, path, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, spendFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s is missing: restore it from your backup, since a new one would forget what payer %s has reserved", spendFile, payer)
	}
	spend, err := openSpendGuard(dir, payer, time.Now)
	if err != nil {
		return nil, err
	}
	return &pluginState{dir: dir, settings: current, spend: spend}, nil
}

func createState(dir string) (*pluginState, error) {
	payer, err := loadOrCreatePayer(dir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(dir, spendFile)); errors.Is(err, fs.ErrNotExist) {
		if err := newSpendLedger(dir, payer); err != nil {
			return nil, err
		}
	}
	spend, err := openSpendGuard(dir, payer, time.Now)
	if err != nil {
		return nil, err
	}
	state := &pluginState{dir: dir, settings: defaultSettings(payer), spend: spend}
	if err := state.saveSettings(); err != nil {
		return nil, err
	}
	return state, nil
}

func (p *pluginState) saveSettings() error {
	data, err := json.MarshalIndent(p.settings, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(p.dir, settingsFile), append(data, '\n'))
}

// payerPath is where the payer's seed is, for the person to back up.
func (p *pluginState) payerPath() string {
	return filepath.Join(p.dir, payerFile)
}
