// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"gopkg.in/yaml.v3"
)

// RuntimeConfig holds mutable settings for the product runtime. Process-global
// settings (ports, SSH config) remain on ServerConfig.
type RuntimeConfig struct {
	mu               sync.RWMutex
	userAutoApprove  bool
	lockOnDisconnect bool
	sessionTimeout   time.Duration
	approvalWait     time.Duration
	theme            string

	requireContained bool
	requireCosigner  bool

	agentChanges AgentChanges

	// unsaved holds the settings whose value here is ahead of the saved
	// file: a restrictive value published before a save that did not
	// complete. Memory only: a restart loads the saved value, so it starts
	// empty.
	unsaved map[string]bool
}

// DefaultTheme is the signer-admin UI theme when none is saved: the admin
// client detects the terminal's background.
const DefaultTheme = "auto"

// AgentChanges is how an enrolled agent's changes take effect on this
// node: filed for the operator's review, or applied at once. It is part of
// what a restore that gives an agent management of keys, and an agent's
// enrollment approval, confirm.
type AgentChanges string

const (
	// AgentChangesReview files an agent's change for review. It is the
	// default and the restrictive value.
	AgentChangesReview AgentChanges = adminproto.AgentChangesReview
	// AgentChangesDirect applies an agent's change when it files it, its
	// agent the decider, for every enrolled agent, present and future. It is
	// in effect only once saved: a switch to it publishes after its save.
	AgentChangesDirect AgentChanges = adminproto.AgentChangesDirect
)

// ParseAgentChanges accepts exactly "review" or "direct".
func ParseAgentChanges(value string) (AgentChanges, error) {
	switch mode := AgentChanges(value); mode {
	case AgentChangesReview, AgentChangesDirect:
		return mode, nil
	}
	return "", fmt.Errorf("invalid agent_changes %q (must be review or direct)", value)
}

// EffectiveConfig contains the concrete product runtime settings. It is also
// the process-level defaults a StoredConfig applies over.
type EffectiveConfig struct {
	UserAutoApprove  bool
	LockOnDisconnect bool
	SessionTimeout   time.Duration
	ApprovalWait     time.Duration
	RequireContained bool
	RequireCosigner  bool
	Theme            string
	AgentChanges     AgentChanges
}

// StoredConfig is the persisted product runtime configuration overlay. A nil
// pointer or an empty string inherits the process-level default.
type StoredConfig struct {
	UserAutoApprove   *bool  `yaml:"user_auto_approve,omitempty"`
	LockOnDisconnect  *bool  `yaml:"lock_on_disconnect,omitempty"`
	PassphraseTimeout string `yaml:"passphrase_timeout,omitempty"`
	ApprovalWait      string `yaml:"approval_wait,omitempty"`
	// Theme is the signer-admin UI theme (auto, dark or light) that apadmin
	// saves; empty is DefaultTheme. It lives here, not in the process-global
	// config.yaml, so a theme change never rewrites the operator's file.
	Theme string `yaml:"theme,omitempty"`
	// These restrict new accounts of the per-key types, the plain hosts
	// (aplane.falcon1024.v1, aplane.ed25519.v1, aplane.slhdsa128s.v1,
	// aplane.leansphincs-beta.v1), only:
	// RequireContained requires listed recipients and no open rekey, and
	// RequireCosigner requires a cosigner on spends (refusing rekey-only
	// cosigned accounts). They do not reach existing accounts or separately
	// enabled expert templates.
	RequireContained *bool `yaml:"require_contained,omitempty"`
	RequireCosigner  *bool `yaml:"require_cosigner,omitempty"`
	// AgentChanges is review or direct; empty is review.
	AgentChanges string `yaml:"agent_changes,omitempty"`
}

// NewRuntimeConfig creates runtime settings from the process config.
func NewRuntimeConfig(userAutoApprove, lockOnDisconnect bool, sessionTimeout, approvalWait time.Duration) *RuntimeConfig {
	if approvalWait <= 0 {
		approvalWait = serverconfig.DefaultApprovalWait
	}
	return &RuntimeConfig{
		userAutoApprove:  userAutoApprove,
		lockOnDisconnect: lockOnDisconnect,
		sessionTimeout:   sessionTimeout,
		approvalWait:     approvalWait,
		theme:            DefaultTheme,
		agentChanges:     AgentChangesReview,
	}
}

// AgentChanges returns how an enrolled agent's changes take effect.
func (c *RuntimeConfig) AgentChanges() AgentChanges {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentChanges
}

// SetAgentChanges updates how an enrolled agent's changes take effect.
func (c *RuntimeConfig) SetAgentChanges(v AgentChanges) {
	c.mu.Lock()
	c.agentChanges = v
	c.mu.Unlock()
}

// Theme returns the signer-admin UI theme the admin clients apply.
func (c *RuntimeConfig) Theme() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.theme
}

// SetTheme updates the signer-admin UI theme.
func (c *RuntimeConfig) SetTheme(v string) {
	c.mu.Lock()
	c.theme = v
	c.mu.Unlock()
}

// SetGenerationRequirements sets the per-key types' generation requirements.
func (c *RuntimeConfig) SetGenerationRequirements(contained, cosigner bool) {
	c.mu.Lock()
	c.requireContained, c.requireCosigner = contained, cosigner
	c.mu.Unlock()
}

// GenerationRequirements returns the per-key types' generation requirements.
func (c *RuntimeConfig) GenerationRequirements() (contained, cosigner bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.requireContained, c.requireCosigner
}

// UserAutoApprove returns whether non-rejected signing requests, review-rule
// matches included, skip operator approval.
func (c *RuntimeConfig) UserAutoApprove() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.userAutoApprove
}

// SetUserAutoApprove updates whether non-rejected signing requests, review-rule
// matches included, skip operator approval.
func (c *RuntimeConfig) SetUserAutoApprove(v bool) {
	c.mu.Lock()
	c.userAutoApprove = v
	c.mu.Unlock()
}

// LockOnDisconnect returns whether the product runtime should lock when its admin session disconnects.
func (c *RuntimeConfig) LockOnDisconnect() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lockOnDisconnect
}

// SetLockOnDisconnect updates the lock-on-disconnect setting.
func (c *RuntimeConfig) SetLockOnDisconnect(v bool) {
	c.mu.Lock()
	c.lockOnDisconnect = v
	c.mu.Unlock()
}

// SessionTimeout returns the product admin idle disconnect timeout.
func (c *RuntimeConfig) SessionTimeout() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionTimeout
}

// SetSessionTimeout updates the admin idle disconnect timeout.
func (c *RuntimeConfig) SetSessionTimeout(d time.Duration) {
	c.mu.Lock()
	c.sessionTimeout = d
	c.mu.Unlock()
}

// SetUnsaved records whether setting key's value here is ahead of the saved
// file.
func (c *RuntimeConfig) SetUnsaved(key string, unsaved bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !unsaved {
		delete(c.unsaved, key)
		return
	}
	if c.unsaved == nil {
		c.unsaved = make(map[string]bool)
	}
	c.unsaved[key] = true
}

// IsUnsaved reports whether setting key's value here is ahead of the saved
// file.
func (c *RuntimeConfig) IsUnsaved(key string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.unsaved[key]
}

// UnsavedSettings returns, sorted, the settings whose value here is ahead of
// the saved file.
func (c *RuntimeConfig) UnsavedSettings() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Sorted(maps.Keys(c.unsaved))
}

// ApprovalWait returns the product's maximum manual signing approval wait.
func (c *RuntimeConfig) ApprovalWait() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.approvalWait
}

// SetApprovalWait updates the manual signing approval wait.
func (c *RuntimeConfig) SetApprovalWait(d time.Duration) {
	c.mu.Lock()
	c.approvalWait = d
	c.mu.Unlock()
}

// ConfigPath returns the path to the product runtime's persisted settings file.
func ConfigPath(dataRoot string) string {
	return filepath.Join(storepaths.NewPaths(dataRoot).ProductDir(), "config.yaml")
}

// LoadStoredConfig reads the product runtime settings overlay. An absent
// file means no overrides; one that holds no YAML document is refused, as
// an empty config.yaml is, so an overlay truncated to nothing never starts
// the signer without the restrictive settings it saved.
func LoadStoredConfig(dataRoot string) (*StoredConfig, error) {
	path := ConfigPath(dataRoot)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &StoredConfig{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read runtime config: %w", err)
	}
	var cfg StoredConfig
	if err := apconfig.DecodeConfigFile(path, data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SaveStoredSetting writes a single product runtime setting atomically.
func SaveStoredSetting(dataRoot, key string, value interface{}) error {
	path := ConfigPath(dataRoot)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create runtime config directory: %w", err)
	}

	existing := make(map[string]interface{})
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to read runtime config: %w", err)
	}
	// An overlay with no document is refused here too: writing back only
	// this key would make a truncated overlay's loss permanent.
	if err == nil {
		if err := apconfig.DecodeConfigFile(path, data, &existing); err != nil {
			return err
		}
	}
	// A null document decodes to a nil map; like LoadStoredConfig, read it
	// as an empty mapping.
	if existing == nil {
		existing = make(map[string]interface{})
	}

	existing[key] = value

	out, err := yaml.Marshal(existing)
	if err != nil {
		return fmt.Errorf("failed to marshal runtime config: %w", err)
	}

	if err := fsutil.WriteFileDurable(path, out); err != nil {
		return fmt.Errorf("failed to write runtime config: %w", err)
	}
	return nil
}

// Apply returns the effective runtime values after overlaying the stored
// product settings on top of process-global defaults.
func (c *StoredConfig) Apply(defaults EffectiveConfig) (EffectiveConfig, error) {
	effective := defaults

	if c.UserAutoApprove != nil {
		effective.UserAutoApprove = *c.UserAutoApprove
	}

	if c.LockOnDisconnect != nil {
		effective.LockOnDisconnect = *c.LockOnDisconnect
	}

	if c.RequireContained != nil {
		effective.RequireContained = *c.RequireContained
	}
	if c.RequireCosigner != nil {
		effective.RequireCosigner = *c.RequireCosigner
	}

	if c.Theme != "" {
		effective.Theme = c.Theme
	}

	if c.AgentChanges != "" {
		mode, err := ParseAgentChanges(c.AgentChanges)
		if err != nil {
			return EffectiveConfig{}, fmt.Errorf("invalid runtime config: %w", err)
		}
		effective.AgentChanges = mode
	}

	if c.PassphraseTimeout != "" {
		parsed, err := serverconfig.ParsePassphraseTimeout(c.PassphraseTimeout)
		if err != nil {
			return EffectiveConfig{}, fmt.Errorf("invalid runtime passphrase_timeout: %w", err)
		}
		effective.SessionTimeout = parsed
	}

	if c.ApprovalWait != "" {
		parsed, err := serverconfig.ParseApprovalWait(c.ApprovalWait)
		if err != nil {
			return EffectiveConfig{}, fmt.Errorf("invalid runtime approval_wait: %w", err)
		}
		effective.ApprovalWait = parsed
	}

	return effective, nil
}
