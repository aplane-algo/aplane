// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package manager handles the lifecycle of external plugins
package manager

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/sandbox"
)

const (
	// maxStderrLineBytes bounds one piece of plugin stderr. A longer line is
	// reported in pieces so the pipe keeps draining. It leaves room for the prefix
	// within the logging pipeline's line limit.
	maxStderrLineBytes = 3072
	// maxHeldStderrLines is how many hidden stderr lines each plugin keeps for
	// the report after a failure.
	maxHeldStderrLines = 20
	// stderrDrainWait bounds the wait for a failed plugin's last stderr lines,
	// which end at once when it has been stopped.
	stderrDrainWait = 200 * time.Millisecond
)

var (
	ErrNoPluginForCommand     = errors.New("no plugin provides command")
	ErrDuplicatePluginCommand = errors.New("multiple plugins provide command")
	ErrPluginStateInUse       = errors.New("plugin state directory in use")
)

// Instance represents a running plugin instance
type Instance struct {
	Plugin  *discovery.Plugin
	Process *exec.Cmd
	Client  *jsonrpc.Client
	Started time.Time

	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderr    io.ReadCloser
	stateLock *pluginStateLock

	// stdoutDone closes when the client stops reading stdout, and stderrDone
	// when monitorStderr returns. Each is nil for an instance whose pipe
	// nothing reads, as in tests.
	stdoutDone <-chan struct{}
	stderrDone chan struct{}
	// heldStderr is the newest stderr that wasn't logged, kept for a failure
	// report. It is raw plugin text; the logging handler escapes it.
	heldStderrMu sync.Mutex
	heldStderr   []string
}

// Manager manages external plugin instances
type Manager struct {
	discoverer    *discovery.Discoverer
	instances     map[string]*Instance // key is plugin name
	cachedPlugins []*discovery.Plugin  // cached discovery results
	mu            sync.RWMutex

	// Configuration
	network    string
	algodURL   string
	algodToken string

	// dataDir is the apshell data dir; per-plugin state directories live under
	// dataDir/plugin-state/<name>. Empty disables persistent plugin state.
	dataDir string

	startPluginInstanceHook func(*discovery.Plugin) (*Instance, error)
	initializePluginHook    func(context.Context, *Instance, runtimeConfig) error
}

type runtimeConfig struct {
	network    string
	algodURL   string
	algodToken string
}

// TestHooks provides narrow manager hooks for package-external tests.
// These are only intended for test code inside this module.
type TestHooks struct {
	StartPluginInstance func(*discovery.Plugin) (*Instance, error)
	InitializePlugin    func(*Instance) error
}

// NewManagerWithDataDir creates a new plugin manager scoped to an apshell data dir.
func NewManagerWithDataDir(dataDir string) *Manager {
	if dataDir == "" {
		dataDir = config.GetClientDataDir("")
	}
	return &Manager{
		discoverer: discovery.NewWithDataDir(dataDir),
		instances:  make(map[string]*Instance),
		dataDir:    dataDir,
	}
}

// pluginStateDir returns (creating if needed) the private, writable, persistent
// state directory for a plugin, mounted read-write in the sandbox. It lives under
// dataDir/plugin-state/<name>, outside the read-only checksummed payload. Returns
// an empty path when no data dir is configured (persistent state disabled).
func (m *Manager) pluginStateDir(name string) (string, error) {
	if m.dataDir == "" {
		return "", nil
	}
	if !validPluginStateName(name) {
		return "", fmt.Errorf("invalid plugin name for state directory: %q", name)
	}
	dir := filepath.Join(m.dataDir, "plugin-state", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create plugin state directory: %w", err)
	}
	return dir, nil
}

// validPluginStateName rejects names that could escape the plugin-state directory.
func validPluginStateName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return name == filepath.Base(name)
}

// SetCachedPluginsForTest seeds the cached discovery result for tests.
func (m *Manager) SetCachedPluginsForTest(plugins []*discovery.Plugin) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cachedPlugins = plugins
}

// SetTestHooks installs narrow lifecycle hooks for package-external tests.
func (m *Manager) SetTestHooks(hooks TestHooks) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startPluginInstanceHook = hooks.StartPluginInstance
	if hooks.InitializePlugin != nil {
		m.initializePluginHook = func(_ context.Context, instance *Instance, _ runtimeConfig) error {
			return hooks.InitializePlugin(instance)
		}
	} else {
		m.initializePluginHook = nil
	}
}

// NewTestInstanceForHooks constructs an Instance for package-external tests.
// It is only intended for test code inside this module.
func NewTestInstanceForHooks(
	plugin *discovery.Plugin,
	process *exec.Cmd,
	client *jsonrpc.Client,
	stdin io.WriteCloser,
	stdout io.ReadCloser,
	stderr io.ReadCloser,
	started time.Time,
) *Instance {
	return &Instance{
		Plugin:  plugin,
		Process: process,
		Client:  client,
		Started: started,
		stdin:   stdin,
		stdout:  stdout,
		stderr:  stderr,
	}
}

// SetConfig configures the manager
func (m *Manager) SetConfig(network, algodURL, algodToken string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.network = network
	m.algodURL = algodURL
	m.algodToken = algodToken
}

// DiscoverPluginsCached returns cached plugin list, discovering if needed.
func (m *Manager) DiscoverPluginsCached() ([]*discovery.Plugin, error) {
	m.mu.RLock()
	if m.cachedPlugins != nil {
		plugins := m.cachedPlugins
		m.mu.RUnlock()
		return plugins, nil
	}
	m.mu.RUnlock()

	// Need to discover - upgrade to write lock
	m.mu.Lock()
	defer m.mu.Unlock()

	// Double-check after acquiring write lock
	if m.cachedPlugins != nil {
		return m.cachedPlugins, nil
	}

	plugins, err := m.discoverer.Discover()
	if err != nil {
		return nil, err
	}
	// An empty set is cached too, so plugins.yaml is read once a session
	// however many plugins it enables: a plugin enabled later loads at the
	// next start, never partway through this one.
	if plugins == nil {
		plugins = []*discovery.Plugin{}
	}
	m.cachedPlugins = plugins
	return plugins, nil
}

// FindByCommand finds a plugin that provides the given command (uses cache).
func (m *Manager) FindByCommand(command string) (*discovery.Plugin, error) {
	plugins, err := m.DiscoverPluginsCached()
	if err != nil {
		return nil, err
	}

	var matches []*discovery.Plugin
	for _, plugin := range plugins {
		if plugin.Manifest.FindCommand(command) != nil {
			matches = append(matches, plugin)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoPluginForCommand, command)
	}
	if len(matches) > 1 {
		names := make([]string, 0, len(matches))
		for _, plugin := range matches {
			names = append(names, plugin.Manifest.Name)
		}
		return nil, fmt.Errorf("%w %q: %v", ErrDuplicatePluginCommand, command, names)
	}
	return matches[0], nil
}

// FindByName finds a plugin by its manifest name (uses cache).
func (m *Manager) FindByName(name string) (*discovery.Plugin, error) {
	plugins, err := m.DiscoverPluginsCached()
	if err != nil {
		return nil, err
	}

	for _, plugin := range plugins {
		if plugin.Manifest.Name == name {
			return plugin, nil
		}
	}
	return nil, fmt.Errorf("plugin not found: %s", name)
}

// StartPlugin returns the running plugin, starting it if needed. Its initialize
// call ends when ctx does, and the plugin is then stopped within abandonGrace. A
// ctx already ended starts no plugin, and leaves a running one alone.
func (m *Manager) StartPlugin(ctx context.Context, pluginName string) (*Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("plugin not called: %w", err)
	}
	// Check if already running (read lock)
	m.mu.RLock()
	if inst, ok := m.instances[pluginName]; ok {

		m.mu.RUnlock()
		return inst, nil
	}
	m.mu.RUnlock()

	// Find the plugin using cached discovery (outside lock to avoid deadlock)
	plugin, err := m.FindByName(pluginName)
	if err != nil {
		return nil, err
	}

	cfg := m.configSnapshot()

	// Check if plugin supports current network
	if !plugin.Manifest.SupportsNetwork(cfg.network) {
		return nil, fmt.Errorf("plugin %s doesn't support network %s", pluginName, cfg.network)
	}

	// Snapshot startup hooks under lock, but do not hold the manager lock while
	// starting or initializing the subprocess, which takes as long as the plugin
	// does.
	m.mu.Lock()
	if inst, ok := m.instances[pluginName]; ok {

		m.mu.Unlock()
		return inst, nil
	}
	startFn := m.startPluginInstance
	if m.startPluginInstanceHook != nil {
		startFn = m.startPluginInstanceHook
	}
	initFn := m.initializePlugin
	if m.initializePluginHook != nil {
		initFn = m.initializePluginHook
	}
	m.mu.Unlock()

	instance, err := startFn(plugin)
	if err != nil {
		return nil, err
	}
	if err := initFn(ctx, instance, cfg); err != nil {
		if ctx.Err() != nil {
			instance.stop(abandonGrace)
		} else {
			instance.Stop()
		}
		instance.reportHeldStderr()
		return nil, fmt.Errorf("failed to initialize plugin: %w", err)
	}

	m.mu.Lock()
	if inst, ok := m.instances[pluginName]; ok {

		m.mu.Unlock()
		instance.Stop()
		return inst, nil
	}
	m.instances[pluginName] = instance
	m.mu.Unlock()
	return instance, nil
}

// startPluginInstance starts a plugin subprocess
func (m *Manager) startPluginInstance(plugin *discovery.Plugin) (*Instance, error) {
	execPath := plugin.Manifest.GetExecutablePath(plugin.Dir)

	stateDir, err := m.pluginStateDir(plugin.Manifest.Name)
	if err != nil {
		return nil, err
	}
	stateLock, err := lockPluginStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	cleanupStateLock := func() {
		if stateLock != nil {
			stateLock.Release()
		}
	}

	// Build sandboxed command
	sandboxCfg := sandbox.Config{
		PluginName: plugin.Manifest.Name,
		PluginDir:  plugin.Dir,
		StateDir:   stateDir,
		ExecPath:   execPath,
		Args:       plugin.Manifest.Args,
		Env:        pluginEnv(os.Environ(), stateDir),
		AllowedEnv: plugin.Manifest.Env,
	}

	cmd, sandboxName, err := sandbox.BuildCommand(sandboxCfg)
	if err != nil {
		cleanupStateLock()
		return nil, fmt.Errorf("failed to start plugin: %w", err)
	}

	logSandboxBanner(plugin, sandboxName)

	// Create pipes
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cleanupStateLock()
		return nil, fmt.Errorf("failed to create stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cleanupStateLock()
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		cleanupStateLock()
		return nil, fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	// Start the process
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		cleanupStateLock()
		return nil, fmt.Errorf("failed to start plugin: %w", err)
	}

	return newInstance(plugin, cmd, stdin, stdout, stderr, stateLock), nil
}

// newInstance is the instance of a started plugin process, with both its
// output pipes being read.
func newInstance(plugin *discovery.Plugin, cmd *exec.Cmd, stdin io.WriteCloser, stdout, stderr io.ReadCloser, stateLock *pluginStateLock) *Instance {
	client := jsonrpc.NewClient(stdout, stdin)
	client.Start()

	instance := &Instance{
		Plugin:    plugin,
		Process:   cmd,
		Client:    client,
		Started:   time.Now(),
		stdin:     stdin,
		stdout:    stdout,
		stderr:    stderr,
		stateLock: stateLock,

		stdoutDone: client.ReadDone(),
		stderrDone: make(chan struct{}),
	}
	go instance.monitorStderr()
	return instance
}

// pluginEnv is the environment a plugin starts with, before the sandbox filters
// it: the host's, plus the plugin's state directory when it has one. Coming
// last, the state directory overrides an operator's copy of the name. The
// network and algod settings reach the plugin in initialize instead.
func pluginEnv(host []string, stateDir string) []string {
	if stateDir == "" {
		return host
	}
	return append(host, "APLANE_PLUGIN_STATE_DIR="+stateDir)
}

// initializePlugin sends the initialize request to the plugin
func (m *Manager) initializePlugin(ctx context.Context, instance *Instance, cfg runtimeConfig) error {
	params := jsonrpc.InitializeParams{Network: cfg.network}
	// A model provider gets the network alone: it reads what it needs on
	// its own network, never through the shell's node.
	if !instance.Plugin.Manifest.ModelProvider {
		params.AlgodURL, params.AlgodToken = cfg.algodURL, cfg.algodToken
	}

	var result jsonrpc.InitializeResult
	err := instance.Client.CallContext(ctx, jsonrpc.MethodInitialize, params, &result, callTimeout(instance))
	if err != nil {
		return err
	}

	if !result.Success {
		return fmt.Errorf("plugin initialization failed: %s", result.Message)
	}
	if result.Protocol != jsonrpc.PluginProtocol {
		return fmt.Errorf("unsupported plugin protocol %q: host requires %q", result.Protocol, jsonrpc.PluginProtocol)
	}

	return nil
}

func (m *Manager) configSnapshot() runtimeConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return runtimeConfig{
		network:    m.network,
		algodURL:   m.algodURL,
		algodToken: m.algodToken,
	}
}

// monitorStderr reads plugin stderr until EOF, one line at a time. It must keep
// reading whether or not the lines are shown: a plugin blocks once the pipe fills.
func (i *Instance) monitorStderr() {
	if i.stderrDone != nil {
		defer close(i.stderrDone)
	}
	reader := bufio.NewReaderSize(i.stderr, maxStderrLineBytes)
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 {
			i.logStderrLine(string(line))
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// pluginLogger returns the logger for what a plugin says. The plugin's name goes
// in its own attribute, never as the component: a plugin chooses its name, and
// the handler shows these records under a prefix a plugin cannot imitate.
func pluginLogger(name string) *slog.Logger {
	return slog.With("component", "plugin", "plugin", name)
}

func (i *Instance) stderrLogger() *slog.Logger {
	return pluginLogger(i.Plugin.Manifest.Name).With("stream", "stderr")
}

func logSandboxBanner(plugin *discovery.Plugin, sandboxName string) {
	pluginLogger(plugin.Manifest.Name).Info(fmt.Sprintf("Running in sandbox (%s)", sandboxName))
}

// logStderrLine logs one line at info, because a plugin's stderr is routine detail
// and nothing in its text can raise that. A line that wouldn't be shown is held
// instead, in case the plugin then fails.
func (i *Instance) logStderrLine(raw string) {
	line := strings.TrimRight(raw, "\r\n")
	logger := i.stderrLogger()
	if logger.Enabled(context.Background(), slog.LevelInfo) {
		logger.Info(line)
		return
	}
	i.holdStderr(line)
}

func (i *Instance) holdStderr(line string) {
	i.heldStderrMu.Lock()
	defer i.heldStderrMu.Unlock()
	i.heldStderr = append(i.heldStderr, line)
	if len(i.heldStderr) > maxHeldStderrLines {
		i.heldStderr = i.heldStderr[len(i.heldStderr)-maxHeldStderrLines:]
	}
}

func (i *Instance) takeHeldStderr() []string {
	i.heldStderrMu.Lock()
	defer i.heldStderrMu.Unlock()
	held := i.heldStderr
	i.heldStderr = nil
	return held
}

// reportHeldStderr logs the held stderr of a plugin that just failed, as warnings
// so they show at the default level, because that output is often the only record
// of why it failed. That is the host's decision; the text still carries the plugin
// prefix. Call it after stopping the instance, so it has what the plugin said while
// it exited.
func (i *Instance) reportHeldStderr() {
	if i.stderrDone != nil {
		select {
		case <-i.stderrDone:
		case <-time.After(stderrDrainWait):
		}
	}
	logger := i.stderrLogger()
	for _, line := range i.takeHeldStderr() {
		logger.Warn(line)
	}
}

// abandonGrace is how long a plugin whose call was abandoned has to exit
// once its stdin closes, so a stateful plugin can finish writing its own
// state, before it is killed. It bounds how long a cancel waits.
const abandonGrace = time.Second

// ExecuteCommand executes a command on a plugin. It ends when ctx does, and
// then stops the plugin, which is still running the abandoned command,
// within abandonGrace. A ctx already ended starts no plugin.
func (m *Manager) ExecuteCommand(ctx context.Context, pluginName, command string, args []string, pluginContext jsonrpc.Context) (*jsonrpc.ExecuteResult, error) {
	instance, err := m.StartPlugin(ctx, pluginName)
	if err != nil {
		return nil, err
	}

	params := jsonrpc.ExecuteParams{
		Command: command,
		Args:    args,
		Context: pluginContext,
	}

	var result jsonrpc.ExecuteResult
	if err := m.call(ctx, pluginName, instance, jsonrpc.MethodExecute, params, &result, callTimeout(instance)); err != nil {
		return nil, fmt.Errorf("command execution failed: %w", err)
	}
	return &result, nil
}

// call makes one call to a running instance within timeout. A failed call
// discards the instance; one abandoned because ctx ended stops it within
// abandonGrace rather than waiting for it to finish what it was asked.
func (m *Manager) call(ctx context.Context, pluginName string, instance *Instance, method string, params, result interface{}, timeout time.Duration) error {
	err := instance.Client.CallContext(ctx, method, params, result, timeout)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		m.abandonInstance(pluginName, instance)
	} else {
		m.discardInstance(pluginName, instance)
	}
	instance.reportHeldStderr()
	return err
}

// callTimeout bounds one call to instance: its manifest's timeout, or 30
// seconds when the manifest sets none. A loaded manifest always has one; a
// manifest built in code may not.
func callTimeout(instance *Instance) time.Duration {
	if instance.Plugin.Manifest.Timeout == 0 {
		return 30 * time.Second
	}
	return time.Duration(instance.Plugin.Manifest.Timeout) * time.Second
}

// SignTransactions asks a running plugin to sign the canonical bytes for the slots
// it owns (declared via ExecuteResult.PluginSigners), as part of the pre-sign
// planning flow. It reuses the instance left running after ExecuteCommand, so the
// plugin's signing material is never exported to APlane. It ends when ctx does,
// as ExecuteCommand does, and a ctx already ended starts no plugin.
func (m *Manager) SignTransactions(ctx context.Context, pluginName string, params jsonrpc.SignTransactionsParams) (*jsonrpc.SignTransactionsResult, error) {
	instance, err := m.StartPlugin(ctx, pluginName)
	if err != nil {
		return nil, err
	}

	var result jsonrpc.SignTransactionsResult
	if err := m.call(ctx, pluginName, instance, jsonrpc.MethodSignTransactions, params, &result, callTimeout(instance)); err != nil {
		return nil, fmt.Errorf("plugin signTransactions failed: %w", err)
	}
	return &result, nil
}

// completeTimeout bounds one model turn. Generation, verification and
// settlement take far longer than a command, so the manifest's timeout does
// not apply. Tests shorten it.
var completeTimeout = 10 * time.Minute

// cancelGrace bounds the cancel of a model turn: long enough for a provider
// to stop its work and record what may still be charged, which can wait on
// a settlement it is submitting. Tests shorten it.
var cancelGrace = 20 * time.Second

// CompleteCancelledError is a model turn the host cancelled, because its ask
// ended or the turn ran past completeTimeout; Cause says which. Status is
// the provider's answer to cancelComplete, and empty when it gave none: the
// plugin was then stopped, and the turn may still have been charged. Reply
// is the turn's own answer, when the provider gave it before it answered
// the cancel: its billing is what the turn may still come to.
type CompleteCancelledError struct {
	Cause     error
	Status    string
	CancelErr error
	Reply     *jsonrpc.CompleteResult
}

func (e *CompleteCancelledError) Error() string {
	if e.Status == "" {
		return fmt.Sprintf("the model turn was cancelled (%v), but the provider did not confirm it (%v): the turn may have been charged", e.Cause, e.CancelErr)
	}
	return fmt.Sprintf("the model turn was cancelled (%v); the provider reported it %s", e.Cause, e.Status)
}

func (e *CompleteCancelledError) Unwrap() error { return e.Cause }

// Unconfirmed reports a cancel the provider did not answer.
func (e *CompleteCancelledError) Unconfirmed() bool { return e.Status == "" }

// CancelledReply is Reply, for a host that cannot name this type.
func (e *CompleteCancelledError) CancelledReply() *jsonrpc.CompleteResult { return e.Reply }

// ProviderStatus asks a model provider plugin for its current settings,
// within the manifest's timeout. It ends when ctx does, as ExecuteCommand
// does, and a ctx already ended starts no plugin.
func (m *Manager) ProviderStatus(ctx context.Context, pluginName string) (*jsonrpc.ProviderStatus, error) {
	instance, err := m.StartPlugin(ctx, pluginName)
	if err != nil {
		return nil, err
	}
	var result jsonrpc.ProviderStatus
	if err := m.call(ctx, pluginName, instance, jsonrpc.MethodProviderStatus, struct{}{}, &result, callTimeout(instance)); err != nil {
		return nil, fmt.Errorf("plugin providerStatus failed: %w", err)
	}
	return &result, nil
}

// ErrCompleteTooLarge is a model provider's reply larger than
// jsonrpc.MaxCompleteBytes. The host does not read it.
var ErrCompleteTooLarge = fmt.Errorf("the provider's reply is over the %d KiB a reply may carry", jsonrpc.MaxCompleteBytes>>10)

// Complete asks a model provider plugin for one model turn, and a ctx
// already ended starts no plugin. A turn that ctx ends or that runs past
// completeTimeout is cancelled with cancelComplete on the same connection
// (CompleteCancelledError): the plugin keeps running if it confirms within
// cancelGrace, and is stopped if not. Any other failed call discards it.
func (m *Manager) Complete(ctx context.Context, pluginName string, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	instance, err := m.StartPlugin(ctx, pluginName)
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	var cancelled *CompleteCancelledError
	answered, err := instance.Client.CallCancelling(ctx, jsonrpc.MethodComplete, params, &raw, completeTimeout, func(cause error) error {
		cancelled = m.cancelComplete(pluginName, instance, params, cause)
		return cancelled
	})
	switch {
	case cancelled != nil:
		if answered {
			// An answer that cannot be read has no billing to keep.
			cancelled.Reply, _ = decodeComplete(raw)
		}
		return nil, cancelled
	case err != nil:
		m.discardInstance(pluginName, instance)
		instance.reportHeldStderr()
		return nil, fmt.Errorf("plugin complete failed: %w", err)
	}
	return decodeComplete(raw)
}

func decodeComplete(raw json.RawMessage) (*jsonrpc.CompleteResult, error) {
	if len(raw) > jsonrpc.MaxCompleteBytes {
		return nil, ErrCompleteTooLarge
	}
	var result jsonrpc.CompleteResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("plugin complete failed: %w", err)
	}
	return &result, nil
}

// cancelComplete cancels the turn params asked for, for cause, within
// cancelGrace, and stops the plugin if it does not confirm.
func (m *Manager) cancelComplete(pluginName string, instance *Instance, params jsonrpc.CompleteParams, cause error) *CompleteCancelledError {
	// The ask is over, so the cancel gets a context of its own.
	ctx, cancel := context.WithTimeout(context.Background(), cancelGrace)
	defer cancel()
	var result jsonrpc.CancelCompleteResult
	err := instance.Client.CallContext(ctx, jsonrpc.MethodCancelComplete,
		jsonrpc.CancelCompleteParams{AskID: params.AskID, Round: params.Round}, &result, cancelGrace)
	if err == nil && result.Status != jsonrpc.CancelCompleteCancelled && result.Status != jsonrpc.CancelCompleteAlreadyFinished {
		err = fmt.Errorf("unknown status %q", result.Status)
	}
	if err != nil {
		m.discardInstance(pluginName, instance)
		instance.reportHeldStderr()
		return &CompleteCancelledError{Cause: cause, CancelErr: err}
	}
	return &CompleteCancelledError{Cause: cause, Status: result.Status}
}

func (m *Manager) discardInstance(pluginName string, instance *Instance) {
	if m.forgetInstance(pluginName, instance) {
		instance.Stop()
	}
}

// abandonInstance is discardInstance for a plugin whose call was abandoned:
// it gets abandonGrace, not Stop's few seconds, to exit before it is killed.
func (m *Manager) abandonInstance(pluginName string, instance *Instance) {
	if m.forgetInstance(pluginName, instance) {
		instance.stop(abandonGrace)
	}
}

// forgetInstance removes instance as pluginName's running instance, and
// reports whether it was, and so is the caller's to stop.
func (m *Manager) forgetInstance(pluginName string, instance *Instance) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.instances[pluginName]
	if !ok || current != instance {
		return false
	}
	delete(m.instances, pluginName)
	return true
}

// StopAll stops all running plugins
func (m *Manager) StopAll() {
	m.mu.Lock()
	instances := make([]*Instance, 0, len(m.instances))
	for name, instance := range m.instances {
		instances = append(instances, instance)
		delete(m.instances, name)
	}
	m.mu.Unlock()

	for _, instance := range instances {
		stopInstance(instance)
	}
}

// GetRunningPlugins returns a list of running plugin names
func (m *Manager) GetRunningPlugins() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	names := make([]string, 0, len(m.instances))
	for name := range m.instances {
		names = append(names, name)
	}
	return names
}

// stopInstance asks the plugin to shut down, then stops it. The request is not
// sent if another frame is still being written to the plugin after a brief
// wait, so a plugin that stopped reading its input cannot hold the stop up;
// otherwise its write and its answer get five seconds.
func stopInstance(instance *Instance) {
	if instance.Client != nil {
		_ = instance.Client.Shutdown(5 * time.Second)
	}
	instance.Stop()
}

// Stop terminates a plugin instance, giving its process time to exit.
func (i *Instance) Stop() {
	i.stop(5 * time.Second)
}

// stop terminates the instance. Its stdin closes, which tells it to exit, and
// its output is read to the end meanwhile, so what it says while exiting is kept
// and writing it doesn't fail. Its process is killed if it has not exited, or
// its output not ended, within grace. The output is then waited for no longer:
// where the sandbox lets a child outlive the plugin, it can hold a pipe open for
// good. A call in flight ends at once.
func (i *Instance) stop(grace time.Duration) {
	defer func() {
		if i.stateLock != nil {
			i.stateLock.Release()
		}
	}()
	if i.Process == nil {
		return
	}

	expired := make(chan struct{})
	kill := time.AfterFunc(grace, func() {
		_ = i.Process.Process.Kill()
		close(expired)
	})
	defer kill.Stop()

	i.Client.Close()
	_ = i.stdin.Close()
	// Wait closes the pipes, so it comes after their readers are done. Each pipe
	// is closed once nothing reads it, or a plugin still writing to it would
	// block.
	for _, pipe := range []struct {
		io.Closer
		read <-chan struct{}
	}{{i.stdout, i.stdoutDone}, {i.stderr, i.stderrDone}} {
		if pipe.read != nil {
			select {
			case <-pipe.read:
			case <-expired:
			}
		}
		_ = pipe.Close()
	}
	_ = i.Process.Wait()
}
