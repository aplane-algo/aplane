// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/genstore"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/transport"

	"gopkg.in/yaml.v3"
)

// ApAdminHarness manages apadmin CLI testing.
// It assumes APSIGNER_DATA and TEST_PASSPHRASE are already set in the environment.
type ApAdminHarness struct {
	t             *testing.T
	dataDir       string
	binaryPath    string
	unlockProcess *exec.Cmd
	unlockDone    <-chan error
	createdKeys   []string // Track keys created for cleanup
}

type apadminConfig struct {
	IPCPath string `yaml:"ipc_path"`
}

// sharedApadmin holds the one apadmin build for this test process, so each
// harness and restored fixture does not pay for its own link.
var sharedApadmin struct {
	sync.Mutex
	once sync.Once
	dir  string
	path string
	err  error
}

// sharedApadminBinary builds apadmin on first use and returns its path.
func sharedApadminBinary() (string, error) {
	sharedApadmin.once.Do(func() {
		sharedApadmin.path, sharedApadmin.err = buildSharedApadmin()
	})
	return sharedApadmin.path, sharedApadmin.err
}

func buildSharedApadmin() (string, error) {
	dir, err := os.MkdirTemp("", "apadmin-build-")
	if err != nil {
		return "", fmt.Errorf("failed to create build directory: %w", err)
	}
	sharedApadmin.Lock()
	sharedApadmin.dir = dir
	sharedApadmin.Unlock()

	// Get project root (where go.mod is)
	projectRoot, err := findProjectRoot()
	if err != nil {
		return "", fmt.Errorf("failed to find project root: %w", err)
	}

	// Build apadmin with testmode tag for test harness access to test mode
	binaryPath := filepath.Join(dir, "apadmin")
	cmd := exec.Command("go", "build", "-tags", "testmode", "-o", binaryPath, "./cmd/apadmin")
	cmd.Dir = projectRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to build apadmin: %w\nOutput: %s", err, output)
	}
	return binaryPath, nil
}

// RemoveSharedBuilds deletes the process-wide build directory. Call it from
// TestMain after m.Run: it outlives every individual test.
func RemoveSharedBuilds() {
	sharedApadmin.Lock()
	defer sharedApadmin.Unlock()
	if sharedApadmin.dir != "" {
		_ = os.RemoveAll(sharedApadmin.dir)
	}
}

// NewApAdminHarness creates a new apadmin CLI test harness.
// It uses the same data directory as the SignerHarness (from APSIGNER_DATA).
func NewApAdminHarness(t *testing.T, signerWorkDir string) *ApAdminHarness {
	return &ApAdminHarness{
		t:       t,
		dataDir: signerWorkDir,
	}
}

// Build compiles apadmin if needed
func (v *ApAdminHarness) Build() error {
	binaryPath, err := sharedApadminBinary()
	if err != nil {
		return err
	}
	v.binaryPath = binaryPath
	return nil
}

// Binary builds apadmin if needed and returns its path, for a test that runs it
// on a terminal of its own.
func (v *ApAdminHarness) Binary() string {
	v.t.Helper()
	if err := v.Build(); err != nil {
		v.t.Fatal(err)
	}
	return v.binaryPath
}

// Run executes a apadmin command and returns the output
func (v *ApAdminHarness) Run(args ...string) (string, error) {
	return v.RunWithInput("", args...)
}

// RunWithInput executes a apadmin command with stdin input
func (v *ApAdminHarness) RunWithInput(input string, args ...string) (string, error) {
	return v.runWithEnv(nil, input, args...)
}

// runWithEnv is RunWithInput with extra environment entries, which take
// precedence over the inherited environment.
func (v *ApAdminHarness) runWithEnv(env []string, input string, args ...string) (string, error) {
	// Ensure it's built
	if err := v.Build(); err != nil {
		return "", err
	}

	// Create command
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, v.binaryPath, args...)
	cmd.Dir = v.dataDir

	// Pass through environment (APSIGNER_DATA, TEST_PASSPHRASE already set)
	// Add DISABLE_MEMORY_LOCK for tests
	// An inherited APSIGNER_IPC_PATH (a systemd install's apenv.sh exports
	// one) would take precedence over APSIGNER_DATA and send the call to
	// another signer; clear it.
	cmd.Env = append(
		os.Environ(),
		fmt.Sprintf("APSIGNER_DATA=%s", v.dataDir),
		"APSIGNER_IPC_PATH=",
		"DISABLE_MEMORY_LOCK=1",
	)
	cmd.Env = append(cmd.Env, env...)

	// Set stdin if provided
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}

	// Capture output
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Run command
	err := cmd.Run()

	// Log output for debugging
	if testing.Verbose() {
		if stdout.Len() > 0 {
			v.t.Logf("apadmin stdout: %s", stdout.String())
		}
		if stderr.Len() > 0 {
			v.t.Logf("apadmin stderr: %s", stderr.String())
		}
	}

	// Return combined output
	output := stdout.String()
	if stderr.Len() > 0 {
		output += "\n" + stderr.String()
	}

	if err != nil {
		return output, fmt.Errorf("apadmin command failed: %w\nOutput: %s", err, output)
	}

	return output, nil
}

// PolicyResult is one apadmin policy invocation's separated output.
type PolicyResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// RunPolicy executes `apadmin policy ARGS` the way an operator's script
// would: the passphrase comes from APSIGNER_PASSPHRASE and stdin carries only
// what the verb reads. The process has no controlling terminal, so an apply
// or remove without --yes fails instead of waiting for a confirmation. A
// nonzero exit is reported in ExitCode, not as an error.
func (v *ApAdminHarness) RunPolicy(stdin string, args ...string) (PolicyResult, error) {
	var result PolicyResult
	if err := v.Build(); err != nil {
		return result, err
	}
	passphrase, err := v.testPassphrase()
	if err != nil {
		return result, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, v.binaryPath, append([]string{"policy"}, args...)...)
	cmd.Dir = v.dataDir
	cmd.Env = append(
		os.Environ(),
		fmt.Sprintf("APSIGNER_DATA=%s", v.dataDir),
		fmt.Sprintf("APSIGNER_PASSPHRASE=%s", passphrase),
		"APSIGNER_IPC_PATH=",
		"DISABLE_MEMORY_LOCK=1",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	result.Stdout, result.Stderr = stdout.String(), stderr.String()
	if testing.Verbose() {
		v.t.Logf("apadmin policy %s\nstdout: %s\nstderr: %s", strings.Join(args, " "), result.Stdout, result.Stderr)
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return result, nil
	case errors.As(err, &exitErr) && ctx.Err() == nil:
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	default:
		return result, fmt.Errorf("apadmin policy %s did not run to completion: %w", strings.Join(args, " "), err)
	}
}

// GenerateKey supplies a legacy Falcon LogicSig account for signing tests via
// encrypted restore. New standalone LogicSig generation is no longer offered.
// The historical seed argument is ignored, as before.
func (v *ApAdminHarness) GenerateKey(seed string) (string, error) {
	address, err := v.RestoreLegacyLogicSig("aplane.falcon1024.v1", nil)
	if err == nil {
		v.createdKeys = append(v.createdKeys, address)
	}
	return address, err
}

// GenerateKeyWithType generates a new key of the specified type using test mode
func (v *ApAdminHarness) GenerateKeyWithType(keyType string) (string, error) {
	output, err := v.Run("--test", "generate", keyType)
	if err != nil {
		return "", err
	}

	// Parse the address from output
	// Looking for lines like: "Generated native.falcon1024 key: <address>"
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "Generated") && strings.Contains(line, "key:") {
			parts := strings.Fields(line)
			for _, part := range parts {
				if len(part) == 58 && isAlgorandAddress(part) {
					v.createdKeys = append(v.createdKeys, part)
					return part, nil
				}
			}
		}
	}

	return "", fmt.Errorf("could not find generated address in output: %s", output)
}

// GenerateKeyWithTypeAndParams generates a key of the specified type with
// creation parameters over the admin IPC protocol. This is required for key
// types that need generation inputs, such as a plain host that embeds a
// cosigner_public_key. Returns the generated address and tracks it for cleanup.
func (v *ApAdminHarness) GenerateKeyWithTypeAndParams(keyType string, params map[string]string) (string, error) {
	response, err := v.ipcRequest(protocol.GenerateKeyMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeGenerateKey,
			ID:   fmt.Sprintf("generate-%d", time.Now().UnixNano()),
		},
		KeyType:    keyType,
		Parameters: params,
	})
	if err != nil {
		return "", err
	}

	var result protocol.GenerateResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return "", fmt.Errorf("failed to parse generate result: %w", err)
	}
	if !result.Success {
		return "", fmt.Errorf("generate %s failed: %s", keyType, result.Error)
	}
	if result.Address == "" {
		return "", fmt.Errorf("generate %s succeeded but returned an empty address", keyType)
	}
	v.createdKeys = append(v.createdKeys, result.Address)
	return result.Address, nil
}

// ImportKey imports a key from mnemonic using apadmin test mode
func (v *ApAdminHarness) ImportKey(mnemonic string) (string, error) {
	return v.ImportKeyWithType(algorithm.Ed25519KeyType, mnemonic)
}

// ImportFundingKey imports TEST_FUNDING_MNEMONIC using its fixed integration
// contract: the funding account is always protocol-native Falcon-1024. Tests
// that run on the shared signer data import it in turn, and a signer refuses
// to import a key it holds, so one that holds it already is left as it is.
func (v *ApAdminHarness) ImportFundingKey(mnemonic string) (string, error) {
	address, err := NativeFundingAddressFromMnemonic(mnemonic)
	if err != nil {
		return "", err
	}
	held, err := v.holdsKey(address)
	if err != nil {
		return "", err
	}
	if held {
		return address, nil
	}
	return v.ImportKeyWithType(nativefalcon1024.KeyType, mnemonic)
}

// holdsKey reports whether the signer holds address's aplane key.
func (v *ApAdminHarness) holdsKey(address string) (bool, error) {
	response, err := v.ipcRequest(protocol.ListKeysMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListKeys, ID: fmt.Sprintf("list-%d", time.Now().UnixNano())},
	})
	if err != nil {
		return false, err
	}
	var listed protocol.KeysListMessage
	if err := json.Unmarshal(response, &listed); err != nil {
		return false, fmt.Errorf("failed to parse keys list: %w", err)
	}
	for _, key := range listed.Keys {
		if key.Address == address {
			return true, nil
		}
	}
	return false, nil
}

// ImportKeyWithType imports a key of the specified type from mnemonic using test mode.
// Note: Imported keys are NOT tracked for cleanup since they are pre-existing.
func (v *ApAdminHarness) ImportKeyWithType(keyType, mnemonic string) (string, error) {
	// Build args: --test import <keyType> <word1> <word2> ...
	args := []string{"--test", "import", keyType}
	args = append(args, strings.Fields(mnemonic)...)

	output, err := v.Run(args...)
	if err != nil {
		return "", err
	}

	// Parse the address from output
	// Looking for lines like: "Imported native.ed25519 key: <address>"
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "Imported") && strings.Contains(line, "key:") {
			parts := strings.Fields(line)
			for _, part := range parts {
				if len(part) == 58 && isAlgorandAddress(part) {
					// Don't track imported keys - they are pre-existing
					return part, nil
				}
			}
		}
	}

	return "", fmt.Errorf("could not find imported address in output: %s", output)
}

// ImportKeyWithTypeAndParams imports a key with creation parameters over the admin IPC protocol.
func (v *ApAdminHarness) ImportKeyWithTypeAndParams(keyType, mnemonic string, params map[string]string) (string, error) {
	msg := protocol.ImportKeyMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeImportKey,
			ID:   fmt.Sprintf("import-%d", time.Now().UnixNano()),
		},
		KeyType:    keyType,
		Mnemonic:   protocol.NewSensitiveBytes(mnemonic),
		Parameters: params,
	}
	response, err := v.ipcRequest(msg)
	msg.Mnemonic.Zero()
	if err != nil {
		return "", err
	}

	var result protocol.ImportResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return "", fmt.Errorf("failed to parse import result: %w", err)
	}
	if !result.Success {
		return "", fmt.Errorf("import failed: %s", result.Error)
	}
	if result.Address == "" {
		return "", fmt.Errorf("import succeeded but returned an empty address")
	}
	return result.Address, nil
}

// ActivateKeyType activates a library-gated key type for the current identity
// over the admin IPC protocol. Used by integration tests that need to
// exercise providers which default to AvailabilityLibrary.
func (v *ApAdminHarness) ActivateKeyType(keyType string) error {
	response, err := v.ipcRequest(protocol.ActivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeActivateKeyType,
			ID:   fmt.Sprintf("activate-%d", time.Now().UnixNano()),
		},
		KeyType: keyType,
	})
	if err != nil {
		return err
	}
	var result protocol.ActivateKeyTypeResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return fmt.Errorf("failed to parse activate result: %w", err)
	}
	if !result.Success {
		return fmt.Errorf("activate %s failed: %s", keyType, result.Error)
	}
	return nil
}

// DeactivateKeyType deactivates or disables a key type for the current identity
// over the admin IPC protocol and returns the structured protocol result.
func (v *ApAdminHarness) DeactivateKeyType(keyType string) (*protocol.DeactivateKeyTypeResultMessage, error) {
	response, err := v.ipcRequest(protocol.DeactivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeDeactivateKeyType,
			ID:   fmt.Sprintf("deactivate-%d", time.Now().UnixNano()),
		},
		KeyType: keyType,
	})
	if err != nil {
		return nil, err
	}
	var result protocol.DeactivateKeyTypeResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return nil, fmt.Errorf("failed to parse deactivate result: %w", err)
	}
	return &result, nil
}

// BackupResult contains the managed archive path returned by signer backup.
type BackupResult struct {
	ArchivePath string
}

// CreateBackup triggers signer-managed backup for the bound identity and returns
// the signer-managed archive path.
func (v *ApAdminHarness) CreateBackup(exportPassphrase string) (*BackupResult, error) {
	response, err := v.ipcRequest(protocol.BackupMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeBackup,
			ID:   fmt.Sprintf("backup-%d", time.Now().UnixNano()),
		},
		ExportPassphrase: protocol.NewSensitiveBytes(exportPassphrase),
	})
	if err != nil {
		return nil, err
	}

	var result protocol.BackupResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return nil, fmt.Errorf("failed to parse backup result: %w", err)
	}
	if !result.Success {
		return nil, fmt.Errorf("backup failed: %s", result.Error)
	}
	if result.ArchivePath == "" {
		return nil, fmt.Errorf("backup succeeded but returned an empty archive path")
	}
	return &BackupResult{ArchivePath: result.ArchivePath}, nil
}

// ipcRequestTimeout bounds the unlock and the request in ipcRequest.
const ipcRequestTimeout = 30 * time.Second

func (v *ApAdminHarness) ipcRequest(msg interface{}) ([]byte, error) {
	passphrase, err := v.testPassphrase()
	if err != nil {
		return nil, err
	}
	ipcPath, err := v.ipcPath()
	if err != nil {
		return nil, err
	}

	ipcClient := transport.NewIPC(ipcPath)
	if err := ipcClient.Dial(); err != nil {
		return nil, fmt.Errorf("failed to dial signer IPC: %w", err)
	}
	defer ipcClient.Close()

	if _, err := ipcClient.Authenticate([]byte(passphrase), 10*time.Second); err != nil {
		return nil, fmt.Errorf("failed to authenticate signer IPC: %w", err)
	}
	status, err := ipcClient.WaitForStatus(10 * time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to receive signer status over IPC: %w", err)
	}
	if status.State == "locked" {
		result, err := ipcClient.Unlock([]byte(passphrase), ipcRequestTimeout)
		if err != nil {
			return nil, fmt.Errorf("failed to unlock signer over IPC: %w", err)
		}
		if !result.Success {
			return nil, fmt.Errorf("failed to unlock signer over IPC: %s", result.Error)
		}
	}

	return ipcClient.SendAndReceive(msg, ipcRequestTimeout)
}

func (v *ApAdminHarness) ipcPath() (string, error) {
	configPath := filepath.Join(v.dataDir, "config.yaml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("failed to read signer config %s: %w", configPath, err)
	}

	var cfg apadminConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("failed to parse signer config %s: %w", configPath, err)
	}
	if cfg.IPCPath == "" {
		return filepath.Join(v.dataDir, "aplane.sock"), nil
	}
	if filepath.IsAbs(cfg.IPCPath) {
		return cfg.IPCPath, nil
	}
	return filepath.Join(v.dataDir, cfg.IPCPath), nil
}

func (v *ApAdminHarness) testPassphrase() (string, error) {
	if passphrase := os.Getenv("TEST_PASSPHRASE"); passphrase != "" {
		return passphrase, nil
	}

	passFile := filepath.Join(v.dataDir, "passphrase")
	data, err := os.ReadFile(passFile)
	if err != nil {
		return "", fmt.Errorf("TEST_PASSPHRASE not set and cannot read %s: %w", passFile, err)
	}
	passphrase := strings.TrimSpace(string(data))
	if passphrase == "" {
		return "", fmt.Errorf("passphrase file %s is empty", passFile)
	}
	return passphrase, nil
}

// ExportKey reveals a native key's recovery phrase over the admin IPC
// protocol, re-verifying the signer passphrase as apadmin does. The caller
// owns and should zero the returned result's Mnemonic.
func (v *ApAdminHarness) ExportKey(address string) (*protocol.ExportResultMessage, error) {
	passphrase, err := v.testPassphrase()
	if err != nil {
		return nil, err
	}
	return v.ExportKeyWithPassphrase(address, passphrase)
}

// ExportKeyWithPassphrase sends export_key with the given re-entered
// passphrase. A refused export is returned as a result with Success false and
// its Code set (from export_result or a protocol error), not as an error.
func (v *ApAdminHarness) ExportKeyWithPassphrase(address, passphrase string) (*protocol.ExportResultMessage, error) {
	response, err := v.ipcRequest(protocol.ExportKeyMessage{
		BaseMessage: protocol.BaseMessage{
			Type: protocol.MsgTypeExportKey,
			ID:   fmt.Sprintf("export-%d", time.Now().UnixNano()),
		},
		Address:    address,
		Passphrase: protocol.NewSensitiveBytes(passphrase),
	})
	defer protocol.SensitiveBytes(response).Zero()
	if err != nil {
		return nil, err
	}
	var result protocol.ExportResultMessage
	if err := json.Unmarshal(response, &result); err != nil {
		return nil, fmt.Errorf("failed to parse export result: %w", err)
	}
	if result.Type != protocol.MsgTypeExportResult && result.Type != protocol.MsgTypeError {
		result.Mnemonic.Zero()
		return nil, fmt.Errorf("unexpected export reply type %q", result.Type)
	}
	return &result, nil
}

// DeleteKey deletes a key with apadmin key delete.
func (v *ApAdminHarness) DeleteKey(address string) error {
	passphrase, err := v.testPassphrase()
	if err != nil {
		return err
	}
	_, err = v.runWithEnv([]string{"APSIGNER_PASSPHRASE=" + passphrase}, "", "key", "delete", "--confirm", address)
	return err
}

// DeleteGeneratedKey deletes a key generated by this harness and removes it
// from deferred cleanup tracking.
func (v *ApAdminHarness) DeleteGeneratedKey(address string) error {
	if err := v.DeleteKey(address); err != nil {
		return err
	}
	v.forgetCreatedKey(address)
	return nil
}

func (v *ApAdminHarness) forgetCreatedKey(address string) {
	kept := v.createdKeys[:0]
	for _, addr := range v.createdKeys {
		if addr != address {
			kept = append(kept, addr)
		}
	}
	v.createdKeys = kept
}

// Cleanup deletes all keys created during this test session.
// Call this with defer after creating the harness.
// Uses IPC delete first; falls back to direct file removal if the signer
// hasn't reloaded the key yet.
func (v *ApAdminHarness) Cleanup() {
	for _, addr := range v.createdKeys {
		if err := v.DeleteKey(addr); err != nil {
			// IPC delete failed (signer may not have detected the key yet).
			// Fall back to removing the key file directly.
			if v.removeKeyFile(addr) {
				v.t.Logf("Cleaned up key (file): %s", addr)
			} else {
				v.t.Logf("Warning: failed to delete key %s: %v", addr, err)
			}
		} else {
			v.t.Logf("Cleaned up key: %s", addr)
		}
	}
	v.createdKeys = nil
}

// removeKeyFile removes a managed credential directly from the keystore directory.
// Returns true if the file was found and removed.
func (v *ApAdminHarness) removeKeyFile(addr string) bool {
	active, err := genstore.Resolve(storepaths.NewPaths(v.dataDir))
	if err != nil {
		return false
	}
	keysDir := active.KeysDir()
	candidates := []string{
		filepath.Join(keysDir, addr+apkeys.AccountKeyExtension),
		filepath.Join(keysDir, addr+apkeys.CosignerCredentialExtension),
	}
	for _, path := range candidates {
		if err := os.Remove(path); err == nil {
			return true
		}
	}
	return false
}

// UnlockSigner unlocks the signer using test mode
func (v *ApAdminHarness) UnlockSigner() error {
	_, err := v.Run("--test", "unlock")
	return err
}

// StartUnlockBackground starts apadmin in background mode to keep signer unlocked
// Call StopUnlockBackground when done
func (v *ApAdminHarness) StartUnlockBackground() error {
	if err := v.Build(); err != nil {
		return err
	}

	ctx := context.Background()
	v.unlockProcess = exec.CommandContext(ctx, v.binaryPath, "--test", "unlock", "--wait")
	v.unlockProcess.Dir = v.dataDir
	// Pass through environment (APSIGNER_DATA, TEST_PASSPHRASE already set)
	v.unlockProcess.Env = append(
		os.Environ(),
		fmt.Sprintf("APSIGNER_DATA=%s", v.dataDir),
		"DISABLE_MEMORY_LOCK=1",
	)

	// Wait for the CLI's post-authentication readiness signal, not a fixed delay.
	var err error
	v.unlockDone, err = startUnlockCommand(v.unlockProcess, 30*time.Second)
	if err != nil {
		v.unlockProcess = nil
		return err
	}

	v.t.Log("Started background unlock process")
	return nil
}

// StopUnlockBackground stops the background unlock process
func (v *ApAdminHarness) StopUnlockBackground() {
	if v.unlockProcess != nil && v.unlockProcess.Process != nil {
		_ = v.unlockProcess.Process.Kill()
		<-v.unlockDone
		v.unlockProcess = nil
		v.unlockDone = nil
		v.t.Log("Stopped background unlock process")
	}
}

// isAlgorandAddress checks if a string looks like an Algorand address
func isAlgorandAddress(s string) bool {
	if len(s) != 58 {
		return false
	}

	// Algorand addresses are base32 encoded, so only contain A-Z and 2-7
	for _, c := range s {
		isUpperAlpha := c >= 'A' && c <= 'Z'
		isBase32Digit := c >= '2' && c <= '7'
		if !isUpperAlpha && !isBase32Digit {
			return false
		}
	}

	return true
}

// unlockOutput captures diagnostics and recognizes a complete readiness line.
// exec.Cmd may copy output concurrently with the readiness waiter.
type unlockOutput struct {
	mu     sync.Mutex
	buffer bytes.Buffer
	ready  chan struct{}
	once   sync.Once
}

func (o *unlockOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n, err := o.buffer.Write(p)
	if strings.Contains("\n"+o.buffer.String(), "\nSigner unlocked\n") {
		o.once.Do(func() { close(o.ready) })
	}
	return n, err
}

func (o *unlockOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buffer.String()
}

func startUnlockCommand(cmd *exec.Cmd, timeout time.Duration) (<-chan error, error) {
	output := &unlockOutput{ready: make(chan struct{})}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start unlock process: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return nil, fmt.Errorf("unlock process exited before readiness (%v): %s", err, output.String())
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-done
		return nil, fmt.Errorf("timed out waiting for signer unlock after %s: %s", timeout, output.String())
	case <-output.ready:
		return done, nil
	}
}
