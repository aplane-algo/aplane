// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"net/http"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/backupadmin"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/externalcheck"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerrest "github.com/aplane-algo/aplane/internal/signerapp/rest"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/storepaths"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

// maxRequestBodyBytes limits HTTP request body size to prevent DoS via
// oversized payloads. 5MB is well above any legitimate request (a maximal
// 16-txn Falcon group is ~300KB hex-encoded) while still blocking multi-GB abuse.
const maxRequestBodyBytes = 5 * 1024 * 1024

type Signer struct {
	runtime           *productruntime.Runtime            // The one product runtime
	nodeFailState     *productruntime.NodeFailState      // Process-wide first-error-sticky failure state
	httpAuth          auth.Authenticator                 // Connection-identity authenticator; never selects a runtime
	authorizer        auth.Authorizer                    // Pluggable authorization
	auditLog          *AuditLogger                       // Audit logger for security events
	ipcServer         *IPCServer                         // IPC server for local Unix socket connections
	hub               adminserver.AdminHub               // Process-root admin facade for non-transport code
	sshRuntime        *sshRuntime                        // SSH tunnel server and its lifecycle (nil if SSH disabled)
	sshRuntimeMu      sync.RWMutex                       // Protects sshRuntime swaps
	apiListener       *sshtunnel.APIListener             // Receives tunneled API channels for the HTTP server
	config            *serverconfig.ServerConfig         // Server configuration, fixed after startup
	storeHealth       signerrest.StoreHealthCache        // Bounds the /health and /status store inspection
	agentBudgets      signerrest.AgentBudgets            // Bounds each agent's asset lookups and change writes
	storeMutationLock sync.Mutex                         // Product key/template/config/policy mutation serialization
	restoreAttemptMu  sync.Mutex                         // Protects restoreAttempts lazy initialization
	restoreAttempts   *backupadmin.RestoreAttemptLimiter // Per-archive restore backoff state
	keyPaths          storepaths.Paths                   // Explicit keystore path owner
	dataDir           string                             // Data directory path (for saving config)
	makeAlgod         func(string, string) (*algod.Client, error)
	indexerTransport  http.RoundTripper              // Tests answer the Indexer's requests; nil is the default transport
	indexerTimeout    time.Duration                  // Tests shorten a stage lookup; 0 is chainread.DefaultLookupTimeout
	indexerPause      chainread.IndexerPause         // Per-network pause after a failed stage lookup, shared by every chain reader
	externalFetcher   externalcheck.Fetcher          // Makes cosigner external check lookups; one per node, so its per-origin limit covers every request
	rotatingLocks     signersigning.RotatingLocks    // Serializes rotating sign per account
	rotatingReleases  signersigning.ReleaseMemory    // Last release per rotating account, for status; rebuilt from the audit log at unlock
	rotatingRecovery  signersigning.RotatingRecovery // Per-unlock stage recovery allowance and grants, keyed by the lock generation
	stageFillBatch    int                            // Tests shrink the stage table worker's batch; 0 is the default
	stageFillMaxDeriv int                            // Tests bound derivations per unresolved account per pass; 0 is one batch
	invalidReferences invalidReferenceReport         // The cosigner reference entries key type lists last logged as left out
	changes           changesNotifier                // Sends changes_changed off the change queue's writers
}

// ConfigSnapshot returns an independent copy of the process config. Nothing
// changes the config after startup; the copy keeps a caller from changing
// it.
func (fs *Signer) ConfigSnapshot() serverconfig.ServerConfig {
	if fs.config == nil {
		return serverconfig.ServerConfig{}
	}
	return fs.config.Clone()
}

func (fs *Signer) withStoreMutation(fn func() error) error {
	fs.storeMutationLock.Lock()
	defer fs.storeMutationLock.Unlock()
	return fn()
}

func (fs *Signer) tryWithStoreInspection(fn func() error) error {
	if !fs.storeMutationLock.TryLock() {
		return errStoreBusy
	}
	defer fs.storeMutationLock.Unlock()
	return fn()
}

// productRuntime returns the process-owned product runtime.
func (fs *Signer) productRuntime() *productruntime.Runtime {
	return fs.runtime
}

func (fs *Signer) nodeFailure() error {
	if fs.nodeFailState == nil {
		return nil
	}
	return fs.nodeFailState.Err()
}
