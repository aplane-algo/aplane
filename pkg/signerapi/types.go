// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerapi defines the HTTP payload types shared between signer
// servers and signer-aware clients.
package signerapi

import "fmt"

const maxSignRequestIDLength = 128

// LogicSigResourceUsage is the selected authorization path's complete resource
// demand. Program bytes, arguments, and opcode cost have distinct consensus
// semantics and must never be collapsed into one size scalar.
type LogicSigResourceUsage struct {
	ProgramBytes  uint64 `json:"program_bytes"`
	ArgumentBytes uint64 `json:"argument_bytes"`
	MaxOpcodeCost uint64 `json:"max_opcode_cost"`
}

// LogicSigResourceProfile publishes the closed paths available for one final
// stored LogicSig program. Non-bounded keys use Default; bounded keys use the
// three explicit bounded paths and never silently fall back to Default. A rekey
// on an account with a rekey-to list takes ListedRekey.
type LogicSigResourceProfile struct {
	Default       *LogicSigResourceUsage `json:"default,omitempty"`
	Spend         *LogicSigResourceUsage `json:"spend,omitempty"`
	SpendingRekey *LogicSigResourceUsage `json:"spending_rekey,omitempty"`
	ListedRekey   *LogicSigResourceUsage `json:"listed_rekey,omitempty"`
}

func (r LogicSigResourceUsage) validate() error {
	if r.ProgramBytes == 0 {
		return fmt.Errorf("program_bytes must be positive")
	}
	if r.ProgramBytes > 16_000 {
		return fmt.Errorf("program_bytes %d exceeds the supported LogicSig maximum 16000", r.ProgramBytes)
	}
	if r.MaxOpcodeCost == 0 || r.MaxOpcodeCost > 320_000 {
		return fmt.Errorf("max_opcode_cost must be between 1 and 320000")
	}
	return nil
}

// SignRequest is the request payload for Signer signing.
// Three modes are supported (mutually exclusive):
//   - Sign mode: auth_address + txn_bytes_hex (server signs with its key)
//   - Passthrough mode: signed_txn_hex (already signed, included as-is)
//   - Foreign mode: txn_bytes_hex without auth_address (belongs to another signer; context-only)
//
// Passthrough mode requires pre-grouped transactions (group ID already set).
// A passthrough LogicSig must also declare lsig_resources. The signer verifies
// the observable program and argument byte counts against the signed envelope
// and uses the declared reviewed opcode ceiling for consensus planning.
// Foreign mode is accepted on both /plan and /sign. It includes the
// transaction in group building (dummies, fees, group ID) but does not sign
// it. The optional lsig_resources hint declares the selected LogicSig path for
// the foreign party's key type.
// The optional pq_scheme hint declares the native-PQ
// authorization shape of an unsigned foreign slot; it is mutually exclusive
// with lsig_resources.
type SignRequest struct {
	// Sign mode fields (server signs this transaction)
	AuthAddress   string                 `json:"auth_address,omitempty"`   // Auth address (which key to use for signing)
	TxnBytesHex   string                 `json:"txn_bytes_hex,omitempty"`  // Full transaction bytes (TX + msgpack) - server derives what to sign from this
	LsigArgs      map[string]string      `json:"lsig_args,omitempty"`      // Runtime args for generic LSigs (name -> hex value)
	LsigResources *LogicSigResourceUsage `json:"lsig_resources,omitempty"` // Selected-path resource hint for a foreign or passthrough LogicSig
	PQScheme      string                 `json:"pq_scheme,omitempty"`      // Native-PQ scheme hint for foreign transactions (currently "f1")
	AppCallInfo   *AppCallInfo           `json:"app_call_info,omitempty"`  // Optional app-call metadata for approval rendering

	// Passthrough mode field (transaction already signed externally)
	SignedTxnHex string `json:"signed_txn_hex,omitempty"` // Already-signed transaction (msgpack, hex-encoded) - included as-is
}

// AppCallInfo carries optional high-level app-call metadata from the caller to
// the signer approval layer. This allows approval prompts to distinguish raw vs
// ABI app calls and, for ABI calls, show the resolved method signature.
type AppCallInfo struct {
	Mode   string `json:"mode,omitempty"`   // "raw" or "abi"
	Method string `json:"method,omitempty"` // ABI method signature when available
}

// validate refuses a method label that is not printable ASCII. The label is
// shown to the operator, and an ABI method signature is always printable
// ASCII, so anything else (a newline, an escape sequence, a bidirectional
// control) could only be there to change what the operator reads.
func (i *AppCallInfo) validate() error {
	if i == nil {
		return nil
	}
	for k := 0; k < len(i.Method); k++ {
		if c := i.Method[k]; c < 0x20 || c > 0x7e {
			return fmt.Errorf("app_call_info.method must be printable ASCII; byte %d is 0x%02x", k, c)
		}
	}
	return nil
}

// GroupSignRequest is the request payload for the /sign endpoint.
// Contains an array of transactions to be signed as a group.
type GroupSignRequest struct {
	RequestID string        `json:"request_id,omitempty"` // Optional client-generated ID used to cancel pending manual approval
	Requests  []SignRequest `json:"requests"`             // Array of transactions to sign as a group
	Batch     *SignBatch    `json:"batch,omitempty"`      // Optional display label: this request's place among several the client sends one at a time
}

// maxSignBatchCount bounds a batch label's count, which is only shown.
const maxSignBatchCount = 100000

// SignBatch says that a request is one of several the client sends one at a
// time, each for its own approval: the Position-th of Count. It is a label
// for the approval prompt, like AppCallInfo. The signer cannot check it,
// shows it as the client's, and it decides nothing.
type SignBatch struct {
	Position int `json:"position"`
	Count    int `json:"count"`
}

// validate refuses a label that names no place in a batch.
func (b *SignBatch) validate() error {
	if b == nil {
		return nil
	}
	if b.Count < 1 || b.Count > maxSignBatchCount {
		return fmt.Errorf("batch count must be between 1 and %d", maxSignBatchCount)
	}
	if b.Position < 1 || b.Position > b.Count {
		return fmt.Errorf("batch position must be between 1 and the count")
	}
	return nil
}

// CancelSignRequest is the request payload for /sign/cancel.
type CancelSignRequest struct {
	RequestID string `json:"request_id"`
}

// CancelSignResponse is the response payload for /sign/cancel.
type CancelSignResponse struct {
	State SignCancelState `json:"state,omitempty"`
}

// RequestMode describes the mutually exclusive mode selected by a SignRequest.
type RequestMode string

// SignCancelState describes the result of a /sign/cancel lifecycle transition.
type SignCancelState string

const (
	RequestModeSign        RequestMode = "sign"
	RequestModePassthrough RequestMode = "passthrough"
	RequestModeForeign     RequestMode = "foreign"

	// PQSchemeFalcon1024 is the v42 native Falcon-1024 authorization scheme.
	PQSchemeFalcon1024 = "f1"

	// SignCancelStateCanceled means the request was live and is now canceled,
	// including a repeat cancel while the canceled request is still unwinding.
	SignCancelStateCanceled SignCancelState = "canceled"

	// SignCancelStateNotFound means no live request has the ID. A cancel that
	// arrives before its request exists is not recorded.
	SignCancelStateNotFound SignCancelState = "not_found"
)

// Mode returns the request mode selected by this SignRequest.
func (r SignRequest) Mode() (RequestMode, error) {
	hasPassthrough := r.SignedTxnHex != ""
	hasTxnBytes := r.TxnBytesHex != ""
	hasAuthAddr := r.AuthAddress != ""

	if hasPassthrough && (hasTxnBytes || hasAuthAddr) {
		return "", fmt.Errorf("cannot specify both sign fields (auth_address/txn_bytes_hex) and passthrough field (signed_txn_hex)")
	}
	if hasPassthrough {
		return RequestModePassthrough, nil
	}
	if hasTxnBytes && hasAuthAddr {
		return RequestModeSign, nil
	}
	if hasTxnBytes && !hasAuthAddr {
		return RequestModeForeign, nil
	}
	if hasAuthAddr && !hasTxnBytes {
		return "", fmt.Errorf("txn_bytes_hex is required for sign mode")
	}
	return "", fmt.Errorf("must specify either sign fields (auth_address + txn_bytes_hex), foreign fields (txn_bytes_hex), or passthrough field (signed_txn_hex)")
}

// Validate checks that the request uses exactly one supported request mode.
func (r SignRequest) Validate() error {
	mode, err := r.Mode()
	if err != nil {
		return err
	}
	if r.PQScheme != "" && mode != RequestModeForeign {
		return fmt.Errorf("pq_scheme is allowed only for foreign transactions")
	}
	if r.PQScheme != "" && r.PQScheme != PQSchemeFalcon1024 {
		return fmt.Errorf("unsupported pq_scheme %q", r.PQScheme)
	}
	if r.LsigResources != nil && mode != RequestModeForeign && mode != RequestModePassthrough {
		return fmt.Errorf("lsig_resources is allowed only for foreign or passthrough transactions")
	}
	if r.LsigResources != nil && r.PQScheme != "" {
		return fmt.Errorf("foreign transaction cannot specify both pq_scheme and lsig_resources")
	}
	if r.LsigResources != nil {
		if err := r.LsigResources.validate(); err != nil {
			return fmt.Errorf("invalid lsig_resources: %w", err)
		}
	}
	return r.AppCallInfo.validate()
}

// Validate checks that all contained requests use a supported request mode.
func (r GroupSignRequest) Validate() error {
	if err := validateSignRequestID(r.RequestID); err != nil {
		return err
	}
	if err := r.Batch.validate(); err != nil {
		return err
	}
	if len(r.Requests) == 0 {
		return fmt.Errorf("requests array is empty")
	}

	signCount := 0
	passthroughCount := 0
	foreignCount := 0
	for i, req := range r.Requests {
		if err := req.Validate(); err != nil {
			return fmt.Errorf("transaction %d: %w", i+1, err)
		}
		mode, err := req.Mode()
		if err != nil { // unreachable after Validate; keep the mode contract explicit
			return fmt.Errorf("transaction %d: %w", i+1, err)
		}
		switch mode {
		case RequestModeSign:
			signCount++
		case RequestModePassthrough:
			passthroughCount++
		case RequestModeForeign:
			foreignCount++
		}
	}

	if passthroughCount > 0 && foreignCount > 0 {
		return fmt.Errorf("cannot mix passthrough and foreign transactions in one request")
	}
	if signCount == 0 && foreignCount > 0 {
		return fmt.Errorf("no signable transactions: all entries are foreign. Build and submit this group locally instead of using apsigner")
	}
	return nil
}

// Validate checks that the cancel request names a concrete sign request.
func (r CancelSignRequest) Validate() error {
	if r.RequestID == "" {
		return fmt.Errorf("request_id is required")
	}
	return validateSignRequestID(r.RequestID)
}

func validateSignRequestID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > maxSignRequestIDLength {
		return fmt.Errorf("request_id is too long")
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == ':' {
			continue
		}
		return fmt.Errorf("request_id contains invalid character %q", ch)
	}
	return nil
}

// MutationReport describes modifications made by the server during signing.
// This provides observability for clients to understand what changed.
type MutationReport struct {
	DummiesAdded     int    `json:"dummies_added,omitempty"`     // Number of dummy transactions added for LSig budget
	GroupIDChanged   bool   `json:"group_id_changed,omitempty"`  // True if group ID was computed/recomputed
	FeesModified     []int  `json:"fees_modified,omitempty"`     // Indices of transactions with modified fees (0-based)
	TotalFeesDelta   int    `json:"total_fees_delta,omitempty"`  // Total fee increase in microAlgos (for dummy fees)
	OriginalCount    int    `json:"original_count,omitempty"`    // Number of transactions in original request
	FinalCount       int    `json:"final_count,omitempty"`       // Number of transactions in signed response
	PassthroughCount int    `json:"passthrough_count,omitempty"` // Number of pre-signed transactions included as-is
	ForeignCount     int    `json:"foreign_count,omitempty"`     // Number of foreign transactions (not signed by this signer)
	Reason           string `json:"reason,omitempty"`            // Human-readable reason (e.g., "lsig_budget", "passthrough", "foreign")
}

// GroupSignResponse is the response from the /sign endpoint.
type GroupSignResponse struct {
	Signed    []string        `json:"signed,omitempty"`    // Array of signed transactions (hex-encoded msgpack)
	Mutations *MutationReport `json:"mutations,omitempty"` // Modifications made by server (nil if none)
}

// GroupPlanResponse is the response from the /plan endpoint.
// Returns the planned group (unsigned transactions with dummies, adjusted fees, group IDs)
// and a mutation report. No keys are touched, no approval flow is triggered.
type GroupPlanResponse struct {
	Transactions []string        `json:"transactions,omitempty"` // TX-prefixed hex-encoded unsigned txns (final group)
	Mutations    *MutationReport `json:"mutations,omitempty"`    // Modifications that would be made by server
}

// ErrorResponse is the standard HTTP error body for non-2xx signer responses.
// Code carries a stable machine-readable classification (see error_codes.go);
// clients should branch on Code, never on Error message text. Code may be
// empty when the failure has no specific classification.
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// HealthResponse is the response from the /health endpoint.
type HealthResponse struct {
	Status       string   `json:"status"`
	Service      string   `json:"service"`
	BuildVersion string   `json:"build_version"`
	SignerLocked bool     `json:"signer_locked"`
	Warnings     []string `json:"warnings,omitempty"`
}

// StatusResponse is the response from the /status endpoint.
type StatusResponse struct {
	NodeRole string `json:"node_role,omitempty"`
	// Role is the caller's role: the role its SSH key is enrolled in, client
	// or agent.
	Role string `json:"role,omitempty"`
	// AgentChanges is how an agent's changes take effect on this node:
	// "review" (the operator approves each) or "direct".
	AgentChanges        string   `json:"agent_changes,omitempty"`
	BuildVersion        string   `json:"build_version"`
	State               string   `json:"state"`
	SignerLocked        bool     `json:"signer_locked"`
	KeyCount            int      `json:"key_count"`
	KeysetRevision      uint64   `json:"keyset_revision"`
	ApprovalWaitSeconds int64    `json:"approval_wait_seconds,omitempty"`
	Warnings            []string `json:"warnings,omitempty"`
	// Notes are informational status lines that need no action, such as a
	// rotating account's release that is still in flight.
	Notes []string `json:"notes,omitempty"`
	// Rotating is each rotating account's view from the signer's last
	// background pass: observed authorizer, classification, cached stages
	// and recovery state. Absent while locked or without rotating accounts.
	Rotating []RotatingAccountStatus `json:"rotating,omitempty"`
}

// Signing flow labels name a frozen client choreography: any change to one mints
// a new label, and unrelated mechanisms get their own label family. Clients route
// on signing_flow and must fail fast on labels they do not implement; an empty
// signing_flow means the ordinary /sign path, which a bounded account without a
// cosigner takes too.

// SigningFlowCosigned2 names the cosigned account choreography: signer-owned
// base component release, cosigner-role component signing, and source-aware
// assembly. A target may be a spend or a rekey. Each base component names the
// path the signer classified, and whether that path needs a cosigner component
// comes from the account's host.cosigner.required_on; assembly classifies the
// transaction again before it accepts or forbids a cosigner signature, and a
// path outside required_on may also be signed directly through /sign.
const SigningFlowCosigned2 = "cosigned2"

// SigningFlowRotating1 names the rotating account choreography: the signer
// prepares an exact unsigned group that rotates the account to its next
// stage, the client simulates it, and the signer signs only that prepared
// group after reading the live stage from the chain. Ordinary signing
// endpoints refuse these accounts with rotating_signing_required.
const SigningFlowRotating1 = "rotating1"

// HostSignatureArgLayout describes the stored maximum spending-signature
// argument shape.
type HostSignatureArgLayout struct {
	Count    int   `json:"count"`
	MaxSizes []int `json:"max_sizes"`
}

type HostDerivedArgInfo struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Parameter string `json:"parameter"`
	MaxSize   int    `json:"max_size"`
}

type HostArgumentPathMask struct {
	Spend         string `json:"spend"`
	SpendingRekey string `json:"spending_rekey"`
	ListedRekey   string `json:"listed_rekey"`
}

// HostRekeyListInfo says that a host account has a rekey-to list, and
// commits to it. The entries are never published: the root reveals nothing
// about them.
type HostRekeyListInfo struct {
	Contract string `json:"contract"`
	Depth    int    `json:"depth"`
	RootHex  string `json:"root,omitempty"`
}

type HostArgumentSlotInfo struct {
	Index   int                  `json:"index"`
	Name    string               `json:"name"`
	Source  string               `json:"source"`
	MaxSize int                  `json:"max_size"`
	Paths   HostArgumentPathMask `json:"paths"`
}

// HostCosignerInfo is the public non-secret projection of the
// optional cosigner authority embedded in a host account.
type HostCosignerInfo struct {
	Contract         string   `json:"contract"`
	ComponentKeyType string   `json:"component_key_type"`
	PublicKeyHex     string   `json:"public_key_hex,omitempty"`
	ComponentKeyID   string   `json:"component_key_id,omitempty"`
	SignatureMaxSize int      `json:"signature_max_size"`
	RequiredOn       []string `json:"required_on"`
}

// The contracts of a host account.
const (
	HostContractBounded2 = "bounded2"
	HostContractBounded3 = "bounded3"
	HostContractPlain1   = "plain1"
)

// HostBoundsInfo is what a bounded host's program enforces on a spend. A plain
// host has none.
type HostBoundsInfo struct {
	SpendEffects []string `json:"spend_effects"`
	// MaxFee caps a transaction's fee: on bounded3, every transaction's but a
	// key registration's. bounded2 always has it; on bounded3 it is absent
	// for no ceiling.
	MaxFee *uint64 `json:"max_fee,omitempty"`
	// KeyregMaxFee caps a bounded3 key registration's fee, absent for no
	// ceiling.
	KeyregMaxFee *uint64 `json:"keyreg_max_fee,omitempty"`
	Layer3Policy string  `json:"layer3_policy"`
}

// HostInfo is the public, non-secret projection of a host account's signing
// contract, shared by /keytypes and /keys. Instance-only fields are omitted
// from /keytypes until a concrete LogicSig has been generated.
//
// Contract is HostContractBounded2 or HostContractBounded3 for a bounded host,
// which has Bounds, or HostContractPlain1 for a plain host, which has none.
type HostInfo struct {
	Contract               string                 `json:"contract"`
	BaseSignatureArgLayout HostSignatureArgLayout `json:"base_signature_arg_layout"`
	// Rekey is refused or spending_key. With RekeyList, refused is "only these":
	// a rekey may go to a listed address.
	Rekey          string                 `json:"rekey"`
	RekeyList      *HostRekeyListInfo     `json:"rekey_list,omitempty"`
	Cosigner       *HostCosignerInfo      `json:"cosigner,omitempty"`
	RuntimeArgs    []RuntimeArgInfo       `json:"runtime_args"`
	DerivedArgs    []HostDerivedArgInfo   `json:"derived_args"`
	ArgumentLayout []HostArgumentSlotInfo `json:"argument_layout"`
	Bounds         *HostBoundsInfo        `json:"bounds,omitempty"`
}

// KeyTypeInfo describes an available key type from the /keytypes endpoint.
type KeyTypeInfo struct {
	KeyType           string `json:"key_type"`
	Family            string `json:"family"`
	DisplayName       string `json:"display_name"`
	Description       string `json:"description"`
	AuthorizationKind string `json:"authorization_kind,omitempty"`
	MnemonicWordCount int    `json:"mnemonic_word_count"`
	MnemonicImport    bool   `json:"mnemonic_import"`
	MnemonicScheme    string `json:"mnemonic_scheme"`
	SigningFlow       string `json:"signing_flow,omitempty"` // signing choreography label (for example "cosigned2" or "rotating1"); empty = plain /sign
	// CosignerComponentKeyTypes are the cosigner component key types an
	// account of this type can take, in order, the default first.
	CosignerComponentKeyTypes []string  `json:"cosigner_component_key_types,omitempty"`
	Host                      *HostInfo `json:"host,omitempty"`
	// PerKeyContract means each account selects its own contract at generation,
	// so this type has no fixed signing flow or bounded profile. Route by /keys.
	PerKeyContract bool `json:"per_key_contract,omitempty"`
	// BoundarySchema names the boundary file grammar a per-key type's requests
	// take (aplane.boundary.v1 for the plain hosts, which take bounds and
	// overlays), and is empty for a type that takes none.
	BoundarySchema string `json:"boundary_schema,omitempty"`
	// ValidRekeyTarget is the key type's valid_rekey_target: the key type
	// author's declaration that an aplane key of this type may be the signing
	// authority an account is rekeyed to, its own account included,
	// subject to that key's own restrictions (its bounds, a cosigner, its
	// program). Each aplane key records the declaration when it is created
	// (KeyInfo.ValidRekeyTarget). The signer refuses, under every rekeys policy
	// setting and whatever the account's rekey-to list says, a rekey whose
	// target is a held aplane key that recorded false, the account's own
	// address included (code rekey_target_not_valid). The rekeys setting does
	// not read it.
	ValidRekeyTarget bool `json:"valid_rekey_target"`
	// Deprecated marks a key type new accounts should not use. It still
	// signs, and generating one is allowed, with a warning.
	Deprecated     bool                `json:"deprecated,omitempty"`
	CreationParams []CreationParamInfo `json:"creation_params"`
	RuntimeArgs    []RuntimeArgInfo    `json:"runtime_args"`
}

// CreationParamInfo describes a parameter required to generate a key of a given type.
type CreationParamInfo struct {
	Name        string          `json:"name"`
	Label       string          `json:"label"`
	Description string          `json:"description,omitempty"`
	Type        string          `json:"type"` // "address", "address[]", "uint64", "string", "bytes"
	Required    bool            `json:"required"`
	MaxLength   int             `json:"max_length,omitempty"`
	InputModes  []InputModeInfo `json:"input_modes,omitempty"`
	Options     []string        `json:"options,omitempty"`
	MinItems    int             `json:"min_items,omitempty"`
	MaxItems    int             `json:"max_items,omitempty"`
	Example     string          `json:"example,omitempty"`
	Placeholder string          `json:"placeholder,omitempty"`
	Min         *uint64         `json:"min,omitempty"`
	Max         *uint64         `json:"max,omitempty"`
	Default     string          `json:"default,omitempty"`
}

// InputModeInfo describes an alternate UI input mode for a creation parameter.
type InputModeInfo struct {
	Name       string `json:"name"`
	Label      string `json:"label,omitempty"`
	Transform  string `json:"transform,omitempty"`
	ByteLength int    `json:"byte_length,omitempty"`
	InputType  string `json:"input_type,omitempty"`
}

// RuntimeArgInfo is runtime-argument metadata: a key type's from /keytypes
// (runtime_args, and a bounded contract's), or the signing arguments an aplane
// key recorded when it was created, from /keys (signing_args).
type RuntimeArgInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "address", "uint64", "string", "bytes"
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	ByteLength  int    `json:"byte_length,omitempty"`
	MaxSize     int    `json:"max_size,omitempty"`
}

// KeyTypesResponse is the response from the /keytypes endpoint.
type KeyTypesResponse struct {
	KeyTypes []KeyTypeInfo `json:"key_types"`
}

// KeyInfo represents a key returned from the /keys endpoint.
type KeyInfo struct {
	Address                  string                   `json:"address"`
	PublicKeyHex             string                   `json:"public_key_hex"`
	KeyType                  string                   `json:"key_type"`
	AuthorizationKind        string                   `json:"authorization_kind,omitempty"`
	SigningFlow              string                   `json:"signing_flow,omitempty"`                // signing choreography label (for example "cosigned2" or "rotating1"); empty = plain /sign
	CosignerComponentKeyType string                   `json:"cosigner_component_key_type,omitempty"` // cosigner component key type for cosigner-backed signing flows
	Host                     *HostInfo                `json:"host,omitempty"`
	LogicSigResources        *LogicSigResourceProfile `json:"logic_sig_resources,omitempty"`
	IsGenericLsig            bool                     `json:"is_generic_lsig,omitempty"`
	IsWitnessKey             bool                     `json:"is_witness_key,omitempty"`
	SigningArgs              []RuntimeArgInfo         `json:"signing_args,omitempty"` // Key-file signing arguments for LogicSigs (position = index)
	Parameters               map[string]string        `json:"parameters,omitempty"`
	TemplateProvenanceStatus string                   `json:"template_provenance_status,omitempty"`
	TemplateProvenanceNote   string                   `json:"template_provenance_note,omitempty"`
	// ValidRekeyTarget is the valid_rekey_target this aplane key recorded when
	// it was created, from its key type's declaration at that moment
	// (KeyTypeInfo.ValidRekeyTarget is the declaration now). When it is false
	// the signer refuses any rekey to this address, this account's own rekey
	// back to it included, under every rekeys policy setting (code
	// rekey_target_not_valid); the rekeys setting does not read it.
	ValidRekeyTarget bool `json:"valid_rekey_target"`
	// Label is the key's label, if it was given one. A label locates a key;
	// only its address identifies it. Two keys with one label come only from
	// a direct write into the store, and both are listed.
	Label string `json:"label,omitempty"`
	// GeneratedBy is the principal ID that generated or imported the key on
	// a node (for example "system:product-admin"), absent for a key written
	// before keys recorded it. A restore keeps the archived value.
	GeneratedBy string `json:"generated_by,omitempty"`
}

// KeysResponse is the response from the /keys endpoint.
type KeysResponse struct {
	Keys []KeyInfo `json:"keys"`
}

// AdminGenerateRequest is the request payload for POST /admin/generate and
// POST /admin/generate/prepare.
type AdminGenerateRequest struct {
	KeyType    string            `json:"key_type"`
	Parameters map[string]string `json:"parameters,omitempty"`
	// Label is the label the key records, unique on the node
	// (ErrCodeLabelInUse). An agent's generation requires one.
	Label string `json:"label,omitempty"`
}

// AdminGenerateResponse is the response from POST /admin/generate.
type AdminGenerateResponse struct {
	Address      string            `json:"address,omitempty"`
	PublicKeyHex string            `json:"public_key_hex,omitempty"`
	KeyType      string            `json:"key_type,omitempty"`
	IsWitnessKey bool              `json:"is_witness_key,omitempty"`
	Parameters   map[string]string `json:"parameters,omitempty"`
	// Warnings are the signer's advice about the account it created, such as a
	// fee limit below what the account's own transactions cost. They refused
	// nothing.
	Warnings []string `json:"warnings,omitempty"`
}

// AdminGeneratePrepareResponse is the response from POST
// /admin/generate/prepare: the account the request would create, resolved and
// checked as POST /admin/generate does it, without creating anything. It has
// no address, which depends on a spending key that does not exist yet, and it
// grants nothing: generation repeats every check.
type AdminGeneratePrepareResponse struct {
	KeyType string `json:"key_type"`
	// Parameters are the normalized creation values, with a cosigner named
	// by its Witness Key ID resolved to the reference's public key.
	Parameters map[string]string `json:"parameters,omitempty"`
	// Host is the account's host contract, nil for a key type without one.
	// A cosigner's component_key_id is its Witness Key ID; fields set only
	// from the final program are absent.
	Host     *HostInfo `json:"host,omitempty"`
	Warnings []string  `json:"warnings,omitempty"`
}

// AdminGenerateCompareRequest is the request payload for POST
// /admin/generate/compare: a generation request, as POST /admin/generate
// takes it, and the address of a key the caller generated to compare with
// the account it would create.
type AdminGenerateCompareRequest struct {
	AdminGenerateRequest
	// Address names the key as the node names its keys, in canonical form:
	// an Algorand address on a signer, a Witness Key ID on a cosigner. The
	// signer refuses any other form.
	Address string `json:"address"`
}

// The results of POST /admin/generate/compare.
const (
	// ComparisonMatch: no fact differs, and every fact either side has is
	// established. A fact neither side has is not compared: a key type with
	// no definition fingerprint records none, and its request would record
	// none either.
	ComparisonMatch = "match"
	// ComparisonDiffers: at least one fact differs.
	ComparisonDiffers = "differs"
	// ComparisonUnverifiable: no fact differs, and at least one could not be
	// established from the held key's record.
	ComparisonUnverifiable = "unverifiable"
)

// The facts POST /admin/generate/compare compares, in its order.
const (
	// ComparisonFactKeyType is the key type. When it differs, nothing else
	// is compared.
	ComparisonFactKeyType = "key_type"
	// ComparisonFactDefinition is the fingerprint of the definition the
	// account records as its provenance.
	ComparisonFactDefinition = "definition"
	// ComparisonFactParameter is one normalized creation parameter, which
	// ComparisonDifference.Name names.
	ComparisonFactParameter = "parameter"
)

// ComparisonDifference is one fact behind a comparison's result.
type ComparisonDifference struct {
	Fact string `json:"fact"`
	// Name is the parameter's name, for ComparisonFactParameter.
	Name string `json:"name,omitempty"`
}

// AdminGenerateCompareResponse is the response from POST
// /admin/generate/compare. It names facts, never the held key's values, but
// it does tell the caller whether each value its own key records equals the
// request's.
type AdminGenerateCompareResponse struct {
	// Result is ComparisonMatch, ComparisonDiffers or ComparisonUnverifiable.
	Result string `json:"result"`
	// Differences are the facts behind Result: those that differ, or, when
	// none does, those the held key's record cannot establish. Empty on a
	// match.
	Differences []ComparisonDifference `json:"differences,omitempty"`
}

// CosignerReferenceInfo is a cosigner reference on the node, imported by
// the operator or by an agent's reference change: a name for a cosigner's
// witness key. A generation names a cosigner by its
// Witness Key ID; an agent's must.
type CosignerReferenceInfo struct {
	Name             string `json:"name"`
	ComponentKeyType string `json:"component_key_type"`
	// ComponentKeyID is the Witness Key ID, as HostCosignerInfo carries it
	// for an account that embeds the key.
	ComponentKeyID string `json:"component_key_id"`
}

// CosignersResponse is the response from GET /cosigners: every valid cosigner
// reference, whether or not an account uses it.
type CosignersResponse struct {
	Cosigners []CosignerReferenceInfo `json:"cosigners"`
}

// AdminDeleteResponse is the response from DELETE /admin/keys: an empty
// object. A failure is a non-2xx ErrorResponse.
type AdminDeleteResponse struct{}
