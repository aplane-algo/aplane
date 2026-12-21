// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"time"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// ViewState represents the current UI state
type ViewState int

const (
	ViewAuth ViewState = iota // IPC session authentication
	ViewUnlock
	ViewKeyList
	ViewKeyDetails // Shows key metadata (parameters for generic LogicSigs)
	ViewTEALFullDisplay
	ViewMnemonicExport
	ViewSourceTokens // Sets or removes a cosigner key's source tokens
	ViewSigningPopup
	ViewClientEnrollmentPopup // Client enrollment approval popup
	ViewGenerateForm
	ViewGenerateParams // Parameter input modal for generic LogicSigs
	ViewCosignerPicker // Select an enrolled cosigner reference for cosigned generation
	ViewCosignerImportForm
	ViewCosignerImportReview
	ViewCosignerImporting
	ViewCosignerReferences
	ViewCosignerReferenceDetails
	ViewCosignerRemoveConfirm
	ViewCosignerRemoving
	ViewCosignerGenerateType
	ViewCosignerExportPath
	ViewCosignerExporting
	ViewCosignerExportResult
	ViewCosignerExportJSON
	ViewGenerating      // Loading state while generating
	ViewGenerateDisplay // Shows generated key confirmation
	ViewBoundaryPreset  // Chooses how to define a bounded account
	ViewGenerateReview  // Reviews a bounded account before generating it
	ViewGenerateReviewDetails
	ViewImportForm
	ViewImportParams              // Parameter input modal for DSA hybrids with params
	ViewImporting                 // Loading state while importing
	ViewImportDisplay             // Shows import success confirmation
	ViewBackupConfirm             // Confirm export passphrase and create managed backup
	ViewBackingUp                 // Loading state while creating backup
	ViewBackupDisplay             // Shows created backup archive path
	ViewBackups                   // Backups page: the signer's backup repository
	ViewBackupDeleteConfirm       // Confirm deleting one backup
	ViewBackupUndoConfirm         // Confirm undoing the latest restore
	ViewRollbackDelegationConfirm // Confirms the keys an undo gives to agents
	ViewBackupExport              // Export one backup to a local directory
	ViewBackupImport              // Import a local archive into the repository
	ViewRestorePassphrase         // Enter export passphrase before previewing restore metadata
	ViewRestorePreview            // Select keys to restore from a backup archive
	ViewRestoring                 // Loading state while restoring backup keys
	ViewRestoreDisplay            // Shows backup restore result
	ViewDeleteConfirm             // Delete confirmation dialog
	ViewDeleting                  // Loading state while deleting
	ViewEnrolledClients           // Enrolled client keys with per-key revocation
	ViewRevokeClientConfirm       // Client key revocation confirmation dialog
	ViewAgentEnrollmentConfirm    // Confirms an agent's approval and the keys it gives
	ViewImportClientKey           // Pre-enroll a client public key from a file
	ViewLockConfirm               // Manual signer lock confirmation dialog
	ViewDisplaceConfirm           // Confirmation modal for displacing existing client
	ViewAdminPanel                // Admin control panel
	ViewAgentChangesConfirm       // Confirms switching agent_changes to direct
	ViewAutoApproveConfirm        // Confirms turning User Auto-Approve on
	ViewChanges                   // Agents' changes: those waiting for review, and receipts
	ViewChangeReview              // One change's review: its documents against the node's policy
	ViewChangeApprove             // Confirms, then runs, the approval of a fixed list of changes
	ViewChangeReject              // Rejects one change, with an optional reason
	ViewInspectPick               // Chooses the keys a deployment inspection reads
	ViewInspection                // What the node serves and enforces for the keys chosen
	ViewPolicies                  // Read-only list of the node's policy documents
	ViewPolicyDocument            // Read-only view of one policy document
	ViewPolicyApplyForm           // File path prompt for loading a policy file
	ViewPolicyApplyReview         // Diff review and confirmation before a policy apply
	ViewPolicyEdit                // In-place editor for one policy document: the form, or its JSON
	ViewPolicyPresetPick          // Starting-text choice before editing a policy
	ViewPolicyPresetSource        // What a new node preset starts from
	ViewPolicyPresetName          // Name prompt when a new node preset is saved
	ViewPolicyExportForm          // Directory prompt for exporting the active policy
	ViewTemplateLibrary           // Browse optional KeyType Library entries
	ViewTemplateInstallConfirm
	ViewTemplateInstalling
	ViewLibraryTemplateDetails // Full-screen view of a library entry's source (YAML or synthesized parameters)
	ViewError
	ViewStoreRecovery // Blocking recovery controls while the signer is fail-closed
)

// ConnectionState represents IPC connection status
type ConnectionState int

const (
	ConnectionDisconnected ConnectionState = iota
	ConnectionConnecting
	ConnectionConnected
)

// signerRuntimeState mirrors the server's three-way runtime state. Recovery
// is a distinct state: signing is blocked server-side, and the client must
// surface that instead of rendering the identity as normally unlocked.
type signerRuntimeState int

const (
	signerRuntimeLocked signerRuntimeState = iota
	signerRuntimeUnlocked
	signerRuntimeRecovery
)

func signerRuntimeStateFromWire(state string) signerRuntimeState {
	switch state {
	case "unlocked":
		return signerRuntimeUnlocked
	case "recovery":
		return signerRuntimeRecovery
	default:
		// Unknown states fail toward locked: the safest rendering for a
		// state this client does not understand.
		return signerRuntimeLocked
	}
}

// KeyInfo holds information about a key
type KeyInfo struct {
	Address                  string
	KeyType                  string // Full versioned type: "native.ed25519", "aplane.falcon1024.v1", etc.
	Label                    string
	GeneratedBy              string
	TemplateProvenanceStatus string
	TemplateProvenanceNote   string
}

// PendingSignRequest holds a signing request waiting for approval
type PendingSignRequest struct {
	ID          string
	Address     string
	Description string
	Timestamp   time.Time
	FirstValid  uint64
	LastValid   uint64
	Violations  []protocol.PolicyViolation
	// Review is the request as data. The signer sends one with every
	// request; a request without one can only be rejected.
	Review *protocol.Review
}

// PendingEnrollmentRequest holds an enrollment request waiting for approval.
type PendingEnrollmentRequest struct {
	SSHFingerprint string
	Role           auth.Role
	Label          string
	RemoteAddr     string
	Timestamp      time.Time
	GeneratedKeys  *int // nil while the signer is locked
	// Delegation is what approving an agent's request gives it, empty when
	// nothing or while the signer is locked.
	Delegation protocol.EnrollmentDelegation
	// relabelled says the signer refused an approval of the request under
	// the label it had, which Label replaced.
	relabelled bool
}

// activityState tracks local user activity for idle locking.
type activityState struct {
	lastInputAt        time.Time
	idleDisconnectSent bool
	idleGeneration     uint64
	idleDueAt          time.Time
	sessionTimeout     time.Duration
}

// authState is the unlock/auth passphrase prompt.
type authState struct {
	passphraseInput  SensitiveBytes
	passphraseMasked bool
	passphraseError  string
	loggingIn        bool // true while waiting for auth/unlock response
	// endedReason explains a deliberate disconnect (local idle timeout or the
	// signer's login timeout). apadmin stays disconnected, so it does not hold
	// the signer's single login slot, until the operator presses c.
	endedReason string
}

// keyListState is the main key list and its filter.
type keyListState struct {
	keys         []KeyInfo
	selectedKey  int
	scrollOffset int
	// cosignerKeys is the role the selection was made in: true once the
	// list shows a cosigner node's keys. A change resets the selection.
	cosignerKeys bool
	filterInput  string // current filter text
	filterActive bool   // true when filter input is focused
	// ownPolicy holds the keys the node's policy summary says have a policy
	// of their own: read whenever the keys are, and from any summary Policy
	// Defaults or Key Details reads; pendingPolicyID names the key list's
	// own read. A session that cannot read the summary marks none, and a
	// lock, recovery or the session's end clears both.
	ownPolicy       map[string]bool
	pendingPolicyID string
}

// signingState is the signing-approval popup.
type signingState struct {
	request  *PendingSignRequest
	focus    int            // 0 = approve, 1 = reject
	viewport viewport.Model // scrollable transaction description, or the review's detail pane
	review   reviewState
	// shownAt is when request became visible; approval waits
	// approvalArmDelay after it (see handleSigningPopupKeys).
	shownAt time.Time
}

// enrollmentApprovalState is the client enrollment approval popup.
type enrollmentApprovalState struct {
	request *PendingEnrollmentRequest
	focus   int // 0 = approve, 1 = reject
	// shownAt is when request came into view; approval waits
	// approvalArmDelay after it (see handleClientEnrollmentPopupKeys).
	shownAt time.Time
	// queue holds requests announced while another was on screen; each is
	// shown in turn once the operator answers the current one. While an
	// agent's confirmation is open, request too waits behind it, unshown
	// (approvalPending).
	queue []PendingEnrollmentRequest
	// answering lists the answers in flight, from the popup, an agent's
	// confirmation or the Enrolled Clients list. A request announced again
	// meanwhile (at login, or by a replay), or while its confirmation is
	// open, is not shown a second time; the signer's result, or a failure
	// naming the answer's id, settles it.
	answering []enrollmentAnswer
}

// backupState is the managed-backup confirm/result flow.
type backupState struct {
	exportPassphrase  SensitiveBytes
	confirmPassphrase SensitiveBytes
	confirmError      string
	confirmFocus      int // 0 = export passphrase, 1 = confirm passphrase
	archivePath       string
	// archiveWarning reports an archive published without a durable
	// directory entry.
	archiveWarning string
}

// restoreState is the backup browse/preview/restore flow.
type restoreState struct {
	backups          []BackupInfo
	backupsLoaded    bool
	backupsListErr   string // why the last list failed; a list that arrives clears it
	selectedBackup   int
	archivePath      string
	archiveCreatedAt int64 // sealed creation time from the preview
	// agentChanges is the node's agent_changes mode the preview reported,
	// which a restore that gives keys to agents confirms with them;
	// agentChangesUnsaved says it is in effect but not saved, so the signer
	// refuses such a restore until it is.
	agentChanges        string
	agentChangesUnsaved bool
	// rollbackConfirm is what an undo refused for the keys it gives to
	// agents reported, for the operator to confirm.
	rollbackConfirm     rollbackDelegationConfirm
	passphrase          []byte
	passphraseError     string
	previewing          bool
	previewKeys         []RestoreKeyInfo // the keys the restore would admit
	previewSkipped      []RestoreSkipped // the keys it skips, listed after them; selectedKey indexes both
	previewSkipOmitted  int              // the skipped keys the preview counted but did not list
	selected            map[string]bool
	selectedKey         int
	previewScrollOffset int
	previewError        string
	// previewFocus selects the key list (restoreFocusList) or the Restore
	// button (restoreFocusAction) on the preview screen.
	previewFocus            int
	replaceExisting         bool
	replaceConflicts        []RestoreConflict
	replaceConflictsOmitted int // the conflicts the refusal counted but did not list
	returnToRecovery        bool
	displaySelectedKey      int
	displayScrollOffset     int
	result                  RestoreDisplayResult

	recoveryError string
	// progressLabel names the operation ViewRestoring is waiting on.
	progressLabel string
	// pendingID names the latest preview, restore, rollback or reconcile
	// request. An untyped failure is this flow's only when it names it.
	pendingID string
}

// Focus positions shared by the restore preview and review screens. Committing
// is always a deliberate act on a focused button rather than a bare Enter.
const (
	restoreFocusList = iota
	restoreFocusAction
)

// formsState covers the generate and import forms, their parameter modals,
// and the post-completion display screens.
type formsState struct {
	generatedAddress string
	// generatedWarnings are the signer's notes about the generated account,
	// shown with it: one can be new since the review.
	generatedWarnings []string
	// generatedWarningsOpen shows those warnings in full in place of the
	// account's summary.
	generatedWarningsOpen bool
	generatedKeyType      string

	importKeyType       int // index into the import key-type list
	importMnemonicInput textarea.Model
	importError         string
	importFocus         int // a keyImportFocus position
	// importLabel is the label the imported key records.
	importLabel     string
	importedAddress string
	importedKeyType string

	generateKeyType int // index into key type list
	// generateNeedsChoice is set when a new key-type list dropped the type the
	// Generate cursor named. Enter is refused until the operator moves the cursor,
	// so a repeated Enter can't act on whatever type now sits at that position.
	generateNeedsChoice bool
	generateError       string
	// generateLabel is the label the new key records, entered on the
	// Generate form and sent with whichever request the form leads to.
	generateLabel             string
	generateLabelFocused      bool
	generateFocus             int // 0 = key type, then dynamic params, then generate button
	generateParamScrollOffset int

	// boundaryKeyType is the per-key type chosen for presets or a boundary file,
	// classified from the signer's inventory when it was selected.
	boundaryKeyType string
	// boundaryPreset is the guided arrangement being filled in, if any.
	boundaryPreset      *boundary.Preset
	boundaryPresetIndex int
	boundaryFile        string
	// boundaryFileRequest marks a request that came straight from a file, so a
	// failure returns to the screen that loaded it.
	boundaryFileRequest bool

	// pendingGenerateParams is the request as entered, while it is prepared.
	pendingGenerateParams map[string]string
	// review is the prepared request on screen. It ends with the generation it
	// leads to, so it can never describe a later account.
	review      *PrepareGenerateResultMessage
	reviewFocus int
	// reviewedRequestID is the generation sent from review.
	reviewedRequestID string
	// receipt exists only when that exact request created the account on screen.
	receipt      *boundary.Receipt
	receiptPath  string
	receiptError string

	genericLSigParams      map[string]string
	genericLSigParamOrder  []string
	genericLSigParamModes  map[string]int
	genericLSigParamScroll map[string]int
}

type cosignerChoice struct {
	WitnessKeyID string
	KeyType      string
	PrimaryAlias string
	Aliases      []string
}

type cosignerState struct {
	references []CosignerReferenceInfo
	invalid    []InvalidCosignerReferenceInfo // reference files that are not valid references
	loaded     bool
	listErr    string // why the last list failed; a list that arrives clears it
	choices    []cosignerChoice
	selected   int
	paramName  string
	returnView ViewState

	importPath        string
	importPaste       bool
	importJSON        string
	importName        string
	importNameDefault string
	importFocus       int
	importError       string
	envelopeJSON      string
	previewWitnessID  string
	previewKeyType    string
	// reuseAliases names the references that already hold the previewed key
	// when account creation chose a setup file whose key is already imported.
	reuseAliases     []string
	requiredKeyTypes []string
	pendingKeyType   string
	pendingWitnessID string

	managerSelected int
	managerScroll   int
	managerStatus   string
	// detailsName is the reference the details screen shows, fixed when it
	// opens, so a list that arrives meanwhile cannot move it to another row.
	detailsName string
	// deleteHint is the path of the selected reference file that remove
	// does not reach, which the manager says to delete.
	deleteHint  string
	removeFocus int
	// removeName is what the remove confirmation removes, fixed when it
	// opens, so a list that arrives meanwhile cannot move it to another
	// row; removeInvalid says it is a reference file that is not a valid
	// reference.
	removeName    string
	removeInvalid bool

	generateTypeIndices  []int
	generateTypeSelected int
	generateFromManager  bool

	exportWitnessID   string
	exportPath        string
	exportError       string
	exportWrittenPath string
	exportReturnView  ViewState
	exportFocus       int
	exportShowJSON    bool
}

// deleteConfirmState is the key-deletion confirmation dialog.
type deleteConfirmState struct {
	address string
	keyType string
	focus   int // 0 = cancel, 1 = delete
}

// adminPanelState is the admin control panel.
type adminPanelState struct {
	settings    *AdminSettings
	selectedRow int
	editingRow  int // -1 = none
	editValue   string
	// settingWarning is the status-line warning, shown only on the admin
	// panel, for the last update result that left its setting in effect
	// without a completed save.
	settingWarning settingResultWarning
	agentConfirm   agentChangesConfirm
	// autoApproveFocus is the User Auto-Approve confirmation's button:
	// 0 = cancel, 1 = turn on.
	autoApproveFocus int
}

// settingResultWarning is the status-line text for the signer's reason an
// update result coded applied_not_saved gave for key: the reason itself, or,
// for a failed retry of a setting already unsaved, how to return to the saved
// value ahead of it. A later successful result for key, a new session, and a
// settings re-read in which key is no longer unsaved clear it.
type settingResultWarning struct {
	key, text string
}

// clientsState is the enrolled-clients screen and its revocation dialog.
type clientsState struct {
	pending      []protocol.PendingEnrollmentInfo // requests waiting for approval, listed first
	keys         []protocol.EnrolledKeyInfo
	selected     int // row over pending then keys
	loading      bool
	status       string
	confirmFocus int    // 0 = cancel, 1 = revoke
	confirmAll   bool   // the dialog revokes every key
	confirmKey   string // fingerprint the dialog revokes when confirmAll is false
	confirmLabel string
	importPath   string // key import form
	importLabel  string
	importFocus  int
	importError  string

	// pendingListID and keysListID name the latest list requests, so a
	// failure of either is shown; pendingListErr and keysListErr hold it
	// until that list arrives.
	pendingListID  string
	keysListID     string
	pendingListErr string
	keysListErr    string
}

// manualLockState is the manual signer-lock confirmation dialog.
type manualLockState struct {
	focus      int       // 0 = cancel, 1 = lock
	returnView ViewState // view to restore when canceling or if lock fails
	pending    bool
}

// keyDetailsState is the key metadata viewer.
type keyDetailsState struct {
	requestID                string // the details read the key list or an inspection waits on
	address                  string
	keyType                  string
	publicKeyHex             string
	parameters               map[string]string
	scrollOffset             int
	teal                     string
	templateProvenanceStatus string
	templateProvenanceNote   string
	policyLabel              string
	recipientsParameter      string // holds the recipient list the program enforces
	// label and generatedBy are the key's provenance from the key list. A
	// key is written once, so the list's entry for the address is exact.
	label       string
	generatedBy string
	status      string
	// fromInspection says the details were opened from a deployment
	// inspection, which they return to.
	fromInspection bool
}

// libraryState is the KeyType Library browser, install confirm flow, and the
// full-screen details viewer.
type libraryState struct {
	templates        []protocol.LibraryTemplateInfo
	selectedTemplate int
	scrollOffset     int
	installFocus     int // 0 = cancel, 1 = confirm action
	installError     string
	installStatus    string
	pendingTemplate  *protocol.LibraryTemplateInfo

	detailsKeyType       string
	detailsTemplateType  string
	detailsSourcePath    string
	detailsInstalled     bool
	detailsSourceSHA256  string
	detailsSourceModTime int64
	detailsContent       string
	detailsScrollOffset  int
	detailsLoading       bool
	detailsRequestID     string // the read detailsLoading waits on
	detailsError         string
	detailsReturnView    ViewState
}

// errorPopupState is the blocking serious-error popup.
type errorPopupState struct {
	title      string
	message    string
	returnView ViewState
}

// Model is the main TUI application model. Cross-view state lives directly on
// the struct; each view's state lives in its per-view sub-model.
type Model struct {
	// Current view state
	viewState ViewState

	// Connection state
	connectionState ConnectionState
	connector       AdminConnector
	adminClient     *IPCClient
	transportLabel  string
	dataDir         string // operator-selected export directory; empty uses the working directory

	// Signer state
	signerState       signerRuntimeState
	signerStatusKnown bool // true once we've received a status from apsigner
	keyCount          int

	// Per-view sub-models
	activity           activityState
	auth               authState
	keylist            keyListState
	signing            signingState
	enrollmentApproval enrollmentApprovalState
	agentEnrollment    agentEnrollmentConfirm
	approval           approvalOverlay
	operation          pendingOperation
	backup             backupState
	restore            restoreState
	forms              formsState
	mnemonicExport     mnemonicExportState
	sourceTokens       sourceTokensState
	cosigner           cosignerState
	del                deleteConfirmState
	admin              adminPanelState
	clients            clientsState
	changes            changesState
	inspect            inspectState
	policies           policiesState
	manualLock         manualLockState
	details            keyDetailsState
	library            libraryState
	errorPopup         errorPopupState
	browser            fileBrowserState // file browser over a path field, if open
	backups            backupsPageState // the Backups page's own state

	// heldResult is a generate, import or backup success, or the end of a
	// change approval run, that arrived after a lock took the operator off
	// its screen, held until the signer is unlocked again or the session
	// ends; see holdLateSuccess and handleLateApproval.
	heldResult tea.Msg
	// lateApproval is the change approval run a lock or a move into
	// recovery ended with an approval in flight, until that approval's
	// reply arrives or the session ends.
	lateApproval changeApprovalState

	// Displace confirmation state
	displaceConfirmFocus int // 0 = cancel, 1 = proceed

	// Error message
	lastError string

	// Warning message (shown in status bar)
	lastWarning           string
	signerWarnings        []string // signer-raised alerts from the last status message
	notificationsLost     uint64   // highest total reported; independent of the log level
	lastWarningGeneration uint64

	// Notice (shown in status bar): a completed action, not a problem.
	lastNotice           string
	lastNoticeGeneration uint64
	// lastNoticeArming reports that the notice says why an approval was not
	// taken yet (setApprovalArmingNotice).
	lastNoticeArming bool

	// Screen dimensions. sizeKnown is set by the first size message, so a
	// zero dimension it carried (a one-row standalone terminal leaves height
	// 0) still counts as a known, too-small window.
	width     int
	height    int
	sizeKnown bool

	// Shared popup viewport state. Position is normalized to
	// panelScrollScale so it remains valid when the panel is resized.
	panelScrollView     ViewState
	panelScrollPosition int

	// standalone is true when apadmin is running directly in a terminal
	// rather than embedded inside apconsole. It enables the role-specific
	// admin header label and reserves a line of height for it.
	standalone bool

	// initialNodeRole is an early title/display hint loaded before the first
	// admin settings response arrives.
	initialNodeRole string

	// Quit flag
	quitting bool
}

// NewModel creates a new TUI model
func NewModel(connector AdminConnector, dataDir string) Model {
	return Model{
		viewState:       ViewUnlock,
		connectionState: ConnectionConnecting,
		connector:       connector,
		transportLabel:  connector.Label(),
		dataDir:         dataDir,
		signerState:     signerRuntimeLocked,
		auth:            authState{passphraseMasked: true},
		forms:           formsState{importMnemonicInput: newImportMnemonicInput()},
	}
}

// WithStandalone marks the model as running in a standalone terminal rather
// than embedded in apconsole. Enables the role-specific admin header label.
func (m Model) WithStandalone() Model {
	m.standalone = true
	return m
}

// WithInitialNodeRole sets the role hint used before admin settings arrive.
func (m Model) WithInitialNodeRole(role string) Model {
	m.initialNodeRole = role
	return m
}

func newImportMnemonicInput() textarea.Model {
	input := textarea.New()
	input.Prompt = ""
	input.Placeholder = "enter recovery phrase words separated by spaces"
	input.ShowLineNumbers = false
	input.EndOfBufferCharacter = ' '
	input.SetWidth(62)
	input.SetHeight(4)
	input.MaxHeight = 4
	return input
}

// Init initializes the TUI model
func (m Model) Init() tea.Cmd {
	return tea.Batch(
		ConnectCmd(m.connector),
		tea.EnterAltScreen,
	)
}

// Tea messages for async operations

// NotificationsLostMsg reports the running total of admin notifications lost
// this session because the client couldn't keep up.
type NotificationsLostMsg struct {
	Total uint64
}

// ConnectedMsg is sent when IPC connection is established.
type ConnectedMsg struct {
	Client *IPCClient
}

// AuthRequiredMsg is sent when IPC server requires authentication
type AuthRequiredMsg struct{}

// AuthResultMsg is sent when authentication result is received
type AuthResultMsg struct {
	Success bool
	Code    string
	Error   string
}

// DisconnectedMsg is sent when IPC connection is lost
type DisconnectedMsg struct {
	Error error
}

// SignerStatusMsg is sent when signer status is received. State carries the
// server's three-way runtime state ("locked", "unlocked", "recovery")
// verbatim; recovery is never collapsed into unlocked.
type SignerStatusMsg struct {
	State    string
	KeyCount int
	// Warnings are signer-raised operator alerts. Each status message
	// replaces the previous set.
	Warnings []string
}

// UnlockResultMsg is sent when unlock result is received
type UnlockResultMsg struct {
	Success  bool
	KeyCount int
	Code     string
	Error    string
}

// LockIdentityResultMsg is sent when an explicit identity lock request completes.
type LockIdentityResultMsg struct {
	Success bool
	Error   string
}

// SignRequestReceivedMsg is sent when a signing request is received
type SignRequestReceivedMsg struct {
	Request PendingSignRequest
}

// SignRequestCanceledMsg is sent when apsigner reports that a pending signing
// request is no longer actionable.
type SignRequestCanceledMsg struct {
	ID     string
	Reason string
}

// ClientEnrollmentRequestReceivedMsg is sent when a client key enrollment request is received
type ClientEnrollmentRequestReceivedMsg struct {
	Request PendingEnrollmentRequest
}

// KeysListMsg is sent when key list is received
type KeysListMsg struct {
	Keys []KeyInfo
}

// KeysChangedMsg is sent when the server notifies that keys have changed
// This triggers a refresh of the key list
type KeysChangedMsg struct {
	KeyCount int
}

// EnrollmentChangedMsg is sent when the server notifies that the enrollment
// queue or the enrolled-client registry changed, whatever made the change.
// The Enrolled Clients screen re-fetches both lists when it is up.
type EnrollmentChangedMsg struct {
	Reason      string
	Fingerprint string
}

// ChangesChangedMsg is sent when the server notifies that the change queue
// changed, whatever made the change. The Changes pane re-fetches the queue
// when it is up.
type ChangesChangedMsg struct{}

// ErrorMsg is a failure the message listener delivered: the daemon's error
// reply, a signer message the TUI cannot decode, or a lost connection. ID is
// the request it answers; it is empty when it answers none. A request that
// could not be sent comes back as sendFailedMsg instead.
type ErrorMsg struct {
	ID    string
	Error error
}

// sendFailedMsg reports a request that could not be sent. It is routed as the
// daemon's ErrorMsg for the request would be; ID names the request.
type sendFailedMsg struct {
	ID    string
	Error error
}

// GenerateResultMsg is sent when key generation completes
type GenerateResultMsg struct {
	ID      string
	Success bool
	Address string
	KeyType string // Full versioned type: "native.ed25519", "aplane.falcon1024.v1", etc.
	// Warnings are the signer's notes about the account it created.
	Warnings []string
	Code     string
	Error    string
}

// PrepareGenerateResultMsg reports what a generation request would create.
type PrepareGenerateResultMsg struct {
	Result PrepareGenerateResultMessage
}

// DeleteResultMsg is sent when key deletion completes
type DeleteResultMsg struct {
	ID      string
	Success bool
	Code    string
	Error   string
}

// EnrolledKeysListMsg carries the enrolled client keys.
type EnrolledKeysListMsg struct {
	ID   string
	Keys []protocol.EnrolledKeyInfo
}

// PendingEnrollmentsListMsg carries the enrollment requests waiting for
// approval.
type PendingEnrollmentsListMsg struct {
	Requests []protocol.PendingEnrollmentInfo
}

// ApproveEnrollmentResultMsg is sent when an enrollment approval completes.
// Delegation is what an agent's approval gives it, or, refused with
// enrollment_delegation_mismatch, what it would give now. Waiting is the
// request as it waits now, refused with enrollment_label_changed.
type ApproveEnrollmentResultMsg struct {
	ID          string
	Success     bool
	Code        string
	Error       string
	Fingerprint string
	Label       string
	Waiting     *protocol.WaitingEnrollment
	Delegation  protocol.EnrollmentDelegation
}

// RejectEnrollmentResultMsg is sent when an enrollment rejection completes.
type RejectEnrollmentResultMsg struct {
	ID          string
	Success     bool
	Error       string
	Fingerprint string
}

// ImportClientKeyResultMsg is sent when a client key import completes.
type ImportClientKeyResultMsg struct {
	Success     bool
	Error       string
	Fingerprint string
	Label       string
	Added       bool
	// CommentRefused reports that the key's comment was left out as its
	// label: it is not a label the signer admits.
	CommentRefused bool
}

// RevokeEnrolledKeyResultMsg is sent when a client key revocation completes.
type RevokeEnrolledKeyResultMsg struct {
	Success           bool
	Error             string
	ClosedConnections int
}

// RevokeAllEnrolledKeysResultMsg is sent when revoking every client key
// completes.
type RevokeAllEnrolledKeysResultMsg struct {
	Success           bool
	Error             string
	RevokedCount      int
	ClosedConnections int
}

// BackupResultMsg is sent when signer-managed backup creation completes.
type BackupResultMsg struct {
	ID          string
	Success     bool
	ArchivePath string
	Warning     string
	Error       string
}

// BackupsListMsg is sent when signer-managed backup archives are listed.
type BackupsListMsg struct {
	Backups []BackupInfo
	Error   string
}

// RestorePreviewMsg is sent when a backup archive preview completes.
type RestorePreviewMsg struct {
	ID                  string
	ArchivePath         string
	ArchiveCreatedAt    int64
	AgentChanges        string
	AgentChangesUnsaved bool
	Keys                []RestoreKeyInfo
	Skipped             []RestoreSkipped
	SkippedOmitted      int
	Error               string
}

// RestoreDisplayResult is the local post-restore display model.
type RestoreDisplayResult struct {
	ArchivePath string
	Success     bool
	Activated   []RestoreKeyInfo
	// ActivatedOmitted counts the restored keys the result did not list.
	ActivatedOmitted int
	// TokensRestored names the keys whose archived source tokens were
	// installed.
	TokensRestored map[string]bool
	// Skipped lists the archived keys the node cannot admit, which were
	// never restorable; SkippedOmitted counts those not listed.
	Skipped        []RestoreSkipped
	SkippedOmitted int
	KeyCount       int
	Error          string
}

type RestoreBackupResultMsg struct {
	Result RestoreBackupResultMessage
}

type RollbackRestoreResultMsg struct {
	Result RollbackRestoreResultMessage
}

type ReconcileStoreResultMsg struct {
	Result ReconcileStoreResultMessage
}

// ImportResultMsg is sent when key import completes
type ImportResultMsg struct {
	ID      string
	Success bool
	Address string
	KeyType string
	Code    string
	Error   string
}

// ClientExistsMsg is sent when the server reports another client is already connected
type ClientExistsMsg struct{}

// DisplacedMsg is sent when this client has been displaced by another apadmin
type DisplacedMsg struct {
	Reason string
}

// AdminSettings holds the admin panel settings received from the server
type AdminSettings struct {
	UserAutoApprove      bool
	RequireContained     bool
	RequireCosigner      bool
	LockOnDisconnect     bool
	PassphraseTimeout    string
	PassphraseMethod     string
	NodeRole             string
	SSHListenAddress     string
	SSHPort              int
	SSHFingerprint       string
	SSHClients           int
	SignerPort           int
	TEALCompileNet       string
	EndpointAdvertiseURL string
	EndpointDisplayURL   string
	Theme                string
	AgentChanges         string
	// UnsavedSettings are the settings the signer holds in effect but not
	// saved; the panel's warning is drawn from them.
	UnsavedSettings []string
}

// AdminSettingsMsg is sent when admin settings are received
type AdminSettingsMsg struct {
	Settings AdminSettings
}

// AdminSettingUpdatedMsg is sent when an admin setting update completes
type AdminSettingUpdatedMsg struct {
	Success bool
	Key     string
	Value   string
	Code    string
	Error   string
}

// adminRefreshTickMsg triggers a periodic refresh of admin panel data.
type adminRefreshTickMsg struct{}

type clearWarningMsg struct {
	Generation uint64
}

type clearNoticeMsg struct {
	Generation uint64
}

type localIdleTickMsg struct {
	Generation uint64
	DueAt      time.Time
}

type localIdleDisconnectedMsg struct {
	Reason string
}

type lockIdentitySendFailedMsg struct {
	Error error
}

// KeyDetailsMsg is sent when key details are retrieved
type KeyDetailsMsg struct {
	ID                       string
	Success                  bool
	Address                  string
	KeyType                  string
	PublicKeyHex             string
	Parameters               map[string]string
	DisplayTEAL              string
	TemplateProvenanceStatus string
	TemplateProvenanceNote   string
	PolicyLabel              string
	RecipientsParameter      string
	Error                    string
}

type LibraryTemplatesMsg struct {
	Templates []protocol.LibraryTemplateInfo
	Error     string
}

type InstallLibraryTemplateResultMsg struct {
	ID            string
	Success       bool
	KeyType       string
	TemplateType  string
	AlreadyExists bool
	Code          string
	Error         string
}

type ShowLibraryTemplateResultMsg struct {
	ID            string
	Success       bool
	KeyType       string
	TemplateType  string
	SourcePath    string
	SourceSHA256  string
	SourceModTime int64
	TemplateYAML  []byte
	Error         string
}

type ActivateKeyTypeResultMsg struct {
	ID            string
	Success       bool
	KeyType       string
	AlreadyExists bool
	Code          string
	Error         string
}

type DeactivateKeyTypeResultMsg struct {
	ID      string
	Success bool
	KeyType string
	Removed bool
	Code    string
	Error   string
}

type KeyTypesMsg struct {
	KeyTypes []protocol.KeyTypeInfo
	Error    string
}

type CosignerReferencesMsg struct {
	References []CosignerReferenceInfo
	Invalid    []InvalidCosignerReferenceInfo
	Error      string
}

type CosignerImportResultMsg struct {
	ID        string
	Success   bool
	Reference CosignerReferenceInfo
	Error     string
}

type CosignerRemoveResultMsg struct {
	ID      string
	Success bool
	Name    string
	Removed bool
	Error   string
}

type CosignerExportResultMsg struct {
	ID           string
	Success      bool
	WitnessKeyID string
	EnvelopeJSON string
	Error        string
}

type CosignerExportWrittenMsg struct {
	Path  string
	Error error
}
