// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

// MaxInspectedSelectors bounds the keys one deployment inspection names.
const MaxInspectedSelectors = 1024

// MaxInspectedRecipients bounds the addresses of a key's recipient list one
// inspection lists; the count and the digest cover the whole list.
const MaxInspectedRecipients = 8

// DeploymentRecipient is an address of a key's recipient list, with the
// label of the node's own key at that address, if it holds one.
type DeploymentRecipient struct {
	Address string
	Label   string
}

// DeploymentAgent is an agent a deployment inspection can select: one
// enrolled, one a key the node serves records as its generator, or one that
// filed a change the queue still holds.
type DeploymentAgent struct {
	Fingerprint string
	// Label is the enrolled label, empty once the key has left the registry.
	Label    string
	Enrolled bool
	// Keys counts the keys the node serves that record the agent.
	Keys int
	// OpenChanges counts its changes not ended; it is 0 when the list says
	// the change queue is unknown.
	OpenChanges int
}

// ListDeploymentAgentsResult lists the agents an inspection can select, the
// enrolled first. Omitted counts those past the bound.
type ListDeploymentAgentsResult struct {
	Success bool
	Agents  []DeploymentAgent
	Omitted int
	// ChangesUnknown says the change queue could not be read, so agents
	// only it names are missing and no open change is counted.
	ChangesUnknown bool
	Code           string
	Error          string
}

// InspectDeploymentRequest selects the keys to inspect: every key that
// records the agent whose key fingerprint is Agent, or the keys Selectors
// names; exactly one is set.
type InspectDeploymentRequest struct {
	Agent     string
	Selectors []string
	// Cursor and State continue an inspection after the last key of a page,
	// and only of the state that page described.
	Cursor string
	State  string
	// ReferencesReadable is set by the server, never the client, for a
	// session that may view the node's cosigner references.
	ReferencesReadable bool
}

// What an inspection could say of the node's cosigner reference library.
const (
	ReferencesRead     = "read"
	ReferencesUnknown  = "unknown"   // the library could not be read
	ReferencesNotShown = "not_shown" // the session may not view it
)

// DeploymentInspection is what the node serves and enforces for the
// selected keys, read as one state. It is the node's own state, never an
// agent's account of it, and says nothing of who put it there.
type DeploymentInspection struct {
	Success      bool
	NodeRole     string
	GenerationID string
	// AgentChanges is the mode in effect; AgentChangesUnsaved says a
	// restart would load another.
	AgentChanges        string
	AgentChangesUnsaved bool
	// AgentEnrolled, AgentLabel, OpenChanges and ChangesUnknown describe
	// the agent selected, if one was.
	AgentEnrolled  bool
	AgentLabel     string
	OpenChanges    int
	ChangesUnknown bool
	// AgentUnknown says the agent selected is neither enrolled nor named by
	// a key or a change the node could read.
	AgentUnknown bool

	DefaultPolicySHA256  string
	PolicySnapshotSHA256 string
	// State names the state described: a later page is refused with
	// inspection_moved once the node has left it.
	State string

	// Selected counts the keys selected, those not served included.
	Selected int
	// OtherKeys counts the keys the node serves that were not selected, and
	// OtherKeysOnDefault those of them the node default governs.
	OtherKeys          int
	OtherKeysOnDefault int
	// PoliciesNotHeld counts documents for keys the node does not serve.
	PoliciesNotHeld int
	// References is one of the References constants, empty on a cosigner
	// node, which keeps no library, and InvalidReferences counts library
	// entries that are not valid references.
	References        string
	InvalidReferences int

	// Keys is this page's keys, by selector; NextCursor is empty on the
	// last page.
	Keys       []DeploymentKey
	NextCursor string
	Code       string
	Error      string
}

// DeploymentKey is one selected key as the node serves it. Only Selector is
// set when it serves no such key.
type DeploymentKey struct {
	Selector string
	Served   bool
	KeyType  string
	Category string
	// BaseKeyType is a DSA LogicSig key's base, which is KeyType unless the
	// key's program is a template's.
	BaseKeyType string
	// Label is the text the key's generator gave it.
	Label                    string
	TemplateProvenanceStatus string
	// Host is the account's signing contract, nil for a key without one.
	Host *PreparedHostProfile
	// Recipients counts the list in the parameter Host's bounds name and
	// RecipientsDigest is the list's digest; both are empty when they name
	// none. RecipientList is the list's first MaxInspectedRecipients
	// addresses, in its order.
	Recipients       int
	RecipientsDigest string
	RecipientList    []DeploymentRecipient
	// RekeyTargets counts the program's rekey-to list.
	RekeyTargets int
	// CosignerKeyID is the Witness Key ID the program requires, and
	// ReferenceNames the first names the node's library holds it under, with
	// ReferenceNamesOmitted counting the rest.
	CosignerKeyID         string
	ReferenceNames        []string
	ReferenceNamesOmitted int
	// OwnPolicy says the key has a document of its own; PolicySHA256 is
	// the digest of the document governing it either way.
	OwnPolicy    bool
	PolicySHA256 string
}
