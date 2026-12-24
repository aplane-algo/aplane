// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package protocol

// Deployment inspection: what a node serves and enforces for the keys an
// client generated, or for keys named by selector, as one state. Read-only.
const (
	MsgTypeListDeploymentClients = "list_deployment_clients" // Client → server: the clients an inspection can select
	MsgTypeDeploymentClients     = "deployment_clients"      // Server → client: those clients
	MsgTypeInspectDeployment     = "inspect_deployment"      // Client → server: inspect a client's keys, or named ones
	MsgTypeDeploymentInspection  = "deployment_inspection"   // Server → client: a page of the inspection
)

type ListDeploymentClientsMessage struct {
	BaseMessage
}

// DeploymentClientWire is a client an inspection can select. Label is the
// enrolled label, the client's or the operator's text.
type DeploymentClientWire struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label,omitempty"`
	Enrolled    bool   `json:"enrolled"`
	Keys        int    `json:"keys"`
	OpenChanges int    `json:"open_changes"`
}

type DeploymentClientsMessage struct {
	BaseMessage
	Success bool                   `json:"success"`
	Clients []DeploymentClientWire `json:"clients"`
	Omitted int                    `json:"omitted,omitempty"`
	// ChangesUnknown says the change queue could not be read.
	ChangesUnknown bool   `json:"changes_unknown,omitempty"`
	Code           string `json:"code,omitempty"`
	Error          string `json:"error,omitempty"`
}

// InspectDeploymentMessage sets exactly one of Client, a client's key
// fingerprint, and Selectors. Cursor and State, from the page before,
// continue an inspection.
type InspectDeploymentMessage struct {
	BaseMessage
	Client    string   `json:"client,omitempty"`
	Selectors []string `json:"selectors,omitempty"`
	Cursor    string   `json:"cursor,omitempty"`
	State     string   `json:"state,omitempty"`
}

// DeploymentInspectionMessage is one page of an inspection; every field but
// Keys and NextCursor describes the whole of it.
type DeploymentInspectionMessage struct {
	BaseMessage
	Success              bool                `json:"success"`
	NodeRole             string              `json:"node_role,omitempty"`
	GenerationID         string              `json:"generation_id,omitempty"`
	ClientEnrolled       bool                `json:"client_enrolled,omitempty"`
	ClientLabel          string              `json:"client_label,omitempty"`
	OpenChanges          int                 `json:"open_changes,omitempty"`
	ChangesUnknown       bool                `json:"changes_unknown,omitempty"`
	ClientUnknown        bool                `json:"client_unknown,omitempty"`
	DefaultPolicySHA256  string              `json:"default_policy_sha256,omitempty"`
	PolicySnapshotSHA256 string              `json:"policy_snapshot_sha256,omitempty"`
	State                string              `json:"state,omitempty"`
	Selected             int                 `json:"selected"`
	OtherKeys            int                 `json:"other_keys"`
	OtherKeysOnDefault   int                 `json:"other_keys_on_default"`
	PoliciesNotHeld      int                 `json:"policies_not_held,omitempty"`
	References           string              `json:"references,omitempty"`
	InvalidReferences    int                 `json:"invalid_references,omitempty"`
	Keys                 []DeploymentKeyWire `json:"keys"`
	NextCursor           string              `json:"next_cursor,omitempty"`
	Code                 string              `json:"code,omitempty"`
	Error                string              `json:"error,omitempty"`
}

// DeploymentRecipientWire is an address a key may pay, with the label of the
// node's key there, which is text someone chose.
type DeploymentRecipientWire struct {
	Address string `json:"address"`
	Label   string `json:"label,omitempty"`
}

// DeploymentKeyWire is one selected key as the node serves it; only Selector
// is set when it serves no such key. Label and ReferenceNames are text
// someone chose.
type DeploymentKeyWire struct {
	Selector                 string                    `json:"selector"`
	Served                   bool                      `json:"served"`
	KeyType                  string                    `json:"key_type,omitempty"`
	Category                 string                    `json:"category,omitempty"`
	BaseKeyType              string                    `json:"base_key_type,omitempty"`
	Label                    string                    `json:"label,omitempty"`
	TemplateProvenanceStatus string                    `json:"template_provenance_status,omitempty"`
	Host                     *PreparedHostProfile      `json:"host,omitempty"`
	Recipients               int                       `json:"recipients,omitempty"`
	RecipientsDigest         string                    `json:"recipients_digest,omitempty"`
	RecipientList            []DeploymentRecipientWire `json:"recipient_list,omitempty"`
	RekeyTargets             int                       `json:"rekey_targets,omitempty"`
	CosignerKeyID            string                    `json:"cosigner_key_id,omitempty"`
	ReferenceNames           []string                  `json:"reference_names,omitempty"`
	ReferenceNamesOmitted    int                       `json:"reference_names_omitted,omitempty"`
	OwnPolicy                bool                      `json:"own_policy,omitempty"`
	PolicySHA256             string                    `json:"policy_sha256,omitempty"`
}
