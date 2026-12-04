// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import (
	"fmt"
	"slices"
)

const maxComponentGroupSize = 16

// ComponentTargetKind selects the authorization and signing semantics for one
// target on the shared POST /sign/component route.
type ComponentTargetKind string

const (
	ComponentTargetKindCosigner ComponentTargetKind = "cosigner"
	ComponentTargetKindBase     ComponentTargetKind = "base"
)

// ComponentRequest asks one signer to release kind-tagged components for a
// frozen group. Targets and contextual positions partition the original
// prefix; declared dummies form its canonical contiguous suffix.
type ComponentRequest struct {
	RequestID           string                     `json:"request_id,omitempty"`
	GroupBytesHex       []string                   `json:"group_bytes_hex"`
	Targets             []ComponentTarget          `json:"targets"`
	ContextualPositions []ComponentContextPosition `json:"contextual_positions,omitempty"`
	DummyPositions      []ComponentDummyPosition   `json:"dummy_positions,omitempty"`
	Batch               *SignBatch                 `json:"batch,omitempty"`
}

type ComponentTarget struct {
	TargetIndex  int                 `json:"target_index"`
	Kind         ComponentTargetKind `json:"kind"`
	AuthAddress  string              `json:"auth_address,omitempty"`
	ComponentKey string              `json:"component_key,omitempty"`
	LsigArgs     map[string]string   `json:"lsig_args,omitempty"`
	AppCallInfo  *AppCallInfo        `json:"app_call_info,omitempty"`
}

// ComponentContextPosition is an original position this request doesn't sign.
// With AuthAddress it is one of the signer's own accounts: the signer sizes
// its authorization from its own records, exactly as /plan did. LsigArgs
// carries what that takes: what a bounded account needs to be classified, and
// the value of any runtime argument that declares no size (a required one
// left out is refused). Without AuthAddress it is another party's position,
// sized from the caller's LsigResources or PQScheme hint. Either way it is not
// signed or judged by this request.
type ComponentContextPosition struct {
	TargetIndex   int                    `json:"target_index"`
	AuthAddress   string                 `json:"auth_address,omitempty"`
	LsigArgs      map[string]string      `json:"lsig_args,omitempty"`
	LsigResources *LogicSigResourceUsage `json:"lsig_resources,omitempty"`
	PQScheme      string                 `json:"pq_scheme,omitempty"`
	AppCallInfo   *AppCallInfo           `json:"app_call_info,omitempty"`
}

type ComponentDummyPosition struct {
	TargetIndex int `json:"target_index"`
}

type Component struct {
	TargetIndex     int                 `json:"target_index"`
	Kind            ComponentTargetKind `json:"kind"`
	Signature       string              `json:"signature,omitempty"`
	SignatureScheme string              `json:"signature_scheme"`
	AuthAddress     string              `json:"auth_address,omitempty"`
	BaseSignatures  []string            `json:"base_signatures,omitempty"`
	RuntimeArgs     map[string]string   `json:"runtime_args,omitempty"`
	AssemblyReceipt string              `json:"assembly_receipt,omitempty"`
	// Path is the path the signer classified a base target on: spend,
	// spending_rekey or listed_rekey. Whether it takes a cosigner component
	// comes from the account's host.cosigner.required_on. It routes the
	// request only: assembly classifies the transaction again.
	Path string `json:"path,omitempty"`
	// LsigResources, on a base component, is what the signer planned for the
	// target in the frozen group: the resources a client gives the target when
	// it signs the group's other positions through /sign. A transaction after
	// its account's first in the group plans less than its path, since the
	// first carries the cosigner's signature.
	LsigResources *LogicSigResourceUsage `json:"lsig_resources,omitempty"`
}

// Base component paths, the names argument path masks and resource
// profiles use.
const (
	ComponentPathSpend         = "spend"
	ComponentPathSpendingRekey = "spending_rekey"
	ComponentPathListedRekey   = "listed_rekey"
)

// NeedsCosignerFor reports whether a base component's path takes a cosigner
// component under the account's host.cosigner.required_on list. A path this
// package does not name fails validation first.
func (c Component) NeedsCosignerFor(requiredOn []string) bool {
	return slices.Contains(requiredOn, c.Path)
}

type ComponentResponse struct {
	RequestID  string      `json:"request_id"`
	Components []Component `json:"components"`
}

func (r ComponentRequest) Validate() error {
	if err := validateSignRequestID(r.RequestID); err != nil {
		return err
	}
	if err := r.Batch.validate(); err != nil {
		return err
	}
	if err := validateGroupBytesHex(r.GroupBytesHex); err != nil {
		return err
	}
	if len(r.Targets) == 0 {
		return fmt.Errorf("targets array is empty")
	}
	if len(r.DummyPositions) > len(r.GroupBytesHex) {
		return fmt.Errorf("dummy_positions exceeds group length")
	}
	originalCount := len(r.GroupBytesHex) - len(r.DummyPositions)
	covered := make([]bool, originalCount)
	kind := r.Targets[0].Kind
	for i, target := range r.Targets {
		if target.TargetIndex < 0 || target.TargetIndex >= originalCount {
			return fmt.Errorf("target %d: target_index %d is outside original prefix", i+1, target.TargetIndex)
		}
		if covered[target.TargetIndex] {
			return fmt.Errorf("target %d: duplicate or overlapping target_index %d", i+1, target.TargetIndex)
		}
		covered[target.TargetIndex] = true
		if err := target.AppCallInfo.validate(); err != nil {
			return fmt.Errorf("target %d: %w", i+1, err)
		}
		if target.Kind != kind {
			return fmt.Errorf("mixed component target kinds are not supported")
		}
		switch target.Kind {
		case ComponentTargetKindCosigner:
			if target.AuthAddress != "" || len(target.LsigArgs) != 0 {
				return fmt.Errorf("target %d: cosigner target forbids auth_address and lsig_args", i+1)
			}
			if i > 0 && target.ComponentKey != r.Targets[0].ComponentKey {
				return fmt.Errorf("cosigner targets must share one component_key")
			}
		case ComponentTargetKindBase:
			if target.AuthAddress == "" || target.ComponentKey != "" {
				return fmt.Errorf("target %d: base target requires auth_address and forbids component_key", i+1)
			}
		default:
			return fmt.Errorf("target %d: unsupported component kind %q", i+1, target.Kind)
		}
	}
	for i, position := range r.ContextualPositions {
		if position.TargetIndex < 0 || position.TargetIndex >= originalCount {
			return fmt.Errorf("contextual position %d: target_index %d is outside original prefix", i+1, position.TargetIndex)
		}
		if covered[position.TargetIndex] {
			return fmt.Errorf("contextual position %d: duplicate or overlapping target_index %d", i+1, position.TargetIndex)
		}
		covered[position.TargetIndex] = true
		// auth_address marks one of the signer's own accounts. Only a
		// base request sizes the group, so only it reads the field;
		// a cosigner request refuses it, as it refuses the field on a target.
		if position.AuthAddress != "" || len(position.LsigArgs) != 0 {
			if kind != ComponentTargetKindBase {
				return fmt.Errorf("contextual position %d: auth_address and lsig_args are allowed only on a base request", i+1)
			}
			if position.AuthAddress == "" {
				return fmt.Errorf("contextual position %d: lsig_args requires auth_address", i+1)
			}
			// The signer sizes its own account from its records.
			if position.LsigResources != nil || position.PQScheme != "" {
				return fmt.Errorf("contextual position %d: lsig_resources and pq_scheme are allowed only without auth_address", i+1)
			}
		}
		contextRequest := SignRequest{TxnBytesHex: "frozen", AuthAddress: position.AuthAddress, LsigArgs: position.LsigArgs, LsigResources: position.LsigResources, PQScheme: position.PQScheme, AppCallInfo: position.AppCallInfo}
		if err := contextRequest.Validate(); err != nil {
			return fmt.Errorf("contextual position %d: %w", i+1, err)
		}
	}
	for index, ok := range covered {
		if !ok {
			return fmt.Errorf("original group position %d is not covered", index)
		}
	}
	for i, dummy := range r.DummyPositions {
		expected := originalCount + i
		if dummy.TargetIndex != expected {
			return fmt.Errorf("dummy position %d: target_index %d must equal contiguous suffix index %d", i+1, dummy.TargetIndex, expected)
		}
	}
	return nil
}

func (r ComponentRequest) TargetKind() ComponentTargetKind {
	if len(r.Targets) == 0 {
		return ""
	}
	return r.Targets[0].Kind
}

func (r ComponentRequest) GroupSignRequest() GroupSignRequest {
	originalCount := len(r.GroupBytesHex) - len(r.DummyPositions)
	if originalCount < 0 {
		originalCount = 0
	}
	requests := make([]SignRequest, originalCount)
	for i := range requests {
		requests[i].TxnBytesHex = r.GroupBytesHex[i]
	}
	for _, target := range r.Targets {
		if target.TargetIndex >= 0 && target.TargetIndex < originalCount {
			requests[target.TargetIndex].AuthAddress = target.AuthAddress
			requests[target.TargetIndex].LsigArgs = target.LsigArgs
			requests[target.TargetIndex].AppCallInfo = target.AppCallInfo
		}
	}
	for _, position := range r.ContextualPositions {
		if position.TargetIndex >= 0 && position.TargetIndex < originalCount {
			requests[position.TargetIndex].LsigResources = position.LsigResources
			requests[position.TargetIndex].PQScheme = position.PQScheme
			requests[position.TargetIndex].AppCallInfo = position.AppCallInfo
		}
	}
	return GroupSignRequest{RequestID: r.RequestID, Requests: requests, Batch: r.Batch}
}

// Validate checks response-intrinsic fields only. Call ValidateForRequest to
// validate component indices and kinds against the originating request.
func (r ComponentResponse) Validate() error {
	if r.RequestID == "" {
		return fmt.Errorf("request_id is required")
	}
	if err := validateSignRequestID(r.RequestID); err != nil {
		return err
	}
	if len(r.Components) == 0 {
		return fmt.Errorf("components array is empty")
	}
	seen := make(map[int]bool, len(r.Components))
	for i, component := range r.Components {
		if component.TargetIndex < 0 || seen[component.TargetIndex] {
			return fmt.Errorf("component %d has invalid or duplicate target_index", i+1)
		}
		seen[component.TargetIndex] = true
		switch component.Kind {
		case ComponentTargetKindCosigner:
			if component.Signature == "" || component.SignatureScheme == "" || len(component.BaseSignatures) != 0 || component.AssemblyReceipt != "" || component.Path != "" || component.LsigResources != nil {
				return fmt.Errorf("component %d has invalid signature material", i+1)
			}
		case ComponentTargetKindBase:
			if component.AuthAddress == "" || len(component.BaseSignatures) == 0 || component.AssemblyReceipt == "" || component.SignatureScheme == "" || component.Signature != "" {
				return fmt.Errorf("component %d has invalid base material", i+1)
			}
			switch component.Path {
			case ComponentPathSpend, ComponentPathSpendingRekey, ComponentPathListedRekey:
			default:
				return fmt.Errorf("component %d has unknown path %q", i+1, component.Path)
			}
			// What the signer planned for the target, which a client gives it
			// when it signs the group's other positions.
			if component.LsigResources == nil {
				return fmt.Errorf("component %d has no lsig_resources", i+1)
			}
			if err := component.LsigResources.validate(); err != nil {
				return fmt.Errorf("component %d lsig_resources: %w", i+1, err)
			}
		default:
			return fmt.Errorf("component %d has unsupported kind %q", i+1, component.Kind)
		}
	}
	return nil
}

// ValidateForRequest validates response indices and kinds against the frozen
// group and exact target set that produced the response.
func (r ComponentResponse) ValidateForRequest(request ComponentRequest) error {
	if err := r.Validate(); err != nil {
		return err
	}
	expected := make(map[int]ComponentTargetKind, len(request.Targets))
	for _, target := range request.Targets {
		expected[target.TargetIndex] = target.Kind
	}
	if len(r.Components) != len(expected) {
		return fmt.Errorf("component response target indices or kinds do not match request")
	}
	for _, component := range r.Components {
		if component.TargetIndex >= len(request.GroupBytesHex) || expected[component.TargetIndex] != component.Kind {
			return fmt.Errorf("component response target indices or kinds do not match request")
		}
	}
	return nil
}

func validateGroupBytesHex(items []string) error {
	if len(items) == 0 {
		return fmt.Errorf("group_bytes_hex is empty")
	}
	if len(items) > maxComponentGroupSize {
		return fmt.Errorf("group_bytes_hex length %d exceeds max %d", len(items), maxComponentGroupSize)
	}
	for i, item := range items {
		if item == "" {
			return fmt.Errorf("group_bytes_hex %d is empty", i)
		}
	}
	return nil
}

func validateAssemblyIndex(index, groupLen int, covered []bool) error {
	if index < 0 || index >= groupLen {
		return fmt.Errorf("target_index %d out of range", index)
	}
	if covered[index] {
		return fmt.Errorf("duplicate target_index %d", index)
	}
	covered[index] = true
	return nil
}

func validateOptionalSourceRequestID(id string) error {
	if id == "" {
		return nil
	}
	return validateSignRequestID(id)
}
