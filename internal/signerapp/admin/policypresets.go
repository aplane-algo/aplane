// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/policypresetstore"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// A node's own policy presets are starting text an operator saved, beside
// the presets apadmin is built with. Nothing about signing reads them, so
// unlock does not either: each read authenticates them from the active
// generation under the store mutation lock, and each change mints a
// generation the way the ASA set's does. A document started from a preset is
// a full copy and never follows a later change to it.

// PolicyPresetOperation is the operation a policy preset mint records.
const PolicyPresetOperation = "policy-preset-update"

// maxPresetSummaryBytes bounds a listed preset's summary, its document's
// description.
const maxPresetSummaryBytes = 512

// ListPolicyPresets lists the node's own presets, each with its summary and
// whether it still decodes for the node.
func (s Service) ListPolicyPresets() adminproto.ListPolicyPresetsResult {
	var presets []policypresets.Preset
	err := s.readPolicyPresets(func(set *policypresets.Set) { presets = set.Presets() })
	if err != nil {
		return adminproto.ListPolicyPresetsResult{Code: presetCode(err), Error: err.Error()}
	}
	var out []adminproto.PolicyPresetInfo
	for _, p := range presets {
		out = append(out, s.presetInfo(p))
	}
	return adminproto.ListPolicyPresetsResult{Success: true, Presets: out}
}

// GetPolicyPreset returns one preset's document.
func (s Service) GetPolicyPreset(req adminproto.GetPolicyPresetRequest) adminproto.GetPolicyPresetResult {
	if err := policypresets.ValidateName(req.Name); err != nil {
		return adminproto.GetPolicyPresetResult{Code: protocol.ResultCodePolicyPresetNameInvalid, Error: err.Error()}
	}
	var found *policypresets.Preset
	err := s.readPolicyPresets(func(set *policypresets.Set) {
		if p, ok := set.Lookup(req.Name); ok {
			found = &p
		}
	})
	switch {
	case err != nil:
		return adminproto.GetPolicyPresetResult{Code: presetCode(err), Error: err.Error()}
	case found == nil:
		return adminproto.GetPolicyPresetResult{Code: protocol.ResultCodeNotFound, Error: fmt.Sprintf("this node has no preset %q", req.Name)}
	}
	return adminproto.GetPolicyPresetResult{Success: true, Info: s.presetInfo(*found), Document: string(found.Document)}
}

// SavePolicyPreset saves a document as a preset: a new one when
// ExpectedSHA256 is empty, or a replacement for the preset whose document
// it names. The document must decode as the node's default for its role;
// what admission would refuse today, and its advisories, are warnings,
// since a document started from it is checked again when it is applied.
func (s Service) SavePolicyPreset(req adminproto.SavePolicyPresetRequest) adminproto.SavePolicyPresetResult {
	if err := presetNameAllowed(req.Name); err != nil {
		return adminproto.SavePolicyPresetResult{Code: protocol.ResultCodePolicyPresetNameInvalid, Error: err.Error()}
	}
	var saved policypresets.Preset
	var errs, warnings []adminproto.PolicyProblem
	var generationID string
	var uncertain bool
	err := s.mutatePolicyPresets(&generationID, &uncertain, func(set *policypresets.Set, loadErr error) (*policypresets.Set, error) {
		// Checked once the signer is known unlocked, under the store lock no
		// ASA change can take, so the warnings see the ASA set it loaded.
		env := s.policyEnv(nil)
		_, env.ASASet = s.Runtime.PolicyState()
		var err error
		if errs, warnings, err = policyapply.PresetProblems(env, []byte(req.Document)); err != nil {
			return nil, presetError{policyapply.Code(err, protocol.ResultCodePolicyPresetFailed), err.Error()}
		}
		if len(errs) > 0 {
			return nil, presetError{protocol.ResultCodePolicyPresetInvalid, "the document is not a valid default policy for this node"}
		}
		if loadErr != nil {
			return nil, loadErr
		}
		current, exists := set.Lookup(req.Name)
		switch {
		case req.ExpectedSHA256 == "" && exists:
			return nil, presetError{protocol.ResultCodePolicyPresetExists, fmt.Sprintf("preset %q already exists; replace it by naming its current document", req.Name)}
		case req.ExpectedSHA256 != "" && !exists:
			return nil, presetError{protocol.ResultCodeNotFound, fmt.Sprintf("this node has no preset %q to replace", req.Name)}
		case req.ExpectedSHA256 != "" && documentSHA256(current.Document) != req.ExpectedSHA256:
			return nil, presetError{protocol.ResultCodePolicyPresetChanged, fmt.Sprintf("preset %q changed since it was read; read it again", req.Name)}
		}
		next, err := set.With(policypresets.Preset{Name: req.Name, Document: []byte(req.Document)})
		if err != nil {
			return nil, err
		}
		saved, _ = next.Lookup(req.Name)
		if exists && bytes.Equal(saved.Document, current.Document) {
			// The same document again changes nothing, so mints nothing.
			return set, nil
		}
		return next, nil
	})
	if err != nil {
		result := adminproto.SavePolicyPresetResult{Code: presetCode(err), Error: err.Error(), Errors: errs, Warnings: warnings, CommitUncertain: uncertain, GenerationID: generationID}
		if uncertain {
			// The generation may hold this document, so the audit names it.
			result.Info = s.presetInfo(saved)
		}
		return result
	}
	return adminproto.SavePolicyPresetResult{Success: true, Info: s.presetInfo(saved), Warnings: warnings, GenerationID: generationID}
}

// DeletePolicyPreset deletes a preset, the one whose document
// ExpectedSHA256 names when it is set, or with All every preset. Documents
// started from one are unchanged. All is also the repair for presets that no
// longer authenticate or parse, which every other preset change refuses: it
// writes none in their place without reading them.
func (s Service) DeletePolicyPreset(req adminproto.DeletePolicyPresetRequest) adminproto.DeletePolicyPresetResult {
	if req.All {
		if req.Name != "" || req.ExpectedSHA256 != "" {
			return adminproto.DeletePolicyPresetResult{Code: protocol.ResultCodePolicyPresetNameInvalid, Error: "deleting every preset names none"}
		}
	} else if err := policypresets.ValidateName(req.Name); err != nil {
		return adminproto.DeletePolicyPresetResult{Code: protocol.ResultCodePolicyPresetNameInvalid, Error: err.Error()}
	}
	var generationID string
	var uncertain bool
	err := s.mutatePolicyPresets(&generationID, &uncertain, func(set *policypresets.Set, loadErr error) (*policypresets.Set, error) {
		if req.All {
			if loadErr == nil && len(set.Presets()) == 0 {
				return set, nil
			}
			return policypresets.Empty(), nil
		}
		if loadErr != nil {
			return nil, loadErr
		}
		current, exists := set.Lookup(req.Name)
		switch {
		case !exists:
			return nil, presetError{protocol.ResultCodeNotFound, fmt.Sprintf("this node has no preset %q", req.Name)}
		case req.ExpectedSHA256 != "" && documentSHA256(current.Document) != req.ExpectedSHA256:
			return nil, presetError{protocol.ResultCodePolicyPresetChanged, fmt.Sprintf("preset %q changed since it was read; read it again", req.Name)}
		}
		return set.Without(req.Name), nil
	})
	if err != nil {
		return adminproto.DeletePolicyPresetResult{Code: presetCode(err), Error: err.Error(), CommitUncertain: uncertain, GenerationID: generationID}
	}
	return adminproto.DeletePolicyPresetResult{Success: true, GenerationID: generationID}
}

// presetNameAllowed refuses a name the format refuses and the name of a
// built-in preset of either role, so a name means one preset wherever it is
// shown.
func presetNameAllowed(name string) error {
	if err := policypresets.ValidateName(name); err != nil {
		return err
	}
	for _, role := range []noderole.Role{noderole.RoleSigner, noderole.RoleCosigner} {
		for _, p := range policytext.Presets(role) {
			if p.Name == name {
				return fmt.Errorf("%q is a built-in preset's name; choose another", name)
			}
		}
	}
	return nil
}

// presetInfo describes a stored preset. A preset that no longer decodes for
// the node, after a release changed the format, is listed as invalid, never
// refused: it is starting text, and checked again when applied.
func (s Service) presetInfo(p policypresets.Preset) adminproto.PolicyPresetInfo {
	info := adminproto.PolicyPresetInfo{Name: p.Name, SHA256: documentSHA256(p.Document), Size: len(p.Document), Valid: true}
	doc, err := policy.DecodePolicyV1(p.Document, policy.DefaultKey, s.Runtime.NodeRole())
	if err != nil {
		info.Valid = false
		info.Problem = policyapply.TruncateText(err.Error(), policyapply.MaxProblemTextBytes)
		return info
	}
	info.Summary = policyapply.TruncateText(doc.Description, maxPresetSummaryBytes)
	return info
}

func documentSHA256(document []byte) string {
	sum := sha256.Sum256(document)
	return hex.EncodeToString(sum[:])
}

// readPolicyPresets authenticates the active generation's presets under the
// store mutation lock, on an unlocked signer outside recovery, and passes
// them to read.
//
// A read is a store inspection: it does not wait for the store mutation
// lock, so a session's other requests never queue behind it, and answers
// retryable store_busy instead.
func (s Service) readPolicyPresets(read func(*policypresets.Set)) error {
	err := s.Deps.TryWithStoreInspection(func() error {
		if err := s.presetRuntimeGate("reading"); err != nil {
			return err
		}
		return s.Runtime.WithKeyring(func(kr *crypto.Keyring) error {
			active, err := s.activeGeneration(kr)
			if err != nil {
				return err
			}
			set, err := loadPolicyPresets(active, kr)
			if err != nil {
				return err
			}
			read(set)
			return nil
		})
	})
	if errors.Is(err, ErrStoreBusy) {
		return presetError{protocol.ResultCodeStoreBusy, "the store is busy; read the presets again"}
	}
	return presetLockedError(err, "reading")
}

// mutatePolicyPresets, under the store mutation lock, loads the current
// presets, lets change produce the next ones from them or from why they did
// not load, mints a generation carrying them, and reloads the runtime from
// it, as every store commit does. change returning the set it was given
// changes nothing: no generation is minted.
func (s Service) mutatePolicyPresets(generationID *string, uncertain *bool, change func(current *policypresets.Set, loadErr error) (*policypresets.Set, error)) error {
	ir := s.Runtime
	minted := false
	err := s.Deps.WithStoreMutation(func() error {
		if err := s.presetRuntimeGate("changing"); err != nil {
			return err
		}
		err := ir.WithKeyring(func(kr *crypto.Keyring) error {
			active, err := s.activeGeneration(kr)
			if err != nil {
				return err
			}
			set, loadErr := loadPolicyPresets(active, kr)
			next, err := change(set, loadErr)
			if err != nil || next == set {
				return err
			}
			// The file limit, checked before a generation is staged.
			if _, err := next.Marshal(); err != nil {
				return err
			}
			minted = true
			id, mintErr := s.mintGeneration(active, PolicyPresetOperation, "policy-preset-", kr, func(staged storepaths.GenPaths, now time.Time) error {
				return policypresetstore.Write(staged, next, kr, now)
			})
			*generationID = id
			if mintErr != nil {
				if genstore.MintOutcomeOf(mintErr) != genstore.NotCommitted {
					*uncertain = true
					return presetError{protocol.ResultCodePolicyPresetCommitUncertain, fmt.Sprintf("the presets may have committed as generation %s; signing is blocked pending reconciliation: %v", id, mintErr)}
				}
				*generationID = ""
				return fmt.Errorf("policy preset change failed before commit: %w", mintErr)
			}
			return nil
		})
		if *uncertain {
			_, _ = ir.FollowCommit(genstore.Uncertain)
			return err
		}
		if err != nil || !minted {
			return err
		}
		if _, err := ir.FollowCommit(genstore.Committed); err != nil {
			*uncertain = true
			return presetError{protocol.ResultCodePolicyPresetReloadFailed, "the presets committed as generation " + *generationID + " but runtime reload failed; signing is blocked pending recovery: " + err.Error()}
		}
		return nil
	})
	return presetLockedError(err, "changing")
}

// presetRuntimeGate refuses reading or changing the presets in recovery and
// on a signer that is not unlocked. Callers hold the store mutation lock.
func (s Service) presetRuntimeGate(doing string) error {
	if s.Runtime.IsRecovery() {
		return presetError{protocol.ResultCodeRecoveryBlocked, "the store is in recovery mode; reconcile, roll back, or restore it before " + doing + " policy presets"}
	}
	// An open keyring does not mean an unlocked signer: see
	// commitAndReload.
	if !s.Runtime.IsUnlocked() {
		return fmt.Errorf("signer is not unlocked: %w", keystore.ErrStoreLocked)
	}
	return nil
}

func (s Service) activeGeneration(kr *crypto.Keyring) (storepaths.GenPaths, error) {
	active, err := genstore.ResolveStoreRootWithKeyring(s.Deps.KeyPaths(), kr)
	if err != nil {
		return storepaths.GenPaths{}, fmt.Errorf("resolve active generation: %w", err)
	}
	return active, nil
}

// loadPolicyPresets authenticates active's presets. One that does not is
// repaired by deleting them all (apadmin policy preset clear).
func loadPolicyPresets(active storepaths.GenPaths, kr *crypto.Keyring) (*policypresets.Set, error) {
	set, err := policypresetstore.Load(active, kr)
	if err != nil {
		return nil, fmt.Errorf("verify active policy presets (apadmin policy preset clear replaces them with none): %w", err)
	}
	return set, nil
}

func presetLockedError(err error, doing string) error {
	if errors.Is(err, keystore.ErrStoreLocked) {
		return presetError{protocol.ErrCodeSignerLocked, "identity is locked; unlock the signer before " + doing + " policy presets"}
	}
	return err
}

// presetError is a policy preset failure with a protocol result code.
type presetError struct{ code, msg string }

func (e presetError) Error() string { return e.msg }

// presetCode is the result code of a failed preset request.
func presetCode(err error) string {
	var pe presetError
	if errors.As(err, &pe) {
		return pe.code
	}
	if errors.Is(err, policypresets.ErrLimit) {
		return protocol.ResultCodePolicyPresetLimit
	}
	return protocol.ResultCodePolicyPresetFailed
}
