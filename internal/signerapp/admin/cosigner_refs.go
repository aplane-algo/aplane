// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// The operator's cosigner reference library. An approved reference change
// imports into it too (commitReferenceChangeLocked), under the same store
// mutation lock: while such a change is applying, or its receipt is not
// yet durable, its outcome is read from the name's file alone, so the
// operator's import and removal leave a held name alone.

// heldNameMessage is the refusal of a write to a name a client's change
// holds.
const heldNameMessage = "a client's approved change to this name is still being recorded; retry shortly"

// ListCosignerReferences lists the node's cosigner references and every
// entry of the reference directory that is not a valid one.
func (s Service) ListCosignerReferences() adminproto.ListCosignerReferencesResult {
	var records []cosignerrefs.Record
	var invalid []cosignerrefs.InvalidRecord
	err := s.Deps.TryWithStoreInspection(func() error {
		var err error
		records, invalid, err = cosignerrefs.List(s.Deps.KeyPaths())
		return err
	})
	if err != nil {
		return adminproto.ListCosignerReferencesResult{Code: inspectionCode(err, protocol.ResultCodeListFailed), Error: err.Error()}
	}
	result := adminproto.ListCosignerReferencesResult{References: make([]adminproto.CosignerReferenceInfo, len(records))}
	for i := range records {
		result.References[i] = cosignerReferenceInfo(records[i])
	}
	for _, bad := range invalid {
		result.Invalid = append(result.Invalid, adminproto.InvalidCosignerReference{
			Path: bad.Path, Name: bad.Stem, Reason: bad.Reason, Removable: bad.Removable,
		})
	}
	return result
}

// GetCosignerReference reads one cosigner reference.
func (s Service) GetCosignerReference(req adminproto.GetCosignerReferenceRequest) adminproto.GetCosignerReferenceResult {
	var record cosignerrefs.Record
	var found bool
	err := s.Deps.TryWithStoreInspection(func() error {
		var err error
		record, found, err = cosignerrefs.Get(s.Deps.KeyPaths(), req.Name)
		return err
	})
	if err != nil {
		return adminproto.GetCosignerReferenceResult{Code: inspectionCode(err, protocol.ResultCodeReadFailed), Error: err.Error()}
	}
	if !found {
		return adminproto.GetCosignerReferenceResult{Code: protocol.ResultCodeNotFound, Error: fmt.Sprintf("cosigner reference %q not found", req.Name)}
	}
	return adminproto.GetCosignerReferenceResult{Success: true, Reference: cosignerReferenceInfo(record)}
}

// ImportCosignerReference imports a public witness envelope under a name.
// Under the store mutation lock it first records the outcome of every
// reference change an interrupted approval left applying, so a hold whose
// outcome can now be read is released, and then refuses a name a reference
// change still holds (reference_name_held).
func (s Service) ImportCosignerReference(req adminproto.ImportCosignerReferenceRequest) adminproto.ImportCosignerReferenceResult {
	name, err := cosignerrefs.NormalizeName(req.Name)
	if err != nil {
		return adminproto.ImportCosignerReferenceResult{Code: protocol.ResultCodeImportFailed, Error: err.Error()}
	}
	var result adminproto.ImportCosignerReferenceResult
	_ = s.Deps.WithStoreMutation(func() error {
		if s.referenceNameHeldLocked(name) {
			result = adminproto.ImportCosignerReferenceResult{Code: protocol.ResultCodeReferenceNameHeld, Error: heldNameMessage}
			return nil
		}
		record, err := cosignerrefs.Import(s.Deps.KeyPaths(), name, []byte(req.EnvelopeJSON))
		if err != nil {
			result = adminproto.ImportCosignerReferenceResult{Code: protocol.ResultCodeImportFailed, Error: err.Error()}
			return nil
		}
		result = adminproto.ImportCosignerReferenceResult{Success: true, Reference: cosignerReferenceInfo(*record)}
		return nil
	})
	return result
}

// RemoveCosignerReference removes the reference named req.Name, durably,
// after the same resolution and hold check as ImportCosignerReference.
func (s Service) RemoveCosignerReference(req adminproto.RemoveCosignerReferenceRequest) adminproto.RemoveCosignerReferenceResult {
	// Remove takes only a name exactly as listed, and refuses any other;
	// the hold is checked for the name that file belongs to.
	name, err := cosignerrefs.NormalizeName(req.Name)
	if err != nil {
		return adminproto.RemoveCosignerReferenceResult{Name: req.Name, Code: protocol.ResultCodeRemoveFailed, Error: err.Error()}
	}
	var result adminproto.RemoveCosignerReferenceResult
	_ = s.Deps.WithStoreMutation(func() error {
		if s.referenceNameHeldLocked(name) {
			result = adminproto.RemoveCosignerReferenceResult{Name: req.Name, Code: protocol.ResultCodeReferenceNameHeld, Error: heldNameMessage}
			return nil
		}
		removal, err := cosignerrefs.Remove(s.Deps.KeyPaths(), req.Name)
		if err != nil {
			result = adminproto.RemoveCosignerReferenceResult{Name: req.Name, Code: protocol.ResultCodeRemoveFailed, Error: err.Error()}
			return nil
		}
		result = adminproto.RemoveCosignerReferenceResult{
			Success: true, Name: req.Name, ComponentKey: removal.ComponentKey, Removed: removal.Removed, Path: removal.Path,
		}
		return nil
	})
	return result
}

// referenceNameHeldLocked resolves the reference changes an interrupted
// approval left applying, then reports whether a reference change still
// holds name. The caller holds the store mutation lock.
func (s Service) referenceNameHeldLocked(name string) bool {
	s.ResolveApplyingChanges(nil)
	return s.Runtime.ReferenceNameHeld(name, "")
}

func cosignerReferenceInfo(record cosignerrefs.Record) adminproto.CosignerReferenceInfo {
	return adminproto.CosignerReferenceInfo{
		Schema: record.Schema, Name: record.Name, ComponentKey: record.ComponentKey, KeyType: record.KeyType,
		PublicKeyHex: record.PublicKeyHex, ImportedAt: record.ImportedAt,
	}
}

// inspectionCode is the code of a failed inspection: store_busy while
// another operation holds the store mutation lock, else fallback.
func inspectionCode(err error, fallback string) string {
	if errors.Is(err, ErrStoreBusy) {
		return protocol.ResultCodeStoreBusy
	}
	return fallback
}
