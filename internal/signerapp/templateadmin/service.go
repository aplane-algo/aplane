// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package templateadmin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/aplane-algo/aplane/internal/crypto"
	"os"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/keytypemeta"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signertemplates "github.com/aplane-algo/aplane/internal/signerapp/templates"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/templatelibrary"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
)

type Deps interface {
	KeyPaths() storepaths.Paths
	WithStoreMutation(fn func() error) error
	Logf(format string, args ...interface{})
}

type Service struct {
	Deps    Deps
	Runtime *productruntime.Runtime
}

// withUnlockedStoreMutation runs an in-place write to the selected generation
// under the store mutation lock, rechecking there that the runtime is still
// unlocked. A request queued behind a failed generation commit must not
// resume into recovery, where the runtime may still be bound to the
// superseded, sealed generation. An fn that can roll its write back reads the
// key paths once, for both: the reload between them can move or clear the
// binding they resolve through.
func (s Service) withUnlockedStoreMutation(fn func() error) error {
	return s.Deps.WithStoreMutation(func() error {
		if s.Runtime == nil || !s.Runtime.IsUnlocked() {
			return fmt.Errorf("signer is not unlocked: %w", keystore.ErrStoreLocked)
		}
		return fn()
	})
}

func (s Service) ListLibraryTemplates() adminproto.ListLibraryTemplatesResult {
	items, err := templatelibrary.List(s.Deps.KeyPaths())
	if err != nil {
		return adminproto.ListLibraryTemplatesResult{
			Code:  protocol.ResultCodeListFailed,
			Error: err.Error(),
		}
	}
	out := make([]adminproto.LibraryTemplateInfo, len(items))
	for i, item := range items {
		out[i] = adminproto.LibraryTemplateInfo{
			KeyType:      item.KeyType,
			TemplateType: item.TemplateType,
			DisplayName:  item.DisplayName,
			Description:  lsigprovider.DescriptionText(item.Description),
			SourcePath:   item.SourcePath,
			FileName:     item.FileName,
			Parameters:   keytypemeta.CreationParams(item.Parameters),
			RuntimeArgs:  keytypemeta.RuntimeArgs(item.RuntimeArgs),
			Installed:    item.Installed,
			Enabled:      item.Enabled,
			Conflict:     item.Conflict,
			Invalid:      item.Invalid,
			DeprecatedBy: keytypecatalog.DeprecatedBy(item.KeyType),
		}
	}
	return adminproto.ListLibraryTemplatesResult{Templates: out}
}

func (s Service) InstallLibraryTemplate(req adminproto.InstallLibraryTemplateRequest) adminproto.InstallLibraryTemplateResult {
	ir := s.Runtime
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	templateType := templatespec.TemplateType(req.TemplateType)
	if templateType != templatespec.TemplateTypeGeneric && templateType != templatespec.TemplateTypeComposed {
		return adminproto.InstallLibraryTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: req.TemplateType,
			Code:         protocol.ResultCodeInvalidTemplateType,
			Error:        fmt.Sprintf("unsupported template type: %s", req.TemplateType),
		}
	}

	ref := templatelibrary.TemplateRef{KeyType: keyType, TemplateType: templateType}
	var installResult templatelibrary.InstallResult
	var out adminproto.InstallLibraryTemplateResult
	err := s.withUnlockedStoreMutation(func() error {
		paths := s.Deps.KeyPaths()
		if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
			var installErr error
			installResult, installErr = templatelibrary.InstallFromLibrary(paths, ref, masterKey)
			return installErr
		}); err != nil {
			out = adminproto.InstallLibraryTemplateResult{
				Success:      false,
				KeyType:      keyType,
				TemplateType: req.TemplateType,
				Code:         protocol.ResultCodeInstallFailed,
				Error:        err.Error(),
			}
			return nil
		}

		reloadReport, reloadErr := ir.Reload()
		if reloadErr != nil {
			reloadErr = rollbackFailedTemplateInstall(paths, installResult, reloadErr)
			out = adminproto.InstallLibraryTemplateResult{
				Success:       false,
				KeyType:       installResult.KeyType,
				TemplateType:  string(installResult.TemplateType),
				AlreadyExists: installResult.AlreadyExists,
				Code:          reloadFailureCode(reloadErr),
				Error:         reloadErr.Error(),
			}
			return nil
		}

		if !templateAcceptedByReloadReport(reloadReport, installResult.KeyType, installResult.TemplateType) {
			err := fmt.Errorf("template %s was saved but did not activate on reload", installResult.KeyType)
			err = rollbackFailedTemplateInstall(paths, installResult, err)
			out = adminproto.InstallLibraryTemplateResult{
				Success:       false,
				KeyType:       installResult.KeyType,
				TemplateType:  string(installResult.TemplateType),
				AlreadyExists: installResult.AlreadyExists,
				Code:          protocol.ResultCodeActivationFailed,
				Error:         err.Error(),
			}
			return nil
		}

		return nil
	})
	if err != nil {
		return adminproto.InstallLibraryTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: req.TemplateType,
			Code:         protocol.ResultCodeInstallFailed,
			Error:        err.Error(),
		}
	}
	if out.Code != "" || out.Error != "" {
		return out
	}

	s.Deps.Logf("installed %s template via IPC: %s", installResult.TemplateType, installResult.KeyType)
	return adminproto.InstallLibraryTemplateResult{
		Success:       true,
		KeyType:       installResult.KeyType,
		TemplateType:  string(installResult.TemplateType),
		AlreadyExists: installResult.AlreadyExists,
	}
}

func (s Service) ListInstalledTemplates() adminproto.ListInstalledTemplatesResult {
	var out []adminproto.InstalledTemplateInfo
	for _, templateType := range templatespec.ActiveTemplateTypes() {
		files, err := templatestore.ScanTemplateDirectoryForPaths(s.Deps.KeyPaths(), templateType)
		if err != nil {
			return adminproto.ListInstalledTemplatesResult{
				Code:  protocol.ResultCodeListFailed,
				Error: err.Error(),
			}
		}
		for _, file := range files {
			var size int64
			if info, err := os.Stat(file.FilePath); err == nil {
				size = info.Size()
			}
			out = append(out, adminproto.InstalledTemplateInfo{
				KeyType:      file.KeyType,
				TemplateType: installedWireTemplateType(templateType),
				Size:         size,
				Enabled:      installedTemplateEnabled(s.Deps.KeyPaths(), file.KeyType),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KeyType == out[j].KeyType {
			return out[i].TemplateType < out[j].TemplateType
		}
		return out[i].KeyType < out[j].KeyType
	})
	return adminproto.ListInstalledTemplatesResult{Templates: out}
}

func (s Service) ShowLibraryTemplate(req adminproto.ShowLibraryTemplateRequest) adminproto.ShowLibraryTemplateResult {
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	templateType := templatespec.TemplateType(strings.ToLower(strings.TrimSpace(req.TemplateType)))
	if keyType == "" {
		return adminproto.ShowLibraryTemplateResult{
			Success: false,
			Code:    protocol.ErrCodeInvalidRequest,
			Error:   "key_type is required",
		}
	}
	if templateType != templatespec.TemplateTypeGeneric && templateType != templatespec.TemplateTypeComposed {
		return adminproto.ShowLibraryTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: req.TemplateType,
			Code:         protocol.ResultCodeInvalidTemplateType,
			Error:        fmt.Sprintf("library YAML view does not apply to template type %q (only generic and composed have YAML)", req.TemplateType),
		}
	}

	yaml, sourcePath, err := templatelibrary.FindLibraryYAML(s.Deps.KeyPaths(), templatelibrary.TemplateRef{KeyType: keyType, TemplateType: templateType})
	if err != nil {
		code := protocol.ResultCodeLibraryReadFailed
		if errors.Is(err, os.ErrNotExist) {
			code = protocol.ResultCodeLibraryEntryNotFound
		}
		return adminproto.ShowLibraryTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: string(templateType),
			Code:         code,
			Error:        err.Error(),
		}
	}
	sum := sha256.Sum256(yaml)
	var sourceModTime int64
	if info, err := os.Stat(sourcePath); err == nil {
		sourceModTime = info.ModTime().Unix()
	}
	return adminproto.ShowLibraryTemplateResult{
		Success:       true,
		KeyType:       keyType,
		TemplateType:  string(templateType),
		SourcePath:    sourcePath,
		SourceSHA256:  hex.EncodeToString(sum[:]),
		SourceModTime: sourceModTime,
		TemplateYAML:  yaml,
	}
}

func (s Service) ShowInstalledTemplate(req adminproto.ShowInstalledTemplateRequest) adminproto.ShowInstalledTemplateResult {
	ir := s.Runtime
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	templateType, rec, ok, err := installedTemplateFromRecord(s.Deps.KeyPaths(), keyType)
	if err != nil {
		return adminproto.ShowInstalledTemplateResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeTemplateStateFailed,
			Error:   err.Error(),
		}
	}
	if !ok {
		return adminproto.ShowInstalledTemplateResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeTemplateNotFound,
			Error:   fmt.Sprintf("template %s not found", req.KeyType),
		}
	}

	path, err := templatestore.GetTemplateFilePathForPaths(s.Deps.KeyPaths(), keyType)
	if err != nil {
		return adminproto.ShowInstalledTemplateResult{
			Code:  protocol.ResultCodeTemplateStateFailed,
			Error: err.Error(),
		}
	}
	var data []byte
	err = ir.WithKeyring(func(masterKey *crypto.Keyring) error {
		var loadErr error
		data, loadErr = templatestore.LoadTemplateFromPath(path, masterKey)
		return loadErr
	})
	if err != nil {
		return adminproto.ShowInstalledTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: installedWireTemplateType(templateType),
			Code:         protocol.ResultCodeDecryptFailed,
			Error:        err.Error(),
		}
	}
	return adminproto.ShowInstalledTemplateResult{
		Success:      true,
		KeyType:      keyType,
		TemplateType: recordWireTemplateType(rec),
		TemplateYAML: data,
	}
}

func (s Service) ImportInstalledTemplate(req adminproto.ImportInstalledTemplateRequest) adminproto.ImportInstalledTemplateResult {
	ir := s.Runtime
	parsed, err := templatelibrary.ParseYAML("ipc-installed-template.yaml", req.TemplateYAML)
	if err != nil {
		return adminproto.ImportInstalledTemplateResult{
			Success: false,
			Code:    protocol.ResultCodeInvalidTemplate,
			Error:   err.Error(),
		}
	}

	var installResult templatelibrary.InstallResult
	var out adminproto.ImportInstalledTemplateResult
	err = s.withUnlockedStoreMutation(func() error {
		paths := s.Deps.KeyPaths()
		if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
			var installErr error
			installResult, installErr = templatelibrary.InstallParsed(paths, parsed, masterKey)
			return installErr
		}); err != nil {
			out = adminproto.ImportInstalledTemplateResult{
				Success:      false,
				KeyType:      parsed.KeyType,
				TemplateType: string(parsed.TemplateType),
				Code:         protocol.ResultCodeImportFailed,
				Error:        err.Error(),
			}
			return nil
		}

		reloadReport, reloadErr := ir.Reload()
		if reloadErr != nil {
			reloadErr = rollbackFailedTemplateInstall(paths, installResult, reloadErr)
			out = adminproto.ImportInstalledTemplateResult{
				Success:       false,
				KeyType:       installResult.KeyType,
				TemplateType:  string(installResult.TemplateType),
				AlreadyExists: installResult.AlreadyExists,
				Code:          reloadFailureCode(reloadErr),
				Error:         reloadErr.Error(),
			}
			return nil
		}

		if !templateAcceptedByReloadReport(reloadReport, installResult.KeyType, installResult.TemplateType) {
			err := fmt.Errorf("template %s was saved but did not activate on reload", installResult.KeyType)
			err = rollbackFailedTemplateInstall(paths, installResult, err)
			out = adminproto.ImportInstalledTemplateResult{
				Success:       false,
				KeyType:       installResult.KeyType,
				TemplateType:  string(installResult.TemplateType),
				AlreadyExists: installResult.AlreadyExists,
				Code:          protocol.ResultCodeActivationFailed,
				Error:         err.Error(),
			}
			return nil
		}

		return nil
	})
	if err != nil {
		return adminproto.ImportInstalledTemplateResult{
			Success:      false,
			KeyType:      parsed.KeyType,
			TemplateType: string(parsed.TemplateType),
			Code:         protocol.ResultCodeImportFailed,
			Error:        err.Error(),
		}
	}
	if out.Code != "" || out.Error != "" {
		return out
	}

	s.Deps.Logf("imported %s template via IPC: %s", installResult.TemplateType, installResult.KeyType)
	return adminproto.ImportInstalledTemplateResult{
		Success:       true,
		KeyType:       installResult.KeyType,
		TemplateType:  string(installResult.TemplateType),
		AlreadyExists: installResult.AlreadyExists,
	}
}

func (s Service) RemoveInstalledTemplate(req adminproto.RemoveInstalledTemplateRequest) adminproto.RemoveInstalledTemplateResult {
	ir := s.Runtime
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	templateType, rec, ok, stateErr := installedTemplateFromRecord(s.Deps.KeyPaths(), keyType)
	if stateErr != nil {
		return adminproto.RemoveInstalledTemplateResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeTemplateStateFailed,
			Error:   stateErr.Error(),
		}
	}
	if !ok {
		return adminproto.RemoveInstalledTemplateResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeTemplateNotFound,
			Error:   fmt.Sprintf("template %s not found", req.KeyType),
		}
	}

	var removeResult templatelibrary.RemoveResult
	var out adminproto.RemoveInstalledTemplateResult
	err := s.withUnlockedStoreMutation(func() error {
		if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
			var removeErr error
			removeResult, removeErr = templatelibrary.RemoveInstalledTemplate(s.Deps.KeyPaths(), keyType, templateType, masterKey)
			return removeErr
		}); err != nil {
			return err
		}
		if removeResult.Removed {
			ir.ProviderRegistry().Unregister(removeResult.KeyType)
			if _, err := ir.Reload(); err != nil {
				out = adminproto.RemoveInstalledTemplateResult{
					Success:      false,
					KeyType:      removeResult.KeyType,
					TemplateType: string(removeResult.TemplateType),
					Removed:      true,
					Code:         reloadFailureCode(err),
					Error:        err.Error(),
				}
			}
		}
		return nil
	})
	if err != nil {
		code := protocol.ResultCodeRemoveFailed
		if errors.Is(err, keytypestate.ErrKeyTypeInUse) {
			code = protocol.ResultCodeKeyTypeInUse
		}
		return adminproto.RemoveInstalledTemplateResult{
			Success:      false,
			KeyType:      keyType,
			TemplateType: recordWireTemplateType(rec),
			Code:         code,
			Error:        err.Error(),
		}
	}
	if out.Code != "" || out.Error != "" {
		return out
	}

	s.Deps.Logf("removed installed template via IPC: %s", removeResult.KeyType)
	return adminproto.RemoveInstalledTemplateResult{
		Success:      true,
		KeyType:      removeResult.KeyType,
		TemplateType: recordWireTemplateType(rec),
		Removed:      removeResult.Removed,
	}
}

func (s Service) ActivateKeyType(req adminproto.ActivateKeyTypeRequest) adminproto.ActivateKeyTypeResult {
	ir := s.Runtime
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	var out adminproto.ActivateKeyTypeResult
	err := s.withUnlockedStoreMutation(func() error {
		paths := s.Deps.KeyPaths()
		if templateType, _, ok, stateErr := installedTemplateFromRecord(paths, keyType); stateErr != nil {
			out = adminproto.ActivateKeyTypeResult{
				Success: false,
				KeyType: keyType,
				Code:    protocol.ResultCodeTemplateStateFailed,
				Error:   stateErr.Error(),
			}
			return nil
		} else if ok {
			out = s.enableInstalledTemplateKeyTypeLocked(ir, paths, keyType, templateType)
			return nil
		}

		out = s.activateCompiledProviderKeyTypeLocked(ir, paths, keyType)
		return nil
	})
	if err != nil {
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeActivationFailed,
			Error:   err.Error(),
		}
	}
	return out
}

func (s Service) enableInstalledTemplateKeyTypeLocked(ir *productruntime.Runtime, paths storepaths.Paths, keyType string, templateType templatespec.TemplateType) adminproto.ActivateKeyTypeResult {
	var installResult templatelibrary.InstallResult
	err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		var enableErr error
		installResult, enableErr = templatelibrary.EnableInstalledTemplate(paths, keyType, templateType, kr)
		return enableErr
	})
	if err != nil {
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeActivationFailed,
			Error:   err.Error(),
		}
	}
	reloadReport, reloadErr := ir.Reload()
	if reloadErr != nil {
		if rollbackErr := templatelibrary.RollbackTemplateStateChange(paths, installResult); rollbackErr != nil {
			reloadErr = fmt.Errorf("%w (rollback failed: %v)", reloadErr, rollbackErr)
		}
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: installResult.KeyType,
			Code:    reloadFailureCode(reloadErr),
			Error:   reloadErr.Error(),
		}
	}
	if !templateAcceptedByReloadReport(reloadReport, installResult.KeyType, templateType) {
		err := fmt.Errorf("template %s was enabled but did not activate on reload", installResult.KeyType)
		if rollbackErr := templatelibrary.RollbackTemplateStateChange(paths, installResult); rollbackErr != nil {
			err = fmt.Errorf("%w (rollback failed: %v)", err, rollbackErr)
		}
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: installResult.KeyType,
			Code:    protocol.ResultCodeActivationFailed,
			Error:   err.Error(),
		}
	}
	s.Deps.Logf("enabled %s template via IPC: %s", installResult.TemplateType, installResult.KeyType)
	return adminproto.ActivateKeyTypeResult{
		Success:       true,
		KeyType:       installResult.KeyType,
		AlreadyExists: installResult.AlreadyExists,
	}
}

func (s Service) activateCompiledProviderKeyTypeLocked(ir *productruntime.Runtime, paths storepaths.Paths, keyType string) adminproto.ActivateKeyTypeResult {
	installResult, err := templatelibrary.ActivateCompiledProvider(paths, keyType)
	if err != nil {
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: keyType,
			Code:    protocol.ResultCodeActivationFailed,
			Error:   err.Error(),
		}
	}
	if _, err := ir.Reload(); err != nil {
		return adminproto.ActivateKeyTypeResult{
			Success: false,
			KeyType: installResult.KeyType,
			Code:    reloadFailureCode(err),
			Error:   err.Error(),
		}
	}
	s.Deps.Logf("activated compiled provider via IPC: %s", installResult.KeyType)
	return adminproto.ActivateKeyTypeResult{
		Success:       true,
		KeyType:       installResult.KeyType,
		AlreadyExists: installResult.AlreadyExists,
	}
}

func (s Service) DeactivateKeyType(req adminproto.DeactivateKeyTypeRequest) adminproto.DeactivateKeyTypeResult {
	ir := s.Runtime
	keyType := keytypecatalog.Canonicalize(req.KeyType)
	var removeResult templatelibrary.RemoveResult
	var disabledTemplate bool
	var out adminproto.DeactivateKeyTypeResult
	err := s.withUnlockedStoreMutation(func() error {
		if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
			var removeErr error
			if templateType, _, ok, stateErr := installedTemplateFromRecord(s.Deps.KeyPaths(), keyType); stateErr != nil {
				return stateErr
			} else if ok {
				disabledTemplate = true
				removeResult, removeErr = templatelibrary.DisableInstalledTemplate(s.Deps.KeyPaths(), keyType, templateType, masterKey)
			} else {
				removeResult, removeErr = templatelibrary.DeactivateCompiledProvider(s.Deps.KeyPaths(), keyType, masterKey)
			}
			return removeErr
		}); err != nil {
			return err
		}
		if disabledTemplate && removeResult.Removed {
			ir.ProviderRegistry().Unregister(removeResult.KeyType)
		}
		if _, err := ir.Reload(); err != nil {
			out = adminproto.DeactivateKeyTypeResult{
				Success: false,
				KeyType: removeResult.KeyType,
				Removed: removeResult.Removed,
				Code:    reloadFailureCode(err),
				Error:   err.Error(),
			}
		}
		return nil
	})
	if err != nil {
		code := protocol.ResultCodeDeactivationFailed
		if errors.Is(err, keytypestate.ErrKeyTypeInUse) {
			code = protocol.ResultCodeKeyTypeInUse
		}
		return adminproto.DeactivateKeyTypeResult{
			Success: false,
			KeyType: keyType,
			Code:    code,
			Error:   err.Error(),
		}
	}
	if out.Code != "" || out.Error != "" {
		return out
	}
	if disabledTemplate {
		s.Deps.Logf("disabled installed template via IPC: %s", removeResult.KeyType)
	} else {
		s.Deps.Logf("deactivated compiled provider via IPC: %s", removeResult.KeyType)
	}
	return adminproto.DeactivateKeyTypeResult{
		Success: true,
		KeyType: removeResult.KeyType,
		Removed: removeResult.Removed,
	}
}

func templateAcceptedByReloadReport(report *signertemplates.ReloadReport, keyType string, templateType templatespec.TemplateType) bool {
	if report == nil {
		return false
	}
	var accepted, rejected []string
	rejected = append(rejected, report.InvalidStateRecordKeyTypes...)
	switch templateType {
	case templatespec.TemplateTypeGeneric:
		accepted = append(accepted, report.GenericActivatedKeyTypes...)
		accepted = append(accepted, report.GenericIdempotentKeyTypes...)
		rejected = append(rejected, report.GenericConflictingKeyTypes...)
		rejected = append(rejected, report.GenericInvalidKeyTypes...)
	case templatespec.TemplateTypeComposed:
		accepted = append(accepted, report.ComposedActivatedKeyTypes...)
		accepted = append(accepted, report.ComposedIdempotentKeyTypes...)
		rejected = append(rejected, report.ComposedConflictingKeyTypes...)
		rejected = append(rejected, report.ComposedInvalidKeyTypes...)
	default:
		return false
	}
	for _, rejectedKeyType := range rejected {
		if rejectedKeyType == keyType {
			return false
		}
	}
	for _, acceptedKeyType := range accepted {
		if acceptedKeyType == keyType {
			return true
		}
	}
	return false
}

// reloadFailureCode is the code of a template change whose reload failed:
// recovery_blocked when the reload entered recovery, which apadmin answers on
// its recovery screen, and reload_failed when it kept the view in service.
// err may carry a rollback's failure beside the reload's.
func reloadFailureCode(err error) string {
	if errors.Is(err, productruntime.ErrEnteredRecovery) {
		return protocol.ResultCodeRecoveryBlocked
	}
	return protocol.ResultCodeReloadFailed
}

// rollbackFailedTemplateInstall removes what a template install wrote when
// its reload failed or did not activate it. It unregisters nothing: a reload
// registers a template only when it publishes it active, so the install's
// provider was never registered, and a provider registered under the same key
// type before the install is not the install's to remove.
func rollbackFailedTemplateInstall(paths storepaths.Paths, result templatelibrary.InstallResult, cause error) error {
	var rollbackErr error
	if !result.AlreadyExists {
		rollbackErr = templatelibrary.RollbackInstalledTemplateFile(paths, result.KeyType)
	}
	if result.StateChanged {
		if err := templatelibrary.RollbackTemplateStateChange(paths, result); err != nil {
			if rollbackErr != nil {
				rollbackErr = fmt.Errorf("%v; state rollback failed: %w", rollbackErr, err)
			} else {
				rollbackErr = err
			}
		}
	}
	if rollbackErr != nil {
		return fmt.Errorf("%w (rollback failed: %v)", cause, rollbackErr)
	}
	return cause
}

func installedTemplateFromRecord(paths storepaths.Paths, keyType string) (templatespec.TemplateType, keytypestate.Record, bool, error) {
	rec, ok, err := keytypestate.Get(paths, keyType)
	if err != nil {
		return "", keytypestate.Record{}, false, err
	}
	if !ok {
		return "", keytypestate.Record{}, false, nil
	}
	templateType, ok := templatestore.TemplateTypeForSource(rec.Source)
	if !ok {
		return "", keytypestate.Record{}, false, nil
	}
	if !templatestore.TemplateExistsForPaths(paths, rec.KeyType, templateType) {
		return "", keytypestate.Record{}, false, nil
	}
	return templateType, rec, true, nil
}

func installedWireTemplateType(templateType templatespec.TemplateType) string {
	switch templateType {
	case templatespec.TemplateTypeComposed:
		wire, _ := adminproto.WireTemplateTypeFromSource(keytypestate.SourceYAMLComposed)
		return wire
	default:
		wire, _ := adminproto.WireTemplateTypeFromSource(keytypestate.SourceYAMLGeneric)
		return wire
	}
}

func recordWireTemplateType(rec keytypestate.Record) string {
	wire, ok := adminproto.WireTemplateTypeFromSource(rec.Source)
	if !ok {
		return ""
	}
	return wire
}

func installedTemplateEnabled(paths storepaths.Paths, keyType string) bool {
	rec, ok, err := keytypestate.Get(paths, keyType)
	return err == nil && ok && rec.State == keytypestate.StateEnabled
}
