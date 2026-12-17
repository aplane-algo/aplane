// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/genericlsig"
	"github.com/aplane-algo/aplane/internal/genstore"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/productmode"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	signertemplates "github.com/aplane-algo/aplane/internal/signerapp/templates"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/templatelibrary"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
)

func TestIPCInstallLibraryTemplateActivatesKeyTypeWithoutRestart(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-library-install-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	if genericlsig.Get(keyType) != nil {
		t.Fatalf("test key type %q already registered", keyType)
	}
	writeLibraryTemplateForTest(t, server, "install.yaml", renderGenericTemplateYAML(family, 1, "IPC Library Install", "installed over IPC"))

	recorder := &ipcJSONRecorderConn{}
	ir := server.productRuntime()
	ipcServer := &IPCServer{signer: server}
	session := newBoundTestSession(ipcServer, recorder, ir)
	dispatchIPCMessage(t, session, protocol.InstallLibraryTemplateMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeInstallLibraryTemplate,
			ID:   "install-template",
		},
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})

	msgs := recorder.messages(t)
	if len(msgs) != 1 {
		t.Fatalf("message count = %d, want 1", len(msgs))
	}
	if !reflectJSONSubset(msgs[0], map[string]any{
		"kind":          string(protocol.MessageKindResponse),
		"type":          protocol.MsgTypeInstallLibraryTemplateResult,
		"id":            "install-template",
		"success":       true,
		"key_type":      keyType,
		"template_type": string(templatespec.TemplateTypeGeneric),
	}) {
		t.Fatalf("install response mismatch: %#v", msgs[0])
	}

	if genericlsig.Get(keyType) == nil {
		t.Fatalf("generic template %q not registered after IPC install", keyType)
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); !ok {
		t.Fatalf("key type %q not visible through /keytypes after IPC install", keyType)
	}
}

func TestIPCDisableAndEnableInstalledTemplateKeepsTemplateFile(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-template-disable-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	writeLibraryTemplateForTest(t, server, "disable.yaml", renderGenericTemplateYAML(family, 1, "IPC Disable", "disabled over IPC"))

	ir := server.productRuntime()
	ipcServer := &IPCServer{signer: server}
	installRecorder := &ipcJSONRecorderConn{}
	installSession := newBoundTestSession(ipcServer, installRecorder, ir)
	dispatchIPCMessage(t, installSession, protocol.InstallLibraryTemplateMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeInstallLibraryTemplate,
			ID:   "install-template",
		},
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if !reflectJSONSubset(installRecorder.messages(t)[0], map[string]any{
		"type":    protocol.MsgTypeInstallLibraryTemplateResult,
		"success": true,
	}) {
		t.Fatalf("install response mismatch: %#v", installRecorder.messages(t)[0])
	}

	disableRecorder := &ipcJSONRecorderConn{}
	disableSession := newBoundTestSession(ipcServer, disableRecorder, ir)
	dispatchIPCMessage(t, disableSession, protocol.DeactivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeDeactivateKeyType,
			ID:   "disable-template",
		},
		KeyType: keyType,
	})
	if !reflectJSONSubset(disableRecorder.messages(t)[0], map[string]any{
		"type":     protocol.MsgTypeDeactivateKeyTypeResult,
		"success":  true,
		"key_type": keyType,
		"removed":  true,
	}) {
		t.Fatalf("disable response mismatch: %#v", disableRecorder.messages(t)[0])
	}
	if !keyTypeStateDisabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("disabled state not written for %s", keyType)
	}
	if !templatestore.TemplateExistsForPaths(mustActiveKeyPaths(t, server), keyType, templatespec.TemplateTypeGeneric) {
		t.Fatalf("installed template file was removed during disable")
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); ok {
		t.Fatalf("disabled template key type %q still visible through /keytypes", keyType)
	}

	enableRecorder := &ipcJSONRecorderConn{}
	enableSession := newBoundTestSession(ipcServer, enableRecorder, ir)
	dispatchIPCMessage(t, enableSession, protocol.ActivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeActivateKeyType,
			ID:   "enable-template",
		},
		KeyType: keyType,
	})
	if !reflectJSONSubset(enableRecorder.messages(t)[0], map[string]any{
		"type":     protocol.MsgTypeActivateKeyTypeResult,
		"success":  true,
		"key_type": keyType,
	}) {
		t.Fatalf("enable response mismatch: %#v", enableRecorder.messages(t)[0])
	}
	if keyTypeStateDisabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("disabled state still present after enable")
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); !ok {
		t.Fatalf("enabled template key type %q not visible through /keytypes", keyType)
	}
}

func TestShowLibraryTemplateReturnsPlaintextYAML(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-show-library-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	yamlData := renderGenericTemplateYAML(family, 1, "Show Library", "viewed via IPC")
	writeLibraryTemplateForTest(t, server, "show.yaml", yamlData)

	result := server.adminServices().templateApp().ShowLibraryTemplate(adminproto.ShowLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if !result.Success {
		t.Fatalf("ShowLibraryTemplate() = %+v, want success", result)
	}
	if string(result.TemplateYAML) != string(yamlData) {
		t.Fatalf("ShowLibraryTemplate() YAML mismatch:\ngot  %q\nwant %q", string(result.TemplateYAML), string(yamlData))
	}
	if result.SourcePath == "" {
		t.Fatalf("ShowLibraryTemplate() SourcePath empty")
	}
	sum := sha256.Sum256(yamlData)
	if result.SourceSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ShowLibraryTemplate() SourceSHA256 = %q, want %q", result.SourceSHA256, hex.EncodeToString(sum[:]))
	}
	if result.SourceModTime == 0 {
		t.Fatalf("ShowLibraryTemplate() SourceModTime empty")
	}
}

func TestShowLibraryTemplateMissingEntryReturnsNotFound(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	result := server.adminServices().templateApp().ShowLibraryTemplate(adminproto.ShowLibraryTemplateRequest{
		KeyType:      "no-such-key-type-v1",
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if result.Success {
		t.Fatalf("ShowLibraryTemplate() unexpectedly succeeded: %+v", result)
	}
	if result.Code != protocol.ResultCodeLibraryEntryNotFound {
		t.Fatalf("ShowLibraryTemplate() Code = %q, want %s", result.Code, protocol.ResultCodeLibraryEntryNotFound)
	}
}

func TestShowLibraryTemplateRejectsCompiledProvider(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	result := server.adminServices().templateApp().ShowLibraryTemplate(adminproto.ShowLibraryTemplateRequest{
		KeyType:      "aplane.ed25519.v1",
		TemplateType: "compiled_provider",
	})
	if result.Success {
		t.Fatalf("ShowLibraryTemplate() unexpectedly succeeded: %+v", result)
	}
	if result.Code != protocol.ResultCodeInvalidTemplateType {
		t.Fatalf("ShowLibraryTemplate() Code = %q, want %s", result.Code, protocol.ResultCodeInvalidTemplateType)
	}
}

func TestImportInstalledTemplateRejectsMalformedYAML(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	result := server.adminServices().templateApp().ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: []byte("schema_version: 1\ntemplate_type: generic\nfamily:"),
	})
	if result.Success || result.Code != protocol.ResultCodeInvalidTemplate {
		t.Fatalf("ImportInstalledTemplate() = %+v, want %s failure", result, protocol.ResultCodeInvalidTemplate)
	}
	if result.Error == "" {
		t.Fatalf("ImportInstalledTemplate() error is empty, want parse context")
	}
}

func TestImportInstalledTemplateRejectsMissingTemplateMode(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	result := server.adminServices().templateApp().ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: []byte(`schema_version: 1
template_type: generic
publisher: test
family: legacy-template
version: 1
display_name: Legacy
valid_rekey_target: false
teal: |
  int 1
`),
	})
	if result.Success || result.Code != protocol.ResultCodeInvalidTemplate {
		t.Fatalf("ImportInstalledTemplate() = %+v, want %s failure", result, protocol.ResultCodeInvalidTemplate)
	}
	if !strings.Contains(result.Error, "template_mode is required") {
		t.Fatalf("ImportInstalledTemplate() error = %q, want missing template_mode rejection", result.Error)
	}
}

func TestImportInstalledTemplateIdempotentAndRejectsConflictingDefinition(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-template-import-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	templateYAML := renderGenericTemplateYAML(family, 1, "IPC Import", "imported over IPC")

	initial := server.adminServices().templateApp().ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: templateYAML,
	})
	if !initial.Success || initial.AlreadyExists || initial.KeyType != keyType {
		t.Fatalf("initial ImportInstalledTemplate() = %+v, want fresh success for %s", initial, keyType)
	}
	again := server.adminServices().templateApp().ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: templateYAML,
	})
	if !again.Success || !again.AlreadyExists || again.KeyType != keyType {
		t.Fatalf("second ImportInstalledTemplate() = %+v, want idempotent already_exists", again)
	}

	conflicting := renderGenericTemplateYAMLWithTEAL(family, 1, "IPC Import Changed", "int 0")
	conflict := server.adminServices().templateApp().ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: conflicting,
	})
	if conflict.Success || conflict.Code != "import_failed" || conflict.KeyType != keyType {
		t.Fatalf("conflicting ImportInstalledTemplate() = %+v, want import_failed for %s", conflict, keyType)
	}
	if !strings.Contains(conflict.Error, "installed template does not match incoming definition") {
		t.Fatalf("conflicting ImportInstalledTemplate() error = %q, want mismatch context", conflict.Error)
	}
}

func TestRemoveInstalledTemplateHandlesDisabledTemplate(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-template-remove-disabled-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	writeLibraryTemplateForTest(t, server, "remove-disabled.yaml", renderGenericTemplateYAML(family, 1, "IPC Remove Disabled", "removed while disabled"))

	install := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if !install.Success {
		t.Fatalf("InstallLibraryTemplate() = %+v, want success", install)
	}

	disabled := server.adminServices().templateApp().DeactivateKeyType(adminproto.DeactivateKeyTypeRequest{KeyType: keyType})
	if !disabled.Success || !disabled.Removed {
		t.Fatalf("DeactivateKeyType() = %+v, want disabled template", disabled)
	}
	if !keyTypeStateDisabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("disabled state not written for %s", keyType)
	}

	removed := server.adminServices().templateApp().RemoveInstalledTemplate(adminproto.RemoveInstalledTemplateRequest{KeyType: keyType})
	if !removed.Success || !removed.Removed {
		t.Fatalf("RemoveInstalledTemplate() = %+v, want disabled template removal", removed)
	}
	if templatestore.TemplateExistsForPaths(mustActiveKeyPaths(t, server), keyType, templatespec.TemplateTypeGeneric) {
		t.Fatalf("template %s still exists after removal", keyType)
	}
	if keyTypeStateDisabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("disabled state still exists after template removal for %s", keyType)
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); ok {
		t.Fatalf("removed template key type %q still visible through /keytypes", keyType)
	}
}

func TestIPCActivateKeyTypeEnablesCompiledProvider(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	keyType := "aplane.ed25519.v1"
	recorder := &ipcJSONRecorderConn{}
	ir := server.productRuntime()
	ipcServer := &IPCServer{signer: server}
	session := newBoundTestSession(ipcServer, recorder, ir)
	dispatchIPCMessage(t, session, protocol.ActivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeActivateKeyType,
			ID:   "activate-keytype",
		},
		KeyType: keyType,
	})

	msgs := recorder.messages(t)
	if len(msgs) != 1 {
		t.Fatalf("message count = %d, want 1", len(msgs))
	}
	if !reflectJSONSubset(msgs[0], map[string]any{
		"kind":     string(protocol.MessageKindResponse),
		"type":     protocol.MsgTypeActivateKeyTypeResult,
		"id":       "activate-keytype",
		"success":  true,
		"key_type": keyType,
	}) {
		t.Fatalf("activation response mismatch: %#v", msgs[0])
	}
	if !keyTypeStateEnabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("enabled state not written for %s", keyType)
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); !ok {
		t.Fatalf("key type %q not visible through /keytypes after activation", keyType)
	}
}

func TestIPCDeactivateKeyTypeDisablesUnusedCompiledProvider(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	keyType := "aplane.ed25519.v1"
	ir := server.productRuntime()
	if _, err := templatelibrary.ActivateCompiledProvider(mustActiveKeyPaths(t, server), keyType); err != nil {
		t.Fatalf("ActivateCompiledProvider() error = %v", err)
	}

	recorder := &ipcJSONRecorderConn{}
	ipcServer := &IPCServer{signer: server}
	session := newBoundTestSession(ipcServer, recorder, ir)
	dispatchIPCMessage(t, session, protocol.DeactivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeDeactivateKeyType,
			ID:   "deactivate-keytype",
		},
		KeyType: keyType,
	})

	msgs := recorder.messages(t)
	if len(msgs) != 1 {
		t.Fatalf("message count = %d, want 1", len(msgs))
	}
	if !reflectJSONSubset(msgs[0], map[string]any{
		"kind":     string(protocol.MessageKindResponse),
		"type":     protocol.MsgTypeDeactivateKeyTypeResult,
		"id":       "deactivate-keytype",
		"success":  true,
		"key_type": keyType,
		"removed":  true,
	}) {
		t.Fatalf("deactivation response mismatch: %#v", msgs[0])
	}
	if keyTypeStateEnabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("enabled state still exists for %s", keyType)
	}
	if _, ok := findKeyTypeInfo(fetchKeyTypesForTest(t, server), keyType); ok {
		t.Fatalf("key type %q still visible through /keytypes after deactivation", keyType)
	}
}

func TestIPCDeactivateKeyTypeRejectsProviderInUse(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	keyType := "aplane.ed25519.v1"
	ir := server.productRuntime()
	if _, err := templatelibrary.ActivateCompiledProvider(mustActiveKeyPaths(t, server), keyType); err != nil {
		t.Fatalf("ActivateCompiledProvider() error = %v", err)
	}
	if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
		bytecode := []byte{0x26, 0x01, 0x01, 0x05, 0x81, 0x01}
		payload := apkeys.NewDSALSigPayload(keyType, keyType, []byte{0x01}, []byte{0x02}, nil, bytecode, "", nil, "")
		defer payload.ZeroSecrets()
		if profileErr := payload.SetLogicSigOpcodeProfile(lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), false); profileErr != nil {
			return profileErr
		}
		_, saveErr := apkeys.SaveNewPayload(mustActiveKeyPaths(t, server), payload, false, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, masterKey)
		return saveErr
	}); err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}

	recorder := &ipcJSONRecorderConn{}
	ipcServer := &IPCServer{signer: server}
	session := newBoundTestSession(ipcServer, recorder, ir)
	dispatchIPCMessage(t, session, protocol.DeactivateKeyTypeMessage{
		BaseMessage: protocol.BaseMessage{
			Kind: protocol.MessageKindRequest,
			Type: protocol.MsgTypeDeactivateKeyType,
			ID:   "deactivate-keytype-in-use",
		},
		KeyType: keyType,
	})

	msgs := recorder.messages(t)
	if len(msgs) != 1 {
		t.Fatalf("message count = %d, want 1", len(msgs))
	}
	if !reflectJSONSubset(msgs[0], map[string]any{
		"kind":    string(protocol.MessageKindResponse),
		"type":    protocol.MsgTypeDeactivateKeyTypeResult,
		"id":      "deactivate-keytype-in-use",
		"success": false,
		"code":    protocol.ResultCodeKeyTypeInUse,
	}) {
		t.Fatalf("deactivation rejection response mismatch: %#v", msgs[0])
	}
	if errText, _ := msgs[0]["error"].(string); !strings.Contains(errText, "key(s) still use it") {
		t.Fatalf("deactivation error = %q, want in-use context", errText)
	}
	if !keyTypeStateEnabled(server, productmode.IdentityID, keyType) {
		t.Fatalf("enabled state was removed despite in-use rejection for %s", keyType)
	}
}

func TestInstallLibraryTemplateReloadFailureRollsBackEncryptedFile(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-library-reload-fail-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	writeLibraryTemplateForTest(t, server, "reload-fail.yaml", renderGenericTemplateYAML(family, 1, "Reload Failure", "forces reload failure"))

	failBuildKeepingTheView(server, errors.New("forced reload failure"))

	result := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if result.Success || result.Code != protocol.ResultCodeReloadFailed {
		t.Fatalf("InstallLibraryTemplate result = %+v, want %s", result, protocol.ResultCodeReloadFailed)
	}
	assertInstalledTemplateRemoved(t, server, keyType, templatespec.TemplateTypeGeneric)
}

func TestInstallLibraryTemplateReloadFailureDoesNotRemoveExistingInstall(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-library-reinstall-fail-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	writeLibraryTemplateForTest(t, server, "reinstall-fail.yaml", renderGenericTemplateYAML(family, 1, "Reinstall Failure", "existing install survives reload failure"))

	initial := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if !initial.Success || initial.AlreadyExists {
		t.Fatalf("initial InstallLibraryTemplate result = %+v, want fresh success", initial)
	}
	installedPath, pathErr := templatestore.GetTemplateFilePathForPaths(mustActiveKeyPaths(t, server), keyType)
	if pathErr != nil {
		t.Fatalf("GetTemplateFilePathForPaths() error = %v", pathErr)
	}
	if _, err := os.Stat(installedPath); err != nil {
		t.Fatalf("initial installed template stat: %v", err)
	}

	failBuildKeepingTheView(server, errors.New("forced reload failure"))
	again := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if again.Success || again.Code != protocol.ResultCodeReloadFailed || !again.AlreadyExists {
		t.Fatalf("second InstallLibraryTemplate result = %+v, want %s already_exists", again, protocol.ResultCodeReloadFailed)
	}
	if _, err := os.Stat(installedPath); err != nil {
		t.Fatalf("existing installed template was removed: %v", err)
	}
}

func TestInstallLibraryTemplateActivationFailureRollsBackEncryptedFile(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-library-activation-fail-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	writeLibraryTemplateForTest(t, server, "activation-fail.yaml", renderGenericTemplateYAML(family, 1, "Activation Failure", "reload does not activate provider"))

	buildWithoutTemplates(server)

	result := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if result.Success || result.Code != protocol.ResultCodeActivationFailed {
		t.Fatalf("InstallLibraryTemplate result = %+v, want %s", result, protocol.ResultCodeActivationFailed)
	}
	assertInstalledTemplateRemoved(t, server, keyType, templatespec.TemplateTypeGeneric)
}

func TestInstallLibraryTemplateActivationVerificationUsesReloadReport(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	family := fmt.Sprintf("ipc-library-global-provider-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	yamlData := renderGenericTemplateYAML(family, 1, "Global Provider", "global provider alone must not prove identity activation")
	writeLibraryTemplateForTest(t, server, "global-provider.yaml", yamlData)

	parsed, err := templatelibrary.ParseYAML("global-provider.yaml", yamlData)
	if err != nil {
		t.Fatalf("ParseYAML() error = %v", err)
	}
	ir := server.productRuntime()
	if err := ir.WithKeyring(func(masterKey *crypto.Keyring) error {
		_, installErr := templatelibrary.InstallParsed(mustActiveKeyPaths(t, server), parsed, masterKey)
		return installErr
	}); err != nil {
		t.Fatalf("preinstall template: %v", err)
	}
	installedPath, pathErr := templatestore.GetTemplateFilePathForPaths(mustActiveKeyPaths(t, server), keyType)
	if pathErr != nil {
		t.Fatalf("GetTemplateFilePathForPaths() error = %v", pathErr)
	}

	spec, err := generictemplate.ParseTemplateSpec(yamlData)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if !lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec)) {
		t.Fatalf("template %q already registered", keyType)
	}

	buildWithoutTemplates(server)
	result := server.adminServices().templateApp().InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      keyType,
		TemplateType: string(templatespec.TemplateTypeGeneric),
	})
	if result.Success || result.Code != protocol.ResultCodeActivationFailed || !result.AlreadyExists {
		t.Fatalf("InstallLibraryTemplate result = %+v, want %s already_exists", result, protocol.ResultCodeActivationFailed)
	}
	if _, err := os.Stat(installedPath); err != nil {
		t.Fatalf("existing installed template was removed: %v", err)
	}
}

func writeLibraryTemplateForTest(t *testing.T, server *Signer, filename string, yamlData []byte) {
	t.Helper()
	dir := mustActiveKeyPaths(t, server).TemplateLibraryDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir template library: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), yamlData, 0o640); err != nil {
		t.Fatalf("write template library file: %v", err)
	}
}

func assertInstalledTemplateRemoved(t *testing.T, server *Signer, keyType string, templateType templatespec.TemplateType) {
	t.Helper()
	path, pathErr := templatestore.GetTemplateFilePathForPaths(mustActiveKeyPaths(t, server), keyType)
	if pathErr != nil {
		t.Fatalf("GetTemplateFilePathForPaths() error = %v", pathErr)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("installed template path stat err = %v, want not exist for %s", err, path)
	}
}

func testTemplateKeyType(family string) string {
	return "test." + family + ".v1"
}

func keyTypeStateEnabled(server *Signer, identityID, keyType string) bool {
	paths, err := server.productRuntime().ActiveKeyPaths()
	if err != nil {
		return false
	}
	rec, ok, err := keytypestate.Get(paths, keyType)
	return err == nil && ok && rec.State == keytypestate.StateEnabled
}

func keyTypeStateDisabled(server *Signer, identityID, keyType string) bool {
	paths, err := server.productRuntime().ActiveKeyPaths()
	if err != nil {
		return false
	}
	rec, ok, err := keytypestate.Get(paths, keyType)
	return err == nil && ok && rec.State == keytypestate.StateDisabled
}

func mustActiveKeyPaths(t *testing.T, server *Signer) storepaths.Paths {
	t.Helper()
	paths, err := server.productRuntime().ActiveKeyPaths()
	if err != nil {
		t.Fatalf("ActiveKeyPaths() error = %v", err)
	}
	return paths
}

func renderGenericTemplateYAMLWithTEAL(family string, version int, displayName, teal string) []byte {
	return []byte(fmt.Sprintf(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: %s
version: %d
display_name: %q
description: "test template"
max_opcode_cost: 20000
valid_rekey_target: false
teal: |
  #pragma version 8
  %s
`, family, version, displayName, teal))
}

func dispatchIPCMessage(t *testing.T, session *adminserver.Session, msg any) {
	t.Helper()
	data, err := protocol.MarshalAdminMessage(msg)
	if err != nil {
		t.Fatalf("MarshalAdminMessage() error = %v", err)
	}
	session.Dispatch(data)
}

// A template the reload would not load is refused at install, before it
// writes anything, and the signer keeps its state: the reload an install runs
// next finds a clean store. Installed, the template was the content defect
// that reload found, the signer entered recovery, and the install's rollback
// then removed the files that caused it, leaving a clean store in recovery.
// The install here runs as an admin install does, with the one such template
// admission cannot produce: one stored under a key type not its own.
func TestATemplateTheReloadWouldNotLoadLeavesTheSignerAsItWas(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	generateTestKey(t, server, "native.ed25519")
	parsed, err := templatelibrary.ParseYAML("prepare.yaml", renderGenericTemplateYAML("ipc-prepare-refusal", 1, "Prepare Refusal", "stored under another key type"))
	if err != nil {
		t.Fatal(err)
	}
	parsed.KeyType = testTemplateKeyType("ipc-stored-elsewhere")
	paths := mustActiveKeyPaths(t, server)

	err = server.adminServices().withStoreMutation(func() error {
		var installErr error
		if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
			_, installErr = templatelibrary.InstallParsed(paths, parsed, kr)
			return nil
		}); err != nil {
			return err
		}
		if installErr != nil {
			return installErr
		}
		_, reloadErr := ir.Reload()
		return reloadErr
	})
	if err == nil || !strings.Contains(err.Error(), "would not load") {
		t.Fatalf("install = %v, want the refusal before anything is written", err)
	}
	if !ir.IsUnlocked() || ir.KeyCount() != 1 {
		t.Fatalf("after the refused install: state %v, %d key(s); want unlocked with 1", ir.GetState(), ir.KeyCount())
	}
	assertInstalledTemplateRemoved(t, server, parsed.KeyType, templatespec.TemplateTypeGeneric)
	if _, ok, err := keytypestate.Get(paths, parsed.KeyType); err != nil || ok {
		t.Fatalf("key type state exists=%v err=%v after the refused install, want none", ok, err)
	}
	if _, err := ir.Reload(); err != nil || !ir.IsUnlocked() {
		t.Fatalf("Reload() after the refused install = %v, state %v; want a clean reload", err, ir.GetState())
	}
}

// The review's probe made real. A disabled template whose record fingerprint
// drifted passes every reload, until it is enabled. The enable once wrote the
// record, the reload after it found the external edit and entered recovery,
// and the enable's rollback then removed the cause, leaving a clean store in
// recovery. The enable now runs the reload's checks first and is refused
// with the defect, changing nothing; importing the template again, the
// remedy the refusal names, pins the record and enables it.
func TestEnablingATemplateWhoseRecordDriftedIsRefusedAndChangesNothing(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	defer ir.StopKeyWatcher()
	generateTestKey(t, server, "native.ed25519")
	svc := server.adminServices().templateServices()
	family := fmt.Sprintf("ipc-enable-drift-%d", time.Now().UnixNano())
	keyType := testTemplateKeyType(family)
	yaml := renderGenericTemplateYAML(family, 1, "Enable Drift", "record drifted while disabled")
	if res := svc.ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{TemplateYAML: yaml}); !res.Success {
		t.Fatalf("import = %+v", res)
	}
	if res := svc.DeactivateKeyType(adminproto.DeactivateKeyTypeRequest{KeyType: keyType}); !res.Success {
		t.Fatalf("deactivate = %+v", res)
	}
	paths := mustActiveKeyPaths(t, server)
	rec, ok, err := keytypestate.Get(paths, keyType)
	if err != nil || !ok {
		t.Fatalf("record: %v %v", ok, err)
	}
	stored := rec.Fingerprint
	rec.Fingerprint += "00"
	if err := keytypestate.Put(paths, rec); err != nil {
		t.Fatal(err)
	}
	drifted, _, _ := keytypestate.Get(paths, keyType)
	if err := server.adminServices().withStoreMutation(func() error { _, err := ir.Reload(); return err }); err != nil || !ir.IsUnlocked() {
		t.Fatalf("reload with the drifted record disabled = %v, state %v; want clean", err, ir.GetState())
	}

	res := svc.ActivateKeyType(adminproto.ActivateKeyTypeRequest{KeyType: keyType})
	if res.Success || res.Code != protocol.ResultCodeActivationFailed || !strings.Contains(res.Error, "an external edit") || !strings.Contains(res.Error, stored) {
		t.Fatalf("ActivateKeyType() = %+v, want the external edit refused", res)
	}
	if !ir.IsUnlocked() || ir.KeyCount() != 1 {
		t.Fatalf("after the refused enable: state %v, %d key(s); want unlocked with 1", ir.GetState(), ir.KeyCount())
	}
	if after, _, _ := keytypestate.Get(paths, keyType); after != drifted {
		t.Fatalf("record after the refused enable = %+v, want it unchanged: %+v", after, drifted)
	}

	if res := svc.ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{TemplateYAML: yaml}); !res.Success {
		t.Fatalf("import again = %+v, want it to pin the record", res)
	}
	if after, _, _ := keytypestate.Get(paths, keyType); after.Fingerprint != stored || after.State != keytypestate.StateEnabled || !ir.IsUnlocked() {
		t.Fatalf("after importing again: record %+v, state %v; want it pinned to %s, enabled, and the signer unlocked", after, ir.GetState(), stored)
	}
}

// failBuildKeepingTheView makes the reload's build fail as a transient
// failure would: the store root still selects the bound generation, so the
// reload keeps the view in service and answers reload_failed.
func failBuildKeepingTheView(server *Signer, cause error) {
	ir := server.productRuntime()
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		selection, err := genstore.AuthenticateStoreRootSelection(ir.KeyPaths(), kr)
		if err != nil {
			return nil, err
		}
		return &productruntime.Loaded{Selection: &selection}, cause
	}, productruntime.ReloadEffects{})
}

// buildWithoutTemplates is the reload's build with no template prepared: the
// reload publishes and activates none.
func buildWithoutTemplates(server *Signer) {
	ir := server.productRuntime()
	opts := testProductBuildOptions(server)
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		loaded, err := signerstartup.Build(ir, opts, kr)
		if loaded != nil {
			loaded.Templates = signertemplates.PreparedTemplates{}
		}
		return loaded, err
	}, productruntime.ReloadEffects{})
}
