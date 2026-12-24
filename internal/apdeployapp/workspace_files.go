// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/pkg/policyschema"
)

const (
	// maxWorkspacePath bounds a path the file tools take.
	maxWorkspacePath = 255
	// maxDraftBytes bounds a file the file tools take: the most any file of a
	// deployment is read to.
	maxDraftBytes = policy.MaxDocumentBytes
	// maxDraftReason bounds what is said of a draft that is refused.
	maxDraftReason = 400
	// maxListedFiles bounds the files a listing of the workspace names, and
	// maxSearchedDirectories the directories it looks in.
	maxListedFiles = 256
	// staleTempAge is how long ago a temporary file was last written before
	// write_files takes it for one that a killed run left. Not every run holds
	// the lock write_files holds: status writes a resolved manifest without it.
	staleTempAge = time.Hour
)

// The names the file tools take. They are a deployment's files and no others,
// since who writes them may be following somebody else's text: nothing in a
// hidden directory, no script, and no file an assistant takes instructions
// from. ASCII alone, so no file system reads two names as one but for case.
var (
	draftComponent  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	draftExtensions = []string{netlang.Extension, ".yaml", ".yml", ".json"}
)

// draftPath checks a path as the file tools take it and returns it in the
// platform's form.
func draftPath(rel string) (string, error) {
	name, err := workspacePath(rel)
	if err != nil {
		return "", err
	}
	if len(rel) > maxWorkspacePath {
		return "", fmt.Errorf("%w: a path is at most %d characters", ErrWorkspace, maxWorkspacePath)
	}
	for _, component := range strings.Split(rel, "/") {
		if !draftComponent.MatchString(component) {
			return "", fmt.Errorf("%w: %q: a name holds only A-Z a-z 0-9 . _ and -, and starts with a letter, a digit or _", ErrWorkspace, rel)
		}
	}
	if !slices.Contains(draftExtensions, strings.ToLower(filepath.Ext(name))) {
		return "", fmt.Errorf("%w: %q: a file's name ends in %s", ErrWorkspace, rel, strings.Join(draftExtensions, ", "))
	}
	return name, nil
}

// DraftFile is a file to write to the workspace.
type DraftFile struct {
	Path    string  `json:"path" doc:"the file's path in the workspace, such as network.net or policies/treasury.json"`
	Content *string `json:"content" doc:"the file's whole content, exactly as it is to be"`
}

// WrittenFile is a file write_files put in place, and whether another was
// there before.
type WrittenFile struct {
	FileDigest
	Replaced bool `json:"replaced"`
}

// WriteFilesResult lists the files written, in the order they were asked for.
type WriteFilesResult struct {
	Written []WrittenFile `json:"written"`
}

// draft is a DraftFile that was checked: its place, and the temporary file
// that waits to take it.
type draft struct {
	path, name, temp string
	data             []byte
	replaced         bool
}

// writeFiles writes a bundle of files. Each is a network, a deployment, a
// boundary or a policy file, if not a right one (checkDraftKind), and replaces only a file that is
// one too, and never a resolved manifest. The bundle is checked whole before
// anything is written, and each file is then written beside its place and
// renamed to it, so a file is never half one thing: a run that fails before
// the first rename has changed no file, though directories it made stay, and
// one that fails during them has put in place the files the result lists, in
// order, and left the others as they were. It also removes what killed runs
// left where it writes.
func (w *workspace) writeFiles(files []DraftFile) (WriteFilesResult, error) {
	result := WriteFilesResult{Written: []WrittenFile{}}
	drafts, err := w.checkDrafts(files)
	if err != nil {
		return result, err
	}
	defer func() {
		for _, d := range drafts[len(result.Written):] {
			if d.temp != "" {
				_ = w.root.Remove(d.temp)
			}
		}
	}()
	for i := range drafts {
		d := &drafts[i]
		dir := filepath.Dir(d.name)
		if err := w.root.MkdirAll(dir, 0o700); err != nil {
			return result, fmt.Errorf("%w: %s: %v", ErrWorkspace, d.path, err)
		}
		w.removeStaleTemps(dir)
		if d.temp, err = w.writeTemp(dir, d.data); err != nil {
			return result, fmt.Errorf("%w: write %s: %v", ErrWorkspace, d.path, err)
		}
	}
	var unsynced error
	for _, d := range drafts {
		if err := w.root.Rename(d.temp, d.name); err != nil {
			return result, fmt.Errorf("%w: write %s: %v", ErrWorkspace, d.path, err)
		}
		result.Written = append(result.Written, WrittenFile{FileDigest: FileDigest{Path: d.path, SHA256: sha256Hex(d.data)}, Replaced: d.replaced})
		unsynced = errors.Join(unsynced, w.syncDir(filepath.Dir(d.name)))
	}
	if unsynced != nil {
		return result, fmt.Errorf("%w: the files are written, but syncing their directories failed, so a crash could lose them: %v", ErrWorkspace, unsynced)
	}
	return result, nil
}

// checkDrafts checks a bundle against the bounds, the names a file may have
// and what the workspace holds at them.
func (w *workspace) checkDrafts(files []DraftFile) ([]draft, error) {
	if len(files) > maxWorkspaceFiles {
		return nil, fmt.Errorf("%w: a bundle has at most %d files", ErrWorkspace, maxWorkspaceFiles)
	}
	drafts := make([]draft, 0, len(files))
	// Names that differ only in case are one file on some file systems.
	taken := map[string]bool{}
	total := 0
	for _, file := range files {
		name, err := draftPath(file.Path)
		if err != nil {
			return nil, err
		}
		folded := strings.ToLower(file.Path)
		data := []byte(*file.Content)
		total += len(data)
		switch {
		case strings.HasSuffix(folded, resolvedSuffix), strings.Contains(folded, resolvedSuffix+"/"):
			return nil, fmt.Errorf("%w: %s: a name ending in %s is for a resolved manifest, which only deployment_status writes and nothing replaces", ErrWorkspace, file.Path, resolvedSuffix)
		case w.makesStore(file.Path):
			return nil, fmt.Errorf("%w: %s: %s is where a signer keeps its store, and no workspace may hold one: use directories of other names", ErrWorkspace, file.Path, storeDirectory)
		case taken[folded]:
			return nil, fmt.Errorf("%w: %s is in the bundle twice", ErrWorkspace, file.Path)
		case len(data) > maxDraftBytes:
			return nil, fmt.Errorf("%w: %s has %d bytes: a boundary or policy file has at most %d, a deployment file %d, and a network file %d", ErrWorkspace, file.Path, len(data), maxDraftBytes, deployment.MaxFileBytes, netlang.MaxFileBytes)
		case total > maxWorkspaceBytes:
			return nil, fmt.Errorf("%w: a bundle has at most %d bytes", ErrWorkspace, maxWorkspaceBytes)
		}
		taken[folded] = true
		if err := checkDraftKind(file.Path, data); err != nil {
			// What a parser says may quote the file, on lines of its own.
			reason := termsafe.Field("", strings.Join(strings.Fields(err.Error()), " "), maxDraftReason)
			return nil, fmt.Errorf("%w: %s: %s", ErrWorkspace, file.Path, reason)
		}
		replaced, err := w.replaces(file.Path)
		if err != nil {
			return nil, err
		}
		drafts = append(drafts, draft{path: file.Path, name: name, data: data, replaced: replaced})
	}
	for path := range taken {
		for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
			if taken[dir] {
				return nil, fmt.Errorf("%w: %s is in the bundle as a file and as a directory", ErrWorkspace, dir)
			}
		}
	}
	return drafts, nil
}

// replaces reports whether a file is at rel, where another is to be written. It
// refuses a place readFile would, and a file that is none of the kinds
// writeFiles writes: whatever that is, it is no assistant's to replace.
func (w *workspace) replaces(rel string) (bool, error) {
	data, err := w.readAgain().readFile(rel, maxDraftBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case checkDraftKind(rel, data) != nil:
		return false, fmt.Errorf("%w: the file at %s is no network, deployment, boundary or policy file, so it is not replaced", ErrWorkspace, rel)
	}
	return true, nil
}

// checkDraftKind refuses data that is not of a kind its name may have. A network
// file is one by its name and first statement, and a deployment, a boundary or a
// policy file as far as its fields go: each is one its kind has. What they say
// may still be wrong, as in a draft that check_policy or deployment_plan will
// refuse. The reason is that of the kind whose schema or format is in the data.
func checkDraftKind(name string, data []byte) error {
	if IsNetworkFile(name) {
		switch {
		case len(data) > netlang.MaxFileBytes:
			return fmt.Errorf("a network file has at most %d bytes, not %d", netlang.MaxFileBytes, len(data))
		case !netlang.IsNetwork(data):
			return fmt.Errorf("the content is no network file: its first statement is %q", netlang.Header)
		}
		return nil
	}
	notDeployment := checkDeploymentDraft(data)
	_, notBoundary := boundary.DecodeFile(data)
	notPolicy := checkPolicyDraft(data)
	if notDeployment == nil || notBoundary == nil || notPolicy == nil {
		return nil
	}
	names := func(kind string) bool { return bytes.Contains(data, []byte(kind)) }
	switch {
	case names(deployment.Schema):
		return fmt.Errorf("the content is no deployment file: %w", notDeployment)
	case names(boundary.SchemaV1):
		return fmt.Errorf("the content is no boundary file: %w", notBoundary)
	case names(policyschema.FormatV1):
		return fmt.Errorf("the content is no policy file: %w", notPolicy)
	}
	return fmt.Errorf("the content is no deployment, boundary or policy file: it must be YAML with schema %s or %s, or JSON with format %s, with the fields of that kind alone", deployment.Schema, boundary.SchemaV1, policyschema.FormatV1)
}

func checkDeploymentDraft(data []byte) error {
	_, err := deployment.Parse(data)
	var invalid *deployment.Error
	if !errors.As(err, &invalid) {
		return nil
	}
	for _, p := range invalid.Problems {
		if p.Code == deployment.CodeYAML || p.Code == deployment.CodeSchema || p.Code == deployment.CodeTooLarge {
			return errors.New(p.Detail)
		}
	}
	return nil
}

func checkPolicyDraft(data []byte) error {
	file := policyauthor.ParseBytes("", data)
	if file.Draft == nil {
		return fmt.Errorf("%s %s", file.Problems[0].Pointer, file.Problems[0].Message)
	}
	if format, _ := file.Draft.TopLevelString("format"); format != policyschema.FormatV1 {
		return fmt.Errorf("its format is %q, not %q", format, policyschema.FormatV1)
	}
	if pointer := file.Draft.UnknownField(); pointer != "" {
		return fmt.Errorf("%s is no field of a policy", pointer)
	}
	return nil
}

// tempName is what writeTemp names a file.
var tempName = regexp.MustCompile(`^\.apdeploy-[A-Z2-7]{26}$`)

// removeStaleTemps removes the temporary files that runs which were killed
// left in dir. One that cannot be removed stays: it is in nobody's way.
func (w *workspace) removeStaleTemps(dir string) {
	entries, _ := fs.ReadDir(w.root.FS(), filepath.ToSlash(dir))
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !tempName.MatchString(entry.Name()) {
			continue
		}
		if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > staleTempAge {
			_ = w.root.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

// WorkspaceFile is a file of the workspace: its content when it was asked for by
// path, its size in a listing.
type WorkspaceFile struct {
	Path    string  `json:"path"`
	Size    int64   `json:"size"`
	SHA256  string  `json:"sha256,omitempty"`
	Content *string `json:"content,omitempty"`
}

// ReadFilesResult is the files read_files read, or with none named, the files
// it would read. Truncated reports that the workspace holds more than it
// lists.
type ReadFilesResult struct {
	Files     []WorkspaceFile `json:"files"`
	Truncated bool            `json:"truncated,omitempty"`
}

// readFiles reads the files at paths.
func (w *workspace) readFiles(paths []string) (ReadFilesResult, error) {
	result := ReadFilesResult{Files: []WorkspaceFile{}}
	for _, path := range paths {
		data, err := w.readFile(path, maxDraftBytes)
		if errors.Is(err, errReadsTooLarge) {
			return ReadFilesResult{}, &toolFailure{code: ToolAnswerTooLarge, text: fmt.Sprintf("one call reads at most %d files of %d bytes in all: read fewer at once", maxWorkspaceFiles, maxWorkspaceBytes)}
		}
		if err != nil {
			return ReadFilesResult{}, err
		}
		if !utf8.Valid(data) {
			return ReadFilesResult{}, fmt.Errorf("%w: %s is not UTF-8 text", ErrWorkspace, path)
		}
		content := string(data)
		result.Files = append(result.Files, WorkspaceFile{Path: path, Size: int64(len(data)), SHA256: sha256Hex(data), Content: &content})
	}
	return result, nil
}

// list names the files readFiles would read, those nearest the workspace's own
// directory first. It refuses a workspace readFiles would.
func (w *workspace) list() (ReadFilesResult, error) {
	if err := w.refuseDataDirectory("."); err != nil {
		return ReadFilesResult{}, err
	}
	result := ReadFilesResult{Files: []WorkspaceFile{}}
	searched := 0
	enter := func(dir string) bool {
		return (dir == "." || draftComponent.MatchString(path.Base(dir))) && w.refuseDataDirectory(dir) == nil
	}
	for dir, entries := range w.directories(enter) {
		if searched++; searched > maxSearchedDirectories {
			result.Truncated = true
			return result, nil
		}
		for _, entry := range entries {
			name := path.Join(dir, entry.Name())
			info, err := entry.Info()
			if _, refused := draftPath(name); refused != nil || err != nil || !info.Mode().IsRegular() || linked(info) {
				continue
			}
			if len(result.Files) == maxListedFiles {
				result.Truncated = true
				return result, nil
			}
			result.Files = append(result.Files, WorkspaceFile{Path: name, Size: info.Size()})
		}
	}
	return result, nil
}
