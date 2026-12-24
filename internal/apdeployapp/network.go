// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/policy"
)

// IsNetworkFile reports that name is a file of the network language, by its
// extension: any other is a deployment file.
func IsNetworkFile(name string) bool {
	return strings.EqualFold(filepath.Ext(name), netlang.Extension)
}

// Show says what the network file at path means. It reads no node.
func (a *Agent) Show(path string) (netlang.Description, error) {
	network, err := a.openNetwork(path)
	if err != nil {
		return netlang.Description{}, err
	}
	return network.Describe(), nil
}

// Export writes the deployment and policy files the network file at path
// compiles to in dir, which it makes if there is none, and returns their paths
// in dir. It replaces no file.
func (a *Agent) Export(path, dir string) ([]string, error) {
	network, err := a.openNetwork(path)
	if err != nil {
		return nil, err
	}
	files := network.Files()
	names := slices.Sorted(maps.Keys(files))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	ws, err := openWorkspace(dir, a.dir)
	if err != nil {
		return nil, err
	}
	defer ws.close()
	for _, name := range names {
		if _, err := ws.root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			if err == nil {
				err = fmt.Errorf("%w, and apdeploy replaces no file", fs.ErrExist)
			}
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, name), err)
		}
	}
	for _, name := range names {
		if err := ws.root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return nil, err
		}
		if err := ws.createFile(name, files[name]); err != nil {
			return nil, err
		}
	}
	return names, nil
}

// openNetwork reads and compiles the network file at path.
func (a *Agent) openNetwork(path string) (*netlang.Network, error) {
	if !IsNetworkFile(path) {
		return nil, notNetworkFile(path)
	}
	ws, err := openWorkspace(filepath.Dir(path), a.dir)
	if err != nil {
		return nil, err
	}
	defer ws.close()
	return a.compileNetwork(ws, filepath.Base(path))
}

func (a *Agent) compileNetwork(ws *workspace, name string) (*netlang.Network, error) {
	if strings.Contains(name, "/") {
		return nil, fmt.Errorf("%w: %s: a network file is in the workspace itself, not in a subdirectory", ErrWorkspace, name)
	}
	data, err := ws.readFile(name, netlang.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	names, err := a.clientNames()
	if err != nil {
		return nil, err
	}
	return netlang.Compile(data, names)
}

// bindNetwork is the deployment a network compiles to, checked as one read
// from files is.
func bindNetwork(network *netlang.Network) (*deployment.Bundle, error) {
	files := network.Files()
	for name, data := range files {
		if len(data) > policy.MaxDocumentBytes {
			return nil, invalidArgument("%s, made from the network file, is %d bytes, more than the %d a node takes: use shorter lists or fewer statements", name, len(data), policy.MaxDocumentBytes)
		}
	}
	d, err := deployment.Parse(files[netlang.DeploymentFile])
	if err != nil {
		return nil, err
	}
	return deployment.Bind(d, files)
}

// onlyDeployment names the workspace's one network file, or deployment.yaml if
// it has none.
func (w *workspace) onlyDeployment() (string, error) {
	files, err := w.list()
	if err != nil {
		return "", err
	}
	var networks []string
	for _, file := range files.Files {
		if IsNetworkFile(file.Path) && !strings.Contains(file.Path, "/") {
			networks = append(networks, file.Path)
		}
	}
	switch len(networks) {
	case 0:
		return "deployment.yaml", nil
	case 1:
		return networks[0], nil
	}
	return "", invalidArgument("name the network file: %s", strings.Join(networks, ", "))
}
