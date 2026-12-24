// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/policy"
)

// ErrNotNetworkFile refuses a file by its name.
var ErrNotNetworkFile = errors.New("not a network file")

// Show says what the network file at path means. It reads no node.
func (d *Deployer) Show(path string) (netlang.Description, error) {
	_, network, err := d.compile(path)
	if err != nil {
		return netlang.Description{}, err
	}
	return network.Describe(), nil
}

// compile reads and compiles the network file at path.
func (d *Deployer) compile(path string) ([]byte, *netlang.Network, error) {
	text, _, err := readNetworkFile(path)
	if err != nil {
		return nil, nil, err
	}
	names, err := d.clientNames()
	if err != nil {
		return nil, nil, err
	}
	network, err := netlang.Compile(text, names)
	return text, network, err
}

// readNetworkFile reads the network file at path, and its permissions.
func readNetworkFile(path string) ([]byte, fs.FileMode, error) {
	if !strings.EqualFold(filepath.Ext(path), netlang.Extension) {
		return nil, 0, fmt.Errorf("%w: %s: a network file's name ends in %s", ErrNotNetworkFile, path, netlang.Extension)
	}
	text, mode, err := fsutil.ReadRegularFileLimited(path, netlang.MaxFileBytes)
	var pathErr *fs.PathError
	if err != nil && !errors.As(err, &pathErr) {
		err = &fs.PathError{Op: "read", Path: path, Err: err}
	}
	return text, mode, err
}

// bind is the deployment a network compiles to.
func bind(network *netlang.Network) (*deployment.Bundle, error) {
	files := network.Files()
	for name, data := range files {
		if len(data) > policy.MaxDocumentBytes {
			return nil, fmt.Errorf("%w: %s, made from it, is %d bytes, more than the %d a node takes: use shorter lists or fewer statements",
				deployment.ErrInvalid, name, len(data), policy.MaxDocumentBytes)
		}
	}
	parsed, err := deployment.Parse(files[netlang.DeploymentFile])
	if err != nil {
		return nil, err
	}
	return deployment.Bind(parsed, files)
}
