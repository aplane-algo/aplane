// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// saveAskScript saves code as the script name in dataDir's scripts folder,
// for an ask's jssave: a model may name a script but not choose where it
// goes. name is one filename; ".js" is appended when missing. The save goes
// through a handle on the folder and never follows or writes through a
// link: a new script is created exclusively, and an existing regular one
// is replaced by an atomic rename, only when overwrite is set. It returns
// the script's path and whether it replaced one.
func saveAskScript(dataDir, name, code string, overwrite bool) (string, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return "", false, fmt.Errorf("path must be a single filename, such as balances.js")
	}
	if !strings.HasSuffix(name, ".js") {
		name += ".js"
	}
	dir, err := jsScriptsDir(dataDir)
	if err != nil {
		return "", false, err
	}
	if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", false, fmt.Errorf("failed to create scripts directory: %w", err)
	}
	if info, err := os.Lstat(dir); err != nil {
		return "", false, err
	} else if !info.IsDir() {
		return "", false, fmt.Errorf("%s is not a directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = root.Close() }()

	replace := false
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return "", false, fmt.Errorf("%s exists and is not a regular file", name)
		}
		if !overwrite {
			return "", false, fmt.Errorf("%s already exists (set overwrite to replace it)", name)
		}
		replace = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}

	data := []byte(code + "\n")
	if !replace {
		if err := writeNewRootFile(root, name, data); err != nil {
			return "", false, err
		}
		return filepath.Join(dir, name), false, nil
	}
	temp := "." + name + "." + rand.Text() + ".tmp"
	if err := writeNewRootFile(root, temp, data); err != nil {
		return "", false, err
	}
	if err := root.Rename(temp, name); err != nil {
		_ = root.Remove(temp)
		return "", false, err
	}
	return filepath.Join(dir, name), true, nil
}

// writeNewRootFile creates name in root, failing if anything is there,
// and writes data to it.
func writeNewRootFile(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = root.Remove(name)
		return err
	}
	return file.Close()
}
