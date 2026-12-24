// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/netlang"
)

// NetworkEdit writes a network file a line at a time. The file holds all there
// is of it: each call reads the file, and each change is in it before the call
// returns, so another editor may be at work on it too.
type NetworkEdit struct {
	agent *Agent
	path  string
}

// NetworkChange is what a line added to a network file, or removed from it,
// did.
type NetworkChange struct {
	// New is what the file says now and did not before.
	New netlang.Description
	// Problems are all that is wrong with the file now, and all it lacks.
	Problems netlang.Problems
}

// EditNetwork edits the network file at path, which the first line added makes
// if there is none.
func (a *Agent) EditNetwork(path string) (*NetworkEdit, error) {
	if !isNetworkFile(path) {
		return nil, notNetworkFile(path)
	}
	e := &NetworkEdit{agent: a, path: path}
	_, err := e.Lines()
	return e, err
}

// Lines are the file's lines. A file that is not there or is empty has the
// first statement alone.
func (e *NetworkEdit) Lines() ([]string, error) {
	ws, err := openWorkspace(filepath.Dir(e.path), e.agent.dir)
	if err != nil {
		return nil, err
	}
	defer ws.close()
	data, err := ws.readFile(filepath.Base(e.path), netlang.MaxFileBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	text := strings.TrimRight(string(data), "\r\n")
	if strings.TrimSpace(text) == "" {
		text = netlang.Header
	}
	return strings.Split(text, "\n"), nil
}

// Show says what the file means once it lacks nothing.
func (e *NetworkEdit) Show() (netlang.Description, error) {
	lines, err := e.Lines()
	if err != nil {
		return netlang.Description{}, err
	}
	description, problems, err := e.check(lines)
	if err == nil && len(problems) > 0 {
		err = &netlang.Error{Problems: problems}
	}
	return description, err
}

// Problems are all that is wrong with the file, and all it lacks.
func (e *NetworkEdit) Problems() (netlang.Problems, error) {
	lines, err := e.Lines()
	if err != nil {
		return nil, err
	}
	_, problems, err := e.check(lines)
	return problems, err
}

// Add writes line at the end of the file. One that would make the file wrong,
// and not only leave it unfinished, is refused with a *netlang.Error, in which
// a problem with line itself has no line number.
func (e *NetworkEdit) Add(line string) (NetworkChange, error) {
	lines, err := e.Lines()
	if err != nil {
		return NetworkChange{}, err
	}
	return e.change(lines, append(slices.Clone(lines), line), func(before, after netlang.Problems) error {
		var refused netlang.Problems
		for _, problem := range after {
			if problem.Lacks == "" && !slices.Contains(before, problem) {
				if problem.Line == len(lines)+1 {
					problem.Line = 0
				}
				refused = append(refused, problem)
			}
		}
		if len(refused) > 0 {
			return &netlang.Error{Problems: refused}
		}
		return nil
	})
}

// Remove takes line n, counted from 1, out of the file, whatever that leaves
// wrong with the rest, and returns it.
func (e *NetworkEdit) Remove(n int) (string, NetworkChange, error) {
	lines, err := e.Lines()
	if err != nil {
		return "", NetworkChange{}, err
	}
	if n < 1 || n > len(lines) {
		return "", NetworkChange{}, invalidArgument("the file has no line %d", n)
	}
	removed := lines[n-1]
	change, err := e.change(lines, slices.Delete(slices.Clone(lines), n-1, n), nil)
	return removed, change, err
}

// change writes the file as lines after, if allow, given the problems of both,
// has no objection.
func (e *NetworkEdit) change(before, after []string, allow func(before, after netlang.Problems) error) (NetworkChange, error) {
	was, wasWrong, err := e.check(before)
	if err != nil {
		return NetworkChange{}, err
	}
	is, isWrong, err := e.check(after)
	if err != nil {
		return NetworkChange{}, err
	}
	if allow != nil {
		if err := allow(wasWrong, isWrong); err != nil {
			return NetworkChange{}, err
		}
	}
	ws, err := openWorkspace(filepath.Dir(e.path), e.agent.dir)
	if err != nil {
		return NetworkChange{}, err
	}
	defer ws.close()
	if err := ws.replaceFile(filepath.Base(e.path), []byte(strings.Join(after, "\n")+"\n")); err != nil {
		return NetworkChange{}, err
	}
	return NetworkChange{New: is.Since(was), Problems: isWrong}, nil
}

// check is what lines say so far, and their problems.
func (e *NetworkEdit) check(lines []string) (netlang.Description, netlang.Problems, error) {
	names, err := e.agent.clientNames()
	if err != nil {
		return netlang.Description{}, nil, err
	}
	network, problems := netlang.Check([]byte(strings.Join(lines, "\n")), names)
	if network == nil {
		return netlang.Description{}, problems, nil
	}
	return network.Describe(), problems, nil
}

// Complete returns what may come next on a new line that has typed so far, as
// netlang.Complete does. A file that can't be read has nothing to offer.
func (e *NetworkEdit) Complete(typed string) (options []string, partial string) {
	lines, err := e.Lines()
	if err != nil {
		return nil, ""
	}
	names, err := e.agent.clientNames()
	if err != nil {
		return nil, ""
	}
	nodes, err := e.agent.Nodes()
	if err != nil {
		return nil, ""
	}
	return netlang.Complete([]byte(strings.Join(lines, "\n")), typed, vocabulary{clientNames: names, nodes: nodes})
}

func notNetworkFile(path string) error {
	return invalidArgument("%s: a network file's name ends in %s", filepath.Base(path), netlang.Extension)
}

// replaceFile writes the file name in the workspace's own directory whole, over
// the one there, whose permissions it keeps.
func (w *workspace) replaceFile(name string, data []byte) error {
	mode := fs.FileMode(0o644)
	if info, err := w.root.Lstat(name); err == nil {
		mode = info.Mode().Perm()
	}
	temp, err := w.writeTemp(".", data)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := errors.Join(w.root.Chmod(temp, mode), w.root.Rename(temp, name)); err != nil {
		_ = w.root.Remove(temp)
		return fmt.Errorf("write %s: %w", name, err)
	}
	return w.syncDir(".")
}
