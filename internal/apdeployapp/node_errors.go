// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// nodeError is a connection or a request to a node that failed. write reports
// that the request asked the node to write something.
type nodeError struct {
	write bool
	text  string
	err   error
}

func (e *nodeError) Error() string { return e.text }

func (e *nodeError) Unwrap() error { return e.err }

// readError is err, which ended a request that writes nothing.
func readError(err error) error { return &nodeError{text: err.Error(), err: err} }

// writeError is err, which ended a request to write something: the node may
// have carried it out (refusalOf).
func writeError(err error) error { return &nodeError{write: true, text: err.Error(), err: err} }

// connectError is err, which ended connecting to node. Its text, which a plan
// and a node's status show, names no directory, and for a host key that is not
// pinned, or is not the one pinned, gives apdeploy's advice.
func (a *Agent) connectError(node Node, err error) error {
	text := err.Error()
	for _, dir := range []string{a.dir, filepath.Dir(node.ssh.KnownHostsPath)} {
		text = strings.ReplaceAll(text, dir+string(filepath.Separator), "")
	}
	switch {
	case errors.Is(err, sshtunnel.ErrUnknownHostKey):
		text = fmt.Sprintf("%v: none is pinned for %s: a person runs apdeploy enroll %s, which shows it to compare with the node's operator",
			sshtunnel.ErrUnknownHostKey, node.URL, node.Name)
	case errors.Is(err, sshtunnel.ErrHostKeyMismatch):
		text += fmt.Sprintf(": a person checks the new key with the node's operator, removes the old one from the known_hosts file apshell and apdeploy share, and runs apdeploy enroll %s", node.Name)
	}
	return &nodeError{text: text, err: err}
}

// The most of one answer that is read from a node. A refusal's text is shown
// to people and to assistants, so it is cut much shorter.
const (
	maxNodeAnswer  = 8 << 20
	maxNodeRefusal = 32 << 10
)

// boundedAnswers reads no more of a node's answer than the bounds: what is
// over them is not read, so a longer answer does not decode.
type boundedAnswers struct {
	next http.RoundTripper
}

func (b boundedAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := b.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	limit := int64(maxNodeAnswer)
	if resp.StatusCode >= http.StatusBadRequest {
		limit = maxNodeRefusal
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}
	return resp, nil
}
