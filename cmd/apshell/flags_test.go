// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// -trust-host-key reaches only a script, so it is a usage error wherever the
// mode that runs is not -script, including where -mcp, -e or -js wins over it.
func TestTrustHostKeyIsOnlyForTheScriptThatRuns(t *testing.T) {
	binary := buildApshell(t)
	dataDir := outputDataDir(t)
	key := "SHA256:" + strings.Repeat("A", 43)
	for _, args := range [][]string{
		{},
		{"-mcp"},
		{"-script", "x.ap", "-mcp"},
		{"-script", "x.ap", "-e", "1"},
		{"-script", "x.ap", "-js", "x.js"},
	} {
		cmd := exec.Command(binary, append([]string{"-d", dataDir, "-trust-host-key", key}, args...)...)
		output, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(output), "-trust-host-key is only for -script") {
			t.Errorf("%v: %v %s", args, err, output)
		}
	}
}

// A script that meets a host key it was not given is refused, and is told to
// get the fingerprint from the node's operator: it is shown the one the host
// presented, to compare, never as a flag to paste.
func TestAScriptIsToldWhereAHostKeyComesFrom(t *testing.T) {
	binary := buildApshell(t)
	dataDir := outputDataDir(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	presented := ssh.FingerprintSHA256(signer.PublicKey())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		server := &ssh.ServerConfig{NoClientAuth: true}
		server.AddHostKey(signer)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(conn, server); _ = conn.Close() }()
		}
	}()
	url := fmt.Sprintf("ssh://127.0.0.1:%d", listener.Addr().(*net.TCPAddr).Port)

	stdout, _ := runScript(t, binary, dataDir, "endpoints create --alias v --role signer --endpoint "+url, "enroll --endpoint v")
	assertContains(t, "stdout", stdout, "presents "+presented, `"SSH fingerprint"`, "pass the operator's with -trust-host-key")
	assertOmits(t, "stdout", stdout, "-trust-host-key "+presented)
}
