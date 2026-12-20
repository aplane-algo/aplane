// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package harness

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSignerHelperProcess is the apsigner of TestSignerHarnessWaitsOnTheProcess.
func TestSignerHelperProcess(t *testing.T) {
	addr := os.Getenv("APLANE_SIGNER_HELPER")
	if addr == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("APSIGNER_DATA"), "broken")); err == nil {
		for i := range 60 {
			fmt.Fprintf(os.Stderr, "starting %d\n", i)
		}
		fmt.Fprintln(os.Stderr, "the store does not open")
		os.Exit(3)
	}
	fmt.Println("listening")
	_ = http.ListenAndServe(addr, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	os.Exit(1)
}

// A signer that exits at once is reported at once, with how it ended and what
// it said last, and the harness starts one again after that and after a stop.
func TestSignerHarnessWaitsOnTheProcess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	_, port, _ := net.SplitHostPort(addr)
	t.Setenv("APLANE_SIGNER_HELPER", addr)

	s := &SignerHarness{t: t, dataDir: t.TempDir(), buildDir: t.TempDir(), port: port}
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run='^TestSignerHelperProcess$'\n", os.Args[0])
	if err := os.WriteFile(filepath.Join(s.buildDir, "apsigner"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	start := func() {
		t.Helper()
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.WaitForLog("listening"); err != nil {
			t.Fatal(err)
		}
	}
	stop := func() {
		t.Helper()
		if err := s.Stop(); err != nil {
			t.Fatal(err)
		}
	}

	start()
	stop()
	stop()
	broken := filepath.Join(s.dataDir, "broken")
	if err := os.WriteFile(broken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	err = s.Start()
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "the store does not open") || strings.Contains(err.Error(), "starting 0\n") {
		t.Fatalf("a signer that exits at once = %v", err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("it was reported after %v", took)
	}
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	start()
	stop()
}
