// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package main

import (
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// An interrupt ends a plan a node holds up, with an error and no plan.
func TestDeploymentPlanEndsOnAnInterrupt(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	release := make(chan struct{})
	defer close(release)
	var once sync.Once
	vault.OnRead(func(path string) {
		if path == "/keys" {
			once.Do(func() { _ = syscall.Kill(os.Getpid(), syscall.SIGINT) })
			<-release
		}
	})
	got := runApagent(t, "", "-d", dir, "deployment", "plan", planWorkspace(t, planDeployment))
	if got.code != exitFailed || got.stdout != "" || !strings.Contains(got.stderr, "context canceled") {
		t.Fatalf("deployment plan = %+v", got)
	}
}
