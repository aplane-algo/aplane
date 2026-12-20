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
	"time"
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

// An interrupt ends an apply with an error, and the writes it sent are still
// shown: the one under way as unknown.
func TestDeploymentApplyEndsOnAnInterrupt(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	release := make(chan struct{})
	defer close(release)
	var once sync.Once
	vault.OnWrite(func(string) {
		once.Do(func() { _ = syscall.Kill(os.Getpid(), syscall.SIGINT) })
		<-release
	})
	got := runApagent(t, "", "-d", dir, "deployment", "apply", planWorkspace(t, planDeployment))
	if got.code != exitFailed || !strings.Contains(got.stderr, "context canceled") ||
		!strings.Contains(got.stdout, "gen:control.ops  generate  created") || !strings.Contains(got.stdout, "gen:vault.hot    generate  unknown") ||
		!strings.Contains(got.stdout, "Interrupted. The nodes were not read after these writes") {
		t.Fatalf("deployment apply = %+v", got)
	}
}

// A second apply with the same credentials is refused while one runs, and
// writes nothing.
func TestDeploymentApplyRefusesASecondRun(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	file := planWorkspace(t, planDeployment)
	var once sync.Once
	ended := make(chan outcome, 1)
	vault.OnWrite(func(string) {
		// A second run that is not refused waits here too, for the first's
		// write: it is given no more than a while.
		once.Do(func() {
			go func() { ended <- runApagent(t, "", "-d", dir, "deployment", "apply", file) }()
			select {
			case second := <-ended:
				ended <- second
			case <-time.After(5 * time.Second):
			}
		})
	})
	if first := runApagent(t, "", "-d", dir, "deployment", "apply", file); first.code != exitOK {
		t.Fatalf("the first apply = %+v", first)
	}
	if second := <-ended; second.code != exitFailed || second.stdout != "" || !strings.Contains(second.stderr, "an apply, or a node add or remove, is running") {
		t.Fatalf("the second apply = %+v", second)
	}
}
