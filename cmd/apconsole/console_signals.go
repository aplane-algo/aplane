// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"
)

// The console's phases, as its signal watcher sees them.
const (
	// consoleStarting: before the TUI runs. An interrupt, termination or
	// hangup stops the apsigner this console started and exits, rather than
	// killing the console and leaving the child running.
	consoleStarting int32 = iota
	// consoleRunning: Bubble Tea turns an interrupt or termination into a
	// quit itself, and the watcher quits the TUI on a hangup, which Bubble
	// Tea does not handle. The console's cleanup then stops the child.
	consoleRunning
	// consoleShuttingDown: the TUI has returned and the deferred cleanup is
	// stopping the child. Another signal must not cut that short, so the
	// watcher absorbs it.
	consoleShuttingDown
)

// consolePhase is read by the signal watcher; startConsole moves it on.
var consolePhase atomic.Int32

// consoleProgram is the TUI a hangup quits. startConsole sets it before it
// moves to consoleRunning, so the watcher finds it in that phase.
var consoleProgram atomic.Pointer[tea.Program]

// consoleSignalExitCode is the conventional exit status for a signal.
func consoleSignalExitCode(sig os.Signal) int {
	switch sig {
	case syscall.SIGTERM:
		return 128 + int(syscall.SIGTERM)
	case syscall.SIGHUP:
		return 128 + int(syscall.SIGHUP)
	}
	return 128 + int(syscall.SIGINT)
}

// handleConsoleSignal decides what a signal does in phase: during startup it
// stops the owned daemon (if any) and exits with the signal's status; while
// the TUI runs, a hangup quits it and anything else is left to it; during
// shutdown it is absorbed.
func handleConsoleSignal(phase int32, sig os.Signal, stopDaemon, quitTUI func(), exit func(int)) {
	switch phase {
	case consoleStarting:
		if stopDaemon != nil {
			stopDaemon()
		}
		exit(consoleSignalExitCode(sig))
	case consoleRunning:
		if sig == syscall.SIGHUP {
			quitTUI()
		}
	}
}

// watchConsoleSignals keeps SIGINT, SIGTERM and SIGHUP from killing the
// console outright for its whole life, so an owned apsigner is never left
// behind by one, as when the terminal or SSH session closes;
// handleConsoleSignal decides what each does. A hangup ignored at start
// (nohup) stays ignored: watching it would undo that.
func watchConsoleSignals(daemon *daemonProcess) {
	signals := make(chan os.Signal, 4)
	watched := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		watched = append(watched, syscall.SIGHUP)
	}
	signal.Notify(signals, watched...)
	var stop func()
	if daemon != nil {
		stop = daemon.Stop
	}
	go handleConsoleSignals(signals, stop)
}

// handleConsoleSignals handles each signal by the phase the console is in
// when it arrives.
func handleConsoleSignals(signals <-chan os.Signal, stopDaemon func()) {
	for sig := range signals {
		handleConsoleSignal(consolePhase.Load(), sig, stopDaemon, quitConsoleTUI, exitConsole)
	}
}

func quitConsoleTUI() {
	consoleProgram.Load().Quit()
}
