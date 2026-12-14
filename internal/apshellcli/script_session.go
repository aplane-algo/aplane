// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"time"

	"github.com/aplane-algo/aplane/internal/scripting"
)

// ScriptSession holds mutable state for JavaScript execution.
type ScriptSession struct {
	Runner   *scripting.GojaRunner
	LastCode string // last successfully executed JavaScript code
	// Budget is each run's script time, not counting blocking operations,
	// or zero for no limit.
	Budget time.Duration
}
