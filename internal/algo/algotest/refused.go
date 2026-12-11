// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package algotest

import (
	"errors"
	"net/http"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
)

// Refused reports whether err is a node refusing to serve the request: a public
// node answers 403 once its daily quota is spent and 429 while it rate limits.
// Neither says anything about the program or the code that asked.
func Refused(err error) bool {
	var httpErr common.HTTPError
	return errors.As(err, &httpErr) &&
		(httpErr.StatusCode == http.StatusForbidden || httpErr.StatusCode == http.StatusTooManyRequests)
}

// SkipIfRefused skips the test when the node refused the request, as tests
// already skip when it is unreachable; any other error is the caller's to
// report.
func SkipIfRefused(t testing.TB, err error) {
	t.Helper()
	if Refused(err) {
		t.Skipf("algod refused the request: %v", err)
	}
}
