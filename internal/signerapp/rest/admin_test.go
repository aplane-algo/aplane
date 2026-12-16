// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// A key change whose reload entered recovery is recovery_blocked on the admin
// protocol, where its answer names the defect. Over HTTP it stays the API's
// cache_refresh, the code for a change written whose key cache did not
// refresh, and carries none of the store detail.
func TestAKeyChangeThatEnteredRecoveryAnswersCacheRefreshOverHTTP(t *testing.T) {
	got := sanitizeKeyAdminError(&svcerr.Error{
		Kind:    svcerr.KindRecoveryBlocked,
		Message: "the change was written, but ... the signer entered recovery: generation validation failed: keys/junk.txt",
	}, "key generation failed")
	if got.Code() != signerapi.ErrCodeCacheRefresh || got.HTTPStatus() != http.StatusInternalServerError {
		t.Fatalf("HTTP answer = %q %d, want cache_refresh 500", got.Code(), got.HTTPStatus())
	}
	if got.Message != "failed to refresh signer key cache: the signer entered recovery" || strings.Contains(got.Message, "junk.txt") {
		t.Fatalf("HTTP message = %q, want the recovery without the store detail", got.Message)
	}
}

// Over HTTP every internal failure is the same 500 "key generation failed",
// whatever detail the service gave it. The service's own fallback already
// hides the cause, so only this test sees the sanitizer's protection.
func TestDetailedInternalKeyAdminErrorsAreHiddenOverHTTP(t *testing.T) {
	for _, message := range []string{
		"key generation failed: distinctive-cause-7f3a",
		"failed to save HTLC file: open /store/keys/distinctive-cause-7f3a.key: permission denied",
	} {
		got := sanitizeKeyAdminError(&svcerr.Error{Kind: svcerr.KindInternal, Message: message}, "key generation failed")
		if got.Code() != signerapi.ErrCodeInternal || got.HTTPStatus() != http.StatusInternalServerError || got.Message != "key generation failed" {
			t.Errorf("HTTP answer to %q = %q %d %q, want internal 500 \"key generation failed\"", message, got.Code(), got.HTTPStatus(), got.Message)
		}
	}
}

// A key admin error that is neither internal nor a reload that entered
// recovery reaches HTTP as it is: an unavailable error keeps its message and
// answers 503. Generation answers unavailable when it has no algod and when
// the signer's TEAL-compile timer runs out.
func TestAnUnavailableKeyAdminErrorPassesThroughOverHTTP(t *testing.T) {
	for _, message := range []string{
		"key generation failed: no algod for TEAL compilation; set a valid networks.<network>.algod.server " +
			"in the signer's config.yaml for the network that teal_compile_network names, and restart the signer",
		"key generation failed: algod did not answer the TEAL compile within 15s",
	} {
		got := sanitizeKeyAdminError(&svcerr.Error{Kind: svcerr.KindUnavailable, Message: message}, "key generation failed")
		if got.Code() != signerapi.ErrCodeUnavailable || got.HTTPStatus() != http.StatusServiceUnavailable || got.Message != message {
			t.Errorf("HTTP answer = %q %d %q, want unavailable 503 %q", got.Code(), got.HTTPStatus(), got.Message, message)
		}
	}
}
