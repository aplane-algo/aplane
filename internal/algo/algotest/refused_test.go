// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package algotest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

// TestRefusedReadsTheSDKError sends a compile to a stand-in node and checks
// the error the SDK returns, wrapped as callers wrap it, so the status codes
// are read from the type and not the message.
func TestRefusedReadsTheSDKError(t *testing.T) {
	for _, tt := range []struct {
		status  int
		refused bool
	}{
		{http.StatusForbidden, true},
		{http.StatusTooManyRequests, true},
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusInternalServerError, false},
		{http.StatusBadGateway, false},
	} {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "Daily free API quota exceeded.", tt.status)
			}))
			defer srv.Close()
			client, err := algod.MakeClient(srv.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.TealCompile([]byte("#pragma version 10\nint 1")).Do(context.Background())
			if err == nil {
				t.Fatal("the stand-in node's error did not reach the caller")
			}
			if got := Refused(fmt.Errorf("TEAL compilation failed: %w", err)); got != tt.refused {
				t.Fatalf("Refused(%v) = %v, want %v", err, got, tt.refused)
			}
		})
	}
	if Refused(nil) {
		t.Fatal("Refused(nil) = true")
	}
}
