// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestRequestGroupSignRejectsInvalidRequestBeforeHTTP(t *testing.T) {
	client := NewSignerClient("http://127.0.0.1:1")
	_, err := client.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{AuthAddress: "ADDR"}})
	if err == nil || !strings.Contains(err.Error(), "invalid group sign request") {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
}

func TestRequestGroupPlanRejectsInvalidRequestBeforeHTTP(t *testing.T) {
	client := NewSignerClient("http://127.0.0.1:1")
	_, err := client.RequestGroupPlanWithContext(context.Background(), []signerapi.SignRequest{{AuthAddress: "ADDR"}})
	if err == nil || !strings.Contains(err.Error(), "invalid group plan request") {
		t.Fatalf("RequestGroupPlan() error = %v", err)
	}
}

func TestRequestComponentsRejectsInvalidRequestBeforeHTTP(t *testing.T) {
	client := NewSignerClient("http://127.0.0.1:1")
	_, err := client.RequestComponentsWithContext(context.Background(), signerapi.ComponentRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets:       []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase}},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid component request") {
		t.Fatalf("RequestComponents() error = %v", err)
	}
}

func TestRequestAssembleRejectsInvalidRequestBeforeHTTP(t *testing.T) {
	client := NewSignerClient("http://127.0.0.1:1")
	_, err := client.RequestAssembleWithContext(context.Background(), signerapi.AssemblyRequest{
		GroupBytesHex: []string{"5458aa"},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid assembly request") {
		t.Fatalf("RequestAssemble() error = %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestNewSignerClientHasNoGlobalTimeout(t *testing.T) {
	client := NewSignerClient("http://signer.test")
	if client.Client.Timeout != 0 {
		t.Fatalf("Client.Timeout = %s, want no global timeout", client.Client.Timeout)
	}
}

func TestSignerClientUsesConfiguredClient(t *testing.T) {
	used := false
	client := NewSignerClient("http://signer.test")
	client.Client = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		used = true
		if req.URL.Path != "/keytypes" {
			t.Fatalf("request path = %s, want /keytypes", req.URL.Path)
		}
		if got := req.Header.Get("Authorization"); got != "" {
			t.Fatalf("Authorization header = %q, want none: requests carry no credential", got)
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(`{"key_types":[]}`)),
			Header:     make(http.Header),
		}, nil
	})}

	if _, err := client.GetKeyTypesWithContext(context.Background()); err != nil {
		t.Fatalf("GetKeyTypesWithContext() error = %v", err)
	}
	if !used {
		t.Fatal("GetKeyTypesWithContext() did not use configured client transport")
	}
}

func TestSignerClientPropagatesConfiguredClientError(t *testing.T) {
	client := NewSignerClient("http://signer.test")
	client.Client = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("transport boom")
	})}

	_, err := client.GetKeyTypesWithContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "transport boom") {
		t.Fatalf("GetKeyTypesWithContext() error = %v", err)
	}
}

func TestSignerClientContextAccessIsRaceSafe(t *testing.T) {
	client := NewSignerClient("http://signer.test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if j%2 == 0 {
					client.SetContext(ctx)
				} else {
					client.ClearContext()
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				reqCtx, cleanup := client.requestContext(client.Context(), 0)
				if reqCtx == nil {
					t.Error("requestContext returned nil context")
				}
				cleanup()
				_ = client.Context()
			}
		}()
	}
	wg.Wait()
}

func TestGetStatus_Success(t *testing.T) {
	resp := signerapi.StatusResponse{
		State:          "unlocked",
		KeyCount:       2,
		KeysetRevision: 5,
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != "/status" {
			t.Fatalf("request = %s %s, want GET /status", req.Method, req.URL.Path)
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})

	got, err := c.GetStatusWithContext(context.Background())
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if got.KeysetRevision != 5 || got.KeyCount != 2 {
		t.Fatalf("GetStatus() = %+v, want revision 5 count 2", got)
	}
}

// An answer that omits signer_locked reads as locked: nothing treats a signer
// as able to sign on a field it did not send.
func TestGetStatusReadsAMissingSignerLockedAsLocked(t *testing.T) {
	for body, want := range map[string]bool{
		`{"state":"unlocked","key_count":1}`:                       true,
		`{"state":"unlocked","signer_locked":false,"key_count":1}`: false,
		`{"state":"locked","signer_locked":true,"key_count":1}`:    true,
	} {
		c := newTestClient(t, func(*http.Request) (*http.Response, error) {
			return mockResponse(200, body), nil
		})
		got, err := c.GetStatusWithContext(context.Background())
		if err != nil || got.SignerLocked != want || got.KeyCount != 1 {
			t.Errorf("GetStatus(%s) = %+v, %v; want signer_locked %v and key_count 1", body, got, err, want)
		}
	}
}

func TestGetStatusRefreshesApprovalWaitCacheForSign(t *testing.T) {
	identityWaits := []int64{420, 60}
	identityCalls := 0
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/status":
			requireDeadlineNear(t, req.Context(), statusTimeout)
			if identityCalls >= len(identityWaits) {
				t.Fatalf("unexpected extra /status request")
			}
			resp := signerapi.StatusResponse{ApprovalWaitSeconds: identityWaits[identityCalls]}
			identityCalls++
			return mockResponse(200, jsonBody(t, resp)), nil
		case "/sign":
			requireDeadlineNear(t, req.Context(), 90*time.Second)
			return mockResponse(200, jsonBody(t, signerapi.GroupSignResponse{Signed: []string{"aabb"}})), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
			return nil, nil
		}
	})

	if _, err := c.GetStatusWithContext(context.Background()); err != nil {
		t.Fatalf("first GetStatus() error = %v", err)
	}
	if _, err := c.GetStatusWithContext(context.Background()); err != nil {
		t.Fatalf("second GetStatus() error = %v", err)
	}
	if _, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}}); err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
	if identityCalls != 2 {
		t.Fatalf("/status calls = %d, want 2", identityCalls)
	}
}

func TestRequestGroupSignDiscoversApprovalWaitBeforeSigning(t *testing.T) {
	paths := []string{}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		switch req.URL.Path {
		case "/status":
			return mockResponse(200, jsonBody(t, signerapi.StatusResponse{ApprovalWaitSeconds: 60})), nil
		case "/sign":
			requireDeadlineNear(t, req.Context(), 90*time.Second)
			return mockResponse(200, jsonBody(t, signerapi.GroupSignResponse{Signed: []string{"aabb"}})), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
			return nil, nil
		}
	})

	if _, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}}); err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
	if strings.Join(paths, ",") != "/status,/sign" {
		t.Fatalf("request paths = %v, want [/status /sign]", paths)
	}
}

func TestRequestGroupSignFallsBackWhenApprovalWaitMissing(t *testing.T) {
	calls := 0
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/status":
			return mockResponse(200, jsonBody(t, signerapi.StatusResponse{})), nil
		case "/sign":
			requireDeadlineNear(t, req.Context(), defaultSignRequestTimeout)
			return mockResponse(200, jsonBody(t, signerapi.GroupSignResponse{Signed: []string{"aabb"}})), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
			return nil, nil
		}
	})
	c.cacheApprovalWaitSeconds(60)

	if _, err := c.GetStatusWithContext(context.Background()); err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if _, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}}); err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
	if calls != 2 {
		t.Fatalf("request calls = %d, want 2", calls)
	}
}

func jsonBody(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mockResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newTestClient(t *testing.T, fn roundTripperFunc) *Client {
	t.Helper()
	c := NewSignerClient("http://signer.test")
	c.Client = &http.Client{Transport: fn}
	c.ProgressOut = io.Discard
	return c
}

func requireDeadlineNear(t *testing.T, ctx context.Context, want time.Duration) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatalf("request context has no deadline; want about %s", want)
	}
	remaining := time.Until(deadline)
	const tolerance = 500 * time.Millisecond
	if remaining < want-tolerance || remaining > want+tolerance {
		t.Fatalf("deadline remaining = %s, want about %s", remaining, want)
	}
}

func requireDeadlineAtMost(t *testing.T, ctx context.Context, max time.Duration) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatalf("request context has no deadline; want at most %s", max)
	}
	remaining := time.Until(deadline)
	if remaining > max {
		t.Fatalf("deadline remaining = %s, want at most %s", remaining, max)
	}
}

// --- GetKeys ---

func TestGetKeys_Success(t *testing.T) {
	resp := signerapi.KeysResponse{
		Keys: []signerapi.KeyInfo{
			{Address: "ADDR1", KeyType: "native.ed25519"},
			{Address: "ADDR2", KeyType: "aplane.falcon1024.v1"},
		},
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/keys" {
			t.Errorf("path = %q, want /keys", req.URL.Path)
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})

	got, err := c.GetKeysWithContext(context.Background())
	if err != nil {
		t.Fatalf("GetKeys() error = %v", err)
	}
	if len(got.Keys) != 2 {
		t.Errorf("len(Keys) = %d, want 2", len(got.Keys))
	}
}

func TestGetKeys_Locked(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(403, `{"error":"signer is locked","code":"locked"}`), nil
	})

	got, err := c.GetKeysWithContext(context.Background())
	if err != nil {
		t.Fatalf("GetKeys() error = %v", err)
	}
	if !got.Locked {
		t.Error("expected Locked = true for 403")
	}
}

func TestGetKeys_ForbiddenNonLocked(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(403, `{"error":"Forbidden"}`), nil
	})

	_, err := c.GetKeysWithContext(context.Background())
	if err == nil {
		t.Fatal("expected error for non-locked 403")
	}
	if !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("error = %v, want Forbidden", err)
	}
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusForbidden {
		t.Fatalf("error = %T %[1]v, want HTTPStatusError 403", err)
	}
}

func TestGetKeys_ServerError(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(500, `internal error`), nil
	})

	_, err := c.GetKeysWithContext(context.Background())
	if err == nil {
		t.Fatal("expected error for 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should contain status code: %v", err)
	}
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("error = %T %[1]v, want HTTPStatusError 500", err)
	}
}

func TestGetKeys_InvalidJSONIsTyped(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(200, `{`), nil
	})

	_, err := c.GetKeysWithContext(context.Background())
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("error = %T %[1]v, want ErrInvalidResponse", err)
	}
}

// --- GetKeyTypes ---

func TestGetKeyTypes_Success(t *testing.T) {
	resp := signerapi.KeyTypesResponse{
		KeyTypes: []signerapi.KeyTypeInfo{
			{KeyType: "native.ed25519", DisplayName: "Ed25519"},
		},
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/keytypes" {
			t.Errorf("path = %q, want /keytypes", req.URL.Path)
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})

	got, err := c.GetKeyTypesWithContext(context.Background())
	if err != nil {
		t.Fatalf("GetKeyTypes() error = %v", err)
	}
	if len(got.KeyTypes) != 1 {
		t.Errorf("len(KeyTypes) = %d, want 1", len(got.KeyTypes))
	}
}

func TestGetKeyTypes_ServerError(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(500, `boom`), nil
	})

	_, err := c.GetKeyTypesWithContext(context.Background())
	if err == nil {
		t.Fatal("expected error for 500")
	}
}

// --- AdminGenerate ---

// Generation and its preparation send the whole request, the label
// included.
func TestAdminGenerateSendsLabel(t *testing.T) {
	want := signerapi.AdminGenerateRequest{KeyType: "aplane.falcon1024.v1", Parameters: map[string]string{"max_fee": "2000"}, Label: "vault-hot"}
	answers := map[string]any{
		"/admin/generate":         signerapi.AdminGenerateResponse{Address: "NEWADDR123", KeyType: "aplane.falcon1024.v1"},
		"/admin/generate/prepare": signerapi.AdminGeneratePrepareResponse{KeyType: "aplane.falcon1024.v1"},
	}
	var sent []string
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		answer, ok := answers[req.URL.Path]
		if !ok || req.Method != http.MethodPost {
			t.Fatalf("request = %s %s, want POST to a generation route", req.Method, req.URL.Path)
		}
		var got signerapi.AdminGenerateRequest
		if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got.Label != want.Label || got.KeyType != want.KeyType || got.Parameters["max_fee"] != "2000" {
			t.Errorf("%s request = %+v, want %+v", req.URL.Path, got, want)
		}
		sent = append(sent, req.URL.Path)
		return mockResponse(200, jsonBody(t, answer)), nil
	})

	got, err := c.AdminGenerate(context.Background(), want)
	if err != nil || got.Address != "NEWADDR123" {
		t.Fatalf("AdminGenerate() = (%+v, %v), want NEWADDR123", got, err)
	}
	if _, err := c.AdminGeneratePrepare(context.Background(), want); err != nil {
		t.Fatalf("AdminGeneratePrepare() error = %v", err)
	}
	if len(sent) != 2 {
		t.Fatalf("sent %v, want generate and prepare", sent)
	}
}

func TestAdminGenerate_ServerError(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(409, `{"error":"label held","code":"label_in_use"}`), nil
	})

	_, err := c.AdminGenerate(context.Background(), signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "vault-hot"})
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.Code != signerapi.ErrCodeLabelInUse {
		t.Fatalf("AdminGenerate() error = %v, want label_in_use", err)
	}
}

// --- AdminDeleteKey ---

func TestAdminDeleteKey_Success(t *testing.T) {
	resp := signerapi.AdminDeleteResponse{}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.Method != "DELETE" {
			t.Errorf("method = %q, want DELETE", req.Method)
		}
		if !strings.Contains(req.URL.String(), "address=TESTADDR") {
			t.Errorf("URL should contain address param: %s", req.URL.String())
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})

	if err := c.AdminDeleteKeyWithContext(context.Background(), "TESTADDR"); err != nil {
		t.Fatalf("AdminDeleteKey() error = %v", err)
	}
}

// --- RequestGroupSign ---

func TestRequestGroupSign_Success(t *testing.T) {
	resp := signerapi.GroupSignResponse{
		Signed: []string{"aabb", "ccdd"},
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/sign" || req.Method != "POST" {
			t.Errorf("request = %s %s, want POST /sign", req.Method, req.URL.Path)
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})
	c.cacheApprovalWaitSeconds(60)

	got, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
		{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
	})
	if err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
	if len(got.Signed) != 2 {
		t.Errorf("len(Signed) = %d, want 2", len(got.Signed))
	}
}

func TestRequestUnifiedBoundedCosignerEndpoints(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/sign/component":
			var got signerapi.ComponentRequest
			if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			return mockResponse(http.StatusOK, jsonBody(t, signerapi.ComponentResponse{
				RequestID: got.RequestID,
				Components: []signerapi.Component{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: "ADDR1", BaseSignatures: []string{"aa"}, AssemblyReceipt: "bb", SignatureScheme: "aplane.falcon1024.v1", Path: signerapi.ComponentPathSpend,
					LsigResources: &signerapi.LogicSigResourceUsage{ProgramBytes: 1500, ArgumentBytes: 1232, MaxOpcodeCost: 20000}}},
			})), nil
		case "/sign/assemble":
			var got signerapi.AssemblyRequest
			if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			return mockResponse(http.StatusOK, jsonBody(t, signerapi.AssemblyResponse{RequestID: got.RequestID, SignedGroup: []string{"ccdd"}})), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
			return nil, nil
		}
	})
	c.cacheApprovalWaitSeconds(60)
	component, err := c.RequestComponentsWithContext(t.Context(), signerapi.ComponentRequest{GroupBytesHex: []string{"5458aa"}, Targets: []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: "ADDR1"}}})
	if err != nil || len(component.Components) != 1 {
		t.Fatalf("RequestComponentsWithContext() = %#v, %v", component, err)
	}
	assembly, err := c.RequestAssembleWithContext(t.Context(), signerapi.AssemblyRequest{
		GroupBytesHex: []string{"5458aa"}, Targets: []signerapi.AssemblyTarget{{
			TargetIndex: 0, AuthAddress: "ADDR1", BaseSignatures: []string{"aa"}, AssemblyReceipt: "bb", CosignerSignature: "cc",
		}},
	})
	if err != nil || len(assembly.SignedGroup) != 1 {
		t.Fatalf("RequestAssembleWithContext() = %#v, %v", assembly, err)
	}
}

func TestRequestComponentsRejectsUnrequestedTargetKind(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		var got signerapi.ComponentRequest
		if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return mockResponse(http.StatusOK, jsonBody(t, signerapi.ComponentResponse{
			RequestID: got.RequestID,
			Components: []signerapi.Component{{
				TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: "ADDR",
				BaseSignatures: []string{"aa"}, AssemblyReceipt: "bb", SignatureScheme: "aplane.falcon1024.v1",
				Path: signerapi.ComponentPathSpend, LsigResources: &signerapi.LogicSigResourceUsage{ProgramBytes: 1500, ArgumentBytes: 1232, MaxOpcodeCost: 20000},
			}},
		})), nil
	})

	_, err := c.RequestComponentsWithContext(t.Context(), signerapi.ComponentRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.ComponentTarget{{
			TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: "COSIGNER",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "indices or kinds do not match") {
		t.Fatalf("expected mismatched target error, got %v", err)
	}
}

func TestRequestComponentsRejectsOutOfGroupTargetIndex(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		var got signerapi.ComponentRequest
		if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return mockResponse(http.StatusOK, jsonBody(t, signerapi.ComponentResponse{
			RequestID: got.RequestID,
			Components: []signerapi.Component{{
				TargetIndex: 1, Kind: signerapi.ComponentTargetKindCosigner,
				Signature: "aa", SignatureScheme: "aplane.falcon1024.v1",
			}},
		})), nil
	})

	_, err := c.RequestComponentsWithContext(t.Context(), signerapi.ComponentRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.ComponentTarget{{
			TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: "COSIGNER",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "indices or kinds do not match") {
		t.Fatalf("expected out-of-group target error, got %v", err)
	}
}

func TestRequestGroupSign_ServerError(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		return mockResponse(500, `server error`), nil
	})
	c.cacheApprovalWaitSeconds(60)

	_, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
		{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
	})
	if err == nil {
		t.Fatal("expected error for 500")
	}
}

func TestRequestGroupSignDoesNotExtendCallerDeadline(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		requireDeadlineAtMost(t, req.Context(), time.Second)
		return mockResponse(200, jsonBody(t, signerapi.GroupSignResponse{Signed: []string{"aabb"}})), nil
	})
	c.cacheApprovalWaitSeconds(60)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := c.RequestGroupSignWithContext(ctx, []signerapi.SignRequest{
		{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
	})
	if err != nil {
		t.Fatalf("RequestGroupSignWithContext() error = %v", err)
	}
}

func TestRequestGroupSignCancelsApprovalWhenContextCanceled(t *testing.T) {
	signStarted := make(chan string, 1)
	cancelReceived := make(chan string, 1)
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/sign":
			var signReq signerapi.GroupSignRequest
			if err := json.NewDecoder(req.Body).Decode(&signReq); err != nil {
				t.Fatalf("decode /sign request: %v", err)
			}
			if signReq.RequestID == "" {
				t.Fatal("/sign request_id is empty")
			}
			signStarted <- signReq.RequestID
			<-req.Context().Done()
			return nil, req.Context().Err()
		case "/sign/cancel":
			var cancelReq signerapi.CancelSignRequest
			if err := json.NewDecoder(req.Body).Decode(&cancelReq); err != nil {
				t.Fatalf("decode /sign/cancel request: %v", err)
			}
			cancelReceived <- cancelReq.RequestID
			return mockResponse(200, jsonBody(t, signerapi.CancelSignResponse{State: signerapi.SignCancelStateCanceled})), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
			return nil, nil
		}
	})
	c.cacheApprovalWaitSeconds(60)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)

	go func() {
		_, err := c.RequestGroupSignWithContext(ctx, []signerapi.SignRequest{
			{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
		})
		result <- err
	}()

	var requestID string
	select {
	case requestID = <-signStarted:
	case <-time.After(time.Second):
		t.Fatal("/sign request was not sent")
	}
	cancel()

	select {
	case got := <-cancelReceived:
		if got != requestID {
			t.Fatalf("/sign/cancel request_id = %q, want %q", got, requestID)
		}
	case <-time.After(time.Second):
		t.Fatal("/sign/cancel was not sent after context cancellation")
	}

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("RequestGroupSignWithContext() error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RequestGroupSignWithContext() did not return")
	}
}

// A sign request tells the waiter given with its context when it starts
// waiting for the signer's decision and when that ends, a cancel included,
// which still reaches /sign/cancel.
func TestASignRequestSaysWhileItWaits(t *testing.T) {
	waits := make(chan bool, 4)
	started, cancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/sign":
			if got := <-waits; !got {
				t.Error("the request did not say it waits before it was sent")
			}
			started <- struct{}{}
			<-req.Context().Done()
			return nil, req.Context().Err()
		case "/sign/cancel":
			cancelled <- struct{}{}
			return mockResponse(200, jsonBody(t, signerapi.CancelSignResponse{State: signerapi.SignCancelStateCanceled})), nil
		}
		t.Fatalf("unexpected request path %q", req.URL.Path)
		return nil, nil
	})
	c.cacheApprovalWaitSeconds(60)
	ctx, cancel := context.WithCancel(WithApprovalWait(context.Background(), func(waiting bool) { waits <- waiting }))
	result := make(chan error, 1)
	go func() {
		_, err := c.RequestGroupSignWithContext(ctx, []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}})
		result <- err
	}()
	<-started
	cancel()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("/sign/cancel was not sent")
	}
	if err := <-result; err == nil {
		t.Fatal("the cancelled request succeeded")
	}
	select {
	case got := <-waits:
		if got {
			t.Fatal("the request said it waits again")
		}
	default:
		t.Fatal("the request did not say its wait ended")
	}
}

func TestRequestComponentsPostsToComponentEndpoint(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/sign/component" || req.Method != http.MethodPost {
			t.Fatalf("request = %s %s, want POST /sign/component", req.Method, req.URL.Path)
		}
		if got := req.Header.Get("Authorization"); got != "" {
			t.Fatalf("Authorization header = %q, want none: requests carry no credential", got)
		}
		var got signerapi.ComponentRequest
		if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
			t.Fatalf("Decode(request body) error = %v", err)
		}
		if got.RequestID == "" {
			t.Fatal("request_id was not populated")
		}
		if got.TargetKind() != signerapi.ComponentTargetKindCosigner || got.Targets[0].ComponentKey != "75OU3CR55IDLKDFEZSFWLIRGE2I5Q337D3NTKAEHJ6K7FGYON5AA" {
			t.Fatalf("component request = %+v, want cosigner component_key 75OU3CR55IDLKDFEZSFWLIRGE2I5Q337D3NTKAEHJ6K7FGYON5AA", got)
		}
		resp := signerapi.ComponentResponse{
			RequestID: got.RequestID,
			Components: []signerapi.Component{{
				TargetIndex:     0,
				Kind:            signerapi.ComponentTargetKindCosigner,
				Signature:       "aabb",
				SignatureScheme: "aplane.witness-falcon1024.v1",
			}},
		}
		return mockResponse(http.StatusOK, jsonBody(t, resp)), nil
	})

	got, err := c.RequestComponentsWithContext(context.Background(), signerapi.ComponentRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.ComponentTarget{{
			TargetIndex: 0, Kind: signerapi.ComponentTargetKindCosigner,
			ComponentKey: "75OU3CR55IDLKDFEZSFWLIRGE2I5Q337D3NTKAEHJ6K7FGYON5AA",
		}},
	})
	if err != nil {
		t.Fatalf("RequestComponents() error = %v", err)
	}
	if len(got.Components) != 1 || got.Components[0].Signature != "aabb" {
		t.Fatalf("RequestComponents() = %+v, want one signature aabb", got)
	}
}

func TestRequestAssemblePostsToAssembleEndpoint(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/sign/assemble" || req.Method != http.MethodPost {
			t.Fatalf("request = %s %s, want POST /sign/assemble", req.Method, req.URL.Path)
		}
		var got signerapi.AssemblyRequest
		if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
			t.Fatalf("Decode(request body) error = %v", err)
		}
		if got.RequestID == "" {
			t.Fatal("request_id was not populated")
		}
		if len(got.Targets) != 1 || got.Targets[0].AuthAddress != "ADDR1" {
			t.Fatalf("assembly request targets = %+v, want ADDR1 target", got.Targets)
		}
		return mockResponse(http.StatusOK, jsonBody(t, signerapi.AssemblyResponse{
			RequestID:   got.RequestID,
			SignedGroup: []string{"ccdd"},
		})), nil
	})

	got, err := c.RequestAssembleWithContext(context.Background(), signerapi.AssemblyRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets: []signerapi.AssemblyTarget{{
			TargetIndex:       0,
			AuthAddress:       "ADDR1",
			BaseSignatures:    []string{"aabb"},
			AssemblyReceipt:   "ccdd",
			CosignerSignature: "bbcc",
		}},
	})
	if err != nil {
		t.Fatalf("RequestAssemble() error = %v", err)
	}
	if len(got.SignedGroup) != 1 || got.SignedGroup[0] != "ccdd" {
		t.Fatalf("RequestAssemble() = %+v, want signed group ccdd", got)
	}
}

// --- RequestGroupPlan ---

func TestRequestGroupPlan_Success(t *testing.T) {
	resp := signerapi.GroupPlanResponse{
		Transactions: []string{"TX:aabb", "TX:ccdd"},
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/plan" || req.Method != "POST" {
			t.Errorf("request = %s %s, want POST /plan", req.Method, req.URL.Path)
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})

	got, err := c.RequestGroupPlanWithContext(context.Background(), []signerapi.SignRequest{
		{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
	})
	if err != nil {
		t.Fatalf("RequestGroupPlan() error = %v", err)
	}
	if len(got.Transactions) != 2 {
		t.Errorf("len(Transactions) = %d, want 2", len(got.Transactions))
	}
}

func TestRequestGroupPlanDoesNotUseApprovalWaitDeadline(t *testing.T) {
	resp := signerapi.GroupPlanResponse{
		Transactions: []string{"TX:aabb"},
	}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		requireDeadlineNear(t, req.Context(), groupPlanTimeout)
		return mockResponse(200, jsonBody(t, resp)), nil
	})
	c.cacheApprovalWaitSeconds(20 * 60)

	_, err := c.RequestGroupPlanWithContext(context.Background(), []signerapi.SignRequest{
		{TxnBytesHex: "aabb", AuthAddress: "ADDR1"},
	})
	if err != nil {
		t.Fatalf("RequestGroupPlan() error = %v", err)
	}
}

// --- Auth header ---

// The connection authenticates the client (its enrolled SSH key), so no
// request carries a credential header.
func TestNoAuthorizationHeader(t *testing.T) {
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if got := req.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want none", got)
		}
		return mockResponse(200, jsonBody(t, signerapi.KeysResponse{})), nil
	})

	_, _ = c.GetKeysWithContext(context.Background())
}

// --- sign cancel watcher ---

func TestRequestGroupSignDoesNotCancelAfterSuccess(t *testing.T) {
	var cancelCalls atomic.Int32
	resp := signerapi.GroupSignResponse{Signed: []string{"aabb"}}
	c := newTestClient(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/sign/cancel" {
			cancelCalls.Add(1)
			return mockResponse(200, "{}"), nil
		}
		return mockResponse(200, jsonBody(t, resp)), nil
	})
	c.cacheApprovalWaitSeconds(60)

	if _, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}}); err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}

	// Give the watcher goroutine a chance to misfire before asserting.
	time.Sleep(50 * time.Millisecond)
	if got := cancelCalls.Load(); got != 0 {
		t.Fatalf("cancel requests = %d, want 0 after a successful sign", got)
	}
}

func TestProgressOutputDefaultsToDiscardAndRoutesWhenSet(t *testing.T) {
	resp := signerapi.GroupSignResponse{Signed: []string{"aabb"}}
	c := NewSignerClient("http://signer.test")
	c.Client = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return mockResponse(200, jsonBody(t, resp)), nil
	})}
	c.cacheApprovalWaitSeconds(60)

	if w := c.progressWriter(); w != io.Discard {
		t.Fatalf("default progressWriter() = %T, want io.Discard", w)
	}

	var buf bytes.Buffer
	c.SetProgressOutput(&buf)
	if _, err := c.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{{TxnBytesHex: "aabb", AuthAddress: "ADDR1"}}); err != nil {
		t.Fatalf("RequestGroupSign() error = %v", err)
	}
	if !strings.Contains(buf.String(), "Waiting for approval from Signer...") {
		t.Fatalf("progress output = %q, want approval wait notice", buf.String())
	}
}
