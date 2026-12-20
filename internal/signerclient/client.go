// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerclient provides a small HTTP client for Signer endpoints.
package signerclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/submitwatch"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Client is an HTTP client for the Signer signing service.
type Client struct {
	BaseURL     string
	Client      *http.Client
	Ctx         context.Context // If set, used for HTTP requests (enables cancellation)
	ProgressOut io.Writer       // Progress/status output. Discards output when nil.

	ctxMu             sync.RWMutex
	approvalMu        sync.RWMutex
	approvalWait      time.Duration
	approvalWaitKnown bool
}

// KeysResult is an internal client wrapper around the /keys wire response.
// Locked is local connection state derived from a locked-signer HTTP error and
// is never part of the /keys JSON payload.
type KeysResult struct {
	signerapi.KeysResponse
	Locked bool
}

// ErrInvalidResponse marks a syntactically invalid response from a signer
// endpoint after the HTTP request itself succeeded.
var ErrInvalidResponse = errors.New("invalid signer response")

// HTTPStatusError is a signer answer whose status the call does not accept,
// a non-2xx or a success status its route does not answer. It keeps the
// status and the error body's machine-readable code, so callers tell
// auth/lock/config/server failures apart without matching message text.
type HTTPStatusError struct {
	StatusCode int
	Code       string // stable wire code from ErrorResponse
	Message    string
}

func (e *HTTPStatusError) Error() string {
	if e == nil {
		return "signer error"
	}
	return fmt.Sprintf("signer error (%d): %s", e.StatusCode, e.Message)
}

// IsLocked reports whether the signer rejected the request because the
// keystore is locked.
func (e *HTTPStatusError) IsLocked() bool {
	return e != nil && e.Code == signerapi.ErrCodeLocked
}

// IsDenial reports whether the signer refused to sign: the operator or a
// policy rejected the request, or a rekey target is not allowed. Other
// refusals (a locked keystore, a malformed request, a rotating account's
// retry) released no signature either, but no one decided against it.
func (e *HTTPStatusError) IsDenial() bool {
	if e == nil {
		return false
	}
	switch e.Code {
	case signerapi.ErrCodeForbidden, signerapi.ErrCodeRekeyTargetNotListed, signerapi.ErrCodeRekeyTargetNotValid:
		return true
	}
	return false
}

// httpStatusError reads the body of an answer the call does not accept into
// a typed error carrying status, wire code, and human-readable message.
func httpStatusError(resp *http.Response) *HTTPStatusError {
	code, message := readErrorResponseParts(resp)
	return &HTTPStatusError{StatusCode: resp.StatusCode, Code: code, Message: message}
}

const (
	statusTimeout             = 5 * time.Second
	inventoryTimeout          = 30 * time.Second
	mutationTimeout           = 60 * time.Second
	groupPlanTimeout          = 60 * time.Second
	componentSignTimeout      = 2 * time.Minute
	cosignedAssemblyTimeout   = 2 * time.Minute
	signCancelTimeout         = 5 * time.Second
	signApprovalSlack         = 30 * time.Second
	defaultSignRequestTimeout = 6 * time.Minute
	maxDiscoveredApprovalWait = 30 * time.Minute
)

// NewSignerClient creates a Signer client for baseURL. Requests carry no
// credential: the connection they travel on, an SSH channel authenticated by
// the client's enrolled key, identifies the caller.
func NewSignerClient(baseURL string) *Client {
	return &Client{
		BaseURL: baseURL,
		Client:  &http.Client{},
	}
}

// SetContext sets the fallback request context used when a call does not pass
// an explicit context.
func (c *Client) SetContext(ctx context.Context) {
	c.ctxMu.Lock()
	defer c.ctxMu.Unlock()
	c.Ctx = ctx
}

// ClearContext clears the fallback request context.
func (c *Client) ClearContext() {
	c.ctxMu.Lock()
	defer c.ctxMu.Unlock()
	c.Ctx = nil
}

// Context returns the fallback request context used when a call does not pass
// an explicit context.
func (c *Client) Context() context.Context {
	c.ctxMu.RLock()
	defer c.ctxMu.RUnlock()
	return c.Ctx
}

// doRequest performs an HTTP request under ctx, which requestContext has
// resolved: the caller's context, else c.Ctx, else a background one.
func (c *Client) doRequest(ctx context.Context, req *http.Request) (*http.Response, error) {
	return c.Client.Do(req.WithContext(ctx))
}

func (c *Client) requestContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = c.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return withDefaultTimeout(ctx, timeout)
}

func withDefaultTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}
	defaultDeadline := time.Now().Add(timeout)
	if callerDeadline, ok := ctx.Deadline(); ok && !callerDeadline.After(defaultDeadline) {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// The success statuses a call accepts. Any other answer, another 2xx
// included, is an *HTTPStatusError, so a call decodes only the body its
// route answers on success.
var (
	answersOK = []int{http.StatusOK}
	// answersFiled are POST /changes': 201 for a new change, 200 for a
	// request ID that returned the change it filed before.
	answersFiled = []int{http.StatusCreated, http.StatusOK}
)

// doJSON performs one JSON request/response round-trip against a signer
// endpoint: build the request (with body when non-nil), apply the endpoint
// timeout, send, map any status outside accept to *HTTPStatusError, and
// decode the body into T. failMsg labels transport-level failures for the
// endpoint.
// Endpoints with bespoke status handling (locked /keys results, cancel
// wording, the /sign approval watcher) intentionally do not use it.
func doJSON[T any](c *Client, ctx context.Context, method, path string, body any, accept []int, timeout time.Duration, failMsg string) (*T, error) {
	var bodyReader io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		bodyReader = bytes.NewBuffer(jsonBody)
	}

	req, err := http.NewRequest(method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	reqCtx, cancel := c.requestContext(ctx, timeout)
	defer cancel()

	resp, err := c.doRequest(reqCtx, req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", failMsg, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger().Debug("failed to close response body", "error", err)
		}
	}()

	if !slices.Contains(accept, resp.StatusCode) {
		return nil, httpStatusError(resp)
	}

	var out T
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &out, nil
}

func newSignRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "cli-" + hex.EncodeToString(random[:]), nil
}

func readErrorResponse(resp *http.Response) string {
	_, message := readErrorResponseParts(resp)
	return message
}

func readErrorResponseParts(resp *http.Response) (code, message string) {
	bodyBytes, _ := io.ReadAll(resp.Body)
	body := strings.TrimSpace(string(bodyBytes))
	if body == "" {
		return "", http.StatusText(resp.StatusCode)
	}

	var errorResp signerapi.ErrorResponse
	if err := json.Unmarshal(bodyBytes, &errorResp); err == nil && errorResp.Error != "" {
		return errorResp.Code, errorResp.Error
	}
	return "", body
}

func (c *Client) cacheApprovalWaitSeconds(seconds int64) {
	wait := time.Duration(0)
	if seconds > 0 && seconds <= int64(maxDiscoveredApprovalWait/time.Second) {
		wait = time.Duration(seconds) * time.Second
	}

	c.approvalMu.Lock()
	c.approvalWait = wait
	c.approvalWaitKnown = true
	c.approvalMu.Unlock()
}

func (c *Client) cachedApprovalWait() (time.Duration, bool) {
	c.approvalMu.RLock()
	defer c.approvalMu.RUnlock()
	if !c.approvalWaitKnown || c.approvalWait <= 0 {
		return 0, false
	}
	return c.approvalWait, true
}

func (c *Client) needsApprovalWaitDiscovery() bool {
	c.approvalMu.RLock()
	defer c.approvalMu.RUnlock()
	return !c.approvalWaitKnown
}

func (c *Client) discoverApprovalWait(ctx context.Context) {
	if !c.needsApprovalWaitDiscovery() {
		return
	}
	_, _ = c.GetStatusWithContext(ctx)
}

func (c *Client) signRequestTimeout() time.Duration {
	wait, ok := c.cachedApprovalWait()
	if !ok {
		return defaultSignRequestTimeout
	}
	return wait + signApprovalSlack
}

// statusAnswer is a /status answer with signer_locked read as a pointer: its
// field shadows the embedded one, so an answer that omits it is seen.
type statusAnswer struct {
	signerapi.StatusResponse
	SignerLocked *bool `json:"signer_locked"`
}

// GetStatusWithContext fetches authenticated signer status and keyset revision
// from Signer. An answer without signer_locked reads as locked, so nothing
// treats a signer as able to sign on a field it did not send.
func (c *Client) GetStatusWithContext(ctx context.Context) (*signerapi.StatusResponse, error) {
	answer, err := doJSON[statusAnswer](c, ctx, "GET", "/status", nil, answersOK, statusTimeout, "failed to get signer status")
	if err != nil {
		return nil, err
	}
	statusResp := answer.StatusResponse
	statusResp.SignerLocked = answer.SignerLocked == nil || *answer.SignerLocked
	c.cacheApprovalWaitSeconds(statusResp.ApprovalWaitSeconds)
	return &statusResp, nil
}

// RequestGroupPlanWithContext sends transactions to the /plan endpoint for group planning.
// The server computes the canonical group (dummies, fee pooling, group ID) without
// signing or triggering approval. Returns unsigned canonical transactions.
func (c *Client) RequestGroupPlanWithContext(ctx context.Context, requests []signerapi.SignRequest) (*signerapi.GroupPlanResponse, error) {
	groupReq := signerapi.GroupSignRequest{Requests: requests}
	if err := groupReq.Validate(); err != nil {
		return nil, fmt.Errorf("invalid group plan request: %w", err)
	}

	return doJSON[signerapi.GroupPlanResponse](c, ctx, "POST", "/plan", groupReq, answersOK, groupPlanTimeout, "failed to make request to Signer")
}

// RequestGroupSignWithContext sends transactions to the /sign endpoint for group signing.
// The server handles dummy transaction creation, fee pooling, and group ID computation.
// Returns the signed transactions (including any dummies added by the server).
func (c *Client) RequestGroupSignWithContext(ctx context.Context, requests []signerapi.SignRequest) (*signerapi.GroupSignResponse, error) {
	return c.RequestGroupSignInBatchWithContext(ctx, requests, nil)
}

// RequestGroupSignInBatchWithContext is RequestGroupSignWithContext for a
// request that is one of several the caller sends one at a time: batch labels
// its place for the approval prompt. A nil batch labels nothing.
func (c *Client) RequestGroupSignInBatchWithContext(ctx context.Context, requests []signerapi.SignRequest, batch *signerapi.SignBatch) (*signerapi.GroupSignResponse, error) {
	requestID, err := newSignRequestID()
	if err != nil {
		return nil, fmt.Errorf("failed to create sign request ID: %w", err)
	}
	groupReq := signerapi.GroupSignRequest{RequestID: requestID, Requests: requests, Batch: batch}
	if err := groupReq.Validate(); err != nil {
		return nil, fmt.Errorf("invalid group sign request: %w", err)
	}

	jsonBody, err := json.Marshal(groupReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	var groupResp signerapi.GroupSignResponse
	err = c.postSignApprovalRequest(ctx, "/sign", requestID, jsonBody, func(resp *http.Response) error {
		if err := json.NewDecoder(resp.Body).Decode(&groupResp); err != nil {
			return fmt.Errorf("failed to decode response: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &groupResp, nil
}

// postSignApprovalRequest POSTs a sign-family request that may park on
// operator approval and owns the shared cancel/timeout choreography for every
// such endpoint: the approval-wait progress lines, the request deadline, and
// canceling the pending approval server-side when the context ends while the
// request is in flight. decode consumes the 200 response body; the request
// context stays alive until it returns.
func (c *Client) postSignApprovalRequest(ctx context.Context, path, requestID string, jsonBody []byte, decode func(*http.Response) error) error {
	c.discoverApprovalWait(ctx)

	w := c.progressWriter()
	_, _ = fmt.Fprintln(w, "Waiting for approval from Signer...")

	req, err := http.NewRequest(http.MethodPost, c.BaseURL+path, bytes.NewReader(jsonBody))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	reqCtx, cancel := c.requestContext(ctx, c.signRequestTimeout())
	defer cancel()

	var cancelOnce sync.Once
	sendCancel := func() {
		cancelOnce.Do(func() {
			cancelCtx, cancel := context.WithTimeout(context.Background(), signCancelTimeout)
			defer cancel()
			if err := c.CancelSignRequestWithContext(cancelCtx, requestID); err != nil {
				logger().Debug("failed to cancel sign request", "request_id", requestID, "error", err)
			}
		})
	}
	// done is closed the instant doRequest returns. The watcher only cancels
	// when the context ends while the request is still in flight; checking a
	// flag stored after return left a window where a deadline racing a
	// successful response cancelled a request the server had already
	// processed.
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
			return
		case <-reqCtx.Done():
		}
		select {
		case <-done:
			// Request finished in the same instant; nothing to cancel.
		default:
			sendCancel()
		}
	}()

	resp, err := c.doRequest(reqCtx, req)
	close(done)
	if err != nil {
		if reqCtx.Err() != nil {
			sendCancel()
		}
		return fmt.Errorf("failed to make request to Signer: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger().Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		refusal := httpStatusError(resp)
		if watch := submitwatch.From(reqCtx); watch != nil {
			watch.Refused(refusal)
		}
		return refusal
	}
	if err := decode(resp); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w, "Approved by Signer")
	return nil
}

func (c *Client) RequestAssembleWithContext(ctx context.Context, reqBody signerapi.AssemblyRequest) (*signerapi.AssemblyResponse, error) {
	if reqBody.RequestID == "" {
		requestID, err := newSignRequestID()
		if err != nil {
			return nil, fmt.Errorf("failed to create assembly request ID: %w", err)
		}
		reqBody.RequestID = requestID
	}
	if err := reqBody.Validate(); err != nil {
		return nil, fmt.Errorf("invalid assembly request: %w", err)
	}
	result, err := doJSON[signerapi.AssemblyResponse](c, ctx, "POST", "/sign/assemble", reqBody, answersOK, cosignedAssemblyTimeout, "failed to make request to Signer")
	if err != nil {
		return nil, err
	}
	if err := result.Validate(); err != nil {
		return nil, fmt.Errorf("invalid assembly response: %w", err)
	}
	if result.RequestID != reqBody.RequestID {
		return nil, fmt.Errorf("assembly response request_id does not match request")
	}
	return result, nil
}

func (c *Client) RequestComponentsWithContext(ctx context.Context, reqBody signerapi.ComponentRequest) (*signerapi.ComponentResponse, error) {
	if reqBody.RequestID == "" {
		requestID, err := newSignRequestID()
		if err != nil {
			return nil, fmt.Errorf("failed to create component request ID: %w", err)
		}
		reqBody.RequestID = requestID
	}
	if err := reqBody.Validate(); err != nil {
		return nil, fmt.Errorf("invalid component request: %w", err)
	}
	var result signerapi.ComponentResponse
	if reqBody.TargetKind() == signerapi.ComponentTargetKindCosigner {
		response, err := doJSON[signerapi.ComponentResponse](c, ctx, "POST", "/sign/component", reqBody, answersOK, componentSignTimeout, "failed to make request to Signer")
		if err != nil {
			return nil, err
		}
		result = *response
	} else {
		body, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal component request: %w", err)
		}
		err = c.postSignApprovalRequest(ctx, "/sign/component", reqBody.RequestID, body, func(resp *http.Response) error {
			return json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&result)
		})
		if err != nil {
			return nil, err
		}
	}
	if err := result.ValidateForRequest(reqBody); err != nil {
		return nil, fmt.Errorf("invalid component response: %w", err)
	}
	if result.RequestID != reqBody.RequestID {
		return nil, fmt.Errorf("component response request_id does not match request")
	}
	return &result, nil
}

// CancelSignRequestWithContext asks apsigner to cancel a pending manual
// approval prompt created by a previous /sign request.
func (c *Client) CancelSignRequestWithContext(ctx context.Context, requestID string) error {
	cancelReq := signerapi.CancelSignRequest{RequestID: requestID}
	if err := cancelReq.Validate(); err != nil {
		return fmt.Errorf("invalid sign cancel request: %w", err)
	}

	jsonBody, err := json.Marshal(cancelReq)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", c.BaseURL+"/sign/cancel", bytes.NewBuffer(jsonBody))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	reqCtx, cancel := c.requestContext(ctx, signCancelTimeout)
	defer cancel()

	resp, err := c.doRequest(reqCtx, req)
	if err != nil {
		return fmt.Errorf("failed to make sign cancel request: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger().Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("signer cancel error (%d): %s", resp.StatusCode, readErrorResponse(resp))
	}

	var cancelResp signerapi.CancelSignResponse
	if err := json.NewDecoder(resp.Body).Decode(&cancelResp); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	return nil
}

// logger returns the signer client's logger. It is made at each call, because a
// logger kept from package initialization would miss the handler the host installs.
func logger() *slog.Logger {
	return slog.With("component", "signerclient")
}

// SetProgressOutput sets the writer used for live progress lines (such as
// waiting on operator approval). A nil writer discards progress output.
func (c *Client) SetProgressOutput(w io.Writer) {
	c.ctxMu.Lock()
	c.ProgressOut = w
	c.ctxMu.Unlock()
}

func (c *Client) progressWriter() io.Writer {
	c.ctxMu.RLock()
	w := c.ProgressOut
	c.ctxMu.RUnlock()
	if w != nil {
		return w
	}
	return io.Discard
}

// GetKeysWithContext fetches the list of available signing keys from Signer.
func (c *Client) GetKeysWithContext(ctx context.Context) (*KeysResult, error) {
	req, err := http.NewRequest("GET", c.BaseURL+"/keys", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	reqCtx, cancel := c.requestContext(ctx, inventoryTimeout)
	defer cancel()

	resp, err := c.doRequest(reqCtx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to get keys: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger().Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		herr := httpStatusError(resp)
		if herr.IsLocked() {
			return &KeysResult{Locked: true}, nil
		}
		return nil, herr
	}

	var keysResp signerapi.KeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&keysResp); err != nil {
		return nil, fmt.Errorf("%w: failed to decode response: %v", ErrInvalidResponse, err)
	}

	return &KeysResult{KeysResponse: keysResp}, nil
}

// AdminGenerate asks Signer to generate a key of the request's type and
// parameters. The key records the request's label, unique on the node; an
// agent's generation must give one.
func (c *Client) AdminGenerate(ctx context.Context, req signerapi.AdminGenerateRequest) (*signerapi.AdminGenerateResponse, error) {
	return doJSON[signerapi.AdminGenerateResponse](c, ctx, http.MethodPost, "/admin/generate", req, answersOK, mutationTimeout, "failed to generate key")
}

// AdminGeneratePrepare runs a generation's checks, the label's included,
// without generating anything (POST /admin/generate/prepare). It waits on
// the store's mutation lock as a generation does, so it takes a mutation's
// deadline.
func (c *Client) AdminGeneratePrepare(ctx context.Context, req signerapi.AdminGenerateRequest) (*signerapi.AdminGeneratePrepareResponse, error) {
	return doJSON[signerapi.AdminGeneratePrepareResponse](c, ctx, http.MethodPost, "/admin/generate/prepare", req, answersOK, mutationTimeout, "failed to prepare generation")
}

// AdminDeleteKeyWithContext deletes a key generated over the same SSH
// connection. The signer refuses any other, and one with a policy of its own
// (signerapi.ErrCodeKeyDeleteRefused).
func (c *Client) AdminDeleteKeyWithContext(ctx context.Context, address string) error {
	path := "/admin/keys?" + url.Values{"address": []string{address}}.Encode()
	_, err := doJSON[signerapi.AdminDeleteResponse](c, ctx, "DELETE", path, nil, answersOK, mutationTimeout, "failed to delete key")
	return err
}

// RotatingRecoverWithContext starts or cancels an operator stage recovery
// for a rotating account (POST /admin/rotating/recover). The signer derives
// nothing before answering; its background worker runs the grant.
func (c *Client) RotatingRecoverWithContext(ctx context.Context, req signerapi.RotatingRecoverRequest) (*signerapi.RotatingRecoverResponse, error) {
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid rotating recover request: %w", err)
	}
	return doJSON[signerapi.RotatingRecoverResponse](c, ctx, "POST", "/admin/rotating/recover", req, answersOK, mutationTimeout, "failed to request rotating recovery")
}

// GetKeyTypesWithContext fetches available key types from Signer.
func (c *Client) GetKeyTypesWithContext(ctx context.Context) (*signerapi.KeyTypesResponse, error) {
	return doJSON[signerapi.KeyTypesResponse](c, ctx, "GET", "/keytypes", nil, answersOK, inventoryTimeout, "failed to get key types")
}
