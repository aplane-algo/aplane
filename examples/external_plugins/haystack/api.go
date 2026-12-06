package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	haystackBaseURL = "https://hayrouter.txnlab.dev"

	// freeAPIKey is Haystack's public, publishable free-tier router key: 30
	// requests a minute and 2,500 quotes a day per IP. It is public by design.
	freeAPIKey = "hay_pk_4zhj33wahuxfplteyif5xpcgnm"

	// apiKeyFile, in the plugin's state directory, overrides the free key. A
	// file rather than an environment variable: the sandbox strips variables
	// ending in _API_KEY, and a secret key does not belong in the environment.
	apiKeyFile = "api-key"

	maxResponseBytes = 8 << 20
	maxRetryAfter    = 5 * time.Second
	requestTimeout   = 15 * time.Second
)

// haystackClient calls the two documented swap endpoints. It sends the API
// key and the swap parameters, never apshell's algod URL or token.
type haystackClient struct {
	baseURL string
	http    *http.Client
}

func newHaystackClient(httpClient *http.Client) *haystackClient {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: requestTimeout,
			// A redirect would resend the API key to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("haystack redirected the request; refusing to follow")
			},
		}
	}
	return &haystackClient{baseURL: haystackBaseURL, http: httpClient}
}

type quoteParams struct {
	from, to     uint64
	amount       uint64
	exactOut     bool
	optIn        bool
	maxGroupSize int
	address      string
}

// quoteResponse holds the fetchQuote fields the plugin reads.
type quoteResponse struct {
	Quote           json.RawMessage `json:"quote"`
	UserPriceImpact float64         `json:"userPriceImpact"`
	Route           []routeSplit    `json:"route"`
	TxnPayload      json.RawMessage `json:"txnPayload"`
	FromASAID       uint64          `json:"fromASAID"`
	ToASAID         uint64          `json:"toASAID"`
	Type            string          `json:"type"`

	amount uint64 // Quote, parsed
}

type routeSplit struct {
	Percentage float64    `json:"percentage"`
	Path       []routeHop `json:"path"`
}

type routeHop struct {
	Name string     `json:"name"`
	In   routeAsset `json:"in"`
	Out  routeAsset `json:"out"`
}

type routeAsset struct {
	ID       uint64 `json:"id"`
	UnitName string `json:"unit_name"`
}

// executeResponse holds the fetchExecuteSwapTxns fields the plugin reads.
type executeResponse struct {
	Txns          []swapTxn       `json:"txns"`
	GroupMetadata []groupMetadata `json:"groupMetadata"`
}

type swapTxn struct {
	Data      string          `json:"data"`
	Signature json.RawMessage `json:"signature"`
}

type groupMetadata struct {
	Amount        uint64 `json:"amount"`
	RouterVersion int    `json:"routerVersion"`
}

func (c *haystackClient) fetchQuote(ctx context.Context, apiKey string, p quoteParams) (*quoteResponse, error) {
	v := url.Values{}
	v.Set("fromASAID", strconv.FormatUint(p.from, 10))
	v.Set("toASAID", strconv.FormatUint(p.to, 10))
	v.Set("amount", strconv.FormatUint(p.amount, 10))
	v.Set("type", swapType(p.exactOut))
	v.Set("optIn", strconv.FormatBool(p.optIn))
	v.Set("maxGroupSize", strconv.Itoa(p.maxGroupSize))
	if p.address != "" {
		v.Set("address", p.address)
	}
	var q quoteResponse
	if err := c.do(ctx, apiKey, http.MethodGet, "/api/fetchQuote?"+v.Encode(), nil, &q); err != nil {
		return nil, fmt.Errorf("fetchQuote: %w", err)
	}
	amount, err := parseQuoteAmount(q.Quote)
	if err != nil {
		return nil, fmt.Errorf("fetchQuote: %w", err)
	}
	q.amount = amount
	return &q, nil
}

func (c *haystackClient) fetchSwapTxns(ctx context.Context, apiKey, address string, payload json.RawMessage, slippage string) (*executeResponse, error) {
	body, err := json.Marshal(struct {
		Address        string          `json:"address"`
		TxnPayloadJSON json.RawMessage `json:"txnPayloadJSON"`
		Slippage       json.Number     `json:"slippage"`
	}{address, payload, json.Number(slippage)})
	if err != nil {
		return nil, err
	}
	var r executeResponse
	if err := c.do(ctx, apiKey, http.MethodPost, "/api/fetchExecuteSwapTxns", body, &r); err != nil {
		return nil, fmt.Errorf("fetchExecuteSwapTxns: %w", err)
	}
	return &r, nil
}

func swapType(exactOut bool) string {
	if exactOut {
		return "fixed-output"
	}
	return "fixed-input"
}

// parseQuoteAmount reads quote, which Haystack sends as a number, or as an
// empty string when no route exists.
func parseQuoteAmount(raw json.RawMessage) (uint64, error) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("quote %q is not a base-unit amount", s)
	}
	return n, nil
}

// do sends one request, retrying once when Haystack answers 503 (too busy to
// quote) after the Retry-After it gives.
func (c *haystackClient) do(ctx context.Context, apiKey, method, path string, body []byte, out any) error {
	for attempt := 0; ; attempt++ {
		status, header, data, err := c.send(ctx, apiKey, method, path, body)
		if err != nil {
			return err
		}
		switch {
		case status == http.StatusOK:
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("unreadable response: %w", err)
			}
			return nil
		case status == http.StatusServiceUnavailable && attempt == 0:
			if err := sleep(ctx, retryAfter(header)); err != nil {
				return err
			}
		case status == http.StatusTooManyRequests:
			return fmt.Errorf("rate limit reached at Haystack; retry in %s", retryAfter(header))
		default:
			return fmt.Errorf("haystack answered %d: %s", status, errorText(data))
		}
	}
}

func (c *haystackClient) send(ctx context.Context, apiKey, method, path string, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("X-API-Key", apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(data) > maxResponseBytes {
		return 0, nil, nil, fmt.Errorf("response larger than %d bytes", maxResponseBytes)
	}
	return resp.StatusCode, resp.Header, data, nil
}

func retryAfter(h http.Header) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || secs < 1 {
		return time.Second
	}
	return time.Duration(secs) * time.Second
}

func sleep(ctx context.Context, d time.Duration) error {
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// errorText gives Haystack's plain-text error, or the error field of its one
// JSON error shape, shortened for display.
func errorText(data []byte) string {
	var j struct {
		Error string `json:"error"`
	}
	text := strings.TrimSpace(string(data))
	if json.Unmarshal(data, &j) == nil && j.Error != "" {
		text = j.Error
	}
	if len(text) > 300 {
		text = text[:300] + "…"
	}
	if text == "" {
		text = "(empty body)"
	}
	return text
}

// loadAPIKey returns the override key from the state directory, or the free key.
func loadAPIKey() (string, error) {
	dir := os.Getenv("APSHELL_PLUGIN_STATE_DIR")
	if dir == "" {
		return freeAPIKey, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, apiKeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return freeAPIKey, nil
	}
	if err != nil {
		return "", fmt.Errorf("read API key file: %w", err)
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return freeAPIKey, nil
	}
	return key, nil
}
