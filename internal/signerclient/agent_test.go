// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const (
	agentFixtures = "agentapi/"
	// The key, snapshot, change IDs and cursor the agentapi fixtures name.
	fixtureKey       = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"
	fixturePolicyChg = "chg-5c1d2e3f4a5b6c7d"
	fixtureAssetChg  = "chg-6d2e3f4a5b6c7d8e"
	fixtureRefChg    = "chg-7e3f4a5b6c7d8e9f"
	fixtureCursor    = "chg-0a1b2c3d4e5f6071"
)

var fixtureSnapshot = strings.Repeat("3", 64)

// contractFixture reads a fixture under test/contracts, named with its
// suite: "agentapi/cosigners_response.json".
func contractFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "contracts", filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func decodeFixture[T any](t *testing.T, name string) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(contractFixture(t, name), &value); err != nil {
		t.Fatalf("decode fixture %s: %v", name, err)
	}
	return value
}

// requireSameJSON compares two JSON texts as values, so key order and
// spacing do not count.
func requireSameJSON(t *testing.T, label string, want, got []byte) {
	t.Helper()
	var wantValue, gotValue any
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatalf("%s: want is not JSON: %v", label, err)
	}
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("%s: got is not JSON: %v\n%s", label, err, got)
	}
	if !reflect.DeepEqual(wantValue, gotValue) {
		t.Fatalf("%s mismatch\nwant: %s\n got: %s", label, want, got)
	}
}

// served is the body a route case answers with: a fixture as committed, or,
// for a route whose answer the suite has no fixture of its own, a change
// fixture edited into that answer.
type served struct {
	fixture string
	edit    func(*signerapi.ChangeResponse)
}

func (s served) body(t *testing.T) []byte {
	t.Helper()
	if s.edit == nil {
		return contractFixture(t, s.fixture)
	}
	response := decodeFixture[signerapi.ChangeResponse](t, s.fixture)
	s.edit(&response)
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type agentRouteCase struct {
	name   string
	method string
	path   string // as sent, escaped
	query  string // as sent, "" for none
	// request is the fixture the request body must equal, "" for a request
	// without one.
	request string
	status  int
	answer  served
	call    func(context.Context, *testing.T, *Client) (any, error)
}

func agentRouteCases() []agentRouteCase {
	return []agentRouteCase{
		{
			name: "cosigners", method: http.MethodGet, path: "/cosigners", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "cosigners_response.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.Cosigners(ctx)
			},
		},
		{
			name: "policy context", method: http.MethodGet, path: "/policy/context", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "policy_context_response.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.PolicyContext(ctx)
			},
		},
		{
			name: "default policy at a snapshot", method: http.MethodGet, path: "/policy/default",
			query: "snapshot=" + fixtureSnapshot, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "policy_document_response_default.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.DefaultPolicy(ctx, fixtureSnapshot)
			},
		},
		{
			name: "key policy at a snapshot", method: http.MethodGet, path: "/policy/keys/" + fixtureKey,
			query: "snapshot=" + fixtureSnapshot, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "policy_document_response_own.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.KeyPolicy(ctx, fixtureKey, fixtureSnapshot)
			},
		},
		{
			name: "asset lookup", method: http.MethodPost, path: "/assets/lookup",
			request: agentFixtures + "asset_lookup_request.json", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "asset_lookup_response.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.LookupAsset(ctx, decodeFixture[signerapi.AssetLookupRequest](t, agentFixtures+"asset_lookup_request.json"))
			},
		},
		{
			name: "file a policies change", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request.json", status: http.StatusCreated,
			answer: served{fixture: agentFixtures + "change_response_filed.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request.json"))
			},
		},
		{
			// Under agent_changes direct a filing answers 201 with the
			// change as the queue holds it, its state saying what became of
			// it: applied, failed, or applying until its outcome is recorded.
			name: "file a policies change applied at once", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request.json", status: http.StatusCreated,
			answer: served{fixture: agentFixtures + "change_response_applied_policies.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request.json"))
			},
		},
		{
			name: "file a policies change that failed at once", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request.json", status: http.StatusCreated,
			answer: served{fixture: agentFixtures + "change_response_failed.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request.json"))
			},
		},
		{
			name: "file an asset change still applying", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request_asset.json", status: http.StatusCreated,
			answer: served{fixture: agentFixtures + "change_response_applying.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request_asset.json"))
			},
		},
		{
			// A filing answers no observation, and a replay says so.
			name: "file an asset change again", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request_asset.json", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_open_asset.json", edit: func(r *signerapi.ChangeResponse) {
				r.Change.Asset.ObservedAt, r.Change.Asset.Observation = time.Time{}, nil
				r.Replayed = true
			}},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request_asset.json"))
			},
		},
		{
			// A filing answers no public key: the change's content is read with it.
			name: "file a reference change", method: http.MethodPost, path: "/changes",
			request: agentFixtures + "change_file_request_reference.json", status: http.StatusCreated,
			answer: served{fixture: agentFixtures + "change_response_open_reference.json", edit: func(r *signerapi.ChangeResponse) {
				r.Change.Reference.PublicKeyHex = ""
			}},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.FileChange(ctx, decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request_reference.json"))
			},
		},
		{
			name: "list changes", method: http.MethodGet, path: "/changes", query: "limit=100", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_list_response.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.ListChanges(ctx, "", 100)
			},
		},
		{
			name: "list changes from a cursor", method: http.MethodGet, path: "/changes",
			query: "cursor=" + fixtureCursor + "&limit=100", status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_list_response_stale.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.ListChanges(ctx, fixtureCursor, 100)
			},
		},
		{
			name: "open policies change", method: http.MethodGet, path: "/changes/" + fixturePolicyChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_open.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.GetChange(ctx, fixturePolicyChg)
			},
		},
		{
			name: "open asset change", method: http.MethodGet, path: "/changes/" + fixtureAssetChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_open_asset.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.GetChange(ctx, fixtureAssetChg)
			},
		},
		{
			name: "open reference change", method: http.MethodGet, path: "/changes/" + fixtureRefChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_open_reference.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.GetChange(ctx, fixtureRefChg)
			},
		},
		{
			name: "applied reference change's receipt", method: http.MethodGet, path: "/changes/" + fixtureRefChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_applied_reference.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.GetChange(ctx, fixtureRefChg)
			},
		},
		{
			name: "rejected change's receipt", method: http.MethodGet, path: "/changes/" + fixturePolicyChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_rejected.json"},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.GetChange(ctx, fixturePolicyChg)
			},
		},
		{
			name: "withdraw a change", method: http.MethodDelete, path: "/changes/" + fixturePolicyChg, status: http.StatusOK,
			answer: served{fixture: agentFixtures + "change_response_filed.json", edit: func(r *signerapi.ChangeResponse) {
				r.Change.State = signerapi.ChangeStateWithdrawn
			}},
			call: func(ctx context.Context, _ *testing.T, c *Client) (any, error) {
				return c.WithdrawChange(ctx, fixturePolicyChg)
			},
		},
		authorizersCase("every account read", "account_authorizers_response.json"),
		authorizersCase("an account unread", "account_authorizers_response_unread.json"),
		compareCase("a held key that matches", "match"),
		compareCase("a held key that differs", "differs"),
		compareCase("a held key that can't be verified", "unverifiable"),
		// Generation and its preparation take one request; the SDK suite
		// pins its shape and their answers.
		{
			name: "generate", method: http.MethodPost, path: "/admin/generate",
			request: "signerapi/admin_generate_request_generic.json", status: http.StatusOK,
			answer: served{fixture: "signerapi/admin_generate_response_generic.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.AdminGenerate(ctx, decodeFixture[signerapi.AdminGenerateRequest](t, "signerapi/admin_generate_request_generic.json"))
			},
		},
		{
			name: "prepare a generation", method: http.MethodPost, path: "/admin/generate/prepare",
			request: "signerapi/admin_generate_request_generic.json", status: http.StatusOK,
			answer: served{fixture: "signerapi/admin_generate_prepare_response_plain_host.json"},
			call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
				return c.AdminGeneratePrepare(ctx, decodeFixture[signerapi.AdminGenerateRequest](t, "signerapi/admin_generate_request_generic.json"))
			},
		},
	}
}

// compareCase is POST /admin/generate/compare answering with the fixture of
// one result.
func compareCase(name, result string) agentRouteCase {
	const request = agentFixtures + "admin_generate_compare_request.json"
	return agentRouteCase{
		name: name, method: http.MethodPost, path: "/admin/generate/compare",
		request: request, status: http.StatusOK,
		answer: served{fixture: agentFixtures + "admin_generate_compare_response_" + result + ".json"},
		call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
			return c.CompareGeneration(ctx, decodeFixture[signerapi.AdminGenerateCompareRequest](t, request))
		},
	}
}

// authorizersCase is POST /accounts/authorizers answering with fixture.
func authorizersCase(name, fixture string) agentRouteCase {
	const request = agentFixtures + "account_authorizers_request.json"
	return agentRouteCase{
		name: name, method: http.MethodPost, path: "/accounts/authorizers",
		request: request, status: http.StatusOK,
		answer: served{fixture: agentFixtures + fixture},
		call: func(ctx context.Context, t *testing.T, c *Client) (any, error) {
			return c.AccountAuthorizers(ctx, decodeFixture[signerapi.AccountAuthorizersRequest](t, request))
		},
	}
}

// Each route the agent calls, served from the contract fixtures: the client
// sends the method, path, query and body the route takes, accepts the
// route's success status, and decodes the answer into its DTO without
// dropping or renaming a field. Every agentapi fixture is served or sent.
func TestSignerAPIContractAgentRoutesThroughClient(t *testing.T) {
	used := map[string]bool{}
	for _, tc := range agentRouteCases() {
		used[tc.answer.fixture] = true
		if tc.request != "" {
			used[tc.request] = true
		}
		t.Run(tc.name, func(t *testing.T) {
			answer := tc.answer.body(t)
			var want []byte
			if tc.request != "" {
				want = contractFixture(t, tc.request)
			}
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.EscapedPath() != tc.path || r.URL.RawQuery != tc.query {
					t.Errorf("request = %s %s?%s, want %s %s?%s", r.Method, r.URL.EscapedPath(), r.URL.RawQuery, tc.method, tc.path, tc.query)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read request body: %v", err)
				}
				switch {
				case want == nil && len(body) != 0:
					t.Errorf("request body = %s, want none", body)
				case want != nil:
					if r.Header.Get("Content-Type") != "application/json" {
						t.Errorf("Content-Type = %q, want application/json", r.Header.Get("Content-Type"))
					}
					var wantValue, gotValue any
					if json.Unmarshal(want, &wantValue) != nil || json.Unmarshal(body, &gotValue) != nil || !reflect.DeepEqual(wantValue, gotValue) {
						t.Errorf("request body mismatch\nwant: %s\n got: %s", want, body)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write(answer)
			}))
			defer ts.Close()

			result, err := tc.call(context.Background(), t, NewSignerClient(ts.URL))
			if err != nil {
				t.Fatalf("call error = %v", err)
			}
			got, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			requireSameJSON(t, "decoded answer", answer, got)
		})
	}

	var manifest struct {
		Fixtures []string `json:"fixtures"`
	}
	if err := json.Unmarshal(contractFixture(t, agentFixtures+"fixture_manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	for _, name := range manifest.Fixtures {
		if !used[agentFixtures+name] {
			t.Errorf("agentapi fixture %s is not served or sent here", name)
		}
		delete(used, agentFixtures+name)
	}
	for name := range used {
		if strings.HasPrefix(name, agentFixtures) {
			t.Errorf("%s is not in the agentapi manifest", name)
		}
	}
}

// POST /changes answers 201 for a new change and 200 for a request ID that
// returned the change it filed before; the client takes both.
func TestFileChangeAcceptsNewAndReplayed(t *testing.T) {
	filed := decodeFixture[signerapi.ChangeResponse](t, agentFixtures+"change_response_filed.json")
	request := decodeFixture[signerapi.FileChangeRequest](t, agentFixtures+"change_file_request.json")
	for _, tc := range []struct {
		status   int
		replayed bool
	}{{http.StatusCreated, false}, {http.StatusOK, true}} {
		answer := filed
		answer.Replayed = tc.replayed
		c := newTestClient(t, func(*http.Request) (*http.Response, error) {
			return mockResponse(tc.status, jsonBody(t, answer)), nil
		})
		got, err := c.FileChange(context.Background(), request)
		if err != nil || got.Change.ID != filed.Change.ID || got.Replayed != tc.replayed {
			t.Fatalf("FileChange() answered %d = (%+v, %v), want change %s replayed=%v", tc.status, got, err, filed.Change.ID, tc.replayed)
		}
	}
}

// A success status the route does not answer is refused, a well-formed
// body included, and the error keeps the status.
func TestAgentRoutesRefuseUnexpectedStatus(t *testing.T) {
	filed := string(contractFixture(t, agentFixtures+"change_response_filed.json"))
	for _, tc := range []struct {
		name   string
		status int
		call   func(*Client) error
	}{
		{"a read answered 201", http.StatusCreated, func(c *Client) error {
			_, err := c.GetChange(context.Background(), fixturePolicyChg)
			return err
		}},
		{"a withdrawal answered 201", http.StatusCreated, func(c *Client) error {
			_, err := c.WithdrawChange(context.Background(), fixturePolicyChg)
			return err
		}},
		{"a filing answered 202", http.StatusAccepted, func(c *Client) error {
			_, err := c.FileChange(context.Background(), signerapi.FileChangeRequest{Kind: signerapi.ChangeKindAsset})
			return err
		}},
		{"a generation answered 201", http.StatusCreated, func(c *Client) error {
			_, err := c.AdminGenerate(context.Background(), signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, func(*http.Request) (*http.Response, error) {
				return mockResponse(tc.status, filed), nil
			})
			var statusErr *HTTPStatusError
			if err := tc.call(c); !errors.As(err, &statusErr) || statusErr.StatusCode != tc.status || statusErr.Code != "" {
				t.Fatalf("error = %T %[1]v, want HTTPStatusError %d without a code", err, tc.status)
			}
		})
	}
}

// A refusal keeps the error body's code, every code only agent routes
// answer included, so callers decide on codes, never on message text.
func TestAgentRouteErrorsKeepCode(t *testing.T) {
	var agentCodes struct {
		Codes []string `json:"codes"`
	}
	if err := json.Unmarshal(contractFixture(t, agentFixtures+"error_codes.json"), &agentCodes); err != nil {
		t.Fatal(err)
	}
	codes := append(agentCodes.Codes, signerapi.ErrCodeLabelInUse, signerapi.ErrCodeUnauthorized, signerapi.ErrCodeLocked, signerapi.ErrCodeUnavailable)
	for _, code := range codes {
		c := newTestClient(t, func(*http.Request) (*http.Response, error) {
			return mockResponse(http.StatusConflict, jsonBody(t, signerapi.ErrorResponse{Error: "refused: " + code, Code: code})), nil
		})
		_, err := c.FileChange(context.Background(), signerapi.FileChangeRequest{Kind: signerapi.ChangeKindAsset})
		var statusErr *HTTPStatusError
		if !errors.As(err, &statusErr) || statusErr.Code != code || statusErr.StatusCode != http.StatusConflict || statusErr.Message != "refused: "+code {
			t.Fatalf("error = %T %[1]v, want HTTPStatusError 409 with code %s", err, code)
		}
	}

	for body, wantMessage := range map[string]string{
		`{"error":"no code given"}`: "no code given",
		`not json`:                  "not json",
	} {
		c := newTestClient(t, func(*http.Request) (*http.Response, error) {
			return mockResponse(http.StatusServiceUnavailable, body), nil
		})
		_, err := c.PolicyContext(context.Background())
		var statusErr *HTTPStatusError
		if !errors.As(err, &statusErr) || statusErr.Code != "" || statusErr.Message != wantMessage {
			t.Fatalf("body %s: error = %T %[2]v, want HTTPStatusError without a code", body, err)
		}
	}
}
