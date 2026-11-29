package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"awsquick2api/internal/auth"
	"awsquick2api/internal/config"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/reqlog"
	"awsquick2api/internal/scheduler"
	"awsquick2api/internal/session"
	"awsquick2api/internal/upstream"
)

// mockReply is invoked once per upstream user_message with the prompt text; it streams
// AIDP envelopes back through send.
type mockReply func(send func(env map[string]any), prompt string)

func sendAIDPFrame(conn *websocket.Conn, mu *sync.Mutex, env map[string]any) {
	inner, _ := json.Marshal(env)
	outer, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(inner)})
	frame := upstream.EventStreamEncode(map[string]string{
		":event-type":   "rawOutputEvent",
		":message-type": "event",
	}, outer)
	mu.Lock()
	defer mu.Unlock()
	_ = conn.WriteMessage(websocket.BinaryMessage, frame)
}

// newMockQuick starts a fake OIDC + Quick data-plane server. Handshakes presenting
// rejectToken get HTTP 401; all other handshakes are served by reply.
func newMockQuick(t *testing.T, rejectToken string, reply mockReply) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	return newMockQuickWithConn(t, rejectToken, func(_ *websocket.Conn, send func(map[string]any), prompt string) {
		reply(send, prompt)
	})
}

func newMockQuickWithConn(t *testing.T, rejectToken string, reply func(*websocket.Conn, func(map[string]any), string)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var handshakes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "fresh_token",
				"refreshToken": "fresh_refresh",
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{"userInfo": map[string]any{"email": "u1@example.com"}})
		case auth.DefaultWSPath:
			handshakes.Add(1)
			if rejectToken != "" && r.URL.Query().Get("token") == rejectToken {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("expired"))
				return
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			var wmu sync.Mutex
			for {
				_, raw, err := conn.ReadMessage()
				if err != nil {
					return
				}
				var outer struct {
					Payload struct {
						Payload string `json:"payload"`
					} `json:"payload"`
				}
				if json.Unmarshal(raw, &outer) != nil {
					continue
				}
				dec, _ := base64.StdEncoding.DecodeString(outer.Payload.Payload)
				var msg map[string]any
				_ = json.Unmarshal(dec, &msg)
				if msg["type"] != "user_message" {
					continue
				}
				p, _ := msg["payload"].(map[string]any)
				txt, _ := p["text"].(string)
				reply(conn, func(env map[string]any) { sendAIDPFrame(conn, &wmu, env) }, txt)
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &handshakes
}

func completeTurn(send func(map[string]any)) {
	send(map[string]any{"type": "turn_usage", "payload": map[string]any{"input_tokens": 5, "output_tokens": 3}})
	send(map[string]any{"type": "message_complete", "payload": map[string]any{"continuation_expected": false}})
	send(map[string]any{"type": "turn_completed", "payload": map[string]any{}})
}

type testGateway struct {
	h    *Handler
	pool *pool.Pool
}

func newTestGateway(t *testing.T, mockURL, accessToken string, maxInFlight int, mutate func(*config.Config)) *testGateway {
	t.Helper()
	cfg := config.Default()
	cfg.APIKey = "qk_test_key"
	cfg.Upstream.OIDCBase = mockURL
	cfg.Upstream.DataPlaneURL = mockURL
	cfg.Upstream.Stateful = false
	if mutate != nil {
		mutate(cfg)
	}
	p := pool.New(pool.Config{MaxInFlight: maxInFlight})
	p.SyncAccounts([]*auth.Account{{
		UID:           "soc_u1_example_com_abcd",
		Email:         "u1@example.com",
		Provider:      auth.ProviderSocial,
		Stage:         "prod",
		Region:        "us-east-1",
		IDCRegion:     "us-east-1",
		TenantURL:     mockURL,
		WSHost:        "ws://" + strings.TrimPrefix(mockURL, "http://"),
		TokenEndpoint: mockURL + "/token",
		ClientID:      "cid",
		AccessToken:   accessToken,
		RefreshToken:  "ref_1",
		ExpiresAt:     time.Now().Add(time.Hour).UnixMilli(),
		DeviceID:      auth.NewUUID(),
	}})
	up := upstream.NewClient(cfg.Upstream, nil)
	h := NewHandler(Config{
		Pool:             p,
		Upstream:         up,
		Scheduler:        scheduler.New(scheduler.Config{Pool: p, Upstream: up}),
		Session:          session.New(10 * time.Minute),
		Live:             config.NewLiveHolder(cfg),
		ReqLog:           reqlog.New("", false),
		QueueWaitTimeout: 2 * time.Second,
		Version:          "test",
	})
	return &testGateway{h: h, pool: p}
}

func (g *testGateway) totalInFlight() int {
	n := 0
	for _, v := range g.pool.Snapshot() {
		n += v.InFlight
	}
	return n
}

func postJSON(h http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer qk_test_key")
	req.Header.Set("x-api-key", "qk_test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(deadlineRecorder{w}, req)
	return w
}

func TestOldRequestCannotSettleReaddedAccount(t *testing.T) {
	protocols := []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"old request"}]}`},
		{"/v1/messages", `{"model":"amazon-smart","max_tokens":64,"messages":[{"role":"user","content":"old request"}]}`},
		{"/v1/responses", `{"model":"amazon-smart","input":"old request"}`},
	}
	for _, protocol := range protocols {
		for _, outcome := range []struct {
			name, errorCode string
			status          int
		}{
			{"success", "", http.StatusOK},
			{"soft failure", "InternalServerError", http.StatusBadGateway},
			{"rate limit", "ThrottlingException", http.StatusTooManyRequests},
		} {
			t.Run(protocol.path+"/"+outcome.name, func(t *testing.T) {
				started, finish := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(finish) })
				mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
					close(started)
					<-finish
					if outcome.errorCode == "" {
						send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "old reply"}})
						completeTurn(send)
						return
					}
					send(map[string]any{"type": "error", "payload": map[string]any{"code": outcome.errorCode, "message": "old upstream failure"}})
				})
				defer unblock()
				g := newTestGateway(t, mock.URL, "test_token", 1, nil)
				const uid = "soc_u1_example_com_abcd"
				old := g.pool.AuthByUID(uid)
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- postJSON(g.h, protocol.path, protocol.body) }()
				select {
				case <-started:
				case w := <-done:
					t.Fatalf("request finished before reaching upstream: %d %s", w.Code, w.Body.String())
				case <-time.After(5 * time.Second):
					t.Fatal("request did not reach upstream")
				}

				g.pool.Remove(uid)
				g.pool.AddOrUpdate(old)
				current, err := g.pool.AcquireWith(t.Context(), pool.AcquireOptions{})
				if err != nil {
					t.Fatal(err)
				}
				defer current.Release()
				g.pool.MarkSuccess(uid, 37)
				firstCooldown := g.pool.MarkSoftFailure(uid, "replacement failure")
				before := g.pool.Snapshot()[0]
				unblock()
				select {
				case w := <-done:
					if w.Code != outcome.status {
						t.Fatalf("old response status = %d, want %d: %s", w.Code, outcome.status, w.Body.String())
					}
				case <-time.After(5 * time.Second):
					t.Fatal("old request did not finish")
				}
				after := g.pool.Snapshot()[0]
				if after.TotalReqs != before.TotalReqs || after.TotalTokens != before.TotalTokens ||
					after.CooldownUntil != before.CooldownUntil || after.CooldownReason != before.CooldownReason {
					t.Errorf("replacement before and after old completion: requests %d -> %d, tokens %d -> %d, cooldown %q/%d -> %q/%d",
						before.TotalReqs, after.TotalReqs, before.TotalTokens, after.TotalTokens,
						before.CooldownReason, before.CooldownUntil, after.CooldownReason, after.CooldownUntil)
				}
				if got := g.pool.MarkSoftFailure(uid, "second replacement failure"); got != 2*firstCooldown {
					t.Errorf("second replacement cooldown = %s, want %s", got, 2*firstCooldown)
				}
				if after.InFlight != 1 {
					t.Errorf("replacement in-flight = %d, want 1", after.InFlight)
				}
			})
		}
	}
}

func TestOldUnauthorizedRequestCannotRefreshOrRetryOnReaddedAccount(t *testing.T) {
	for _, replacementToken := range []string{"old_token", "replacement_token"} {
		t.Run(replacementToken, func(t *testing.T) {
			started, finish := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(finish) })
			var handshakes, refreshes atomic.Int32
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case auth.DefaultWSPath:
					if handshakes.Add(1) == 1 {
						close(started)
						<-finish
					}
					http.Error(w, "expired", http.StatusUnauthorized)
				case "/token":
					refreshes.Add(1)
					http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
				default:
					http.NotFound(w, r)
				}
			}))
			defer mock.Close()
			defer unblock()
			g := newTestGateway(t, mock.URL, "old_token", 1, nil)
			const uid = "soc_u1_example_com_abcd"
			replacement := g.pool.AuthByUID(uid)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- postJSON(g.h, "/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"old request"}]}`)
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("old request did not reach upstream")
			}
			g.pool.Remove(uid)
			replacement.AccessToken = replacementToken
			g.pool.AddOrUpdate(replacement)
			current, err := g.pool.AcquireWith(t.Context(), pool.AcquireOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer current.Release()
			unblock()
			select {
			case w := <-done:
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("old response = %d, want 401: %s", w.Code, w.Body.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("old request did not finish")
			}
			if handshakes.Load() != 1 || refreshes.Load() != 0 {
				t.Fatalf("old request retried or refreshed after replacement: handshakes=%d refreshes=%d", handshakes.Load(), refreshes.Load())
			}
			if view := g.pool.Snapshot()[0]; !view.Healthy || view.InFlight != 1 {
				t.Fatalf("old 401 affected replacement eligibility or in-flight: %+v", view)
			}
		})
	}
}

// P0-2: a 401 refresh retry followed by an empty-reply retry used to exit the
// per-account loop without releasing the lease, permanently consuming in-flight slots.
func TestLeaseReleasedAfterAuthRefreshAndEmptyRetry(t *testing.T) {
	mock, handshakes := newMockQuick(t, "stale_token", func(send func(map[string]any), _ string) {
		completeTurn(send) // empty reply: no text, no tool calls
	})
	g := newTestGateway(t, mock.URL, "stale_token", 2, nil)

	// One request walks: 401 -> refresh -> retry (empty) -> empty-retry (empty) -> 502.
	// (Afterwards the account is in soft-failure cooldown, so later requests would
	// legitimately get 503; the invariant under test is the in-flight counter.)
	w := postJSON(g.h, "/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "upstream_empty_response") {
		t.Fatalf("expected 502 upstream_empty_response, got %d %s", w.Code, w.Body.String())
	}
	if n := g.totalInFlight(); n != 0 {
		t.Fatalf("in-flight leases = %d after request returned, want 0 (lease leaked)", n)
	}
	if handshakes.Load() < 3 {
		t.Fatalf("expected the 401 + refresh + empty retry path to be exercised, handshakes=%d", handshakes.Load())
	}
}

// P0-3: the header_wait timer used to call onStartStream concurrently with onEvent and
// with the error path, racing on ResponseWriter headers and reordering SSE events.
func TestHeaderWaitTimerSerializedWithStreamEvents(t *testing.T) {
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		// First event lands right around the 1s header_wait deadline.
		time.Sleep(990 * time.Millisecond)
		for i := 0; i < 20; i++ {
			send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "tok "}})
		}
		completeTurn(send)
	})
	const n = 6
	g := newTestGateway(t, mock.URL, "good_token", n, func(c *config.Config) {
		c.Upstream.HeaderWaitSeconds = 1
	})
	srv := httptest.NewServer(g.h)
	defer srv.Close()

	paths := []struct{ path, body, first, delta string }{
		{"/v1/messages", `{"model":"claude-sonnet-4-5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`, "event: message_start", "event: content_block_delta"},
		{"/v1/chat/completions", `{"model":"amazon-smart","stream":true,"messages":[{"role":"user","content":"hi"}]}`, `"role":"assistant"`, `"content":"tok `},
		{"/v1/responses", `{"model":"amazon-smart","stream":true,"input":"hi"}`, "event: response.created", "event: response.output_text.delta"},
	}
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pc := paths[i%len(paths)]
			req, _ := http.NewRequest(http.MethodPost, srv.URL+pc.path, strings.NewReader(pc.body))
			req.Header.Set("Authorization", "Bearer qk_test_key")
			req.Header.Set("x-api-key", "qk_test_key")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			out := string(b)
			if resp.StatusCode != http.StatusOK {
				errs <- pc.path + ": status " + resp.Status + ": " + out
				return
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
				errs <- pc.path + ": content-type " + ct
				return
			}
			fi, di := strings.Index(out, pc.first), strings.Index(out, pc.delta)
			if fi < 0 || di < 0 || di < fi {
				errs <- pc.path + ": stream start event missing or after first delta: " + out
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if n := g.totalInFlight(); n != 0 {
		t.Fatalf("in-flight leases = %d, want 0", n)
	}
}

// P1-1: public responses must not carry the e-mail-derived account UID.
func TestAccountHeaderIsOpaque(t *testing.T) {
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "Hello"}})
		completeTurn(send)
	})
	g := newTestGateway(t, mock.URL, "good_token", 2, nil)
	refs, err := reqlog.OpenAccountRefs(filepath.Join(t.TempDir(), reqlog.AccountKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	g.h.cfg.AccountRefs = refs
	for _, tc := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`},
		{"/v1/chat/completions", `{"model":"amazon-smart","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		w := postJSON(g.h, tc.path, tc.body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.path, w.Code, w.Body.String())
		}
		got := w.Header().Get("X-Quick-Account")
		if got == "" || len(got) != 12 || strings.Contains(got, "u1") || strings.Contains(got, "example") {
			t.Fatalf("X-Quick-Account leaks or is malformed: %q", got)
		}
		if got != refs.ResponseID("soc_u1_example_com_abcd") {
			t.Fatalf("X-Quick-Account = %q, want stable digest", got)
		}
	}
}

func TestModelPermittedEnforcesAllowAndHidden(t *testing.T) {
	cat := upstream.DefaultCatalog()
	check := func(allowed, hidden []string, model string) bool {
		cfg := config.Default()
		cfg.Models.Allowed = allowed
		cfg.Models.Hidden = hidden
		snap := config.SnapshotFromConfig(cfg)
		slot, spec, eff, known := cat.Resolve(model, snap.Upstream.DefaultModel, true)
		return modelPermitted(snap, cat, model, slot, spec, eff, known)
	}
	if !check(nil, nil, "amazon-smart") {
		t.Fatal("no allowlist: amazon-smart must be permitted")
	}
	if check([]string{"amazon-fast"}, nil, "amazon-smart") {
		t.Fatal("allowlist [amazon-fast] must reject amazon-smart")
	}
	if !check([]string{"amazon-fast"}, nil, "amazon-fast") {
		t.Fatal("allowlist [amazon-fast] must accept amazon-fast")
	}
	if !check([]string{"amazon-fast"}, nil, "aws-quick/amazon-fast") {
		t.Fatal("provider prefix must not defeat allowlist match")
	}
	if check([]string{"amazon-fast"}, nil, "claude-opus-4-6") {
		t.Fatal("allowlist [amazon-fast] must reject claude aliases mapped to other slots")
	}
	if check(nil, []string{"amazon-smart"}, "amazon-smart") {
		t.Fatal("hidden amazon-smart must be rejected")
	}
	if check([]string{"amazon-fast"}, nil, "") || check(nil, []string{"amazon-smart"}, "") {
		t.Fatal("default model must satisfy the allowlist and hidden policy")
	}
	if !check([]string{"amazon-smart"}, nil, "") {
		t.Fatal("allowed default model must be permitted")
	}
	// P2-3: unknown model names must not bypass allowlist or hidden default slot.
	if check([]string{"smart"}, nil, "unknown-bypass-model") {
		t.Fatal("allowlist [smart] must reject unknown model name falling back to default slot")
	}
	if check([]string{"amazon-smart"}, nil, "unknown-bypass-model") {
		t.Fatal("allowlist [amazon-smart] must reject unknown model name")
	}
	if check(nil, []string{"smart"}, "amazon-smart") {
		t.Fatal("hidden canonical slot [smart] must reject amazon-smart")
	}
	if check(nil, []string{"smart"}, "claude-opus-4-6") {
		t.Fatal("hidden canonical slot [smart] must reject claude alias resolving to smart")
	}
	if check(nil, []string{"amazon-smart"}, "unknown-bypass-model") {
		t.Fatal("unknown model falling back to hidden default slot model ID must be rejected")
	}
	if check(nil, []string{"smart"}, "unknown-bypass-model") {
		t.Fatal("unknown model falling back to hidden default slot name must be rejected")
	}
	if !check(nil, []string{"amazon-fast"}, "unknown-fallback-ok") {
		t.Fatal("unknown model falling back to non-hidden default without allowlist should remain permitted")
	}
}

func TestModelNotAllowedReturns403WithoutAcquire(t *testing.T) {
	mock, handshakes := newMockQuick(t, "", func(send func(map[string]any), _ string) { completeTurn(send) })
	g := newTestGateway(t, mock.URL, "good_token", 2, func(c *config.Config) {
		c.Models.Allowed = []string{"amazon-fast"}
	})
	w := postJSON(g.h, "/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "model_not_allowed") {
		t.Fatalf("expected 403 model_not_allowed, got %d %s", w.Code, w.Body.String())
	}
	w = postJSON(g.h, "/v1/messages", `{"model":"amazon-smart","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "permission_error") {
		t.Fatalf("expected anthropic 403 permission_error, got %d %s", w.Code, w.Body.String())
	}
	if handshakes.Load() != 0 {
		t.Fatalf("rejected model must not reach upstream, handshakes=%d", handshakes.Load())
	}
}

func TestCountTokensRejectsMissingMessages(t *testing.T) {
	g := &testGateway{h: NewHandler(Config{Live: config.NewLiveHolder(func() *config.Config {
		c := config.Default()
		c.APIKey = "qk_test_key"
		return c
	}())})}
	for _, body := range []string{`{}`, `{"messages":null}`, `{"messages":[]}`, `{"messages":"x"}`} {
		w := postJSON(g.h, "/v1/messages/count_tokens", body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %s: expected 400, got %d %s", body, w.Code, w.Body.String())
		}
	}
	w := postJSON(g.h, "/v1/messages/count_tokens", `{"messages":[{"role":"user","content":"hello"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid count_tokens: %d %s", w.Code, w.Body.String())
	}
}

func TestSSEKeepaliveStopWaitsForInFlightSend(t *testing.T) {
	var (
		running atomic.Int32
		after   atomic.Int32
		stopped atomic.Bool
	)
	k := startSSEKeepalive(context.Background(), 5*time.Millisecond, func() {
		running.Add(1)
		time.Sleep(20 * time.Millisecond)
		if stopped.Load() {
			after.Add(1)
		}
		running.Add(-1)
	})
	time.Sleep(12 * time.Millisecond)
	k.Stop()
	stopped.Store(true)
	if running.Load() != 0 {
		t.Fatal("Stop returned while a heartbeat send was still running")
	}
	time.Sleep(30 * time.Millisecond)
	if after.Load() != 0 {
		t.Fatal("heartbeat ran after Stop returned")
	}
	k.Stop() // idempotent
	var nilK *sseKeepalive
	nilK.Stop() // nil-safe
}

func TestResponsesRequestTranslationFidelity(t *testing.T) {
	// previous_response_id cannot be honored by this stateless gateway.
	if _, _, err := responsesToChatRequest(map[string]any{"input": "hi", "previous_response_id": "resp_1"}, http.Header{}); err == nil {
		t.Fatal("previous_response_id must be rejected explicitly")
	}

	body := map[string]any{
		"input": []any{
			map[string]any{"role": "user", "content": "do two things"},
			map[string]any{"type": "function_call", "call_id": "c1", "name": "a", "arguments": "{}"},
			map[string]any{"type": "function_call", "call_id": "c2", "name": "b", "arguments": "{}"},
			map[string]any{"type": "custom_tool_call", "call_id": "c3", "name": "patch"},
			map[string]any{"type": "function_call_output", "call_id": "c1", "output": "ok"},
		},
		"text": map[string]any{"format": map[string]any{"type": "json_schema", "name": "out", "schema": map[string]any{"type": "object"}, "strict": true}},
	}
	req, _, err := responsesToChatRequest(body, http.Header{})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Messages) != 3 {
		t.Fatalf("parallel calls must merge into one assistant message; got %d messages: %+v", len(req.Messages), req.Messages)
	}
	calls, _ := req.Messages[1]["tool_calls"].([]any)
	if len(calls) != 3 {
		t.Fatalf("expected 3 tool calls on the assistant message, got %d", len(calls))
	}
	fn := calls[2].(map[string]any)["function"].(map[string]any)
	if strings.Contains(fn["arguments"].(string), "<nil>") {
		t.Fatalf("missing custom tool input rendered as <nil>: %s", fn["arguments"])
	}
	rf, ok := req.ResponseFormat.(map[string]any)
	if !ok || rf["type"] != "json_schema" {
		t.Fatalf("text.format not mapped to response_format: %#v", req.ResponseFormat)
	}
	if js, _ := rf["json_schema"].(map[string]any); js["name"] != "out" || js["schema"] == nil {
		t.Fatalf("json_schema payload lost: %#v", rf)
	}
}

func TestResponsesCompletedReusesStreamedItemIDs(t *testing.T) {
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "Hello"}})
		completeTurn(send)
	})
	g := newTestGateway(t, mock.URL, "good_token", 2, nil)
	w := postJSON(g.h, "/v1/responses", `{"model":"amazon-smart","stream":true,"input":"hi"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var addedID, completedID string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev) != nil {
			continue
		}
		switch ev["type"] {
		case "response.output_item.added":
			if item, _ := ev["item"].(map[string]any); item["type"] == "message" {
				addedID, _ = item["id"].(string)
			}
		case "response.completed":
			resp, _ := ev["response"].(map[string]any)
			out, _ := resp["output"].([]any)
			for _, o := range out {
				if om, _ := o.(map[string]any); om["type"] == "message" {
					completedID, _ = om["id"].(string)
				}
			}
		}
	}
	if addedID == "" || addedID != completedID {
		t.Fatalf("message item id mismatch: added=%q completed=%q", addedID, completedID)
	}
}

func TestAnthropicServerToolsSkippedAndIsErrorForwarded(t *testing.T) {
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "run", "input": map[string]any{}}}},
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "is_error": true, "content": "boom"}}},
		},
		"tools": []any{
			map[string]any{"type": "web_search_20250305", "name": "web_search", "max_uses": 3},
			map[string]any{"name": "run", "input_schema": map[string]any{"type": "object"}},
		},
	}
	req, err := anthropicToChatRequest(body, http.Header{})
	if err != nil {
		t.Fatal(err)
	}
	tools, _ := req.Tools.([]any)
	if len(tools) != 1 {
		t.Fatalf("server-side web_search tool must be skipped; got %d tools", len(tools))
	}
	last := req.Messages[len(req.Messages)-1]
	if last["role"] != "tool" || last["is_error"] != true {
		t.Fatalf("tool_result is_error not forwarded: %#v", last)
	}
}

// P1-11: the advanced tier must only be routed to accounts with AdvancedEnabled.
func TestAdvancedSlotRequiresAdvancedAccount(t *testing.T) {
	mock, handshakes := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "adv"}})
		completeTurn(send)
	})
	g := newTestGateway(t, mock.URL, "good_token", 2, nil)
	body := `{"model":"amazon-advanced","messages":[{"role":"user","content":"hi"}]}`

	w := postJSON(g.h, "/v1/chat/completions", body)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "model_not_available") {
		t.Fatalf("no advanced account: expected 400 model_not_available, got %d %s", w.Code, w.Body.String())
	}
	if handshakes.Load() != 0 {
		t.Fatalf("advanced request must not be sent to a non-advanced account, handshakes=%d", handshakes.Load())
	}
	if n := g.totalInFlight(); n != 0 {
		t.Fatalf("in-flight leases = %d, want 0", n)
	}

	g.pool.SetAdvancedEnabled("soc_u1_example_com_abcd", true)
	w = postJSON(g.h, "/v1/chat/completions", body)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "adv") {
		t.Fatalf("advanced account available: expected 200, got %d %s", w.Code, w.Body.String())
	}
	if n := g.totalInFlight(); n != 0 {
		t.Fatalf("in-flight leases = %d, want 0", n)
	}
}

// P1-11: advanced accounts that exist but are temporarily unusable must not be
// reported as a 400 "model not available" client error.
func TestAdvancedSlotUnavailableAccountIsNot400(t *testing.T) {
	// Cooling-down advanced account: AcquireWith yields ErrNoAdvancedAccounts with no
	// prior attempt, but the pool does have advanced capacity -> 503.
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) { completeTurn(send) })
	g := newTestGateway(t, mock.URL, "good_token", 2, nil)
	g.pool.SetAdvancedEnabled("soc_u1_example_com_abcd", true)
	g.pool.MarkSoftFailure("soc_u1_example_com_abcd", "test_cooldown")
	body := `{"model":"amazon-advanced","messages":[{"role":"user","content":"hi"}]}`
	w := postJSON(g.h, "/v1/chat/completions", body)
	if w.Code == http.StatusBadRequest || strings.Contains(w.Body.String(), "model_not_available") {
		t.Fatalf("cooling-down advanced account must not map to 400, got %d %s", w.Code, w.Body.String())
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for temporarily unavailable advanced account, got %d %s", w.Code, w.Body.String())
	}

	// Advanced account rejected with 401 (refresh does not help) and excluded after
	// the attempt: the client must see the upstream error, not a 400.
	mock2, _ := newMockQuick(t, "fresh_token", func(send func(map[string]any), _ string) { completeTurn(send) })
	g2 := newTestGateway(t, mock2.URL, "fresh_token", 2, nil)
	g2.pool.SetAdvancedEnabled("soc_u1_example_com_abcd", true)
	w = postJSON(g2.h, "/v1/chat/completions", body)
	if w.Code == http.StatusBadRequest || strings.Contains(w.Body.String(), "model_not_available") {
		t.Fatalf("401-excluded advanced account must not map to 400, got %d %s", w.Code, w.Body.String())
	}
	if n := g2.totalInFlight(); n != 0 {
		t.Fatalf("in-flight leases = %d, want 0", n)
	}
}

func TestCommittedStreamRateLimitStillPenalizesAndUnbindsSession(t *testing.T) {
	mock, handshakes := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		// Emit enough benign text to flush past the privacy DLP lookahead window and commit SSE headers.
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": strings.Repeat("hello world ", 25)}})
		send(map[string]any{"type": "error", "payload": map[string]any{"code": "ThrottlingException", "message": "please retry later"}})
	})
	g := newTestGateway(t, mock.URL, "good_token", 2, nil)
	const uid = "soc_u1_example_com_abcd"
	sessKey := session.DeriveKey("conv_sticky_1", nil)
	g.h.cfg.Session.Bind(sessKey, uid, "conv_sticky_1")

	body := `{"model":"amazon-smart","stream":true,"conversation_id":"conv_sticky_1","messages":[{"role":"user","content":"hi"}]}`
	w := postJSON(g.h, "/v1/chat/completions", body)
	if w.Code != http.StatusOK {
		t.Fatalf("committed stream should have HTTP 200 SSE status, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"content":"hello world`) ||
		!strings.Contains(w.Body.String(), `"code":"rate_limit_exceeded"`) {
		t.Fatalf("expected a text delta followed by a rate-limit error: %s", w.Body.String())
	}
	if handshakes.Load() != 1 {
		t.Fatalf("committed stream must not rotate/retry, handshakes=%d", handshakes.Load())
	}
	if got := g.pool.Snapshot()[0].CooldownReason; g.pool.IsEligible(uid) || got != "quota_exhausted" {
		t.Fatalf("expected rate-limit cooldown, got %q", got)
	}
	if _, _, stillBound := g.h.cfg.Session.Lookup(sessKey); stillBound {
		t.Fatal("sticky session must be unbound after committed stream upstream error")
	}
}

func TestStreamDisconnectBeforeFirstDelta(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headerWait int
	}{
		{"after opening frame", 1},
		{"before opening frame", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			disconnect := sync.OnceFunc(func() { close(release) })
			var turns atomic.Int32
			mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
				if turns.Add(1) == 1 {
					if tc.headerWait > 0 {
						<-release
					}
					return
				}
				send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "backup answer"}})
				completeTurn(send)
			})
			g := newTestGateway(t, mock.URL, "good_token", 2, func(c *config.Config) {
				c.Upstream.HeaderWaitSeconds = tc.headerWait
			})
			primary := g.pool.AllAccounts(false)[0]
			backup := *primary
			backup.UID = "backup"
			g.pool.AddOrUpdate(&backup)
			const conversation = "before-first-delta"
			sessKey := session.DeriveKey(conversation, nil)
			g.h.cfg.Session.Bind(sessKey, primary.UID, conversation)

			gateway := httptest.NewServer(g.h)
			defer gateway.Close()
			defer disconnect()
			client := gateway.Client()
			client.Timeout = 8 * time.Second
			body := `{"model":"amazon-smart","stream":true,"conversation_id":"before-first-delta","messages":[{"role":"user","content":"hi"}]}`
			r, err := http.NewRequest(http.MethodPost, gateway.URL+"/v1/chat/completions", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer qk_test_key")
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			disconnect()
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			stream := string(raw)
			if resp.StatusCode != http.StatusOK || !strings.Contains(stream, `"role":"assistant"`) ||
				!strings.Contains(stream, "data: [DONE]") {
				t.Fatalf("expected an open and terminated SSE stream, got %d %s", resp.StatusCode, stream)
			}
			boundUID, _, _ := g.h.cfg.Session.Lookup(sessKey)
			if tc.headerWait > 0 {
				if turns.Load() != 1 || !g.pool.IsEligible(primary.UID) || boundUID != primary.UID {
					t.Fatalf("opening frame lost account affinity: attempts=%d eligible=%v bound=%q", turns.Load(), g.pool.IsEligible(primary.UID), boundUID)
				}
				if strings.Contains(stream, `"content":`) || !strings.Contains(stream, `"code":"upstream_error"`) {
					t.Fatalf("expected a transport error before any delta: %s", stream)
				}
			} else {
				if turns.Load() != 2 || g.pool.IsEligible(primary.UID) || boundUID != backup.UID {
					t.Fatalf("pre-commit disconnect did not rotate and cool down: attempts=%d eligible=%v bound=%q", turns.Load(), g.pool.IsEligible(primary.UID), boundUID)
				}
				if !strings.Contains(stream, `"content":"backup answer"`) || strings.Contains(stream, `"error"`) {
					t.Fatalf("expected a clean answer from the backup account: %s", stream)
				}
			}
		})
	}
}

// P2-4: upstream errors returned to /v1/* callers (both JSON and SSE) must have credentials scrubbed.
func TestUpstreamErrorScrubbedOnPublicEndpoints(t *testing.T) {
	secretMsg := "upstream dial wss://cell001.example/stream?token=secretWsTok999 via http://alice:proxyPass88@p:8080 key qk_my-custom-secret-1234"
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), prompt string) {
		if strings.Contains(prompt, "COMMIT_FIRST") {
			send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": strings.Repeat("hello world ", 25)}})
		}
		send(map[string]any{"type": "error", "payload": map[string]any{"message": secretMsg}})
	})

	cases := []struct {
		name     string
		path     string
		body     string
		wantCode int
	}{
		{"openai non-stream", "/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`, http.StatusBadGateway},
		{"openai stream", "/v1/chat/completions", `{"model":"amazon-smart","stream":true,"messages":[{"role":"user","content":"COMMIT_FIRST"}]}`, http.StatusOK},
		{"anthropic non-stream", "/v1/messages", `{"model":"claude-sonnet-4-5","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`, http.StatusBadGateway},
		{"anthropic stream", "/v1/messages", `{"model":"claude-sonnet-4-5","stream":true,"messages":[{"role":"user","content":"COMMIT_FIRST"}]}`, http.StatusOK},
		{"responses non-stream", "/v1/responses", `{"model":"amazon-smart","input":"hi"}`, http.StatusBadGateway},
		{"responses stream", "/v1/responses", `{"model":"amazon-smart","stream":true,"input":"COMMIT_FIRST"}`, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newTestGateway(t, mock.URL, "good_token", 2, nil)
			w := postJSON(g.h, tc.path, tc.body)
			if w.Code != tc.wantCode {
				t.Fatalf("%s: status = %d, want %d; body=%s", tc.name, w.Code, tc.wantCode, w.Body.String())
			}
			out := w.Body.String()
			for _, leaked := range []string{"secretWsTok999", "proxyPass88", "my-custom-secret-1234"} {
				if strings.Contains(out, leaked) {
					t.Fatalf("%s leaked secret %q in response: %s", tc.name, leaked, out)
				}
			}
			if !strings.Contains(out, "REDACTED") {
				t.Fatalf("%s expected redaction marker in response: %s", tc.name, out)
			}
		})
	}
}

// P3: transient 401 token refresh failure must only count as a single soft failure, not two.
func TestTransient401RefreshFailureNoDoubleMarkSoftFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		case auth.DefaultWSPath:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("expired"))
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.APIKey = "qk_test_key"
	cfg.Upstream.OIDCBase = srv.URL
	cfg.Upstream.DataPlaneURL = srv.URL
	cfg.Upstream.Stateful = false

	p := pool.New(pool.Config{
		MaxInFlight:     2,
		SoftCooldown:    5 * time.Second,
		BreakerThresh:   2, // A double MarkSoftFailure would trip the circuit breaker on a single request!
		BreakerCooldown: 10 * time.Minute,
	})
	const uid = "soc_u1_example_com_abcd"
	p.SyncAccounts([]*auth.Account{{
		UID:           uid,
		Email:         "u1@example.com",
		Provider:      auth.ProviderSocial,
		Stage:         "prod",
		Region:        "us-east-1",
		IDCRegion:     "us-east-1",
		TenantURL:     srv.URL,
		WSHost:        "ws://" + strings.TrimPrefix(srv.URL, "http://"),
		TokenEndpoint: srv.URL + "/token",
		ClientID:      "cid",
		AccessToken:   "stale_tok",
		RefreshToken:  "ref_1",
		ExpiresAt:     time.Now().Add(time.Hour).UnixMilli(),
		DeviceID:      auth.NewUUID(),
	}})
	up := upstream.NewClient(cfg.Upstream, nil)
	h := NewHandler(Config{
		Pool:      p,
		Upstream:  up,
		Scheduler: scheduler.New(scheduler.Config{Pool: p, Upstream: up}),
		Session:   session.New(10 * time.Minute),
		Live:      config.NewLiveHolder(cfg),
		ReqLog:    reqlog.New("", false),
		Version:   "test",
	})

	_ = postJSON(h, "/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`)
	views := p.Snapshot()
	if len(views) != 1 {
		t.Fatalf("expected 1 account, got %d", len(views))
	}
	if strings.HasPrefix(views[0].CooldownReason, "circuit_breaker:") {
		t.Fatalf("single transient 401 refresh failure tripped circuit breaker (double MarkSoftFailure): %+v", views[0])
	}
	if views[0].CooldownReason != "401_refresh_failed" {
		t.Fatalf("expected cooldown reason 401_refresh_failed, got %q", views[0].CooldownReason)
	}
}

// P3: Anthropic tool_use.input must always be a JSON object even if tool arguments are non-object JSON.
func TestAnthropicToolUseNonObjectInputCoercedToObject(t *testing.T) {
	w := httptest.NewRecorder()
	writeAnthropicNonStream(w, "msg_1", "claude-sonnet-4-5", upstream.ChatResult{
		ToolCalls: []upstream.ToolCall{
			{ID: "tc_1", Name: "fn_arr", Arguments: `[1,2,3]`},
			{ID: "tc_2", Name: "fn_str", Arguments: `"hello"`},
			{ID: "tc_3", Name: "fn_obj", Arguments: `{"a":1}`},
		},
	})
	var resp struct {
		Content []struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Input any    `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Content) != 3 {
		t.Fatalf("expected 3 tool_use blocks, got %d", len(resp.Content))
	}
	for i, c := range resp.Content {
		obj, ok := c.Input.(map[string]any)
		if !ok {
			t.Fatalf("block %d (%s) input is not a JSON object: %#v", i, c.Name, c.Input)
		}
		if c.Name == "fn_obj" && obj["a"] != float64(1) {
			t.Fatalf("valid object input was altered: %#v", obj)
		}
		if c.Name != "fn_obj" && len(obj) != 0 {
			t.Fatalf("non-object input for %s should coerce to {}, got %#v", c.Name, obj)
		}
	}
}

// P3: Responses buildResponsesObject normalizes empty arguments to {} and responsesToChatRequest
// ignores unknown non-message input item types cleanly.
func TestResponsesEmptyArgumentsAndUnknownItemTypes(t *testing.T) {
	obj := buildResponsesObject("resp_1", 100, "amazon-smart", "completed", upstream.ChatResult{
		ToolCalls: []upstream.ToolCall{{ID: "c1", Name: "ping", Arguments: "   "}},
	}, nil, nil)
	out, _ := obj["output"].([]map[string]any)
	if len(out) != 1 || out[0]["arguments"] != "{}" {
		t.Fatalf("empty function_call arguments not normalized to {}: %#v", out)
	}

	req, _, err := responsesToChatRequest(map[string]any{
		"input": []any{
			map[string]any{"type": "item_reference", "id": "msg_prev"},
			map[string]any{"type": "web_search_call", "status": "completed"},
			map[string]any{"type": "message", "role": "user", "content": "actual prompt"},
		},
	}, http.Header{})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Messages) != 1 || req.Messages[0]["content"] != "actual prompt" {
		t.Fatalf("unknown non-message items injected bogus messages: %#v", req.Messages)
	}
}

func TestRequestArchiveOmitsAccountIdentityAndUpstreamText(t *testing.T) {
	const privateText = "private-upstream-dialogue-marker"
	cases := []struct {
		path   string
		body   string
		event  string
		status int
		code   string
	}{
		{"/v1/chat/completions", `{"model":"unrecognized-model-marker","messages":[{"role":"user","content":"hi"}]}`, "error", 502, "upstream_error"},
		{"/v1/messages", `{"model":"amazon-smart","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, "guardrail_blocked", 400, "content_filter"},
		{"/v1/responses", `{"model":"amazon-smart","input":"hi","stream":true}`, "eventstream", 502, "upstream_error"},
		{"/v1/chat/completions", `{"model":"amazon-smart","messages":[{"role":"user","content":"hi"}]}`, "close", 502, "upstream_error"},
	}
	for _, tc := range cases {
		t.Run(tc.event, func(t *testing.T) {
			mock, _ := newMockQuickWithConn(t, "", func(conn *websocket.Conn, send func(map[string]any), _ string) {
				message := privateText + " access_token=opaque-credential-marker"
				switch tc.event {
				case "eventstream":
					_ = conn.WriteMessage(websocket.BinaryMessage, upstream.EventStreamEncode(map[string]string{
						":message-type":   "exception",
						":exception-type": "TestException",
						":error-message":  message,
					}, nil))
				case "close":
					_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, message), time.Now().Add(time.Second))
				default:
					send(map[string]any{"type": tc.event, "payload": map[string]any{"message": message}})
				}
			})
			g := newTestGateway(t, mock.URL, "good_token", 1, nil)
			dir := t.TempDir()
			refs, err := reqlog.OpenAccountRefs(filepath.Join(dir, reqlog.AccountKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			rec := reqlog.NewWithOptions(dir, true, reqlog.Options{
				AccountRefs: refs,
				ModelID:     upstream.DefaultCatalog().LogModelID,
			})
			defer rec.Close()
			g.h.cfg.ReqLog = rec
			g.h.cfg.AccountRefs = refs
			w := postJSON(g.h, tc.path, tc.body)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), privateText) ||
				strings.Contains(w.Body.String(), "opaque-credential-marker") {
				t.Fatalf("client error contract: %d %s", w.Code, w.Body.String())
			}
			rec.Close()
			paths, err := filepath.Glob(filepath.Join(dir, "requests-*.jsonl"))
			if err != nil || len(paths) != 1 {
				t.Fatalf("archive files: %v (%v)", paths, err)
			}
			archived, err := os.ReadFile(paths[0])
			if err != nil {
				t.Fatal(err)
			}
			recent, err := json.Marshal(rec.Recent(1))
			if err != nil {
				t.Fatal(err)
			}
			for sink, raw := range map[string][]byte{"archive": archived, "recent": recent} {
				for _, value := range []string{"soc_u1_example_com_abcd", "u1@example.com", privateText, "opaque-credential-marker", "unrecognized-model-marker"} {
					if strings.Contains(string(raw), value) {
						t.Errorf("%s contains %q", sink, value)
					}
				}
				if !strings.Contains(string(raw), tc.code) || !strings.Contains(string(raw), refs.Ref("soc_u1_example_com_abcd")) {
					t.Errorf("%s lost the error code or account reference: %s", sink, raw)
				}
			}
		})
	}
}
