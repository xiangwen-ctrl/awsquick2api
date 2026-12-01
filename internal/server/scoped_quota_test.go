package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/config"
	"awsquick2api/internal/session"
)

func scopedQuotaGateway(t *testing.T, url string, daily, tokens int64) (*testGateway, string) {
	t.Helper()
	g := newTestGateway(t, url, "good_token", 8, func(cfg *config.Config) {
		cfg.Features.StrictPrivacyDLP = false
		cfg.Upstream.HeaderWaitSeconds = 0
	})
	ks, err := apikeys.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	_, plain, err := ks.Create(apikeys.CreateInput{
		Name: "quota test", MaxDailyRequests: daily, MaxTotalTokens: tokens,
	})
	if err != nil {
		t.Fatal(err)
	}
	g.h.cfg.APIKeys = ks
	return g, plain
}

type quotaProtocol struct {
	path, input, outputLimit, delta, success, failure string
}

var quotaProtocols = []quotaProtocol{
	{"/v1/chat/completions", "\"messages\":[{\"role\":\"user\",\"content\":%q}]", "max_completion_tokens", "\"content\":\"partial", "data: [DONE]", "\"error\":"},
	{"/v1/messages", "\"messages\":[{\"role\":\"user\",\"content\":%q}]", "max_tokens", "\"type\":\"text_delta\"", "event: message_stop", "event: error"},
	{"/v1/responses", "\"input\":%q", "max_output_tokens", "event: response.output_text.delta", "event: response.completed", "event: response.failed"},
}

func (p quotaProtocol) request(ctx context.Context, key, prompt string, stream bool, outputLimit int) *http.Request {
	options := ""
	if p.path == "/v1/chat/completions" && stream {
		options = ",\"stream_options\":{\"include_usage\":true}"
	}
	body := fmt.Sprintf("{\"model\":\"amazon-fast\",\"stream\":%t,%q:%d,%s%s}", stream, p.outputLimit, outputLimit, fmt.Sprintf(p.input, prompt), options)
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("x-api-key", key)
	return r
}

func quotaRequest(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(deadlineRecorder{w}, r)
	return w
}

func sendQuotaEvent(send func(map[string]any), event string, payload map[string]any) {
	send(map[string]any{"type": event, "payload": payload})
}

func assertScopedUsage(t *testing.T, g *testGateway, requests, tokens int64) {
	t.Helper()
	view := g.h.cfg.APIKeys.List()[0]
	if view.TotalRequests != requests || view.DailyRequests != requests || view.TotalTokens != tokens {
		t.Fatalf("usage: daily=%d requests=%d tokens=%d, want %d requests and %d tokens",
			view.DailyRequests, view.TotalRequests, view.TotalTokens, requests, tokens)
	}
}

// Keep the first accepted turn open while all the other callers compete for its quota.
func TestScopedQuotaConcurrentAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, denial  string
		daily, tokens int64
	}{
		{"daily", "daily request limit", 1, 0},
		{"estimated tokens", "total token limit", 0, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var turns atomic.Int32
			firstEntered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
				if turns.Add(1) == 1 {
					close(firstEntered)
					<-release
				}
				sendQuotaEvent(send, "text_delta", map[string]any{"delta": "ok"})
				completeTurn(send)
			})
			t.Cleanup(unblock)
			g, key := scopedQuotaGateway(t, mock.URL, tc.daily, tc.tokens)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := make(chan struct{})
			const n = 5
			done := make(chan *httptest.ResponseRecorder, n)
			var ready sync.WaitGroup
			ready.Add(n)
			for i := range n {
				go func() {
					ready.Done()
					<-start
					p := quotaProtocols[i%len(quotaProtocols)]
					done <- quotaRequest(g.h, p.request(ctx, key, "hi", false, 60))
				}()
			}
			ready.Wait()
			close(start)
			select {
			case <-firstEntered:
			case <-ctx.Done():
				t.Fatal("no request entered upstream")
			}
			for range n - 1 {
				select {
				case w := <-done:
					if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), tc.denial) {
						t.Fatalf("competing request: status=%d body=%s", w.Code, w.Body.String())
					}
				case <-ctx.Done():
					t.Fatal("competing requests did not return while the first held its slot")
				}
			}
			assertScopedUsage(t, g, 0, 0)
			unblock()
			select {
			case w := <-done:
				if w.Code != http.StatusOK {
					t.Fatalf("admitted request: %d %s", w.Code, w.Body.String())
				}
			case <-ctx.Done():
				t.Fatal("admitted request did not finish")
			}
			if got := turns.Load(); got != 1 {
				t.Fatalf("upstream got %d requests, want 1", got)
			}
			assertScopedUsage(t, g, 1, 8)
		})
	}
}

func TestScopedQuotaSuccessfulUsageAcrossProtocols(t *testing.T) {
	for _, p := range quotaProtocols {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", p.path, stream), func(t *testing.T) {
				mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
					sendQuotaEvent(send, "text_delta", map[string]any{"delta": "completed normally"})
					sendQuotaEvent(send, "turn_usage", map[string]any{"input_tokens": 3, "output_tokens": 2})
					sendQuotaEvent(send, "turn_usage", map[string]any{"input_tokens": 5, "cache_read_tokens": 2, "cache_write_tokens": 1, "output_tokens": 3})
					sendQuotaEvent(send, "message_complete", nil)
					sendQuotaEvent(send, "turn_completed", nil)
				})
				g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
				w := quotaRequest(g.h, p.request(context.Background(), key, "hi", stream, 20))
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "normally") ||
					(stream && !strings.Contains(w.Body.String(), p.success)) {
					t.Fatalf("response: %d %s", w.Code, w.Body.String())
				}
				wantUsage := "\"total_tokens\":13"
				if p.path == "/v1/messages" {
					wantUsage = "\"cache_read_input_tokens\":2"
				}
				if !strings.Contains(w.Body.String(), wantUsage) {
					t.Fatalf("missing protocol usage %s in %s", wantUsage, w.Body.String())
				}
				assertScopedUsage(t, g, 1, 13)
			})
		}
	}
}

type sseOutputFailureRecorder struct {
	deadlineRecorder
	marker string
	failed bool
}

func (w *sseOutputFailureRecorder) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.marker)) {
		w.failed = true
		return 0, io.ErrClosedPipe
	}
	return w.deadlineRecorder.Write(p)
}

func TestCompletedSSEUsageSurvivesFinalOutputWriteFailure(t *testing.T) {
	const marker = "final-settled-output"
	// Structured output is emitted only after the upstream turn finishes.
	formats := map[string]string{
		"/v1/chat/completions": `"response_format":{"type":"json_object"}`,
		"/v1/messages":         `"output_config":{"format":{"type":"json_schema","schema":{"type":"object"}}}`,
		"/v1/responses":        `"text":{"format":{"type":"json_object"}}`,
	}

	for _, p := range quotaProtocols {
		t.Run(p.path, func(t *testing.T) {
			mock, hits := newMockQuick(t, "", func(send func(map[string]any), _ string) {
				sendQuotaEvent(send, "text_delta", map[string]any{"delta": fmt.Sprintf(`{"result":%q}`, marker)})
				completeTurn(send)
			})
			g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
			body := fmt.Sprintf(`{"model":"amazon-fast","stream":true,%q:20,%s,%s}`,
				p.outputLimit, fmt.Sprintf(p.input, "hi"), formats[p.path])
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, p.path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+key)
			r.Header.Set("x-api-key", key)
			w := &sseOutputFailureRecorder{deadlineRecorder: deadlineRecorder{httptest.NewRecorder()}, marker: marker}
			g.h.ServeHTTP(w, r)

			if !w.failed || w.Code != http.StatusOK || strings.Contains(w.Body.String(), p.success) {
				t.Fatalf("expected the completed text write to fail before the stream terminator: %d %s", w.Code, w.Body.String())
			}
			if hits.Load() != 1 {
				t.Fatalf("upstream attempts = %d, want 1", hits.Load())
			}
			logs := g.h.cfg.ReqLog.Recent(1)
			if len(logs) != 1 || logs[0].Status != 499 || logs[0].ErrorCode != "client_canceled" {
				t.Fatalf("expected the downstream write to be recorded as canceled, got %+v", logs)
			}
			assertScopedUsage(t, g, 1, 8)
			account := g.pool.Snapshot()[0]
			if account.InFlight != 0 || !account.Healthy {
				t.Fatalf("expected a healthy account with its lease released, got %+v", account)
			}
			if account.TotalReqs != 1 || account.TotalTokens != 8 {
				t.Fatalf("pool usage: requests=%d tokens=%d, want 1 request and 8 tokens", account.TotalReqs, account.TotalTokens)
			}
		})
	}
}

func TestScopedQuotaFailureAndCancellation(t *testing.T) {
	t.Run("validation, upstream rejection and known usage without output", func(t *testing.T) {
		var turns atomic.Int32
		mock, _ := newMockQuick(t, "", func(send func(map[string]any), prompt string) {
			turns.Add(1)
			switch {
			case strings.Contains(prompt, "rejected"):
				sendQuotaEvent(send, "guardrail_blocked", nil)
			case strings.Contains(prompt, "billable failure"):
				sendQuotaEvent(send, "turn_usage", map[string]any{"input_tokens": 5})
				sendQuotaEvent(send, "guardrail_blocked", nil)
			default:
				sendQuotaEvent(send, "text_delta", map[string]any{"delta": "ok"})
				completeTurn(send)
			}
		})
		g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
		p := quotaProtocols[0]
		bad := p.request(context.Background(), key, "hi", false, 20)
		bad.Body.Close()
		bad.Body = http.NoBody
		bad.ContentLength = 0
		if w := quotaRequest(g.h, bad); w.Code != http.StatusBadRequest || turns.Load() != 0 {
			t.Fatalf("invalid payload entered inference: %d %s", w.Code, w.Body.String())
		}
		if w := quotaRequest(g.h, p.request(context.Background(), key, "rejected", false, 20)); w.Code != http.StatusBadRequest {
			t.Fatalf("upstream rejection: %d %s", w.Code, w.Body.String())
		}
		assertScopedUsage(t, g, 0, 0)
		if w := quotaRequest(g.h, p.request(context.Background(), key, "billable failure", false, 20)); w.Code != http.StatusBadRequest {
			t.Fatalf("upstream billable failure: %d %s", w.Code, w.Body.String())
		}
		assertScopedUsage(t, g, 0, 5)
		if w := quotaRequest(g.h, p.request(context.Background(), key, "next", false, 20)); w.Code != http.StatusOK {
			t.Fatalf("next request could not use released quota: %d %s", w.Code, w.Body.String())
		}
		assertScopedUsage(t, g, 1, 13)
	})

	t.Run("canceled with no model output", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		mock, _ := newMockQuick(t, "", func(send func(map[string]any), prompt string) {
			if strings.Contains(prompt, "cancel this") {
				close(entered)
				<-release
				return
			}
			sendQuotaEvent(send, "text_delta", map[string]any{"delta": "ok"})
			completeTurn(send)
		})
		t.Cleanup(func() { close(release) })
		g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			quotaRequest(g.h, quotaProtocols[0].request(ctx, key, "cancel this", true, 20))
		}()
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
			t.Fatal("request did not reach upstream")
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("canceled request did not finish")
		}
		assertScopedUsage(t, g, 0, 0)
		if w := quotaRequest(g.h, quotaProtocols[0].request(context.Background(), key, "next", false, 20)); w.Code != http.StatusOK {
			t.Fatalf("next request could not use released quota: %d %s", w.Code, w.Body.String())
		}
		assertScopedUsage(t, g, 1, 8)
	})
}

func TestScopedQuotaSettlesOnlyTheSelectedAttempt(t *testing.T) {
	var attempts atomic.Int32
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		if attempts.Add(1) == 1 {
			sendQuotaEvent(send, "turn_usage", map[string]any{"input_tokens": 80})
			sendQuotaEvent(send, "message_complete", nil)
			sendQuotaEvent(send, "turn_completed", nil)
			return
		}
		sendQuotaEvent(send, "text_delta", map[string]any{"delta": "retry succeeded"})
		completeTurn(send)
	})
	g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
	w := quotaRequest(g.h, quotaProtocols[0].request(context.Background(), key, "hi", false, 20))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "retry succeeded") || attempts.Load() != 2 {
		t.Fatalf("empty response retry: %d %s, upstream attempts=%d", w.Code, w.Body.String(), attempts.Load())
	}
	assertScopedUsage(t, g, 1, 8)
}

func TestScopedQuotaRetryPreservesKnownUsageWhenFallbackFailsWithoutUsage(t *testing.T) {
	var attempts atomic.Int32
	mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		if attempts.Add(1) == 1 {
			sendQuotaEvent(send, "turn_usage", map[string]any{"input_tokens": 80})
			sendQuotaEvent(send, "message_complete", nil)
			sendQuotaEvent(send, "turn_completed", nil)
			return
		}
		// Second attempt fails before reporting any turn_usage.
		sendQuotaEvent(send, "error", map[string]any{"message": "upstream failure"})
	})
	g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
	w := quotaRequest(g.h, quotaProtocols[0].request(context.Background(), key, "hi", false, 20))
	if w.Code != http.StatusBadGateway || attempts.Load() != 2 {
		t.Fatalf("empty retry fallback failure: status=%d body=%s attempts=%d", w.Code, w.Body.String(), attempts.Load())
	}
	assertScopedUsage(t, g, 0, 80)
}

type quotaWaitingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (ctx *quotaWaitingContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.waiting) })
	return ctx.Context.Done()
}

func TestScopedQuotaAccountQueueCancellation(t *testing.T) {
	mock, hits := newMockQuick(t, "", func(send func(map[string]any), _ string) {
		sendQuotaEvent(send, "text_delta", map[string]any{"delta": "ok"})
		completeTurn(send)
	})
	g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
	// Occupy the full account capacity independently of the inference quota.
	for range 8 {
		lease, err := g.pool.Acquire(context.Background(), "", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lease.Release)
	}
	g.h.cfg.QueueWaitTimeout = 10 * time.Second
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &quotaWaitingContext{Context: base, waiting: make(chan struct{})}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- quotaRequest(g.h, quotaProtocols[0].request(ctx, key, "waiting", false, 20)) }()
	select {
	case <-ctx.waiting:
	case <-time.After(10 * time.Second):
		t.Fatal("request did not enter the account wait")
	}
	w := quotaRequest(g.h, quotaProtocols[0].request(context.Background(), key, "competing", false, 20))
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "daily request limit") {
		t.Fatalf("queued request did not reserve its quota: %d %s", w.Code, w.Body.String())
	}
	cancel()
	select {
	case <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not release the waiting handler")
	}
	if hits.Load() != 0 {
		t.Fatal("request reached upstream while no account was available")
	}
	assertScopedUsage(t, g, 0, 0)
	next, denied := g.h.cfg.APIKeys.Reserve(g.h.cfg.APIKeys.Authenticate(key).Key, nil, func() int64 { return 20 })
	if next == nil {
		t.Fatalf("canceled waiter leaked quota: %+v", denied)
	}
	next.Finish(false, 0)
}

func TestScopedQuotaPartialOutputAcrossProtocols(t *testing.T) {
	for _, p := range quotaProtocols {
		for _, tc := range []struct {
			name               string
			usage              map[string]any
			tokens             int64
			upstreamDisconnect bool
		}{
			{name: "client/full", usage: map[string]any{"input_tokens": 5, "output_tokens": 3}, tokens: 8},
			{name: "client/input_only", usage: map[string]any{"input_tokens": 5}, tokens: 5},
			{name: "client/no_usage"},
			{name: "upstream/full", usage: map[string]any{"input_tokens": 5, "output_tokens": 3}, tokens: 8, upstreamDisconnect: true},
		} {
			t.Run(p.path+"/"+tc.name, func(t *testing.T) {
				release := make(chan struct{})
				mock, hits := newMockQuick(t, "", func(send func(map[string]any), _ string) {
					if tc.usage != nil {
						sendQuotaEvent(send, "turn_usage", tc.usage)
					}
					sendQuotaEvent(send, "text_delta", map[string]any{"delta": strings.Repeat("partial output ", 30)})
					if !tc.upstreamDisconnect {
						<-release
					}
				})
				g, key := scopedQuotaGateway(t, mock.URL, 1, 100)
				primary := g.pool.AllAccounts(false)[0]
				backup := *primary
				backup.UID = "backup"
				g.pool.AddOrUpdate(&backup)
				const conversation = "partial-output"
				sessKey := session.DeriveKey(conversation, nil)
				g.h.cfg.Session.Bind(sessKey, primary.UID, conversation)
				done := make(chan struct{})
				gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					g.h.ServeHTTP(w, r)
				}))
				t.Cleanup(gateway.Close)
				t.Cleanup(func() { close(release) })
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				r := p.request(ctx, key, "hi", true, 20)
				r.Header.Set("X-Conversation-Id", conversation)
				r.URL.Scheme, r.URL.Host = "http", strings.TrimPrefix(gateway.URL, "http://")
				resp, err := gateway.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				reader := bufio.NewReader(resp.Body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("stream status %d", resp.StatusCode)
				}
				var sawDelta, sawError bool
				for {
					line, err := reader.ReadString('\n')
					sawDelta = sawDelta || strings.Contains(line, p.delta)
					sawError = sawError || strings.Contains(line, p.failure)
					if sawDelta && !tc.upstreamDisconnect {
						cancel()
						resp.Body.Close()
						break
					}
					if err != nil {
						break
					}
				}
				if !sawDelta || (tc.upstreamDisconnect && !sawError) {
					t.Fatalf("stream missing delta or expected error: delta=%t error=%t", sawDelta, sawError)
				}
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("handler did not finish")
				}
				assertScopedUsage(t, g, 1, tc.tokens)
				if hits.Load() != 1 {
					t.Fatalf("stream rotated after output: %d upstream attempts", hits.Load())
				}
				if !g.pool.IsEligible(primary.UID) {
					t.Fatal("interrupted stream penalized the account")
				}
				if uid, _, _ := g.h.cfg.Session.Lookup(sessKey); uid != primary.UID {
					t.Fatalf("interrupted stream lost sticky account: %q", uid)
				}
				wantStatus, wantCode, wantFailures := 499, "client_canceled", 0
				if tc.upstreamDisconnect {
					wantStatus, wantCode, wantFailures = http.StatusBadGateway, "upstream_error", 1
				}
				logs := g.h.cfg.ReqLog.Recent(1)
				if len(logs) != 1 || logs[0].Status != wantStatus || logs[0].ErrorCode != wantCode {
					t.Fatalf("want request record %d/%s, got %+v", wantStatus, wantCode, logs)
				}
				if got := g.h.UpstreamHealth().FailCount; got != wantFailures {
					t.Fatalf("upstream failures = %d, want %d", got, wantFailures)
				}
			})
		}
	}
}
