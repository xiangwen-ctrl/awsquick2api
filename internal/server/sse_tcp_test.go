package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"awsquick2api/internal/config"
)

type sseTestListener struct {
	net.Listener
	timedOut chan error
}

func (l sseTestListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcp := conn.(*net.TCPConn)
	if err := tcp.SetWriteBuffer(4096); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sseTestConn{TCPConn: tcp, timedOut: l.timedOut}, nil
}

type sseTestConn struct {
	*net.TCPConn
	timedOut chan error
}

func (c sseTestConn) SetWriteDeadline(deadline time.Time) error {
	// Keep the test short while still exercising the real TCP socket deadline.
	if cap := time.Now().Add(150 * time.Millisecond); !deadline.IsZero() && deadline.After(cap) {
		deadline = cap
	}
	return c.TCPConn.SetWriteDeadline(deadline)
}

func (c sseTestConn) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		select {
		case c.timedOut <- err:
		default:
		}
	}
	return n, err
}

// ResponseRecorder writes to memory, so no network deadline is needed.
type deadlineRecorder struct{ *httptest.ResponseRecorder }

func (deadlineRecorder) SetWriteDeadline(time.Time) error { return nil }

type transparentSSEWriter struct{ http.ResponseWriter }

func (w transparentSSEWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var sseTCPProtocols = []struct{ path, body, end string }{
	{"/v1/chat/completions", `{"model":"amazon-smart","stream":true,"messages":[{"role":"user","content":"hi"}]}`, "data: [DONE]"},
	{"/v1/messages", `{"model":"claude-sonnet-4-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`, "event: message_stop"},
	{"/v1/responses", `{"model":"amazon-smart","stream":true,"input":"hi"}`, "event: response.completed"},
}

func startSSETCPServer(t *testing.T, h *Handler, done chan<- struct{}) (*httptest.Server, <-chan error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if done != nil {
			defer close(done)
		}
		h.ServeHTTP(transparentSSEWriter{w}, r)
	}))
	timedOut := make(chan error, 1)
	srv.Listener = sseTestListener{Listener: srv.Listener, timedOut: timedOut}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, timedOut
}

func stallSSETCPClient(t *testing.T, srv *httptest.Server, path, body string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer qk_test_key\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body); err != nil {
		t.Fatal(err)
	}
	// Leave the connection open without ever reading the response.
}

func TestSSERejectsWriterWithoutDeadlineSupport(t *testing.T) {
	mock, hits := newMockQuick(t, "", func(send func(map[string]any), _ string) { completeTurn(send) })
	g := newTestGateway(t, mock.URL, "good_token", 1, nil)
	for _, proto := range sseTCPProtocols {
		req := httptest.NewRequest(http.MethodPost, proto.path, strings.NewReader(proto.body))
		req.Header.Set("Authorization", "Bearer qk_test_key")
		w := httptest.NewRecorder()
		g.h.ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "streaming writes are unavailable") {
			t.Fatalf("%s: want streaming error before starting the turn, got %d %s", proto.path, w.Code, w.Body)
		}
	}
	if hits.Load() != 0 || g.totalInFlight() != 0 {
		t.Fatal("unsupported response writer must be rejected before acquiring a lease")
	}
}

func TestSSETCPWriteTimeoutCancelsTurnAndReleasesLease(t *testing.T) {
	for _, proto := range sseTCPProtocols {
		t.Run(proto.path, func(t *testing.T) {
			upstreamClosed := make(chan struct{})
			mock, hits := newMockQuickWithConn(t, "", func(conn *websocket.Conn, send func(map[string]any), _ string) {
				send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": strings.Repeat("streamed detail ", 32<<10)}})
				for {
					if _, _, err := conn.ReadMessage(); err != nil {
						close(upstreamClosed)
						return
					}
				}
			})
			g := newTestGateway(t, mock.URL, "good_token", 1, func(c *config.Config) {
				c.Features.StrictPrivacyDLP = false
			})
			done := make(chan struct{})
			srv, timedOut := startSSETCPServer(t, g.h, done)
			stallSSETCPClient(t, srv, proto.path, proto.body)
			select {
			case <-timedOut:
			case <-time.After(3 * time.Second):
				t.Fatal("the non-reading TCP peer did not trigger a write deadline")
			}
			for name, ch := range map[string]<-chan struct{}{"upstream cancellation": upstreamClosed, "handler exit": done} {
				select {
				case <-ch:
				case <-time.After(3 * time.Second):
					t.Fatalf("missing %s after the downstream write timeout", name)
				}
			}
			if n := g.totalInFlight(); n != 0 {
				t.Fatalf("in-flight leases: got %d, want zero", n)
			}
			if !g.pool.Snapshot()[0].Healthy || hits.Load() != 1 {
				t.Fatal("downstream failure must not penalize the account or retry the turn")
			}
		})
	}
}

func TestSSETCPHeartbeatCancelsStalledClient(t *testing.T) {
	upstreamClosed := make(chan struct{})
	mock, hits := newMockQuickWithConn(t, "", func(conn *websocket.Conn, send func(map[string]any), _ string) {
		// This first frame fits in the TCP buffer. Only heartbeats can fill it.
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": strings.Repeat("first part ", 64)}})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				close(upstreamClosed)
				return
			}
		}
	})
	g := newTestGateway(t, mock.URL, "good_token", 1, nil)
	g.h.sseKeepaliveInterval = time.Millisecond
	done := make(chan struct{})
	srv, timedOut := startSSETCPServer(t, g.h, done)
	proto := sseTCPProtocols[0]
	stallSSETCPClient(t, srv, proto.path, proto.body)

	select {
	case <-timedOut:
	case <-time.After(8 * time.Second):
		t.Fatal("heartbeat did not hit a write deadline on the stalled TCP connection")
	}
	for name, ch := range map[string]<-chan struct{}{"upstream cancellation": upstreamClosed, "handler exit": done} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %s after heartbeat timed out", name)
		}
	}
	if g.totalInFlight() != 0 || !g.pool.Snapshot()[0].Healthy || hits.Load() != 1 {
		t.Fatal("heartbeat timeout must release the lease with no cooldown or retry")
	}
}

func TestSSETCPCompletesAfterIdleLongerThanWriteDeadline(t *testing.T) {
	for _, proto := range sseTCPProtocols {
		t.Run(proto.path, func(t *testing.T) {
			mock, _ := newMockQuick(t, "", func(send func(map[string]any), _ string) {
				send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": strings.Repeat("first part ", 64)}})
				time.Sleep(400 * time.Millisecond)
				send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "later part"}})
				completeTurn(send)
			})
			g := newTestGateway(t, mock.URL, "good_token", 1, nil)
			g.h.sseKeepaliveInterval = 200 * time.Millisecond
			srv, timedOut := startSSETCPServer(t, g.h, nil)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+proto.path, strings.NewReader(proto.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer qk_test_key")
			client := srv.Client()
			client.Timeout = 5 * time.Second
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			body := string(raw)
			if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(body, "later part") || !strings.Contains(body, proto.end) {
				t.Fatalf("incomplete SSE: %d, %v, %s", resp.StatusCode, err, body)
			}
			if !strings.Contains(body, ": keepalive") && !strings.Contains(body, "event: ping") {
				t.Fatalf("no heartbeat during slow inference: %s", body)
			}
			select {
			case err := <-timedOut:
				t.Fatalf("normal slow inference hit a write deadline: %v", err)
			default:
			}
		})
	}
}
