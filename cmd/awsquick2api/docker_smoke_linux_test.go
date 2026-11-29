package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/auth"
	"awsquick2api/internal/config"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/upstream"
)

// Run on Linux with a locally built image and Docker Compose available.
func TestDockerComposeDrainsSSEOnStop(t *testing.T) {
	image := os.Getenv("AWSQUICK_DOCKER_SMOKE_IMAGE")
	if image == "" {
		t.Skip("set AWSQUICK_DOCKER_SMOKE_IMAGE to a local image")
	}
	release := make(chan struct{})
	finishTurn := sync.OnceFunc(func() { close(release) })
	mock := newShutdownUpstream(t, release)
	defer mock.Close()
	defer finishTurn()

	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	cfg := config.Default()
	cfg.APIKey = "qk_shutdown_fixture"
	cfg.AdminKey = "qka_shutdown_fixture"
	cfg.Upstream.OIDCBase = mock.URL
	cfg.Upstream.DataPlaneURL = mock.URL
	cfg.Upstream.CallbackPort = reserveTCPPort(t)
	cfg.Schedule.QuotaRefreshEnabled = false
	cfg.Schedule.TokenRefreshEnabled = false
	cfg.Listen = fmt.Sprintf("127.0.0.1:%d", reserveTCPPort(t))
	cfg.Upstream.HeaderWaitSeconds = 0

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AnchorPaths(storage)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storage, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := auth.OpenOrCreateVault(cfg.EncryptionKeyFile(), "")
	if err != nil {
		t.Fatal(err)
	}
	account := &auth.Account{
		UID: "soc_shutdown_smoke", Provider: auth.ProviderSocial, Region: "us-east-1", Stage: "prod",
		TenantURL: mock.URL, AccessToken: "test-access", RefreshToken: "test-refresh",
		ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
	}
	if err := auth.SaveAccount(cfg.AuthDir, vault, account); err != nil {
		t.Fatal(err)
	}
	keys, err := apikeys.NewStore(cfg.APIKeysFile())
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := keys.Create(apikeys.CreateInput{Name: "shutdown smoke"})
	if err != nil {
		t.Fatal(err)
	}

	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 10001, 10001
		if err := filepath.WalkDir(storage, func(path string, _ os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Chown(path, uid, gid)
		}); err != nil {
			t.Fatal(err)
		}
	}

	name := "awsquick2api-smoke-" + strings.ToLower(auth.NewUUID())
	override := filepath.Join(root, "compose.smoke.yml")
	content := fmt.Sprintf(`services:
  awsquick2api:
    image: %q
    container_name: %q
    restart: "no"
    user: "%d:%d"
    network_mode: host
    ports: !reset []
    environment:
      AWSQUICK_LISTEN: %q
    volumes:
      - %q
`, image, name, uid, gid, cfg.Listen, storage+":/app/storage")
	if err := os.WriteFile(override, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	composeArgs := []string{"compose", "-p", name, "-f", "../../docker-compose.yml", "-f", override}
	compose := func(args ...string) ([]byte, error) {
		return exec.Command("docker", append(append([]string(nil), composeArgs...), args...)...).CombinedOutput()
	}
	t.Cleanup(func() {
		if out, err := compose("down", "--timeout", "0"); err != nil {
			t.Errorf("remove smoke test container: %v\n%s", err, out)
		}
	})
	if out, err := compose("up", "-d", "--pull", "never"); err != nil {
		t.Fatalf("start smoke test container: %v\n%s", err, out)
	}

	waitForTCP(t, cfg.Listen, true)
	client := &http.Client{Timeout: 40 * time.Second}
	base := "http://" + cfg.Listen
	request := func(path, bearer, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			defer resp.Body.Close()
			t.Fatalf("%s: want HTTP 200, got %d", path, resp.StatusCode)
		}
		return resp
	}

	login := request("/panel/api/login/start", cfg.AdminKey, `{"provider":"social"}`)
	var flow auth.LoginStatusView
	err = json.NewDecoder(login.Body).Decode(&flow)
	_ = login.Body.Close()
	if err != nil || flow.CallbackPort == 0 {
		t.Fatalf("callback listener did not start: %v", err)
	}
	callback := fmt.Sprintf("127.0.0.1:%d", flow.CallbackPort)
	waitForTCP(t, callback, true)

	sse := request("/v1/chat/completions", key, `{"model":"amazon-smart","stream":true,"messages":[{"role":"user","content":"hold for shutdown"}]}`)
	defer sse.Body.Close()

	stopped := make(chan error, 1)
	go func() {
		out, err := compose("stop")
		if err != nil {
			err = fmt.Errorf("compose stop: %w\n%s", err, out)
		}
		stopped <- err
	}()
	waitForTCP(t, cfg.Listen, false)
	// Stay in flight beyond Compose's built-in 10-second stop period.
	select {
	case err := <-stopped:
		t.Fatalf("container stopped with an active SSE request: %v", err)
	case <-time.After(11 * time.Second):
	}
	waitForTCP(t, callback, true)
	finishTurn()
	body, err := io.ReadAll(sse.Body)
	if err != nil || !strings.Contains(string(body), "finished after stop") || !strings.Contains(string(body), "data: [DONE]") {
		t.Fatalf("in-flight SSE did not drain: %v\n%s", err, body)
	}

	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("container did not exit after draining")
	}
	if out, err := exec.Command("docker", "inspect", "--format", "{{.State.ExitCode}}", name).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Fatalf("want clean container exit, got %q (%v)", out, err)
	}
	waitForTCP(t, callback, false)

	keys, err = apikeys.NewStore(cfg.APIKeysFile())
	if err != nil {
		t.Fatal(err)
	}
	if views := keys.List(); len(views) != 1 || views[0].TotalRequests != 1 || views[0].TotalTokens != 8 {
		t.Fatalf("scoped usage was not persisted after draining: %+v", views)
	}
	restored := pool.New(pool.Config{StateFile: cfg.StateFile()})
	restored.SyncAccounts([]*auth.Account{account})
	if views := restored.Snapshot(); len(views) != 1 || views[0].TotalTokens != 8 {
		t.Fatal("pool state was not persisted after draining")
	}
	if loaded, err := auth.LoadDir(cfg.AuthDir, vault); err != nil || len(loaded) != 1 || loaded[0].RefreshToken != account.RefreshToken {
		t.Fatalf("encrypted fixture credential could not be reloaded: %v", err)
	}
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitForTCP(t *testing.T, addr string, listening bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		conn, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
		if conn != nil {
			_ = conn.Close()
		}
		if (err == nil) == listening {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: want listening=%v, last dial error: %v", addr, listening, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func newShutdownUpstream(t *testing.T, release <-chan struct{}) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != auth.DefaultWSPath {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var event struct{ Payload struct{ Payload []byte } }
			if err := conn.ReadJSON(&event); err != nil {
				return
			}
			var message struct{ Type string }
			if json.Unmarshal(event.Payload.Payload, &message) == nil && message.Type == "user_message" {
				break
			}
		}

		send := func(typ string, payload map[string]any) {
			env, _ := json.Marshal(map[string]any{"type": typ, "payload": payload})
			wire, _ := json.Marshal(map[string][]byte{"payload": env})
			frame := upstream.EventStreamEncode(map[string]string{":event-type": "rawOutputEvent", ":message-type": "event"}, wire)
			_ = conn.WriteMessage(websocket.BinaryMessage, frame)
		}
		send("text_delta", map[string]any{"delta": strings.Repeat("started ", 60)})
		<-release
		send("text_delta", map[string]any{"delta": "finished after stop"})
		send("turn_usage", map[string]any{"input_tokens": 5, "output_tokens": 3})
		send("message_complete", map[string]any{"continuation_expected": false})
		send("turn_completed", nil)
	}))
}
