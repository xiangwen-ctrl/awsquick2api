package panel

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	"awsquick2api/internal/reqlog"
	"awsquick2api/internal/upstream"
)

func TestPanelV020ScopedKeysCRUDAndStrictIsolation(t *testing.T) {
	dir := t.TempDir()
	ks, err := apikeys.NewStore(filepath.Join(dir, "api-keys.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pn, _, _ := newHardeningPanel(t, func(c *Config) {
		c.APIKeys = ks
		c.UpstreamHealth = func() any {
			return map[string]any{"window_seconds": 300, "samples": 12, "degraded": true, "slow_percent": 40}
		}
	})
	host := "127.0.0.1:8045"

	// 1. List initially empty.
	w := doPanelReq(pn, http.MethodGet, "/panel/api/keys", host, "", testAdminKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"keys":[]`) {
		t.Fatalf("initial keys list: %d %s", w.Code, w.Body.String())
	}

	// 2. Create scoped key.
	w = doPanelReq(pn, http.MethodPost, "/panel/api/keys", host, "", testAdminKey, map[string]any{
		"name":               "Cherry Studio",
		"allowed_models":     []string{"amazon-smart", "amazon-fast"},
		"max_daily_requests": 50,
		"max_total_tokens":   100000,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create key: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		OK        bool            `json:"ok"`
		Key       apikeys.KeyView `json:"key"`
		Plaintext string          `json:"plaintext"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create resp: %v", err)
	}
	if !created.OK || created.Key.ID == "" || !strings.HasPrefix(created.Plaintext, "qk_") {
		t.Fatalf("unexpected create payload: %+v", created)
	}

	// 3. Scoped key MUST NEVER unlock /panel/api/* (strict isolation).
	for _, path := range []string{"/panel/api/overview", "/panel/api/keys"} {
		wIso := doPanelReq(pn, http.MethodGet, path, host, "", created.Plaintext, nil)
		if wIso.Code != http.StatusUnauthorized {
			t.Fatalf("scoped key accepted on %s: status=%d", path, wIso.Code)
		}
	}

	// 4. Overview surfaces upstream_health & scoped_keys_count.
	w = doPanelReq(pn, http.MethodGet, "/panel/api/overview", host, "", testAdminKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"scoped_keys_count":1`) || !strings.Contains(w.Body.String(), `"degraded":true`) {
		t.Fatalf("overview missing v0.2.0 fields: %s", w.Body.String())
	}

	// 5. Patch scoped key (rename + disable).
	w = doPanelReq(pn, http.MethodPatch, "/panel/api/keys/"+created.Key.ID, host, "", testAdminKey, map[string]any{
		"name":    "Cherry Updated",
		"enabled": false,
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"Cherry Updated"`) || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("patch key failed: %d %s", w.Code, w.Body.String())
	}

	// 6. Delete scoped key & confirm 404 on repeat.
	w = doPanelReq(pn, http.MethodDelete, "/panel/api/keys/"+created.Key.ID, host, "", testAdminKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("delete key failed: %d %s", w.Code, w.Body.String())
	}
	w = doPanelReq(pn, http.MethodDelete, "/panel/api/keys/"+created.Key.ID, host, "", testAdminKey, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("repeat delete want 404, got %d", w.Code)
	}
}

func TestPanelV020LogsExportZIPScrubbed(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, reqlog.RuntimeLogFile)
	rawSecretLine := "2026/06/01 12:00:00 WARN upstream failed Authorization: Bearer qk_supersecretvalue1234567890 access_token=\"tok_abc123456789\"\n"
	if err := os.WriteFile(logPath, []byte(rawSecretLine), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(logPath+".1", []byte("rotated safe log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "awsquick2api.log"), []byte("private-legacy-marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := reqlog.New("", false)
	defer rec.Close()
	_, _ = rec.Write([]byte("startup check Authorization: Bearer qka_adminsecretvalue987654321\n"))

	pn, _, _ := newHardeningPanel(t, func(c *Config) {
		c.ReqLog = rec
		c.LogFilePath = logPath
	})

	w := doPanelReq(pn, http.MethodGet, "/panel/api/logs/export", "127.0.0.1:8045", "", testAdminKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("logs export status=%d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("Content-Type = %q, want application/zip", ct)
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("invalid zip archive: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(b)
	}
	if _, ok := files["awsquick2api.log"]; !ok {
		t.Fatalf("zip missing awsquick2api.log: %v", files)
	}
	if !strings.Contains(files["awsquick2api.log.1"], "rotated safe log") {
		t.Fatalf("zip missing sanitized rotation: %v", files)
	}
	if _, ok := files["recent-runtime.log"]; !ok {
		t.Fatalf("zip missing recent-runtime.log: %v", files)
	}
	for name, content := range files {
		for _, forbidden := range []string{"qk_supersecretvalue1234567890", "tok_abc123456789", "qka_adminsecretvalue987654321", "private-legacy-marker"} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("zip entry %s leaked raw secret %q: %s", name, forbidden, content)
			}
		}
	}
}

func TestPanelV020PlaygroundEndpoint(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	sendAIDP := func(conn *websocket.Conn, env map[string]any) {
		inner, _ := json.Marshal(env)
		outer, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(inner)})
		frame := upstream.EventStreamEncode(map[string]string{
			":event-type":   "rawOutputEvent",
			":message-type": "event",
		}, outer)
		_ = conn.WriteMessage(websocket.BinaryMessage, frame)
	}

	mockAWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != auth.DefaultWSPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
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
			payload, _ := msg["payload"].(map[string]any)
			prompt, _ := payload["text"].(string)
			if strings.Contains(prompt, "hold playground") {
				close(started)
				<-finish
			}
			sendAIDP(conn, map[string]any{"type": "thinking_delta", "payload": map[string]any{"delta": "checking"}})
			sendAIDP(conn, map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "Playground OK!"}})
			sendAIDP(conn, map[string]any{"type": "turn_usage", "payload": map[string]any{"input_tokens": 11, "output_tokens": 4, "resolved_model_id": "claude-sonnet-4-6"}})
			sendAIDP(conn, map[string]any{"type": "message_complete", "payload": map[string]any{"continuation_expected": false}})
			sendAIDP(conn, map[string]any{"type": "turn_completed", "payload": map[string]any{}})
			return
		}
	}))
	defer mockAWS.Close()
	defer unblock()

	cfg := config.Default()
	cfg.APIKey = "qk_pg_test"
	cfg.AdminKey = testAdminKey
	cfg.Upstream.OIDCBase = mockAWS.URL
	cfg.Upstream.DataPlaneURL = mockAWS.URL
	cfg.Features.StrictPrivacyDLP = false

	p := pool.New(pool.Config{MaxInFlight: 2})
	p.AddOrUpdate(&auth.Account{
		UID:           "soc_pg_1",
		Email:         "pg@example.com",
		Provider:      auth.ProviderSocial,
		Stage:         "prod",
		Region:        "us-east-1",
		TenantURL:     mockAWS.URL,
		WSHost:        "ws://" + strings.TrimPrefix(mockAWS.URL, "http://"),
		TokenEndpoint: mockAWS.URL + "/token",
		AccessToken:   "good_tok",
		RefreshToken:  "ref_tok",
		ExpiresAt:     time.Now().Add(time.Hour).UnixMilli(),
		DeviceID:      auth.NewUUID(),
	})

	pn := New(Config{
		Pool:       p,
		Upstream:   upstream.NewClient(cfg.Upstream, nil),
		Live:       config.NewLiveHolder(cfg),
		ListenAddr: "127.0.0.1:8045",
	})
	host := "127.0.0.1:8045"

	// Empty prompt -> 400.
	w := doPanelReq(pn, http.MethodPost, "/panel/api/playground", host, "", testAdminKey, map[string]any{"prompt": "   "})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty prompt want 400, got %d", w.Code)
	}

	// Over 4000 runes -> 400.
	w = doPanelReq(pn, http.MethodPost, "/panel/api/playground", host, "", testAdminKey, map[string]any{"prompt": strings.Repeat("a", 4001)})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized prompt want 400, got %d", w.Code)
	}

	// Valid prompt -> 200 with reply, reasoning, actual_model, tokens.
	w = doPanelReq(pn, http.MethodPost, "/panel/api/playground", host, "", testAdminKey, map[string]any{
		"model":      "amazon-smart",
		"effort":     "low",
		"prompt":     "ping",
		"web_search": true,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("playground call failed: %d %s", w.Code, w.Body.String())
	}
	var res map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res["ok"] != true || res["text"] != "Playground OK!" || res["reasoning"] != "checking" || res["actual_model"] != "claude-sonnet-4-6" || res["total_tokens"] != float64(15) {
		t.Fatalf("unexpected playground response: %v", res)
	}

	const uid = "soc_pg_1"
	account := p.AuthByUID(uid)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- doPanelReq(pn, http.MethodPost, "/panel/api/playground", host, "", testAdminKey, map[string]any{
			"model": "amazon-smart", "prompt": "hold playground",
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Playground request did not reach upstream")
	}
	p.Remove(uid)
	p.AddOrUpdate(account)
	current, err := p.AcquireWith(t.Context(), pool.AcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer current.Release()
	unblock()
	select {
	case w := <-done:
		if w.Code != http.StatusOK {
			t.Fatalf("old Playground response = %d, want 200: %s", w.Code, w.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old Playground request did not finish")
	}
	if view := p.Snapshot()[0]; view.TotalReqs != 0 || view.TotalTokens != 0 || view.InFlight != 1 {
		t.Fatalf("old Playground success affected replacement: %+v", view)
	}
}

func TestLogsExportExcludesLegacyRuntimeFiles(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "awsquick2api.log")
	for _, path := range []string{legacyPath, legacyPath + ".1"} {
		if err := os.WriteFile(path, []byte("private-legacy-body-marker u1@example.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rec := reqlog.New("", false)
	defer rec.Close()
	_, _ = rec.Write([]byte("current safe runtime event\n"))
	pn, _, _ := newHardeningPanel(t, func(c *Config) {
		c.ReqLog = rec
		c.LogFilePath = legacyPath
	})
	w := doPanelReq(pn, http.MethodGet, "/panel/api/logs/export", "127.0.0.1:8045", "", testAdminKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("export status %d: %s", w.Code, w.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != "recent-runtime.log" {
		t.Fatalf("ZIP includes legacy logs: %v", zr.File)
	}
	for _, path := range []string{legacyPath, legacyPath + ".1"} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("legacy file should remain for manual handling: %v", err)
		}
	}
}

func TestRequestsResolvesAccountDetailsOnlyForAdmin(t *testing.T) {
	refs, err := reqlog.OpenAccountRefs(filepath.Join(t.TempDir(), reqlog.AccountKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	rec := reqlog.New("", false)
	defer rec.Close()
	keys, err := apikeys.NewStore(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := keys.Create(apikeys.CreateInput{Name: "current scoped key"})
	if err != nil {
		t.Fatal(err)
	}
	const uid = "soc_panel_example_com_a123"
	ref := refs.Ref(uid)
	rec.Record(reqlog.Entry{ID: reqlog.NewRequestID(), Status: 200, AccountRef: ref, KeyID: key.ID})
	pn, _, accounts := newHardeningPanel(t, func(c *Config) {
		c.ReqLog = rec
		c.AccountRefs = refs
		c.APIKeys = keys
	})
	account := &auth.Account{UID: uid, Email: "panel@example.com", CustomName: "<script>panel</script>"}
	accounts.AddOrUpdate(account)
	for _, route := range []string{"/panel/api/requests", "/panel/api/logs/export"} {
		for _, tc := range []struct {
			host, origin, key string
			status            int
		}{
			{"127.0.0.1:8045", "", "qk_inference_only_key", http.StatusUnauthorized},
			{"127.0.0.1:8045", "https://cross.example", testAdminKey, http.StatusForbidden},
			{"untrusted.example", "", testAdminKey, http.StatusForbidden},
		} {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			req.Host = tc.host
			req.Header.Set("Authorization", "Bearer "+tc.key)
			req.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			pn.ServeHTTP(w, req)
			if w.Code != tc.status || w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), ref) {
				t.Fatalf("%s leaked information or admitted a forbidden request: %d %s", route, w.Code, w.Body.String())
			}
		}
	}
	read := func() map[string]any {
		t.Helper()
		w := doPanelReq(pn, http.MethodGet, "/panel/api/requests", "127.0.0.1:8045", "", testAdminKey, nil)
		var result struct{ Requests []map[string]any }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Requests) != 1 {
			t.Fatalf("bad panel request list: %d %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), uid) || w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("raw UID or incorrect response type: %s", w.Body.String())
		}
		return result.Requests[0]
	}
	if row := read(); row["account_ref"] != ref || row["account_label"] != account.CustomName || row["key_name"] != key.Name {
		t.Fatalf("missing display association: %v", row)
	}
	accounts.Remove(uid)
	if row := read(); row["account_ref"] != ref || row["account_label"] != nil {
		t.Fatalf("deleted account should retain its reference: %v", row)
	}
	account.CustomName = "current account name"
	accounts.AddOrUpdate(account)
	if row := read(); row["account_ref"] != ref || row["account_label"] != account.CustomName {
		t.Fatalf("same UID was not associated after re-add: %v", row)
	}
}
