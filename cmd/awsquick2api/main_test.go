package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/auth"
	"awsquick2api/internal/config"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/reqlog"
)

func TestDisplayHostAndMaskKey(t *testing.T) {
	if got := displayHost(":18090"); got != "127.0.0.1:18090" {
		t.Fatalf("displayHost(:18090) = %q", got)
	}
	if got := displayHost("0.0.0.0:18090"); got != "127.0.0.1:18090" {
		t.Fatalf("displayHost(0.0.0.0:18090) = %q", got)
	}
	if got := displayHost("127.0.0.1:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("displayHost(127.0.0.1:8080) = %q", got)
	}
	if got := maskKey(""); got != "<empty>" {
		t.Fatalf("maskKey empty = %q", got)
	}
	if got := maskKey("short"); got != "****" {
		t.Fatalf("maskKey short = %q", got)
	}
	if got := maskKey("qk_0123456789abcdef"); got != "qk_01...cdef" {
		t.Fatalf("maskKey long = %q", got)
	}
}

func TestInsecureKeyWarning(t *testing.T) {
	if w := insecureKeyWarning("127.0.0.1:18090", "", ""); w != "" {
		t.Fatalf("loopback should not warn: %q", w)
	}
	if w := insecureKeyWarning("localhost:18090", "", ""); w != "" {
		t.Fatalf("localhost should not warn: %q", w)
	}
	if w := insecureKeyWarning("0.0.0.0:18090", "", "strong_admin"); w == "" {
		t.Fatal("non-loopback empty api_key should warn")
	}
	if w := insecureKeyWarning("0.0.0.0:18090", "strong_api", "replace_with_your_admin_key"); w == "" {
		t.Fatal("non-loopback default admin_key should warn")
	}
	if w := insecureKeyWarning("0.0.0.0:18090", "strong_api", "strong_admin"); w != "" {
		t.Fatalf("strong keys should not warn: %q", w)
	}
}

func TestBestEffortLogWriterScrubsCredentials(t *testing.T) {
	var buf bytes.Buffer
	w := &bestEffortLogWriter{writers: []io.Writer{&buf}}
	line := "proxy failed: http://alice:superpass@proxy.local:8080 key=qka_0123456789abcdef\n"
	if _, err := w.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "superpass") || strings.Contains(out, "qka_0123456789abcdef") {
		t.Fatalf("credentials leaked through log writer: %q", out)
	}
}

func TestAnchorRelativePaths(t *testing.T) {
	base := t.TempDir()
	cfg := config.Default()
	cfg.AuthDir = "./auths"
	cfg.DataDir = "data"
	anchorRelativePaths(cfg, base)
	if cfg.AuthDir != filepath.Join(base, "auths") {
		t.Fatalf("AuthDir = %q, want %q", cfg.AuthDir, filepath.Join(base, "auths"))
	}
	if cfg.DataDir != filepath.Join(base, "data") {
		t.Fatalf("DataDir = %q, want %q", cfg.DataDir, filepath.Join(base, "data"))
	}
}

func TestImportEncryptedAccountsValidatesEndpoints(t *testing.T) {
	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	vault, err := auth.OpenOrCreateVault(filepath.Join(dir, "encryption.key"), "")
	if err != nil {
		t.Fatal(err)
	}

	good := &auth.Account{
		UID:          "soc_cli_good_1",
		Email:        "good@example.com",
		Provider:     auth.ProviderSocial,
		Stage:        "prod",
		Region:       "us-east-1",
		TenantURL:    "https://cell001.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev",
		WSHost:       "cell001.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev",
		WSPath:       auth.DefaultWSPath,
		AccessToken:  "acc_1",
		RefreshToken: "ref_1",
	}
	poisoned := good.Clone()
	poisoned.UID = "soc_cli_evil_2"
	poisoned.WSHost = "ws://evil.example.com"

	// A bundle containing a tampered endpoint must fail cleanly and persist nothing.
	if _, _, err := importEncryptedAccounts(authDir, vault, []*auth.Account{good.Clone(), poisoned}, false); err == nil {
		t.Fatal("expected endpoint validation error for tampered bundle")
	}
	if loaded, _ := auth.LoadDir(authDir, vault); len(loaded) != 0 {
		t.Fatalf("tampered bundle must not persist any accounts, got %d", len(loaded))
	}

	// Valid bundle imports cleanly and skips existing when overwrite=false.
	imp, skip, err := importEncryptedAccounts(authDir, vault, []*auth.Account{good.Clone()}, false)
	if err != nil || imp != 1 || skip != 0 {
		t.Fatalf("valid import = (%d, %d, %v), want (1, 0, nil)", imp, skip, err)
	}
	imp, skip, err = importEncryptedAccounts(authDir, vault, []*auth.Account{good.Clone()}, false)
	if err != nil || imp != 0 || skip != 1 {
		t.Fatalf("duplicate import = (%d, %d, %v), want (0, 1, nil)", imp, skip, err)
	}
}

func TestFormatStartupErrorDialogScrubsCredentials(t *testing.T) {
	err := errors.New("connect http://alice:superSecret99@proxy.local:8080 failed with key qk_my-secret-key-1234")
	msg := formatStartupErrorDialog(err, "/opt/awsquick2api/data/awsquick2api.log")
	if strings.Contains(msg, "superSecret99") || strings.Contains(msg, "my-secret-key-1234") {
		t.Fatalf("dialog message leaked credentials: %q", msg)
	}
	if !strings.Contains(msg, "/opt/awsquick2api/data/awsquick2api.log") {
		t.Fatalf("dialog message missing log hint: %q", msg)
	}
}

func TestFatalLogPersistsBeforeFileLogClose(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "awsquick2api.log")
	fileLog, err := reqlog.NewRotatingFileWriter(logPath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	prev := log.Writer()
	log.SetOutput(&bestEffortLogWriter{writers: []io.Writer{fileLog}})
	defer log.SetOutput(prev)

	log.Printf("FATAL: %s", reqlog.ScrubCredentials("listen failed: http://u:pwSecret123@proxy:8080"))
	_ = fileLog.Close()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "FATAL:") {
		t.Fatalf("FATAL line missing from log file: %q", text)
	}
	if strings.Contains(text, "pwSecret123") {
		t.Fatalf("FATAL line leaked credential: %q", text)
	}
}

func TestLoadConfigOrEnvDefaultsAppliesEnvWhenFileMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	wantAuth := filepath.Join(t.TempDir(), "custom-auths")
	wantData := filepath.Join(t.TempDir(), "custom-data")
	t.Setenv("AWSQUICK_AUTH_DIR", wantAuth)
	t.Setenv("AWSQUICK_DATA_DIR", wantData)

	cfg, err := loadConfigOrEnvDefaults(missing)
	if err != nil {
		t.Fatalf("loadConfigOrEnvDefaults failed: %v", err)
	}
	if cfg.AuthDir != wantAuth || cfg.DataDir != wantData {
		t.Fatalf("got auth=%q data=%q, want auth=%q data=%q", cfg.AuthDir, cfg.DataDir, wantAuth, wantData)
	}
}

func TestFlushShutdownStateRetriesRotatedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name    string
		recover bool
	}{
		{"storage recovers", true},
		{"storage remains blocked", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			vault, err := auth.OpenOrCreateVault(filepath.Join(root, "encryption.key"), "")
			if err != nil {
				t.Fatal(err)
			}
			stateFile := filepath.Join(root, "state.json")
			store := pool.CredentialStore{Pool: pool.New(pool.Config{StateFile: stateFile}), Dir: filepath.Join(root, "auths"), Vault: vault}
			keys, err := apikeys.NewStore("")
			if err != nil {
				t.Fatal(err)
			}
			account := &auth.Account{
				UID: "soc_shutdown", Provider: auth.ProviderSocial,
				AccessToken: "original-access", RefreshToken: "original-refresh",
			}
			if saved, err := store.Put(account, false, false); err != nil || !saved {
				t.Fatalf("initial credential write: %v", err)
			}

			credentialPath := filepath.Join(store.Dir, account.UID+".json")
			backupPath := credentialPath + ".bak"
			if err := os.Rename(credentialPath, backupPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(credentialPath, 0o700); err != nil {
				t.Fatal(err)
			}
			restore := func() {
				t.Helper()
				if err := os.Remove(credentialPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(backupPath, credentialPath); err != nil {
					t.Fatal(err)
				}
			}

			rotated, version := store.Pool.CredentialSnapshot(account.UID)
			rotated.AccessToken, rotated.RefreshToken = "rotated-access", "rotated-refresh"
			if saved, err := store.CommitRefresh(account.UID, version, rotated); err == nil || saved == nil {
				t.Fatalf("expected failed write of a successful refresh: %v", err)
			}
			if current := store.Pool.AuthByUID(account.UID); current.RefreshToken != rotated.RefreshToken || len(store.PendingUIDs()) != 1 {
				t.Fatal("rotation was not retained in memory for retry")
			}
			if tc.recover {
				restore()
			}

			var logs bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(prev) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			flushShutdownState(ctx, func() {}, store, keys)

			wantPending, wantAccess, wantRefresh := 0, rotated.AccessToken, rotated.RefreshToken
			if !tc.recover {
				wantPending, wantAccess, wantRefresh = 1, account.AccessToken, account.RefreshToken
				restore()
			}
			if got := len(store.PendingUIDs()); got != wantPending {
				t.Errorf("pending credentials = %d, want %d", got, wantPending)
			}
			if got := strings.Contains(logs.String(), "could not persist credentials for 1 account(s)"); got != !tc.recover {
				t.Errorf("unexpected shutdown credential report: %s", logs.String())
			}
			loaded, err := auth.LoadDir(store.Dir, vault)
			if err != nil || len(loaded) != 1 || loaded[0].AccessToken != wantAccess || loaded[0].RefreshToken != wantRefresh {
				t.Fatalf("reload after shutdown did not find the expected credentials: %v", err)
			}
			for _, name := range []string{credentialPath, stateFile} {
				raw, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				for _, token := range []string{account.AccessToken, account.RefreshToken, rotated.AccessToken, rotated.RefreshToken} {
					if bytes.Contains(raw, []byte(token)) || strings.Contains(logs.String(), token) {
						t.Fatal("credential leaked to disk or log")
					}
				}
			}
		})
	}
}

func TestFlushShutdownStateHasDeadline(t *testing.T) {
	vault, err := auth.NewVaultFromKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := pool.CredentialStore{Pool: pool.New(pool.Config{}), Dir: t.TempDir(), Vault: vault}
	account := &auth.Account{UID: "pending", Provider: auth.ProviderSocial}
	if saved, err := store.Put(account, false, false); err != nil || !saved {
		t.Fatalf("initial credential write: %v", err)
	}
	blocked := store
	blocked.Dir = filepath.Join(store.Dir, account.UID+".json")
	rotated, version := store.Pool.CredentialSnapshot(account.UID)
	rotated.RefreshToken = "rotated-refresh"
	if saved, err := blocked.CommitRefresh(account.UID, version, rotated); err == nil || saved == nil {
		t.Fatalf("expected pending credentials after disk error: %v", err)
	}

	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		prev := log.Writer()
		log.SetOutput(&logs)
		defer log.SetOutput(prev)

		keys, err := apikeys.NewStore("")
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		timer := time.AfterFunc(2*time.Second, unblock)
		defer timer.Stop()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		start := time.Now()
		flushShutdownState(ctx, func() { <-release }, store, keys)
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("shutdown returned in %s, want the one-second timeout", elapsed)
		}
		if !strings.Contains(logs.String(), "shutdown persistence timed out") ||
			!strings.Contains(logs.String(), "could not persist credentials for 1 account(s)") {
			t.Errorf("missing shutdown timeout or pending count: %s", logs.String())
		}
		unblock()
		synctest.Wait()
		if len(store.PendingUIDs()) != 1 {
			t.Error("a writer unblocked after the deadline started another credential write")
		}
	})
}
