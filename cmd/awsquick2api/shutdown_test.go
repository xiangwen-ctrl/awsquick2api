package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/auth"
	"awsquick2api/internal/pool"
)

func TestShutdownFlushPersistsSettledStateWithStuckRequest(t *testing.T) {
	root := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		keyPath := filepath.Join(root, "api-keys.json")
		keys, err := apikeys.NewStore(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		key, _, err := keys.Create(apikeys.CreateInput{Name: "settled request fixture"})
		if err != nil {
			t.Fatal(err)
		}
		keys.RecordUsage(key.ID, 8)

		statePath := filepath.Join(root, "state.json")
		p := pool.New(pool.Config{StateFile: statePath})
		vault, err := auth.NewVaultFromKey(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		credentials := pool.CredentialStore{Pool: p, Dir: filepath.Join(root, "auths"), Vault: vault}
		account := &auth.Account{UID: "shutdown-fixture", Provider: auth.ProviderSocial, RefreshToken: "fixture-original"}
		if saved, err := credentials.Put(account, false, false); err != nil || !saved {
			t.Fatalf("write fixture credential: saved=%t, err=%v", saved, err)
		}
		p.MarkSuccess(account.UID, 8)
		rotated, version := p.CredentialSnapshot(account.UID)
		rotated.RefreshToken = "fixture-rotated"
		blocked := credentials
		blocked.Dir = filepath.Join(credentials.Dir, account.UID+".json")
		if updated, err := blocked.CommitRefresh(account.UID, version, rotated); updated == nil || err == nil {
			t.Fatalf("expected pending credential after fixture write failure: %v", err)
		}

		started, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
		defer close(release)
		h := &shutdownHTTPHandler{next: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			defer close(returned)
			close(started)
			<-r.Context().Done()
			<-release
		})}
		reqCtx, cancelRequest := context.WithCancel(t.Context())
		defer cancelRequest()
		req := httptest.NewRequestWithContext(reqCtx, http.MethodGet, "/healthz", nil)
		go h.ServeHTTP(httptest.NewRecorder(), req)
		<-started
		cancelRequest()

		const budget = 5 * time.Second
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		start := time.Now()
		h.flushOnShutdown(ctx, func() {}, credentials, keys)
		if elapsed := time.Since(start); elapsed >= budget {
			t.Errorf("stuck request consumed the flush budget: %s", elapsed)
		}
		select {
		case <-returned:
			t.Fatal("request must still be blocked when shutdown returns")
		default:
		}

		reloadedKeys, err := apikeys.NewStore(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if view := reloadedKeys.List()[0]; view.TotalRequests != 1 || view.TotalTokens != 8 {
			t.Errorf("settled key usage was lost: requests=%d tokens=%d", view.TotalRequests, view.TotalTokens)
		}
		reloadedPool := pool.New(pool.Config{StateFile: statePath})
		reloadedPool.SyncAccounts([]*auth.Account{account})
		if view := reloadedPool.Snapshot()[0]; view.TotalReqs != 1 || view.TotalTokens != 8 {
			t.Errorf("settled pool usage was lost: requests=%d tokens=%d", view.TotalReqs, view.TotalTokens)
		}
		loaded, err := auth.LoadDir(credentials.Dir, vault)
		if err != nil || len(loaded) != 1 || loaded[0].RefreshToken != rotated.RefreshToken {
			t.Errorf("rotated credential was not persisted: %v", err)
		}
	})
}

func TestShutdownTasksShareRemainingBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		stalled, quick := make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithTimeout(t.Context(), shutdownFlushReserve)
		defer cancel()

		start := time.Now()
		completed := waitForShutdownTasks(ctx, func() {
			close(stalled)
			<-release
		}, func() {
			close(quick)
		})
		if completed || time.Since(start) != shutdownFlushReserve {
			t.Fatalf("wait completed=%t after %v, want timeout after %v", completed, time.Since(start), shutdownFlushReserve)
		}
		select {
		case <-stalled:
		default:
			t.Fatal("stalled write did not start")
		}
		select {
		case <-quick:
		default:
			t.Fatal("a stalled write prevented another task from running")
		}
	})
}

func TestShutdownFlushWaitsForCanceledRequestSettlement(t *testing.T) {
	root := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		keyPath := filepath.Join(root, "api-keys.json")
		keys, err := apikeys.NewStore(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		_, plain, err := keys.Create(apikeys.CreateInput{Name: "shutdown fixture"})
		if err != nil {
			t.Fatal(err)
		}
		reservation, denied := keys.Reserve(keys.Authenticate(plain).Key, nil, nil)
		if reservation == nil {
			t.Fatalf("could not reserve scoped usage: %d", denied.DeniedStatus)
		}

		statePath := filepath.Join(root, "state.json")
		p := pool.New(pool.Config{StateFile: statePath})
		account := &auth.Account{UID: "shutdown-fixture"}
		p.SyncAccounts([]*auth.Account{account})
		lease, err := p.Acquire(t.Context(), "", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}

		started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		settle := sync.OnceFunc(func() { close(release) })
		defer settle()
		h := &shutdownHTTPHandler{next: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			defer lease.Release()
			defer reservation.Finish(true, 8)
			close(started)
			<-r.Context().Done()
			close(canceled)
			// Hold the accounting work past the point where Server.Close has
			// closed the connection and shutdown is ready to flush.
			<-release
			lease.MarkSuccess(8)
		})}
		reqCtx, cancelRequest := context.WithCancel(t.Context())
		defer cancelRequest()
		req := httptest.NewRequestWithContext(reqCtx, http.MethodPost, "/v1/chat/completions", nil)
		go h.ServeHTTP(httptest.NewRecorder(), req)
		<-started
		cancelRequest()
		<-canceled

		flushCtx, cancelFlush := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelFlush()
		flushed := make(chan struct{})
		go func() {
			defer close(flushed)
			h.flushOnShutdown(flushCtx, func() {}, pool.CredentialStore{Pool: p}, keys)
		}()
		synctest.Wait()
		select {
		case <-flushed:
			t.Fatal("final flush returned before the canceled request settled")
		default:
		}

		late := httptest.NewRecorder()
		h.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if late.Code != http.StatusServiceUnavailable {
			t.Fatalf("late request status = %d, want 503", late.Code)
		}

		settle()
		<-flushed
		reloadedKeys, err := apikeys.NewStore(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if view := reloadedKeys.List()[0]; view.TotalRequests != 1 || view.TotalTokens != 8 {
			t.Fatalf("last scoped usage was not persisted: requests=%d tokens=%d", view.TotalRequests, view.TotalTokens)
		}
		reloadedPool := pool.New(pool.Config{StateFile: statePath})
		reloadedPool.SyncAccounts([]*auth.Account{account})
		if view := reloadedPool.Snapshot()[0]; view.TotalReqs != 1 || view.TotalTokens != 8 {
			t.Fatalf("last pool usage was not persisted: requests=%d tokens=%d", view.TotalReqs, view.TotalTokens)
		}
	})
}
