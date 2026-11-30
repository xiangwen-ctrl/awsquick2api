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
