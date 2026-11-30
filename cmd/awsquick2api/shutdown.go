package main

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/pool"
)

const (
	shutdownPersistenceBudget = 5 * time.Second
	shutdownFlushReserve      = 2 * time.Second
)

// shutdownHTTPHandler tracks work through the end of ServeHTTP, including
// deferred metering after the server has closed a canceled request's socket.
type shutdownHTTPHandler struct {
	next http.Handler

	mu       sync.Mutex
	stopping bool
	active   sync.WaitGroup
}

func (h *shutdownHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if h.stopping {
		h.mu.Unlock()
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	h.active.Add(1)
	h.mu.Unlock()

	defer h.active.Done()
	h.next.ServeHTTP(w, r)
}

func (h *shutdownHTTPHandler) flushOnShutdown(ctx context.Context, waitForWriters func(), credentials pool.CredentialStore, keys *apikeys.Store) {
	h.mu.Lock()
	h.stopping = true
	h.mu.Unlock()

	flushShutdownState(ctx, func() {
		waitForWriters()
		// Server.Close returns after closing sockets. Request handlers can
		// still be settling usage and releasing leases at that point.
		h.active.Wait()
	}, credentials, keys)
}

func flushShutdownState(ctx context.Context, waitForWriters func(), credentials pool.CredentialStore, keys *apikeys.Store) {
	settleCtx, cancel := context.WithTimeout(ctx, shutdownPersistenceBudget-shutdownFlushReserve)
	settled := waitForShutdownTasks(settleCtx, waitForWriters)
	cancel()
	settlementTimedOut := !settled && ctx.Err() == nil

	// The stores serialize their own writes. Start each flush independently so
	// a stalled credential retry or other disk write cannot block the others.
	flushed := waitForShutdownTasks(ctx,
		func() {
			for _, uid := range credentials.PendingUIDs() {
				if ctx.Err() != nil {
					return
				}
				_, _ = credentials.FlushPending(uid)
			}
			if remaining := len(credentials.PendingUIDs()); remaining > 0 {
				log.Printf("WARN: shutdown could not persist credentials for %d account(s)", remaining)
			}
		},
		func() {
			if err := keys.Flush(); err != nil {
				log.Printf("WARN: api keys flush on shutdown: %v", err)
			}
		},
		func() {
			if err := credentials.Pool.Flush(); err != nil {
				log.Printf("WARN: pool flush on shutdown: %v", err)
			}
		},
	)
	if settlementTimedOut {
		log.Printf("WARN: shutdown settlement timed out; attempted to flush already-settled state")
	}
	if !flushed {
		log.Printf("WARN: shutdown persistence timed out; pending credentials or usage may remain unsaved")
	}
}

func waitForShutdownTasks(ctx context.Context, tasks ...func()) bool {
	done := make(chan struct{}, len(tasks))
	for _, task := range tasks {
		go func() {
			defer func() { done <- struct{}{} }()
			if ctx.Err() == nil {
				task()
			}
		}()
	}
	for range tasks {
		select {
		case <-done:
		case <-ctx.Done():
			return false
		}
	}
	return ctx.Err() == nil
}
