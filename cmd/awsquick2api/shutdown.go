package main

import (
	"context"
	"net/http"
	"sync"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/pool"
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
