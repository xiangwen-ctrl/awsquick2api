package server

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

const sseWriteTimeout = 15 * time.Second

// sseWriter applies a fresh deadline to each frame, including its flush.
// Its caller serializes use with the protocol's write mutex and joins the
// keepalive goroutine before closing it.
type sseWriter struct {
	ctx        context.Context
	cancel     context.CancelFunc
	w          http.ResponseWriter
	controller *http.ResponseController
	started    bool
}

func newSSEWriter(ctx context.Context, w http.ResponseWriter) (*sseWriter, error) {
	controller := http.NewResponseController(w)
	// net/http supports deadlines directly. Wrappers must expose the original
	// writer through Unwrap or forward deadline and flush operations themselves.
	if err := controller.SetWriteDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &sseWriter{ctx: ctx, cancel: cancel, w: w, controller: controller}, nil
}

func (s *sseWriter) printf(format string, args ...any) {
	if s.ctx.Err() != nil {
		return
	}
	if err := s.controller.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil {
		s.cancel()
		return
	}
	s.started = true
	if _, err := fmt.Fprintf(s.w, format, args...); err != nil {
		s.cancel()
		return
	}
	if err := s.controller.Flush(); err != nil {
		s.cancel()
		return
	}
	// Leave idle time (including long upstream inference) outside the deadline.
	if err := s.controller.SetWriteDeadline(time.Time{}); err != nil {
		s.cancel()
	}
}

func (s *sseWriter) close() {
	// Bound net/http's final chunk write as well. On a failed frame, retain
	// the deadline that was already set for that write.
	if s.started && s.ctx.Err() == nil {
		_ = s.controller.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
	}
	s.cancel()
}
