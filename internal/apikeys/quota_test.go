package apikeys

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"awsquick2api/internal/safefile"
)

func newQuotaTestStore(t *testing.T, path string, daily, tokens int64) (*Store, *KeyView) {
	t.Helper()
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	_, plain, err := s.Create(CreateInput{Name: "quota", MaxDailyRequests: daily, MaxTotalTokens: tokens})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Authenticate(plain).Key
}

func reserveQuota(t *testing.T, s *Store, key *KeyView, estimate int64) *Reservation {
	t.Helper()
	r, denied := s.Reserve(key, nil, func() int64 { return estimate })
	if r == nil || denied.DeniedStatus != 0 {
		t.Fatalf("reserve %d failed: %+v", estimate, denied)
	}
	return r
}

func assertQuotaDenied(t *testing.T, s *Store, key *KeyView, estimate int64, status int, message string) {
	t.Helper()
	r, denied := s.Reserve(key, nil, func() int64 { return estimate })
	if r != nil || denied.DeniedStatus != status || denied.DeniedMessage != message {
		t.Fatalf("reserve %d: %v %+v, want %d %q", estimate, r, denied, status, message)
	}
}

func TestQuotaTokenReservationsAndSoftLimit(t *testing.T) {
	const tokenDenial = "API key total token limit exceeded"
	t.Run("released difference and final independent request", func(t *testing.T) {
		s, key := newQuotaTestStore(t, "", 0, 100)
		first := reserveQuota(t, s, key, 60)
		assertQuotaDenied(t, s, key, 60, 429, tokenDenial)
		first.Finish(true, 40)
		second := reserveQuota(t, s, key, 60)
		second.Finish(true, 55)
		// The final request can take exclusive ownership of the last five tokens.
		last := reserveQuota(t, s, key, 60)
		assertQuotaDenied(t, s, key, 1, 429, tokenDenial)
		last.Finish(true, 8)
		if got := s.List()[0].TotalTokens; got != 103 {
			t.Fatalf("known usage = %d, want 103", got)
		}
		assertQuotaDenied(t, s, key, 1, 429, tokenDenial)
	})

	t.Run("known usage raises the reservation before completion", func(t *testing.T) {
		s, key := newQuotaTestStore(t, "", 0, 100)
		first := reserveQuota(t, s, key, 50)
		first.Observe(70)
		first.Observe(60)
		assertQuotaDenied(t, s, key, 31, 429, tokenDenial)
		second := reserveQuota(t, s, key, 30)
		first.Finish(true, 70)
		second.Finish(true, 60)
		if got := s.List()[0].TotalTokens; got != 130 {
			t.Fatalf("soft limit must preserve actual usage, got %d", got)
		}
		assertQuotaDenied(t, s, key, 1, 429, tokenDenial)
	})

	t.Run("estimate and usage cannot wrap after concurrent upgrades", func(t *testing.T) {
		s, key := newQuotaTestStore(t, "", 0, math.MaxInt64)
		first := reserveQuota(t, s, key, 1)
		second := reserveQuota(t, s, key, 1)
		first.Observe(math.MaxInt64)
		second.Observe(math.MaxInt64)
		assertQuotaDenied(t, s, key, 1, 429, tokenDenial)
		first.Finish(false, math.MaxInt64)
		second.Finish(false, math.MaxInt64)
		if got := s.List()[0].TotalTokens; got != math.MaxInt64 {
			t.Fatalf("overflowed token counter: %d", got)
		}
	})
}

func TestQuotaReservationFinalizesOnce(t *testing.T) {
	s, key := newQuotaTestStore(t, "", 2, 100)
	r := reserveQuota(t, s, key, 20)
	start := make(chan struct{})
	var done sync.WaitGroup
	for range 8 {
		done.Go(func() {
			<-start
			r.Finish(true, 7)
		})
	}
	close(start)
	done.Wait()
	r.Finish(false, 0)
	if got := s.List()[0]; got.TotalRequests != 1 || got.DailyRequests != 1 || got.TotalTokens != 7 {
		t.Fatalf("duplicate settlement changed usage: %+v", got)
	}

	released := reserveQuota(t, s, key, 20)
	start = make(chan struct{})
	for range 8 {
		done.Go(func() {
			<-start
			released.Finish(false, 0)
		})
	}
	close(start)
	done.Wait()
	released.Observe(100)
	released.Finish(true, 20)

	next := reserveQuota(t, s, key, 20)
	assertQuotaDenied(t, s, key, 20, 429, "API key daily request limit exceeded")
	next.Finish(true, -5)
	if got := s.List()[0]; got.TotalRequests != 2 || got.DailyRequests != 2 || got.TotalTokens != 7 {
		t.Fatalf("duplicate release or negative usage changed counters: %+v", got)
	}
}

func TestQuotaRespectsLiveKeyConfiguration(t *testing.T) {
	s, key := newQuotaTestStore(t, "", 0, 0)
	r := reserveQuota(t, s, key, 1)
	limit := int64(50)
	if _, err := s.Update(key.ID, UpdatePatch{MaxTotalTokens: &limit}); err != nil {
		t.Fatal(err)
	}
	assertQuotaDenied(t, s, key, 1, 429, "API key total token limit exceeded")
	r.Finish(true, 3)

	disable := false
	if _, err := s.Update(key.ID, UpdatePatch{Enabled: &disable}); err != nil {
		t.Fatal(err)
	}
	assertQuotaDenied(t, s, key, 1, 401, "API key is disabled")
	enable := true
	expiry := int64(1)
	if _, err := s.Update(key.ID, UpdatePatch{Enabled: &enable, ExpiresAt: &expiry}); err != nil {
		t.Fatal(err)
	}
	assertQuotaDenied(t, s, key, 1, 401, "API key has expired")
	expiry = 0
	models := []string{"amazon-fast"}
	if _, err := s.Update(key.ID, UpdatePatch{AllowedModels: &models, ExpiresAt: &expiry}); err != nil {
		t.Fatal(err)
	}
	if r, denied := s.Reserve(key, []string{"amazon-smart"}, func() int64 { return 1 }); r != nil || denied.DeniedStatus != 403 {
		t.Fatalf("stale model permission used: %v %+v", r, denied)
	}
	late, denied := s.Reserve(key, []string{"amazon-fast"}, func() int64 { return 1 })
	if late == nil || denied.DeniedStatus != 0 {
		t.Fatalf("allowed model could not reserve: %+v", denied)
	}
	if err := s.Delete(key.ID); err != nil {
		t.Fatal(err)
	}
	// Force reuse of the ID to exercise the lifetime check independently of ID generation.
	s.mu.Lock()
	s.byID[key.ID] = &KeyRecord{ID: key.ID, Name: "replacement", Enabled: true}
	s.mu.Unlock()
	late.Finish(true, 9)
	if got := s.List()[0]; got.TotalRequests != 0 || got.TotalTokens != 0 {
		t.Fatalf("old reservation charged the replacement: %+v", got)
	}
	assertQuotaDenied(t, s, key, 1, 401, "Invalid or missing API key")
}

func TestQuotaReservationAcrossUTCMidnight(t *testing.T) {
	for _, complete := range []bool{false, true} {
		name := "released"
		if complete {
			name = "settled"
		}
		t.Run(name, func(t *testing.T) {
			s, key := newQuotaTestStore(t, "", 1, 100)
			before := time.Date(2026, 6, 15, 23, 59, 59, 0, time.UTC)
			var clock atomic.Int64
			clock.Store(before.UnixMilli())
			s.now = func() time.Time { return time.UnixMilli(clock.Load()) }
			old := reserveQuota(t, s, key, 60)
			clock.Store(before.Add(2 * time.Second).UnixMilli())
			assertQuotaDenied(t, s, key, 1, 429, "API key daily request limit exceeded")
			daily := int64(2)
			if _, err := s.Update(key.ID, UpdatePatch{MaxDailyRequests: &daily}); err != nil {
				t.Fatal(err)
			}
			assertQuotaDenied(t, s, key, 60, 429, "API key total token limit exceeded")
			newDay := reserveQuota(t, s, key, 40)
			newDay.Finish(true, 40)
			wantRequests, wantTokens := int64(1), int64(40)
			if complete {
				old.Finish(true, 30)
				wantRequests, wantTokens = 2, 70
				assertQuotaDenied(t, s, key, 1, 429, "API key daily request limit exceeded")
			} else {
				old.Finish(false, 0)
				reserveQuota(t, s, key, 60).Finish(false, 0)
			}
			if got := s.List()[0]; got.DailyDate != "2026-06-16" || got.DailyRequests != wantRequests ||
				got.TotalRequests != wantRequests || got.TotalTokens != wantTokens {
				t.Fatalf("UTC completion day or settled usage: %+v", got)
			}
		})
	}
}

func TestQuotaConcurrentFlushAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-keys.json")
	s, key := newQuotaTestStore(t, path, 3, 100)
	now := s.lastFlush
	s.now = func() time.Time { return now }
	first := reserveQuota(t, s, key, 20)
	second := reserveQuota(t, s, key, 20)
	_ = reserveQuota(t, s, key, 20) // Simulate a request still in flight when the process exits.

	writing, resume := make(chan struct{}), make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(resume) }) }
	defer unblock()
	var writes atomic.Int32
	transient := errors.New("transient quota flush failure")
	s.writeFile = func(path string, data []byte, mode os.FileMode) error {
		switch writes.Add(1) {
		case 1:
			close(writing)
			<-resume
		case 2:
			return transient
		}
		return safefile.WriteAtomic(path, data, mode)
	}
	if err := s.Flush(); err != nil || writes.Load() != 0 {
		t.Fatalf("flush wrote pure reservations: writes=%d err=%v", writes.Load(), err)
	}
	first.Finish(true, 10)
	flushed := make(chan error, 1)
	go func() { flushed <- s.Flush() }()
	<-writing
	second.Finish(true, 30)
	unblock()
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); !errors.Is(err, transient) || s.dirtyGen == s.flushedGen {
		t.Fatalf("failed write did not leave usage dirty: %v", err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.now = func() time.Time { return now }
	if got := reloaded.List()[0]; got.DailyRequests != 2 || got.TotalRequests != 2 || got.TotalTokens != 40 {
		t.Fatalf("recovered incorrect counts: %+v", got)
	}
	reloaded.mu.Lock()
	current := reloaded.byID[key.ID]
	view := reloaded.viewLocked(current, now)
	view.record = current
	reloaded.mu.Unlock()
	reserveQuota(t, reloaded, &view, 60).Finish(false, 0)
	if err := s.Flush(); err != nil || writes.Load() != 3 {
		t.Fatalf("clean retry rewrote the snapshot: writes=%d err=%v", writes.Load(), err)
	}
}
