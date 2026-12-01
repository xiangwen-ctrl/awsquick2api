package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"awsquick2api/internal/auth"
	"awsquick2api/internal/config"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/upstream"
)

type quotaReply struct {
	quota pool.QuotaInfo
	err   error
}

func startQuota(t *testing.T, s *Scheduler, uid string) <-chan quotaReply {
	t.Helper()
	ctx := t.Context()
	done := make(chan quotaReply, 1)
	go func() {
		q, err := s.RefreshOneQuota(ctx, uid)
		done <- quotaReply{q, err}
	}()
	return done
}

func awaitQuotaTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for quota test barrier")
		var zero T
		return zero
	}
}

func quotaBarrier(t *testing.T) (<-chan struct{}, func(), func()) {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	return started, func() { close(started); <-release }, unblock
}

func TestQuotaRefreshOrdersSuccessAndFailure(t *testing.T) {
	failure := errors.New("upstream quota read failed")
	older := pool.QuotaInfo{Known: true, MonthlyLimit: 100, MonthlyUsed: 10, UpdatedAt: 30}
	newer := pool.QuotaInfo{Known: true, MonthlyLimit: 100, MonthlyUsed: 90, UpdatedAt: 20}
	for _, tc := range []struct {
		name           string
		oldErr, newErr error
	}{
		{name: "old_success"},
		{name: "old_failure", oldErr: failure},
		{name: "new_failure", newErr: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, block, release := quotaBarrier(t)
			var calls atomic.Int32
			up := &fakeUpstream{quotaFn: func(*auth.Account) (pool.QuotaInfo, error) {
				if calls.Add(1) == 1 {
					block()
					return older, tc.oldErr
				}
				return newer, tc.newErr
			}}
			const uid = "soc_quota_order"
			s, p := newTestScheduler(up, newAcct(uid, time.Now().Add(time.Hour).UnixMilli()))
			cached := pool.QuotaInfo{Known: true, MonthlyLimit: 100, MonthlyUsed: 60, UpdatedAt: 10}
			p.UpdateQuota(uid, cached)
			done := startQuota(t, s, uid)
			awaitQuotaTest(t, started)
			b := awaitQuotaTest(t, startQuota(t, s, uid))
			want := newer
			if tc.newErr != nil {
				want = cached
				want.UnavailableReason = pool.QuotaRefreshFailed
			}
			if !errors.Is(b.err, tc.newErr) || b.quota != want {
				t.Fatalf("new query returned %+v, %v; want %+v, %v", b.quota, b.err, want, tc.newErr)
			}
			release()
			a := awaitQuotaTest(t, done)
			if q := quotaOf(t, p, uid); q != want {
				t.Errorf("old query overwrote the new outcome: got %+v, want %+v", q, want)
			}
			if a.quota != want || (a.err == nil) != (tc.newErr == nil) || errors.Is(a.err, failure) {
				t.Errorf("superseded query returned %+v, %v; want current outcome %+v", a.quota, a.err, want)
			}
		})
	}
}

func TestQuotaRefreshCanCommitWhileNewerQueryIsPending(t *testing.T) {
	first, blockFirst, releaseFirst := quotaBarrier(t)
	second, blockSecond, releaseSecond := quotaBarrier(t)
	var calls atomic.Int32
	up := &fakeUpstream{quotaFn: func(*auth.Account) (pool.QuotaInfo, error) {
		if calls.Add(1) == 1 {
			blockFirst()
			return pool.QuotaInfo{Known: true, MonthlyUsed: 10}, nil
		}
		blockSecond()
		return pool.QuotaInfo{Known: true, MonthlyUsed: 90}, nil
	}}
	const uid = "soc_quota_pending"
	s, p := newTestScheduler(up, newAcct(uid, time.Now().Add(time.Hour).UnixMilli()))
	a := startQuota(t, s, uid)
	awaitQuotaTest(t, first)
	b := startQuota(t, s, uid)
	awaitQuotaTest(t, second)
	releaseFirst()
	awaitQuotaTest(t, a)
	if q := quotaOf(t, p, uid); q.MonthlyUsed != 10 {
		t.Fatalf("usable result discarded while newer query was pending: %+v", q)
	}
	releaseSecond()
	awaitQuotaTest(t, b)
	if q := quotaOf(t, p, uid); q.MonthlyUsed != 90 {
		t.Fatalf("newer result was not committed: %+v", q)
	}
}

func TestQuotaRefreshRejectsSupersededCredentials(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		name := "reauthorize"
		if rotate {
			name = "rotate"
		}
		t.Run(name, func(t *testing.T) {
			for _, oldErr := range []error{nil, errors.New("old quota failure")} {
				name := "old_success"
				if oldErr != nil {
					name = "old_failure"
				}
				t.Run(name, func(t *testing.T) {
					started, block, release := quotaBarrier(t)
					const uid = "soc_quota_credentials"
					acct := newAcct(uid, time.Now().Add(time.Hour).UnixMilli())
					up := &fakeUpstream{quotaFn: func(a *auth.Account) (pool.QuotaInfo, error) {
						if a.AccessToken == acct.AccessToken {
							block()
							return pool.QuotaInfo{Known: true, MonthlyUsed: 10}, oldErr
						}
						return pool.QuotaInfo{Known: true, MonthlyUsed: 90}, nil
					}, advFn: func(a *auth.Account) (bool, error) { return a.AccessToken == acct.AccessToken, nil }}
					s, p := newTestScheduler(up, acct)
					store := pool.CredentialStore{Pool: p}
					done := startQuota(t, s, uid)
					awaitQuotaTest(t, started)
					next, rev := p.CredentialSnapshot(uid)
					next.AccessToken = "new-quota-token"
					if rotate {
						if saved, err := store.CommitRefresh(uid, rev, next); err != nil || saved == nil {
							t.Fatalf("rotate: %v", err)
						}
					} else if saved, err := store.Put(next, true, true); err != nil || !saved {
						t.Fatalf("reauthorize: %v", err)
					}
					want, err := s.RefreshOneQuota(t.Context(), uid)
					if err != nil || want.MonthlyUsed != 90 || !want.AdvancedKnown || want.AdvancedEnabled {
						t.Fatalf("new credentials did not update quota: %+v, %v", want, err)
					}
					release()
					if a := awaitQuotaTest(t, done); a.err == nil || (oldErr != nil && errors.Is(a.err, oldErr)) {
						t.Errorf("superseded credentials returned an upstream outcome: %+v, %v", a.quota, a.err)
					}
					if q := quotaOf(t, p, uid); q != want {
						t.Fatalf("old credentials changed quota: %+v, want %+v", q, want)
					}
				})
			}
		})
	}
}

func TestQuotaRefreshDoesNotSwitchEntryAfterTokenPreparation(t *testing.T) {
	started, block, release := quotaBarrier(t)
	up := &fakeUpstream{refreshFn: func(acct *auth.Account) (*auth.Account, error) {
		block()
		acct.AccessToken = "old-rotated-token"
		return acct, nil
	}}
	const uid = "soc_quota_replaced"
	old := newAcct(uid, time.Now().Add(time.Minute).UnixMilli())
	s, p := newTestScheduler(up, old)
	done := startQuota(t, s, uid)
	awaitQuotaTest(t, started)
	store := pool.CredentialStore{Pool: p}
	if err := store.Delete(uid); err != nil {
		t.Fatal(err)
	}
	if saved, err := store.Put(old, false, true); err != nil || !saved {
		t.Fatalf("re-add account: %v", err)
	}
	release()
	if a := awaitQuotaTest(t, done); a.err == nil {
		t.Errorf("quota refresh of deleted entry reported success: %+v", a.quota)
	}
	if up.quotaCalls.Load() != 0 || quotaOf(t, p, uid) != (pool.QuotaInfo{}) || p.AuthByUID(uid).AccessToken != old.AccessToken {
		t.Fatal("old quota operation queried or changed the replacement entry")
	}
}

func TestQuotaRefreshUsesPreparedCredentials(t *testing.T) {
	const uid = "soc_quota_prepared"
	acct := newAcct(uid, time.Now().Add(time.Minute).UnixMilli())
	up := &fakeUpstream{quotaFn: func(a *auth.Account) (pool.QuotaInfo, error) {
		if a.AccessToken != acct.AccessToken+"-new" {
			return pool.QuotaInfo{}, errors.New("quota query used unrefreshed credentials")
		}
		return pool.QuotaInfo{Known: true, MonthlyUsed: 20}, nil
	}}
	s, p := newTestScheduler(up, acct)
	q, err := s.RefreshOneQuota(t.Context(), uid)
	if err != nil || q.MonthlyUsed != 20 || quotaOf(t, p, uid) != q {
		t.Fatalf("quota query with refreshed credentials returned %+v, %v", q, err)
	}
}

func TestQuotaRefreshOrdersAdvancedCache(t *testing.T) {
	started, block, release := quotaBarrier(t)
	var quotaCalls, settingsCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			EventBody struct {
				InvokeAgent struct{ Path string }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid test request", http.StatusBadRequest)
			return
		}
		switch req.EventBody.InvokeAgent.Path {
		case "profile/usage":
			used := 90
			if quotaCalls.Add(1) == 1 {
				used = 10
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"monthly": map[string]int{"used": used, "limit": 100}})
		case "api/ws-rpc":
			first := settingsCalls.Add(1) == 1
			if first {
				block()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"payload": map[string]bool{"advanced_mode_enabled": first || r.Header.Get("Authorization") == "Bearer rotated"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer release()
	cfg := config.Default().Upstream
	cfg.DataPlaneURL = srv.URL
	const uid = "soc_quota_settings"
	acct := newAcct(uid, time.Now().Add(time.Hour).UnixMilli())
	acct.TenantURL = srv.URL
	s, p := newTestScheduler(upstream.NewClient(cfg, nil), acct)
	a := startQuota(t, s, uid)
	awaitQuotaTest(t, started)
	b := awaitQuotaTest(t, startQuota(t, s, uid))
	if b.err != nil || b.quota.MonthlyUsed != 90 || !b.quota.AdvancedKnown || b.quota.AdvancedEnabled {
		t.Fatalf("B returned %+v, %v", b.quota, b.err)
	}
	release()
	awaitQuotaTest(t, a)
	if q := quotaOf(t, p, uid); q != b.quota {
		t.Errorf("A's late settings response changed B's snapshot: %+v", q)
	}
	c, err := s.RefreshOneQuota(t.Context(), uid)
	if err != nil || c.MonthlyUsed != 90 || !c.AdvancedKnown || c.AdvancedEnabled || settingsCalls.Load() != 2 {
		t.Errorf("same-version cache returned %+v, %v with %d probes; want B's cached false", c, err, settingsCalls.Load())
	}
	next, rev := p.CredentialSnapshot(uid)
	next.AccessToken = "rotated"
	if saved, err := (pool.CredentialStore{Pool: p}).CommitRefresh(uid, rev, next); err != nil || saved == nil {
		t.Fatalf("rotate: %v", err)
	}
	d, err := s.RefreshOneQuota(t.Context(), uid)
	if err != nil || !d.AdvancedKnown || !d.AdvancedEnabled || settingsCalls.Load() != 3 {
		t.Errorf("rotated credentials reused old settings: %+v, %v with %d probes", d, err, settingsCalls.Load())
	}
}

func TestQuotaRefreshOrdersRecoveryAndPersistsCurrentSnapshot(t *testing.T) {
	started, block, release := quotaBarrier(t)
	var calls atomic.Int32
	const uid = "soc_quota_recovery"
	acct := newAcct(uid, time.Now().Add(time.Hour).UnixMilli())
	now := time.Now()
	exhausted := pool.QuotaInfo{Known: true, MonthlyUsed: 100, MonthlyLimit: 100,
		MonthlyResetsAt: now.Add(time.Hour).UnixMilli(), SessionResetsAt: now.Add(20 * time.Minute).UnixMilli(), SessionResumeMin: 20}
	available := pool.QuotaInfo{Known: true, MonthlyUsed: 10, MonthlyLimit: 100}
	up := &fakeUpstream{
		quotaFn: func(*auth.Account) (pool.QuotaInfo, error) {
			switch calls.Add(1) {
			case 1:
				block()
				return available, nil
			case 2:
				return exhausted, nil
			default:
				return available, nil
			}
		},
		advFn: func(*auth.Account) (bool, error) { return true, nil },
	}
	cfg := pool.Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	p := pool.New(cfg)
	p.SyncAccounts([]*auth.Account{acct})
	s := New(Config{Pool: p, Upstream: up})
	p.MarkRateLimited(uid, "quota_exhausted", time.Hour)
	until := p.Snapshot()[0].CooldownUntil
	a := startQuota(t, s, uid)
	awaitQuotaTest(t, started)
	if b := awaitQuotaTest(t, startQuota(t, s, uid)); b.err != nil {
		t.Fatal(b.err)
	}
	release()
	awaitQuotaTest(t, a)
	restored := pool.New(cfg)
	restored.SyncAccounts([]*auth.Account{acct})
	want := exhausted
	want.AdvancedKnown, want.AdvancedEnabled = true, true
	for _, target := range []*pool.Pool{p, restored} {
		got := target.Snapshot()[0]
		if got.Quota != want || got.CooldownUntil != until || got.CooldownReason != "quota_exhausted" {
			t.Errorf("old success changed recovery state: %+v", got)
		}
	}
	if _, err := s.RefreshOneQuota(t.Context(), uid); err != nil || p.Snapshot()[0].CooldownUntil != 0 {
		t.Errorf("eligible result did not clear quota cooldown: %v", err)
	}
	p.MarkRateLimited(uid, "other_limit", time.Hour)
	if _, err := s.RefreshOneQuota(t.Context(), uid); err != nil || p.Snapshot()[0].CooldownReason != "other_limit" {
		t.Errorf("eligible result changed unrelated cooldown: %v", err)
	}
}

func TestQuotaRefreshCanceledDoesNotMarkFailureOrBlockOlderSuccess(t *testing.T) {
	started, block, release := quotaBarrier(t)
	var calls atomic.Int32
	older := pool.QuotaInfo{Known: true, MonthlyLimit: 100, MonthlyUsed: 15, UpdatedAt: 30}
	cached := pool.QuotaInfo{Known: true, MonthlyLimit: 100, MonthlyUsed: 60, UpdatedAt: 10}
	ctxB, cancelB := context.WithCancel(t.Context())
	defer cancelB()

	up := &fakeUpstream{quotaFn: func(*auth.Account) (pool.QuotaInfo, error) {
		if calls.Add(1) == 1 {
			block()
			return older, nil
		}
		cancelB()
		return pool.QuotaInfo{}, context.Canceled
	}}
	const uid = "soc_quota_cancel"
	s, p := newTestScheduler(up, newAcct(uid, time.Now().Add(time.Hour).UnixMilli()))
	p.UpdateQuota(uid, cached)

	a := startQuota(t, s, uid)
	awaitQuotaTest(t, started)

	gotB, errB := s.RefreshOneQuota(ctxB, uid)
	if !errors.Is(errB, context.Canceled) {
		t.Fatalf("canceled query err = %v, want context.Canceled", errB)
	}
	if gotB != cached {
		t.Fatalf("canceled query returned %+v, want cached %+v", gotB, cached)
	}
	if q := quotaOf(t, p, uid); q != cached || q.UnavailableReason != "" {
		t.Fatalf("canceled query polluted cached quota: %+v", q)
	}

	release()
	resA := awaitQuotaTest(t, a)
	if resA.err != nil || resA.quota != older {
		t.Fatalf("older query after canceled sibling returned %+v, %v; want %+v", resA.quota, resA.err, older)
	}
	if q := quotaOf(t, p, uid); q != older {
		t.Fatalf("pool quota = %+v, want older healthy result %+v", q, older)
	}
}
