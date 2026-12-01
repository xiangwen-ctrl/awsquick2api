// Package scheduler runs periodic background maintenance for Amazon Quick accounts:
//   - Proactive token refresh (AWS Quick access tokens expire in ~1 hour)
//   - Periodic quota & account settings polling (profile/usage, user-info, get_settings)
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"awsquick2api/internal/auth"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/reqlog"
)

const (
	batchConcurrency  = 4
	perAccountTimeout = 25 * time.Second
	// unknownExpiryRefreshInterval rate-limits proactive refreshes of accounts whose
	// access-token expiry is unknown (ExpiresAt <= 0). Such accounts are refreshed on
	// the first check, then at most once per interval, so a refresh that still yields
	// no expiry cannot hammer the token endpoint.
	unknownExpiryRefreshInterval = 15 * time.Minute
)

// UpstreamClient is the minimal interface Scheduler requires from internal/upstream.
type UpstreamClient interface {
	RefreshToken(ctx context.Context, acct *auth.Account) (*auth.Account, error)
	GetQuota(ctx context.Context, acct *auth.Account) (pool.QuotaInfo, error)
	CheckAdvanced(ctx context.Context, acct *auth.Account) (bool, error)
}

type Config struct {
	Pool                *pool.Pool
	Upstream            UpstreamClient
	Vault               *auth.Vault
	AuthDir             string
	AccountRefs         *reqlog.AccountRefs
	QuotaEnabled        bool
	QuotaInterval       time.Duration
	TokenRefreshEnabled bool
	TokenCheckInterval  time.Duration
	TokenRefreshAdvance time.Duration
}

type Scheduler struct {
	mu       sync.RWMutex
	cfg      Config
	retryMu  sync.Mutex
	retryAt  map[string]time.Time
	failures map[string]int
	// unknownExpAt records the last successful proactive refresh for accounts that still have ExpiresAt <= 0.
	unknownExpAt map[string]time.Time

	// mu guards admission to tokenRefreshWG, including calls outside Run.
	tokenRefreshStopped bool
	tokenRefreshWG      sync.WaitGroup
}

func New(cfg Config) *Scheduler {
	if cfg.QuotaInterval <= 0 {
		cfg.QuotaInterval = 10 * time.Minute
	}
	if cfg.TokenCheckInterval <= 0 {
		cfg.TokenCheckInterval = 1 * time.Minute
	}
	if cfg.TokenRefreshAdvance <= 0 {
		cfg.TokenRefreshAdvance = 10 * time.Minute
	}
	return &Scheduler{
		cfg:          cfg,
		retryAt:      map[string]time.Time{},
		failures:     map[string]int{},
		unknownExpAt: map[string]time.Time{},
	}
}

func (s *Scheduler) UpdateConfig(quotaOn bool, quotaMin int, refreshOn bool, checkMin, advMin int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.QuotaEnabled = quotaOn
	if quotaMin > 0 {
		s.cfg.QuotaInterval = time.Duration(quotaMin) * time.Minute
	}
	s.cfg.TokenRefreshEnabled = refreshOn
	if checkMin > 0 {
		s.cfg.TokenCheckInterval = time.Duration(checkMin) * time.Minute
	}
	if advMin > 0 {
		s.cfg.TokenRefreshAdvance = time.Duration(advMin) * time.Minute
	}
}

func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	wg.Add(1)
	go func() {
		defer wg.Done()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.mu.RLock()
			quotaOn := s.cfg.QuotaEnabled
			refreshOn := s.cfg.TokenRefreshEnabled
			s.mu.RUnlock()
			if refreshOn {
				s.RefreshExpiringTokens(ctx)
			}
			if quotaOn {
				s.RefreshAllQuotas(ctx)
			}
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	lastQuota := time.Now()
	lastRefresh := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.RLock()
			cfg := s.cfg
			s.mu.RUnlock()

			if cfg.TokenRefreshEnabled && now.Sub(lastRefresh) >= cfg.TokenCheckInterval {
				lastRefresh = now
				s.RefreshExpiringTokens(ctx)
			}
			if cfg.QuotaEnabled && now.Sub(lastQuota) >= cfg.QuotaInterval {
				lastQuota = now
				s.RefreshAllQuotas(ctx)
			}
			if cfg.Pool != nil {
				s.flushPendingCredentials(ctx, pool.CredentialStore{Pool: cfg.Pool, Dir: cfg.AuthDir, Vault: cfg.Vault})
				_ = cfg.Pool.Flush()
			}
		}
	}
}

// StopTokenRefreshes closes admission and waits for in-flight token exchanges
// and credential writes, including ones triggered by detached quota refreshes.
func (s *Scheduler) StopTokenRefreshes() {
	s.mu.Lock()
	s.tokenRefreshStopped = true
	s.mu.Unlock()
	s.tokenRefreshWG.Wait()
}

func (s *Scheduler) RefreshOneToken(ctx context.Context, uid string) error {
	return s.RefreshOneTokenIfStale(ctx, uid, "")
}

func (s *Scheduler) RefreshOneTokenIfStale(ctx context.Context, uid, staleAccessToken string) error {
	return s.refreshTokenIfStale(ctx, uid, staleAccessToken, nil, nil)
}

// RefreshLeaseTokenIfStale refreshes credentials only for the entry acquired by the request.
func (s *Scheduler) RefreshLeaseTokenIfStale(ctx context.Context, lease *pool.Lease, staleAccessToken string) error {
	return s.refreshTokenIfStale(ctx, lease.UID(), staleAccessToken, lease, nil)
}

func (s *Scheduler) refreshTokenIfStale(ctx context.Context, uid, staleAccessToken string, lease *pool.Lease, quotaTarget *pool.QuotaTarget) error {
	s.mu.RLock()
	p := s.cfg.Pool
	up := s.cfg.Upstream
	vault := s.cfg.Vault
	authDir := s.cfg.AuthDir
	s.mu.RUnlock()

	if p == nil || up == nil {
		return fmt.Errorf("scheduler not initialized")
	}

	store := pool.CredentialStore{Pool: p, Dir: authDir, Vault: vault}
	return p.WithRefreshLock(uid, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.RLock()
		if s.tokenRefreshStopped {
			s.mu.RUnlock()
			return context.Canceled
		}
		s.tokenRefreshWG.Add(1)
		s.mu.RUnlock()
		defer s.tokenRefreshWG.Done()

		var flushErr error
		switch {
		case quotaTarget != nil:
			_, flushErr = store.FlushPendingForQuota(*quotaTarget)
		case lease != nil:
			_, flushErr = store.FlushPendingForLease(lease)
		default:
			_, flushErr = store.FlushPending(uid)
		}
		if flushErr != nil {
			return flushErr
		}
		var acct *auth.Account
		var version uint64
		switch {
		case quotaTarget != nil:
			acct, version = p.CredentialSnapshotForQuota(*quotaTarget)
		case lease != nil:
			acct, version = p.CredentialSnapshotForLease(lease)
		default:
			acct, version = p.CredentialSnapshot(uid)
			if acct == nil {
				return fmt.Errorf("account %q not found", uid)
			}
		}
		if acct == nil {
			return nil
		}
		if staleAccessToken != "" && acct.AccessToken != staleAccessToken {
			return nil
		}
		if !hasRefreshToken(acct) {
			return fmt.Errorf("account %q has no refresh_token", uid)
		}

		updated, err := up.RefreshToken(ctx, acct)
		if err != nil {
			var se *auth.StepError
			if errors.As(err, &se) && se.Expired {
				store.DisableExpired(uid, version, "token_expired")
			}
			if _, currentVersion := p.CredentialSnapshot(uid); currentVersion != version {
				return nil
			}
			return err
		}
		saved, persistErr := store.CommitRefresh(uid, version, updated)
		if saved == nil {
			return persistErr
		}

		s.retryMu.Lock()
		delete(s.retryAt, uid)
		delete(s.failures, uid)
		if saved.ExpiresAt > 0 {
			delete(s.unknownExpAt, uid)
		} else {
			s.unknownExpAt[uid] = time.Now()
		}
		s.retryMu.Unlock()

		log.Printf("[scheduler] refreshed token account_ref=%s provider=%s next_exp=%s",
			s.cfg.AccountRefs.Ref(uid), auth.NormalizeProvider(saved.Provider), time.UnixMilli(saved.ExpiresAt).Format(time.RFC3339))
		if persistErr != nil {
			log.Printf("WARN: [scheduler] credential write failed and will retry account_ref=%s", s.cfg.AccountRefs.Ref(uid))
		}
		return persistErr
	})
}

func (s *Scheduler) flushPendingCredentials(ctx context.Context, store pool.CredentialStore) {
	for _, uid := range store.PendingUIDs() {
		if ctx.Err() != nil {
			return
		}
		if _, err := store.FlushPending(uid); err != nil {
			log.Printf("WARN: [scheduler] credential write retry failed account_ref=%s", s.cfg.AccountRefs.Ref(uid))
		}
	}
}

func (s *Scheduler) RefreshExpiringTokens(ctx context.Context) {
	s.mu.RLock()
	p := s.cfg.Pool
	adv := s.cfg.TokenRefreshAdvance
	s.mu.RUnlock()
	if p == nil {
		return
	}

	due := s.dueForRefresh(p.AllAccounts(false), time.Now(), adv)
	if len(due) == 0 {
		return
	}

	sem := make(chan struct{}, batchConcurrency)
	var wg sync.WaitGroup
	for _, a := range due {
		if !acquireSlot(ctx, sem) {
			break
		}
		wg.Add(1)
		go func(acct *auth.Account) {
			defer wg.Done()
			defer func() { <-sem }()
			actx, cancel := context.WithTimeout(ctx, perAccountTimeout)
			defer cancel()
			if err := s.RefreshOneTokenIfStale(actx, acct.UID, acct.AccessToken); err != nil {
				s.retryMu.Lock()
				s.failures[acct.UID]++
				fails := s.failures[acct.UID]
				delay := time.Duration(min(300, 30*(1<<min(fails-1, 4)))) * time.Second
				s.retryAt[acct.UID] = time.Now().Add(delay)
				delete(s.unknownExpAt, acct.UID)
				s.retryMu.Unlock()
				log.Printf("WARN: [scheduler] proactive refresh failed account_ref=%s reason=%s (retry in %s)",
					s.cfg.AccountRefs.Ref(acct.UID), maintenanceErrorCode(err), delay)
			}
		}(a)
	}
	wg.Wait()
}

// dueForRefresh selects accounts needing a proactive refresh: tokens expiring within
// adv, plus refreshable accounts with unknown expiry (ExpiresAt <= 0), the latter
// rate-limited by unknownExpiryRefreshInterval. Accounts in failure backoff are skipped.
func (s *Scheduler) dueForRefresh(accts []*auth.Account, now time.Time, adv time.Duration) []*auth.Account {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	present := make(map[string]bool, len(accts))
	var due []*auth.Account
	for _, a := range accts {
		if a == nil {
			continue
		}
		present[a.UID] = true
		if next := s.retryAt[a.UID]; !next.IsZero() && now.Before(next) {
			continue
		}
		switch {
		case a.NeedsRefresh(now, adv):
		case a.ExpiresAt <= 0 && hasRefreshToken(a):
			if last := s.unknownExpAt[a.UID]; !last.IsZero() && now.Sub(last) < unknownExpiryRefreshInterval {
				continue
			}
			// The window is recorded only after a successful refresh still leaves
			// ExpiresAt <= 0 (see RefreshOneTokenIfStale), so cancelled batches or
			// transient failures fall back to normal backoff instead of waiting 15m.
		default:
			continue
		}
		due = append(due, a)
	}
	for uid := range s.unknownExpAt {
		if !present[uid] {
			delete(s.unknownExpAt, uid)
		}
	}
	return due
}

var (
	errQuotaAccountChanged   = errors.New("account removed or credentials changed during quota refresh")
	errSupersededQuotaFailed = errors.New("a newer quota refresh failed")
)

func (s *Scheduler) RefreshOneQuota(ctx context.Context, uid string) (pool.QuotaInfo, error) {
	q, _, err := s.refreshOneQuota(ctx, uid)
	return q, err
}

// refreshOneQuota reports whether this call successfully updated the pool.
func (s *Scheduler) refreshOneQuota(ctx context.Context, uid string) (pool.QuotaInfo, bool, error) {
	s.mu.RLock()
	p := s.cfg.Pool
	up := s.cfg.Upstream
	s.mu.RUnlock()
	if p == nil || up == nil {
		return pool.QuotaInfo{}, false, fmt.Errorf("scheduler not initialized")
	}

	target, acct := p.SnapshotQuotaTarget(uid)
	if acct == nil {
		return pool.QuotaInfo{}, false, fmt.Errorf("account %q not found", uid)
	}
	if acct.NeedsRefresh(time.Now(), 2*time.Minute) {
		_ = s.refreshTokenIfStale(ctx, uid, acct.AccessToken, nil, &target)
	}
	if err := ctx.Err(); err != nil {
		return pool.QuotaInfo{}, false, err
	}
	acct, query := p.BeginQuotaQuery(target)
	if acct == nil {
		return pool.QuotaInfo{}, false, errQuotaAccountChanged
	}
	q, err := up.GetQuota(ctx, acct)
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled)) {
		// Local cancellation is not an upstream failure and must not mark the
		// account failed or advance the watermark ahead of an older refresh.
		cached, _ := p.QuotaOf(uid)
		return cached, false, err
	}
	result := pool.QuotaResult{Quota: q, Failed: err != nil}
	if err == nil {
		result.UseCachedAdvanced = p.HasCachedQuotaAdvanced(query, time.Now())
		if !result.UseCachedAdvanced {
			if adv, advErr := up.CheckAdvanced(ctx, acct); advErr == nil {
				result.Quota.AdvancedEnabled = adv
				result.AdvancedCheckedAt = time.Now()
			}
		}
	}
	committed := p.CommitQuotaQuery(query, result)
	switch {
	case !committed.Current:
		return pool.QuotaInfo{}, false, errQuotaAccountChanged
	case !committed.Applied && committed.Failed:
		return committed.Quota, false, errSupersededQuotaFailed
	case !committed.Applied:
		return committed.Quota, false, nil
	case err != nil:
		return committed.Quota, false, err
	}
	_ = p.Flush()
	return committed.Quota, true, nil
}

func (s *Scheduler) RefreshAllQuotas(ctx context.Context) int {
	s.mu.RLock()
	p := s.cfg.Pool
	s.mu.RUnlock()
	if p == nil {
		return 0
	}

	accts := p.AllAccounts(false)
	if len(accts) == 0 {
		return 0
	}
	sem := make(chan struct{}, batchConcurrency)
	var wg sync.WaitGroup
	var okCount atomic.Int64
	for _, a := range accts {
		if !acquireSlot(ctx, sem) {
			break
		}
		wg.Add(1)
		go func(uid string) {
			defer wg.Done()
			defer func() { <-sem }()
			actx, cancel := context.WithTimeout(ctx, perAccountTimeout)
			defer cancel()
			_, refreshed, err := s.refreshOneQuota(actx, uid)
			switch {
			case refreshed:
				okCount.Add(1)
			case err != nil && !errors.Is(err, errQuotaAccountChanged) && !errors.Is(err, errSupersededQuotaFailed):
				log.Printf("WARN: [scheduler] quota refresh failed account_ref=%s reason=%s", s.cfg.AccountRefs.Ref(uid), maintenanceErrorCode(err))
			}
		}(a.UID)
	}
	wg.Wait()
	_ = p.Flush()
	return int(okCount.Load())
}

func maintenanceErrorCode(err error) string {
	var step *auth.StepError
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &step) && step.Expired:
		return "token_expired"
	default:
		return "upstream_or_local_failure"
	}
}

// acquireSlot takes a semaphore slot, returning false as soon as ctx is done
// (including when ctx is already cancelled while slots are still free).
func acquireSlot(ctx context.Context, sem chan struct{}) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func hasRefreshToken(a *auth.Account) bool {
	return a != nil && strings.TrimSpace(a.RefreshToken) != "" && a.RefreshToken != "none"
}
