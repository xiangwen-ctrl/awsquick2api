// Package apikeys provides lightweight scoped inference API keys stored locally
// with SHA-256 hashes (no plaintext sub-keys on disk) and metadata-only usage counters.
package apikeys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"awsquick2api/internal/safefile"
)

const (
	maxKeys           = 256
	maxKeyNameRunes   = 64
	usageFlushWindow  = 5 * time.Second
	dailyQuotaMessage = "API key daily request limit exceeded"
	tokenQuotaMessage = "API key total token limit exceeded"
)

var (
	ErrKeyNotFound = errors.New("api key not found")
	ErrKeyLimit    = errors.New("maximum number of scoped api keys reached")
)

// KeyRecord is the on-disk representation of one scoped inference key.
// Plaintext secrets are never stored; only Hash (SHA-256 hex) and Mask are persisted.
type KeyRecord struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Mask             string   `json:"mask"`
	Hash             string   `json:"hash"`
	Enabled          bool     `json:"enabled"`
	AllowedModels    []string `json:"allowed_models,omitempty"`
	ExpiresAt        int64    `json:"expires_at,omitempty"`
	MaxDailyRequests int64    `json:"max_daily_requests,omitempty"`
	MaxTotalTokens   int64    `json:"max_total_tokens,omitempty"`
	TotalRequests    int64    `json:"total_requests"`
	TotalTokens      int64    `json:"total_tokens"`
	DailyDate        string   `json:"daily_date,omitempty"`
	DailyRequests    int64    `json:"daily_requests,omitempty"`
	CreatedAt        int64    `json:"created_at"`
	LastUsedAt       int64    `json:"last_used_at,omitempty"`
}

// KeyView is the panel-safe view of a scoped inference key (omits Hash).
type KeyView struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Mask             string   `json:"mask"`
	Enabled          bool     `json:"enabled"`
	AllowedModels    []string `json:"allowed_models"`
	ExpiresAt        int64    `json:"expires_at,omitempty"`
	MaxDailyRequests int64    `json:"max_daily_requests,omitempty"`
	MaxTotalTokens   int64    `json:"max_total_tokens,omitempty"`
	TotalRequests    int64    `json:"total_requests"`
	TotalTokens      int64    `json:"total_tokens"`
	DailyDate        string   `json:"daily_date,omitempty"`
	DailyRequests    int64    `json:"daily_requests"`
	CreatedAt        int64    `json:"created_at"`
	LastUsedAt       int64    `json:"last_used_at,omitempty"`
	Expired          bool     `json:"expired,omitempty"`

	record *KeyRecord // set only on an authenticated view
}

// CreateInput configures a newly created scoped API key.
type CreateInput struct {
	Name             string   `json:"name"`
	AllowedModels    []string `json:"allowed_models,omitempty"`
	ExpiresAt        int64    `json:"expires_at,omitempty"`
	MaxDailyRequests int64    `json:"max_daily_requests,omitempty"`
	MaxTotalTokens   int64    `json:"max_total_tokens,omitempty"`
}

// UpdatePatch applies partial updates to an existing scoped API key.
type UpdatePatch struct {
	Name             *string   `json:"name,omitempty"`
	Enabled          *bool     `json:"enabled,omitempty"`
	AllowedModels    *[]string `json:"allowed_models,omitempty"`
	ExpiresAt        *int64    `json:"expires_at,omitempty"`
	MaxDailyRequests *int64    `json:"max_daily_requests,omitempty"`
	MaxTotalTokens   *int64    `json:"max_total_tokens,omitempty"`
}

// AuthResult reports the outcome of authenticating a bearer/x-api-key against scoped keys.
type AuthResult struct {
	Matched       bool
	Key           *KeyView
	DeniedStatus  int
	DeniedCode    string
	DeniedMessage string
}

// Reservation tracks the in-flight quota for one logical inference request.
// A Reservation must be used by pointer and must not be copied.
type Reservation struct {
	store  *Store
	record *KeyRecord
	tokens int64 // protected by store.mu; zero denotes an unbudgeted request
	done   bool  // protected by store.mu
}

type pendingQuota struct {
	requests   int64
	tokens     int64
	unbudgeted int64
}

type storeFile struct {
	Version int         `json:"version"`
	Keys    []KeyRecord `json:"keys"`
}

// Store manages scoped inference API keys with atomic 0600 persistence.
type Store struct {
	path      string
	now       func() time.Time
	writeFile func(path string, data []byte, perm os.FileMode) error

	mu         sync.Mutex
	flushMu    sync.Mutex
	byID       map[string]*KeyRecord
	pending    map[*KeyRecord]pendingQuota
	dirtyGen   uint64
	flushedGen uint64
	lastFlush  time.Time
}

// NewStore loads scoped keys from path (missing file starts empty).
func NewStore(path string) (*Store, error) {
	trimmed := strings.TrimSpace(path)
	s := &Store{
		path: trimmed,
		now:  time.Now,
		byID: map[string]*KeyRecord{},
	}
	if trimmed == "" {
		return s, nil
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read api keys: %w", err)
	}
	var sf storeFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("parse api keys: %w", err)
	}
	for i := range sf.Keys {
		rec := sf.Keys[i]
		if rec.ID == "" || rec.Hash == "" {
			continue
		}
		rec.AllowedModels = cleanModelList(rec.AllowedModels)
		cp := rec
		s.byID[rec.ID] = &cp
	}
	return s, nil
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func hashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func maskKey(raw string) string {
	if len(raw) <= 10 {
		return "qk_****"
	}
	return raw[:7] + "..." + raw[len(raw)-4:]
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("apikeys: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func cleanName(raw string) (string, error) {
	name := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, raw))
	if name == "" {
		return "", fmt.Errorf("name is required")
	}
	if len([]rune(name)) > maxKeyNameRunes {
		return "", fmt.Errorf("name must be at most %d characters", maxKeyNameRunes)
	}
	return name, nil
}

func cleanModelList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		low := strings.ToLower(m)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Store) viewLocked(rec *KeyRecord, now time.Time) KeyView {
	today := now.UTC().Format("2006-01-02")
	daily := rec.DailyRequests
	dailyDate := rec.DailyDate
	if dailyDate != today {
		daily = 0
		dailyDate = today
	}
	allowed := []string{}
	if len(rec.AllowedModels) > 0 {
		allowed = append([]string(nil), rec.AllowedModels...)
	}
	expired := rec.ExpiresAt > 0 && now.UnixMilli() >= rec.ExpiresAt
	return KeyView{
		ID:               rec.ID,
		Name:             rec.Name,
		Mask:             rec.Mask,
		Enabled:          rec.Enabled,
		AllowedModels:    allowed,
		ExpiresAt:        rec.ExpiresAt,
		MaxDailyRequests: rec.MaxDailyRequests,
		MaxTotalTokens:   rec.MaxTotalTokens,
		TotalRequests:    rec.TotalRequests,
		TotalTokens:      rec.TotalTokens,
		DailyDate:        dailyDate,
		DailyRequests:    daily,
		CreatedAt:        rec.CreatedAt,
		LastUsedAt:       rec.LastUsedAt,
		Expired:          expired,
	}
}

func (s *Store) hasPath() bool {
	return strings.TrimSpace(s.path) != ""
}

func cloneRecord(rec *KeyRecord) KeyRecord {
	cp := *rec
	if len(rec.AllowedModels) > 0 {
		cp.AllowedModels = append([]string(nil), rec.AllowedModels...)
	}
	return cp
}

func (s *Store) snapshotRecordsLocked(override *KeyRecord, excludeID string) []KeyRecord {
	out := make([]KeyRecord, 0, len(s.byID)+1)
	overridden := false
	for id, rec := range s.byID {
		if excludeID != "" && id == excludeID {
			continue
		}
		if override != nil && id == override.ID {
			out = append(out, cloneRecord(override))
			overridden = true
			continue
		}
		out = append(out, cloneRecord(rec))
	}
	if override != nil && !overridden && (excludeID == "" || override.ID != excludeID) {
		out = append(out, cloneRecord(override))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// writeRecordsLocked persists records to disk. Callers must hold s.flushMu and must NOT hold s.mu.
func (s *Store) writeRecordsLocked(records []KeyRecord) error {
	if !s.hasPath() {
		return nil
	}
	raw, err := json.MarshalIndent(storeFile{Version: 1, Keys: records}, "", "  ")
	if err != nil {
		return err
	}
	writeFn := s.writeFile
	if writeFn == nil {
		writeFn = safefile.WriteAtomic
	}
	return writeFn(s.path, append(raw, '\n'), 0o600)
}

// markPersistedLocked advances generation tracking after a successful write that
// captured all in-memory state up to baseGen plus the just-committed mutation.
func (s *Store) markPersistedLocked(baseGen uint64, now time.Time) {
	if s.dirtyGen == baseGen {
		s.dirtyGen++
		s.flushedGen = s.dirtyGen
	} else if baseGen > s.flushedGen {
		// Concurrent usage updates bumped dirtyGen while writing; record that state
		// up to baseGen is durable while leaving dirtyGen > flushedGen for the next flush.
		s.flushedGen = baseGen
	}
	if s.hasPath() && (s.lastFlush.IsZero() || now.After(s.lastFlush)) {
		s.lastFlush = now
	}
}

// List returns panel-safe views of all scoped keys ordered by creation time.
func (s *Store) List() []KeyView {
	if s == nil {
		return []KeyView{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	recs := s.snapshotRecordsLocked(nil, "")
	views := make([]KeyView, 0, len(recs))
	for i := range recs {
		views = append(views, s.viewLocked(&recs[i], now))
	}
	return views
}

// Create generates a new scoped inference API key, persists only its SHA-256 hash,
// and returns the plaintext secret once.
func (s *Store) Create(in CreateInput) (KeyView, string, error) {
	if s == nil {
		return KeyView{}, "", errors.New("api key store unavailable")
	}
	name, err := cleanName(in.Name)
	if err != nil {
		return KeyView{}, "", err
	}
	if in.MaxDailyRequests < 0 || in.MaxTotalTokens < 0 || in.ExpiresAt < 0 {
		return KeyView{}, "", fmt.Errorf("limits and expires_at must be non-negative")
	}

	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	now := s.clock()
	plain := "qk_" + randomHex(20)
	rec := &KeyRecord{
		ID:               "key_" + randomHex(6),
		Name:             name,
		Mask:             maskKey(plain),
		Hash:             hashKey(plain),
		Enabled:          true,
		AllowedModels:    cleanModelList(in.AllowedModels),
		ExpiresAt:        in.ExpiresAt,
		MaxDailyRequests: in.MaxDailyRequests,
		MaxTotalTokens:   in.MaxTotalTokens,
		CreatedAt:        now.UnixMilli(),
	}

	s.mu.Lock()
	if len(s.byID) >= maxKeys {
		s.mu.Unlock()
		return KeyView{}, "", ErrKeyLimit
	}
	baseGen := s.dirtyGen
	records := s.snapshotRecordsLocked(rec, "")
	s.mu.Unlock()

	if err := s.writeRecordsLocked(records); err != nil {
		return KeyView{}, "", err
	}

	s.mu.Lock()
	s.byID[rec.ID] = rec
	view := s.viewLocked(rec, now)
	s.markPersistedLocked(baseGen, now)
	s.mu.Unlock()
	return view, plain, nil
}

// Update modifies metadata/limits of an existing scoped key and persists atomically.
func (s *Store) Update(id string, patch UpdatePatch) (KeyView, error) {
	if s == nil {
		return KeyView{}, errors.New("api key store unavailable")
	}

	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	now := s.clock()
	s.mu.Lock()
	rec, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return KeyView{}, ErrKeyNotFound
	}
	updated := cloneRecord(rec)
	if patch.Name != nil {
		name, err := cleanName(*patch.Name)
		if err != nil {
			s.mu.Unlock()
			return KeyView{}, err
		}
		updated.Name = name
	}
	if patch.Enabled != nil {
		updated.Enabled = *patch.Enabled
	}
	if patch.AllowedModels != nil {
		updated.AllowedModels = cleanModelList(*patch.AllowedModels)
	}
	if patch.ExpiresAt != nil {
		if *patch.ExpiresAt < 0 {
			s.mu.Unlock()
			return KeyView{}, fmt.Errorf("expires_at must be non-negative")
		}
		updated.ExpiresAt = *patch.ExpiresAt
	}
	if patch.MaxDailyRequests != nil {
		if *patch.MaxDailyRequests < 0 {
			s.mu.Unlock()
			return KeyView{}, fmt.Errorf("max_daily_requests must be non-negative")
		}
		updated.MaxDailyRequests = *patch.MaxDailyRequests
	}
	if patch.MaxTotalTokens != nil {
		if *patch.MaxTotalTokens < 0 {
			s.mu.Unlock()
			return KeyView{}, fmt.Errorf("max_total_tokens must be non-negative")
		}
		updated.MaxTotalTokens = *patch.MaxTotalTokens
	}
	baseGen := s.dirtyGen
	records := s.snapshotRecordsLocked(&updated, "")
	s.mu.Unlock()

	if err := s.writeRecordsLocked(records); err != nil {
		return KeyView{}, err
	}

	s.mu.Lock()
	cur := s.byID[id]
	cur.Name = updated.Name
	cur.Enabled = updated.Enabled
	cur.AllowedModels = updated.AllowedModels
	cur.ExpiresAt = updated.ExpiresAt
	cur.MaxDailyRequests = updated.MaxDailyRequests
	cur.MaxTotalTokens = updated.MaxTotalTokens
	view := s.viewLocked(cur, now)
	s.markPersistedLocked(baseGen, now)
	s.mu.Unlock()
	return view, nil
}

// Delete removes a scoped key by ID and persists atomically.
func (s *Store) Delete(id string) error {
	if s == nil {
		return errors.New("api key store unavailable")
	}

	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	now := s.clock()
	s.mu.Lock()
	if _, ok := s.byID[id]; !ok {
		s.mu.Unlock()
		return ErrKeyNotFound
	}
	baseGen := s.dirtyGen
	records := s.snapshotRecordsLocked(nil, id)
	s.mu.Unlock()

	if err := s.writeRecordsLocked(records); err != nil {
		return err
	}

	s.mu.Lock()
	delete(s.pending, s.byID[id])
	delete(s.byID, id)
	s.markPersistedLocked(baseGen, now)
	s.mu.Unlock()
	return nil
}

// Authenticate validates a presented API key against stored scoped keys.
// Matched is false when the token does not match any scoped key.
func (s *Store) Authenticate(presented string) AuthResult {
	presented = strings.TrimSpace(presented)
	if s == nil || presented == "" {
		return AuthResult{}
	}
	wantHash := []byte(hashKey(presented))

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	today := now.UTC().Format(time.DateOnly)
	var matched *KeyRecord
	for _, rec := range s.byID {
		if len(rec.Hash) == len(wantHash) && subtle.ConstantTimeCompare([]byte(rec.Hash), wantHash) == 1 {
			matched = rec
		}
	}
	if matched == nil {
		return AuthResult{}
	}
	view := s.viewLocked(matched, now)
	if !matched.Enabled {
		return AuthResult{
			Matched:       true,
			Key:           &view,
			DeniedStatus:  401,
			DeniedCode:    "authentication_error",
			DeniedMessage: "API key is disabled",
		}
	}
	if matched.ExpiresAt > 0 && now.UnixMilli() >= matched.ExpiresAt {
		return AuthResult{
			Matched:       true,
			Key:           &view,
			DeniedStatus:  401,
			DeniedCode:    "authentication_error",
			DeniedMessage: "API key has expired",
		}
	}
	daily := matched.DailyRequests
	if matched.DailyDate != today {
		daily = 0
	}
	if matched.MaxDailyRequests > 0 && daily >= matched.MaxDailyRequests {
		return AuthResult{
			Matched:       true,
			Key:           &view,
			DeniedStatus:  429,
			DeniedCode:    "rate_limit_error",
			DeniedMessage: dailyQuotaMessage,
		}
	}
	if matched.MaxTotalTokens > 0 && matched.TotalTokens >= matched.MaxTotalTokens {
		return AuthResult{
			Matched:       true,
			Key:           &view,
			DeniedStatus:  429,
			DeniedCode:    "rate_limit_error",
			DeniedMessage: tokenQuotaMessage,
		}
	}
	view.record = matched
	return AuthResult{Matched: true, Key: &view}
}

// Reserve atomically admits one inference request for a previously authenticated
// key. A token estimate is requested outside the lock only for token-limited
// keys. A successful reservation must be finished once the inference exits.
func (s *Store) Reserve(key *KeyView, candidates []string, estimate func() int64) (*Reservation, AuthResult) {
	var estimated int64
	for {
		s.mu.Lock()
		now := s.clock()
		rec := s.byID[key.ID]
		pending := s.pending[rec]
		denied := s.admissionDeniedLocked(key, rec, candidates, pending, now)
		if denied.DeniedStatus != 0 {
			s.mu.Unlock()
			return nil, denied
		}

		var tokens int64
		if rec.MaxTotalTokens > 0 {
			if estimated == 0 {
				s.mu.Unlock()
				estimated = max(1, estimate())
				continue // Recheck policy and balances after estimating.
			}
			remaining := rec.MaxTotalTokens - max(rec.TotalTokens, 0) - pending.tokens
			tokens = estimated
			if tokens > remaining {
				if pending.requests != 0 {
					s.mu.Unlock()
					return nil, quotaDenied(429, "rate_limit_error", tokenQuotaMessage)
				}
				// A final request can use a small remaining balance exclusively.
				tokens = remaining
			}
		}

		pending.requests++
		pending.tokens += tokens
		if tokens == 0 {
			pending.unbudgeted++
		}
		if s.pending == nil {
			s.pending = make(map[*KeyRecord]pendingQuota)
		}
		s.pending[rec] = pending
		r := &Reservation{store: s, record: rec, tokens: tokens}
		s.mu.Unlock()
		return r, AuthResult{}
	}
}

func quotaDenied(status int, code, message string) AuthResult {
	return AuthResult{Matched: true, DeniedStatus: status, DeniedCode: code, DeniedMessage: message}
}

func (s *Store) admissionDeniedLocked(key *KeyView, rec *KeyRecord, candidates []string, pending pendingQuota, now time.Time) AuthResult {
	switch {
	case rec == nil || rec != key.record:
		return quotaDenied(401, "authentication_error", "Invalid or missing API key")
	case !rec.Enabled:
		return quotaDenied(401, "authentication_error", "API key is disabled")
	case rec.ExpiresAt > 0 && now.UnixMilli() >= rec.ExpiresAt:
		return quotaDenied(401, "authentication_error", "API key has expired")
	}
	if !ModelAllowed(&KeyView{AllowedModels: rec.AllowedModels}, candidates) {
		return quotaDenied(403, "model_not_allowed", "model is not allowed for this API key")
	}
	// Usage belongs to the UTC completion day. Requests still in flight at
	// midnight can settle today, so they must still hold a slot today.
	var daily int64
	if rec.DailyDate == now.UTC().Format(time.DateOnly) {
		daily = max(rec.DailyRequests, 0)
	}
	if rec.MaxDailyRequests > 0 && pending.requests >= rec.MaxDailyRequests-daily {
		return quotaDenied(429, "rate_limit_error", dailyQuotaMessage)
	}
	if rec.MaxTotalTokens > 0 && (pending.unbudgeted != 0 ||
		pending.tokens >= rec.MaxTotalTokens-max(rec.TotalTokens, 0)) {
		return quotaDenied(429, "rate_limit_error", tokenQuotaMessage)
	}
	return AuthResult{}
}

// Observe raises the pending budget when an upstream Usage snapshot exceeds the
// estimate. It leaves durable totals to Finish.
func (r *Reservation) Observe(tokens int64) {
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.pending[r.record]
	if !ok || r.done || r.tokens == 0 || tokens <= r.tokens {
		return
	}
	otherTokens := pending.tokens - r.tokens
	if tokens > math.MaxInt64-otherTokens {
		// This amount cannot be tracked in the aggregate. Block admissions for
		// this key until the reservation finishes.
		pending.tokens = otherTokens
		pending.unbudgeted++
		r.tokens = 0
	} else {
		pending.tokens = otherTokens + tokens
		r.tokens = tokens
	}
	s.pending[r.record] = pending
}

// Finish releases the reservation and charges known usage at most once.
// countRequest and tokens are independent because a failed request can have
// reported usage without producing any downstream model content.
func (r *Reservation) Finish(countRequest bool, tokens int64) {
	s := r.store
	s.mu.Lock()
	if r.done {
		s.mu.Unlock()
		return
	}
	r.done = true
	rec := r.record
	if s.byID[rec.ID] != rec {
		s.mu.Unlock()
		return
	}
	pending := s.pending[rec]
	pending.requests--
	pending.tokens -= r.tokens
	if r.tokens == 0 {
		pending.unbudgeted--
	}
	if pending.requests == 0 {
		delete(s.pending, rec)
	} else {
		s.pending[rec] = pending
	}
	shouldFlush := s.recordUsageLocked(rec, countRequest, max(tokens, 0))
	s.mu.Unlock()
	if shouldFlush {
		_ = s.Flush()
	}
}

// RecordUsage records a completed use directly. Live inference uses Reserve and Finish.
func (s *Store) RecordUsage(id string, tokens int) {
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	rec := s.byID[id]
	shouldFlush := rec != nil && s.recordUsageLocked(rec, true, int64(max(tokens, 0)))
	s.mu.Unlock()
	if shouldFlush {
		_ = s.Flush()
	}
}

func (s *Store) recordUsageLocked(rec *KeyRecord, countRequest bool, tokens int64) bool {
	if !countRequest && tokens == 0 {
		return false
	}
	now := s.clock()
	if countRequest {
		today := now.UTC().Format(time.DateOnly)
		if rec.DailyDate != today {
			rec.DailyDate = today
			rec.DailyRequests = 0
		}
		rec.TotalRequests = addUsage(rec.TotalRequests, 1)
		rec.DailyRequests = addUsage(rec.DailyRequests, 1)
	}
	rec.TotalTokens = addUsage(rec.TotalTokens, tokens)
	rec.LastUsedAt = now.UnixMilli()
	s.dirtyGen++
	if s.hasPath() && (s.lastFlush.IsZero() || now.Sub(s.lastFlush) >= usageFlushWindow) {
		s.lastFlush = now
		return true
	}
	return false
}

func addUsage(current, delta int64) int64 {
	current = max(current, 0)
	return current + min(delta, math.MaxInt64-current)
}

// Flush persists any buffered usage counter updates to disk.
func (s *Store) Flush() error {
	if s == nil || !s.hasPath() {
		return nil
	}

	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	if s.dirtyGen == s.flushedGen {
		s.mu.Unlock()
		return nil
	}
	gen := s.dirtyGen
	now := s.clock()
	records := s.snapshotRecordsLocked(nil, "")
	s.mu.Unlock()

	if err := s.writeRecordsLocked(records); err != nil {
		return err
	}

	s.mu.Lock()
	if gen > s.flushedGen {
		s.flushedGen = gen
	}
	if s.lastFlush.IsZero() || now.After(s.lastFlush) {
		s.lastFlush = now
	}
	s.mu.Unlock()
	return nil
}

// RunPeriodicFlush persists buffered usage counter updates on a fixed interval
// (defaulting to usageFlushWindow when interval <= 0) until ctx is cancelled.
// Clean stores perform no disk writes, and transient write errors remain dirty
// so subsequent ticks retry automatically.
func (s *Store) RunPeriodicFlush(ctx context.Context, interval time.Duration) {
	if s == nil || !s.hasPath() || ctx == nil || ctx.Err() != nil {
		return
	}
	if interval <= 0 {
		interval = usageFlushWindow
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if err := s.Flush(); err != nil {
				log.Printf("WARN: [apikeys] periodic flush failed: %v", err)
			}
		}
	}
}

// ModelAllowed checks whether any normalized candidate matches the scoped key's
// optional allowed_models list. Empty allowed_models allows all globally visible models.
func ModelAllowed(key *KeyView, cands []string) bool {
	if key == nil || len(key.AllowedModels) == 0 {
		return true
	}
	allow := make(map[string]bool, len(key.AllowedModels))
	for _, m := range key.AllowedModels {
		if low := strings.ToLower(strings.TrimSpace(m)); low != "" {
			allow[low] = true
		}
	}
	for _, c := range cands {
		if low := strings.ToLower(strings.TrimSpace(c)); low != "" && allow[low] {
			return true
		}
	}
	return false
}
