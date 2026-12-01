// Package server exposes OpenAI Chat Completions, Anthropic Messages, and Codex Responses
// compatible HTTP endpoints backed by the Amazon Quick account pool and upstream client.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/semaphore"

	"awsquick2api/internal/apikeys"
	"awsquick2api/internal/auth"
	"awsquick2api/internal/config"
	"awsquick2api/internal/httpauth"
	"awsquick2api/internal/pool"
	"awsquick2api/internal/reqlog"
	"awsquick2api/internal/scheduler"
	"awsquick2api/internal/session"
	"awsquick2api/internal/upstream"
)

const ServiceName = "awsquick2api"

// Config wires dependencies into the HTTP gateway Handler.
type Config struct {
	Pool                    *pool.Pool
	Upstream                *upstream.Client
	Scheduler               *scheduler.Scheduler
	Session                 *session.Router
	Live                    *config.LiveHolder
	ReqLog                  *reqlog.Recorder
	AccountRefs             *reqlog.AccountRefs
	APIKeys                 *apikeys.Store
	Panel                   http.Handler
	MaxPayloadBytes         int64
	MaxInflightPayloadBytes int64
	MaxRotate               int
	QueueWaitTimeout        time.Duration
	MaxQueue                int
	Version                 string
}

// Handler is the root HTTP router for awsquick2api.
type Handler struct {
	cfg                  Config
	mux                  *http.ServeMux
	payloadBudget        *semaphore.Weighted
	health               *UpstreamHealthTracker
	sseKeepaliveInterval time.Duration
}

func NewHandler(cfg Config) *Handler {
	if cfg.MaxPayloadBytes <= 0 {
		cfg.MaxPayloadBytes = config.DefaultMaxPayloadBytes
	}
	if cfg.MaxInflightPayloadBytes <= 0 {
		cfg.MaxInflightPayloadBytes = config.DefaultMaxInflightPayloadBytes
	}
	cfg.MaxPayloadBytes = min(cfg.MaxPayloadBytes, cfg.MaxInflightPayloadBytes)
	if cfg.MaxRotate <= 0 {
		cfg.MaxRotate = 3
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	h := &Handler{
		cfg:                  cfg,
		mux:                  http.NewServeMux(),
		payloadBudget:        semaphore.NewWeighted(cfg.MaxInflightPayloadBytes),
		health:               NewUpstreamHealthTracker(),
		sseKeepaliveInterval: sseKeepaliveInterval,
	}

	// OpenAI Chat Completions & Models
	h.mux.HandleFunc("POST /v1/chat/completions", h.withBearerAuth(h.handleOpenAIChat))
	h.mux.HandleFunc("GET /v1/models", h.withDualAuth(h.handleModels))
	h.mux.HandleFunc("GET /v1/models/{id}", h.withDualAuth(h.handleModelGet))

	// Anthropic Messages (both /v1/messages and /messages aliases for Claude Code)
	h.mux.HandleFunc("POST /v1/messages", h.withAnthropicAuth(h.handleAnthropicMessages))
	h.mux.HandleFunc("POST /messages", h.withAnthropicAuth(h.handleAnthropicMessages))
	h.mux.HandleFunc("POST /v1/messages/count_tokens", h.withAnthropicAuth(h.handleAnthropicCountTokens))
	h.mux.HandleFunc("POST /messages/count_tokens", h.withAnthropicAuth(h.handleAnthropicCountTokens))

	// Codex / OpenAI Responses (both /v1/responses and /responses aliases)
	h.mux.HandleFunc("POST /v1/responses", h.withBearerAuth(h.handleResponses))
	h.mux.HandleFunc("POST /responses", h.withBearerAuth(h.handleResponses))
	h.mux.HandleFunc("GET /v1/responses", h.withBearerAuth(h.handleResponsesWSUnsupported))
	h.mux.HandleFunc("GET /responses", h.withBearerAuth(h.handleResponsesWSUnsupported))

	// Health probe
	h.mux.HandleFunc("GET /healthz", h.handleHealthz)

	// Embedded Web management panel
	if cfg.Panel != nil {
		h.mux.Handle("/panel/", cfg.Panel)
		h.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/panel/", http.StatusFound)
		})
	}
	return h
}

// UpstreamHealth returns the 5-minute sliding window upstream latency/5xx health summary.
func (h *Handler) UpstreamHealth() UpstreamHealthSnapshot {
	if h == nil {
		return UpstreamHealthSnapshot{WindowSeconds: int(upHealthWindow / time.Second)}
	}
	return h.health.Snapshot()
}

func isInferencePath(path string) bool {
	return strings.HasPrefix(path, "/v1/") ||
		path == "/messages" || strings.HasPrefix(path, "/messages/") ||
		path == "/responses" || strings.HasPrefix(path, "/responses/")
}

func matchCORSOrigin(origin string, allowed []string) (string, bool) {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" || len(allowed) == 0 {
		return "", false
	}
	for _, a := range allowed {
		if a == "*" {
			return "*", true
		}
		if strings.EqualFold(a, origin) {
			return origin, true
		}
	}
	return "", false
}

func hasWildcardOrigin(allowed []string) bool {
	for _, a := range allowed {
		if a == "*" {
			return true
		}
	}
	return false
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if isInferencePath(r.URL.Path) {
		if origins := h.loadSnapshot().CORSAllowedOrigins; len(origins) > 0 {
			if !hasWildcardOrigin(origins) {
				w.Header().Add("Vary", "Origin")
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				if allow, ok := matchCORSOrigin(origin, origins); ok {
					w.Header().Set("Access-Control-Allow-Origin", allow)
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, x-api-key, anthropic-version, anthropic-beta, x-aws-quick-conversation, session-id")
					w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id, X-Quick-Account, X-Quick-Actual-Model, X-Quick-Thread-Reused, X-Quick-Usage")
					w.Header().Set("Access-Control-Max-Age", "600")
					if r.Method == http.MethodOptions {
						w.WriteHeader(http.StatusNoContent)
						return
					}
				}
			}
		}
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) loadSnapshot() config.LiveSnapshot {
	if h.cfg.Live != nil {
		return h.cfg.Live.Load()
	}
	return config.LiveSnapshot{
		Upstream:          config.Default().Upstream,
		Thinking:          config.Default().Thinking,
		ClaudeAliases:     true,
		EmptyRetryEnabled: true,
		StrictPrivacyDLP:  true,
		MaxRotate:         h.cfg.MaxRotate,
	}
}

func (h *Handler) catalog() *upstream.ModelCatalog {
	if h.cfg.Upstream != nil {
		return h.cfg.Upstream.GetCatalog()
	}
	return upstream.DefaultCatalog()
}

func (h *Handler) apiKey() string {
	if h.cfg.Live != nil {
		return h.cfg.Live.Load().APIKey
	}
	return ""
}

func (h *Handler) maxRotate(snap config.LiveSnapshot) int {
	if snap.MaxRotate > 0 {
		return snap.MaxRotate
	}
	if h.cfg.MaxRotate > 0 {
		return h.cfg.MaxRotate
	}
	return 3
}

func (h *Handler) queueWaitTimeout() time.Duration {
	if h.cfg.QueueWaitTimeout > 0 {
		return h.cfg.QueueWaitTimeout
	}
	return 35 * time.Second
}

func (h *Handler) maxQueue() int {
	if h.cfg.MaxQueue > 0 {
		return h.cfg.MaxQueue
	}
	return 32
}

func (h *Handler) withBearerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.serveInference(w, r, next, httpauth.ExtractBearer, writeOpenAIError, "payload_too_large")
	}
}

func (h *Handler) withAnthropicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.serveInference(w, r, next, httpauth.ExtractAnthropic, writeAnthropicError, "request_too_large")
	}
}

const (
	minPayloadReservation        int64 = 64 << 10
	maxThreadConversationIDBytes       = 512
)

type authKeyDigestContextKey struct{}
type payloadBudgetContextKey struct{}
type scopedKeyContextKey struct{}

// deriveThreadSession binds an explicit client conversation/session identifier
// to the authenticated API key digest. Thread reuse only activates when the
// operator explicitly enables upstream.single_client_thread_reuse and the
// request carries X-Aws-Quick-Conversation or a protocol session ID (e.g.
// Anthropic metadata.user_id, Responses prompt_cache_key, Session-Id).
func deriveThreadSession(keyDigest [32]byte, dedicatedHeader, convID string) string {
	prefix := "hdr:"
	id := strings.TrimSpace(dedicatedHeader)
	if id == "" {
		prefix = "cid:"
		id = strings.TrimSpace(convID)
	}
	if len(id) == 0 || len(id) > maxThreadConversationIDBytes {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write(keyDigest[:])
	_, _ = h.Write([]byte(prefix))
	_, _ = h.Write([]byte(id))
	return hex.EncodeToString(h.Sum(nil))
}

func scopedKeyFromRequest(r *http.Request) *apikeys.KeyView {
	if r == nil {
		return nil
	}
	sk, _ := r.Context().Value(scopedKeyContextKey{}).(*apikeys.KeyView)
	return sk
}

func (h *Handler) authenticateInference(r *http.Request, extract func(*http.Request) string) (rawKey string, sk *apikeys.KeyView, status int, code, msg string) {
	master := h.apiKey()
	if !config.ValidAPIKey(master) {
		return "", nil, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key"
	}
	presented := strings.TrimSpace(extract(r))
	if presented == "" {
		return "", nil, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key"
	}
	if httpauth.Equal(presented, master) {
		return presented, nil, 0, "", ""
	}
	if h.cfg.APIKeys != nil {
		res := h.cfg.APIKeys.Authenticate(presented)
		if res.Matched {
			if res.DeniedStatus != 0 {
				return "", nil, res.DeniedStatus, res.DeniedCode, res.DeniedMessage
			}
			return presented, res.Key, 0, "", ""
		}
	}
	return "", nil, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key"
}

type payloadBudgetLease struct {
	mu           sync.Mutex
	budget       *semaphore.Weighted
	held         int64
	maxHeld      int64
	tooLargeCode string
}

func (l *payloadBudgetLease) acquireTo(target int64) bool {
	if l == nil || l.budget == nil {
		return true
	}
	target = min(max(target, minPayloadReservation), l.maxHeld)
	l.mu.Lock()
	defer l.mu.Unlock()
	if target <= l.held {
		return true
	}
	delta := target - l.held
	if !l.budget.TryAcquire(delta) {
		return false
	}
	l.held += delta
	return true
}

func (l *payloadBudgetLease) shrink(actualBytes int64) {
	if l == nil || l.budget == nil {
		return
	}
	target := min(max(actualBytes, minPayloadReservation), l.maxHeld)
	l.mu.Lock()
	if target < l.held {
		diff := l.held - target
		l.held = target
		l.budget.Release(diff)
	}
	l.mu.Unlock()
}

func (l *payloadBudgetLease) release() {
	if l == nil || l.budget == nil {
		return
	}
	l.mu.Lock()
	held := l.held
	l.held = 0
	l.mu.Unlock()
	if held > 0 {
		l.budget.Release(held)
	}
}

const maxDrainExcessBytes int64 = 8 << 20

// drainExcessBody drains a bounded slice of an oversized request body with a short
// deadline so HTTP/1.1 clients reliably receive the JSON 413 response instead of a
// TCP connection reset.
func drainExcessBody(w http.ResponseWriter, body io.Reader) {
	if body == nil {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.CopyN(io.Discard, body, maxDrainExcessBytes)
}

func (h *Handler) serveInference(
	w http.ResponseWriter,
	r *http.Request,
	next http.HandlerFunc,
	extract func(*http.Request) string,
	writeErr func(http.ResponseWriter, int, string, string),
	tooLargeCode string,
) {
	key, sk, errStatus, errCode, errMsg := h.authenticateInference(r, extract)
	if errStatus != 0 {
		writeErr(w, errStatus, errCode, errMsg)
		return
	}
	ctx := r.Context()
	if sk != nil {
		ctx = context.WithValue(ctx, scopedKeyContextKey{}, sk)
	}
	if r.Method == http.MethodPost {
		limit := h.cfg.MaxPayloadBytes
		size := r.ContentLength
		if size > limit {
			drainExcessBody(w, r.Body)
			writeErr(w, http.StatusRequestEntityTooLarge, tooLargeCode,
				fmt.Sprintf("Request body exceeds limit (%d bytes)", limit))
			return
		}
		// Known-length requests reserve their declared size up front; unknown-length
		// (chunked) requests start at minPayloadReservation and acquire incrementally as
		// bytes arrive in readBodyLimited so concurrent small chunked streams never starve.
		initialSize := minPayloadReservation
		if size > initialSize {
			initialSize = size
		}
		reservation := min(initialSize, h.cfg.MaxInflightPayloadBytes)
		if !h.payloadBudget.TryAcquire(reservation) {
			writeErr(w, http.StatusTooManyRequests, "rate_limit_error", "Concurrent request payload budget exhausted")
			return
		}
		lease := &payloadBudgetLease{
			budget:       h.payloadBudget,
			held:         reservation,
			maxHeld:      h.cfg.MaxInflightPayloadBytes,
			tooLargeCode: tooLargeCode,
		}
		defer lease.release()
		ctx = context.WithValue(ctx, payloadBudgetContextKey{}, lease)

		// Record the authenticated key digest so thread reuse (when explicitly
		// enabled) is always strictly isolated per API key.
		ctx = context.WithValue(ctx, authKeyDigestContextKey{}, sha256.Sum256([]byte(key)))
	}
	next(w, r.WithContext(ctx))
}

func (h *Handler) withDualAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sk, errStatus, errCode, errMsg := h.authenticateInference(r, httpauth.ExtractAnthropic)
		if errStatus != 0 {
			writeOpenAIError(w, errStatus, errCode, errMsg)
			return
		}
		if sk != nil {
			r = r.WithContext(context.WithValue(r.Context(), scopedKeyContextKey{}, sk))
		}
		next(w, r)
	}
}

func (h *Handler) readBodyLimited(
	w http.ResponseWriter,
	r *http.Request,
	writeErr func(http.ResponseWriter, int, string, string),
) ([]byte, bool) {
	if writeErr == nil {
		writeErr = writeOpenAIError
	}
	lease, _ := r.Context().Value(payloadBudgetContextKey{}).(*payloadBudgetLease)
	tooLargeCode := "payload_too_large"
	if lease != nil && lease.tooLargeCode != "" {
		tooLargeCode = lease.tooLargeCode
	}
	limit := h.cfg.MaxPayloadBytes
	origBody := r.Body
	r.Body = http.MaxBytesReader(w, origBody, limit)
	var (
		buf bytes.Buffer
		tmp [32 << 10]byte
	)
	for {
		n, err := r.Body.Read(tmp[:])
		if n > 0 {
			nextLen := int64(buf.Len() + n)
			if !lease.acquireTo(nextLen) {
				lease.release()
				writeErr(w, http.StatusTooManyRequests, "rate_limit_error", "Concurrent request payload budget exhausted")
				return nil, false
			}
			buf.Write(tmp[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			lease.release()
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				drainExcessBody(w, origBody)
				writeErr(w, http.StatusRequestEntityTooLarge, tooLargeCode,
					fmt.Sprintf("Request body exceeds limit (%d bytes)", limit))
				return nil, false
			}
			writeErr(w, http.StatusBadRequest, "invalid_request_error", "Failed to read request body")
			return nil, false
		}
	}
	raw := buf.Bytes()
	lease.shrink(int64(len(raw)))
	return raw, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeOpenAIError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    code,
			"code":    code,
		},
	})
}

func writeAnthropicError(w http.ResponseWriter, status int, errType, msg string) {
	writeJSON(w, status, map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    errType,
			"message": msg,
		},
	})
}

// turnOutcome captures everything needed by protocol encoders and reqlog after executing a chat turn.
type turnOutcome struct {
	ReqID        string
	Start        time.Time
	FirstEventAt time.Time
	Account      *auth.Account
	Slot         string
	Result       upstream.ChatResult
	EmptyRetried bool
}

// runChatTurn handles sticky conversation routing, proactive/401 token refresh, pre-output
// account rotation on 429/5xx, optional empty-output retry, and metadata-only reqlog recording.
func (h *Handler) runChatTurn(
	ctx context.Context,
	r *http.Request,
	path string,
	reqModel string,
	req upstream.ChatRequest,
	onStartStream func(acct *auth.Account, reqID string),
	onEvent func(ev upstream.ChatEvent),
) (*turnOutcome, *upstream.UpstreamError) {
	snap := h.loadSnapshot()
	cat := h.catalog()
	slot, spec, suffixEffort, known := cat.Resolve(reqModel, snap.Upstream.DefaultModel, snap.ClaudeAliases)
	if !modelPermitted(snap, cat, reqModel, slot, spec, suffixEffort, known) {
		return nil, &upstream.UpstreamError{
			Kind:       upstream.ErrKindInvalid,
			StatusCode: http.StatusForbidden,
			Code:       "model_not_allowed",
			Message:    fmt.Sprintf("model %q is not allowed on this gateway", reqModel),
		}
	}
	sk := scopedKeyFromRequest(r)
	var candidates []string
	if sk != nil {
		if known {
			candidates = modelCandidates(cat, reqModel, slot, spec, suffixEffort, known)
		}
		if !apikeys.ModelAllowed(sk, candidates) {
			return nil, &upstream.UpstreamError{
				Kind:       upstream.ErrKindInvalid,
				StatusCode: http.StatusForbidden,
				Code:       "model_not_allowed",
				Message:    fmt.Sprintf("model %q is not allowed for this API key", reqModel),
			}
		}
	}
	// The advanced tier is only served by accounts whose quota reports AdvancedEnabled;
	// routing it to ordinary accounts would fail upstream and wrongly penalise them.
	requireAdvanced := slot == "advanced"
	requireAttachments, imageErr := req.ValidateImageInputs(snap.Upstream.Attachments)
	if imageErr != nil {
		return nil, imageErr
	}
	if requireAttachments && !h.cfg.Pool.HasAttachmentAccount(requireAdvanced) {
		return nil, &upstream.UpstreamError{Kind: upstream.ErrKindInvalid, StatusCode: http.StatusBadRequest,
			Code: "unsupported_image_input", Message: "No configured account supports image attachments for this model"}
	}
	req.Slot = slot
	req.ThinkingEffort = upstream.ResolveThinkingEffort(snap.Thinking, reqModel, slot, suffixEffort, req.ThinkingEffort)
	strictDLP := snap.StrictPrivacyDLP
	req.StrictPrivacyDLP = &strictDLP
	if req.ConversationID == "" {
		req.ConversationID = upstream.ConversationIDFromHeaders(r.Header)
	}
	if keyDigest, ok := r.Context().Value(authKeyDigestContextKey{}).([32]byte); ok {
		req.ThreadSession = deriveThreadSession(keyDigest, r.Header.Get("X-Aws-Quick-Conversation"), req.ConversationID)
	}

	var (
		countRequest bool
		knownTokens  int64
	)
	if sk != nil {
		if ctx.Err() != nil {
			return nil, &upstream.UpstreamError{StatusCode: 499, Code: "client_canceled", Message: "client canceled"}
		}
		reservation, denied := h.cfg.APIKeys.Reserve(sk, candidates, func() int64 {
			return estimateScopedTurnTokens(req, spec.MaxOutputTokens)
		})
		if denied.DeniedStatus != 0 {
			message := denied.DeniedMessage
			if denied.DeniedCode == "model_not_allowed" {
				message = fmt.Sprintf("model %q is not allowed for this API key", reqModel)
			}
			return nil, &upstream.UpstreamError{
				StatusCode: denied.DeniedStatus, Code: denied.DeniedCode, Message: message,
			}
		}
		defer func() { reservation.Finish(countRequest, knownTokens) }()
		req.ObserveUsage = func(usage upstream.Usage) {
			reservation.Observe(int64(usage.TotalTokens))
		}
	}

	reqID := reqlog.NewRequestID()
	start := time.Now()

	// Derive sticky conversation key for account affinity.
	rawMsgs := make([]any, len(req.Messages))
	for i, m := range req.Messages {
		rawMsgs[i] = m
	}
	sessKey := session.DeriveKey(req.ConversationID, rawMsgs)
	var preferredUID string
	if h.cfg.Session != nil && sessKey != "" {
		if uid, _, ok := h.cfg.Session.Lookup(sessKey); ok {
			preferredUID = uid
		}
	}

	maxRot := h.maxRotate(snap)
	excluded := map[string]bool{}
	var (
		lastErr      *upstream.UpstreamError
		lastAcct     *auth.Account
		emptyRetried bool
	)

	recordResult := func(acct *auth.Account, status int, errCode string, out *turnOutcome) {
		var ttfb time.Duration
		if out != nil && !out.FirstEventAt.IsZero() {
			ttfb = out.FirstEventAt.Sub(start)
		}
		h.health.Record(status, ttfb)
		if h.cfg.ReqLog == nil {
			return
		}
		e := reqlog.Entry{
			ID:             reqID,
			Timestamp:      start.UnixMilli(),
			Path:           path,
			RequestedModel: reqModel,
			ModelSlot:      slot,
			Status:         status,
			ErrorCode:      errCode,
			Stream:         req.Stream,
			TotalMs:        time.Since(start).Milliseconds(),
			EmptyRetried:   emptyRetried,
		}
		if sk != nil {
			e.KeyID = sk.ID
		}
		if acct != nil {
			e.AccountRef = h.cfg.AccountRefs.Ref(acct.UID)
		}
		if out != nil {
			e.ActualModel = out.Result.Usage.ResolvedModel
			e.ThreadReused = out.Result.ThreadReused
			e.PromptTokens = out.Result.Usage.PromptTokens
			e.CompletionTokens = out.Result.Usage.CompletionTokens
			e.CacheReadTokens = out.Result.Usage.CacheReadTokens
			if !out.FirstEventAt.IsZero() {
				e.TTFBMs = ttfb.Milliseconds()
			}
		}
		h.cfg.ReqLog.Record(e)
	}

	for attempt := 0; attempt < maxRot; attempt++ {
		if ctx.Err() != nil {
			return nil, &upstream.UpstreamError{StatusCode: 499, Code: "client_canceled", Message: "client canceled"}
		}

		pref := preferredUID
		if excluded[pref] {
			pref = ""
		}
		lease, aerr := h.cfg.Pool.AcquireWith(ctx, pool.AcquireOptions{
			PreferredUID:       pref,
			Exclude:            excluded,
			WaitTimeout:        h.queueWaitTimeout(),
			MaxWaiters:         h.maxQueue(),
			RequireAdvanced:    requireAdvanced,
			RequireAttachments: requireAttachments,
		})
		if aerr != nil {
			if ctx.Err() != nil {
				return nil, &upstream.UpstreamError{StatusCode: 499, Code: "client_canceled", Message: "client canceled"}
			}
			status := http.StatusServiceUnavailable
			code := "no_accounts_available"
			switch {
			case errors.Is(aerr, pool.ErrPoolBusy):
				status = http.StatusTooManyRequests
				code = "pool_busy"
			case errors.Is(aerr, pool.ErrNoAttachmentAccounts) && lastErr == nil:
				status = http.StatusBadRequest
				code = "unsupported_image_input"
			case errors.Is(aerr, pool.ErrNoAdvancedAccounts) && lastErr == nil && !h.cfg.Pool.HasAdvancedAccount():
				// Only a pool with no advanced-capable account at all is a client
				// error. Advanced accounts that exist but are excluded, cooling down
				// or circuit-broken keep the normal 503 (or lastErr after rotation).
				status = http.StatusBadRequest
				code = "model_not_available"
			}
			ue := &upstream.UpstreamError{StatusCode: status, Code: code, Message: reqlog.ScrubCredentials(aerr.Error())}
			if code == "model_not_available" || code == "unsupported_image_input" {
				ue.Kind = upstream.ErrKindInvalid
			}
			if lastErr != nil {
				ue = lastErr
			}
			recordResult(lastAcct, ue.StatusCode, ue.Code, nil)
			return nil, ue
		}

		out, ue, rotate := func() (*turnOutcome, *upstream.UpstreamError, bool) {
			// Every exit path of a single-account attempt (success, cancel, 401 refresh
			// retry, empty-reply retry, rotation) must release the concurrency lease.
			defer lease.Release()
			acct := lease.Account
			lastAcct = acct

			// Proactive refresh if access token is within 2 minutes of expiring.
			// Use a bounded detached context so a client disconnect mid-refresh
			// never drops a single-use rotated refresh token from the IdP.
			if h.cfg.Scheduler != nil && acct.NeedsRefresh(time.Now(), 2*time.Minute) {
				rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
				_ = h.cfg.Scheduler.RefreshLeaseTokenIfStale(rctx, lease, acct.AccessToken)
				rcancel()
				if fresh := lease.CurrentAccount(); fresh != nil {
					acct = fresh
				}
			}

			authRefreshed := false
			for {
				var (
					// streamMu serializes the header_wait timer callback, upstream
					// events, and the post-Chat bookkeeping so that onStartStream /
					// onEvent never run concurrently and never run after this attempt
					// has handed the ResponseWriter back to the caller.
					streamMu     sync.Mutex
					committed    bool
					turnDone     bool
					timerStopped bool
					firstEventAt time.Time
					waitTimer    *time.Timer
					timerExited  chan struct{}
				)
				commitStreamLocked := func() {
					if committed {
						return
					}
					committed = true
					if waitTimer != nil && waitTimer.Stop() {
						timerStopped = true
					}
					if onStartStream != nil {
						onStartStream(acct, reqID)
					}
				}

				if req.Stream && !req.DelayOutput() && onStartStream != nil && snap.Upstream.HeaderWaitSeconds > 0 {
					// Create the timer and publish waitTimer/timerExited while holding
					// streamMu: the callback acquires streamMu before reading waitTimer
					// (via commitStreamLocked), which gives a happens-before edge even
					// when the timer fires before any upstream event.
					exited := make(chan struct{})
					streamMu.Lock()
					timerExited = exited
					waitTimer = time.AfterFunc(time.Duration(snap.Upstream.HeaderWaitSeconds)*time.Second, func() {
						defer close(exited)
						streamMu.Lock()
						defer streamMu.Unlock()
						if turnDone {
							return
						}
						commitStreamLocked()
					})
					streamMu.Unlock()
				}

				res, cerr := h.cfg.Upstream.Chat(ctx, acct, req, func(ev upstream.ChatEvent) {
					streamMu.Lock()
					defer streamMu.Unlock()
					if turnDone {
						return
					}
					if firstEventAt.IsZero() {
						firstEventAt = time.Now()
					}
					if req.Stream {
						commitStreamLocked()
						if onEvent != nil {
							// Header wait, protocol opening frames and keepalives
							// alone never make a failed turn billable.
							countRequest = countRequest || ev.Text != ""
							onEvent(ev)
						}
					}
				})

				// Preserve known upstream usage across retries so a subsequent failed
				// attempt reporting zero usage cannot erase earlier billed tokens.
				if tok := int64(res.Usage.TotalTokens); tok > knownTokens {
					knownTokens = tok
				}
				streamMu.Lock()
				turnDone = true
				timerFired := false
				if waitTimer != nil && !timerStopped && !waitTimer.Stop() {
					// The AfterFunc callback has fired (or is about to run); wait for
					// it to exit so no goroutine touches the ResponseWriter later.
					timerFired = true
				}
				timerStopped = true
				wasCommitted := committed
				firstAt := firstEventAt
				streamMu.Unlock()
				if timerFired {
					<-timerExited
				}

				hasOutput := strings.TrimSpace(res.Text) != "" || len(res.ToolCalls) > 0
				if cerr == nil && hasOutput {
					// A failed downstream write can cancel the stream after
					// upstream has already completed and reported its usage.
					// Settle the completed attempt's reported usage.
					knownTokens = int64(res.Usage.TotalTokens)
					countRequest = true
					lease.MarkSuccess(res.Usage.TotalTokens)
					if ctx.Err() == nil && req.Stream && !wasCommitted && onStartStream != nil {
						streamMu.Lock()
						commitStreamLocked()
						streamMu.Unlock()
					}
				}

				// A downstream write can cancel the context even on the last event
				// of an otherwise successful upstream turn.
				if ctx.Err() != nil {
					recordResult(acct, 499, "client_canceled", nil)
					return nil, &upstream.UpstreamError{StatusCode: 499, Code: "client_canceled", Message: "client canceled"}, false
				}

				// Check for empty output (no text and no tool calls) before committing.
				if cerr == nil && !hasOutput {
					if snap.EmptyRetryEnabled && !wasCommitted && !emptyRetried {
						emptyRetried = true
						log.Printf("[server] empty reply from account_ref=%s; retrying once", h.cfg.AccountRefs.Ref(acct.UID))
						continue
					}
					cerr = (&upstream.UpstreamError{
						Kind:       upstream.ErrKindUpstream,
						StatusCode: http.StatusBadGateway,
						Code:       "upstream_empty_response",
						Message:    "Amazon Quick returned an empty response with no text or tool calls",
					}).Normalize()
				}

				if cerr == nil {
					if h.cfg.Session != nil && sessKey != "" {
						h.cfg.Session.Bind(sessKey, acct.UID, req.ConversationID)
					}
					resOut := &turnOutcome{
						ReqID:        reqID,
						Start:        start,
						FirstEventAt: firstAt,
						Account:      acct,
						Slot:         slot,
						Result:       res,
						EmptyRetried: emptyRetried,
					}
					recordResult(acct, http.StatusOK, "", resOut)
					return resOut, nil, false
				}

				var uerr *upstream.UpstreamError
				if !errors.As(cerr, &uerr) {
					uerr = (&upstream.UpstreamError{Kind: upstream.ErrKindUpstream, StatusCode: http.StatusBadGateway, Message: reqlog.ScrubCredentials(cerr.Error())}).Normalize()
				} else {
					cp := *uerr
					cp.Message = reqlog.ScrubCredentials(cp.Message)
					uerr = cp.Normalize()
				}
				lastErr = uerr

				// An opening SSE frame or a delta makes retries unsafe. A transport
				// failure at that point leaves the account and its affinity intact.
				if wasCommitted && uerr.Kind == upstream.ErrKindTransport && !uerr.IsRateLimit() {
					recordResult(acct, uerr.StatusCode, uerr.Code, nil)
					return nil, uerr, false
				}

				// Pre-output 401: try forcing a single token refresh on this account.
				alreadyPenalized := false
				if !wasCommitted && uerr.IsAuthError() && !authRefreshed && h.cfg.Scheduler != nil {
					authRefreshed = true
					log.Printf("[server] 401 on account_ref=%s; attempting token refresh and single retry", h.cfg.AccountRefs.Ref(acct.UID))
					rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
					rerr := h.cfg.Scheduler.RefreshLeaseTokenIfStale(rctx, lease, acct.AccessToken)
					rcancel()
					if ctx.Err() != nil {
						recordResult(acct, 499, "client_canceled", nil)
						return nil, &upstream.UpstreamError{StatusCode: 499, Code: "client_canceled", Message: "client canceled"}, false
					}
					if fresh := lease.CurrentAccount(); fresh != nil && fresh.AccessToken != acct.AccessToken {
						acct = fresh
						continue
					}
					if rerr != nil {
						var se *auth.StepError
						if errors.As(rerr, &se) && se.Expired {
							log.Printf("WARN: [server] account_ref=%s refresh expired; rotating", h.cfg.AccountRefs.Ref(acct.UID))
							alreadyPenalized = true
						} else {
							lease.MarkSoftFailure("401_refresh_failed")
							alreadyPenalized = true
						}
					}
				}

				// Explicit rate limits still affect account eligibility after SSE starts.
				if !alreadyPenalized {
					if uerr.IsRateLimit() {
						lease.MarkRateLimited("quota_exhausted", uerr.RetryAfter)
					} else if uerr.ShouldSwitchAccount() {
						lease.MarkSoftFailure(fmt.Sprintf("http_%d_%s", uerr.StatusCode, uerr.Kind))
					}
				}

				if h.cfg.Session != nil && sessKey != "" && uerr.ShouldSwitchAccount() {
					h.cfg.Session.Unbind(sessKey)
				}
				excluded[acct.UID] = true

				// Once stream headers have already been flushed to the client, do not rotate.
				if wasCommitted || !uerr.ShouldSwitchAccount() {
					recordResult(acct, uerr.StatusCode, uerr.Code, nil)
					return nil, uerr, false
				}
				return nil, nil, true
			}
		}()
		if !rotate {
			return out, ue
		}
	}

	if lastErr == nil {
		lastErr = &upstream.UpstreamError{StatusCode: http.StatusBadGateway, Code: "upstream_error", Message: "all retry attempts failed"}
	}
	recordResult(lastAcct, lastErr.StatusCode, lastErr.Code, nil)
	return nil, lastErr
}

// estimateScopedTurnTokens budgets concurrent work before Amazon Quick reports
// actual usage. The output hint is not enforced by the upstream.
func estimateScopedTurnTokens(req upstream.ChatRequest, catalogOutputLimit int) int64 {
	var runes, images int64
	countJSON := func(value any) {
		if value != nil {
			if raw, err := json.Marshal(value); err == nil {
				runes += int64(utf8.RuneCount(raw))
			}
		}
	}
	for _, msg := range req.Messages {
		textRunes, imageCount := estimateAnthropicValue(msg)
		runes += int64(textRunes)
		images += int64(imageCount)
		countJSON(msg["tool_calls"])
		countJSON(msg["function_call"])
	}
	countJSON(req.Tools)
	countJSON(req.Functions)
	countJSON(req.ToolChoice)
	countJSON(req.ResponseFormat)

	const defaultOutputBudget = 1024
	output := req.MaxOutputTokens
	if output <= 0 {
		output = defaultOutputBudget
	}
	if catalogOutputLimit > 0 {
		output = min(output, catalogOutputLimit)
	}
	input := max(1, (runes+2)/3+images*imageTokenEstimate)
	return input + int64(output)
}

func (h *Handler) setGatewayResponseHeaders(w http.ResponseWriter, reqID string, acct *auth.Account, actualModel string, threadReused bool) {
	if reqID != "" {
		w.Header().Set("X-Request-Id", reqID)
	}
	if acct != nil {
		if id := h.cfg.AccountRefs.ResponseID(acct.UID); id != "" {
			w.Header().Set("X-Quick-Account", id)
		}
	}
	if actualModel != "" {
		w.Header().Set("X-Quick-Actual-Model", actualModel)
	}
	if threadReused {
		w.Header().Set("X-Quick-Thread-Reused", "true")
	}
}

func modelCandidates(cat *upstream.ModelCatalog, reqModel, slot string, spec upstream.ModelSpec, suffixEffort string, known bool) []string {
	key := strings.ToLower(strings.TrimSpace(reqModel))
	if idx := strings.LastIndexByte(key, '/'); idx >= 0 {
		key = key[idx+1:]
	}
	specID := strings.ToLower(spec.ID)
	slotLow := strings.ToLower(strings.TrimSpace(slot))
	cands := []string{key, specID, slotLow}
	if suffixEffort != "" && specID != "" {
		cands = append(cands, specID+"-"+suffixEffort)
	}
	if !known && cat != nil && slotLow != "" {
		for _, s := range cat.Specs {
			if strings.EqualFold(s.Slot, slotLow) {
				if id := strings.ToLower(strings.TrimSpace(s.ID)); id != "" {
					cands = append(cands, id)
				}
				break
			}
		}
	}
	return cands
}

// modelPermitted enforces models.allowed / models.hidden at inference time so that
// callers cannot bypass the GET /v1/models visibility rules by naming a model directly
// or sending an unknown model name that falls back to the default slot.
// The resolved default is subject to the same policy when the client omits the model.
func modelPermitted(snap config.LiveSnapshot, cat *upstream.ModelCatalog, reqModel, slot string, spec upstream.ModelSpec, suffixEffort string, known bool) bool {
	cands := modelCandidates(cat, reqModel, slot, spec, suffixEffort, known)
	for _, c := range cands {
		if c != "" && snap.HiddenModels[c] {
			return false
		}
	}
	if !snap.AllowlistEnabled {
		return true
	}
	if !known {
		return false
	}
	for _, c := range cands {
		if c != "" && snap.AllowedModels[c] {
			return true
		}
	}
	return false
}

func writeUpstreamErrorWithRetryAfter(w http.ResponseWriter, ue *upstream.UpstreamError, anthropic bool) {
	if ue == nil {
		if anthropic {
			writeAnthropicError(w, http.StatusBadGateway, "api_error", "upstream error")
		} else {
			writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "upstream error")
		}
		return
	}
	if ue.RetryAfter > 0 {
		secs := int(ue.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		if secs > 6*3600 {
			secs = 6 * 3600
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
	status := ue.StatusCode
	if status < 400 {
		status = http.StatusBadGateway
	}
	msg := reqlog.ScrubCredentials(ue.Error())
	if anthropic {
		writeAnthropicError(w, status, anthropicErrorType(status), msg)
		return
	}
	writeOpenAIError(w, status, ue.Code, msg)
}

func anthropicErrorType(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusGatewayTimeout:
		return "overloaded_error"
	default:
		return "api_error"
	}
}
