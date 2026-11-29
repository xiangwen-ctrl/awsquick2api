package pool

import (
	"time"

	"awsquick2api/internal/auth"
)

const quotaAdvancedTTL = 2 * time.Minute

type quotaAdvancedProbe struct {
	revision  uint64
	checkedAt time.Time
	enabled   bool
}

// QuotaTarget identifies the account entry for a quota refresh, including token preparation.
type QuotaTarget struct {
	uid   string
	entry *entry
}

// QuotaQuery binds an upstream query to the entry, credentials and order at its start.
type QuotaQuery struct {
	target   QuotaTarget
	revision uint64
	sequence uint64
}

// QuotaResult holds the outcome of a single query. AdvancedCheckedAt marks a fresh probe.
type QuotaResult struct {
	Quota             QuotaInfo
	Failed            bool
	UseCachedAdvanced bool
	AdvancedCheckedAt time.Time
}

// QuotaCommit describes the submitted result or the newer outcome that superseded it.
// Current is false when the query's account or credentials are no longer current.
type QuotaCommit struct {
	Quota   QuotaInfo
	Current bool
	Applied bool
	Failed  bool
}

func (p *Pool) SnapshotQuotaTarget(uid string) (QuotaTarget, *auth.Account) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[uid]; e != nil && e.acct != nil {
		return QuotaTarget{uid: uid, entry: e}, e.acct.Clone()
	}
	return QuotaTarget{}, nil
}

func (p *Pool) quotaTargetEntryLocked(target QuotaTarget) *entry {
	if e := p.byUID[target.uid]; e != nil && e == target.entry && e.acct != nil {
		return e
	}
	return nil
}

// BeginQuotaQuery snapshots the credentials that will actually be sent upstream.
func (p *Pool) BeginQuotaQuery(target QuotaTarget) (*auth.Account, QuotaQuery) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.quotaTargetEntryLocked(target); e != nil {
		e.quotaIssued++
		return e.acct.Clone(), QuotaQuery{target: target, revision: e.credentialVersion, sequence: e.quotaIssued}
	}
	return nil, QuotaQuery{}
}

func (p *Pool) quotaQueryEntryLocked(query QuotaQuery) *entry {
	if e := p.quotaTargetEntryLocked(query.target); e != nil && e.credentialVersion == query.revision {
		return e
	}
	return nil
}

func (p *Pool) HasCachedQuotaAdvanced(query QuotaQuery, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.quotaQueryEntryLocked(query); e != nil {
		probe := e.advancedProbe
		return probe.revision == query.revision && !probe.checkedAt.IsZero() && now.Sub(probe.checkedAt) < quotaAdvancedTTL
	}
	return false
}

func (p *Pool) CommitQuotaQuery(query QuotaQuery, result QuotaResult) QuotaCommit {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.quotaQueryEntryLocked(query)
	if e == nil {
		return QuotaCommit{}
	}
	// A pending newer query can still fail to produce an outcome. Advance the
	// watermark only here, including when the accepted outcome is a failure.
	if query.sequence <= e.quotaApplied {
		return QuotaCommit{Quota: e.quota, Current: true, Failed: e.quotaFailed}
	}
	e.quotaApplied = query.sequence
	e.quotaFailed = result.Failed
	if result.Failed {
		p.markQuotaErrorLocked(e, QuotaRefreshFailed)
	} else {
		q := result.Quota
		if !result.AdvancedCheckedAt.IsZero() {
			e.advancedProbe = quotaAdvancedProbe{revision: query.revision, checkedAt: result.AdvancedCheckedAt, enabled: q.AdvancedEnabled}
			q.AdvancedKnown = true
		} else if result.UseCachedAdvanced && e.advancedProbe.revision == query.revision {
			// Merge the currently accepted probe even if it changed while this query ran.
			q.AdvancedEnabled = e.advancedProbe.enabled
			q.AdvancedKnown = true
		}
		p.updateQuotaLocked(e, q)
	}
	return QuotaCommit{Quota: e.quota, Current: true, Applied: true, Failed: result.Failed}
}
