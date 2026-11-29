package pool

import (
	"testing"
	"time"
)

func TestQuotaCommitRejectsStaleResultsWithoutSideEffects(t *testing.T) {
	for _, scenario := range []string{"out_of_order", "credential_rotation", "replaced_entry"} {
		t.Run(scenario, func(t *testing.T) {
			p := newTestPool(StrategyWeighted, 1, "a1")
			target, acct := p.SnapshotQuotaTarget("a1")
			_, old := p.BeginQuotaQuery(target)
			var current QuotaQuery
			now := time.Now()
			switch scenario {
			case "out_of_order":
				_, current = p.BeginQuotaQuery(target)
				p.CommitQuotaQuery(current, QuotaResult{AdvancedCheckedAt: now})
			case "credential_rotation":
				p.AddOrUpdate(acct)
				// The old sequence would still be eligible without the revision check.
			case "replaced_entry":
				p.Remove("a1")
				p.AddOrUpdate(acct)
			}
			p.MarkRateLimited("a1", "quota_exhausted", time.Hour)
			e := p.byUID["a1"]
			before := *e
			dirty, notify := p.dirtyGen, p.notifyCh
			for _, result := range []QuotaResult{
				{Quota: QuotaInfo{Known: true, AdvancedEnabled: true}, AdvancedCheckedAt: now.Add(time.Second)},
				{Failed: true},
			} {
				got := p.CommitQuotaQuery(old, result)
				if got.Applied || got.Current != (scenario == "out_of_order") {
					t.Fatalf("invalid commit status: %+v", got)
				}
				if *e != before || p.dirtyGen != dirty || p.notifyCh != notify {
					t.Fatal("rejected commit changed account state, persistence or notifications")
				}
			}
		})
	}
}

func TestQuotaAdvancedCacheExpiresFromAcceptedProbe(t *testing.T) {
	p := newTestPool(StrategyWeighted, 1, "a1")
	target, _ := p.SnapshotQuotaTarget("a1")
	_, first := p.BeginQuotaQuery(target)
	start := time.Now()
	q := p.CommitQuotaQuery(first, QuotaResult{Quota: QuotaInfo{AdvancedEnabled: true}, AdvancedCheckedAt: start})
	if !q.Applied || !q.Quota.AdvancedKnown || !q.Quota.AdvancedEnabled {
		t.Fatalf("probe did not commit: %+v", q)
	}
	_, cached := p.BeginQuotaQuery(target)
	if !p.HasCachedQuotaAdvanced(cached, start.Add(quotaAdvancedTTL-time.Second)) {
		t.Fatal("accepted probe expired too early")
	}
	q = p.CommitQuotaQuery(cached, QuotaResult{UseCachedAdvanced: true})
	if !q.Applied || !q.Quota.AdvancedKnown || !q.Quota.AdvancedEnabled {
		t.Fatalf("cached probe did not carry forward: %+v", q)
	}
	_, next := p.BeginQuotaQuery(target)
	if p.HasCachedQuotaAdvanced(next, start.Add(quotaAdvancedTTL)) {
		t.Fatal("cache hit extended the probe's validity")
	}
}
