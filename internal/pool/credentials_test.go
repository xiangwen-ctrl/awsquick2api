package pool

import (
	"path/filepath"
	"testing"

	"awsquick2api/internal/auth"
)

func newCredentialStore(t *testing.T) (CredentialStore, *auth.Account) {
	t.Helper()
	vault, err := auth.NewVaultFromKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := CredentialStore{Pool: New(Config{}), Dir: t.TempDir(), Vault: vault}
	acct := &auth.Account{UID: "soc_test_1", Provider: auth.ProviderSocial, AccessToken: "before", DeviceID: auth.NewUUID()}
	if saved, err := store.Put(acct, false, false); err != nil || !saved {
		t.Fatalf("initial credentials not saved: %v", err)
	}
	return store, acct
}

func TestCredentialStoreRejectsSupersededRevision(t *testing.T) {
	for _, replace := range []bool{false, true} {
		store, original := newCredentialStore(t)
		_, before := store.Pool.CredentialSnapshot(original.UID)
		if err := store.Delete(original.UID); err != nil {
			t.Fatal(err)
		}
		if replace {
			next := original.Clone()
			next.AccessToken = "replacement"
			if saved, err := store.Put(next, false, false); err != nil || !saved {
				t.Fatalf("replacement credentials not saved: %v", err)
			}
		}
		updated := original.Clone()
		updated.AccessToken = "superseded"
		if saved, err := store.CommitRefresh(original.UID, before, updated); err != nil || saved != nil {
			t.Fatalf("stale credential revision accepted: %v", err)
		}
		disk, err := auth.LoadDir(store.Dir, store.Vault)
		if err != nil || (replace && (len(disk) != 1 || disk[0].AccessToken != "replacement")) || (!replace && len(disk) != 0) {
			t.Fatalf("unexpected credential state after administrative update: %v", err)
		}
	}
}

func TestCredentialStoreRetainsRotationAndRetriesDiskWrite(t *testing.T) {
	store, acct := newCredentialStore(t)
	snapshot, version := store.Pool.CredentialSnapshot(acct.UID)
	if _, err := store.Rename(acct.UID, "new label"); err != nil {
		t.Fatal(err)
	}

	unwritable := store
	unwritable.Dir = filepath.Join(store.Dir, acct.UID+".json")
	snapshot.AccessToken = "rotated"
	saved, err := unwritable.CommitRefresh(acct.UID, version, snapshot)
	if err == nil || saved == nil || saved.AccessToken != "rotated" || saved.CustomName != "new label" {
		t.Fatalf("rotation or rename was lost on save failure, error=%v", err)
	}
	if pending := store.PendingUIDs(); len(pending) != 1 || pending[0] != acct.UID {
		t.Fatalf("wrong pending credential writes: %v", pending)
	}
	if attempted, err := store.FlushPending(acct.UID); err != nil || !attempted {
		t.Fatalf("retry did not persist credentials: %v", err)
	}
	disk, err := auth.LoadDir(store.Dir, store.Vault)
	if err != nil || len(disk) != 1 || disk[0].AccessToken != "rotated" || disk[0].CustomName != "new label" {
		t.Fatalf("disk did not receive both updates, error=%v", err)
	}
	if pending := store.PendingUIDs(); len(pending) != 0 {
		t.Fatalf("successful retry left pending state: %v", pending)
	}
}

func TestLeaseSurvivesCredentialUpdates(t *testing.T) {
	store, acct := newCredentialStore(t)
	p := store.Pool
	lease, err := p.AcquireWith(t.Context(), AcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()

	updated := acct.Clone()
	updated.AccessToken = "updated"
	p.AddOrUpdate(updated)
	if current := lease.CurrentAccount(); current == nil || current.AccessToken != "updated" {
		t.Fatal("the original lease could not see the updated account")
	}
	updated.AccessToken = "synced"
	p.SyncAccounts([]*auth.Account{updated})
	current, version := p.CredentialSnapshotForLease(lease)
	if current == nil || current.AccessToken != "synced" {
		t.Fatal("sync replaced the retained entry")
	}
	current.AccessToken = "rotated"
	if saved, err := store.CommitRefresh(acct.UID, version, current); err != nil || saved == nil {
		t.Fatalf("refresh was not committed: %v", err)
	}
	if fresh, latest := p.CredentialSnapshotForLease(lease); latest == version || fresh == nil || fresh.AccessToken != "rotated" {
		t.Fatal("the original lease could not see the rotated credentials")
	}

	if cooldown := lease.MarkSoftFailure("temporary failure"); cooldown != p.cfg.SoftCooldown {
		t.Fatalf("soft failure cooldown = %s, want %s", cooldown, p.cfg.SoftCooldown)
	}
	lease.MarkSuccess(17)
	lease.MarkRateLimited("quota_exhausted", p.cfg.SoftCooldown)
	if got := p.Snapshot()[0]; got.InFlight != 1 || got.TotalReqs != 1 || got.TotalTokens != 17 || got.CooldownReason != "quota_exhausted" {
		t.Fatalf("updated account did not receive the lease's results: %+v", got)
	}
	if e := p.byUID[acct.UID]; e.consecFails != 0 || e.softHits != 0 {
		t.Fatalf("success did not reset failures: consecutive=%d soft=%d", e.consecFails, e.softHits)
	}
	lease.Release()
	if got := p.Summary().InFlight; got != 0 {
		t.Fatalf("in-flight after releasing refreshed account = %d, want 0", got)
	}
}

func TestOldLeaseCannotFlushReplacementCredentials(t *testing.T) {
	store, acct := newCredentialStore(t)
	old, err := store.Pool.AcquireWith(t.Context(), AcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Release()
	if err := store.Delete(acct.UID); err != nil {
		t.Fatal(err)
	}
	if saved, err := store.Put(acct, false, false); err != nil || !saved {
		t.Fatalf("replacement was not saved: %v", err)
	}
	current, err := store.Pool.AcquireWith(t.Context(), AcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer current.Release()
	snapshot, version := store.Pool.CredentialSnapshotForLease(current)
	snapshot.AccessToken = "replacement rotation"
	unwritable := store
	unwritable.Dir = filepath.Join(store.Dir, acct.UID+".json")
	if saved, err := unwritable.CommitRefresh(acct.UID, version, snapshot); err == nil || saved == nil {
		t.Fatalf("expected rotated credentials to remain pending after disk failure: %v", err)
	}
	if attempted, err := store.FlushPendingForLease(old); err != nil || attempted {
		t.Fatalf("old lease tried to write the replacement's credentials: attempted=%t err=%v", attempted, err)
	}
	if attempted, err := store.FlushPendingForLease(current); err != nil || !attempted {
		t.Fatalf("current lease did not flush its pending credentials: attempted=%t err=%v", attempted, err)
	}
	disk, err := auth.LoadDir(store.Dir, store.Vault)
	if err != nil || len(disk) != 1 || disk[0].AccessToken != snapshot.AccessToken || len(store.PendingUIDs()) != 0 {
		t.Fatalf("replacement credential retry did not persist and clear pending state: %v", err)
	}
}
