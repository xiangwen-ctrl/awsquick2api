package pool

import (
	"fmt"
	"strings"
	"time"

	"awsquick2api/internal/auth"
)

// CredentialStore serializes disk and pool credential updates for each account.
type CredentialStore struct {
	Pool  *Pool
	Dir   string
	Vault *auth.Vault
}

func (p *Pool) setCredentialLocked(e *entry, acct *auth.Account, pending bool, bumpIdentity bool) {
	p.credentialSeq++
	if bumpIdentity || e.identityVersion == 0 {
		p.identitySeq++
		e.identityVersion = p.identitySeq
	}
	cp := acct.Clone()
	cp.IdentityGen = e.identityVersion
	e.acct = cp
	e.credentialVersion = p.credentialSeq
	e.credentialPending = pending
}

func sameAccountIdentity(prev, next *auth.Account) bool {
	if prev == nil || next == nil {
		return false
	}
	if prev.UID != next.UID || prev.Provider != next.Provider || prev.TenantURL != next.TenantURL ||
		prev.ActorARN != next.ActorARN || prev.AWSAccountID != next.AWSAccountID ||
		prev.AccountID != next.AccountID || prev.AddedAt != next.AddedAt {
		return false
	}
	if (prev.IsGateway() || strings.TrimSpace(prev.RefreshToken) == "") && prev.AccessToken != next.AccessToken {
		return false
	}
	return true
}

// CredentialSnapshot returns an account together with its current credential revision.
func (p *Pool) CredentialSnapshot(uid string) (*auth.Account, uint64) {
	return p.credentialSnapshot(uid, nil)
}

// CredentialSnapshotForLease returns the current credentials of the leased entry.
func (p *Pool) CredentialSnapshotForLease(lease *Lease) (*auth.Account, uint64) {
	return p.credentialSnapshot(lease.uid, lease)
}

// CredentialSnapshotForQuota returns the credentials only while the quota target is active.
func (p *Pool) CredentialSnapshotForQuota(target QuotaTarget) (*auth.Account, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.quotaTargetEntryLocked(target); e != nil {
		return e.acct.Clone(), e.credentialVersion
	}
	return nil, 0
}

func (p *Pool) credentialSnapshot(uid string, lease *Lease) (*auth.Account, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entryForLocked(uid, lease); e != nil && e.acct != nil {
		return e.acct.Clone(), e.credentialVersion
	}
	return nil, 0
}

// CurrentAccount returns the latest credentials if the leased entry is still active.
func (l *Lease) CurrentAccount() *auth.Account {
	acct, _ := l.pool.CredentialSnapshotForLease(l)
	return acct
}

func (s CredentialStore) save(acct *auth.Account) error {
	if s.Dir == "" {
		return nil
	}
	return auth.SaveAccount(s.Dir, s.Vault, acct)
}

// Put updates the pool after saving the credentials. It returns false for a skipped import.
func (s CredentialStore) Put(account *auth.Account, overwrite, keepDevice bool) (bool, error) {
	if account == nil || !auth.ValidUID(account.UID) {
		return false, fmt.Errorf("invalid account uid")
	}
	saved := false
	err := s.Pool.withUIDLock(s.Pool.credentialLocks, account.UID, func() error {
		next := account.Clone()
		if current := s.Pool.AuthByUID(next.UID); current != nil {
			if !overwrite {
				return nil
			}
			if strings.TrimSpace(next.CustomName) == "" {
				next.CustomName = current.CustomName
			}
			if (keepDevice || !auth.IsDeviceID(next.DeviceID)) && auth.IsDeviceID(current.DeviceID) {
				next.DeviceID = current.DeviceID
			}
		}
		if !auth.IsDeviceID(next.DeviceID) {
			next.DeviceID = auth.NewUUID()
		}
		if err := s.save(next); err != nil {
			return err
		}
		s.Pool.AddOrUpdate(next)
		saved = true
		return nil
	})
	return saved, err
}

// Rename saves the latest credentials with the new name, preserving the credential revision.
func (s CredentialStore) Rename(uid, name string) (*auth.Account, error) {
	var renamed *auth.Account
	err := s.Pool.withUIDLock(s.Pool.credentialLocks, uid, func() error {
		current := s.Pool.AuthByUID(uid)
		if current == nil {
			return nil
		}
		current.CustomName = strings.TrimSpace(name)
		current.UpdatedAt = time.Now().UnixMilli()
		if err := s.save(current); err != nil {
			return err
		}
		s.Pool.mu.Lock()
		if e := s.Pool.byUID[uid]; e != nil {
			cp := current.Clone()
			cp.IdentityGen = e.identityVersion
			e.acct = cp
			e.credentialPending = false
			s.Pool.dirtyGen++
			renamed = cp.Clone()
		}
		s.Pool.mu.Unlock()
		return nil
	})
	return renamed, err
}

func (s CredentialStore) Delete(uid string) error {
	return s.Pool.withUIDLock(s.Pool.credentialLocks, uid, func() error {
		if s.Dir != "" {
			if err := auth.DeleteAccount(s.Dir, uid); err != nil {
				return err
			}
		}
		s.Pool.Remove(uid)
		return nil
	})
}

// CommitRefresh applies a refresh only to the credentials from which it started.
// A rotated token stays usable in memory if the disk write fails.
func (s CredentialStore) CommitRefresh(uid string, version uint64, updated *auth.Account) (*auth.Account, error) {
	var saved *auth.Account
	err := s.Pool.withUIDLock(s.Pool.credentialLocks, uid, func() error {
		current, latest := s.Pool.CredentialSnapshot(uid)
		if current == nil || latest != version {
			return nil
		}
		if updated == nil || updated.UID != uid {
			return fmt.Errorf("refresh did not return credentials for the same account")
		}
		updated = updated.Clone()
		updated.CustomName = current.CustomName
		updated.DeviceID = current.DeviceID
		if !auth.IsDeviceID(updated.DeviceID) {
			updated.DeviceID = auth.NewUUID()
		}
		// Publish the rotation as pending before attempting I/O so a stalled
		// write is included in the shutdown report.
		var rotatedVersion uint64
		saved, rotatedVersion = s.Pool.updateRefreshedAccount(updated, version)
		if saved == nil {
			return nil
		}
		return s.persistPending(saved, rotatedVersion)
	})
	return saved, err
}

// DisableExpired applies an OAuth expiry only to the same credential revision.
func (s CredentialStore) DisableExpired(uid string, version uint64, reason string) {
	if version == 0 {
		return
	}
	_ = s.Pool.withUIDLock(s.Pool.credentialLocks, uid, func() error {
		s.Pool.disable(uid, version, reason)
		return nil
	})
}

func (s CredentialStore) PendingUIDs() []string {
	s.Pool.mu.Lock()
	defer s.Pool.mu.Unlock()
	var uids []string
	for _, uid := range s.Pool.order {
		if s.Pool.byUID[uid].credentialPending {
			uids = append(uids, uid)
		}
	}
	return uids
}

// FlushPending retries the latest credentials, without a second token exchange.
func (s CredentialStore) FlushPending(uid string) (bool, error) {
	return s.flushPending(uid, func() *entry { return s.Pool.byUID[uid] })
}

// FlushPendingForLease retries a pending write for the leased entry only.
func (s CredentialStore) FlushPendingForLease(lease *Lease) (bool, error) {
	return s.flushPending(lease.uid, func() *entry { return s.Pool.entryForLocked(lease.uid, lease) })
}

// FlushPendingForQuota retries a pending write for the quota target only.
func (s CredentialStore) FlushPendingForQuota(target QuotaTarget) (bool, error) {
	return s.flushPending(target.uid, func() *entry { return s.Pool.quotaTargetEntryLocked(target) })
}

func (s CredentialStore) flushPending(uid string, entryLocked func() *entry) (bool, error) {
	attempted := false
	err := s.Pool.withUIDLock(s.Pool.credentialLocks, uid, func() error {
		s.Pool.mu.Lock()
		e := entryLocked()
		var acct *auth.Account
		var version uint64
		if e != nil && e.credentialPending {
			acct = e.acct.Clone()
			version = e.credentialVersion
		}
		s.Pool.mu.Unlock()
		if acct == nil {
			return nil
		}
		attempted = true
		return s.persistPending(acct, version)
	})
	return attempted, err
}

// persistPending runs under the per-UID credential lock.
func (s CredentialStore) persistPending(acct *auth.Account, version uint64) error {
	if err := s.save(acct); err != nil {
		return fmt.Errorf("persist refreshed credentials: %w", err)
	}
	s.Pool.mu.Lock()
	defer s.Pool.mu.Unlock()
	if e := s.Pool.byUID[acct.UID]; e != nil && e.credentialVersion == version {
		e.credentialPending = false
	}
	return nil
}
