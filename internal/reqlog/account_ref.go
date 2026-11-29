package reqlog

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"awsquick2api/internal/safefile"
)

const AccountKeyFile = "log-account.key"

const accountRefPrefix = "a1_"

// AccountRefs produces instance-local logging and response identifiers.
type AccountRefs struct {
	key [32]byte
}

// OpenAccountRefs loads or exclusively creates a private, independent logging key.
func OpenAccountRefs(path string) (*AccountRefs, error) {
	refs, err := readAccountRefs(path)
	if !errors.Is(err, os.ErrNotExist) {
		return refs, err
	}

	var generated AccountRefs
	if _, err := rand.Read(generated.key[:]); err != nil {
		return nil, err
	}
	created, err := safefile.CreateExclusive(path, generated.key[:])
	if err != nil {
		return nil, err
	}
	if created {
		return &generated, nil
	}
	return readAccountRefs(path)
}

func readAccountRefs(path string) (*AccountRefs, error) {
	var refs AccountRefs
	for attempt := 0; attempt < 50; attempt++ {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(b) == len(refs.key) {
			copy(refs.key[:], b)
			return &refs, nil
		}
		if len(b) > len(refs.key) {
			break
		}
		// The exclusive-create fallback may expose a partial write on filesystems without links.
		time.Sleep(20 * time.Millisecond)
	}
	return nil, errors.New("invalid account logging key length")
}

func (r *AccountRefs) Ref(uid string) string {
	if r == nil || uid == "" {
		return ""
	}
	return accountRefPrefix + r.digest("logs", uid, 16)
}

func (r *AccountRefs) ResponseID(uid string) string {
	if r == nil || uid == "" {
		return ""
	}
	return r.digest("response-header", uid, 6)
}

func (r *AccountRefs) digest(domain, uid string, size int) string {
	mac := hmac.New(sha256.New, r.key[:])
	_, _ = mac.Write([]byte("awsquick2api/account-ref/v1/" + domain + "\x00" + uid))
	return hex.EncodeToString(mac.Sum(nil)[:size])
}

func isAccountRef(s string) bool {
	return strings.HasPrefix(s, accountRefPrefix) && isHexID(s[len(accountRefPrefix):], 16)
}

func isHexID(s string, size int) bool {
	if len(s) != size*2 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
