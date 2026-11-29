// Package safefile provides atomic file write helpers to avoid truncated or
// corrupted state/config/credential files on crash or power loss.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

var renameBackoffs = []time.Duration{
	10 * time.Millisecond,
	20 * time.Millisecond,
	40 * time.Millisecond,
	60 * time.Millisecond,
	60 * time.Millisecond,
	60 * time.Millisecond,
}

func isTransientRenameErr(err error) bool {
	if err == nil || runtime.GOOS != "windows" {
		return false
	}
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// Windows: ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
		switch errno {
		case 5, 32, 33:
			return true
		}
	}
	return false
}

// WriteAtomic writes data to a sibling temporary file, fsyncs it, and renames
// it into place. Parent directories are created automatically.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteAtomicFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteAtomicFunc is WriteAtomic with a streaming source.
func WriteAtomicFunc(path string, perm os.FileMode, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		// Callers store credentials, keys and runtime state here: keep new directories private.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()

	if err := write(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if perm != 0 {
		_ = os.Chmod(tmp, perm)
	}

	var renameErr error
	for attempt := 0; ; attempt++ {
		renameErr = os.Rename(tmp, path)
		if renameErr == nil {
			cleanup = false
			return nil
		}
		if attempt >= len(renameBackoffs) || !isTransientRenameErr(renameErr) {
			break
		}
		time.Sleep(renameBackoffs[attempt])
	}
	return fmt.Errorf("rename %s -> %s: %w", tmp, path, renameErr)
}

// CreateExclusive writes data to path only if path does not exist yet. The content is
// staged in a private temp file and published with a hard link, which fails instead of
// replacing an existing key, so concurrent first starts cannot end up with different keys.
// It reports whether this call created the file.
func CreateExclusive(path string, data []byte) (bool, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	_ = os.Chmod(tmpName, 0o600)

	lerr := os.Link(tmpName, path)
	if lerr == nil {
		return true, nil
	}
	if errors.Is(lerr, fs.ErrExist) {
		return false, nil
	}
	// Filesystems without hard links: fall back to exclusive creation.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, err
	}
	return true, f.Close()
}
