// Package instancelock makes sure that one database is used by one server
// process. The lock is an operating-system lock on a file next to the
// database: the system releases it when the process ends for any reason, so a
// crash leaves nothing to clean up, and there is no process-id file to trust.
package instancelock

import (
	"errors"
	"fmt"
	"os"
	"strconv"
)

// ErrHeld is wrapped by the error of an Acquire that found the lock taken.
var ErrHeld = errors.New("instancelock: another VERNIMP server is already using this database")

// Lock is a held lock. The zero value holds nothing.
type Lock struct {
	f *os.File
}

// Acquire takes the lock file at path, or fails at once when another process
// holds it. It never waits.
func Acquire(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("instancelock: open %s: %w", path, err)
	}
	l, err := hold(path, f)
	if err != nil {
		return nil, err
	}
	// The process id is for the operator reading the file; nothing depends on it.
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	return l, nil
}

// AcquireOffline takes the same lock without writing a PID to an existing
// file. It gives ownership through the descriptor only when it creates a lock
// file, so a privileged restore never changes an existing file's ownership.
func AcquireOffline(path string, own func(*os.File) error) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	created := err == nil
	if errors.Is(err, os.ErrExist) {
		st, lerr := os.Lstat(path)
		if lerr != nil {
			return nil, lerr
		}
		if !st.Mode().IsRegular() {
			return nil, errors.New("instancelock: offline lock must be a regular file")
		}
		f, err = os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			opened, statErr := f.Stat()
			if statErr != nil || !os.SameFile(st, opened) {
				f.Close()
				return nil, errors.New("instancelock: offline lock changed while opening")
			}
		}
	}
	if err != nil {
		return nil, err
	}
	l, err := hold(path, f)
	if err != nil {
		return nil, err
	}
	if created && own != nil {
		if err := own(f); err != nil {
			l.Release()
			return nil, err
		}
	}
	return l, nil
}

func hold(path string, f *os.File) (*Lock, error) {
	if err := lockFile(f); err != nil {
		f.Close()
		if errors.Is(err, errBusy) {
			return nil, fmt.Errorf("%w (lock file %s): stop the other process before starting this one", ErrHeld, path)
		}
		return nil, fmt.Errorf("instancelock: lock %s: %w", path, err)
	}
	return &Lock{f: f}, nil
}

// Release gives the lock up. The file stays: removing it would race with a
// process that has just opened it.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	return f.Close()
}
