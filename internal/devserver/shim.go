package devserver

import (
	"fmt"
	"os"
	"sync"
	"testing"
)

// The in-process lab CA and the device double were written for tests and take
// a testing.TB. The development server is not a test, so it hands them this
// stand-in: cleanups run when the server closes, a fatal call becomes an error
// from Start, and nothing else of testing.TB is used.
type shim struct {
	testing.TB // never called: only the methods below are used by the doubles

	base string

	mu       sync.Mutex
	cleanups []func()
}

// fatal is what a double's Fatal call turns into; Start recovers it.
type fatal struct{ message string }

func (s *shim) Helper() {}

func (s *shim) Cleanup(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanups = append(s.cleanups, f)
}

func (s *shim) Setenv(key, value string) {
	old, had := os.LookupEnv(key)
	if err := os.Setenv(key, value); err != nil {
		panic(fatal{fmt.Sprintf("set %s: %v", key, err)})
	}
	s.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func (s *shim) TempDir() string {
	dir, err := os.MkdirTemp(s.base, "double-")
	if err != nil {
		panic(fatal{err.Error()})
	}
	s.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func (s *shim) Fatal(args ...any)                 { panic(fatal{fmt.Sprint(args...)}) }
func (s *shim) Fatalf(format string, args ...any) { panic(fatal{fmt.Sprintf(format, args...)}) }
func (s *shim) FailNow()                          { panic(fatal{"the double failed"}) }
func (s *shim) Error(args ...any)                 { panic(fatal{fmt.Sprint(args...)}) }
func (s *shim) Errorf(format string, args ...any) { panic(fatal{fmt.Sprintf(format, args...)}) }
func (s *shim) Log(...any)                        {}
func (s *shim) Logf(string, ...any)               {}
func (s *shim) Name() string                      { return "devserver" }

// close runs the cleanups, newest first.
func (s *shim) close() {
	s.mu.Lock()
	list := s.cleanups
	s.cleanups = nil
	s.mu.Unlock()
	for i := len(list) - 1; i >= 0; i-- {
		list[i]()
	}
}
