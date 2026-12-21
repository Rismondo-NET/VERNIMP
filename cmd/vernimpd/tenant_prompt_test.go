package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTenantSetupArgs(t *testing.T) {
	root, cold, config := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "service.json")
	args := []string{"-config", config, "-root", root, "-cold", cold, "-profile", "first"}
	s, e := parseTenantSetup(args)
	if e != nil || s.used || s.config != config || s.root != root || s.cold != cold {
		t.Fatal("valid selection")
	}
	args[7] = "existing"
	if _, err := parseTenantSetup(append(args, "-installed")); err == nil {
		t.Fatal("accepted nonstandard installed layout")
	}
	s, e = parseTenantSetup(args)
	if e != nil || !s.used {
		t.Fatal("existing profile")
	}
	l := s.launch("test")
	if l.Installation != "test" || l.Version != version || l.First != filepath.Join(root, "first") || l.Enrollment != [32]byte{} || l.External != filepath.Join(root, "history") ||
		l.Attempt != filepath.Join(root, "attempt") || l.Records != filepath.Join(root, "records") || l.State != filepath.Join(root, "state") {
		t.Fatal("unexpected launch paths")
	}
	for name, i := range map[string]int{"relative": 1, "alias": 5, "nested": 5, "configuration": 1, "auto": 7, "password": 6, "unclean": 3, "control": 5, "extra": 8} {
		t.Run(name, func(t *testing.T) {
			b := append([]string{}, args...)
			switch name {
			case "extra":
				b = append(b, "extra")
			case "alias":
				b[i] = root
			case "nested", "configuration":
				b[i] = filepath.Join(root, "other")
			case "unclean":
				b[i] += string(filepath.Separator) + "."
			case "control":
				b[i] += "\n"
			default:
				b[i] = name
			}
			if got, e := parseTenantSetup(b); e != errTenantChild || got != (tenantSetup{}) {
				t.Fatal("invalid options accepted")
			}
		})
	}
}

func TestTenantScratch(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "occupied")
	if err := os.WriteFile(file, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if !tenantScratchReady(dir) || tenantScratchReady(file) || tenantScratchReady("") || tenantScratchReady("relative") ||
		tenantScratchReady(filepath.Join(dir, "absent")) {
		t.Fatal("wrong scratch result")
	}
	entries, e := os.ReadDir(dir)
	data, err := os.ReadFile(file)
	if e != nil || err != nil || len(entries) != 1 || string(data) != "existing" {
		t.Fatal("probe changed existing files")
	}
}

func TestTenantSetupDirectories(t *testing.T) {
	s := tenantSetup{root: t.TempDir()}
	if s.vacant() {
		t.Fatal("missing layout")
	}
	for _, name := range []string{"history", "first", "records", "state", "state/reserved", "state/restart", "attempt", "attempt/backup"} {
		if err := os.Mkdir(filepath.Join(s.root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if !s.vacant() {
		t.Fatal("fresh layout")
	}
	for _, name := range []string{"history", "first", "records", "state", "state/reserved", "state/restart", "attempt", "attempt/backup"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(s.root, name, "pending")
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if s.vacant() {
				t.Fatal("accepted occupied slot")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if !s.vacant() {
				t.Fatal("layout did not recover")
			}
		})
	}
}

func TestTenantTypingError(t *testing.T) {
	first, second := []byte(store.NewID("test")), []byte(store.NewID("test"))
	calls := 0
	ask := tenantPrompt(func(_ context.Context, _ string, hidden bool) ([]byte, error) {
		calls++
		if !hidden || calls > 2 {
			t.Fatal("unexpected password prompt")
		}
		if calls == 1 {
			return first, nil
		}
		return second, nil
	})
	pw, e := ask.checkedPassword(t.Context(), "")
	defer pw.Zero()
	if e != errTenantChild || !pw.IsZero() || calls != 2 || !bytes.Equal(first, make([]byte, len(first))) || !bytes.Equal(second, make([]byte, len(second))) {
		t.Fatal("mistyped password escaped or input was retained")
	}
}

func TestTenantOperatorConfirmation(t *testing.T) {
	p := conversionTestPlan(t)
	digest, _ := p.Digest()
	body, _ := p.Canonical()
	for _, name := range []string{"ok", "existing", "empty", "yes", "different", "suffix", "wrong-profile", "wrong-version", "wrong-admin", "wrong-name", "wrong-installation", "wrong-deadline", "cancel", "long", "read-error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q := p
			l := app.TenantLaunch{Version: q.ServerVersion, Installation: q.InstallationID}
			c := app.LocalConversion{Name: q.TenantName, Admin: q.AdminID, Deadline: time.UnixMilli(q.DeadlineMS)}
			answer := "CONVERT " + digest[:12]
			expected := 1
			switch name {
			case "ok", "existing":
				expected = 3
				if name == "existing" {
					c.UsedLocal = true
					q.H0.Seq = 8
					q.H0.Rows = 8
				}
			case "long", "read-error":
				expected = 2
			case "empty":
				answer = ""
			case "yes":
				answer = "yes"
			case "different":
				answer = "CONVERT 000000000000"
				if answer == "CONVERT "+digest[:12] {
					answer = "CONVERT 111111111111"
				}
			case "suffix":
				answer += " "
			case "wrong-profile":
				c.UsedLocal = true
				expected = 0
			case "wrong-version":
				l.Version = "0.1.36"
				expected = 0
			case "wrong-name":
				c.Name = "Another"
				expected = 0
			case "wrong-admin":
				c.Admin = store.NewID("usr")
				expected = 0
			case "wrong-installation":
				l.Installation = store.NewID("inst")
				expected = 0
			case "wrong-deadline":
				c.Deadline = c.Deadline.Add(time.Second)
				expected = 0
			}
			calls := 0
			secret := store.NewID("test")
			var buf []byte
			ask := tenantPrompt(func(_ context.Context, msg string, hidden bool) ([]byte, error) {
				calls++
				if strings.Contains(msg, secret) || calls > 3 || hidden != (calls >= 2) {
					t.Fatal("unexpected prompt")
				}
				if calls == 1 {
					if name == "existing" {
						d, _ := q.Digest()
						answer = "CONVERT " + d[:12]
					} else if !strings.Contains(msg, string(body)) || !strings.Contains(msg, digest) {
						t.Fatal("missing review")
					}
					if name == "cancel" {
						cancel()
					}
					return []byte(answer), nil
				}
				buf = []byte(secret)
				if name == "long" {
					buf = make([]byte, 1025)
					buf[0] = 1
				}
				if name == "read-error" {
					return buf, errTenantChild
				}
				return buf, nil
			})
			got, e := ask.confirm(ctx, l, c, q)
			defer got.Zero()
			if calls != expected || !bytes.Equal(buf, make([]byte, len(buf))) {
				t.Fatal("calls or cleanup")
			}
			if name == "ok" || name == "existing" {
				if e != nil || !bytes.Equal(got.Reveal(), []byte(secret)) {
					t.Fatal("valid choice rejected")
				}
			} else if e != errTenantChild || !got.IsZero() {
				t.Fatal("invalid choice accepted")
			}
		})
	}
}
