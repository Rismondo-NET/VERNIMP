package agent

import (
	"context"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func (h *mysqlHost) present(c *tls.Certificate) {
	h.server.Set(func(s *mysqldouble.Server) { s.Certificate = c })
}

func (h *mysqlHost) variable(name, value string) {
	h.server.Set(func(s *mysqldouble.Server) { s.Variables[name] = value })
}

// account changes the permission, as "allow --replace" does. "" removes it.
func (h *mysqlHost) account(name string) {
	h.d.units = nil
	if name != "" {
		h.d.units = map[string]linuxUnit{mysqlUnit: {Profile: linuxbinding.Unchecked, Action: "reload", Test: []string{"/usr/bin/true"}, Service: "mysql", Account: name}}
	}
	h.d.files.units = h.d.units
}

func TestLinuxMySQLReplay(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
	h.present(h.other)
	h.check(h.bind(h.old, h.new), errLinuxDrift, h.new, h.other, "", 1)
	h.check(h.bind(h.new, h.new), errLinuxDrift, h.new, h.other, "", 1)
	h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 2) // planned after it
	h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 2)
	h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 3) // the first way back is still there
}

func TestLinuxMySQLBeforeSending(t *testing.T) {
	t.Parallel()
	for _, problem := range []string{"server stopped", "server restarted", "long outage", "settings changed", "sign-in removed", "first reload rejected", "agent killed"} {
		t.Run(problem, func(t *testing.T) {
			h := newMySQLHost(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			show := h.d.files.mysql.show
			h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
				if args[2] == "list-units" && h.onDisk() == h.new {
					h.d.files.mysql.show = show
					switch problem {
					case "server stopped", "server restarted", "long outage", "first reload rejected":
						h.state.Store("inactive")
					case "settings changed":
						h.variable("ssl_cert", "/srv/other.pem")
					case "sign-in removed":
						h.server.Set(func(s *mysqldouble.Server) { s.Users = nil })
					case "agent killed":
						cancel()
					}
				}
				return show(ctx, args)
			}
			previous := mysqlPrint(h.old)
			err := h.d.bind(ctx, workerchan.Operation{Kind: workerchan.Bind, Binding: &h.binding, Fingerprint: mysqlPrint(h.new), Previous: &previous}, nil)
			h.check(err, errDatabasePending, h.new, h.old, "", 0)
			if problem != "agent killed" {
				h.check(h.poll(), errDatabasePending, h.new, h.old, "", 0)
			}
			if problem == "long outage" {
				for i := 3; i < longRetries; i++ {
					h.check(h.poll(), errDatabasePending, h.new, h.old, "", 0)
				}
				h.check(h.poll(), errDatabaseAttention, h.new, h.old, "", 0)
				h.selects(nil, errDatabaseAttention)
			}
			h.state.Store("active")
			h.variable("ssl_cert", "/certs/db.pem")
			h.server.Set(func(s *mysqldouble.Server) { s.Users = []string{"vernimp"} })
			want := 1
			if problem == "first reload rejected" {
				h.reload(func() int { return 1227 })
				h.check(h.poll(), errLinuxActivation, h.old, h.old, "code 20", 1)
				h.selects(h.old, nil)
				return
			}
			if problem == "server restarted" || problem == "long outage" {
				h.load()
				want = 0
			}
			h.check(h.poll(), nil, h.new, h.new, "", want)
			h.selects(h.new, nil)
		})
	}
}

func TestLinuxMySQLRejectedRestart(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"before reload", "after error", "unavailable", "during restore"} {
		t.Run(when, func(t *testing.T) {
			h := newMySQLHost(t)
			h.reload(func() int { return 1227 })
			show := h.d.files.mysql.show
			rejected, restarted := false, false
			h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
				if args[2] == "list-units" && !restarted {
					if when == "before reload" && h.onDisk() == h.new || when == "during restore" && rejected && h.onDisk() == h.old {
						h.present(h.new)
						restarted = true
					}
				}
				return show(ctx, args)
			}
			log := h.d.files.log
			h.d.files.log = func(msg string) {
				log(msg)
				if strings.Contains(msg, "code 20") {
					rejected = true
					switch when {
					case "after error":
						h.load()
					case "unavailable":
						h.state.Store("inactive")
					}
				}
			}
			err := h.bind(h.old, h.new)
			if when == "unavailable" {
				h.check(err, errDatabasePending, h.new, h.old, "code 20", 1)
				h.state.Store("active")
				h.load()
				err = h.poll()
			}
			h.check(err, nil, h.new, h.new, "code 20", 1)
			h.selects(h.new, nil)
		})
	}
}

func TestLinuxMySQLReadAccess(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"fullchain", "key", "combined", "return", "group", "wrong group"} {
		t.Run(role, func(t *testing.T) {
			h := newMySQLHost(t)
			u := h.d.units[mysqlUnit]
			u.UID, u.GID = os.Getuid()+1, os.Getgid()
			if role == "wrong group" {
				u.GID++
			}
			from, to, count := h.old, h.new, 0
			if role == "return" {
				h.binding.Params["key_mode"], h.binding.Params["fullchain_mode"] = "0640", "0640"
				h.check(h.bind(from, to), nil, to, to, "", 1)
				from, to, count = to, from, 1
			} else if role == "combined" {
				h.binding.Params = map[string]string{"unit": mysqlUnit, "combined_path": "/certs/db.pem",
					"combined_uid": h.binding.Params["key_uid"], "combined_gid": h.binding.Params["key_gid"]}
				h.variable("ssl_key", "/certs/db.pem")
				if err := os.WriteFile(h.file("db.pem"), append(mysqlPEM(h.old), h.key(h.old)...), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				for _, r := range []string{"fullchain", "key"} {
					if r != role {
						h.binding.Params[r+"_mode"] = "0640"
					}
				}
			}
			h.d.units[mysqlUnit] = u
			err := h.bind(from, to)
			if role == "group" {
				h.check(err, nil, to, to, "", 1)
				return
			}
			h.check(err, errLinuxOwnership, from, from, "cannot read", count)
		})
	}
}

func TestLinuxMySQLJournal(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.variable("ssl_ca", "/certs/db.pem")
	h.check(h.bind(h.old, h.new), errLinuxNotSeen, h.old, h.old, "code 15", 0)
	h.variable("ssl_ca", "")
	h.reload(func() int { return mysqldouble.Lost })
	h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.old, "code 22", 1)
	h.journal.Reset()
	h.variable("ssl_ca", "/certs/db.pem")
	for i := 2; i <= longRetries; i++ {
		want := errDatabasePending
		if i == longRetries {
			want = errDatabaseAttention
		}
		h.check(h.poll(), want, h.new, h.old, "code 15", 1)
	}
	h.check(h.poll(), errDatabaseAttention, h.new, h.old, "Automatic retries ended", 1)
	if strings.Count(h.journal.String(), "code 15") != 2 {
		t.Errorf("want one change and one final cause, got %s", h.journal.String())
	}
}

func TestLinuxMySQLForward(t *testing.T) {
	t.Parallel()
	for _, problem := range []string{"answer lost after load", "answer lost before load", "another leaf", "restart", "permission removed", "permission changed", "bad paths", "incomplete files", "second delivery", "retry rejected", "retries spent"} {
		t.Run(problem, func(t *testing.T) {
			h := newMySQLHost(t)
			h.reload(func() int {
				if problem == "answer lost after load" {
					h.load()
				}
				return mysqldouble.Lost
			})
			live := h.old
			if problem == "answer lost after load" {
				live = h.new
			}
			h.check(h.bind(h.old, h.new), errDatabasePending, h.new, live, "code 22", 1)
			h.selects(nil, errDatabasePending)
			h.reload(func() int { h.load(); return 0 })
			want := 2
			switch problem {
			case "answer lost after load":
				want = 1
			case "restart":
				h.load()
				want = 1
			case "another leaf":
				h.present(h.other)
			case "permission removed":
				h.account("")
				h.check(h.poll(), errDatabaseAttention, h.new, h.old, "", 1)
				h.account("vernimp")
			case "permission changed":
				h.account("root")
				h.check(h.poll(), errDatabasePending, h.new, h.old, "", 1)
				h.server.Set(func(s *mysqldouble.Server) { s.Users = []string{"root"} })
			case "bad paths":
				h.variable("ssl_key", "/other.key")
				h.check(h.poll(), errDatabasePending, h.new, h.old, "", 1)
				h.variable("ssl_key", "/certs/db.key")
			case "incomplete files":
				h.load()
				if err := os.Remove(h.file("db.key")); err != nil {
					t.Fatal(err)
				}
				h.check(h.poll(), errDatabaseAttention, nil, h.new, "", 1)
				h.write(h.new)
				want = 1
			case "second delivery":
				h.store(h.other)
				h.check(h.bind(nil, h.other), errDatabasePending, h.new, h.old, "", 1)
			case "retry rejected":
				h.reload(func() int { return 1227 })
				h.check(h.poll(), errDatabasePending, h.new, h.old, "code 20", 2)
				h.load() // The original unanswered statement completes.
			case "retries spent":
				h.reload(func() int { return mysqldouble.Lost })
				for i := 2; i <= longRetries; i++ {
					h.check(h.d.files.pollFiles(t.Context()), errDatabasePending, h.new, h.old, "", i-1)
					result := errDatabasePending
					if i == longRetries {
						result = errDatabaseAttention
					}
					h.check(h.poll(), result, h.new, h.old, "", i)
				}
				h.check(h.poll(), errDatabaseAttention, h.new, h.old, "", longRetries)
				h.selects(nil, errDatabaseAttention)
				h.load()
				want = longRetries
			}
			h.check(h.poll(), nil, h.new, h.new, "", want)
			h.selects(h.new, nil)
			h.reload(func() int { h.load(); return 0 })
			h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", want+1)
		})
	}
}

func TestLinuxMySQLInterrupted(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"agent killed", "computer restarted"} {
		for _, point := range []string{"intent", "first file", "second file", "sent", "loaded", "rejected", "restoring", "confirmed", "receipt"} {
			t.Run(mode+"/"+point, func(t *testing.T) {
				h := newMySQLHost(t)
				s := h.d.files
				tx := h.transaction()
				disk, live := h.new, h.new
				count := 0
				switch point {
				case "intent":
				case "first file":
					if err := s.change(tx.Changes[0], false); err != nil {
						t.Fatal(err)
					}
				case "second file":
					h.write(h.new)
				case "sent", "loaded":
					h.reload(func() int {
						if point == "loaded" {
							h.load()
						}
						return mysqldouble.Lost
					})
					seen := h.old
					if point == "loaded" {
						seen = h.new
					}
					h.check(h.bind(h.old, h.new), errDatabasePending, h.new, seen, "", 1)
					h.reload(func() int { h.load(); return 0 })
					count = 1
				case "rejected", "restoring":
					h.write(h.new)
					tx.Phase, tx.Attempts, tx.Sent = linuxDatabaseRejected, 1, true
					if point == "restoring" {
						if err := s.change(tx.reverse().Changes[0], false); err != nil {
							t.Fatal(err)
						}
					}
					disk, live = h.old, h.old
				case "confirmed", "receipt":
					h.write(h.new)
					h.load()
					tx.Attempts, tx.Sent = 1, true
					if point == "receipt" {
						done := tx
						done.Phase = "applied"
						if err := linuxWriteJSON(s.receipt(tx.Binding), done); err != nil {
							t.Fatal(err)
						}
					}
				}
				if count == 0 {
					if err := linuxWriteJSON(s.pending(), tx); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "computer restarted" {
					if h.onDisk() == nil {
						h.state.Store("inactive")
					} else {
						h.load()
					}
				}
				if point == "rejected" && mode == "computer restarted" {
					disk, live = h.new, h.new
				}
				if disk == h.old {
					if mode == "computer restarted" && point == "restoring" {
						// The mixed pair prevented startup. Finish restoration,
						// then wait for live proof before reporting the failure.
						h.check(h.poll(), errDatabasePending, h.old, h.old, "", 0)
						h.state.Store("active")
						h.load()
					}
					h.check(h.poll(), errLinuxActivation, disk, live, "", 0)
					return
				}
				if mode == "computer restarted" && point == "first file" {
					h.check(h.poll(), errDatabasePending, h.new, h.old, "", 0)
					h.state.Store("active")
					h.load()
				}
				if h.presented() != h.new {
					count++
				}
				h.check(h.poll(), nil, disk, live, "", count)
				h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", count+1)
			})
		}
	}
}

func TestLinuxMySQLReceipt(t *testing.T) {
	t.Parallel()
	t.Run("same certificate", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.new)
		h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 1)
		var out strings.Builder
		h.d.diagnosticReceipt(&out, linuxDigest([]byte(h.transaction().Binding)), nil)
		if !strings.Contains(out.String(), "/certs/db.pem") {
			t.Fatal(out.String())
		}
	})
	t.Run("second rejected", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.store(h.other)
		h.reload(func() int { return 1227 })
		h.check(h.bind(h.new, h.other), errLinuxActivation, h.new, h.new, "", 2)
		h.reload(func() int { h.load(); return 0 })
		h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 3)
	})
	t.Run("second interrupted after receipt", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.store(h.other)
		s := h.d.files
		refusal := s.refusal(h.transaction().Binding)
		h.reload(func() int {
			h.load()
			if err := os.Mkdir(refusal, 0700); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(filepath.Join(refusal, "busy"), nil, 0600); err != nil {
				t.Error(err)
			}
			return 0
		})
		h.check(h.bind(h.new, h.other), errDatabasePending, h.other, h.other, "", 2)
		if err := os.RemoveAll(refusal); err != nil {
			t.Fatal(err)
		}
		h.present(h.new)
		h.reload(func() int { h.load(); return 0 })
		h.check(h.poll(), nil, h.other, h.other, "", 3)
		h.selects(h.other, nil)
		h.check(h.bind(h.other, h.new), nil, h.new, h.new, "", 4)
	})
}

func TestLinuxMySQLUnconfirmedAdministration(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	r := newReleaseTest(t)
	h.d.files.state = r.h.paths.state
	h.store(h.new)
	h.reload(func() int { return mysqldouble.Lost })
	h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.old, "", 1)
	for _, cmd := range []string{"release", "uninstall", "recover-files"} {
		var err error
		switch cmd {
		case "release":
			_, err = r.run("yes\n", "--key", r.key)
		case "uninstall":
			err = r.h.uninstall(t.Context(), r.c, []string{"--silent"}, nil, io.Discard)
		case "recover-files":
			err = h.d.files.recover(t.Context(), io.Discard, func(context.Context, ...string) error { return nil })
		}
		if err == nil || !strings.Contains(err.Error(), "agent") {
			t.Fatalf("%s: %v", cmd, err)
		}
		h.check(errDatabasePending, errDatabasePending, h.new, h.old, "", 1)
	}
	h.load()
	h.check(h.poll(), nil, h.new, h.new, "", 1)
}

func TestLinuxMySQLStatementStillRunning(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	ctx, cancel := clock.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	request, stop := context.WithCancel(ctx)
	defer stop()
	h.reload(func() int {
		close(started)
		stop()
		select {
		case <-release:
		case <-ctx.Done():
		}
		close(done)
		return mysqldouble.Lost
	})
	before := mysqlPrint(h.old)
	err := h.d.bind(request, workerchan.Operation{Kind: workerchan.Bind, Binding: &h.binding, Fingerprint: mysqlPrint(h.new), Previous: &before}, nil)
	select {
	case <-started:
	default:
		t.Fatalf("reload never started: %v", err)
	}
	h.check(err, errDatabasePending, h.new, h.old, "", 1)
	h.reload(func() int { h.load(); return 0 })
	h.check(h.poll(), nil, h.new, h.new, "", 2)
	select {
	case release <- struct{}{}:
	case <-ctx.Done():
		t.Fatal("reload blocked")
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("reload did not finish")
	}
}
