package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
		h.d.units = map[string]linuxUnit{mysqlUnit: {Profile: linuxbinding.Unchecked, Action: "reload", Test: []string{"/usr/bin/true"}, Service: "mysql", Account: name, UID: os.Getuid(), GID: os.Getgid()}}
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

func TestLinuxMySQLRepairProof(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"bind", "poll", "offline after repair", "files changed during proof"} {
		t.Run(when, func(t *testing.T) {
			h := newMySQLHost(t)
			// While the connection that saw B answers SELECT, another
			// local reload picks up A. Only a new client sees the change.
			restart := func() {
				h.present(h.new)
				h.server.Set(func(s *mysqldouble.Server) { s.BeforeSettings = h.load })
			}
			show := h.d.files.mysql.show
			if when == "bind" {
				h.reload(func() int { return 1227 })
				h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
					if args[2] == "list-units" && h.loads() == 1 && h.onDisk() == h.old {
						h.d.files.mysql.show = show
						restart()
					}
					return show(ctx, args)
				}
				h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.old, "code 20", 1)
				h.load()
				h.check(h.poll(), nil, h.new, h.new, "", 1)
				return
			}
			tx := h.transaction()
			tx.Phase, tx.Attempts, tx.Sent = linuxDatabaseRejected, 1, true
			if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
				t.Fatal(err)
			}
			h.present(h.new)
			if when == "poll" {
				restart()
			} else {
				h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
					if args[2] == "list-units" && h.onDisk() == h.new {
						h.d.files.mysql.show = show
						if when == "offline after repair" {
							h.state.Store("inactive")
						} else {
							h.server.Set(func(s *mysqldouble.Server) { s.BeforeSettings = func() { h.write(h.other) } })
						}
					}
					return show(ctx, args)
				}
			}
			switch when {
			case "poll":
				h.check(h.poll(), errDatabasePending, h.new, h.old, "", 0)
			case "offline after repair":
				h.check(h.poll(), errDatabasePending, h.new, h.new, "not running", 0)
				h.state.Store("active")
			default:
				h.check(h.poll(), errDatabaseAttention, h.other, h.new, "", 0)
				return
			}
			h.load()
			h.check(h.poll(), nil, h.new, h.new, "", 0)
		})
	}
}

func TestLinuxMySQLReplayAfterRefusal(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
	// A repeat was refused. The agent died after saving the refusal,
	// before clearing pending. The server then started on B.
	tx := h.transaction().again()
	tx.Phase, tx.Attempts, tx.Sent = linuxDatabaseRejected, 1, true
	if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
		t.Fatal(err)
	}
	if err := linuxWriteJSON(h.d.files.refusal(tx.Binding), linuxRefusal{tx.To}); err != nil {
		t.Fatal(err)
	}
	h.check(h.poll(), nil, h.new, h.new, "", 1)
	h.check(h.bind(h.new, h.new), nil, h.new, h.new, "", 1)
	h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 2)
}

func TestLinuxMySQLRejectionOutage(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.reload(func() int { h.state.Store("inactive"); return 1227 })
	h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.old, "code 20", 1)
	for attempt := 1; attempt <= longRetries; attempt++ {
		want := errDatabasePending
		if attempt == longRetries {
			want = errDatabaseAttention
		}
		if attempt > 1 {
			h.check(h.poll(), want, h.new, h.old, "not running", 1)
		}
		h.check(h.d.files.pollFiles(t.Context()), want, h.new, h.old, "not running", 1)
		tx, err := linuxReadTransaction(h.d.files.pending())
		tx.zero()
		if err != nil || tx.Attempts != attempt || tx.Phase != linuxDatabaseRejected {
			t.Errorf("attempt %d, got %d, phase %s, error %v", attempt, tx.Attempts, tx.Phase, err)
		}
	}
	h.selects(nil, errDatabaseAttention)
	h.check(h.bind(h.old, h.new), errDatabaseAttention, h.new, h.old, "", 1)
	h.check(h.poll(), errDatabaseAttention, h.new, h.old, "Automatic retries ended", 1)
	if strings.Count(h.journal.String(), "Automatic retries ended") != 1 {
		t.Error(h.journal.String())
	}
	var out strings.Builder
	if _, ok := h.d.diagnosticPending(&out); !ok || !strings.Contains(out.String(), "Automatic retries ended") || !strings.Contains(out.String(), "without another reload") {
		t.Error(out.String())
	}
	h.load()
	h.state.Store("active")
	h.check(h.poll(), nil, h.new, h.new, "", 1)
	h.selects(h.new, nil)
}

// A rejected pair that the approved account cannot read must not keep the
// former pair from coming back. Neither may it be written or confirmed.
func TestLinuxMySQLRejectionChecksThePairItKeeps(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		before, after uint32 // modes of the certificate files; the keys are 0640
		disk, live    string
		want          error
		file          string
	}{
		"former pair readable":          {0640, 0604, "new", "old", errLinuxActivation, "old"},
		"former pair is there already":  {0604, 0640, "old", "old", errLinuxActivation, "old"},
		"former pair not readable":      {0604, 0640, "new", "old", errDatabaseAttention, "new"},
		"requested pair not readable":   {0640, 0604, "old", "new", errDatabaseAttention, "old"},
		"requested pair stays unproven": {0640, 0604, "new", "new", errDatabaseAttention, "new"},
		"requested pair readable":       {0604, 0640, "old", "new", nil, "new"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMySQLHost(t)
			pairs := map[string]*tls.Certificate{"old": h.old, "new": h.new}
			tx := h.transaction()
			tx.Phase, tx.Attempts, tx.Sent = linuxDatabaseRejected, 1, true
			for i, mode := range []uint32{tc.before, tc.after} {
				for j := range tx.Changes {
					file := []*linuxSnapshot{&tx.Changes[j].Before, &tx.Changes[j].After}[i]
					file.Mode = 0640
					if tx.Changes[j].Path == "/certs/db.pem" {
						file.Mode = mode
					}
				}
			}
			for _, c := range tx.Changes {
				file := c.Before
				if tc.disk == "new" {
					file = c.After
				}
				path := h.file(filepath.Base(c.Path))
				if err := errors.Join(os.WriteFile(path, file.Data, 0600), os.Chmod(path, os.FileMode(file.Mode))); err != nil {
					t.Fatal(err)
				}
			}
			if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
				t.Fatal(err)
			}
			// The administrator corrected the account to one in the group.
			u := h.d.units[mysqlUnit]
			u.UID++
			h.d.units[mysqlUnit] = u
			h.present(pairs[tc.live])
			cause := ""
			if errors.Is(tc.want, errDatabaseAttention) {
				cause = "cannot read"
			}
			h.check(h.poll(), tc.want, pairs[tc.file], pairs[tc.live], cause, 0)
		})
	}
}

// Something else keeps reloading the server between the checks. That uses up
// the attempts like an outage, and afterwards a poll writes at most once.
func TestLinuxMySQLRejectionWhileTheServerKeepsChanging(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	tx := h.transaction()
	tx.Phase, tx.Attempts, tx.Sent = linuxDatabaseRejected, 1, true
	if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
		t.Fatal(err)
	}
	// Every check sees the pair that is not on disk and loads the other one.
	show, changing := h.d.files.mysql.show, true
	disk, writes := h.onDisk(), 0
	look := func() {
		if now := h.onDisk(); now != disk {
			disk = now
			writes++
		}
	}
	h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
		if args[2] == "list-units" && changing {
			look()
			if disk == h.old {
				h.present(h.new)
			} else {
				h.present(h.old)
			}
		}
		return show(ctx, args)
	}
	for attempt := 2; attempt <= longRetries+2; attempt++ {
		h.present(h.new)
		want := errDatabasePending
		if attempt >= longRetries {
			want = errDatabaseAttention
		}
		if err := h.poll(); !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		look()
		if writes > 2 || attempt > longRetries && writes > 1 {
			t.Errorf("attempt %d: %d writes in one poll", attempt, writes)
		}
		writes = 0
		got, err := linuxReadTransaction(h.d.files.pending())
		got.zero()
		if err != nil || got.Attempts != min(attempt, longRetries) {
			t.Errorf("attempt %d is counted as %d, %v", attempt, got.Attempts, err)
		}
	}
	if n := strings.Count(h.journal.String(), "Automatic retries ended"); n != 1 || !strings.Contains(h.journal.String(), "code 21") {
		t.Errorf("%d times: %s", n, h.journal.String())
	}
	changing = false
	h.write(h.new)
	h.present(h.new)
	h.check(h.poll(), nil, h.new, h.new, "", 0)
}

func TestLinuxMySQLChangedPin(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	show := h.d.files.mysql.show
	calls := 0
	h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
		if args[2] == "list-units" && h.onDisk() == h.new {
			calls++
			if calls == 2 {
				h.present(h.other)
			}
		}
		return show(ctx, args)
	}
	h.check(h.bind(h.old, h.new), errDatabasePending, h.new, h.other, "changed its certificate", 0)
	h.check(h.poll(), nil, h.new, h.new, "code 22", 1)
}

func TestLinuxMySQLReader(t *testing.T) {
	t.Parallel()
	resolve := func(name, settings string, ids ...int) (int, int, error) {
		var uids, gids []int
		if len(ids) != 0 {
			uids, gids = ids[:1], ids[1:]
		}
		return linuxUnitAccounts(t.Context(), name, linuxbinding.Unchecked, uids, gids, func(context.Context, []string) ([]byte, error) {
			return []byte("LoadState=loaded\n" + settings), nil
		})
	}
	for _, name := range []string{mysqlUnit, "mysql.service", "mysqld.service"} {
		for _, settings := range []string{"DynamicUser=yes\nUser=mysql", "User=root", "User=0", ""} {
			if _, _, err := resolve(name, settings); err == nil || !strings.Contains(err.Error(), "--uids") || !strings.Contains(err.Error(), "--gids") {
				t.Errorf("%s %q missing reader guidance: %v", name, settings, err)
			}
		}
		if _, _, err := resolve(name, "DynamicUser=yes", 101, 102); err == nil {
			t.Errorf("%s accepted a dynamic reader with an override", name)
		}
		if _, _, err := resolve(name, "User=root", 0, 0); err == nil {
			t.Errorf("%s accepted root override", name)
		}
		if uid, gid, err := resolve(name, "User=root", 101, 102); err != nil || uid != 101 || gid != 102 {
			t.Errorf("explicit reader %d:%d %v", uid, gid, err)
		}
		if uid, gid, err := resolve(name, "User="+strconv.Itoa(os.Getuid())+"\nGroup=102"); err != nil || uid != os.Getuid() || gid != 102 {
			t.Errorf("static reader %d:%d %v", uid, gid, err)
		}
	}
	if uid, gid, err := resolve("openvpn-server@tcp.service", "DynamicUser=yes"); err != nil || uid != 0 || gid != 0 {
		t.Errorf("unrelated unit changed %d:%d %v", uid, gid, err)
	}
	h := newMySQLHost(t)
	u := h.d.units[mysqlUnit]
	u.UID, u.GID = 0, 0
	h.d.units[mysqlUnit] = u
	h.check(h.bind(h.old, h.new), errLinuxUnit, h.old, h.old, "--uids", 0)
}

func TestLinuxMySQLPermissionClasses(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.binding.Params["fullchain_mode"], h.binding.Params["key_mode"] = "0604", "0640"
	u := h.d.units[mysqlUnit]
	u.UID++
	h.d.units[mysqlUnit] = u
	h.check(h.bind(h.old, h.new), errLinuxOwnership, h.old, h.old, "cannot read", 0)

	h = newMySQLHost(t)
	h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
	path := h.d.files.receipt(h.transaction().Binding)
	tx, err := linuxReadTransaction(path)
	if err != nil {
		t.Fatal(err)
	}
	tx.Changes[0].Before.Mode = 0044
	if err := linuxWriteJSON(path, tx); err != nil {
		t.Fatal(err)
	}
	h.check(h.bind(h.new, h.old), errLinuxOwnership, h.new, h.new, "cannot read", 1)
}

func TestLinuxOpenClawPermissionClasses(t *testing.T) {
	t.Parallel()
	tx := newMySQLHost(t).transaction()
	u := linuxUnit{Profile: linuxbinding.OpenClaw, Action: "watch", UID: 101, GID: 102}
	classes := []struct {
		uid, gid int
		read     uint32
	}{{101, 102, 0400}, {101, 999, 0400}, {999, 102, 0040}, {999, 999, 0004}}
	chain, secret := &tx.Changes[0].After, &tx.Changes[1].After
	for _, owner := range classes {
		for _, mode := range []uint32{0600, 0640, 0604, 0644, 0044} {
			chain.UID, chain.GID, chain.Mode = owner.uid, owner.gid, mode
			for _, reader := range classes {
				for _, key := range []uint32{0600, 0640, 0400, 0440} {
					secret.UID, secret.GID, secret.Mode = reader.uid, reader.gid, key
					readable := mode&owner.read != 0 && key&reader.read != 0
					if err := tx.checkGateway(u); (err == nil) != readable {
						t.Errorf("chain %d:%d %04o key %d:%d %04o: %v", owner.uid, owner.gid, mode, reader.uid, reader.gid, key, err)
					}
				}
			}
		}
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
