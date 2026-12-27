package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/mysqldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// The decision about a pending delivery, for every combination of facts.
func TestLinuxMySQLDecision(t *testing.T) {
	t.Parallel()
	yes := []bool{false, true}
	count := map[string]int{}
	for _, step := range []string{"", linuxStepRefused, linuxStepSent, linuxStepAnswered, linuxStepRejected} {
		for _, live := range []string{"", "old", "new", "third"} {
			for _, original := range []string{"old", "new"} { // new: the server had it already, the file not
				for _, busy := range yes {
					for _, stopped := range yes {
						for _, placed := range yes {
							for _, uses := range yes {
								f := linuxDatabaseFacts{Busy: busy, Step: step, Stopped: stopped, Live: live, Original: original, Intended: "new", Placed: placed, Uses: uses}
								got := f.outcome()
								count[got]++
								// Each rule on its own, so that their order in the code does not matter here.
								if busy && got != linuxDatabaseHold {
									t.Errorf("%+v: %s while something can still act", f, got)
								}
								if got == linuxDatabaseDone && (step == linuxStepRefused || step == linuxStepRejected || stopped || live != "new" || !placed || !uses) {
									t.Errorf("%+v: a success without proof", f)
								}
								if got == linuxDatabaseBack && step != linuxStepRefused && !stopped && live != original {
									t.Errorf("%+v: the files go behind the server", f)
								}
								if got == linuxDatabaseHold && !busy && (step == linuxStepRefused || stopped || live == original ||
									live == "new" && placed && uses && step != linuxStepRejected) {
									t.Errorf("%+v: held without need", f)
								}
							}
						}
					}
				}
			}
		}
	}
	if len(count) != 3 || count[linuxDatabaseDone]+count[linuxDatabaseBack]+count[linuxDatabaseHold] != 640 {
		t.Errorf("outcomes %v", count)
	}
}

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

// recover is "vernimp-agent recover-files".
func (h *mysqlHost) recover(want error, says ...string) {
	h.t.Helper()
	var out strings.Builder
	var did []string
	err := h.d.files.recover(h.t.Context(), &out, func(_ context.Context, args ...string) error { did = append(did, args[0]); return nil })
	if !errors.Is(err, want) || want == nil && err != nil || !slices.Equal(did, []string{"stop", "start"}) {
		h.t.Errorf("recover %v, want %v, agent %q", err, want, did)
	}
	text := out.String()
	if err != nil {
		text += err.Error()
	}
	for _, s := range says {
		if !strings.Contains(text, s) {
			h.t.Errorf("recover does not say %q: %s", s, text)
		}
	}
}

// open starts a delivery whose statement the server still works on. The
// client in the root service is gone. finish lets the server load the files.
func (h *mysqlHost) open() (finish func()) {
	h.t.Helper()
	leave, left := make(chan struct{}), make(chan struct{})
	h.reload(func() int {
		h.killed()
		<-leave
		h.load()
		close(left)
		return mysqldouble.Lost
	})
	h.check(h.bind(h.old, h.new), errLinuxUnknown, h.new, h.old, "", 1)
	return func() { close(leave); <-left }
}

// H1: the server has the certificate already, but it uses other files when the
// statement is due. Nothing was sent, so nothing succeeded.
func TestLinuxMySQLRefusedStepIsNoSuccess(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	h.present(h.new)
	h.tested = func() { h.variable("ssl_cert", "/srv/other.pem") }
	h.check(h.bind(nil, h.new), errLinuxActivation, h.old, h.new, "Activation failed (exit 13).", 0)
	if err := h.d.files.reported(h.transaction().Binding); err != nil {
		t.Fatal(err)
	}
	h.tested = nil
	h.check(h.bind(nil, h.new), errLinuxConfigTest, h.old, h.new, "Configuration test failed (exit 13).", 0) // and it is not forgotten
	h.variable("ssl_cert", "/certs/db.pem")
	h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 1)

	t.Run("a statement of an earlier delivery", func(t *testing.T) { // with the same files and certificates
		h := newMySQLHost(t)
		h.present(h.new)
		tx := h.transaction()
		tx.Live = mysqlPrint(h.new)
		h.write(h.new)
		for path, value := range map[string]any{h.d.files.pending(): tx, h.d.files.stepRecord(): linuxStep{Attempt: "before", State: linuxStepRejected, Account: "vernimp"}} {
			if err := linuxWriteJSON(path, value); err != nil {
				t.Fatal(err)
			}
		}
		h.check(h.d.files.settled(t.Context()), nil, h.new, h.new, "", 0) // that one does not count
	})
	t.Run("the server rejects what it has", func(t *testing.T) {
		h := newMySQLHost(t)
		h.present(h.new)
		h.reload(func() int { return 2026 })
		h.check(h.bind(nil, h.new), errLinuxActivation, h.old, h.new, "Activation failed (exit 20).", 1)
	})
}

// H2: disk and server differ before the delivery. Only what the server
// presented counts as the way back.
func TestLinuxMySQLMixedStart(t *testing.T) {
	t.Parallel()
	third := func(h *mysqlHost, c *tls.Certificate) {
		h.reload(func() int { h.present(c); return mysqldouble.Lost })
	}
	t.Run("a third one, wanted one in the file", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.new)
		third(h, h.other)
		h.check(h.bind(nil, h.new), errLinuxUnknown, h.new, h.other, "", 1)
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.other, "", 1)
		h.load() // a person has the server load the files
		h.check(h.d.files.settled(t.Context()), nil, h.new, h.new, "", 1)
	})
	t.Run("the one from the file that was never live", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.other)
		third(h, h.other)
		h.check(h.bind(nil, h.new), errLinuxUnknown, h.new, h.other, "", 1)
	})
	t.Run("back, and says so", func(t *testing.T) {
		h := newMySQLHost(t)
		var said []string
		h.d.files.log = func(s string) { said = append(said, s) }
		h.write(h.other)
		h.reload(func() int { return 0 })
		h.check(h.bind(nil, h.new), errLinuxActivation, h.other, h.old, "", 1)
		if !strings.Contains(strings.Join(said, "\n"), "another certificate than the one in them already then") {
			t.Errorf("said %q", said)
		}
	})
	t.Run("again after a delivery", func(t *testing.T) {
		h := newMySQLHost(t)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
		h.present(h.other)
		h.reload(func() int { h.present(h.old); return mysqldouble.Lost }) // the predecessor of the receipt, not of now
		h.check(h.bind(nil, h.new), errLinuxUnknown, h.new, h.old, "", 2)
	})
	t.Run("without a pair", func(t *testing.T) {
		for _, missing := range [][]string{{"db.pem", "db.key"}, {"db.key"}} {
			for _, state := range []string{"active", "inactive"} {
				h := newMySQLHost(t)
				h.state.Store(state)
				for _, name := range missing {
					if err := os.Remove(h.file(name)); err != nil {
						t.Fatal(err)
					}
				}
				h.check(h.bind(nil, h.new), errLinuxNotSeen, nil, h.old, "", 0)
				if entries, err := os.ReadDir(h.file("")); err != nil || len(entries) != 2-len(missing) || h.journal.Len() != 0 {
					t.Errorf("%v written, %v, %s", entries, err, h.journal.String())
				}
			}
		}
		h := newMySQLHost(t) // a key that does not fit
		if err := os.WriteFile(h.file("db.key"), h.key(h.other), 0600); err != nil {
			t.Fatal(err)
		}
		h.check(h.bind(h.old, h.new), errLinuxNotSeen, nil, h.old, "", 0)
	})
}

// H3: only the account that sent the statement can see whether it ended.
func TestLinuxMySQLPermissionChangedMeanwhile(t *testing.T) {
	t.Parallel()
	for _, account := range []string{"root", ""} {
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Users = []string{"vernimp", "root"} })
		finish := h.open()
		h.account(account)
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.old, "", 1)
		h.recover(errLinuxUnknown, "--database-account vernimp")
		finish()
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.new, "", 1) // not visible for this account
		h.account("vernimp")
		h.settle()
		h.check(nil, nil, h.new, h.new, "", 1)
	}
	t.Run("restarted server", func(t *testing.T) { // its connections are gone, whoever had them
		h := newMySQLHost(t)
		h.server.Set(func(s *mysqldouble.Server) { s.Users = []string{"vernimp", "root"} })
		finish := h.open()
		h.account("root")
		h.process.Store("second")
		h.load()
		h.check(h.d.files.settled(t.Context()), nil, h.new, h.new, "", 1)
		finish()
	})
	t.Run("a change waits for the step", func(t *testing.T) {
		r := newReleaseTest(t)
		unlock, err := linuxTryLock(r.h.paths.rootsLock)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err := r.h.databaseStep(t.Context(), linuxActivationInstance(mysqlUnit), &out); !errors.Is(err, errLinuxUnit) || !strings.Contains(out.String(), "an administrator is changing this agent") {
			t.Errorf("under the lock: %v, %s", err, out.String())
		}
		unlock()
		out.Reset() // the permission counts as it is now, and there is none
		if err := r.h.databaseStep(t.Context(), linuxActivationInstance(mysqlUnit), &out); !errors.Is(err, errLinuxUnit) || out.Len() != 0 {
			t.Errorf("after it: %v, %s", err, out.String())
		}
	})
}

// H4: recovery by hand has the same proof as every other way.
func TestLinuxMySQLRecoverByHand(t *testing.T) {
	t.Parallel()
	t.Run("statement not ended", func(t *testing.T) {
		h := newMySQLHost(t)
		finish := h.open()
		h.recover(errLinuxUnknown, "WHERE ID = ", "AND USER = 'vernimp'", "stop the server at a planned time")
		h.check(errLinuxUnknown, errLinuxUnknown, h.new, h.old, "", 1)
		finish()
		h.settle()
		h.check(nil, nil, h.new, h.new, "", 1)
		h.recover(nil) // nothing is pending
	})
	t.Run("root service not ended", func(t *testing.T) {
		h := newMySQLHost(t)
		finish := h.open()
		finish()
		h.root = "ActiveState=activating\nJob=812\n"
		h.recover(errLinuxUnknown, "root service")
		h.check(errLinuxUnknown, errLinuxUnknown, h.new, h.new, "", 1)
	})
	t.Run("already loaded", func(t *testing.T) {
		h := newMySQLHost(t)
		finish := h.open()
		finish()
		for h.server.Open() != 0 { // the double forgets the connection just after it closed it
		}
		h.recover(nil, "The delivery is complete")
		h.check(nil, nil, h.new, h.new, "", 1)
	})
	t.Run("previous one live", func(t *testing.T) {
		h := newMySQLHost(t)
		h.write(h.new)
		if err := linuxWriteJSON(h.d.files.pending(), h.transaction()); err != nil {
			t.Fatal(err)
		}
		h.recover(nil, "Restored the previous files")
		h.check(nil, nil, h.old, h.old, "", 0)
	})
	t.Run("server stopped for it", func(t *testing.T) { // the way out of every hold
		h := newMySQLHost(t)
		h.reload(func() int { h.present(h.other); return 0 })
		h.check(h.bind(h.old, h.new), errLinuxUnknown, h.new, h.other, "", 1)
		h.recover(errLinuxUnknown, "a certificate that does not fit")
		h.state.Store("inactive")
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.other, "", 1) // never by itself
		h.recover(errLinuxUnknown)                                                      // something still answers on its socket
		h.check(errLinuxUnknown, errLinuxUnknown, h.new, h.other, "", 1)
		if err := os.Remove(h.d.files.state + "/run/db.sock"); err != nil {
			t.Fatal(err)
		}
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.other, "", 1) // still never by itself
		h.account("")                                                                   // stopping needs no permission in the server
		h.recover(nil, "you can start it now")
		h.check(nil, nil, h.old, h.other, "", 1)
	})
}

// H5: a delivery that was planned before a change is not repeated over it.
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

// H6: the agent ended while it wrote the files. The server can have started
// from them since.
func TestLinuxMySQLInterruptedWriting(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) *mysqlHost {
		h := newMySQLHost(t)
		tx := h.transaction()
		tx.Phase = linuxDatabaseWriting
		if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
			t.Fatal(err)
		}
		return h
	}
	t.Run("the server started with them", func(t *testing.T) {
		h := begin(t)
		h.write(h.new)
		h.load()
		h.selects(nil, errLinuxUnknown)
		h.check(h.d.files.settled(t.Context()), nil, h.new, h.new, "", 0)
		h.check(h.bind(h.new, h.old), nil, h.old, h.old, "", 1) // with a receipt
	})
	t.Run("it uses other files", func(t *testing.T) {
		h := begin(t)
		h.write(h.new)
		h.load()
		h.variable("ssl_cert", "/srv/other.pem")
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.new, h.new, "", 0)
	})
	t.Run("it did not start", func(t *testing.T) {
		h := begin(t)
		h.write(h.new)
		h.check(h.d.files.settled(t.Context()), nil, h.old, h.old, "", 0)
		h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1) // nothing failed, so it goes on
	})
	t.Run("half of them", func(t *testing.T) { // also when the restoration was interrupted
		for _, live := range []string{"old", "new", "none"} {
			h := begin(t)
			if err := os.WriteFile(h.file("db.pem"), mysqlPEM(h.new), 0600); err != nil {
				t.Fatal(err)
			}
			switch live {
			case "old":
				h.check(h.d.files.settled(t.Context()), nil, h.old, h.old, "", 0)
			case "new": // from memory, the files changed after its start
				h.present(h.new)
				h.check(h.d.files.settled(t.Context()), errLinuxUnknown, nil, h.new, "", 0)
			case "none":
				h.state.Store("inactive")
				h.check(h.d.files.settled(t.Context()), errLinuxUnknown, nil, h.old, "", 0)
			}
		}
	})
	t.Run("it starts while they come back", func(t *testing.T) {
		h := begin(t)
		h.write(h.new)
		show, looks := h.d.files.mysql.show, 0
		h.d.files.mysql.show = func(ctx context.Context, args []string) ([]byte, error) {
			if args[2] == "list-units" && h.onDisk() == h.old {
				h.present(h.new) // it read the new files just before
				looks++
			}
			return show(ctx, args)
		}
		h.check(h.d.files.settled(t.Context()), errLinuxUnknown, h.old, h.new, "", 0)
		if looks == 0 {
			t.Error("nobody looked again")
		}
	})
	t.Run("the lease ends after the test", func(t *testing.T) {
		for _, started := range []bool{false, true} {
			h := newMySQLHost(t)
			ctx, cancel := context.WithCancel(t.Context())
			h.tested = func() {
				if started {
					h.load()
				}
				cancel()
			}
			before := mysqlPrint(h.old)
			err := h.d.bind(ctx, workerchan.Operation{Kind: workerchan.Bind, Binding: &h.binding, Fingerprint: mysqlPrint(h.new), Previous: &before}, nil)
			if started {
				h.check(err, nil, h.new, h.new, "", 0)
			} else {
				h.check(err, context.Canceled, h.old, h.old, "", 0)
			}
		}
	})
}

// M1 and M2: the server gets what its file already held. The receipt can be
// shown, and a load that repeats a delivery leaves the first receipt alone.
func TestLinuxMySQLReceiptOfTheSameCertificate(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	report := func() string {
		var out strings.Builder
		h.d.diagnosticReceipt(&out, linuxDigest([]byte(h.transaction().Binding)), nil)
		return out.String()
	}
	h.write(h.new)
	h.check(h.bind(nil, h.new), nil, h.new, h.new, "", 1)
	if text := report(); strings.Contains(text, "unavailable") || !strings.Contains(text, "/certs/db.pem") {
		t.Error(text)
	}
	tx, err := linuxReadTransaction(h.d.files.receipt(h.transaction().Binding))
	if err != nil || tx.From != tx.To {
		t.Fatalf("%+v, %v", tx, err)
	}
	for name, change := range map[string]func(*linuxTransaction){
		"other service": func(tx *linuxTransaction) { tx.Live = "" },
		"nothing":       func(tx *linuxTransaction) { tx.From, tx.To = "", "" },
	} {
		wrong := tx
		change(&wrong)
		if _, ok := h.d.diagnosticSelection(wrong); ok {
			t.Errorf("%s: accepted", name)
		}
	}

	h = newMySQLHost(t)
	h.check(h.bind(h.old, h.new), nil, h.new, h.new, "", 1)
	first, err := os.ReadFile(h.d.files.receipt(h.transaction().Binding))
	if err != nil {
		t.Fatal(err)
	}
	h.present(h.old)
	h.reload(func() int { h.present(h.other); return 0 })
	h.check(h.bind(nil, h.new), errLinuxUnknown, h.new, h.other, "", 2)
	var out strings.Builder
	if paths, ok := h.d.diagnosticPending(&out); !ok || !paths["/certs/db.pem"] || !strings.Contains(out.String(), "recover-files says what it waits for") {
		t.Error(out.String())
	}
	h.load()
	h.settle()
	if now, err := os.ReadFile(h.d.files.receipt(h.transaction().Binding)); err != nil || string(now) != string(first) {
		t.Errorf("the receipt changed: %v", err)
	}
}

// Other services keep their states, which older agents settle themselves.
func TestLinuxMySQLStatesAreItsOwn(t *testing.T) {
	t.Parallel()
	h := newMySQLHost(t)
	tx := h.transaction()
	for _, incomplete := range []func(*linuxTransaction){
		func(tx *linuxTransaction) { tx.Live = "" }, func(tx *linuxTransaction) { tx.Attempt = "" }, func(tx *linuxTransaction) { tx.Unit = "" },
	} {
		wrong := tx
		incomplete(&wrong)
		if wrong.valid() {
			t.Errorf("accepted %+v", wrong)
		}
	}
	if err := linuxWriteJSON(h.d.files.pending(), tx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(h.d.files.pending())
	if err != nil {
		t.Fatal(err)
	}
	var record struct{ Phase string }
	if json.Unmarshal(raw, &record) != nil || slices.Contains([]string{"writing", "activating", "applied"}, record.Phase) {
		t.Errorf("phase %q", record.Phase)
	}
	if err := h.d.files.mysql.step(t.Context(), h.d.files, mysqlUnit, h.d.units[mysqlUnit], false, io.Discard); !errors.Is(err, errLinuxUnit) {
		t.Errorf("a test during the activation: %v", err)
	}
}
