package app

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type killSetup struct {
	Launch   TenantLaunch
	Database string
	Key      string
	Listen   string
	Hosts    []string
	Recover  bool
	Offset   time.Duration
}

// shiftedClock runs at the real speed from the time of the test installation.
type shiftedClock struct {
	clock.Clock
	offset time.Duration
}

func (c shiftedClock) Now() time.Time { return c.Clock.Now().Add(c.offset) }

// runKilled is the process that the test ends at any moment. It reports each
// commit only after SQLite confirmed it.
func runKilled(t *testing.T) {
	in := json.NewDecoder(os.Stdin)
	var setup killSetup
	splitCheck(t, in.Decode(&setup))
	out := func(format string, args ...any) { _, _ = fmt.Fprintf(os.Stdout, format+"\n", args...) }
	cfg := Config{Database: setup.Database, KEKFile: setup.Key, Listen: setup.Listen, AllowedHosts: setup.Hosts}
	clk := shiftedClock{clock.Real(), setup.Offset}
	if setup.Recover {
		out("begin")
		r, err := setup.Launch.RecoverCrash(t.Context(), cfg, clk, always)
		splitCheck(t, err)
		out("recovered %t %d", r.Unspent, len(r.Closed))
		return
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opt := Options{Clock: clk, Log: logging.New(io.Discard, slog.LevelError), Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type,
		DNS: dnsprovider.NewRegistry(), HostResolvers: func() []string { return nil }, Split: true, Version: setup.Launch.Version, live: &liveCheckpoint{}}
	out("begin")
	a, err := setup.Launch.open(ctx, cfg, opt)
	splitCheck(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	out("open")
	writing, finish := context.WithCancel(ctx)
	defer finish()
	var work sync.WaitGroup
	owners := map[string]*App{"": a}
	for _, child := range a.splitCells {
		owners[string(child.ID)] = child
	}
	for id, owner := range owners {
		work.Go(func() {
			for i := 0; writing.Err() == nil; i++ {
				// Commits with and without an audit event alternate.
				if _, err := owner.DB.SQL().ExecContext(writing, `UPDATE alerts SET updated_ms=updated_ms+1`); err != nil {
					return
				}
				e := audit.Event{Actor: "system", Action: "fixture.change", ObjectType: "fixture", ObjectID: "local", Outcome: "ok"}
				if owner.Audit.Append(writing, e) != nil {
					return
				}
				out("commit %s", id)
				if id != "" && i%3 == 0 {
					key, object, err := putKey(writing, owner)
					if err != nil || eraseKey(writing, owner, key, object, nil) != nil || erasure.Truncate(writing, owner.DB, owner.Audit) != nil {
						return
					}
					out("erased %s", id)
				}
				if clock.Real().Sleep(writing, time.Duration(rand.IntN(4000))*time.Microsecond) != nil {
					return
				}
			}
		})
	}
	go func() {
		// The end of the input requests a clean stop.
		_, _ = io.Copy(io.Discard, io.MultiReader(in.Buffered(), os.Stdin))
		// The service joins its own writers before the stop.
		finish()
		work.Wait()
		cancel()
		out("stopping")
	}()
	digest, _, err := setup.Launch.storage(cfg).serve(ctx, a, opt, listener)
	if err != nil && ctx.Err() != nil {
		// A stop request during the start ends without a confirmed stop.
		out("unclean")
		return
	}
	splitCheck(t, err)
	out("stopped %s", hex.EncodeToString(digest[:]))
}

// killed starts the process, waits for a line and ends it after a delay.
// It returns the number of commits that each database confirmed.
func (c *crashSite) killed(t *testing.T, recover, stop bool, line string, delay time.Duration) (map[string]int, string) {
	t.Helper()
	exe, err := os.Executable()
	splitCheck(t, err)
	cmd := exec.Command(exe, "-test.run=^TestCrashKilled$", "--", "crash-process")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"TEMP=" + cmd.Dir, "TMP=" + cmd.Dir, "TMPDIR=" + cmd.Dir}
	var fault strings.Builder
	cmd.Stderr = &fault
	in, err := cmd.StdinPipe()
	splitCheck(t, err)
	out, err := cmd.StdoutPipe()
	splitCheck(t, err)
	splitCheck(t, cmd.Start())
	splitCheck(t, json.NewEncoder(in).Encode(killSetup{c.launch, c.cfg.Database, c.cfg.KEKFile, c.cfg.Listen, c.cfg.AllowedHosts, recover, c.opt.Clock.Now().Sub(clock.Real().Now())}))
	commits := make(map[string]int)
	last := ""
	armed := false
	ended, end := context.WithCancel(context.Background())
	defer end()
	kill := func() {
		armed = true
		go func() {
			// However slow the machine is, only the end of the process ends
			// the wait for the moment to test.
			for c.after != nil && !c.after() && ended.Err() == nil {
				_ = clock.Real().Sleep(ended, time.Millisecond)
			}
			_ = clock.Real().Sleep(context.Background(), delay)
			_ = cmd.Process.Kill()
		}()
	}
	r := bufio.NewReader(out)
	for {
		text, err := r.ReadString('\n')
		if err != nil {
			break // a torn line was not confirmed
		}
		text = strings.TrimSuffix(text, "\n")
		if id, ok := strings.CutPrefix(text, "commit "); ok {
			commits[id]++
		} else if id, ok := strings.CutPrefix(text, "erased "); ok {
			commits["erased "+id]++
		} else if text != "" && text != "PASS" {
			last = text
			if strings.HasPrefix(text, "---") || strings.HasPrefix(text, "    ") {
				fault.WriteString(text + "\n")
			}
		}
		if stop && commits[""] == 20 {
			_ = in.Close()
		}
		if text == line && !armed {
			kill()
		}
	}
	_ = in.Close()
	err = cmd.Wait()
	if fault.Len() != 0 || !armed && err != nil {
		t.Fatalf("process ended by itself after %q and %v: %v\n%s", last, commits, err, fault.String())
	}
	return commits, last
}

func (c *crashSite) events(t *testing.T) map[string]int {
	t.Helper()
	n := make(map[string]int)
	for i, id := range []string{"", c.original, c.added} {
		db, err := store.OpenSnapshot(t.Context(), c.paths[i])
		splitCheck(t, err)
		var count int
		err = db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log WHERE action='fixture.change'`).Scan(&count)
		splitCheck(t, err)
		n[id] = count
		if id != "" {
			// Every key of a committed deletion is gone and in the ledger.
			var held int
			err = db.SQL().QueryRowContext(t.Context(), `SELECT count(*),(SELECT count(*) FROM secrets WHERE id IN (SELECT object_id FROM audit_log WHERE action='key.erased'))
				FROM audit_log WHERE action='key.erased'`).Scan(&count, &held)
			splitCheck(t, err)
			raw, err := os.ReadFile(c.paths[i] + erasure.Suffix)
			if held != 0 || count > 0 && err != nil || count > strings.Count(string(raw), "\n") {
				t.Fatalf("%d erasures, %d keys still there, %d bytes of ledger", count, held, len(raw))
			}
			n["erased "+id] = count
		}
		splitCheck(t, db.Close())
	}
	return n
}

// TestCrashKilled ends the running service, its start, its clean stop and the
// recovery itself with a real process kill, at many moments. Nothing that was
// confirmed may be lost, and no intact tenant may stay closed.
func TestCrashKilled(t *testing.T) {
	if n := len(os.Args); n >= 2 && os.Args[n-2] == "--" && os.Args[n-1] == "crash-process" {
		runKilled(t)
		return
	}
	t.Parallel()
	for _, phase := range []struct {
		name, line string
		stop       bool
		limit      int // milliseconds; longer than the phase
	}{
		{"start", "begin", false, 1000},
		{"service", "open", false, 500},
		{"stop", "stopping", true, 500},
	} {
		t.Run(phase.name, func(t *testing.T) {
			t.Parallel()
			c := newCrashSite(t)
			c.opt.Clock = shiftedClock{clock.Real(), c.opt.Clock.Now().Sub(clock.Real().Now())}
			const rounds = 16
			seen := make(map[string]int)
			total := c.events(t)
			for round := range rounds {
				// Spread over the phase, with some variation.
				delay := time.Duration(phase.limit*round/rounds+rand.IntN(phase.limit/rounds)) * time.Millisecond
				where := delay.String() + " after " + phase.line
				commits, last := c.killed(t, false, phase.stop, phase.line, delay)
				seen["run "+strings.Fields(last)[0]]++
				// The recovery is interrupted as well before one completes.
				for range rand.IntN(3) {
					_, last = c.killed(t, true, false, "begin", time.Duration(rand.IntN(200))*time.Millisecond)
					seen["recovery "+strings.Fields(last)[0]]++
				}
				previous := c.launch.Previous
				r, err := c.recover(t)
				if err != nil {
					t.Fatalf("%s: %v", where, err)
				}
				if len(r.Closed) != 0 {
					t.Fatalf("%s: closed %v", where, r.Closed)
				}
				now := c.events(t)
				for id, n := range commits {
					if now[id] < total[id]+n {
						t.Fatalf("%s: %d of %d confirmed commits lost", where, total[id]+n-now[id], n)
					}
				}
				total = now
				switch {
				case r.Unspent:
					seen["result unused"]++
				case c.launch.Previous == previous:
					t.Fatalf("%s: no new stop", where)
				default:
					seen["result recovered"]++
				}
			}
			t.Logf("%v, %v events", seen, total)
			a, err := c.open(t)
			splitCheck(t, err)
			defer a.release()
			c.running(t, a, c.original, c.added)
			for _, child := range a.splitCells {
				raw, err := os.ReadFile(child.DB.Path() + erasure.Suffix)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				splitCheck(t, err)
				for _, line := range strings.Split(string(raw), "\n")[1:] {
					if id, _, ok := strings.Cut(line, " "); ok && holdsKey(t, child, id) {
						t.Fatal("a key in the ledger came back")
					}
				}
			}
		})
	}
}
