package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The offline inspection uses only installation paths. A separate supervisor
// keeps the precommit expectations for the first runtime construction.
type restartConfig struct {
	Original, Attempt, State, KeyFile, Installation string
	NowMS                                           int64
	First                                           splitStartExpectation
}

func (pub splitPublishedTest) retainStart(a splitBackupAttempt, id string, first splitStartExpectation) error {
	cfg := restartConfig{a.path, a.dir, filepath.Dir(pub.dir), pub.crash.KeyFile, id, a.keys.Clock.Now().UnixMilli(), first}
	var ack bool
	if json.NewEncoder(os.Stdout).Encode(cfg) != nil || json.NewDecoder(os.Stdin).Decode(&ack) != nil || !ack {
		return errors.New("missing supervisor acknowledgement")
	}
	return nil
}

func (cfg restartConfig) beforeCommit(t *testing.T) bool {
	return cfg.paths().checkProposal(t.Context(), cfg.First) == nil
}

func TestSplitFirstStartLocation(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	private := func(path string) string {
		t.Helper()
		splitCheck(t, os.Mkdir(path, 0700))
		return path
	}
	cfg := splitRestartPaths{
		Original: filepath.Join(private(filepath.Join(base, "data")), "cell.db"),
		Attempt:  private(filepath.Join(base, "attempt")),
		State:    private(filepath.Join(base, "state")),
		KeyFile:  filepath.Join(private(filepath.Join(base, "keys")), "installation.key"),
	}
	for _, root := range []string{cfg.Attempt, cfg.State, filepath.Dir(cfg.Original), filepath.Dir(cfg.KeyFile)} {
		if cfg.separateSlot(root) || cfg.separateSlot(private(filepath.Join(root, "first"))) {
			t.Fatal("supervisor record shared an installation directory")
		}
	}
	if cfg.separateSlot(base) || cfg.separateSlot(".") || cfg.separateSlot(filepath.Join(base, "missing")) ||
		!cfg.separateSlot(private(filepath.Join(base, "state-independent"))) {
		t.Fatal("supervisor directory boundary mismatch")
	}
}

func TestSplitCoordinatorRestart(t *testing.T) {
	const test = "TestSplitCoordinatorRestart"
	type setup struct{ Point, Password string }
	type proposal struct {
		Config  restartConfig
		Slot    string
		Storage splitRuntimeStore
	}
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" {
		dec := json.NewDecoder(os.Stdin)
		switch os.Args[n-1] {
		case "service":
			runTenantServiceChild(t, dec)
			return
		case "resume", "successor":
			runStoppedChild(t, dec, os.Args[n-1] == "successor")
			return
		case "coordinate":
			var in setup
			splitCheck(t, dec.Decode(&in))
			if in.Point != "coordinator" && in.Point != "coordinatorBeforeAnchor" {
				t.Fatal("unexpected restart point")
			}
			password := vault.SecretString(in.Password)
			defer password.Zero()
			prepareRegisterSite(t, in.Password).exercise(t, "exitAfter", in.Point, password)
			t.Fatal("coordinator returned")
		case "retain":
			var in proposal
			splitCheck(t, dec.Decode(&in))
			if in.Storage.Origin != in.Config.paths() {
				t.Fatal("foreign runtime storage")
			}
			splitCheck(t, in.Storage.retainFirstStart(t.Context(), in.Slot, in.Config.First))
			splitCheck(t, json.NewEncoder(os.Stdout).Encode(true))
			var ack bool
			if dec.Decode(&ack) == nil && ack {
				os.Exit(90)
			}
			t.Fatal("supervisor failed to retain the proposed heads")
		case "teams":
			var proof splitTeamProof
			splitCheck(t, dec.Decode(&proof))
			proof.checkFiles(t)
			splitCheck(t, json.NewEncoder(os.Stdout).Encode(true))
			var ack bool
			if dec.Decode(&ack) == nil && ack {
				os.Exit(89)
			}
			t.Fatal("team readback refused")
		case "recover":
			var cfg restartConfig
			splitCheck(t, dec.Decode(&cfg))
			got := cfg.inspect(t)
			splitCheck(t, json.NewEncoder(os.Stdout).Encode(got))
			var ack bool
			if dec.Decode(&ack) == nil && ack {
				os.Exit(88)
			}
			t.Fatal("reader refused")
		}
	}
	t.Parallel()
	for _, point := range []string{"coordinatorBeforeAnchor", "coordinator"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			in := setup{point, store.NewID("test")}
			slot := filepath.Join(t.TempDir(), "first-start")
			splitCheck(t, os.Mkdir(slot, 0700))
			var storage splitRuntimeStore
			cfg := runSplitChild(t, test, "coordinate", in, 87, func(cfg restartConfig) bool {
				wrong := cfg
				wrong.First.Cell.Hash = cfg.First.Platform.Hash
				if wrong.beforeCommit(t) {
					t.Error("supervisor accepted an unrelated proposed completion hash")
				}
				if !cfg.beforeCommit(t) {
					return false
				}
				storage = newRuntimeStore(t, cfg.paths())
				return runSplitChild(t, test, "retain", proposal{cfg, slot, storage}, 90, func(ok bool) bool { return ok })
			})
			if cfg.beforeCommit(t) {
				t.Fatal("precommit acknowledgement accepted after completion")
			}
			// Both the writer and the retaining supervisor have exited. Only
			// the independent slot supplies the heads to the next process.
			paths := cfg.paths()
			cfg.First = splitStartExpectation{}
			request, err := storage.readFirstStart(t.Context(), slot)
			splitCheck(t, err)
			first := request.expected
			want := splitrecovery.Blocked
			if point == "coordinator" {
				want = splitrecovery.Split
			}
			read := func(in restartConfig, want splitrecovery.Decision) {
				in.First = splitStartExpectation{}
				runSplitChild(t, test, "recover", in, 88, func(got splitrecovery.Decision) bool { return got == want })
			}
			read(cfg, want)
			// The ordinary fixture start cannot authorize a migration, even if
			// the advisory reader observed completion. No lock is held here.
			s := newSite(t)
			config := s.cfg
			// A SAML callback needs a registered origin with a real port even
			// though the HTTPS test listener itself binds an ephemeral port.
			config.PublicURL = "https://console.lab.test"
			config.Database, config.KEKFile = cfg.Original, cfg.KeyFile
			opt := constructionOptions(s)
			// The daemon defaults to Combined. It must not migrate or serve the
			// original file after the authoritative role transition, even when
			// the offline reader has independently observed completion.
			opt.Split = false
			if app, err := New(t.Context(), config, opt); app != nil || !errors.Is(err, tenancy.ErrUnavailable) {
				if app != nil {
					splitCheck(t, app.Close())
				}
				t.Fatal("default startup did not stop at the database role gate")
			}
			read(cfg, want)
			opt.Split = true
			if app, err := New(t.Context(), config, opt); err == nil || app != nil {
				if app != nil {
					splitCheck(t, app.Close())
				}
				t.Fatal("ordinary split startup bypassed coordinator")
			}
			read(cfg, want)
			opt.Clock = clock.NewFake(time.UnixMilli(cfg.NowMS).Add(24 * time.Hour))
			opt.Version = "0.1.37"
			refuse := func(expected splitStartExpectation) {
				t.Helper()
				opt.initial = &splitStartRequest{paths: paths, slot: slot, expected: expected, storage: storage}
				if got, err := New(t.Context(), config, opt); got != nil || err == nil {
					if got != nil {
						splitCheck(t, got.Close())
					}
					t.Fatal("unconfirmed migration opened a runtime")
				}
			}
			if want == splitrecovery.Blocked {
				refuse(first)
				if _, err := storage.readFirstStart(t.Context(), slot); err != nil {
					t.Fatal("missing completion anchor consumed the supervisor record")
				}
				read(cfg, want)
			}
			if want == splitrecovery.Split {
				// A busy member must block both inspection and construction.
				lock, err := instancelock.AcquireOffline(filepath.Join(filepath.Dir(cfg.Original), "platform.db.lock"), nil)
				splitCheck(t, err)
				func() {
					defer func() { splitCheck(t, lock.Release()) }()
					read(cfg, splitrecovery.Blocked)
					refuse(first)
				}()
				read(cfg, want)
				wrong := cfg
				wrong.KeyFile = filepath.Join(cfg.State, "absent.key")
				read(wrong, splitrecovery.Blocked)
				if _, err := os.Lstat(wrong.KeyFile); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("restart inspection created missing key")
				}
				wrong = cfg
				wrong.Installation = store.NewID("inst")
				read(wrong, splitrecovery.Blocked)
				wrong = cfg
				wrong.State = t.TempDir()
				read(wrong, splitrecovery.Blocked)
				read(cfg, want)
				receipt := filepath.Join(cfg.Attempt, "backup", "combined.receipt")
				info, err := os.Lstat(receipt)
				splitCheck(t, err)
				held := filepath.Join(cfg.State, "held-receipt")
				if _, err := os.Lstat(held); !errors.Is(err, os.ErrNotExist) || !info.Mode().IsRegular() {
					t.Fatal("unexpected receipt fixture")
				}
				splitCheck(t, os.Rename(receipt, held))
				read(cfg, splitrecovery.Blocked)
				if _, err := os.Lstat(receipt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("reader recreated missing receipt")
				}
				splitCheck(t, os.Rename(held, receipt))
				read(cfg, want)

				archives, err := filepath.Glob(filepath.Join(cfg.Attempt, "backup", "*.vbackup"))
				if err != nil || len(archives) != 1 {
					t.Fatal("expected one synthetic migration archive")
				}
				archive := archives[0]
				info, err = os.Lstat(archive)
				splitCheck(t, err)
				held = filepath.Join(cfg.State, "held-archive")
				if _, err := os.Lstat(held); !errors.Is(err, os.ErrNotExist) || !info.Mode().IsRegular() {
					t.Fatal("unexpected archive fixture")
				}
				splitCheck(t, os.Rename(archive, held))
				read(cfg, splitrecovery.Blocked)
				other, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				splitCheck(t, err)
				_, err = other.WriteString("synthetic replacement")
				splitCheck(t, errors.Join(err, other.Close()))
				read(cfg, splitrecovery.Blocked)
				refuse(first)
				splitCheck(t, os.Rename(archive, filepath.Join(cfg.State, "replacement")))
				splitCheck(t, os.Rename(held, archive))
				wrongFirst := first
				wrongFirst.Plan = store.NewID("plan")
				refuse(wrongFirst)
				wrongFirst = first
				wrongFirst.Platform.Seq++
				refuse(wrongFirst)
				wrongFirst = first
				wrongFirst.Cell.Hash = first.Platform.Hash
				refuse(wrongFirst)
				read(cfg, want)
				// Even an exact copy of the proposed heads is insufficient
				// without the independently retained supervisor record.
				heldSlot := slot + "-held"
				splitCheck(t, os.Rename(slot, heldSlot))
				refuse(first)
				splitCheck(t, os.Rename(heldSlot, slot))
				// Losing the mount must leave the first-start slot unused.
				splitCheck(t, os.Rename(storage.External, storage.External+".held"))
				splitCheck(t, os.Mkdir(storage.External, 0700))
				refuse(first)
				replacement := enrollRuntimeStore(t, storage)
				if replacement.Enrollment == storage.Enrollment || !replacement.readyForFirst(t.Context(), slot) {
					t.Fatal("expected a distinct valid enrollment")
				}
				for _, wrong := range []splitRuntimeStore{storage, replacement, newRuntimeStore(t, paths)} {
					if req, err := wrong.readFirstStart(t.Context(), slot); err == nil || req != nil {
						t.Fatal("a different enrollment authorized the first start")
					}
					opt.initial = &splitStartRequest{paths: paths, slot: slot, expected: first, storage: wrong}
					if got, err := New(t.Context(), config, opt); got != nil || err == nil {
						t.Fatal("reconstructed request changed the first storage")
					}
				}
				splitCheck(t, os.Rename(storage.External, storage.External+".other"))
				splitCheck(t, os.Rename(storage.External+".held", storage.External))
				wrongRecords := storage
				wrongRecords.Records = replacement.Records + ".separate"
				splitCheck(t, os.Mkdir(wrongRecords.Records, 0700))
				if !wrongRecords.readyForFirst(t.Context(), slot) {
					t.Fatal("expected valid alternate local directory")
				}
				if req, err := wrongRecords.readFirstStart(t.Context(), slot); err == nil || req != nil {
					t.Fatal("changed records path passed first-start binding")
				}
				obstructStopWrite(t, storage, func() { refuse(first) })
				if _, err := storage.readFirstStart(t.Context(), slot); err != nil {
					t.Fatal("replacement consumed first-start evidence")
				}
				opt.initial = request
				runtime, err := New(t.Context(), config, opt)
				splitCheck(t, err)
				var teams splitTeamProof
				var addedPath string
				func() {
					owner := runtime
					defer func() {
						if owner != nil {
							splitCheck(t, owner.Close())
						}
					}()
					if again, err := storage.readFirstStart(t.Context(), slot); err == nil || again != nil {
						t.Fatal("runtime opened without consuming the supervisor record")
					}
					if runtime.InstanceID(t.Context()) != cfg.Installation || len(runtime.splitCells) != 1 {
						t.Fatal("first start lost the platform or its default cell")
					}
					cell := runtime.splitCells[0]
					if !cell.Default || cell.Generation != 1 || !cell.Available() || cell.Config.Database != cfg.Original {
						t.Fatal("default cell unavailable after migration")
					}
					added := checkMigratedAdmin(t, runtime, in.Password, string(cell.ID))
					addedPath = checkPreparedReload(t, runtime, opt, added)
					owner = nil // serve owns the previous instance through shutdown
					confirmed := stopWithPreparedTenant(t, runtime, storage, opt)
					resume := opt
					resume.initial = nil
					resume.live = &liveCheckpoint{}
					owner, err = storage.start(t.Context(), config, resume, confirmed)
					splitCheck(t, err)
					checkTenantRestore(t, owner, in.Password, added)
					checkAddedTenant(t, owner, in.Password, string(cell.ID), added)
					checkTenantSAML(t, owner, in.Password, added)
					teams = checkMigratedHTTPS(t, owner, in.Password, string(cell.ID), added)
					checkBusyReload(t, owner, opt, string(cell.ID), added)
					// Prove the same post-switch state reloads before adding a hold.
					owner, err = owner.reloadMigrated(t.Context(), opt)
					splitCheck(t, err)
					if len(owner.splitCells) != 2 || owner.API.SessionCell(t.Context(), added) == nil {
						t.Fatal("second reload lost the added tenant")
					}
					checkSuspendedReload(t, &owner, opt, added, addedPath, in.Password)
					for _, path := range []string{cfg.Original, runtime.Config.Database, addedPath} {
						other, err := instancelock.AcquireOffline(path+".lock", nil)
						if !errors.Is(err, instancelock.ErrHeld) {
							_ = other.Release()
							t.Fatal("runtime lost a migration lock")
						}
					}
					unrelated := newRuntimeStore(t, paths)
					obstructStopWrite(t, storage, func() {
						if storage.readyForHandoff(t.Context(), owner.initialPair.runtimeParent) {
							t.Fatal("handoff ignored an interrupted stop probe")
						}
						if _, err := storage.stop(t.Context(), owner); !errors.Is(err, tenancy.ErrUnavailable) ||
							owner.initialPair == nil || owner.API.SessionCell(t.Context(), added) == nil {
							t.Fatal("blocked local write drained a live instance")
						}
					})
					for _, wrong := range []splitRuntimeStore{
						{Origin: paths, Records: storage.Records, External: unrelated.External, Enrollment: unrelated.Enrollment},
						{Origin: paths, Records: unrelated.Records, External: storage.External, Enrollment: storage.Enrollment},
					} {
						if _, err := wrong.stop(t.Context(), owner); !errors.Is(err, tenancy.ErrUnavailable) || owner.initialPair == nil {
							t.Fatal("unrelated provisioned storage drained a live instance")
						}
					}
					unmounted := storage
					splitCheck(t, os.Rename(unmounted.External, unmounted.External+".held"))
					splitCheck(t, os.Mkdir(unmounted.External, 0700))
					if _, err := unmounted.stop(t.Context(), owner); !errors.Is(err, tenancy.ErrUnavailable) ||
						owner.initialPair == nil || owner.API.SessionCell(t.Context(), added) == nil {
						t.Fatal("missing supervisor storage drained a live instance")
					}
					splitCheck(t, os.Remove(unmounted.External))
					splitCheck(t, os.Rename(unmounted.External+".held", unmounted.External))
					stop, err := storage.stop(t.Context(), owner)
					if owner.initialPair == nil {
						owner = nil
					}
					splitCheck(t, err)
					checkStoppedChild(t, storage, stop, teams, config, opt, in.Password)
				}()
				if again, err := storage.readFirstStart(t.Context(), slot); err == nil || again != nil {
					t.Fatal("used supervisor record yielded a new start request")
				}
				runSplitChild(t, test, "teams", teams, 89, func(ok bool) bool { return ok })
				for _, path := range []string{cfg.Original, runtime.Config.Database, addedPath} {
					lock, err := instancelock.AcquireOffline(path+".lock", nil)
					splitCheck(t, err)
					splitCheck(t, lock.Release())
				}
				if again, err := New(t.Context(), config, opt); err == nil || again != nil {
					t.Fatal("first-start request reused")
				}
				refuse(first)
			}
		})
	}
}

func checkSuspendedReload(t *testing.T, owner **App, opt Options, id, path, password string) {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(password)
	defer secret.Zero()
	session, err := (*owner).Auth.Login(ctx, "admin", secret, "migration-test")
	splitCheck(t, err)
	original := (*owner).initialPair.tenant
	if session.ActiveTenantID != original {
		session, err = (*owner).Auth.SwitchTenant(ctx, session.Token, id, original)
		splitCheck(t, err)
	}
	change := func(from, to string) {
		t.Helper()
		root := *owner
		if from == "active" {
			splitCheck(t, root.Auth.BeginTenantSuspension(ctx, session.Token, original, id, root.suspendTenant))
			root.TenantsPass(ctx) // suspended
			root.TenantsPass(ctx) // and closed
			if root.child(withID(id)) != nil {
				t.Fatal("a suspended tenant kept its database open")
			}
			return
		}
		restart, err := root.Auth.ReactivateTenant(ctx, session.Token, original, id, root.tenantTransition)
		splitCheck(t, err)
		if restart {
			t.Fatal("unexpected restart decision")
		}
	}
	reload := func() {
		t.Helper()
		next, err := (*owner).reloadMigrated(ctx, opt)
		*owner = next
		splitCheck(t, err)
	}
	change("active", "suspended")
	reload()
	if len((*owner).splitCells) != 1 || (*owner).API.SessionCell(ctx, id) != nil {
		t.Fatal("suspended tenant reopened")
	}
	platform := (*owner).Platform.DB.SQL()
	if _, err := platform.ExecContext(ctx, `UPDATE tenants SET state='active' WHERE id=?`, id); err != nil {
		t.Fatal("could not simulate stale registry")
	}
	if next, err := (*owner).reloadMigrated(ctx, opt); next != nil || !errors.Is(err, tenancy.ErrUnavailable) || (*owner).initialPair == nil {
		t.Fatal("registry-only reactivation accepted")
	}
	if _, err := platform.ExecContext(ctx, `UPDATE tenants SET state='suspended' WHERE id=?`, id); err != nil {
		t.Fatal("could not restore synthetic suspension")
	}
	storage := (*owner).initialPair.storage
	cfg := (*owner).Config
	cfg.Database = storage.Origin.Original
	opt.initial = nil
	external, records, err := storage.open(ctx)
	splitCheck(t, err)
	defer external.Key.Zero()
	splitCheck(t, records.Close())
	previous := (*owner).initialPair.runtimeParent
	_, err = platform.ExecContext(ctx, `INSERT INTO tenant_networks(tenant_id,environment,purpose,prefix,created_ms)
		VALUES(?,'lab','device','invalid-prefix',?)`, id, opt.Clock.Now().UnixMilli())
	splitCheck(t, err)
	if _, err := storage.stop(ctx, *owner); !errors.Is(err, tenancy.ErrUnavailable) || (*owner).initialPair == nil ||
		!(*owner).splitCells[0].admission.open() || (*owner).API.SessionCell(ctx, id) != nil ||
		external.CheckPrevious(ctx, previous) != nil {
		t.Fatal("invalid tenant network did not preserve the active runtime")
	}
	_, err = platform.ExecContext(ctx, "DELETE FROM tenant_networks WHERE tenant_id=? AND prefix='invalid-prefix'", id)
	splitCheck(t, err)
	anchor, err := os.ReadFile(path + ".audit-anchor")
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(path+".audit-anchor", append(anchor, 'x'), 0600))
	if _, err := storage.stop(ctx, *owner); !errors.Is(err, tenancy.ErrUnavailable) || (*owner).initialPair == nil ||
		!(*owner).splitCells[0].admission.open() {
		t.Fatal("changed suspended anchor did not preserve the active runtime")
	}
	splitCheck(t, os.WriteFile(path+".audit-anchor", anchor, 0600))
	stop, err := storage.stop(ctx, *owner)
	if (*owner).initialPair == nil {
		*owner = nil
	}
	splitCheck(t, err)
	if len(stop.Files) != 3 || stop.Files[2].Role.TenantID != id || !stop.Files[2].Suspended {
		t.Fatal("suspended database absent from stop record")
	}
	// Even a matching local digest cannot authorize a different state
	// from the one witnessed by the platform and the cell.
	untrue := stop
	untrue.Files = append([]stoppedDatabase(nil), stop.Files...)
	untrue.Files[2].Suspended = false
	if reopened, err := untrue.resume(ctx, cfg, opt, untrue.digest(), func([32]byte) error {
		t.Fatal("registry disagreement reached external consumption")
		return tenancy.ErrUnavailable
	}); reopened != nil || !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("suspended tenant reopened as active")
	}
	splitCheck(t, os.Rename(path, path+".held"))
	if reopened, err := storage.start(ctx, cfg, opt, stop.digest()); reopened != nil || !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("missing suspended database accepted")
	}
	splitCheck(t, os.Rename(path+".held", path))
	*owner, err = storage.start(ctx, cfg, opt, stop.digest())
	splitCheck(t, err)
	if len((*owner).splitCells) != 1 || (*owner).API.SessionCell(ctx, id) != nil {
		t.Fatal("cold start reopened a suspended tenant")
	}
	change("suspended", "active")
	splitCheck(t, (*owner).Auth.Logout(ctx, session.Token, session.User.ID))
	data, err := os.ReadFile(path)
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(path, append(data, 0), 0600))
	if next, err := (*owner).reloadMigrated(ctx, opt); next != nil || !errors.Is(err, tenancy.ErrUnavailable) ||
		(*owner).initialPair == nil || !(*owner).splitCells[0].admission.open() {
		t.Fatal("changed suspended file passed reload")
	}
	splitCheck(t, os.WriteFile(path, data, 0600))
	reload()
	if len((*owner).splitCells) != 2 || (*owner).API.SessionCell(ctx, id) == nil {
		t.Fatal("reactivated tenant not admitted")
	}
}

func checkPreparedReload(t *testing.T, root *App, opt Options, id string) string {
	t.Helper()
	ctx := t.Context()
	row, err := store.GetTenant(ctx, root.Platform.DB.SQL(), id)
	splitCheck(t, err)
	path, err := cellpath.CellPath(root.splitBase, row)
	splitCheck(t, err)
	refuse := func(reason string) {
		t.Helper()
		if next, err := root.reloadMigrated(ctx, opt); next != nil || !errors.Is(err, tenancy.ErrUnavailable) ||
			root.initialPair == nil || !root.splitCells[0].admission.open() || root.API.SessionCell(ctx, id) != nil {
			t.Fatalf("reload did not preserve the original runtime on %s", reason)
		}
	}
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	splitCheck(t, err)
	refuse("contended new cell")
	splitCheck(t, lock.Release())
	raw, found := root.initialPair.pending.LoadAndDelete(path)
	if !found {
		t.Fatal("creation not retained")
	}
	refuse("unrecognized new cell")
	changed := *raw.(*reloadCell)
	changed.created.Hash = changed.head.Hash
	root.initialPair.pending.Store(path, &changed)
	refuse("unrelated creation")
	root.initialPair.pending.Store(path, raw)
	for _, file := range []string{path, path + ".audit-anchor"} {
		data, err := os.ReadFile(file)
		splitCheck(t, err)
		splitCheck(t, os.Rename(file, file+".held"))
		refuse("missing file")
		splitCheck(t, os.WriteFile(file, data, 0600))
		refuse("identical copy")
		splitCheck(t, os.Remove(file))
		splitCheck(t, os.Rename(file+".held", file))
		splitCheck(t, os.WriteFile(file, append(data, 0), 0600))
		refuse("modified content")
		splitCheck(t, os.WriteFile(file, data, 0600))
	}
	return path
}

// Neither a live request nor a transition in a sibling can be cut off.
func checkBusyReload(t *testing.T, root *App, opt Options, original, added string) {
	t.Helper()
	var sibling, primary *App
	for _, child := range root.splitCells {
		switch string(child.ID) {
		case added:
			sibling = child
		case original:
			primary = child
		}
	}
	if sibling == nil || primary == nil {
		t.Fatal("missing tenant before reload")
	}
	refuse := func(ctx context.Context, options Options, release func()) {
		t.Helper()
		next, err := root.reloadMigrated(ctx, options)
		if release != nil {
			release()
		}
		if next != nil {
			_ = next.Close()
			t.Fatal("reload replaced a busy tenant")
		}
		if !errors.Is(err, tenancy.ErrUnavailable) || root.initialPair == nil ||
			root.API.SessionCell(t.Context(), added) == nil || root.API.SessionCell(t.Context(), original) == nil {
			t.Fatal("busy reload did not preserve the current runtime")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(cancelled, opt, nil)
	wrong := opt
	wrong.Split = false
	refuse(t.Context(), wrong, nil)
	wrong = opt
	wrong.Version += "-other"
	refuse(t.Context(), wrong, nil)
	if !sibling.admission.enter() {
		t.Fatal("added tenant already fenced")
	}
	refuse(t.Context(), opt, sibling.admission.leave)
	if !sibling.stateChange.TryLock() {
		t.Fatal("reload retained a transition lock")
	}
	refuse(t.Context(), opt, sibling.stateChange.Unlock)
	pin := root.initialPair.added[sibling.DB.Path()]
	if pin == nil || pin.fresh || pin.lock == nil || sibling.lock != nil {
		t.Fatal("sibling lock not owned by supervisor")
	}
	held := pin.file
	pin.file = root.initialPair.files[primary.DB.Path()]
	refuse(t.Context(), opt, func() { pin.file = held })
	heldRole := pin.role
	pin.role.TenantID = original
	refuse(t.Context(), opt, func() { pin.role = heldRole })

	// No handler or goroutine owns this job. A clean handoff must also
	// account for durable work in every loaded tenant before closing any.
	for _, child := range []*App{sibling, primary} {
		_, err := child.DB.SQL().ExecContext(t.Context(), `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
			VALUES('reload-test','test','reload-test','host','test','queued',1,1,1)`)
		splitCheck(t, err)
		refuse(t.Context(), opt, nil)
		result, err := child.DB.SQL().ExecContext(t.Context(), `DELETE FROM jobs WHERE id='reload-test' AND state='queued'`)
		splitCheck(t, err)
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("refusal changed queued work")
		}
	}

	// Force the already-closed sibling to be inspected before the busy
	// default, independent of the order in which the registry listed them.
	if !sibling.admission.closeIdle() || !primary.admission.enter() {
		t.Fatal("cannot simulate a pre-existing suspension")
	}
	unlock := drainForReload(t.Context(), []*App{sibling, primary}, func() bool { return true })
	primary.admission.leave()
	if unlock != nil {
		unlock()
		t.Fatal("busy default admitted")
	}
	if sibling.admission.open() || !primary.admission.open() {
		t.Fatal("partial drain changed a pre-existing fence")
	}
	sibling.admission.reopen()
}

func (cfg restartConfig) paths() splitRestartPaths {
	return splitRestartPaths{cfg.Original, cfg.Attempt, cfg.State, cfg.KeyFile, cfg.Installation}
}

func checkMigratedAdmin(t *testing.T, a *App, password, tenant string) string {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(password)
	defer secret.Zero()
	session, err := a.Auth.Login(ctx, "admin", secret, "migration-test")
	splitCheck(t, err)
	if !session.PlatformAdmin || session.ActiveTenantID != tenant || len(session.TenantIDs) != 1 || session.TenantIDs[0] != tenant {
		t.Fatal("migrated administrator lost the original tenant")
	}
	handler := a.API.Handler()
	for _, path := range []string{"tenants", "certificates"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+a.Config.AllowedHosts[0]+"/api/v1/"+path, nil).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: session.Token})
		req.Header.Set(httpapi.TenantHeader, tenant)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("migrated admin GET %s returned %d", path, res.Code)
		}
	}
	const body = `{"name":"Second lab","adminUsername":"admin","backupRetentionDays":45}`
	origin := "https://" + a.Config.AllowedHosts[0]
	create := func(want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/tenants/create", strings.NewReader(body)).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: session.Token})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set(httpapi.TenantHeader, tenant)
		req.Header.Set(httpapi.CSRFHeader, session.CSRF)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("create tenant returned %d, want %d", res.Code, want)
		}
		if want != http.StatusCreated {
			return ""
		}
		var result struct {
			ID                  string
			BackupRetentionDays int
			RestartRequired     bool
		}
		if json.Unmarshal(res.Body.Bytes(), &result) != nil || result.ID == "" || result.ID == tenant ||
			result.BackupRetentionDays != 45 || result.RestartRequired || a.API.SessionCell(ctx, result.ID) != nil {
			t.Fatal("new tenant was not prepared")
		}
		return result.ID
	}
	added := create(http.StatusCreated)
	create(http.StatusConflict)
	splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	return added
}

func checkAddedTenant(t *testing.T, a *App, password, original, added string) {
	t.Helper()
	ctx := t.Context()
	if len(a.splitCells) != 2 || a.API.SessionCell(ctx, original) == nil || a.API.SessionCell(ctx, added) == nil {
		t.Fatal("reload did not admit exactly the original and new tenant")
	}
	secret := vault.SecretString(password)
	defer secret.Zero()
	session, err := a.Auth.Login(ctx, "admin", secret, "migration-test")
	splitCheck(t, err)
	if !session.PlatformAdmin || len(session.TenantIDs) != 2 || session.ActiveTenantID != original {
		t.Fatal("administrator did not return to the original tenant")
	}
	next, err := a.Auth.SwitchTenant(ctx, session.Token, original, added)
	splitCheck(t, err)
	if next.ActiveTenantID != added || !next.PlatformAdmin || next.Token == session.Token {
		t.Fatal("tenant switch did not replace the original session")
	}
	if _, _, err := a.Auth.AuthenticateSession(ctx, session.Token); !errors.Is(err, authn.ErrSession) {
		t.Fatal("old session survived tenant switch")
	}
	splitCheck(t, a.Auth.Logout(ctx, next.Token, next.User.ID))
}

func (cfg restartConfig) inspect(t *testing.T) splitrecovery.Decision {
	clk := clock.NewFake(time.UnixMilli(cfg.NowMS))
	clk.Advance(24 * time.Hour)
	return inspectCompletedRestart(t.Context(), splitRestartPaths{cfg.Original, cfg.Attempt, cfg.State, cfg.KeyFile, cfg.Installation}, clk)
}
