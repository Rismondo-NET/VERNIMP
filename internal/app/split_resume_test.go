package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitStopWriteProbe(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0, 0200, 0400, 0600, 0640, 0666, os.ModeDir | 0600, os.ModeSymlink | 0600} {
		if stopFileMode(mode, false) != (mode == 0600) || stopFileMode(mode, true) != mode.IsRegular() {
			t.Fatal("stop probe and readback mode mismatch")
		}
	}
	dir, err := os.OpenRoot(t.TempDir())
	splitCheck(t, err)
	defer func() { splitCheck(t, dir.Close()) }()
	if !writableStopDirectory(dir) {
		t.Fatal("private directory probe refused")
	}
	if _, err := dir.Lstat(stopWriteProbe); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed probe left a claim")
	}
}

func TestSplitRuntimeAnchor(t *testing.T) {
	t.Parallel()
	var raw strings.Builder
	const count = 1000
	for i := 1; i <= count; i++ {
		fmt.Fprintf(&raw, "%d %064x %d\n", i, i, 2000-i)
	}
	head := audit.Head{Seq: count, Rows: count, Hash: fmt.Sprintf("%064x", count)}
	matches := func(seq int64, hash string) bool { return hash == fmt.Sprintf("%064x", seq) }
	whole := raw.String()
	if len(whole) <= 65536 || !checkRuntimeAnchor(strings.NewReader(whole), head, matches) {
		t.Fatal("long runtime history rejected")
	}
	first := whole[:strings.IndexByte(whole, '\n')+1]
	for _, invalid := range []string{"", first, first + whole, whole[:len(whole)-1], whole + "1",
		strings.Repeat("x", 256) + whole, strings.Replace(whole, " 0000", " 1000", 1)} {
		if checkRuntimeAnchor(strings.NewReader(invalid), head, matches) {
			t.Fatal("invalid runtime history accepted")
		}
	}
}

type stopInput struct {
	Storage   splitRuntimeStore
	Confirmed [32]byte
	Version   string
	Teams     splitTeamProof
	NowMS     int64
	Password  string // fresh synthetic login, private test pipe only
}

func newRuntimeStore(t *testing.T, paths splitRestartPaths) splitRuntimeStore {
	t.Helper()
	private := func() string {
		p := filepath.Join(t.TempDir(), "records")
		splitCheck(t, os.Mkdir(p, 0700))
		return p
	}
	storage := splitRuntimeStore{Origin: paths, Records: private(), External: private()}
	return enrollRuntimeStore(t, storage)
}

func enrollRuntimeStore(t *testing.T, storage splitRuntimeStore) splitRuntimeStore {
	t.Helper()
	slot, dir, err := storage.locations(t.Context())
	splitCheck(t, err)
	defer slot.Key.Zero()
	splitCheck(t, dir.Close())
	splitCheck(t, slot.Enroll(t.Context()))
	storage.Enrollment, err = slot.Enrollment(t.Context())
	splitCheck(t, err)
	return storage
}

func obstructStopWrite(t *testing.T, storage splitRuntimeStore, check func()) {
	t.Helper()
	name := filepath.Join(storage.Records, stopWriteProbe)
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	splitCheck(t, err)
	_, err = f.WriteString("interrupted")
	splitCheck(t, errors.Join(err, f.Close()))
	check()
	if raw, err := os.ReadFile(name); err != nil || string(raw) != "interrupted" {
		t.Fatal("foreign probe was modified")
	}
	splitCheck(t, os.Remove(name))
}

func checkStoppedChild(t *testing.T, storage splitRuntimeStore, stop splitStop, teams splitTeamProof, cfg Config, opt Options, password string) {
	t.Helper()
	ctx := t.Context()
	opt.initial = nil
	cfg.KEKVersion = 0 // same default as the original start
	slot, dir, err := storage.open(ctx)
	splitCheck(t, err)
	defer slot.Key.Zero()
	splitCheck(t, dir.Close())
	trusted := stop.digest()
	pending, err := slot.Pending(ctx)
	splitCheck(t, err)
	if len(stop.Files) != 3 || trusted == [32]byte{} || trusted != pending {
		t.Fatal("missing supervised stop")
	}
	staleApproval := trusted
	staleApproval[0] ^= 1
	for _, invalid := range [][32]byte{(splitStop{}).digest(), staleApproval} {
		if got, err := storage.start(ctx, cfg, opt, invalid); got != nil || !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("pending publication substituted for independent confirmation")
		}
		if still, err := slot.Pending(ctx); err != nil || still != trusted {
			t.Fatal("unconfirmed stop consumed the slot")
		}
	}
	blocked := func(s splitRuntimeStore) {
		t.Helper()
		if got, err := s.start(ctx, cfg, opt, trusted); got != nil || !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("cold start bypassed independent evidence")
		}
	}
	wrong := storage
	obstructStopWrite(t, storage, func() { blocked(storage) })
	if got, err := slot.Pending(ctx); err != nil || got != trusted {
		t.Fatal("blocked local write consumed stop")
	}
	wrong.External = storage.Records
	blocked(wrong)
	wrong.External = filepath.Dir(cfg.Database)
	blocked(wrong)
	// A missing mount can expose an existing empty local directory.
	splitCheck(t, os.Rename(storage.External, storage.External+".held"))
	splitCheck(t, os.Mkdir(storage.External, 0700))
	blocked(storage)
	splitCheck(t, os.Remove(storage.External))
	splitCheck(t, os.Rename(storage.External+".held", storage.External))
	name := filepath.Join(storage.Records, stopRecordName(trusted))
	local, err := os.OpenRoot(storage.Records)
	splitCheck(t, err)
	original, err := stopDirectoryInfo(local)
	splitCheck(t, err)
	splitCheck(t, local.Close())
	raw, err := os.ReadFile(name)
	splitCheck(t, err)
	copyStore := storage
	copyStore.Records = filepath.Join(t.TempDir(), "other")
	splitCheck(t, os.Mkdir(copyStore.Records, 0700))
	splitCheck(t, os.WriteFile(filepath.Join(copyStore.Records, stopRecordName(trusted)), raw, 0600))
	blocked(copyStore)
	if got, err := slot.Pending(ctx); err != nil || got != trusted {
		t.Fatal("copied local record consumed the stop")
	}
	splitCheck(t, os.Rename(storage.Records, storage.Records+".held"))
	splitCheck(t, os.Mkdir(storage.Records, 0700))
	splitCheck(t, os.WriteFile(name, raw, 0600))
	if storage.confirmLocal(original, trusted) {
		t.Fatal("replacement directory accepted during stop")
	}
	splitCheck(t, os.Remove(name))
	splitCheck(t, os.Remove(storage.Records))
	splitCheck(t, os.Rename(storage.Records+".held", storage.Records))
	if !storage.confirmLocal(original, trusted) {
		t.Fatal("original directory rejected")
	}
	splitCheck(t, os.Rename(name, name+".held"))
	blocked(storage)
	splitCheck(t, os.WriteFile(name, []byte("{}"), 0600))
	blocked(storage)
	splitCheck(t, os.Remove(name))
	splitCheck(t, os.Rename(name+".held", name))
	if got, err := slot.Pending(ctx); err != nil || got != trusted {
		t.Fatal("invalid local evidence consumed the stop")
	}
	refuse := func(candidate splitStop, reason string) {
		t.Helper()
		next, err := candidate.resume(ctx, cfg, opt, trusted, func([32]byte) error {
			t.Fatalf("reached consumption on %s", reason)
			return tenancy.ErrUnavailable
		})
		if next != nil || !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatalf("accepted %s", reason)
		}
	}
	stale := stop
	stale.ID = store.NewID("stop")
	refuse(stale, "stale supervisor record")
	valid := cfg
	cfg.ScanAllowCIDRs = []string{"invalid-network"}
	refuse(stop, "invalid local configuration")
	cfg = valid
	for i := range stop.Files {
		path, err := stop.path(i)
		splitCheck(t, err)
		lock, err := instancelock.AcquireOffline(path+".lock", nil)
		splitCheck(t, err)
		refuse(stop, "busy database")
		splitCheck(t, lock.Release())
		for _, suffix := range []string{"-shm", "-wal", "-journal", ".erasures"} {
			f, err := os.OpenFile(path+suffix, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			splitCheck(t, err)
			splitCheck(t, f.Close())
			refuse(stop, "unexpected sidecar")
			splitCheck(t, os.Remove(path+suffix))
		}
		for _, name := range []string{path, path + ".audit-anchor"} {
			raw, err := os.ReadFile(name)
			splitCheck(t, err)
			splitCheck(t, os.Link(name, name+".alias"))
			refuse(stop, "multiply linked file")
			splitCheck(t, os.Remove(name+".alias"))
			splitCheck(t, os.Rename(name, name+".held"))
			refuse(stop, "missing file")
			splitCheck(t, os.Rename(name+".held", name))
			raw[len(raw)-1] ^= 1
			splitCheck(t, os.WriteFile(name, raw, 0600))
			refuse(stop, "same-size content drift")
			raw[len(raw)-1] ^= 1
			splitCheck(t, os.WriteFile(name, raw, 0600))
		}
	}
	denied := 0
	if next, err := stop.resume(ctx, cfg, opt, trusted, func(got [32]byte) error {
		if got != trusted {
			t.Fatal("wrong stop receipt")
		}
		denied++
		return tenancy.ErrUnavailable
	}); next != nil || !errors.Is(err, tenancy.ErrUnavailable) || denied != 1 {
		t.Fatal("failure to obtain independent authority did not stop startup")
	}
	// Give the child the supervisor's confirmation and trusted locations.
	// Check consumption independently while the new process owns the locks.
	spent := false
	in := stopInput{storage, trusted, opt.Version, teams, opt.Clock.Now().UnixMilli(), password}
	check := func(digest [32]byte) bool {
		if slot.CheckPrevious(ctx, digest) != nil || spent || digest != in.Confirmed {
			return false
		}
		spent = true
		return true
	}
	var confirmed [32]byte
	runSplitProcess(t, "TestSplitCoordinatorRestart", "resume", in, 0, true, check, &confirmed)
	if !spent || confirmed == trusted {
		t.Fatal("supervisor proof not consumed")
	}
	if got, err := slot.Pending(ctx); err != nil || got != confirmed {
		t.Fatal("clean exit did not match independent publication")
	}
	blocked(storage)
	spent, in.Confirmed = false, confirmed
	launch := tenantLaunchForTest(storage, opt.Version)
	launch.Previous = confirmed
	runSplitProcess(t, "TestSplitCoordinatorRestart", "service", struct {
		Launch        TenantLaunch
		Database, Key string
		NowMS         int64
	}{launch, cfg.Database, cfg.KEKFile, in.NowMS}, 0, true, check, &confirmed)
	if !spent || confirmed == launch.Previous {
		t.Fatal("tenant service did not consume and replace its predecessor")
	}
	if got, err := slot.Pending(ctx); err != nil || got != confirmed {
		t.Fatal("tenant service returned an unconfirmed stop")
	}
	splitCheck(t, launch.CheckStop(ctx, cfg, opt.Clock, confirmed))
	published := launch
	published.Previous = confirmed
	splitCheck(t, launch.CheckPublishedStop(ctx, cfg, opt.Clock, published))
	staleClaim := launch
	staleClaim.Previous[0] ^= 1
	if staleClaim.CheckPublishedStop(ctx, cfg, opt.Clock, published) == nil || staleClaim.CheckStop(ctx, cfg, opt.Clock, confirmed) == nil {
		t.Fatal("unrelated predecessor accepted")
	}
	if launch.CheckStop(ctx, cfg, opt.Clock, launch.Previous) == nil {
		t.Fatal("accepted the predecessor as a new confirmation")
	}
	spent, in.Confirmed = false, confirmed
	runSplitChild(t, "TestSplitCoordinatorRestart", "successor", in, 91, check)
	if !spent || slot.CheckPrevious(ctx, confirmed) != nil {
		t.Fatal("successor failed to consume the supervised stop")
	}
	if launch.CheckStop(ctx, cfg, opt.Clock, confirmed) == nil || launch.CheckPublishedStop(ctx, cfg, opt.Clock, published) == nil {
		t.Fatal("accepted a consumed stop")
	}
	blocked(storage)
}

func runStoppedChild(t *testing.T, input *json.Decoder, successor bool) {
	t.Helper()
	var in stopInput
	splitCheck(t, input.Decode(&in))
	s := newSite(t)
	cfg := s.cfg
	cfg.Database, cfg.KEKFile = in.Storage.Origin.Original, in.Storage.Origin.KeyFile
	cfg.KEKVersion = 0
	opt := constructionOptions(s)
	opt.Clock = clock.NewFake(time.UnixMilli(in.NowMS))
	opt.Version, opt.Split = in.Version, true
	ctx := t.Context()
	a, err := in.Storage.start(ctx, cfg, opt, in.Confirmed)
	splitCheck(t, err)
	var ok bool
	if json.NewEncoder(os.Stdout).Encode(a.initialPair.runtimeParent) != nil || input.Decode(&ok) != nil || !ok {
		t.Fatal("missing external consumption")
	}
	if len(a.splitCells) != 2 || a.InstanceID(ctx) != in.Storage.Origin.Installation {
		t.Fatal("cold process lost tenant directory")
	}
	for id, expected := range map[string]string{in.Teams.Original: in.Teams.OriginalTeam, in.Teams.Added: in.Teams.AddedTeam} {
		cell := a.API.SessionCell(ctx, id)
		if cell == nil {
			t.Fatal("missing resumed route")
		}
		teams, err := store.ListTeams(ctx, cell.Service.DB.SQL())
		if err != nil || len(teams) != 1 || teams[0].ID != expected {
			t.Fatal("resumed tenant data mismatch")
		}
	}
	previous := a.initialPair.runtimeParent
	if successor {
		checkStoppedSuccessor(t, in, a, opt)
		t.Fatal("successor returned")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	runCtx, cancel := clock.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var confirmed [32]byte
	var reload bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		confirmed, reload, err = in.Storage.serve(runCtx, a, opt, listener)
	}()
	func() {
		defer func() {
			cancel()
			<-done
		}()
		exerciseTenantHTTPS(t, runCtx, listener, a, in.Password, in.Teams.Original, in.Teams.Added, &in.Teams)
	}()
	splitCheck(t, err)
	if reload || confirmed == [32]byte{} || previous == confirmed {
		t.Fatal("stop reused its predecessor")
	}
	if replay, err := in.Storage.start(ctx, cfg, opt, previous); replay != nil || !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("previous confirmation accepted for next stop")
	}
	splitCheck(t, json.NewEncoder(os.Stdout).Encode(confirmed))
}

func checkStoppedSuccessor(t *testing.T, in stopInput, a *App, opt Options) {
	t.Helper()
	ctx := t.Context()
	// The first resumed session last selected the added tenant. Start there
	// and switch back, checking both original team identities in reverse.
	reverse := splitTeamProof{in.Teams.Base, in.Teams.Added, in.Teams.Original, in.Teams.AddedTeam, in.Teams.OriginalTeam}
	checkTenantHTTPS(t, a, in.Password, reverse.Original, reverse.Added, &reverse)
	// A later directory hold must still stop a verified reload.
	splitCheck(t, a.Audit.Append(ctx, audit.Event{Actor: "system", Action: authn.SAMLGuestPreparedAction,
		ObjectType: "user", ObjectID: store.NewID("usr"), Outcome: "prepared"}))
	if next, err := a.reloadMigrated(ctx, opt); next != nil || !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("migration allowed a pending directory handoff")
	}
	os.Exit(91)
}
