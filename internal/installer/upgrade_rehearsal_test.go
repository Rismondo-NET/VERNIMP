package installer_test

// Cross-version upgrade and rollback rehearsal.
//
// What is real here: the installer command that installs the first release
// (signed archive, release verifier, installer inventory); the update host
// (installer.UpdateHost: lock, journal, hold, boot marker, unit control,
// release switch with re-verification, inventory commit, updater refresh,
// prune); the updater's journalled state machine (updater.Machine: phase
// order, failure routing, Opened rule, recovery); release signatures
// (updates.SignRelease and Trust); archive extraction and manifest checks
// (installer.ExtractRelease); and the readiness probe (pinned HTTPS to a
// loopback listener under the installed internal CA).
//
// What is simulated, and only here: the file system and systemd (the
// installer's recording fake host); the daemon (a loopback HTTPS listener
// that serves the version of the release it was started from, and a database
// whose schema each release migrates forward on start); the backup and
// restore helpers (a byte copy of that database); unit file installation; the
// release source (signed archives held in memory, no GitHub, no network). The
// step mapping below mirrors managedHost.step in internal/updater; a change
// there needs the same change here.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updater"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Manifest shapes, oldest first. Each is spelled out as the JSON keys it has,
// independent of the current manifest struct.
const (
	eraOriginal  = "original"   // no schema, no toolchain, no agent: the first installer
	eraV0117     = "v0.1.17"    // toolchain and Windows agent, still no schema key
	eraSchema1   = "schema 1"   // explicit schema 1, Linux agents and notices
	eraExtension = "schema 1+"  // schema 1 with inert metadata a newer packager adds
	eraSchema2   = "schema 2"   // a future manifest this updater must not read
	eraAlias     = "case alias" // a repeated key under another case
	eraNoUpdater = "no updater" // a release the platform updater cannot hand over to
	eraArm64     = "other arch" // a release for another architecture
	eraWrongKey  = "wrong key"  // signed by a key the host does not pin
	eraSwapped   = "swapped"    // the signature covers another manifest
)

// Rehearsal labels for versions and the database schema each one migrates
// to. The numbers stand for "this release changed the schema"; they are not
// the real migration numbers of these versions.
var schemaOf = map[string]int{"0.1.16": 52, "0.1.17": 57, "0.1.24": 66, "0.1.25": 67, "0.1.26": 68}

var coreFiles = []string{"VERSION", "vernimpd", "vernimp-installer", "deploy/install.sh", "deploy/vernimpd.service",
	"deploy/vernimpd-backup.service", "deploy/vernimpd-backup.timer", "web/static/index.html", "web/brand/brand.json"}
var updaterFiles = []string{"vernimp-updater", "deploy/vernimp-updater.service", "deploy/vernimp-updater.path",
	"deploy/vernimp-update-backup.service", "deploy/vernimp-update-restore.service"}

type release struct {
	version, commit, era string
	dir                  string
	manifest             []byte // the exact manifest bytes
	files                map[string][]byte
	archive              []byte
	proof                *updates.Signature
	releaseID            int64
}

func (r *release) manifestDigest() string { return sum(r.manifest) }

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func pe(tag string) []byte {
	b := make([]byte, 128)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[60:], 64)
	copy(b[64:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[68:], 0x8664)
	return append(b, tag...)
}

// buildRelease writes the release tree of one version in one manifest shape.
func buildRelease(t *testing.T, version, era string) *release {
	t.Helper()
	arch := "amd64"
	if era == eraArm64 {
		arch = "arm64"
	}
	commit := sum([]byte("commit " + version + " " + era))[:40]
	names := slices.Concat(coreFiles, updaterFiles)
	switch era {
	case eraNoUpdater:
		names = slices.Clone(coreFiles)
	case eraV0117:
		names = append(names, "vernimp-agent.exe")
	case eraOriginal, eraArm64:
	default:
		names = append(names, "vernimp-agent.exe", "vernimp-agent-linux-amd64", "vernimp-agent-linux-arm64", "deploy/vernimp-agent.service", "LICENSE")
		if era == eraExtension {
			names = append(names, "deploy/vernimpd.hardening.conf")
		}
	}
	files := map[string][]byte{}
	for _, name := range names {
		var data []byte
		switch name {
		case "VERSION":
			data = []byte(version + "\n")
		case "vernimpd", "vernimp-installer", "vernimp-updater":
			data = installer.RehearsalELF(arch, name+" "+version)
		case "vernimp-agent-linux-amd64":
			data = installer.RehearsalELF("amd64", "agent "+version)
		case "vernimp-agent-linux-arm64":
			data = installer.RehearsalELF("arm64", "agent "+version)
		case "vernimp-agent.exe":
			data = pe("agent " + version)
		case "web/static/index.html":
			data = []byte("<!doctype html><title>VERNIMP " + version + "</title>\n")
		case "web/brand/brand.json":
			data = []byte(`{"name":"VERNIMP"}` + "\n")
		case "LICENSE":
			data = []byte("license text\n")
		default:
			// Unit files are the repository's, so the installer can render them.
			var err error
			data, err = os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
			if errors.Is(err, fs.ErrNotExist) {
				data, err = []byte("# "+name+" "+version+"\n"), nil
			}
			require(t, err)
		}
		files[name] = data
	}
	digests := map[string]string{}
	for name, data := range files {
		digests[name] = sum(data)
	}
	m := map[string]any{"version": version, "commit": commit, "os": "linux", "arch": arch, "files": digests}
	switch era {
	case eraOriginal, eraNoUpdater, eraArm64:
	case eraV0117:
		m["go_version"], m["agent_version"] = "go1.25.4", version
	default:
		m["schema"], m["go_version"], m["agent_version"] = 1, "go1.27.5", version
	}
	switch era {
	case eraExtension:
		m["build"] = map[string]any{"reproducible": true, "provenance": "inert metadata"}
	case eraSchema2:
		m["schema"] = 2
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	require(t, err)
	if era == eraAlias {
		raw = bytes.Replace(raw, []byte("{"), []byte(`{"Version":"`+version+`",`), 1)
	}
	dir := t.TempDir()
	for name, data := range files {
		write(t, dir, name, data)
	}
	write(t, dir, installer.RehearsalManifest, raw)
	return &release{version: version, commit: commit, era: era, dir: dir, manifest: raw, files: files}
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	require(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require(t, os.WriteFile(p, data, 0o644))
}

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// rawArchive is the portable archive layout (installer.Bundle.Archive) of any
// tree, verified or not, so that a release this updater must refuse can still
// be published and signed.
func rawArchive(t *testing.T, r *release) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	names := append(slices.Collect(maps.Keys(r.files)), installer.RehearsalManifest)
	slices.Sort(names)
	dirs := map[string]bool{".": true}
	var directory func(string)
	directory = func(name string) {
		if dirs[name] {
			return
		}
		directory(path.Dir(name))
		require(t, w.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o755, Typeflag: tar.TypeDir, Format: tar.FormatUSTAR}))
		dirs[name] = true
	}
	for _, name := range names {
		entry := path.Join(installer.RehearsalArchRoot, name)
		directory(path.Dir(entry))
		data := r.files[name]
		if name == installer.RehearsalManifest {
			data = r.manifest
		}
		require(t, w.WriteHeader(&tar.Header{Name: entry, Mode: int64(installer.RehearsalExecutableMode(name)), Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}))
		_, err := w.Write(data)
		require(t, err)
	}
	require(t, w.Close())
	require(t, z.Close())
	return buf.Bytes()
}

// stepClock advances when the code under test sleeps, so bounded waits end at
// once and still measure their limits in clock time.
type stepClock struct{ *clock.Fake }

func (c stepClock) Sleep(ctx context.Context, d time.Duration) error {
	c.Advance(d)
	return ctx.Err()
}

// daemon stands in for vernimpd behind its HTTPS readiness endpoint.
type daemon struct {
	mu                   sync.Mutex
	running, ready       bool
	version, instance    string
	fingerprint          string
	pending              bool
	probes, refusedProbe int
}

func (d *daemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.probes++
	if r.URL.Path != "/api/v1/health" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	if !d.running || !d.ready {
		d.refusedProbe++
		http.Error(w, "starting", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "version": d.version, "internalCaFingerprint": d.fingerprint,
		"bootstrapRequired": false, "instanceId": d.instance, "updatePending": d.pending, "updateDrained": d.pending})
}

func (d *daemon) set(f func(*daemon)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

func tlsPair(t *testing.T, now time.Time) ([]byte, tls.Certificate, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Rehearsal internal CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require(t, err)
	parsed, err := x509.ParseCertificate(caDER)
	require(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, parsed, &leafKey.PublicKey, caKey)
	require(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, sum(caDER)
}

// world is one installation, its release source and its running server.
type world struct {
	t      *testing.T
	ctx    context.Context
	cancel context.CancelFunc
	clk    stepClock
	host   *installer.RehearsalHost
	inst   *installer.UpdateHost
	key    ed25519.PrivateKey
	trust  updates.Trust
	daemon *daemon
	source map[string]*release
	seq    int

	trace  []string // update phases stepped, in order
	opened []string // releases that started on the database, in order
	backup []byte   // the simulated pre-update archive

	// Faults.
	broken      string // this release migrates the database on start, then never becomes ready
	failRestore bool   // the restore helper fails
	crashAfter  string // the updater process dies right after this phase's step

	retries int // forward retries the machine asked to wait for
}

const initialRows = "row=certificate:alpha\nrow=binding:alpha->gateway\nrow=audit:0001\n"

func newWorld(t *testing.T, first *release) *world {
	t.Helper()
	clk := stepClock{clock.NewFake(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))}
	key, trust := installer.RehearsalMediaKeys()
	caPEM, cert, fingerprint := tlsPair(t, clk.Now())
	d := &daemon{fingerprint: fingerprint}
	srv := httptest.NewUnstartedServer(d)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	w := &world{t: t, clk: clk, host: installer.NewRehearsalHost(t), key: key, trust: trust, daemon: d, source: map[string]*release{}}
	w.ctx, w.cancel = context.WithCancel(t.Context())
	w.publish(first)
	if _, err := w.host.Install(first.dir, srv.Listener.Addr().String()); err != nil {
		t.Fatalf("install %s (%s manifest): %v", first.version, first.era, err)
	}
	w.host.SetInternalCA(caPEM)
	inv := w.host.Inventory()
	d.set(func(d *daemon) { d.instance = inv.Instance })
	w.host.Replace(installer.RehearsalDatabase, []byte(fmt.Sprintf("database fixture instance=%s\nschema=%d\n%s", inv.Instance, schemaOf[first.version], initialRows)))
	if w.host.Active(installer.RehearsalDaemon) != "active" {
		t.Fatal("install did not leave the daemon active")
	}
	w.boot()
	w.open()
	return w
}

func (w *world) open() {
	w.t.Helper()
	inst, err := w.host.Open(w.clk)
	require(w.t, err)
	w.inst = inst
}

// crash ends the updater process: the lock goes, the next run opens anew.
func (w *world) crash() {
	require(w.t, w.inst.Close())
	w.ctx, w.cancel = context.WithCancel(w.t.Context())
	w.open()
}

// publish signs and archives a release, as the release workflow does.
func (w *world) publish(r *release) {
	w.t.Helper()
	if b, err := installer.VerifyRelease(r.dir, "amd64"); err == nil {
		var buf bytes.Buffer
		require(w.t, b.Archive(&buf))
		require(w.t, b.Close())
		r.archive = buf.Bytes()
	} else {
		r.archive = rawArchive(w.t, r)
	}
	key, signed := w.key, r.manifestDigest()
	switch r.era {
	case eraWrongKey:
		var err error
		_, key, err = ed25519.GenerateKey(nil)
		require(w.t, err)
	case eraSwapped:
		signed = sum([]byte("another manifest"))
	}
	proof, err := updates.SignRelease(updates.ReleaseIdentity{Version: r.version, Commit: r.commit, Archive: sum(r.archive), Size: int64(len(r.archive))}, signed, key, nil)
	require(w.t, err)
	r.proof = proof
	w.seq++
	r.releaseID = int64(1000 + w.seq)
	w.source[r.version] = r
}

// boot is systemd starting vernimpd from the current link: the release
// migrates the database forward to its schema, and refuses to serve one a
// newer release left behind.
func (w *world) boot() {
	target := w.host.Link(installer.RehearsalCurrent)
	version, ok := strings.CutPrefix(target, "releases/")
	if !ok {
		w.t.Fatalf("current link is %q", target)
	}
	db, ok := w.host.File(installer.RehearsalDatabase)
	if !ok {
		w.t.Fatal("no database")
	}
	have, want := dbSchema(w.t, db), schemaOf[version]
	ready := version != w.broken
	if have > want {
		ready = false
	} else {
		w.opened = append(w.opened, version)
		if have < want {
			db = bytes.Replace(db, []byte(fmt.Sprintf("schema=%d\n", have)), []byte(fmt.Sprintf("schema=%d\n", want)), 1)
			db = fmt.Appendf(db, "migrated=%d->%d by %s\n", have, want, version)
			w.host.Replace(installer.RehearsalDatabase, db)
		}
	}
	w.daemon.set(func(d *daemon) { d.running, d.ready, d.version = true, ready, version })
}

var schemaLine = regexp.MustCompile(`(?m)^schema=([0-9]+)$`)

func dbSchema(t *testing.T, db []byte) int {
	m := schemaLine.FindSubmatch(db)
	if m == nil {
		t.Fatalf("database without schema: %q", db)
	}
	n, err := strconv.Atoi(string(m[1]))
	require(t, err)
	return n
}

// Host of updater.Machine.

func (w *world) Save(s updater.State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err = w.inst.WriteJournal(b); err != nil {
		return err
	}
	status, err := updates.MarshalStatus(s.Status, s.PublisherProof)
	if err != nil {
		return err
	}
	return w.inst.WriteStatus(status)
}

// Prepare follows managedHost.Prepare after the download: metadata signature,
// archive digest and size, extraction through the installer verifier, package
// requirement, manifest signature, staging.
func (w *world) Prepare(_ context.Context, r updates.Request) (updates.Candidate, string, error) {
	var none updates.Candidate
	rel := w.source[r.Version]
	if rel == nil || rel.releaseID != r.ReleaseID {
		return none, "", updates.ErrSource
	}
	c := updates.Candidate{Version: rel.version, ReleaseID: rel.releaseID, AssetID: rel.releaseID, Size: int64(len(rel.archive)), Digest: sum(rel.archive), Commit: rel.commit, Proof: rel.proof}
	if !c.Valid() {
		return none, "", updates.ErrRelease
	}
	if err := w.trust.VerifyMetadata(c.Identity(), c.Proof); err != nil {
		return none, "", err
	}
	if int64(len(rel.archive)) != c.Size || sum(rel.archive) != c.Digest {
		return none, "", updates.ErrAsset
	}
	tree := filepath.Join(w.t.TempDir(), "tree")
	require(w.t, os.Mkdir(tree, 0o700))
	b, err := installer.ExtractRelease(bytes.NewReader(rel.archive), tree, "amd64")
	if err != nil {
		if updates.PrepareCause(err) == updates.PrepareFailed {
			return none, "", errors.Join(updates.ErrPrepareContents, err)
		}
		return none, "", err
	}
	if b.Version != c.Version || b.Commit != c.Commit || b.Files["vernimp-updater"] == "" || b.Dirty {
		_ = b.Close()
		return none, "", updates.ErrRelease
	}
	hash := b.Digest()
	require(w.t, b.Close())
	if err := w.trust.Verify(c.Identity(), hash, c.Proof); err != nil {
		return none, "", err
	}
	if err := w.host.Stage(tree, c.Version, hash); err != nil {
		return none, "", errors.Join(updates.ErrPrepareStaging, err)
	}
	return c, hash, nil
}

func undoOrAbort(p string) bool {
	return strings.HasPrefix(p, "rollback_") || strings.HasPrefix(p, "abort_")
}

func (w *world) Step(ctx context.Context, s updater.State) (string, error) {
	w.trace = append(w.trace, s.Phase)
	err := w.step(ctx, s)
	if err != nil && undoOrAbort(s.Phase) && ctx.Err() == nil {
		err = errors.Join(err, w.inst.Hold(true), w.inst.AllowBoot(false), w.inst.Control(ctx, "stop", installer.RehearsalDaemon))
		w.daemon.set(func(d *daemon) { d.running = false })
	}
	// The daemon reads the root hold marker.
	hold := w.host.Exists(installer.RehearsalHoldFile)
	w.daemon.set(func(d *daemon) { d.pending = hold })
	if w.crashAfter != "" && w.crashAfter == s.Phase {
		w.crashAfter = ""
		w.cancel()
	}
	if err == nil && s.Phase == updater.PhaseBackup {
		return "before.vbackup", nil
	}
	return "", err
}

func (w *world) verifyPrepared(s updater.State) error {
	if s.Candidate == nil {
		return updates.ErrRelease
	}
	return w.trust.Verify(s.Candidate.Identity(), s.Manifest, s.PublisherProof)
}

func (w *world) activate(ctx context.Context, version, manifest string) error {
	if err := w.inst.Switch(version, manifest); err != nil {
		return err
	}
	// Simulated: installUnits writes the release's unit files, then reloads.
	return w.inst.ReloadUnits(ctx)
}

func (w *world) awaitReady(ctx context.Context, version string, drained bool) error {
	return updater.BoundedWait(ctx, w.clk, 20*time.Second, func() bool {
		ok, err := w.inst.CheckReady(ctx, version, true)
		return err == nil && (!drained || ok)
	})
}

func (w *world) stopDaemon(ctx context.Context) error {
	err := w.inst.Control(ctx, "stop", installer.RehearsalDaemon)
	if w.host.Active(installer.RehearsalDaemon) != "active" {
		w.daemon.set(func(d *daemon) { d.running = false })
	}
	return err
}

func (w *world) step(ctx context.Context, s updater.State) error {
	switch s.Phase {
	case updater.PhaseHold:
		if err := w.verifyPrepared(s); err != nil {
			return err
		}
		return w.inst.Hold(true)
	case updater.PhaseDrain:
		return w.awaitReady(ctx, s.Previous, true)
	case updater.PhaseStop:
		if err := w.inst.AllowBoot(false); err != nil {
			return err
		}
		return errors.Join(w.inst.Control(ctx, "stop", installer.RehearsalTimer), w.inst.Control(ctx, "stop", "vernimpd-backup.service"), w.stopDaemon(ctx))
	case updater.PhaseBackup:
		if err := w.inst.StartUnit(ctx, installer.UpdateBackup); err != nil {
			return err
		}
		db, ok := w.host.File(installer.RehearsalDatabase)
		if !ok {
			return errors.New("no database to back up")
		}
		w.backup = db
		return nil
	case updater.PhaseSwitch:
		if err := w.verifyPrepared(s); err != nil {
			return err
		}
		return w.activate(ctx, s.Candidate.Version, s.Manifest)
	case updater.PhaseStart, updater.PhaseUndoStart, updater.PhaseAbortStart:
		if s.Phase == updater.PhaseAbortStart {
			if err := w.inst.Control(ctx, "stop", installer.UpdateBackup); err != nil {
				return err
			}
			if err := w.activate(ctx, s.Previous, s.PreviousManifest); err != nil {
				return err
			}
		}
		if err := w.inst.AllowBoot(true); err != nil {
			return err
		}
		if err := w.inst.Control(ctx, "start", installer.RehearsalDaemon); err != nil {
			return err
		}
		w.boot()
		return nil
	case updater.PhaseReady:
		return w.awaitReady(ctx, s.Candidate.Version, false)
	case updater.PhaseCommit:
		return w.inst.CommitVersion(s.Candidate.Version, s.Manifest)
	case updater.PhaseRelease, updater.PhaseUndoRelease, updater.PhaseAbortRelease:
		if err := w.inst.Control(ctx, "start", installer.RehearsalTimer); err != nil {
			return err
		}
		return w.inst.Hold(false)
	case updater.PhasePrune:
		if err := w.inst.RefreshUpdater(); err != nil {
			return err
		}
		keep := slices.Clone(s.History[max(0, len(s.History)-2):])
		keep = append(keep, s.Candidate.Version, s.Installed)
		for _, name := range w.host.Releases() {
			if !slices.Contains(keep, name) {
				_ = w.inst.Prune(name)
			}
		}
		return nil
	case updater.PhaseUndoStop:
		if err := w.inst.AllowBoot(false); err != nil {
			return err
		}
		return w.stopDaemon(ctx)
	case updater.PhaseUndoLink:
		return w.activate(ctx, s.Previous, s.PreviousManifest)
	case updater.PhaseUndoData:
		if s.Archive != "before.vbackup" || w.backup == nil {
			return errors.New("no recorded backup for undo")
		}
		if err := w.inst.StartUnit(ctx, installer.UpdateRestore); err != nil {
			return err
		}
		if w.failRestore {
			return errors.New("simulated restore helper failure")
		}
		w.host.Replace(installer.RehearsalDatabase, w.backup)
		return nil
	case updater.PhaseUndoReady, updater.PhaseAbortReady:
		return w.awaitReady(ctx, s.Previous, false)
	}
	return errors.New("unknown update step")
}

// Driving the updater as vernimp-updater does.

// maxForwardRetries ends a run whose forward step keeps failing. The updater
// retries such a step without limit on a real host; here that would turn a
// regression into a hung test instead of a failed one.
const maxForwardRetries = 3

func (w *world) machine() updater.Machine {
	return updater.Machine{Host: w, Clock: w.clk, Backoff: func(attempt int) time.Duration {
		w.retries++
		if attempt >= maxForwardRetries {
			w.t.Errorf("a forward step failed %d times in a row (phases %v)", attempt, w.trace)
			w.cancel()
		}
		return time.Second
	}}
}

// journal reads the root journal back from the host; without one it is the
// state the updater starts from.
func (w *world) journal() updater.State {
	w.t.Helper()
	raw, err := w.inst.ReadJournal()
	if errors.Is(err, fs.ErrNotExist) {
		return updater.State{Status: updates.Status{Installed: w.inst.Version(), State: updates.Ready}, InstalledManifest: w.inst.CurrentManifest(), Instance: w.inst.Instance()}
	}
	require(w.t, err)
	var s updater.State
	require(w.t, json.Unmarshal(raw, &s))
	return s
}

// prepare consumes one prepare request for version.
func (w *world) prepare(version string) (updater.State, error) {
	w.t.Helper()
	if err := w.inst.CheckUpdateLayout(); err != nil {
		return w.journal(), err
	}
	rel := w.source[version]
	if rel == nil {
		w.t.Fatalf("release %s is not published", version)
	}
	w.seq++
	r := &updates.Request{ID: fmt.Sprintf("update_p%d", w.seq), Action: "prepare", Version: version, ReleaseID: rel.releaseID}
	err := w.machine().Apply(w.ctx, w.journal(), r)
	return w.journal(), err
}

// install consumes the install request for the prepared release.
func (w *world) install(version string) (updater.State, error) {
	w.t.Helper()
	if err := w.inst.CheckUpdateLayout(); err != nil {
		return w.journal(), err
	}
	w.seq++
	w.trace, w.opened = nil, nil
	r := &updates.Request{ID: fmt.Sprintf("update_i%d", w.seq), Action: "install", Version: version, ReleaseID: w.source[version].releaseID}
	err := w.machine().Apply(w.ctx, w.journal(), r)
	return w.journal(), err
}

// resume is the next start of the updater after a crash.
func (w *world) resume() (updater.State, error) {
	w.t.Helper()
	w.crash()
	s := w.journal()
	if s.Phase == "" {
		w.t.Fatal("nothing to resume")
	}
	// What runHost's reconcile accepts in flight: journal and inventory agree, or
	// a commit acted and was not yet journalled.
	if (w.inst.Version() != s.Installed || w.inst.CurrentManifest() != s.InstalledManifest) &&
		!(s.Phase == updater.PhaseCommit && w.inst.Version() == s.Candidate.Version && w.inst.CurrentManifest() == s.Manifest) {
		w.t.Fatal("journal and installer inventory disagree")
	}
	err := w.machine().Apply(w.ctx, s, nil)
	return w.journal(), err
}

func (w *world) update(version string) updater.State {
	w.t.Helper()
	s, err := w.prepare(version)
	if err != nil || s.State != updates.Prepared {
		w.t.Fatalf("prepare %s: %v (state %q, cause %q)", version, err, s.State, s.Cause)
	}
	s, err = w.install(version)
	require(w.t, err)
	return s
}

// Proofs.

var goodPath = []string{"hold", "drain", "stop", "backup", "switch", "start_pending", "ready", "commit", "release_hold", "prune"}
var rollbackPath = []string{"hold", "drain", "stop", "backup", "switch", "start_pending", "ready", "rollback_stop", "rollback_link", "rollback_data", "rollback_start", "rollback_ready", "rollback_release"}
var abortPath = []string{"hold", "drain", "stop", "backup", "switch", "abort_start", "abort_ready", "abort_release"}

func sortedKeys(m map[string][]byte) []string {
	k := slices.Collect(maps.Keys(m))
	slices.Sort(k)
	return k
}

// fixed are the files no update may change: configuration, key-encryption
// key, internal CA and the data directory's identity marker.
func (w *world) fixed() map[string]string {
	return w.host.Tree(installer.RehearsalConfig, installer.RehearsalKEK, installer.RehearsalDataMark, installer.RehearsalCA, installer.RehearsalUnitDir)
}

// running proves, field by field, that rel is the installed and serving
// release: the installer inventory, the link, the updater executable, the
// journal and status, the units and markers, and the server's own answer over
// the pinned HTTPS readiness check.
func (w *world) running(rel *release) {
	w.t.Helper()
	inv := w.host.Inventory()
	if inv.Version != rel.version || inv.Manifest != rel.manifestDigest() || !slices.Equal(inv.Files, sortedKeys(rel.files)) || inv.Phase != "installed" {
		w.t.Fatalf("installer inventory is %s %s %v, want %s %s %v", inv.Version, inv.Manifest, inv.Files, rel.version, rel.manifestDigest(), sortedKeys(rel.files))
	}
	if w.inst.Version() != rel.version || w.inst.CurrentManifest() != rel.manifestDigest() {
		w.t.Fatal("update host disagrees with the recorded inventory")
	}
	if got := w.host.Link(installer.RehearsalCurrent); got != "releases/"+rel.version {
		w.t.Fatalf("current link is %q, want releases/%s", got, rel.version)
	}
	for name, data := range rel.files {
		got, ok := w.host.File(path.Join(installer.ReleaseDirectory, rel.version, name))
		if !ok || !bytes.Equal(got, data) {
			w.t.Fatalf("release file %s of %s differs from the published one", name, rel.version)
		}
	}
	if got, _ := w.host.File(path.Join(installer.ReleaseDirectory, rel.version, installer.RehearsalManifest)); !bytes.Equal(got, rel.manifest) {
		w.t.Fatal("installed manifest is not the published bytes")
	}
	if got, _ := w.host.File(installer.UpdaterExecutable); !bytes.Equal(got, rel.files["vernimp-updater"]) {
		w.t.Fatalf("updater executable is not the one of %s", rel.version)
	}
	s := w.journal()
	if s.Phase != "" || s.Installed != rel.version || s.InstalledManifest != rel.manifestDigest() {
		w.t.Fatalf("journal at rest names %s %s (phase %q)", s.Installed, s.InstalledManifest, s.Phase)
	}
	// The updater writes the status with the journal; before its first run there
	// is neither.
	raw, ok := w.host.File(installer.RehearsalStatus)
	var status updates.Status
	if w.host.Exists(installer.UpdaterJournal) != ok || ok && (json.Unmarshal(raw, &status) != nil || status.Installed != rel.version || status.State != s.State || status.Cause != s.Cause) {
		w.t.Fatalf("status file disagrees with the journal: %s", raw)
	}
	if w.retries != 0 {
		w.t.Fatalf("%d forward retries on the way to %s", w.retries, rel.version)
	}
	if w.host.Exists(installer.RehearsalHoldFile) || w.host.Exists(installer.RehearsalStopped) {
		w.t.Fatal("hold or boot stop left behind")
	}
	if w.host.Active(installer.RehearsalDaemon) != "active" || w.host.Active(installer.RehearsalTimer) != "active" {
		w.t.Fatal("daemon or backup timer not running")
	}
	if _, err := w.inst.CheckReady(w.ctx, rel.version, false); err != nil {
		w.t.Fatalf("%s does not answer the readiness check: %v", rel.version, err)
	}
	for _, other := range []string{"0.1.16", "0.1.17", "0.1.24", "0.1.25"} {
		if other != rel.version {
			if _, err := w.inst.CheckReady(w.ctx, other, false); err == nil {
				w.t.Fatalf("readiness check accepted %s while %s runs", other, rel.version)
			}
		}
	}
}

// data proves the database holds the original rows, at the schema of version,
// with each migration recorded once.
func (w *world) data(version string, migrations ...string) {
	w.t.Helper()
	db, _ := w.host.File(installer.RehearsalDatabase)
	want := fmt.Sprintf("database fixture instance=%s\nschema=%d\n%s", w.host.Inventory().Instance, schemaOf[version], initialRows)
	for _, m := range migrations {
		want += "migrated=" + m + "\n"
	}
	if string(db) != want {
		w.t.Fatalf("database is\n%s\nwant\n%s", db, want)
	}
}

func phases(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("phases %v, want %v", got, want)
	}
}

// The rehearsals.

// One installation is carried from the first manifest shape to the newest
// one, release by release: each hop is prepared from a signed archive, staged,
// switched, migrated, proven ready over HTTPS and committed. The installer
// state starts in the shape the first updater wrote and is migrated on the
// way. Retention keeps the installed and two previous releases.
func TestRehearsalUpgradesAcrossManifestShapes(t *testing.T) {
	t.Parallel()
	r16 := buildRelease(t, "0.1.16", eraOriginal)
	w := newWorld(t, r16)
	r17, r24, r25 := buildRelease(t, "0.1.17", eraV0117), buildRelease(t, "0.1.24", eraSchema1), buildRelease(t, "0.1.25", eraExtension)
	for _, r := range []*release{r17, r24, r25} {
		w.publish(r)
	}
	w.running(r16)
	w.data("0.1.16")
	identity := w.host.Inventory()

	// The record of the first updater, with the device:inode data identity.
	require(t, w.inst.Close())
	w.host.LegacyStateRecord()
	w.open()
	if strings.HasPrefix(w.host.Inventory().DataIdentity, "marker:") || w.host.Exists(installer.RehearsalDataMark) {
		t.Fatal("legacy record not in place")
	}
	// The updater migrates the record before it takes the first request; from
	// then on the marker is as fixed as configuration, keys, CA and units.
	require(t, w.inst.CheckUpdateLayout())
	if !strings.HasPrefix(w.host.Inventory().DataIdentity, "marker:") || !w.host.Exists(installer.RehearsalDataMark) {
		t.Fatal("legacy data identity not migrated to a marker")
	}
	before := w.fixed()

	steps := []struct {
		rel        *release
		migrations []string
		kept       []string
	}{
		{r17, []string{"52->57 by 0.1.17"}, []string{"0.1.16", "0.1.17"}},
		{r24, []string{"52->57 by 0.1.17", "57->66 by 0.1.24"}, []string{"0.1.16", "0.1.17", "0.1.24"}},
		{r25, []string{"52->57 by 0.1.17", "57->66 by 0.1.24", "66->67 by 0.1.25"}, []string{"0.1.17", "0.1.24", "0.1.25"}},
	}
	previous := r16
	for _, step := range steps {
		s := w.update(step.rel.version)
		phases(t, w.trace, goodPath)
		if s.State != updates.Complete || s.Cause != "" || s.Previous != previous.version || s.PreviousManifest != previous.manifestDigest() || s.Opened != true {
			t.Fatalf("%s: journal %+v", step.rel.version, s)
		}
		if !slices.Equal(w.opened, []string{step.rel.version}) {
			t.Fatalf("%s: releases that opened the database: %v", step.rel.version, w.opened)
		}
		w.running(step.rel)
		w.data(step.rel.version, step.migrations...)
		if got := w.host.Releases(); !slices.Equal(got, step.kept) {
			t.Fatalf("%s: releases on disk %v, want %v", step.rel.version, got, step.kept)
		}
		if w.host.Started(installer.UpdateRestore) != 0 {
			t.Fatal("a good update ran the restore helper")
		}
		previous = step.rel
	}
	s := w.journal()
	if !slices.Equal(s.History, []string{"0.1.17", "0.1.24"}) || len(s.Archives) != 2 || len(s.FailedArchives) != 0 {
		t.Fatalf("retention: history %v archives %v failed %v", s.History, s.Archives, s.FailedArchives)
	}
	if w.host.Started(installer.UpdateBackup) != 3 {
		t.Fatalf("backup helper ran %d times for three updates", w.host.Started(installer.UpdateBackup))
	}
	after := w.host.Inventory()
	if after.Instance != identity.Instance || !strings.HasPrefix(after.DataIdentity, "marker:") || !w.host.Exists(installer.RehearsalDataMark) || after.Answers.Listen != identity.Answers.Listen {
		t.Fatalf("installation identity changed or legacy identity not migrated: %+v", after)
	}
	if after := w.fixed(); !maps.Equal(before, after) {
		for p := range after {
			if before[p] != after[p] {
				t.Errorf("changed: %s", p)
			}
		}
		t.Fatal("an update changed configuration, keys, CA, units or the data marker")
	}
	if out, err := w.host.Command("status"); err != nil || !strings.Contains(out, "Version: 0.1.25") {
		t.Fatalf("installer status after the upgrades: %v\n%s", err, out)
	}
}

// A release that starts, migrates the database and never becomes ready is
// rolled back to every older manifest shape: the previous release is switched
// back under the current verifier, the database is restored to the exact
// pre-update bytes (the previous release would refuse the migrated schema),
// and nothing of the failed release is left in the installer inventory.
func TestRehearsalFailedUpdateRestoresExactVersionAndData(t *testing.T) {
	t.Parallel()
	for _, prev := range []struct{ version, era string }{{"0.1.16", eraOriginal}, {"0.1.17", eraV0117}, {"0.1.24", eraSchema1}} {
		t.Run(prev.era, func(t *testing.T) {
			old := buildRelease(t, prev.version, prev.era)
			w := newWorld(t, old)
			next := buildRelease(t, "0.1.25", eraExtension)
			w.publish(next)
			w.broken = next.version
			dbBefore, _ := w.host.File(installer.RehearsalDatabase)
			stateBefore, _ := w.host.File(installer.RehearsalState)
			updaterBefore, _ := w.host.File(installer.UpdaterExecutable)
			fixed := w.fixed()

			if s, err := w.prepare(next.version); err != nil || s.State != updates.Prepared {
				t.Fatalf("prepare: %v %+v", err, s)
			}
			s, err := w.install(next.version)
			require(t, err)
			phases(t, w.trace, rollbackPath)
			if s.State != updates.Failed || s.Cause != "update_readiness_failed" || s.Installed != old.version || s.InstalledManifest != old.manifestDigest() ||
				!s.Opened || s.Archive != "before.vbackup" || !slices.Equal(s.FailedArchives, []string{s.RequestID}) || len(s.Archives) != 0 || len(s.History) != 0 {
				t.Fatalf("journal after rollback %+v", s)
			}
			// The failed release opened and migrated the database; the restored one
			// opened the restored bytes.
			if !slices.Equal(w.opened, []string{next.version, old.version}) {
				t.Fatalf("releases that opened the database: %v", w.opened)
			}
			w.running(old)
			if db, _ := w.host.File(installer.RehearsalDatabase); !bytes.Equal(db, dbBefore) {
				t.Fatalf("database not restored exactly:\n%s\nwant\n%s", db, dbBefore)
			}
			w.data(old.version)
			if st, _ := w.host.File(installer.RehearsalState); !bytes.Equal(st, stateBefore) {
				t.Fatal("installer state changed by a failed update")
			}
			if u, _ := w.host.File(installer.UpdaterExecutable); !bytes.Equal(u, updaterBefore) {
				t.Fatal("updater executable changed by a failed update")
			}
			if !maps.Equal(fixed, w.fixed()) {
				t.Fatal("a failed update changed configuration, keys, CA, units or the data marker")
			}
			if w.host.Started(installer.UpdateBackup) != 1 || w.host.Started(installer.UpdateRestore) != 1 {
				t.Fatalf("helpers: %d backups, %d restores", w.host.Started(installer.UpdateBackup), w.host.Started(installer.UpdateRestore))
			}
			// The failed release stays staged for diagnosis and is still the same
			// signed tree; the next attempt reuses it.
			if got := w.host.Releases(); !slices.Equal(got, []string{old.version, next.version}) {
				t.Fatalf("releases on disk %v", got)
			}
			w.broken = ""
			s = w.update(next.version)
			phases(t, w.trace, goodPath)
			if s.State != updates.Complete || !slices.Equal(s.History, []string{old.version}) || len(s.FailedArchives) != 1 {
				t.Fatalf("retry after rollback: %+v", s)
			}
			w.running(next)
			w.data(next.version, fmt.Sprintf("%d->%d by %s", schemaOf[old.version], schemaOf[next.version], next.version))
		})
	}
}

// A staged release that changes after preparation fails the switch's
// re-verification: a changed file (the release verifier sees it), or the whole
// tree replaced by another release of the same version that is consistent in
// itself (only the journalled manifest digest tells them apart). The new
// release never started, so the previous one starts on the untouched database
// without any restore.
func TestRehearsalSwitchRefusesAChangedStagedRelease(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"changed file", "other consistent release"} {
		t.Run(change, func(t *testing.T) {
			old := buildRelease(t, "0.1.24", eraSchema1)
			w := newWorld(t, old)
			next := buildRelease(t, "0.1.25", eraExtension)
			w.publish(next)
			dbBefore, _ := w.host.File(installer.RehearsalDatabase)
			if s, err := w.prepare(next.version); err != nil || s.State != updates.Prepared {
				t.Fatalf("prepare: %v %+v", err, s)
			}
			switch change {
			case "changed file":
				staged := path.Join(installer.ReleaseDirectory, next.version, "web/static/index.html")
				w.host.Replace(staged, []byte("changed after preparation\n"))
			default:
				other := buildRelease(t, next.version, eraSchema1)
				b, err := installer.VerifyRelease(other.dir, "amd64")
				require(t, err)
				digest := b.Digest()
				require(t, b.Close())
				if digest == next.manifestDigest() {
					t.Fatal("the replacement is the same release")
				}
				w.host.Unstage(next.version)
				require(t, w.host.Stage(other.dir, next.version, digest))
			}
			s, err := w.install(next.version)
			require(t, err)
			phases(t, w.trace, abortPath)
			if s.State != updates.Failed || s.Cause != updates.SwitchFailed || s.Opened || s.Installed != old.version {
				t.Fatalf("journal %+v", s)
			}
			if !slices.Equal(w.opened, []string{old.version}) {
				t.Fatalf("releases that opened the database: %v", w.opened)
			}
			w.running(old)
			if db, _ := w.host.File(installer.RehearsalDatabase); !bytes.Equal(db, dbBefore) {
				t.Fatal("database changed although the new release never ran")
			}
			if w.host.Started(installer.UpdateRestore) != 0 {
				t.Fatal("an abort ran the restore helper")
			}
		})
	}
}

// The updater dies right after a step has acted and before the journal records
// it. The next start repeats that step, which must find its own effect and go
// on: through the switch, the commit (the one allowed skew between journal and
// inventory), and through the rollback's link and data restore.
func TestRehearsalResumesAfterACrashAtEachTransition(t *testing.T) {
	t.Parallel()
	type scenario struct {
		phase  string
		broken bool
		abort  bool
		want   []string
	}
	var cases []scenario
	for i, phase := range goodPath {
		cases = append(cases, scenario{phase: phase, want: goodPath[i:]})
	}
	for i, phase := range rollbackPath {
		if !slices.Contains(goodPath, phase) {
			cases = append(cases, scenario{phase: phase, broken: true, want: rollbackPath[i:]})
		}
	}
	for i, phase := range abortPath {
		if !slices.Contains(goodPath, phase) {
			cases = append(cases, scenario{phase: phase, abort: true, want: abortPath[i:]})
		}
	}
	for _, tc := range cases {
		t.Run(tc.phase, func(t *testing.T) {
			old := buildRelease(t, "0.1.17", eraV0117)
			w := newWorld(t, old)
			next := buildRelease(t, "0.1.24", eraSchema1)
			w.publish(next)
			if tc.broken {
				w.broken = next.version
			}
			dbBefore, _ := w.host.File(installer.RehearsalDatabase)
			if s, err := w.prepare(next.version); err != nil || s.State != updates.Prepared {
				t.Fatalf("prepare: %v %+v", err, s)
			}
			if tc.abort {
				w.host.Replace(path.Join(installer.ReleaseDirectory, next.version, "web/static/index.html"), []byte("changed after preparation\n"))
			}
			w.crashAfter = tc.phase
			if _, err := w.install(next.version); !errors.Is(err, context.Canceled) {
				t.Fatalf("the crash did not stop the updater: %v", err)
			}
			s := w.journal()
			if s.Phase != tc.phase || s.State != updates.Installing {
				t.Fatalf("journal after the crash is at %q", s.Phase)
			}
			if tc.phase == updater.PhaseCommit && (w.inst.Version() == s.Installed || w.host.Inventory().Version != next.version) {
				t.Fatal("the commit did not act before the crash")
			}
			w.trace = nil
			s, err := w.resume()
			require(t, err)
			phases(t, w.trace, tc.want)
			if tc.abort {
				if s.State != updates.Failed || s.Installed != old.version || s.Opened || w.host.Started(installer.UpdateRestore) != 0 {
					t.Fatalf("unsafe abort after crash at %s: %+v", tc.phase, s)
				}
				w.running(old)
				if db, _ := w.host.File(installer.RehearsalDatabase); !bytes.Equal(db, dbBefore) {
					t.Fatal("aborting a switch changed the original database")
				}
				return
			}
			if tc.broken {
				if s.State != updates.Failed || s.Installed != old.version {
					t.Fatalf("journal %+v", s)
				}
				w.running(old)
				if db, _ := w.host.File(installer.RehearsalDatabase); !bytes.Equal(db, dbBefore) {
					t.Fatal("database not restored exactly")
				}
				if w.host.Started(installer.UpdateRestore) != 1+boolInt(tc.phase == updater.PhaseUndoData) {
					t.Fatalf("restore helper ran %d times", w.host.Started(installer.UpdateRestore))
				}
				return
			}
			if s.State != updates.Complete || s.Installed != next.version || !slices.Equal(s.History, []string{old.version}) {
				t.Fatalf("journal %+v", s)
			}
			w.running(next)
			w.data(next.version, "57->66 by 0.1.24")
		})
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// When the restore itself fails, nothing is started on a database a newer
// release has migrated: the journal says Recovery required, the hold stays and
// boot stays blocked. The operator's rollback then restores the exact bytes.
func TestRehearsalFailedRestoreWaitsForTheOperator(t *testing.T) {
	t.Parallel()
	old := buildRelease(t, "0.1.24", eraSchema1)
	w := newWorld(t, old)
	next := buildRelease(t, "0.1.25", eraExtension)
	w.publish(next)
	w.broken, w.failRestore = next.version, true
	dbBefore, _ := w.host.File(installer.RehearsalDatabase)
	if s, err := w.prepare(next.version); err != nil || s.State != updates.Prepared {
		t.Fatalf("prepare: %v %+v", err, s)
	}
	s, err := w.install(next.version)
	require(t, err)
	phases(t, w.trace, []string{"hold", "drain", "stop", "backup", "switch", "start_pending", "ready", "rollback_stop", "rollback_link", "rollback_data"})
	if s.State != updates.Recovery || s.Phase != updater.PhaseRecovery || s.Failed != updater.PhaseUndoData {
		t.Fatalf("journal %+v", s)
	}
	if !w.host.Exists(installer.RehearsalHoldFile) || !w.host.Exists(installer.RehearsalStopped) || w.host.Active(installer.RehearsalDaemon) == "active" {
		t.Fatal("a failed restore left the server able to run")
	}
	if db, _ := w.host.File(installer.RehearsalDatabase); bytes.Equal(db, dbBefore) || dbSchema(t, db) != schemaOf[next.version] {
		t.Fatal("the rehearsal did not leave a migrated database behind")
	}
	if w.host.Inventory().Version != old.version || w.host.Link(installer.RehearsalCurrent) != "releases/"+old.version {
		t.Fatal("inventory or link moved")
	}
	// A plain restart of the updater does not act on Recovery required.
	w.crash()
	if err := w.machine().Apply(w.ctx, w.journal(), nil); err == nil {
		t.Fatal("the updater acted on Recovery required")
	}
	w.failRestore, w.trace = false, nil
	require(t, w.machine().Recover(w.ctx, w.journal(), updater.ChoiceRollback))
	phases(t, w.trace, []string{"rollback_stop", "rollback_link", "rollback_data", "rollback_start", "rollback_ready", "rollback_release"})
	s = w.journal()
	if s.State != updates.Failed || s.Cause != updates.RecoveryResolved || s.Choice != updater.ChoiceRollback {
		t.Fatalf("journal %+v", s)
	}
	w.running(old)
	if db, _ := w.host.File(installer.RehearsalDatabase); !bytes.Equal(db, dbBefore) {
		t.Fatal("database not restored exactly")
	}
}

// Releases this installation must not take are refused while preparing, with
// the cause the console shows, and change nothing on the host but the journal
// and the status: no staged tree, no inventory, link, data or unit change.
func TestRehearsalRefusesIncompatibleReleasesWithoutChangingTheHost(t *testing.T) {
	t.Parallel()
	old := buildRelease(t, "0.1.24", eraSchema1)
	for _, tc := range []struct{ era, cause string }{
		{eraSchema2, updates.ManifestSchema},
		{eraAlias, updates.ManifestUnreadable},
		{eraNoUpdater, updates.PrepareRelease},
		{eraArm64, updates.PrepareContents},
		{eraWrongKey, updates.SignatureInvalid},
		{eraSwapped, updates.SignatureInvalid},
	} {
		t.Run(tc.era, func(t *testing.T) {
			w := newWorld(t, old)
			bad := buildRelease(t, "0.1.26", tc.era)
			w.publish(bad)
			journal := []string{installer.UpdaterJournal, installer.RehearsalStatus}
			before := w.host.Tree()
			s, err := w.prepare(bad.version)
			require(t, err)
			if s.State != updates.Failed || s.Cause != tc.cause || s.Candidate != nil || s.Installed != old.version || s.Phase != "" {
				t.Fatalf("journal %+v", s)
			}
			after := w.host.Tree()
			for _, p := range journal {
				delete(before, p)
				delete(after, p)
			}
			if !maps.Equal(before, after) {
				for p := range after {
					if before[p] != after[p] {
						t.Errorf("changed: %s", p)
					}
				}
				for p := range before {
					if _, ok := after[p]; !ok {
						t.Errorf("removed: %s", p)
					}
				}
				t.FailNow()
			}
			if _, err := w.install(bad.version); err == nil {
				t.Fatal("a refused release was installed")
			}
			w.running(old)
			w.data(old.version)
		})
	}
}

// Only a strictly newer release is taken: the same version, even with another
// manifest, and older ones are refused before anything is journalled.
func TestRehearsalRefusesSameAndOlderVersions(t *testing.T) {
	t.Parallel()
	cur := buildRelease(t, "0.1.24", eraSchema1)
	w := newWorld(t, cur)
	for _, r := range []*release{buildRelease(t, "0.1.17", eraV0117), buildRelease(t, "0.1.16", eraOriginal)} {
		w.publish(r)
	}
	same := buildRelease(t, "0.1.24", eraExtension)
	w.publish(same)
	for _, v := range []string{"0.1.24", "0.1.17", "0.1.16"} {
		before := w.host.Tree()
		if _, err := w.prepare(v); err == nil || !strings.Contains(err.Error(), "not newer") {
			t.Fatalf("%s: %v", v, err)
		}
		if !maps.Equal(before, w.host.Tree()) {
			t.Fatalf("%s: a refused request changed the host", v)
		}
	}
	w.running(cur)
}
