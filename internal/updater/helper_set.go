package updater

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A set is the database files of an installation with tenants: platform.db and
// one file per tenant (docs: reviews/tenancy/DESIGN.md 4.2 and 8.4). The helper
// keeps today's archive, generations and receipts per file, each in its own
// directory below the transaction directory, and adds two files of its own:
//
//	<data>/<transaction>/set-plan.json        intent: the members, before any archive
//	<data>/<transaction>/<member>/before.vbackup and the per-file receipts
//	<data>/<transaction>/before.vset          receipt: every archive verified
//
// The update may start only once before.vset exists: the helper's result then
// names it, and root records that name as the pre-update archive.
const (
	setReceiptFile    = "before.vset"
	setPlanFile       = "set-plan.json"
	setReceiptPurpose = "update set receipt v1"
	platformFile      = "platform.db"
	platformMember    = "platform"
	setFormat         = 1
	maxSetFile        = 1 << 20
)

var errSetUnsupported = errors.New("this installation keeps its data in several database files; this updater cannot back them up or restore them")
var errSetMismatch = errors.New("the database files of this installation do not form one consistent set")
var errSetReceipt = errors.New("the receipt of the pre-update set is missing or not authentic")
var errSetArchive = errors.New("a pre-update archive of the set is missing, damaged or does not match its receipt; nothing was changed")

var tenantIDRE = regexp.MustCompile(`^[a-z]{1,16}_[0-9a-f]{24}$`)
var memberNameRE = regexp.MustCompile(`^tenant-[0-9a-f]{64}$`)
var cellPathRE = regexp.MustCompile(`^tenants/([a-z]{1,16}_[0-9a-f]{24})/([1-9][0-9]{0,8})/cell\.db$`)

// memberKeys finds the key-encryption key file and version that open one
// member's archive. The archive of a platform or tenant database can be
// written and restored only by a backup package that takes such a file
// outside a backup set (backup.Create refuses a database whose role is not
// combined), so no released helper has one: productionKeys is nil, and a set
// is refused before anything is written. Tests pass their own.
type memberKeys func(m setMember) (file string, version uint32, err error)

var productionKeys memberKeys

// CapabilityDatabaseSets is the capability name for "backs up, verifies and
// rolls back every database file of an installation with tenants as one set".
const CapabilityDatabaseSets = "database-sets-v1"

// capabilities is what this executable can do, as data for the status report.
// The set capability follows the same switch that lets the helper act on a
// set, so the report can never claim what the helper would refuse.
func capabilities() []string {
	out := []string{}
	if productionKeys != nil {
		out = append(out, CapabilityDatabaseSets)
	}
	return out
}

// setMember is one database of a set. Name is "platform", or "tenant-" and the
// hex SHA-256 of the tenant ID: a directory name that says nothing about the
// tenant. Path is the database, relative to the data directory.
type setMember struct {
	Name     string
	Tenant   string `json:",omitempty"`
	Path     string
	Instance string
}

// setPlan is the intent: which files the backup takes, in processing order
// (tenants by name, the platform last).
type setPlan struct {
	Version int
	ID      string
	Members []setMember
}

type receiptMember struct {
	setMember
	SHA256 string
	Size   int64
	Head   archiveHead
}

// setReceipt says that every member archive was written and verified. It is
// authenticated with a key derived from the installation key-encryption key,
// for this one purpose, so that a changed roster or a swapped archive is
// refused, not restored.
type setReceipt struct {
	Version int
	// KeyVersion is the installation key version whose derived key made MAC.
	// The tag is verified with exactly that version as the current one; a
	// receipt of another version is refused, never tried with other keys.
	KeyVersion uint32
	ID         string
	Instance   string
	Server     string
	Members    []receiptMember
	MAC        string
}

type fileSet struct {
	clk       clock.Clock
	cfg       app.Config
	t         transaction
	dir, data string
	key       string
	keys      memberKeys
	plan      setPlan
	// discover reads the plan from the files again, under the members' locks.
	// findSet sets discoverSet. The engine's tests set their own: until the
	// backup package archives platform and tenant databases outside a backup
	// set, those tests use files of the combined role, which discoverSet
	// rightly does not take for a set.
	discover func(context.Context) (*setPlan, error)
}

func tenantMemberName(tenant string) string {
	sum := sha256.Sum256([]byte(tenant))
	return "tenant-" + hex.EncodeToString(sum[:])
}

// findSet decides whether this transaction concerns a set. For a backup the
// files decide: no platform.db, or a configured database whose role is still
// combined, is a combined installation, exactly as before. (A platform.db
// beside a combined database is what an interrupted switch to tenants leaves,
// in its preparing phase; the server discards it at start, and so the helper
// neither backs it up nor restores it.) For a restore or an inspection root's
// journal decides: it names before.vset only when the backup said so, and the
// transaction directory must agree with it either way.
func findSet(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, key string, keys memberKeys) (*fileSet, error) {
	if t.Archive != "" && (t.Archive != setReceiptFile || t.Action == actionBackup) {
		return nil, errors.New("no matching offline update transaction")
	}
	_, e := os.Lstat(filepath.Join(dir, setReceiptFile))
	if e != nil && !errors.Is(e, fs.ErrNotExist) {
		return nil, errSetReceipt
	}
	hasReceipt := e == nil
	s := &fileSet{clk: clk, cfg: cfg, t: t, dir: dir, data: filepath.Dir(cfg.Database), key: key, keys: keys}
	if t.Action != actionBackup {
		if t.Archive == "" {
			if hasReceipt {
				return nil, errors.New("the journal records a single archive, but the transaction holds a set")
			}
			return nil, nil
		}
		return s, nil
	}
	plan, err := discoverSet(ctx, cfg, t)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		if hasReceipt {
			return nil, errors.New("the transaction holds a set, but the installation has one database")
		}
		return nil, nil
	}
	if _, e := os.Lstat(filepath.Join(dir, "before.vbackup")); !errors.Is(e, fs.ErrNotExist) {
		return nil, errors.New("the transaction holds a single archive, but the installation has several database files")
	}
	s.plan = *plan
	s.discover = func(ctx context.Context) (*setPlan, error) { return discoverSet(ctx, cfg, t) }
	return s, nil
}

// fileFacts is what the helper reads from one database without changing it.
type fileFacts struct {
	role     store.DatabaseRole
	instance string
	tenants  []store.Tenant
}

// readFile opens a database read-only and reads its role and instance, and
// for the platform its tenant registry. A schema from before roles is combined.
// It is the helper's only reader of a set's files before their locks are taken.
func readFile(ctx context.Context, p string, registry bool) (fileFacts, error) {
	var f fileFacts
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return f, errSetMismatch
	}
	db, err := store.OpenReadOnly(ctx, p)
	if err != nil {
		return f, errSetMismatch
	}
	defer db.Close()
	var n int
	if err = db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='database_role'`).Scan(&n); err != nil {
		return f, errSetMismatch
	}
	if n == 0 {
		f.role = store.DatabaseRole{Role: "combined"}
	} else if f.role, err = store.GetDatabaseRole(ctx, db.SQL()); err != nil {
		return f, errSetMismatch
	}
	if f.instance, _, err = store.GetInstance(ctx, db.SQL()); err != nil {
		return f, errSetMismatch
	}
	if registry {
		if f.tenants, err = store.ListTenants(ctx, db.SQL()); err != nil {
			return f, errSetMismatch
		}
	}
	return f, nil
}

// The updater's v1 paths require generated IDs and at most nine generation
// digits, even though the server accepts more general local components.
func setCellPath(base string, row store.Tenant) (string, error) {
	if !tenantIDRE.MatchString(row.ID) || row.Generation > 999999999 {
		return "", errSetMismatch
	}
	file, err := cellpath.CellPath(base, row)
	if err != nil {
		return "", errSetMismatch
	}
	rel, err := filepath.Rel(filepath.Dir(base), file)
	if err != nil || !filepath.IsLocal(rel) || rel == platformFile {
		return "", errSetMismatch
	}
	return filepath.ToSlash(rel), nil
}

func linkedDefault(own fileFacts, instance string) bool {
	return own.role.Role == "tenant" && !own.role.Preparing && own.role.PlatformInstanceID == instance && tenantIDRE.MatchString(own.role.TenantID)
}

// discoverSet reads the set from the files, read-only: nil for a combined
// installation. Paths follow the design's layout and are never taken from a
// file's content alone: every member is opened and must say that it is the
// tenant (or the platform) the registry names, linked to this installation.
// The configured database identifies the original default even after a
// restore. Only the generation published by the registry belongs to the set.
func discoverSet(ctx context.Context, cfg app.Config, t transaction) (*setPlan, error) {
	data := filepath.Dir(cfg.Database)
	if _, err := os.Lstat(filepath.Join(data, platformFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errSetMismatch
	}
	own, err := readFile(ctx, cfg.Database, false)
	if err != nil {
		return nil, err
	}
	if own.role.Role == "combined" {
		return nil, nil
	}
	if !linkedDefault(own, t.Instance) {
		return nil, errSetMismatch
	}
	platform, err := readFile(ctx, filepath.Join(data, platformFile), true)
	if err != nil {
		return nil, err
	}
	if platform.role != (store.DatabaseRole{Role: platformMember}) || platform.instance != t.Instance {
		// A platform database that is still preparing after the switch committed is
		// finished by the server at its next start; an update waits for that.
		return nil, errSetMismatch
	}
	tenants := platform.tenants
	var members []setMember
	found := false
	for _, tn := range tenants {
		if tn.State == "deleted" {
			continue
		}
		if tn.Default != (tn.ID == own.role.TenantID) || tn.Default && found {
			return nil, errSetMismatch
		}
		found = found || tn.Default
		rel, err := setCellPath(cfg.Database, tn)
		if err != nil {
			return nil, err
		}
		f, err := readFile(ctx, filepath.Join(data, filepath.FromSlash(rel)), false)
		if err != nil {
			return nil, err
		}
		if f.role != (store.DatabaseRole{Role: "tenant", TenantID: tn.ID, PlatformInstanceID: t.Instance}) || f.instance == "" || f.instance == t.Instance {
			return nil, errSetMismatch
		}
		members = append(members, setMember{Name: tenantMemberName(tn.ID), Tenant: tn.ID, Path: rel, Instance: f.instance})
	}
	if !found {
		return nil, errSetMismatch
	}
	slices.SortFunc(members, func(a, b setMember) int { return compareStrings(a.Name, b.Name) })
	members = append(members, setMember{Name: platformMember, Path: platformFile, Instance: t.Instance})
	return &setPlan{Version: setFormat, ID: t.ID, Members: members}, nil
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// validPlan checks a plan read back from a file: the shapes the discovery
// makes and nothing else, so that a changed file cannot point the helper at
// another path.
func (s *fileSet) validPlan(ctx context.Context, p setPlan) bool {
	if p.Version != setFormat || p.ID != s.t.ID || len(p.Members) < 2 {
		return false
	}
	own := filepath.Base(s.cfg.Database)
	defaults := 0
	var later []string
	for i, m := range p.Members {
		last := i == len(p.Members)-1
		if last != (m.Name == platformMember) || m.Instance == "" {
			return false
		}
		if last {
			if m.Tenant != "" || m.Path != platformFile || m.Instance != s.t.Instance {
				return false
			}
			continue
		}
		if !tenantIDRE.MatchString(m.Tenant) || m.Name != tenantMemberName(m.Tenant) || m.Instance == s.t.Instance || i > 0 && p.Members[i-1].Name >= m.Name {
			return false
		}
		row := store.Tenant{ID: m.Tenant, Generation: 1, Default: m.Path == own}
		if row.Default {
			defaults++
		} else {
			sub := cellPathRE.FindStringSubmatch(m.Path)
			if sub == nil || sub[1] != m.Tenant {
				return false
			}
			row.Generation, _ = strconv.Atoi(sub[2]) // one to nine decimal digits
			if row.Generation > 1 {
				later = append(later, m.Tenant)
			}
		}
		rel, err := setCellPath(s.cfg.Database, row)
		if err != nil || rel != m.Path || path.Clean(m.Path) != m.Path || !filepath.IsLocal(filepath.FromSlash(m.Path)) {
			return false
		}
	}
	if defaults != 0 || len(later) == 0 {
		return defaults == 1
	}
	// V1 has no default flag. When no member uses the configured path, the
	// original default is not being replaced and must still identify a later
	// generation in this authenticated roster. Never require the live platform
	// or any file being restored: it may be between renames.
	original, err := readFile(ctx, s.cfg.Database, false)
	return err == nil && linkedDefault(original, s.t.Instance) && slices.Contains(later, original.role.TenantID)
}

// file resolves one member to the files of the per-file logic. It refuses when
// no key opens the member's archive: before the first file is written.
func (s *fileSet) file(m setMember) (fileMember, error) {
	if s.keys == nil {
		return fileMember{}, errSetUnsupported
	}
	key, version, err := s.keys(m)
	if err != nil || key == "" {
		return fileMember{}, errSetUnsupported
	}
	dir := filepath.Join(s.dir, m.Name)
	return fileMember{database: filepath.Join(s.data, filepath.FromSlash(m.Path)), key: key, kekVersion: version, instance: m.Instance, dir: dir, archive: filepath.Join(dir, "before.vbackup")}, nil
}

func (s *fileSet) files(members []setMember) ([]fileMember, error) {
	out := make([]fileMember, 0, len(members))
	for _, m := range members {
		f, err := s.file(m)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// lock takes the lock of every member in plan order. The configured database's
// lock is already held (RunHelper takes it first, as every helper before sets
// did), so one order holds for all helpers: the configured database, then the
// members as the plan lists them.
func (s *fileSet) lock(files []fileMember) (func(), error) {
	var held []*instancelock.Lock
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			_ = held[i].Release()
		}
	}
	for _, f := range files {
		if f.database == s.cfg.Database {
			continue
		}
		l, err := instancelock.Acquire(f.database + ".lock")
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, l)
	}
	return release, nil
}

func (s *fileSet) run(ctx context.Context, result *helperResult) error {
	var err error
	switch s.t.Action {
	case actionBackup:
		if err = s.backup(ctx); err == nil {
			result.Archive = setReceiptFile
			if s.t.Retain {
				pruneTransactions(s.data, s.t)
			}
		}
	case actionRestore:
		err = s.rollback(ctx)
	case actionInspect:
		result.Facts, err = s.inspect(ctx)
	}
	return err
}

// backup writes the intent, one archive per member, verifies every archive and
// only then the receipt. Any member that cannot be archived or verified stops
// it: no receipt, so root does not start the update. A re-entry with a receipt
// checks it and every archive against it, and changes nothing.
func (s *fileSet) backup(ctx context.Context) error {
	files, err := s.files(s.plan.Members)
	if err != nil {
		return err
	}
	unlock, err := s.lock(files)
	if err != nil {
		return err
	}
	defer unlock()
	// The plan was read before the locks were taken: read it again under them.
	if s.discover == nil {
		return errSetMismatch
	}
	again, err := s.discover(ctx)
	if err != nil {
		return err
	}
	if again == nil || !slices.Equal(again.Members, s.plan.Members) {
		return errSetMismatch
	}
	if _, e := os.Lstat(filepath.Join(s.dir, setReceiptFile)); e == nil {
		r, err := s.readReceipt(ctx)
		if err != nil {
			return err
		}
		if !slices.Equal(members(r), s.plan.Members) {
			return errSetMismatch
		}
		return s.checkArchives(r, files)
	}
	if err := s.recordPlan(); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.Mkdir(f.dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if st, e := os.Lstat(f.dir); e != nil || !st.IsDir() {
			return errors.New("unsafe offline update work directory")
		}
		if err := backupFile(ctx, s.clk, s.t.Version, f); err != nil {
			return err
		}
	}
	r := setReceipt{Version: setFormat, KeyVersion: s.keyVersion(), ID: s.t.ID, Instance: s.t.Instance, Server: s.t.Version}
	for i, f := range files {
		sum, size, err := fileDigest(f.archive)
		if err != nil {
			return errSetArchive
		}
		m, err := authenticateArchive(ctx, s.clk, s.t.Version, f)
		if err != nil {
			return errSetArchive
		}
		if after, n, err := fileDigest(f.archive); err != nil || after != sum || n != size {
			return errSetArchive
		}
		r.Members = append(r.Members, receiptMember{setMember: s.plan.Members[i], SHA256: sum, Size: size, Head: archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}})
	}
	raw, err := s.sign(r)
	if err != nil {
		return err
	}
	return writeReceipt(s.dir, filepath.Join(s.dir, setReceiptFile), raw)
}

// recordPlan writes the intent once. A plan that is there already must be this
// one: the files of the installation may not change between two attempts of
// one backup.
func (s *fileSet) recordPlan() error {
	want, err := json.Marshal(s.plan)
	if err != nil {
		return err
	}
	p := filepath.Join(s.dir, setPlanFile)
	got, err := readSmall(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return writeReceipt(s.dir, p, want)
	case err != nil:
		return errSetMismatch
	case !bytes.Equal(got, want):
		return errSetMismatch
	}
	return nil
}

func members(r setReceipt) []setMember {
	out := make([]setMember, 0, len(r.Members))
	for _, m := range r.Members {
		out = append(out, m.setMember)
	}
	return out
}

func (s *fileSet) keyVersion() uint32 { return max(s.cfg.KEKVersion, 1) }

func (s *fileSet) mac(body []byte) ([]byte, error) {
	v, err := vault.Load(s.key, s.keyVersion())
	if err != nil {
		return nil, errors.New("the key-encryption key could not be loaded")
	}
	defer v.Zero()
	return v.MAC(setReceiptPurpose, body)
}

func (s *fileSet) sign(r setReceipt) ([]byte, error) {
	r.MAC = ""
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	tag, err := s.mac(body)
	if err != nil {
		return nil, err
	}
	r.MAC = hex.EncodeToString(tag)
	return json.Marshal(r)
}

// readReceipt reads before.vset and accepts it only when its tag verifies, it
// names this transaction, installation and previous version, and its members
// have the shapes a discovery makes.
func (s *fileSet) readReceipt(ctx context.Context) (setReceipt, error) {
	var r setReceipt
	raw, err := readSmall(filepath.Join(s.dir, setReceiptFile))
	if err != nil {
		return r, errSetReceipt
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.More() {
		return r, errSetReceipt
	}
	tag, err := hex.DecodeString(r.MAC)
	if err != nil || len(tag) != sha256.Size || r.KeyVersion != s.keyVersion() {
		return r, errSetReceipt
	}
	r.MAC = ""
	body, err := json.Marshal(r)
	if err != nil {
		return r, errSetReceipt
	}
	want, err := s.mac(body)
	if err != nil || !hmac.Equal(tag, want) {
		return r, errSetReceipt
	}
	if r.Version != setFormat || r.ID != s.t.ID || r.Instance != s.t.Instance || r.Server != s.t.Version ||
		!s.validPlan(ctx, setPlan{Version: r.Version, ID: r.ID, Members: members(r)}) {
		return r, errSetReceipt
	}
	for _, m := range r.Members {
		if len(m.SHA256) != 64 || m.Size <= 0 || m.Head.Hash == "" || m.Head.Instance != m.Instance {
			return r, errSetReceipt
		}
	}
	return r, nil
}

// checkArchives compares every member archive with the receipt, before any
// file is changed.
func (s *fileSet) checkArchives(r setReceipt, files []fileMember) error {
	for i, f := range files {
		sum, size, err := fileDigest(f.archive)
		if err != nil || sum != r.Members[i].SHA256 || size != r.Members[i].Size {
			return errSetArchive
		}
	}
	return nil
}

// rollback restores every member or ends with an error, never in between as a
// success. All archives are checked against the receipt and every member's
// restore is staged and authenticated before the first live file is moved;
// then the members are published in plan order, the platform last. Each
// member keeps the per-file generations and receipts, so a re-entry after a
// crash at any rename continues where the files say it stopped, and the run
// ends only when every live database is proved to be its archive's.
func (s *fileSet) rollback(ctx context.Context) error {
	r, err := s.readReceipt(ctx)
	if err != nil {
		return err
	}
	files, err := s.files(members(r))
	if err != nil {
		return err
	}
	unlock, err := s.lock(files)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.checkArchives(r, files); err != nil {
		return err
	}
	works := make([]string, len(files))
	recs := make([]restoreReceipt, len(files))
	for i, f := range files {
		if works[i], recs[i], err = stageFile(ctx, s.clk, s.t.Version, f); err != nil {
			return err
		}
		if recs[i].Head != r.Members[i].Head {
			return errors.New("a staged restore does not match the receipt of the pre-update set")
		}
	}
	for i, f := range files {
		if err := publishFile(f, works[i], recs[i]); err != nil {
			return err
		}
	}
	for i, f := range files {
		if err := proveFile(ctx, f, recs[i]); err != nil {
			return err
		}
	}
	return nil
}

// inspect gives `recover` the facts of a set without changing anything. The
// classes of the members are counted; the set's class is theirs when they
// agree, "unknown" when any member is, and otherwise "mixed": every file
// descends from its archive, but some are restored and others are not, which
// only a rollback may resolve. The single-file fields are the platform's.
func (s *fileSet) inspect(ctx context.Context) (*Facts, error) {
	f := &Facts{Class: "unknown"}
	r, err := s.readReceipt(ctx)
	if err != nil {
		f.Detail = errSetReceipt.Error()
		return f, nil
	}
	files, err := s.files(members(r))
	if err != nil {
		f.Detail = errSetUnsupported.Error()
		return f, nil
	}
	unlock, err := s.lock(files)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.checkArchives(r, files); err != nil {
		f.Detail = errSetArchive.Error()
		return f, nil
	}
	counts := map[string]int{}
	detail := ""
	for i, file := range files {
		mf, err := inspectFile(ctx, s.clk, s.t.Version, file)
		if err != nil {
			return nil, err
		}
		name := r.Members[i].Name
		if !mf.ArchiveOK {
			f.Detail = name + ": " + mf.Detail
			return f, nil
		}
		if mf.Class == "unknown" && detail == "" {
			detail = name + ": " + mf.Detail
		}
		counts[mf.Class]++
		if name == platformMember {
			f.Instance, f.Schema, f.HeadSeq = mf.Instance, mf.Schema, mf.HeadSeq
			f.ArchiveInstance, f.ArchiveSchema, f.ArchiveHeadSeq, f.ArchiveVersion = mf.ArchiveInstance, mf.ArchiveSchema, mf.ArchiveHeadSeq, mf.ArchiveVersion
		}
	}
	f.ArchiveOK, f.Members, f.Detail = true, counts, detail
	switch {
	case len(counts) == 1:
		for class := range counts {
			f.Class = class
		}
	case counts["unknown"] > 0:
		f.Class = "unknown"
	default:
		f.Class = "mixed"
	}
	return f, nil
}

func readSmall(p string) ([]byte, error) {
	file, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxSetFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSetFile {
		return nil, errors.New("file too large")
	}
	return raw, nil
}

func fileDigest(p string) (string, int64, error) {
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", 0, errSetArchive
	}
	file, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(h, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
