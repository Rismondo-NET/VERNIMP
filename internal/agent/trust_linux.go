package agent

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Trusted root certificates (operations trust_root and read_root). VERNIMP
// removes only what it can prove it added: its file begins with a random mark,
// and a receipt holds the same mark. A file with another mark or without one is
// somebody else's, whatever its name and its certificate. The receipt is written
// before the change, by the root step alone: for the agent service its directory
// is read-only. See linuxTrust.step, and linuxHost.holdRoots for the lock.

// linuxTrustStore is where a family of distributions keeps the roots that all
// programs trust.
type linuxTrustStore struct {
	systems []string // ID or ID_LIKE in os-release
	dir     string   // for the files of the administrator
	update  []string // the command that reads them
	list    string   // what the command writes and programs read
	der     bool     // the command also reads a certificate that is not PEM
	staff   string   // from here on, a directory can belong to the group staff
	others  func(root string) []string
}

func linuxTrustStores() []linuxTrustStore {
	return []linuxTrustStore{
		{systems: []string{"debian", "ubuntu"}, dir: "/usr/local/share/ca-certificates", staff: "/usr/local",
			update: []string{"/usr/sbin/update-ca-certificates", "--fresh"}, list: "/etc/ssl/certs/ca-certificates.crt", others: linuxDebianRoots},
		{systems: []string{"rhel", "fedora", "centos"}, dir: "/etc/pki/ca-trust/source/anchors", der: true,
			update: []string{"/usr/bin/update-ca-trust", "extract"}, list: "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", others: linuxRedHatRoots},
	}
}

// linuxDebianRoots lists the files that update-ca-certificates(8) reads.
func linuxDebianRoots(root string) (paths []string) {
	local := filepath.Join(root, "/usr/local/share/ca-certificates")
	_ = filepath.WalkDir(local, func(path string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() && strings.HasSuffix(path, ".crt") {
			paths = append(paths, path)
		}
		return nil
	})
	chosen, _ := linuxReadLimited(filepath.Join(root, "/etc/ca-certificates.conf"), linuxFileLimit)
	for line := range strings.Lines(string(chosen)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && line[0] != '!' {
			paths = append(paths, filepath.Join(root, "/usr/share/ca-certificates", line))
		}
	}
	return paths
}

// linuxRedHatRoots lists the files that update-ca-trust(8) takes roots from.
// A plain certificate counts only in the two directories for anchors. A hidden
// file is not named as the reason for anything.
func linuxRedHatRoots(root string) (paths []string) {
	for _, pattern := range []string{"/etc/pki/ca-trust/source/anchors/*", "/usr/share/pki/ca-trust-source/anchors/*",
		"/etc/pki/ca-trust/source/*.p11-kit", "/usr/share/pki/ca-trust-source/*.p11-kit"} {
		found, _ := filepath.Glob(filepath.Join(root, pattern))
		paths = append(paths, slices.DeleteFunc(found, func(path string) bool { return strings.HasPrefix(filepath.Base(path), ".") })...)
	}
	return paths
}

const (
	linuxTrustListLimit = 16 << 20
	// A root is only added while the record stays within linuxJSONLimit. Its
	// receipts still grow until their roots are gone, which nothing may stop.
	linuxTrustRecordLimit = 2 * linuxJSONLimit
	linuxTrustAdding      = "adding"
	linuxTrustAdded       = "added"
	linuxTrustRemoving    = "removing"
	// The file is gone. The receipt stays as the proof that VERNIMP added the
	// root, for the case that an older list comes back later.
	linuxTrustRemoved = "removed"
	// How long the agent waits for the root step, which systemd ends after 30 seconds.
	linuxTrustWait = 40 * time.Second
)

var (
	errLinuxTrust       = errors.New("the trusted roots were not changed")
	errLinuxTrustRecord = errors.New("the record of trusted roots cannot be read or is damaged")
	linuxTrustMark      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	linuxTrustWork      = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// linuxTrustInstance is the instance of the root service that changes the
// trusted roots. No unit name has this digest, see linuxActivationInstance.
func linuxTrustInstance() string { return linuxDigest([]byte("trust-root\x00")) }

// linuxTrustReceipt belongs to one file of VERNIMP. Everything about the file
// follows from it, so a file that differs in one byte is not VERNIMP's.
type linuxTrustReceipt struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"` // of the root, only to show it
	Mark        string `json:"mark"`
	Work        string `json:"work"` // see working. Empty: never taken away
	Path        string `json:"path"`
	State       string `json:"state"`
}

func (r linuxTrustReceipt) file(der []byte) []byte {
	return append([]byte("# Added by VERNIMP "+r.Mark+", SHA-256 "+r.Fingerprint+"\n"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
}

func (r linuxTrustReceipt) name() string { return "vernimp-" + r.Mark + ".crt" }

// working is the name of the file while it is taken away. It is random, new for
// each attempt and in the receipt before it is used. Nobody can derive it from
// the mark, which everybody can read.
func (r linuxTrustReceipt) working() string { return ".vernimp-" + r.Work }

func linuxTrustRandom(bytes int) (string, error) {
	random := make([]byte, bytes)
	_, err := rand.Read(random)
	return hex.EncodeToString(random), err
}

// linuxTrust is used by the agent, which may only read these places, and by the
// root step, which makes the one change that waits in the state directory.
type linuxTrust struct {
	clock   clock.Clock
	allowed bool
	state   string // of the agent: its identity and the request
	records string // the directory of the receipts
	root    string // of the computer, for tests
	run     func(context.Context, []string) error
	rename  func(dir int, from, to string) error // never replaces anything
}

// Without the directory of the receipts nothing is allowed. The command that
// allows it creates it.
func (h linuxHost) trust(c clock.Clock, config linuxConfig) linuxTrust {
	run := h.run
	if run == nil {
		run = linuxCommand
	}
	return linuxTrust{clock: c, allowed: config.TrustRoots && !linuxMissing(h.paths.roots), state: h.paths.state, records: h.paths.roots,
		root: cmp.Or(h.system, "/"), run: run, rename: linuxRenameNew}
}

func linuxRenameNew(dir int, from, to string) error {
	return unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
}

// holdRoots keeps the root step for trusted roots and for databases out and waits
// for one that runs. Whoever changes
// the permission, the identity or the program of the agent holds this lock until
// the last write. Order: admin.lock first, then the service is stopped, then
// this lock, then service.lock, which is only tried. The service never takes
// this lock. The root step takes it alone, before it reads anything, and does not
// wait for it. So nobody waits for somebody who waits. The lock is outside of
// all directories that are set aside.
func (h linuxHost) holdRoots(ctx context.Context, c clock.Clock) (func(), error) {
	unlock, err := linuxWaitLock(ctx, c, h.paths.rootsLock, linuxTrustWait+5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("a change that the agent makes as root is still running: %w. Try again in a minute", err)
	}
	return sync.OnceFunc(unlock), nil
}

// rootStep begins a root step: permission, identity and request count only as
// they are under the lock. An uninstall or a release that was faster leaves no
// unit, and then this process, which began before it, changes nothing at all.
func (h linuxHost) rootStep(out io.Writer, what string, refused error) (linuxConfig, func(), error) {
	unlock, err := linuxTryLock(h.paths.rootsLock)
	if err != nil {
		_, _ = fmt.Fprintln(out, what+": an administrator is changing this agent.")
		return linuxConfig{}, nil, refused
	}
	if !h.registered() {
		unlock()
		_, _ = fmt.Fprintln(out, what+": this agent is not installed any more.")
		return linuxConfig{}, nil, refused
	}
	config, err := h.load()
	if err != nil {
		unlock()
	}
	return config, unlock, err
}

func (h linuxHost) trustStep(ctx context.Context, c clock.Clock, out io.Writer) error {
	config, unlock, err := h.rootStep(out, "Trusted roots not changed", errLinuxTrust)
	if err != nil {
		return err
	}
	defer unlock()
	return h.trust(c, config).step(ctx, out)
}

// linuxTrustRequest is what the agent asks of the root step.
type linuxTrustRequest struct {
	Identity string `json:"identity"`
	workerchan.RootTrust
}

func (l linuxTrust) request() string { return filepath.Join(l.state, "trust-root.json") }
func (l linuxTrust) record() string  { return filepath.Join(l.records, "receipts.json") }

// store finds the family of this computer by its name for itself, and only with
// its command in place. The same command does other things elsewhere.
func (l linuxTrust) store() (linuxTrustStore, bool) {
	about, _ := linuxReadLimited(filepath.Join(l.root, "/etc/os-release"), linuxJSONLimit)
	var systems []string
	for line := range strings.Lines(string(about)) {
		if name, value, _ := strings.Cut(strings.TrimSpace(line), "="); name == "ID" || name == "ID_LIKE" {
			systems = append(systems, strings.Fields(strings.Trim(value, `"'`))...)
		}
	}
	for _, s := range linuxTrustStores() {
		tool, err := os.Stat(filepath.Join(l.root, s.update[0]))
		if err == nil && tool.Mode().IsRegular() && slices.ContainsFunc(systems, func(id string) bool { return slices.Contains(s.systems, id) }) {
			return s, true
		}
	}
	return linuxTrustStore{}, false
}

// report is what the agent tells the server with every poll.
func (l linuxTrust) report() string {
	s, ok := l.store()
	if !ok {
		return workerchan.TrustRootsUnsupported
	}
	if !l.allowed {
		return workerchan.TrustRootsOff
	}
	if _, err := l.current(s); err != nil {
		return workerchan.TrustRootsUnclear
	}
	return workerchan.TrustRootsOn
}

// linuxTrustRecord is the file of the receipts. They belong to one identity: a
// later agent of this computer with another key must not act on them.
type linuxTrustRecord struct {
	Identity string              `json:"identity"`
	Roots    []linuxTrustReceipt `json:"roots"`
}

// load reads the record. Whatever the root step would not have written itself
// makes the whole record unclear: then nothing is known, and nothing is changed.
func (l linuxTrust) load() (file linuxTrustRecord, err error) {
	dir, err := os.Lstat(l.records)
	if errors.Is(err, os.ErrNotExist) {
		return file, nil
	}
	if err != nil || !dir.IsDir() || !linuxOwned(dir) || dir.Mode().Perm() != 0700 {
		return file, errLinuxTrustRecord
	}
	raw, err := linuxReadPrivate(l.record(), linuxTrustRecordLimit)
	if errors.Is(err, os.ErrNotExist) {
		return file, nil
	}
	if err != nil || json.Unmarshal(raw, &file) != nil || file.Roots == nil {
		return linuxTrustRecord{}, errLinuxTrustRecord
	}
	if again, err := json.Marshal(file); err != nil || !bytes.Equal(again, raw) || !agentrelease.ValidSHA256(file.Identity) {
		return linuxTrustRecord{}, errLinuxTrustRecord
	}
	marks := map[string]bool{}
	for i, r := range file.Roots {
		known := slices.ContainsFunc(linuxTrustStores(), func(s linuxTrustStore) bool { return r.Path == filepath.Join(s.dir, r.name()) })
		if !known || !agentrelease.ValidSHA256(r.Fingerprint) || !linuxTrustMark.MatchString(r.Mark) || marks[r.Mark] ||
			r.Work != "" && !linuxTrustWork.MatchString(r.Work) ||
			!slices.Contains([]string{linuxTrustAdding, linuxTrustAdded, linuxTrustRemoving, linuxTrustRemoved}, r.State) ||
			i > 0 && file.Roots[i-1].Fingerprint >= r.Fingerprint {
			return linuxTrustRecord{}, errLinuxTrustRecord
		}
		marks[r.Mark] = true
	}
	return file, nil
}

// receipts are those of the identity that this agent has now.
func (l linuxTrust) receipts() ([]linuxTrustReceipt, error) {
	file, err := l.load()
	if err != nil || len(file.Roots) == 0 {
		return nil, err
	}
	if identity, err := linuxKeyDigest(l.state); err != nil || identity != file.Identity {
		return nil, errLinuxTrustRecord
	}
	return file.Roots, nil
}

// current are the receipts, all of them for the store that this computer has.
func (l linuxTrust) current(s linuxTrustStore) ([]linuxTrustReceipt, error) {
	all, err := l.receipts()
	if err == nil && slices.ContainsFunc(all, func(r linuxTrustReceipt) bool { return filepath.Dir(r.Path) != s.dir }) {
		return nil, errLinuxTrustRecord
	}
	return all, err
}

// with is the record with this receipt of a root in place of an earlier one. It
// reads the identity again each time.
func (l linuxTrust) with(r linuxTrustReceipt) ([]byte, error) {
	identity, err := linuxKeyDigest(l.state)
	if err != nil {
		return nil, errors.New("the agent has no identity, or its key cannot be read")
	}
	all, err := l.receipts()
	if err != nil {
		return nil, err
	}
	all = append(slices.DeleteFunc(all, func(old linuxTrustReceipt) bool { return old.Fingerprint == r.Fingerprint }), r)
	slices.SortFunc(all, func(a, b linuxTrustReceipt) int { return cmp.Compare(a.Fingerprint, b.Fingerprint) })
	return json.Marshal(linuxTrustRecord{Identity: identity, Roots: all})
}

func (l linuxTrust) keep(r linuxTrustReceipt) error {
	raw, err := l.with(r)
	if err != nil {
		return err
	}
	return linuxAtomic(l.record(), raw, 0600)
}

// receipt is the new one of a root that is to be added, if the record has room.
// Only this asks for the size: what ends or takes back a change always goes on.
func (l linuxTrust) receipt(s linuxTrustStore, root workerchan.RootTrust) (r linuxTrustReceipt, err error) {
	cert, err := x509.ParseCertificate(root.Certificate)
	if err != nil {
		return r, err
	}
	mark, err := linuxTrustRandom(8)
	if err != nil {
		return r, err
	}
	r = linuxTrustReceipt{Fingerprint: root.Fingerprint, Name: cert.Subject.String(), Mark: mark, State: linuxTrustAdding}
	r.Path = filepath.Join(s.dir, r.name())
	raw, err := l.with(r)
	if err == nil && len(raw) > linuxJSONLimit {
		err = fmt.Errorf("the record %s is full. The runbook says under \"Trusted roots on Linux\" how to go on", l.record())
	}
	return r, err
}

// linuxTrustSafe reports whether only root decides what is in a directory.
// staff: Debian can give /usr/local and what is below it to its group staff,
// which it treats like root, always as group 50 with mode 2775. Every other
// directory that a group may write is refused.
func linuxTrustSafe(st unix.Stat_t, root uint32, staff bool) bool {
	return st.Uid == root && (st.Mode&0022 == 0 || staff && st.Gid == 50 && st.Mode&07777 == 02775)
}

// open gives a directory of the store. None of its parents may be a link.
func (l linuxTrust) open(s linuxTrustStore, path string) (*linuxFile, error) {
	at := "/"
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	safe := func(fd int) bool {
		var st unix.Stat_t
		staff := s.staff != "" && (at == s.staff || linuxWithin(at, s.staff))
		if len(parts) > 0 {
			at, parts = filepath.Join(at, parts[0]), parts[1:]
		}
		return unix.Fstat(fd, &st) == nil && linuxTrustSafe(st, uint32(os.Geteuid()), staff)
	}
	f, err := linuxOpenParent(l.root, path+"/any", safe)
	if err == nil && !safe(f.parent) {
		f.close()
		err = errLinuxPath
	}
	if err != nil {
		return nil, fmt.Errorf("%s is missing, is a link or can be changed by others than root", path)
	}
	return f, nil
}

// linuxTrustOwn reports whether something has this name in the directory, and
// whether that is VERNIMP's: to the byte what it wrote for this receipt, and as
// it left it, with owner root, mode 0644 and no second name. There is no other
// rule, also not after an interruption.
func linuxTrustOwn(dir int, name string, r linuxTrustReceipt) (present, own bool, err error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return false, false, nil
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENXIO):
		return true, false, nil // a link or a socket
	case err != nil:
		return false, false, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return true, false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0644 || st.Nlink != 1 {
		return true, false, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, linuxJSONLimit))
	if err != nil {
		return true, false, err
	}
	block, _ := pem.Decode(data)
	return true, block != nil && linuxDigest(block.Bytes) == r.Fingerprint && bytes.Equal(data, r.file(block.Bytes)), nil
}

// linuxTrustPublish writes the file of a receipt. It has no name until it is
// complete, so an interruption leaves nothing, and it never replaces a file.
func linuxTrustPublish(dir int, r linuxTrustReceipt, der []byte) error {
	fd, err := unix.Openat(dir, ".", unix.O_WRONLY|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), r.name())
	defer f.Close()
	_, err = f.Write(r.file(der))
	if err = errors.Join(err, f.Chmod(0644), f.Sync()); err == nil {
		err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), dir, r.name(), unix.AT_SYMLINK_FOLLOW)
	}
	return errors.Join(err, unix.Fsync(dir))
}

// take deletes the file of a receipt if it is VERNIMP's, and nothing else. It
// first gets a new working name and only then counts, see clean.
func (l linuxTrust) take(dir int, r *linuxTrustReceipt, said io.Writer) error {
	if _, own, err := linuxTrustOwn(dir, r.name(), *r); err != nil || !own {
		return err
	}
	var err error
	if r.Work, err = linuxTrustRandom(16); err != nil {
		return err
	}
	if err := l.keep(*r); err != nil {
		return err
	}
	err = l.rename(dir, r.name(), r.working())
	if linuxNoRenameNew(err) {
		var st unix.Stat_t
		if err = unix.Fstatat(dir, r.working(), &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			err = unix.EEXIST
		} else if errors.Is(err, unix.ENOENT) {
			err = unix.Renameat(dir, r.name(), dir, r.working()) // nobody knows this name yet
		}
	}
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return l.clean(dir, *r, said)
}

// clean ends a move, right after it or after an interruption. What has the
// working name is deleted if it is VERNIMP's. Anything else gets its name back,
// or stays if that is taken, and the journal says where.
func (l linuxTrust) clean(dir int, r linuxTrustReceipt, said io.Writer) error {
	if r.Work == "" {
		return nil
	}
	present, own, err := linuxTrustOwn(dir, r.working(), r)
	if err != nil || !present {
		return err
	}
	if own {
		return errors.Join(unix.Unlinkat(dir, r.working(), 0), unix.Fsync(dir))
	}
	err = l.rename(dir, r.working(), r.name())
	if linuxNoRenameNew(err) {
		if err = unix.Linkat(dir, r.working(), dir, r.name(), 0); err == nil {
			err = unix.Unlinkat(dir, r.working(), 0)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(said, "%s is not from VERNIMP and could not get its name %s back: %v. It stays there. Look at it yourself.\n",
			filepath.Join(filepath.Dir(r.Path), r.working()), r.name(), err)
	}
	return unix.Fsync(dir)
}

// linuxNoRenameNew: this file system cannot rename without replacing, for example
// ZFS before 2.2.
func linuxNoRenameNew(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS)
}

// linuxTrustHolds looks for a certificate in a file, in any form that the two
// commands read: PEM, also in a p11-kit file or with trust settings behind it,
// or DER, if the command reads that.
func linuxTrustHolds(data []byte, fingerprint string, der bool) bool {
	is := func(der []byte) bool {
		var first asn1.RawValue
		_, err := asn1.Unmarshal(der, &first)
		return err == nil && linuxDigest(first.FullBytes) == fingerprint
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return der && is(data)
	}
	for ; block != nil; block, rest = pem.Decode(rest) {
		if (block.Type == "CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE") && is(block.Bytes) {
			return true
		}
	}
	return false
}

// linuxTrustSeen is a root on this computer. trusted is what programs see. own:
// the file of VERNIMP is there. source is another file that brings the root in.
type linuxTrustSeen struct {
	trusted, own bool
	source       string
	receipt      linuxTrustReceipt // without a mark if there is none
}

// read looks into the list that programs use, not only at the file.
func (l linuxTrust) read(s linuxTrustStore, fingerprint string) (seen linuxTrustSeen, err error) {
	all, err := l.current(s)
	if err != nil {
		return seen, err
	}
	if i := slices.IndexFunc(all, func(r linuxTrustReceipt) bool { return r.Fingerprint == fingerprint }); i >= 0 {
		seen.receipt = all[i]
	}
	return l.compare(s, fingerprint, seen.receipt)
}

func (l linuxTrust) compare(s linuxTrustStore, fingerprint string, r linuxTrustReceipt) (seen linuxTrustSeen, err error) {
	seen.receipt = r
	if r.Mark != "" {
		dir, err := l.open(s, s.dir)
		if err != nil {
			return seen, err
		}
		defer dir.close()
		if _, seen.own, err = linuxTrustOwn(dir.parent, r.name(), r); err != nil {
			return seen, err
		}
	}
	list, err := linuxReadLimited(filepath.Join(l.root, s.list), linuxTrustListLimit)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return seen, fmt.Errorf("%s cannot be read", s.list)
	}
	if seen.trusted = linuxTrustHolds(list, fingerprint, false); !seen.trusted || seen.own {
		return seen, nil
	}
	for _, path := range s.others(l.root) {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if data, err := linuxReadLimited(path, linuxTrustListLimit); err == nil && linuxTrustHolds(data, fingerprint, s.der) {
			rel, _ := filepath.Rel(l.root, path)
			seen.source = linuxTrustShown("/" + rel)
			break
		}
	}
	return seen, nil
}

// linuxTrustShown is the path of a file as a person can read it and the server
// takes it. A name with a line break or a control character is a name too.
func linuxTrustShown(path string) string {
	if workerchan.RootSource(path) {
		return path
	}
	path = strings.Trim(strconv.QuoteToASCII(path), `"`)
	return path[:min(len(path), 4096)]
}

// stale: the list holds the root, and no file says why.
func (v linuxTrustSeen) stale() bool { return v.trusted && !v.own && v.source == "" }

// result is what the server gets. A change that is not finished has none.
func (v linuxTrustSeen) result() (any, string) {
	if v.pending() {
		return nil, "trust_root_unfinished"
	}
	return workerchan.RootResult{Trusted: &v.trusted, Added: &v.own, Source: v.source}, ""
}

// pending: a change is not at its end. A removal is only if the list does not
// hold the root any more, or another file that is known by name brings it in.
func (v linuxTrustSeen) pending() bool {
	switch v.receipt.State {
	case "", linuxTrustAdded:
		return false
	case linuxTrustRemoved:
		return v.own || v.stale()
	}
	return true
}

func linuxTrustFailure(err error) string {
	if errors.Is(err, errLinuxTrustRecord) {
		return "trust_record_unclear"
	}
	return "trust_root_write_failed"
}

// look is the agent's side of a read_root operation. An interrupted change is
// finished first, if the agent may change anything now.
func (l linuxTrust) look(ctx context.Context, fingerprint string, deliver bool) (any, string) {
	s, ok := l.store()
	if !ok {
		return nil, "trust_unsupported"
	}
	seen, err := l.read(s, fingerprint)
	if err == nil && seen.pending() && deliver && l.allowed {
		_ = l.start(ctx, nil) // read back below
		seen, err = l.read(s, fingerprint)
	}
	if err != nil {
		return nil, linuxTrustFailure(err)
	}
	return seen.result()
}

// recover finishes what was interrupted before the agent started.
func (l linuxTrust) recover(ctx context.Context) error {
	s, ok := l.store()
	if !ok || !l.allowed {
		return nil
	}
	all, err := l.current(s)
	if err != nil {
		return err
	}
	for _, r := range all {
		if seen, err := l.compare(s, r.Fingerprint, r); err != nil || seen.pending() {
			return l.start(ctx, nil)
		}
	}
	return nil
}

// usable is checked by the agent and again by the root step.
func (l linuxTrust) usable(r workerchan.RootTrust) bool {
	if (workerchan.Operation{Kind: workerchan.TrustRoot, Root: &r}).Validate() != nil {
		return false
	}
	if r.Action == workerchan.RootRemove {
		return true
	}
	cert, err := x509.ParseCertificate(r.Certificate)
	now := l.clock.Now()
	return err == nil && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}

// settled reports whether nothing is left to do for a request.
func (v linuxTrustSeen) settled(r workerchan.RootTrust) bool {
	if r.Action == workerchan.RootInstall {
		return v.trusted && !v.pending() && !(v.receipt.State == linuxTrustAdded && v.stale())
	}
	return !v.pending() && v.receipt.State != linuxTrustAdded && !v.stale()
}

// change is the agent's side of a trust_root operation.
func (l linuxTrust) change(ctx context.Context, r workerchan.RootTrust) (any, string) {
	s, ok := l.store()
	if !ok {
		return nil, "trust_unsupported"
	}
	if !l.allowed {
		return nil, "trust_permission_off"
	}
	if !l.usable(r) {
		return nil, "trust_root_invalid"
	}
	seen, err := l.read(s, r.Fingerprint)
	if err != nil {
		return nil, linuxTrustFailure(err)
	}
	if seen.settled(r) {
		return seen.result()
	}
	// An error does not say how far the change came. Look at it again.
	ran := l.start(ctx, &r)
	seen, err = l.read(s, r.Fingerprint)
	switch {
	case err != nil:
		return nil, linuxTrustFailure(err)
	case seen.pending() || seen.settled(r):
		return seen.result()
	case r.Action == workerchan.RootRemove:
		return nil, "trust_root_unfinished"
	case ran == nil && seen.receipt.State == linuxTrustRemoved:
		// The system leaves the root out, for example because it is on its list of
		// distrusted certificates. The root step took it back.
		return nil, "trust_root_not_used"
	}
	return nil, "trust_root_write_failed"
}

// start runs the root step, with a change or only to finish an earlier one.
func (l linuxTrust) start(ctx context.Context, r *workerchan.RootTrust) error {
	// A request that an earlier start left behind is not repeated.
	if err := linuxRemove(l.request()); err != nil {
		return err
	}
	if r != nil {
		identity, err := linuxKeyDigest(l.state)
		if err == nil {
			err = linuxWriteJSON(l.request(), linuxTrustRequest{Identity: identity, RootTrust: *r})
		}
		if err != nil {
			return err
		}
	}
	// The step goes on if the lease ends. Wait for what it says.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), linuxTrustWait)
	defer cancel()
	err := l.run(ctx, []string{linuxSystemctl, "--no-ask-password", "start", "--", linuxConfigTestPrefix + linuxTrustInstance() + ".service"})
	return errors.Join(err, linuxRemove(l.request()))
}

// step is the root step's side. It relies on nothing that the agent checked, and
// it takes no path from anybody. It first finishes what was interrupted. Its
// output is in the journal. The caller holds the lock, see linuxHost.trustStep.
func (l linuxTrust) step(ctx context.Context, out io.Writer) error {
	said := bufio.NewWriter(out)
	defer said.Flush()
	refuse := func(err error) error {
		_, _ = fmt.Fprintf(said, "Trusted roots not changed: %v.\n", err)
		return errLinuxTrust
	}
	if !l.allowed {
		return refuse(errors.New("a local administrator did not allow it"))
	}
	s, ok := l.store()
	if !ok {
		return refuse(errors.New("this system is not supported"))
	}
	dir, err := l.open(s, s.dir)
	if err != nil {
		return refuse(err)
	}
	defer dir.close()
	all, err := l.current(s)
	if err != nil {
		return refuse(fmt.Errorf("%s: %w", l.record(), err))
	}
	for _, r := range all {
		seen, err := l.compare(s, r.Fingerprint, r)
		if err == nil && !seen.pending() {
			continue
		}
		if err == nil {
			err = l.finish(ctx, s, dir.parent, r, said)
		}
		if err != nil {
			err = fmt.Errorf("an earlier change of the root with SHA-256 %s is not finished: %w", r.Fingerprint, err)
			if r.State != linuxTrustRemoved {
				return refuse(err)
			}
			// The file of VERNIMP is gone. That a list still holds the root stops no other change.
			_, _ = fmt.Fprintf(said, "Note: %v.\n", err)
		}
	}
	var r linuxTrustRequest
	if err := linuxLoadJSON(l.request(), &r); errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintln(said, "No other change of the trusted roots waits.")
		return nil
	} else if err != nil || !l.usable(r.RootTrust) {
		return refuse(errors.New("the request is not valid"))
	}
	if identity, err := linuxKeyDigest(l.state); err != nil || identity != r.Identity {
		return refuse(errors.New("the request is not from the identity that this agent has now"))
	}
	seen, err := l.read(s, r.Fingerprint)
	if err != nil {
		return refuse(err)
	}
	if seen.settled(r.RootTrust) {
		_, _ = fmt.Fprintln(said, "Nothing to change in the trusted roots.")
		return nil
	}
	if seen.receipt.State == "" && r.Action == workerchan.RootRemove {
		return refuse(fmt.Errorf("%s holds the root with SHA-256 %s, but no file that brings it in was found, and VERNIMP did not add it", s.list, r.Fingerprint))
	}
	if seen.pending() {
		return refuse(errors.New("the removal is not finished"))
	}
	var receipt linuxTrustReceipt
	if r.Action == workerchan.RootInstall {
		if receipt, err = l.receipt(s, r.RootTrust); err != nil {
			return refuse(err)
		}
	}
	if seen.receipt.State == linuxTrustAdded { // a removal, or a root that the system does not use any more
		seen.receipt.State = linuxTrustRemoving
		if err := l.keep(seen.receipt); err != nil {
			return refuse(err)
		}
		if err := l.finish(ctx, s, dir.parent, seen.receipt, said); err != nil {
			return refuse(fmt.Errorf("the removal is not finished: %w", err))
		}
		if seen, err = l.read(s, r.Fingerprint); err != nil {
			return refuse(err)
		}
		if seen.settled(r.RootTrust) {
			return nil
		}
		if seen.pending() || r.Action == workerchan.RootRemove {
			return refuse(errors.New("the removal is not finished"))
		}
	}
	return l.add(ctx, s, dir.parent, receipt, r.Certificate, said, refuse)
}

func (l linuxTrust) add(ctx context.Context, s linuxTrustStore, dir int, r linuxTrustReceipt, der []byte, said io.Writer, refuse func(error) error) error {
	if err := l.keep(r); err != nil {
		return refuse(err)
	}
	err := linuxTrustPublish(dir, r, der)
	if err == nil {
		err = l.update(ctx, s)
	}
	var seen linuxTrustSeen
	if err == nil {
		seen, err = l.read(s, r.Fingerprint)
	}
	if err == nil && seen.trusted && seen.own {
		r.State = linuxTrustAdded
		if err := l.keep(r); err != nil {
			return refuse(err)
		}
		_, _ = fmt.Fprintf(said, "Added the root with SHA-256 %s as %s.\n", r.Fingerprint, r.Path)
		return nil
	}
	// The next run of the command, for example with a package update, must not do
	// later what is reported as failed now.
	if back := l.finish(ctx, s, dir, r, said); back != nil {
		return refuse(errors.Join(err, fmt.Errorf("the root is not taken back: %w", back)))
	}
	if err != nil {
		return refuse(err)
	}
	_, _ = fmt.Fprintf(said, "%s does not take the root with SHA-256 %s, so it was removed again.\n", s.update[0], r.Fingerprint)
	return nil
}

func (l linuxTrust) update(ctx context.Context, s linuxTrustStore) error {
	if err := l.run(ctx, s.update); err != nil {
		return fmt.Errorf("%s failed: %w", s.update[0], err)
	}
	return nil
}

// finish ends a change that is not to stay. The file of VERNIMP goes and the
// list is written again. The change is only at its end if the list says why: it
// does not hold the root any more, or another file brings it in.
func (l linuxTrust) finish(ctx context.Context, s linuxTrustStore, dir int, r linuxTrustReceipt, said io.Writer) error {
	if err := l.clean(dir, r, said); err != nil {
		return err
	}
	if err := l.take(dir, &r, said); err != nil {
		return err
	}
	if err := l.update(ctx, s); err != nil {
		return err
	}
	seen, err := l.read(s, r.Fingerprint)
	if err != nil {
		return err
	}
	if seen.own {
		return fmt.Errorf("another program writes %s again", r.Path)
	}
	if seen.stale() {
		return fmt.Errorf("%s still holds it, and no other file that brings it in was found", s.list)
	}
	r.State = linuxTrustRemoved
	if err := l.keep(r); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(said, "VERNIMP does not bring in the root with SHA-256 %s any more.\n", r.Fingerprint)
	if seen.source != "" {
		_, _ = fmt.Fprintf(said, "It is still trusted because of %s, which is not from VERNIMP.\n", seen.source)
	}
	return nil
}

// trustedRoots says which roots the record names, whatever identity the agent
// has now. It says nothing about the list of the system, which can change at any
// time. Nothing of it stops an uninstall or a release.
func (h linuxHost) trustedRoots() (said string) {
	l := h.trust(nil, linuxConfig{})
	file, err := l.load()
	if err != nil {
		return fmt.Sprintf("The record of trusted roots %s cannot be read. Look for files that begin with \"# Added by VERNIMP\" among the root certificates of this computer.\n", l.record())
	}
	for _, r := range file.Roots {
		said += fmt.Sprintf("VERNIMP does not remove the root certificate %q, SHA-256 %s, from this computer now. To look for its file: ls -l %s\n", r.Name, r.Fingerprint, r.Path)
	}
	return said
}
