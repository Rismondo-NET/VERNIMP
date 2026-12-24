package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// runProgress is what the running generation knew to be committed. It lives
// with the stop records, outside the databases' rollback domain. After an
// unclean exit every database must still contain the head recorded here, so
// an older copy of a database and its anchor is refused.
//
// An entry without Main is a lower bound: later commits are expected. An entry
// with Main names a file that this generation never opened, byte for byte.
type runProgress struct {
	Storage, Previous [32]byte
	Version           string
	First             splitStartExpectation
	Upgrades          []splitUpgrade `json:",omitempty"`
	Files             []stoppedDatabase
}

const (
	progressPurpose = "supervised tenant progress v1"
	progressStage   = ".progress.pending"
	progressPrefix  = "progress-"
)

func progressName(previous [32]byte) string {
	return progressPrefix + hex.EncodeToString(previous[:]) + ".json"
}

// progressFile replaces one authenticated file atomically. Every crash point
// leaves the old or the new complete content, and both are valid lower bounds.
type progressFile struct {
	dir      string
	identity os.FileInfo
	key      *vault.Vault
	last     []byte
}

func openProgress(dir string, key *vault.Vault) (*progressFile, error) {
	var pin splitFlipPath
	if key == nil || !pin.pinDir(dir) {
		return nil, tenancy.ErrUnavailable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	info, err := stopDirectoryInfo(root)
	if root.Close() != nil || err != nil || !os.SameFile(info, pin.file) {
		return nil, tenancy.ErrUnavailable
	}
	return &progressFile{dir: dir, identity: info, key: key}, nil
}

func (p *progressFile) root() (*os.Root, error) {
	root, err := os.OpenRoot(p.dir)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if info, err := stopDirectoryInfo(root); err != nil || !os.SameFile(info, p.identity) {
		_ = root.Close()
		return nil, tenancy.ErrUnavailable
	}
	return root, nil
}

func (p *progressFile) write(ctx context.Context, v runProgress) (ok bool) {
	body, err := json.Marshal(v)
	if err != nil || len(body) > maxStopRecord || ctx.Err() != nil {
		return false
	}
	if bytes.Equal(body, p.last) {
		return true
	}
	if !p.save(progressStage, progressName(v.Previous), progressPurpose, body) {
		return false
	}
	p.last = body
	return true
}

// save replaces one file of this directory. Its last bytes authenticate the
// others with the installation key, for this purpose only.
func (p *progressFile) save(stage, name, purpose string, body []byte) (ok bool) {
	tag, err := p.key.MAC(purpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return false
	}
	root, err := p.root()
	if err != nil {
		return false
	}
	defer func() { ok = root.Close() == nil && ok }()
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	_, err = f.Write(append(slices.Clone(body), tag...))
	return errors.Join(err, f.Sync(), f.Close()) == nil && root.Rename(stage, name) == nil && syncStopDirectory(root)
}

// load returns what save wrote. found=false means that no file exists. A file
// that does not authenticate is an error, never a missing file.
func (p *progressFile) load(name, purpose string, limit int64) (body []byte, found bool, err error) {
	root, err := p.root()
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if root.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || !stopFileMode(info.Mode(), runtime.GOOS == "windows") || info.Size() <= sha256.Size || info.Size() > limit+sha256.Size {
		return nil, true, tenancy.ErrUnavailable
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, true, tenancy.ErrUnavailable
	}
	opened, statErr := f.Stat()
	raw, readErr := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if errors.Join(statErr, readErr, f.Close()) != nil || !os.SameFile(info, opened) || int64(len(raw)) != info.Size() {
		return nil, true, tenancy.ErrUnavailable
	}
	body = raw[:len(raw)-sha256.Size]
	tag, err := p.key.MAC(purpose, body)
	defer clear(tag)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) {
		return nil, true, tenancy.ErrUnavailable
	}
	return body, true, nil
}

// read returns found=false only when no file exists for this generation. A
// file that does not authenticate is an error, never a missing file.
func (p *progressFile) read(storage, previous [32]byte) (v runProgress, found bool, err error) {
	body, found, err := p.load(progressName(previous), progressPurpose, maxStopRecord)
	if err != nil || !found {
		return v, found, err
	}
	if json.Unmarshal(body, &v) != nil {
		return runProgress{}, true, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, body) || v.Storage != storage || v.Previous != previous || len(v.Files) < 2 {
		return runProgress{}, true, tenancy.ErrUnavailable
	}
	return v, true, nil
}

// removeOthers drops the records of generations that a later stop replaced.
func (p *progressFile) removeOthers(previous [32]byte) bool {
	root, err := p.root()
	if err != nil {
		return false
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return false
	}
	names, err := dir.Readdirnames(-1)
	if errors.Join(err, dir.Close()) != nil {
		return false
	}
	for _, name := range names {
		if strings.HasPrefix(name, progressPrefix) && name != progressName(previous) && root.Remove(name) != nil {
			return false
		}
	}
	return true
}

// firstProgress covers the moment between spending the first-start record and
// opening the first writer. Nothing can be read back from a spent record.
func (s splitRuntimeStore) firstProgress(ctx context.Context, request *splitStartRequest, version string) error {
	slot, dir, err := s.open(ctx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	if dir.Close() != nil {
		return tenancy.ErrUnavailable
	}
	w, err := s.Origin.firstWitness(ctx, request.slot, slot.Key)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	file, err := openProgress(s.Records, slot.Key)
	if err != nil {
		return err
	}
	i := w.Ref.Prepared.Intent
	v := runProgress{Storage: s.binding(), Version: version, First: request.expected, Files: []stoppedDatabase{
		{Role: store.DatabaseRole{Role: "platform"}, Head: request.expected.Platform},
		{Role: store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}, Head: request.expected.Cell},
	}}
	if !file.write(ctx, v) {
		return tenancy.ErrUnavailable
	}
	return nil
}

// baseline describes the installation before the first writer opens.
func (p *splitStartPair) baseline() runProgress {
	v := runProgress{Storage: p.storage.binding(), Previous: p.runtimeParent, Version: p.version, First: p.first, Upgrades: slices.Clone(p.upgrades)}
	v.Files = append(v.Files,
		stoppedDatabase{Role: store.DatabaseRole{Role: "platform"}, Head: p.expected.Platform},
		stoppedDatabase{Role: store.DatabaseRole{Role: "tenant", TenantID: p.tenant, PlatformInstanceID: p.origin.Installation}, Head: p.expected.Cell})
	if p.live != nil {
		if last, ok := p.live.lastKnown(p.tenant); ok {
			v.Files[1] = last
		}
	}
	for _, pin := range p.pins() {
		v.Files = append(v.Files, p.known(pin))
	}
	sortTenants(v.Files)
	return v
}

func (p *splitStartPair) known(pin *reloadCell) stoppedDatabase {
	if p.live != nil {
		if last, ok := p.live.lastKnown(pin.role.TenantID); ok {
			return last
		}
	}
	item := stoppedDatabase{Suspended: !pin.active, Role: pin.role, Head: pin.head, Created: pin.created}
	if !pin.active && pin.fresh {
		item.Main, item.Anchor, item.Ledger = pin.mainHash, pin.anchorHash, pin.ledger
	}
	return item
}

func sortTenants(files []stoppedDatabase) {
	more := files[2:]
	sort.Slice(more, func(i, j int) bool { return more[i].Role.TenantID < more[j].Role.TenantID })
}

// progress reads the current heads. A tenant created since the start has a
// closed file that nothing opens before the next start.
func (a *App) progress(ctx context.Context) (runProgress, bool) {
	pair := a.initialPair
	if pair == nil || pair.live == nil {
		return runProgress{}, false
	}
	v := pair.baseline()
	head := func(owner *App) (item stoppedDatabase, ok bool) {
		done, open := owner.useDB()
		if !open {
			return item, false
		}
		defer done()
		err := owner.DB.SQL().QueryRowContext(ctx, `SELECT seq,hash FROM main.audit_log ORDER BY seq DESC LIMIT 1`).Scan(&item.Head.Seq, &item.Head.Hash)
		item.Head.Rows = int(item.Head.Seq)
		return item, err == nil
	}
	set := func(i int, owner *App) bool {
		item, ok := head(owner)
		if ok && item.Head.Seq >= v.Files[i].Head.Seq {
			v.Files[i].Head = item.Head
		}
		return ok
	}
	if !set(0, a) {
		return v, false
	}
	index := make(map[string]int)
	for i, item := range v.Files[1:] {
		index[item.Role.TenantID] = i + 1
	}
	for _, child := range a.cells() {
		i, ok := index[string(child.ID)]
		if !ok || !set(i, child) {
			return v, false
		}
	}
	complete := true
	pair.pending.Range(func(_, raw any) bool {
		pin := raw.(*reloadCell)
		if _, known := index[pin.role.TenantID]; known {
			return true
		}
		row, err := store.GetTenant(ctx, a.Platform.DB.SQL(), pin.role.TenantID)
		if errors.Is(err, store.ErrNotFound) {
			return true // the creation did not commit
		}
		if err != nil || row.State == "deleted" {
			complete = false
			return false
		}
		v.Files = append(v.Files, stoppedDatabase{Suspended: closedState(row.State), Role: pin.role, Head: pin.head, Created: pin.created, Main: pin.mainHash, Anchor: pin.anchorHash, Ledger: pin.ledger})
		return true
	})
	sortTenants(v.Files)
	return v, complete && ctx.Err() == nil
}

// follow records the heads shortly after each burst of commits. A failed
// write blocks further commits, exactly like a failed checkpoint record.
func (c *liveCheckpoint) follow(ctx context.Context, a *App, clk clock.Clock) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.moved:
			if clk.Sleep(ctx, 50*time.Millisecond) != nil {
				return
			}
		}
		if !c.record(ctx, a) {
			return
		}
	}
}

func (c *liveCheckpoint) record(ctx context.Context, a *App) bool {
	known, stored := c.store(ctx, a)
	if !known {
		c.signal() // a busy database; try again with the next burst
		return ctx.Err() == nil
	}
	return stored
}

// recordNow stores the heads before the caller goes on. It is false when they
// could not be read or stored.
func (c *liveCheckpoint) recordNow(ctx context.Context, a *App) bool {
	known, stored := c.store(ctx, a)
	return known && stored
}

func (c *liveCheckpoint) store(ctx context.Context, a *App) (known, stored bool) {
	c.writing.Lock()
	defer c.writing.Unlock()
	scope, cancel := clock.WithTimeout(ctx, 5*time.Second)
	v, ok := a.progress(scope)
	cancel()
	if !ok {
		return false, false
	}
	// Never hold mu here: a commit must not wait for this file.
	scope, cancel = clock.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if boundedReceipt(scope, func(write context.Context) bool { return c.file.write(write, v) }) {
		return true, true
	}
	c.mu.Lock()
	c.failed = true
	c.status.Store(liveBlocked)
	c.mu.Unlock()
	return true, false
}

func (c *liveCheckpoint) signal() {
	select {
	case c.moved <- struct{}{}:
	default:
	}
}

// closedTenant is a tenant that failed verification at this start. Its files
// stay untouched, and last is what a replacement has to match.
type closedTenant struct {
	reason string
	last   stoppedDatabase
}

func (c *liveCheckpoint) lastKnown(id string) (stoppedDatabase, bool) {
	v, ok := c.closed[id]
	return v.last, ok
}

// tenantRefusal returns why this start keeps a tenant closed.
func (a *App) tenantRefusal(id string) string {
	if a.initialPair == nil || a.initialPair.live == nil {
		return ""
	}
	return a.initialPair.live.closed[id].reason
}

const tenantStartFailed = "The tenant failed its startup checks. Check the database, key and audit head, then restart the service."

// closeTenant keeps a tenant closed after its files verified but its services
// could not be started. Only the supervised service isolates tenants. Every
// other start still stops as a whole.
func (a *App) closeTenant(ctx context.Context, row store.Tenant, reason string) bool {
	pair := a.initialPair
	if pair == nil || pair.live == nil || pair.live.closed == nil || ctx.Err() != nil {
		return false
	}
	last := stoppedDatabase{Role: store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: pair.origin.Installation}, Head: pair.expected.Cell}
	if !row.Default {
		path, err := cellpath.CellPath(pair.origin.Original, row)
		pin := pair.pins()[path]
		if err != nil || pin == nil {
			return false
		}
		last.Head, last.Created = pin.head, pin.created
	}
	pair.live.closed[row.ID] = closedTenant{reason: reason, last: last}
	return true
}
