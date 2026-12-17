package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/windows"
)

const (
	historyFileVersion = 1
	// Above the largest file the sign-in and receipt limits allow.
	historyFileLimit = 64 << 10
	// A sign-in without a newer submission is dropped after this time.
	historyMaxAge = 30 * 24 * time.Hour
	// Windows time can drift against the uptime counter between two writes.
	historyBootDrift = 5 * time.Minute
)

// The service's copy of the receipts in its protected state directory. Only
// the service names the path, and a client never supplies any part of it.
type historyStore struct {
	path   string
	check  agentPathCheck
	uptime func() time.Duration
	log    func(code string)
}

func newHistoryStore(p agentPaths, log func(code string)) *historyStore {
	if err := removeHistoryTemp(p.requestHistory()); err != nil {
		log("request_history_cleanup_failed")
	}
	return &historyStore{path: p.requestHistory(), check: checkPath, uptime: windows.DurationSinceBoot, log: log}
}

// The service and uninstall have checked the state directory and its ancestors.
// Never inspect the contents or remove by pattern: older random names are also
// used by the updater. Delete only the single-link file on the checked handle.
func removeHistoryTemp(history string) error {
	name, err := windows.UTF16PtrFromString(history + ".tmp")
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if updateMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.NumberOfLinks != 1 {
		return errors.New("unexpected temporary history file type or link")
	}
	deleteFile := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &deleteFile, 1)
}

// Only the serial submit pipe writes. A fresh exclusive create inherits the
// state directory's ACL and never opens an existing file for writing.
func (s *historyStore) write(raw []byte) error {
	if err := removeHistoryTemp(s.path); err != nil {
		return err
	}
	temp, err := os.OpenFile(s.path+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := temp.Write(raw)
	err = errors.Join(writeErr, temp.Sync(), temp.Close())
	if err == nil {
		err = moveUpdateFile(temp.Name(), s.path, windows.MOVEFILE_REPLACE_EXISTING)
	}
	if err != nil {
		return errors.Join(err, removeHistoryTemp(s.path))
	}
	return nil
}

// Logon SIDs are unique only until Windows restarts, so the file also says
// which run of Windows it belongs to. Boot is an estimate in Unix seconds.
type historyFile struct {
	Version int
	Scope   string
	Boot    int64
	Uptime  int64
	SignIns []historyFileSignIn
}

type historyFileSignIn struct {
	User, Logon string
	Session     uint32
	Admin       bool
	Receipts    []historyReceipt
}

func (s historyFileSignIn) owner() historyOwner {
	return historyOwner{user: s.User, logon: s.Logon, session: s.Session, admin: s.Admin}
}

func decodeHistoryFile(raw []byte) (historyFile, bool) {
	var f historyFile
	if json.Unmarshal(raw, &f) != nil || f.Version != historyFileVersion || f.Uptime < 0 || len(f.SignIns) > historySignIns {
		return historyFile{}, false
	}
	// As with the pipe reply, accept only the exact form the service writes.
	canonical, err := json.Marshal(f)
	if err != nil || !bytes.Equal(raw, canonical) {
		return historyFile{}, false
	}
	seen := make(map[historyOwner]bool, len(f.SignIns))
	for _, s := range f.SignIns {
		if owner := s.owner(); !owner.valid() || seen[owner] || len(s.Receipts) == 0 || !validReceipts(s.Receipts) {
			return historyFile{}, false
		}
		seen[s.owner()] = true
	}
	return f, true
}

// sameBoot refuses when in doubt. After a restart the estimated boot time is
// later by more than the uptime recorded in the file, unless someone also set
// the clock back. A large clock change therefore ends the saved history.
func (f historyFile) sameBoot(now time.Time, uptime time.Duration) bool {
	recorded := time.Duration(f.Uptime) * time.Second
	moved := now.Add(-uptime).Sub(time.Unix(f.Boot, 0))
	return uptime >= recorded && moved >= -historyBootDrift && moved <= min(recorded, historyBootDrift)
}

// load never fails the service. Anything it cannot accept in full counts as
// an empty history and is replaced by the next write.
func (h *serviceHistory) load() {
	if h.store == nil || h.scope == "" {
		return
	}
	raw, err := openProtectedUpdateFile(h.store.path, false, historyFileLimit, h.store.check)
	if updateMissing(err) {
		return
	}
	f, ok := decodeHistoryFile(raw)
	if err != nil || !ok {
		h.store.log("request_history_unreadable")
		return
	}
	now := h.clock.Now()
	if f.Scope != h.scope || !f.sameBoot(now, h.store.uptime()) {
		return
	}
	for _, s := range f.SignIns {
		h.recent = append(h.recent, signInHistory{owner: s.owner(), receipts: s.Receipts})
	}
	h.expire(now)
}

// save keeps the receipts in memory if the write fails. The next submission
// writes them again. A failure is logged once until a write succeeds.
func (h *serviceHistory) save() {
	if h.store == nil || h.scope == "" {
		return
	}
	uptime := h.store.uptime()
	f := historyFile{Version: historyFileVersion, Scope: h.scope, Boot: h.clock.Now().Add(-uptime).Unix(),
		Uptime: int64(uptime / time.Second), SignIns: make([]historyFileSignIn, 0, len(h.recent))}
	for _, entry := range h.recent {
		o := entry.owner
		f.SignIns = append(f.SignIns, historyFileSignIn{User: o.user, Logon: o.logon, Session: o.session, Admin: o.admin, Receipts: entry.receipts})
	}
	raw, err := json.Marshal(f)
	if err == nil {
		err = h.store.write(raw)
	}
	if err != nil && !h.unsaved {
		h.store.log("request_history_write_failed")
	}
	h.unsaved = err != nil
}

// The first receipt is the newest. A time far in the future counts as stale.
func (h *serviceHistory) expire(now time.Time) {
	h.recent = slices.DeleteFunc(h.recent, func(entry signInHistory) bool {
		return now.Sub(time.Unix(entry.receipts[0].At, 0)).Abs() > historyMaxAge
	})
}
