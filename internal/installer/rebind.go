package installer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// rebindPath is the installer's own record of data-directory rebinds. It is
// separate from the install state so that an updater built before this record
// existed still decodes the state file. The daemon does not read it: the record
// is the audit trail (see docs/RUNBOOK.md, "After a restore or storage move").
const rebindPath = configDir + "/data-rebind.json"

const (
	rebindStarted   = "started"
	rebindDone      = "done"
	rebindAbandoned = "abandoned"
)

type rebindEvent struct {
	State          string `json:"state"`
	Started        string `json:"started"`
	Completed      string `json:"completed,omitempty"`
	Instance       string `json:"instance_id"`
	PreviousInode  uint64 `json:"previous_inode"`
	Inode          uint64 `json:"inode"`
	Marker         string `json:"marker"`
	MarkerBefore   string `json:"marker_before"`
	PreviousMarker string `json:"previous_marker,omitempty"`
}

type rebindRecord struct {
	Events []rebindEvent `json:"events"`
}

func (c *command) readRebind() (rebindRecord, error) {
	var rec rebindRecord
	raw, err := c.host.readTrusted(rebindPath, maxManifest, rootPrivate("the data rebind record is not a root-owned private file; inspect it before continuing"))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	if decode(raw, &rec) != nil {
		return rec, errors.New("the data rebind record is invalid; inspect it before continuing")
	}
	for _, e := range rec.Events {
		if !slices.Contains([]string{rebindStarted, rebindDone, rebindAbandoned}, e.State) || !instancePattern.MatchString(e.Instance) || !markerPattern.MatchString(e.Marker) || e.Inode == 0 {
			return rec, errors.New("the data rebind record is invalid; inspect it before continuing")
		}
	}
	return rec, nil
}

func (c *command) writeRebind(rec rebindRecord) error {
	data := jsonFile(rec)
	if len(data) > maxManifest {
		return errors.New("the data rebind record exceeds its size limit")
	}
	return c.host.write(rebindPath, data, 0o600, rootOwner)
}

// rebindableData applies the checks every directory must pass before it may be
// bound to the recorded instance: a real directory (not a link) under
// root-controlled parents, in one of the two shapes the installer itself
// creates, with nothing mounted at or below it.
func (c *command) rebindableData(dir string, service owner) (fileState, error) {
	if err := c.host.trustedParent(dir); err != nil {
		return fileState{}, err
	}
	st, err := c.host.inspect(dir)
	if err != nil || !st.mode.IsDir() {
		return fileState{}, fmt.Errorf("%s is missing or not a real directory; nothing was changed", dir)
	}
	shape := (st.owner == service && chmodBits(st.mode) == 0o750) || (st.owner == rootOwner && chmodBits(st.mode) == 0o700)
	if !shape || st.ino == 0 {
		return fileState{}, fmt.Errorf("%s has unexpected ownership or mode (owner %d:%d, mode %#o); restore the service account's ownership and mode 0750 first. Nothing was changed", dir, st.owner.uid, st.owner.gid, chmodBits(st.mode))
	}
	if err := c.host.checkMounts(dir); err != nil {
		return fileState{}, err
	}
	return st, nil
}

// rebind binds the recorded instance to the directory now standing at its data
// path. The identity recorded in the database is the real identity; the inode
// and the marker are a fast check on top of it. Journalled: the intent and the
// fresh marker token are recorded before the marker is changed, so a crash at
// any point is finished by running the command again.
func (c *command) rebind(ctx context.Context) error {
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	if s == nil || s.Instance == "" || s.DataIdentity == "" || !slices.Contains([]string{installed, initialized, removed}, s.Phase) {
		return errors.New("there is no recorded instance data to rebind")
	}
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	if err := c.mustBeStopped(ctx); err != nil {
		return err
	}
	rec, err := c.readRebind()
	if err != nil {
		return err
	}
	dir := s.Answers.DataDir
	if err := c.checkDataIdentity(dir, s); err == nil {
		// Identity is intact. Only a crash between the state save and the
		// record's completion can leave work: finish that, nothing else.
		if n := len(rec.Events) - 1; n >= 0 && rec.Events[n].State == rebindStarted && strings.HasSuffix(s.DataIdentity, ":"+rec.Events[n].Marker) {
			rec.Events[n].State, rec.Events[n].Completed = rebindDone, c.clk.Now().UTC().Format(time.RFC3339)
			if err := c.writeRebind(rec); err != nil {
				return err
			}
			c.say("Finished recording an earlier rebind. The data directory is bound to the recorded instance.\n")
			return nil
		}
		c.say("The recorded data directory is intact; there is nothing to rebind.\n")
		return nil
	}
	service, found, err := c.host.account(ctx)
	if err != nil || !found {
		return errors.New("service account is missing or unsafe; restore it before rebinding")
	}
	st, err := c.rebindableData(dir, service)
	if err != nil {
		return err
	}
	found2, _, err := c.host.databaseInstance(ctx, dir, st, path.Join(path.Dir(dir), databaseScratch))
	if err != nil {
		return fmt.Errorf("the database in %s could not be read: %w. Nothing was changed", dir, err)
	}
	if found2 != s.Instance {
		return fmt.Errorf("the database in %s belongs to a different instance (%s), not the recorded %s. Nothing was changed", dir, found2, s.Instance)
	}
	previous, _, _ := dataIdentity(s.DataIdentity)
	before := "missing"
	var oldToken string
	if t, err := c.host.readDataMarker(dir, st); err == nil {
		before, oldToken = "present", t
	} else if !errors.Is(err, fs.ErrNotExist) {
		before = "unusable"
	}
	c.say("Found the database of instance %s in %s (directory inode %d; recorded inode %d). The marker is %s.\n", s.Instance, dir, st.ino, previous, before)
	c.say("This binds the directory to the instance and writes a fresh marker. Only do this for this instance's own restored or moved data.\n")
	typed, err := c.input("Type instance ID " + s.Instance + " to continue: ")
	if err != nil || typed != s.Instance {
		return errors.New("instance ID did not match; nothing was changed")
	}

	// Journal the intent with the fresh token, abandoning an older unfinished
	// attempt for a directory that has since changed again.
	last := len(rec.Events) - 1
	if last < 0 || rec.Events[last].State != rebindStarted || rec.Events[last].Inode != st.ino || rec.Events[last].Instance != s.Instance {
		if last >= 0 && rec.Events[last].State == rebindStarted {
			rec.Events[last].State = rebindAbandoned
		}
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		rec.Events = append(rec.Events, rebindEvent{State: rebindStarted, Started: c.clk.Now().UTC().Format(time.RFC3339), Instance: s.Instance, PreviousInode: previous, Inode: st.ino, Marker: hex.EncodeToString(b[:]), MarkerBefore: before, PreviousMarker: oldToken})
		last = len(rec.Events) - 1
		if err := c.writeRebind(rec); err != nil {
			return err
		}
	}
	token := rec.Events[last].Marker
	if current, err := c.host.readDataMarker(dir, st); err != nil || current != token {
		if !errors.Is(err, fs.ErrNotExist) {
			if err := c.host.removeDataMarker(dir, st); err != nil {
				return err
			}
		}
		if err := c.host.writeDataMarker(dir, st, token); err != nil {
			return err
		}
	}
	next := *s
	next.DataIdentity = fmt.Sprintf("marker:%d:%s", st.ino, token)
	if err := c.checkDataIdentity(dir, &next); err != nil {
		return err
	}
	if err := c.save(&next); err != nil {
		return err
	}
	rec.Events[last].State, rec.Events[last].Completed = rebindDone, c.clk.Now().UTC().Format(time.RFC3339)
	if err := c.writeRebind(rec); err != nil {
		return err
	}
	c.say("Bound %s to instance %s (inode %d) and recorded it in %s. The instance's own audit log was not written; start the service after `repair` and review the record.\n", dir, s.Instance, st.ino, rebindPath)
	return nil
}

func (c *command) reportRebinds() {
	rec, err := c.readRebind()
	if err != nil {
		c.say("Data rebind record unavailable: %v\n", err)
		return
	}
	for _, e := range rec.Events {
		c.say("Data rebind %s (%s): inode %d -> %d, marker was %s\n", e.Started, e.State, e.PreviousInode, e.Inode, e.MarkerBefore)
	}
}
