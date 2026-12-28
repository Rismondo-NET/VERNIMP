package discovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/sshfiles"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"golang.org/x/crypto/ssh"
)

const (
	sshChanged = "ssh_host_key_changed"
	sshFailed  = "ssh_check_failed"
	SSHSource  = "ssh_files"
	SSHKind    = "discovery_ssh"
	sshObject  = "discovery_ssh_host"
	sshPurpose = "discovery-ssh-key"
)

type SSHInput struct {
	Name            string   `json:"name"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	Username        string   `json:"username"`
	HostKey         string   `json:"hostKey"`
	Paths           []string `json:"paths"`
	IntervalSeconds int      `json:"intervalSeconds"`
	Paused          bool     `json:"paused"`
	Revision        int      `json:"revision"`
}

type SSHHost struct {
	SSHInput
	ID            string     `json:"id"`
	PublicKey     string     `json:"publicKey"`
	AuthorizedKey string     `json:"authorizedKey"`
	HostKeyKind   string     `json:"hostKeyKind,omitempty"`
	LastJobState  string     `json:"lastJobState,omitempty"`
	Presented     string     `json:"presented,omitempty"`
	NextRun       *time.Time `json:"nextRun"`
	LastJob       string     `json:"lastJob,omitempty"`
	Files         []SSHFile  `json:"files"`
	secret        string
}

type SSHFile struct {
	Path        string     `json:"path"`
	Checked     *time.Time `json:"checked"`
	LastSuccess *time.Time `json:"lastSuccess"`
	Outcome     string     `json:"outcome"`
	SightingID  string     `json:"sightingId,omitempty"`
	Stale       bool       `json:"stale"`
}

func (in *SSHInput) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	var valid bool
	in.Host, valid = ProbeHost(in.Host)
	switch {
	case in.Name == "" || len(in.Name) > 80 || strings.ContainsFunc(in.Name, unicode.IsControl):
		return fmt.Errorf("%w: name must be 1 to 80 bytes without control characters", ErrInvalid)
	case !valid:
		return fmt.Errorf("%w: host must be a DNS name or IP address", ErrInvalid)
	case in.Port < 1 || in.Port > 65535:
		return fmt.Errorf("%w: port must be 1 to 65535", ErrInvalid)
	case in.Username == "" || len(in.Username) > 128 || strings.ContainsFunc(in.Username, unicode.IsControl):
		return fmt.Errorf("%w: username must be 1 to 128 bytes without control characters", ErrInvalid)
	case in.HostKey == "":
		return fmt.Errorf("%w: hostKey must be a SHA256 fingerprint or an Ed25519, ECDSA or RSA public key without options", ErrInvalid)
	case in.IntervalSeconds != 0 && (in.IntervalSeconds < 60 || in.IntervalSeconds > 2592000):
		return fmt.Errorf("%w: intervalSeconds must be zero or 60 to 2592000", ErrInvalid)
	case len(in.Paths) < 1 || len(in.Paths) > 32:
		return fmt.Errorf("%w: paths must list 1 to 32 files", ErrInvalid)
	}
	seen := map[string]bool{}
	for i, p := range in.Paths {
		if reason := sshfiles.PathError(p); reason != "" {
			return fmt.Errorf("%w: path %d: %s", ErrInvalid, i+1, reason)
		}
		if seen[p] {
			return fmt.Errorf("%w: path %d duplicates an earlier path", ErrInvalid, i+1)
		}
		seen[p] = true
	}
	return nil
}

func (in SSHInput) next(now time.Time) any {
	return scanNext(ScanInput{Paused: in.Paused, IntervalSeconds: in.IntervalSeconds}, now)
}

func sshHost(ctx context.Context, q store.Querier, id string) (SSHHost, error) {
	h := SSHHost{ID: id}
	var settings string
	var next *int64
	var revision int
	err := q.QueryRowContext(ctx, `SELECT h.settings,h.public_key,h.key_secret_id,h.revision,h.next_run_ms,h.presented,h.host_key_kind,
 coalesce(j.id,''),coalesce(j.state,'') FROM discovery_ssh_hosts h LEFT JOIN jobs j ON j.rowid=(
 SELECT max(rowid) FROM jobs WHERE subject_type='discovery_ssh_host' AND subject_id=h.id AND kind='discovery_ssh')
 WHERE h.id=?`, id).Scan(&settings, &h.PublicKey, &h.secret, &revision, &next, &h.Presented, &h.HostKeyKind, &h.LastJob, &h.LastJobState)
	if errors.Is(err, sql.ErrNoRows) {
		return h, store.ErrNotFound
	}
	if err != nil {
		return h, err
	}
	if err = json.Unmarshal([]byte(settings), &h.SSHInput); err != nil {
		return h, err
	}
	h.Revision = revision
	h.AuthorizedKey = `restrict,command="internal-sftp -R" ` + h.PublicKey
	if next != nil {
		t := store.T(*next)
		h.NextRun = &t
	}
	rows, err := q.QueryContext(ctx, `SELECT path,checked_ms,success_ms,outcome,coalesce(sighting_id,'') FROM discovery_ssh_files WHERE host_id=? ORDER BY path`, id)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var f SSHFile
		var checked, success *int64
		if err := rows.Scan(&f.Path, &checked, &success, &f.Outcome, &f.SightingID); err != nil {
			return h, err
		}
		if checked != nil {
			t := store.T(*checked)
			f.Checked = &t
		}
		if success != nil {
			t := store.T(*success)
			f.LastSuccess = &t
			f.Stale = f.Outcome != "observed"
		}
		h.Files = append(h.Files, f)
	}
	return h, rows.Err()
}

func (s *Service) sshIDs(ctx context.Context, due bool) ([]string, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT id FROM discovery_ssh_hosts WHERE NOT ? OR next_run_ms<=? ORDER BY next_run_ms,id`, due, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Service) SSHHosts(ctx context.Context) ([]SSHHost, error) {
	ids, err := s.sshIDs(ctx, false)
	if err != nil {
		return nil, err
	}
	out := make([]SSHHost, 0, len(ids))
	for _, id := range ids {
		h, err := sshHost(ctx, s.DB.SQL(), id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// EditSSH serializes edits, key erasure and schedule changes with result commits.
func (s *Service) EditSSH(ctx context.Context, actor, id, action string, in SSHInput) (SSHHost, error) {
	var out SSHHost
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var old SSHHost
		if action == "create" {
			id = store.NewID("ssh")
			if in.Revision != 0 {
				return fmt.Errorf("%w: revision must be zero when creating an SSH host", store.ErrConflict)
			}
		} else {
			var err error
			old, err = sshHost(ctx, tx, id)
			if err != nil {
				return err
			}
			if in.Revision != old.Revision {
				return fmt.Errorf("%w: revision changed. Reload the SSH host before editing it", store.ErrConflict)
			}
			if action == "replace" || action == "delete" {
				in = old.SSHInput
			}
		}
		pin := sshfiles.Pin(in.HostKey)
		if action != "delete" {
			in.HostKey = pin.Fingerprint
			if pin.Kind == "" && old.HostKey == in.HostKey {
				pin.Kind = old.HostKeyKind
			}
			if err := in.validate(); err != nil {
				return err
			}
		}
		if action == "delete" {
			if err := s.stopSchedule(ctx, tx, actor, SSHKind, sshObject, id, old.Name); err != nil {
				return err
			}
		}
		pub, secret := old.PublicKey, old.secret
		switch action {
		case "create", "replace":
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			defer clear(private)
			key, err := ssh.NewPublicKey(public)
			if err != nil {
				return err
			}
			pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			material := vault.NewSecret(private[:ed25519.SeedSize])
			defer material.Zero()
			secret, err = s.Keys.Put(ctx, tx, id, sshPurpose, material)
			if err != nil {
				return err
			}
		case "update":
		case "delete":
			if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_ssh_hosts WHERE id=?", id); err != nil {
				return err
			}
		default:
			return ErrInvalid
		}
		if action != "delete" {
			in.Revision++
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO discovery_sources(id,kind,name) VALUES('ssh_files','ssh_files','SSH certificate files')`); err != nil {
				return err
			}
			moved := old.Host != in.Host || old.Port != in.Port
			presented := old.Presented
			if action == "update" && (moved || old.HostKey != in.HostKey) {
				presented = ""
				if err := s.Audit.CloseAlertWithReason(ctx, tx, sshObject, id, sshChanged, "The SSH address or saved host key changed."); err != nil {
					return err
				}
			}
			// A paused host cannot run the check that would close this alert, and a new address has not failed yet.
			if action == "update" && (moved || in.Paused) {
				if err := s.Audit.CloseAlertWithReason(ctx, tx, sshObject, id, sshFailed, "The SSH host was paused or its address changed."); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ssh_hosts(id,settings,public_key,key_secret_id,revision,next_run_ms,host_key_kind,presented) VALUES(?,?,?,?,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET settings=excluded.settings,public_key=excluded.public_key,key_secret_id=excluded.key_secret_id,revision=excluded.revision,next_run_ms=excluded.next_run_ms,host_key_kind=excluded.host_key_kind,presented=excluded.presented`, id, store.JSONString(in), pub, secret, in.Revision, in.next(s.Clock.Now()), pin.Kind, presented); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM discovery_ssh_files WHERE host_id=? AND (path NOT IN (SELECT value FROM json_each(?)) OR ?)`, id, store.JSONString(in.Paths), moved); err != nil {
				return err
			}
			for _, p := range in.Paths {
				if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ssh_files(host_id,path) VALUES(?,?) ON CONFLICT(host_id,path) DO UPDATE SET outcome='pending' WHERE ?`, id, p, action == "replace" || old.Username != in.Username || old.HostKey != in.HostKey || in.Paused != old.Paused); err != nil {
					return err
				}
			}
			var err error
			out, err = sshHost(ctx, tx, id)
			if err != nil {
				return err
			}
		}
		if action == "delete" || action == "replace" {
			if err := s.Keys.Delete(ctx, tx, old.secret, id, sshPurpose); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "discovery.ssh." + action, ObjectType: sshObject, ObjectID: id, Detail: sshDetail(old.SSHInput, in, action)})
	})
	return out, err
}

func sshDetail(old, in SSHInput, action string) map[string]any {
	detail := map[string]any{"name": in.Name, "host": in.Host, "port": in.Port, "oldFingerprint": old.HostKey, "newFingerprint": in.HostKey}
	changed := []string{}
	add := func(field string, different bool) {
		if different {
			changed = append(changed, field)
		}
	}
	add("name", old.Name != in.Name)
	add("host", old.Host != in.Host)
	add("port", old.Port != in.Port)
	add("username", old.Username != in.Username)
	add("hostKey", old.HostKey != in.HostKey)
	add("paths", !slices.Equal(old.Paths, in.Paths))
	add("intervalSeconds", old.IntervalSeconds != in.IntervalSeconds)
	add("paused", old.Paused != in.Paused)
	add("publicKey", action == "replace" || action == "create")
	detail["changedFields"] = changed
	if action == "delete" {
		return map[string]any{"name": old.Name, "host": old.Host, "port": old.Port, "oldFingerprint": old.HostKey}
	}
	return detail
}
