// Package rehearsal exercises a cold restore without accepting installation
// paths or credentials. The only output is a bounded, synthetic report.
package rehearsal

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Guide is identical in maintenance status and the local report. These
// requirements always need independent evidence, even on an idle server.
type Guide struct {
	Command         string   `json:"command"`
	SyntheticOnly   bool     `json:"syntheticOnly"`
	MissingEvidence []string `json:"missingEvidence"`
}

func Instructions() Guide {
	return Guide{
		Command: "vernimpd rehearse-restore", SyntheticOnly: true,
		MissingEvidence: []string{
			"named_approvals", "work_drained", "source_fenced", "final_off_host_archive",
			"original_key_and_version", "replacement_identity_and_audit",
			"external_outcomes_and_revocations", "recovery_point_and_downtime",
		},
	}
}

// Report records only completed observations. No outcome grants a cutover.
type Report struct {
	Guide
	Outcome       string     `json:"outcome"`
	Stage         string     `json:"stage"`
	Checks        []string   `json:"checks"`
	SnapshotAt    *time.Time `json:"snapshotAt,omitempty"`
	RestoreMillis *int64     `json:"restoreMs,omitempty"`
	ElapsedMillis int64      `json:"elapsedMs"`
}

// Run uses the same offline restore as the operator command. It never loads
// a configuration or starts the service. Interrupts cancel the underlying I/O.
func Run(ctx context.Context, clk clock.Clock, version string) Report {
	return run(ctx, clk, version, backup.Restore)
}

func run(ctx context.Context, clk clock.Clock, version string, restore func(context.Context, backup.RestoreOptions) (backup.Manifest, error)) (r Report) {
	r = Report{Guide: Instructions(), Outcome: "failed", Stage: "prepare", Checks: []string{}}
	start := clk.Now()
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	defer func() {
		r.ElapsedMillis = max(0, clk.Now().Sub(start).Milliseconds())
		if ctx.Err() != nil && r.Stage != "cleanup" {
			r.Outcome = "cancelled"
			if r.Stage == "complete" {
				r.Stage = "cleanup"
			}
		}
	}()
	if ctx.Err() != nil {
		return r
	}
	root, err := os.MkdirTemp("", "vernimp-rehearsal-")
	if err != nil {
		return r
	}
	defer func() {
		if os.RemoveAll(root) != nil {
			r.Outcome, r.Stage = "failed", "cleanup"
		}
	}()
	source, key := filepath.Join(root, "source.db"), filepath.Join(root, "key")
	instance := store.NewID("inst")
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return r
	}
	token := vault.NewSecret(raw[:])
	clear(raw[:])
	defer token.Zero()
	if seed(ctx, clk, source, key, instance, token) != nil {
		return r
	}
	anchor, err := os.ReadFile(source + ".audit-anchor")
	if err != nil || len(anchor) == 0 {
		return r
	}

	r.Stage = "backup"
	out := filepath.Join(root, "archives")
	rec, err := backup.Create(ctx, backup.CreateOptions{Database: source, Out: out, KEKFile: key, Clock: clk, ServerVersion: version})
	if err != nil || !rec.Authenticated {
		return r
	}
	r.SnapshotAt = &rec.CreatedAt
	r.Checks = append(r.Checks, "authenticated_backup")

	// All source handles are closed. Both restores use only the archive
	// and separate key. Rejection must leave the replacement path untouched.
	dest := filepath.Join(root, "replacement", "data.db")
	opt := backup.RestoreOptions{Database: dest, From: filepath.Join(out, rec.Name), KEKFile: key, Clock: clk}
	r.Stage = "damaged_archive"
	if !rejectTruncated(ctx, opt, filepath.Join(root, "partial.vbackup")) || ctx.Err() != nil {
		return r
	}
	r.Checks = append(r.Checks, "damaged_archive_refused")
	r.Stage = "restore"
	before := clk.Now()
	m, err := restore(ctx, opt)
	if err != nil || ctx.Err() != nil || m.InstanceID != instance || m.ServerVersion != version ||
		m.ChainHead != rec.ChainHead || !m.CreatedAt.Equal(rec.CreatedAt) {
		return r
	}
	ms := max(0, clk.Now().Sub(before).Milliseconds())
	r.RestoreMillis = &ms
	r.Stage = "inspect"
	if !inspect(ctx, opt, m, anchor, token) {
		return r
	}
	r.Checks = append(r.Checks, "identity_and_audit_fork", "credential_readable", "quarantine_active",
		"consumer_paused", "approval_revoked", "queued_work_detached")
	r.Stage = "reopen"
	if !inspect(ctx, opt, m, anchor, token) || ctx.Err() != nil {
		return r
	}
	r.Checks = append(r.Checks, "quarantine_after_reopen")
	r.Outcome, r.Stage = "passed", "complete"
	return r
}

func rejectTruncated(ctx context.Context, opt backup.RestoreOptions, path string) bool {
	f, err := os.Open(opt.From)
	if err != nil {
		return false
	}
	var prefix [64]byte
	_, err = io.ReadFull(f, prefix[:])
	if errors.Join(err, f.Close()) != nil || os.WriteFile(path, prefix[:], 0o600) != nil {
		return false
	}
	opt.From = path
	_, err = backup.Restore(ctx, opt)
	_, statErr := os.Lstat(filepath.Dir(opt.Database))
	return err != nil && cause.Of(err).Code == "backup_archive_invalid" && errors.Is(statErr, os.ErrNotExist)
}

func inspect(ctx context.Context, opt backup.RestoreOptions, m backup.Manifest, anchor []byte, want vault.Secret) (ok bool) {
	saved, err := os.ReadFile(opt.Database + ".audit-anchor")
	if err != nil || !bytes.Equal(saved, anchor) {
		return false
	}
	db, err := store.OpenSnapshot(ctx, opt.Database)
	if err != nil {
		return false
	}
	defer func() { ok = db.Close() == nil && ok }()
	q := db.SQL()
	held, err := backup.Quarantined(ctx, q)
	if err != nil || !held {
		return false
	}
	id, _, err := store.GetInstance(ctx, q)
	if err != nil || id != m.InstanceID {
		return false
	}
	aud := audit.New(db, opt.Clock)
	if aud.CheckAnchor(ctx, m.ChainHead.Seq, m.ChainHead.Hash) != nil {
		return false
	}
	rows, err := aud.Rows(ctx, m.ChainHead.Seq, 1)
	if err != nil || len(rows) != 1 || rows[0].Action != "backup.restored" || rows[0].ObjectID != id ||
		rows[0].Detail["fork_head_hash"] != m.ChainHead.Hash || rows[0].Detail["fork_head_seq"] != float64(m.ChainHead.Seq) ||
		rows[0].Detail["authenticated"] != true {
		return false
	}
	consumer, err := store.GetConsumer(ctx, q, "consumer")
	if err != nil || !consumer.Paused || consumer.ConnectionProfileID != "profile" {
		return false
	}
	var safe bool
	if err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM approvals WHERE id='grant' AND state='revoked' AND revoked_by='system:restore')
		AND EXISTS(SELECT 1 FROM jobs WHERE id='work' AND approval_id='' AND state='queued' AND attempt=0)`).Scan(&safe); err != nil || !safe {
		return false
	}
	profile, err := store.GetConnectionProfile(ctx, q, consumer.ConnectionProfileID)
	if err != nil {
		return false
	}
	v, err := vault.Load(opt.KEKFile, 1)
	if err != nil {
		return false
	}
	keys := keystore.Keystore{Vault: v, Clock: opt.Clock}
	got, err := keys.Get(ctx, q, profile.AuthSecretID, profile.ID, keystore.PurposeDeviceToken)
	if err != nil {
		return false
	}
	defer got.Zero()
	return bytes.Equal(got.Reveal(), want.Reveal())
}
