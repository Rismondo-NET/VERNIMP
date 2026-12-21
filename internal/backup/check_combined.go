package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckCombinedOptions binds the original creation inputs to its independently
// retained result. Never derive these values from a candidate or the audit tail.
type CheckCombinedOptions struct {
	InstanceID, ServerVersion, Out string
	ChainHead                      audit.Head
	Record                         Record
	ArchiveSHA256                  string
}

// CheckCombined checks a completed publication, not a pending attempt. The
// caller holds the offline locks and owns a fresh query_only transaction whose
// path, schema, installation key and anchor it has already verified. This does
// not open a database, repair evidence, or replace RehearseCombined.
func CheckCombined(ctx context.Context, source *sql.Tx, opt CheckCombinedOptions) error {
	err := opt.check(ctx, source)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return wrap("backup_archive_invalid", "the completed combined migration backup could not be confirmed", err)
	}
	return nil
}

func (opt CheckCombinedOptions) validRecord() bool {
	r := opt.Record
	return validCombinedSource(opt.InstanceID, opt.ServerVersion, opt.ChainHead) &&
		r.Authenticated && r.ChainHead == opt.ChainHead && !r.CreatedAt.IsZero() && ArchiveBasename(r.Name, opt.InstanceID) != "" &&
		r.SizeBytes > 0 && r.SizeBytes <= maxDatabase+maxAnchor+erasure.MaxSize+maxManifest+(1<<20) && digestPattern.MatchString(opt.ArchiveSHA256)
}

func (opt CheckCombinedOptions) check(ctx context.Context, source *sql.Tx) error {
	if ctx.Err() != nil || source == nil || !opt.validRecord() {
		return store.ErrConflict
	}
	var readOnly int
	if err := source.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly); err != nil || readOnly != 1 {
		return store.ErrConflict
	}
	version, err := store.LatestSchemaVersion()
	if err != nil {
		return err
	}
	if err := updateSource(ctx, source, opt.InstanceID, store.DatabaseRole{Role: "combined"}, version); err != nil {
		return err
	}
	if err := audit.CheckSnapshot(ctx, source, opt.ChainHead.Seq, opt.ChainHead.Hash); err != nil {
		return err
	}
	if err := opt.checkEvents(ctx, source); err != nil {
		return err
	}
	return opt.checkArchive(ctx, version)
}

func (opt CheckCombinedOptions) checkArchive(ctx context.Context, version int) error {
	r := opt.Record
	if !privateCombinedDir(opt.Out) {
		return errArchive
	}
	path := filepath.Join(opt.Out, r.Name)
	m, st, ok := candidate(path, opt.InstanceID)
	if !ok || st.Size() != r.SizeBytes || m.FormatVersion != formatVersion || m.SchemaVersion != version ||
		m.ServerVersion != opt.ServerVersion || m.ChainHead != opt.ChainHead || !m.CreatedAt.Equal(r.CreatedAt) {
		return errArchive
	}
	return checkCombinedFile(ctx, path, st, opt.ArchiveSHA256)
}

// The chain and its original anchor must already have been verified. Never
// filter by action: an intervening or later event invalidates this boundary.
const combinedTail = `SELECT seq,actor,action,object_type,object_id,outcome,detail,prev_hash
	FROM main.audit_log WHERE seq>? ORDER BY seq LIMIT ?`

func (opt CheckCombinedOptions) checkEvents(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, combinedTail, opt.ChainHead.Seq, 3)
	if err != nil {
		return err
	}
	defer rows.Close()
	if err := opt.checkPublicationRows(rows); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return store.ErrConflict
	}
	return ctx.Err()
}

// Consume exactly H+1 and H+2. Each caller must enforce its own final boundary.
func (opt CheckCombinedOptions) checkPublicationRows(rows *sql.Rows) error {
	for i, action := range []string{combinedIntent, combinedCreated} {
		want := opt.event(action)
		// Compare the writer's exact JSON, including numeric types and every
		// Record field. Decoding into a map would lose duplicate keys and precision.
		detail, err := json.Marshal(want.Detail)
		if err != nil || !rows.Next() {
			return store.ErrConflict
		}
		var seq int64
		var actor, gotAction, kind, id, outcome, raw, prev string
		if err := rows.Scan(&seq, &actor, &gotAction, &kind, &id, &outcome, &raw, &prev); err != nil {
			return err
		}
		if seq != opt.ChainHead.Seq+int64(i)+1 || actor != want.Actor || gotAction != action || kind != want.ObjectType ||
			id != want.ObjectID || outcome != audit.OutcomeOK || raw != string(detail) || i == 0 && prev != opt.ChainHead.Hash {
			return store.ErrConflict
		}
	}
	return nil
}
