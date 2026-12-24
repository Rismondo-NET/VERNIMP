package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"
)

// ServerSettings is what administrators changed about the server in the
// console. The configuration file keeps the start values.
type ServerSettings struct {
	// Revision grows with every change, so no form can overwrite another one.
	Revision int64
	// Saved is keyed by the name of the setting in the configuration file.
	Saved map[string]SavedSetting
	// Trial is a change of the console address nobody has confirmed yet.
	Trial *SettingsTrial
	// Reverted tells why the last trial ended without a confirmation.
	Reverted *SettingsReverted
}

// SavedSetting applies only while the configuration file still has the start
// value it was changed from. Otherwise it waits for a decision in the console.
type SavedSetting struct {
	Value json.RawMessage `json:"value"`
	Start json.RawMessage `json:"start"`
	By    string          `json:"by"`
	AtMs  int64           `json:"at_ms"`
	// From is the value the server used when the change was reviewed. Only
	// settings whose change has to be compared at the next start keep it.
	From json.RawMessage `json:"from,omitempty"`
	// Restored: the value came with a backup. What it grants waits until an
	// administrator of this server allows it again.
	Restored bool `json:"restored,omitempty"`
}

// The states of a trial. A start that finds "starting" knows that the start
// before it did not get as far as serving with these values.
const (
	TrialSaved    = "saved"
	TrialStarting = "starting"
	TrialServing  = "serving"
)

// SettingsTrial holds values that go back by themselves. A setting without a
// value goes back to the start value of the configuration file.
type SettingsTrial struct {
	// Revision is the one the change was saved with. It names this trial while
	// the row goes through its states.
	Revision   int64                    `json:"revision"`
	State      string                   `json:"state"`
	DeadlineMs int64                    `json:"deadline_ms"`
	By         string                   `json:"by"`
	AtMs       int64                    `json:"at_ms"`
	Values     map[string]*SavedSetting `json:"values"`
}

// SettingsReverted is shown until the next change of the settings.
type SettingsReverted struct {
	Reason string   `json:"reason"`
	Keys   []string `json:"keys"`
	AtMs   int64    `json:"at_ms"`
}

// GetServerSettings reads the settings. A tenant's own file has none.
func GetServerSettings(ctx context.Context, q Querier) (ServerSettings, error) {
	var s ServerSettings
	var saved, trial, reverted string
	if err := q.QueryRowContext(ctx, `SELECT revision,saved,trial,reverted FROM server_settings WHERE singleton=1`).
		Scan(&s.Revision, &saved, &trial, &reverted); err != nil {
		return s, err
	}
	if err := json.Unmarshal([]byte(saved), &s.Saved); err != nil {
		return s, err
	}
	if s.Saved == nil {
		s.Saved = map[string]SavedSetting{}
	}
	if trial != "" {
		if err := json.Unmarshal([]byte(trial), &s.Trial); err != nil {
			return s, err
		}
	}
	if reverted != "" {
		return s, json.Unmarshal([]byte(reverted), &s.Reverted)
	}
	return s, nil
}

// PutServerSettings replaces the row if it still has the revision s was read
// with, and returns the new revision.
func PutServerSettings(ctx context.Context, tx *sql.Tx, s ServerSettings) (int64, error) {
	saved, err := json.Marshal(s.Saved)
	if err != nil {
		return 0, err
	}
	if s.Saved == nil {
		saved = []byte("{}")
	}
	var trial, reverted []byte
	if s.Trial != nil {
		if trial, err = json.Marshal(s.Trial); err != nil {
			return 0, err
		}
	}
	if s.Reverted != nil {
		if reverted, err = json.Marshal(s.Reverted); err != nil {
			return 0, err
		}
	}
	return s.Revision + 1, platformChange(tx.ExecContext(ctx, `UPDATE server_settings SET revision=revision+1,saved=?,trial=?,reverted=?
		WHERE singleton=1 AND revision=?`, string(saved), string(trial), string(reverted), s.Revision))
}

// HoldRestoredServerSettings marks every saved setting as restored from a
// backup and ends an unconfirmed trial with reason. A backup made before these
// settings existed has none, and neither has the file of a tenant.
func HoldRestoredServerSettings(ctx context.Context, tx *sql.Tx, now time.Time, reason string) (int, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='server_settings')`).Scan(&exists); err != nil || !exists {
		return 0, err
	}
	s, err := GetServerSettings(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil || len(s.Saved) == 0 && s.Trial == nil {
		return 0, err
	}
	for key, saved := range s.Saved {
		saved.Restored = true
		s.Saved[key] = saved
	}
	if s.Trial != nil {
		s.Reverted = &SettingsReverted{Reason: reason, Keys: slices.Sorted(maps.Keys(s.Trial.Values)), AtMs: Ms(now)}
		s.Trial = nil
	}
	_, err = PutServerSettings(ctx, tx, s)
	return len(s.Saved), err
}

// splitServerSettings is the row as it moves to the platform of a tenant
// installation, byte for byte.
type splitServerSettings struct {
	revision               int64
	saved, trial, reverted string
}

func readSplitServerSettings(ctx context.Context, tx *sql.Tx) (splitServerSettings, bool) {
	var s splitServerSettings
	err := tx.QueryRowContext(ctx, `SELECT revision,saved,trial,reverted FROM main.server_settings
		WHERE singleton=1 AND typeof(singleton)='integer' AND typeof(revision)='integer' AND revision>=0
		AND (SELECT count(*) FROM main.server_settings)=1
		AND (SELECT count(*) FROM main.pragma_table_xinfo('server_settings','main'))=5
		AND typeof(saved)='text' AND instr(saved,char(0))=0 AND typeof(trial)='text' AND instr(trial,char(0))=0
		AND typeof(reverted)='text' AND instr(reverted,char(0))=0`).Scan(&s.revision, &s.saved, &s.trial, &s.reverted)
	return s, err == nil
}

// StageServerSettings copies the settings into a fresh, unpublished platform.
func StageServerSettings(ctx context.Context, source, target *sql.Tx) error {
	if plan, ok := SplitTablePlan("server_settings"); !ok || plan != SplitMovePlatform {
		return ErrConflict
	}
	s, ok := readSplitServerSettings(ctx, source)
	if !ok {
		return ErrConflict
	}
	return platformChange(target.ExecContext(ctx, `UPDATE server_settings SET revision=?,saved=?,trial=?,reverted=?
		WHERE singleton=1 AND revision=0 AND saved='{}' AND trial='' AND reverted=''`, s.revision, s.saved, s.trial, s.reverted))
}
